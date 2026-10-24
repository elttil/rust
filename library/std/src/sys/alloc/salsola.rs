//! A real allocator for Salsola OS, ported from the *kernel's* own
//! `kmalloc`/`kfree` (kernel/kmalloc.c) rather than the userland libc's
//! `malloc.c` - a size-classed slab allocator (bitmap-tracked, O(1)
//! alloc/free) for anything that fits a known size class, falling
//! back to a plain `mmap`-backed allocation (reused via a small
//! free-list, since this target has no `munmap` syscall yet to give
//! pages back to the OS) for anything bigger.
//!
//! Four deliberate deviations from the kernel version - the first
//! three forced by being userland rather than kernel code, the fourth
//! a genuine improvement over it:
//!
//! - No guard pages. The kernel's large-allocation path
//!   (`mmu_alloc_with_guardpage`) maps a real unmapped guard page
//!   after every such allocation to catch overflows; there's no
//!   syscall exposed to userland that can do the equivalent (no
//!   `mprotect`, no "map N+1 pages, unmap the last one" primitive).
//!   `guarded_mmap()` below is where that would plug in once one
//!   exists - today it's a thin, documented no-op wrapper around a
//!   plain anonymous `mmap`, same shape `kmalloc_align_free()`'s own
//!   `// TODO` stub already has in the kernel version.
//! - No real `free()` for the large-allocation tier either, for the
//!   same missing-syscall reason (no `SYS_MUNMAP` - see
//!   `userland/libc/sys/mman/munmap.c`, which is already dead code
//!   referencing a syscall number nothing defines). Large blocks are
//!   *reused* via a tiny free-list instead of being returned to the
//!   OS - real recycling within this process, just not real
//!   deallocation across the whole system the way the kernel's
//!   version gets from `mmu_free_guardpage_allocation()`.
//! - One extra size class (32768 bytes) that the kernel's own list
//!   (16/32/64/128/160/256/1024) doesn't have, sized for this
//!   process's actual hot allocation: `zap_rs::fs`'s ~32KB
//!   `fs_reply` buffer (`FS_REPLY_MAX_SIZE` = 32736 bytes), made on
//!   every single async open/read/stat. Without a class that covers
//!   it, every one of those calls would fall into the large-alloc
//!   tier - and matter for real, since that's exactly the allocation
//!   that exhausted the *previous* (bump) allocator and crashed
//!   httpd_rs under a real benchmark.
//! - A full slab class falls back to the large tier instead of
//!   failing the allocation outright - the kernel's own `slab_alloc()`
//!   still just returns null when its class is full ("TODO: Increase
//!   the size instead"), which is survivable there (one `kmalloc()`
//!   call failing is routine, checked, recoverable). Here, a null
//!   return from the global allocator is not recoverable in the same
//!   way - Rust's own `handle_alloc_error()` aborts the whole process
//!   over it - so even a class sized generously for normal load (see
//!   `slab_object_count()`) needs a real fallback for whatever load
//!   turns out not to be normal, instead of turning "briefly out of
//!   32768-byte objects" into "httpd_rs is dead." Confirmed as a real,
//!   not theoretical, gap: a 50+-connection benchmark exhausted the
//!   32768 class and `rust_oom()`-aborted the process before this
//!   existed.
//!
//! Each slab's backing storage and the large-tier's blocks are all
//! obtained via the real `SYS_MMAP` syscall (`MAP_ANONYMOUS`), unlike
//! the kernel's own slabs (backed by its internal `kmalloc`/virtual
//! memory manager) - the only memory-growth primitive userland
//! actually has.

use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::alloc::Layout;
use crate::sys::pal::sys_mmap;

// include/sys/mman.h
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 1 << 1;
const MAP_PRIVATE: i32 = 1;
const MAP_ANONYMOUS: i32 = 1 << 1;
// include/error.h
const ERROR_SUCCESS: i32 = 1;

const PAGE_SIZE: usize = 0x1000;

/// Mirrors kernel/kmalloc.c's own `slabs[]` list, plus one class added
/// for this process's real workload - see this file's top comment.
const SLAB_SIZES: [usize; 8] = [16, 32, 64, 128, 160, 256, 1024, 32768];

/// Per-class object counts. Not a single shared constant the way the
/// kernel's `object_count = 64 * 8 * 8` is for every class alike - the
/// kernel's heap backs the *entire system*; this backs one process,
/// so eagerly committing that many 32KB objects (4096 * 32768 = 128MB)
/// the first time anything needs one would be absurd. Tuned per class
/// instead: generous for the 32768 class (it's the one that actually
/// matters here), modest for the rest.
///
/// 64 (-> 2MB) used to be "generous" here, back when this class's own
/// doc comment said real load hadn't hit the exhaustion fallback below
/// - a real benchmark then did: ~50+ genuinely concurrent connections
/// each hold a handful of in-flight `fs_reply`-sized buffers
/// (open/stat/read, all pipelined per connection) at once, and 64 total
/// across the whole process turns out not to be nearly enough headroom
/// for that. 256 (-> 8MB) still costs nothing most of this process's
/// life (lazily committed on first use, see `ensure_init()`) and
/// pushes the exhaustion point for a realistic connection count out
/// much further - `alloc()`'s large-tier fallback below is what
/// actually prevents a crash past *this* limit too, this is just
/// making that fallback rare instead of routine.
const fn slab_object_count(class_index: usize) -> usize {
    if class_index == SLAB_SIZES.len() - 1 { 256 } else { 128 }
}

/// Raw `mmap(NULL, length, PROT_READ|PROT_WRITE, MAP_PRIVATE|
/// MAP_ANONYMOUS, -1, 0)` - same call the kernel's own
/// `mmu_alloc_with_guardpage()` eventually makes for its backing
/// pages, minus the guard page itself (see this file's top comment).
/// `guarded` exists so every call site that *should* eventually get a
/// real guard page already goes through one function to add it to -
/// today it changes nothing.
unsafe fn guarded_mmap(length: usize, _guarded: bool) -> *mut u8 {
    // TODO: once a syscall exists to mark a trailing page PROT_NONE
    // (or SYS_MMAP grows a guard-page flag of its own), `_guarded`
    // allocations should request one extra page here and protect it,
    // matching kernel/mmu.c's `mmu_alloc_with_guardpage()`.
    let mut out: u64 = 0;
    let status = unsafe {
        sys_mmap(0, length as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, &mut out)
    };
    if status != ERROR_SUCCESS {
        return ptr::null_mut();
    }
    ptr::with_exposed_provenance_mut(out as usize)
}

fn round_up(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}

struct Guard;

/// One global spinlock, same reasoning as kernel/kmalloc.c's own
/// `heap_lock`: cheap while this process is single-threaded (one
/// uncontended atomic swap per call), but doesn't quietly assume it
/// stays that way - `GlobalAlloc`'s methods carry no such guarantee.
static LOCK: AtomicBool = AtomicBool::new(false);

impl Guard {
    fn acquire() -> Guard {
        while LOCK.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Guard
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

/// Mirrors kernel/kmalloc.c's `struct slab` - a bitmap-tracked pool of
/// fixed-size objects. `bitmap`/`allocation` start null and are filled
/// in by `ensure_init()` on this slab's first real use (lazy, unlike
/// the kernel's `kmalloc_init()`, which eagerly backs every class at
/// boot - this process would rather not pay for size classes it never
/// actually allocates from).
struct Slab {
    object_size: usize,
    object_count: usize,
    bitmap: AtomicPtr<u64>,
    allocation: AtomicPtr<u8>,
}

const SLAB_COUNT: usize = SLAB_SIZES.len();

static SLABS: [Slab; SLAB_COUNT] = {
    let mut slabs = [const {
        Slab {
            object_size: 0,
            object_count: 0,
            bitmap: AtomicPtr::new(ptr::null_mut()),
            allocation: AtomicPtr::new(ptr::null_mut()),
        }
    }; SLAB_COUNT];
    let mut i = 0;
    while i < SLAB_COUNT {
        slabs[i].object_size = SLAB_SIZES[i];
        slabs[i].object_count = slab_object_count(i);
        i += 1;
    }
    slabs
};

/// Backs `slab`'s bitmap + object pool on first use. Must be called
/// with `LOCK` already held.
unsafe fn ensure_init(slab: &Slab) -> bool {
    if !slab.allocation.load(Ordering::Relaxed).is_null() {
        return true;
    }
    let bitmap_words = slab.object_count / 64;
    let bitmap = unsafe { guarded_mmap(bitmap_words * size_of::<u64>(), false) };
    if bitmap.is_null() {
        return false;
    }
    let allocation = unsafe { guarded_mmap(slab.object_size * slab.object_count, false) };
    if allocation.is_null() {
        return false;
    }
    slab.bitmap.store(bitmap as *mut u64, Ordering::Relaxed);
    slab.allocation.store(allocation, Ordering::Relaxed);
    true
}

/// Mirrors kernel/kmalloc.c's `find_slab()`: the smallest class that
/// still fits `s`.
fn find_slab(s: usize) -> Option<&'static Slab> {
    SLABS.iter().find(|slab| s <= slab.object_size)
}

/// Mirrors kernel/kmalloc.c's `slab_alloc()`: first free bit, bitmap
/// scan. Must be called with `LOCK` already held.
unsafe fn slab_alloc(slab: &Slab) -> *mut u8 {
    if unsafe { !ensure_init(slab) } {
        return ptr::null_mut();
    }
    let bitmap = slab.bitmap.load(Ordering::Relaxed);
    let allocation = slab.allocation.load(Ordering::Relaxed);
    let words = slab.object_count / 64;
    for i in 0..words {
        unsafe {
            let word = bitmap.add(i);
            if *word == u64::MAX {
                continue;
            }
            for bit in 0..64 {
                if *word & (1u64 << bit) != 0 {
                    continue;
                }
                *word |= 1u64 << bit;
                let index = i * 64 + bit;
                return allocation.add(index * slab.object_size);
            }
        }
    }
    // kernel/kmalloc.c's own slab_alloc() has the identical limitation
    // ("TODO: Increase the size instead.") and returns null here same
    // as this used to - the difference is this allocator's own
    // caller, alloc() below, no longer treats a null return from here
    // as the final answer: it falls back to the large tier instead,
    // so a momentarily-exhausted slab degrades to a slower allocation
    // instead of `rust_oom()`-aborting the whole process. Confirmed
    // this path is real, not theoretical: a 50+-connection benchmark
    // exhausted the 32768 class (sized for zap_rs::fs's reply buffers)
    // and aborted httpd_rs before this fallback existed.
    ptr::null_mut()
}

/// Mirrors kernel/kmalloc.c's `kfree()`'s slab-matching loop: which
/// slab (if any) owns `ptr`, by address range.
fn owning_slab(ptr: *mut u8) -> Option<&'static Slab> {
    SLABS.iter().find(|slab| {
        let base = slab.allocation.load(Ordering::Relaxed);
        if base.is_null() {
            return false;
        }
        let end = unsafe { base.add(slab.object_size * slab.object_count) };
        ptr >= base && ptr < end
    })
}

unsafe fn slab_free(slab: &Slab, ptr: *mut u8) {
    unsafe {
        let base = slab.allocation.load(Ordering::Relaxed);
        let bitmap = slab.bitmap.load(Ordering::Relaxed);
        let offset = ptr.offset_from(base) as usize;
        debug_assert_eq!(offset % slab.object_size, 0);
        let index = offset / slab.object_size;
        let word = bitmap.add(index / 64);
        *word &= !(1u64 << (index % 64));
    }
}

/// The large-allocation tier: anything bigger than every slab class.
/// A small intrusive free-list of previously-freed blocks, reused
/// first-fit (no splitting - these are rare, oversized allocations
/// where wasting the tail of an oversized reused block is cheaper
/// than a second allocator's worth of bookkeeping) before falling
/// back to a fresh `guarded_mmap()`. This is real reuse *within* this
/// process, not real deallocation back to the OS - see this file's
/// top comment on why (no `SYS_MUNMAP`).
#[repr(C)]
struct LargeBlock {
    size: usize,
    next: *mut LargeBlock,
}

static LARGE_FREE_LIST: AtomicPtr<LargeBlock> = AtomicPtr::new(ptr::null_mut());

unsafe fn large_alloc(size: usize) -> *mut u8 {
    unsafe {
        let mut prev: *mut LargeBlock = ptr::null_mut();
        let mut cur = LARGE_FREE_LIST.load(Ordering::Relaxed);
        while !cur.is_null() {
            if (*cur).size >= size {
                if prev.is_null() {
                    LARGE_FREE_LIST.store((*cur).next, Ordering::Relaxed);
                } else {
                    (*prev).next = (*cur).next;
                }
                return cur as *mut u8;
            }
            prev = cur;
            cur = (*cur).next;
        }

        let alloc_size = round_up(size.max(size_of::<LargeBlock>()), PAGE_SIZE);
        guarded_mmap(alloc_size, true)
    }
}

unsafe fn large_free(ptr: *mut u8, size: usize) {
    unsafe {
        let block = ptr as *mut LargeBlock;
        (*block).size = size.max(size_of::<LargeBlock>());
        (*block).next = LARGE_FREE_LIST.load(Ordering::Relaxed);
        LARGE_FREE_LIST.store(block, Ordering::Relaxed);
    }
}

#[inline]
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    // Every slab class and every large-tier allocation (page-rounded)
    // is already a multiple of MIN_ALIGN (16) - 160 is the only
    // "unusual" class and 160 = 16*10 - so nothing here needs the
    // explicit alignment padding the previous bump allocator had.
    debug_assert!(layout.align() <= super::MIN_ALIGN, "salsola's allocator only guarantees MIN_ALIGN alignment");
    let size = layout.size().max(1);

    let _guard = Guard::acquire();
    match find_slab(size) {
        Some(slab) => {
            let ptr = unsafe { slab_alloc(slab) };
            if ptr.is_null() {
                // This class is genuinely full right now (see
                // slab_alloc()'s own doc comment) - fall back to the
                // large tier rather than returning null and letting
                // the caller's handle_alloc_error() abort the whole
                // process over one momentarily-exhausted size class.
                // dealloc() doesn't need to know this happened: its
                // own owning_slab() check is purely address-range
                // based, so a pointer that came from here (outside
                // every slab's own backing range) already routes to
                // large_free() on its own.
                unsafe { large_alloc(size) }
            } else {
                ptr
            }
        }
        None => unsafe { large_alloc(size) },
    }
}

#[inline]
pub unsafe fn dealloc(ptr: *mut u8, layout: Layout) {
    let _guard = Guard::acquire();
    match owning_slab(ptr) {
        Some(slab) => unsafe { slab_free(slab, ptr) },
        None => unsafe { large_free(ptr, layout.size().max(1)) },
    }
}

#[inline]
pub unsafe fn realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    // SAFETY: this is just a `pub` wrapper.
    unsafe { super::realloc_fallback(ptr, layout, new_size) }
}
