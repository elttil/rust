//! A placeholder global allocator for Salsola OS: a fixed-size bump
//! allocator that never frees. Good enough to let `std` build and run a
//! trivial program; a real allocator backed by a memory syscall is future
//! work.

use core::cell::SyncUnsafeCell;

use crate::alloc::Layout;
use crate::ptr;

const HEAP_SIZE: usize = 64 * 1024;

#[repr(align(4096))]
struct Heap([u8; HEAP_SIZE]);

static HEAP: SyncUnsafeCell<Heap> = SyncUnsafeCell::new(Heap([0; HEAP_SIZE]));
static HEAP_OFFSET: SyncUnsafeCell<usize> = SyncUnsafeCell::new(0);

#[inline]
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    unsafe {
        let align = layout.align();
        let offset = &mut *HEAP_OFFSET.get();
        let aligned = (*offset + align - 1) & !(align - 1);
        let new_offset = aligned + layout.size();
        if new_offset > HEAP_SIZE {
            return ptr::null_mut();
        }
        *offset = new_offset;
        (&mut *HEAP.get()).0.as_mut_ptr().add(aligned)
    }
}

#[inline]
pub unsafe fn dealloc(_ptr: *mut u8, _layout: Layout) {
    // Bump allocator: never frees. A real allocator is future syscall work.
}

#[inline]
pub unsafe fn realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    // SAFETY: this is just a `pub` wrapper.
    unsafe { super::realloc_fallback(ptr, layout, new_size) }
}
