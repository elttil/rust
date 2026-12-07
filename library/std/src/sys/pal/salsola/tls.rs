//! Each thread's TLS area, in the x86-64 "variant II" layout: FS.BASE points
//! at a word holding its own address, and the PT_TLS block sits directly below.

use super::syscall::sys_mmap;
use super::thread_abi::{self, ERROR_SUCCESS};
use crate::ptr;

const PT_LOAD: u32 = 1;
const PT_TLS: u32 = 7;
const PAGE_SIZE: usize = 0x1000;

// include/sys/mman.h.
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 1 << 1;
const MAP_PRIVATE: i32 = 1;
const MAP_ANONYMOUS: i32 = 1 << 1;

#[repr(C)]
struct ElfHeader {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
struct ElfPhdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

const _: () = assert!(size_of::<ElfHeader>() == 64);
const _: () = assert!(size_of::<ElfPhdr>() == 56);

unsafe extern "C" {
    // The linker's: this image's own ELF header, wherever it was loaded.
    static __ehdr_start: ElfHeader;
}

struct Template {
    image: *const u8,
    file_size: usize,
    memory_size: usize,
    align: usize,
}

fn template() -> Template {
    let mut t =
        Template { image: ptr::null(), file_size: 0, memory_size: 0, align: size_of::<u64>() };
    let h = unsafe { &__ehdr_start };
    if h.e_ident[..4] != *b"\x7fELF" || h.e_phentsize as usize != size_of::<ElfPhdr>() {
        return t;
    }
    let phdrs = unsafe {
        crate::slice::from_raw_parts(
            (h as *const ElfHeader).byte_add(h.e_phoff as usize) as *const ElfPhdr,
            h.e_phnum as usize,
        )
    };
    let Some(first) = phdrs.iter().find(|ph| ph.p_type == PT_LOAD && ph.p_offset == 0) else {
        return t;
    };
    let base = (h as *const ElfHeader).addr().wrapping_sub(first.p_vaddr as usize);
    for ph in phdrs.iter().filter(|ph| ph.p_type == PT_TLS) {
        t.image = ptr::with_exposed_provenance(base.wrapping_add(ph.p_vaddr as usize));
        t.file_size = ph.p_filesz as usize;
        t.memory_size = ph.p_memsz as usize;
        t.align = t.align.max(ph.p_align as usize);
    }
    t
}

pub struct Area {
    mapping: *mut u8,
    length: usize,
    /// What FS.BASE takes.
    pub tcb: *mut u8,
}

/// Touches no thread-local and does not allocate: it runs before either works.
pub fn create() -> Option<Area> {
    let t = template();
    // Each variable is at FS.BASE - block + its offset in the template.
    let block = t.memory_size.next_multiple_of(t.align);
    let length = (block + size_of::<u64>() + t.align - 1).next_multiple_of(PAGE_SIZE);
    let mut out: u64 = 0;
    let status = unsafe {
        sys_mmap(
            0,
            length as u64,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
            &mut out,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let mapping: *mut u8 = ptr::with_exposed_provenance_mut(out as usize);
    unsafe {
        let tcb = mapping.add((mapping.addr() + block).next_multiple_of(t.align) - mapping.addr());
        let start = tcb.sub(block);
        if t.file_size > 0 {
            ptr::copy_nonoverlapping(t.image, start, t.file_size);
        }
        ptr::write_bytes(start.add(t.file_size), 0, block - t.file_size);
        (tcb as *mut u64).write(tcb.addr() as u64);
        Some(Area { mapping, length, tcb })
    }
}

/// Only once no thread runs on it.
pub unsafe fn destroy(area: Area) {
    unsafe { thread_abi::munmap(area.mapping, area.length) };
}

/// The first thread's, called by crt0 before `main`.
#[unsafe(no_mangle)]
pub extern "C" fn __salsola_tls_init() {
    let Some(area) = create() else { super::abort_internal() };
    unsafe { thread_abi::set_fsbase(area.tcb.addr() as u64) };
}
