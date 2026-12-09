//! The thread, futex, sleep and unmap syscalls (include/syscalls.h).

use super::syscall::syscall7;

const SYS_WAITOD: u64 = 14;
const SYS_MUNMAP: u64 = 53;
const SYS_SET_FSBASE: u64 = 86;
const SYS_THREAD_CREATE: u64 = 87;
const SYS_THREAD_EXIT: u64 = 88;
const SYS_FUTEX_WAKE: u64 = 90;
const SYS_SLEEP: u64 = 92;
const SYS_FUTEX_WAIT: u64 = 97;

// include/error.h.
pub const ERROR_SUCCESS: i32 = 1;
pub const ERROR_TIMEOUT: i32 = 36;
const ERROR_RESTART: i32 = 42;

#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

// include/sys/thread.h.
#[repr(C)]
pub struct ThreadStart {
    pub entry: u64,
    pub arg: u64,
    pub stack: u64,
    pub fsbase: u64,
}

fn addr<T>(p: *const T) -> u64 {
    p.expose_provenance() as u64
}

/// `timeout` is left holding what remains of it; `None` waits forever.
pub unsafe fn futex_wait(word: *const u32, expected: u32, timeout: Option<&mut Timespec>) -> i32 {
    let timeout = timeout.map_or(0, |t| addr(t));
    unsafe { syscall7(SYS_FUTEX_WAIT, addr(word), expected as u64, timeout, 0, 0, 0, 0) as i32 }
}

/// Returns how many threads woke.
pub unsafe fn futex_wake(word: *const u32, count: u64) -> u64 {
    let mut woken: u64 = 0;
    unsafe { syscall7(SYS_FUTEX_WAKE, addr(word), count, addr(&raw mut woken), 0, 0, 0, 0) };
    woken
}

/// `left` is in-out: a signal cuts the sleep short and leaves the remainder.
pub fn sleep(left: &mut Timespec) -> i32 {
    unsafe { syscall7(SYS_SLEEP, addr(left), 0, 0, 0, 0, 0, 0) as i32 }
}

pub fn waitod(od: i32) -> i32 {
    let mut code: u8 = 0;
    loop {
        let status = unsafe {
            syscall7(SYS_WAITOD, od as i64 as u64, addr(&raw mut code), 0, 0, 0, 0, 0) as i32
        };
        if status != ERROR_RESTART {
            return status;
        }
    }
}

pub unsafe fn munmap(base: *mut u8, length: usize) -> i32 {
    unsafe { syscall7(SYS_MUNMAP, addr(base), length as u64, 0, 0, 0, 0, 0) as i32 }
}

pub unsafe fn set_fsbase(base: u64) -> i32 {
    unsafe { syscall7(SYS_SET_FSBASE, base, 0, 0, 0, 0, 0, 0) as i32 }
}

/// Returns the status, the thread's od and its tid.
pub unsafe fn thread_create(start: &ThreadStart, allocator: u64) -> (i32, i32, u64) {
    let mut od: i32 = -1;
    let mut tid: u64 = 0;
    let status = unsafe {
        syscall7(
            SYS_THREAD_CREATE,
            addr(start),
            allocator,
            allocator,
            addr(&raw mut od),
            addr(&raw mut tid),
            0,
            0,
        ) as i32
    };
    (status, od, tid)
}

pub fn thread_exit() -> ! {
    unsafe { syscall7(SYS_THREAD_EXIT, 0, 0, 0, 0, 0, 0, 0) };
    loop {}
}

/// Nothing after the munmap touches the stack it removed.
pub unsafe fn unmap_stack_and_exit(stack: *mut u8, length: usize) -> ! {
    unsafe {
        crate::arch::asm!(
            "syscall",
            "mov rdi, {exit}",
            "xor esi, esi",
            "syscall",
            "ud2",
            exit = const SYS_THREAD_EXIT,
            in("rdi") SYS_MUNMAP,
            in("rsi") addr(stack),
            in("rdx") length as u64,
            options(noreturn),
        );
    }
}
