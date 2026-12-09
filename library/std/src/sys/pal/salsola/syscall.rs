//! The raw syscall ABI for this kernel (kernel/syscall.c, include/syscalls.h
//! in the main salsola repo), reimplemented directly in Rust - no libc, no
//! separate assembly file (unlike userland/libc/systemcall.s, which this
//! mirrors).
//!
//! The convention, reverse-engineered from kernel/syscall.c's
//! `syscall_dispatch()` and kernel/arch/amd64/idt_asm.s's
//! `asm_syscall_handler` (there is no written spec for this - it only
//! exists as "whatever those two files agree on"):
//!
//!   rdi = syscall number
//!   rsi, rdx, rbx, r8, r9, r10, r12, r13, r14, r15 = up to 10 arguments
//!   rax = return value
//!
//! Two deviations from a naive "just use the SysV calling convention"
//! guess, both forced by the `syscall` instruction itself:
//! - The 3rd argument goes in `rbx`, not `rcx` - `syscall` overwrites `rcx`
//!   with the return address, so there's nothing else it could do with it.
//! - There is no register for an 11th argument/`r11` is never used as one -
//!   `syscall` overwrites `r11` with the pre-trap RFLAGS. The kernel's own
//!   `struct syscall_arguments` has a field for it (it has to, to restore it
//!   before `sysret`), but `syscall_dispatch()`'s own `args[]` array skips
//!   straight from `r10` to `r12`, so no syscall in this kernel has ever
//!   been given an 11th argument this way.
//!
//! Every argument register is preserved across the trap by the kernel
//! (`asm_syscall_handler` pushes and pops all of them) - only `rax`
//! (the return value), `rcx`, and `r11` change.

use crate::arch::asm;

pub const SYS_CLOSE: u64 = 1;
pub const SYS_MMAP: u64 = 4;
pub const SYS_EXIT: u64 = 13;
pub const SYS_CHANNEL: u64 = 27;
pub const SYS_IPC_SEND: u64 = 95;
pub const SYS_IPC_RECV: u64 = 96;

// include/error.h.
const ERROR_RESTART: i32 = 42;
pub const ERROR_NO_ALLOCATOR: i32 = 43;

// include/syscalls.h.
const TIMEOUT_IPC_FOREVER: u64 = u64::MAX;
const TIMEOUT_IPC_DEFAULT: u64 = u64::MAX - 1;
const TIMEOUT_DEFAULT_SEC: i64 = -1;

// include/sys/time.h's struct timespec.
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

/// libc's conversion of a `u64` ms timeout: a null pointer is forever.
fn timeout_from_ms(ms: u64, ts: &mut Timespec) -> u64 {
    if ms == TIMEOUT_IPC_FOREVER {
        return 0;
    }
    *ts = if ms == TIMEOUT_IPC_DEFAULT {
        Timespec { tv_sec: TIMEOUT_DEFAULT_SEC, tv_nsec: 0 }
    } else {
        Timespec { tv_sec: (ms / 1000) as i64, tv_nsec: ((ms % 1000) * 1_000_000) as i64 }
    };
    (&raw mut *ts).expose_provenance() as u64
}

/// Issues one syscall with up to 7 arguments (`syscall8` below covers the
/// wider ones). Unused trailing
/// arguments must still be passed (as 0) by the caller; there's no variadic
/// convenience here, to keep the register wiring above fully explicit.
#[inline]
pub unsafe fn syscall7(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> u64 {
    let ret: u64;
    unsafe {
        // `rbx` can't be a direct asm operand - LLVM reserves it for its own
        // register allocation - so it's saved/restored by hand around the
        // trap instead, the same workaround every "needs ebx/rbx" inline-asm
        // user on x86 needs (e.g. cpuid wrappers). Nothing on the other side
        // of `syscall` touches the user stack (see this module's doc
        // comment - the kernel switches to its own stack via `gs:0x70`), so
        // the pushed value survives the round trip undisturbed.
        asm!(
            "push rbx",
            "mov rbx, {a2}",
            "syscall",
            "pop rbx",
            a2 = in(reg) a2,
            in("rdi") num,
            in("rsi") a0,
            in("rdx") a1,
            in("r8") a3,
            in("r9") a4,
            in("r10") a5,
            in("r12") a6,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
        );
    }
    ret
}

/// Eight arguments rather than seven. `args[7]` is `r13` (see
/// `syscall_dispatch` in kernel/syscall.c, and libc's own `syscall_long`,
/// which loads the same register). Anything above `args[6]` is left
/// untouched by `syscall7`, so a syscall that reads one of those slots has
/// to come through here or it gets whatever the caller's register held.
#[inline]
pub unsafe fn syscall8(
    num: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    a7: u64,
) -> u64 {
    let ret: u64;
    unsafe {
        // `rbx` can't be a direct asm operand - LLVM reserves it for its own
        // register allocation - so it's saved/restored by hand around the
        // trap instead, the same workaround every "needs ebx/rbx" inline-asm
        // user on x86 needs (e.g. cpuid wrappers). Nothing on the other side
        // of `syscall` touches the user stack (see this module's doc
        // comment - the kernel switches to its own stack via `gs:0x70`), so
        // the pushed value survives the round trip undisturbed.
        asm!(
            "push rbx",
            "mov rbx, {a2}",
            "syscall",
            "pop rbx",
            a2 = in(reg) a2,
            in("rdi") num,
            in("rsi") a0,
            in("rdx") a1,
            in("r8") a3,
            in("r9") a4,
            in("r10") a5,
            in("r12") a6,
            in("r13") a7,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
        );
    }
    ret
}

/// Returns `(status, reader, writer)`; the ods are only valid on
/// `ERROR_SUCCESS`.
#[inline]
pub unsafe fn sys_channel() -> (i32, i32, i32) {
    let mut reader: i32 = -1;
    let mut writer: i32 = -1;
    let Some(allocator) = crate::sys::mount_table::mount_table().default_allocator() else {
        return (ERROR_NO_ALLOCATOR, reader, writer);
    };
    let status = unsafe {
        syscall7(
            SYS_CHANNEL,
            (&raw mut reader).expose_provenance() as u64,
            (&raw mut writer).expose_provenance() as u64,
            allocator,
            0,
            0,
            0,
            0,
        ) as i32
    };
    (status, reader, writer)
}

#[inline]
pub unsafe fn sys_close(od: i32) -> i32 {
    unsafe { syscall7(SYS_CLOSE, od as i64 as u64, 0, 0, 0, 0, 0, 0) as i32 }
}

/// Mirrors libc's `sa_ipc_send()`, including its `ERROR_RESTART` loop.
#[inline]
pub unsafe fn sys_ipc_send(
    od: i32,
    buf: *const u8,
    len: u64,
    ods: *const i32,
    od_count: u64,
    timeout: u64,
) -> i32 {
    let mut sent: u64 = 0;
    let mut left = Timespec { tv_sec: 0, tv_nsec: 0 };
    let left_addr = timeout_from_ms(timeout, &mut left);
    loop {
        let status = unsafe {
            syscall7(
                SYS_IPC_SEND,
                od as i64 as u64,
                buf.expose_provenance() as u64,
                len,
                ods.expose_provenance() as u64,
                od_count,
                (&raw mut sent).expose_provenance() as u64,
                left_addr,
            ) as i32
        };
        if status != ERROR_RESTART {
            return status;
        }
    }
}

/// Mirrors libc's `sa_ipc_recv()` with no od capacity, including its
/// `ERROR_RESTART` loop.
#[inline]
pub unsafe fn sys_ipc_recv(
    od: i32,
    buf: *mut u8,
    cap: u64,
    out_len: *mut u64,
    timeout: u64,
) -> i32 {
    let mut count: u64 = 0;
    let mut left = Timespec { tv_sec: 0, tv_nsec: 0 };
    let left_addr = timeout_from_ms(timeout, &mut left);
    loop {
        let status = unsafe {
            syscall8(
                SYS_IPC_RECV,
                od as i64 as u64,
                buf.expose_provenance() as u64,
                cap,
                out_len.expose_provenance() as u64,
                0,
                0,
                (&raw mut count).expose_provenance() as u64,
                left_addr,
            ) as i32
        };
        if status != ERROR_RESTART {
            return status;
        }
    }
}

/// Mirrors `sa_mmap()`/`task_mmap()` (kernel/syscall.c's `syscall_mmap()`):
/// maps `length` bytes (`addr`/`fd`/`offset` only matter for a real
/// file-backed mapping - the allocator always passes `addr=0, fd=-1,
/// offset=0` for a fresh anonymous region) and writes the resulting
/// address through `out`. Returns the raw `err_t` status in `rax`, same
/// convention `sys_ipc_send` has - `1` is `ERROR_SUCCESS`
/// (include/error.h); anything else means `*out` was never written.
#[inline]
pub unsafe fn sys_mmap(
    addr: u64,
    length: u64,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: u64,
    out: *mut u64,
) -> i32 {
    // From the raw blob: building the MountTable allocates, so the first
    // call here runs before it exists.
    let Some(allocator) = crate::sys::mount_table::blob_default_allocator() else {
        return ERROR_NO_ALLOCATOR;
    };
    unsafe {
        syscall8(
            SYS_MMAP,
            addr,
            length,
            prot as u64,
            flags as u64,
            fd as i64 as u64,
            offset,
            out.expose_provenance() as u64,
            allocator,
        ) as i32
    }
}

/// Never returns - same contract as the kernel's SYS_EXIT (userland
/// `userland/rust_rt/crt0.s` issues the exact same call when `main`
/// returns; this is for every *other* way a process can decide to stop
/// - `std::process::exit()`, a `panic=abort` unwind reaching the top).
#[inline]
pub fn sys_exit(code: i32) -> ! {
    unsafe {
        syscall7(SYS_EXIT, code as i64 as u64, 0, 0, 0, 0, 0, 0);
    }
    // SYS_EXIT doesn't return, but the compiler doesn't know that.
    loop {}
}
