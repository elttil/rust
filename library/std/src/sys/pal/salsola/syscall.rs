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

pub const SYS_EXIT: u64 = 13;
pub const SYS_IPC_CALL: u64 = 48;
pub const SYS_MMAP: u64 = 4;

/// What a process holding no allocator names: no fd has this number, so
/// the kernel refuses it. Matches libc's `SA_NO_ALLOCATOR`.
pub const NO_ALLOCATOR: u64 = u64::MAX;

/// Issues one syscall with up to 7 arguments (all this target currently
/// needs - `SYS_IPC_CALL` is the widest real call, at 7). Unused trailing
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

/// Mirrors `sa_ipc_call()` (userland/libc/unistd/sa_ipc_call.c) exactly:
/// mints a one-shot reply channel, sends `req` over `fd` with it attached,
/// blocks for a reply into `reply` (up to `timeout_ms`), tears the reply
/// channel down. Returns the IPC round trip's own status - a successful
/// return here says nothing about whether the *operation* succeeded, only
/// that a reply was received; the reply's own status field (first field of
/// every `fs_reply`) is the thing that actually answers that.
#[inline]
pub unsafe fn sys_ipc_call(
    fd: u64,
    req: *const u8,
    req_len: u64,
    reply: *mut u8,
    reply_cap: u64,
    timeout_ms: u64,
    out_reply_len: *mut u64,
) -> i32 {
    unsafe {
        syscall8(
            SYS_IPC_CALL,
            fd,
            req.expose_provenance() as u64,
            req_len,
            reply.expose_provenance() as u64,
            reply_cap,
            timeout_ms,
            out_reply_len.expose_provenance() as u64,
            // The reply channel this mints kernel-side is kernel memory,
            // so it names the allocator paying for it the way every other
            // allocation does. A channel may name none only before any
            // allocator exists, which is long before any Rust process
            // runs - see CHANNEL_ALLOCATORS.md.
            crate::sys::mount_table::mount_table().default_allocator(),
        ) as i32
    }
}

/// Mirrors `sa_mmap()`/`task_mmap()` (kernel/syscall.c's `syscall_mmap()`):
/// maps `length` bytes (`addr`/`fd`/`offset` only matter for a real
/// file-backed mapping - the allocator always passes `addr=0, fd=-1,
/// offset=0` for a fresh anonymous region) and writes the resulting
/// address through `out`. Returns the raw `err_t` status in `rax`, same
/// convention `sys_ipc_call` has - `1` is `ERROR_SUCCESS`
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
            // From the raw blob: building the MountTable allocates, so the
            // first call here runs before it exists.
            crate::sys::mount_table::blob_default_allocator(),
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
