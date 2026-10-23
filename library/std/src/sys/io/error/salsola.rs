//! Maps this kernel's `err_t` codes (include/error.h in the main salsola
//! repo) onto `io::ErrorKind`. Mirrors the spirit of
//! userland/libc/errno/error_to_errno.c's `error_to_errno()` (which maps
//! the same codes onto POSIX errno numbers for C code) but targets
//! `ErrorKind` directly instead of going through an errno indirection that
//! has no other purpose on this target.
//!
//! Only the codes with an obviously-correct `ErrorKind` are singled out;
//! anything else (including codes added to error.h after this was written)
//! falls back to `Uncategorized` rather than guessing.
//!
//! Listed in full below (not just the ones matched in `decode_error_kind`)
//! so this stays a complete reference for the next code that needs a case
//! added - hence the blanket `dead_code` allow, the unmatched ones are
//! deliberate, not oversights.
#![allow(dead_code)]

use crate::io::ErrorKind;

// Keep in sync with include/error.h. That header's enum starts at 1
// (ERROR_SUCCESS), not 0, and has no explicit discriminants after that -
// values here must track its declaration order exactly.
const ERROR_SUCCESS: i32 = 1;
const ERROR_NO_MEMORY: i32 = 2;
const ERROR_NO_FILE: i32 = 3;
const ERROR_FILE_ALREADY_EXISTS: i32 = 4;
const ERROR_INVALID_FORMAT: i32 = 5;
const ERROR_INVALID_USER_MEMORY: i32 = 6;
const ERROR_INVALID_FD: i32 = 7;
const ERROR_INVALID_WHENCE: i32 = 8;
const ERROR_FD_HAS_NO_WRITE: i32 = 9;
const ERROR_FD_HAS_NO_READ: i32 = 10;
const ERROR_FD_HAS_NO_GETDENT: i32 = 11;
const ERROR_FD_HAS_NO_LSEEK: i32 = 12;
const ERROR_FD_HAS_NO_TRUNCATE: i32 = 13;
const ERROR_FD_HAS_NO_MMAP: i32 = 14;
const ERROR_FD_HAS_NO_STAT: i32 = 15;
const ERROR_FD_HAS_NO_KPOLL: i32 = 16;
const ERROR_FD_HAS_NO_SENDFD: i32 = 17;
const ERROR_FD_HAS_NO_RECVFD: i32 = 18;
const ERROR_FD_NOT_CONNECTED: i32 = 19;
const ERROR_WRITE_EXCEEDS_BOUNDS: i32 = 20;
const ERROR_READ_EXCEEDS_BOUNDS: i32 = 21;
const ERROR_MMAP_NOT_SUPPORTED: i32 = 22;
const ERROR_MMAP_INVALID_FLAGS: i32 = 23;
const ERROR_MMAP_INVALID_MAP: i32 = 24;
const ERROR_READ_WOULD_BLOCK: i32 = 25;
const ERROR_WRITE_WOULD_BLOCK: i32 = 26;
const ERROR_OPEN_WOULD_BLOCK: i32 = 27;
const ERROR_RECVFD_WOULD_BLOCK: i32 = 28;
const ERROR_SENDFD_WOULD_BLOCK: i32 = 29;
const ERROR_TASK_NOT_FOUND: i32 = 30;
const ERROR_NOT_A_PROCESS: i32 = 31;
const ERROR_BUFFER_TOO_SMALL: i32 = 32;
const ERROR_NOT_A_DIRECTORY: i32 = 33;
const ERROR_IPC_CONTROL_INVALID_CMD: i32 = 34;
const ERROR_EXHAUSTED: i32 = 35;
const ERROR_INVALID_ELF_HEADER: i32 = 36;
const ERROR_INVALID_ARGUMENT: i32 = 37;
const ERROR_MASTER_INCOMING_CONNECTIONS_FULL: i32 = 38;
const ERROR_FD_HAS_NO_IPC_SEND: i32 = 39;
const ERROR_FD_HAS_NO_IPC_RECV: i32 = 40;
const ERROR_IPC_MESSAGE_TOO_LARGE: i32 = 41;
const ERROR_PERMISSION_DENIED: i32 = 42;
const ERROR_GENERIC_TODO: i32 = 43;
const ERROR_TIMEOUT: i32 = 44;
const ERROR_END_OF_DIRECTORY: i32 = 45;
const ERROR_OPERATION_NOT_SUPPORTED: i32 = 46;

pub fn errno() -> i32 {
    0
}

pub fn is_interrupted(_code: i32) -> bool {
    // This kernel has no signal-delivery mechanism, so nothing can ever
    // interrupt a blocked syscall the way EINTR would on a Unix-like
    // system.
    false
}

pub fn decode_error_kind(code: i32) -> ErrorKind {
    match code {
        ERROR_SUCCESS => ErrorKind::Other, // callers check status before this ever runs
        ERROR_NO_MEMORY => ErrorKind::OutOfMemory,
        ERROR_NO_FILE | ERROR_END_OF_DIRECTORY => ErrorKind::NotFound,
        ERROR_FILE_ALREADY_EXISTS => ErrorKind::AlreadyExists,
        ERROR_INVALID_FORMAT
        | ERROR_INVALID_WHENCE
        | ERROR_MMAP_INVALID_FLAGS
        | ERROR_MMAP_INVALID_MAP
        | ERROR_IPC_CONTROL_INVALID_CMD
        | ERROR_INVALID_ARGUMENT
        | ERROR_INVALID_FD => ErrorKind::InvalidInput,
        ERROR_INVALID_USER_MEMORY => ErrorKind::InvalidInput,
        ERROR_FD_HAS_NO_WRITE
        | ERROR_FD_HAS_NO_READ
        | ERROR_FD_HAS_NO_GETDENT
        | ERROR_FD_HAS_NO_LSEEK
        | ERROR_FD_HAS_NO_TRUNCATE
        | ERROR_FD_HAS_NO_MMAP
        | ERROR_FD_HAS_NO_STAT
        | ERROR_FD_HAS_NO_KPOLL
        | ERROR_FD_HAS_NO_SENDFD
        | ERROR_FD_HAS_NO_RECVFD
        | ERROR_FD_HAS_NO_IPC_SEND
        | ERROR_FD_HAS_NO_IPC_RECV
        | ERROR_MMAP_NOT_SUPPORTED
        | ERROR_OPERATION_NOT_SUPPORTED => ErrorKind::Unsupported,
        ERROR_FD_NOT_CONNECTED => ErrorKind::NotConnected,
        ERROR_WRITE_EXCEEDS_BOUNDS | ERROR_READ_EXCEEDS_BOUNDS => ErrorKind::FileTooLarge,
        ERROR_READ_WOULD_BLOCK
        | ERROR_WRITE_WOULD_BLOCK
        | ERROR_OPEN_WOULD_BLOCK
        | ERROR_RECVFD_WOULD_BLOCK
        | ERROR_SENDFD_WOULD_BLOCK => ErrorKind::WouldBlock,
        ERROR_NOT_A_DIRECTORY => ErrorKind::NotADirectory,
        ERROR_EXHAUSTED | ERROR_MASTER_INCOMING_CONNECTIONS_FULL => ErrorKind::QuotaExceeded,
        ERROR_PERMISSION_DENIED => ErrorKind::PermissionDenied,
        ERROR_TIMEOUT => ErrorKind::TimedOut,
        _ => ErrorKind::Uncategorized,
    }
}

pub fn format_error(code: i32, f: &mut crate::fmt::Formatter<'_>) -> crate::fmt::Result {
    write!(f, "salsola error {code} ({:?})", decode_error_kind(code))
}
