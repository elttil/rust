//! A Rust-native reimplementation of the one slice of
//! userland/libc/async_fs.c's `fs_request`/`fs_reply` IPC protocol that
//! `read`/`write` on an already-open fd (stdin/stdout/stderr, inherited at
//! process start - see userland/rust_rt/crt0.s) actually needs. Deliberate
//! choice over FFI-ing into libc.a: keeps Rust binaries free of any C
//! runtime, at the cost of this logic existing in two languages - see the
//! conversation that decided this for the tradeoffs.
//!
//! `open()` (which needs mount-table path resolution, not implemented
//! here at all) is future work, same as everything else this minimal PAL
//! doesn't do yet.

use crate::io;
use crate::sync::Mutex;
use crate::sync::atomic::{AtomicU64, Ordering};

use super::syscall::{sys_channel, sys_close, sys_ipc_recv, sys_ipc_send};

// include/sys/fsproto.h.
const FS_DATA_MAX: usize = 32704;
const FS_OP_READ: i32 = 2;
const FS_OP_WRITE: i32 = 3;
// At the connection's own position, which the server advances. The only
// offset a pipe, socket or terminal accepts.
const FS_OFFSET_CURSOR: u64 = u64::MAX;

// userland/libc/async_fs.c's FS_REPLY_TIMEOUT_MS.
const FS_REPLY_TIMEOUT_MS: u64 = 5000;

// include/syscalls.h.
const TIMEOUT_IPC_DEFAULT: u64 = u64::MAX - 1;

// Mirrors `struct fs_request` field-for-field (including the path/data
// union, represented here as the larger `data` member - nothing on this
// path ever uses `path`). `#[repr(C)]` with identical field order/types
// gives this the same layout as the C struct under the shared SysV ABI -
// no manual padding needed, the compiler inserts the same 4 bytes after
// `op` (an `i32`) that C does to align the next `u64` field.
#[repr(C)]
struct FsRequest {
    request_id: u64,
    op: i32,
    handle: u64,
    arg: u64,
    offset: u64,
    data: [u8; FS_DATA_MAX],
}

// Mirrors `struct fs_reply` field-for-field.
#[repr(C)]
struct FsReply {
    request_id: u64,
    status: i32,
    handle: u64,
    length: u64,
    data: [u8; FS_DATA_MAX],
}

const _: () = assert!(core::mem::size_of::<FsRequest>() == 40 + FS_DATA_MAX);
const _: () = assert!(core::mem::size_of::<FsReply>() == 32 + FS_DATA_MAX);

const ERROR_SUCCESS: i32 = 1;

// Same counter role as async_fs.c's `next_request_id` - just needs to be
// unique among requests outstanding on one connection at a time, not
// globally unique.
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn next_request_id() -> u64 {
    NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)
}

/// Sends `req` over `fd` with a fresh reply channel attached and waits for
/// the reply in `reply`. Returns the IPC status, not the operation's.
unsafe fn call(fd: i32, req: *const FsRequest, reply: *mut FsReply) -> i32 {
    unsafe {
        let (status, reader, writer) = sys_channel();
        if status != ERROR_SUCCESS {
            return status;
        }
        let status = sys_ipc_send(
            fd,
            req as *const u8,
            core::mem::size_of::<FsRequest>() as u64,
            &writer,
            1,
            TIMEOUT_IPC_DEFAULT,
        );
        sys_close(writer);
        if status != ERROR_SUCCESS {
            sys_close(reader);
            return status;
        }
        let mut reply_len: u64 = 0;
        let status = sys_ipc_recv(
            reader,
            reply as *mut u8,
            core::mem::size_of::<FsReply>() as u64,
            &mut reply_len,
            FS_REPLY_TIMEOUT_MS,
        );
        sys_close(reader);
        status
    }
}

pub fn write(fd: i32, buf: &[u8]) -> io::Result<usize> {
    let count = buf.len().min(FS_DATA_MAX);

    // `static` rather than a local: these two structs are ~32KB each, and
    // this target's processes have a small, fixed-size stack (see
    // SESSION_BRIEF.md's "struct fs_request/fs_reply ... instant stack
    // overflow" note about this exact pair of types) - putting them on the
    // stack here would hit the same bug. async_fs.c's own
    // fs_write_once_impl()/fs_read_once_impl() use `static` locals for the
    // same reason; mirrored here, one pair per function so a write() never
    // aliases a concurrent read()'s buffers.
    static mut REQ: FsRequest = FsRequest {
        request_id: 0,
        op: FS_OP_WRITE,
        handle: 0,
        arg: 0,
        offset: 0,
        data: [0; FS_DATA_MAX],
    };
    static mut REPLY: FsReply = FsReply {
        request_id: 0,
        status: 0,
        handle: 0,
        length: 0,
        data: [0; FS_DATA_MAX],
    };

    // Stdout and stderr are locked separately, and both land here.
    static BUFFERS: Mutex<()> = Mutex::new(());
    let _buffers = BUFFERS.lock().unwrap_or_else(|e| e.into_inner());

    unsafe {
        let req = &raw mut REQ;
        let reply = &raw mut REPLY;

        let request_id = next_request_id();
        (*req).request_id = request_id;
        (*req).op = FS_OP_WRITE;
        (*req).handle = 0;
        (*req).arg = count as u64;
        (*req).offset = FS_OFFSET_CURSOR;
        (&mut (*req).data)[..count].copy_from_slice(&buf[..count]);

        let call_status = call(fd, req, reply);
        if call_status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(call_status));
        }
        if (*reply).request_id != request_id {
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        if (*reply).status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error((*reply).status));
        }

        Ok((*reply).length as usize)
    }
}

pub fn read(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    let count = buf.len().min(FS_DATA_MAX);

    static mut REQ: FsRequest = FsRequest {
        request_id: 0,
        op: FS_OP_READ,
        handle: 0,
        arg: 0,
        offset: 0,
        data: [0; FS_DATA_MAX],
    };
    static mut REPLY: FsReply = FsReply {
        request_id: 0,
        status: 0,
        handle: 0,
        length: 0,
        data: [0; FS_DATA_MAX],
    };

    static BUFFERS: Mutex<()> = Mutex::new(());
    let _buffers = BUFFERS.lock().unwrap_or_else(|e| e.into_inner());

    unsafe {
        let req = &raw mut REQ;
        let reply = &raw mut REPLY;

        let request_id = next_request_id();
        (*req).request_id = request_id;
        (*req).op = FS_OP_READ;
        (*req).handle = 0;
        (*req).arg = count as u64;
        (*req).offset = FS_OFFSET_CURSOR;

        let call_status = call(fd, req, reply);
        if call_status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(call_status));
        }
        if (*reply).request_id != request_id {
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        if (*reply).status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error((*reply).status));
        }

        let n = ((*reply).length as usize).min(count);
        buf[..n].copy_from_slice(&(&(*reply).data)[..n]);
        Ok(n)
    }
}
