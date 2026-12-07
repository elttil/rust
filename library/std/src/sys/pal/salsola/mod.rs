//! System bindings for Salsola OS.
//!
//! Real: the raw syscall ABI (syscall.rs) and read()/write() on an
//! already-open fd, via the fs_request/IPC protocol (fs_ipc.rs) - enough
//! for stdio, plus threads and their TLS. Still placeholder stubs:
//! everything else (open by path, process spawn, ...).
#![deny(unsafe_op_in_unsafe_fn)]

mod common;
mod fs_ipc;
pub mod mount_table;
pub mod syscall;
pub mod thread_abi;
pub mod tls;
pub use common::*;
pub use fs_ipc::{read, write};
pub use syscall::{sys_exit, sys_mmap};
