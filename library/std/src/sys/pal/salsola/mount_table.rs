//! The mount table every Salsola process is exec'd with - lives here
//! (not a separate userland crate) for two reasons: so a future real
//! `sys::fs::File::open()` can resolve paths through the exact same
//! table directly, with no cross-crate dependency; and so *any*
//! program depending on nothing but `std` gets this automatically,
//! the same way argv is already parsed before `main()` runs - no
//! extra crate, no `extern crate` ceremony to force linkage, nothing
//! for a program to remember to call.
//!
//! Parses the same wire format userland/libc/mount_table.c's
//! `mount_table_init_from_blob()` does: NUL-separated
//! `"<prefix>=<fd>=<flags>"` entries.

use crate::sync::OnceLock;

// userland/rust_rt/crt0.s stashes r12/r13 here before calling `main` -
// the mount-table blob pointer/length the kernel's jump_usermode
// handed this process (see kernel/task.c's setup_stack()). Has to be
// captured in crt0's own asm (nothing else can read r12/r13 at
// process entry); parsing it is this file's job instead, run from
// `init()` below rather than from crt0 itself, since crt0 has no Rust
// runtime available yet to do the parsing in.
unsafe extern "C" {
    static __salsola_mounts_ptr: *const u8;
    static __salsola_mounts_len: u64;
}

fn mounts_blob() -> &'static [u8] {
    unsafe {
        if __salsola_mounts_ptr.is_null() || __salsola_mounts_len == 0 {
            &[]
        } else {
            crate::slice::from_raw_parts(__salsola_mounts_ptr, __salsola_mounts_len as usize)
        }
    }
}

/// A process's mount table: the per-process `prefix -> fd` capability
/// map every Salsola binary is exec'd with. See
/// [`mount_table()`] to get this process's own table.
#[stable(feature = "rust1", since = "1.0.0")]
pub struct MountTable {
    entries: Vec<(String, i32)>,
}

impl MountTable {
    fn from_blob(blob: &[u8]) -> MountTable {
        let mut entries = Vec::new();
        for chunk in blob.split(|&b| b == 0) {
            if chunk.is_empty() {
                continue;
            }
            let Some(eq) = chunk.iter().position(|&b| b == b'=') else {
                continue;
            };
            // "<prefix>=<fd>=<flags>": the flags field is advisory and
            // unused here, so the fd stops at the next '=' rather than
            // the whole entry being rejected as unparseable. A C
            // atoi() stops there on its own, which is why only this
            // side noticed when the field was added.
            let rest = &chunk[eq + 1..];
            let fd_end = rest.iter().position(|&b| b == b'=').unwrap_or(rest.len());
            let (prefix, fd_bytes) = (&chunk[..eq], &rest[..fd_end]);
            let Ok(prefix) = core::str::from_utf8(prefix) else {
                continue;
            };
            let Ok(fd_str) = core::str::from_utf8(fd_bytes) else {
                continue;
            };
            let Ok(fd) = fd_str.parse::<i32>() else {
                continue;
            };
            entries.push((prefix.to_string(), fd));
        }
        MountTable { entries }
    }

    /// Longest-prefix match, mirroring `mount_table_resolve()`
    /// (userland/libc/mount_table.c) exactly: the matched fd, plus
    /// whatever's left of `path` after the matched prefix.
    #[stable(feature = "rust1", since = "1.0.0")]
    pub fn resolve<'a>(&self, path: &'a str) -> Option<(i32, &'a str)> {
        let mut best: Option<(i32, usize)> = None;
        for (prefix, fd) in &self.entries {
            if path.starts_with(prefix.as_str())
                && best.is_none_or(|(_, best_len)| prefix.len() > best_len)
            {
                best = Some((*fd, prefix.len()));
            }
        }
        best.map(|(fd, len)| (fd, &path[len..]))
    }

    /// The allocator every allocation in this process is charged against,
    /// or `NO_ALLOCATOR` when it was given none.
    ///
    /// An exact match, never `resolve()`, which is a longest-prefix
    /// router: in any process that also holds a `/` mount, resolving
    /// "/mem/self" answers with the root filesystem's fd instead, and the
    /// allocator becomes a directory that fails every allocation. A
    /// capability name is a name, not a path prefix - libc's
    /// `sa_adopt_default_allocator()` matches it with `strcmp` for the
    /// same reason.
    #[stable(feature = "rust1", since = "1.0.0")]
    pub fn default_allocator(&self) -> u64 {
        for (prefix, fd) in &self.entries {
            if prefix == "/mem/self" {
                return *fd as u64;
            }
        }
        super::syscall::NO_ALLOCATOR
    }
}

/// `MountTable::default_allocator()` read straight from the blob, without
/// allocating, for the allocator's own mmap.
pub(crate) fn blob_default_allocator() -> u64 {
    for chunk in mounts_blob().split(|&b| b == 0) {
        let Some(rest) = chunk.strip_prefix(b"/mem/self=") else {
            continue;
        };
        let digits = rest.iter().take_while(|b| b.is_ascii_digit());
        let mut fd: u64 = 0;
        let mut any = false;
        for &b in digits {
            fd = fd * 10 + u64::from(b - b'0');
            any = true;
        }
        if any {
            return fd;
        }
    }
    super::syscall::NO_ALLOCATOR
}

static MOUNT_TABLE: OnceLock<MountTable> = OnceLock::new();

/// Called once from this PAL's `init()`, before `main()` runs - never
/// call this yourself.
pub(crate) fn init_mount_table() {
    let _ = MOUNT_TABLE.set(MountTable::from_blob(mounts_blob()));
}

/// This process's mount table, parsed before `main()` ran.
#[stable(feature = "rust1", since = "1.0.0")]
pub fn mount_table() -> &'static MountTable {
    MOUNT_TABLE.get().expect("mount table accessed before runtime init ran")
}
