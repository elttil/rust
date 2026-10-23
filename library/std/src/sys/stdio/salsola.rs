//! Real stdin/stdout/stderr for Salsola: fds 0/1/2, inherited as already-
//! open channels at process start (same convention userland/libc's
//! setup.c relies on - `fdopen_assume_stat(0, "r")` etc. - nothing here
//! opens anything, there's just already something there to read/write).

use crate::io::{self, IoSlice, IoSliceMut};
use crate::sys::pal::{read, write};

pub struct Stdin;
pub struct Stdout;
pub struct Stderr;

impl Stdin {
    pub const fn new() -> Stdin {
        Stdin
    }
}

impl io::Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read(0, buf)
    }

    // No custom read_buf(): the trait's default (`default_read_buf`) already
    // builds it correctly on top of read() above - not worth the unsafe
    // uninitialized-memory bookkeeping of a hand-rolled BorrowedCursor
    // version for what's still a "basic, not optimal" PAL.

    fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        // No vectored-read syscall on this protocol - just serve the first
        // non-empty buffer, like the generic default would, but without
        // paying for a second real IPC round trip on an empty one.
        for buf in bufs {
            if !buf.is_empty() {
                return self.read(buf);
            }
        }
        Ok(0)
    }
}

impl Stdout {
    pub const fn new() -> Stdout {
        Stdout
    }
}

impl io::Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write(1, buf)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        for buf in bufs {
            if !buf.is_empty() {
                return self.write(buf);
            }
        }
        Ok(0)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Every write() above is already a synchronous IPC round trip -
        // there's no userspace buffering here to flush.
        Ok(())
    }
}

impl Stderr {
    pub const fn new() -> Stderr {
        Stderr
    }
}

impl io::Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write(2, buf)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        for buf in bufs {
            if !buf.is_empty() {
                return self.write(buf);
            }
        }
        Ok(0)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub const STDIN_BUF_SIZE: usize = 0;

pub fn is_ebadf(_err: &io::Error) -> bool {
    true
}

pub fn panic_output() -> Option<impl io::Write> {
    Some(Stderr::new())
}
