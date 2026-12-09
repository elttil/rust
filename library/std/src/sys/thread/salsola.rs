use crate::mem::ManuallyDrop;
use crate::num::NonZero;
use crate::sync::atomic::{AtomicU32, Ordering};
use crate::sys::pal::mount_table::mount_table;
use crate::sys::pal::syscall::{ERROR_NO_ALLOCATOR, sys_close, sys_mmap};
use crate::sys::pal::thread_abi::{self, ERROR_SUCCESS, ThreadStart, Timespec};
use crate::sys::pal::tls;
use crate::thread::ThreadInit;
use crate::time::Duration;
use crate::{io, ptr};

pub const DEFAULT_MIN_STACK_SIZE: usize = 1 << 20;

const PAGE_SIZE: usize = 0x1000;

// include/sys/mman.h.
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 1 << 1;
const MAP_PRIVATE: i32 = 1;
const MAP_ANONYMOUS: i32 = 1 << 1;

const RUNNING: u32 = 0;
const DETACHED: u32 = 1;
const EXITING: u32 = 2;

// Freed by the thread itself if detached before it exits, otherwise by whoever reaps it.
struct Packet {
    state: AtomicU32,
    stack: *mut u8,
    stack_length: usize,
    tls: tls::Area,
}

struct Start {
    init: Box<ThreadInit>,
    packet: *mut Packet,
}

pub struct Thread {
    od: i32,
    packet: *mut Packet,
}

unsafe impl Send for Thread {}
unsafe impl Sync for Thread {}

fn map_stack(length: usize) -> io::Result<*mut u8> {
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
        return Err(io::Error::from_raw_os_error(status));
    }
    Ok(ptr::with_exposed_provenance_mut(out as usize))
}

unsafe fn free(packet: Box<Packet>) {
    let Packet { stack, stack_length, tls, .. } = *packet;
    unsafe {
        thread_abi::munmap(stack, stack_length);
        tls::destroy(tls);
    }
}

impl Thread {
    pub unsafe fn new(stack: usize, init: Box<ThreadInit>) -> io::Result<Thread> {
        let stack_length = stack.max(PAGE_SIZE).next_multiple_of(PAGE_SIZE);
        let stack = map_stack(stack_length)?;
        let Some(tls) = tls::create() else {
            unsafe { thread_abi::munmap(stack, stack_length) };
            return Err(io::const_error!(
                io::ErrorKind::OutOfMemory,
                "no memory for the thread's TLS"
            ));
        };
        let fsbase = tls.tcb.addr() as u64;
        let packet = Box::into_raw(Box::new(Packet {
            state: AtomicU32::new(RUNNING),
            stack,
            stack_length,
            tls,
        }));
        let start = Box::into_raw(Box::new(Start { init, packet }));

        // As if called: rsp is 8 mod 16, over a null return address.
        let top = unsafe { (stack.add(stack_length) as *mut u64).sub(1) };
        unsafe { top.write(0) };
        let thread_start = ThreadStart {
            entry: (thread_start as extern "C" fn(usize) -> !) as usize as u64,
            arg: start.expose_provenance() as u64,
            stack: top.addr() as u64,
            fsbase,
        };
        let (status, od, _tid) = match mount_table().default_allocator() {
            Some(allocator) => unsafe { thread_abi::thread_create(&thread_start, allocator) },
            None => (ERROR_NO_ALLOCATOR, -1, 0),
        };
        if status != ERROR_SUCCESS {
            unsafe {
                drop(Box::from_raw(start));
                free(Box::from_raw(packet));
            }
            return Err(io::Error::from_raw_os_error(status));
        }
        return Ok(Thread { od, packet });

        extern "C" fn thread_start(arg: usize) -> ! {
            let start = unsafe { Box::from_raw(ptr::with_exposed_provenance_mut::<Start>(arg)) };
            let Start { init, packet } = *start;
            let rust_start = init.init();
            rust_start();

            unsafe {
                crate::sys::thread_local::destructors::run();
            }
            crate::rt::thread_cleanup();

            unsafe {
                if (*packet).state.swap(EXITING, Ordering::AcqRel) != DETACHED {
                    thread_abi::thread_exit();
                }
                let Packet { stack, stack_length, tls, .. } = *Box::from_raw(packet);
                // FS.BASE points into this: no thread-local access from here on.
                tls::destroy(tls);
                thread_abi::unmap_stack_and_exit(stack, stack_length);
            }
        }
    }

    pub fn join(self) {
        let this = ManuallyDrop::new(self);
        unsafe { this.reap() };
    }

    /// Only once the thread has stopped touching the packet, or is about to.
    unsafe fn reap(&self) {
        let status = thread_abi::waitod(self.od);
        if status != ERROR_SUCCESS {
            rtabort!("waitod on a thread failed: {}", io::Error::from_raw_os_error(status));
        }
        unsafe {
            free(Box::from_raw(self.packet));
            sys_close(self.od);
        }
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        let state = unsafe { &(*self.packet).state };
        match state.compare_exchange(RUNNING, DETACHED, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => unsafe {
                sys_close(self.od);
            },
            // Already exiting as joinable, so it will not free itself.
            Err(_) => unsafe { self.reap() },
        }
    }
}

pub fn available_parallelism() -> io::Result<NonZero<usize>> {
    Err(io::Error::UNKNOWN_THREAD_COUNT)
}

pub fn sleep(dur: Duration) {
    let mut left = Timespec {
        tv_sec: dur.as_secs().try_into().unwrap_or(i64::MAX),
        tv_nsec: dur.subsec_nanos().into(),
    };
    while left.tv_sec != 0 || left.tv_nsec != 0 {
        if thread_abi::sleep(&mut left) != ERROR_SUCCESS {
            return;
        }
    }
}

pub fn yield_now() {
    thread_abi::sleep(&mut Timespec { tv_sec: 0, tv_nsec: 0 });
}
