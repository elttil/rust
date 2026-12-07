use crate::sync::atomic::Atomic;
use crate::sys::pal::thread_abi::{self, ERROR_TIMEOUT, Timespec};
use crate::time::Duration;

/// An atomic for use as a futex that is at least 32-bits but may be larger
pub type Futex = Atomic<Primitive>;
/// Must be the underlying type of Futex
pub type Primitive = u32;

/// An atomic for use as a futex that is at least 8-bits but may be larger.
pub type SmallFutex = Atomic<SmallPrimitive>;
/// Must be the underlying type of SmallFutex
pub type SmallPrimitive = u32;

pub fn futex_wait(futex: &Atomic<u32>, expected: u32, timeout: Option<Duration>) -> bool {
    // Overflow rounds up to waiting forever.
    let mut left = timeout.and_then(|dur| {
        Some(Timespec {
            tv_sec: dur.as_secs().try_into().ok()?,
            tv_nsec: dur.subsec_nanos().into(),
        })
    });
    let status = unsafe { thread_abi::futex_wait(futex.as_ptr(), expected, left.as_mut()) };
    status != ERROR_TIMEOUT
}

#[inline]
pub fn futex_wake(futex: &Atomic<u32>) -> bool {
    unsafe { thread_abi::futex_wake(futex.as_ptr(), 1) > 0 }
}

#[inline]
pub fn futex_wake_all(futex: &Atomic<u32>) {
    unsafe {
        thread_abi::futex_wake(futex.as_ptr(), u64::MAX);
    }
}
