//! Owner channels don't survive `fork`.
//!
//! The owner channel is `CLOEXEC`, so `exec` (and `Command`, and
//! `posix_spawn`) drops it. A `fork` without `exec` would copy it: two
//! processes would hold the sandbox, and it would outlive its real owner.
//!
//! So every owner channel this process holds is recorded here, and a
//! `pthread_atfork` child handler points each one at `/dev/null` in the
//! child. The child's copy then holds no reference to the socket, and the
//! fd number stays valid, so the child's copy of the `Sandbox` value can
//! still drop without closing someone else's fd. `Inner` also remembers
//! the pid that owns it and skips teardown in any other process, which
//! covers forks that bypass glibc's handlers (raw `clone`, `vfork` that
//! returns): such a child can't tear the sandbox down, though its copy of
//! the channel then keeps the sandbox alive until it exits or execs.
//!
//! The record is a bitmap over fd numbers with atomic words, because the
//! child handler runs in a process that may have been forked while another
//! thread held any lock.

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Once;

/// Fds below this are tracked: 2^20, the usual hard `RLIMIT_NOFILE`.
const MAX_FD: usize = 1 << 20;
static BITS: [AtomicU64; MAX_FD / 64] = [const { AtomicU64::new(0) }; MAX_FD / 64];
/// One past the highest fd ever registered, to bound the child's scan.
static HIGH: AtomicI32 = AtomicI32::new(0);
static HOOK: Once = Once::new();

/// Record an owner channel. Installs the fork handler on first use.
pub(crate) fn register(fd: RawFd) {
    HOOK.call_once(|| unsafe {
        libc::pthread_atfork(None, None, Some(child));
    });
    if fd < 0 || fd as usize >= MAX_FD {
        return;
    }
    let i = fd as usize;
    BITS[i / 64].fetch_or(1 << (i % 64), Ordering::SeqCst);
    HIGH.fetch_max(fd + 1, Ordering::SeqCst);
}

/// Forget an owner channel. Call before closing it or giving it away.
pub(crate) fn unregister(fd: RawFd) {
    if fd < 0 || fd as usize >= MAX_FD {
        return;
    }
    let i = fd as usize;
    BITS[i / 64].fetch_and(!(1 << (i % 64)), Ordering::SeqCst);
}

/// In the child of a `fork`: make every owner channel inert. Only raw
/// syscalls and atomics.
extern "C" fn child() {
    let high = HIGH.load(Ordering::SeqCst).max(0) as usize;
    let mut null = -1;
    for (w, word) in BITS.iter().enumerate().take(high.div_ceil(64)) {
        let mut bits = word.swap(0, Ordering::SeqCst);
        while bits != 0 {
            let fd = (w * 64 + bits.trailing_zeros() as usize) as RawFd;
            bits &= bits - 1;
            unsafe {
                if null < 0 {
                    null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
                }
                // Without /dev/null the copy stays live (as after a raw
                // clone); the pid check still stops a teardown.
                if null >= 0 {
                    libc::dup3(null, fd, libc::O_CLOEXEC);
                }
            }
        }
    }
    if null >= 0 {
        unsafe { libc::close(null) };
    }
}
