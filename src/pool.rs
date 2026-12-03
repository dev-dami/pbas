//! A sandbox allocator: a free list of ready sandboxes.
//!
//! `Pool<P>` keeps a number of fresh sandboxes built ahead of time, the way
//! an allocator keeps free blocks. [`Pool::alloc`] hands one out in
//! microseconds, moving ownership to the caller; background threads build
//! replacements. A sandbox is never reused: what comes out of the pool has
//! never run anything, so nothing leaks from one job to the next.
//! [`Pool::free`] tears a finished sandbox down on a background thread,
//! off the caller's path. Dropping it directly works too, synchronously.

use crate::policy::Policy;
use crate::sandbox::Sandbox;
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

struct Shared<P: Policy> {
    ready: Mutex<VecDeque<Sandbox<P>>>,
    changed: Condvar,
    target: usize,
    name: String,
    stop: AtomicBool,
    built: AtomicU64,
    misses: AtomicU64,
}

/// Counters for a pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    /// Sandboxes ready to hand out now.
    pub ready: usize,
    /// Sandboxes the background threads have built.
    pub built: u64,
    /// `alloc` calls that found the pool empty and built inline.
    pub misses: u64,
}

/// A free list of ready sandboxes of policy `P`.
///
/// ```no_run
/// use pbas::{Pool, Strict};
/// let pool = Pool::<Strict>::new("job", 8)?;
/// let mut sb = pool.alloc()?;          // microseconds: already built
/// sb.run(&["make", "test"])?;
/// pool.free(sb);                       // torn down in the background
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Pool<P: Policy> {
    shared: Arc<Shared<P>>,
    builders: Vec<JoinHandle<()>>,
    reaper: Option<(mpsc::Sender<Sandbox<P>>, JoinHandle<()>)>,
}

impl<P: Policy> Pool<P> {
    /// Keep `size` sandboxes named `name-*` ready. Builds the first one
    /// before returning, so a broken host fails here, not on `alloc`.
    pub fn new(name: &str, size: usize) -> io::Result<Self> {
        let size = size.max(1);
        let first = Sandbox::<P>::new(name)?;
        let shared = Arc::new(Shared {
            ready: Mutex::new(VecDeque::from([first])),
            changed: Condvar::new(),
            target: size,
            name: name.to_string(),
            stop: AtomicBool::new(false),
            built: AtomicU64::new(1),
            misses: AtomicU64::new(0),
        });
        let workers = std::thread::available_parallelism()
            .map_or(2, |n| n.get())
            .clamp(1, 4)
            .min(size);
        let builders = (0..workers)
            .map(|i| {
                let s = Arc::clone(&shared);
                std::thread::Builder::new()
                    .name(format!("pbas-pool-{i}"))
                    .spawn(move || build_loop(s))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let (tx, rx) = mpsc::channel::<Sandbox<P>>();
        let reaper = std::thread::Builder::new()
            .name("pbas-reaper".into())
            .spawn(move || {
                for sb in rx {
                    drop(sb);
                }
            })?;
        Ok(Pool {
            shared,
            builders,
            reaper: Some((tx, reaper)),
        })
    }

    /// Take a ready sandbox. If none is ready, build one inline.
    pub fn alloc(&self) -> io::Result<Sandbox<P>> {
        let got = {
            let mut q = self
                .shared
                .ready
                .lock()
                .map_err(|_| io::Error::other("pool lock poisoned"))?;
            q.pop_front()
        };
        self.shared.changed.notify_one();
        match got {
            Some(sb) => Ok(sb),
            None => {
                self.shared.misses.fetch_add(1, Ordering::Relaxed);
                Sandbox::new(&self.shared.name)
            }
        }
    }

    /// Hand a finished sandbox back for teardown on a background thread.
    /// Its processes are killed as soon as the reaper drops it; the caller
    /// doesn't wait for the cgroup and workdir to be removed.
    pub fn free(&self, sb: Sandbox<P>) {
        match &self.reaper {
            Some((tx, _)) => {
                if let Err(mpsc::SendError(sb)) = tx.send(sb) {
                    drop(sb);
                }
            }
            None => drop(sb),
        }
    }

    pub fn stats(&self) -> PoolStats {
        PoolStats {
            ready: self.shared.ready.lock().map_or(0, |q| q.len()),
            built: self.shared.built.load(Ordering::Relaxed),
            misses: self.shared.misses.load(Ordering::Relaxed),
        }
    }

    /// Block until the pool is full or `timeout` passes. Returns the number
    /// ready.
    pub fn wait_full(&self, timeout: std::time::Duration) -> usize {
        let deadline = std::time::Instant::now() + timeout;
        let mut q = match self.shared.ready.lock() {
            Ok(q) => q,
            Err(_) => return 0,
        };
        while q.len() < self.shared.target {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            q = match self.shared.changed.wait_timeout(q, left) {
                Ok((q, _)) => q,
                Err(_) => return 0,
            };
        }
        q.len()
    }
}

fn build_loop<P: Policy>(s: Arc<Shared<P>>) {
    let mut failures = 0u32;
    while !s.stop.load(Ordering::Relaxed) {
        {
            let Ok(mut q) = s.ready.lock() else { return };
            while q.len() >= s.target && !s.stop.load(Ordering::Relaxed) {
                q = match s.changed.wait(q) {
                    Ok(q) => q,
                    Err(_) => return,
                };
            }
        }
        if s.stop.load(Ordering::Relaxed) {
            return;
        }
        match Sandbox::<P>::new(&s.name) {
            Ok(sb) => {
                failures = 0;
                s.built.fetch_add(1, Ordering::Relaxed);
                // Tear down a surplus one outside the lock.
                let surplus = match s.ready.lock() {
                    Ok(mut q) if q.len() < s.target => {
                        q.push_back(sb);
                        None
                    }
                    _ => Some(sb),
                };
                s.changed.notify_all();
                drop(surplus);
            }
            Err(_) => {
                // Back off on a failing host instead of spinning.
                failures = (failures + 1).min(10);
                std::thread::sleep(std::time::Duration::from_millis(10 << failures));
            }
        }
    }
}

impl<P: Policy> Drop for Pool<P> {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.changed.notify_all();
        for b in self.builders.drain(..) {
            let _ = b.join();
        }
        if let Some((tx, h)) = self.reaper.take() {
            drop(tx);
            let _ = h.join();
        }
        if let Ok(mut q) = self.shared.ready.lock() {
            q.clear();
        }
    }
}
