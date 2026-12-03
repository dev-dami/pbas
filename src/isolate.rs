//! Isolates: event loops that spin up and down like V8 isolates, without KVM.
//!
//! An [`Isolate`] is one sandbox plus one [`Worker`] on it, owned together.
//! Between calls the guest is frozen (`cgroup.freeze`): it keeps every byte
//! of its memory but gets no CPU, and thawing it costs well under a
//! millisecond. Dropping it kills the guest, everything it started and the
//! sandbox at once, frozen or not.
//!
//! [`IsolatePool`] builds isolates ahead of time on background threads, so
//! a new one is handed out in microseconds with its guest already started
//! (and, with a warm-up request, already past its imports). [`Tenants`]
//! maps tenant keys to isolates with an LRU cap and idle reaping.
//!
//! ## Why tenants can't see each other
//!
//! Each tenant gets its own isolate, so its own sandbox: its own uid, pid,
//! mount, IPC and UTS namespaces, cgroup and address space. Two tenants
//! never share a process, so a variable in one can't be read from the
//! other, and never share a uid, so one can't read the other's workdir or
//! signal or `ptrace` its processes. Cross-tenant state can only leak
//! through something the host passes in.
//!
//! ## Moving an isolate
//!
//! [`Isolate::send`] moves one to another process over a Unix socket: the
//! sandbox's handles (as [`Sandbox::send`] does) plus the worker's loan
//! channel and stdio. The receiver can call, freeze and kill it; the
//! sender's handle is consumed. Lending an isolate for a while is not
//! supported yet: the guest's stdio pipes can't be revoked without a proxy
//! in between.

use crate::policy::Policy;
use crate::sandbox::{Sandbox, Stats};
use crate::wire;
use crate::worker::{self, Parts, Worker};
use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// An isolated event loop that owns its sandbox. Frozen when idle.
///
/// ```no_run
/// use pbas::{Isolate, Strict};
/// use std::time::Duration;
/// let mut iso = Isolate::<Strict>::start("fn", &["python3", "-u", "guest.py"])?;
/// let reply = iso.call(b"{\"x\": 1}", Duration::from_secs(1))?;
/// // frozen again here: no CPU, memory kept
/// drop(iso); // guest and sandbox killed at once
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Isolate<P: Policy> {
    /// Borrows `*sb`. Dropped first.
    worker: ManuallyDrop<Worker<'static>>,
    /// A leaked `Box`, so the worker's borrow stays valid when the isolate
    /// moves. Freed in `Drop`, after the worker.
    sb: NonNull<Sandbox<P>>,
    last_call: Instant,
}

// SAFETY: the worker only borrows the sandbox the isolate owns; both are
// `Send` on their own, and they move together.
unsafe impl<P: Policy> Send for Isolate<P> {}

impl<P: Policy> std::fmt::Debug for Isolate<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Isolate")
            .field("id", &self.id())
            .field("policy", &P::NAME)
            .finish()
    }
}

/// Build an isolate around a leaked sandbox box, taking back the box on
/// any error.
fn assemble<P: Policy>(
    sb: Box<Sandbox<P>>,
    make: impl FnOnce(&crate::sandbox::Inner) -> io::Result<Worker<'_>>,
) -> io::Result<Isolate<P>> {
    let sb = NonNull::from(Box::leak(sb));
    // SAFETY: `sb` is a live heap allocation that `Isolate` frees only
    // after dropping the worker, so extending the borrow to 'static is
    // sound as long as the worker never escapes the isolate.
    let made = make(unsafe { &(*sb.as_ptr()).inner });
    match made {
        Ok(w) => {
            let w: Worker<'static> = unsafe { std::mem::transmute(w) };
            Ok(Isolate {
                worker: ManuallyDrop::new(w),
                sb,
                last_call: Instant::now(),
            })
        }
        Err(e) => {
            drop(unsafe { Box::from_raw(sb.as_ptr()) });
            Err(e)
        }
    }
}

impl<P: Policy> Isolate<P> {
    /// Build a sandbox named `name-*`, start `argv` in it as a worker, and
    /// freeze it.
    pub fn start<S: AsRef<OsStr>>(name: &str, argv: &[S]) -> io::Result<Self> {
        Self::from_sandbox(Sandbox::new(name)?, argv)
    }

    /// Start `argv` as a worker in `sb`, which the isolate then owns, and
    /// freeze it.
    pub fn from_sandbox<S: AsRef<OsStr>>(sb: Sandbox<P>, argv: &[S]) -> io::Result<Self> {
        let mut iso = assemble(Box::new(sb), |inner| worker::worker(inner, argv))?;
        let w = unsafe { ManuallyDrop::take(&mut iso.worker) };
        iso.worker = ManuallyDrop::new(w.freeze_when_idle(true));
        if !iso.worker.alive() {
            return Err(io::Error::other("guest died or could not be frozen"));
        }
        Ok(iso)
    }

    /// Thaw the guest, send one request, wait up to `timeout` for the reply,
    /// and freeze it again (unless [`freeze_when_idle`](Isolate::freeze_when_idle)
    /// is off). Any breach kills the guest; see [`Worker::call`].
    pub fn call(&mut self, request: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
        self.last_call = Instant::now();
        let r = self.worker.call(request, timeout);
        self.last_call = Instant::now();
        r
    }

    /// Turn freezing between calls on or off. On by default.
    pub fn freeze_when_idle(mut self, on: bool) -> Self {
        let w = unsafe { ManuallyDrop::take(&mut self.worker) };
        self.worker = ManuallyDrop::new(w.freeze_when_idle(on));
        self
    }

    /// Freeze the guest now. It keeps its memory and gets no CPU.
    pub fn freeze(&mut self) -> io::Result<()> {
        self.worker.freeze()
    }

    /// Thaw the guest now. With freezing between calls on, the next call
    /// freezes it again.
    pub fn thaw(&mut self) -> io::Result<()> {
        self.worker.thaw()
    }

    /// Whether the guest is frozen now.
    pub fn frozen(&self) -> bool {
        self.worker.frozen()
    }

    /// Whether the guest is still running (or frozen) and usable.
    pub fn alive(&mut self) -> bool {
        self.worker.alive()
    }

    /// Cap the size of one reply. A bigger one kills the guest.
    pub fn max_frame(mut self, bytes: usize) -> Self {
        let w = unsafe { ManuallyDrop::take(&mut self.worker) };
        self.worker = ManuallyDrop::new(w.max_frame(bytes));
        self
    }

    /// The last 64 KiB the guest wrote to stderr.
    pub fn stderr_tail(&self) -> &[u8] {
        self.worker.stderr_tail()
    }

    /// Memory, pids and CPU of the whole sandbox.
    pub fn stats(&self) -> io::Result<Stats> {
        self.sandbox().stats()
    }

    /// The sandbox id.
    pub fn id(&self) -> &str {
        self.sandbox().id()
    }

    /// The uid the guest runs as: its own, unless the policy sets one.
    pub fn uid(&self) -> u32 {
        self.sandbox().uid()
    }

    /// The sandbox's workdir.
    pub fn workdir(&self) -> &Path {
        self.sandbox().workdir()
    }

    /// The sandbox's cgroup.
    pub fn cgroup(&self) -> &Path {
        self.sandbox().cgroup()
    }

    /// The guest's own cgroup, a child of the sandbox's. `None` once dead.
    pub fn guest_cgroup(&self) -> Option<&Path> {
        self.worker.cgroup()
    }

    /// When the last call started or ended, or when the isolate was made.
    pub fn last_call(&self) -> Instant {
        self.last_call
    }

    fn sandbox(&self) -> &Sandbox<P> {
        // SAFETY: owned by `self` and freed only in `Drop`.
        unsafe { self.sb.as_ref() }
    }

    /// Kill the guest and the sandbox now. The same as dropping it.
    pub fn kill(self) {}

    /// Move the isolate to the process on the other end of `to`. Consumes
    /// `self`; the receiver's [`Isolate::recv`] owns it, frozen or not, and
    /// can call, freeze and kill it. On error the isolate is killed.
    ///
    /// Two messages go over `to`: the worker's handles (its loan channel
    /// and stdio, slot and generation), then the sandbox, as
    /// [`Sandbox::send`] sends it.
    pub fn send(self, to: &UnixStream) -> io::Result<()> {
        let mut me = ManuallyDrop::new(self);
        // SAFETY: `me` is never dropped, so each field is taken once; the
        // worker is dropped before the box it borrows.
        let mut w = unsafe { ManuallyDrop::take(&mut me.worker) };
        let sb = unsafe { Box::from_raw(me.sb.as_ptr()) };
        let sent = w.parts().and_then(|p| send_parts(&p, to));
        match sent {
            Ok(()) => {
                // The receiver holds the guest's handles now; dropping our
                // copies must not revoke its slot.
                w.disarm();
                drop(w);
                (*sb).send(to)
            }
            Err(e) => {
                drop(w);
                drop(sb);
                Err(e)
            }
        }
    }

    /// Receive an isolate moved with [`send`](Isolate::send). Fails if the
    /// sender's policy type differs from `P`; the isolate is killed then.
    pub fn recv(from: &UnixStream) -> io::Result<Self> {
        let parts = recv_parts(from)?;
        let sb = Sandbox::<P>::recv(from)?;
        assemble(Box::new(sb), |inner| worker::from_parts(inner, parts))
    }
}

impl<P: Policy> Drop for Isolate<P> {
    fn drop(&mut self) {
        // SAFETY: dropped exactly once, the worker before the sandbox it
        // borrows.
        unsafe {
            ManuallyDrop::drop(&mut self.worker);
            drop(Box::from_raw(self.sb.as_ptr()));
        }
    }
}

fn send_parts(p: &Parts, to: &UnixStream) -> io::Result<()> {
    let flags = [p.idle_freeze as u8, p.stderr_open as u8, p.frozen as u8];
    wire::send(
        to,
        wire::ISOLATE,
        &[
            &[p.slot],
            &p.gen.to_le_bytes(),
            &p.pid.to_le_bytes(),
            &(p.max_frame as u64).to_le_bytes(),
            &flags,
            &p.tail,
        ],
        &[
            p.chan.as_raw_fd(),
            p.stdin.as_raw_fd(),
            p.stdout.as_raw_fd(),
            p.stderr.as_raw_fd(),
        ],
    )
}

fn recv_parts(from: &UnixStream) -> io::Result<Parts> {
    let (f, fds) = wire::recv(from, wire::ISOLATE, 4)?;
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad isolate message");
    if f.len() != 6 || f[0].len() != 1 || f[1].len() != 4 || f[2].len() != 4 || f[3].len() != 8 {
        return Err(bad());
    }
    if f[4].len() != 3 || f[5].len() > 64 * 1024 {
        return Err(bad());
    }
    let slot = f[0][0];
    if slot == 0 || slot as usize >= crate::proto::MAX_SLOTS {
        return Err(bad());
    }
    let mut it = fds.into_iter();
    let (chan, stdin, stdout, stderr) = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
        _ => return Err(bad()),
    };
    let u32le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let mut mf = [0u8; 8];
    mf.copy_from_slice(&f[3]);
    Ok(Parts {
        slot,
        gen: u32le(&f[1]),
        pid: u32le(&f[2]) as i32,
        chan,
        stdin,
        stdout,
        stderr,
        tail: f[5].clone(),
        stderr_open: f[4][1] != 0,
        max_frame: u64::from_le_bytes(mf) as usize,
        idle_freeze: f[4][0] != 0,
        frozen: f[4][2] != 0,
    })
}

// ------------------------------------------------------------------ pool

struct PoolShared<P: Policy> {
    ready: Mutex<VecDeque<Isolate<P>>>,
    changed: Condvar,
    target: usize,
    name: String,
    argv: Vec<OsString>,
    warmup: Option<Vec<u8>>,
    stop: AtomicBool,
    built: AtomicU64,
    misses: AtomicU64,
}

/// How long a warm-up request may take.
const WARMUP: Duration = Duration::from_secs(30);

impl<P: Policy> PoolShared<P> {
    fn build(&self) -> io::Result<Isolate<P>> {
        let mut iso = Isolate::start(&self.name, &self.argv)?;
        if let Some(req) = &self.warmup {
            iso.call(req, WARMUP)?;
        }
        Ok(iso)
    }
}

/// A free list of ready isolates for one guest command.
///
/// Background threads build each one (sandbox, started guest, optional
/// warm-up call) and freeze it. [`alloc`](IsolatePool::alloc) hands one
/// out in microseconds. Isolates are never reused: each has only ever run
/// the warm-up, so nothing leaks between whoever gets them.
///
/// ```no_run
/// use pbas::{IsolatePool, Strict};
/// use std::time::Duration;
/// let pool = IsolatePool::<Strict>::new("fn", &["python3", "-u", "guest.py"], 8)?;
/// let mut iso = pool.alloc()?;          // already running, frozen
/// iso.call(b"hi", Duration::from_secs(1))?;
/// pool.free(iso);                       // killed and torn down off this thread
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct IsolatePool<P: Policy> {
    shared: Arc<PoolShared<P>>,
    builders: Vec<JoinHandle<()>>,
    reaper: Option<(mpsc::Sender<Isolate<P>>, JoinHandle<()>)>,
}

impl<P: Policy> IsolatePool<P> {
    /// Keep `size` isolates running `argv` ready. Builds the first one
    /// before returning, so a broken guest fails here.
    pub fn new<S: AsRef<OsStr>>(name: &str, argv: &[S], size: usize) -> io::Result<Self> {
        Self::build(name, argv, size, None)
    }

    /// Like [`new`](IsolatePool::new), but send each isolate `request` once
    /// before freezing it, so the guest has loaded its code and the first
    /// real call doesn't pay for startup. The reply is discarded.
    pub fn with_warmup<S: AsRef<OsStr>>(
        name: &str,
        argv: &[S],
        size: usize,
        request: &[u8],
    ) -> io::Result<Self> {
        Self::build(name, argv, size, Some(request.to_vec()))
    }

    fn build<S: AsRef<OsStr>>(
        name: &str,
        argv: &[S],
        size: usize,
        warmup: Option<Vec<u8>>,
    ) -> io::Result<Self> {
        let size = size.max(1);
        let mut shared = PoolShared {
            ready: Mutex::new(VecDeque::new()),
            changed: Condvar::new(),
            target: size,
            name: name.to_string(),
            argv: argv.iter().map(|a| a.as_ref().to_os_string()).collect(),
            warmup,
            stop: AtomicBool::new(false),
            built: AtomicU64::new(1),
            misses: AtomicU64::new(0),
        };
        let first = shared.build()?;
        shared
            .ready
            .get_mut()
            .map_err(|_| poisoned())?
            .push_back(first);
        let shared = Arc::new(shared);
        let n = std::thread::available_parallelism()
            .map_or(2, |n| n.get())
            .clamp(1, 4)
            .min(size);
        let builders = (0..n)
            .map(|i| {
                let s = Arc::clone(&shared);
                std::thread::Builder::new()
                    .name(format!("pbas-isopool-{i}"))
                    .spawn(move || build_loop(s))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let (tx, rx) = mpsc::channel::<Isolate<P>>();
        let reaper = std::thread::Builder::new()
            .name("pbas-isoreaper".into())
            .spawn(move || rx.into_iter().for_each(drop))?;
        Ok(IsolatePool {
            shared,
            builders,
            reaper: Some((tx, reaper)),
        })
    }

    /// Take a ready isolate. If none is ready, build one inline.
    pub fn alloc(&self) -> io::Result<Isolate<P>> {
        let got = self
            .shared
            .ready
            .lock()
            .map_err(|_| poisoned())?
            .pop_front();
        self.shared.changed.notify_one();
        match got {
            Some(iso) => Ok(iso),
            None => {
                self.shared.misses.fetch_add(1, Ordering::Relaxed);
                self.shared.build()
            }
        }
    }

    /// Kill an isolate and tear it down on a background thread.
    pub fn free(&self, iso: Isolate<P>) {
        match &self.reaper {
            Some((tx, _)) => {
                if let Err(mpsc::SendError(iso)) = tx.send(iso) {
                    drop(iso);
                }
            }
            None => drop(iso),
        }
    }

    pub fn stats(&self) -> crate::PoolStats {
        crate::PoolStats {
            ready: self.shared.ready.lock().map_or(0, |q| q.len()),
            built: self.shared.built.load(Ordering::Relaxed),
            misses: self.shared.misses.load(Ordering::Relaxed),
        }
    }

    /// Block until the pool is full or `timeout` passes. Returns the number
    /// ready.
    pub fn wait_full(&self, timeout: Duration) -> usize {
        let deadline = Instant::now() + timeout;
        let Ok(mut q) = self.shared.ready.lock() else {
            return 0;
        };
        while q.len() < self.shared.target {
            let left = deadline.saturating_duration_since(Instant::now());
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

fn poisoned() -> io::Error {
    io::Error::other("isolate pool lock poisoned")
}

fn build_loop<P: Policy>(s: Arc<PoolShared<P>>) {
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
        match s.build() {
            Ok(iso) => {
                failures = 0;
                s.built.fetch_add(1, Ordering::Relaxed);
                let surplus = match s.ready.lock() {
                    Ok(mut q) if q.len() < s.target => {
                        q.push_back(iso);
                        None
                    }
                    _ => Some(iso),
                };
                s.changed.notify_all();
                drop(surplus);
            }
            Err(_) => {
                failures = (failures + 1).min(10);
                std::thread::sleep(Duration::from_millis(10 << failures));
            }
        }
    }
}

impl<P: Policy> Drop for IsolatePool<P> {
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

// --------------------------------------------------------------- tenants

/// Tenant keys mapped to isolates, one isolate per tenant.
///
/// A tenant's first call takes an isolate from the pool; later calls reuse
/// it, so its state persists, and it stays frozen between calls. At
/// `capacity` the least recently used tenant is evicted to make room, and
/// [`reap_idle`](Tenants::reap_idle) kills tenants idle too long. Evicted
/// isolates are killed and torn down on the pool's reaper thread. A call
/// that kills the guest (timeout, oversized reply, crash) drops the
/// tenant, so its next call starts fresh.
///
/// Tenants never share a process or a uid; see the [module docs](self).
pub struct Tenants<P: Policy> {
    pool: IsolatePool<P>,
    live: HashMap<String, Isolate<P>>,
    capacity: usize,
}

impl<P: Policy> Tenants<P> {
    /// Serve tenants from `pool`, keeping at most `capacity` alive.
    pub fn new(pool: IsolatePool<P>, capacity: usize) -> Self {
        Tenants {
            pool,
            live: HashMap::new(),
            capacity: capacity.max(1),
        }
    }

    /// Call `tenant`'s isolate, giving it one from the pool first if it has
    /// none.
    pub fn call(&mut self, tenant: &str, request: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
        if !self.live.contains_key(tenant) {
            let iso = self.pool.alloc()?;
            self.insert(tenant, iso);
        }
        let iso = self
            .live
            .get_mut(tenant)
            .ok_or_else(|| io::Error::other("tenant vanished"))?;
        let r = iso.call(request, timeout);
        if r.is_err() && !iso.alive() {
            self.evict(tenant);
        }
        r
    }

    /// Give `tenant` an isolate, for example one received from another
    /// process. Replaces (and kills) any it had; evicts the least recently
    /// used tenant if that makes room.
    pub fn insert(&mut self, tenant: &str, iso: Isolate<P>) {
        self.evict(tenant);
        while self.live.len() >= self.capacity {
            let lru = self
                .live
                .iter()
                .min_by_key(|(_, i)| i.last_call())
                .map(|(k, _)| k.clone());
            match lru {
                Some(k) => {
                    self.evict(&k);
                }
                None => break,
            }
        }
        self.live.insert(tenant.to_string(), iso);
    }

    /// Take `tenant`'s isolate out without killing it, for example to
    /// [`send`](Isolate::send) it to another process.
    pub fn take(&mut self, tenant: &str) -> Option<Isolate<P>> {
        self.live.remove(tenant)
    }

    /// Kill `tenant`'s isolate. Returns whether it had one.
    pub fn evict(&mut self, tenant: &str) -> bool {
        match self.live.remove(tenant) {
            Some(iso) => {
                self.pool.free(iso);
                true
            }
            None => false,
        }
    }

    /// Kill every isolate whose last call was longer than `max_idle` ago.
    /// Returns how many.
    pub fn reap_idle(&mut self, max_idle: Duration) -> usize {
        let now = Instant::now();
        let idle: Vec<String> = self
            .live
            .iter()
            .filter(|(_, i)| now.duration_since(i.last_call()) > max_idle)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &idle {
            self.evict(k);
        }
        idle.len()
    }

    /// `tenant`'s isolate, if it has one.
    pub fn get(&self, tenant: &str) -> Option<&Isolate<P>> {
        self.live.get(tenant)
    }

    /// Tenants with a live isolate.
    pub fn tenants(&self) -> impl Iterator<Item = &str> {
        self.live.keys().map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn pool(&self) -> &IsolatePool<P> {
        &self.pool
    }
}
