//! The owned sandbox.

use crate::init::{self, InitCfg};
use crate::forksafe;
use crate::layer;
use crate::policy::{fingerprint, Policy, Spec};
use crate::proto::*;
use crate::sys;
use crate::wire;
use crate::zygote;
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// What a command left behind.
#[derive(Debug, Clone)]
pub struct Output {
    /// Exit code, or 128 + signal number if it was killed.
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.status == 0
    }
    /// stdout as UTF-8, lossy, trailing newline trimmed.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout)
            .trim_end_matches('\n')
            .to_string()
    }
}

/// Resource use, read from the sandbox's cgroup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub memory_bytes: u64,
    pub pids: u64,
    pub cpu_usec: u64,
}

/// The kernel resources behind one sandbox, and the teardown that frees
/// them. Not tied to a policy type, so it can cross a process boundary
/// before the receiver names the type.
pub(crate) struct Inner {
    pub(crate) id: String,
    pub(crate) tag: String,
    /// The owner channel. Holding it is owning the sandbox.
    pub(crate) ctl: Mutex<Option<OwnedFd>>,
    pub(crate) pidfd: OwnedFd,
    pub(crate) cgroup_dir: OwnedFd,
    pub(crate) cgroup: PathBuf,
    pub(crate) workdir: PathBuf,
    /// The uid sandboxed commands run as.
    pub(crate) uid: u32,
    /// False once ownership left this process.
    pub(crate) armed: bool,
    /// The process that owns it. A copy made by `fork` without `exec`
    /// lives in another pid and never tears the sandbox down.
    pub(crate) pid: libc::pid_t,
}

impl Inner {
    /// Whether this process is the owner, not a forked copy of it.
    pub(crate) fn here(&self) -> bool {
        self.pid == unsafe { libc::getpid() }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if !self.armed || !self.here() {
            return;
        }
        reap_moved();
        // 1. Close the owner channel: init sees EOF and exits, and the
        //    kernel kills every process in its pid namespace.
        let ctl = self.ctl.get_mut().map(|c| c.take()).unwrap_or(None);
        if let Some(c) = &ctl {
            forksafe::unregister(c.as_raw_fd());
        }
        drop(ctl);
        // 2. Belt and braces: kill the whole cgroup.
        let _ = fs::write(self.cgroup.join("cgroup.kill"), "1");
        // 3. Reap init if it is our child, then free the cgroup and workdir.
        sys::wait_readable(self.pidfd.as_raw_fd(), 2000);
        reap(self.pidfd.as_raw_fd(), false);
        remove_cgroup(&self.cgroup, Duration::from_secs(2));
        let _ = fs::remove_dir_all(&self.workdir);
        let _ = fs::remove_dir_all(layer::dir_of(&work_root(), &self.id));
        release_uid(self.uid);
    }
}

/// Remove a dead sandbox's cgroup: loan sub-cgroups first, then its own.
/// Retries while the last killed processes finish exiting.
fn remove_cgroup(cg: &Path, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        if let Ok(entries) = fs::read_dir(cg) {
            for e in entries.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    let _ = fs::remove_dir(e.path());
                }
            }
        }
        if fs::remove_dir(cg).is_ok() || !cg.exists() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn reap(pidfd: RawFd, nohang: bool) -> bool {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | if nohang { libc::WNOHANG } else { 0 };
    let r = unsafe { libc::waitid(libc::P_PIDFD, pidfd as libc::id_t, &mut info, flags) };
    if r != 0 && !nohang && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
        // Not our child (a zygote forked it): wait for the exit by pidfd.
        sys::wait_readable(pidfd, 2000);
    }
    // Done if reaped, or if it is not our child to reap (ECHILD).
    r == 0 && unsafe { info.si_pid() } != 0 || r != 0
}

/// Pidfds of inits this process started and then moved away. It is still
/// their parent, so it reaps them when they exit.
static MOVED: Mutex<Vec<OwnedFd>> = Mutex::new(Vec::new());

fn reap_moved() {
    if let Ok(mut v) = MOVED.lock() {
        v.retain(|fd| !reap(fd.as_raw_fd(), true));
    }
}

/// A sandbox, owned by this process.
///
/// `Sandbox<P>` follows Rust's ownership rules, and the kernel enforces them
/// across processes:
///
/// - **One owner.** It is not `Clone`. Holding it means holding the only
///   owner channel to the sandbox's init.
/// - **Drop frees it.** Dropping it, the owning process exiting, or the
///   owning process being SIGKILLed all close the owner channel, and the
///   sandbox and every process in it die. Nothing leaks a running sandbox.
/// - **Move transfers it.** [`send`](Sandbox::send) consumes the value and
///   passes the kernel handles to another process over a Unix socket.
/// - **Borrow lends it.** [`lend`](Sandbox::lend) and
///   [`lend_mut`](Sandbox::lend_mut) give another process scoped access that
///   ends, enforced by the init, when the loan guard drops.
///
/// `P` is the [`Policy`]: what isolation the sandbox has, as types.
pub struct Sandbox<P: Policy> {
    pub(crate) inner: Inner,
    _p: PhantomData<fn() -> P>,
}

impl<P: Policy> std::fmt::Debug for Sandbox<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sandbox")
            .field("id", &self.inner.id)
            .field("policy", &P::NAME)
            .finish()
    }
}

static SEQ: AtomicU64 = AtomicU64::new(0);

fn cgroup_root() -> PathBuf {
    std::env::var_os("PBAS_CGROUP_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/sys/fs/cgroup/pbas".into())
}

pub(crate) fn work_root() -> PathBuf {
    std::env::var_os("PBAS_WORK_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/var/lib/pbas".into())
}

/// Create the work root if needed and refuse one another user could tamper
/// with: it must be a real directory owned by us, writable by no one else.
fn check_work_root() -> io::Result<PathBuf> {
    static CHECKED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    if let Some(p) = CHECKED.get() {
        return Ok(p.clone());
    }
    let root = work_root();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o711)
        .create(&root)?;
    let m = fs::symlink_metadata(&root)?;
    let me = unsafe { libc::geteuid() };
    if !m.is_dir() || m.uid() != me || m.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a directory owned by uid {me} and not group or world writable",
                root.display()
            ),
        ));
    }
    match fs::DirBuilder::new().mode(0o700).create(root.join(".uids")) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let _ = CHECKED.set(root.clone());
    Ok(root)
}

/// First uid of the range pbas gives out, one per sandbox.
const UID_BASE: u32 = 0x6000_0000;
const UID_SPAN: u32 = 1 << 20;

/// Reserve a uid no live sandbox uses, so sandboxes can't read each
/// other's workdirs. A reservation is a file `<work root>/.uids/<uid>`
/// created with O_EXCL and holding the sandbox id: O(1) and safe across
/// processes. Drop and gc remove it.
fn alloc_uid(id: &str) -> io::Result<u32> {
    let dir = check_work_root()?.join(".uids");
    let mut h: u32 = 0x811c_9dc5;
    for b in id.bytes() {
        h = (h ^ b as u32).wrapping_mul(0x0100_0193);
    }
    for i in 0..4096u32 {
        let uid = UID_BASE + (h.wrapping_add(i.wrapping_mul(2_654_435_761)) % UID_SPAN);
        let path = dir.join(uid.to_string());
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(id.as_bytes())?;
                return Ok(uid);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("no free sandbox uid"))
}

fn release_uid(uid: u32) {
    if (UID_BASE..UID_BASE + UID_SPAN).contains(&uid) {
        let _ = fs::remove_file(work_root().join(".uids").join(uid.to_string()));
    }
}

/// Ids are `name-hex`: safe to join onto a root path.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn new_id(name: &str) -> io::Result<String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sandbox names are 1-32 chars of a-z, 0-9 and -",
        ));
    }
    let t = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let mix = (std::process::id() as u64) << 32
        ^ (t as u64)
        ^ SEQ
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(0x9e37_79b9);
    Ok(format!("{name}-{:08x}", (mix ^ (mix >> 29)) as u32))
}

fn make_cgroup(id: &str, spec: &Spec) -> io::Result<(PathBuf, OwnedFd)> {
    let root = cgroup_root();
    // Once per process: the root exists and delegates the controllers.
    static READY: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if READY.get().is_none() {
        fs::create_dir_all(&root)?;
        if let Some(parent) = root.parent() {
            let _ = fs::write(parent.join("cgroup.subtree_control"), "+memory +pids +cpu");
        }
        let _ = fs::write(root.join("cgroup.subtree_control"), "+memory +pids +cpu");
        // Revoking a loan and dropping a sandbox kill through cgroup.kill
        // (Linux 5.14+). Without it they would leave processes running.
        if !root.join("cgroup.kill").exists() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cgroup.kill is missing: pbas needs Linux 5.14 or newer",
            ));
        }
        let _ = READY.set(());
    }
    let path = root.join(id);
    fs::create_dir(&path)?;
    let setup = || -> io::Result<()> {
        fs::write(path.join("memory.max"), spec.memory_max.to_string())?;
        let _ = fs::write(path.join("memory.swap.max"), "0");
        fs::write(path.join("pids.max"), spec.pids_max.to_string())?;
        fs::write(
            path.join("cpu.max"),
            format!("{} 100000", (spec.cpu_max * 100_000.0).max(1000.0) as u64),
        )?;
        Ok(())
    };
    if let Err(e) = setup() {
        let _ = fs::remove_dir(&path);
        return Err(e);
    }
    let dir = fs::File::open(&path)?;
    Ok((path, dir.into()))
}

impl Inner {
    /// Build a sandbox from a runtime spec and start its init.
    pub(crate) fn create(name: &str, spec: &Spec) -> io::Result<Inner> {
        Self::create_on(name, spec, None)
    }

    /// Like `create`, with the workdir a copy-on-write view of `base`.
    pub(crate) fn create_on(name: &str, spec: &Spec, base: Option<&Path>) -> io::Result<Inner> {
        Self::create_seeded(name, spec, base, None)
    }

    /// Like `create_on`, starting from a copy of another sandbox's layer.
    pub(crate) fn create_seeded(
        name: &str,
        spec: &Spec,
        base: Option<&Path>,
        seed: Option<(&Path, u32)>,
    ) -> io::Result<Inner> {
        reap_moved();
        let id = new_id(name)?;
        let (cgroup, cgroup_dir) = make_cgroup(&id, spec)?;
        let workdir = work_root().join(&id);
        let fail = |e: io::Error, cgroup: &Path, workdir: &Path| {
            let _ = fs::remove_dir(cgroup);
            let _ = fs::remove_dir_all(workdir);
            let _ = fs::remove_dir_all(layer::dir_of(&work_root(), &id));
            e
        };
        let uid = if spec.uid == 0 {
            alloc_uid(&id)?
        } else {
            spec.uid
        };
        let prep = || -> io::Result<()> {
            check_work_root()?;
            fs::DirBuilder::new().mode(0o700).create(&workdir)?;
            // fchown through an O_NOFOLLOW fd: never follow a swapped path.
            let c = CString::new(workdir.as_os_str().as_bytes())?;
            let fd = sys::cvt(unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            })?;
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            sys::cvt(unsafe { libc::fchown(fd.as_raw_fd(), uid, uid) })?;
            Ok(())
        };
        if let Err(e) = prep() {
            return Err(fail(e, &cgroup, &workdir));
        }
        let mount = match base
            .map(|b| layer::build(&work_root(), &id, uid, b, seed))
            .transpose()
        {
            Ok(m) => m,
            Err(e) => return Err(fail(e, &cgroup, &workdir)),
        };
        let started = Self::start(
            &id,
            &cgroup_dir,
            &workdir,
            uid,
            spec,
            mount.as_ref().map(|m| m.as_raw_fd()),
        );
        drop(mount);
        match started {
            Ok((ctl, pidfd, pid)) => {
                forksafe::register(ctl.as_raw_fd());
                let inner = Inner {
                    id,
                    tag: spec.fingerprint(),
                    ctl: Mutex::new(Some(ctl)),
                    pidfd,
                    cgroup_dir,
                    cgroup,
                    workdir,
                    uid,
                    armed: true,
                    pid: unsafe { libc::getpid() },
                };
                inner.verify(pid, spec)?;
                Ok(inner)
            }
            Err(e) => Err(fail(e, &cgroup, &workdir)),
        }
    }

    fn start(
        id: &str,
        cgroup_dir: &OwnedFd,
        workdir: &Path,
        uid: u32,
        spec: &Spec,
        mount: Option<RawFd>,
    ) -> io::Result<(OwnedFd, OwnedFd, libc::pid_t)> {
        let (owner_end, init_end) = sys::seqpacket_pair()?;
        // Everything init reads is allocated now, before the clone.
        let wd = CString::new(workdir.as_os_str().as_bytes())?;
        let env: Vec<CString> = [
            "PATH=/usr/local/bin:/usr/bin:/bin".to_string(),
            format!("HOME={}", workdir.display()),
            format!("TMPDIR={}", workdir.display()),
            format!("PBAS_SANDBOX={id}"),
            "LANG=C.UTF-8".to_string(),
        ]
        .into_iter()
        .chain(
            mount
                .is_some()
                .then(Self::workspace_env)
                .into_iter()
                .flatten(),
        )
        .map(|s| CString::new(s).expect("no NUL in env"))
        .collect();
        let mut envp: Vec<*const libc::c_char> = env.iter().map(|c| c.as_ptr()).collect();
        envp.push(std::ptr::null());
        // New Unix sockets only where no host socket can be reached: no
        // host files (private root, and no workspace, whose lower layer is
        // a host directory) and no host abstract sockets (own netns).
        let unix = if spec.rootfs && spec.new_netns && mount.is_none() {
            crate::seccomp::ALLOW_UNIX
        } else {
            0
        };
        let seccomp = spec.seccomp.id() | unix;
        let cfg = InitCfg {
            ctl: init_end.as_raw_fd(),
            cgroup: cgroup_dir.as_raw_fd(),
            uid,
            workdir: &wd,
            landlock: spec.landlock,
            rootfs: spec.rootfs,
            seccomp,
            envp: &envp,
            hostname: b"pbas",
            mount: mount.unwrap_or(-1),
        };
        let mut flags =
            (libc::CLONE_NEWPID | libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS)
                as u64;
        if spec.new_netns {
            flags |= libc::CLONE_NEWNET as u64;
        }
        let req = zygote::encode(flags, &cfg, &env);
        let (pid, pidfd) =
            match zygote::spawn(&req, init_end.as_raw_fd(), cgroup_dir.as_raw_fd(), mount) {
                Some(r) => r?,
                // No zygote in this process: fork init from here.
                None => {
                    let mut pidfd: RawFd = -1;
                    let pid = unsafe {
                        sys::clone3(flags, Some(cgroup_dir.as_raw_fd()), Some(&mut pidfd))?
                    };
                    if pid == 0 {
                        init::run(&cfg);
                    }
                    (pid, unsafe { OwnedFd::from_raw_fd(pidfd) })
                }
            };
        drop(init_end);
        // Wait for init to report in.
        let mut buf = [0u8; 16];
        let mut fds = [-1; 4];
        if !sys::wait_readable(owner_end.as_raw_fd(), 5000) {
            let _ = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    libc::SIGKILL,
                    0,
                    0,
                )
            };
            reap(pidfd.as_raw_fd(), false);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "sandbox init did not start",
            ));
        }
        let (n, _) = sys::recv_msg(owner_end.as_raw_fd(), &mut buf, &mut fds)?;
        if n >= 5 && buf[0] == READY {
            return Ok((owner_end, pidfd, pid));
        }
        reap(pidfd.as_raw_fd(), false);
        let errno = if n >= 5 { i32_le(&buf[1..]) } else { libc::EIO };
        let stage = if n >= 9 { i32_le(&buf[5..]) } else { 0 };
        let what = [
            "",
            "private mounts",
            "mount /proc",
            "Landlock ruleset",
            "signalfd",
            "workspace mount",
            "private root",
        ]
        .get(stage as usize)
        .copied()
        .unwrap_or("setup");
        let e = io::Error::from_raw_os_error(errno);
        Err(io::Error::new(
            e.kind(),
            format!("sandbox init failed at {what}: {e}"),
        ))
    }

    /// Git settings for a workspace. The overlay gives every file a new inode
    /// and device, which makes git distrust its index and re-hash the whole
    /// tree; mtime, size and mode carry over, so compare only those.
    fn workspace_env() -> Vec<String> {
        let kv = [
            ("core.checkStat", "minimal"),
            ("core.trustctime", "false"),
            ("core.untrackedCache", "false"),
        ];
        let mut env = vec![format!("GIT_CONFIG_COUNT={}", kv.len())];
        for (i, (k, v)) in kv.iter().enumerate() {
            env.push(format!("GIT_CONFIG_KEY_{i}={k}"));
            env.push(format!("GIT_CONFIG_VALUE_{i}={v}"));
        }
        env
    }

    /// Trust, then verify: check the kernel built what the spec promises.
    fn verify(&self, pid: libc::pid_t, spec: &Spec) -> io::Result<()> {
        let ns = |p: &str| fs::metadata(p).map(|m| m.ino());
        for (kind, must_differ) in [("pid", true), ("mnt", true), ("net", spec.new_netns)] {
            let host = ns(&format!("/proc/self/ns/{kind}"))?;
            let sbx = ns(&format!("/proc/{pid}/ns/{kind}"))?;
            if must_differ && host == sbx {
                return Err(io::Error::other(format!(
                    "sandbox shares the host {kind} namespace"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn run<S: AsRef<OsStr>>(&mut self, argv: &[S]) -> io::Result<Output> {
        let ctl = self.ctl.get_mut().map_err(|_| poisoned())?;
        let fd = ctl.as_ref().ok_or_else(gone)?;
        run_on(fd.as_raw_fd(), argv)
    }

    pub(crate) fn stats(&self) -> io::Result<Stats> {
        let mut s = Stats::default();
        let mut buf = [0u8; 256];
        let dir = self.cgroup_dir.as_raw_fd();
        let n = sys::read_at(dir, b"memory.current\0", &mut buf)?;
        s.memory_bytes = parse_u64(&buf[..n]);
        let n = sys::read_at(dir, b"pids.current\0", &mut buf)?;
        s.pids = parse_u64(&buf[..n]);
        let n = sys::read_at(dir, b"cpu.stat\0", &mut buf)?;
        s.cpu_usec = cpu_usec(&buf[..n]);
        Ok(s)
    }
}

impl<P: Policy> Sandbox<P> {
    /// Build a sandbox and start its init. Needs root (or a delegated cgroup
    /// subtree via `PBAS_CGROUP_ROOT`, plus the namespace rights).
    ///
    /// ```no_run
    /// use pbas::{Sandbox, Strict};
    /// let mut sb = Sandbox::<Strict>::new("build")?;
    /// let out = sb.run(&["sh", "-c", "echo hi from $(hostname)"])?;
    /// assert_eq!(out.text(), "hi from pbas");
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn new(name: &str) -> io::Result<Self> {
        Ok(Sandbox {
            inner: Inner::create(name, &Spec::of::<P>())?,
            _p: PhantomData,
        })
    }

    /// Create a sandbox whose workdir is a copy-on-write view of `base`,
    /// usually a repo. The sandbox sees and can change every file in it;
    /// its writes land in a layer of its own and `base` is never modified.
    /// Many sandboxes over one base share it on disk. See [`Workspace`].
    ///
    /// [`Workspace`]: crate::Workspace
    pub(crate) fn over_seeded(name: &str, base: &Path, seed: (&Path, u32)) -> io::Result<Self> {
        Ok(Sandbox {
            inner: Inner::create_seeded(name, &Spec::of::<P>(), Some(base), Some(seed))?,
            _p: PhantomData,
        })
    }

    pub fn over(name: &str, base: &Path) -> io::Result<Self> {
        Ok(Sandbox {
            inner: Inner::create_on(name, &Spec::of::<P>(), Some(base))?,
            _p: PhantomData,
        })
    }

    /// The sandbox id: its name plus a random suffix.
    pub fn id(&self) -> &str {
        &self.inner.id
    }

    /// The directory sandboxed commands start in, and the only place
    /// [`WorkdirOnly`](crate::WorkdirOnly) lets them write.
    pub fn workdir(&self) -> &Path {
        &self.inner.workdir
    }

    /// The sandbox's cgroup directory.
    pub fn cgroup(&self) -> &Path {
        &self.inner.cgroup
    }

    /// The uid its commands run as: unique to this sandbox unless the
    /// policy sets [`Policy::UID`].
    pub fn uid(&self) -> u32 {
        self.inner.uid
    }

    /// Run a command to completion. Needs `&mut self`: only the owner, or the
    /// one exclusive borrower, can run things.
    pub fn run<S: AsRef<OsStr>>(&mut self, argv: &[S]) -> io::Result<Output> {
        self.inner.run(argv)
    }

    /// Start a long-lived process and return at once with its stdio. It
    /// runs in a child cgroup of its own, so dropping the [`Proc`] kills it
    /// and everything it started. Needs only `&self`: several can run at
    /// once, and the sandbox can't be dropped or moved while one is alive.
    ///
    /// [`Proc`]: crate::Proc
    pub fn spawn<S: AsRef<OsStr>>(&self, argv: &[S]) -> io::Result<crate::Proc<'_>> {
        crate::worker::spawn(&self.inner, argv)
    }

    /// Start untrusted code as an isolated event loop: a [`Worker`] that
    /// sends it length-framed requests on stdin and reads one framed reply
    /// per request from stdout, under a deadline and a size cap.
    ///
    /// [`Worker`]: crate::Worker
    pub fn worker<S: AsRef<OsStr>>(&self, argv: &[S]) -> io::Result<crate::Worker<'_>> {
        crate::worker::worker(&self.inner, argv)
    }

    /// Read memory, pids and CPU use. Needs only `&self`.
    pub fn stats(&self) -> io::Result<Stats> {
        self.inner.stats()
    }

    /// Lend shared, read-only access: the borrower can observe (stats, ping)
    /// but not run. While the guard lives, the owner keeps `&self` access.
    /// Dropping the guard revokes the loan.
    pub fn lend(&self) -> io::Result<crate::Lent<'_, crate::Shared>> {
        crate::loan::lend(&self.inner, MODE_SHARED)
    }

    /// Lend exclusive access: the borrower can run commands. The guard
    /// borrows `self` mutably, so the owner can't run anything until it
    /// drops, and dropping it revokes the loan and kills whatever the
    /// borrower left running.
    pub fn lend_mut(&mut self) -> io::Result<crate::Lent<'_, crate::Exclusive>> {
        crate::loan::lend(&self.inner, MODE_EXCLUSIVE)
    }

    /// Move the sandbox to the process on the other end of `to`. Consumes
    /// `self`: after this, this process cannot touch the sandbox, and the
    /// receiver's [`Sandbox::recv`] or [`AnySandbox::recv`] owns it.
    pub fn send(self, to: &UnixStream) -> io::Result<()> {
        send_inner(self.inner, to)
    }

    /// Receive a sandbox moved with [`send`](Sandbox::send). Fails if the
    /// sender's policy type differs from `P`; in that case the sandbox is
    /// dropped. Use [`AnySandbox::recv`] to keep it and inspect the policy.
    pub fn recv(from: &UnixStream) -> io::Result<Self> {
        AnySandbox::recv(from)?.downcast::<P>().map_err(|any| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sandbox policy is {}, expected {}",
                    any.policy(),
                    fingerprint::<P>()
                ),
            )
        })
    }
}

pub(crate) fn send_inner(mut inner: Inner, to: &UnixStream) -> io::Result<()> {
    let uid = inner.uid.to_string();
    let payload = [inner.tag.as_bytes(), inner.id.as_bytes(), uid.as_bytes()];
    let ctl = inner
        .ctl
        .get_mut()
        .map_err(|_| poisoned())?
        .take()
        .ok_or_else(gone)?;
    let fds = [
        ctl.as_raw_fd(),
        inner.pidfd.as_raw_fd(),
        inner.cgroup_dir.as_raw_fd(),
    ];
    if let Err(e) = wire::send(to, wire::MOVE, &payload, &fds) {
        // Still ours: put the channel back so Drop tears it down.
        *inner.ctl.get_mut().map_err(|_| poisoned())? = Some(ctl);
        return Err(e);
    }
    forksafe::unregister(ctl.as_raw_fd());
    inner.armed = false;
    if let Ok(dup) = inner.pidfd.try_clone() {
        if let Ok(mut v) = MOVED.lock() {
            v.push(dup);
        }
    }
    Ok(())
}

/// A received sandbox whose policy type isn't named yet, like `Box<dyn Any>`.
pub struct AnySandbox {
    inner: Inner,
}

impl std::fmt::Debug for AnySandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnySandbox")
            .field("id", &self.inner.id)
            .field("policy", &self.inner.tag)
            .finish()
    }
}

impl AnySandbox {
    /// Receive a sandbox moved with [`Sandbox::send`]. This process owns it
    /// from here on.
    pub fn recv(from: &UnixStream) -> io::Result<Self> {
        let (fields, fds) = wire::recv(from, wire::MOVE, 3)?;
        let mut it = fds.into_iter();
        let (ctl, pidfd, cgroup_dir) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
        if fields.len() != 3 {
            return Err(bad("bad sandbox message"));
        }
        let id = String::from_utf8_lossy(&fields[1]).into_owned();
        if !valid_id(&id) {
            return Err(bad("bad sandbox id"));
        }
        let uid: u32 = String::from_utf8_lossy(&fields[2])
            .parse()
            .map_err(|_| bad("bad uid"))?;
        // Paths come from our own roots, never from the message, and the
        // handles must be what they claim: the cgroup fd is that directory,
        // the pidfd is a pidfd.
        let cgroup = cgroup_root().join(&id);
        let workdir = work_root().join(&id);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        sys::cvt(unsafe { libc::fstat(cgroup_dir.as_raw_fd(), &mut st) })?;
        let m = fs::metadata(&cgroup)?;
        if st.st_ino != m.ino() || st.st_dev != m.dev() {
            return Err(bad("cgroup handle does not match the sandbox id"));
        }
        let link = fs::read_link(format!("/proc/self/fd/{}", pidfd.as_raw_fd()))?;
        if link.as_os_str() != "anon_inode:[pidfd]" {
            return Err(bad("process handle is not a pidfd"));
        }
        forksafe::register(ctl.as_raw_fd());
        let inner = Inner {
            tag: String::from_utf8_lossy(&fields[0]).into_owned(),
            id,
            cgroup,
            workdir,
            ctl: Mutex::new(Some(ctl)),
            pidfd,
            cgroup_dir,
            uid,
            armed: true,
            pid: unsafe { libc::getpid() },
        };
        Ok(AnySandbox { inner })
    }

    /// The sender's policy fingerprint.
    pub fn policy(&self) -> &str {
        &self.inner.tag
    }

    pub fn id(&self) -> &str {
        &self.inner.id
    }

    pub(crate) fn into_inner(self) -> Inner {
        self.inner
    }

    /// Name the policy type. Returns `self` back if it doesn't match.
    #[allow(clippy::result_large_err)] // mirrors Box<dyn Any>::downcast
    pub fn downcast<P: Policy>(self) -> Result<Sandbox<P>, AnySandbox> {
        if self.inner.tag == fingerprint::<P>() {
            Ok(Sandbox {
                inner: self.inner,
                _p: PhantomData,
            })
        } else {
            Err(self)
        }
    }
}

pub(crate) fn poisoned() -> io::Error {
    io::Error::other("sandbox lock poisoned")
}

pub(crate) fn gone() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "sandbox channel closed: the loan was revoked or the owner dropped it",
    )
}

/// Map channel errors to one clear message.
pub(crate) fn chan_err(e: io::Error) -> io::Error {
    match e.raw_os_error() {
        Some(libc::EPIPE) | Some(libc::ECONNRESET) | Some(libc::ENOTCONN) => gone(),
        _ => e,
    }
}

pub(crate) fn parse_u64(b: &[u8]) -> u64 {
    std::str::from_utf8(b)
        .ok()
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

pub(crate) fn cpu_usec(b: &[u8]) -> u64 {
    let text = String::from_utf8_lossy(b);
    text.lines()
        .find_map(|l| l.strip_prefix("usage_usec "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// Send one request and wait for one reply on a channel.
pub(crate) fn request(fd: RawFd, msg: &[u8], fds: &[RawFd], reply: &mut [u8]) -> io::Result<usize> {
    sys::send_msg(fd, msg, fds).map_err(chan_err)?;
    recv_reply(fd, reply)
}

pub(crate) fn recv_reply(fd: RawFd, reply: &mut [u8]) -> io::Result<usize> {
    let mut rfds = [-1; 4];
    let (n, nfds) = sys::recv_msg(fd, reply, &mut rfds).map_err(chan_err)?;
    for f in &rfds[..nfds] {
        unsafe { libc::close(*f) };
    }
    if n == 0 {
        return Err(gone());
    }
    if reply[0] == ERR {
        return Err(io::Error::from_raw_os_error(i32_le(&reply[1..n])));
    }
    Ok(n)
}

/// Run a command over a channel with exec rights: pipes for output, then
/// the started and exited replies.
/// The EXEC request for `argv`.
pub(crate) fn exec_msg<S: AsRef<OsStr>>(argv: &[S]) -> io::Result<Vec<u8>> {
    if argv.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty argv"));
    }
    let mut msg = vec![EXEC];
    for a in argv {
        let b = a.as_ref().as_bytes();
        if b.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NUL in argument",
            ));
        }
        msg.extend_from_slice(b);
        msg.push(0);
    }
    if msg.len() > MAX_MSG {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "argv too long"));
    }
    Ok(msg)
}

pub(crate) fn run_on<S: AsRef<OsStr>>(fd: RawFd, argv: &[S]) -> io::Result<Output> {
    let msg = exec_msg(argv)?;
    let stdin = fs::File::open("/dev/null")?;
    let (out_r, out_w) = sys::pipe()?;
    let (err_r, err_w) = sys::pipe()?;
    let mut reply = [0u8; 64];
    let n = request(
        fd,
        &msg,
        &[stdin.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()],
        &mut reply,
    )?;
    drop((stdin, out_w, err_w));
    if n < 5 || reply[0] != STARTED {
        return Err(io::Error::other("unexpected reply to exec"));
    }
    let (status, stdout, stderr) = collect(fd, out_r, err_r)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Read both pipes and wait for the EXITED reply, together. The reply is
/// always consumed, so it can't be mistaken for the answer to a later
/// request. Once the command exits, output still arriving within 200 ms is
/// kept; a process it left running that holds the pipes open doesn't block.
fn collect(ctl: RawFd, out: OwnedFd, err: OwnedFd) -> io::Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut files = [Some(fs::File::from(out)), Some(fs::File::from(err))];
    let mut bufs = [Vec::new(), Vec::new()];
    let mut chunk = [0u8; 8192];
    let mut status: Option<i32> = None;
    let mut deadline = Instant::now();
    loop {
        let open = files.iter().any(Option::is_some);
        if status.is_some() && (!open || Instant::now() >= deadline) {
            break;
        }
        let fd_of = |f: &Option<fs::File>| f.as_ref().map_or(-1, |f| f.as_fd().as_raw_fd());
        let mut pfds = [
            libc::pollfd {
                fd: fd_of(&files[0]),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: fd_of(&files[1]),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if status.is_none() { ctl } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let timeout = match status {
            Some(_) => deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as i32,
            None => -1,
        };
        if unsafe { libc::poll(pfds.as_mut_ptr(), 3, timeout) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        for i in 0..2 {
            if pfds[i].revents == 0 {
                continue;
            }
            if let Some(f) = files[i].as_mut() {
                match f.read(&mut chunk) {
                    Ok(n) if n > 0 => bufs[i].extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    _ => files[i] = None,
                }
            }
        }
        if pfds[2].revents != 0 {
            let mut reply = [0u8; 64];
            let n = recv_reply(ctl, &mut reply)?;
            if n >= 5 && reply[0] == EXITED {
                let ws = i32_le(&reply[1..]);
                status = Some(if libc::WIFEXITED(ws) {
                    libc::WEXITSTATUS(ws)
                } else {
                    128 + libc::WTERMSIG(ws)
                });
                deadline = Instant::now() + Duration::from_millis(200);
            }
        }
    }
    let [a, b] = bufs;
    Ok((status.unwrap_or(-1), a, b))
}

/// Remove cgroups and workdirs left by owners that were SIGKILLed: the
/// sandboxes died with them, but nobody was left to rmdir. Only touches
/// empty cgroups, and workdirs without a cgroup, older than a minute. Returns how many were removed.
pub fn gc() -> io::Result<usize> {
    let mut removed = 0;
    let old = |e: &fs::DirEntry| {
        e.metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|d| d > Duration::from_secs(60))
    };
    // Workdirs whose cgroup is already gone.
    if let Ok(entries) = fs::read_dir(work_root()) {
        for e in entries.flatten() {
            if old(&e)
                && !e.file_name().to_string_lossy().starts_with('.')
                && !cgroup_root().join(e.file_name()).exists()
                && fs::remove_dir_all(e.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    // Workspace layers whose cgroup is already gone.
    if let Ok(entries) = fs::read_dir(work_root().join(".layers")) {
        for e in entries.flatten() {
            if old(&e)
                && !cgroup_root().join(e.file_name()).exists()
                && fs::remove_dir_all(e.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    // uid reservations whose sandbox is gone.
    if let Ok(entries) = fs::read_dir(work_root().join(".uids")) {
        for e in entries.flatten() {
            let id = fs::read_to_string(e.path()).unwrap_or_default();
            let live = valid_id(&id)
                && (cgroup_root().join(&id).exists() || work_root().join(&id).exists());
            if old(&e) && !live && fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
    }
    let Ok(entries) = fs::read_dir(cgroup_root()) else {
        return Ok(removed);
    };
    for e in entries.flatten() {
        let path = e.path();
        if !path.is_dir() {
            continue;
        }
        let events = fs::read_to_string(path.join("cgroup.events")).unwrap_or_default();
        if events.contains("populated 0") && old(&e) && remove_cgroup(&path, Duration::ZERO) {
            let _ = fs::remove_dir_all(work_root().join(e.file_name()));
            removed += 1;
        }
    }
    Ok(removed)
}
