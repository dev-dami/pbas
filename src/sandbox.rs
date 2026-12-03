//! The owned sandbox.

use crate::init::{self, InitCfg};
use crate::policy::{fingerprint, FsMode, NetMode, Policy};
use crate::proto::*;
use crate::sys;
use crate::wire;
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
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
    /// False once ownership left this process.
    pub(crate) armed: bool,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // 1. Close the owner channel: init sees EOF and exits, and the
        //    kernel kills every process in its pid namespace.
        drop(self.ctl.get_mut().map(|c| c.take()).unwrap_or(None));
        // 2. Belt and braces: kill the whole cgroup.
        let _ = fs::write(self.cgroup.join("cgroup.kill"), "1");
        // 3. Reap init if it is our child, then free the cgroup and workdir.
        sys::wait_readable(self.pidfd.as_raw_fd(), 2000);
        reap(self.pidfd.as_raw_fd(), false);
        remove_cgroup(&self.cgroup, Duration::from_secs(2));
        let _ = fs::remove_dir_all(&self.workdir);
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
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn reap(pidfd: RawFd, nohang: bool) -> bool {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | if nohang { libc::WNOHANG } else { 0 };
    let r = unsafe { libc::waitid(libc::P_PIDFD, pidfd as libc::id_t, &mut info, flags) };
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

fn work_root() -> PathBuf {
    std::env::var_os("PBAS_WORK_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/tmp/pbas".into())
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

fn make_cgroup<P: Policy>(id: &str) -> io::Result<(PathBuf, OwnedFd)> {
    let root = cgroup_root();
    if !root.exists() {
        fs::create_dir_all(&root)?;
    }
    if let Some(parent) = root.parent() {
        let _ = fs::write(parent.join("cgroup.subtree_control"), "+memory +pids +cpu");
    }
    let _ = fs::write(root.join("cgroup.subtree_control"), "+memory +pids +cpu");
    let path = root.join(id);
    fs::create_dir(&path)?;
    let setup = || -> io::Result<()> {
        fs::write(path.join("memory.max"), P::MEMORY_MAX.to_string())?;
        let _ = fs::write(path.join("memory.swap.max"), "0");
        fs::write(path.join("pids.max"), P::PIDS_MAX.to_string())?;
        fs::write(
            path.join("cpu.max"),
            format!("{} 100000", (P::CPU_MAX * 100_000.0).max(1000.0) as u64),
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
        reap_moved();
        let id = new_id(name)?;
        let (cgroup, cgroup_dir) = make_cgroup::<P>(&id)?;
        let workdir = work_root().join(&id);
        let fail = |e: io::Error, cgroup: &Path, workdir: &Path| {
            let _ = fs::remove_dir(cgroup);
            let _ = fs::remove_dir_all(workdir);
            e
        };
        let prep = || -> io::Result<()> {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o711)
                .create(work_root())?;
            fs::DirBuilder::new().mode(0o700).create(&workdir)?;
            let c = CString::new(workdir.as_os_str().as_bytes())?;
            sys::cvt(unsafe { libc::chown(c.as_ptr(), P::UID, P::UID) })?;
            Ok(())
        };
        if let Err(e) = prep() {
            return Err(fail(e, &cgroup, &workdir));
        }
        match Self::start(&id, &cgroup_dir, &workdir) {
            Ok((ctl, pidfd, pid)) => {
                let inner = Inner {
                    id,
                    tag: fingerprint::<P>(),
                    ctl: Mutex::new(Some(ctl)),
                    pidfd,
                    cgroup_dir,
                    cgroup,
                    workdir,
                    armed: true,
                };
                let sb = Sandbox {
                    inner,
                    _p: PhantomData,
                };
                sb.verify(pid)?;
                Ok(sb)
            }
            Err(e) => Err(fail(e, &cgroup, &workdir)),
        }
    }

    fn start(
        id: &str,
        cgroup_dir: &OwnedFd,
        workdir: &Path,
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
        .map(|s| CString::new(s).expect("no NUL in env"))
        .collect();
        let mut envp: Vec<*const libc::c_char> = env.iter().map(|c| c.as_ptr()).collect();
        envp.push(std::ptr::null());
        let cfg = InitCfg {
            ctl: init_end.as_raw_fd(),
            cgroup: cgroup_dir.as_raw_fd(),
            uid: P::UID,
            workdir: &wd,
            landlock: <P::Fs as FsMode>::LANDLOCK,
            envp: &envp,
            hostname: b"pbas",
        };
        let mut flags =
            (libc::CLONE_NEWPID | libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS)
                as u64;
        if <P::Net as NetMode>::NEW_NETNS {
            flags |= libc::CLONE_NEWNET as u64;
        }
        let mut pidfd: RawFd = -1;
        let pid = unsafe { sys::clone3(flags, Some(cgroup_dir.as_raw_fd()), Some(&mut pidfd))? };
        if pid == 0 {
            init::run(&cfg);
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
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

    /// Trust, then verify: check the kernel built what the type promises.
    fn verify(&self, pid: libc::pid_t) -> io::Result<()> {
        let ns = |p: &str| fs::metadata(p).map(|m| m.ino());
        for (kind, must_differ) in [
            ("pid", true),
            ("mnt", true),
            ("net", <P::Net as NetMode>::NEW_NETNS),
        ] {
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

    /// Run a command to completion. Needs `&mut self`: only the owner, or the
    /// one exclusive borrower, can run things.
    pub fn run<S: AsRef<OsStr>>(&mut self, argv: &[S]) -> io::Result<Output> {
        let ctl = self.inner.ctl.get_mut().map_err(|_| poisoned())?;
        let fd = ctl.as_ref().ok_or_else(gone)?;
        run_on(fd.as_raw_fd(), argv)
    }

    /// Read memory, pids and CPU use. Needs only `&self`.
    pub fn stats(&self) -> io::Result<Stats> {
        let mut s = Stats::default();
        let mut buf = [0u8; 256];
        let dir = self.inner.cgroup_dir.as_raw_fd();
        let n = sys::read_at(dir, b"memory.current\0", &mut buf)?;
        s.memory_bytes = parse_u64(&buf[..n]);
        let n = sys::read_at(dir, b"pids.current\0", &mut buf)?;
        s.pids = parse_u64(&buf[..n]);
        let n = sys::read_at(dir, b"cpu.stat\0", &mut buf)?;
        s.cpu_usec = cpu_usec(&buf[..n]);
        Ok(s)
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

fn send_inner(mut inner: Inner, to: &UnixStream) -> io::Result<()> {
    let payload = [
        inner.tag.as_bytes(),
        inner.id.as_bytes(),
        inner.cgroup.as_os_str().as_bytes(),
        inner.workdir.as_os_str().as_bytes(),
    ];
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
        if fields.len() != 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad sandbox message",
            ));
        }
        let s = |b: &Vec<u8>| String::from_utf8_lossy(b).into_owned();
        let p = |b: &Vec<u8>| PathBuf::from(OsStr::from_bytes(b));
        let inner = Inner {
            tag: s(&fields[0]),
            id: s(&fields[1]),
            cgroup: p(&fields[2]),
            workdir: p(&fields[3]),
            ctl: Mutex::new(Some(ctl)),
            pidfd,
            cgroup_dir,
            armed: true,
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

    /// Name the policy type. Returns `self` back if it doesn't match.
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

fn recv_reply(fd: RawFd, reply: &mut [u8]) -> io::Result<usize> {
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
pub(crate) fn run_on<S: AsRef<OsStr>>(fd: RawFd, argv: &[S]) -> io::Result<Output> {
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
    let (stdout, stderr) = drain(out_r, err_r)?;
    loop {
        let n = recv_reply(fd, &mut reply)?;
        if n >= 5 && reply[0] == EXITED {
            let ws = i32_le(&reply[1..]);
            let status = if libc::WIFEXITED(ws) {
                libc::WEXITSTATUS(ws)
            } else {
                128 + libc::WTERMSIG(ws)
            };
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
    }
}

/// Read two pipes to EOF without deadlocking on either.
fn drain(out: OwnedFd, err: OwnedFd) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut files = [Some(fs::File::from(out)), Some(fs::File::from(err))];
    let mut bufs = [Vec::new(), Vec::new()];
    let mut chunk = [0u8; 8192];
    while files.iter().any(Option::is_some) {
        let mut pfds: Vec<libc::pollfd> = files
            .iter()
            .map(|f| libc::pollfd {
                fd: f.as_ref().map_or(-1, |f| f.as_fd().as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        if unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) } < 0 {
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
                    Ok(0) => files[i] = None,
                    Ok(n) => bufs[i].extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }
    let [a, b] = bufs;
    Ok((a, b))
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
                && !cgroup_root().join(e.file_name()).exists()
                && fs::remove_dir_all(e.path()).is_ok()
            {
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
