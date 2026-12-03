//! The zygote: a small, single-threaded process that forks sandbox inits.
//!
//! Forking init straight from the owner copies the owner's page tables,
//! sends TLB-shootdown IPIs to every CPU running an owner thread, and leaves
//! init COW-sharing the owner's heap for its whole life, so every owner
//! write after that is a page copy. The cost grows with the owner. Instead
//! the owner execs its own binary once as a zygote (an `.init_array` hook
//! catches the exec before `main`) and asks it, over a socket, to fork each
//! init. The zygote is tiny and has one thread, so its forks are cheap and
//! don't depend on the owner's size.
//!
//! Ownership doesn't change: the owner makes the socket pair and keeps the
//! owner end; the zygote only forks and hands back a pidfd. The zygote
//! exits when the owner closes its channel, which happens when the owner
//! process dies.
//!
//! The hook has to live in the main executable. When pbas is loaded as a
//! shared library it isn't, and creation falls back to forking from the
//! owner. `PBAS_FORK_INIT=1` forces that fallback.

use crate::init::{self, InitCfg};
use crate::proto::{i32_le, MAX_MSG};
use crate::sys;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

const ENV_KEY: &CStr = c"PBAS_ZYGOTE_V1";
const ENV_TRIGGER: &CStr = c"PBAS_ZYGOTE_V1=1";
/// The zygote's channel to the owner.
const ZCTL: RawFd = 3;
const MAX_ZYGOTES: usize = 4;

#[used]
#[link_section = ".init_array"]
static HOOK: extern "C" fn() = hook;

extern "C" fn hook() {
    if unsafe { libc::getenv(ENV_KEY.as_ptr()) }.is_null() {
        return;
    }
    serve()
}

// ---------------------------------------------------------------- zygote

fn serve() -> ! {
    unsafe {
        // Inits are reaped by the kernel; the owner watches them by pidfd.
        libc::signal(libc::SIGCHLD, libc::SIG_IGN);
        libc::prctl(libc::PR_SET_NAME, c"pbas-zygote".as_ptr());
    }
    let mut buf = vec![0u8; MAX_MSG];
    loop {
        let mut fds = [-1; 4];
        let (n, nfds) = match sys::recv_msg(ZCTL, &mut buf, &mut fds) {
            Ok((n, nfds)) if n > 0 => (n, nfds),
            // EOF: the owner is gone.
            _ => unsafe { libc::_exit(0) },
        };
        let (rc, pidfd) = if (nfds == 2 || nfds == 3) && n >= 8 {
            let mount = if nfds == 3 { fds[2] } else { -1 };
            match fork_init(&buf[..n], fds[0], fds[1], mount) {
                Ok((pid, pidfd)) => (pid, Some(pidfd)),
                Err(e) => (-e.raw_os_error().unwrap_or(libc::EIO), None),
            }
        } else {
            (-libc::EINVAL, None)
        };
        for fd in fds.iter().take(nfds) {
            unsafe { libc::close(*fd) };
        }
        let sent: &[RawFd] = match &pidfd {
            Some(p) => &[p.as_raw_fd()],
            None => &[],
        };
        if sys::send_msg(ZCTL, &rc.to_le_bytes(), sent).is_err() {
            unsafe { libc::_exit(0) };
        }
    }
}

/// Decode one request and fork its init into the namespaces and cgroup.
fn fork_init(req: &[u8], ctl: RawFd, cgroup: RawFd, mount: RawFd) -> io::Result<(i32, OwnedFd)> {
    let flags = u64::from_le_bytes(req[..8].try_into().unwrap_or_default());
    let allowed = (libc::CLONE_NEWPID
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWNET) as u64;
    if flags & !allowed != 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut fields = req[8..].split(|b| *b == 0);
    let mut next = || fields.next().unwrap_or(&[]);
    let uid: u32 = std::str::from_utf8(next())
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let landlock = next() == b"1";
    let rootfs = next() == b"1";
    let seccomp: u8 = std::str::from_utf8(next())
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let workdir = CString::new(next())?;
    let hostname = next().to_vec();
    let mut env = Vec::new();
    loop {
        let f = next();
        if f.is_empty() {
            break;
        }
        env.push(CString::new(f)?);
    }
    let mut envp: Vec<*const libc::c_char> = env.iter().map(|c| c.as_ptr()).collect();
    envp.push(ptr::null());
    let cfg = InitCfg {
        ctl,
        cgroup,
        uid,
        workdir: &workdir,
        landlock,
        rootfs,
        seccomp,
        envp: &envp,
        hostname: &hostname,
        mount,
    };
    let mut pidfd: RawFd = -1;
    let pid = unsafe { sys::clone3(flags, Some(cgroup), Some(&mut pidfd))? };
    if pid == 0 {
        init::run(&cfg);
    }
    Ok((pid, unsafe { OwnedFd::from_raw_fd(pidfd) }))
}

/// The request for one init: clone flags, then NUL-separated fields.
pub(crate) fn encode(
    flags: u64,
    uid: u32,
    landlock: bool,
    rootfs: bool,
    seccomp: u8,
    workdir: &CStr,
    hostname: &[u8],
    env: &[CString],
) -> Vec<u8> {
    let mut m = flags.to_le_bytes().to_vec();
    let uid = uid.to_string();
    let seccomp = seccomp.to_string();
    let fields: [&[u8]; 6] = [
        uid.as_bytes(),
        if landlock { b"1" } else { b"0" },
        if rootfs { b"1" } else { b"0" },
        seccomp.as_bytes(),
        workdir.to_bytes(),
        hostname,
    ];
    for f in fields.into_iter().chain(env.iter().map(|e| e.to_bytes())) {
        m.extend_from_slice(f);
        m.push(0);
    }
    m
}

// ----------------------------------------------------------------- owner

struct Slot {
    ctl: Option<OwnedFd>,
    broken: bool,
}

#[allow(clippy::declare_interior_mutable_const)]
const IDLE: Mutex<Slot> = Mutex::new(Slot {
    ctl: None,
    broken: false,
});
static SLOTS: [Mutex<Slot>; MAX_ZYGOTES] = [IDLE; MAX_ZYGOTES];
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// Whether this process can run a zygote: the hook is in the main
/// executable. Checked once.
fn available() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        use std::os::unix::fs::MetadataExt;
        if std::env::var_os("PBAS_FORK_INIT").is_some() {
            return false;
        }
        let at = std::hint::black_box(&HOOK as *const _ as usize);
        let Ok(exe) = std::fs::metadata("/proc/self/exe") else {
            return false;
        };
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
        maps.lines().any(|l| {
            let mut p = l.split_whitespace();
            let (lo, hi) = p
                .next()
                .and_then(|r| r.split_once('-'))
                .unwrap_or(("0", "0"));
            let inode: u64 = p.nth(3).and_then(|i| i.parse().ok()).unwrap_or(0);
            let lo = usize::from_str_radix(lo, 16).unwrap_or(0);
            let hi = usize::from_str_radix(hi, 16).unwrap_or(0);
            lo <= at && at < hi && inode == exe.ino()
        })
    })
}

/// Ask a zygote to fork an init. `None` means no zygote can serve this
/// process, and the caller should fork init itself.
pub(crate) fn spawn(
    req: &[u8],
    ctl: RawFd,
    cgroup: RawFd,
    mount: Option<RawFd>,
) -> Option<io::Result<(libc::pid_t, OwnedFd)>> {
    if !available() {
        return None;
    }
    let max = std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(1, MAX_ZYGOTES);
    // Prefer an idle zygote; start another only when all running ones are
    // busy, so a single-threaded owner keeps exactly one.
    for slot in SLOTS.iter().take(max) {
        if let Ok(mut s) = slot.try_lock() {
            if s.ctl.is_some() || !s.broken {
                return ask(&mut s, req, ctl, cgroup, mount);
            }
        }
    }
    let i = NEXT.fetch_add(1, Ordering::Relaxed) % max;
    let mut s = SLOTS[i].lock().ok()?;
    ask(&mut s, req, ctl, cgroup, mount)
}

fn ask(
    s: &mut Slot,
    req: &[u8],
    ctl: RawFd,
    cgroup: RawFd,
    mount: Option<RawFd>,
) -> Option<io::Result<(libc::pid_t, OwnedFd)>> {
    if s.ctl.is_none() {
        if s.broken {
            return None;
        }
        match start() {
            Ok(fd) => s.ctl = Some(fd),
            Err(_) => {
                s.broken = true;
                return None;
            }
        }
    }
    let z = s.ctl.as_ref()?.as_raw_fd();
    let mut buf = [0u8; 8];
    let mut fds = [-1; 4];
    let reply = sys::send_msg(
        z,
        req,
        &[ctl, cgroup, mount.unwrap_or(-1)][..if mount.is_some() { 3 } else { 2 }],
    )
    .and_then(|_| sys::recv_msg(z, &mut buf, &mut fds));
    match reply {
        Ok((n, nfds)) if n >= 4 => {
            let rc = i32_le(&buf);
            if rc > 0 && nfds == 1 {
                Some(Ok((rc, unsafe { OwnedFd::from_raw_fd(fds[0]) })))
            } else {
                for fd in fds.iter().take(nfds) {
                    unsafe { libc::close(*fd) };
                }
                Some(Err(io::Error::from_raw_os_error(if rc < 0 {
                    -rc
                } else {
                    libc::EIO
                })))
            }
        }
        // The zygote died: forget it and let the caller fork this one.
        _ => {
            s.ctl = None;
            s.broken = true;
            None
        }
    }
}

struct StartArgs {
    zygote_end: RawFd,
    exe: RawFd,
    argv: [*const libc::c_char; 2],
    envp: [*const libc::c_char; 2],
}

/// Exec this process's own binary as a zygote. The clone shares memory and
/// suspends us until the exec (CLONE_VM | CLONE_VFORK), so nothing is
/// copied.
fn start() -> io::Result<OwnedFd> {
    let (owner_end, zygote_end) = sys::seqpacket_pair()?;
    let exe = unsafe { libc::open(c"/proc/self/exe".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if exe < 0 {
        return Err(io::Error::last_os_error());
    }
    let exe = unsafe { OwnedFd::from_raw_fd(exe) };
    let mut args = StartArgs {
        zygote_end: zygote_end.as_raw_fd(),
        exe: exe.as_raw_fd(),
        argv: [c"pbas-zygote".as_ptr(), ptr::null()],
        envp: [ENV_TRIGGER.as_ptr(), ptr::null()],
    };
    let mut stack = vec![0u8; 64 * 1024];
    let pid = unsafe {
        let top = (stack.as_mut_ptr().add(stack.len()) as usize & !15) as *mut libc::c_void;
        libc::clone(
            start_child,
            top,
            libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD,
            &mut args as *mut StartArgs as *mut libc::c_void,
        )
    };
    drop(stack);
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    // The exec failed if the child already exited (127).
    let mut st = 0;
    if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } == pid {
        return Err(io::Error::other("zygote exec failed"));
    }
    Ok(owner_end)
}

/// Runs in our memory until execveat: no allocation, no locks.
extern "C" fn start_child(arg: *mut libc::c_void) -> libc::c_int {
    unsafe {
        let a = &*(arg as *const StartArgs);
        let hz = libc::fcntl(a.zygote_end, libc::F_DUPFD, 64);
        let he = libc::fcntl(a.exe, libc::F_DUPFD, 64);
        if hz < 0 || he < 0 {
            libc::_exit(127);
        }
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null >= 0 {
            for fd in 0..3 {
                libc::dup2(null, fd);
            }
        }
        libc::dup2(hz, ZCTL);
        libc::dup3(he, 4, libc::O_CLOEXEC);
        libc::syscall(libc::SYS_close_range, 5u32, u32::MAX, 0u32);
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::sigprocmask(libc::SIG_SETMASK, &empty, ptr::null_mut());
        libc::syscall(
            libc::SYS_execveat,
            4,
            c"".as_ptr(),
            a.argv.as_ptr(),
            a.envp.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
        libc::_exit(127)
    }
}
