//! The sandbox's pid 1.
//!
//! Runs in the child of a raw `clone3`, inside the new namespaces and cgroup.
//! It never execs: it brokers the control channels, starts commands and reaps
//! them. Because the parent may be multi-threaded, nothing here allocates,
//! locks or panics. All memory it needs was prepared before the clone, and
//! process creation uses raw `clone3`, not glibc's `fork`, which takes locks.
//!
//! Ownership is the owner channel: when every copy of the owner's end is
//! closed (drop, exit, SIGKILL), `recvmsg` sees EOF and init exits. Init is
//! pid 1 of the namespace, so the kernel then kills every process in it.

use crate::proto::*;
use crate::sys;
use std::ffi::CStr;
use std::os::fd::RawFd;
use std::ptr;

/// Everything init needs, built by the owner before the clone. Init only
/// reads it.
pub struct InitCfg<'a> {
    pub ctl: RawFd,
    pub cgroup: RawFd,
    pub uid: u32,
    pub workdir: &'a CStr,
    pub landlock: bool,
    /// Pivot into a private root filesystem (see `rootfs`).
    pub rootfs: bool,
    /// Flags for `seccomp::install`.
    pub seccomp: u8,
    /// NULL-terminated `KEY=VALUE` pointers for commands.
    pub envp: &'a [*const libc::c_char],
    pub hostname: &'a [u8],
    /// A detached workspace mount to put on the workdir, or -1.
    pub mount: RawFd,
}

const CTL: RawFd = 3;
const CGROUP: RawFd = 4;
const MOUNT: RawFd = 5;
const PATH_DIRS: [&[u8]; 3] = [b"/usr/local/bin", b"/usr/bin", b"/bin"];

static mut BUF: [u8; MAX_MSG] = [0; MAX_MSG];
static mut ARGV: [*const libc::c_char; 257] = [ptr::null(); 257];
static mut PATHBUF: [u8; 4096] = [0; 4096];

#[derive(Clone, Copy)]
struct Slot {
    fd: RawFd,
    mode: u8,
    /// A loan's own child cgroup, so revoking it can kill everything the
    /// borrower started, however it was detached. -1 for the owner.
    cg: RawFd,
    /// The loan ended but its cgroup is not removed yet.
    pending: bool,
    /// Which loan holds the slot, so a stale guard can't revoke a newer
    /// loan that reused it.
    gen: u32,
}

const EMPTY: Slot = Slot {
    fd: -1,
    mode: 0,
    cg: -1,
    pending: false,
    gen: 0,
};

/// Set when a reply could not be sent without blocking. Init never blocks
/// on a peer: a borrower that stops reading loses its loan.
static mut STALLED: bool = false;

/// "l1".."l15", NUL-terminated: the child cgroup of loan slot j.
fn loan_cg(j: usize) -> [u8; 4] {
    if j < 10 {
        [b'l', b'0' + j as u8, 0, 0]
    } else {
        [b'l', b'1', b'0' + (j - 10) as u8, 0]
    }
}

unsafe fn rmdir_pending(slots: &mut [Slot; MAX_SLOTS]) {
    for (j, s) in slots.iter_mut().enumerate() {
        if s.pending
            && libc::unlinkat(CGROUP, loan_cg(j).as_ptr() as *const _, libc::AT_REMOVEDIR) == 0
        {
            s.pending = false;
        }
    }
}

#[derive(Clone, Copy)]
struct Child {
    pid: libc::pid_t,
    slot: usize,
}

fn fail(stage: i32) -> ! {
    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let mut m = [ERR, 0, 0, 0, 0, 0, 0, 0, 0];
    m[1..5].copy_from_slice(&e.to_le_bytes());
    m[5..9].copy_from_slice(&stage.to_le_bytes());
    let _ = sys::send_msg(CTL, &m, &[]);
    unsafe { libc::_exit(1) }
}

fn send(fd: RawFd, m: &[u8]) {
    if sys::send_msg_flags(fd, m, &[], libc::MSG_DONTWAIT).is_err() {
        unsafe { STALLED = true };
    }
}

fn reply(fd: RawFd, tag: u8, v: i32) {
    let mut m = [tag, 0, 0, 0, 0];
    m[1..5].copy_from_slice(&v.to_le_bytes());
    send(fd, &m);
}

/// Pin the two inherited fds at 3 and 4, put /dev/null on 0-2 and close the
/// rest, including every fd the parent process had open.
unsafe fn settle_fds(cfg: &InitCfg) {
    let hc = libc::fcntl(cfg.ctl, libc::F_DUPFD, 64);
    let hg = libc::fcntl(cfg.cgroup, libc::F_DUPFD, 64);
    let hm = if cfg.mount >= 0 {
        libc::fcntl(cfg.mount, libc::F_DUPFD, 64)
    } else {
        0
    };
    if hc < 0 || hg < 0 || hm < 0 {
        libc::_exit(1);
    }
    let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
    if null >= 0 {
        for fd in 0..3 {
            libc::dup2(null, fd);
        }
    }
    libc::dup2(hc, CTL);
    libc::dup2(hg, CGROUP);
    let keep = if cfg.mount >= 0 {
        libc::dup2(hm, MOUNT);
        MOUNT + 1
    } else {
        MOUNT
    };
    libc::syscall(libc::SYS_close_range, keep as u32, u32::MAX, 0u32);
    // Drop the parent's signal handlers and mask: a signal sent to init
    // must not run owner code inside the sandbox.
    let mut empty: libc::sigset_t = std::mem::zeroed();
    libc::sigemptyset(&mut empty);
    libc::sigprocmask(libc::SIG_SETMASK, &empty, ptr::null_mut());
    for sig in 1..32 {
        libc::signal(sig, libc::SIG_DFL);
    }
}

pub fn run(cfg: &InitCfg) -> ! {
    unsafe {
        settle_fds(cfg);
        libc::prctl(libc::PR_SET_NAME, c"pbas-init".as_ptr());

        // Mounts stay inside this namespace; /proc shows only this pid ns.
        if libc::mount(
            ptr::null(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        ) != 0
        {
            fail(1);
        }
        let pf = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        // With a private root, /proc is mounted in the new root instead.
        if !cfg.rootfs
            && libc::mount(
                c"proc".as_ptr(),
                c"/proc".as_ptr(),
                c"proc".as_ptr(),
                pf,
                ptr::null(),
            ) != 0
        {
            fail(2);
        }
        libc::sethostname(cfg.hostname.as_ptr() as *const _, cfg.hostname.len());

        // A workspace: the owner built the overlay; put it on the workdir.
        // Before the Landlock ruleset, so its rules name the overlay.
        if cfg.mount >= 0 {
            if libc::syscall(
                libc::SYS_move_mount,
                MOUNT,
                c"".as_ptr(),
                libc::AT_FDCWD,
                cfg.workdir.as_ptr(),
                crate::layer::MOVE_MOUNT_F_EMPTY_PATH,
            ) != 0
            {
                fail(5);
            }
            libc::close(MOUNT);
        }

        // The private root: after the overlay, so the root carries it, and
        // before Landlock, so the rules name paths in the new root.
        if cfg.rootfs && !crate::rootfs::enter(cfg.workdir) {
            fail(6);
        }

        let ruleset = if cfg.landlock {
            match crate::landlock::ruleset(cfg.workdir, cfg.rootfs) {
                Some(fd) => fd,
                None => fail(3),
            }
        } else {
            -1
        };

        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGCHLD);
        libc::sigprocmask(libc::SIG_BLOCK, &mask, ptr::null_mut());
        let sfd = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if sfd < 0 {
            fail(4);
        }

        let mut slots = [EMPTY; MAX_SLOTS];
        slots[0] = Slot {
            fd: CTL,
            mode: MODE_OWNER,
            cg: -1,
            pending: false,
            gen: 0,
        };
        let mut gen = 0u32;
        let mut kids = [Child { pid: 0, slot: 0 }; 64];
        reply(CTL, READY, libc::getpid());

        let mut pfds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; MAX_SLOTS + 1];
        loop {
            pfds[0] = libc::pollfd {
                fd: sfd,
                events: libc::POLLIN,
                revents: 0,
            };
            for (i, s) in slots.iter().enumerate() {
                pfds[i + 1] = libc::pollfd {
                    fd: s.fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
            }
            if libc::poll(pfds.as_mut_ptr(), pfds.len() as _, -1) < 0 {
                continue;
            }
            if pfds[0].revents != 0 {
                reap(sfd, &mut kids, &mut slots);
                rmdir_pending(&mut slots);
            }
            for i in 0..MAX_SLOTS {
                if slots[i].fd >= 0 && pfds[i + 1].revents != 0 {
                    STALLED = false;
                    serve(i, &mut slots, &mut kids, cfg, ruleset, &mut gen);
                    if STALLED && i > 0 && slots[i].fd >= 0 {
                        drop_slot(i, &mut slots, &mut kids);
                    }
                }
            }
        }
    }
}

unsafe fn reap(sfd: RawFd, kids: &mut [Child; 64], slots: &mut [Slot; MAX_SLOTS]) {
    let mut si = [0u8; 128];
    while libc::read(sfd, si.as_mut_ptr() as *mut _, si.len()) > 0 {}
    loop {
        let mut status = 0;
        let pid = libc::waitpid(-1, &mut status, libc::WNOHANG);
        if pid <= 0 {
            return;
        }
        let mut stalled = 0;
        for k in kids.iter_mut() {
            if k.pid == pid {
                let fd = slots[k.slot].fd;
                if fd >= 0 {
                    STALLED = false;
                    reply(fd, EXITED, status);
                    if STALLED && k.slot > 0 {
                        stalled = k.slot;
                    }
                }
                k.pid = 0;
            }
        }
        if stalled > 0 {
            drop_slot(stalled, slots, kids);
        }
    }
}

unsafe fn serve(
    i: usize,
    slots: &mut [Slot; MAX_SLOTS],
    kids: &mut [Child; 64],
    cfg: &InitCfg,
    ruleset: RawFd,
    gen: &mut u32,
) {
    let fd = slots[i].fd;
    let mode = slots[i].mode;
    let buf = &mut *ptr::addr_of_mut!(BUF);
    let mut fds = [-1; 4];
    let (n, nfds) = sys::recv_msg(fd, buf, &mut fds).unwrap_or_default();
    let close_fds = |fds: &[RawFd; 4], nfds: usize| {
        for f in &fds[..nfds] {
            libc::close(*f);
        }
    };
    if n == 0 {
        close_fds(&fds, nfds);
        if i == 0 {
            // The owner is gone. Pid 1 exiting kills the whole namespace.
            libc::_exit(0);
        }
        drop_slot(i, slots, kids);
        return;
    }
    let msg = &buf[..n];
    let owner = mode == MODE_OWNER;
    match msg[0] {
        PING => reply(fd, PING, 0),
        STATS => stats(fd),
        EXEC if mode == MODE_OWNER || mode == MODE_EXCLUSIVE => {
            if nfds != 3 {
                reply(fd, ERR, libc::EINVAL);
            } else {
                let busy = kids.iter().filter(|k| k.pid != 0).count();
                let pid = if busy < kids.len() {
                    spawn(&msg[1..], &fds, cfg, ruleset, slots[i].cg)
                } else {
                    -libc::EAGAIN
                };
                if pid > 0 {
                    if let Some(k) = kids.iter_mut().find(|k| k.pid == 0) {
                        *k = Child { pid, slot: i };
                    }
                    reply(fd, STARTED, pid);
                } else {
                    reply(fd, ERR, -pid);
                }
            }
            close_fds(&fds, nfds);
            return;
        }
        LEND if owner && nfds == 1 && n == 2 => {
            let m = msg[1];
            rmdir_pending(slots);
            match slots.iter().position(|s| s.fd < 0 && !s.pending) {
                Some(j) if m == MODE_SHARED || m == MODE_EXCLUSIVE => {
                    let name = loan_cg(j);
                    libc::mkdirat(CGROUP, name.as_ptr() as *const _, 0o755);
                    let cg = libc::openat(
                        CGROUP,
                        name.as_ptr() as *const _,
                        libc::O_DIRECTORY | libc::O_CLOEXEC,
                    );
                    if cg < 0 {
                        reply(fd, ERR, libc::EIO);
                    } else {
                        *gen = gen.wrapping_add(1);
                        slots[j] = Slot {
                            fd: fds[0],
                            mode: m,
                            cg,
                            pending: false,
                            gen: *gen,
                        };
                        let mut r = [LEND, 0, 0, 0, 0, 0, 0, 0, 0];
                        r[1..5].copy_from_slice(&(j as i32).to_le_bytes());
                        r[5..9].copy_from_slice(&gen.to_le_bytes());
                        send(fd, &r);
                        return;
                    }
                }
                Some(_) => reply(fd, ERR, libc::EINVAL),
                None => reply(fd, ERR, libc::EMFILE),
            }
        }
        REVOKE if owner && n == 6 => {
            let j = msg[1] as usize;
            let g = i32_le(&msg[2..6]) as u32;
            if j > 0 && j < MAX_SLOTS && slots[j].fd >= 0 && slots[j].gen == g {
                drop_slot(j, slots, kids);
                reply(fd, REVOKE, 0);
            } else {
                reply(fd, ERR, libc::EBADF);
            }
        }
        _ => reply(fd, ERR, libc::EPERM),
    }
    close_fds(&fds, nfds);
}

/// End a loan: close init's end, so the borrower sees EOF, and kill its
/// cgroup, so nothing the borrower started outlives the borrow, even
/// processes that daemonized or called setsid.
unsafe fn drop_slot(j: usize, slots: &mut [Slot; MAX_SLOTS], kids: &mut [Child; 64]) {
    libc::close(slots[j].fd);
    let cg = slots[j].cg;
    if cg >= 0 {
        let k = libc::openat(
            cg,
            c"cgroup.kill".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        if k >= 0 {
            libc::write(k, b"1".as_ptr() as *const _, 1);
            libc::close(k);
        }
        libc::close(cg);
    }
    slots[j] = Slot {
        pending: cg >= 0,
        ..EMPTY
    };
    for k in kids.iter_mut() {
        if k.slot == j {
            k.slot = 0;
            k.pid = 0;
        }
    }
    rmdir_pending(slots);
}

unsafe fn stats(fd: RawFd) {
    let mut out = [0u8; 512];
    let mut len = 1;
    out[0] = STATS;
    let files: [(&[u8], &[u8]); 3] = [
        (b"memory\n", b"memory.current\0"),
        (b"pids\n", b"pids.current\0"),
        (b"cpu\n", b"cpu.stat\0"),
    ];
    for (label, file) in files {
        let mut tmp = [0u8; 128];
        let got = sys::read_at(CGROUP, file, &mut tmp).unwrap_or(0);
        for b in label.iter().chain(tmp[..got].iter()) {
            if len < out.len() {
                out[len] = *b;
                len += 1;
            }
        }
    }
    send(fd, &out[..len]);
}

/// Start one command. Returns its pid, or a negative errno.
unsafe fn spawn(
    args: &[u8],
    stdio: &[RawFd; 4],
    cfg: &InitCfg,
    ruleset: RawFd,
    cg: RawFd,
) -> libc::pid_t {
    // argv: NUL-separated strings, terminated by a NUL.
    let argv = &mut *ptr::addr_of_mut!(ARGV);
    let mut argc = 0;
    let mut start = 0;
    for (i, b) in args.iter().enumerate() {
        if *b == 0 {
            if argc == argv.len() - 1 {
                return -libc::E2BIG;
            }
            argv[argc] = args[start..].as_ptr() as *const _;
            argc += 1;
            start = i + 1;
        }
    }
    if argc == 0 {
        return -libc::EINVAL;
    }
    argv[argc] = ptr::null();

    // vfork-style: the child shares init's memory (no page-table copy, which
    // matters because init carries the owner's whole address space) and
    // init sleeps until it execs or exits, so it runs on a private stack.
    let mut job = Job {
        stdio: [stdio[0], stdio[1], stdio[2]],
        cfg,
        ruleset,
        cg,
    };
    let stack = ptr::addr_of_mut!(STACK) as *mut u8;
    let top = stack.add(STACK_SIZE) as *mut libc::c_void;
    let pid = libc::clone(
        child,
        top,
        libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD,
        &mut job as *mut Job as *mut libc::c_void,
    );
    if pid < 0 {
        return -std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EAGAIN);
    }
    pid
}

struct Job<'a, 'b> {
    stdio: [RawFd; 3],
    cfg: &'a InitCfg<'b>,
    ruleset: RawFd,
    cg: RawFd,
}

const STACK_SIZE: usize = 64 * 1024;
#[repr(C, align(16))]
struct Stack([u8; STACK_SIZE]);
static mut STACK: Stack = Stack([0; STACK_SIZE]);

/// The command's process, until execve. It shares init's memory, so it
/// writes nothing init reads, and never allocates.
extern "C" fn child(arg: *mut libc::c_void) -> libc::c_int {
    unsafe {
        let job = &*(arg as *const Job);
        let cfg = job.cfg;
        let argv = &*ptr::addr_of!(ARGV);
        for (target, fd) in job.stdio.iter().enumerate() {
            libc::dup2(*fd, target as RawFd);
        }
        // Init already reset every disposition; only the mask remains.
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::sigprocmask(libc::SIG_SETMASK, &empty, ptr::null_mut());
        libc::setsid();
        if job.cg >= 0 {
            // Join the loan's cgroup ("0" is the writer itself).
            let f = libc::openat(
                job.cg,
                c"cgroup.procs".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            );
            if f < 0 || libc::write(f, b"0".as_ptr() as *const _, 1) != 1 {
                libc::_exit(126);
            }
            libc::close(f);
        }
        // Raw syscalls, not glibc's setuid family: glibc applies credential
        // changes to every thread it knows about, and this process inherited
        // the parent's thread list without the threads, so it would wait
        // forever.
        let (uid, gid) = (cfg.uid as libc::c_long, cfg.uid as libc::c_long);
        if libc::syscall(libc::SYS_setgroups, 0, ptr::null::<libc::gid_t>()) != 0
            || libc::syscall(libc::SYS_setresgid, gid, gid, gid) != 0
            || libc::syscall(libc::SYS_setresuid, uid, uid, uid) != 0
        {
            libc::_exit(126);
        }
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if job.ruleset >= 0 && crate::landlock::restrict(job.ruleset) != 0 {
            libc::_exit(126);
        }
        // Last: from here on, the filter applies to every syscall.
        if crate::seccomp::install(cfg.seccomp) != 0 {
            libc::_exit(126);
        }
        libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32);
        if libc::chdir(cfg.workdir.as_ptr()) != 0 {
            libc::_exit(126);
        }
        exec(argv, cfg)
    }
}

unsafe fn exec(argv: &[*const libc::c_char; 257], cfg: &InitCfg) -> libc::c_int {
    let file = CStr::from_ptr(argv[0]).to_bytes();
    if file.contains(&b'/') {
        libc::execve(argv[0], argv.as_ptr(), cfg.envp.as_ptr());
    } else {
        let pb = &mut *ptr::addr_of_mut!(PATHBUF);
        for dir in PATH_DIRS {
            let total = dir.len() + 1 + file.len();
            if total + 1 > pb.len() {
                continue;
            }
            pb[..dir.len()].copy_from_slice(dir);
            pb[dir.len()] = b'/';
            pb[dir.len() + 1..total].copy_from_slice(file);
            pb[total] = 0;
            libc::execve(pb.as_ptr() as *const _, argv.as_ptr(), cfg.envp.as_ptr());
        }
    }
    libc::_exit(127)
}
