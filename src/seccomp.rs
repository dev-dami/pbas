//! The seccomp filter every sandboxed process runs under.
//!
//! Namespaces, cgroups, a separate uid and Landlock limit what a process
//! can reach. They don't shrink the kernel it can call into. For code
//! nobody has reviewed, the kernel is the remaining attack surface, so this
//! filter refuses the syscalls that expose the most of it to an unprivileged
//! process, with EPERM:
//!
//! - new namespaces (`unshare`, `setns`, `clone` with `CLONE_NEW*`). A user
//!   namespace would give the process capabilities over fresh kernel state,
//!   the root of many local privilege escalations.
//! - io_uring, bpf, perf_event_open, userfaultfd, keyrings: large or
//!   historically exploitable interfaces.
//! - Unix sockets made with `socket(AF_UNIX)`. Without them a process can't
//!   reach world-writable sockets on the host (snapd's was a root exploit)
//!   or the host's abstract sockets. `socketpair` still works. Netlink is
//!   limited to NETLINK_ROUTE.
//! - ptrace and cross-process memory access, kernel modules, kexec, mount
//!   APIs, clock setting, and the other admin calls.
//!
//! `clone3` returns ENOSYS, because its flags sit behind a pointer the filter
//! can't read; glibc and other runtimes then fall back to `clone`, whose
//! flags it can read. Syscalls for another architecture's ABI (x32, i386)
//! kill the process, so it can't bypass the filter by changing ABI.
//!
//! The program is built at compile time, so installing it in init's child
//! allocates nothing.

use libc::sock_filter;

const LD_W_ABS: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const JEQ_K: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const JGE_K: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
const JSET_K: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
const RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

const RET_ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const RET_KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
const RET_EPERM: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
const RET_ENOSYS: u32 = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;

// struct seccomp_data offsets.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0_LO: u32 = 16;
const OFF_ARG2_LO: u32 = 32;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

/// The `CLONE_NEW*` flags `clone` may not carry.
const NS_FLAGS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWCGROUP) as u32;

macro_rules! nrs {
    ($($n:ident),* $(,)?) => { [$(libc::$n as u32),*] };
}

const DENY_COMMON: [u32; 45] = nrs![
    SYS_unshare,
    SYS_fanotify_init,
    SYS_setns,
    SYS_io_uring_setup,
    SYS_io_uring_enter,
    SYS_io_uring_register,
    SYS_bpf,
    SYS_perf_event_open,
    SYS_userfaultfd,
    SYS_keyctl,
    SYS_add_key,
    SYS_request_key,
    SYS_ptrace,
    SYS_process_vm_readv,
    SYS_process_vm_writev,
    SYS_kcmp,
    SYS_pidfd_getfd,
    SYS_init_module,
    SYS_finit_module,
    SYS_delete_module,
    SYS_kexec_load,
    SYS_kexec_file_load,
    SYS_mount,
    SYS_umount2,
    SYS_pivot_root,
    SYS_chroot,
    SYS_fsopen,
    SYS_fsconfig,
    SYS_fsmount,
    SYS_fspick,
    SYS_move_mount,
    SYS_open_tree,
    SYS_mount_setattr,
    SYS_open_by_handle_at,
    SYS_name_to_handle_at,
    SYS_swapon,
    SYS_swapoff,
    SYS_reboot,
    SYS_quotactl,
    SYS_acct,
    SYS_settimeofday,
    SYS_clock_settime,
    SYS_clock_adjtime,
    SYS_adjtimex,
    SYS_syslog,
];

#[cfg(target_arch = "x86_64")]
const DENY_ARCH: [u32; 6] = nrs![
    SYS_iopl,
    SYS_ioperm,
    SYS_modify_ldt,
    SYS_uselib,
    SYS__sysctl,
    SYS_ustat,
];
#[cfg(not(target_arch = "x86_64"))]
const DENY_ARCH: [u32; 0] = [];

// ------------------------------------------------------------ allow-lists
//
// Built from `strace -f` of real workloads (a POSIX shell with coreutils,
// tar and git; CPython with threads, subprocess, sockets, asyncio and
// multiprocessing; Node with fs, child_process, worker threads and TCP),
// plus the calls their libcs reach for on other paths. Anything not
// listed gets ENOSYS, which runtimes treat as "this kernel lacks it" and
// fall back from.

/// What every runtime needs: files, memory, signals, time, threads and
/// processes, ids and limits. A shell with coreutils and git runs on this.
const CORE: &[u32] = &nrs![
    SYS_read,
    SYS_write,
    SYS_readv,
    SYS_writev,
    SYS_pread64,
    SYS_pwrite64,
    SYS_preadv,
    SYS_pwritev,
    SYS_preadv2,
    SYS_pwritev2,
    SYS_openat,
    SYS_openat2,
    SYS_close,
    SYS_close_range,
    SYS_lseek,
    SYS_dup,
    SYS_dup3,
    SYS_fcntl,
    SYS_ioctl,
    SYS_pipe2,
    SYS_fstat,
    SYS_newfstatat,
    SYS_statx,
    SYS_statfs,
    SYS_fstatfs,
    SYS_faccessat,
    SYS_faccessat2,
    SYS_readlinkat,
    SYS_getdents64,
    SYS_getcwd,
    SYS_chdir,
    SYS_fchdir,
    SYS_mkdirat,
    SYS_unlinkat,
    SYS_renameat,
    SYS_renameat2,
    SYS_linkat,
    SYS_symlinkat,
    SYS_fchmod,
    SYS_fchmodat,
    SYS_fchown,
    SYS_fchownat,
    SYS_umask,
    SYS_truncate,
    SYS_ftruncate,
    SYS_fsync,
    SYS_fdatasync,
    SYS_sync_file_range,
    SYS_fadvise64,
    SYS_fallocate,
    SYS_utimensat,
    SYS_copy_file_range,
    SYS_sendfile,
    SYS_splice,
    SYS_tee,
    SYS_flock,
    SYS_getxattr,
    SYS_lgetxattr,
    SYS_fgetxattr,
    SYS_listxattr,
    SYS_llistxattr,
    SYS_flistxattr,
    SYS_mmap,
    SYS_munmap,
    SYS_mprotect,
    SYS_mremap,
    SYS_madvise,
    SYS_brk,
    SYS_msync,
    SYS_mincore,
    SYS_ppoll,
    SYS_pselect6,
    SYS_rt_sigaction,
    SYS_rt_sigprocmask,
    SYS_rt_sigreturn,
    SYS_rt_sigsuspend,
    SYS_rt_sigpending,
    SYS_rt_sigtimedwait,
    SYS_rt_sigqueueinfo,
    SYS_rt_tgsigqueueinfo,
    SYS_sigaltstack,
    SYS_kill,
    SYS_tkill,
    SYS_tgkill,
    SYS_nanosleep,
    SYS_clock_nanosleep,
    SYS_clock_gettime,
    SYS_clock_getres,
    SYS_gettimeofday,
    SYS_getitimer,
    SYS_setitimer,
    SYS_times,
    SYS_execve,
    SYS_execveat,
    SYS_exit,
    SYS_exit_group,
    SYS_wait4,
    SYS_waitid,
    SYS_set_tid_address,
    SYS_set_robust_list,
    SYS_get_robust_list,
    SYS_futex,
    SYS_rseq,
    SYS_getpid,
    SYS_getppid,
    SYS_gettid,
    SYS_getuid,
    SYS_geteuid,
    SYS_getgid,
    SYS_getegid,
    SYS_getgroups,
    SYS_getresuid,
    SYS_getresgid,
    SYS_getpgid,
    SYS_getsid,
    SYS_setsid,
    SYS_setpgid,
    SYS_uname,
    SYS_sysinfo,
    SYS_getrlimit,
    SYS_setrlimit,
    SYS_prlimit64,
    SYS_getrusage,
    SYS_sched_yield,
    SYS_sched_getaffinity,
    SYS_getpriority,
    SYS_setpriority,
    SYS_getrandom,
    SYS_pidfd_open,
    SYS_pidfd_send_signal,
    SYS_socket,
    SYS_connect,
    SYS_socketpair,
    SYS_sendto,
    SYS_recvfrom,
    SYS_sendmsg,
    SYS_recvmsg,
    SYS_getsockname,
    SYS_getpeername,
    SYS_getsockopt,
    SYS_shutdown,
];

/// The pre-`*at` calls x86_64 still has and glibc, coreutils and older
/// binaries use.
#[cfg(target_arch = "x86_64")]
const CORE_ARCH: &[u32] = &nrs![
    SYS_open,
    SYS_creat,
    SYS_stat,
    SYS_lstat,
    SYS_access,
    SYS_readlink,
    SYS_mkdir,
    SYS_rmdir,
    SYS_unlink,
    SYS_rename,
    SYS_link,
    SYS_symlink,
    SYS_chmod,
    SYS_chown,
    SYS_lchown,
    SYS_utime,
    SYS_utimes,
    SYS_futimesat,
    SYS_getdents,
    SYS_dup2,
    SYS_pipe,
    SYS_poll,
    SYS_select,
    SYS_alarm,
    SYS_pause,
    SYS_time,
    SYS_fork,
    SYS_vfork,
    SYS_getpgrp,
    SYS_arch_prctl,
    SYS_epoll_wait,
    SYS_epoll_create,
    SYS_eventfd,
    SYS_signalfd,
    SYS_inotify_init,
    SYS_sysfs,
];
#[cfg(not(target_arch = "x86_64"))]
const CORE_ARCH: &[u32] = &[];

/// Event loops and servers: what Python and Node add on top of `CORE`.
const RUNTIME: &[u32] = &nrs![
    SYS_bind,
    SYS_listen,
    SYS_accept,
    SYS_accept4,
    SYS_setsockopt,
    SYS_sendmmsg,
    SYS_recvmmsg,
    SYS_epoll_create1,
    SYS_epoll_ctl,
    SYS_epoll_pwait,
    SYS_epoll_pwait2,
    SYS_eventfd2,
    SYS_signalfd4,
    SYS_timerfd_create,
    SYS_timerfd_settime,
    SYS_timerfd_gettime,
    SYS_memfd_create,
    SYS_prctl,
    SYS_sched_setaffinity,
    SYS_sched_getparam,
    SYS_sched_getscheduler,
    SYS_sched_get_priority_max,
    SYS_sched_get_priority_min,
    SYS_mlock,
    SYS_munlock,
];

/// Node (libuv, V8) only: file watching, capabilities probe, membarrier for
/// JIT code. io_uring stays denied; libuv falls back to its thread pool.
const NODE: &[u32] = &nrs![
    SYS_inotify_init1,
    SYS_inotify_add_watch,
    SYS_inotify_rm_watch,
    SYS_capget,
    SYS_membarrier,
];

/// The default profile adds what other runtimes and tools reach for
/// (SysV IPC in the sandbox's own IPC namespace, xattr writes, scheduler
/// tuning, dropping ids and capabilities, nested Landlock and seccomp).
const ANY: &[u32] = &nrs![
    SYS_inotify_init1,
    SYS_inotify_add_watch,
    SYS_inotify_rm_watch,
    SYS_capget,
    SYS_capset,
    SYS_membarrier,
    SYS_setxattr,
    SYS_lsetxattr,
    SYS_fsetxattr,
    SYS_removexattr,
    SYS_lremovexattr,
    SYS_fremovexattr,
    SYS_shmget,
    SYS_shmat,
    SYS_shmdt,
    SYS_shmctl,
    SYS_semget,
    SYS_semop,
    SYS_semctl,
    SYS_semtimedop,
    SYS_msgget,
    SYS_msgsnd,
    SYS_msgrcv,
    SYS_msgctl,
    SYS_mq_open,
    SYS_mq_unlink,
    SYS_mq_timedsend,
    SYS_mq_timedreceive,
    SYS_mq_notify,
    SYS_mq_getsetattr,
    SYS_sched_setparam,
    SYS_sched_setscheduler,
    SYS_sched_rr_get_interval,
    SYS_setuid,
    SYS_setgid,
    SYS_setreuid,
    SYS_setregid,
    SYS_setresuid,
    SYS_setresgid,
    SYS_setfsuid,
    SYS_setfsgid,
    SYS_setgroups,
    SYS_mlock2,
    SYS_munlockall,
    SYS_sync,
    SYS_syncfs,
    SYS_readahead,
    SYS_getcpu,
];

/// Nested sandboxing is allowed: it can only take rights away.
const ANY_TAIL: &[u32] = &nrs![
    SYS_landlock_create_ruleset,
    SYS_landlock_add_rule,
    SYS_landlock_restrict_self,
    SYS_seccomp,
    SYS_personality,
    SYS_ioprio_get,
    SYS_ioprio_set,
];

/// Which seccomp filter a sandbox's commands run under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// Refuse the known-dangerous calls and let everything else through.
    /// v0.1's filter.
    DenyList,
    /// The deny rules, then only the calls `Runtime` needs; anything else
    /// gets ENOSYS.
    AllowList(Runtime),
}

/// The runtime an allow-list is cut for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Runtime {
    /// Every runtime and tool pbas is tested with. The default.
    Any,
    /// A POSIX shell, coreutils, tar and git. No servers or event loops.
    Shell,
    /// Node.js.
    Node,
    /// CPython.
    Python,
}

impl Profile {
    /// The id sent to init, in the low bits of the `install` flags.
    pub(crate) const fn id(self) -> u8 {
        match self {
            Profile::AllowList(Runtime::Any) => 0,
            Profile::DenyList => 1,
            Profile::AllowList(Runtime::Shell) => 2,
            Profile::AllowList(Runtime::Node) => 3,
            Profile::AllowList(Runtime::Python) => 4,
        }
    }
}

/// `install` flag: let `socket(AF_UNIX)` through. For sandboxes from which
/// no host socket is reachable: a private root (no host socket files) and
/// a network namespace of their own (no host abstract sockets).
pub const ALLOW_UNIX: u8 = 0x80;

const fn stmt(code: u16, k: u32) -> sock_filter {
    sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}
const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

#[cfg(target_arch = "x86_64")]
const X32: usize = 2;
#[cfg(not(target_arch = "x86_64"))]
const X32: usize = 0;

/// Everything up to and including the clone check.
const HEAD: usize = 3 + 1 + X32 + 2 * (DENY_COMMON.len() + DENY_ARCH.len()) + 2 + 9 + 5;
const DENY_LEN: usize = HEAD;
const fn allow_len(lists: &[&[u32]]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < lists.len() {
        n += lists[i].len();
        i += 1;
    }
    HEAD + 2 * n + 1
}

const SHELL_LISTS: &[&[u32]] = &[CORE, CORE_ARCH];
const PYTHON_LISTS: &[&[u32]] = &[CORE, CORE_ARCH, RUNTIME];
const NODE_LISTS: &[&[u32]] = &[CORE, CORE_ARCH, RUNTIME, NODE];
const ANY_LISTS: &[&[u32]] = &[CORE, CORE_ARCH, RUNTIME, ANY, ANY_TAIL];
const SHELL_LEN: usize = allow_len(SHELL_LISTS);
const PYTHON_LEN: usize = allow_len(PYTHON_LISTS);
const NODE_LEN: usize = allow_len(NODE_LISTS);
const ANY_LEN: usize = allow_len(ANY_LISTS);

/// Build a filter. With no allow-lists it is the deny-list profile:
/// anything not refused is allowed. With lists, anything not refused and
/// not listed gets ENOSYS. Both refuse the same calls the same way.
const fn build<const N: usize>(unix: bool, allow: &[&[u32]]) -> [sock_filter; N] {
    let mut f = [stmt(RET_K, RET_KILL); N];
    let mut i = 0;
    // Native ABI only.
    f[i] = stmt(LD_W_ABS, OFF_ARCH);
    i += 1;
    f[i] = jump(JEQ_K, AUDIT_ARCH, 1, 0);
    i += 1;
    f[i] = stmt(RET_K, RET_KILL);
    i += 1;
    f[i] = stmt(LD_W_ABS, OFF_NR);
    i += 1;
    if X32 > 0 {
        // x32 syscalls are x86_64 numbers with bit 30 set.
        f[i] = jump(JGE_K, 0x4000_0000, 0, 1);
        i += 1;
        f[i] = stmt(RET_K, RET_KILL);
        i += 1;
    }
    let mut d = 0;
    while d < DENY_COMMON.len() + DENY_ARCH.len() {
        let nr = if d < DENY_COMMON.len() {
            DENY_COMMON[d]
        } else {
            DENY_ARCH[d - DENY_COMMON.len()]
        };
        f[i] = jump(JEQ_K, nr, 0, 1);
        f[i + 1] = stmt(RET_K, RET_EPERM);
        i += 2;
        d += 1;
    }
    f[i] = jump(JEQ_K, libc::SYS_clone3 as u32, 0, 1);
    f[i + 1] = stmt(RET_K, RET_ENOSYS);
    i += 2;
    // socket: no AF_UNIX unless `unix`, so no connecting to world-writable
    // sockets on the host (snapd, D-Bus, X11) or abstract ones in a shared
    // network namespace; socketpair is a separate syscall and stays
    // allowed. No netlink beyond NETLINK_ROUTE (glibc's getifaddrs needs
    // that one).
    f[i] = jump(JEQ_K, libc::SYS_socket as u32, 0, 8);
    f[i + 1] = stmt(LD_W_ABS, OFF_ARG0_LO);
    f[i + 2] = jump(JEQ_K, libc::AF_UNIX as u32, if unix { 4 } else { 5 }, 0);
    f[i + 3] = jump(JEQ_K, libc::AF_NETLINK as u32, 0, 3);
    f[i + 4] = stmt(LD_W_ABS, OFF_ARG2_LO);
    f[i + 5] = jump(JEQ_K, libc::NETLINK_ROUTE as u32, 1, 0);
    f[i + 6] = stmt(RET_K, RET_EPERM);
    f[i + 7] = stmt(RET_K, RET_ALLOW);
    f[i + 8] = stmt(RET_K, RET_EPERM);
    i += 9;
    // clone: allowed unless it asks for a new namespace. Its load replaces
    // the syscall number in the accumulator, so every path through it
    // returns; any other call jumps past it with the number intact.
    let listed = !allow.is_empty();
    f[i] = jump(JEQ_K, libc::SYS_clone as u32, 0, if listed { 4 } else { 3 });
    f[i + 1] = stmt(LD_W_ABS, OFF_ARG0_LO);
    f[i + 2] = jump(JSET_K, NS_FLAGS, 0, 1);
    f[i + 3] = stmt(RET_K, RET_EPERM);
    f[i + 4] = stmt(RET_K, RET_ALLOW);
    i += 5;
    if !listed {
        return f;
    }
    // The kernel's action cache remembers that these calls are allowed
    // whatever their arguments, so the walk below runs once per call
    // number, not on every call.
    let mut l = 0;
    while l < allow.len() {
        let mut k = 0;
        while k < allow[l].len() {
            f[i] = jump(JEQ_K, allow[l][k], 0, 1);
            f[i + 1] = stmt(RET_K, RET_ALLOW);
            i += 2;
            k += 1;
        }
        l += 1;
    }
    f[i] = stmt(RET_K, RET_ENOSYS);
    f
}

macro_rules! filters {
    ($($name:ident, $unix:ident: $len:expr, $lists:expr;)*) => {
        $(
            static $name: [sock_filter; $len] = build::<{ $len }>(false, $lists);
            static $unix: [sock_filter; $len] = build::<{ $len }>(true, $lists);
        )*
    };
}

filters! {
    DENY, DENY_UNIX: DENY_LEN, &[];
    SHELL, SHELL_UNIX: SHELL_LEN, SHELL_LISTS;
    PYTHON, PYTHON_UNIX: PYTHON_LEN, PYTHON_LISTS;
    NODE_F, NODE_UNIX: NODE_LEN, NODE_LISTS;
    ANY_F, ANY_UNIX: ANY_LEN, ANY_LISTS;
}

/// Install the filter `flags` names (a [`Profile::id`], maybe with
/// [`ALLOW_UNIX`]) on the calling thread. Needs no_new_privs (or
/// CAP_SYS_ADMIN). Returns 0 or -1. Allocation-free.
pub fn install(flags: u8) -> i32 {
    let unix = flags & ALLOW_UNIX != 0;
    let pick = |a: &'static [sock_filter], b: &'static [sock_filter]| if unix { b } else { a };
    let f: &[sock_filter] = match flags & !ALLOW_UNIX {
        1 => pick(&DENY, &DENY_UNIX),
        2 => pick(&SHELL, &SHELL_UNIX),
        3 => pick(&NODE_F, &NODE_UNIX),
        4 => pick(&PYTHON, &PYTHON_UNIX),
        _ => pick(&ANY_F, &ANY_UNIX),
    };
    let prog = libc::sock_fprog {
        len: f.len() as u16,
        filter: f.as_ptr() as *mut sock_filter,
    };
    unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const libc::sock_fprog,
        ) as i32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A call on both lists would be allowed or refused depending on order;
    /// keep them disjoint.
    #[test]
    fn allow_lists_never_name_a_denied_call() {
        for list in ANY_LISTS.iter().chain(NODE_LISTS) {
            for nr in list.iter() {
                assert!(!DENY_COMMON.contains(nr) && !DENY_ARCH.contains(nr), "{nr}");
                assert_ne!(*nr, libc::SYS_clone3 as u32);
                assert_ne!(*nr, libc::SYS_clone as u32);
            }
        }
        assert!(ANY_LEN < 4096 && ANY_LEN <= u16::MAX as usize);
    }
}
