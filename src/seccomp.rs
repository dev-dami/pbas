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

const LEN: usize = 3 + 1 + X32 + 2 * (DENY_COMMON.len() + DENY_ARCH.len()) + 2 + 9 + 5;

/// `install` flag: let `socket(AF_UNIX)` through. For sandboxes from which
/// no host socket is reachable: a private root (no host socket files) and
/// a network namespace of their own (no host abstract sockets).
pub const ALLOW_UNIX: u8 = 0x80;

const fn build(unix: bool) -> [sock_filter; LEN] {
    let mut f = [stmt(RET_K, RET_KILL); LEN];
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
    // clone: allowed unless it asks for a new namespace. Last, because it
    // replaces the syscall number in the accumulator with the flags.
    // socket: no AF_UNIX, so no connecting to world-writable sockets on
    // the host (snapd, D-Bus, X11) or abstract ones in a shared network
    // namespace; socketpair is a separate syscall and stays allowed. No
    // netlink beyond NETLINK_ROUTE (glibc's getifaddrs needs that one).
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
    f[i] = jump(JEQ_K, libc::SYS_clone as u32, 0, 3);
    f[i + 1] = stmt(LD_W_ABS, OFF_ARG0_LO);
    f[i + 2] = jump(JSET_K, NS_FLAGS, 0, 1);
    f[i + 3] = stmt(RET_K, RET_EPERM);
    f[i + 4] = stmt(RET_K, RET_ALLOW);
    f
}

static FILTER: [sock_filter; LEN] = build(false);
static FILTER_UNIX: [sock_filter; LEN] = build(true);

/// Install the filter on the calling thread. Needs no_new_privs (or
/// CAP_SYS_ADMIN). Returns 0 or -1. Allocation-free.
pub fn install(flags: u8) -> i32 {
    let f = if flags & ALLOW_UNIX != 0 {
        &FILTER_UNIX
    } else {
        &FILTER
    };
    let prog = libc::sock_fprog {
        len: LEN as u16,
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
