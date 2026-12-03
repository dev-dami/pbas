//! Isolation as types.
//!
//! A [`Policy`] is a zero-sized type that says how a sandbox is built. Its
//! associated types pick each isolation axis, and the kernel configuration is
//! derived from those types, so a policy cannot claim one thing and build
//! another.
//!
//! The process traits ([`Offline`], [`ReadOnlyHost`], [`Untrusted`]) play the
//! role `Send` and `Sync` play for threads: they are facts about a sandbox
//! process that the compiler checks at every call site. They have blanket
//! impls tied to the axis types, so they hold exactly when the kernel
//! configuration makes them true, and no one can implement them by hand for a
//! policy that doesn't earn them.

mod sealed {
    pub trait Sealed {}
}

/// The network axis. Sealed: only [`NoNet`] and [`HostNet`] exist.
pub trait NetMode: sealed::Sealed + 'static {
    /// Name used in the policy fingerprint.
    const NAME: &'static str;
    /// Whether the sandbox gets its own empty network namespace.
    const NEW_NETNS: bool;
}

/// Own, empty network namespace: no interfaces up, no route out.
pub enum NoNet {}
/// Shares the host network namespace.
pub enum HostNet {}

impl sealed::Sealed for NoNet {}
impl sealed::Sealed for HostNet {}
impl NetMode for NoNet {
    const NAME: &'static str = "nonet";
    const NEW_NETNS: bool = true;
}
impl NetMode for HostNet {
    const NAME: &'static str = "hostnet";
    const NEW_NETNS: bool = false;
}

/// The filesystem axis. Sealed: only [`WorkdirOnly`] and [`HostFs`] exist.
pub trait FsMode: sealed::Sealed + 'static {
    /// Name used in the policy fingerprint.
    const NAME: &'static str;
    /// Whether a Landlock ruleset confines writes to the sandbox workdir.
    const LANDLOCK: bool;
    /// Whether the sandbox gets a private root filesystem (`pivot_root`
    /// into a minimal read-only view of the host's system directories).
    const PRIVATE_ROOT: bool;
}

/// A private root filesystem (the host's `/usr`, `/bin`, `/lib*` and a few
/// `/etc` files, read-only; nothing else of the host) and Landlock: writes
/// go to the sandbox's own workdir, `/tmp` and `/dev/shm` (and `/dev/null`).
pub enum WorkdirOnly {}
/// The host's filesystem, no Landlock ruleset. File access is limited by the
/// sandbox uid alone.
pub enum HostFs {}

impl sealed::Sealed for WorkdirOnly {}
impl sealed::Sealed for HostFs {}
impl FsMode for WorkdirOnly {
    const NAME: &'static str = "workdir";
    const LANDLOCK: bool = true;
    const PRIVATE_ROOT: bool = true;
}
impl FsMode for HostFs {
    const NAME: &'static str = "hostfs";
    const LANDLOCK: bool = false;
    const PRIVATE_ROOT: bool = false;
}

/// How a sandbox is built. Every sandbox, whatever its policy, gets its own
/// pid, mount, IPC and UTS namespaces, its own cgroup with the limits below,
/// an unprivileged uid and `no_new_privs`. The associated types choose the
/// rest.
///
/// ```
/// use pbas::{Policy, NoNet, WorkdirOnly};
///
/// /// A test runner: offline, 1 GiB, 2 CPUs.
/// struct Tests;
/// impl Policy for Tests {
///     const NAME: &'static str = "tests";
///     type Net = NoNet;
///     type Fs = WorkdirOnly;
///     const MEMORY_MAX: u64 = 1 << 30;
///     const CPU_MAX: f64 = 2.0;
/// }
/// ```
pub trait Policy: Send + Sync + 'static {
    /// A short name, part of the type fingerprint checked when a sandbox
    /// crosses a process boundary.
    const NAME: &'static str;
    /// The network axis.
    type Net: NetMode;
    /// The filesystem axis.
    type Fs: FsMode;
    /// `memory.max` in bytes. Swap is disabled.
    const MEMORY_MAX: u64 = 512 << 20;
    /// `pids.max`.
    const PIDS_MAX: u32 = 256;
    /// CPUs, written to `cpu.max` as quota over a 100 ms period.
    const CPU_MAX: f64 = 1.0;
    /// The uid and gid sandboxed commands run as. 0, the default, gives each
    /// sandbox its own uid from a reserved range, so sandboxes can't read
    /// each other's files. A fixed uid is shared by every sandbox using it.
    const UID: u32 = 0;
    /// The seccomp filter commands run under. The default allow-list
    /// covers the shell, Python, Node and the tools pbas is tested with;
    /// pick a [`Runtime`](crate::Runtime) to cut it further, or
    /// [`Profile::DenyList`](crate::Profile::DenyList) for v0.1's filter.
    const SECCOMP: crate::Profile = crate::Profile::AllowList(crate::Runtime::Any);
}

/// The string two processes compare before a sandbox changes hands: the
/// policy's name, axes and limits.
pub fn fingerprint<P: Policy>() -> String {
    Spec::of::<P>().fingerprint()
}

/// A policy as plain values: what the kernel builds. Typed code gets it
/// from a [`Policy`]; the C ABI builds it at run time.
#[derive(Clone, Debug)]
pub(crate) struct Spec {
    pub name: String,
    pub new_netns: bool,
    pub landlock: bool,
    pub rootfs: bool,
    pub memory_max: u64,
    pub pids_max: u32,
    pub cpu_max: f64,
    pub uid: u32,
    pub seccomp: crate::Profile,
}

impl Spec {
    pub fn of<P: Policy>() -> Spec {
        Spec {
            name: P::NAME.to_string(),
            new_netns: <P::Net as NetMode>::NEW_NETNS,
            landlock: <P::Fs as FsMode>::LANDLOCK,
            rootfs: <P::Fs as FsMode>::PRIVATE_ROOT,
            memory_max: P::MEMORY_MAX,
            pids_max: P::PIDS_MAX,
            cpu_max: P::CPU_MAX,
            uid: P::UID,
            seccomp: P::SECCOMP,
        }
    }

    pub fn fingerprint(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}",
            self.name,
            if self.new_netns {
                NoNet::NAME
            } else {
                HostNet::NAME
            },
            if self.landlock {
                WorkdirOnly::NAME
            } else {
                HostFs::NAME
            },
            self.memory_max,
            self.pids_max,
            self.cpu_max,
            self.uid,
            self.seccomp.id()
        )
    }
}

/// The sandbox has no network: its own empty network namespace.
///
/// Holds exactly for policies with `Net = NoNet`; it cannot be implemented
/// for any other policy.
pub trait Offline: Policy<Net = NoNet> {}
impl<P: Policy<Net = NoNet>> Offline for P {}

/// The sandbox can't change the host filesystem and sees only a minimal,
/// read-only view of it: a private root, and Landlock limits writes to its
/// workdir and its own `/tmp`.
///
/// Holds exactly for policies with `Fs = WorkdirOnly`.
pub trait ReadOnlyHost: Policy<Fs = WorkdirOnly> {}
impl<P: Policy<Fs = WorkdirOnly>> ReadOnlyHost for P {}

/// Safe to hand secrets or untrusted input: [`Offline`] and [`ReadOnlyHost`].
pub trait Untrusted: Offline + ReadOnlyHost {}
impl<P: Offline + ReadOnlyHost> Untrusted for P {}

/// The strictest built-in policy: offline, host read-only. 512 MiB, 256
/// pids, 1 CPU.
pub struct Strict;
impl Policy for Strict {
    const NAME: &'static str = "strict";
    type Net = NoNet;
    type Fs = WorkdirOnly;
}

/// For agents that need the network: host network, host read-only.
pub struct Online;
impl Policy for Online {
    const NAME: &'static str = "online";
    type Net = HostNet;
    type Fs = WorkdirOnly;
}
