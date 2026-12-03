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
}

/// Landlock: the host filesystem is read and execute only; writes go to the
/// sandbox's own workdir (and `/dev/null`).
pub enum WorkdirOnly {}
/// No Landlock ruleset. File access is limited by the sandbox uid alone.
pub enum HostFs {}

impl sealed::Sealed for WorkdirOnly {}
impl sealed::Sealed for HostFs {}
impl FsMode for WorkdirOnly {
    const NAME: &'static str = "workdir";
    const LANDLOCK: bool = true;
}
impl FsMode for HostFs {
    const NAME: &'static str = "hostfs";
    const LANDLOCK: bool = false;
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
    /// The uid and gid sandboxed commands run as.
    const UID: u32 = 65534;
}

/// The string two processes compare before a sandbox changes hands: the
/// policy's name, axes and limits.
pub fn fingerprint<P: Policy>() -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        P::NAME,
        <P::Net as NetMode>::NAME,
        <P::Fs as FsMode>::NAME,
        P::MEMORY_MAX,
        P::PIDS_MAX,
        P::CPU_MAX,
        P::UID
    )
}

/// The sandbox has no network: its own empty network namespace.
///
/// Holds exactly for policies with `Net = NoNet`; it cannot be implemented
/// for any other policy.
pub trait Offline: Policy<Net = NoNet> {}
impl<P: Policy<Net = NoNet>> Offline for P {}

/// The sandbox can't change the host filesystem: Landlock limits writes to
/// its workdir.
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
