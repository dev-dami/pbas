<a id="top"></a>

# pbas: process-based allocated sandboxes

**Linux sandboxes that follow Rust's ownership model, with isolation as traits.**
A sandbox has one owner process. Moving it moves it to another process,
lending it hands out scoped access, and dropping it, or the owner dying,
kills everything inside. The compiler checks the rules inside a process; the
kernel enforces them between processes.

![status](https://img.shields.io/badge/status-v0.1%20prototype-58a6ff)
![platform](https://img.shields.io/badge/platform-Linux%205.14%2B-58a6ff)
![written in](https://img.shields.io/badge/written%20in-Rust-58a6ff)
![deps](https://img.shields.io/badge/deps-libc%20only-58a6ff)

```rust
use pbas::{Sandbox, Strict, Untrusted};

// Only a sandbox whose type proves it is offline and can't write the host
// may see the key. Pass a networked one and this does not compile.
fn review<P: Untrusted>(sb: &mut Sandbox<P>, key: &str) -> std::io::Result<String> {
    Ok(sb.run(&["sh", "-c", "git log --oneline | head -5"])?.text())
}

let mut sb = Sandbox::<Strict>::new("review")?;
println!("{}", review(&mut sb, "sk-...")?);
// `sb` drops here: the sandbox and every process in it die.
```

pbas is the isolation layer planned for
[Pelican](https://github.com/dev-dami/pelican), and works on its own.

## The model

| Rust | pbas | Enforced by |
|---|---|---|
| a value has one owner | a `Sandbox<P>` has one owner process | the owner channel: one socket end, `CLOEXEC`, not `Clone` |
| `Drop` frees it | drop, exit or SIGKILL of the owner kills the sandbox | the kernel closes the channel, init sees EOF, pid 1 exits, the namespace dies |
| `let b = a;` moves it | `sb.send(&sock)` consumes it; `Sandbox::recv` owns it | `SCM_RIGHTS` moves the handles; the compiler forbids reuse after `send` |
| `&T` | `sb.lend()`: a `Shared` loan that observes | init refuses `exec` on shared channels |
| `&mut T` | `sb.lend_mut()`: an `Exclusive` loan that runs commands | the guard borrows `sb` mutably, so the owner waits |
| a borrow ends at its scope | dropping the `Lent` guard revokes the loan | init closes the channel and `cgroup.kill`s the loan's own cgroup |
| `Send`, `Sync` | `Offline`, `ReadOnlyHost`, `Untrusted` | blanket impls tied to the policy's axis types |
| `Box<dyn Any>::downcast` | `AnySandbox::downcast::<P>()` | a policy fingerprint checked at the boundary |

## Why pbas?

- **No leaked sandboxes.** A sandbox can't outlive its owner process, even
  one killed with SIGKILL. There is no daemon to crash and nothing to reap by
  hand.
- **Isolation you can require in a signature.** `fn f<P: Untrusted>` won't
  accept a sandbox with network access. The trait can't be faked: it holds
  only when the policy's types make the kernel build it that way.
- **Handoff between processes.** A scheduler can build a sandbox and move it
  to a worker, which owns it from then on. The type travels with it.
- **Loans that really end.** The kernel can't take back an fd, so the
  authority lives in the sandbox's init, which can. Revoking a loan also
  kills whatever the borrower started, including processes that
  daemonized.
- **Small.** One dependency (`libc`), about 2,200 lines with docs, no daemon.

## Install

Needs Linux 5.14 or later (for `cgroup.kill`) with cgroup v2 and Landlock,
tested on 6.8, and root.

```toml
[dependencies]
pbas = { git = "https://github.com/dev-dami/pbas" }
```

The `pbas` binary runs one command in a fresh sandbox:

```sh
cargo install --git https://github.com/dev-dami/pbas
sudo pbas run -- sh -c 'id -u; hostname; ls /proc | grep -c "^[0-9]"'
# 1610921987     a uid of its own
# pbas
# 4              init, sh, ls and grep: its own pid namespace
```

## Quick start

```rust
use pbas::{Sandbox, Strict};

let mut sb = Sandbox::<Strict>::new("build")?;
let out = sb.run(&["sh", "-c", "echo hi > notes && cat notes"])?;
assert_eq!(out.text(), "hi");
println!("{:?}", sb.stats()?);   // memory, pids, CPU from the cgroup
```

## Policies and process traits

A policy is a type. Its associated types pick each isolation axis, and the
kernel configuration comes from those types.

```rust
use pbas::{Policy, NoNet, WorkdirOnly};

struct Tests;
impl Policy for Tests {
    const NAME: &'static str = "tests";
    type Net = NoNet;          // own empty network namespace
    type Fs = WorkdirOnly;     // private root, Landlock: writes in the workdir and own /tmp
    const MEMORY_MAX: u64 = 1 << 30;
    const CPU_MAX: f64 = 2.0;
}
```

| Trait | Holds when | Means |
|---|---|---|
| `Offline` | `Net = NoNet` | no network: an empty network namespace |
| `ReadOnlyHost` | `Fs = WorkdirOnly` | a private root: the host's system dirs read-only, nothing else of the host visible; writes only in the workdir and the sandbox's own `/tmp` and `/dev/shm` |
| `Untrusted` | both | safe to hand secrets or hostile input |

Every sandbox, whatever its policy, gets its own pid, mount, IPC and UTS
namespaces, its own cgroup with memory, pids and CPU limits (swap off), its
own unprivileged uid (so sandboxes can't read each other's files),
`no_new_privs` and a seccomp allow-list (`Policy::SECCOMP`). Built in: `Strict` (offline,
read-only host) and `Online` (host network, read-only host).

## Move a sandbox to another process

```rust
// scheduler
let sb = Sandbox::<Strict>::new("job")?;
sb.send(&stream)?;                       // `sb` is gone from this process

// worker
let mut sb = Sandbox::<Strict>::recv(&stream)?;   // owns it now
sb.run(&["make", "test"])?;
```

The receiver checks the policy fingerprint. `AnySandbox::recv` takes the
sandbox without naming its type, and `downcast` returns it unchanged on a
mismatch.

## Lend it

```rust
{
    let mut loan = sb.lend_mut()?;       // `sb` is mutably borrowed
    loan.send(&to_helper)?;              // the helper gets Borrow<Exclusive>
    // sb.run(..) here would not compile
}                                        // loan revoked; helper's work killed
sb.run(&["true"])?;                      // the owner has it back
```

A `Borrow<Shared>` can read stats and ping. `run` exists only on
`Borrow<Exclusive>`. After revocation every call fails with `BrokenPipe`.

## Run unverified code as an isolated event loop

`Sandbox::worker` starts a guest that stays up and serves requests. The
guest reads frames from stdin (a 4-byte little-endian length, then the
bytes) and writes one framed reply per request to stdout. The host treats
it as hostile:

- every call has a deadline;
- a reply over `max_frame` (16 MiB by default), output nobody asked for,
  or a closed stdout ends the call;
- stderr drains into a bounded 64 KiB tail;
- any breach kills the guest *and everything it started*, because each
  worker runs in a cgroup of its own. The sandbox stays usable.

```rust
use pbas::{Sandbox, Strict};
use std::time::Duration;

let sb = Sandbox::<Strict>::new("fn")?;
let mut w = sb.worker(&["python3", "-u", "guest.py"])?;
let reply = w.call(br#"{"user": 42}"#, Duration::from_millis(500))?;
```

A warm worker answers in a pipe round trip instead of a process start:

| per event | ms p50 | ms p95 | events/s, one at a time |
|---|---|---|---|
| `Worker::call`, Python guest | 0.024 | 0.742 | 4288 |
| `Worker::call`, Node guest | 0.043 | 1.243 | 2663 |
| `run` per event, `true` | 3.957 | 27.525 | 109 |
| `run` per event, Python | 42.453 | 162.438 | 16 |
| fresh pooled sandbox per event, Python | 41.934 | 165.085 | 16 |

State persists between calls to one worker; that is the point of an event
loop. Give each tenant its own worker or its own sandbox. `Sandbox::spawn`
is the lower-level piece: it starts any long-lived process and returns its
stdin, stdout and stderr, and dropping the `Proc` kills its tree.

## Workspaces: many agents on one repo, no copies

`Workspace::open(name, repo)` gives a sandbox a copy-on-write view of a
repo, so it can read and change every file. The repo itself is never
modified. Only the files a sandbox writes take space, in a layer that goes
away with the sandbox; a chmod or a rename copies metadata, not data.
Spin up fifty agents on one checkout and they share it on disk.

```rust
use pbas::{Strict, Workspace};

let mut ws = Workspace::<Strict>::open("agent-1", "/srv/repo".as_ref())?;
ws.run(&["sh", "-c", "cargo fmt && cargo test"])?;   // changes stay in the layer
println!("{:?}", ws.changes()?);                     // Written, Deleted, Renamed…
ws.commit("fmt")?;                                   // git, inside the sandbox
ws.merge_into("agent-1/fmt")?;                       // a branch in /srv/repo
```

`ws.fork("agent-2")` starts another workspace from this one's current
state. Only the diffs are copied, and the two diverge from there. Use it
to take one repo and spin it into many agents, each picking up where
another left off.

Merging goes through git and never runs host git inside the untrusted
tree. The sandbox writes a `git bundle` of its new commits, and the host
fetches it as a branch, with fsck on. After that it's normal git: review,
merge, rebase. From C or Zig, use `pbas_new_over` / `Sandbox.initOver`.

On a 33,321-file repo ([bench/WORKSPACES.md](bench/WORKSPACES.md)):

| per checkout | time to a usable checkout, ms p50 | disk | remove, ms |
|---|---|---|---|
| **pbas `Workspace`** (50 open at once) | 14.5 | 12 KiB after an edit | 227.1 |
| `git worktree add` (4) | 7953 | 409 MiB | 2517 |
In a workspace: edit + `git status` 1345 ms p50; `commit` 2318 ms; `merge_into` (bundle, fsck, fetch) 474 ms.

## Allocate from a pool

`Pool<P>` is an allocator for sandboxes: a free list of fresh ones built
ahead of time by background threads. `alloc` hands one out in
microseconds and moves ownership to you; `free` tears it down on a reaper
thread. Sandboxes are never reused, so nothing leaks between jobs.

```rust
use pbas::{Pool, Strict};

let pool = Pool::<Strict>::new("job", 8)?;
let mut sb = pool.alloc()?;               // already built
sb.run(&["make", "test"])?;
pool.free(sb);                            // teardown off your path
```

## Isolates: event loops that spin up and down

An `Isolate<P>` is a sandbox and a worker owned together, built for many
short-lived tenants the way V8 isolates are, without KVM. Between calls
its guest is frozen with `cgroup.freeze`: it keeps all its memory and gets
no CPU. A call thaws it, runs, and freezes it again. Dropping it kills the
guest, everything it started and the sandbox at once, frozen or not.

```rust
use pbas::{IsolatePool, Strict, Tenants};
use std::time::Duration;

// Built, started and warmed up ahead of time, then frozen.
let pool = IsolatePool::<Strict>::with_warmup("fn", &["python3", "-u", "guest.py"], 8, b"{}")?;
let mut tenants = Tenants::new(pool, 1000);       // LRU cap
let r = tenants.call("acme", br#"{"op": "sum"}"#, Duration::from_millis(500))?;
tenants.reap_idle(Duration::from_secs(300));       // kill tenants idle 5 min

// Hand one tenant's isolate to another process, such as another session.
let iso = tenants.take("acme").unwrap();
iso.send(&stream)?;                                // there: Isolate::<Strict>::recv
```

Each tenant gets its own isolate, so its own sandbox: its own uid, pid
namespace, cgroup and address space. Tenants never share a process or a
uid, so one tenant's variables and files can't be reached from another.

Python guest, 4 shared CPUs ([bench/ISOLATES.md](bench/ISOLATES.md)):

| step | ms p50 |
|---|---|
| cold spin-up, `Isolate::start` to first reply | 45 |
| pooled spin-up, `alloc` to first reply | 0.8-2.7 |
| freeze / thaw | 0.024 / 0.022 |
| call while frozen when idle (thaw, call, freeze) | 0.14 |
| spin-down, drop to cgroup removed | 3.6 |
| CPU while frozen, busy-loop guest | 0 |
| memory per frozen isolate (cgroup charge) | 3.9 MiB |

`Worker::freeze`, `thaw` and `freeze_when_idle` give the same on a plain
worker. Lending an isolate for a while, with revocation, is not there yet:
the guest's stdio pipes can't be taken back without a proxy in between.

## Use it from Zig or C (Pelican)

`include/pbas.h` is the C ABI and `zig/pbas.zig` wraps it for Zig. C has no
borrow checker, so the same rules are checked at run time, like `RefCell`:
`pbas_send` consumes the handle, and `pbas_run`, `pbas_drop` and `pbas_send`
return `-EBUSY` while a loan forbids them.
Workers are there too (`pbas_worker_new`, `pbas_worker_call`); a live worker
counts as a loan.

```zig
const pbas = @import("pbas.zig");

const sb = try pbas.Sandbox.init("job", pbas.Policy.strict);
var out = try sb.run(&.{ "sh", "-c", "echo hi", null });
defer out.deinit();
const loan = try sb.lend(true);        // sb.run now returns error.Busy
loan.revoke();
try sb.deinit();
```

Build `libpbas.a` with `cargo build --release --lib` and link it with
`-lc -lgcc_s`. `scripts/c-smoke.sh` and `zig/smoke.zig` exercise both.

## Benchmark

`cargo run --release --example bench` (as root) runs pbas against the
isolation tools found on the host. All contenders run round-robin, so host
load hits them alike. This run was on a shared 4-CPU VM with other work
running (load average 5.3), so treat p95 as noise and compare within a row.
Full output, with each contender's isolation, is in
[bench/RESULTS.md](bench/RESULTS.md).

| | create + run `true` + destroy, ms p50 / p95 | exec in a live sandbox, ms p50 / p95 | parallel sandboxes/s | idle memory per sandbox | owner SIGKILLed |
|---|---|---|---|---|---|
| **pbas** | 11.24 / 77.68 | 2.48 / 11.39 | 133 | 17 KiB | dies in 39 ms |
| **pbas, pooled** | 4.30 / 40.93 | n/a | 417 | n/a | n/a |
| **unshare + nsenter** | 12.63 / 41.33 | 8.65 / 33.37 | 304 | n/a | dies in 56 ms |
| **systemd-run** | 187.85 / 426.32 | n/a | 19 | n/a | dies in 44 ms |
| **podman** | 1027.80 / 1420.95 | 309.88 / 689.54 | 3 | 2339 KiB | survives (leaks) |

- **Fastest start.** A pooled sandbox is ready in 5 µs (`Pool::alloc`, p50). A
  new one takes 4.3 ms to be ready and 11 ms for a full create, run and destroy.
- **Exec in a live sandbox: 2.5 ms**, near this host's floor for spawning any
  process, and 3.5 times faster than `nsenter`.
- **Owner SIGKILL never leaks.** The kernel tears pbas down; podman leaks the
  container.
- **Parallel throughput.** The pool leads (417/s). Without it, pbas (133/s)
  trails bare `unshare`. Each pbas sandbox also creates and removes a cgroup,
  a uid and a workdir, which `unshare` doesn't.
- **More isolation than unshare,** which gets no cgroup limits and runs as
  root, and **about 100 times faster than podman,** which also brings
  its own rootfs (pbas doesn't yet).

## How it works

```
 owner process                         sandbox (own pid, mnt, ipc, uts[, net] ns; own cgroup)
┌──────────────────┐  owner channel   ┌───────────────────────────────────────────┐
│ Sandbox<Strict>  │═════════════════▶│ pbas-init (pid 1)                         │
│  ctl  pidfd  cg  │  SOCK_SEQPACKET  │  brokers channels, starts and reaps       │
└──────────────────┘                  │                                           │
 borrower process                     │  ├─ sh -c ...        own uid, Landlock    │
┌──────────────────┐  loan channel    │  └─ cgroup l3/       one per loan:        │
│ Borrow<Exclusive>│═════════════════▶│      make test       killed on revoke     │
└──────────────────┘                  └───────────────────────────────────────────┘
```

`Sandbox::new` makes the cgroup and limits, then calls `clone3` with
`CLONE_INTO_CGROUP | CLONE_PIDFD` and the new namespaces. The child becomes
pid 1, mounts a private `/proc`, builds the Landlock ruleset and serves the
control channels. It never execs, so it does not allocate or lock: it uses
memory prepared before the clone and raw syscalls only. The details are in
[DESIGN.md](DESIGN.md).

## Security

pbas uses Linux namespaces, cgroup v2, a uid of its own per sandbox, a
private root filesystem, Landlock, `no_new_privs` and a seccomp filter.
Sandboxes share the host kernel. It is not a microVM.

**Private root.** `WorkdirOnly` policies (`Strict`, `Online`) `pivot_root`
into a fresh tmpfs root (`src/rootfs.rs`): read-only binds of the host's
`/usr`, `/bin`, `/sbin` and `/lib*`, a short allow-list of `/etc` files
(dynamic linker, name resolution, time zone, certificates), `/dev` with
only `null`, `zero`, `full`, `urandom` and `tty`, a fresh `/proc`, private
tmpfs mounts on `/tmp` and `/dev/shm`, and the workdir or workspace overlay
read-write at its host path. The root itself is read-only. World-readable
host files outside that view (`/home`, `/run`, the host's `/tmp`, other
sandboxes' workdirs) can't be read. `HostFs` policies keep the host view.

**Seccomp** (`src/seccomp.rs`) shrinks the kernel interface that code
nobody has reviewed can reach. Every profile refuses, with EPERM:

- new namespaces, so no user namespace;
- io_uring, bpf, perf_event_open, userfaultfd and keyrings;
- ptrace and cross-process memory access;
- kernel modules, kexec, the mount APIs, clock setting and other admin
  calls;
- netlink other than NETLINK_ROUTE, and `socket(AF_UNIX)` wherever a host
  socket could be reached (see below).

`clone3` returns ENOSYS so runtimes fall back to `clone`, whose flags the
filter checks. A foreign syscall ABI (x32, i386) kills the process.

On top of those rules the default profile is an **allow-list**:
`Policy::SECCOMP` is `Profile::AllowList(Runtime::Any)`, and any call not
on the list gets ENOSYS. `Runtime::Shell`, `Runtime::Python` and
`Runtime::Node` cut it further (the lists come from tracing each runtime);
`Profile::DenyList` is v0.1's filter. The C ABI uses the default.

**Unix sockets.** New `AF_UNIX` sockets are allowed only in a sandbox with
a private root, its own network namespace and no workspace overlay: no
host socket file and no host abstract socket is reachable from there.
`Online` (host abstract sockets), `HostFs` (host socket files) and
workspaces (the overlay's lower layer is a host directory) keep refusing
them. `socketpair` and inherited sockets work everywhere.

**Fork without exec.** The owner channel is `CLOEXEC`, and a
`pthread_atfork` handler points it at `/dev/null` in any forked child, so
a fork never copies ownership: the sandbox still dies with its real
owner. A sandbox value copied into another process by a fork never tears
the sandbox down. A raw `clone` that skips glibc's handlers can still
keep the channel open until it exits or execs, never longer.

Know what this version does not do yet:

- **Needs root.** Rootless mode through user namespaces is designed
  ([DESIGN.md](DESIGN.md#8-next)) but not built.
- **`/usr`, `/bin`, `/lib*` and the `/etc` allow-list are the host's.**
  They are read-only, but a guest can read anything world-readable in
  them. Pelican's images will supply the root instead.

## Status

v0.1 is a working prototype, tested on every change:

- **ownership (15 tests):** isolation, Landlock, per-sandbox uids, drop, owner
  SIGKILL, move between processes, downcast, both loan kinds, revocation,
  stalled borrowers, stale guards, the pool and the zygote;
- **workers (7 tests):** event-loop workers, deadlines, size caps, hostile
  guests, `spawn`, and the seccomp filter;
- **isolates (8 tests):** freeze and thaw keep state, a frozen guest uses
  no CPU and dies at once on drop, the pool, tenant isolation, LRU and
  idle eviction, and moving an isolate to another process;
- **workspaces (5 tests):** copy-on-write views that never touch the base
  repo, independent workspaces on one repo, merge back as a git branch,
  layer cleanup on drop, and forking a workspace mid-task;
- **hardening (8 tests):** the private root hides host files and other
  sandboxes, `HostFs` keeps the host view, Unix sockets work only where no
  host socket is reachable, the allow-list default and the per-runtime
  profiles, and an owner that forks without exec and is SIGKILLed still
  takes the sandbox down;
- **compile-fail (6 doc tests)** for the rules the compiler enforces;
- **C and Zig smoke tests.**

The hardening costs about 4.5 ms per `Sandbox::new` and 0.8 ms on the first
`run` ([bench/RESULTS.md](bench/RESULTS.md#hardening-delta-agenthardening-2026-12-03)).

Next: rootless mode, a template mount namespace in the zygote to win back
the rootfs cost, lending an isolate through a revocable stdio proxy, and
an explicit `fork()` that copies a running sandbox (pbas's `Clone`).

## License

No license has been chosen yet, so for now all rights are reserved.

[Back to top](#top)
