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
    type Fs = WorkdirOnly;     // Landlock: host read-only, writes in the workdir
    const MEMORY_MAX: u64 = 1 << 30;
    const CPU_MAX: f64 = 2.0;
}
```

| Trait | Holds when | Means |
|---|---|---|
| `Offline` | `Net = NoNet` | no network: an empty network namespace |
| `ReadOnlyHost` | `Fs = WorkdirOnly` | writes only in the sandbox workdir and `/dev/null` |
| `Untrusted` | both | safe to hand secrets or hostile input |

Every sandbox, whatever its policy, gets its own pid, mount, IPC and UTS
namespaces, its own cgroup with memory, pids and CPU limits (swap off), its
own unprivileged uid (so sandboxes can't read each other's files), and
`no_new_privs`. Built in: `Strict` (offline,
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

## Use it from Zig or C (Pelican)

`include/pbas.h` is the C ABI and `zig/pbas.zig` wraps it for Zig. C has no
borrow checker, so the same rules are checked at run time, like `RefCell`:
`pbas_send` consumes the handle, and `pbas_run`, `pbas_drop` and `pbas_send`
return `-EBUSY` while a loan forbids them.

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
  seccomp and its own rootfs (pbas doesn't yet).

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

pbas uses Linux namespaces, cgroup v2, Landlock and `no_new_privs`.
Sandboxes share the host kernel. It is not a microVM. Know what v0.1 does
not do yet:

- **No private root filesystem.** Commands see the host filesystem, read-only
  under `WorkdirOnly`, and can read whatever is world-readable. Pelican's
  images will supply the rootfs (`pivot_root`).
- **Unix sockets on the host filesystem stay reachable.** Landlock and an
  empty network namespace don't stop `connect` to a world-writable pathname
  socket. The rootfs and seccomp close this.
- **No seccomp filter yet.**
- **Needs root.** Rootless mode through user namespaces is planned.
- **`fork` without `exec` copies the owner channel.** Two processes would
  then hold it, and the sandbox lives until both drop it. It is `CLOEXEC`,
  so `Command` and `posix_spawn` are safe. This is pbas's `unsafe` edge.

## Status

v0.1 is a working prototype: 13 integration tests (isolation, Landlock,
per-sandbox uids, drop, owner SIGKILL, move between processes, downcast,
both loan kinds, revocation, stalled borrowers, stale guards) and 6 compile-fail doc tests for the rules the compiler
enforces. Next: rootfs, seccomp, rootless, freeze as a `&mut` operation, an
explicit `fork()` for copies (pbas's `Clone`), and a C ABI so Pelican's Zig
code can use it.

## License

No license has been chosen yet, so for now all rights are reserved.

[Back to top](#top)
