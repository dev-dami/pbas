# pbas design

The message: **a sandbox is a value with exactly one owner process; the
kernel's lifetime for that process is the sandbox's lifetime.**

## 1. Ownership is one socket end

`Sandbox::new` makes a `SOCK_SEQPACKET` pair. The init keeps one end; the
owner keeps the other, the owner channel. Owning the sandbox means holding
that end.

- **Drop.** Closing the owner end gives init EOF. Init is pid 1 of its pid
  namespace, so when it exits the kernel SIGKILLs every process in the
  namespace. `Drop` also writes `cgroup.kill`, waits on the pidfd, and
  removes the cgroup and workdir.
- **Owner death.** The kernel closes every fd of a dead process, SIGKILL
  included, so the same EOF arrives. No destructor has to run. Only the
  empty cgroup and workdir are left, and `pbas::gc()` removes those.
- **Move.** `send(self)` passes the owner end, the pidfd and the cgroup dir
  fd with `SCM_RIGHTS`, then closes this process's copies without tearing
  anything down. The socket never closes in between, so the sandbox never
  notices. The sender stays the init's parent and reaps it later
  (`MOVED`).
- **Not `Clone`.** Two owners would mean two copies of the end. The end is
  `CLOEXEC`, so `exec` drops it. `fork` without `exec` would copy it, so
  every owner end is recorded in a lock-free fd bitmap (`src/forksafe.rs`)
  and a `pthread_atfork` child handler `dup3`s `/dev/null` over each one:
  the child's fd number stays valid but no longer references the socket.
  `Inner` also records its owner pid, and a copy in any other pid never
  tears down. A raw `clone` skips glibc's handlers; such a child can't tear
  the sandbox down, but its copy keeps the sandbox alive until it exits or
  execs.

`PR_SET_PDEATHSIG` is not used: it ties the sandbox to the thread that
created it, and would kill a sandbox that was moved.

## 2. Init: a broker that can't allocate

The owner may be multi-threaded. A raw `clone3` copies only the calling
thread, so any lock another thread held (malloc, stdio, glibc's thread list)
stays locked forever in the child. Init therefore:

- never execs, and never allocates, locks or panics;
- reads only memory the owner prepared before the clone (`InitCfg`: argv
  buffers are statics, env pointers are prebuilt);
- creates processes with raw `clone3`, not glibc `fork` (which takes the
  malloc locks);
- changes credentials with raw `setresuid` and `setresgid`. glibc's
  `setuid` signals every thread on its list, and this process inherited the
  list without the threads, so it waits forever. The integration tests hit
  exactly this under parallel load before the fix.

Init never blocks on a peer. Replies go out with `MSG_DONTWAIT`; if a
loan's socket is full because the borrower stopped reading, init drops that
loan. A borrower can't stall pid 1, so it can't stall the owner either.

Startup: pin the owner channel at fd 3 and the cgroup dir at fd 4, put
`/dev/null` on 0 to 2, `close_range` the rest (including every fd the parent
had open), make mounts private, mount `/proc` (or, with a private root,
build the root and `pivot_root` into it; see below), set the hostname,
build the Landlock ruleset, block SIGCHLD into a signalfd, and send
`READY`.

**The private root** (`src/rootfs.rs`, `WorkdirOnly` only). After any
workspace overlay is on the workdir, init clones the workdir with
`open_tree(OPEN_TREE_CLONE | AT_RECURSIVE)`, mounts a tmpfs on `/tmp` as
the staging root and `chdir`s into it, then fills it with relative paths:
`/usr`, `/bin`, `/sbin`, `/lib*` as recursive binds made read-only,
nosuid and nodev with `mount_setattr(AT_RECURSIVE)` (symlinks such as
usrmerge's are copied as symlinks); an allow-list of `/etc` entries, each
bound over an empty file or directory (symlinks followed, so
`resolv.conf` binds the real file); the five device nodes, bound and left
writable (a read-only mount doesn't stop device writes anyway); private
tmpfs mounts on `tmp` and `dev/shm`; a fresh `proc`; and the workdir clone
attached at its host path, so `HOME`, `TMPDIR`, `chdir` and the Landlock
rules keep naming it. `pivot_root(".", ".")` then `umount2(".",
MNT_DETACH)` drops the old root, and the root is remounted read-only. All
paths are static or built in a static buffer, so init still doesn't
allocate. Landlock then grants writes in the workdir, `/tmp` and
`/dev/shm`. Then it
loops on `poll` over the signalfd and up to 16 channels.

Each command is a raw `clone3` child of init that dups its stdio, resets the
signal mask and dispositions, calls `setsid`, drops to the policy uid, sets
`no_new_privs`, applies Landlock, closes everything above fd 2, `chdir`s to
the workdir and `execve`s with a clean environment.

## 3. Borrowing

| | `&T` | `&mut T` |
|---|---|---|
| owner API | `lend(&self) -> Lent<'_, Shared>` | `lend_mut(&mut self) -> Lent<'_, Exclusive>` |
| borrower API | `Borrow<Shared>`: `stats`, `alive` | `Borrow<Exclusive>`: also `run` |
| while it is out | owner keeps `&self` methods | owner can't call anything on `sb` |

Each loan has a slot and a generation. `REVOKE` names both, so a guard
outliving its loan (the borrower left and the slot was reused) can't
revoke the newer loan.

In the owner's process the borrow checker enforces the table: the guard's
lifetime is the borrow's. Across processes the init enforces it: each loan
is a new channel with a mode, and init refuses `exec` on shared ones.

An fd can't be taken back from another process. So the borrower holds a
channel whose authority lives in init. When the guard drops, the owner sends
`REVOKE`, and init closes its end (the borrower gets EOF) and writes
`cgroup.kill` in the loan's own child cgroup (`l<slot>`). Every command a
borrower starts is cloned straight into that cgroup, so revocation kills
everything it started, even processes that double-forked or called
`setsid`. Work done under a borrow does not outlive the borrow.

## 4. Process traits

The traits are facts about the sandbox process, like `Send` and `Sync` are
facts about data and threads:

```rust
pub trait Offline: Policy<Net = NoNet> {}
impl<P: Policy<Net = NoNet>> Offline for P {}
```

- The axes (`NetMode`, `FsMode`) are sealed, and the kernel flags come from
  them (`NEW_NETNS`, `LANDLOCK`). A policy's types decide what gets built.
- The supertrait bound makes an `Offline` impl for a `HostNet` policy a type
  error (E0271), so the trait can't lie.
- `Sandbox::new` then checks the result: the sandbox's pid, mount and (if
  `Offline`) net namespace inodes must differ from the owner's.

## 5. Crossing a process boundary with a type

Types don't exist at run time, so a moved sandbox carries a fingerprint
(name, axes, limits, uid). `Sandbox::<P>::recv` compares it with
`fingerprint::<P>()`. `AnySandbox` is `Box<dyn Any>`: hold it untyped,
then `downcast::<P>()` returns `Err(self)` on a mismatch, so a wrong guess
doesn't destroy the sandbox.

The receiver trusts nothing else in the message. The cgroup and workdir
paths are rebuilt from the id and its own roots (the id must be
`[a-z0-9-]`), the cgroup fd must be that directory, and the pidfd must be a
pidfd. Otherwise a hostile sender could point `Drop` at any directory.

## 6. Allocation: the pool

The name is literal: sandboxes are allocated. `Pool<P>` is a free list.
Builder threads keep N fresh sandboxes ready; `alloc` pops one (a mutex
and a `VecDeque`, so microseconds) and moves ownership to the caller; an
empty pool falls back to building inline and counts a miss. `free` sends a
finished sandbox to a reaper thread whose `drop` does the teardown, so
the caller never waits for cgroup removal. Freed sandboxes are destroyed,
never recycled: a sandbox that ran code is dirty, and a fresh one is cheap.

Spawning inside a sandbox is vfork-style: init clones commands with
`CLONE_VM | CLONE_VFORK` on a private static stack, so no page tables are
copied. That matters because init is a fork of the owner and carries its
address space.

### Workspaces

`Sandbox::over(base)` mounts an overlay on the workdir:

- **lower:** `base`, idmapped so its owner on disk appears as the sandbox's
  uid. The sandbox can then edit files it doesn't own without a chown,
  which would copy them.
- **upper:** `<work root>/.layers/<id>/upper`.
- **options:** `metacopy=on`, so chmod and rename copy metadata only, and
  `redirect_dir=on`.

The owner builds it as a detached mount in four steps:

1. `open_tree(OPEN_TREE_CLONE)` clones `base`.
2. `mount_setattr(MOUNT_ATTR_IDMAP)` idmaps the clone, using a user
   namespace made by a child that only sits there while its maps are
   written.
3. A helper thread attaches the clone in a throwaway mount namespace of
   its own. overlayfs clones each lower layer, and the kernel only clones
   attached mounts.
4. `fsopen`/`fsmount` builds the overlay there.

Init receives one fd and does a single `move_mount` onto its workdir,
before the Landlock ruleset, so the rules name the overlay. Init stays
allocation-free.

**Git.** The overlay gives every file a new inode and device, and git
then distrusts its index and re-hashes the tree. mtime, size and mode
carry over, so workspace sandboxes get `core.checkStat=minimal` through
`GIT_CONFIG_*` in their environment. `git status` then costs what it does
on the host.

**Merge** is a bundle, not a shared object store. The untrusted side runs
`git bundle create - <base>..HEAD`. The host only parses the result
(`fetch` with `transfer.fsckObjects`). No host git process ever reads an
untrusted repo's config or hooks.

The base is live: changing it under running workspaces is allowed by
overlayfs but makes their view undefined. Point workspaces at a checkout
you don't touch. One `git worktree` can serve as the base for any number of
workspaces.

### The zygote

Forking init straight from the owner copies the owner's page tables, sends
TLB-shootdown IPIs to every CPU running an owner thread, and leaves init
COW-sharing the owner's heap for its whole life. perf put that at about 30%
of create CPU, and it grows with the owner, which for Pelican is a large
daemon. So the owner execs its own binary once as a *zygote* (an
`.init_array` hook catches the exec before `main`) and asks it, over a
socket, to fork each init into the namespaces and cgroup. The zygote is
small and has one thread, so its forks are cheap and don't depend on the
owner's size. The owner starts one more zygote, up to one per CPU and at
most 4, only when every running one is busy.

Ownership doesn't move. The owner makes the init socket pair and sends
the init end with the request; the zygote forks, closes its copies and
hands back a pidfd. The zygote exits on EOF from the owner. If the hook
isn't in the main executable (pbas loaded as a `.so`), or
`PBAS_FORK_INIT=1` is set, creation falls back to forking from the owner.

Tried first and rejected: exec'ing a fresh init for *every* sandbox. On
kernel 6.8 that made `Sandbox::new` 13-16 ms p50 against 3-5 ms. Paying
the exec once, for the zygote, keeps the benefit without that cost.

### Workers: an event loop for untrusted code

`spawn` puts a long-lived process in a loan slot of its own: an exclusive
channel to init plus a child cgroup. Revoking the slot kills the process
tree and leaves the sandbox alive, so a `Proc` behaves like a borrow: it
holds `&Sandbox`, and dropping it kills what it ran. A `Worker` frames
requests over that process's stdio and treats every byte coming back as
hostile. Every call has a deadline. Reads are capped at exactly one reply,
so stray bytes show up at the next call rather than corrupting it. Any
breach kills the worker. A warm call is a pipe round trip, about 20-40 µs,
against 40+ ms to start Python for each event.

### Isolates: freeze between events

An `Isolate` owns a sandbox and a worker on it. The worker borrows the
sandbox, so the isolate keeps the sandbox in a leaked `Box` at a fixed
address, holds the worker as `Worker<'static>` (as the C ABI does), and
drops the worker first. The worker's loan slot has a cgroup of its own,
`<sandbox>/l<slot>`, so freezing it freezes the guest and its children but
not init, which keeps serving stats, revocation and the owner channel.

Freeze and thaw write `cgroup.freeze` and wait for `cgroup.events` to say
`frozen 1` or `frozen 0`, at most 1 s. They re-read the file with a short
backoff rather than poll it: the kernel delays change notifications on one
cgroup file to one per 10 ms, which made a freeze right after a thaw cost
10 ms. The worker remembers that it froze the guest, so `call` thaws it
and freezes it back; with `freeze_when_idle`, every call does. A failed
freeze or thaw kills the guest, so an idle isolate is frozen or dead.
`cgroup.kill` wakes frozen tasks to die, so drop stays instant.

`IsolatePool` is `Pool` with the guest started and optionally warmed by
one request before the isolate is frozen and queued. `Tenants` maps keys
to isolates, evicts the least recently used at its cap, and reaps idle
ones; teardown goes to the pool's reaper thread. Isolation between tenants
is the sandbox's, not a language runtime's: separate processes, uids,
namespaces and cgroups.

Moving an isolate sends two messages: an `ISOLATE` message with the
worker's loan channel, stdin, stdout and stderr, its slot and generation,
and its state; then the sandbox's ordinary `MOVE`. The sender disarms its
copy so dropping it doesn't revoke the slot. The receiver checks the
policy fingerprint as for a sandbox and that the slot's cgroup exists.
Lending an isolate is left out: a loan must end, and the guest's pipes,
once handed over, can't be revoked without a proxy that owns them.

## 7. Threat model

Inside: an untrusted command running in the sandbox under its own uid from
a reserved range (`0x60000000` + up to 2^20). Workdirs are mode 700 and
owned by that uid, under a root-owned work root (`/var/lib/pbas`, refused if
anyone else can write to it).

- It can't signal or ptrace init (pid 1 ignores signals it has no handler
  for, and init is root).
- It can't leave its cgroup (cgroupfs is root-owned) or exceed its limits.
- Under `WorkdirOnly` it can't write outside its workdir and its own
  private `/tmp` and `/dev/shm` tmpfs mounts (charged to its cgroup); the
  host's world-writable `/tmp` is not even visible.
- Under `NoNet` it has no interfaces besides a down `lo`.
- It can read other sandboxes' files only if a policy sets a shared fixed
  `UID`.
- Under `WorkdirOnly` it sees a private root: the host's `/usr`, `/bin`,
  `/sbin`, `/lib*` and an `/etc` allow-list, read-only, and nothing else of
  the host. It can read what is world-readable in those. Under `HostFs` it
  can read what is world-readable anywhere on the host.
- It can open new Unix sockets only where no host socket is reachable: a
  private root (no host socket files; `/usr` and the `/etc` allow-list are
  assumed to hold none, true of the hosts tested), its own network
  namespace (no host abstract sockets) and no workspace overlay (its lower
  layer is an arbitrary host directory). Elsewhere seccomp refuses
  `socket(AF_UNIX)`.
- It can't make namespaces or use io_uring, bpf, ptrace and the other
  calls the seccomp filter refuses, and by default it can make only the
  calls on the allow-list (`Profile::AllowList`); anything else gets
  ENOSYS. That shrinks the kernel interface a guest can attack.
- A fork of the owner that doesn't exec can't keep a sandbox alive or tear
  it down (section 1).
- A kernel bug can break all of this; run inside a VM for hostile code.

### Seccomp profiles

`Policy::SECCOMP` picks the filter. Every profile starts the same way:
native ABI only (others are killed), x32 numbers killed, the deny-list
with EPERM, `clone3` with ENOSYS, the `socket` family checks and the
`clone` flag check. `Profile::DenyList` then allows everything else.
`Profile::AllowList(runtime)` instead walks a list of allowed numbers and
returns ENOSYS at the end, which libcs and runtimes read as "this kernel
lacks it" and fall back from. The lists (`CORE` for a shell with
coreutils and git, plus `RUNTIME` for Python, plus a few calls for Node,
plus extras for `Any`) come from `strace -f` of each runtime's workload.
All ten filters (five profiles, with and without `AF_UNIX`) are built at
compile time, so installing one in init's child allocates nothing. The
kernel's action cache records which calls are always allowed, so the walk
costs once per call number, not per call; attaching the longest filter
costs about 0.5 ms on the first `run`.

## 8. Next

1. **Rootless mode** (designed, not built). Without root, the owner can't
   make cgroups, set uids or mount. The plan:
   - *Namespaces.* The zygote (or the owner, when there is none) makes a
     user namespace first, with `CLONE_NEWUSER` alongside the others, and
     the owner writes its maps: the owner's uid to 0 inside, and the
     sandbox uid range from `/etc/subuid` through `newuidmap` (setuid,
     run once per sandbox, or once per zygote with one large range carved
     up per sandbox). Init is root inside its own user namespace only, so
     `pivot_root`, binds, tmpfs and `/proc` work as now. A fresh `/proc`
     needs a fully visible `/proc` in the parent mount namespace, which
     an unprivileged host has.
   - *Cgroups.* A delegated subtree: systemd's `Delegate=yes` on the
     owner's unit, or `systemd-run --user --scope -p Delegate=yes` once.
     The owner creates sandbox cgroups under it; `CLONE_INTO_CGROUP`,
     `cgroup.kill` and `cgroup.freeze` all work in a delegated subtree.
     Memory, pids and CPU controllers must be enabled in it.
   - *Workspaces.* Idmapped mounts need `CAP_SYS_ADMIN` in the user
     namespace that owns the mount, so the overlay is built inside the
     sandbox's user namespace (kernel 5.11+ allows unprivileged overlayfs
     there) instead of by the owner.
   - *What weakens.* The guest's uid is 0 inside its user namespace, so
     seccomp's refusal of new namespaces matters more (it stays), and
     Landlock and the allow-list are the main filesystem and kernel
     limits. Per-sandbox uids need the subuid range; without one, all
     sandboxes share one uid.
   - *Test plan.* Run the ownership, worker and hardening suites as an
     unprivileged user with a delegated cgroup; skip workspaces until the
     overlay moves inside.
2. **Template mount namespace.** The private root costs about 4.5 ms per
   create, mostly binds and detaching the copied host tree. The zygote
   could build the root once in a mount namespace of its own; each init
   would then `CLONE_NEWNS` from it (about 15 mounts to copy), mount its
   own `/proc`, `/tmp` and `/dev/shm`, and `move_mount` a detached clone
   of its workdir that the owner sends, as workspaces already do.
3. **Pelican images** as the root: an `Fs` axis value that binds an image
   instead of the host's `/usr`.
4. **Lend an isolate**: a stdio proxy in the owner, so a borrower's access
   to the guest can be revoked like any loan.
5. **`fork()`**: an explicit deep copy of workdir and state, pbas's `Clone`.

Done since v0.1 began: the C ABI and Zig binding, the pool, the zygote,
the seccomp deny-list, workers, isolates (freeze and thaw, pools,
tenants, moves), the private root, the `AF_UNIX` gate, allow-list
seccomp profiles, and fork-safe owner channels.
