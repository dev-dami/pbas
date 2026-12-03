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
  `CLOEXEC`, so `exec` drops it. `fork` without `exec` would copy it; that
  is the one way to alias a sandbox, like `unsafe` in Rust.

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

Startup: pin the owner channel at fd 3 and the cgroup dir at fd 4, put
`/dev/null` on 0 to 2, `close_range` the rest (including every fd the parent
had open), make mounts private, mount `/proc`, set the hostname, build the
Landlock ruleset, block SIGCHLD into a signalfd, and send `READY`. Then it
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

## 6. Threat model, v0.1

Inside: an untrusted command running as uid 65534 in the sandbox.

- It can't signal or ptrace init (pid 1 ignores signals it has no handler
  for, and init is root).
- It can't leave its cgroup (cgroupfs is root-owned) or exceed its limits.
- Under `WorkdirOnly` it can't write outside its workdir, including world
  writable `/tmp`.
- Under `NoNet` it has no interfaces besides a down `lo`.
- It can read what uid 65534 can read on the host. A private rootfs fixes
  this (next).
- A kernel bug can break all of this; run inside a VM for hostile code.

## 7. Next

1. **Rootfs**: `pivot_root` into a Pelican image (an `Fs` axis value).
2. **Seccomp**: a default deny list on every command.
3. **Rootless**: user namespaces and a delegated cgroup subtree.
4. **Freeze and thaw** as `&mut self` operations (`cgroup.freeze`): Pelican's
   hibernate.
5. **`fork()`**: an explicit deep copy of workdir and state, pbas's `Clone`.
6. **C ABI** so Pelican's Zig code can own, move and lend pbas sandboxes,
   with the same rules enforced at run time.
