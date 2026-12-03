# Isolates

`cargo run --release --example isolates`, as root, 6.8.0-151-generic, 4 CPUs, load average 3.60 4.34 3.35 (shared host). The guest is Python 3 running each request with `exec` in one namespace. "First reply" means the guest answered a trivial request.

| step | unit | p50 | p95 | n |
|---|---|---|---|---|
| cold spin-up: `Isolate::start` to first reply | ms | 45.084 | 100.131 | 30 |
| pooled spin-up: `alloc` to first reply | ms | 2.718 | 10.882 | 30 |
| `IsolatePool::alloc` alone | ms | 0.007 | 0.014 | 30 |
| first reply from a pooled isolate frozen >= 1 s, no refill running | ms | 0.837 | 2.804 | 30 |
| freeze (write `cgroup.freeze`, wait for `frozen 1`) | ms | 0.024 | 0.329 | 500 |
| thaw alone | ms | 0.022 | 0.124 | 500 |
| thaw + call | ms | 0.128 | 2.892 | 500 |
| `Isolate::call`, frozen when idle (thaw, call, freeze) | ms | 0.136 | 2.952 | 500 |
| warm call, never frozen | ms | 0.031 | 0.071 | 5000 |
| spin-down: drop (frozen) to cgroup removed | ms | 3.567 | 23.626 | 30 |
| CPU while frozen, guest with a busy-loop thread | us/s | 0.000 | 0.000 | 8 |
| memory per frozen isolate (sandbox `memory.current`) | MiB | 3.918 | 3.926 | 8 |
| guest RSS per frozen isolate (`VmRSS`) | MiB | 10.219 | 10.250 | 8 |

Reading it:

- **Spin-up.** A cold isolate pays for the sandbox (namespaces, cgroup,
  Landlock, seccomp) and the Python start. A pooled one was built and
  warmed ahead of time, so `alloc` is a pop from a free list and the first
  reply costs a thaw, one call and a freeze. The pooled row with refill
  running includes builder threads competing for the 4 CPUs.
- **Freeze and thaw** write `cgroup.freeze` on the guest's own cgroup and
  re-read `cgroup.events` until the kernel reports the new state. The
  kernel delays change notifications on one cgroup file to one per 10 ms,
  so pbas re-reads with a 10 us to 1 ms backoff instead of polling; with
  `POLLPRI` a freeze right after a thaw took 10 ms.
- **Frozen costs no CPU.** Each guest started a thread spinning in a
  busy loop and was then frozen: 0 us of CPU over 2 s.
- **Memory.** `memory.current` is what the sandbox's cgroup is charged
  (anonymous memory and the pages it touched first); `VmRSS` also counts
  shared file pages such as `libpython`, which every isolate maps from the
  same page cache.
- **Spin-down** is synchronous in `Drop`: revoke the guest's slot
  (`cgroup.kill` works on a frozen cgroup), close the owner channel so
  init exits, reap it, remove the cgroup and workdir. `IsolatePool::free` and
  `Tenants` eviction do this on a reaper thread instead.
