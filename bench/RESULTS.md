# pbas benchmark

Host: Linux 6.8.0-151-generic, 4 CPUs (AMD EPYC Processor (with IBPB)), load average 5.33 4.01 3.45 at start (other workloads were running). Full run. Run as root, release build; latency measured round-robin across contenders.

| | create + run `true` + destroy, ms p50 / p95 | exec in a live sandbox, ms p50 / p95 | parallel sandboxes/s | idle memory per sandbox | owner SIGKILLed |
|---|---|---|---|---|---|
| **pbas** | 11.24 / 77.68 | 2.48 / 11.39 | 133 | 17 KiB | dies in 39 ms |
| **pbas, pooled** | 4.30 / 40.93 | n/a | 417 | n/a | n/a |
| **unshare + nsenter** | 12.63 / 41.33 | 8.65 / 33.37 | 304 | n/a | dies in 56 ms |
| **systemd-run** | 187.85 / 426.32 | n/a | 19 | n/a | dies in 44 ms |
| **podman** | 1027.80 / 1420.95 | 309.88 / 689.54 | 3 | 2339 KiB | survives (leaks) |

Time to a ready sandbox (nothing run): `Sandbox::new` 4.34 ms p50 (40.20 p95); `Pool::alloc` 5.3 µs p50 (445.1 p95).

Isolation each contender had:

- **pbas**: pid+mnt+net+ipc+uts ns, cgroup limits, own uid, Landlock, no_new_privs
- **pbas, pooled**: same as pbas; Pool<Strict> keeps 8 fresh sandboxes built ahead, teardown on a reaper thread
- **unshare + nsenter**: pid+mnt+net+ipc+uts ns only: no cgroup limits, runs as root
- **systemd-run**: transient unit: DynamicUser, PrivateNetwork, ProtectSystem=strict, MemoryMax, TasksMax
- **podman**: OCI container (crun): all ns, cgroup limits, uid 65534, seccomp, own rootfs

## Hardening delta (agent/hardening, 2026-12-03)

Private rootfs (h1), the AF_UNIX gate (h2), the allow-list seccomp default
(h3) and the fork guard (h4), against main at 0402f88. `examples/cold.rs`
(60 × create, run `true`, drop; `Sandbox<Strict>`), release builds, four
rounds run alternately on the same host (4 CPUs, load average 2.8-4.0,
other workloads running). Median of the four per-round p50s (and of the per-round minimums), in ms:

| | `Sandbox::new` | first `run` | drop | total |
|---|---|---|---|---|
| main (0402f88) | 4.42 (min 2.18) | 3.55 (min 1.54) | 1.82 (min 0.56) | 9.8 |
| hardening | 8.97 (min 3.97) | 4.31 (min 2.05) | 2.17 (min 0.75) | 15.5 |
| delta | **+4.5** (min +1.8) | +0.8 (min +0.5) | +0.35 (min +0.2) | **+5.7** |

The create cost is the private root: about 15 mount operations in init,
plus detaching the copied host mount tree after `pivot_root`, which waits
for an RCU grace period (strace shows that `umount2` as the slowest single
call). The run cost is installing the longer allow-list filter: the
kernel walks it once per syscall number to fill its action cache. Warm
calls on a live sandbox and `Pool::alloc` are unchanged; a pool hides the
create cost. A template mount namespace held by the zygote (bind the
rootfs once, then `CLONE_NEWNS` copies about 15 mounts and needs no
`pivot_root`) would win most of it back; not done yet.

The full table above was not re-run (it needs podman and systemd-run).
