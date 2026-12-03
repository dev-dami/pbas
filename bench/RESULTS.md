# pbas benchmark

Host: Linux 6.8.0-151-generic, 4 CPUs (AMD EPYC Processor (with IBPB)), load average 3.27 3.24 3.22 at start (other workloads were running). Full run. Run as root, release build; latency measured round-robin across contenders.

| | create + run `true` + destroy, ms p50 / p95 | exec in a live sandbox, ms p50 / p95 | parallel sandboxes/s | idle memory per sandbox | owner SIGKILLed |
|---|---|---|---|---|---|
| **pbas** | 9.17 / 24.02 | 2.91 / 19.53 | 57 | 18 KiB | dies in 39 ms |
| **pbas, pooled** | 5.45 / 22.85 | n/a | 107 | n/a | n/a |
| **unshare + nsenter** | 10.26 / 63.02 | 10.06 / 50.31 | 133 | n/a | dies in 41 ms |
| **systemd-run** | 111.21 / 338.08 | n/a | 14 | n/a | survives (leaks) |
| **podman** | 696.49 / 1146.12 | 485.25 / 987.34 | 3 | 2377 KiB | survives (leaks) |

Time to a ready sandbox (nothing run): `Sandbox::new` 8.85 ms p50 (34.45 p95); `Pool::alloc` 12.0 µs p50 (1502.5 p95).

Isolation each contender had:

- **pbas**: pid+mnt+net+ipc+uts ns, cgroup limits, own uid, Landlock, no_new_privs
- **pbas, pooled**: same as pbas; Pool<Strict> keeps 8 fresh sandboxes built ahead, teardown on a reaper thread
- **unshare + nsenter**: pid+mnt+net+ipc+uts ns only: no cgroup limits, runs as root
- **systemd-run**: transient unit: DynamicUser, PrivateNetwork, ProtectSystem=strict, MemoryMax, TasksMax
- **podman**: OCI container (crun): all ns, cgroup limits, uid 65534, seccomp, own rootfs
