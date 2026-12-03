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
