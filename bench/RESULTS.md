# pbas benchmark

Host: Linux 6.8.0-151-generic, 4 CPUs (AMD EPYC Processor (with IBPB)), load average 3.25 3.51 3.28 at start (other workloads were running). Full run. Run as root, release build; latency measured round-robin across contenders.

| | create + run `true` + destroy, ms p50 / p95 | exec in a live sandbox, ms p50 / p95 | parallel sandboxes/s | idle memory per sandbox | owner SIGKILLed |
|---|---|---|---|---|---|
| **pbas** | 9.86 / 34.80 | 2.49 / 11.42 | 151 | 22 KiB | dies in 32 ms |
| **pbas, pooled** | 4.96 / 22.76 | n/a | 224 | n/a | n/a |
| **unshare + nsenter** | 11.26 / 36.50 | 8.40 / 34.08 | 374 | n/a | dies in 35 ms |
| **systemd-run** | 107.33 / 405.36 | n/a | 17 | n/a | dies in 30 ms |
| **podman** | 862.34 / 1391.78 | 256.48 / 507.28 | 2 | 2380 KiB | survives (leaks) |

Isolation each contender had:

- **pbas**: pid+mnt+net+ipc+uts ns, cgroup limits, own uid, Landlock, no_new_privs
- **pbas, pooled**: same as pbas; Pool<Strict> keeps 8 fresh sandboxes built ahead, teardown on a reaper thread
- **unshare + nsenter**: pid+mnt+net+ipc+uts ns only: no cgroup limits, runs as root
- **systemd-run**: transient unit: DynamicUser, PrivateNetwork, ProtectSystem=strict, MemoryMax, TasksMax
- **podman**: OCI container (crun): all ns, cgroup limits, uid 65534, seccomp, own rootfs
