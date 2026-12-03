# pbas benchmark

Host: Linux 6.8.0-151-generic, 4 CPUs (AMD EPYC Processor (with IBPB)), load average 4.55 3.71 3.22 at start (other workloads were running). Full run. Run as root, release build; latency measured round-robin across contenders.

| | create + run `true` + destroy, ms p50 / p95 | exec in a live sandbox, ms p50 / p95 | parallel sandboxes/s | idle memory per sandbox | owner SIGKILLed |
|---|---|---|---|---|---|
| **pbas** | 8.04 / 21.81 | 2.00 / 7.73 | 167 | 17 KiB | dies in 53 ms |
| **unshare + nsenter** | 10.88 / 22.66 | 7.19 / 24.66 | 114 | n/a | dies in 48 ms |
| **systemd-run** | 122.38 / 240.27 | n/a | 11 | n/a | dies in 49 ms |
| **podman** | 485.11 / 775.64 | 301.87 / 750.95 | 2 | 2357 KiB | survives (leaks) |

Isolation each contender had:

- **pbas**: pid+mnt+net+ipc+uts ns, cgroup limits, own uid, Landlock, no_new_privs
- **unshare + nsenter**: pid+mnt+net+ipc+uts ns only: no cgroup limits, runs as root
- **systemd-run**: transient unit: DynamicUser, PrivateNetwork, ProtectSystem=strict, MemoryMax, TasksMax
- **podman**: OCI container (crun): all ns, cgroup limits, uid 65534, seccomp, own rootfs
