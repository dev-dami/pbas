//! pbas against the isolation tools on this host.
//!
//! sudo cargo run --release --example bench [-- --quick]
//!
//! Every contender gets the closest isolation it offers to pbas `Strict`:
//! no network, memory and pids limits, an unprivileged user. Results go to
//! bench/results.json and bench/RESULTS.md.

use pbas::{Pool, Sandbox, Strict};
use std::fmt::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const IMAGE: &str = "docker.io/library/postgres:17-alpine";

fn have(cmd: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {cmd}")])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn sh(cmd: &str) -> bool {
    Command::new("sh")
        .args(["-c", cmd])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn out(cmd: &str) -> String {
    Command::new("sh")
        .args(["-c", cmd])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

#[derive(Clone, Copy, Default)]
struct Dist {
    p50: f64,
    p95: f64,
    mean: f64,
    n: usize,
}

fn dist(mut ms: Vec<f64>) -> Dist {
    ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = ms.len();
    if n == 0 {
        return Dist::default();
    }
    let at = |q: f64| ms[((n as f64 - 1.0) * q).round() as usize];
    Dist {
        p50: at(0.5),
        p95: at(0.95),
        mean: ms.iter().sum::<f64>() / n as f64,
        n,
    }
}

struct Contender<'a> {
    name: &'a str,
    isolation: &'a str,
    cold: Option<Dist>,
    warm: Option<Dist>,
    parallel_per_s: Option<f64>,
    idle_kib: Option<f64>,
    owner_kill: Option<String>,
}

const UNSHARE: &str = "unshare --fork --pid --mount-proc --net --ipc --uts --mount --kill-child";
const SYSTEMD: &str = "systemd-run --quiet --wait --pipe --collect -p DynamicUser=yes -p PrivateNetwork=yes \
     -p ProtectSystem=strict -p PrivateTmp=yes -p NoNewPrivileges=yes -p MemoryMax=512M -p TasksMax=256";
fn podman_run(args: &str) -> String {
    format!("podman run --pull never --network none --memory 512m --pids-limit 256 --user 65534 {args} {IMAGE}")
}

/// Parallel throughput: `jobs` cold runs from `workers` threads.
fn parallel(workers: usize, jobs: usize, f: impl Fn() -> bool + Sync) -> Option<f64> {
    let t = Instant::now();
    let ok = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for w in 0..workers {
            let (f, ok) = (&f, &ok);
            s.spawn(move || {
                for _ in (w..jobs).step_by(workers) {
                    if f() {
                        ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            });
        }
    });
    let ok = ok.into_inner();
    (ok == jobs).then(|| jobs as f64 / t.elapsed().as_secs_f64())
}

/// Start an owner process, SIGKILL it, and time how long its sandbox's
/// processes live on. `probe` returns true while the workload still runs.
fn owner_kill(start: &str, probe: &str, cleanup: &str) -> String {
    let mut child = match Command::new("sh")
        .args(["-c", start])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return "n/a".into(),
    };
    let up = Instant::now();
    while !sh(probe) {
        if up.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            sh(cleanup);
            return "did not start".into();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // Kill the owner (sh exec'd into it, so this is the owner itself).
    let _ = child.kill();
    let _ = child.wait();
    let t = Instant::now();
    while sh(probe) {
        if t.elapsed() > Duration::from_secs(5) {
            sh(cleanup);
            return "survives (leaks)".into();
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    format!("dies in {:.0} ms", t.elapsed().as_secs_f64() * 1000.0)
}

fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    let (n_cold, n_warm, n_par, n_idle) = if quick {
        (10, 50, 20, 10)
    } else {
        (40, 300, 100, 50)
    };
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let pbas_bin = std::env::var_os("PBAS_BIN")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("pbas")
        });

    let load = out("cut -d' ' -f1-3 /proc/loadavg");
    type Run = Box<dyn FnMut() -> bool>;
    struct Probe {
        name: &'static str,
        isolation: &'static str,
        cold: Run,
        cold_cap: usize,
        warm: Option<Run>,
        warm_cap: usize,
        cold_ms: Vec<f64>,
        warm_ms: Vec<f64>,
    }
    let mut probes: Vec<Probe> = Vec::new();
    let mut cleanup: Vec<String> = Vec::new();

    probes.push(Probe {
        name: "pbas",
        isolation: "pid+mnt+net+ipc+uts ns, cgroup limits, own uid, Landlock, no_new_privs",
        cold: Box::new(|| {
            let mut sb = Sandbox::<Strict>::new("bench").unwrap();
            sb.run(&["true"]).is_ok_and(|o| o.success())
        }),
        cold_cap: n_cold,
        warm: {
            let mut sb = Sandbox::<Strict>::new("warm").unwrap();
            Some(Box::new(move || {
                sb.run(&["true"]).is_ok_and(|o| o.success())
            }))
        },
        warm_cap: n_warm,
        cold_ms: vec![],
        warm_ms: vec![],
    });
    {
        let pool = Pool::<Strict>::new("pool", 8).unwrap();
        pool.wait_full(Duration::from_secs(30));
        probes.push(Probe {
            name: "pbas, pooled",
            isolation: "same as pbas; Pool<Strict> keeps 8 fresh sandboxes built ahead, teardown on a reaper thread",
            cold: Box::new(move || {
                let Ok(mut sb) = pool.alloc() else { return false };
                let ok = sb.run(&["true"]).is_ok_and(|o| o.success());
                pool.free(sb);
                ok
            }),
            cold_cap: n_cold,
            warm: None,
            warm_cap: 0,
            cold_ms: vec![],
            warm_ms: vec![],
        });
    }
    if have("unshare") {
        let cmd = format!("{UNSHARE} true");
        // Killed by pid at the end of the run; it never needs a wait().
        #[allow(clippy::zombie_processes)]
        let c = Command::new("sh")
            .args(["-c", &format!("exec {UNSHARE} sleep 999")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let pid = out(&format!("pgrep -P {}", c.id()));
        // --kill-child: killing unshare kills the sleep.
        cleanup.push(format!("kill -9 {}", c.id()));
        probes.push(Probe {
            name: "unshare + nsenter",
            isolation: "pid+mnt+net+ipc+uts ns only: no cgroup limits, runs as root",
            cold: Box::new(move || sh(&cmd)),
            cold_cap: n_cold,
            warm: Some(Box::new(move || {
                sh(&format!("nsenter -t {pid} -p -m -n -i -u true"))
            })),
            warm_cap: n_warm,
            cold_ms: vec![],
            warm_ms: vec![],
        });
    }
    if have("systemd-run") {
        let cmd = format!("{SYSTEMD} true");
        probes.push(Probe {
            name: "systemd-run",
            isolation: "transient unit: DynamicUser, PrivateNetwork, ProtectSystem=strict, MemoryMax, TasksMax",
            cold: Box::new(move || sh(&cmd)),
            cold_cap: n_cold,
            warm: None,
            warm_cap: 0,
            cold_ms: vec![],
            warm_ms: vec![],
        });
    }
    let podman = have("podman") && sh(&format!("podman image exists {IMAGE}"));
    if podman {
        let cmd = podman_run("--rm --entrypoint true");
        let id = out(&(podman_run("-d --entrypoint sleep") + " infinity"));
        cleanup.push(format!("podman rm -f -t 0 {id}"));
        probes.push(Probe {
            name: "podman",
            isolation:
                "OCI container (crun): all ns, cgroup limits, uid 65534, seccomp, own rootfs",
            cold: Box::new(move || sh(&cmd)),
            cold_cap: n_cold.min(20),
            warm: Some(Box::new(move || sh(&format!("podman exec {id} true")))),
            warm_cap: n_warm.min(30),
            cold_ms: vec![],
            warm_ms: vec![],
        });
    }

    // Latency, interleaved round-robin so host load hits every contender
    // alike. One warm-up call each first.
    eprintln!("latency, interleaved…");
    for p in probes.iter_mut() {
        (p.cold)();
        if let Some(w) = p.warm.as_mut() {
            w();
        }
    }
    for i in 0..n_cold {
        for p in probes.iter_mut().filter(|p| i < p.cold_cap) {
            let t = Instant::now();
            if (p.cold)() {
                p.cold_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    for i in 0..n_warm {
        for p in probes.iter_mut().filter(|p| i < p.warm_cap) {
            if let Some(w) = p.warm.as_mut() {
                let t = Instant::now();
                if w() {
                    p.warm_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }
    let lat: Vec<(&str, &str, Option<Dist>, Option<Dist>)> = probes
        .iter()
        .map(|p| {
            let d = |v: &Vec<f64>| (!v.is_empty()).then(|| dist(v.clone()));
            (p.name, p.isolation, d(&p.cold_ms), d(&p.warm_ms))
        })
        .collect();
    drop(probes);
    for c in &cleanup {
        sh(c);
    }

    // Time to a ready sandbox, with nothing run in it.
    eprintln!("time to a ready sandbox…");
    let ready_new = {
        let mut v = Vec::new();
        for _ in 0..n_cold {
            let t = Instant::now();
            let sb = Sandbox::<Strict>::new("ready").unwrap();
            v.push(t.elapsed().as_secs_f64() * 1000.0);
            drop(sb);
        }
        dist(v)
    };
    let ready_pool = {
        let pool = Pool::<Strict>::new("ready", 8).unwrap();
        let mut v = Vec::new();
        for _ in 0..n_cold {
            pool.wait_full(Duration::from_secs(5));
            let t = Instant::now();
            let sb = pool.alloc().unwrap();
            v.push(t.elapsed().as_secs_f64() * 1000.0);
            pool.free(sb);
        }
        dist(v)
    };

    let mut rows = Vec::new();
    for (name, isolation, cold, warm) in lat {
        eprintln!("{name}: throughput, memory, owner kill…");
        let (par, idle, kill) = match name {
            "pbas" => {
                let par = parallel(workers, n_par, || {
                    let mut sb = Sandbox::<Strict>::new("par").unwrap();
                    sb.run(&["true"]).is_ok_and(|o| o.success())
                });
                let sbs: Vec<_> = (0..n_idle)
                    .map(|_| Sandbox::<Strict>::new("idle").unwrap())
                    .collect();
                std::thread::sleep(Duration::from_millis(300));
                let total: f64 = sbs
                    .iter()
                    .map(|s| s.stats().unwrap().memory_bytes as f64 / 1024.0)
                    .sum();
                drop(sbs);
                let kill = pbas_bin.exists().then(|| {
                    let probe = "pgrep -f 'sleep 1000$' >/dev/null && grep -qs 'populated 1' /sys/fs/cgroup/pbas/hold-*/cgroup.events";
                    let r = owner_kill(&format!("exec {} hold", pbas_bin.display()), probe, "true");
                    sh("rmdir /sys/fs/cgroup/pbas/hold-* 2>/dev/null; rm -rf /var/lib/pbas/hold-*");
                    r
                });
                (par, Some(total / n_idle as f64), kill)
            }
            "pbas, pooled" => {
                let pool = Pool::<Strict>::new("ppar", 16).unwrap();
                pool.wait_full(Duration::from_secs(30));
                let par = parallel(workers, n_par, || {
                    let Ok(mut sb) = pool.alloc() else {
                        return false;
                    };
                    let ok = sb.run(&["true"]).is_ok_and(|o| o.success());
                    pool.free(sb);
                    ok
                });
                (par, None, None)
            }
            "unshare + nsenter" => {
                let cmd = format!("{UNSHARE} true");
                let par = parallel(workers, n_par, || sh(&cmd));
                let kill = owner_kill(
                    &format!("exec {UNSHARE} sleep 1001"),
                    "pgrep -f 'sleep 1001$' >/dev/null",
                    "pkill -f 'sleep 1001$'",
                );
                (par, None, Some(kill))
            }
            "systemd-run" => {
                let cmd = format!("{SYSTEMD} true");
                let par = parallel(workers, n_par.min(40), || sh(&cmd));
                let kill = owner_kill(
                    &format!("exec {SYSTEMD} -u pbas-bench-kill sleep 1002"),
                    "pgrep -f 'sleep 1002$' >/dev/null",
                    "systemctl stop pbas-bench-kill 2>/dev/null; pkill -f 'sleep 1002$'",
                );
                sh("systemctl stop pbas-bench-kill 2>/dev/null; systemctl reset-failed pbas-bench-kill 2>/dev/null");
                (par, None, Some(kill))
            }
            _ => {
                let cmd = podman_run("--rm --entrypoint true");
                let par = parallel(workers, n_par.min(20), || sh(&cmd));
                let k = n_idle.min(20);
                let ids: Vec<String> = (0..k)
                    .map(|_| out(&(podman_run("-d --entrypoint sleep") + " infinity")))
                    .collect();
                std::thread::sleep(Duration::from_millis(500));
                let cg: f64 = ids
                    .iter()
                    .map(|id| out(&format!("cat /sys/fs/cgroup/machine.slice/libpod-{id}.scope/memory.current 2>/dev/null || echo 0")).parse::<f64>().unwrap_or(0.0) / 1024.0)
                    .sum();
                // Only our containers' conmon processes, not the host's others.
                let conmon: f64 = ids
                    .iter()
                    .map(|id| {
                        out(&format!(
                            "ps -o rss= -p $(podman inspect -f '{{{{.State.ConmonPid}}}}' {id})"
                        ))
                        .parse::<f64>()
                        .unwrap_or(0.0)
                    })
                    .sum();
                sh(&format!("podman rm -f -t 0 {}", ids.join(" ")));
                let kill = owner_kill(
                    &format!(
                        "exec {} 1003",
                        podman_run("--rm --name pbas-bench-kill --entrypoint sleep")
                    ),
                    "pgrep -f 'sleep 1003$' >/dev/null",
                    "podman rm -f -t 0 pbas-bench-kill",
                );
                sh("podman rm -f -t 0 pbas-bench-kill");
                (par, Some((cg + conmon) / k as f64), Some(kill))
            }
        };
        rows.push(Contender {
            name,
            isolation,
            cold,
            warm,
            parallel_per_s: par,
            idle_kib: idle,
            owner_kill: kill,
        });
    }

    // Report.
    let f = |d: &Option<Dist>| {
        d.map_or("n/a".to_string(), |d| {
            format!("{:.2} / {:.2}", d.p50, d.p95)
        })
    };
    let mut md = String::new();
    let host = out("uname -sr");
    let cpu = out("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2");
    let _ = writeln!(md, "# pbas benchmark\n\nHost: {host}, {workers} CPUs ({}), load average {load} at start (other workloads were running). {}. Run as root, release build; latency measured round-robin across contenders.\n", cpu.trim(), if quick { "Quick run" } else { "Full run" });
    let _ = writeln!(md, "| | create + run `true` + destroy, ms p50 / p95 | exec in a live sandbox, ms p50 / p95 | parallel sandboxes/s | idle memory per sandbox | owner SIGKILLed |");
    let _ = writeln!(md, "|---|---|---|---|---|---|");
    for r in &rows {
        let _ = writeln!(
            md,
            "| **{}** | {} | {} | {} | {} | {} |",
            r.name,
            f(&r.cold),
            f(&r.warm),
            r.parallel_per_s.map_or("n/a".into(), |v| format!("{v:.0}")),
            r.idle_kib.map_or("n/a".into(), |v| format!("{v:.0} KiB")),
            r.owner_kill.clone().unwrap_or("n/a".into()),
        );
    }
    let _ = writeln!(
        md,
        "\nTime to a ready sandbox (nothing run): `Sandbox::new` {:.2} ms p50 ({:.2} p95); `Pool::alloc` {:.1} µs p50 ({:.1} p95).",
        ready_new.p50,
        ready_new.p95,
        ready_pool.p50 * 1000.0,
        ready_pool.p95 * 1000.0
    );
    let _ = writeln!(md, "\nIsolation each contender had:\n");
    for r in &rows {
        let _ = writeln!(md, "- **{}**: {}", r.name, r.isolation);
    }
    let json: Vec<String> = rows
        .iter()
        .map(|r| {
            let d = |d: &Option<Dist>| d.map_or("null".into(), |d| format!("{{\"p50\":{:.3},\"p95\":{:.3},\"mean\":{:.3},\"n\":{}}}", d.p50, d.p95, d.mean, d.n));
            format!(
                "{{\"name\":\"{}\",\"cold_ms\":{},\"warm_ms\":{},\"parallel_per_s\":{},\"idle_kib\":{},\"owner_kill\":\"{}\"}}",
                r.name,
                d(&r.cold),
                d(&r.warm),
                r.parallel_per_s.map_or("null".into(), |v| format!("{v:.1}")),
                r.idle_kib.map_or("null".into(), |v| format!("{v:.1}")),
                r.owner_kill.clone().unwrap_or_default()
            )
        })
        .collect();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("bench");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(
        dir.join("results.json"),
        format!("[\n  {}\n]\n", json.join(",\n  ")),
    );
    let _ = std::fs::write(dir.join("RESULTS.md"), &md);
    println!("{md}");
}
