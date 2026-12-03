//! Isolate spin-up, freeze, thaw and spin-down costs, as a markdown table.
//! Run as root: cargo run --release --example isolates > bench/ISOLATES.md
use pbas::{Isolate, IsolatePool, Strict};
use std::path::Path;
use std::time::{Duration, Instant};

/// Runs each request as Python code in one namespace; replies with `out`.
const PY: &str = "import struct,sys,threading\ni,o=sys.stdin.buffer,sys.stdout.buffer\ng={'threading':threading}\nwhile True:\n h=i.read(4)\n if len(h)<4: break\n g['out']=''\n exec(i.read(struct.unpack('<I',h)[0]).decode(),g)\n r=str(g['out']).encode()\n o.write(struct.pack('<I',len(r))+r); o.flush()\n";
const ARGV: [&str; 3] = ["python3", "-c", PY];
const T: Duration = Duration::from_secs(10);

fn row(name: &str, unit: &str, mut v: Vec<f64>) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p = |q: f64| v[((v.len() as f64 - 1.0) * q) as usize];
    println!(
        "| {name} | {unit} | {:.3} | {:.3} | {} |",
        p(0.5),
        p(0.95),
        v.len()
    );
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn read_u64(p: &Path, key: Option<&str>) -> u64 {
    let s = std::fs::read_to_string(p).unwrap_or_default();
    match key {
        None => s.trim().parse().unwrap_or(0),
        Some(k) => s
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
    }
}

fn main() {
    let host = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let cpus = std::thread::available_parallelism().map_or(0, |n| n.get());
    println!("# Isolates\n");
    println!(
        "`cargo run --release --example isolates`, as root, {}, {cpus} CPUs, load average {} (shared host). \
         The guest is Python 3 running each request with `exec` in one namespace. \
         \"First reply\" means the guest answered a trivial request.\n",
        kernel.trim(),
        host.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
    );
    println!("| step | unit | p50 | p95 | n |\n|---|---|---|---|---|");

    // Cold: new sandbox, start Python, first reply.
    let cold = (0..30)
        .map(|_| {
            let t = Instant::now();
            let mut iso = Isolate::<Strict>::start("bcold", &ARGV).unwrap();
            iso.call(b"out=1", T).unwrap();
            ms(t)
        })
        .collect();
    row("cold spin-up: `Isolate::start` to first reply", "ms", cold);

    // Pooled: alloc a warmed, frozen isolate, first reply.
    let pool = IsolatePool::<Strict>::with_warmup("bpool", &ARGV, 4, b"out=0").unwrap();
    let mut alloc_only = Vec::new();
    let pooled = (0..30)
        .map(|_| {
            pool.wait_full(Duration::from_secs(60));
            let t = Instant::now();
            let mut iso = pool.alloc().unwrap();
            alloc_only.push(ms(t));
            iso.call(b"out=1", T).unwrap();
            let d = ms(t);
            pool.free(iso);
            d
        })
        .collect();
    row("pooled spin-up: `alloc` to first reply", "ms", pooled);
    row("`IsolatePool::alloc` alone", "ms", alloc_only);
    // The same, but the pool may not refill while we measure, so the
    // builder threads don't compete for the CPU with the first call.
    let mut held: Vec<Isolate<Strict>> = (0..30).map(|_| pool.alloc().unwrap()).collect();
    pool.wait_full(Duration::from_secs(60));
    std::thread::sleep(Duration::from_secs(1));
    let quiet = held
        .iter_mut()
        .map(|iso| {
            let t = Instant::now();
            iso.call(b"out=1", T).unwrap();
            ms(t)
        })
        .collect();
    row(
        "first reply from a pooled isolate frozen >= 1 s, no refill running",
        "ms",
        quiet,
    );
    drop(held);

    // Freeze, thaw, calls, on one isolate.
    let mut iso = Isolate::<Strict>::start("bwarm", &ARGV)
        .unwrap()
        .freeze_when_idle(false);
    iso.call(b"x=0", T).unwrap();
    let freeze = (0..500)
        .map(|_| {
            iso.thaw().unwrap();
            let t = Instant::now();
            iso.freeze().unwrap();
            ms(t)
        })
        .collect();
    row(
        "freeze (write `cgroup.freeze`, wait for `frozen 1`)",
        "ms",
        freeze,
    );
    let thaw = (0..500)
        .map(|_| {
            iso.freeze().unwrap();
            let t = Instant::now();
            iso.thaw().unwrap();
            ms(t)
        })
        .collect();
    row("thaw alone", "ms", thaw);
    let thaw_call = (0..500)
        .map(|_| {
            iso.freeze().unwrap();
            let t = Instant::now();
            iso.thaw().unwrap();
            iso.call(b"x+=1", T).unwrap();
            ms(t)
        })
        .collect();
    row("thaw + call", "ms", thaw_call);
    let mut iso = iso.freeze_when_idle(true);
    let idle_call = (0..500)
        .map(|_| {
            let t = Instant::now();
            iso.call(b"x+=1", T).unwrap();
            ms(t)
        })
        .collect();
    row(
        "`Isolate::call`, frozen when idle (thaw, call, freeze)",
        "ms",
        idle_call,
    );
    let mut iso = iso.freeze_when_idle(false);
    let warm = (0..5000)
        .map(|_| {
            let t = Instant::now();
            iso.call(b"x+=1", T).unwrap();
            ms(t)
        })
        .collect();
    row("warm call, never frozen", "ms", warm);
    drop(iso);

    // Spin-down: drop to cgroup gone.
    let down = (0..30)
        .map(|_| {
            let mut iso = Isolate::<Strict>::start("bdown", &ARGV).unwrap();
            iso.call(b"out=1", T).unwrap();
            let cg = iso.cgroup().to_path_buf();
            let t = Instant::now();
            drop(iso);
            while cg.exists() {
                std::hint::spin_loop();
            }
            ms(t)
        })
        .collect();
    row("spin-down: drop (frozen) to cgroup removed", "ms", down);

    // Frozen fleet: CPU and memory per idle isolate.
    let spin = b"threading.Thread(target=lambda: [0 for _ in iter(int, 1)], daemon=True).start()";
    let mut fleet: Vec<Isolate<Strict>> = (0..8)
        .map(|_| {
            let mut iso = Isolate::<Strict>::start("bidle", &ARGV).unwrap();
            iso.call(b"out=1", T).unwrap();
            iso
        })
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    let mem: Vec<f64> = fleet
        .iter()
        .map(|i| read_u64(&i.cgroup().join("memory.current"), None) as f64 / (1 << 20) as f64)
        .collect();
    let rss: Vec<f64> = fleet
        .iter()
        .map(|i| {
            let procs = std::fs::read_to_string(i.guest_cgroup().unwrap().join("cgroup.procs"))
                .unwrap_or_default();
            procs
                .lines()
                .map(|p| read_u64(Path::new(&format!("/proc/{p}/status")), Some("VmRSS:")))
                .sum::<u64>() as f64
                / 1024.0
        })
        .collect();
    for i in &mut fleet {
        i.call(spin, T).unwrap(); // a busy-loop thread, then frozen
    }
    let cpu_before: Vec<u64> = fleet
        .iter()
        .map(|i| {
            read_u64(
                &i.guest_cgroup().unwrap().join("cpu.stat"),
                Some("usage_usec "),
            )
        })
        .collect();
    let window = Duration::from_secs(2);
    std::thread::sleep(window);
    let cpu: Vec<f64> = fleet
        .iter()
        .zip(cpu_before)
        .map(|(i, b)| {
            let a = read_u64(
                &i.guest_cgroup().unwrap().join("cpu.stat"),
                Some("usage_usec "),
            );
            (a - b) as f64 / window.as_secs_f64()
        })
        .collect();
    row(
        "CPU while frozen, guest with a busy-loop thread",
        "us/s",
        cpu,
    );
    row(
        "memory per frozen isolate (sandbox `memory.current`)",
        "MiB",
        mem,
    );
    row("guest RSS per frozen isolate (`VmRSS`)", "MiB", rss);
}
