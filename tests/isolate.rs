//! Isolates: freeze/thaw, pools, tenants, and moving one to another
//! process. Needs root; skipped otherwise.

use pbas::{Isolate, IsolatePool, Sandbox, Strict, Tenants};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn root() -> bool {
    let ok = unsafe { libc::geteuid() } == 0;
    if !ok {
        eprintln!("skipped: needs root");
    }
    ok
}

/// A Python guest that runs each request as Python code in one persistent
/// namespace and replies with the value of `out`.
const GUEST: &str = r#"
import os, struct, sys, threading
i, o = sys.stdin.buffer, sys.stdout.buffer
g = {"os": os, "threading": threading}
while True:
    h = i.read(4)
    if len(h) < 4:
        break
    req = i.read(struct.unpack("<I", h)[0])
    g["out"] = ""
    try:
        exec(req.decode(), g)
        rep = str(g["out"]).encode()
    except Exception as e:
        rep = ("error: " + type(e).__name__).encode()
    o.write(struct.pack("<I", len(rep)) + rep)
    o.flush()
"#;

const T: Duration = Duration::from_secs(10);

fn argv() -> [&'static str; 3] {
    ["python3", "-c", GUEST]
}

fn text(r: Vec<u8>) -> String {
    String::from_utf8(r).unwrap()
}

fn cpu_usec(cg: &Path) -> u64 {
    std::fs::read_to_string(cg.join("cpu.stat"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("usage_usec "))
        .unwrap()
        .parse()
        .unwrap()
}

/// Host pids of every process under `cg`.
fn pids(cg: &Path) -> Vec<i32> {
    let mut v = Vec::new();
    if let Ok(t) = std::fs::read_to_string(cg.join("cgroup.procs")) {
        v.extend(t.lines().filter_map(|l| l.parse::<i32>().ok()));
    }
    if let Ok(rd) = std::fs::read_dir(cg) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                v.extend(pids(&e.path()));
            }
        }
    }
    v
}

fn pid_alive(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

fn wait_gone(p: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while p.exists() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

#[test]
fn worker_freeze_and_thaw_keep_state() {
    if !root() {
        return;
    }
    let sb = Sandbox::<Strict>::new("wfz").unwrap();
    let mut w = sb.worker(&argv()).unwrap();
    assert_eq!(text(w.call(b"x = 41; out = x", T).unwrap()), "41");
    w.freeze().unwrap();
    assert!(w.frozen());
    // A call thaws it for the call and freezes it back.
    assert_eq!(text(w.call(b"out = x", T).unwrap()), "41");
    assert!(w.frozen());
    w.thaw().unwrap();
    assert!(!w.frozen());
    let mut w = w.freeze_when_idle(true);
    assert!(w.frozen(), "freeze_when_idle freezes at once");
    assert_eq!(text(w.call(b"x += 1; out = x", T).unwrap()), "42");
    assert!(w.frozen(), "frozen again after the call");
    assert!(w.alive());
}

#[test]
fn isolate_freeze_then_thaw_keeps_state() {
    if !root() {
        return;
    }
    let mut iso = Isolate::<Strict>::start("ifz", &argv()).unwrap();
    assert!(iso.frozen(), "frozen when idle by default");
    assert_eq!(
        text(iso.call(b"x = [1] * 1000; out = len(x)", T).unwrap()),
        "1000"
    );
    assert!(iso.frozen());
    iso.thaw().unwrap();
    assert!(!iso.frozen());
    iso.freeze().unwrap();
    assert_eq!(
        text(iso.call(b"x.append(2); out = len(x)", T).unwrap()),
        "1001"
    );
    let mut iso = iso.freeze_when_idle(false);
    assert!(!iso.frozen());
    assert_eq!(text(iso.call(b"out = len(x)", T).unwrap()), "1001");
    assert!(!iso.frozen());
    assert!(iso.stats().unwrap().memory_bytes > 0);
}

#[test]
fn frozen_isolate_uses_no_cpu_and_dies_instantly() {
    if !root() {
        return;
    }
    let mut iso = Isolate::<Strict>::start("icpu", &argv()).unwrap();
    // A thread that spins forever, then the call returns and it freezes.
    let spin = b"threading.Thread(target=lambda: [0 for _ in iter(int, 1)], daemon=True).start()";
    iso.call(spin, T).unwrap();
    let cg = iso.guest_cgroup().unwrap().to_path_buf();
    assert!(iso.frozen());
    let a = cpu_usec(&cg);
    std::thread::sleep(Duration::from_millis(300));
    let frozen_used = cpu_usec(&cg) - a;
    assert!(frozen_used < 1000, "frozen guest used {frozen_used} us");
    // Thawed, the spinner really burns CPU.
    iso.thaw().unwrap();
    let a = cpu_usec(&cg);
    std::thread::sleep(Duration::from_millis(300));
    assert!(cpu_usec(&cg) - a > 50_000, "spinner runs when thawed");
    iso.freeze().unwrap();

    let sbcg = iso.cgroup().to_path_buf();
    let ps = pids(&sbcg);
    assert!(ps.len() >= 2, "init and guest: {ps:?}");
    let t = Instant::now();
    drop(iso);
    let took = t.elapsed();
    assert!(!sbcg.exists(), "cgroup removed by drop");
    assert!(ps.iter().all(|p| !pid_alive(*p)), "every pid gone");
    assert!(took < Duration::from_secs(1), "drop took {took:?}");
}

#[test]
fn pool_alloc_is_fast_and_isolates_are_fresh() {
    if !root() {
        return;
    }
    let pool = IsolatePool::<Strict>::with_warmup("ipool", &argv(), 3, b"warm = 1").unwrap();
    assert_eq!(pool.wait_full(Duration::from_secs(60)), 3);
    let t = Instant::now();
    let mut iso = pool.alloc().unwrap();
    let took = t.elapsed();
    assert!(took < Duration::from_millis(20), "alloc took {took:?}");
    assert!(iso.frozen());
    // Warmed up, never used by anyone else.
    assert_eq!(
        text(iso.call(b"out = (warm, 'x' in globals())", T).unwrap()),
        "(1, False)"
    );
    let mut other = pool.alloc().unwrap();
    assert_ne!(other.id(), iso.id());
    assert_eq!(
        text(other.call(b"out = 'x' in globals()", T).unwrap()),
        "False"
    );
    let cg = iso.cgroup().to_path_buf();
    pool.free(iso);
    assert!(wait_gone(&cg));
}

#[test]
fn tenants_are_isolated_and_evicted() {
    if !root() {
        return;
    }
    let pool = IsolatePool::<Strict>::new("iten", &argv(), 2).unwrap();
    let mut t = Tenants::new(pool, 2);
    let wd_a = text(
        t.call(
            "a",
            b"secret = 's3'; open('secret', 'w').write('s3'); out = os.getcwd()",
            T,
        )
        .unwrap(),
    );
    let uid_a: u32 = text(t.call("a", b"out = os.getuid()", T).unwrap())
        .parse()
        .unwrap();
    let uid_b: u32 = text(t.call("b", b"out = os.getuid()", T).unwrap())
        .parse()
        .unwrap();
    assert_ne!(uid_a, uid_b, "each tenant has its own uid");
    assert_eq!(uid_a, t.get("a").unwrap().uid());
    // b sees neither a's variables nor a's files.
    assert_eq!(
        text(t.call("b", b"out = 'secret' in globals()", T).unwrap()),
        "False"
    );
    let read = format!("out = open('{wd_a}/secret').read()");
    let got = text(t.call("b", read.as_bytes(), T).unwrap());
    assert!(got.starts_with("error:"), "b read a's file: {got}");
    assert_eq!(text(t.call("a", b"out = secret", T).unwrap()), "s3");

    // LRU: b is now least recently used; a third tenant evicts it.
    let cg_b = t.get("b").unwrap().cgroup().to_path_buf();
    t.call("c", b"out = 1", T).unwrap();
    assert_eq!(t.len(), 2);
    assert!(t.get("b").is_none() && t.get("a").is_some());
    assert!(wait_gone(&cg_b), "evicted tenant killed");

    // Idle reaping.
    let cgs: Vec<PathBuf> = ["a", "c"]
        .iter()
        .map(|k| t.get(k).unwrap().cgroup().to_path_buf())
        .collect();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(t.reap_idle(Duration::from_millis(100)), 2);
    assert!(t.is_empty());
    assert!(cgs.iter().all(|c| wait_gone(c)));
    // A reaped tenant starts fresh.
    assert_eq!(
        text(t.call("a", b"out = 'secret' in globals()", T).unwrap()),
        "False"
    );
}

#[test]
fn a_dead_tenant_starts_fresh() {
    if !root() {
        return;
    }
    let pool = IsolatePool::<Strict>::new("idead", &argv(), 1).unwrap();
    let mut t = Tenants::new(pool, 4);
    t.call("a", b"x = 1", T).unwrap();
    assert!(t.call("a", b"os._exit(3)", T).is_err());
    assert!(t.get("a").is_none());
    assert_eq!(
        text(t.call("a", b"out = 'x' in globals()", T).unwrap()),
        "False"
    );
}

/// The other side of `move_to_another_process`: runs only when re-executed
/// with PBAS_ISO_HELPER set. Receives an isolate, then for each line on
/// stdin calls it and prints `REPLY <reply> frozen=<bool>`.
#[test]
fn isolate_helper_recv() {
    let Ok(path) = std::env::var("PBAS_ISO_HELPER") else {
        return;
    };
    let s = UnixStream::connect(path).unwrap();
    let mut iso = Isolate::<Strict>::recv(&s).unwrap();
    // Write to the fd, not through println!, which the harness captures.
    let mut out = std::io::stdout().lock();
    writeln!(out, "REPLY got {}", iso.id()).unwrap();
    out.flush().unwrap();
    for line in std::io::stdin().lines() {
        let r = text(iso.call(line.unwrap().as_bytes(), T).unwrap());
        writeln!(out, "REPLY {r} frozen={}", iso.frozen()).unwrap();
        out.flush().unwrap();
    }
}

#[test]
fn move_to_another_process() {
    if !root() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("pbas-iso-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sock");
    let listener = UnixListener::bind(&path).unwrap();
    let mut peer = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "isolate_helper_recv",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PBAS_ISO_HELPER", &path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (stream, _) = listener.accept().unwrap();

    let mut iso = Isolate::<Strict>::start("imv", &argv()).unwrap();
    assert_eq!(text(iso.call(b"x = 41; out = x", T).unwrap()), "41");
    let (id, cg) = (iso.id().to_string(), iso.cgroup().to_path_buf());
    iso.send(&stream).unwrap(); // `iso` is gone from this process

    let mut out = BufReader::new(peer.stdout.take().unwrap());
    let mut next = || loop {
        let mut line = String::new();
        assert!(out.read_line(&mut line).unwrap() > 0, "helper exited");
        // libtest's "test ... " may share the line.
        if let Some((_, r)) = line.trim().split_once("REPLY ") {
            return r.to_string();
        }
    };
    assert_eq!(next(), format!("got {id}"));
    let mut stdin = peer.stdin.take().unwrap();
    writeln!(stdin, "x += 1; out = x").unwrap();
    assert_eq!(next(), "42 frozen=true", "state moved; receiver refreezes");
    assert!(cg.exists(), "alive: the new owner holds it");

    drop(stdin); // the new owner exits and drops it
    assert!(peer.wait().unwrap().success());
    assert!(wait_gone(&cg));
    let _ = std::fs::remove_dir_all(&dir);
}
