//! These need root (namespaces, cgroups). They skip themselves otherwise.

use pbas::{AnySandbox, Borrow, Exclusive, Online, Sandbox, Shared, Strict};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn root() -> bool {
    let ok = unsafe { libc::geteuid() } == 0;
    if !ok {
        eprintln!("skipped: needs root");
    }
    ok
}

fn sh(sb: &mut Sandbox<impl pbas::Policy>, script: &str) -> String {
    let out = sb.run(&["sh", "-c", script]).expect("run");
    assert!(
        out.success(),
        "{script}: status {} stderr {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out.text()
}

fn wait_gone(p: &Path) -> bool {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        let empty = std::fs::read_to_string(p.join("cgroup.events"))
            .map(|e| e.contains("populated 0"))
            .unwrap_or(true);
        if empty {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn baseline_isolation() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("base").unwrap();
    assert_eq!(
        sh(&mut sb, "echo $$"),
        "2",
        "own pid namespace, init is pid 1"
    );
    assert_eq!(sh(&mut sb, "id -u"), "65534");
    assert_eq!(sh(&mut sb, "hostname"), "pbas");
    assert_eq!(
        sh(
            &mut sb,
            "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '"
        ),
        "lo",
        "Offline: empty netns"
    );
    assert_eq!(
        std::fs::read_to_string(sb.cgroup().join("memory.max"))
            .unwrap()
            .trim(),
        (512u64 << 20).to_string()
    );
    assert_eq!(
        std::fs::read_to_string(sb.cgroup().join("pids.max"))
            .unwrap()
            .trim(),
        "256"
    );
}

#[test]
fn landlock_confines_writes_to_workdir() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("fs").unwrap();
    let stray = format!("/tmp/pbas-stray-{}", sb.id());
    let out = sb.run(&["sh", "-c", &format!("echo x > {stray}")]).unwrap();
    assert!(!out.success());
    assert!(!Path::new(&stray).exists());
    assert_eq!(sh(&mut sb, "echo kept > notes && cat notes"), "kept");
    assert_eq!(
        std::fs::read_to_string(sb.workdir().join("notes")).unwrap(),
        "kept\n"
    );
}

#[test]
fn online_shares_host_network() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Online>::new("net").unwrap();
    let host = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_eq!(
        sh(&mut sb, "readlink /proc/self/ns/net"),
        host.to_string_lossy()
    );
}

#[test]
fn drop_kills_everything_inside() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("drop").unwrap();
    sh(&mut sb, "sleep 1000 >/dev/null 2>&1 &");
    assert!(sb.stats().unwrap().pids >= 2, "init and sleep");
    let (cg, wd) = (sb.cgroup().to_path_buf(), sb.workdir().to_path_buf());
    drop(sb);
    assert!(!cg.exists(), "cgroup removed");
    assert!(!wd.exists(), "workdir removed");
}

#[test]
fn owner_sigkill_kills_the_sandbox() {
    if !root() {
        return;
    }
    let mut owner = Command::new(env!("CARGO_BIN_EXE_pbas"))
        .arg("hold")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(owner.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let cg = Path::new(line.trim()).to_path_buf();
    let pids: u64 = std::fs::read_to_string(cg.join("pids.current"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(pids >= 2, "a sleep runs in the sandbox");
    owner.kill().unwrap(); // SIGKILL: no destructor runs
    owner.wait().unwrap();
    assert!(
        wait_gone(&cg),
        "the kernel closed the owner channel and init took the namespace down"
    );
    let _ = std::fs::remove_dir(&cg);
}

#[test]
fn move_to_another_process() {
    if !root() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("pbas-move-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sock");
    let listener = UnixListener::bind(&path).unwrap();
    let mut peer = Command::new(env!("CARGO_BIN_EXE_pbas"))
        .args(["recv", path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (stream, _) = listener.accept().unwrap();

    let mut sb = Sandbox::<Strict>::new("mv").unwrap();
    sh(&mut sb, "echo before > state");
    let (id, cg) = (sb.id().to_string(), sb.cgroup().to_path_buf());
    sb.send(&stream).unwrap(); // `sb` is gone from this process

    let mut out = BufReader::new(peer.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), format!("moved into {id}"));
    assert!(cg.exists(), "still alive: the new owner holds it");

    drop(peer.stdin.take()); // the new owner exits and drops it
    peer.wait().unwrap();
    assert!(wait_gone(&cg));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn downcast_checks_the_policy() {
    if !root() {
        return;
    }
    let (a, b) = UnixStream::pair().unwrap();
    let sb = Sandbox::<Strict>::new("cast").unwrap();
    let id = sb.id().to_string();
    sb.send(&a).unwrap();
    let any = AnySandbox::recv(&b).unwrap();
    assert!(any.policy().starts_with("strict:nonet:workdir"));
    let any = any.downcast::<Online>().expect_err("not Online");
    let mut sb = any.downcast::<Strict>().expect("Strict");
    assert_eq!(sb.id(), id);
    assert_eq!(sh(&mut sb, "echo $PBAS_SANDBOX"), id);
}

#[test]
fn exclusive_loan_runs_then_is_revoked() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("loan").unwrap();
    let mut borrowed: Borrow<Exclusive>;
    {
        let mut loan = sb.lend_mut().unwrap();
        borrowed = loan.take().unwrap();
        let out = borrowed
            .run(&["sh", "-c", "echo borrowed; sleep 1000 >/dev/null 2>&1 &"])
            .unwrap();
        assert_eq!(out.text(), "borrowed");
        assert!(borrowed.alive());
    } // loan guard drops: revoked
    let err = borrowed.run(&["true"]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    assert!(!borrowed.alive());
    // The owner has the sandbox back.
    assert_eq!(sh(&mut sb, "echo mine"), "mine");
}

#[test]
fn shared_loan_observes_across_processes() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("share").unwrap();
    sh(&mut sb, "sleep 1000 >/dev/null 2>&1 &");
    let (a, b) = UnixStream::pair().unwrap();
    let mut loan = sb.lend().unwrap();
    loan.send(&a).unwrap();
    let viewer = std::thread::spawn(move || {
        let borrow = Borrow::<Shared>::recv(&b).unwrap();
        borrow.stats().unwrap()
    });
    let seen = viewer.join().unwrap();
    assert!(seen.pids >= 2 && seen.memory_bytes > 0, "{seen:?}");
    // The owner keeps &self access during a shared loan.
    assert!(sb.stats().unwrap().pids >= 2);
    drop(loan);
}

#[test]
fn borrowed_work_dies_with_the_loan() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("scope").unwrap();
    {
        let mut loan = sb.lend_mut().unwrap();
        let mut b = loan.take().unwrap();
        // A foreground command still running when the loan ends.
        let t = std::thread::spawn(move || b.run(&["sleep", "1000"]));
        std::thread::sleep(Duration::from_millis(300));
        drop(loan);
        let r = t.join().unwrap();
        assert!(r.is_err() || r.unwrap().status == 128 + libc::SIGKILL);
    }
    let end = Instant::now() + Duration::from_secs(3);
    while sb.stats().unwrap().pids > 1 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(sb.stats().unwrap().pids, 1, "only init is left");
    writeln!(std::io::sink(), "{:?}", sb).unwrap();
}
