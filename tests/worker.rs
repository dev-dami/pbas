//! Event-loop workers, long-lived processes, and the seccomp filter.
//! Needs root; skipped otherwise.

use pbas::{Sandbox, Strict};
use std::io::{ErrorKind, Read, Write};
use std::time::{Duration, Instant};

fn root() -> bool {
    let ok = unsafe { libc::geteuid() } == 0;
    if !ok {
        eprintln!("skipped: needs root");
    }
    ok
}

/// A Python guest: reads framed requests, replies with a framed answer.
/// "count" returns how many calls it has served (state persists), "hang"
/// starts a grandchild and never replies, "big" replies with 1 MiB.
const GUEST: &str = r#"
import os, struct, subprocess, sys, time
i, o = sys.stdin.buffer, sys.stdout.buffer
n = 0
while True:
    h = i.read(4)
    if len(h) < 4:
        break
    req = i.read(struct.unpack("<I", h)[0])
    n += 1
    if req == b"count":
        rep = str(n).encode()
    elif req == b"hang":
        subprocess.Popen(["sleep", "1000"])
        time.sleep(1000)
    elif req == b"big":
        rep = b"x" * (1 << 20)
    elif req == b"twice":
        o.write(struct.pack("<I", 1) + b"a")
        rep = b"b"
    else:
        rep = req.upper()
    o.write(struct.pack("<I", len(rep)) + rep)
    o.flush()
"#;

const T: Duration = Duration::from_secs(5);

#[test]
fn a_worker_serves_many_calls_and_keeps_state() {
    if !root() {
        return;
    }
    let sb = Sandbox::<Strict>::new("wk").unwrap();
    let mut w = sb.worker(&["python3", "-c", GUEST]).unwrap();
    assert_eq!(w.call(b"hello", T).unwrap(), b"HELLO");
    for _ in 0..200 {
        assert_eq!(w.call(b"abc", T).unwrap(), b"ABC");
    }
    assert_eq!(w.call(b"count", T).unwrap(), b"202");
    assert_eq!(w.call(b"", T).unwrap(), b"");
    assert!(w.alive());
}

#[test]
fn a_missed_deadline_kills_the_worker_and_what_it_started() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("wk").unwrap();
    {
        let mut w = sb.worker(&["python3", "-c", GUEST]).unwrap();
        assert_eq!(w.call(b"x", T).unwrap(), b"X");
        let t = Instant::now();
        let e = w.call(b"hang", Duration::from_millis(300)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(w.call(b"x", T).unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert!(!w.alive());
    }
    // The guest and its `sleep 1000` are gone; only init is left, and the
    // sandbox still works.
    let end = Instant::now() + T;
    while sb.stats().unwrap().pids > 1 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(sb.stats().unwrap().pids, 1);
    assert!(sb.run(&["true"]).unwrap().success());
}

#[test]
fn oversized_or_unasked_output_kills_the_worker() {
    if !root() {
        return;
    }
    let sb = Sandbox::<Strict>::new("wk").unwrap();
    let mut w = sb
        .worker(&["python3", "-c", GUEST])
        .unwrap()
        .max_frame(64 * 1024);
    assert_eq!(
        w.call(b"big", T).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert!(!w.alive());

    let mut w = sb.worker(&["python3", "-c", GUEST]).unwrap();
    assert_eq!(w.call(b"twice", T).unwrap(), b"a");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(w.call(b"x", T).unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn a_crashing_guest_is_reported_with_its_stderr() {
    if !root() {
        return;
    }
    let sb = Sandbox::<Strict>::new("wk").unwrap();
    let mut w = sb
        .worker(&[
            "python3",
            "-c",
            "import sys; sys.stdin.buffer.read(4); raise SystemExit('boom')",
        ])
        .unwrap();
    assert_eq!(
        w.call(b"x", T).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    assert!(String::from_utf8_lossy(w.stderr_tail()).contains("boom"));
}

#[test]
fn a_guest_that_closes_stderr_does_not_spin_the_host() {
    if !root() {
        return;
    }
    let sb = Sandbox::<Strict>::new("wk").unwrap();
    let guest = format!("import os; os.close(2)\n{GUEST}");
    let mut w = sb.worker(&["python3", "-c", &guest]).unwrap();
    assert_eq!(w.call(b"x", T).unwrap(), b"X");
    let cpu = || {
        let mut r: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut r) };
        r.ru_utime.tv_sec as f64
            + r.ru_stime.tv_sec as f64
            + (r.ru_utime.tv_usec + r.ru_stime.tv_usec) as f64 / 1e6
    };
    let c = cpu();
    assert_eq!(
        w.call(b"hang", Duration::from_millis(500))
            .unwrap_err()
            .kind(),
        ErrorKind::TimedOut
    );
    assert!(cpu() - c < 0.1, "spun {:.2}s of CPU waiting", cpu() - c);
}

#[test]
fn spawn_streams_and_dropping_the_proc_kills_its_tree() {
    if !root() {
        return;
    }
    let sb = Sandbox::<Strict>::new("sp").unwrap();
    let mut p = sb.spawn(&["cat"]).unwrap();
    p.stdin.as_mut().unwrap().write_all(b"streamed\n").unwrap();
    p.stdin = None;
    let mut s = String::new();
    p.stdout.as_mut().unwrap().read_to_string(&mut s).unwrap();
    assert_eq!(s, "streamed\n");
    assert_eq!(p.wait().unwrap(), 0);

    // Two at once, each with children; dropping one leaves the other.
    let mut b = sb.spawn(&["sh", "-c", "sleep 1000; true"]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let with_b = sb.stats().unwrap().pids;
    let a = sb
        .spawn(&["sh", "-c", "sleep 1000 & sleep 1000; true"])
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(sb.stats().unwrap().pids, with_b + 3);
    drop(a);
    let end = Instant::now() + T;
    while sb.stats().unwrap().pids > with_b && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(sb.stats().unwrap().pids, with_b);
    assert_eq!(b.try_wait().unwrap(), None);
}

#[test]
fn seccomp_refuses_new_namespaces_and_io_uring() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("sc").unwrap();
    let out = sb.run(&["unshare", "-U", "true"]).unwrap();
    assert!(!out.success(), "a user namespace must be refused");
    let probe = r#"
import ctypes, os
l = ctypes.CDLL(None, use_errno=True)
def errno(nr, *a):
    r = l.syscall(nr, *a)
    return 0 if r >= 0 else ctypes.get_errno()
print(errno(272, 0x10000000))         # unshare(CLONE_NEWUSER)
print(errno(56, 0x10000000 | 17, 0, 0, 0, 0))  # clone(CLONE_NEWUSER)
print(errno(425, 8, ctypes.c_void_p(0)))       # io_uring_setup
print(errno(321, 0, 0, 0))             # bpf
print(errno(435, 0, 0))                # clone3 -> ENOSYS
print(errno(41, 1, 1, 0))              # socket(AF_UNIX): fine behind a private root and netns
import socket; a, b = socket.socketpair(); a.send(b"p"); print("pair" if b.recv(1) == b"p" else "nopair")
print(errno(41, 2, 2, 0))              # socket(AF_INET, DGRAM) is fine
print(errno(41, 16, 3, 4))             # netlink NETLINK_SOCK_DIAG
print(errno(41, 16, 3, 0))             # netlink NETLINK_ROUTE is fine
"#;
    let out = sb.run(&["python3", "-c", probe]).unwrap();
    let got = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        got.split_whitespace().collect::<Vec<_>>(),
        ["1", "1", "1", "1", "38", "0", "pair", "0", "1", "0"],
        "{got}"
    );
    // Ordinary process work still runs: threads, fork, exec.
    let out = sb
        .run(&["python3", "-c", "import subprocess, threading; t = threading.Thread(target=print); t.start(); t.join(); print(subprocess.run(['echo', 'ok'], capture_output=True).stdout.decode())"])
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok"));
}
