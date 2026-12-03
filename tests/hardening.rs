//! The v0.1 gaps, closed: private rootfs, AF_UNIX, the seccomp allow-list,
//! and fork without exec. These need root. They skip themselves otherwise.

use pbas::{HostFs, NoNet, Policy, Sandbox, Strict};
use std::path::Path;

fn root() -> bool {
    let ok = unsafe { libc::geteuid() } == 0;
    if !ok {
        eprintln!("skipped: needs root");
    }
    ok
}

fn sh(sb: &mut Sandbox<impl Policy>, script: &str) -> (bool, String) {
    let out = sb.run(&["sh", "-c", script]).expect("run");
    let mut s = out.text();
    if !out.success() {
        s.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    (out.success(), s)
}

fn ok(sb: &mut Sandbox<impl Policy>, script: &str) -> String {
    let (good, s) = sh(sb, script);
    assert!(good, "{script}: {s}");
    s
}

/// A world-readable file on the host, outside anything a sandbox should see.
struct HostFile(String);
impl HostFile {
    fn new(tag: &str) -> HostFile {
        let p = format!("/tmp/pbas-h1-{tag}-{}", std::process::id());
        std::fs::write(&p, "host secret\n").unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        HostFile(p)
    }
}
impl Drop for HostFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Lax;
impl Policy for Lax {
    const NAME: &'static str = "lax";
    type Net = NoNet;
    type Fs = HostFs;
}

#[test]
fn h1_strict_sandbox_has_a_private_root() {
    if !root() {
        return;
    }
    let secret = HostFile::new("strict");
    let mut sb = Sandbox::<Strict>::new("h1").unwrap();
    // World-readable host files outside the view can't be read.
    let (read, _) = sh(&mut sb, &format!("cat {}", secret.0));
    assert!(!read, "host /tmp must be hidden");
    let (home, _) = sh(&mut sb, "ls /home /root /run /var/log /srv");
    assert!(!home, "host dirs outside the view must be absent");
    // The root holds only the minimal view.
    let top = ok(&mut sb, "ls -A /");
    for name in top.split_whitespace() {
        assert!(
            [
                "bin", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "sbin", "tmp",
                "usr", "var"
            ]
            .contains(&name),
            "unexpected /{name} in the sandbox root: {top}"
        );
    }
    let dev = ok(&mut sb, "ls -A /dev | tr '\\n' ' '");
    for name in dev.split_whitespace() {
        assert!(
            ["null", "zero", "urandom", "full", "tty", "fd", "stdin", "stdout", "stderr"]
                .contains(&name),
            "unexpected /dev/{name}: {dev}"
        );
    }
    // Other sandboxes' workdirs are not visible, only its own.
    let other = Sandbox::<Strict>::new("h1o").unwrap();
    let parent = sb.workdir().parent().unwrap().display().to_string();
    let listed = ok(&mut sb, &format!("ls -A {parent}"));
    assert_eq!(listed, sb.id(), "only its own workdir under the work root");
    assert!(!listed.contains(other.id()));
    // /proc is fresh, /usr is read-only, the workdir and /tmp are writable,
    // and /tmp is private.
    assert_eq!(ok(&mut sb, "cat /proc/1/comm"), "pbas-init");
    let (w, _) = sh(&mut sb, "touch /usr/pbas-x || touch /etc/pbas-x || touch /pbas-x");
    assert!(!w, "the root and its binds are read-only");
    assert_eq!(ok(&mut sb, "echo hi > f && cat f"), "hi");
    let tmpname = format!("/tmp/pbas-h1-private-{}", sb.id());
    assert_eq!(ok(&mut sb, &format!("echo t > {tmpname} && cat {tmpname}")), "t");
    assert!(!Path::new(&tmpname).exists(), "sandbox /tmp is not host /tmp");
    // Ordinary tools still work.
    assert_eq!(ok(&mut sb, "echo a b | cut -d' ' -f2"), "b");
    assert_eq!(ok(&mut sb, "python3 -c 'print(6*7)'"), "42");
}

#[test]
fn h1_hostfs_policy_keeps_the_host_view() {
    if !root() {
        return;
    }
    let secret = HostFile::new("lax");
    let mut sb = Sandbox::<Lax>::new("h1lax").unwrap();
    assert_eq!(ok(&mut sb, &format!("cat {}", secret.0)), "host secret");
}

/// Make, bind and connect a Unix socket in the workdir; print "unix ok" or
/// the errno of socket(AF_UNIX).
const UNIX_PROBE: &str = r#"
import socket, os, errno
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
except OSError as e:
    print("refused", errno.errorcode[e.errno]); raise SystemExit
s.bind("s.sock"); s.listen(1)
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.connect("s.sock")
a, _ = s.accept(); c.send(b"u"); print("unix ok" if a.recv(1) == b"u" else "unix bad")
"#;

#[test]
fn h2_unix_sockets_work_behind_a_private_root_and_netns() {
    if !root() {
        return;
    }
    let mut sb = Sandbox::<Strict>::new("h2").unwrap();
    let out = sb.run(&["python3", "-c", UNIX_PROBE]).unwrap();
    assert_eq!(out.text(), "unix ok", "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn h2_unix_sockets_stay_refused_where_host_sockets_are_reachable() {
    if !root() {
        return;
    }
    // Host network namespace: the host's abstract sockets are reachable.
    let mut on = Sandbox::<pbas::Online>::new("h2on").unwrap();
    let out = on.run(&["python3", "-c", UNIX_PROBE]).unwrap();
    assert_eq!(out.text(), "refused EPERM");
    // No private root: the host's socket files are reachable.
    let mut lax = Sandbox::<Lax>::new("h2lax").unwrap();
    let out = lax.run(&["python3", "-c", UNIX_PROBE]).unwrap();
    assert_eq!(out.text(), "refused EPERM");
    // A workspace: its lower layer is a host directory that may hold sockets.
    let base = std::env::temp_dir().join(format!("pbas-h2-base-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let mut ws = Sandbox::<Strict>::over("h2ws", &base).unwrap();
    let out = ws.run(&["python3", "-c", UNIX_PROBE]).unwrap();
    assert_eq!(out.text(), "refused EPERM");
    drop(ws);
    let _ = std::fs::remove_dir_all(&base);
}
