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
