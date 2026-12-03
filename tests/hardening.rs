//! The v0.1 gaps, closed: private rootfs, AF_UNIX, the seccomp allow-list,
//! and fork without exec. These need root. They skip themselves otherwise.

use pbas::{HostFs, NoNet, Policy, Profile, Runtime, Sandbox, Strict, WorkdirOnly};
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
            ["null", "zero", "urandom", "full", "tty", "fd", "stdin", "stdout", "stderr", "shm"]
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

/// Print the errno (0 on success) of each syscall number given.
const ERRNO_PROBE: &str = r#"
import ctypes, sys
l = ctypes.CDLL(None, use_errno=True)
out = []
for nr in map(int, sys.argv[1:]):
    r = l.syscall(nr, 0, 0, 0, 0, 0)
    out.append(str(0 if r >= 0 else ctypes.get_errno()))
print(" ".join(out))
"#;

macro_rules! profile_policy {
    ($name:ident, $tag:literal, $profile:expr) => {
        struct $name;
        impl Policy for $name {
            const NAME: &'static str = $tag;
            type Net = NoNet;
            type Fs = WorkdirOnly;
            const SECCOMP: Profile = $profile;
        }
    };
}
profile_policy!(DenyOnly, "deny", Profile::DenyList);
profile_policy!(ShellOnly, "shell", Profile::AllowList(Runtime::Shell));
profile_policy!(NodeOnly, "node", Profile::AllowList(Runtime::Node));
profile_policy!(PythonOnly, "python", Profile::AllowList(Runtime::Python));

// x86_64 numbers: vhangup, epoll_create1, unshare, clone3.
#[cfg(target_arch = "x86_64")]
const PROBE_NRS: [&str; 4] = ["153", "291", "272", "435"];

#[test]
#[cfg(target_arch = "x86_64")]
fn h3_default_is_an_allow_list_that_keeps_the_deny_rules() {
    if !root() {
        return;
    }
    assert_eq!(Strict::SECCOMP, Profile::AllowList(Runtime::Any));
    let mut sb = Sandbox::<Strict>::new("h3").unwrap();
    let mut argv = vec!["python3", "-c", ERRNO_PROBE];
    argv.extend(PROBE_NRS);
    let out = sb.run(&argv).unwrap();
    // vhangup is not listed: ENOSYS. epoll_create1 is. unshare stays
    // EPERM, clone3 stays ENOSYS.
    assert_eq!(out.text(), "38 0 1 38", "{}", String::from_utf8_lossy(&out.stderr));
    // The deny-list profile lets unlisted calls reach the kernel, which
    // refuses vhangup for a non-root uid with EPERM.
    let mut d = Sandbox::<DenyOnly>::new("h3d").unwrap();
    let out = d.run(&argv).unwrap();
    assert_eq!(out.text(), "1 0 1 38");
}

#[test]
#[cfg(target_arch = "x86_64")]
fn h3_runtime_profiles_run_their_runtime_and_refuse_the_rest() {
    if !root() {
        return;
    }
    // Shell: coreutils and git work; an event-loop call does not.
    let mut sh_sb = Sandbox::<ShellOnly>::new("h3sh").unwrap();
    let script = "set -e; echo a b | cut -d' ' -f2; mkdir -p d/e; touch d/f; cp d/f d/g; ls d | wc -l; \
        printf 'b\\na\\n' | sort | head -n1; tar cf t.tar d; rm -rf d t.tar; \
        git init -q r; cd r; git -c user.email=a@b -c user.name=a commit -q --allow-empty -m x; git log --oneline | wc -l";
    assert_eq!(ok(&mut sh_sb, script), "b\n3\na\n1");
    let mut argv = vec!["python3", "-c", ERRNO_PROBE];
    argv.extend(PROBE_NRS);
    let out = sh_sb.run(&argv).unwrap();
    assert_eq!(out.text(), "38 38 1 38", "{}", String::from_utf8_lossy(&out.stderr));
    // Python: threads, subprocess, sockets, epoll, multiprocessing.
    let mut py = Sandbox::<PythonOnly>::new("h3py").unwrap();
    let probe = "import threading, subprocess, socket, select, multiprocessing, asyncio\n\
t = threading.Thread(target=print); t.start(); t.join()\n\
assert subprocess.run(['true']).returncode == 0\n\
a, b = socket.socketpair(); select.epoll().register(a)\n\
asyncio.run(asyncio.sleep(0))\n\
with multiprocessing.Pool(2) as p: assert p.map(abs, [-1]) == [1]\n\
print('py ok')";
    let out = py.run(&["python3", "-c", probe]).unwrap();
    assert_eq!(out.text(), "\npy ok", "{}", String::from_utf8_lossy(&out.stderr));
    // Node: fs, child_process, a worker thread, a Unix socket round trip.
    let mut node = Sandbox::<NodeOnly>::new("h3node").unwrap();
    let js = "const fs=require('fs'),cp=require('child_process'),net=require('net'),{Worker}=require('worker_threads');\
fs.writeFileSync('n','x'); cp.execSync('true');\
const w=new Worker('require(\"worker_threads\").parentPort.postMessage(1)',{eval:true});\
w.on('message',()=>{w.terminate(); const s=net.createServer(c=>c.end('u')).listen('n.sock',()=>{\
net.connect('n.sock').on('data',d=>{console.log('node ok');process.exit(0)});});});";
    let out = node.run(&["node", "-e", js]).unwrap();
    assert_eq!(out.text(), "node ok", "{}", String::from_utf8_lossy(&out.stderr));
}

fn wait_empty(cg: &Path) -> bool {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < end {
        let empty = std::fs::read_to_string(cg.join("cgroup.events"))
            .map(|e| e.contains("populated 0"))
            .unwrap_or(true);
        if empty {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    false
}

/// Start `pbas hold-fork [args]` and read its one line.
fn hold_fork(args: &[&str]) -> (std::process::Child, std::path::PathBuf, i64) {
    use std::io::BufRead;
    let mut owner = std::process::Command::new(env!("CARGO_BIN_EXE_pbas"))
        .arg("hold-fork")
        .args(args)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(owner.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let mut it = line.split_whitespace();
    let cg = std::path::PathBuf::from(it.next().expect("cgroup"));
    let n = it.next().expect("number").parse().unwrap();
    (owner, cg, n)
}

fn cleanup(cg: &Path) {
    let _ = std::fs::remove_dir(cg);
    let _ = std::fs::remove_dir_all(Path::new("/var/lib/pbas").join(cg.file_name().unwrap()));
}

#[test]
fn h4_owner_forks_without_exec_then_dies_and_the_sandbox_dies() {
    if !root() {
        return;
    }
    let (mut owner, cg, child) = hold_fork(&[]);
    owner.kill().unwrap(); // SIGKILL: no destructor runs
    owner.wait().unwrap();
    let gone = wait_empty(&cg);
    // The forked child is still alive, holding its copy of everything.
    let child_alive = unsafe { libc::kill(child as i32, 0) } == 0;
    unsafe { libc::kill(child as i32, libc::SIGKILL) };
    cleanup(&cg);
    assert!(child_alive, "the forked child outlived the owner");
    assert!(gone, "the forked child's copy must not keep the sandbox alive");
}

#[test]
fn h4_a_forked_copy_dropping_the_sandbox_does_not_tear_it_down() {
    if !root() {
        return;
    }
    let (mut owner, cg, status) = hold_fork(&["drop"]);
    owner.kill().unwrap();
    owner.wait().unwrap();
    wait_empty(&cg);
    cleanup(&cg);
    assert_eq!(status, 0, "the real owner can still run commands");
}
