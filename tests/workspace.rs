//! Copy-on-write workspaces over a repo, and merging them back with git.
//! Needs root; skipped otherwise.

use pbas::{Change, Strict, Workspace};
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> bool {
    let ok = unsafe { libc::geteuid() } == 0;
    if !ok {
        eprintln!("skipped: needs root");
    }
    ok
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A small git repo owned by root, with a 20 MiB file.
fn repo(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pbas-ws-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src/deep")).unwrap();
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
    std::fs::write(dir.join("src/deep/gone.txt"), "bye\n").unwrap();
    std::fs::write(dir.join("big.bin"), vec![7u8; 20 << 20]).unwrap();
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["add", "-A"]);
    git(
        &dir,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    );
    dir
}

fn sh(ws: &mut Workspace<Strict>, script: &str) -> String {
    let out = ws.run(&["sh", "-c", script]).unwrap();
    assert!(
        out.success(),
        "{script}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.text()
}

#[test]
fn a_workspace_changes_its_view_and_never_the_base() {
    if !root() {
        return;
    }
    let base = repo("view");
    let mut ws = Workspace::<Strict>::open("ws", &base).unwrap();
    assert_eq!(sh(&mut ws, "cat README.md"), "hello");
    sh(
        &mut ws,
        "echo more >> README.md && echo new > NEW && rm src/deep/gone.txt && chmod +x big.bin && mv src/deep src/moved",
    );
    assert_eq!(sh(&mut ws, "cat README.md"), "hello\nmore");
    // The base is untouched.
    assert_eq!(
        std::fs::read_to_string(base.join("README.md")).unwrap(),
        "hello\n"
    );
    assert!(base.join("src/deep/gone.txt").exists());
    assert!(!base.join("NEW").exists());

    let ch = ws.changes().unwrap();
    assert!(ch.contains(&Change::Written("README.md".into())), "{ch:?}");
    assert!(ch.contains(&Change::Written("NEW".into())), "{ch:?}");
    assert!(ch.contains(&Change::Metadata("big.bin".into())), "{ch:?}");
    assert!(
        ch.iter().any(|c| matches!(c, Change::Renamed { to, from } if to == Path::new("src/moved") && from == Path::new("src/deep"))),
        "{ch:?}"
    );
    // A chmod on 20 MiB copied metadata only.
    assert!(
        ws.layer_bytes().unwrap() < 1 << 20,
        "{} bytes",
        ws.layer_bytes().unwrap()
    );
    drop(ws);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn workspaces_on_one_repo_are_independent() {
    if !root() {
        return;
    }
    let base = repo("indep");
    let mut a = Workspace::<Strict>::open("wa", &base).unwrap();
    let mut b = Workspace::<Strict>::open("wb", &base).unwrap();
    assert_ne!(a.uid(), b.uid());
    sh(&mut a, "echo a > README.md");
    assert_eq!(sh(&mut b, "cat README.md"), "hello");
    assert_eq!(sh(&mut a, "cat README.md"), "a");
    drop((a, b));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn commits_merge_back_as_a_branch() {
    if !root() {
        return;
    }
    let base = repo("merge");
    let mut ws = Workspace::<Strict>::open("wm", &base).unwrap();
    assert_eq!(ws.commit("nothing").unwrap(), None);
    sh(&mut ws, "echo fixed > src/lib.rs && echo doc > DOC.md");
    // git sees only the real changes, not the whole tree as modified.
    assert_eq!(
        sh(&mut ws, "git status --porcelain"),
        " M src/lib.rs\n?? DOC.md"
    );
    let c = ws.commit("fix lib").unwrap().unwrap();
    let got = ws.merge_into("agent/fix").unwrap();
    assert_eq!(got, c);
    // The base has a new branch with the change, and its own checkout and
    // current branch are as they were.
    assert_eq!(git(&base, &["show", "agent/fix:src/lib.rs"]), "fixed");
    assert_eq!(
        git(&base, &["log", "-1", "--format=%s", "agent/fix"]),
        "fix lib"
    );
    assert_eq!(git(&base, &["rev-parse", "--abbrev-ref", "HEAD"]), "main");
    assert_eq!(
        std::fs::read_to_string(base.join("src/lib.rs")).unwrap(),
        "pub fn f() {}\n"
    );
    assert!(ws.merge_into("bad..name").is_err());
    drop(ws);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn the_layer_is_removed_with_the_sandbox() {
    if !root() {
        return;
    }
    let base = repo("gone");
    let ws = Workspace::<Strict>::open("wg", &base).unwrap();
    let layer = Path::new("/var/lib/pbas/.layers").join(ws.id());
    assert!(layer.exists());
    drop(ws);
    assert!(!layer.exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_fork_starts_from_the_parents_changes_and_then_diverges() {
    if !root() {
        return;
    }
    let base = repo("fork");
    let mut a = Workspace::<Strict>::open("fa", &base).unwrap();
    sh(
        &mut a,
        "echo parent >> README.md && echo p > P.txt && rm src/deep/gone.txt && chmod +x big.bin",
    );
    let mut b = a.fork("fb").unwrap();
    assert_ne!(a.uid(), b.uid());
    assert_eq!(sh(&mut b, "cat README.md P.txt"), "hello\nparent\np");
    assert_eq!(sh(&mut b, "test -e src/deep/gone.txt || echo gone"), "gone");
    assert_eq!(sh(&mut b, "test -x big.bin && echo x"), "x");
    // The fork can write what it inherited, and the two diverge.
    sh(&mut b, "echo child >> README.md");
    assert_eq!(sh(&mut a, "cat README.md"), "hello\nparent");
    assert_eq!(sh(&mut b, "tail -1 README.md"), "child");
    // git in the fork agrees with the files.
    assert_eq!(
        sh(&mut b, "git status --porcelain | sort | tr '\\n' ' '"),
        " D src/deep/gone.txt  M README.md  M big.bin ?? P.txt "
    );
    let c = b.commit("from the fork").unwrap().unwrap();
    assert_eq!(b.merge_into("agent/fork").unwrap(), c);
    assert!(b.layer_bytes().unwrap() < 4 << 20);
    drop((a, b));
    let _ = std::fs::remove_dir_all(&base);
}
