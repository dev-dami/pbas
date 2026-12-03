//! Workspaces against `git worktree` on a real repo: time to a usable
//! checkout, disk per checkout, time to remove. Run as root:
//!   PBAS_REPO=/path/to/clone cargo run --release --example workspaces
//! It writes to that repo (worktrees, branches), so point it at a clone.
use pbas::{Strict, Workspace};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

fn du(p: &Path) -> u64 {
    let o = Command::new("du").args(["-sb"]).arg(p).output().unwrap();
    String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("0")
        .parse()
        .unwrap_or(0)
}
fn git(repo: &Path, args: &[&str]) {
    let o = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}
fn p50(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let repo = std::env::var("PBAS_REPO").expect("PBAS_REPO=<a clone to write to>");
    let repo = Path::new(&repo);
    let files = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["ls-files"])
            .output()
            .unwrap()
            .stdout,
    )
    .lines()
    .count();
    let n_ws = 50;
    let n_wt = 4;

    // pbas workspaces
    let mut open = vec![];
    let mut wss = vec![];
    for _ in 0..n_ws {
        let t = Instant::now();
        let ws = Workspace::<Strict>::open("bench", repo).unwrap();
        open.push(t.elapsed().as_secs_f64() * 1000.0);
        wss.push(ws);
    }
    let mut edit = vec![];
    for ws in wss.iter_mut() {
        let t = Instant::now();
        let out = ws
            .run(&[
                "sh",
                "-c",
                "echo change >> README.md && git status --porcelain | wc -l",
            ])
            .unwrap();
        assert!(out.success(), "{}", String::from_utf8_lossy(&out.stderr));
        edit.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let ws_disk: u64 = wss.iter().map(|w| w.layer_bytes().unwrap()).sum::<u64>() / n_ws as u64;
    let t = Instant::now();
    let c = wss[0].commit("bench change").unwrap();
    let commit_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert!(c.is_some());
    let t = Instant::now();
    wss[0].merge_into("pbas-bench/merged").unwrap();
    let merge_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    drop(wss);
    let ws_drop = t.elapsed().as_secs_f64() * 1000.0 / n_ws as f64;

    // git worktree
    let mut wt_add = vec![];
    let mut wt_disk = 0;
    let dirs: Vec<_> = (0..n_wt)
        .map(|i| repo.with_extension(format!("wt{i}")))
        .collect();
    for (i, d) in dirs.iter().enumerate() {
        let t = Instant::now();
        git(
            repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                &format!("pbas-bench/wt{i}"),
                d.to_str().unwrap(),
            ],
        );
        wt_add.push(t.elapsed().as_secs_f64() * 1000.0);
        wt_disk += du(d);
    }
    let t = Instant::now();
    for d in &dirs {
        git(
            repo,
            &["worktree", "remove", "--force", d.to_str().unwrap()],
        );
    }
    let wt_rm = t.elapsed().as_secs_f64() * 1000.0 / n_wt as f64;
    for i in 0..n_wt {
        git(repo, &["branch", "-q", "-D", &format!("pbas-bench/wt{i}")]);
    }
    git(repo, &["branch", "-q", "-D", "pbas-bench/merged"]);

    let mib = |b: u64| b as f64 / (1 << 20) as f64;
    println!(
        "Repo: {files} tracked files, {:.0} MiB checkout.\n",
        mib(du(repo)) - mib(du(&repo.join(".git")))
    );
    println!("| per checkout | time to a usable checkout, ms p50 | disk | remove, ms |");
    println!("|---|---|---|---|");
    println!(
        "| **pbas `Workspace`** ({n_ws} open at once) | {:.1} | {:.0} KiB after an edit | {:.1} |",
        p50(open),
        ws_disk as f64 / 1024.0,
        ws_drop
    );
    println!(
        "| `git worktree add` ({n_wt}) | {:.0} | {:.0} MiB | {:.0} |",
        p50(wt_add),
        mib(wt_disk / n_wt as u64),
        wt_rm
    );
    println!("\nIn a workspace: edit + `git status` {:.0} ms p50; `commit` {:.0} ms; `merge_into` (bundle, fsck, fetch) {:.0} ms.", p50(edit), commit_ms, merge_ms);
}
