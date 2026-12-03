//! Workspaces: many sandboxes on one repo, each with its own changes, and
//! a way to merge them back. It works like `git worktree`, but it doesn't
//! copy the checkout.
//!
//! [`Workspace::open`] builds a sandbox whose workdir is a copy-on-write
//! view of a directory, through an overlay (see `layer.rs`). Untouched files
//! are read from the base. A file is copied into the sandbox's layer only
//! when its content is written. A chmod or rename copies only metadata.
//!
//! Merging goes through git and never runs host git inside the untrusted
//! tree. The sandbox commits in its view and writes a `git bundle` of the
//! new commits to stdout. The host then fetches that bundle into the base
//! repo as a branch, with `transfer.fsckObjects` on. After that it's
//! ordinary git: review, merge, rebase.

use crate::layer::{self, Change};
use crate::policy::Policy;
use crate::sandbox::{work_root, Sandbox};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A sandbox over a copy-on-write view of a directory.
///
/// ```no_run
/// use pbas::{Strict, Workspace};
/// let mut ws = Workspace::<Strict>::open("agent", "/srv/repo".as_ref())?;
/// ws.run(&["sh", "-c", "echo fix >> README.md"])?;   // base untouched
/// ws.commit("fix the readme")?;
/// let commit = ws.merge_into("agent/fix")?;           // a branch in /srv/repo
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Workspace<P: Policy> {
    sb: Sandbox<P>,
    base: PathBuf,
    /// The base repo's HEAD when the workspace opened, if it is a git repo.
    head: Option<String>,
}

const GIT_ID: [&str; 6] = [
    "-c",
    "user.name=pbas",
    "-c",
    "user.email=pbas@sandbox",
    "-c",
    "commit.gpgsign=false",
];

impl<P: Policy> Workspace<P> {
    /// Open a workspace over `base`.
    pub fn open(name: &str, base: &Path) -> io::Result<Self> {
        let base = base.canonicalize()?;
        let head = host_git(&base, &["rev-parse", "--verify", "-q", "HEAD"])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let sb = Sandbox::over(name, &base)?;
        Ok(Workspace { sb, base, head })
    }

    pub fn base(&self) -> &Path {
        &self.base
    }

    /// The base commit, if the base is a git repo.
    pub fn base_commit(&self) -> Option<&str> {
        self.head.as_deref()
    }

    fn upper(&self) -> PathBuf {
        layer::dir_of(&work_root(), self.sb.id()).join("upper")
    }

    /// What the sandbox has changed so far, read from its layer.
    pub fn changes(&self) -> io::Result<Vec<Change>> {
        layer::changes(&self.upper())
    }

    /// Bytes the workspace's own layer takes on disk.
    pub fn layer_bytes(&self) -> io::Result<u64> {
        fn du(p: &Path) -> io::Result<u64> {
            use std::os::unix::fs::MetadataExt;
            let mut n = 0;
            for e in fs::read_dir(p)? {
                let e = e?;
                let m = e.metadata()?;
                n += m.blocks() * 512;
                if m.is_dir() {
                    n += du(&e.path())?;
                }
            }
            Ok(n)
        }
        du(&self.upper())
    }

    /// Commit everything changed in the workspace, inside the sandbox.
    /// Returns the new commit, or `None` if nothing changed.
    pub fn commit(&mut self, message: &str) -> io::Result<Option<String>> {
        self.git(&["add", "-A"])?;
        let status = self.git(&["status", "--porcelain"])?;
        if status.trim().is_empty() {
            return Ok(None);
        }
        self.git(&["commit", "-q", "--no-verify", "-m", message])?;
        Ok(Some(self.git(&["rev-parse", "HEAD"])?.trim().to_string()))
    }

    /// Fetch the workspace's new commits into the base repo as `branch`.
    /// Returns the branch's commit. The base's working tree and current
    /// branch are not touched.
    pub fn merge_into(&mut self, branch: &str) -> io::Result<String> {
        let head = self.head.clone().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "the base is not a git repo")
        })?;
        host_git(&self.base, &["check-ref-format", "--branch", branch])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad branch name"))?;
        let tip = self.git(&["rev-parse", "HEAD"])?.trim().to_string();
        if tip == head {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no new commits to merge",
            ));
        }
        // The untrusted side writes the bundle; host git only reads it.
        let range = format!("{head}..HEAD");
        let out = self
            .sb
            .run(&["git", "bundle", "create", "-q", "-", range.as_str()])?;
        if !out.success() {
            return Err(io::Error::other(format!(
                "git bundle failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let file = work_root().join(format!(".bundle-{}", self.sb.id()));
        fs::write(&file, &out.stdout)?;
        let refspec = format!("HEAD:refs/heads/{branch}");
        let r = host_git(
            &self.base,
            &[
                "-c",
                "transfer.fsckObjects=true",
                "fetch",
                "-q",
                "--no-tags",
                "--no-write-fetch-head",
                file.to_str().unwrap_or_default(),
                refspec.as_str(),
            ],
        );
        let _ = fs::remove_file(&file);
        r?;
        let got = host_git(&self.base, &["rev-parse", &format!("refs/heads/{branch}")])?;
        let got = got.trim().to_string();
        if got != tip {
            return Err(io::Error::other(
                "fetched branch does not match the workspace HEAD",
            ));
        }
        Ok(got)
    }

    fn git(&mut self, args: &[&str]) -> io::Result<String> {
        let argv: Vec<&OsStr> = ["git"]
            .iter()
            .chain(GIT_ID.iter())
            .chain(args.iter())
            .map(OsStr::new)
            .collect();
        let out = self.sb.run(&argv)?;
        if !out.success() {
            return Err(io::Error::other(format!(
                "git {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Start a new workspace from this one's current state: same base, a
    /// copy of this one's changes (only the diffs are copied), its own
    /// sandbox and uid. Spin one repo into many agents, each picking up
    /// where another left off. Copy a quiet workspace: files being written
    /// while it forks may arrive half-written.
    pub fn fork(&self, name: &str) -> io::Result<Workspace<P>> {
        let upper = self.upper();
        let sb = Sandbox::over_seeded(name, &self.base, (&upper, self.sb.uid()))?;
        Ok(Workspace {
            sb,
            base: self.base.clone(),
            head: self.head.clone(),
        })
    }

    /// The sandbox, for everything else.
    pub fn into_sandbox(self) -> Sandbox<P> {
        self.sb
    }
}

impl<P: Policy> Deref for Workspace<P> {
    type Target = Sandbox<P>;
    fn deref(&self) -> &Sandbox<P> {
        &self.sb
    }
}

impl<P: Policy> DerefMut for Workspace<P> {
    fn deref_mut(&mut self) -> &mut Sandbox<P> {
        &mut self.sb
    }
}

/// Run git on the trusted base repo, as the owner.
fn host_git(repo: &Path, args: &[&str]) -> io::Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
