# Workspaces against git worktree

`PBAS_REPO=<clone> cargo run --release --example workspaces`, as root, on a local clone of a 33,321-file repo (509 MiB working tree incl. untracked build files; 409 MiB per fresh worktree). 6.8.0-151-generic, 4 CPUs, shared host.

| per checkout | time to a usable checkout, ms p50 | disk | remove, ms |
|---|---|---|---|
| **pbas `Workspace`** (50 open at once) | 14.5 | 12 KiB after an edit | 227.1 |
| `git worktree add` (4) | 7953 | 409 MiB | 2517 |
In a workspace: edit + `git status` 1345 ms p50; `commit` 2318 ms; `merge_into` (bundle, fsck, fetch) 474 ms.
