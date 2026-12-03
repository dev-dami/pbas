//! Copy-on-write workspaces: a repo seen through an overlay, per sandbox.
//!
//! A sandbox built over a directory gets that directory as its workdir.
//! Writes go to an upper layer of its own, under
//! `<work root>/.layers/<id>/upper`, and the directory itself is never
//! modified. N sandboxes share one copy on disk. Each upper holds only the
//! files that sandbox changed, and with `metacopy=on` a chmod or rename
//! copies metadata, not data.
//!
//! The directory is idmapped to the sandbox's uid first, so the sandbox can
//! edit files it doesn't own on disk without chowning (and so copying) them.
//!
//! The owner builds the whole thing as a detached mount (open_tree,
//! mount_setattr, fsopen, fsmount) and hands init one fd. Init only calls
//! `move_mount` onto its workdir inside the new mount namespace, so it
//! stays allocation-free.

use crate::sys;
use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

const OPEN_TREE_CLONE: u32 = 1;
const OPEN_TREE_CLOEXEC: u32 = libc::O_CLOEXEC as u32;
const AT_RECURSIVE: u32 = 0x8000;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
const FSOPEN_CLOEXEC: u32 = 1;
const FSCONFIG_SET_STRING: u32 = 1;
const FSCONFIG_CMD_CREATE: u32 = 6;
const FSMOUNT_CLOEXEC: u32 = 1;
pub(crate) const MOVE_MOUNT_F_EMPTY_PATH: u32 = 4;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Where a sandbox's layer lives.
pub(crate) fn dir_of(work_root: &Path, id: &str) -> PathBuf {
    work_root.join(".layers").join(id)
}

/// Build the detached overlay for sandbox `id` (uid `uid`) over `base`.
/// Returns the mount fd to give init.
pub(crate) fn build(
    work_root: &Path,
    id: &str,
    uid: u32,
    base: &Path,
    seed: Option<(&Path, u32)>,
) -> io::Result<OwnedFd> {
    let meta = fs::metadata(base)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace base is not a directory",
        ));
    }
    let root = work_root.join(".layers");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&root)?;
    let dir = dir_of(work_root, id);
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let upper = dir.join("upper");
    let work = dir.join("work");
    fs::DirBuilder::new()
        .mode(meta.mode() & 0o7777)
        .create(&upper)?;
    fs::DirBuilder::new().mode(0o700).create(&work)?;
    chown_nofollow(&upper, uid)?;
    // A fork starts from another sandbox's changes: copy its upper layer,
    // which holds only diffs, with the overlay's xattrs and whiteouts.
    if let Some((from, from_uid)) = seed {
        copy_layer(from, &upper, from_uid, uid)?;
    }

    // The base, idmapped so its owner appears as the sandbox's uid.
    let ns = idmap_userns(meta.uid(), meta.gid(), uid)?;
    let c = cstr(base)?;
    let tree = sys::cvt(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            c.as_ptr(),
            OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE,
        ) as i32
    })?;
    let tree = unsafe { OwnedFd::from_raw_fd(tree) };
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_IDMAP | MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: ns.as_raw_fd() as u64,
    };
    sys::cvt(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH as u32 | AT_RECURSIVE,
            &attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        ) as i32
    })?;

    // overlayfs clones each lower layer, and the kernel only clones mounts
    // attached to the caller's namespace. So attach the tree in a throwaway
    // mount namespace of a helper thread, build the overlay against it there,
    // and let the namespace die with the thread. The host's mount table
    // never sees it.
    let staging = dir.join("lower");
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let (upper, work) = (
        upper.to_str().ok_or_else(bad_path)?.to_string(),
        work.to_str().ok_or_else(bad_path)?.to_string(),
    );
    let lower = staging.to_str().ok_or_else(bad_path)?.to_string();
    std::thread::scope(|s| {
        s.spawn(|| overlay_in_private_ns(&tree, &lower, &upper, &work))
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("layer thread panicked")))
    })
}

fn overlay_in_private_ns(
    tree: &OwnedFd,
    lower: &str,
    upper: &str,
    work: &str,
) -> io::Result<OwnedFd> {
    sys::cvt(unsafe { libc::unshare(libc::CLONE_FS | libc::CLONE_NEWNS) })?;
    sys::cvt(unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    })?;
    let l = CString::new(lower)?;
    sys::cvt(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            l.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        ) as i32
    })?;
    let fsfd = sys::cvt(unsafe {
        libc::syscall(libc::SYS_fsopen, c"overlay".as_ptr(), FSOPEN_CLOEXEC) as i32
    })?;
    let fsfd = unsafe { OwnedFd::from_raw_fd(fsfd) };
    for (k, v) in [
        ("lowerdir", lower),
        ("upperdir", upper),
        ("workdir", work),
        ("metacopy", "on"),
        ("redirect_dir", "on"),
    ] {
        fsconfig(fsfd.as_raw_fd(), FSCONFIG_SET_STRING, k, Some(v)).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("overlay {k}: {e}{}", fs_log(fsfd.as_raw_fd())),
            )
        })?;
    }
    fsconfig(fsfd.as_raw_fd(), FSCONFIG_CMD_CREATE, "", None).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("overlay create: {e}{}", fs_log(fsfd.as_raw_fd())),
        )
    })?;
    let mnt = sys::cvt(unsafe {
        libc::syscall(libc::SYS_fsmount, fsfd.as_raw_fd(), FSMOUNT_CLOEXEC, 0) as i32
    })?;
    Ok(unsafe { OwnedFd::from_raw_fd(mnt) })
}

/// The kernel's messages for a failed fs context, if any.
fn fs_log(fd: RawFd) -> String {
    let mut out = String::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            break;
        }
        out.push_str(": ");
        out.push_str(String::from_utf8_lossy(&buf[..n as usize]).trim());
    }
    out
}

/// Copy an upper layer: dirs, files, symlinks, whiteouts, with modes, times
/// and every xattr (overlay's own included). Files owned by `from_uid`
/// become `to_uid`'s.
fn copy_layer(from: &Path, to: &Path, from_uid: u32, to_uid: u32) -> io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    copy_xattrs(from, to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let (src, dst) = (e.path(), to.join(e.file_name()));
        let m = fs::symlink_metadata(&src)?;
        let ft = m.file_type();
        if ft.is_dir() {
            fs::DirBuilder::new().mode(m.mode() & 0o7777).create(&dst)?;
            copy_layer(&src, &dst, from_uid, to_uid)?;
        } else if ft.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&src)?, &dst)?;
            copy_xattrs(&src, &dst)?;
        } else if ft.is_char_device() && m.rdev() == 0 {
            let c = cstr(&dst)?;
            sys::cvt(unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR, 0) })?;
        } else if ft.is_file() && xattr(&src, c"trusted.overlay.metacopy").is_some() {
            // A metadata-only copy-up: its data lives in the base and the
            // overlay never reads this file's blocks. Keep it a sparse
            // placeholder, as the overlay made it.
            fs::File::create(&dst)?.set_len(m.len())?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(m.mode() & 0o7777))?;
            copy_xattrs(&src, &dst)?;
        } else if ft.is_file() {
            fs::copy(&src, &dst)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(m.mode() & 0o7777))?;
            copy_xattrs(&src, &dst)?;
        } else {
            continue;
        }
        let owner = |id: u32| if id == from_uid { to_uid } else { id };
        let c = cstr(&dst)?;
        unsafe { libc::lchown(c.as_ptr(), owner(m.uid()), owner(m.gid())) };
        let times = [
            libc::timespec {
                tv_sec: m.atime(),
                tv_nsec: m.atime_nsec(),
            },
            libc::timespec {
                tv_sec: m.mtime(),
                tv_nsec: m.mtime_nsec(),
            },
        ];
        unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
    }
    Ok(())
}

fn copy_xattrs(from: &Path, to: &Path) -> io::Result<()> {
    let (f, t) = (cstr(from)?, cstr(to)?);
    let mut names = vec![0u8; 4096];
    let n = unsafe { libc::llistxattr(f.as_ptr(), names.as_mut_ptr() as *mut _, names.len()) };
    if n <= 0 {
        return Ok(());
    }
    for name in names[..n as usize]
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
    {
        let name = CString::new(name)?;
        if let Some(v) = xattr(from, &name) {
            unsafe {
                libc::lsetxattr(
                    t.as_ptr(),
                    name.as_ptr(),
                    v.as_ptr() as *const _,
                    v.len(),
                    0,
                )
            };
        }
    }
    Ok(())
}

fn fsconfig(fd: RawFd, cmd: u32, key: &str, value: Option<&str>) -> io::Result<()> {
    let k = CString::new(key)?;
    let v = value.map(CString::new).transpose()?;
    let kp = if key.is_empty() {
        std::ptr::null()
    } else {
        k.as_ptr()
    };
    let vp = v.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    sys::cvt(unsafe { libc::syscall(libc::SYS_fsconfig, fd, cmd, kp, vp, 0) as i32 })?;
    Ok(())
}

/// A user namespace mapping `from_uid`/`from_gid` (the base's owner on
/// disk) to `to` (the sandbox's uid), for an idmapped mount. Made by a
/// short-lived child that sits in the namespace while we write its maps.
fn idmap_userns(from_uid: u32, from_gid: u32, to: u32) -> io::Result<OwnedFd> {
    extern "C" fn sit(_: *mut libc::c_void) -> libc::c_int {
        loop {
            unsafe { libc::pause() };
        }
    }
    let mut stack = vec![0u8; 16 * 1024];
    let pid = unsafe {
        let top = (stack.as_mut_ptr().add(stack.len()) as usize & !15) as *mut libc::c_void;
        libc::clone(
            sit,
            top,
            libc::CLONE_NEWUSER | libc::CLONE_VM | libc::SIGCHLD,
            std::ptr::null_mut(),
        )
    };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    let r = (|| {
        fs::write(format!("/proc/{pid}/uid_map"), format!("{from_uid} {to} 1"))?;
        fs::write(format!("/proc/{pid}/gid_map"), format!("{from_gid} {to} 1"))?;
        let f = fs::File::open(format!("/proc/{pid}/ns/user"))?;
        Ok(OwnedFd::from(f))
    })();
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    drop(stack);
    r
}

fn chown_nofollow(p: &Path, uid: u32) -> io::Result<()> {
    let c = cstr(p)?;
    let fd = sys::cvt(unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    sys::cvt(unsafe { libc::fchown(fd.as_raw_fd(), uid, uid) })?;
    Ok(())
}

fn cstr(p: &Path) -> io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    Ok(CString::new(p.as_os_str().as_bytes())?)
}

fn bad_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 layer path")
}

/// One change a sandbox made to its workspace, read from its upper layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A file or symlink that is new or whose content changed.
    Written(PathBuf),
    /// Only metadata changed (mode, owner, times); the data is the base's.
    Metadata(PathBuf),
    /// Removed.
    Deleted(PathBuf),
    /// A directory replaced wholesale (removed and made again).
    Replaced(PathBuf),
    /// A directory renamed from `from` (relative to the base).
    Renamed { to: PathBuf, from: PathBuf },
}

/// Walk an upper layer and list what changed, relative to the base.
pub(crate) fn changes(upper: &Path) -> io::Result<Vec<Change>> {
    let mut out = Vec::new();
    walk(upper, Path::new(""), &mut out)?;
    out.sort_by(|a, b| key(a).cmp(key(b)));
    Ok(out)
}

fn key(c: &Change) -> &Path {
    match c {
        Change::Written(p) | Change::Metadata(p) | Change::Deleted(p) | Change::Replaced(p) => p,
        Change::Renamed { to, .. } => to,
    }
}

fn walk(dir: &Path, rel: &Path, out: &mut Vec<Change>) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    for e in fs::read_dir(dir)? {
        let e = e?;
        let path = e.path();
        let r = rel.join(e.file_name());
        let ft = e.file_type()?;
        if ft.is_char_device() && e.metadata()?.rdev() == 0 {
            out.push(Change::Deleted(r));
        } else if ft.is_dir() {
            if let Some(from) = xattr(&path, c"trusted.overlay.redirect") {
                // Absolute redirects start at the base's root; relative ones
                // name a sibling in the same parent.
                let from = String::from_utf8_lossy(&from).into_owned();
                let from = match from.strip_prefix('/') {
                    Some(abs) => PathBuf::from(abs),
                    None => rel.join(from),
                };
                out.push(Change::Renamed {
                    to: r.clone(),
                    from,
                });
            } else if xattr(&path, c"trusted.overlay.opaque").as_deref() == Some(b"y") {
                out.push(Change::Replaced(r.clone()));
            }
            walk(&path, &r, out)?;
        } else if xattr(&path, c"trusted.overlay.metacopy").is_some() {
            out.push(Change::Metadata(r));
        } else {
            out.push(Change::Written(r));
        }
    }
    Ok(())
}

fn xattr(p: &Path, name: &CStr) -> Option<Vec<u8>> {
    let c = cstr(p).ok()?;
    let mut buf = vec![0u8; 4096];
    let n = unsafe {
        libc::lgetxattr(
            c.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr() as *mut _,
            buf.len(),
        )
    };
    if n < 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}
