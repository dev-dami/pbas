//! The private root filesystem for [`WorkdirOnly`](crate::WorkdirOnly)
//! sandboxes.
//!
//! Init builds a fresh tmpfs root and `pivot_root`s into it, so a command
//! sees only:
//!
//! - `/usr`, `/bin`, `/sbin`, `/lib*`: read-only, recursive binds of the
//!   host's (symlinks such as usrmerge's `/bin -> usr/bin` are copied);
//! - `/etc`: a short allow-list of host files (dynamic linker, name
//!   resolution, time zone, certificates), each a read-only bind;
//! - `/dev`: `null`, `zero`, `full`, `urandom` and `tty` only, plus the
//!   `fd` and `std*` links and a private tmpfs `/dev/shm` (POSIX
//!   semaphores and shared memory, which Python's multiprocessing needs);
//! - `/proc`: a fresh mount for the sandbox's pid namespace;
//! - `/tmp`: a private tmpfs, charged to the sandbox's cgroup;
//! - the workdir (or workspace overlay), read-write, at its host path, so
//!   `HOME`, `TMPDIR` and the Landlock rules keep naming it.
//!
//! The root itself is remounted read-only. Everything else on the host,
//! world-readable or not, is out of reach: other sandboxes' workdirs,
//! `/home`, `/run` and its sockets, the host's `/tmp`.
//!
//! Called from init, so it never allocates: paths are static, and the one
//! computed path (the workdir, relative) is built in a static buffer.

use std::ffi::CStr;
use std::ptr;

const OPEN_TREE_CLONE: libc::c_uint = 1;
const OPEN_TREE_CLOEXEC: libc::c_uint = libc::O_CLOEXEC as libc::c_uint;
const AT_RECURSIVE: libc::c_uint = 0x8000;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const MOUNT_ATTR_NOEXEC: u64 = 0x8;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 4;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Top-level host directories bound read-only, or copied as symlinks.
const TOPS: [(&CStr, &CStr); 7] = [
    (c"/usr", c"usr"),
    (c"/bin", c"bin"),
    (c"/sbin", c"sbin"),
    (c"/lib", c"lib"),
    (c"/lib32", c"lib32"),
    (c"/lib64", c"lib64"),
    (c"/libx32", c"libx32"),
];

/// The host `/etc` entries a sandbox gets. Symlinks are followed, so
/// `resolv.conf -> /run/...` binds the real file. Missing ones are skipped.
const ETC: [(&CStr, &CStr); 26] = [
    (c"/etc/alternatives", c"etc/alternatives"),
    (c"/etc/ld.so.cache", c"etc/ld.so.cache"),
    (c"/etc/ld.so.conf", c"etc/ld.so.conf"),
    (c"/etc/ld.so.conf.d", c"etc/ld.so.conf.d"),
    (c"/etc/passwd", c"etc/passwd"),
    (c"/etc/group", c"etc/group"),
    (c"/etc/nsswitch.conf", c"etc/nsswitch.conf"),
    (c"/etc/hosts", c"etc/hosts"),
    (c"/etc/host.conf", c"etc/host.conf"),
    (c"/etc/resolv.conf", c"etc/resolv.conf"),
    (c"/etc/gai.conf", c"etc/gai.conf"),
    (c"/etc/protocols", c"etc/protocols"),
    (c"/etc/services", c"etc/services"),
    (c"/etc/localtime", c"etc/localtime"),
    (c"/etc/timezone", c"etc/timezone"),
    (c"/etc/ssl", c"etc/ssl"),
    (c"/etc/ca-certificates", c"etc/ca-certificates"),
    (c"/etc/pki", c"etc/pki"),
    (c"/etc/mime.types", c"etc/mime.types"),
    (c"/etc/os-release", c"etc/os-release"),
    (c"/etc/lsb-release", c"etc/lsb-release"),
    (c"/etc/debian_version", c"etc/debian_version"),
    (c"/etc/gitconfig", c"etc/gitconfig"),
    (c"/etc/magic", c"etc/magic"),
    (c"/etc/terminfo", c"etc/terminfo"),
    (c"/etc/python3", c"etc/python3"),
];

const DEVS: [(&CStr, &CStr); 5] = [
    (c"/dev/null", c"dev/null"),
    (c"/dev/zero", c"dev/zero"),
    (c"/dev/full", c"dev/full"),
    (c"/dev/urandom", c"dev/urandom"),
    (c"/dev/tty", c"dev/tty"),
];

const DEV_LINKS: [(&CStr, &CStr); 4] = [
    (c"/proc/self/fd", c"dev/fd"),
    (c"/proc/self/fd/0", c"dev/stdin"),
    (c"/proc/self/fd/1", c"dev/stdout"),
    (c"/proc/self/fd/2", c"dev/stderr"),
];

static mut REL: [u8; 4096] = [0; 4096];
static mut LINK: [u8; 4096] = [0; 4096];

/// Clone `src` (and its submounts), set `attr` on every mount in the clone,
/// and attach it at `dst`, relative to the current directory.
unsafe fn bind(src: &CStr, dst: &CStr, attr: u64) -> bool {
    let t = libc::syscall(
        libc::SYS_open_tree,
        libc::AT_FDCWD,
        src.as_ptr(),
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE,
    );
    if t < 0 {
        return false;
    }
    let t = t as libc::c_int;
    let a = MountAttr {
        attr_set: attr,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let ok = libc::syscall(
        libc::SYS_mount_setattr,
        t,
        c"".as_ptr(),
        (libc::AT_EMPTY_PATH as libc::c_uint) | AT_RECURSIVE,
        &a as *const MountAttr,
        std::mem::size_of::<MountAttr>(),
    ) == 0
        && libc::syscall(
            libc::SYS_move_mount,
            t,
            c"".as_ptr(),
            libc::AT_FDCWD,
            dst.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        ) == 0;
    libc::close(t);
    ok
}

/// Make an empty file or directory at `dst` matching what `src` is
/// (following symlinks), then bind `src` onto it. Ok if `src` is missing.
unsafe fn bind_entry(src: &CStr, dst: &CStr, attr: u64) -> bool {
    let mut st: libc::stat = std::mem::zeroed();
    if libc::stat(src.as_ptr(), &mut st) != 0 {
        return true;
    }
    if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        libc::mkdir(dst.as_ptr(), 0o755);
    } else {
        let fd = libc::open(
            dst.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
            0o644,
        );
        if fd < 0 {
            return false;
        }
        libc::close(fd);
    }
    bind(src, dst, attr)
}

/// `mkdir -p` of `path` relative to the current directory, with each
/// prefix NUL-terminated in [`REL`]. Returns the relative path.
unsafe fn mkdirs(path: &CStr) -> Option<&'static CStr> {
    let rel = &mut *ptr::addr_of_mut!(REL);
    let p = path.to_bytes();
    let p = &p[p.iter().take_while(|b| **b == b'/').count()..];
    if p.is_empty() || p.len() + 1 > rel.len() {
        return None;
    }
    rel[..p.len()].copy_from_slice(p);
    rel[p.len()] = 0;
    for i in 0..=p.len() {
        if i == p.len() || rel[i] == b'/' {
            let c = rel[i];
            rel[i] = 0;
            libc::mkdir(rel.as_ptr() as *const _, 0o755);
            rel[i] = c;
        }
    }
    CStr::from_bytes_until_nul(&rel[..]).ok()
}

/// Build the root and pivot into it. Expects a private mount namespace
/// with any workspace overlay already on `workdir`. On failure returns
/// false with errno set; init then reports and exits.
pub unsafe fn enter(workdir: &CStr) -> bool {
    // The workdir, with an overlay on it if any, before anything shadows it.
    let wd = libc::syscall(
        libc::SYS_open_tree,
        libc::AT_FDCWD,
        workdir.as_ptr(),
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE,
    );
    if wd < 0 {
        return false;
    }
    // Stage the new root on /tmp. Only this namespace sees it, and the
    // workdir is already held by `wd`, wherever the work root lives.
    if libc::mount(
        c"tmpfs".as_ptr(),
        c"/tmp".as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV,
        c"mode=755,size=1m".as_ptr() as *const _,
    ) != 0
        || libc::chdir(c"/tmp".as_ptr()) != 0
    {
        return false;
    }
    let ro = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
    for (src, dst) in TOPS {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::lstat(src.as_ptr(), &mut st) != 0 {
            continue;
        }
        let kind = st.st_mode & libc::S_IFMT;
        let made = if kind == libc::S_IFLNK {
            let link = &mut *ptr::addr_of_mut!(LINK);
            let n = libc::readlink(src.as_ptr(), link.as_mut_ptr() as *mut _, link.len() - 1);
            n > 0 && {
                link[n as usize] = 0;
                libc::symlink(link.as_ptr() as *const _, dst.as_ptr()) == 0
            }
        } else if kind == libc::S_IFDIR {
            libc::mkdir(dst.as_ptr(), 0o755) == 0 && bind(src, dst, ro)
        } else {
            true
        };
        if !made {
            return false;
        }
    }
    libc::mkdir(c"etc".as_ptr(), 0o755);
    for (src, dst) in ETC {
        if !bind_entry(src, dst, ro) {
            return false;
        }
    }
    libc::mkdir(c"dev".as_ptr(), 0o755);
    for (src, dst) in DEVS {
        // Device nodes stay writable: a read-only mount doesn't stop
        // writes to a device, and /dev/null must take them.
        if !bind_entry(src, dst, MOUNT_ATTR_NOSUID | MOUNT_ATTR_NOEXEC) {
            return false;
        }
    }
    for (target, link) in DEV_LINKS {
        if libc::symlink(target.as_ptr(), link.as_ptr()) != 0 {
            return false;
        }
    }
    let nx = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if libc::mkdir(c"tmp".as_ptr(), 0o755) != 0
        || libc::mount(
            c"tmpfs".as_ptr(),
            c"tmp".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=1777".as_ptr() as *const _,
        ) != 0
        || libc::mkdir(c"dev/shm".as_ptr(), 0o755) != 0
        || libc::mount(
            c"tmpfs".as_ptr(),
            c"dev/shm".as_ptr(),
            c"tmpfs".as_ptr(),
            nx,
            c"mode=1777".as_ptr() as *const _,
        ) != 0
        || libc::mkdir(c"proc".as_ptr(), 0o555) != 0
        || libc::mount(
            c"proc".as_ptr(),
            c"proc".as_ptr(),
            c"proc".as_ptr(),
            nx,
            ptr::null(),
        ) != 0
    {
        return false;
    }
    let Some(rel) = mkdirs(workdir) else {
        *libc::__errno_location() = libc::ENAMETOOLONG;
        return false;
    };
    let moved = libc::syscall(
        libc::SYS_move_mount,
        wd as libc::c_int,
        c"".as_ptr(),
        libc::AT_FDCWD,
        rel.as_ptr(),
        MOVE_MOUNT_F_EMPTY_PATH,
    );
    libc::close(wd as libc::c_int);
    if moved != 0 {
        return false;
    }
    // pivot_root(".", ".") stacks the old root on the new one; detaching
    // it leaves only the new root.
    if libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) != 0
        || libc::umount2(c".".as_ptr(), libc::MNT_DETACH) != 0
        || libc::chdir(c"/".as_ptr()) != 0
    {
        return false;
    }
    libc::mount(
        ptr::null(),
        c"/".as_ptr(),
        ptr::null(),
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        ptr::null(),
    ) == 0
}
