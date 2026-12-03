//! Landlock for [`WorkdirOnly`](crate::WorkdirOnly): read and execute
//! everywhere, write only in the workdir and to `/dev/null`. Called from init,
//! so it does not allocate.

use std::ffi::CStr;
use std::os::fd::RawFd;
use std::ptr;

const SYS_CREATE_RULESET: libc::c_long = 444;
const SYS_ADD_RULE: libc::c_long = 445;
const SYS_RESTRICT_SELF: libc::c_long = 446;
const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;

const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// Every filesystem right this kernel's Landlock ABI knows.
fn handled(abi: i64) -> u64 {
    let mut h = (1u64 << 13) - 1; // ABI 1: EXECUTE ..= MAKE_SYM
    if abi >= 2 {
        h |= 1 << 13; // REFER
    }
    if abi >= 3 {
        h |= TRUNCATE;
    }
    if abi >= 5 {
        h |= IOCTL_DEV;
    }
    h
}

unsafe fn add(ruleset: RawFd, path: &CStr, access: u64) -> bool {
    let fd = libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
    if fd < 0 {
        return false;
    }
    let attr = PathBeneath {
        allowed_access: access,
        parent_fd: fd,
    };
    let r = libc::syscall(
        SYS_ADD_RULE,
        ruleset,
        RULE_PATH_BENEATH,
        &attr as *const PathBeneath,
        0u32,
    );
    libc::close(fd);
    r == 0
}

/// Build the ruleset. Returns its fd, or None if Landlock is unavailable.
/// With a private root, its `/tmp` and `/dev/shm` are the sandbox's own
/// tmpfs mounts and writable too.
pub unsafe fn ruleset(workdir: &CStr, private_tmp: bool) -> Option<RawFd> {
    let abi = libc::syscall(
        SYS_CREATE_RULESET,
        ptr::null::<RulesetAttr>(),
        0usize,
        CREATE_RULESET_VERSION,
    );
    if abi < 1 {
        return None;
    }
    let all = handled(abi);
    let attr = RulesetAttr {
        handled_access_fs: all,
    };
    let fd = libc::syscall(
        SYS_CREATE_RULESET,
        &attr as *const RulesetAttr,
        std::mem::size_of::<RulesetAttr>(),
        0u32,
    );
    if fd < 0 {
        return None;
    }
    let fd = fd as RawFd;
    let file_rights = all & (EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV);
    let ok = add(fd, c"/", EXECUTE | READ_FILE | READ_DIR)
        && add(
            fd,
            c"/dev/null",
            file_rights & (READ_FILE | WRITE_FILE | TRUNCATE),
        )
        && add(fd, workdir, all)
        && (!private_tmp || (add(fd, c"/tmp", all) && add(fd, c"/dev/shm", all)));
    if ok {
        Some(fd)
    } else {
        libc::close(fd);
        None
    }
}

/// Apply the ruleset to the calling process. Needs `no_new_privs`.
pub unsafe fn restrict(ruleset: RawFd) -> i64 {
    libc::syscall(SYS_RESTRICT_SELF, ruleset, 0u32)
}
