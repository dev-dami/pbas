#![allow(non_camel_case_types)]
// C callers pass raw pointers by design; every one is NULL-checked before use.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
//! The C ABI, for Pelican (Zig) and any other language.
//!
//! C has no borrow checker, so this layer checks the same rules at run time,
//! the way `RefCell` does in Rust:
//!
//! - a handle that was moved with `pbas_send` is freed and must not be used;
//! - `pbas_run` fails with `-EBUSY` while an exclusive loan is out;
//! - `pbas_drop` and `pbas_send` fail with `-EBUSY` while any loan is out,
//!   so a loan can never outlive its sandbox handle.
//!
//! Every function returns 0 or a negative errno. `pbas_last_error` gives
//! the message for the last failure on the calling thread.

use crate::loan::{open_loan, recv_any, revoke, stats_on, LoanId};
use crate::policy::Spec;
use crate::proto::{MODE_EXCLUSIVE, MODE_SHARED, PING};
use crate::sandbox::{request, run_on, send_inner, AnySandbox, Inner, Output, Stats};
use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr, CString, OsStr};
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_error(e: &io::Error) -> c_int {
    let msg = CString::new(e.to_string().replace('\0', " ")).unwrap_or_default();
    LAST_ERROR.with(|l| *l.borrow_mut() = msg);
    -e.raw_os_error().unwrap_or(match e.kind() {
        io::ErrorKind::InvalidInput => libc::EINVAL,
        io::ErrorKind::InvalidData => libc::EPROTO,
        io::ErrorKind::BrokenPipe => libc::EPIPE,
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::TimedOut => libc::ETIMEDOUT,
        _ => libc::EIO,
    })
}

fn err(code: c_int, msg: &str) -> c_int {
    set_error(&io::Error::new(
        io::Error::from_raw_os_error(code).kind(),
        msg.to_string(),
    ));
    -code
}

/// Run `f`, turning errors and panics into a negative errno.
fn guard(f: impl FnOnce() -> io::Result<()>) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => set_error(&e),
        Err(_) => err(libc::EIO, "pbas panicked"),
    }
}

/// A socket fd the caller owns, borrowed for one call.
fn borrow_sock(fd: c_int) -> ManuallyDrop<UnixStream> {
    ManuallyDrop::new(unsafe { UnixStream::from_raw_fd(fd) })
}

/// A policy at run time. Zero fields take the defaults: 512 MiB, 256 pids,
/// 1 CPU, a fresh uid per sandbox.
#[repr(C)]
pub struct pbas_policy {
    pub name: *const c_char,
    /// Own, empty network namespace.
    pub offline: bool,
    /// Landlock: host read-only, writes only in the workdir.
    pub readonly_host: bool,
    pub memory_max: u64,
    pub pids_max: u32,
    pub cpu_max: f64,
    pub uid: u32,
}

#[repr(C)]
pub struct pbas_usage {
    pub memory_bytes: u64,
    pub pids: u64,
    pub cpu_usec: u64,
}

/// A finished command. Free the buffers with `pbas_output_free`.
#[repr(C)]
pub struct pbas_output {
    pub status: c_int,
    pub out: *mut u8,
    pub out_len: usize,
    pub err: *mut u8,
    pub err_len: usize,
}

/// An owned sandbox.
pub struct pbas_sandbox {
    inner: Inner,
    id: CString,
    tag: CString,
    loans: AtomicU32,
    exclusive: AtomicU32,
}

/// A loan, on the lender's side.
pub struct pbas_loan {
    sb: *const pbas_sandbox,
    id: LoanId,
    exclusive: bool,
    end: Option<OwnedFd>,
}

/// A loan, on the borrower's side.
pub struct pbas_borrow {
    ctl: OwnedFd,
    exclusive: bool,
    id: CString,
}

fn wrap(inner: Inner) -> *mut pbas_sandbox {
    let id = CString::new(inner.id.clone()).unwrap_or_default();
    let tag = CString::new(inner.tag.clone()).unwrap_or_default();
    Box::into_raw(Box::new(pbas_sandbox {
        inner,
        id,
        tag,
        loans: AtomicU32::new(0),
        exclusive: AtomicU32::new(0),
    }))
}

fn spec_of(p: &pbas_policy) -> io::Result<Spec> {
    if p.name.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "policy name is NULL",
        ));
    }
    let name = unsafe { CStr::from_ptr(p.name) }
        .to_string_lossy()
        .into_owned();
    Ok(Spec {
        name,
        new_netns: p.offline,
        landlock: p.readonly_host,
        rootfs: p.readonly_host,
        memory_max: if p.memory_max == 0 {
            512 << 20
        } else {
            p.memory_max
        },
        pids_max: if p.pids_max == 0 { 256 } else { p.pids_max },
        cpu_max: if p.cpu_max <= 0.0 { 1.0 } else { p.cpu_max },
        uid: p.uid,
        seccomp: crate::Profile::AllowList(crate::Runtime::Any),
    })
}

fn argv_of(argv: *const *const c_char) -> io::Result<Vec<&'static OsStr>> {
    if argv.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "argv is NULL"));
    }
    let mut v = Vec::new();
    let mut i = 0;
    loop {
        let a = unsafe { *argv.add(i) };
        if a.is_null() {
            break;
        }
        v.push(OsStr::from_bytes(unsafe { CStr::from_ptr(a) }.to_bytes()));
        i += 1;
    }
    Ok(v)
}

fn fill_output(o: Output, out: *mut pbas_output) {
    let leak = |b: Vec<u8>| {
        let len = b.len();
        (Box::into_raw(b.into_boxed_slice()) as *mut u8, len)
    };
    let (op, ol) = leak(o.stdout);
    let (ep, el) = leak(o.stderr);
    unsafe {
        *out = pbas_output {
            status: o.status,
            out: op,
            out_len: ol,
            err: ep,
            err_len: el,
        }
    };
}

fn fill_stats(s: Stats, out: *mut pbas_usage) {
    unsafe {
        *out = pbas_usage {
            memory_bytes: s.memory_bytes,
            pids: s.pids,
            cpu_usec: s.cpu_usec,
        }
    };
}

/// The message for the last failure on this thread. Valid until the next
/// pbas call on this thread.
#[no_mangle]
pub extern "C" fn pbas_last_error() -> *const c_char {
    LAST_ERROR.with(|l| l.borrow().as_ptr())
}

/// Build a sandbox. `name` is 1-32 chars of a-z, 0-9 and -.
#[no_mangle]
pub extern "C" fn pbas_new(
    name: *const c_char,
    policy: *const pbas_policy,
    out: *mut *mut pbas_sandbox,
) -> c_int {
    if name.is_null() || policy.is_null() || out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    guard(|| {
        let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
        let spec = spec_of(unsafe { &*policy })?;
        let inner = Inner::create(&name, &spec)?;
        unsafe { *out = wrap(inner) };
        Ok(())
    })
}

/// Like `pbas_new`, with the workdir a copy-on-write view of `base` (a
/// directory, usually a repo). `base` is never modified; writes land in
/// the sandbox's own layer, which goes with it. See `Workspace`.
#[no_mangle]
pub extern "C" fn pbas_new_over(
    name: *const c_char,
    policy: *const pbas_policy,
    base: *const c_char,
    out: *mut *mut pbas_sandbox,
) -> c_int {
    if name.is_null() || policy.is_null() || base.is_null() || out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    guard(|| {
        let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
        let base = std::path::Path::new(OsStr::from_bytes(
            unsafe { CStr::from_ptr(base) }.to_bytes(),
        ));
        let spec = spec_of(unsafe { &*policy })?;
        let inner = Inner::create_on(&name, &spec, Some(base))?;
        unsafe { *out = wrap(inner) };
        Ok(())
    })
}

/// Drop the sandbox: it and everything in it die. Fails with -EBUSY, and
/// changes nothing, while a loan is out.
#[no_mangle]
pub extern "C" fn pbas_drop(sb: *mut pbas_sandbox) -> c_int {
    if sb.is_null() {
        return 0;
    }
    if unsafe { &*sb }.loans.load(Ordering::SeqCst) > 0 {
        return err(libc::EBUSY, "the sandbox is lent; revoke its loans first");
    }
    guard(|| {
        drop(unsafe { Box::from_raw(sb) });
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn pbas_id(sb: *const pbas_sandbox) -> *const c_char {
    if sb.is_null() {
        return ptr::null();
    }
    unsafe { &*sb }.id.as_ptr()
}

/// The policy fingerprint, compared when a sandbox changes hands.
#[no_mangle]
pub extern "C" fn pbas_fingerprint(sb: *const pbas_sandbox) -> *const c_char {
    if sb.is_null() {
        return ptr::null();
    }
    unsafe { &*sb }.tag.as_ptr()
}

#[no_mangle]
pub extern "C" fn pbas_uid(sb: *const pbas_sandbox) -> u32 {
    if sb.is_null() {
        return 0;
    }
    unsafe { &*sb }.inner.uid
}

/// Copy the workdir path into `buf`. Returns its length, or -ERANGE.
#[no_mangle]
pub extern "C" fn pbas_workdir(sb: *const pbas_sandbox, buf: *mut c_char, len: usize) -> c_int {
    if sb.is_null() || buf.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    let p = unsafe { &*sb }.inner.workdir.as_os_str().as_bytes();
    if p.len() + 1 > len {
        return err(libc::ERANGE, "buffer too small");
    }
    unsafe {
        ptr::copy_nonoverlapping(p.as_ptr(), buf as *mut u8, p.len());
        *buf.add(p.len()) = 0;
    }
    p.len() as c_int
}

/// Run a NULL-terminated argv to completion.
#[no_mangle]
pub extern "C" fn pbas_run(
    sb: *mut pbas_sandbox,
    argv: *const *const c_char,
    out: *mut pbas_output,
) -> c_int {
    if sb.is_null() || out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    let s = unsafe { &mut *sb };
    if s.exclusive.load(Ordering::SeqCst) > 0 {
        return err(libc::EBUSY, "an exclusive loan is out");
    }
    guard(|| {
        let argv = argv_of(argv)?;
        fill_output(s.inner.run(&argv)?, out);
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn pbas_output_free(o: *mut pbas_output) {
    if o.is_null() {
        return;
    }
    let o = unsafe { &mut *o };
    unsafe {
        if !o.out.is_null() {
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                o.out, o.out_len,
            )));
        }
        if !o.err.is_null() {
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                o.err, o.err_len,
            )));
        }
    }
    o.out = ptr::null_mut();
    o.err = ptr::null_mut();
}

#[no_mangle]
pub extern "C" fn pbas_stats(sb: *const pbas_sandbox, out: *mut pbas_usage) -> c_int {
    if sb.is_null() || out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    guard(|| {
        fill_stats(unsafe { &*sb }.inner.stats()?, out);
        Ok(())
    })
}

/// Move the sandbox to the process on the other end of `sock`. On success
/// the handle is freed: don't use `sb` again.
#[no_mangle]
pub extern "C" fn pbas_send(sb: *mut pbas_sandbox, sock: c_int) -> c_int {
    if sb.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    if unsafe { &*sb }.loans.load(Ordering::SeqCst) > 0 {
        return err(libc::EBUSY, "the sandbox is lent; revoke its loans first");
    }
    let s = borrow_sock(sock);
    guard(|| {
        let b = unsafe { Box::from_raw(sb) };
        // send_inner consumes the resources even on failure paths that
        // restore the channel, so only a successful send frees the handle.
        let pbas_sandbox { inner, .. } = *b;
        send_inner(inner, &s)
    })
}

/// Receive a sandbox moved with `pbas_send` (or Rust's `Sandbox::send`).
/// Check its policy with `pbas_fingerprint`.
#[no_mangle]
pub extern "C" fn pbas_recv(sock: c_int, out: *mut *mut pbas_sandbox) -> c_int {
    if out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    let s = borrow_sock(sock);
    guard(|| {
        let any = AnySandbox::recv(&s)?;
        unsafe { *out = wrap(any.into_inner()) };
        Ok(())
    })
}

/// Lend the sandbox. `exclusive` loans can run commands, and block
/// `pbas_run` on the owner until revoked.
#[no_mangle]
pub extern "C" fn pbas_lend(
    sb: *mut pbas_sandbox,
    exclusive: bool,
    out: *mut *mut pbas_loan,
) -> c_int {
    if sb.is_null() || out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    let s = unsafe { &*sb };
    if exclusive && s.loans.load(Ordering::SeqCst) > 0 {
        return err(libc::EBUSY, "an exclusive loan needs no other loans out");
    }
    if s.exclusive.load(Ordering::SeqCst) > 0 {
        return err(libc::EBUSY, "an exclusive loan is out");
    }
    guard(|| {
        let mode = if exclusive {
            MODE_EXCLUSIVE
        } else {
            MODE_SHARED
        };
        let (id, end) = open_loan(&s.inner, mode)?;
        s.loans.fetch_add(1, Ordering::SeqCst);
        if exclusive {
            s.exclusive.fetch_add(1, Ordering::SeqCst);
        }
        unsafe {
            *out = Box::into_raw(Box::new(pbas_loan {
                sb,
                id,
                exclusive,
                end: Some(end),
            }))
        };
        Ok(())
    })
}

/// Hand the borrower's end to the process on the other side of `sock`.
#[no_mangle]
pub extern "C" fn pbas_loan_send(loan: *mut pbas_loan, sock: c_int) -> c_int {
    if loan.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    let l = unsafe { &mut *loan };
    let s = borrow_sock(sock);
    guard(|| {
        let end = l
            .end
            .take()
            .ok_or_else(|| io::Error::other("loan already handed out"))?;
        let mode = if l.exclusive {
            MODE_EXCLUSIVE
        } else {
            MODE_SHARED
        };
        let id = unsafe { &*l.sb }.inner.id.clone();
        crate::wire::send(
            &s,
            crate::wire::LOAN,
            &[&[mode], id.as_bytes()],
            &[end.as_raw_fd()],
        )
    })
}

/// Take the borrower's end as a raw fd, for your own transport. The
/// caller owns it. Returns the fd or a negative errno.
#[no_mangle]
pub extern "C" fn pbas_loan_take_fd(loan: *mut pbas_loan) -> c_int {
    if loan.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    match unsafe { &mut *loan }.end.take() {
        Some(fd) => fd.into_raw_fd(),
        None => err(libc::EALREADY, "loan already handed out"),
    }
}

/// Revoke the loan and free it. The borrower loses access and everything
/// it started is killed.
#[no_mangle]
pub extern "C" fn pbas_loan_revoke(loan: *mut pbas_loan) {
    if loan.is_null() {
        return;
    }
    let l = unsafe { Box::from_raw(loan) };
    let s = unsafe { &*l.sb };
    revoke(&s.inner.ctl, l.id);
    s.loans.fetch_sub(1, Ordering::SeqCst);
    if l.exclusive {
        s.exclusive.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Receive a loan sent with `pbas_loan_send` (or Rust's `Lent::send`).
#[no_mangle]
pub extern "C" fn pbas_borrow_recv(sock: c_int, out: *mut *mut pbas_borrow) -> c_int {
    if out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    let s = borrow_sock(sock);
    guard(|| {
        let (mode, ctl, id) = recv_any(&s)?;
        let id = CString::new(id).unwrap_or_default();
        unsafe {
            *out = Box::into_raw(Box::new(pbas_borrow {
                ctl,
                exclusive: mode == MODE_EXCLUSIVE,
                id,
            }))
        };
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn pbas_borrow_exclusive(b: *const pbas_borrow) -> bool {
    !b.is_null() && unsafe { &*b }.exclusive
}

#[no_mangle]
pub extern "C" fn pbas_borrow_id(b: *const pbas_borrow) -> *const c_char {
    if b.is_null() {
        return ptr::null();
    }
    unsafe { &*b }.id.as_ptr()
}

/// True while the loan is live.
#[no_mangle]
pub extern "C" fn pbas_borrow_alive(b: *const pbas_borrow) -> bool {
    if b.is_null() {
        return false;
    }
    let mut reply = [0u8; 16];
    request(unsafe { &*b }.ctl.as_raw_fd(), &[PING], &[], &mut reply).is_ok()
}

#[no_mangle]
pub extern "C" fn pbas_borrow_stats(b: *const pbas_borrow, out: *mut pbas_usage) -> c_int {
    if b.is_null() || out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    guard(|| {
        fill_stats(stats_on(unsafe { &*b }.ctl.as_raw_fd())?, out);
        Ok(())
    })
}

/// Run a command through an exclusive loan. -EPERM on a shared one.
#[no_mangle]
pub extern "C" fn pbas_borrow_run(
    b: *mut pbas_borrow,
    argv: *const *const c_char,
    out: *mut pbas_output,
) -> c_int {
    if b.is_null() || out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    let b = unsafe { &*b };
    if !b.exclusive {
        return err(libc::EPERM, "a shared loan can't run commands");
    }
    guard(|| {
        let argv = argv_of(argv)?;
        fill_output(run_on(b.ctl.as_raw_fd(), &argv)?, out);
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn pbas_borrow_free(b: *mut pbas_borrow) {
    if !b.is_null() {
        drop(unsafe { Box::from_raw(b) });
    }
}

/// Remove what killed owners left behind. Returns how many, or -errno.
#[no_mangle]
pub extern "C" fn pbas_gc() -> c_int {
    match crate::gc() {
        Ok(n) => n as c_int,
        Err(e) => set_error(&e),
    }
}

// ------------------------------------------------------------- workers

/// An event-loop worker. It counts as a shared borrow of its sandbox:
/// `pbas_drop` and `pbas_send` return -EBUSY until it is freed.
pub struct pbas_worker {
    sb: *const pbas_sandbox,
    // Borrows the sandbox's `Inner`, which lives in a Box that can't be
    // freed or moved while this exists (the loan count above).
    w: crate::Worker<'static>,
}

/// Bytes owned by pbas. Free with `pbas_bytes_free`.
#[repr(C)]
pub struct pbas_bytes {
    pub data: *mut u8,
    pub len: usize,
}

/// Start untrusted code as an isolated event loop. See `Sandbox::worker`.
#[no_mangle]
pub extern "C" fn pbas_worker_new(
    sb: *mut pbas_sandbox,
    argv: *const *const c_char,
    out: *mut *mut pbas_worker,
) -> c_int {
    if sb.is_null() || out.is_null() {
        return err(libc::EINVAL, "NULL argument");
    }
    let s = unsafe { &*sb };
    if s.exclusive.load(Ordering::SeqCst) > 0 {
        return err(libc::EBUSY, "an exclusive loan is out");
    }
    guard(|| {
        let args = argv_of(argv)?;
        let w = crate::worker::worker(&s.inner, &args)?;
        // SAFETY: see pbas_worker::w.
        let w: crate::Worker<'static> = unsafe { std::mem::transmute(w) };
        s.loans.fetch_add(1, Ordering::SeqCst);
        unsafe { *out = Box::into_raw(Box::new(pbas_worker { sb, w })) };
        Ok(())
    })
}

/// Send one request and wait up to `timeout_ms` for the reply. On a
/// timeout (-ETIMEDOUT), a bad reply (-EPROTO) or a dead guest (-EPIPE)
/// the worker is killed and later calls return -EPIPE.
#[no_mangle]
pub extern "C" fn pbas_worker_call(
    w: *mut pbas_worker,
    req: *const u8,
    req_len: usize,
    timeout_ms: u32,
    reply: *mut pbas_bytes,
) -> c_int {
    if w.is_null() || reply.is_null() || (req.is_null() && req_len > 0) {
        return err(libc::EINVAL, "NULL argument");
    }
    let w = unsafe { &mut *w };
    let req = if req_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(req, req_len) }
    };
    guard(|| {
        let r =
            w.w.call(req, std::time::Duration::from_millis(timeout_ms.into()))
                .map_err(|e| match e.kind() {
                    io::ErrorKind::UnexpectedEof => {
                        io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())
                    }
                    _ => e,
                })?;
        let len = r.len();
        unsafe {
            *reply = pbas_bytes {
                data: Box::into_raw(r.into_boxed_slice()) as *mut u8,
                len,
            }
        };
        Ok(())
    })
}

/// The last 64 KiB the guest wrote to stderr. Valid until the next call on
/// this worker.
#[no_mangle]
pub extern "C" fn pbas_worker_stderr(w: *const pbas_worker, len: *mut usize) -> *const u8 {
    if w.is_null() {
        return ptr::null();
    }
    let t = unsafe { &*w }.w.stderr_tail();
    if !len.is_null() {
        unsafe { *len = t.len() };
    }
    t.as_ptr()
}

/// Kill the worker and everything it started, and end its borrow.
#[no_mangle]
pub extern "C" fn pbas_worker_free(w: *mut pbas_worker) {
    if w.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let w = unsafe { Box::from_raw(w) };
        let sb = w.sb;
        drop(w);
        unsafe { &*sb }.loans.fetch_sub(1, Ordering::SeqCst);
    }));
}

#[no_mangle]
pub extern "C" fn pbas_bytes_free(b: *mut pbas_bytes) {
    if b.is_null() {
        return;
    }
    let b = unsafe { &mut *b };
    if !b.data.is_null() {
        drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(b.data, b.len)) });
    }
    b.data = ptr::null_mut();
    b.len = 0;
}
