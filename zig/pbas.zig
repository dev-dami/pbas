//! Zig binding for pbas, for Pelican.
//!
//! Link libpbas.a (cargo build --release --lib), libc and libgcc_s:
//! zig run smoke.zig -lc -lgcc_s ../target/release/libpbas.a The ownership
//! rules from the Rust API are checked at run time by the C ABI:
//! `send` consumes the sandbox, `run` fails with error.Busy while an
//! exclusive loan is out, and `deinit` fails with error.Busy while any loan
//! is out.

const std = @import("std");

pub const Policy = extern struct {
    name: [*:0]const u8,
    offline: bool = true,
    readonly_host: bool = true,
    memory_max: u64 = 0,
    pids_max: u32 = 0,
    cpu_max: f64 = 0,
    uid: u32 = 0,

    pub const strict: Policy = .{ .name = "strict" };
    pub const online: Policy = .{ .name = "online", .offline = false };
};

pub const Usage = extern struct {
    memory_bytes: u64,
    pids: u64,
    cpu_usec: u64,
};

pub const Output = extern struct {
    status: c_int,
    out: ?[*]u8,
    out_len: usize,
    err: ?[*]u8,
    err_len: usize,

    pub fn stdout(self: *const Output) []const u8 {
        return if (self.out) |p| p[0..self.out_len] else "";
    }
    pub fn stderr(self: *const Output) []const u8 {
        return if (self.err) |p| p[0..self.err_len] else "";
    }
    pub fn deinit(self: *Output) void {
        pbas_output_free(self);
    }
};

const RawSandbox = opaque {};
const RawLoan = opaque {};
const RawBorrow = opaque {};

extern fn pbas_last_error() [*:0]const u8;
extern fn pbas_new(name: [*:0]const u8, policy: *const Policy, out: *?*RawSandbox) c_int;
extern fn pbas_drop(sb: *RawSandbox) c_int;
extern fn pbas_new_over(name: [*:0]const u8, policy: *const Policy, base: [*:0]const u8, out: *?*RawSandbox) c_int;
extern fn pbas_id(sb: *const RawSandbox) [*:0]const u8;
extern fn pbas_fingerprint(sb: *const RawSandbox) [*:0]const u8;
extern fn pbas_uid(sb: *const RawSandbox) u32;
extern fn pbas_run(sb: *RawSandbox, argv: [*:null]const ?[*:0]const u8, out: *Output) c_int;
extern fn pbas_output_free(out: *Output) void;
extern fn pbas_stats(sb: *const RawSandbox, out: *Usage) c_int;
extern fn pbas_send(sb: *RawSandbox, sock: c_int) c_int;
extern fn pbas_recv(sock: c_int, out: *?*RawSandbox) c_int;
extern fn pbas_lend(sb: *RawSandbox, exclusive: bool, out: *?*RawLoan) c_int;
extern fn pbas_loan_send(loan: *RawLoan, sock: c_int) c_int;
extern fn pbas_loan_take_fd(loan: *RawLoan) c_int;
extern fn pbas_loan_revoke(loan: *RawLoan) void;
extern fn pbas_borrow_recv(sock: c_int, out: *?*RawBorrow) c_int;
extern fn pbas_borrow_exclusive(b: *const RawBorrow) bool;
extern fn pbas_borrow_alive(b: *const RawBorrow) bool;
extern fn pbas_borrow_stats(b: *const RawBorrow, out: *Usage) c_int;
extern fn pbas_borrow_run(b: *RawBorrow, argv: [*:null]const ?[*:0]const u8, out: *Output) c_int;
extern fn pbas_borrow_free(b: *RawBorrow) void;
extern fn pbas_gc() c_int;

const RawWorker = opaque {};
pub const Bytes = extern struct {
    data: ?[*]u8,
    len: usize,

    pub fn slice(self: *const Bytes) []const u8 {
        return if (self.data) |p| p[0..self.len] else "";
    }
    pub fn deinit(self: *Bytes) void {
        pbas_bytes_free(self);
    }
};
extern fn pbas_worker_new(sb: *RawSandbox, argv: [*:null]const ?[*:0]const u8, out: *?*RawWorker) c_int;
extern fn pbas_worker_call(w: *RawWorker, req: ?[*]const u8, len: usize, timeout_ms: u32, reply: *Bytes) c_int;
extern fn pbas_worker_stderr(w: *const RawWorker, len: *usize) ?[*]const u8;
extern fn pbas_worker_free(w: *RawWorker) void;
extern fn pbas_bytes_free(b: *Bytes) void;

pub const Error = error{ Busy, PermissionDenied, Revoked, InvalidArgument, TimedOut, BadReply, Failed };

fn check(rc: c_int) Error!void {
    if (rc >= 0) return;
    return switch (-rc) {
        16 => error.Busy, // EBUSY
        1, 13 => error.PermissionDenied, // EPERM, EACCES
        32 => error.Revoked, // EPIPE
        22 => error.InvalidArgument, // EINVAL
        110 => error.TimedOut, // ETIMEDOUT
        71 => error.BadReply, // EPROTO
        else => error.Failed,
    };
}

/// The message for the last failure on this thread.
pub fn lastError() [:0]const u8 {
    return std.mem.span(pbas_last_error());
}

/// An owned sandbox. `deinit` (or process exit, or SIGKILL) kills it.
pub const Sandbox = struct {
    raw: *RawSandbox,

    pub fn init(name: [*:0]const u8, policy: Policy) Error!Sandbox {
        var raw: ?*RawSandbox = null;
        try check(pbas_new(name, &policy, &raw));
        return .{ .raw = raw.? };
    }

    /// A sandbox whose workdir is a copy-on-write view of `base`.
    pub fn initOver(name: [*:0]const u8, policy: Policy, base: [*:0]const u8) Error!Sandbox {
        var raw: ?*RawSandbox = null;
        try check(pbas_new_over(name, &policy, base, &raw));
        return .{ .raw = raw.? };
    }

    pub fn deinit(self: Sandbox) Error!void {
        try check(pbas_drop(self.raw));
    }

    pub fn id(self: Sandbox) [:0]const u8 {
        return std.mem.span(pbas_id(self.raw));
    }

    pub fn fingerprint(self: Sandbox) [:0]const u8 {
        return std.mem.span(pbas_fingerprint(self.raw));
    }

    pub fn uid(self: Sandbox) u32 {
        return pbas_uid(self.raw);
    }

    /// Run a NULL-terminated argv to completion. Free the result with
    /// `Output.deinit`.
    pub fn run(self: Sandbox, argv: [*:null]const ?[*:0]const u8) Error!Output {
        var out: Output = undefined;
        try check(pbas_run(self.raw, argv, &out));
        return out;
    }

    pub fn stats(self: Sandbox) Error!Usage {
        var u: Usage = undefined;
        try check(pbas_stats(self.raw, &u));
        return u;
    }

    /// Move it to the process on the other end of `sock`. Consumes `self`.
    pub fn send(self: Sandbox, sock: c_int) Error!void {
        try check(pbas_send(self.raw, sock));
    }

    pub fn recv(sock: c_int) Error!Sandbox {
        var raw: ?*RawSandbox = null;
        try check(pbas_recv(sock, &raw));
        return .{ .raw = raw.? };
    }

    /// Start untrusted code as an isolated event loop. Free it with
    /// `Worker.deinit` before `deinit`ing the sandbox.
    pub fn worker(self: Sandbox, argv: [*:null]const ?[*:0]const u8) Error!Worker {
        var raw: ?*RawWorker = null;
        try check(pbas_worker_new(self.raw, argv, &raw));
        return .{ .raw = raw.? };
    }

    pub fn lend(self: Sandbox, exclusive: bool) Error!Loan {
        var raw: ?*RawLoan = null;
        try check(pbas_lend(self.raw, exclusive, &raw));
        return .{ .raw = raw.? };
    }
};

/// The lender's side of a loan. `revoke` ends it and kills what the
/// borrower started.
pub const Loan = struct {
    raw: *RawLoan,

    pub fn send(self: Loan, sock: c_int) Error!void {
        try check(pbas_loan_send(self.raw, sock));
    }

    pub fn takeFd(self: Loan) Error!c_int {
        const fd = pbas_loan_take_fd(self.raw);
        try check(fd);
        return fd;
    }

    pub fn revoke(self: Loan) void {
        pbas_loan_revoke(self.raw);
    }
};

/// The borrower's side of a loan.
pub const Borrow = struct {
    raw: *RawBorrow,

    pub fn recv(sock: c_int) Error!Borrow {
        var raw: ?*RawBorrow = null;
        try check(pbas_borrow_recv(sock, &raw));
        return .{ .raw = raw.? };
    }

    pub fn exclusive(self: Borrow) bool {
        return pbas_borrow_exclusive(self.raw);
    }

    pub fn alive(self: Borrow) bool {
        return pbas_borrow_alive(self.raw);
    }

    pub fn stats(self: Borrow) Error!Usage {
        var u: Usage = undefined;
        try check(pbas_borrow_stats(self.raw, &u));
        return u;
    }

    pub fn run(self: Borrow, argv: [*:null]const ?[*:0]const u8) Error!Output {
        var out: Output = undefined;
        try check(pbas_borrow_run(self.raw, argv, &out));
        return out;
    }

    pub fn deinit(self: Borrow) void {
        pbas_borrow_free(self.raw);
    }
};

/// Untrusted code serving framed requests. A timeout, a bad reply or a
/// dead guest kills it; later calls return error.Revoked.
pub const Worker = struct {
    raw: *RawWorker,

    /// Free the reply with `Bytes.deinit`.
    pub fn call(self: Worker, req: []const u8, timeout_ms: u32) Error!Bytes {
        var b: Bytes = .{ .data = null, .len = 0 };
        try check(pbas_worker_call(self.raw, req.ptr, req.len, timeout_ms, &b));
        return b;
    }

    pub fn stderrTail(self: Worker) []const u8 {
        var n: usize = 0;
        const p = pbas_worker_stderr(self.raw, &n) orelse return "";
        return p[0..n];
    }

    pub fn deinit(self: Worker) void {
        pbas_worker_free(self.raw);
    }
};

pub fn gc() Error!usize {
    const n = pbas_gc();
    try check(n);
    return @intCast(n);
}
