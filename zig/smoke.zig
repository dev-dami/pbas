//! Zig smoke test, from zig/: zig run smoke.zig -lc -lgcc_s ../target/release/libpbas.a
const std = @import("std");
const pbas = @import("pbas.zig");

pub fn main() !void {
    const sb = try pbas.Sandbox.init("zigsmoke", pbas.Policy.strict);

    var out = try sb.run(&.{ "sh", "-c", "echo hi from $(hostname)", null });
    defer out.deinit();
    if (!std.mem.eql(u8, out.stdout(), "hi from pbas\n")) return error.WrongOutput;

    // An exclusive loan blocks the owner, like &mut.
    const loan = try sb.lend(true);
    if (sb.run(&.{ "true", null })) |_| return error.ShouldBeBusy else |e| if (e != error.Busy) return e;
    if (sb.deinit()) |_| return error.ShouldBeBusy else |e| if (e != error.Busy) return e;
    loan.revoke();

    const u = try sb.stats();
    if (u.pids < 1) return error.NoInit;
    try sb.deinit();
    std.debug.print("zig smoke ok: {s}\n", .{"owned, ran, lent, revoked, dropped"});
}
