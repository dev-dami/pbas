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

    // A worker: untrusted code as an isolated event loop.
    const w = try sb.worker(&.{ "python3", "-c",
        "import struct,sys\ni,o=sys.stdin.buffer,sys.stdout.buffer\nwhile True:\n h=i.read(4)\n if len(h)<4: break\n r=i.read(struct.unpack('<I',h)[0]).upper()\n o.write(struct.pack('<I',len(r))+r); o.flush()\n", null });
    var r = try w.call("event", 2000);
    if (!std.mem.eql(u8, r.slice(), "EVENT")) return error.WrongReply;
    r.deinit();
    w.deinit();

    const u = try sb.stats();
    if (u.pids < 1) return error.NoInit;
    try sb.deinit();
    std.debug.print("zig smoke ok: {s}\n", .{"owned, ran, lent, revoked, served events, dropped"});
}
