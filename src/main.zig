const std = @import("std");
const Io = std.Io;
const cli = @import("cli.zig");
const icmp = @import("icmp.zig");
const socket = @import("socket.zig");
const display = @import("display.zig");

var interrupted = std.atomic.Value(bool).init(false);

fn handleSigint(_: std.posix.SIG) callconv(.c) void {
    interrupted.store(true, .seq_cst);
}

fn installSigintHandler() void {
    var act = std.mem.zeroes(std.posix.Sigaction);
    act.handler = .{ .handler = handleSigint };
    act.mask = std.mem.zeroes(std.posix.sigset_t);
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
}

pub fn main(init: std.process.Init) !void {
    const arena: std.mem.Allocator = init.arena.allocator();

    const prog_args = try init.minimal.args.toSlice(arena);
    const io = init.io;
    const prog = std.fs.path.basename(prog_args[0]);

    var stdout_buffer: [1024]u8 = undefined;
    var stdout_file_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const stdout_writer = &stdout_file_writer.interface;

    for (prog_args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            try cli.usage(stdout_writer, prog);
            try stdout_writer.flush();
            return;
        }
    }

    const args = cli.parseArgs(prog_args) catch |e| {
        var stderr_buffer: [1024]u8 = undefined;
        var stderr_file_writer: Io.File.Writer = .init(.stderr(), io, &stderr_buffer);
        const stderr_writer = &stderr_file_writer.interface;
        try stderr_writer.print("{s}: {s}\n\n", .{ prog, cli.describeArgError(e) });
        try cli.usage(stderr_writer, prog);
        try stderr_writer.flush();
        std.process.exit(cli.EXIT_ERROR);
    };
    const addr = std.Io.net.IpAddress.resolve(io, args.target, 0) catch {
        cli.fatal(io, prog, "could not resolve '{s}'\n", .{args.target});
    };
    const sock = try socket.icmp_socket(io);
    defer sock.close(io);

    if (addr == .ip6) return error.Ipv6NotSupported;

    try socket.setSocketTtl(sock, args.ttl);
    installSigintHandler();

    const pid: u16 = std.mem.nativeToBig(u16, @truncate(@as(u32, @intCast(std.c.getpid()))));

    switch (args.output) {
        .json => {
            try std.json.Stringify.value(.{ .type = "start", .target = args.target }, .{}, stdout_writer);
            try stdout_writer.writeByte('\n');
        },
        .default, .graph => try stdout_writer.print("PING {s}\n", .{args.target}),
    }
    try stdout_writer.flush();

    var stats: display.Stats = .{};
    var rtt_history: display.RttHistory = .{};
    var seq: u16 = 0;
    var recv_buf: [1024]u8 = undefined;

    while (!interrupted.load(.seq_cst)) {
        if (args.count) |c| {
            if (seq >= c) break;
        }

        const send_time_ns: i64 = @intCast(std.Io.Timestamp.now(io, .real).nanoseconds);
        const packet = icmp.buildPacket(pid, seq, send_time_ns);

        try sock.send(io, &addr, &packet);
        stats.sent += 1;

        const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(args.timeout_ms), .clock = .real } };
        const message = sock.receiveTimeout(io, &recv_buf, timeout) catch |e| switch (e) {
            error.Timeout => {
                switch (args.output) {
                    .json => {
                        try std.json.Stringify.value(.{ .type = "timeout", .seq = seq }, .{}, stdout_writer);
                        try stdout_writer.writeByte('\n');
                    },
                    .graph => {
                        try stdout_writer.print("\x1b[2K\rRequest timeout for icmp_seq {d}", .{seq});
                    },
                    .default => try stdout_writer.print("Request timeout for icmp_seq {d}\n", .{seq}),
                }
                try stdout_writer.flush();
                seq += 1;
                continue;
            },
            else => return e,
        };

        const now_ns: i64 = @intCast(std.Io.Timestamp.now(io, .real).nanoseconds);
        const reply = icmp.parseReply(message.data, pid, now_ns) catch |e| {
            switch (args.output) {
                .json => {
                    try std.json.Stringify.value(.{ .type = "error", .seq = seq, .@"error" = @errorName(e) }, .{}, stdout_writer);
                    try stdout_writer.writeByte('\n');
                },
                .graph => try stdout_writer.print("\x1b[2K\rbad reply (seq {d}): {s}", .{ seq, @errorName(e) }),
                .default => try stdout_writer.print("bad reply (seq {d}): {s}\n", .{ seq, @errorName(e) }),
            }
            try stdout_writer.flush();
            seq += 1;
            continue;
        };
        switch (args.output) {
            .json => {
                stats.record(reply.rtt_ms);
                try std.json.Stringify.value(.{
                    .type = "reply",
                    .bytes = message.data.len,
                    .from = args.target,
                    .seq = reply.sequence,
                    .ttl = reply.ttl,
                    .rtt_ms = reply.rtt_ms,
                }, .{}, stdout_writer);
                try stdout_writer.writeByte('\n');
            },
            .graph => {
                const color = if (args.with_color) display.colorForRtt(&stats, reply.rtt_ms) else "";
                const color_reset = if (args.with_color) display.ansi.reset else "";
                stats.record(reply.rtt_ms);
                rtt_history.push(reply.rtt_ms);
                try stdout_writer.print("\x1b[2K\r{d} bytes from {s}: icmp_seq={d} ttl={d} time={s}{d:.3} ms{s} ", .{ message.data.len, args.target, reply.sequence, reply.ttl, color, reply.rtt_ms, color_reset });
                try rtt_history.write(stdout_writer, args.with_color);
            },
            .default => {
                const color = if (args.with_color) display.colorForRtt(&stats, reply.rtt_ms) else "";
                const color_reset = if (args.with_color) display.ansi.reset else "";
                stats.record(reply.rtt_ms);
                try stdout_writer.print("{d} bytes from {s}: icmp_seq={d} ttl={d} time={s}{d:.3} ms{s}\n", .{ message.data.len, args.target, reply.sequence, reply.ttl, color, reply.rtt_ms, color_reset });
            },
        }
        try stdout_writer.flush();

        seq += 1;

        const is_last = if (args.count) |c| seq >= c else false;
        if (!is_last and !interrupted.load(.seq_cst)) {
            std.Io.sleep(io, .fromMilliseconds(args.interval_ms), .real) catch {};
        }
    }

    if (args.output == .json) {
        try stats.printJson(stdout_writer, args.target);
    } else {
        try stats.print(stdout_writer, args.target);
    }
    try stdout_writer.flush();

    if (stats.received == 0) std.process.exit(cli.EXIT_NO_REPLY);
}
