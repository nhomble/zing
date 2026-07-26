const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

// Exit status convention per iputils ping(8), EXIT STATUS section:
// https://man7.org/linux/man-pages/man8/ping.8.html
const EXIT_OK: u8 = 0;
const EXIT_NO_REPLY: u8 = 1;
const EXIT_ERROR: u8 = 2;

const OutputMode = enum {
    default,
    graph,
    json,

    fn parse(s: []const u8) !OutputMode {
        return std.meta.stringToEnum(OutputMode, s) orelse error.InvalidOutputMode;
    }
};

const Args = struct {
    target: []const u8,
    count: ?u32 = null,
    interval_ms: u32 = 1000,
    timeout_ms: u32 = 1000,
    ttl: u8 = 64,
    with_color: bool = true,
    output: OutputMode = .default,
};

// https://www.rfc-editor.org/info/rfc792/ page 13
const IcmpEchoHeader = packed struct {
    type: u8,
    code: u8,
    checksum: u16,
    identifier: u16,
    sequence: u16,
};

const PACKET_LEN = 16; // 8-byte header + 8-byte timestamp payload
const IP_HEADER_MIN_LEN = 20;

// IP_TTL: https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/netinet_in.h.html
//
// std.posix.IP.TTL is void on darwin targets — a std gap, not wired up in
// lib/std/c.zig's `pub const IP = switch (native_os) {...}`:
// https://github.com/ziglang/zig/blob/master/lib/std/c.zig#L6559
// Values below confirmed directly from headers:
//   linux:  bits/in.h            -> IP_TTL 2
//   darwin: <netinet/in.h>       -> IP_TTL 4
const IP_TTL: c_int = switch (builtin.target.os.tag) {
    .linux => std.posix.IP.TTL,
    .macos, .ios, .tvos, .watchos, .visionos => 4,
    else => @compileError("IP_TTL sockopt value unknown for this target"),
};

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

fn parseArgs(args: []const []const u8) !Args {
    var target: ?[]const u8 = null;
    var count: ?u32 = null;
    var interval_ms: u32 = 1000;
    var ttl: u8 = 64;
    var timeout_ms: u32 = 1000;
    var with_color: bool = true;
    var output: OutputMode = .default;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-c")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            count = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            interval_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, arg, "-t")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            ttl = try std.fmt.parseInt(u8, args[i], 10);
        } else if (std.mem.eql(u8, arg, "-W")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            timeout_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--no-color")) {
            with_color = false;
        } else if (std.mem.eql(u8, arg, "-o") or std.mem.eql(u8, arg, "--output")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            output = try OutputMode.parse(args[i]);
        } else if (arg[0] == '-') {
            return error.UnknownFlag;
        } else {
            // first non-flag
            target = arg;
        }
    }
    if (target == null) {
        return error.MissingTarget;
    }

    return .{ .target = target.?, .count = count, .interval_ms = interval_ms, .ttl = ttl, .timeout_ms = timeout_ms, .with_color = with_color, .output = output };
}

fn icmp_socket(io: Io) !std.Io.net.Socket {
    // SOCK.DGRAM + IPPROTO.ICMP is the unprivileged "ping socket" - kernel
    // scopes it to ICMP echo only, no CAP_NET_RAW/root needed (unlike
    // SOCK.RAW).
    const local: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
    return std.Io.net.IpAddress.bind(&local, io, .{ .mode = .dgram, .protocol = .icmp });
}

fn setSocketTtl(sock: std.Io.net.Socket, ttl: u8) !void {
    const val: c_int = ttl;
    try std.posix.setsockopt(sock.handle, std.posix.IPPROTO.IP, IP_TTL, std.mem.asBytes(&val));
}

fn internet_checksum(bytes: []const u8) u16 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < bytes.len) : (i += 2) {
        const word: u16 = (@as(u16, bytes[i]) << 8) | bytes[i + 1];
        sum += word;
    }
    if (i < bytes.len) {
        sum += @as(u16, bytes[i]) << 8;
    }
    while (sum >> 16 != 0) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~@as(u16, @truncate(sum));
}

fn buildPacket(identifier: u16, sequence: u16, send_time_ns: i64) [PACKET_LEN]u8 {
    const header: IcmpEchoHeader = .{
        // type echo request
        // https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-0
        .type = 8,
        .code = 0,
        .checksum = 0,
        .identifier = identifier,
        .sequence = std.mem.nativeToBig(u16, sequence),
    };

    var packet: [PACKET_LEN]u8 = undefined;
    packet[0..8].* = @bitCast(header);
    std.mem.writeInt(i64, packet[8..16], send_time_ns, .big);

    const csum = internet_checksum(&packet);
    std.mem.writeInt(u16, packet[2..4], csum, .big);

    return packet;
}

const PingReply = struct {
    ttl: u8,
    sequence: u16,
    rtt_ms: f64,
};

// SOCK.DGRAM + IPPROTO.ICMP on darwin still hands us the IP header along
// with the ICMP payload; linux strips it for this socket type. See
// https://github.com/torvalds/linux/blob/master/net/ipv4/ping.c (ping_recvmsg
// skips straight to the ICMP payload) vs. bsd raw_usrreq.c which doesn't.
const REPLY_HAS_IP_HEADER = switch (builtin.target.os.tag) {
    .linux => false,
    .macos, .ios, .tvos, .watchos, .visionos => true,
    else => @compileError("unknown whether ICMP DGRAM replies include an IP header on this target"),
};

fn parseReply(buf: []const u8, identifier: u16, now_ns: i64) !PingReply {
    const ihl: usize = if (REPLY_HAS_IP_HEADER) blk: {
        if (buf.len < IP_HEADER_MIN_LEN + 8) return error.ReplyTooShort;
        break :blk (buf[0] & 0x0F) * 4;
    } else 0;
    if (buf.len < ihl + 8) return error.ReplyTooShort;

    // TODO: linux doesn't expose reply TTL in the payload — needs IP_RECVTTL
    // + reading the control message on receive, not implemented yet.
    const ip_ttl: u8 = if (REPLY_HAS_IP_HEADER) buf[8] else 0;
    const icmp_bytes = buf[ihl..];

    const reply_header: IcmpEchoHeader = @bitCast(icmp_bytes[0..8].*);
    if (reply_header.type != 0) return error.NotEchoReply;
    if (reply_header.identifier != identifier) return error.IdentifierMismatch;

    var rtt_ms: f64 = 0;
    if (icmp_bytes.len >= 16) {
        const send_time_ns = std.mem.readInt(i64, icmp_bytes[8..16], .big);
        rtt_ms = @as(f64, @floatFromInt(now_ns - send_time_ns)) / std.time.ns_per_ms;
    }

    return .{
        .ttl = ip_ttl,
        .sequence = std.mem.bigToNative(u16, reply_header.sequence),
        .rtt_ms = rtt_ms,
    };
}

// Rolling RTT sparkline: fixed-size ring buffer rendered as unicode block
// elements (U+2581-2588), scaled to the window's own min/max.
// https://www.unicode.org/charts/PDF/U2580.pdf
const SPARKLINE_LEVELS = [_][]const u8{ "\u{2581}", "\u{2582}", "\u{2583}", "\u{2584}", "\u{2585}", "\u{2586}", "\u{2587}", "\u{2588}" };
const SPARKLINE_WINDOW = 20;

const RttHistory = struct {
    samples: [SPARKLINE_WINDOW]f64 = undefined,
    len: usize = 0,
    next: usize = 0,

    fn push(self: *RttHistory, rtt_ms: f64) void {
        self.samples[self.next] = rtt_ms;
        self.next = (self.next + 1) % SPARKLINE_WINDOW;
        if (self.len < SPARKLINE_WINDOW) self.len += 1;
    }

    // Writes the sparkline for the current window into `writer`, oldest first.
    // When `with_color` is set, each bar is colored relative to the window's
    // own average (same thresholds as colorForRtt).
    fn write(self: *const RttHistory, writer: *Io.Writer, with_color: bool) !void {
        var min_ms: f64 = std.math.floatMax(f64);
        var max_ms: f64 = 0;
        var total_ms: f64 = 0;
        for (self.samples[0..self.len]) |s| {
            if (s < min_ms) min_ms = s;
            if (s > max_ms) max_ms = s;
            total_ms += s;
        }
        const range = max_ms - min_ms;
        const avg_ms = total_ms / @as(f64, @floatFromInt(self.len));

        const start = if (self.len < SPARKLINE_WINDOW) 0 else self.next;
        var i: usize = 0;
        while (i < self.len) : (i += 1) {
            const rtt_ms = self.samples[(start + i) % SPARKLINE_WINDOW];
            const level: usize = if (range == 0)
                SPARKLINE_LEVELS.len - 1
            else
                @min(SPARKLINE_LEVELS.len - 1, @as(usize, @intFromFloat((rtt_ms - min_ms) / range * @as(f64, @floatFromInt(SPARKLINE_LEVELS.len - 1)))));
            if (with_color) try writer.writeAll(colorForAvg(rtt_ms, avg_ms));
            try writer.writeAll(SPARKLINE_LEVELS[level]);
            if (with_color) try writer.writeAll(ansi.reset);
        }
    }
};

const Stats = struct {
    sent: u32 = 0,
    received: u32 = 0,
    min_ms: f64 = std.math.floatMax(f64),
    max_ms: f64 = 0,
    total_ms: f64 = 0,

    fn record(self: *Stats, rtt_ms: f64) void {
        self.received += 1;
        self.total_ms += rtt_ms;
        if (rtt_ms < self.min_ms) self.min_ms = rtt_ms;
        if (rtt_ms > self.max_ms) self.max_ms = rtt_ms;
    }

    fn print(self: *const Stats, writer: *Io.Writer, target: []const u8) !void {
        const loss_pct: f64 = if (self.sent == 0) 0 else 100.0 * (1.0 - @as(f64, @floatFromInt(self.received)) / @as(f64, @floatFromInt(self.sent)));
        try writer.print("\n--- {s} ping statistics ---\n", .{target});
        try writer.print("{d} packets transmitted, {d} received, {d:.1}% packet loss\n", .{ self.sent, self.received, loss_pct });
        if (self.received > 0) {
            const avg_ms = self.total_ms / @as(f64, @floatFromInt(self.received));
            try writer.print("round-trip min/avg/max = {d:.3}/{d:.3}/{d:.3} ms\n", .{ self.min_ms, avg_ms, self.max_ms });
        }
    }

    fn printJson(self: *const Stats, writer: *Io.Writer, target: []const u8) !void {
        const loss_pct: f64 = if (self.sent == 0) 0 else 100.0 * (1.0 - @as(f64, @floatFromInt(self.received)) / @as(f64, @floatFromInt(self.sent)));
        const avg_ms: f64 = if (self.received == 0) 0 else self.total_ms / @as(f64, @floatFromInt(self.received));
        try std.json.Stringify.value(.{
            .type = "summary",
            .target = target,
            .sent = self.sent,
            .received = self.received,
            .loss_pct = loss_pct,
            .min_ms = if (self.received == 0) null else self.min_ms,
            .avg_ms = if (self.received == 0) null else avg_ms,
            .max_ms = if (self.received == 0) null else self.max_ms,
        }, .{}, writer);
        try writer.writeByte('\n');
    }
};

// ANSI SGR (Select Graphic Rendition) codes: ESC [ <code> m
// https://www.ecma-international.org/wp-content/uploads/ECMA-48_5th_edition_june_1991.pdf section 8.3.117
const ansi = struct {
    const reset = "\x1b[0m";
    const green = "\x1b[32m";
    const yellow = "\x1b[33m";
    const red = "\x1b[31m";
};

fn colorForAvg(rtt_ms: f64, avg_ms: f64) []const u8 {
    if (rtt_ms <= avg_ms * 1.1) return ansi.green;
    if (rtt_ms <= avg_ms * 1.5) return ansi.yellow;
    return ansi.red;
}

// Colors rtt relative to the running average of prior replies (stats must
// not have recorded the current sample yet — first reply has no baseline,
// so it prints uncolored).
fn colorForRtt(stats: *const Stats, rtt_ms: f64) []const u8 {
    if (stats.received == 0) return "";
    const avg_ms = stats.total_ms / @as(f64, @floatFromInt(stats.received));
    return colorForAvg(rtt_ms, avg_ms);
}

fn fatal(io: Io, prog: []const u8, comptime fmt: []const u8, fmt_args: anytype) noreturn {
    var stderr_buffer: [1024]u8 = undefined;
    var stderr_file_writer: Io.File.Writer = .init(.stderr(), io, &stderr_buffer);
    const stderr_writer = &stderr_file_writer.interface;
    stderr_writer.print("{s}: " ++ fmt, .{prog} ++ fmt_args) catch {};
    stderr_writer.flush() catch {};
    std.process.exit(EXIT_ERROR);
}

fn describeArgError(err: anyerror) []const u8 {
    return switch (err) {
        error.MissingValue => "flag is missing its value",
        error.UnknownFlag => "unknown flag",
        error.MissingTarget => "missing target host/IP",
        error.InvalidCharacter, error.Overflow => "invalid number",
        error.InvalidOutputMode => "invalid -o/--output mode (want: default, graph, json)",
        else => "invalid arguments",
    };
}

fn usage(writer: *Io.Writer, prog: []const u8) !void {
    try writer.print(
        \\Usage: {s} [options] <target>
        \\
        \\Options:
        \\  -c <count>   number of pings to send (default: unlimited)
        \\  -i <ms>      interval between pings (default: 1000)
        \\  -t <ttl>     IP time-to-live (default: 64)
        \\  -W <ms>      per-reply timeout (default: 1000)
        \\  --no-color   disable RTT color output
        \\  -o, --output <mode>  output mode: default, graph, json (default: default)
        \\  -h, --help   show this help and exit
        \\
    , .{prog});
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
            try usage(stdout_writer, prog);
            try stdout_writer.flush();
            return;
        }
    }

    const args = parseArgs(prog_args) catch |e| {
        var stderr_buffer: [1024]u8 = undefined;
        var stderr_file_writer: Io.File.Writer = .init(.stderr(), io, &stderr_buffer);
        const stderr_writer = &stderr_file_writer.interface;
        try stderr_writer.print("{s}: {s}\n\n", .{ prog, describeArgError(e) });
        try usage(stderr_writer, prog);
        try stderr_writer.flush();
        std.process.exit(EXIT_ERROR);
    };
    const addr = std.Io.net.IpAddress.resolve(io, args.target, 0) catch {
        fatal(io, prog, "could not resolve '{s}'\n", .{args.target});
    };
    const sock = try icmp_socket(io);
    defer sock.close(io);

    if (addr == .ip6) return error.Ipv6NotSupported;

    try setSocketTtl(sock, args.ttl);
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

    var stats: Stats = .{};
    var rtt_history: RttHistory = .{};
    var seq: u16 = 0;
    var recv_buf: [1024]u8 = undefined;

    while (!interrupted.load(.seq_cst)) {
        if (args.count) |c| {
            if (seq >= c) break;
        }

        const send_time_ns: i64 = @intCast(std.Io.Timestamp.now(io, .real).nanoseconds);
        const packet = buildPacket(pid, seq, send_time_ns);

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
        const reply = parseReply(message.data, pid, now_ns) catch |e| {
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
                const color = if (args.with_color) colorForRtt(&stats, reply.rtt_ms) else "";
                const color_reset = if (args.with_color) ansi.reset else "";
                stats.record(reply.rtt_ms);
                rtt_history.push(reply.rtt_ms);
                try stdout_writer.print("\x1b[2K\r{d} bytes from {s}: icmp_seq={d} ttl={d} time={s}{d:.3} ms{s} ", .{ message.data.len, args.target, reply.sequence, reply.ttl, color, reply.rtt_ms, color_reset });
                try rtt_history.write(stdout_writer, args.with_color);
            },
            .default => {
                const color = if (args.with_color) colorForRtt(&stats, reply.rtt_ms) else "";
                const color_reset = if (args.with_color) ansi.reset else "";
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

    if (stats.received == 0) std.process.exit(EXIT_NO_REPLY);
}
