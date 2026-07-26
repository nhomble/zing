const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

const Args = struct {
    target: []const u8,
    count: ?u32 = null,
    interval_ms: u32 = 1000,
    timeout_ms: u32 = 1000,
    ttl: u8 = 64,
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

// SOL_SOCKET/SO_RCVTIMEO: https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/sys_socket.h.html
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

    return .{ .target = target.?, .count = count, .interval_ms = interval_ms, .ttl = ttl, .timeout_ms = timeout_ms };
}

fn icmp_socket(io: Io) !std.Io.net.Socket {
    // SOCK.DGRAM + IPPROTO.ICMP is the unprivileged "ping socket" - kernel
    // scopes it to ICMP echo only, no CAP_NET_RAW/root needed (unlike
    // SOCK.RAW).
    const local: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
    return std.Io.net.IpAddress.bind(&local, io, .{ .mode = .dgram, .protocol = .icmp });
}

fn connectIp4(sock: std.Io.net.Socket, ip4: std.Io.net.Ip4Address) !void {
    const sock_addr = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = std.mem.nativeToBig(u16, ip4.port),
        .addr = @bitCast(ip4.bytes),
    };
    const conn = std.posix.system.connect(sock.handle, @ptrCast(&sock_addr), @sizeOf(std.posix.sockaddr.in));
    if (conn < 0) return error.ConnectFailed;
}

fn setSocketTtl(sock: std.Io.net.Socket, ttl: u8) !void {
    const val: c_int = ttl;
    try std.posix.setsockopt(sock.handle, std.posix.IPPROTO.IP, IP_TTL, std.mem.asBytes(&val));
}

fn setSocketTimeout(sock: std.Io.net.Socket, timeout_ms: u32) !void {
    const tv = std.c.timeval{
        .sec = @intCast(timeout_ms / 1000),
        .usec = @intCast((timeout_ms % 1000) * 1000),
    };
    try std.posix.setsockopt(sock.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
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

fn parseReply(buf: []const u8, identifier: u16, now_ns: i64) !PingReply {
    if (buf.len < IP_HEADER_MIN_LEN + 8) return error.ReplyTooShort;

    const ihl: usize = (buf[0] & 0x0F) * 4;
    if (buf.len < ihl + 8) return error.ReplyTooShort;

    const ip_ttl = buf[8];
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
};

pub fn main(init: std.process.Init) !void {
    const arena: std.mem.Allocator = init.arena.allocator();

    const prog_args = try init.minimal.args.toSlice(arena);
    const args = try parseArgs(prog_args);
    const io = init.io;
    const addr = try std.Io.net.IpAddress.resolve(io, args.target, 0);
    const sock = try icmp_socket(io);
    defer sock.close(io);

    switch (addr) {
        .ip4 => |ip4| try connectIp4(sock, ip4),
        .ip6 => return error.Ipv6NotSupported,
    }

    try setSocketTtl(sock, args.ttl);
    try setSocketTimeout(sock, args.timeout_ms);
    installSigintHandler();

    const pid: u16 = std.mem.nativeToBig(u16, @truncate(@as(u32, @intCast(std.c.getpid()))));

    var stdout_buffer: [1024]u8 = undefined;
    var stdout_file_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const stdout_writer = &stdout_file_writer.interface;

    try stdout_writer.print("PING {s}\n", .{args.target});
    try stdout_writer.flush();

    var stats: Stats = .{};
    var seq: u16 = 0;
    var recv_buf: [1024]u8 = undefined;

    while (!interrupted.load(.seq_cst)) {
        if (args.count) |c| {
            if (seq >= c) break;
        }

        const send_time_ns: i64 = @intCast(std.Io.Timestamp.now(io, .real).nanoseconds);
        const packet = buildPacket(pid, seq, send_time_ns);

        const sent = std.posix.system.send(sock.handle, &packet, packet.len, 0);
        if (sent < 0) return error.SendFailed;
        stats.sent += 1;

        const received = std.posix.system.recv(sock.handle, &recv_buf, recv_buf.len, 0);
        if (received < 0) {
            const err = std.c.errno(received);
            if (err == .AGAIN) {
                try stdout_writer.print("Request timeout for icmp_seq {d}\n", .{seq});
            } else {
                try stdout_writer.print("recv failed: {s}\n", .{@tagName(err)});
            }
        } else {
            const now_ns: i64 = @intCast(std.Io.Timestamp.now(io, .real).nanoseconds);
            const reply = parseReply(recv_buf[0..@intCast(received)], pid, now_ns) catch |e| {
                try stdout_writer.print("bad reply (seq {d}): {s}\n", .{ seq, @errorName(e) });
                try stdout_writer.flush();
                seq += 1;
                continue;
            };
            stats.record(reply.rtt_ms);
            try stdout_writer.print("{d} bytes from {s}: icmp_seq={d} ttl={d} time={d:.3} ms\n", .{ received, args.target, reply.sequence, reply.ttl, reply.rtt_ms });
        }
        try stdout_writer.flush();

        seq += 1;

        const is_last = if (args.count) |c| seq >= c else false;
        if (!is_last and !interrupted.load(.seq_cst)) {
            std.Io.sleep(io, .fromMilliseconds(args.interval_ms), .real) catch {};
        }
    }

    try stats.print(stdout_writer, args.target);
    try stdout_writer.flush();
}
