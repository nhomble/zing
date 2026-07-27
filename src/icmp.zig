const std = @import("std");
const builtin = @import("builtin");

// https://www.rfc-editor.org/info/rfc792/ page 13
pub const IcmpEchoHeader = packed struct {
    type: u8,
    code: u8,
    checksum: u16,
    identifier: u16,
    sequence: u16,
};

pub const PACKET_LEN = 16; // 8-byte header + 8-byte timestamp payload
const IP_HEADER_MIN_LEN = 20;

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

pub fn buildPacket(identifier: u16, sequence: u16, send_time_ns: i64) [PACKET_LEN]u8 {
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

pub const PingReply = struct {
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

pub fn parseReply(buf: []const u8, identifier: u16, expected_seq: u16, now_ns: i64) !PingReply {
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

    const sequence = std.mem.bigToNative(u16, reply_header.sequence);
    if (sequence != expected_seq) return error.SequenceMismatch;

    var rtt_ms: f64 = 0;
    if (icmp_bytes.len >= 16) {
        const send_time_ns = std.mem.readInt(i64, icmp_bytes[8..16], .big);
        rtt_ms = @as(f64, @floatFromInt(now_ns - send_time_ns)) / std.time.ns_per_ms;
    }

    return .{
        .ttl = ip_ttl,
        .sequence = sequence,
        .rtt_ms = rtt_ms,
    };
}
