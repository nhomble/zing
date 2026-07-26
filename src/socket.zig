const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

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

pub fn icmp_socket(io: Io) !std.Io.net.Socket {
    // SOCK.DGRAM + IPPROTO.ICMP is the unprivileged "ping socket" - kernel
    // scopes it to ICMP echo only, no CAP_NET_RAW/root needed (unlike
    // SOCK.RAW).
    const local: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
    return std.Io.net.IpAddress.bind(&local, io, .{ .mode = .dgram, .protocol = .icmp });
}

pub fn setSocketTtl(sock: std.Io.net.Socket, ttl: u8) !void {
    const val: c_int = ttl;
    try std.posix.setsockopt(sock.handle, std.posix.IPPROTO.IP, IP_TTL, std.mem.asBytes(&val));
}
