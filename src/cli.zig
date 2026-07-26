const std = @import("std");
const Io = std.Io;

// Exit status convention per iputils ping(8), EXIT STATUS section:
// https://man7.org/linux/man-pages/man8/ping.8.html
pub const EXIT_OK: u8 = 0;
pub const EXIT_NO_REPLY: u8 = 1;
pub const EXIT_ERROR: u8 = 2;

pub const OutputMode = enum {
    default,
    graph,
    json,

    pub fn parse(s: []const u8) !OutputMode {
        return std.meta.stringToEnum(OutputMode, s) orelse error.InvalidOutputMode;
    }
};

pub const Args = struct {
    target: []const u8,
    count: ?u32 = null,
    interval_ms: u32 = 1000,
    timeout_ms: u32 = 1000,
    ttl: u8 = 64,
    with_color: bool = true,
    output: OutputMode = .default,
};

pub fn parseArgs(args: []const []const u8) !Args {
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

pub fn describeArgError(err: anyerror) []const u8 {
    return switch (err) {
        error.MissingValue => "flag is missing its value",
        error.UnknownFlag => "unknown flag",
        error.MissingTarget => "missing target host/IP",
        error.InvalidCharacter, error.Overflow => "invalid number",
        error.InvalidOutputMode => "invalid -o/--output mode (want: default, graph, json)",
        else => "invalid arguments",
    };
}

pub fn usage(writer: *Io.Writer, prog: []const u8) !void {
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

pub fn fatal(io: Io, prog: []const u8, comptime fmt: []const u8, fmt_args: anytype) noreturn {
    var stderr_buffer: [1024]u8 = undefined;
    var stderr_file_writer: Io.File.Writer = .init(.stderr(), io, &stderr_buffer);
    const stderr_writer = &stderr_file_writer.interface;
    stderr_writer.print("{s}: " ++ fmt, .{prog} ++ fmt_args) catch {};
    stderr_writer.flush() catch {};
    std.process.exit(EXIT_ERROR);
}
