const std = @import("std");
const Io = std.Io;

// Rolling RTT sparkline: fixed-size ring buffer rendered as unicode block
// elements (U+2581-2588), scaled to the window's own min/max.
// https://www.unicode.org/charts/PDF/U2580.pdf
const SPARKLINE_LEVELS = [_][]const u8{ "\u{2581}", "\u{2582}", "\u{2583}", "\u{2584}", "\u{2585}", "\u{2586}", "\u{2587}", "\u{2588}" };
const SPARKLINE_WINDOW = 20;

pub const RttHistory = struct {
    samples: [SPARKLINE_WINDOW]f64 = undefined,
    len: usize = 0,
    next: usize = 0,

    pub fn push(self: *RttHistory, rtt_ms: f64) void {
        self.samples[self.next] = rtt_ms;
        self.next = (self.next + 1) % SPARKLINE_WINDOW;
        if (self.len < SPARKLINE_WINDOW) self.len += 1;
    }

    // Writes the sparkline for the current window into `writer`, oldest first.
    // When `with_color` is set, each bar is colored relative to the window's
    // own average (same thresholds as colorForRtt).
    pub fn write(self: *const RttHistory, writer: *Io.Writer, with_color: bool) !void {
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

pub const Stats = struct {
    sent: u32 = 0,
    received: u32 = 0,
    min_ms: f64 = std.math.floatMax(f64),
    max_ms: f64 = 0,
    total_ms: f64 = 0,

    pub fn record(self: *Stats, rtt_ms: f64) void {
        self.received += 1;
        self.total_ms += rtt_ms;
        if (rtt_ms < self.min_ms) self.min_ms = rtt_ms;
        if (rtt_ms > self.max_ms) self.max_ms = rtt_ms;
    }

    pub fn print(self: *const Stats, writer: *Io.Writer, target: []const u8) !void {
        const loss_pct: f64 = if (self.sent == 0) 0 else 100.0 * (1.0 - @as(f64, @floatFromInt(self.received)) / @as(f64, @floatFromInt(self.sent)));
        try writer.print("\n--- {s} ping statistics ---\n", .{target});
        try writer.print("{d} packets transmitted, {d} received, {d:.1}% packet loss\n", .{ self.sent, self.received, loss_pct });
        if (self.received > 0) {
            const avg_ms = self.total_ms / @as(f64, @floatFromInt(self.received));
            try writer.print("round-trip min/avg/max = {d:.3}/{d:.3}/{d:.3} ms\n", .{ self.min_ms, avg_ms, self.max_ms });
        }
    }

    pub fn printJson(self: *const Stats, writer: *Io.Writer, target: []const u8) !void {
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
pub const ansi = struct {
    pub const reset = "\x1b[0m";
    pub const green = "\x1b[32m";
    pub const yellow = "\x1b[33m";
    pub const red = "\x1b[31m";
};

fn colorForAvg(rtt_ms: f64, avg_ms: f64) []const u8 {
    if (rtt_ms <= avg_ms * 1.1) return ansi.green;
    if (rtt_ms <= avg_ms * 1.5) return ansi.yellow;
    return ansi.red;
}

// Colors rtt relative to the running average of prior replies (stats must
// not have recorded the current sample yet — first reply has no baseline,
// so it prints uncolored).
pub fn colorForRtt(stats: *const Stats, rtt_ms: f64) []const u8 {
    if (stats.received == 0) return "";
    const avg_ms = stats.total_ms / @as(f64, @floatFromInt(stats.received));
    return colorForAvg(rtt_ms, avg_ms);
}
