const std = @import("std");
const scanner = @import("scanner.zig");

pub fn main(init: std.process.Init) !u8 {
    const allocator = init.gpa;
    const io = init.io;

    const raw_args = try init.minimal.args.toSlice(allocator);
    defer allocator.free(raw_args);

    var dry_run = false;
    var cmd_start: ?usize = null;

    var i: usize = 1;
    while (i < raw_args.len) : (i += 1) {
        const arg = raw_args[i];
        if (std.mem.eql(u8, arg, "--")) {
            cmd_start = i + 1;
            break;
        } else if (std.mem.eql(u8, arg, "--dry-run")) {
            dry_run = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try printUsage(io);
            return 0;
        } else {
            cmd_start = i;
            break;
        }
    }

    const start = cmd_start orelse {
        try printUsage(io);
        return 2;
    };

    if (start >= raw_args.len) {
        try printUsage(io);
        return 2;
    }

    const target_args = raw_args[start..];
    const verdict = try scanner.inspectArgs(allocator, target_args);

    switch (verdict) {
        .block => |reason| {
            var err_buf: [512]u8 = undefined;
            var err_writer = std.Io.File.stderr().writerStreaming(io, &err_buf);
            const stderr = &err_writer.interface;
            try stderr.print("prompt-guard: blocked ({s})\n", .{reason});
            try stderr.flush();
            return 126;
        },
        .allow => {
            if (dry_run) {
                var out_buf: [256]u8 = undefined;
                var out_writer = std.Io.File.stdout().writerStreaming(io, &out_buf);
                const stdout = &out_writer.interface;
                try stdout.writeAll("prompt-guard: allowed\n");
                try stdout.flush();
                return 0;
            }

            var child = try std.process.spawn(io, .{
                .argv = target_args,
            });
            const term = try child.wait(io);
            switch (term) {
                .exited => |code| return code,
                else => return 1,
            }
        },
    }
}

fn printUsage(io: std.Io) !void {
    var err_buf: [256]u8 = undefined;
    var err_writer = std.Io.File.stderr().writerStreaming(io, &err_buf);
    const stderr = &err_writer.interface;
    try stderr.writeAll("usage: prompt-guard [--dry-run] -- <command> [args...]\n");
    try stderr.flush();
}
