//! Windows network interface configuration for meshguard.
//!
//! Configures the Wintun adapter (IP address, routes, MTU) via netsh commands.
//! This is the Windows equivalent of Linux rtnetlink operations.

const std = @import("std");
const builtin = @import("builtin");

const DEFAULT_NETSH_PATH = "C:\\Windows\\System32\\netsh.exe";

/// Set a static IP address on a named network adapter.
/// Equivalent of Linux: ip addr add {ip}/{prefix} dev {name}
pub fn setAdapterIp(allocator: std.mem.Allocator, name: []const u8, ip: [4]u8, prefix: u8) !void {
    // Calculate subnet mask from prefix length
    var mask_buf: [16]u8 = undefined;
    const mask = prefixToMask(prefix);
    const mask_str = std.fmt.bufPrint(&mask_buf, "{d}.{d}.{d}.{d}", .{
        mask[0], mask[1], mask[2], mask[3],
    }) catch return error.FormatFailed;

    var ip_buf: [16]u8 = undefined;
    const ip_str = std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}", .{
        ip[0], ip[1], ip[2], ip[3],
    }) catch return error.FormatFailed;

    // netsh interface ip set address "name" static ip mask
    const args = [_][]const u8{
        "interface", "ip",     "set",  "address",
        name,        "static", ip_str, mask_str,
    };
    try runNetsh(allocator, &args);
}

/// Add an IPv6 address on a named network adapter.
pub fn setAdapterIp6(allocator: std.mem.Allocator, name: []const u8, ip: [16]u8, prefix: u8) !void {
    var ip_buf: [64]u8 = undefined;
    const ip_str = formatIpv6(ip, &ip_buf);
    var cidr_buf: [80]u8 = undefined;
    const cidr = std.fmt.bufPrint(&cidr_buf, "{s}/{d}", .{ ip_str, prefix }) catch return error.FormatFailed;
    const args = [_][]const u8{
        "interface", "ipv6", "add", "address",
        name,        cidr,
    };
    try runNetsh(allocator, &args);
}

/// Add a route to the mesh subnet via the named adapter.
/// Equivalent of Linux: ip route add {dest}/{prefix} dev {name}
pub fn addRoute(allocator: std.mem.Allocator, name: []const u8, dest: [4]u8, prefix: u8) !void {
    var dest_buf: [20]u8 = undefined;
    const dest_str = std.fmt.bufPrint(&dest_buf, "{d}.{d}.{d}.{d}/{d}", .{
        dest[0], dest[1], dest[2], dest[3], prefix,
    }) catch return error.FormatFailed;

    // netsh interface ipv4 add route dest/prefix "name"
    const args = [_][]const u8{
        "interface", "ipv4", "add", "route",
        dest_str,    name,
    };
    // Route might already exist — that's OK
    runNetsh(allocator, &args) catch {};
}

pub fn addRoute6(allocator: std.mem.Allocator, name: []const u8, dest: [16]u8, prefix: u8) !void {
    var ip_buf: [64]u8 = undefined;
    var dest_buf: [80]u8 = undefined;
    const dest_ip = formatIpv6(dest, &ip_buf);
    const dest_str = std.fmt.bufPrint(&dest_buf, "{s}/{d}", .{ dest_ip, prefix }) catch return error.FormatFailed;
    const args = [_][]const u8{
        "interface", "ipv6", "add", "route",
        dest_str,    name,
    };
    runNetsh(allocator, &args) catch {};
}

/// Set the MTU on a named network interface.
/// Equivalent of Linux: ip link set dev {name} mtu {mtu}
pub fn setMtu(allocator: std.mem.Allocator, name: []const u8, mtu: u32) !void {
    var mtu_buf: [16]u8 = undefined;
    const mtu_str = std.fmt.bufPrint(&mtu_buf, "mtu={d}", .{mtu}) catch return error.FormatFailed;

    // netsh interface ipv4 set subinterface "name" mtu=1420
    const args = [_][]const u8{
        "interface", "ipv4",  "set", "subinterface",
        name,        mtu_str,
    };
    try runNetsh(allocator, &args);
}

// ─── Helpers ───

/// Build an absolute path to `<SystemRoot>\System32\<tool_name>`, falling back
/// to `C:\Windows\System32\<tool_name>` if `sys_root` is empty.
fn buildSystem32ToolPath(allocator: std.mem.Allocator, sys_root: []const u8, tool_name: []const u8) ![]u8 {
    const trimmed = std.mem.trimEnd(u8, sys_root, "\\/");
    if (trimmed.len == 0) {
        return std.fmt.allocPrint(allocator, "C:\\Windows\\System32\\{s}", .{tool_name});
    }
    return std.fmt.allocPrint(allocator, "{s}\\System32\\{s}", .{ trimmed, tool_name });
}

/// Resolve an absolute path to a Windows System32 utility via `%SystemRoot%`.
/// Using an explicit absolute path avoids CWD/PATH binary planting when
/// meshguard runs elevated to configure Wintun adapters.
fn resolveSystem32ToolPath(allocator: std.mem.Allocator, tool_name: []const u8) ![]u8 {
    if (comptime builtin.target.os.tag == .windows) {
        const sys_root = std.process.Environ.getAlloc(
            .{ .block = .global },
            allocator,
            "SystemRoot",
        ) catch |err| switch (err) {
            error.EnvironmentVariableMissing => return buildSystem32ToolPath(allocator, "", tool_name),
            error.InvalidWtf8 => unreachable,
            else => |other| return other,
        };
        defer allocator.free(sys_root);
        return buildSystem32ToolPath(allocator, sys_root, tool_name);
    }
    return buildSystem32ToolPath(allocator, "", tool_name);
}

fn runNetsh(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const netsh_path = try resolveSystem32ToolPath(allocator, "netsh.exe");
    defer allocator.free(netsh_path);

    var argv_buf: [16][]const u8 = undefined;
    if (args.len + 1 > argv_buf.len) return error.FormatFailed;
    argv_buf[0] = netsh_path;
    @memcpy(argv_buf[1..][0..args.len], args);
    try runCommand(allocator, argv_buf[0 .. args.len + 1]);
}

fn runCommand(allocator: std.mem.Allocator, argv: []const []const u8) !void {
    // process.spawn allocates (argv/env/WTF-16 marshalling on Windows), so it
    // requires a real allocator-backed Io. std.Io.Threaded.global_single_threaded
    // is statically initialized with a FAILING allocator, which turns every
    // spawn into error.OutOfMemory — leaving Wintun adapters unconfigured.
    // Build a local Threaded from the caller's allocator instead (matching
    // darwincfg.zig and freebsdcfg.zig).
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .create_no_window = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.CommandFailed,
    };
    defer child.kill(io);
    const term = child.wait(io) catch return error.CommandFailed;
    if (term != .exited or term.exited != 0) return error.CommandFailed;
}

fn prefixToMask(prefix: u8) [4]u8 {
    if (prefix >= 32) return .{ 255, 255, 255, 255 };
    const mask: u32 = if (prefix == 0) 0 else (~@as(u32, 0)) << @intCast(32 - prefix);
    return .{
        @intCast((mask >> 24) & 0xFF),
        @intCast((mask >> 16) & 0xFF),
        @intCast((mask >> 8) & 0xFF),
        @intCast(mask & 0xFF),
    };
}

fn formatIpv6(ip: [16]u8, buf: []u8) []const u8 {
    return std.fmt.bufPrint(buf, "{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}", .{
        ip[0], ip[1], ip[2],  ip[3],  ip[4],  ip[5],  ip[6],  ip[7],
        ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15],
    }) catch "::";
}

// ─── Tests ───

test "buildSystem32ToolPath resolves netsh path cleanly" {
    const allocator = std.testing.allocator;

    const std_path = try buildSystem32ToolPath(allocator, "C:\\Windows", "netsh.exe");
    defer allocator.free(std_path);
    try std.testing.expectEqualStrings(DEFAULT_NETSH_PATH, std_path);

    const trailing_sep = try buildSystem32ToolPath(allocator, "D:\\WinNT\\", "netsh.exe");
    defer allocator.free(trailing_sep);
    try std.testing.expectEqualStrings("D:\\WinNT\\System32\\netsh.exe", trailing_sep);

    const fallback = try buildSystem32ToolPath(allocator, "", "netsh.exe");
    defer allocator.free(fallback);
    try std.testing.expectEqualStrings(DEFAULT_NETSH_PATH, fallback);
}

test "prefixToMask converts CIDR prefix lengths accurately" {
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, prefixToMask(0));
    try std.testing.expectEqual([4]u8{ 255, 0, 0, 0 }, prefixToMask(8));
    try std.testing.expectEqual([4]u8{ 255, 255, 0, 0 }, prefixToMask(16));
    try std.testing.expectEqual([4]u8{ 255, 255, 255, 0 }, prefixToMask(24));
    try std.testing.expectEqual([4]u8{ 255, 255, 255, 255 }, prefixToMask(32));
    try std.testing.expectEqual([4]u8{ 255, 255, 255, 255 }, prefixToMask(64));
}

test "formatIpv6 formats full canonical hex groups" {
    var buf: [64]u8 = undefined;
    const ip = [16]u8{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectEqualStrings("fd99:6d67:0000:0000:0000:0000:0000:0001", formatIpv6(ip, &buf));
}

test "runCommand executes Windows command with allocator-backed Io" {
    if (comptime builtin.target.os.tag != .windows) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    const cmd_path = try resolveSystem32ToolPath(allocator, "cmd.exe");
    defer allocator.free(cmd_path);

    // Regression test for P0-2: global_single_threaded.io() previously caused
    // every spawn to fail with OutOfMemory.
    try runCommand(allocator, &.{ cmd_path, "/c", "exit", "0" });

    // Non-zero exit code must surface CommandFailed.
    try std.testing.expectError(error.CommandFailed, runCommand(allocator, &.{ cmd_path, "/c", "exit", "7" }));

    // A failing allocator must surface OutOfMemory, proving runCommand actually
    // uses the caller-provided allocator rather than a global singleton.
    try std.testing.expectError(error.OutOfMemory, runCommand(std.testing.failing_allocator, &.{ cmd_path, "/c", "exit", "0" }));

    // End-to-end read-only netsh invocation via SystemRoot\System32\netsh.exe.
    try runNetsh(allocator, &.{ "interface", "show", "interface" });
}
