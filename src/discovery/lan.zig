//! LAN peer discovery via UDP multicast beacons.
//!
//! Uses a lightweight multicast beacon on 239.99.99.1:51820 (separate from
//! mDNS to avoid conflicts). Peers periodically announce themselves and
//! listen for other peers on the same LAN.
//!
//! Beacon wire format (41 bytes):
//!   [5B magic "MGLAN"]
//!   [2B app_id (e.g. 0x5043 = ASCII "PC", the default application ID)]
//!   [32B ed25519_pubkey]
//!   [2B gossip_port (little-endian)]
//!
//! The app_id field allows different meshguard applications to coexist
//! on the same multicast group without interfering with each other.
//!
//! Cross-platform: supports both Linux and Windows.

const std = @import("std");
const posix = std.posix;
const builtin = @import("builtin");
const is_linux = builtin.target.os.tag == .linux;
const is_windows = builtin.target.os.tag == .windows;
const is_macos = builtin.target.os.tag == .macos;
const is_ios = builtin.target.os.tag == .ios;
const is_darwin = is_macos or is_ios;
const is_freebsd = builtin.target.os.tag == .freebsd;
const is_bsd = is_darwin or is_freebsd or
    builtin.target.os.tag == .openbsd or
    builtin.target.os.tag == .netbsd or
    builtin.target.os.tag == .dragonfly;
const udp = @import("../net/udp.zig");
const SocketHandle = udp.SocketHandle;
const win = udp.win;
const ws2 = udp.ws2;

/// Multicast group for meshguard LAN discovery.
pub const MULTICAST_GROUP = [4]u8{ 239, 99, 99, 1 };
pub const MULTICAST_PORT: u16 = 51820;
const BEACON_MAGIC = "MGLAN";
const BEACON_SIZE: usize = 5 + 2 + 32 + 2; // 41 bytes

/// Platform-specific IPv4 multicast sockopt numbers and value sizes.
/// BSD/Darwin kernels (FreeBSD/macOS/iOS) use 10/11/12 and expect a 1-byte `u_char`
/// (`u8`) for `IP_MULTICAST_TTL` and `IP_MULTICAST_LOOP`; Linux uses 33/34/35 with
/// 4-byte `u32`/`c_int`, and Windows uses 10/11/12 with 4-byte `c_int`.
pub const MulticastOptions = struct {
    add_membership: u32,
    multicast_ttl: u32,
    multicast_loop: u32,
    ttl_loop_opt_size: usize,
};

pub fn multicastOptionsForOs(comptime os_tag: std.Target.Os.Tag) MulticastOptions {
    return switch (os_tag) {
        .linux => .{
            .add_membership = 35,
            .multicast_ttl = 33,
            .multicast_loop = 34,
            .ttl_loop_opt_size = @sizeOf(u32),
        },
        .windows => .{
            .add_membership = 12,
            .multicast_ttl = 10,
            .multicast_loop = 11,
            .ttl_loop_opt_size = @sizeOf(c_int),
        },
        .macos, .ios, .freebsd, .openbsd, .netbsd, .dragonfly => .{
            .add_membership = 12,
            .multicast_ttl = 10,
            .multicast_loop = 11,
            .ttl_loop_opt_size = @sizeOf(u8),
        },
        else => .{
            .add_membership = 35,
            .multicast_ttl = 33,
            .multicast_loop = 34,
            .ttl_loop_opt_size = @sizeOf(u32),
        },
    };
}

/// Cross-platform IP-level socket option constants for multicast.
const MCAST_OPTS = multicastOptionsForOs(builtin.target.os.tag);
const IP_ADD_MEMBERSHIP: u32 = MCAST_OPTS.add_membership;
const IP_MULTICAST_TTL: u32 = MCAST_OPTS.multicast_ttl;
const IP_MULTICAST_LOOP: u32 = MCAST_OPTS.multicast_loop;

fn setSocketNonBlocking(sock_fd: SocketHandle) !void {
    if (comptime is_linux) return; // Set atomically via SOCK_NONBLOCK at socket() creation.
    if (comptime is_windows) {
        // winsock2.h: FIONBIO = _IOW('f', 126, u_long). A blocking socket
        // would stall the event loop in recvBeacons().
        const FIONBIO: i32 = @bitCast(@as(u32, 0x8004667e));
        var mode: u32 = 1; // non-blocking
        if (win.ioctlsocket(sock_fd, FIONBIO, &mode) != 0) return error.SocketCreateFailed;
    } else {
        // On BSD/Darwin (FreeBSD, macOS, iOS) and other non-Linux POSIX targets,
        // set O_NONBLOCK via fcntl so recvBeacons() never stalls the event loop.
        const flags = posix.system.fcntl(sock_fd, posix.F.GETFL, @as(usize, 0));
        switch (posix.errno(flags)) {
            .SUCCESS => {},
            else => return error.SocketCreateFailed,
        }

        const rc = posix.system.fcntl(
            sock_fd,
            posix.F.SETFL,
            @as(usize, @intCast(flags)) | @as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")),
        );
        switch (posix.errno(rc)) {
            .SUCCESS => {},
            else => return error.SocketCreateFailed,
        }
    }
}

fn createNonBlockingUdpSocket() !SocketHandle {
    const sock_fd = blk: {
        if (comptime is_linux) {
            break :blk try linuxSocket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.NONBLOCK, 0);
        } else if (comptime is_windows) {
            break :blk try linuxSocket(ws2.AF.INET, ws2.SOCK.DGRAM, 0);
        } else {
            break :blk try linuxSocket(posix.AF.INET, posix.SOCK.DGRAM, 0);
        }
    };
    errdefer closeSocket(sock_fd);
    try setSocketNonBlocking(sock_fd);
    return sock_fd;
}

fn linuxSocket(domain: u32, sock_type: u32, protocol: u32) !SocketHandle {
    if (comptime is_windows) {
        const sock = win.socket(@intCast(domain), @intCast(sock_type), @intCast(protocol));
        if (sock == win.INVALID_SOCKET) return error.SocketCreateFailed;
        return @ptrFromInt(sock);
    }
    const fd = std.c.socket(@intCast(domain), @intCast(sock_type), @intCast(protocol));
    switch (std.posix.errno(fd)) {
        .SUCCESS => return @intCast(fd),
        else => |err| return std.posix.unexpectedErrno(err),
    }
}

fn closeSocket(fd: SocketHandle) void {
    if (comptime is_windows) {
        _ = win.closesocket(fd);
    } else {
        _ = std.c.close(fd);
    }
}

/// Well-known app IDs.
/// Default application ID, ASCII "PC". The value is part of the beacon wire
/// format: keep it unchanged so existing nodes keep discovering each other.
pub const APP_ID_DEFAULT: u16 = 0x5043;

/// Callback when a LAN peer is discovered.
pub const OnLanPeerFn = *const fn (ctx: *anyopaque, pubkey: [32]u8, addr: [4]u8, gossip_port: u16) void;

pub const LanDiscovery = struct {
    sock_fd: SocketHandle,
    our_pubkey: [32]u8,
    our_gossip_port: u16,
    app_id: u16,
    on_peer: OnLanPeerFn,
    on_peer_ctx: *anyopaque,
    running: std.atomic.Value(bool),

    /// Initialize LAN discovery: create multicast socket, join group.
    pub fn init(our_pubkey: [32]u8, gossip_port: u16, app_id: u16, on_peer: OnLanPeerFn, ctx: *anyopaque) !LanDiscovery {
        udp.ensureWinsockInit(); // No-op outside Windows.
        const sock_fd = try createNonBlockingUdpSocket();
        errdefer {
            closeSocket(sock_fd);
        }

        // Allow address reuse
        const one: c_int = 1;
        if (comptime is_windows) {
            if (win.setsockopt(sock_fd, ws2.SOL.SOCKET, ws2.SO.REUSEADDR, @ptrCast(&one), @sizeOf(c_int)) != 0) {
                return error.SocketCreateFailed;
            }
        } else {
            try posix.setsockopt(sock_fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one));
        }
        if (comptime is_windows) {
            // Winsock has no SO_REUSEPORT; SO_REUSEADDR above covers sharing the port.
            if (win.setsockopt(sock_fd, ws2.SOL.SOCKET, ws2.SO.BROADCAST, @ptrCast(&one), @sizeOf(c_int)) != 0) {
                return error.SocketCreateFailed;
            }
        } else {
            if (comptime @hasDecl(posix.SO, "REUSEPORT")) {
                try posix.setsockopt(sock_fd, posix.SOL.SOCKET, posix.SO.REUSEPORT, std.mem.asBytes(&one));
            }
            if (comptime @hasDecl(posix.SO, "BROADCAST")) {
                try posix.setsockopt(sock_fd, posix.SOL.SOCKET, posix.SO.BROADCAST, std.mem.asBytes(&one));
            }
        }

        // Bind to multicast port
        const bind_addr = udp.makeSockaddrIn(.{ 0, 0, 0, 0 }, MULTICAST_PORT);
        if (comptime is_windows) {
            if (win.bind(sock_fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr))) != 0) {
                return error.AddressInUse;
            }
        } else {
            if (std.c.bind(sock_fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr))) != 0) {
                return error.AddressInUse;
            }
        }

        // Join multicast group
        const mreq = extern struct {
            multiaddr: [4]u8,
            interface: [4]u8,
        }{
            .multiaddr = MULTICAST_GROUP,
            .interface = .{ 0, 0, 0, 0 }, // INADDR_ANY
        };
        if (comptime is_windows) {
            if (win.setsockopt(sock_fd, ws2.IPPROTO.IP, @intCast(IP_ADD_MEMBERSHIP), @ptrCast(&mreq), @sizeOf(@TypeOf(mreq))) != 0) {
                return error.SocketCreateFailed;
            }
        } else {
            try posix.setsockopt(sock_fd, posix.IPPROTO.IP, IP_ADD_MEMBERSHIP, std.mem.asBytes(&mreq));
        }

        // Set multicast TTL to 1 (LAN only).
        // BSD/Darwin kernels require a 1-byte u_char (u8); Linux uses u32 and Windows uses c_int.
        if (comptime is_windows) {
            const ttl: c_int = 1;
            if (win.setsockopt(sock_fd, ws2.IPPROTO.IP, @intCast(IP_MULTICAST_TTL), @ptrCast(&ttl), @sizeOf(c_int)) != 0) {
                return error.SocketCreateFailed;
            }
        } else if (comptime is_bsd) {
            const ttl: u8 = 1;
            try posix.setsockopt(sock_fd, posix.IPPROTO.IP, IP_MULTICAST_TTL, std.mem.asBytes(&ttl));
        } else {
            const ttl: u32 = 1;
            try posix.setsockopt(sock_fd, posix.IPPROTO.IP, IP_MULTICAST_TTL, std.mem.asBytes(&ttl));
        }

        // Disable loopback (don't receive our own beacons).
        if (comptime is_windows) {
            const loopback: c_int = 0;
            if (win.setsockopt(sock_fd, ws2.IPPROTO.IP, @intCast(IP_MULTICAST_LOOP), @ptrCast(&loopback), @sizeOf(c_int)) != 0) {
                return error.SocketCreateFailed;
            }
        } else if (comptime is_bsd) {
            const loopback: u8 = 0;
            try posix.setsockopt(sock_fd, posix.IPPROTO.IP, IP_MULTICAST_LOOP, std.mem.asBytes(&loopback));
        } else {
            const loopback: u32 = 0;
            try posix.setsockopt(sock_fd, posix.IPPROTO.IP, IP_MULTICAST_LOOP, std.mem.asBytes(&loopback));
        }

        return .{
            .sock_fd = sock_fd,
            .our_pubkey = our_pubkey,
            .our_gossip_port = gossip_port,
            .app_id = app_id,
            .on_peer = on_peer,
            .on_peer_ctx = ctx,
            .running = std.atomic.Value(bool).init(true),
        };
    }

    /// Send a beacon announcing our presence.
    pub fn sendBeacon(self: *LanDiscovery) void {
        var buf: [BEACON_SIZE]u8 = undefined;
        @memcpy(buf[0..5], BEACON_MAGIC);
        std.mem.writeInt(u16, buf[5..7], self.app_id, .little);
        @memcpy(buf[7..39], &self.our_pubkey);
        std.mem.writeInt(u16, buf[39..41], self.our_gossip_port, .little);

        const dest = udp.makeSockaddrIn(MULTICAST_GROUP, MULTICAST_PORT);
        if (comptime is_windows) {
            _ = win.sendto(self.sock_fd, buf[0..].ptr, @intCast(buf.len), 0, @ptrCast(&dest), @sizeOf(@TypeOf(dest)));
        } else {
            _ = std.c.sendto(self.sock_fd, buf[0..].ptr, buf.len, 0, @ptrCast(&dest), @sizeOf(@TypeOf(dest)));
        }

        const broadcast_dest = udp.makeSockaddrIn(.{ 255, 255, 255, 255 }, MULTICAST_PORT);
        if (comptime is_windows) {
            _ = win.sendto(self.sock_fd, buf[0..].ptr, @intCast(buf.len), 0, @ptrCast(&broadcast_dest), @sizeOf(@TypeOf(broadcast_dest)));
        } else {
            _ = std.c.sendto(self.sock_fd, buf[0..].ptr, buf.len, 0, @ptrCast(&broadcast_dest), @sizeOf(@TypeOf(broadcast_dest)));
        }
    }

    /// Check for incoming beacons (non-blocking). Returns number of peers discovered.
    pub fn recvBeacons(self: *LanDiscovery) u32 {
        var count: u32 = 0;
        var buf: [128]u8 = undefined;

        while (count < 16) { // Max 16 beacons per tick
            var src_addr: udp.SockAddrIn = undefined;
            var addr_len: udp.socklen_t = @sizeOf(udp.SockAddrIn);
            const n = if (comptime is_windows) blk: {
                const rc = win.recvfrom(self.sock_fd, buf[0..].ptr, @intCast(buf.len), 0, @ptrCast(&src_addr), &addr_len);
                if (rc < 0) break;
                break :blk @as(usize, @intCast(rc));
            } else blk: {
                const rc = std.c.recvfrom(self.sock_fd, buf[0..].ptr, buf.len, 0, @ptrCast(&src_addr), &addr_len);
                if (rc < 0) break;
                break :blk @as(usize, @intCast(rc));
            };
            if (n != BEACON_SIZE) continue;
            if (!std.mem.eql(u8, buf[0..5], BEACON_MAGIC)) continue;

            // Check app_id — only accept beacons from the same app
            const recv_app_id = std.mem.readInt(u16, buf[5..7], .little);
            if (recv_app_id != self.app_id) continue;

            // Extract peer info
            var peer_pubkey: [32]u8 = undefined;
            @memcpy(&peer_pubkey, buf[7..39]);
            const gossip_port = std.mem.readInt(u16, buf[39..41], .little);

            // Skip our own beacons (in case loopback disable didn't work)
            if (std.mem.eql(u8, &peer_pubkey, &self.our_pubkey)) continue;

            // Extract sender's IP from sockaddr
            const raw_addr = std.mem.nativeToBig(u32, src_addr.addr);
            const peer_addr: [4]u8 = .{
                @truncate(raw_addr >> 24),
                @truncate(raw_addr >> 16),
                @truncate(raw_addr >> 8),
                @truncate(raw_addr),
            };

            std.debug.print("  🔍 LAN beacon from {d}.{d}.{d}.{d}:{d}\n", .{
                peer_addr[0], peer_addr[1], peer_addr[2], peer_addr[3], gossip_port,
            });

            self.on_peer(self.on_peer_ctx, peer_pubkey, peer_addr, gossip_port);
            count += 1;
        }
        return count;
    }

    pub fn deinit(self: *LanDiscovery) void {
        self.running.store(false, .release);
        closeSocket(self.sock_fd);
    }
};

// ─── Tests ───

test "P0-14 multicastOptionsForOs returns exact platform sockopt constants and value sizes" {
    const linux_opts = multicastOptionsForOs(.linux);
    try std.testing.expectEqual(@as(u32, 35), linux_opts.add_membership);
    try std.testing.expectEqual(@as(u32, 33), linux_opts.multicast_ttl);
    try std.testing.expectEqual(@as(u32, 34), linux_opts.multicast_loop);
    try std.testing.expectEqual(@as(usize, 4), linux_opts.ttl_loop_opt_size);

    inline for ([_]std.Target.Os.Tag{ .freebsd, .macos, .ios }) |bsd_os| {
        const bsd_opts = multicastOptionsForOs(bsd_os);
        try std.testing.expectEqual(@as(u32, 12), bsd_opts.add_membership);
        try std.testing.expectEqual(@as(u32, 10), bsd_opts.multicast_ttl);
        try std.testing.expectEqual(@as(u32, 11), bsd_opts.multicast_loop);
        try std.testing.expectEqual(@as(usize, 1), bsd_opts.ttl_loop_opt_size);
    }

    const win_opts = multicastOptionsForOs(.windows);
    try std.testing.expectEqual(@as(u32, 12), win_opts.add_membership);
    try std.testing.expectEqual(@as(u32, 10), win_opts.multicast_ttl);
    try std.testing.expectEqual(@as(u32, 11), win_opts.multicast_loop);
    try std.testing.expectEqual(@as(usize, @sizeOf(c_int)), win_opts.ttl_loop_opt_size);

    const host_opts = multicastOptionsForOs(builtin.target.os.tag);
    try std.testing.expectEqual(host_opts.add_membership, IP_ADD_MEMBERSHIP);
    try std.testing.expectEqual(host_opts.multicast_ttl, IP_MULTICAST_TTL);
    try std.testing.expectEqual(host_opts.multicast_loop, IP_MULTICAST_LOOP);
}

test "P0-14 LAN discovery socket is non-blocking and recvBeacons drains without stalling" {
    udp.ensureWinsockInit();
    const sock_fd = try createNonBlockingUdpSocket();
    errdefer closeSocket(sock_fd);

    if (comptime !is_windows) {
        const flags = posix.system.fcntl(sock_fd, posix.F.GETFL, @as(usize, 0));
        try std.testing.expectEqual(posix.E.SUCCESS, posix.errno(flags));
        const nonblock_bit = @as(usize, 1) << @bitOffsetOf(posix.O, "NONBLOCK");
        try std.testing.expect((@as(usize, @intCast(flags)) & nonblock_bit) != 0);
    }

    var bind_addr = udp.makeSockaddrIn(.{ 127, 0, 0, 1 }, 0);
    if (comptime is_windows) {
        try std.testing.expectEqual(@as(c_int, 0), win.bind(sock_fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr))));
        var bound_len: c_int = @sizeOf(@TypeOf(bind_addr));
        try std.testing.expectEqual(@as(c_int, 0), win.getsockname(sock_fd, @ptrCast(&bind_addr), &bound_len));
    } else {
        try std.testing.expectEqual(@as(c_int, 0), std.c.bind(sock_fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr))));
        var bound_len: posix.socklen_t = @sizeOf(@TypeOf(bind_addr));
        try std.testing.expectEqual(@as(c_int, 0), std.c.getsockname(sock_fd, @ptrCast(&bind_addr), &bound_len));
    }
    const bound_port = std.mem.bigToNative(u16, bind_addr.port);
    try std.testing.expect(bound_port != 0);

    const Collector = struct {
        count: u32 = 0,
        last_pubkey: [32]u8 = @splat(0),
        last_addr: [4]u8 = .{ 0, 0, 0, 0 },
        last_port: u16 = 0,

        fn onPeer(raw: *anyopaque, pubkey: [32]u8, addr: [4]u8, gossip_port: u16) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.count += 1;
            self.last_pubkey = pubkey;
            self.last_addr = addr;
            self.last_port = gossip_port;
        }
    };

    const our_pk: [32]u8 = @splat(0x11);
    const peer_pk: [32]u8 = @splat(0x22);
    var collector = Collector{};
    var lan = LanDiscovery{
        .sock_fd = sock_fd,
        .our_pubkey = our_pk,
        .our_gossip_port = 51821,
        .app_id = APP_ID_DEFAULT,
        .on_peer = Collector.onPeer,
        .on_peer_ctx = @ptrCast(&collector),
        .running = std.atomic.Value(bool).init(true),
    };
    defer lan.deinit();

    // Empty queue MUST return 0 immediately (non-blocking).
    try std.testing.expectEqual(@as(u32, 0), lan.recvBeacons());

    var sender = try udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer sender.close();

    // Helper to encode a 41-byte MGLAN beacon.
    const encodeBeacon = struct {
        fn make(app_id: u16, pk: [32]u8, port: u16) [BEACON_SIZE]u8 {
            var b: [BEACON_SIZE]u8 = undefined;
            @memcpy(b[0..5], BEACON_MAGIC);
            std.mem.writeInt(u16, b[5..7], app_id, .little);
            @memcpy(b[7..39], &pk);
            std.mem.writeInt(u16, b[39..41], port, .little);
            return b;
        }
    }.make;

    // 1. Our own beacon must be ignored; 2. wrong app_id must be ignored; 3. peer beacon accepted.
    const self_beacon = encodeBeacon(APP_ID_DEFAULT, our_pk, 51821);
    const other_app = encodeBeacon(0x1234, peer_pk, 51822);
    const valid_peer = encodeBeacon(APP_ID_DEFAULT, peer_pk, 51829);
    _ = try sender.sendTo(&self_beacon, .{ 127, 0, 0, 1 }, bound_port);
    _ = try sender.sendTo(&other_app, .{ 127, 0, 0, 1 }, bound_port);
    _ = try sender.sendTo(&valid_peer, .{ 127, 0, 0, 1 }, bound_port);

    // Loopback delivery can be asynchronous (e.g. macOS XNU netisr under load);
    // poll for readability between drain attempts instead of busy-spinning.
    const recv_sock = udp.UdpSocket{ .fd = sock_fd, .port = bound_port };
    var discovered: u32 = 0;
    for (0..20) |_| {
        discovered += lan.recvBeacons();
        if (discovered >= 1) break;
        _ = try recv_sock.pollRead(50);
    }
    try std.testing.expectEqual(@as(u32, 1), discovered);
    try std.testing.expectEqual(@as(u32, 1), collector.count);
    try std.testing.expectEqualSlices(u8, &peer_pk, &collector.last_pubkey);
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &collector.last_addr);
    try std.testing.expectEqual(@as(u16, 51829), collector.last_port);

    // Subsequent empty drain must return 0 immediately without blocking.
    try std.testing.expectEqual(@as(u32, 0), lan.recvBeacons());
}
