//! FreeBSD TUN device interface for userspace WireGuard.
//!
//! Opens the clone TUN device at /dev/tun and uses TUNGIFNAME to discover
//! the kernel-assigned interface name.  FreeBSD's tun(4) prepends a 4-byte
//! address-family header (like macOS utun), so read/write strip/add it.
//!
//! Note: we define FreeBSD ioctl constants manually rather than using
//! @cImport to avoid @bitCast translation errors in cross-compilation.
const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

// FreeBSD ioctl encoding macros from sys/ioccom.h:
//   _IOC(inout, group, num, len) = inout | ((len & IOCPARM_MASK) << 16) | (group << 8) | num
const IOCPARM_MASK: u32 = 0x1fff;
const IOC_OUT: u32 = 0x40000000;
const IOC_IN: u32 = 0x80000000;

fn ioc(inout: u32, group: u8, num: u8, len: usize) c_ulong {
    return @as(c_ulong, inout | ((@as(u32, @intCast(len)) & IOCPARM_MASK) << 16) | (@as(u32, group) << 8) | num);
}

fn ior(group: u8, num: u8, comptime T: type) c_ulong {
    return ioc(IOC_OUT, group, num, @sizeOf(T));
}

fn iow(group: u8, num: u8, comptime T: type) c_ulong {
    return ioc(IOC_IN, group, num, @sizeOf(T));
}

/// FreeBSD `struct ifreq` layout (net/if.h): 16-byte `ifr_name` + 16-byte `ifr_ifru` union = 32 bytes.
const Ifreq = extern struct {
    ifr_name: [16]u8 align(@alignOf(usize)) = @splat(0),
    _pad: [16]u8 = @splat(0),
};

/// FreeBSD `struct ifreq` specialized for `SIOCSIFMTU` (`ifru_mtu` at offset 16).
const MtuIfreq = extern struct {
    ifr_name: [16]u8 align(@alignOf(usize)) = @splat(0),
    ifr_mtu: c_int = 0,
    _pad: [12]u8 = @splat(0),
};

// FreeBSD ioctl constants (verified against net/if_tun.h and sys/sockio.h):
// _IOR('t', 93, struct ifreq) — get tun interface name (0x4020745d)
const TUNGIFNAME: c_ulong = ior('t', 93, Ifreq);
// _IOW('t', 94, int) — set tun interface mode flags (0x8004745e)
const TUNSIFMODE: c_ulong = iow('t', 94, c_int);
// _IOW('t', 96, int) — enable 4-byte address-family header (0x80047460)
const TUNSIFHEAD: c_ulong = iow('t', 96, c_int);
// _IOW('i', 52, struct ifreq) — set interface MTU (0x80206934)
const SIOCSIFMTU: c_ulong = iow('i', 52, MtuIfreq);

// FreeBSD interface mode flags (net/if.h) for TUNSIFMODE
const IFF_POINTOPOINT: c_int = 0x10;
const IFF_MULTICAST: c_int = 0x8000;

pub const TunDevice = struct {
    fd: posix.fd_t,
    name: [16]u8,
    name_len: usize,
    /// FreeBSD tun(4) has no virtio-net header support; kept for API parity.
    vnet_hdr: bool = false,

    pub const HEADER_LEN: usize = 4; // 4-byte network-order AF header prepended by tun(4)
    pub const AF_INET: u32 = 2; // FreeBSD sys/socket.h: AF_INET = 2
    pub const AF_INET6: u32 = 28; // FreeBSD sys/socket.h: AF_INET6 = 28 (NOT macOS 30 = AF_ATM)

    comptime {
        if (builtin.target.os.tag == .freebsd) {
            std.debug.assert(AF_INET == posix.AF.INET);
            std.debug.assert(AF_INET6 == posix.AF.INET6);
        }
        std.debug.assert(@sizeOf(Ifreq) == 32);
        std.debug.assert(@sizeOf(MtuIfreq) == 32);
        std.debug.assert(@offsetOf(MtuIfreq, "ifr_mtu") == 16);
        std.debug.assert(TUNGIFNAME == 0x4020745d);
        std.debug.assert(TUNSIFMODE == 0x8004745e);
        std.debug.assert(TUNSIFHEAD == 0x80047460);
        std.debug.assert(SIOCSIFMTU == 0x80206934);
    }

    /// Return the FreeBSD address-family identifier (`AF_INET` or `AF_INET6`)
    /// corresponding to the IP version nibble of `data`.
    pub fn addressFamilyForPacket(data: []const u8) u32 {
        if (data.len > 0 and (data[0] >> 4) == 6) return AF_INET6;
        return AF_INET;
    }

    /// Encode the 4-byte network-order address-family header expected by FreeBSD
    /// `tun(4)` when `TUNSIFHEAD` is enabled.
    pub fn encodePacketHeader(data: []const u8) [HEADER_LEN]u8 {
        var hdr: [HEADER_LEN]u8 = undefined;
        std.mem.writeInt(u32, &hdr, addressFamilyForPacket(data), .big);
        return hdr;
    }

    /// Strip the 4-byte address-family header prepended by FreeBSD `tun(4)`.
    /// Returns `null` if the frame contains no IP payload after the header.
    pub fn stripPacketHeader(raw: []const u8) ?[]const u8 {
        if (raw.len <= HEADER_LEN) return null;
        return raw[HEADER_LEN..];
    }

    pub fn open(name: []const u8) !TunDevice {
        // FreeBSD's /dev/tun clone device assigns the actual interface name.
        _ = name;
        const fd = std.c.open("/dev/tun", .{ .ACCMODE = .RDWR, .CLOEXEC = true });
        switch (posix.errno(fd)) {
            .SUCCESS => {},
            else => |err| return posix.unexpectedErrno(err),
        }
        errdefer _ = std.c.close(fd);

        // Set TUNSIFHEAD to get 4-byte AF-family headers on read/write (required for IPv4 + IPv6).
        const one: c_int = 1;
        if (std.c.ioctl(fd, TUNSIFHEAD, &one) < 0)
            return error.TunSetupFailed;

        // Explicitly ensure Layer-3 point-to-point + multicast mode on the fresh tun interface.
        const mode: c_int = IFF_POINTOPOINT | IFF_MULTICAST;
        if (std.c.ioctl(fd, TUNSIFMODE, &mode) < 0)
            return error.TunSetupFailed;

        var ifr = Ifreq{};
        const rc = std.c.ioctl(fd, TUNGIFNAME, &ifr);
        if (rc < 0) return error.TunSetupFailed;

        var name_len: usize = 0;
        for (ifr.ifr_name) |ch| {
            if (ch == 0) break;
            name_len += 1;
        }
        if (name_len == 0) return error.TunSetupFailed;

        return .{
            .fd = fd,
            .name = ifr.ifr_name,
            .name_len = name_len,
        };
    }

    /// Read an IP packet from the tun device.
    /// Strips the 4-byte address-family header prepended by tun(4).
    pub fn read(self: *TunDevice, buf: []u8) !usize {
        var read_buf: [65536 + HEADER_LEN]u8 = undefined;
        const max_read = @min(buf.len + HEADER_LEN, read_buf.len);

        const n = posix.read(self.fd, read_buf[0..max_read]) catch |err| {
            if (err == error.WouldBlock) return 0;
            return err;
        };

        const payload = stripPacketHeader(read_buf[0..n]) orelse return 0;
        @memcpy(buf[0..payload.len], payload);
        return payload.len;
    }

    /// Write an IP packet to the tun device.
    /// Prepends the 4-byte address-family header expected by tun(4).
    pub fn write(self: *TunDevice, data: []const u8) !void {
        var hdr = encodePacketHeader(data);
        var iov = [_]posix.iovec_const{
            .{ .base = &hdr, .len = HEADER_LEN },
            .{ .base = data.ptr, .len = data.len },
        };
        if (std.c.writev(self.fd, &iov, iov.len) < 0) return error.WriteFailed;
    }

    pub fn setNonBlocking(self: *TunDevice) !void {
        const flags = posix.system.fcntl(self.fd, posix.F.GETFL, @as(usize, 0));
        switch (posix.errno(flags)) {
            .SUCCESS => {},
            else => |err| return posix.unexpectedErrno(err),
        }

        const rc = posix.system.fcntl(
            self.fd,
            posix.F.SETFL,
            @as(usize, @intCast(flags)) | @as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")),
        );
        switch (posix.errno(rc)) {
            .SUCCESS => {},
            else => |err| return posix.unexpectedErrno(err),
        }
    }

    pub fn getName(self: *const TunDevice) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn setMtu(self: *const TunDevice, mtu: u32) !void {
        var ifr = MtuIfreq{};
        @memcpy(ifr.ifr_name[0..self.name_len], self.name[0..self.name_len]);
        ifr.ifr_mtu = @intCast(mtu);

        const sock = std.c.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
        switch (posix.errno(sock)) {
            .SUCCESS => {},
            else => |err| return posix.unexpectedErrno(err),
        }
        defer _ = std.c.close(sock);

        const rc = std.c.ioctl(sock, SIOCSIFMTU, &ifr);
        if (rc < 0) return error.SetMtuFailed;
    }

    pub fn close(self: *TunDevice) void {
        _ = std.c.close(self.fd);
    }

    pub fn pollRead(self: *TunDevice, timeout_ms: i32) !bool {
        var fds = [_]posix.pollfd{.{
            .fd = self.fd,
            .events = posix.POLL.IN,
            .revents = 0,
        }};
        const n = try posix.poll(&fds, timeout_ms);
        return n > 0 and (fds[0].revents & posix.POLL.IN != 0);
    }

    /// GSO/GRO offloads are not available on FreeBSD tun(4).
    pub fn enableOffload(self: *TunDevice) void {
        _ = self;
    }

    /// FreeBSD tun(4) does not support multi-queue.
    pub fn openQueue(self: *const TunDevice) !TunDevice {
        _ = self;
        return error.Unsupported;
    }
};

// ─── Tests ───

test "FreeBSD ioctl constants and ifreq layout match net/if_tun.h and sys/sockio.h" {
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(Ifreq));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(MtuIfreq));
    try std.testing.expectEqual(@as(usize, 16), @offsetOf(MtuIfreq, "ifr_mtu"));

    // _IOR('t', 93, struct ifreq) with sizeof(struct ifreq) == 32
    try std.testing.expectEqual(@as(c_ulong, 0x4020745d), TUNGIFNAME);
    // _IOW('t', 94, int)
    try std.testing.expectEqual(@as(c_ulong, 0x8004745e), TUNSIFMODE);
    // _IOW('t', 96, int)
    try std.testing.expectEqual(@as(c_ulong, 0x80047460), TUNSIFHEAD);
    // _IOW('i', 52, struct ifreq) with sizeof(struct ifreq) == 32
    try std.testing.expectEqual(@as(c_ulong, 0x80206934), SIOCSIFMTU);
}

test "FreeBSD TUN packet family header encoding uses AF_INET=2 and AF_INET6=28" {
    // Minimal IPv4 header starts with version nibble 4 (0x45 = IPv4, IHL=5)
    const ipv4_pkt = [_]u8{ 0x45, 0x00, 0x00, 0x14 };
    try std.testing.expectEqual(@as(u32, 2), TunDevice.addressFamilyForPacket(&ipv4_pkt));
    try std.testing.expectEqual([4]u8{ 0x00, 0x00, 0x00, 0x02 }, TunDevice.encodePacketHeader(&ipv4_pkt));

    // Minimal IPv6 header starts with version nibble 6 (0x60 = IPv6)
    // FreeBSD AF_INET6 is 28 (0x1c), NOT macOS 30 (0x1e, which is AF_ATM on FreeBSD).
    const ipv6_pkt = [_]u8{ 0x60, 0x00, 0x00, 0x00 };
    try std.testing.expectEqual(@as(u32, 28), TunDevice.addressFamilyForPacket(&ipv6_pkt));
    try std.testing.expectEqual([4]u8{ 0x00, 0x00, 0x00, 0x1c }, TunDevice.encodePacketHeader(&ipv6_pkt));
    try std.testing.expect(TunDevice.addressFamilyForPacket(&ipv6_pkt) != 30);

    // Empty slice falls back to AF_INET
    try std.testing.expectEqual(@as(u32, 2), TunDevice.addressFamilyForPacket(&.{}));
    try std.testing.expectEqual([4]u8{ 0x00, 0x00, 0x00, 0x02 }, TunDevice.encodePacketHeader(&.{}));
}

test "FreeBSD TUN stripPacketHeader removes 4-byte AF header" {
    const raw_v4 = [_]u8{ 0x00, 0x00, 0x00, 0x02, 0x45, 0x00, 0x00, 0x14 };
    try std.testing.expectEqualSlices(u8, &.{ 0x45, 0x00, 0x00, 0x14 }, TunDevice.stripPacketHeader(&raw_v4).?);

    const raw_v6 = [_]u8{ 0x00, 0x00, 0x00, 0x1c, 0x60, 0x00, 0x00, 0x00 };
    try std.testing.expectEqualSlices(u8, &.{ 0x60, 0x00, 0x00, 0x00 }, TunDevice.stripPacketHeader(&raw_v6).?);

    // Header-only or shorter reads have no IP payload
    try std.testing.expect(TunDevice.stripPacketHeader(&.{ 0x00, 0x00, 0x00, 0x02 }) == null);
    try std.testing.expect(TunDevice.stripPacketHeader(&.{ 0x00, 0x00 }) == null);
    try std.testing.expect(TunDevice.stripPacketHeader(&.{}) == null);
}
