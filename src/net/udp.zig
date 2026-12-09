//! UDP socket abstraction for meshguard gossip.
//! Cross-platform: Linux (syscalls), Windows (Winsock2), macOS/FreeBSD (BSD sockets).

const std = @import("std");
const builtin = @import("builtin");
const is_windows = builtin.target.os.tag == .windows;
const is_linux = builtin.target.os.tag == .linux;
const is_macos = builtin.target.os.tag == .macos;
const is_ios = builtin.target.os.tag == .ios;
const is_darwin = is_macos or is_ios;
const is_freebsd = builtin.target.os.tag == .freebsd;
const is_bsd = is_darwin or is_freebsd;
const posix = std.posix;
const messages = @import("../protocol/messages.zig");

const linux = if (is_linux) std.os.linux else struct {};
pub const ws2 = if (is_windows) std.os.windows.ws2_32 else struct {};
pub const SocketHandle = if (is_windows) std.os.windows.HANDLE else posix.socket_t;
pub const SockAddrIn = if (is_windows) std.os.windows.ws2_32.sockaddr.in else posix.sockaddr.in;
pub const SockAddrIn6 = if (is_windows) std.os.windows.ws2_32.sockaddr.in6 else posix.sockaddr.in6;
pub const socklen_t = if (is_windows) c_int else posix.socklen_t;

pub const win = if (is_windows) struct {
    pub const SOCKET = std.os.windows.HANDLE;
    pub const INVALID_SOCKET: usize = std.math.maxInt(usize);
    // Winsock WSAPoll flags (winsock2.h) — these differ from Linux poll(2). On
    // Windows 0x0001 is POLLERR, an output-only flag; requesting it as an input
    // event makes WSAPoll fail with WSAEINVAL (10022). Readable data is POLLRDNORM.
    pub const POLLRDNORM: i16 = 0x0100;
    pub const POLLRDBAND: i16 = 0x0200;
    pub const POLLIN: i16 = POLLRDNORM | POLLRDBAND; // 0x0300
    pub const POLLERR: i16 = 0x0001;
    pub const POLLHUP: i16 = 0x0002;
    pub const pollfd = extern struct {
        fd: SOCKET,
        events: i16,
        revents: i16,
    };

    pub extern "ws2_32" fn socket(af: c_int, sock_type: c_int, protocol: c_int) callconv(.winapi) usize;
    pub extern "ws2_32" fn bind(s: SOCKET, name: *const anyopaque, namelen: c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn connect(s: SOCKET, name: *const anyopaque, namelen: c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn setsockopt(s: SOCKET, level: c_int, optname: c_int, optval: ?*const anyopaque, optlen: c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn getsockname(s: SOCKET, name: *anyopaque, namelen: *c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn send(s: SOCKET, buf: [*]const u8, len: c_int, flags: c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn recv(s: SOCKET, buf: [*]u8, len: c_int, flags: c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn sendto(s: SOCKET, buf: [*]const u8, len: c_int, flags: c_int, to: ?*const anyopaque, tolen: c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn recvfrom(s: SOCKET, buf: [*]u8, len: c_int, flags: c_int, from: ?*anyopaque, fromlen: ?*c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn WSAPoll(fds: [*]pollfd, nfds: u32, timeout: c_int) callconv(.winapi) c_int;
    pub extern "ws2_32" fn closesocket(s: SOCKET) callconv(.winapi) c_int;
    pub extern "ws2_32" fn ioctlsocket(s: SOCKET, command: i32, value: *u32) callconv(.winapi) c_int;
    pub extern "ws2_32" fn WSAStartup(wVersionRequested: u16, lpWSAData: *anyopaque) callconv(.winapi) c_int;
} else struct {};

// Winsock must be initialized once per process before any socket call; otherwise
// every Winsock function (socket/bind/...) fails with WSANOTINITIALISED (10093).
// std.c.socket does NOT do this for us, so a Windows meshguard build fails at the
// very first UDP bind ("failed to bind gossip port 51821") even though the port is
// free — the same reason a raw socket path fails while .NET's UdpClient (which calls
// WSAStartup internally) binds fine. This lazy init closes that gap. No-op elsewhere.
var wsa_ready = std.atomic.Value(bool).init(false);

/// Ensure Winsock is initialized before any socket is created. No-op on non-Windows.
/// WSAStartup is itself thread-safe and reference-counted, so the rare concurrent
/// double-call this may allow is harmless (we intentionally hold Winsock for the
/// process lifetime and never WSACleanup); the atomic flag only avoids repeating it on
/// every socket. Each caller proceeds solely on its OWN successful startup, so no
/// socket call can run before Winsock is up. Only success publishes the flag: if
/// WSAStartup fails we leave it clear so the caller's socket() surfaces the real error
/// and a later attempt retries, rather than masking the failure.
pub fn ensureWinsockInit() void {
    if (comptime is_windows) {
        if (wsa_ready.load(.acquire)) return;
        // WSADATA is an out-param we never read; a buffer that is large enough and
        // pointer-aligned (its strictest field) keeps Winsock's writes aligned even on
        // ARM64. MAKEWORD(2, 2) = 0x0202.
        var data: [512]u8 align(@alignOf(*anyopaque)) = undefined;
        if (win.WSAStartup(0x0202, &data) == 0) {
            wsa_ready.store(true, .release);
        }
    }
}

// SWIM drains until recvFrom returns null. A blocking socket stalls its event
// loop, including Unix control requests, as soon as the receive queue is empty.
fn setNonBlocking(fd: SocketHandle) !void {
    if (comptime is_linux) return; // Set atomically by socket(SOCK_NONBLOCK).
    if (comptime is_windows) {
        // winsock2.h: FIONBIO = _IOW('f', 126, u_long).
        const FIONBIO: i32 = @bitCast(@as(u32, 0x8004667e));
        var enabled: u32 = 1;
        if (win.ioctlsocket(fd, FIONBIO, &enabled) != 0) return error.SocketSetupFailed;
    } else {
        const flags = posix.system.fcntl(fd, posix.F.GETFL, @as(usize, 0));
        if (posix.errno(flags) != .SUCCESS) return error.SocketSetupFailed;
        const rc = posix.system.fcntl(
            fd,
            posix.F.SETFL,
            @as(usize, @intCast(flags)) | @as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")),
        );
        if (posix.errno(rc) != .SUCCESS) return error.SocketSetupFailed;
    }
}

/// Received datagram with sender info.
pub const RecvResult = struct {
    data: []const u8,
    sender_addr: [4]u8,
    sender_addr6: ?[16]u8 = null,
    sender_port: u16,

    pub fn endpoint(self: RecvResult) messages.Endpoint {
        if (self.sender_addr6) |addr6| return messages.Endpoint.initV6(addr6, self.sender_port);
        return messages.Endpoint.initV4(self.sender_addr, self.sender_port);
    }
};

/// A non-blocking UDP socket bound to a port.
pub const UdpSocket = struct {
    fd: SocketHandle,
    port: u16,
    ipv6: bool = false,

    /// Bind a UDP socket to the given port on all interfaces (or a specific address).
    pub fn bind(port: u16) !UdpSocket {
        return bindAddr(.{ 0, 0, 0, 0 }, port);
    }

    /// Bind a UDP socket to a specific address and port.
    pub fn bindAddr(addr: [4]u8, port: u16) !UdpSocket {
        ensureWinsockInit();
        const fd: SocketHandle = blk: {
            if (comptime is_linux) {
                const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
                switch (posix.errno(rc)) {
                    .SUCCESS => {},
                    else => |err| return posix.unexpectedErrno(err),
                }
                break :blk linuxSocketToPosix(rc);
            } else if (comptime is_windows) {
                const sock = win.socket(ws2.AF.INET, ws2.SOCK.DGRAM, 0);
                if (sock == win.INVALID_SOCKET) return error.SocketCreateFailed;
                break :blk @ptrFromInt(sock);
            } else {
                // macOS/iOS: use std.c
                const sock = std.c.socket(std.c.AF.INET, std.c.SOCK.DGRAM, 0);
                if (sock < 0) return error.SocketCreateFailed;
                break :blk @as(SocketHandle, @intCast(sock));
            }
        };
        errdefer closeSocket(fd);
        try setNonBlocking(fd);

        // Enable SO_REUSEADDR
        const one: u32 = 1;
        if (comptime is_linux) {
            _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one), @sizeOf(u32));
            _ = linux.setsockopt(fd, posix.SOL.SOCKET, linux.SO.REUSEPORT, std.mem.asBytes(&one), @sizeOf(u32));
        } else if (comptime is_windows) {
            if (win.setsockopt(fd, ws2.SOL.SOCKET, ws2.SO.REUSEADDR, @ptrCast(&one), @sizeOf(u32)) != 0) {
                return error.SocketCreateFailed;
            }
        } else {
            try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one));
            if (comptime is_bsd) {
                const SO_REUSEPORT: u32 = 0x0200;
                posix.setsockopt(fd, posix.SOL.SOCKET, SO_REUSEPORT, std.mem.asBytes(&one)) catch {};
            }
        }

        // Bind
        var bind_addr = makeSockaddrIn(addr, port);
        if (comptime is_linux) {
            const bind_rc = linux.bind(fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr)));
            switch (posix.errno(bind_rc)) {
                .SUCCESS => {},
                else => |err| return posix.unexpectedErrno(err),
            }
        } else if (comptime is_windows) {
            if (win.bind(fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr))) != 0) return error.BindFailed;
        } else {
            if (std.c.bind(fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr))) != 0) return error.BindFailed;
        }

        // Resolve actual port (important when binding to ephemeral port 0)
        var actual_port = port;
        var bound_addr = bind_addr;
        if (comptime is_linux) {
            var bound_len: u32 = @sizeOf(@TypeOf(bind_addr));
            _ = linux.getsockname(fd, @ptrCast(&bound_addr), &bound_len);
        } else if (comptime is_windows) {
            var bound_len: c_int = @sizeOf(@TypeOf(bind_addr));
            _ = win.getsockname(fd, @ptrCast(&bound_addr), &bound_len);
        } else {
            var bound_len: posix.socklen_t = @sizeOf(@TypeOf(bind_addr));
            _ = std.c.getsockname(fd, @ptrCast(&bound_addr), &bound_len);
        }
        actual_port = std.mem.bigToNative(u16, bound_addr.port);

        return .{ .fd = fd, .port = actual_port };
    }

    /// Bind an IPv6 UDP socket to a specific address and port.
    pub fn bindAddr6(addr: [16]u8, port: u16) !UdpSocket {
        ensureWinsockInit();
        const fd: SocketHandle = blk: {
            if (comptime is_linux) {
                const rc = linux.socket(linux.AF.INET6, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
                switch (posix.errno(rc)) {
                    .SUCCESS => {},
                    else => |err| return posix.unexpectedErrno(err),
                }
                break :blk linuxSocketToPosix(rc);
            } else if (comptime is_windows) {
                const sock = win.socket(ws2.AF.INET6, ws2.SOCK.DGRAM, 0);
                if (sock == win.INVALID_SOCKET) return error.SocketCreateFailed;
                break :blk @ptrFromInt(sock);
            } else {
                const sock = std.c.socket(std.c.AF.INET6, std.c.SOCK.DGRAM, 0);
                if (sock < 0) return error.SocketCreateFailed;
                break :blk @as(SocketHandle, @intCast(sock));
            }
        };
        errdefer closeSocket(fd);
        try setNonBlocking(fd);

        const one: u32 = 1;
        if (comptime is_linux) {
            _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one), @sizeOf(u32));
            _ = linux.setsockopt(fd, posix.SOL.SOCKET, linux.SO.REUSEPORT, std.mem.asBytes(&one), @sizeOf(u32));
        } else if (comptime is_windows) {
            if (win.setsockopt(fd, ws2.SOL.SOCKET, ws2.SO.REUSEADDR, @ptrCast(&one), @sizeOf(u32)) != 0) {
                return error.SocketCreateFailed;
            }
        } else {
            try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one));
        }

        var bind_addr = makeSockaddrIn6(addr, port);
        if (comptime is_linux) {
            const bind_rc = linux.bind(fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr)));
            switch (posix.errno(bind_rc)) {
                .SUCCESS => {},
                else => |err| return posix.unexpectedErrno(err),
            }
        } else if (comptime is_windows) {
            if (win.bind(fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr))) != 0) return error.BindFailed;
        } else if (std.c.bind(fd, @ptrCast(&bind_addr), @sizeOf(@TypeOf(bind_addr))) != 0) {
            return error.BindFailed;
        }

        var actual_port = port;
        var bound_addr = bind_addr;
        if (comptime is_linux) {
            var bound_len: u32 = @sizeOf(@TypeOf(bind_addr));
            _ = linux.getsockname(fd, @ptrCast(&bound_addr), &bound_len);
        } else if (comptime is_windows) {
            var bound_len: c_int = @sizeOf(@TypeOf(bind_addr));
            _ = win.getsockname(fd, @ptrCast(&bound_addr), &bound_len);
        } else {
            var bound_len: posix.socklen_t = @sizeOf(@TypeOf(bind_addr));
            _ = std.c.getsockname(fd, @ptrCast(&bound_addr), &bound_len);
        }
        actual_port = std.mem.bigToNative(u16, bound_addr.port);

        return .{ .fd = fd, .port = actual_port, .ipv6 = true };
    }

    /// Create a UDP socket for GSO data-plane sends (send-only, no bind).
    /// Linux-only: Sets IP_PMTUDISC_PROBE and increases SO_SNDBUF.
    /// On Windows, creates a basic unbound UDP socket.
    pub fn createGSOSender() !UdpSocket {
        ensureWinsockInit();
        const fd: SocketHandle = blk: {
            if (comptime is_linux) {
                const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
                switch (posix.errno(rc)) {
                    .SUCCESS => {},
                    else => |err| return posix.unexpectedErrno(err),
                }
                break :blk @as(SocketHandle, @intCast(@as(i32, @bitCast(@as(u32, @truncate(rc))))));
            } else if (comptime is_windows) {
                const sock = win.socket(ws2.AF.INET, ws2.SOCK.DGRAM, 0);
                if (sock == win.INVALID_SOCKET) return error.SocketCreateFailed;
                break :blk @ptrFromInt(sock);
            } else {
                const sock = std.c.socket(std.c.AF.INET, std.c.SOCK.DGRAM, 0);
                if (sock < 0) return error.SocketCreateFailed;
                break :blk @as(SocketHandle, @intCast(sock));
            }
        };
        errdefer closeSocket(fd);
        try setNonBlocking(fd);

        if (comptime is_linux) {
            // IP_MTU_DISCOVER = IP_PMTUDISC_PROBE (3) — prevents EMSGSIZE on GSO
            const IP_MTU_DISCOVER = 10;
            const IP_PMTUDISC_PROBE: u32 = 3;
            _ = linux.setsockopt(fd, posix.IPPROTO.IP, IP_MTU_DISCOVER, std.mem.asBytes(&IP_PMTUDISC_PROBE), @sizeOf(u32));

            // SO_SNDBUF = 4 MiB for large GSO bursts (kernel clamps to wmem_max; graceful fallback).
            const sndbuf_targets = [_]u32{ 4 * 1024 * 1024, 1024 * 1024, 262144 };
            for (sndbuf_targets) |sndbuf| {
                const sb_rc = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf), @sizeOf(u32));
                if (@as(isize, @bitCast(sb_rc)) >= 0) break;
            }
        }

        return .{ .fd = fd, .port = 0 };
    }

    /// Ask for kernel socket buffers of `bytes` each way, so bursts are queued
    /// instead of dropped while the event loop is busy. The kernel may cap the
    /// size (net.core.rmem_max / wmem_max on Linux) or reject oversized requests
    /// (macOS/FreeBSD kern.ipc.maxsockbuf), in which case this steps down
    /// gracefully. Returns the receive buffer size obtained, or null where it
    /// cannot be read.
    pub fn setBufferSizes(self: UdpSocket, bytes: u32) ?u32 {
        if (comptime is_windows) {
            var target = bytes;
            while (target >= 262144) : (target /= 2) {
                if (win.setsockopt(self.fd, ws2.SOL.SOCKET, ws2.SO.RCVBUF, @ptrCast(&target), @sizeOf(u32)) == 0) break;
            }
            target = bytes;
            while (target >= 262144) : (target /= 2) {
                if (win.setsockopt(self.fd, ws2.SOL.SOCKET, ws2.SO.SNDBUF, @ptrCast(&target), @sizeOf(u32)) == 0) break;
            }
            return null;
        }
        if (comptime is_linux) {
            var target = bytes;
            while (target >= 262144) : (target /= 2) {
                const rc = linux.setsockopt(self.fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&target), @sizeOf(u32));
                if (@as(isize, @bitCast(rc)) >= 0) break;
            }
            target = bytes;
            while (target >= 262144) : (target /= 2) {
                const rc = linux.setsockopt(self.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&target), @sizeOf(u32));
                if (@as(isize, @bitCast(rc)) >= 0) break;
            }
            var got: u32 = 0;
            var len: u32 = @sizeOf(u32);
            if (@as(isize, @bitCast(linux.getsockopt(self.fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&got), &len))) < 0) return null;
            return got;
        }
        var target = bytes;
        while (target >= 262144) : (target /= 2) {
            if (posix.setsockopt(self.fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&target))) |_| break else |_| {}
        }
        target = bytes;
        while (target >= 262144) : (target /= 2) {
            if (posix.setsockopt(self.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&target))) |_| break else |_| {}
        }
        return null;
    }

    /// Enable UDP GRO (Generic Receive Offload) on this socket. Linux-only.
    pub fn enableGRO(self: UdpSocket) void {
        if (comptime !is_linux) return;
        const IPPROTO_UDP = 17;
        const UDP_GRO = 104;
        const one: u32 = 1;
        _ = linux.setsockopt(self.fd, IPPROTO_UDP, UDP_GRO, std.mem.asBytes(&one), @sizeOf(u32));
    }

    /// Enable UDP GSO (Generic Segmentation Offload) on this socket. Linux-only.
    pub fn enableGSO(self: UdpSocket) void {
        if (comptime !is_linux) return;
        const IPPROTO_UDP = 17;
        const UDP_SEGMENT = 103;
        const one: u32 = 1;
        _ = linux.setsockopt(self.fd, IPPROTO_UDP, UDP_SEGMENT, std.mem.asBytes(&one), @sizeOf(u32));

        const IP_MTU_DISCOVER = 10;
        const IP_PMTUDISC_PROBE: u32 = 3;
        _ = linux.setsockopt(self.fd, posix.IPPROTO.IP, IP_MTU_DISCOVER, std.mem.asBytes(&IP_PMTUDISC_PROBE), @sizeOf(u32));

        const sndbuf_targets = [_]u32{ 4 * 1024 * 1024, 1024 * 1024, 262144 };
        for (sndbuf_targets) |sndbuf| {
            const sb_rc = linux.setsockopt(self.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf), @sizeOf(u32));
            if (@as(isize, @bitCast(sb_rc)) >= 0) break;
        }
    }

    /// Send data to a specific address.
    pub fn sendTo(self: UdpSocket, data: []const u8, dest_addr: [4]u8, dest_port: u16) !usize {
        const addr = makeSockaddrIn(dest_addr, dest_port);
        if (comptime is_linux) {
            const rc = linux.sendto(self.fd, data.ptr, data.len, 0, @ptrCast(&addr), @sizeOf(@TypeOf(addr)));
            // linux.sendto is a RAW syscall returning -errno. std.posix.errno is
            // WRONG here: under libc it only classifies rv==-1 and reads the C
            // errno global (which a raw syscall never sets), so -errno slipped
            // through as a "byte count" — the OOB / "ACK sent (-11 bytes)" bug.
            // Decode the errno from the negated raw return; map only true
            // backpressure to WouldBlock and surface the rest as real failures.
            const sgn: isize = @bitCast(rc);
            if (sgn < 0) {
                switch (@as(posix.E, @fromBackingInt(@intCast(@as(u16, @intCast(-sgn)))))) {
                    .AGAIN, .NOBUFS, .INTR => return error.WouldBlock,
                    else => |e| return posix.unexpectedErrno(e),
                }
            }
            return @intCast(rc);
        } else if (comptime is_windows) {
            const n = win.sendto(self.fd, data.ptr, @intCast(data.len), 0, @ptrCast(&addr), @sizeOf(@TypeOf(addr)));
            if (n < 0) return error.SendFailed;
            return @intCast(n);
        } else {
            const n = std.c.sendto(self.fd, data.ptr, data.len, 0, @ptrCast(&addr), @sizeOf(@TypeOf(addr)));
            if (n < 0) return error.SendFailed;
            return @intCast(n);
        }
    }

    /// Send data to an IPv6 address.
    pub fn sendTo6(self: UdpSocket, data: []const u8, dest_addr: [16]u8, dest_port: u16) !usize {
        const addr = makeSockaddrIn6(dest_addr, dest_port);
        if (comptime is_linux) {
            const rc = linux.sendto(self.fd, data.ptr, data.len, 0, @ptrCast(&addr), @sizeOf(@TypeOf(addr)));
            const sgn: isize = @bitCast(rc); // raw -errno; decode the errno (see sendTo)
            if (sgn < 0) {
                switch (@as(posix.E, @fromBackingInt(@intCast(@as(u16, @intCast(-sgn)))))) {
                    .AGAIN, .NOBUFS, .INTR => return error.WouldBlock,
                    else => |e| return posix.unexpectedErrno(e),
                }
            }
            return @intCast(rc);
        } else if (comptime is_windows) {
            const n = win.sendto(self.fd, data.ptr, @intCast(data.len), 0, @ptrCast(&addr), @sizeOf(@TypeOf(addr)));
            if (n < 0) return error.SendFailed;
            return @intCast(n);
        } else {
            const n = std.c.sendto(self.fd, data.ptr, data.len, 0, @ptrCast(&addr), @sizeOf(@TypeOf(addr)));
            if (n < 0) return error.SendFailed;
            return @intCast(n);
        }
    }

    pub fn sendToEndpoint(self: UdpSocket, data: []const u8, endpoint: messages.Endpoint) !usize {
        if (endpoint.addr6) |addr6| return self.sendTo6(data, addr6, endpoint.port);
        return self.sendTo(data, endpoint.addr, endpoint.port);
    }

    /// Receive a datagram (non-blocking). Returns null if no data available.
    pub fn recvFrom(self: UdpSocket, buf: []u8) !?RecvResult {
        if (self.ipv6) {
            return self.recvFrom6(buf);
        }
        var src_addr: SockAddrIn = undefined;
        var addr_len: socklen_t = @sizeOf(SockAddrIn);

        if (comptime is_linux) {
            const rc = linux.recvfrom(self.fd, buf.ptr, buf.len, 0, @ptrCast(&src_addr), &addr_len);
            // CRITICAL: linux.recvfrom is a RAW syscall that returns -errno on
            // error (EAGAIN=-11, etc.). With libc linked, std.posix.errno() only
            // classifies rv==-1, so every other -errno slipped through as
            // .SUCCESS and got @intCast into a huge length → buf[0..huge] OOB
            // (silent memory corruption in ReleaseFast → the 2026-06-10 segfault
            // on debug builds and the CPU hang on the deploy host). Check the
            // raw return's sign directly instead of trusting posix.errno.
            const sgn: isize = @bitCast(rc);
            if (sgn < 0) return null; // no datagram (EAGAIN) or transient error
            const n: usize = @intCast(rc);
            if (n > buf.len) return null; // paranoia: never slice past the buffer

            // Extract sender IP and port
            const ip_bytes: [4]u8 = @bitCast(src_addr.addr);
            const port_val = std.mem.bigToNative(u16, src_addr.port);

            return RecvResult{
                .data = buf[0..n],
                .sender_addr = ip_bytes,
                .sender_port = port_val,
            };
        } else if (comptime is_windows) {
            const rc = win.recvfrom(self.fd, buf.ptr, @intCast(buf.len), 0, @ptrCast(&src_addr), &addr_len);
            if (rc < 0) return null;

            const n: usize = @intCast(rc);
            const ip_bytes: [4]u8 = @bitCast(src_addr.addr);
            const port_val = std.mem.bigToNative(u16, src_addr.port);

            return RecvResult{
                .data = buf[0..n],
                .sender_addr = ip_bytes,
                .sender_port = port_val,
            };
        } else {
            const rc = std.c.recvfrom(self.fd, buf.ptr, buf.len, 0, @ptrCast(&src_addr), &addr_len);
            if (rc < 0) return null;

            const n: usize = @intCast(rc);
            const ip_bytes: [4]u8 = @bitCast(src_addr.addr);
            const port_val = std.mem.bigToNative(u16, src_addr.port);

            return RecvResult{
                .data = buf[0..n],
                .sender_addr = ip_bytes,
                .sender_port = port_val,
            };
        }
    }

    fn recvFrom6(self: UdpSocket, buf: []u8) !?RecvResult {
        var src_addr: SockAddrIn6 = undefined;
        var addr_len: socklen_t = @sizeOf(SockAddrIn6);

        if (comptime is_linux) {
            const rc = linux.recvfrom(self.fd, buf.ptr, buf.len, 0, @ptrCast(&src_addr), &addr_len);
            // Raw syscall returns -errno; check sign directly (see recvFrom).
            const sgn: isize = @bitCast(rc);
            if (sgn < 0) return null;
            const n: usize = @intCast(rc);
            if (n > buf.len) return null;
            return RecvResult{
                .data = buf[0..n],
                .sender_addr = @splat(0),
                .sender_addr6 = src_addr.addr,
                .sender_port = std.mem.bigToNative(u16, src_addr.port),
            };
        } else if (comptime is_windows) {
            const rc = win.recvfrom(self.fd, buf.ptr, @intCast(buf.len), 0, @ptrCast(&src_addr), &addr_len);
            if (rc < 0) return null;
            const n: usize = @intCast(rc);
            return RecvResult{
                .data = buf[0..n],
                .sender_addr = @splat(0),
                .sender_addr6 = src_addr.addr,
                .sender_port = std.mem.bigToNative(u16, src_addr.port),
            };
        } else {
            const rc = std.c.recvfrom(self.fd, buf.ptr, buf.len, 0, @ptrCast(&src_addr), &addr_len);
            if (rc < 0) return null;
            const n: usize = @intCast(rc);
            return RecvResult{
                .data = buf[0..n],
                .sender_addr = @splat(0),
                .sender_addr6 = src_addr.addr,
                .sender_port = std.mem.bigToNative(u16, src_addr.port),
            };
        }
    }

    /// Poll the socket for readability with a timeout (milliseconds).
    /// Returns true if data is available.
    pub fn pollRead(self: UdpSocket, timeout_ms: i32) !bool {
        if (comptime is_linux or is_bsd) {
            // Use std.posix.poll — works on Linux, macOS, iOS, FreeBSD, and Android
            // without requiring C headers (critical for iOS cross-compilation).
            const POLLIN: i16 = 0x0001;
            const POLLERR: i16 = 0x0008;
            const POLLHUP: i16 = 0x0010;
            var fds = [1]std.posix.pollfd{.{
                .fd = self.fd,
                .events = POLLIN,
                .revents = 0,
            }};

            _ = try std.posix.poll(&fds, timeout_ms);
            // Defensive: surface POLLERR/POLLHUP too, not just POLLIN. A pending
            // socket error condition makes poll() return immediately and
            // persistently; if we only checked POLLIN we'd return false forever,
            // recvFrom would never run to drain the error, and a no-sleep event
            // loop above could hot-spin. Returning true lets recvFrom consume it.
            return (fds[0].revents & (POLLIN | POLLERR | POLLHUP)) != 0;
        } else if (comptime is_windows) {
            var fds = [1]win.pollfd{.{
                .fd = self.fd,
                .events = win.POLLIN,
                .revents = 0,
            }};
            const rc = win.WSAPoll(&fds, 1, timeout_ms);
            if (rc < 0) return error.PollFailed;
            // Mirror the POSIX path: surface POLLERR/POLLHUP too so a pending socket
            // error gets drained by recvFrom instead of being ignored forever.
            return rc > 0 and (fds[0].revents & (win.POLLIN | win.POLLERR | win.POLLHUP)) != 0;
        } else {
            @compileError("Unsupported OS for pollRead");
        }
    }

    /// Close the socket.
    pub fn close(self: *UdpSocket) void {
        closeSocket(self.fd);
    }
};

/// Cross-platform socket close.
fn closeSocket(fd: SocketHandle) void {
    if (comptime is_windows) {
        _ = win.closesocket(fd);
    } else if (comptime is_linux) {
        _ = linux.close(fd);
    } else {
        _ = std.c.close(fd);
    }
}

fn linuxSocketToPosix(rc: usize) SocketHandle {
    // std.os.linux.socket returns a syscall-sized unsigned value; after errno
    // handling the low 32 bits contain the signed file descriptor expected by
    // std.posix on Linux.
    return @as(SocketHandle, @intCast(@as(i32, @bitCast(@as(u32, @truncate(rc))))));
}

/// Build an IPv4 sockaddr.in from IP bytes and port.
pub fn makeSockaddrIn(addr: [4]u8, port: u16) SockAddrIn {
    return .{
        .family = if (comptime is_windows) ws2.AF.INET else posix.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = @bitCast(addr),
        .zero = .{ 0, 0, 0, 0, 0, 0, 0, 0 },
    };
}

pub fn makeSockaddrIn6(addr: [16]u8, port: u16) SockAddrIn6 {
    return .{
        .family = if (comptime is_windows) ws2.AF.INET6 else posix.AF.INET6,
        .port = std.mem.nativeToBig(u16, port),
        .flowinfo = 0,
        .addr = addr,
        .scope_id = 0,
    };
}

test "UDP bind succeeds on all platforms (Winsock init regression)" {
    // Regression guard for the Windows WSANOTINITIALISED (10093) bug: without a
    // process-wide WSAStartup, socket()/bind() fail and `meshguard up --gossip-only`
    // aborts with "failed to bind gossip port 51821" even though the port is free.
    // Binding to an ephemeral port (0) on the wildcard address is the exact path the
    // default gossip socket takes and must succeed on Linux, macOS, and Windows.
    var sock = try UdpSocket.bind(0);
    defer sock.close();
    try std.testing.expect(sock.port != 0); // kernel resolved a real ephemeral port

    // ensureWinsockInit must be idempotent: a second independent bind also succeeds.
    var sock2 = try UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer sock2.close();
    try std.testing.expect(sock2.port != 0);
}

fn sendDrainProbe(socket: UdpSocket, payload: []const u8) !void {
    if (socket.ipv6) {
        var loopback = @as([16]u8, @splat(0));
        loopback[15] = 1;
        _ = try socket.sendTo6(payload, loopback, socket.port);
    } else {
        _ = try socket.sendTo(payload, .{ 127, 0, 0, 1 }, socket.port);
    }
}

fn expectNonBlockingDrain(comptime ipv6: bool) !void {
    var loopback6 = @as([16]u8, @splat(0));
    loopback6[15] = 1;
    var socket = if (ipv6)
        try UdpSocket.bindAddr6(loopback6, 0)
    else
        try UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer socket.close();
    try sendDrainProbe(socket, "first");
    try std.testing.expect(try socket.pollRead(1000));
    var buf: [64]u8 = undefined;
    const first = (try socket.recvFrom(&buf)) orelse return error.MissingFirstDatagram;
    try std.testing.expectEqualStrings("first", first.data);

    // Unblock a regressed blocking receive with a real datagram, so the assertion
    // fails instead of hanging the test runner. No timing assertion is needed.
    var done = std.atomic.Value(bool).init(false);
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(sock: UdpSocket, finished: *std.atomic.Value(bool)) void {
            var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
            defer threaded.deinit();
            for (0..10) |_| {
                if (finished.load(.acquire)) return;
                std.Io.sleep(threaded.io(), .fromMilliseconds(50), .awake) catch return;
            }
            if (!finished.load(.acquire)) sendDrainProbe(sock, "watchdog") catch {};
        }
    }.run, .{ socket, &done });
    defer {
        done.store(true, .release);
        watchdog.join();
    }
    try std.testing.expect(try socket.recvFrom(&buf) == null);
}

test "UDP IPv4 drain returns when the queue becomes empty" {
    try expectNonBlockingDrain(false);
}

test "UDP IPv6 drain returns when the queue becomes empty" {
    try expectNonBlockingDrain(true);
}

test "UDP setBufferSizes configures 4 MiB socket buffers with graceful fallback" {
    var sock = try UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer sock.close();
    const got = sock.setBufferSizes(4 * 1024 * 1024);
    if (comptime is_linux) {
        try std.testing.expect(got != null);
        // Linux doubles the requested value up to 2 * rmem_max; even default rmem_max >= 212 KiB
        try std.testing.expect(got.? >= 65536);
    }
    var gso = try UdpSocket.createGSOSender();
    defer gso.close();
}
