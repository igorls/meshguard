///! Batch UDP I/O using Linux recvmmsg/sendmmsg syscalls.
///!
///! Operates on any existing socket fd — no new socket type needed.
///! Reduces syscall overhead by batching up to BATCH_SIZE packets per call.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const posix = std.posix;
const messages = @import("../protocol/messages.zig");
const native_endian = builtin.cpu.arch.endian();

pub const BATCH_SIZE: usize = 64;
/// Fits the largest current relay datagram: 67-byte RelayData header + 2048-byte payload.
pub const MAX_PACKET: usize = 2115;

/// Dual-family Linux socket address (28 bytes, fits both AF_INET and AF_INET6).
const SockAddr = extern union {
    in: posix.sockaddr.in,
    in6: posix.sockaddr.in6,
};

// Linux iovec — must match kernel ABI exactly
const Iovec = extern struct {
    base: [*]u8,
    len: usize,
};

// Linux msghdr
const Msghdr = extern struct {
    msg_name: ?*anyopaque,
    msg_namelen: u32,
    msg_iov: [*]Iovec,
    msg_iovlen: usize,
    msg_control: ?*anyopaque = null,
    msg_controllen: usize = 0,
    msg_flags: i32 = 0,
};

// Linux mmsghdr
const Mmsghdr = extern struct {
    msg_hdr: Msghdr,
    msg_len: u32,
};

// recvmmsg/sendmmsg/recvmsg/sendmsg syscall numbers are architecture-specific
// (x86_64 differs from aarch64/arm/riscv). Use the target-correct std.os.linux.SYS
// enum members below rather than hardcoded x86_64 integers, so non-x86_64 Linux
// daemon builds invoke the right syscall instead of a wrong/nonexistent one.

/// Pre-allocated batch receive state.
/// After declaring, call `setupPointers()` to wire up internal self-references.
/// Do NOT move this struct after calling setupPointers (pointers become dangling).
pub const BatchReceiver = struct {
    bufs: [BATCH_SIZE][MAX_PACKET]u8 = undefined,
    iovecs: [BATCH_SIZE]Iovec = undefined,
    addrs: [BATCH_SIZE]SockAddr = undefined,
    msgs: [BATCH_SIZE]Mmsghdr = undefined,
    last_count: usize = BATCH_SIZE,
    ready: bool = false,

    /// Wire up internal pointers. Must be called ONCE, AFTER the struct
    /// is at its final stack/heap location. Moving the struct after this
    /// invalidates all pointers.
    pub fn setupPointers(self: *BatchReceiver) void {
        for (0..BATCH_SIZE) |i| {
            self.iovecs[i] = .{
                .base = &self.bufs[i],
                .len = MAX_PACKET,
            };
            self.addrs[i] = std.mem.zeroes(SockAddr);
            self.msgs[i] = .{
                .msg_hdr = .{
                    .msg_name = @ptrCast(&self.addrs[i]),
                    .msg_namelen = @sizeOf(SockAddr),
                    .msg_iov = @ptrCast(&self.iovecs[i]),
                    .msg_iovlen = 1,
                },
                .msg_len = 0,
            };
        }
        self.last_count = BATCH_SIZE;
        self.ready = true;
    }

    /// Receive a batch of packets from an existing fd.
    /// Returns the number of packets received (0 if none available).
    pub fn recvBatch(self: *BatchReceiver, fd: posix.fd_t) usize {
        // Reset only the slots consumed by the previous batch (all slots on first call).
        for (0..self.last_count) |i| {
            self.msgs[i].msg_hdr.msg_namelen = @sizeOf(SockAddr);
            self.msgs[i].msg_len = 0;
            self.iovecs[i].len = MAX_PACKET;
        }

        const rc = linux.syscall6(
            linux.SYS.recvmmsg,
            @as(usize, @intCast(fd)),
            @intFromPtr(&self.msgs),
            BATCH_SIZE,
            @as(usize, linux.MSG.DONTWAIT),
            0,
            0,
        );

        const signed: isize = @bitCast(rc);
        if (signed <= 0) {
            self.last_count = 0;
            return 0;
        }
        const n: usize = @min(@as(usize, @intCast(signed)), BATCH_SIZE);
        self.last_count = n;
        return n;
    }

    /// Get the i-th received packet data.
    pub fn getPacket(self: *const BatchReceiver, i: usize) []const u8 {
        const len: usize = @min(self.msgs[i].msg_len, MAX_PACKET);
        return self.bufs[i][0..len];
    }

    /// Get the i-th sender IPv4 address and port.
    pub fn getSender(self: *const BatchReceiver, i: usize) struct { addr: [4]u8, port: u16 } {
        return .{
            .addr = @bitCast(self.addrs[i].in.addr),
            .port = std.mem.bigToNative(u16, self.addrs[i].in.port),
        };
    }

    /// Get the i-th sender endpoint (IPv4 or IPv6).
    pub fn getEndpoint(self: *const BatchReceiver, i: usize) messages.Endpoint {
        if (self.addrs[i].in.family == linux.AF.INET6) {
            return messages.Endpoint.initV6(
                self.addrs[i].in6.addr,
                std.mem.bigToNative(u16, self.addrs[i].in6.port),
            );
        }
        return messages.Endpoint.initV4(
            @bitCast(self.addrs[i].in.addr),
            std.mem.bigToNative(u16, self.addrs[i].in.port),
        );
    }
};

/// Pre-allocated batch send state.
pub const BatchSender = struct {
    iovecs: [BATCH_SIZE]Iovec = undefined,
    addrs: [BATCH_SIZE]SockAddr = undefined,
    msgs: [BATCH_SIZE]Mmsghdr = undefined,
    count: usize = 0,

    /// Queue an IPv4 packet for sending. Data pointer must remain valid until flush.
    pub fn queue(self: *BatchSender, data: []const u8, dest_addr: [4]u8, dest_port: u16) void {
        if (self.count >= BATCH_SIZE) return;
        const i = self.count;

        self.iovecs[i] = .{
            .base = @constCast(data.ptr),
            .len = data.len,
        };

        self.addrs[i] = .{ .in = .{
            .family = linux.AF.INET,
            .port = std.mem.nativeToBig(u16, dest_port),
            .addr = @bitCast(dest_addr),
            .zero = @splat(0),
        } };

        self.msgs[i] = .{
            .msg_hdr = .{
                .msg_name = @ptrCast(&self.addrs[i]),
                .msg_namelen = @sizeOf(posix.sockaddr.in),
                .msg_iov = @ptrCast(&self.iovecs[i]),
                .msg_iovlen = 1,
            },
            .msg_len = 0,
        };

        self.count += 1;
    }

    /// Queue an IPv6 packet for sending. Data pointer must remain valid until flush.
    pub fn queue6(self: *BatchSender, data: []const u8, dest_addr6: [16]u8, dest_port: u16) void {
        if (self.count >= BATCH_SIZE) return;
        const i = self.count;

        self.iovecs[i] = .{
            .base = @constCast(data.ptr),
            .len = data.len,
        };

        self.addrs[i] = .{ .in6 = .{
            .family = linux.AF.INET6,
            .port = std.mem.nativeToBig(u16, dest_port),
            .flowinfo = 0,
            .addr = dest_addr6,
            .scope_id = 0,
        } };

        self.msgs[i] = .{
            .msg_hdr = .{
                .msg_name = @ptrCast(&self.addrs[i]),
                .msg_namelen = @sizeOf(posix.sockaddr.in6),
                .msg_iov = @ptrCast(&self.iovecs[i]),
                .msg_iovlen = 1,
            },
            .msg_len = 0,
        };

        self.count += 1;
    }

    /// Queue a packet for an IPv4 or IPv6 Endpoint. Data pointer must remain valid until flush.
    pub fn queueEndpoint(self: *BatchSender, data: []const u8, ep: messages.Endpoint) void {
        if (ep.addr6) |a6| {
            self.queue6(data, a6, ep.port);
        } else {
            self.queue(data, ep.addr, ep.port);
        }
    }

    /// Flush all queued packets via sendmmsg. Returns packets sent.
    pub fn flush(self: *BatchSender, fd: posix.fd_t) usize {
        if (self.count == 0) return 0;

        const rc = linux.syscall4(
            linux.SYS.sendmmsg,
            @as(usize, @intCast(fd)),
            @intFromPtr(&self.msgs),
            self.count,
            @as(usize, linux.MSG.DONTWAIT),
        );

        self.count = 0;

        const signed: isize = @bitCast(rc);
        if (signed <= 0) return 0;
        return @intCast(signed);
    }

    /// Reset without sending.
    pub fn reset(self: *BatchSender) void {
        self.count = 0;
    }
};

/// Combined receive + send batch I/O buffer for the relay/SWIM event loop.
/// Forwarded frames point zero-copy directly into `rx.bufs`, while locally
/// generated replies (ACKs, Noise responses, delivery statuses) stage into
/// `tx_copy_bufs` so stack-local buffers never dangle past handler return.
pub const RelayBatchIo = struct {
    rx: BatchReceiver = .{},
    tx: BatchSender = .{},
    tx_copy_bufs: [BATCH_SIZE][MAX_PACKET]u8 = undefined,
    tx_copy_used: usize = 0,

    pub fn initInPlace(self: *RelayBatchIo) void {
        self.rx.setupPointers();
        self.tx.reset();
        self.tx_copy_used = 0;
    }

    /// Queue a packet whose slice lives until `flush()` (e.g. `rx.getPacket(i)`).
    pub fn queueZeroCopy(self: *RelayBatchIo, fd: posix.fd_t, data: []const u8, ep: messages.Endpoint) void {
        if (self.tx.count >= BATCH_SIZE) self.flush(fd);
        self.tx.queueEndpoint(data, ep);
    }

    /// Copy `data` into the staging ring and queue it for the next `sendmmsg`.
    pub fn queueCopy(self: *RelayBatchIo, fd: posix.fd_t, data: []const u8, ep: messages.Endpoint) bool {
        if (data.len > MAX_PACKET) return false;
        if (self.tx.count >= BATCH_SIZE or self.tx_copy_used >= BATCH_SIZE) {
            self.flush(fd);
        }
        const slot = self.tx_copy_used;
        @memcpy(self.tx_copy_bufs[slot][0..data.len], data);
        self.tx_copy_used += 1;
        self.tx.queueEndpoint(self.tx_copy_bufs[slot][0..data.len], ep);
        return true;
    }

    /// Flush all queued outbound packets via one `sendmmsg` syscall.
    pub fn flush(self: *RelayBatchIo, fd: posix.fd_t) void {
        if (self.tx.count > 0) {
            _ = self.tx.flush(fd);
        }
        self.tx_copy_used = 0;
    }
};

// ── GRO/GSO offload support ──

const IPPROTO_UDP = 17;
const UDP_GRO = 104;
const UDP_SEGMENT = 103;
const SOL_UDP = 17;

// cmsg header (matches Linux kernel ABI)
const Cmsghdr = extern struct {
    len: usize, // cmsg_len (includes header)
    level: i32,
    type: i32,
};

/// GRO-aware receiver: uses a single 64KB recvmsg with cmsg to receive
/// coalesced UDP packets. The kernel delivers N UDP segments as one buffer.
pub const GROReceiver = struct {
    buf: [65536]u8 = undefined,
    addr: posix.sockaddr.in = undefined,
    cmsg_buf: [128]u8 align(@alignOf(Cmsghdr)) = undefined,
    received: usize = 0,
    segment_size: u16 = 0,

    /// Receive a GRO-coalesced batch. Returns total bytes received.
    /// After this call, `segment_size` contains the per-segment size from
    /// the kernel's cmsg (or 0 if no GRO info — treat entire buffer as one packet).
    pub fn recvGRO(self: *GROReceiver, fd: posix.fd_t) usize {
        self.segment_size = 0;
        self.received = 0;

        var iov = Iovec{
            .base = &self.buf,
            .len = self.buf.len,
        };

        self.addr = std.mem.zeroes(posix.sockaddr.in);
        @memset(&self.cmsg_buf, 0);

        var hdr = Msghdr{
            .msg_name = @ptrCast(&self.addr),
            .msg_namelen = @sizeOf(posix.sockaddr.in),
            .msg_iov = @ptrCast(&iov),
            .msg_iovlen = 1,
            .msg_control = @ptrCast(&self.cmsg_buf),
            .msg_controllen = self.cmsg_buf.len,
            .msg_flags = 0,
        };

        const rc = linux.syscall3(
            linux.SYS.recvmsg,
            @as(usize, @intCast(fd)),
            @intFromPtr(&hdr),
            @as(usize, linux.MSG.DONTWAIT),
        );

        const signed: isize = @bitCast(rc);
        if (signed <= 0) return 0;

        self.received = @intCast(signed);

        // Parse cmsg to find UDP_GRO segment size
        if (hdr.msg_controllen > 0) {
            var offset: usize = 0;
            while (offset + @sizeOf(Cmsghdr) <= hdr.msg_controllen) {
                const cmsg: *const Cmsghdr = @ptrCast(@alignCast(&self.cmsg_buf[offset]));
                if (cmsg.len < @sizeOf(Cmsghdr)) break;

                if (cmsg.level == SOL_UDP and cmsg.type == UDP_GRO) {
                    // Data is a u16 segment size
                    const data_offset = offset + @sizeOf(Cmsghdr);
                    if (data_offset + 2 <= hdr.msg_controllen) {
                        self.segment_size = std.mem.readInt(u16, self.cmsg_buf[data_offset..][0..2], native_endian);
                    }
                    break;
                }

                // Advance to next cmsg (aligned to usize boundary)
                const cmsg_aligned_len = (cmsg.len + @alignOf(Cmsghdr) - 1) & ~(@as(usize, @alignOf(Cmsghdr)) - 1);
                offset += cmsg_aligned_len;
            }
        }

        return self.received;
    }

    /// Get sender address and port.
    pub fn getSender(self: *const GROReceiver) struct { addr: [4]u8, port: u16 } {
        return .{
            .addr = @bitCast(self.addr.addr),
            .port = std.mem.bigToNative(u16, self.addr.port),
        };
    }
};

/// GSO-aware sender: packs encrypted segments into a linear buffer, sends
/// with a single sendmsg + cmsg(UDP_SEGMENT) to let the kernel/NIC segment.
/// Buffer is capped at ~10 segments to stay under the kernel's EMSGSIZE limit
/// on veth interfaces (65KB total fails, ~15KB works).
pub const GSOSender = struct {
    pub const GSO_MAX_SIZE = 15000; // ~10 segments of 1456B each
    buf: [GSO_MAX_SIZE]u8 = undefined,
    used: usize = 0,
    segment_size: u16 = 0,
    sealed: bool = false,

    pub fn reset(self: *GSOSender) void {
        self.used = 0;
        self.segment_size = 0;
        self.sealed = false;
    }

    /// Append an encrypted segment to the GSO buffer.
    /// Enforces Linux UDP_SEGMENT length invariants: every non-final segment
    /// must match `segment_size`, and at most one shorter trailing segment may
    /// terminate the burst. Returns false when the caller must flush and reset.
    pub fn append(self: *GSOSender, data: []const u8) bool {
        if (data.len == 0 or data.len > self.buf.len or data.len > std.math.maxInt(u16)) return false;
        if (self.used + data.len > self.buf.len) return false;
        if (self.used > 0) {
            if (self.sealed or data.len > self.segment_size) return false;
            if (data.len < self.segment_size) {
                self.sealed = true;
            }
        } else {
            self.segment_size = @intCast(data.len);
        }
        @memcpy(self.buf[self.used..][0..data.len], data);
        self.used += data.len;
        return true;
    }

    pub const SendResult = struct {
        bytes_sent: usize,
        err: usize, // raw Linux errno (0 = success)
    };

    /// Send all segments with UDP GSO (single syscall).
    /// Returns bytes sent and errno for diagnostic purposes.
    pub fn sendGSO(self: *GSOSender, fd: posix.fd_t, dest_addr: [4]u8, dest_port: u16) SendResult {
        if (self.used == 0) return .{ .bytes_sent = 0, .err = 0 };

        var addr = posix.sockaddr.in{
            .family = linux.AF.INET,
            .port = std.mem.nativeToBig(u16, dest_port),
            .addr = @bitCast(dest_addr),
            .zero = @splat(0),
        };

        var iov = Iovec{
            .base = &self.buf,
            .len = self.used,
        };

        // Build cmsg with UDP_SEGMENT (u16 segment size)
        // CMSG_LEN(sizeof(u16)) = sizeof(Cmsghdr) + 2 = 18 (for cmsg_len field)
        // CMSG_SPACE(sizeof(u16)) = align_up(18, alignof(Cmsghdr)) = 24 (for msg_controllen)
        const CMSG_LEN_U16 = @sizeOf(Cmsghdr) + 2;
        const CMSG_SPACE_U16 = (CMSG_LEN_U16 + @alignOf(Cmsghdr) - 1) & ~(@as(usize, @alignOf(Cmsghdr)) - 1);

        var cmsg_buf: [CMSG_SPACE_U16]u8 align(@alignOf(Cmsghdr)) = @splat(0);
        const cmsg_hdr: *Cmsghdr = @ptrCast(@alignCast(&cmsg_buf));
        cmsg_hdr.len = CMSG_LEN_U16;
        cmsg_hdr.level = SOL_UDP;
        cmsg_hdr.type = UDP_SEGMENT;
        std.mem.writeInt(u16, cmsg_buf[@sizeOf(Cmsghdr)..][0..2], self.segment_size, native_endian);

        var hdr = Msghdr{
            .msg_name = @ptrCast(&addr),
            .msg_namelen = @sizeOf(posix.sockaddr.in),
            .msg_iov = @ptrCast(&iov),
            .msg_iovlen = 1,
            .msg_control = @ptrCast(&cmsg_buf),
            .msg_controllen = CMSG_SPACE_U16,
            .msg_flags = 0,
        };

        const rc = linux.syscall3(
            linux.SYS.sendmsg,
            @as(usize, @intCast(fd)),
            @intFromPtr(&hdr),
            @as(usize, linux.MSG.DONTWAIT),
        );

        const signed: isize = @bitCast(rc);
        if (signed < 0) {
            return .{ .bytes_sent = 0, .err = @as(usize, @bitCast(-signed)) };
        }
        return .{ .bytes_sent = @intCast(signed), .err = 0 };
    }
};

/// Zero-copy GSO sender: builds an iovec array pointing directly into pool
/// buffers (no memcpy). Supports up to 64 segments / 65535 bytes total.
/// When the buffer is full, the caller should sendGSO(), reset(), and continue.
pub const ZeroCopyGSOSender = struct {
    iovs: [64]Iovec = undefined,
    used: usize = 0,
    segment_size: u16 = 0,
    total_bytes: usize = 0,
    sealed: bool = false,

    pub fn reset(self: *ZeroCopyGSOSender) void {
        self.used = 0;
        self.segment_size = 0;
        self.total_bytes = 0;
        self.sealed = false;
    }

    /// Append a pointer to an encrypted segment (zero-copy — no memcpy).
    /// Returns false if appending would exceed 64 segments, GSO_MAX_SIZE bytes,
    /// or violate Linux UDP_SEGMENT length invariants (all non-final segments
    /// equal to `segment_size`, at most one trailing shorter segment).
    /// When full or mismatched, the caller should sendGSO(), reset(), and continue.
    pub const GSO_MAX_SIZE: usize = 15000;
    pub fn append(self: *ZeroCopyGSOSender, data: []const u8) bool {
        if (data.len == 0 or data.len > GSO_MAX_SIZE or data.len > std.math.maxInt(u16)) return false;
        if (self.used >= 64 or self.total_bytes + data.len > GSO_MAX_SIZE) return false;
        if (self.used > 0) {
            if (self.sealed or data.len > self.segment_size) return false;
            if (data.len < self.segment_size) {
                self.sealed = true;
            }
        } else {
            self.segment_size = @intCast(data.len);
        }
        self.iovs[self.used] = .{
            // sendmsg only reads from the buffer; the cast is safe.
            .base = @constCast(data.ptr),
            .len = data.len,
        };
        self.used += 1;
        self.total_bytes += data.len;
        return true;
    }

    pub const SendResult = struct {
        bytes_sent: usize,
        err: usize, // raw Linux errno (0 = success)
    };

    /// Send all segments with UDP GSO (single syscall, zero-copy from pool).
    pub fn sendGSO(self: *ZeroCopyGSOSender, fd: posix.fd_t, dest_addr: [4]u8, dest_port: u16) SendResult {
        if (self.used == 0) return .{ .bytes_sent = 0, .err = 0 };

        var addr = posix.sockaddr.in{
            .family = linux.AF.INET,
            .port = std.mem.nativeToBig(u16, dest_port),
            .addr = @bitCast(dest_addr),
            .zero = @splat(0),
        };

        // Build cmsg with UDP_SEGMENT when sending multiple segments.
        // A single segment needs no GSO cmsg and sends as a plain datagram.
        const CMSG_LEN_U16 = @sizeOf(Cmsghdr) + 2;
        const CMSG_SPACE_U16 = (CMSG_LEN_U16 + @alignOf(Cmsghdr) - 1) & ~(@as(usize, @alignOf(Cmsghdr)) - 1);

        var cmsg_buf: [CMSG_SPACE_U16]u8 align(@alignOf(Cmsghdr)) = @splat(0);
        const use_gso = self.used > 1;
        if (use_gso) {
            const cmsg_hdr: *Cmsghdr = @ptrCast(@alignCast(&cmsg_buf));
            cmsg_hdr.len = CMSG_LEN_U16;
            cmsg_hdr.level = SOL_UDP;
            cmsg_hdr.type = UDP_SEGMENT;
            std.mem.writeInt(u16, cmsg_buf[@sizeOf(Cmsghdr)..][0..2], self.segment_size, native_endian);
        }

        var hdr = Msghdr{
            .msg_name = @ptrCast(&addr),
            .msg_namelen = @sizeOf(posix.sockaddr.in),
            .msg_iov = @ptrCast(&self.iovs),
            .msg_iovlen = self.used,
            .msg_control = if (use_gso) @ptrCast(&cmsg_buf) else null,
            .msg_controllen = if (use_gso) CMSG_SPACE_U16 else 0,
            .msg_flags = 0,
        };

        const rc = linux.syscall3(
            linux.SYS.sendmsg,
            @as(usize, @intCast(fd)),
            @intFromPtr(&hdr),
            @as(usize, linux.MSG.DONTWAIT),
        );

        const signed: isize = @bitCast(rc);
        if (signed < 0) {
            return .{ .bytes_sent = 0, .err = @as(usize, @bitCast(-signed)) };
        }
        return .{ .bytes_sent = @intCast(signed), .err = 0 };
    }
};

// ─── Tests ───

test "ZeroCopyGSOSender.append enforces UDP_SEGMENT length invariants" {
    var gso = ZeroCopyGSOSender{};
    var big: [1400]u8 = @splat(0xAA);
    var small: [400]u8 = @splat(0xBB);
    var tiny: [100]u8 = @splat(0xCC);

    // Reject empty segment.
    try std.testing.expect(!gso.append(&.{}));
    try std.testing.expectEqual(@as(usize, 0), gso.used);

    // Equal-size segments append cleanly.
    try std.testing.expect(gso.append(&big));
    try std.testing.expect(gso.append(&big));
    try std.testing.expectEqual(@as(u16, 1400), gso.segment_size);
    try std.testing.expectEqual(@as(usize, 2), gso.used);
    try std.testing.expect(!gso.sealed);

    // One shorter trailing segment is permitted by UDP_SEGMENT, sealing the burst.
    try std.testing.expect(gso.append(&small));
    try std.testing.expect(gso.sealed);
    try std.testing.expectEqual(@as(usize, 3), gso.used);

    // Any subsequent segment (equal, shorter, or longer) must force a flush.
    try std.testing.expect(!gso.append(&big));
    try std.testing.expect(!gso.append(&small));
    try std.testing.expect(!gso.append(&tiny));

    // After reset, a shorter initial segment cannot be followed by a larger one.
    gso.reset();
    try std.testing.expect(!gso.sealed);
    try std.testing.expect(gso.append(&small));
    try std.testing.expectEqual(@as(u16, 400), gso.segment_size);
    try std.testing.expect(!gso.append(&big));
    try std.testing.expectEqual(@as(usize, 1), gso.used);

    // After reset, the larger segment starts a fresh burst cleanly.
    gso.reset();
    try std.testing.expect(gso.append(&big));
    try std.testing.expectEqual(@as(u16, 1400), gso.segment_size);
    try std.testing.expectEqual(@as(usize, 1), gso.used);
}

test "GSOSender.append enforces UDP_SEGMENT length invariants" {
    var gso = GSOSender{};
    var big: [1400]u8 = @splat(0x11);
    var small: [400]u8 = @splat(0x22);

    try std.testing.expect(!gso.append(&.{}));
    try std.testing.expect(gso.append(&small));
    try std.testing.expect(!gso.append(&big));
    gso.reset();
    try std.testing.expect(gso.append(&big));
    try std.testing.expect(gso.append(&small));
    try std.testing.expect(!gso.append(&big));
}

test "RelayBatchIo recvmmsg and sendmmsg roundtrip IPv4 loopback" {
    const Udp = @import("udp.zig");
    var a = Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0) catch return;
    defer a.close();
    var b = Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0) catch return;
    defer b.close();

    var io = try std.testing.allocator.create(RelayBatchIo);
    defer std.testing.allocator.destroy(io);
    io.initInPlace();

    const ep_b = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, b.port);
    try std.testing.expect(io.queueCopy(a.fd, "alpha", ep_b));
    try std.testing.expect(io.queueCopy(a.fd, "beta-payload", ep_b));
    io.flush(a.fd);

    const n = io.rx.recvBatch(b.fd);
    try std.testing.expectEqual(@as(usize, 2), n);
    try std.testing.expectEqualStrings("alpha", io.rx.getPacket(0));
    try std.testing.expectEqualStrings("beta-payload", io.rx.getPacket(1));
    const from0 = io.rx.getEndpoint(0);
    try std.testing.expect(from0.addr6 == null);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, from0.addr);
    try std.testing.expectEqual(a.port, from0.port);

    // Zero-copy echo back to A in one sendmmsg batch
    io.queueZeroCopy(b.fd, io.rx.getPacket(0), from0);
    io.queueZeroCopy(b.fd, io.rx.getPacket(1), io.rx.getEndpoint(1));
    io.flush(b.fd);

    const echoed = io.rx.recvBatch(a.fd);
    try std.testing.expectEqual(@as(usize, 2), echoed);
    try std.testing.expectEqualStrings("alpha", io.rx.getPacket(0));
    try std.testing.expectEqualStrings("beta-payload", io.rx.getPacket(1));
}
