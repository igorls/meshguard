const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;
const IoUring = linux.IoUring;
const Offload = @import("offload.zig");
const Udp = @import("udp.zig");

const UDP_RECV_USER_DATA: u64 = 0x1000_0000_0000_0000;
const UDP_SEND_USER_DATA: u64 = 0x2000_0000_0000_0000;
/// Completions the ring queues for its own waiting (`UdpRing.waitCompletions`).
const UDP_TIMEOUT_USER_DATA: u64 = 0x4000_0000_0000_0000;
const UDP_WAKE_USER_DATA: u64 = 0x8000_0000_0000_0000;
const UDP_SLOT_MASK: u64 = 0x0000_0000_0000_ffff;

const UDP_GRO = 104;
const SOL_UDP = 17;
// UDP_GRO cmsg payloads are emitted by the Linux kernel in native byte order.
const NATIVE_ENDIAN = builtin.target.cpu.arch.endian();
// posix.O is a packed flag struct on this Zig version; compute the raw bit for fcntl(F_SETFL).
const O_NONBLOCK_FLAG: usize = 1 << @bitOffsetOf(posix.O, "NONBLOCK");

const Cmsghdr = extern struct {
    len: usize,
    level: i32,
    type: i32,
};

/// Rings are created without SQPOLL. Its kernel thread polls the submission
/// queue for a second after every submission, so a node that sends or re-arms
/// a wait at least once a second keeps a core busy (measured: a full core for
/// an idle daemon) to save one syscall per batch.
fn initRing(entries: u16) !IoUring {
    return IoUring.init(entries, 0);
}

pub const UdpFallbackReason = enum {
    runtime_unavailable,
    init_failed,
};

pub const UdpPath = union(enum) {
    io_uring,
    poll_recvmsg: UdpFallbackReason,
};

pub fn selectUdpPath(runtime_available: bool, init_succeeded: bool) UdpPath {
    if (!runtime_available) return .{ .poll_recvmsg = .runtime_unavailable };
    if (!init_succeeded) return .{ .poll_recvmsg = .init_failed };
    return .io_uring;
}

/// TUN reader backed by io_uring.
/// Pre-submits N read SQEs and resubmits on each completion.
/// The caller processes completed reads identically to the poll()+read() path.
pub const TunRingReader = struct {
    /// Number of concurrent read SQEs in flight.
    pub const RING_DEPTH: u16 = 32;
    /// Max bytes per TUN read (virtio-net header + GSO super-packet).
    pub const BUF_SIZE: usize = Offload.VNET_HDR_LEN + 65535;

    /// Per-slot read buffer. Each outstanding SQE gets its own buffer.
    pub const ReadSlot = struct {
        buf: [BUF_SIZE]u8 align(@alignOf(Offload.VirtioNetHdr)) = undefined,
    };

    // --- Fields (must all come first) ---
    ring: IoUring,
    slots: [RING_DEPTH]ReadSlot,

    /// Initialize the io_uring and pre-submit read SQEs for the TUN fd.
    pub fn init(tun_fd: posix.fd_t) !TunRingReader {
        var self = TunRingReader{
            .ring = try initRing(RING_DEPTH),
            .slots = undefined,
        };

        // Pre-submit RING_DEPTH read SQEs
        for (0..RING_DEPTH) |i| {
            _ = try self.ring.read(
                @intCast(i), // user_data = slot index
                tun_fd,
                .{ .buffer = &self.slots[i].buf },
                // offset must be maxInt(u64) for non-seekable fds (TUN device)
                std.math.maxInt(u64),
            );
        }
        _ = try self.ring.submit();

        return self;
    }

    /// Resubmit a read SQE for a completed slot.
    pub fn resubmit(self: *TunRingReader, slot: u32, tun_fd: posix.fd_t) !void {
        _ = try self.ring.read(
            slot, // user_data = slot index
            tun_fd,
            .{ .buffer = &self.slots[slot].buf },
            std.math.maxInt(u64),
        );
        _ = try self.ring.submit();
    }

    /// Wait for and return completed reads.
    /// Returns the number of completions copied into `cqes`.
    /// Blocks until at least `wait_nr` completions are available.
    pub fn waitCompletions(
        self: *TunRingReader,
        cqes: []linux.io_uring_cqe,
        wait_nr: u32,
    ) !u32 {
        return try self.ring.copy_cqes(cqes, wait_nr);
    }

    /// Get the buffer data for a completed read CQE.
    /// Returns null if the CQE indicates an error.
    pub fn getReadData(self: *TunRingReader, cqe: linux.io_uring_cqe) ?[]u8 {
        if (cqe.res <= 0) return null;
        const slot: u32 = @intCast(cqe.user_data);
        const len: usize = @intCast(cqe.res);
        return self.slots[slot].buf[0..len];
    }

    pub fn deinit(self: *TunRingReader) void {
        self.ring.deinit();
    }
};

/// UDP receive/send event loop backed by io_uring.
/// Keeps receive SQEs in flight and uses registered fixed buffers when the
/// kernel/container permits it. The event loop blocks in `waitCompletions`
/// rather than polling an empty ring. UDP payload buffers are stable for the lifetime of the ring (until
/// deinit), so callers can process completions without a copy.
pub const UdpRing = struct {
    pub const RECV_DEPTH: u16 = 32;
    pub const SEND_DEPTH: u16 = 32;
    // Keep spare SQEs beyond recv+send slots for completions/resubmits during bursts.
    pub const RING_DEPTH: u16 = 128;
    pub const RECV_BUF_SIZE: usize = 65536;
    /// Fits the largest current relay datagram: 67-byte RelayData header + 2048-byte payload.
    pub const SEND_BUF_SIZE: usize = 2115;

    pub const RecvCompletion = struct {
        data: []const u8,
        sender_addr: [4]u8,
        sender_port: u16,
        segment_size: u16,
        slot: u16,
    };

    const RecvSlot = struct {
        buf: [RECV_BUF_SIZE]u8 = undefined,
        cmsg_buf: [128]u8 align(@alignOf(Cmsghdr)) = undefined,
        addr: posix.sockaddr.in = undefined,
        iov: posix.iovec = undefined,
        msg: linux.msghdr = undefined,

        fn setup(self: *RecvSlot) void {
            self.addr = std.mem.zeroes(posix.sockaddr.in);
            self.iov = .{ .base = &self.buf, .len = self.buf.len };
            @memset(&self.cmsg_buf, 0);
            self.msg = .{
                .name = @ptrCast(&self.addr),
                .namelen = @sizeOf(posix.sockaddr.in),
                .iov = @ptrCast(&self.iov),
                .iovlen = 1,
                .control = @ptrCast(&self.cmsg_buf),
                .controllen = self.cmsg_buf.len,
                .flags = 0,
            };
        }

        fn resetForRecv(self: *RecvSlot) void {
            self.addr = std.mem.zeroes(posix.sockaddr.in);
            self.iov.len = self.buf.len;
            @memset(&self.cmsg_buf, 0);
            self.msg.namelen = @sizeOf(posix.sockaddr.in);
            self.msg.controllen = self.cmsg_buf.len;
            self.msg.flags = 0;
        }

        fn segmentSize(self: *const RecvSlot) u16 {
            if (self.msg.controllen == 0) return 0;
            var offset: usize = 0;
            while (offset + @sizeOf(Cmsghdr) <= self.msg.controllen) {
                const cmsg: *const Cmsghdr = @ptrCast(@alignCast(&self.cmsg_buf[offset]));
                if (cmsg.len < @sizeOf(Cmsghdr)) break;
                if (cmsg.level == SOL_UDP and cmsg.type == UDP_GRO) {
                    const data_offset = offset + @sizeOf(Cmsghdr);
                    if (data_offset + 2 <= self.msg.controllen) {
                        return std.mem.readInt(u16, self.cmsg_buf[data_offset..][0..2], NATIVE_ENDIAN);
                    }
                    break;
                }
                const aligned_len = (cmsg.len + @alignOf(Cmsghdr) - 1) & ~(@as(usize, @alignOf(Cmsghdr)) - 1);
                offset += aligned_len;
            }
            return 0;
        }
    };

    const SendSlot = struct {
        buf: [SEND_BUF_SIZE]u8 = undefined,
        addr: posix.sockaddr.in = undefined,
        iov: posix.iovec_const = undefined,
        msg: linux.msghdr_const = undefined,
        busy: bool = false,

        fn setup(self: *SendSlot) void {
            self.addr = std.mem.zeroes(posix.sockaddr.in);
            self.iov = .{ .base = &self.buf, .len = 0 };
            self.msg = .{
                .name = @ptrCast(&self.addr),
                .namelen = @sizeOf(posix.sockaddr.in),
                .iov = @ptrCast(&self.iov),
                .iovlen = 1,
                .control = null,
                .controllen = 0,
                .flags = 0,
            };
            self.busy = false;
        }
    };

    ring: IoUring,
    recv_slots: [RECV_DEPTH]RecvSlot,
    send_slots: [SEND_DEPTH]SendSlot,
    registered_iovecs: [RECV_DEPTH + SEND_DEPTH]linux.iovec,
    fd: posix.fd_t,
    original_status_flags: ?usize,
    registered_buffers: bool,
    /// The wait's own timeout and wake-up poll, while in the ring.
    timeout_armed: bool,
    timeout_ts: linux.kernel_timespec,
    wake_armed: bool,

    pub fn init(self: *UdpRing, fd: posix.fd_t) !void {
        self.* = UdpRing{
            .ring = try initRing(RING_DEPTH),
            .recv_slots = undefined,
            .send_slots = undefined,
            .registered_iovecs = undefined,
            .fd = fd,
            .original_status_flags = null,
            .registered_buffers = false,
            .timeout_armed = false,
            .timeout_ts = .{ .sec = 0, .nsec = 0 },
            .wake_armed = false,
        };
        errdefer {
            self.restoreFdFlags();
            self.ring.deinit();
        }

        const raw_flags = posix.system.fcntl(fd, posix.F.GETFL, @as(usize, 0));
        switch (posix.errno(raw_flags)) {
            .SUCCESS => {
                const flags: usize = @intCast(raw_flags);
                self.original_status_flags = flags;
                if ((flags & O_NONBLOCK_FLAG) != 0) {
                    // Blocking fds let io_uring arm async socket receive instead of completing
                    // immediately with EAGAIN on every pre-submitted recvmsg SQE. The saved
                    // original flags are restored by restoreFdFlags() during cleanup.
                    const set_rc = posix.system.fcntl(fd, posix.F.SETFL, flags & ~O_NONBLOCK_FLAG);
                    switch (posix.errno(set_rc)) {
                        .SUCCESS => {},
                        else => |err| return posix.unexpectedErrno(err),
                    }
                }
            },
            else => |err| return posix.unexpectedErrno(err),
        }

        for (0..RECV_DEPTH) |i| {
            self.recv_slots[i].setup();
            self.registered_iovecs[i] = .{
                .base = &self.recv_slots[i].buf,
                .len = self.recv_slots[i].buf.len,
            };
        }
        for (0..SEND_DEPTH) |i| {
            self.send_slots[i].setup();
            self.registered_iovecs[RECV_DEPTH + i] = .{
                .base = &self.send_slots[i].buf,
                .len = self.send_slots[i].buf.len,
            };
        }

        if (self.ring.register_buffers(&self.registered_iovecs)) |_| {
            self.registered_buffers = true;
        } else |_| {
            // Registration can fail in containers with low memlock limits; the ring still works,
            // just without fixed/pinned buffers.
        }

        for (0..RECV_DEPTH) |i| {
            try self.submitRecv(@intCast(i), fd);
        }
        _ = try self.ring.submit();
    }

    fn submitRecv(self: *UdpRing, slot: u16, fd: posix.fd_t) !void {
        self.recv_slots[slot].resetForRecv();
        _ = try self.ring.recvmsg(UDP_RECV_USER_DATA | slot, fd, &self.recv_slots[slot].msg, 0);
    }

    pub fn resubmitRecv(self: *UdpRing, slot: u16, fd: posix.fd_t) !void {
        try self.submitRecv(slot, fd);
        _ = try self.ring.submit();
    }

    pub fn copyCompletions(
        self: *UdpRing,
        cqes: []linux.io_uring_cqe,
        wait_nr: u32,
    ) !u32 {
        return try self.ring.copy_cqes(cqes, wait_nr);
    }

    /// Waits until at least one completion is ready, `timeout_ns` passes, or
    /// `wake_fd` (-1 for none) becomes readable, so an idle loop sleeps in the
    /// kernel instead of spinning. Returns the number of completions copied;
    /// pass each to `noteWaitCompletion` first.
    pub fn waitCompletions(
        self: *UdpRing,
        cqes: []linux.io_uring_cqe,
        timeout_ns: u64,
        wake_fd: posix.fd_t,
    ) !u32 {
        const ready = try self.ring.copy_cqes(cqes, 0);
        if (ready > 0) return ready;
        if (!self.timeout_armed) {
            self.timeout_ts = .{
                .sec = @intCast(timeout_ns / std.time.ns_per_s),
                .nsec = @intCast(timeout_ns % std.time.ns_per_s),
            };
            // count 1: the timeout also completes with the next other completion,
            // so it never outlives the wait that armed it.
            _ = try self.ring.timeout(UDP_TIMEOUT_USER_DATA, &self.timeout_ts, 1, 0);
            self.timeout_armed = true;
        }
        if (wake_fd >= 0 and !self.wake_armed) {
            _ = try self.ring.poll_add(UDP_WAKE_USER_DATA, wake_fd, linux.POLL.IN);
            self.wake_armed = true;
        }
        _ = try self.ring.submit_and_wait(1);
        return try self.ring.copy_cqes(cqes, 0);
    }

    /// True (and forgets it) when `cqe` is the wait's own timeout or wake-up.
    pub fn noteWaitCompletion(self: *UdpRing, cqe: linux.io_uring_cqe) bool {
        if (cqe.user_data == UDP_TIMEOUT_USER_DATA) {
            self.timeout_armed = false;
            return true;
        }
        if (cqe.user_data == UDP_WAKE_USER_DATA) {
            self.wake_armed = false;
            return true;
        }
        return false;
    }

    pub fn recvSlotFromUserData(user_data: u64) ?u16 {
        if ((user_data & UDP_RECV_USER_DATA) == 0) return null;
        const slot: u16 = @intCast(user_data & UDP_SLOT_MASK);
        if (slot >= RECV_DEPTH) return null;
        return slot;
    }

    pub fn recvCompletion(self: *UdpRing, cqe: linux.io_uring_cqe) ?RecvCompletion {
        const slot = recvSlotFromUserData(cqe.user_data) orelse return null;
        if (cqe.res <= 0) return null;
        const len: usize = @intCast(cqe.res);
        const recv_slot = &self.recv_slots[slot];
        return .{
            .data = recv_slot.buf[0..len],
            .sender_addr = @bitCast(recv_slot.addr.addr),
            .sender_port = std.mem.bigToNative(u16, recv_slot.addr.port),
            .segment_size = recv_slot.segmentSize(),
            .slot = slot,
        };
    }

    pub fn noteSendCompletion(self: *UdpRing, cqe: linux.io_uring_cqe) void {
        if ((cqe.user_data & UDP_SEND_USER_DATA) == 0) return;
        const slot: u16 = @intCast(cqe.user_data & UDP_SLOT_MASK);
        if (slot < SEND_DEPTH) self.send_slots[slot].busy = false;
    }

    /// Queue a UDP datagram through IORING_OP_SENDMSG. The payload is copied
    /// into a registered ring-owned slot so the caller's buffer may go out of
    /// scope immediately after this function returns.
    /// Returns error.ExceedsSendBufferSize when `data.len` is greater than SEND_BUF_SIZE.
    pub fn sendTo(self: *UdpRing, fd: posix.fd_t, data: []const u8, dest_addr: [4]u8, dest_port: u16) !bool {
        if (data.len > SEND_BUF_SIZE) return error.ExceedsSendBufferSize;

        for (0..SEND_DEPTH) |i| {
            if (self.send_slots[i].busy) continue;
            var slot = &self.send_slots[i];
            @memcpy(slot.buf[0..data.len], data);
            slot.addr = .{
                .family = linux.AF.INET,
                .port = std.mem.nativeToBig(u16, dest_port),
                .addr = @bitCast(dest_addr),
                .zero = @splat(0),
            };
            slot.iov = .{ .base = &slot.buf, .len = data.len };
            slot.msg.namelen = @sizeOf(posix.sockaddr.in);
            slot.busy = true;
            _ = try self.ring.sendmsg(UDP_SEND_USER_DATA | @as(u64, @intCast(i)), fd, &slot.msg, 0);
            _ = try self.ring.submit();
            return true;
        }

        return false;
    }

    pub fn deinit(self: *UdpRing) void {
        if (self.registered_buffers) {
            self.ring.unregister_buffers() catch {};
        }
        self.restoreFdFlags();
        self.ring.deinit();
    }

    fn restoreFdFlags(self: *UdpRing) void {
        if (self.original_status_flags) |flags| {
            _ = posix.system.fcntl(self.fd, posix.F.SETFL, flags);
            self.original_status_flags = null;
        }
    }
};

/// Check whether the UDP io_uring path should be attempted. This is intentionally
/// independent from the TUN-reader gate: UDP sockets can use recvmsg/sendmsg rings
/// even while TUN character-device reads remain disabled pending validation.
///
/// The ring path waits with IORING_OP_TIMEOUT (Linux 5.4). On older kernels
/// that still create rings, the timeout would complete at once with -EINVAL
/// and the loop would spin re-arming it (and before 5.3 recvmsg fails the same
/// way), so the gate submits a 1 ns timeout and requires it to expire. Kernels
/// that pass also have recvmsg, sendmsg and poll, which are older.
pub fn isUdpRingAvailable() bool {
    if (builtin.target.os.tag != .linux) return false;
    var ring = initRing(8) catch return false;
    defer ring.deinit();
    return timeoutExpires(&ring);
}

fn timeoutExpires(ring: *IoUring) bool {
    const ts: linux.kernel_timespec = .{ .sec = 0, .nsec = 1 };
    _ = ring.timeout(0, &ts, 0, 0) catch return false;
    _ = ring.submit_and_wait(1) catch return false;
    var cqes: [1]linux.io_uring_cqe = undefined;
    const n = ring.copy_cqes(&cqes, 0) catch return false;
    return n == 1 and cqes[0].err() == .TIME;
}

/// Check if io_uring is available AND compatible with TUN devices.
pub fn isTunReaderAvailable() bool {
    // TUN character devices (tun_chr_read_iter) still need bare-metal validation:
    // reads have failed silently or returned errors in LXC containers. Keep the
    // reader code preserved, but do not let that disable the UDP ring path.
    return false;
}

pub fn tunReaderUnavailableReason() []const u8 {
    return "disabled pending bare-metal TUN read validation";
}

/// Back-compat alias for older call sites; prefer the split gates above.
pub fn isAvailable() bool {
    return isTunReaderAvailable();
}

test "UdpRing parses UDP_GRO cmsg segment size" {
    var slot = UdpRing.RecvSlot{};
    slot.setup();

    const cmsg_len = @sizeOf(Cmsghdr) + @sizeOf(u16);
    const cmsg_space = (cmsg_len + @alignOf(Cmsghdr) - 1) & ~(@as(usize, @alignOf(Cmsghdr)) - 1);
    const hdr: *Cmsghdr = @ptrCast(@alignCast(&slot.cmsg_buf));
    hdr.* = .{
        .len = cmsg_len,
        .level = SOL_UDP,
        .type = UDP_GRO,
    };
    std.mem.writeInt(u16, slot.cmsg_buf[@sizeOf(Cmsghdr)..][0..2], 1440, NATIVE_ENDIAN);
    slot.msg.controllen = cmsg_space;

    try std.testing.expectEqual(@as(u16, 1440), slot.segmentSize());
}

test "io_uring UDP and TUN availability gates are independent" {
    switch (selectUdpPath(false, true)) {
        .poll_recvmsg => |reason| try std.testing.expectEqual(UdpFallbackReason.runtime_unavailable, reason),
        .io_uring => return error.TestUnexpectedResult,
    }
    switch (selectUdpPath(true, false)) {
        .poll_recvmsg => |reason| try std.testing.expectEqual(UdpFallbackReason.init_failed, reason),
        .io_uring => return error.TestUnexpectedResult,
    }
    switch (selectUdpPath(true, true)) {
        .io_uring => {},
        .poll_recvmsg => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!isTunReaderAvailable());
    _ = isUdpRingAvailable();
}

test "UdpRing receives loopback datagram when runtime available" {
    if (!isUdpRingAvailable()) return;

    var rx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer rx.close();
    var tx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer tx.close();

    var ring: UdpRing = undefined;
    // Match production fallback behavior when socket-specific ring setup is blocked.
    ring.init(rx.fd) catch return;
    defer ring.deinit();

    const payload = "meshguard-udp-ring-probe";
    try std.testing.expectEqual(payload.len, try tx.sendTo(payload, .{ 127, 0, 0, 1 }, rx.port));

    var cqes: [UdpRing.RECV_DEPTH + UdpRing.SEND_DEPTH]linux.io_uring_cqe = undefined;
    var attempts: usize = 0;
    while (attempts < 100) : (attempts += 1) {
        const n = ring.copyCompletions(&cqes, 0) catch 0;
        for (cqes[0..n]) |cqe| {
            ring.noteSendCompletion(cqe);
            const recv = ring.recvCompletion(cqe) orelse {
                if (UdpRing.recvSlotFromUserData(cqe.user_data)) |slot| {
                    ring.resubmitRecv(slot, rx.fd) catch {};
                }
                continue;
            };
            try std.testing.expectEqualSlices(u8, payload, recv.data);
            try std.testing.expectEqualSlices(u8, &[_]u8{ 127, 0, 0, 1 }, &recv.sender_addr);
            try std.testing.expect(recv.sender_port != 0);
            try ring.resubmitRecv(recv.slot, rx.fd);
            return;
        }
        _ = linux.nanosleep(&.{ .sec = 0, .nsec = std.time.ns_per_ms }, null);
    }

    return error.UdpRingProbeTimedOut;
}

test "the ring gate requires timeouts that expire" {
    if (builtin.target.os.tag != .linux) return;
    var ring = initRing(8) catch return;
    defer ring.deinit();
    // Every kernel this runs on in CI has IORING_OP_TIMEOUT; the gate must agree.
    try std.testing.expect(timeoutExpires(&ring));
    try std.testing.expect(isUdpRingAvailable());
}

test "UdpRing waits in the kernel until a datagram or its timeout" {
    if (!isUdpRingAvailable()) return;

    var rx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer rx.close();
    var tx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer tx.close();

    var ring: UdpRing = undefined;
    ring.init(rx.fd) catch return;
    defer ring.deinit();

    var cqes: [UdpRing.RECV_DEPTH + UdpRing.SEND_DEPTH + 2]linux.io_uring_cqe = undefined;

    // Nothing arrives: the wait returns only the timeout, after it elapsed.
    var start: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &start);
    const idle = try ring.waitCompletions(&cqes, 30 * std.time.ns_per_ms, -1);
    var end: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &end);
    const elapsed_ns = (end.sec - start.sec) * std.time.ns_per_s + (end.nsec - start.nsec);
    try std.testing.expect(elapsed_ns >= 25 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u32, 1), idle);
    try std.testing.expect(ring.noteWaitCompletion(cqes[0]));
    try std.testing.expect(!ring.timeout_armed);

    // A datagram ends the wait long before its timeout.
    const payload = "meshguard-udp-ring-wait";
    try std.testing.expectEqual(payload.len, try tx.sendTo(payload, .{ 127, 0, 0, 1 }, rx.port));
    var received = false;
    var waits: usize = 0;
    while (!received and waits < 4) : (waits += 1) {
        const n = try ring.waitCompletions(&cqes, 5 * std.time.ns_per_s, -1);
        for (cqes[0..n]) |cqe| {
            if (ring.noteWaitCompletion(cqe)) continue;
            const recv = ring.recvCompletion(cqe) orelse continue;
            try std.testing.expectEqualSlices(u8, payload, recv.data);
            received = true;
        }
    }
    try std.testing.expect(received);
}

test "UdpRing wakes when the wake descriptor becomes readable" {
    if (!isUdpRingAvailable()) return;

    var rx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer rx.close();
    var wake = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer wake.close();
    var tx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer tx.close();

    var ring: UdpRing = undefined;
    ring.init(rx.fd) catch return;
    defer ring.deinit();

    _ = try tx.sendTo("wake", .{ 127, 0, 0, 1 }, wake.port);
    var cqes: [UdpRing.RECV_DEPTH + UdpRing.SEND_DEPTH + 2]linux.io_uring_cqe = undefined;
    var woke = false;
    var waits: usize = 0;
    while (!woke and waits < 4) : (waits += 1) {
        const n = try ring.waitCompletions(&cqes, 5 * std.time.ns_per_s, wake.fd);
        for (cqes[0..n]) |cqe| {
            if (cqe.user_data == UDP_WAKE_USER_DATA) woke = true;
            _ = ring.noteWaitCompletion(cqe);
        }
    }
    try std.testing.expect(woke);
    try std.testing.expect(!ring.wake_armed);
}
