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
const UDP_POLL_USER_DATA: u64 = 0x0800_0000_0000_0000;
const UDP_SLOT_MASK: u64 = 0x0000_0000_0000_ffff;
const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << @backingInt(linux.IOSQE_BIT.CQE_SKIP_SUCCESS);

const UDP_GRO = 104;
const SOL_UDP = 17;
// UDP_GRO cmsg payloads are emitted by the Linux kernel in native byte order.
const NATIVE_ENDIAN = builtin.target.cpu.arch.endian();
// posix.O is a packed flag struct on this Zig version; used in tests to verify O_NONBLOCK preservation.
const O_NONBLOCK_FLAG: usize = 1 << @bitOffsetOf(posix.O, "NONBLOCK");

const Cmsghdr = extern struct {
    len: usize,
    level: i32,
    type: i32,
};

/// Rings are created without SQPOLL (its kernel poller burns a full core on
/// idle daemons). Prefer SINGLE_ISSUER + COOP_TASKRUN + DEFER_TASKRUN on Linux
/// 6.1+ to eliminate inter-core task_work IPIs, gracefully falling back on
/// older kernels.
fn initRing(entries: u16) !IoUring {
    const flag_candidates = [_]u32{
        linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_COOP_TASKRUN | linux.IORING_SETUP_DEFER_TASKRUN,
        linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_COOP_TASKRUN,
        linux.IORING_SETUP_COOP_TASKRUN,
        0,
    };
    var last_err: anyerror = error.Unexpected;
    for (flag_candidates) |flags| {
        if (IoUring.init(entries, flags)) |ring| {
            return ring;
        } else |err| {
            last_err = err;
        }
    }
    return last_err;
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

    /// Queue a read SQE for a completed slot without submitting immediately.
    pub fn queueRead(self: *TunRingReader, slot: u32, tun_fd: posix.fd_t) !void {
        _ = try self.ring.read(
            slot, // user_data = slot index
            tun_fd,
            .{ .buffer = &self.slots[slot].buf },
            std.math.maxInt(u64),
        );
    }

    /// Submit all queued read SQEs in a single syscall.
    pub fn submitQueued(self: *TunRingReader) !u32 {
        return try self.ring.submit();
    }

    /// Resubmit a read SQE for a completed slot.
    pub fn resubmit(self: *TunRingReader, slot: u32, tun_fd: posix.fd_t) !void {
        try self.queueRead(slot, tun_fd);
        _ = try self.submitQueued();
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
///
/// Preserves O_NONBLOCK on the UDP socket at all times and arms a single
/// IORING_OP_POLL_ADD when idle instead of pre-submitting 32 blocking recvmsg
/// SQEs (which previously spawned iou-wrk kernel worker threads and caused
/// severe socket spinlock contention). When the socket becomes readable,
/// `drainRecv` submits a batched burst of MSG_DONTWAIT recvmsg SQEs in a
/// single `io_uring_enter` syscall — zero iou-wrk threads and zero per-CQE
/// submissions.
pub const UdpRing = struct {
    pub const RECV_DEPTH: u16 = 32;
    pub const SEND_DEPTH: u16 = 32;
    // Keep spare SQEs beyond recv+send slots for polls/timeouts/batches during bursts.
    pub const RING_DEPTH: u16 = 128;
    pub const RECV_BUF_SIZE: usize = 65536;
    /// Fits the largest current relay datagram: 67-byte RelayData header + 2048-byte payload.
    pub const SEND_BUF_SIZE: usize = 2115;

    const MIN_RECV_BATCH: u16 = 2;
    const MAX_RECV_BATCH: u16 = 16;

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
            // Must zero cmsg_buf before each recvmsg so stale UDP_GRO cmsg
            // metadata never bleeds into the next datagram.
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
    registered_buffers: bool,
    /// The wait's own socket poll, timeout, and wake-up poll, while armed in the ring.
    udp_poll_armed: bool,
    /// True when the kernel supports linked POLL_ADD (IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS)
    /// -> RECVMSG(slot 0, MSG_DONTWAIT), receiving single packets in 1 io_uring_enter syscall.
    linked_recv_supported: bool,
    /// True while a linked POLL_ADD -> RECVMSG(slot 0) pair is currently armed.
    linked_recv_armed: bool,
    timeout_armed: bool,
    timeout_ts: linux.kernel_timespec,
    wake_armed: bool,
    /// Bitmask of recv slots currently in flight in the ring.
    recv_in_flight: u32,
    /// Adaptive MSG_DONTWAIT recvmsg batch size (ramps 2 -> 4 -> 8 -> 16 under load).
    recv_batch_size: u16,
    /// True when the previous drainRecv filled its batch without hitting EAGAIN.
    udp_more_data: bool,

    fn probeLinkedCqeSkip(ring: *IoUring) bool {
        const sqe0 = ring.nop(0xDEAD_0001) catch return false;
        sqe0.flags |= linux.IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS;
        _ = ring.nop(0xDEAD_0002) catch return false;
        _ = ring.submit_and_wait(1) catch return false;

        var cqes: [4]linux.io_uring_cqe = undefined;
        const n = ring.copy_cqes(&cqes, 0) catch return false;
        var saw_first = false;
        var saw_second_ok = false;
        var saw_second = false;
        for (cqes[0..n]) |cqe| {
            if (cqe.user_data == 0xDEAD_0001) saw_first = true;
            if (cqe.user_data == 0xDEAD_0002) {
                saw_second = true;
                saw_second_ok = (cqe.res == 0);
            }
        }
        // On kernels < 5.17 where CQE_SKIP_SUCCESS returns -EINVAL on sqe0, drain the
        // canceled sqe1 CQE so the ring starts completely clean.
        if (saw_first and !saw_second) {
            _ = ring.copy_cqes(&cqes, 1) catch {};
        }
        return !saw_first and saw_second_ok;
    }

    pub fn init(self: *UdpRing, fd: posix.fd_t) !void {
        self.* = UdpRing{
            .ring = try initRing(RING_DEPTH),
            .recv_slots = undefined,
            .send_slots = undefined,
            .registered_iovecs = undefined,
            .fd = fd,
            .registered_buffers = false,
            .udp_poll_armed = false,
            .linked_recv_supported = false,
            .linked_recv_armed = false,
            .timeout_armed = false,
            .timeout_ts = .{ .sec = 0, .nsec = 0 },
            .wake_armed = false,
            .recv_in_flight = 0,
            .recv_batch_size = MIN_RECV_BATCH,
            .udp_more_data = false,
        };
        errdefer self.ring.deinit();

        self.linked_recv_supported = probeLinkedCqeSkip(&self.ring);

        // Keep fd's O_NONBLOCK flag intact: we use single-SQE POLL_ADD to sleep
        // and batched MSG_DONTWAIT recvmsg to drain, completely avoiding iou-wrk
        // blocking worker threads and socket spinlock storms.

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
    }

    /// Queue a non-blocking MSG_DONTWAIT recvmsg SQE for `slot` WITHOUT calling
    /// `submit()`. Pair with `submitQueued()` to amortize submission across a batch.
    pub fn queueRecv(self: *UdpRing, slot: u16, fd: posix.fd_t) !void {
        self.recv_slots[slot].resetForRecv();
        _ = try self.ring.recvmsg(
            UDP_RECV_USER_DATA | slot,
            fd,
            &self.recv_slots[slot].msg,
            linux.MSG.DONTWAIT,
        );
        self.recv_in_flight |= @as(u32, 1) << @intCast(slot);
    }

    /// Submit all queued SQEs and flush deferred task_work in a single io_uring_enter.
    pub fn submitQueued(self: *UdpRing) !u32 {
        const to_submit = self.ring.flush_sq();
        if (to_submit == 0) return 0;
        var flags: u32 = linux.IORING_ENTER_GETEVENTS;
        if ((self.ring.flags & linux.IORING_SETUP_SQPOLL) != 0) {
            _ = self.ring.sq_ring_needs_enter(&flags);
        }
        return try self.ring.enter(to_submit, 0, flags);
    }

    /// Queue and immediately submit a single recvmsg SQE (prefer `queueRecv` +
    /// `submitQueued` or `drainRecv` on hot paths).
    pub fn resubmitRecv(self: *UdpRing, slot: u16, fd: posix.fd_t) !void {
        try self.queueRecv(slot, fd);
        _ = try self.submitQueued();
    }

    /// True if the last `drainRecv` batch filled completely without hitting EAGAIN,
    /// indicating the caller can call `drainRecv` again immediately without sleeping.
    pub fn hasMoreRecv(self: *const UdpRing) bool {
        return self.udp_more_data;
    }

    /// Arm UDP socket readiness wait. On Linux 5.17+ links POLL_ADD (with
    /// IOSQE_CQE_SKIP_SUCCESS) directly to a non-blocking RECVMSG(slot 0) so
    /// single low-PPS packets (e.g. ICMP ping) arrive in ONE io_uring_enter
    /// syscall with zero iou-wrk threads. Falls back to unlinked POLL_ADD on
    /// older kernels.
    fn armUdpWait(self: *UdpRing) !void {
        if (self.udp_poll_armed) return;
        if (self.linked_recv_supported and (self.recv_in_flight & 1) == 0) {
            const poll_sqe = try self.ring.poll_add(
                UDP_POLL_USER_DATA,
                self.fd,
                linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP,
            );
            poll_sqe.flags |= linux.IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS;
            try self.queueRecv(0, self.fd);
            self.udp_poll_armed = true;
            self.linked_recv_armed = true;
        } else {
            _ = try self.ring.poll_add(
                UDP_POLL_USER_DATA,
                self.fd,
                linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP,
            );
            self.udp_poll_armed = true;
            self.linked_recv_armed = false;
        }
    }

    /// Submit a single batched burst of MSG_DONTWAIT recvmsg SQEs and collect all
    /// completed datagrams into `cqes`. Filters internal EAGAIN and poll CQEs while
    /// preserving any wake/timeout/send completions.
    pub fn drainRecv(self: *UdpRing, cqes: []linux.io_uring_cqe) !u32 {
        return self.drainRecvWithSkip(cqes, 0);
    }

    fn drainRecvWithSkip(self: *UdpRing, cqes: []linux.io_uring_cqe, skip_mask: u32) !u32 {
        if (cqes.len == 0) return 0;
        const limit: u16 = @intCast(@min(cqes.len, @as(usize, self.recv_batch_size)));
        var queued: u16 = 0;
        var slot: u16 = 0;
        while (slot < RECV_DEPTH and queued < limit) : (slot += 1) {
            const bit: u32 = @as(u32, 1) << @intCast(slot);
            if (((self.recv_in_flight | skip_mask) & bit) != 0) continue;
            try self.queueRecv(slot, self.fd);
            queued += 1;
        }
        if (queued == 0) {
            self.udp_more_data = false;
            return 0;
        }

        // Single batched io_uring_enter submits all non-blocking recvmsg SQEs and
        // completes them inline without spawning iou-wrk kernel threads.
        _ = try self.submitQueued();

        var raw: [RECV_DEPTH + SEND_DEPTH + 4]linux.io_uring_cqe = undefined;
        var out_n: u32 = 0;
        var got_data: u16 = 0;
        var hit_eagain = false;

        while (true) {
            const n = try self.ring.copy_cqes(&raw, 0);
            if (n == 0) break;
            for (raw[0..n]) |cqe| {
                if (cqe.user_data == UDP_POLL_USER_DATA) {
                    self.udp_poll_armed = false;
                    if (self.linked_recv_armed) self.linked_recv_armed = false;
                    continue;
                }
                if (cqe.user_data == UDP_TIMEOUT_USER_DATA and cqe.err() != .TIME) {
                    self.timeout_armed = false;
                    continue;
                }
                if (recvSlotFromUserData(cqe.user_data)) |rslot| {
                    self.recv_in_flight &= ~(@as(u32, 1) << @intCast(rslot));
                    if (rslot == 0 and self.linked_recv_armed) {
                        self.linked_recv_armed = false;
                        self.udp_poll_armed = false;
                    }
                    if (cqe.res > 0) {
                        got_data += 1;
                        if (out_n < cqes.len) {
                            cqes[out_n] = cqe;
                            out_n += 1;
                        }
                    } else {
                        hit_eagain = true;
                    }
                    continue;
                }
                if (out_n < cqes.len) {
                    cqes[out_n] = cqe;
                    out_n += 1;
                } else {
                    _ = self.noteWaitCompletion(cqe);
                    self.noteSendCompletion(cqe);
                }
            }
        }

        if (hit_eagain or got_data < queued) {
            self.udp_more_data = false;
            self.recv_batch_size = MIN_RECV_BATCH;
        } else {
            self.udp_more_data = true;
            self.recv_batch_size = @min(self.recv_batch_size * 2, MAX_RECV_BATCH);
        }

        return out_n;
    }

    pub fn copyCompletions(
        self: *UdpRing,
        cqes: []linux.io_uring_cqe,
        wait_nr: u32,
    ) !u32 {
        if (wait_nr == 0 and (self.ring.flags & linux.IORING_SETUP_DEFER_TASKRUN) != 0 and self.ring.cq_ready() == 0) {
            _ = self.ring.enter(0, 0, linux.IORING_ENTER_GETEVENTS) catch {};
        }
        const n = try self.ring.copy_cqes(cqes, wait_nr);
        for (cqes[0..n]) |cqe| {
            if (recvSlotFromUserData(cqe.user_data)) |rslot| {
                self.recv_in_flight &= ~(@as(u32, 1) << @intCast(rslot));
                if (rslot == 0 and self.linked_recv_armed) {
                    self.linked_recv_armed = false;
                    self.udp_poll_armed = false;
                }
            }
        }
        return n;
    }

    /// Waits until at least one datagram arrives, `timeout_ns` passes, or
    /// `wake_fd` (-1 for none) becomes readable, so an idle loop sleeps in the
    /// kernel instead of spinning. On Linux 5.17+, links POLL_ADD directly to a
    /// non-blocking RECVMSG(slot 0) so low-PPS packets complete in a single
    /// syscall; bulk MTU/GRO datagrams immediately trigger batched `drainRecv`.
    /// Pass each returned CQE to `noteWaitCompletion` first.
    pub fn waitCompletions(
        self: *UdpRing,
        cqes: []linux.io_uring_cqe,
        timeout_ns: u64,
        wake_fd: posix.fd_t,
    ) !u32 {
        if (self.udp_more_data) {
            const drained = try self.drainRecv(cqes);
            if (drained > 0) return drained;
        }

        var out_n: u32 = 0;
        var udp_ready = false;
        var used_slots_mask: u32 = 0;
        {
            var raw: [RECV_DEPTH + SEND_DEPTH + 4]linux.io_uring_cqe = undefined;
            const ready = try self.ring.copy_cqes(&raw, 0);
            for (raw[0..ready]) |cqe| {
                if (cqe.user_data == UDP_POLL_USER_DATA) {
                    self.udp_poll_armed = false;
                    if (self.linked_recv_armed) {
                        self.linked_recv_armed = false;
                    } else if (cqe.res >= 0) {
                        udp_ready = true;
                    }
                    continue;
                }
                if (cqe.user_data == UDP_TIMEOUT_USER_DATA and cqe.err() != .TIME) {
                    self.timeout_armed = false;
                    continue;
                }
                if (recvSlotFromUserData(cqe.user_data)) |rslot| {
                    self.recv_in_flight &= ~(@as(u32, 1) << @intCast(rslot));
                    const was_linked = (rslot == 0 and self.linked_recv_armed);
                    if (was_linked) {
                        self.linked_recv_armed = false;
                        self.udp_poll_armed = false;
                    }
                    if (cqe.res <= 0) continue;
                    used_slots_mask |= @as(u32, 1) << @intCast(rslot);
                    if (was_linked and (self.recv_slots[0].segmentSize() > 0 or cqe.res >= 1400)) {
                        udp_ready = true;
                    }
                }
                if (out_n < cqes.len) {
                    cqes[out_n] = cqe;
                    out_n += 1;
                } else {
                    _ = self.noteWaitCompletion(cqe);
                    self.noteSendCompletion(cqe);
                }
            }
            if (udp_ready and out_n < cqes.len) {
                out_n += try self.drainRecvWithSkip(cqes[out_n..], used_slots_mask);
            }
            if (out_n > 0) return out_n;
        }

        try self.armUdpWait();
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

        var raw: [RECV_DEPTH + SEND_DEPTH + 4]linux.io_uring_cqe = undefined;
        const n_raw = try self.ring.copy_cqes(&raw, 0);
        for (raw[0..n_raw]) |cqe| {
            if (cqe.user_data == UDP_POLL_USER_DATA) {
                self.udp_poll_armed = false;
                if (self.linked_recv_armed) {
                    self.linked_recv_armed = false;
                } else if (cqe.res >= 0) {
                    udp_ready = true;
                }
                continue;
            }
            if (cqe.user_data == UDP_TIMEOUT_USER_DATA and cqe.err() != .TIME) {
                self.timeout_armed = false;
                continue;
            }
            if (recvSlotFromUserData(cqe.user_data)) |rslot| {
                self.recv_in_flight &= ~(@as(u32, 1) << @intCast(rslot));
                const was_linked = (rslot == 0 and self.linked_recv_armed);
                if (was_linked) {
                    self.linked_recv_armed = false;
                    self.udp_poll_armed = false;
                }
                if (cqe.res <= 0) continue;
                used_slots_mask |= @as(u32, 1) << @intCast(rslot);
                if (was_linked and (self.recv_slots[0].segmentSize() > 0 or cqe.res >= 1400)) {
                    udp_ready = true;
                }
            }
            if (out_n < cqes.len) {
                cqes[out_n] = cqe;
                out_n += 1;
            } else {
                _ = self.noteWaitCompletion(cqe);
                self.noteSendCompletion(cqe);
            }
        }

        if (udp_ready and out_n < cqes.len) {
            out_n += try self.drainRecvWithSkip(cqes[out_n..], used_slots_mask);
        }

        return out_n;
    }

    /// True if `cqe` indicates `wake_fd` (e.g. control listener) became readable.
    pub fn isWakeCompletion(cqe: linux.io_uring_cqe) bool {
        return cqe.user_data == UDP_WAKE_USER_DATA;
    }

    /// True if `cqe` is an expired wait timeout (as opposed to a count-1 wakeup).
    pub fn isTimeoutExpired(cqe: linux.io_uring_cqe) bool {
        return cqe.user_data == UDP_TIMEOUT_USER_DATA and cqe.err() == .TIME;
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
        if (cqe.user_data == UDP_POLL_USER_DATA) {
            self.udp_poll_armed = false;
            self.linked_recv_armed = false;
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

    /// Queue a non-blocking UDP datagram through IORING_OP_SENDMSG. The payload
    /// is copied into a registered ring-owned slot so the caller's buffer may go
    /// out of scope immediately after this function returns.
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
            _ = try self.ring.sendmsg(
                UDP_SEND_USER_DATA | @as(u64, @intCast(i)),
                fd,
                &slot.msg,
                linux.MSG.DONTWAIT,
            );
            _ = try self.submitQueued();
            return true;
        }

        return false;
    }

    pub fn deinit(self: *UdpRing) void {
        if (self.registered_buffers) {
            self.ring.unregister_buffers() catch {};
        }
        self.ring.deinit();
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
    _ = Offload;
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

test "UdpRing preserves O_NONBLOCK and receives batched loopback datagrams" {
    if (!isUdpRingAvailable()) return;

    var rx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer rx.close();
    var tx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer tx.close();

    var ring: UdpRing = undefined;
    // Match production fallback behavior when socket-specific ring setup is blocked.
    ring.init(rx.fd) catch return;
    defer ring.deinit();

    // DP-1 regression guard: O_NONBLOCK must remain set so iou-wrk threads are never spawned.
    const raw_flags = posix.system.fcntl(rx.fd, posix.F.GETFL, @as(usize, 0));
    try std.testing.expectEqual(posix.E.SUCCESS, posix.errno(raw_flags));
    try std.testing.expect((@as(usize, @intCast(raw_flags)) & O_NONBLOCK_FLAG) != 0);

    // Send a burst of 6 datagrams and verify batched drain receives all of them.
    const payloads = [_][]const u8{
        "meshguard-batch-0",
        "meshguard-batch-1",
        "meshguard-batch-2",
        "meshguard-batch-3",
        "meshguard-batch-4",
        "meshguard-batch-5",
    };
    for (payloads) |p| {
        try std.testing.expectEqual(p.len, try tx.sendTo(p, .{ 127, 0, 0, 1 }, rx.port));
    }

    var cqes: [UdpRing.RECV_DEPTH + UdpRing.SEND_DEPTH + 2]linux.io_uring_cqe = undefined;
    var received: usize = 0;
    var attempts: usize = 0;
    while (received < payloads.len and attempts < 20) : (attempts += 1) {
        const n = if (ring.hasMoreRecv())
            try ring.drainRecv(&cqes)
        else
            try ring.waitCompletions(&cqes, 200 * std.time.ns_per_ms, -1);
        for (cqes[0..n]) |cqe| {
            if (ring.noteWaitCompletion(cqe)) continue;
            ring.noteSendCompletion(cqe);
            const recv = ring.recvCompletion(cqe) orelse continue;
            try std.testing.expectEqualSlices(u8, payloads[received], recv.data);
            try std.testing.expectEqualSlices(u8, &[_]u8{ 127, 0, 0, 1 }, &recv.sender_addr);
            try std.testing.expect(recv.sender_port != 0);
            received += 1;
        }
    }
    try std.testing.expectEqual(payloads.len, received);
    try std.testing.expectEqual(@as(u32, 0), ring.recv_in_flight);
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
    try std.testing.expect(UdpRing.isTimeoutExpired(cqes[0]));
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
            if (UdpRing.isWakeCompletion(cqe)) woke = true;
            _ = ring.noteWaitCompletion(cqe);
        }
    }
    try std.testing.expect(woke);
    try std.testing.expect(!ring.wake_armed);
}

test "UdpRing linked POLL_ADD->RECVMSG handles single small packet and large bulk burst without slot overwrite" {
    if (!isUdpRingAvailable()) return;

    var rx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer rx.close();
    var tx = try Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer tx.close();

    var ring: UdpRing = undefined;
    ring.init(rx.fd) catch return;
    defer ring.deinit();

    var cqes: [UdpRing.RECV_DEPTH + UdpRing.SEND_DEPTH + 4]linux.io_uring_cqe = undefined;

    // 1. Single small ping-sized datagram completes cleanly in one waitCompletions call.
    const small = "ping-echo-64b-payload";
    try std.testing.expectEqual(small.len, try tx.sendTo(small, .{ 127, 0, 0, 1 }, rx.port));
    const n1 = try ring.waitCompletions(&cqes, 200 * std.time.ns_per_ms, -1);
    var got_small = false;
    for (cqes[0..n1]) |cqe| {
        if (ring.noteWaitCompletion(cqe)) continue;
        if (ring.recvCompletion(cqe)) |recv| {
            try std.testing.expectEqualSlices(u8, small, recv.data);
            got_small = true;
        }
    }
    try std.testing.expect(got_small);
    try std.testing.expectEqual(@as(u32, 0), ring.recv_in_flight);

    // 2. Burst of 4 MTU-sized (>= 1400B) uniquely tagged datagrams triggers drainRecvWithSkip
    //    after linked slot 0 without overwriting slot 0's payload.
    var big_pkts: [4][1440]u8 = undefined;
    for (0..4) |i| {
        @memset(&big_pkts[i], @intCast(0x30 + i));
        try std.testing.expectEqual(big_pkts[i].len, try tx.sendTo(&big_pkts[i], .{ 127, 0, 0, 1 }, rx.port));
    }

    var seen = [_]bool{ false, false, false, false };
    var total: usize = 0;
    var attempts: usize = 0;
    while (total < 4 and attempts < 16) : (attempts += 1) {
        const n = if (ring.hasMoreRecv())
            try ring.drainRecv(&cqes)
        else
            try ring.waitCompletions(&cqes, 200 * std.time.ns_per_ms, -1);
        for (cqes[0..n]) |cqe| {
            if (ring.noteWaitCompletion(cqe)) continue;
            const recv = ring.recvCompletion(cqe) orelse continue;
            try std.testing.expectEqual(@as(usize, 1440), recv.data.len);
            const idx: usize = recv.data[0] - 0x30;
            try std.testing.expect(idx < 4);
            try std.testing.expect(!seen[idx]);
            try std.testing.expectEqualSlices(u8, &big_pkts[idx], recv.data);
            seen[idx] = true;
            total += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 4), total);
    try std.testing.expectEqual(@as(u32, 0), ring.recv_in_flight);
}
