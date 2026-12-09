///! Zero-copy parallel encryption pipeline for the data plane.
///!
///! Architecture (2-stage with opportunistic Tx):
///!   Stage 1 - TUN Reader: reads TUN → GSO split → alloc buffer indices from pool →
///!             build PacketBatch per peer → assign nonces → push to CryptoQueue + PeerTxRing
///!   Stage 2 - Crypto Worker: pop batch from CryptoQueue → encrypt all packets in-place →
///!             mark batch Ready → tryLock peer.send_lock → if acquired, drain Ready batches
///!             in order and sendmmsg (opportunistic Tx)
///!
///! Key design properties:
///!   - Zero-copy: packets copied once (TUN→pool buffer at offset 16), never again
///!   - Index-passing: only u16 indices (2 bytes) cross thread boundaries, not 1500B packets
///!   - Batch-amortized: at 8 Gbps, only ~11k cross-thread ops/sec (not 700k per-packet)
///!   - Cache-line aligned: no false sharing between threads
///!   - Ordering: per-peer TxRing + atomic state machine ensures strict nonce sequence
const std = @import("std");
const posix = std.posix;

fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

pub const CACHE_LINE = 64;
pub const BATCH_SIZE: usize = 64;
pub const WG_HEADER_LEN: usize = 16; // WireGuard TransportHeader size
pub const MAX_BUFFERS: usize = 16384; // ~32MB pool
pub const MAX_BATCHES: usize = 1024;
pub const CRYPTO_QUEUE_SIZE: usize = 2048; // must be power of 2

pub const BatchState = enum(u32) {
    Empty = 0,
    Encrypting = 1,
    Ready = 2,
};

/// Cache-line aligned packet buffer for zero-copy encryption.
/// TUN reader writes IP payload at data[16..], leaving room for the WG transport header.
/// Crypto worker encrypts in-place and writes the header at data[0..16].
/// Result: data[0..len] is the complete WG transport message ready to sendmmsg.
pub const PacketBuffer = struct {
    data: [2048]u8 align(CACHE_LINE) = undefined,
    len: u16 = 0,
    endpoint_addr: [4]u8 = .{ 0, 0, 0, 0 },
    endpoint_port: u16 = 0,
};

/// A batch of packets destined for a single peer — the unit of work in the pipeline.
/// Uses Struct-of-Arrays layout for SIMD-friendly iteration.
pub const PacketBatch = struct {
    state: std.atomic.Value(u32) align(CACHE_LINE) = std.atomic.Value(u32).init(@backingInt(BatchState.Empty)),
    peer_slot: usize = 0,
    count: u16 = 0,
    /// Tunnel generation the nonces were reserved from (see Tunnel.generation).
    tunnel_generation: u32 = 0,

    // SoA layout for cache-friendly sequential access
    buf_indices: [BATCH_SIZE]u16 = undefined,
    lengths: [BATCH_SIZE]u16 = undefined,
    nonces: [BATCH_SIZE]u64 = undefined,
};

/// Global zero-copy memory pool for the data plane.
/// Pre-allocates all buffers and batches at startup — zero allocations in the hot path.
pub const DataPlanePool = struct {
    buffers: [MAX_BUFFERS]PacketBuffer align(CACHE_LINE) = undefined,
    batches: [MAX_BATCHES]PacketBatch align(CACHE_LINE) = undefined,

    // Buffer free-list (mutex-protected, but only hit once per batch of 64)
    buf_lock: std.Io.Mutex = .init,
    free_bufs: [MAX_BUFFERS]u16 = undefined,
    free_buf_count: usize = MAX_BUFFERS,

    // Batch free-list
    batch_lock: std.Io.Mutex = .init,
    free_batches: [MAX_BATCHES]u16 = undefined,
    free_batch_count: usize = MAX_BATCHES,

    /// Initialize all free-lists.
    pub fn init(self: *DataPlanePool) void {
        for (0..MAX_BUFFERS) |i| {
            self.free_bufs[i] = @intCast(i);
        }
        for (0..MAX_BATCHES) |i| {
            self.free_batches[i] = @intCast(i);
            self.batches[i].state = std.atomic.Value(u32).init(@backingInt(BatchState.Empty));
            self.batches[i].peer_slot = 0;
            self.batches[i].count = 0;
            self.batches[i].tunnel_generation = 0;
        }
    }

    /// Allocate a single buffer index from the pool.
    pub fn allocBuffer(self: *DataPlanePool) ?u16 {
        self.buf_lock.lockUncancelable(zio());
        defer self.buf_lock.unlock(zio());
        if (self.free_buf_count == 0) return null;
        self.free_buf_count -= 1;
        return self.free_bufs[self.free_buf_count];
    }

    /// Return buffer indices to the pool (bulk free).
    pub fn freeBuffers(self: *DataPlanePool, indices: []const u16) void {
        if (indices.len == 0) return;
        self.buf_lock.lockUncancelable(zio());
        defer self.buf_lock.unlock(zio());
        for (indices) |idx| {
            self.free_bufs[self.free_buf_count] = idx;
            self.free_buf_count += 1;
        }
    }

    /// Allocate a batch of buffer indices at once (bulk allocation).
    pub fn allocBufferBatch(self: *DataPlanePool, out: []u16) usize {
        self.buf_lock.lockUncancelable(zio());
        defer self.buf_lock.unlock(zio());
        const count = @min(out.len, self.free_buf_count);
        for (0..count) |i| {
            self.free_buf_count -= 1;
            out[i] = self.free_bufs[self.free_buf_count];
        }
        return count;
    }

    /// Allocate a batch slot. Only metadata fields are reset (outside batch_lock)
    /// to avoid zeroing the 1.2 KiB SoA payload arrays under the mutex.
    pub fn allocBatch(self: *DataPlanePool) ?u16 {
        const idx = blk: {
            self.batch_lock.lockUncancelable(zio());
            defer self.batch_lock.unlock(zio());
            if (self.free_batch_count == 0) return null;
            self.free_batch_count -= 1;
            break :blk self.free_batches[self.free_batch_count];
        };
        const batch = &self.batches[idx];
        batch.state.store(@backingInt(BatchState.Empty), .monotonic);
        batch.peer_slot = 0;
        batch.count = 0;
        batch.tunnel_generation = 0;
        return idx;
    }

    /// Return a batch to the pool.
    pub fn freeBatch(self: *DataPlanePool, idx: u16) void {
        self.batch_lock.lockUncancelable(zio());
        defer self.batch_lock.unlock(zio());
        self.free_batches[self.free_batch_count] = idx;
        self.free_batch_count += 1;
    }
};

/// Bounded MPMC lock-free queue (Dmitry Vyukov sequence-numbered ring buffer)
/// for dispatching batches from multiple TUN reader threads to multiple crypto
/// worker threads without ABA hazards.
///
/// Condvar signaling uses a seq_cst waiter count protocol so sleeping consumers
/// never miss a wakeup while avoiding futex traffic when workers are active.
pub const CryptoQueue = struct {
    const MASK: u64 = CRYPTO_QUEUE_SIZE - 1;

    const Slot = struct {
        sequence: std.atomic.Value(u64),
        value: u16 = 0,
    };

    slots: [CRYPTO_QUEUE_SIZE]Slot = initSlots(),
    head: std.atomic.Value(u64) align(CACHE_LINE) = std.atomic.Value(u64).init(0),
    tail: std.atomic.Value(u64) align(CACHE_LINE) = std.atomic.Value(u64).init(0),
    // Control fields on their own cache line to avoid false sharing with head/tail
    closed: std.atomic.Value(bool) align(CACHE_LINE) = std.atomic.Value(bool).init(false),
    waiters: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    // Condition variable for blocking pop
    mutex: std.Io.Mutex = .init,
    not_empty: std.Io.Condition = .init,

    comptime {
        std.debug.assert(std.math.isPowerOfTwo(CRYPTO_QUEUE_SIZE));
    }

    fn initSlots() [CRYPTO_QUEUE_SIZE]Slot {
        @setEvalBranchQuota(CRYPTO_QUEUE_SIZE * 4);
        var s: [CRYPTO_QUEUE_SIZE]Slot = undefined;
        for (&s, 0..) |*slot, i| {
            slot.* = .{
                .sequence = std.atomic.Value(u64).init(@intCast(i)),
                .value = 0,
            };
        }
        return s;
    }

    /// Try to push a batch index. Returns false if queue is full.
    pub fn tryPush(self: *CryptoQueue, batch_idx: u16) bool {
        var pos = self.tail.load(.monotonic);
        while (true) {
            const slot = &self.slots[@intCast(pos & MASK)];
            const seq = slot.sequence.load(.acquire);
            const diff: i64 = @bitCast(seq -% pos);
            if (diff == 0) {
                if (self.tail.cmpxchgWeak(pos, pos +% 1, .monotonic, .monotonic)) |actual| {
                    pos = actual;
                    continue;
                }
                slot.value = batch_idx;
                // seq_cst publish pairs with pop()'s seq_cst waiters.fetchAdd + tryPop()
                // to eliminate lost wakeups without taking the mutex in the fast path.
                slot.sequence.store(pos +% 1, .seq_cst);
                if (self.waiters.load(.seq_cst) > 0) {
                    self.mutex.lockUncancelable(zio());
                    self.not_empty.signal(zio());
                    self.mutex.unlock(zio());
                }
                return true;
            } else if (diff < 0) {
                return false; // full
            } else {
                pos = self.tail.load(.monotonic);
            }
        }
    }

    /// Push a batch index, spinning until space is available or the queue closes.
    pub fn push(self: *CryptoQueue, batch_idx: u16) void {
        while (!self.tryPush(batch_idx)) {
            if (self.closed.load(.acquire)) return;
            std.atomic.spinLoopHint();
        }
    }

    /// Try to pop a batch index without blocking. Returns null if empty.
    pub fn tryPop(self: *CryptoQueue) ?u16 {
        var pos = self.head.load(.monotonic);
        while (true) {
            const slot = &self.slots[@intCast(pos & MASK)];
            const seq = slot.sequence.load(.acquire);
            const diff: i64 = @bitCast(seq -% (pos +% 1));
            if (diff == 0) {
                if (self.head.cmpxchgWeak(pos, pos +% 1, .monotonic, .monotonic)) |actual| {
                    pos = actual;
                    continue;
                }
                const val = slot.value;
                slot.sequence.store(pos +% CRYPTO_QUEUE_SIZE, .release);
                return val;
            } else if (diff < 0) {
                return null; // empty
            } else {
                pos = self.head.load(.monotonic);
            }
        }
    }

    /// Pop a batch index, blocking if empty. Returns null if closed and drained.
    pub fn pop(self: *CryptoQueue) ?u16 {
        while (true) {
            if (self.tryPop()) |idx| return idx;
            if (self.closed.load(.acquire)) return null;

            self.mutex.lockUncancelable(zio());
            // Publish waiter presence BEFORE re-checking queue (pairs with tryPush seq_cst).
            _ = self.waiters.fetchAdd(1, .seq_cst);
            if (self.tryPop()) |idx| {
                _ = self.waiters.fetchSub(1, .monotonic);
                self.mutex.unlock(zio());
                return idx;
            }
            if (self.closed.load(.acquire)) {
                _ = self.waiters.fetchSub(1, .monotonic);
                self.mutex.unlock(zio());
                return null;
            }
            self.not_empty.waitUncancelable(zio(), &self.mutex);
            _ = self.waiters.fetchSub(1, .monotonic);
            self.mutex.unlock(zio());
        }
    }

    /// Close the queue, waking all blocked consumers.
    pub fn close(self: *CryptoQueue) void {
        self.mutex.lockUncancelable(zio());
        self.closed.store(true, .release);
        self.not_empty.broadcast(zio());
        self.mutex.unlock(zio());
    }
};

/// Per-peer Tx ring buffer for maintaining strict send ordering.
/// TUN readers push batch indices in nonce-sequential order under `push_lock`.
/// Crypto workers pop and send only when batches are Ready, in order, under `send_lock`.
/// `head` and `tail` are atomic so producer and consumer synchronize lock-free across
/// the two separate locks without data races or silent ring overwrites.
pub const PeerTxRing = struct {
    pub const RING_SIZE: usize = 256; // must be power of 2
    const MASK: usize = RING_SIZE - 1;

    comptime {
        std.debug.assert(std.math.isPowerOfTwo(RING_SIZE));
    }

    ring: [RING_SIZE]u16 align(CACHE_LINE) = undefined,
    head: std.atomic.Value(usize) align(CACHE_LINE) = std.atomic.Value(usize).init(0), // written under send_lock
    tail: std.atomic.Value(usize) align(CACHE_LINE) = std.atomic.Value(usize).init(0), // written under push_lock

    push_lock: std.Io.Mutex align(CACHE_LINE) = .init, // TUN reader holds briefly
    send_lock: std.Io.Mutex align(CACHE_LINE) = .init, // crypto worker tryLock for Tx

    /// True when the ring holds RING_SIZE unconsumed batches.
    /// Caller holds `push_lock`.
    pub fn isFull(self: *const PeerTxRing) bool {
        const tail = self.tail.load(.monotonic);
        const head = self.head.load(.acquire);
        return (tail -% head) >= RING_SIZE;
    }

    /// Try to push a batch index. Returns false if the ring is full (never overwrites).
    /// Caller must hold `push_lock`.
    pub fn tryPush(self: *PeerTxRing, batch_idx: u16) bool {
        const tail = self.tail.load(.monotonic);
        const head = self.head.load(.acquire);
        if (tail -% head >= RING_SIZE) return false;
        self.ring[tail & MASK] = batch_idx;
        self.tail.store(tail +% 1, .release);
        return true;
    }

    /// Number of batches currently queued (approximate if called without locks).
    pub fn len(self: *const PeerTxRing) usize {
        const tail = self.tail.load(.acquire);
        const head = self.head.load(.acquire);
        return tail -% head;
    }

    /// True when no batches are waiting. Caller holds `send_lock`.
    pub fn isEmpty(self: *const PeerTxRing) bool {
        const head = self.head.load(.monotonic);
        const tail = self.tail.load(.acquire);
        return head == tail;
    }

    /// Peek the oldest queued batch index. Caller holds `send_lock` and verified `!isEmpty()`.
    pub fn peekHead(self: *const PeerTxRing) u16 {
        const head = self.head.load(.monotonic);
        return self.ring[head & MASK];
    }

    /// Release the oldest queued batch slot. Caller holds `send_lock`.
    pub fn advanceHead(self: *PeerTxRing) void {
        const head = self.head.load(.monotonic);
        self.head.store(head +% 1, .release);
    }
};

/// Pre-allocated slot for an encrypted UDP packet awaiting decryption.
pub const DecryptSlot = struct {
    data: [2048]u8 = undefined,
    len: u16 = 0,
};

/// Bounded sequence-numbered MPMC/SPMC queue for dispatching encrypted transport
/// packets to decrypt worker threads.
///
/// Consumers copy packet bytes out into their own buffer BEFORE releasing the slot's
/// sequence number, eliminating slot-reuse overwrite races under burst load.
pub const DECRYPT_QUEUE_SIZE: usize = 2048; // must be power of 2
pub const DecryptQueue = struct {
    const MASK: u64 = DECRYPT_QUEUE_SIZE - 1;

    comptime {
        std.debug.assert(std.math.isPowerOfTwo(DECRYPT_QUEUE_SIZE));
    }

    sequences: [DECRYPT_QUEUE_SIZE]std.atomic.Value(u64) = initSequences(),
    slots: [DECRYPT_QUEUE_SIZE]DecryptSlot = undefined,
    head: std.atomic.Value(u64) align(CACHE_LINE) = std.atomic.Value(u64).init(0),
    tail: std.atomic.Value(u64) align(CACHE_LINE) = std.atomic.Value(u64).init(0),
    closed: std.atomic.Value(bool) align(CACHE_LINE) = std.atomic.Value(bool).init(false),
    waiters: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    mutex: std.Io.Mutex = .init,
    not_empty: std.Io.Condition = .init,

    fn initSequences() [DECRYPT_QUEUE_SIZE]std.atomic.Value(u64) {
        @setEvalBranchQuota(DECRYPT_QUEUE_SIZE * 4);
        var seqs: [DECRYPT_QUEUE_SIZE]std.atomic.Value(u64) = undefined;
        for (&seqs, 0..) |*s, i| {
            s.* = std.atomic.Value(u64).init(@intCast(i));
        }
        return seqs;
    }

    /// Push an encrypted packet into the queue.
    /// Returns false if queue is full or `pkt.len > 2048`.
    pub fn tryPush(self: *DecryptQueue, pkt: []const u8) bool {
        if (pkt.len > 2048) return false;
        var pos = self.tail.load(.monotonic);
        while (true) {
            const slot_idx: usize = @intCast(pos & MASK);
            const seq = self.sequences[slot_idx].load(.acquire);
            const diff: i64 = @bitCast(seq -% pos);
            if (diff == 0) {
                if (self.tail.cmpxchgWeak(pos, pos +% 1, .monotonic, .monotonic)) |actual| {
                    pos = actual;
                    continue;
                }
                @memcpy(self.slots[slot_idx].data[0..pkt.len], pkt);
                self.slots[slot_idx].len = @intCast(pkt.len);
                self.sequences[slot_idx].store(pos +% 1, .seq_cst);

                if (self.waiters.load(.seq_cst) > 0) {
                    self.mutex.lockUncancelable(zio());
                    self.not_empty.signal(zio());
                    self.mutex.unlock(zio());
                }
                return true;
            } else if (diff < 0) {
                return false; // full (or consumer still copying this slot)
            } else {
                pos = self.tail.load(.monotonic);
            }
        }
    }

    /// Try to pop a packet into `out` without blocking.
    /// Copies the packet out BEFORE releasing the slot so the producer can never
    /// overwrite the buffer while the consumer is reading it.
    /// Returns the number of bytes copied into `out`, or null if empty.
    pub fn tryPop(self: *DecryptQueue, out: []u8) ?usize {
        var pos = self.head.load(.monotonic);
        while (true) {
            const slot_idx: usize = @intCast(pos & MASK);
            const seq = self.sequences[slot_idx].load(.acquire);
            const diff: i64 = @bitCast(seq -% (pos +% 1));
            if (diff == 0) {
                if (self.head.cmpxchgWeak(pos, pos +% 1, .monotonic, .monotonic)) |actual| {
                    pos = actual;
                    continue;
                }
                const copy_len = @min(@as(usize, self.slots[slot_idx].len), out.len);
                @memcpy(out[0..copy_len], self.slots[slot_idx].data[0..copy_len]);
                // Only now may the producer reclaim this slot on wrap-around.
                self.sequences[slot_idx].store(pos +% DECRYPT_QUEUE_SIZE, .release);
                return copy_len;
            } else if (diff < 0) {
                return null; // empty
            } else {
                pos = self.head.load(.monotonic);
            }
        }
    }

    /// Pop a packet into `out`, blocking if empty. Returns null if closed and drained.
    pub fn pop(self: *DecryptQueue, out: []u8) ?usize {
        while (true) {
            if (self.tryPop(out)) |n| return n;
            if (self.closed.load(.acquire)) return null;

            self.mutex.lockUncancelable(zio());
            _ = self.waiters.fetchAdd(1, .seq_cst);
            if (self.tryPop(out)) |n| {
                _ = self.waiters.fetchSub(1, .monotonic);
                self.mutex.unlock(zio());
                return n;
            }
            if (self.closed.load(.acquire)) {
                _ = self.waiters.fetchSub(1, .monotonic);
                self.mutex.unlock(zio());
                return null;
            }
            self.not_empty.waitUncancelable(zio(), &self.mutex);
            _ = self.waiters.fetchSub(1, .monotonic);
            self.mutex.unlock(zio());
        }
    }

    /// Close the queue, waking all blocked consumers.
    pub fn close(self: *DecryptQueue) void {
        self.mutex.lockUncancelable(zio());
        self.closed.store(true, .release);
        self.not_empty.broadcast(zio());
        self.mutex.unlock(zio());
    }
};

// ─── Tests ───

test "CryptoQueue FIFO wrap-around, full bound, and close wakeup" {
    const q = try std.testing.allocator.create(CryptoQueue);
    defer std.testing.allocator.destroy(q);
    q.* = .{};

    // Empty initially
    try std.testing.expectEqual(@as(?u16, null), q.tryPop());

    // Fill to exact capacity
    for (0..CRYPTO_QUEUE_SIZE) |i| {
        try std.testing.expect(q.tryPush(@intCast(i)));
    }
    // Further push must fail cleanly without corrupting slots
    try std.testing.expect(!q.tryPush(9999));

    // Drain half, push another half (forces wrap-around across index 0)
    for (0..CRYPTO_QUEUE_SIZE / 2) |i| {
        try std.testing.expectEqual(@as(?u16, @intCast(i)), q.tryPop());
    }
    for (0..CRYPTO_QUEUE_SIZE / 2) |i| {
        try std.testing.expect(q.tryPush(@intCast(10000 + i)));
    }
    try std.testing.expect(!q.tryPush(55555));

    // Drain remaining and verify strict order
    for (CRYPTO_QUEUE_SIZE / 2..CRYPTO_QUEUE_SIZE) |i| {
        try std.testing.expectEqual(@as(?u16, @intCast(i)), q.tryPop());
    }
    for (0..CRYPTO_QUEUE_SIZE / 2) |i| {
        try std.testing.expectEqual(@as(?u16, @intCast(10000 + i)), q.tryPop());
    }
    try std.testing.expectEqual(@as(?u16, null), q.tryPop());
}

test "CryptoQueue close wakes blocked consumers cleanly" {
    const q = try std.testing.allocator.create(CryptoQueue);
    defer std.testing.allocator.destroy(q);
    q.* = .{};

    var result = std.atomic.Value(u32).init(0);
    const t = try std.Thread.spawn(.{}, struct {
        fn run(queue: *CryptoQueue, out: *std.atomic.Value(u32)) void {
            const v = queue.pop();
            out.store(if (v == null) 1 else 2, .release);
        }
    }.run, .{ q, &result });

    // Wait briefly until consumer is parked (or close immediately; Dekker protocol handles both)
    while (q.waiters.load(.acquire) == 0) {
        std.atomic.spinLoopHint();
    }
    q.close();
    t.join();
    try std.testing.expectEqual(@as(u32, 1), result.load(.acquire));
}

test "CryptoQueue multi-producer multi-consumer ABA stress test" {
    // Regression test for P0-6: 4 concurrent producers and 4 concurrent consumers
    // wrap the 2048-slot ring >20x. Every item must be delivered exactly once
    // with zero deadlocks, zero drops, and zero duplicates.
    const NUM_PRODUCERS = 4;
    const NUM_CONSUMERS = 4;
    const ITEMS_PER_PRODUCER = 12_000;
    const TOTAL_ITEMS = NUM_PRODUCERS * ITEMS_PER_PRODUCER;
    const BUCKETS = 1024; // u16 batch indices in [0, 1024)

    const q = try std.testing.allocator.create(CryptoQueue);
    defer std.testing.allocator.destroy(q);
    q.* = .{};

    var produced_counts: [BUCKETS]std.atomic.Value(u32) = undefined;
    var consumed_counts: [BUCKETS]std.atomic.Value(u32) = undefined;
    for (0..BUCKETS) |i| {
        produced_counts[i] = std.atomic.Value(u32).init(0);
        consumed_counts[i] = std.atomic.Value(u32).init(0);
    }
    var total_consumed = std.atomic.Value(usize).init(0);

    var consumers: [NUM_CONSUMERS]std.Thread = undefined;
    for (0..NUM_CONSUMERS) |c| {
        consumers[c] = try std.Thread.spawn(.{}, struct {
            fn run(
                queue: *CryptoQueue,
                counts: *[BUCKETS]std.atomic.Value(u32),
                total: *std.atomic.Value(usize),
            ) void {
                while (queue.pop()) |idx| {
                    _ = counts[idx].fetchAdd(1, .monotonic);
                    _ = total.fetchAdd(1, .monotonic);
                }
            }
        }.run, .{ q, &consumed_counts, &total_consumed });
    }

    var producers: [NUM_PRODUCERS]std.Thread = undefined;
    for (0..NUM_PRODUCERS) |p| {
        producers[p] = try std.Thread.spawn(.{}, struct {
            fn run(
                queue: *CryptoQueue,
                counts: *[BUCKETS]std.atomic.Value(u32),
                pid: usize,
            ) void {
                for (0..ITEMS_PER_PRODUCER) |i| {
                    const idx: u16 = @intCast((pid * 257 + i) % BUCKETS);
                    _ = counts[idx].fetchAdd(1, .monotonic);
                    queue.push(idx);
                }
            }
        }.run, .{ q, &produced_counts, p });
    }

    for (&producers) |*t| t.join();
    q.close();
    for (&consumers) |*t| t.join();

    try std.testing.expectEqual(@as(usize, TOTAL_ITEMS), total_consumed.load(.acquire));
    for (0..BUCKETS) |i| {
        try std.testing.expectEqual(produced_counts[i].load(.acquire), consumed_counts[i].load(.acquire));
    }
}

test "PeerTxRing bounded overflow protection and concurrent producer/consumer ordering" {
    var ring = PeerTxRing{};
    try std.testing.expect(ring.isEmpty());
    try std.testing.expect(!ring.isFull());

    // Fill all 256 slots
    for (0..PeerTxRing.RING_SIZE) |i| {
        try std.testing.expect(ring.tryPush(@intCast(i)));
    }
    try std.testing.expect(ring.isFull());
    // 257th push must be rejected without overwriting slot 0
    try std.testing.expect(!ring.tryPush(9999));
    try std.testing.expectEqual(@as(u16, 0), ring.peekHead());

    // Drain all and verify untouched FIFO order
    for (0..PeerTxRing.RING_SIZE) |i| {
        try std.testing.expect(!ring.isEmpty());
        try std.testing.expectEqual(@as(u16, @intCast(i)), ring.peekHead());
        ring.advanceHead();
    }
    try std.testing.expect(ring.isEmpty());

    // Concurrent stress across separate push_lock and send_lock (50k items, ~200 wrap-arounds)
    const COUNT: usize = 50_000;
    var consumer_ok = std.atomic.Value(bool).init(false);

    const consumer = try std.Thread.spawn(.{}, struct {
        fn run(r: *PeerTxRing, ok: *std.atomic.Value(bool)) void {
            var expected: usize = 0;
            while (expected < COUNT) {
                r.send_lock.lockUncancelable(zio());
                while (!r.isEmpty()) {
                    const got = r.peekHead();
                    r.advanceHead();
                    if (got != @as(u16, @intCast(expected & 0xFFFF))) {
                        r.send_lock.unlock(zio());
                        return;
                    }
                    expected += 1;
                }
                r.send_lock.unlock(zio());
                std.atomic.spinLoopHint();
            }
            ok.store(true, .release);
        }
    }.run, .{ &ring, &consumer_ok });

    var pushed: usize = 0;
    while (pushed < COUNT) {
        ring.push_lock.lockUncancelable(zio());
        if (ring.tryPush(@intCast(pushed & 0xFFFF))) {
            pushed += 1;
        }
        ring.push_lock.unlock(zio());
    }

    consumer.join();
    try std.testing.expect(consumer_ok.load(.acquire));
    try std.testing.expect(ring.isEmpty());
}

test "DecryptQueue concurrent slot-reuse stress test (zero payload corruption)" {
    // Regression test for P0-6: 1 producer pushes 15,000 uniquely stamped packets
    // (wrapping the 2048-slot ring >7x) while 4 consumers pop and verify every
    // single byte matches the packet's sequence stamp.
    const TOTAL_PKTS: usize = 15_000;
    const NUM_CONSUMERS = 4;

    const q = try std.testing.allocator.create(DecryptQueue);
    defer std.testing.allocator.destroy(q);
    q.* = .{};

    // Oversized packet must be rejected cleanly
    var too_big: [2049]u8 = @splat(0xAA);
    try std.testing.expect(!q.tryPush(&too_big));

    var consumed = std.atomic.Value(usize).init(0);
    var corrupted = std.atomic.Value(usize).init(0);

    var consumers: [NUM_CONSUMERS]std.Thread = undefined;
    for (0..NUM_CONSUMERS) |c| {
        consumers[c] = try std.Thread.spawn(.{}, struct {
            fn run(
                queue: *DecryptQueue,
                ok_cnt: *std.atomic.Value(usize),
                bad_cnt: *std.atomic.Value(usize),
            ) void {
                var buf: [2048]u8 = undefined;
                while (queue.pop(&buf)) |n| {
                    if (n < 16) {
                        _ = bad_cnt.fetchAdd(1, .monotonic);
                        continue;
                    }
                    const seq_head = std.mem.readInt(u32, buf[0..4], .little);
                    const seq_tail = std.mem.readInt(u32, buf[n - 4 ..][0..4], .little);
                    const fill: u8 = @intCast(seq_head % 251);
                    var valid = (seq_head == seq_tail);
                    if (valid) {
                        for (buf[4 .. n - 4]) |b| {
                            if (b != fill) {
                                valid = false;
                                break;
                            }
                        }
                    }
                    if (valid) {
                        _ = ok_cnt.fetchAdd(1, .monotonic);
                    } else {
                        _ = bad_cnt.fetchAdd(1, .monotonic);
                    }
                }
            }
        }.run, .{ q, &consumed, &corrupted });
    }

    var pkt: [1024]u8 = undefined;
    for (0..TOTAL_PKTS) |seq| {
        const len: usize = 64 + (seq % 900);
        const fill: u8 = @intCast(seq % 251);
        std.mem.writeInt(u32, pkt[0..4], @intCast(seq), .little);
        @memset(pkt[4 .. len - 4], fill);
        std.mem.writeInt(u32, pkt[len - 4 ..][0..4], @intCast(seq), .little);
        while (!q.tryPush(pkt[0..len])) {
            std.atomic.spinLoopHint();
        }
    }
    q.close();

    for (&consumers) |*t| t.join();
    try std.testing.expectEqual(@as(usize, 0), corrupted.load(.acquire));
    try std.testing.expectEqual(@as(usize, TOTAL_PKTS), consumed.load(.acquire));
}

test "DataPlanePool allocBatch resets metadata cleanly" {
    const pool = try std.testing.allocator.create(DataPlanePool);
    defer std.testing.allocator.destroy(pool);
    pool.* = .{};
    pool.init();

    const idx = pool.allocBatch().?;
    pool.batches[idx].peer_slot = 7;
    pool.batches[idx].count = 42;
    pool.batches[idx].tunnel_generation = 99;
    pool.batches[idx].state.store(@backingInt(BatchState.Ready), .release);
    pool.freeBatch(idx);

    const idx2 = pool.allocBatch().?;
    try std.testing.expectEqual(idx, idx2);
    try std.testing.expectEqual(@as(usize, 0), pool.batches[idx2].peer_slot);
    try std.testing.expectEqual(@as(u16, 0), pool.batches[idx2].count);
    try std.testing.expectEqual(@as(u32, 0), pool.batches[idx2].tunnel_generation);
    try std.testing.expectEqual(@backingInt(BatchState.Empty), pool.batches[idx2].state.load(.acquire));
}
