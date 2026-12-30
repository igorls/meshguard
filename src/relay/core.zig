//! Relay core: authenticated forwarding of sealed application frames.
//!
//! A relay forwards `0x50` app frames and `0x31` relay data between clients
//! it cannot read. Before this module it forwarded any frame to any member
//! destination, trusting the sender field, so anyone could inject frames in
//! another identity's name and one client could spend the whole send budget.
//!
//! Two facts make a sender authentic here:
//!
//!   - **Vouching.** An identity names its WireGuard key with its own Ed25519
//!     signature (a binding), through a trusted certificate, or by using the
//!     X25519 form of its Ed25519 key. Pings carry this; the relay records a
//!     *claim* identity → WireGuard key.
//!   - **Possession.** A WireGuard key is *proven* at a UDP endpoint when a
//!     Noise initiation from that endpoint decrypts under the key with a
//!     TAI64N timestamp newer than any seen for it. The relay answers that
//!     initiation statelessly, so proof uses no WireGuard peer slot.
//!
//! Proof is kept per WireGuard key, not per identity: an identity can sign
//! any key, including someone else's, but cannot prove a key it does not
//! hold, so a forged vouch can neither lock the owner out nor let anyone send
//! in the owner's name.
//!
//! A frame is forwarded only when it arrives from an endpoint where some key
//! is proven, its sender field names an admitted identity that vouches for
//! that key, the key's connection is within its packet and byte budgets, the
//! destination identity's key is proven somewhere, and the global forwarding
//! budget allows it.
//!
//! All state is owned by one thread (the SWIM event loop). Storage is
//! allocated at init; hash indexes use a per-process random seed so
//! attacker-chosen keys cannot be aimed at one bucket.

const std = @import("std");
const builtin = @import("builtin");
const messages = @import("../protocol/messages.zig");
const Noise = @import("../wireguard/noise.zig");
const wg_crypto = @import("../wireguard/crypto.zig");
const Binding = @import("../identity/binding.zig");
const Org = @import("../identity/org.zig");
const AppStatus = @import("../protocol/app_status.zig");
const BatchUdp = if (builtin.target.os.tag == .linux) @import("../net/batch_udp.zig") else struct {};
const supports_handshake_pool = !builtin.single_threaded and
    builtin.target.os.tag != .freestanding and
    builtin.target.cpu.arch != .wasm32;
const Udp = if (supports_handshake_pool) @import("../net/udp.zig") else struct {};
const Blake2s256 = std.crypto.hash.blake2.Blake2s256;
const Blake2s128 = std.crypto.hash.blake2.Blake2s128;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

const ns_per_s: i128 = std.time.ns_per_s;
const NONE: u32 = std.math.maxInt(u32);
const NOISE_CONSTRUCTION: []const u8 = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const NOISE_IDENTIFIER: []const u8 = "WireGuard v1 zx2c4 Jason@zx2c4.com";

fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn wallSeconds() i64 {
    return @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
}

pub const Config = struct {
    /// Connections (WireGuard keys) tracked at once, proven or not.
    max_clients: u32 = 16384,
    /// Connections not proven yet. When full, the oldest unproven one makes
    /// room; proven connections are never displaced by new claims.
    max_unproven: u32 = 4096,
    /// Identity claims tracked at once. When full, the oldest claim whose key
    /// is not proven makes room; claims of proven keys are never displaced,
    /// and a new claim is refused when only those remain.
    max_claims: u32 = 32768,
    /// A proven connection silent for this long is forgotten.
    client_idle_timeout_ns: i128 = 120 * ns_per_s,
    /// A connection that does not prove an endpoint within this time is forgotten.
    unproven_timeout_ns: i128 = 30 * ns_per_s,
    /// Forwarding budget per connection.
    client_pps: f64 = 50,
    client_burst: f64 = 100,
    client_bytes_per_s: f64 = 256 * 1024,
    client_byte_burst: f64 = 512 * 1024,
    /// Forwarding budget shared by all connections.
    forward_pps: f64 = 20_000,
    forward_burst: f64 = 4_000,
    /// Handshake responses: per source address and overall.
    handshakes_per_source_per_s: f64 = 4,
    handshake_source_burst: f64 = 8,
    handshake_pps: f64 = 1_000,
    handshake_burst: f64 = 200,
    /// Source addresses tracked by the handshake limiter (and, separately,
    /// by the delivery-status limiter).
    max_handshake_sources: u32 = 8192,
    /// Delivery statuses (`0x51`) for frames the relay does not forward: per
    /// source address and overall. Zero `status_pps` turns them off.
    statuses_per_source_per_s: f64 = 2,
    status_source_burst: f64 = 4,
    status_pps: f64 = 2_000,
    status_burst: f64 = 400,
    /// An address whose handshakes are limited per endpoint (address and
    /// port) instead of per address, such as a co-located browser gateway
    /// whose sessions all share one loopback address.
    trusted_handshake_source: ?[16]u8 = null,
    /// Accept a WireGuard key learned from unsigned gossip for an admitted
    /// identity. Only for closed-trust relays during migration.
    legacy_wg_binding: bool = false,
    /// Clock difference tolerated with certificate issuers, in seconds.
    cert_skew_s: i64 = Org.DEFAULT_CERT_SKEW_S,
    /// Worker threads for stateless Noise handshake X25519 offload on relays.
    /// 0 = auto (`min(4, max(2, cpu_count / 4))` when `cpu_count > 1`, else 0).
    /// 1 = disabled (synchronous on the event-loop thread).
    handshake_workers: u32 = 0,
};

pub const DropReason = enum {
    malformed,
    unproven_sender,
    spoofed_sender,
    not_admitted,
    rate_limited,
    unknown_destination,
    overloaded,
};

pub const Route = union(enum) {
    forward: messages.Endpoint,
    drop: DropReason,
};

pub const KeySource = enum(u8) { legacy_gossip, derived, binding, certificate };

/// Whether an identity may use the relay. Called when the trust epoch
/// changes or the certificate that admitted a claim expires.
pub const Admission = struct {
    ctx: *anyopaque,
    admits: *const fn (ctx: *anyopaque, identity: [32]u8) bool,
    /// Whether certificates issued by this organisation vouch for WireGuard
    /// keys here. Anyone can mint an organisation and certify a victim's
    /// identity with a key they hold, so until the caller supplies this no
    /// certificate vouches.
    trustsOrg: *const fn (ctx: *anyopaque, org_pubkey: [32]u8) bool = trustNoOrg,
    /// Whether `org_pubkey` has revoked `node` (either the client itself or a
    /// delegated issuer). Used on `trust_epoch` re-checks of certificate claims.
    orgRevokes: *const fn (ctx: *anyopaque, org_pubkey: [32]u8, node: [32]u8) bool = revokesNone,

    fn trustNoOrg(_: *anyopaque, _: [32]u8) bool {
        return false;
    }

    fn revokesNone(_: *anyopaque, _: [32]u8, _: [32]u8) bool {
        return false;
    }
};

pub const Stats = struct {
    claims: u64 = 0,
    proofs: u64 = 0,
    forwarded: u64 = 0,
    dropped: [@typeInfo(DropReason).@"enum".field_names.len]u64 = @splat(0),
    handshakes_refused: u64 = 0,
    evicted: u64 = 0,

    pub fn droppedFor(self: *const Stats, reason: DropReason) u64 {
        return self.dropped[@backingInt(reason)];
    }
};

const TOKEN_SCALE: u64 = 1_000_000_000; // 1 token = 10^9 nanotokens
const RATE_SHIFT: u6 = 16; // fixed-point rate in 1/65536 tokens/s (= nanotokens/ns)

const BucketSpec = struct {
    rate_x65536: u64,
    burst_scaled: u64,

    fn init(rate: f64, burst: f64) BucketSpec {
        const max_u64_f: f64 = @floatFromInt(std.math.maxInt(u64) / 2);
        const rate_x65536: u64 = if (rate > 0 and std.math.isFinite(rate))
            @intFromFloat(@min(rate * @as(f64, @floatFromInt(@as(u64, 1) << RATE_SHIFT)), max_u64_f))
        else
            0;
        const burst_scaled: u64 = if (burst > 0 and std.math.isFinite(burst))
            @intFromFloat(@min(burst * @as(f64, @floatFromInt(TOKEN_SCALE)), max_u64_f))
        else
            0;
        return .{ .rate_x65536 = rate_x65536, .burst_scaled = burst_scaled };
    }
};

const TokenBucket = struct {
    tokens: u64,
    updated_ns: i128,

    fn full(spec: BucketSpec, now_ns: i128) TokenBucket {
        return .{ .tokens = spec.burst_scaled, .updated_ns = now_ns };
    }

    fn take(self: *TokenBucket, spec: BucketSpec, cost: u64, now_ns: i128) bool {
        const delta = now_ns - self.updated_ns;
        if (delta > 0) {
            const elapsed_ns: u64 = if (delta >= std.math.maxInt(u64))
                std.math.maxInt(u64)
            else
                @intCast(delta);
            const added_128: u128 = std.math.mulWide(u64, elapsed_ns, spec.rate_x65536) >> RATE_SHIFT;
            const added: u64 = if (added_128 >= spec.burst_scaled)
                spec.burst_scaled
            else
                @intCast(added_128);
            if (added > 0 or self.tokens >= spec.burst_scaled or spec.rate_x65536 == 0) {
                self.tokens = @min(spec.burst_scaled, self.tokens +| added);
                self.updated_ns = now_ns;
            }
        }
        const cost_scaled = cost *| TOKEN_SCALE;
        if (self.tokens < cost_scaled) return false;
        self.tokens -= cost_scaled;
        return true;
    }

    /// Returns a charge that was not used after all.
    fn refund(self: *TokenBucket, spec: BucketSpec, cost: u64) void {
        self.tokens = @min(spec.burst_scaled, self.tokens +| (cost *| TOKEN_SCALE));
    }
};

/// An endpoint as a fixed-size hash key: family, address, port.
pub const EndpointKey = struct {
    bytes: [19]u8,

    pub fn of(ep: messages.Endpoint) EndpointKey {
        var key = EndpointKey{ .bytes = std.mem.zeroes([19]u8) };
        if (ep.addr6) |a6| {
            key.bytes[0] = 6;
            @memcpy(key.bytes[1..17], &a6);
        } else {
            key.bytes[0] = 4;
            @memcpy(key.bytes[1..5], &ep.addr);
        }
        std.mem.writeInt(u16, key.bytes[17..19], ep.port, .little);
        return key;
    }

    /// The address alone (IPv4) or its /64 (IPv6), for per-source limits.
    pub fn sourceOf(ep: messages.Endpoint) EndpointKey {
        var key = of(ep);
        key.bytes[17] = 0;
        key.bytes[18] = 0;
        if (key.bytes[0] == 6) @memset(key.bytes[9..17], 0);
        return key;
    }
};

fn KeyContext(comptime K: type) type {
    return struct {
        seed: u64,

        pub fn hash(self: @This(), key: K) u64 {
            return std.hash.Wyhash.hash(self.seed, std.mem.asBytes(&key));
        }

        pub fn eql(_: @This(), a: K, b: K) bool {
            return std.mem.eql(u8, std.mem.asBytes(&a), std.mem.asBytes(&b));
        }
    };
}

const KeyMap = std.HashMapUnmanaged([32]u8, u32, KeyContext([32]u8), std.hash_map.default_max_load_percentage);

/// Token buckets per source address (IPv4 address or IPv6 /64) under an
/// overall budget. One `trusted` address is limited per port instead, for a
/// co-located gateway whose sessions all share it. A bounded table: when full,
/// refilled entries are dropped, and new sources are refused until room frees.
const SourceLimiter = struct {
    map: SourceMap = .{},
    source_spec: BucketSpec,
    overall_spec: BucketSpec,
    overall_bucket: TokenBucket,
    refill_ns: i128,
    max_sources: u32,
    trusted: ?[16]u8,

    fn init(per_source: f64, source_burst: f64, overall: f64, overall_burst: f64, max_sources: u32, trusted: ?[16]u8, now_ns: i128) SourceLimiter {
        const source_spec = BucketSpec.init(per_source, source_burst);
        const overall_spec = BucketSpec.init(overall, overall_burst);
        const refill_ns: i128 = if (per_source > 0 and std.math.isFinite(per_source) and source_burst >= 0 and std.math.isFinite(source_burst))
            @intFromFloat(@min(source_burst / per_source * @as(f64, @floatFromInt(ns_per_s)), 1e30))
        else
            std.math.maxInt(i128) / 2;
        return .{
            .source_spec = source_spec,
            .overall_spec = overall_spec,
            .overall_bucket = TokenBucket.full(overall_spec, now_ns),
            .refill_ns = refill_ns,
            .max_sources = max_sources,
            .trusted = trusted,
        };
    }

    /// The source's own bucket is charged first: a source past its share is
    /// refused before it can touch the budget everyone shares, so one
    /// flooding address cannot starve every other client.
    fn allow(self: *SourceLimiter, allocator: std.mem.Allocator, ctx: KeyContext(EndpointKey), src: messages.Endpoint, now_ns: i128) bool {
        const key = if (self.isTrusted(src)) EndpointKey.of(src) else EndpointKey.sourceOf(src);
        const bucket = self.map.getPtrContext(key, ctx) orelse blk: {
            if (self.map.count() >= self.max_sources) {
                self.prune(ctx, now_ns);
                if (self.map.count() >= self.max_sources) return false;
            }
            const entry = self.map.getOrPutContext(allocator, key, ctx) catch return false;
            entry.value_ptr.* = TokenBucket.full(self.source_spec, now_ns);
            break :blk entry.value_ptr;
        };
        if (!bucket.take(self.source_spec, 1, now_ns)) return false;
        if (!self.overall_bucket.take(self.overall_spec, 1, now_ns)) {
            bucket.refund(self.source_spec, 1);
            return false;
        }
        return true;
    }

    fn isTrusted(self: *const SourceLimiter, src: messages.Endpoint) bool {
        const trusted = self.trusted orelse return false;
        return std.mem.eql(u8, EndpointKey.of(src).bytes[1..17], &trusted);
    }

    /// Forgets sources whose buckets have refilled completely.
    fn prune(self: *SourceLimiter, ctx: KeyContext(EndpointKey), now_ns: i128) void {
        var stale: [256]EndpointKey = undefined;
        var n: usize = 0;
        var it = self.map.iterator();
        while (it.next()) |entry| {
            if (now_ns - entry.value_ptr.updated_ns >= self.refill_ns) {
                stale[n] = entry.key_ptr.*;
                n += 1;
                if (n == stale.len) break;
            }
        }
        for (stale[0..n]) |key| _ = self.map.removeContext(key, ctx);
    }
};
const EndpointMap = std.HashMapUnmanaged(EndpointKey, u32, KeyContext(EndpointKey), std.hash_map.default_max_load_percentage);
const SourceMap = std.HashMapUnmanaged(EndpointKey, TokenBucket, KeyContext(EndpointKey), std.hash_map.default_max_load_percentage);

/// One WireGuard key and where it is proven.
pub const Conn = struct {
    wg: [32]u8,
    endpoint: ?messages.Endpoint = null,
    /// Cached DH(relay_static_private, wg) so 15s re-proofs skip one X25519 scalarmult.
    /// Zeroized on `releaseConn` and `RelayCore.deinit`.
    precomputed_ss: ?[32]u8 = null,
    /// Newest Noise TAI64N timestamp accepted for this key.
    latest_tai64n: [12]u8 = std.mem.zeroes([12]u8),
    last_seen_ns: i128,
    packets: TokenBucket,
    bytes: TokenBucket,
    /// Monotonic slot generation to validate `Claim.conn_idx` across slot reuse.
    generation: u32 = 0,
    prev: u32 = NONE,
    next: u32 = NONE,
    in_use: bool = false,
};

/// One identity and the WireGuard key it vouches for.
pub const Claim = struct {
    identity: [32]u8,
    wg: [32]u8,
    /// Cached index into `conns.items` (validated with `conn_gen` + `in_use`).
    conn_idx: u32 = NONE,
    conn_gen: u32 = 0,
    key_source: KeySource,
    /// Organization that issued the admitting certificate, if any.
    cert_org_pubkey: ?[32]u8 = null,
    /// Delegated issuer key for v2 delegated certs, if any.
    cert_issuer_pubkey: ?[32]u8 = null,
    /// Wall-clock expiry of the certificate that admitted it (0 = none).
    cert_expires_at: i64 = 0,
    /// Blake3 digest of the last verified wire certificate for this claim.
    cert_digest: ?[32]u8 = null,
    trust_epoch: u64,
    last_seen_ns: i128,
    prev: u32 = NONE,
    next: u32 = NONE,
    in_use: bool = false,
};

/// A fixed pool of slots threaded on intrusive least-recently-seen lists.
fn Pool(comptime T: type) type {
    return struct {
        items: []T,
        free: []u32,
        free_count: u32,

        const Self = @This();

        fn init(allocator: std.mem.Allocator, n: u32) !Self {
            const items = try allocator.alloc(T, n);
            errdefer allocator.free(items);
            const free = try allocator.alloc(u32, n);
            for (items) |*item| {
                item.in_use = false;
                if (@hasField(T, "generation")) item.generation = 0;
                if (@hasField(T, "precomputed_ss")) item.precomputed_ss = null;
            }
            for (free, 0..) |*slot, i| slot.* = n - 1 - @as(u32, @intCast(i));
            return .{ .items = items, .free = free, .free_count = n };
        }

        fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.items);
            allocator.free(self.free);
        }

        fn take(self: *Self) ?u32 {
            if (self.free_count == 0) return null;
            self.free_count -= 1;
            return self.free[self.free_count];
        }

        fn give(self: *Self, i: u32) void {
            self.items[i].in_use = false;
            self.free[self.free_count] = i;
            self.free_count += 1;
        }
    };
}

fn Lru(comptime T: type) type {
    return struct {
        head: u32 = NONE,
        tail: u32 = NONE,
        len: u32 = 0,

        const Self = @This();

        fn pushBack(self: *Self, items: []T, i: u32) void {
            items[i].prev = self.tail;
            items[i].next = NONE;
            if (self.tail != NONE) items[self.tail].next = i else self.head = i;
            self.tail = i;
            self.len += 1;
        }

        fn remove(self: *Self, items: []T, i: u32) void {
            const item = &items[i];
            if (item.prev != NONE) items[item.prev].next = item.next else self.head = item.next;
            if (item.next != NONE) items[item.next].prev = item.prev else self.tail = item.prev;
            item.prev = NONE;
            item.next = NONE;
            self.len -= 1;
        }
    };
}

const CACHE_LINE: usize = 64;
pub const MAX_HANDSHAKE_WORKERS: usize = 8;
pub const HANDSHAKE_JOB_QUEUE_SIZE: usize = 512;
pub const HANDSHAKE_RESULT_QUEUE_SIZE: usize = 512;

pub const CompletedResponse = struct {
    response: Noise.HandshakeResponse,
    src: messages.Endpoint,
};

pub const SubmitOutcome = union(enum) {
    /// Rejected (malformed, bad MAC1, rate-limited, or worker queue full).
    rejected,
    /// Enqueued to the background X25519 worker pool.
    queued,
    /// Processed synchronously (single-core / disabled / fallback).
    immediate: Noise.HandshakeResponse,
};

pub fn resolvedHandshakeWorkers(configured: u32) usize {
    if (comptime !supports_handshake_pool) return 0;
    if (configured == 1) return 0;
    if (configured >= 2) return @min(@as(usize, configured), MAX_HANDSHAKE_WORKERS);
    const cpus = std.Thread.getCpuCount() catch 1;
    if (cpus <= 1) return 0;
    return @min(@as(usize, 4), @max(@as(usize, 2), cpus / 4));
}

fn fillSecureEntropy(out: *[32]u8) bool {
    if (builtin.target.os.tag.isDarwin()) {
        std.c.arc4random_buf(out, out.len);
        return true;
    }
    zio().randomSecure(out) catch return false;
    return true;
}

fn decryptInitiatorStaticFromState(
    static_private: [32]u8,
    init_chaining_key: [32]u8,
    init_hash: [32]u8,
    msg: *const Noise.HandshakeInitiation,
) !Noise.NoisePreamble {
    var chaining_key = init_chaining_key;
    var hash = init_hash;

    // e: Extract ephemeral
    const e = msg.ephemeral;
    wg_crypto.mixHash(&hash, &e);
    chaining_key = wg_crypto.kdf1(chaining_key, &e).ck;

    // es: DH(our_static_private, initiator_ephemeral)
    var dh_es = try std.crypto.dh.X25519.scalarmult(static_private, e);
    defer std.crypto.secureZero(u8, &dh_es);
    const ck_es = wg_crypto.kdf2(chaining_key, &dh_es);
    chaining_key = ck_es.ck;
    var key = ck_es.key;
    defer std.crypto.secureZero(u8, &key);

    // s: Decrypt initiator's static public key
    var initiator_static: [32]u8 = undefined;
    const nonce: [12]u8 = @splat(0);
    ChaCha20Poly1305.decrypt(
        &initiator_static,
        msg.encrypted_static[0..32],
        msg.encrypted_static[32..48].*,
        &hash,
        nonce,
        key,
    ) catch return error.DecryptionFailed;
    wg_crypto.mixHash(&hash, &msg.encrypted_static);

    return .{
        .initiator_static = initiator_static,
        .chaining_key = chaining_key,
        .hash = hash,
        .ephemeral = e,
    };
}

/// Bounded worker-thread pool for stateless relay Noise IK initiation X25519 crypto (R-5).
///
/// Main thread validates MAC1 and per-source/global rate limits before enqueueing
/// value-copied jobs. Workers hold only immutable static responder state and
/// per-worker OS-seeded ChaCha CSPRNGs; `RelayCore` state remains 100% single-threaded
/// with zero locks on `decide()`.
const HandshakePool = if (supports_handshake_pool) struct {
    const JOB_MASK: usize = HANDSHAKE_JOB_QUEUE_SIZE - 1;
    const RES_MASK: usize = HANDSHAKE_RESULT_QUEUE_SIZE - 1;

    comptime {
        std.debug.assert(std.math.isPowerOfTwo(HANDSHAKE_JOB_QUEUE_SIZE));
        std.debug.assert(std.math.isPowerOfTwo(HANDSHAKE_RESULT_QUEUE_SIZE));
    }

    const Job = struct {
        msg: Noise.HandshakeInitiation,
        src: messages.Endpoint,
        now_ns: i128,
        sender_index: u32,
        has_hint: bool,
        hint_wg: [32]u8,
        hint_ss: [32]u8,
    };

    const Result = struct {
        initiator_static: [32]u8,
        precomputed_ss: [32]u8,
        timestamp: [12]u8,
        response: Noise.HandshakeResponse,
        src: messages.Endpoint,
        now_ns: i128,
    };

    // Immutable responder Noise state copied once at pool init; zeroized in deinit().
    static_private: [32]u8 = undefined,
    static_public: [32]u8 = undefined,
    init_chaining_key: [32]u8 = undefined,
    init_hash: [32]u8 = undefined,

    // Self-UDP wakeup target to unblock the event loop's poll()/WSAPoll()/io_uring
    // immediately (<50 us) when a worker completes while the main loop is sleeping.
    wake_target: ?messages.Endpoint = null,
    wake_sock: ?Udp.UdpSocket = null,

    // Job ring (SPMC: main thread -> workers). Uses usize/u32/bool atomics only (ARMv7-safe).
    job_seqs: [HANDSHAKE_JOB_QUEUE_SIZE]std.atomic.Value(usize) = undefined,
    jobs: [HANDSHAKE_JOB_QUEUE_SIZE]Job = undefined,
    job_head: std.atomic.Value(usize) align(CACHE_LINE) = std.atomic.Value(usize).init(0),
    job_tail: std.atomic.Value(usize) align(CACHE_LINE) = std.atomic.Value(usize).init(0),

    // Worker sleep/shutdown synchronization (seq_cst waiter-count Dekker protocol).
    closed: std.atomic.Value(bool) align(CACHE_LINE) = std.atomic.Value(bool).init(false),
    job_waiters: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    job_mutex: std.Io.Mutex = .init,
    job_not_empty: std.Io.Condition = .init,

    // Result ring (MPSC: workers -> main thread).
    res_seqs: [HANDSHAKE_RESULT_QUEUE_SIZE]std.atomic.Value(usize) = undefined,
    results: [HANDSHAKE_RESULT_QUEUE_SIZE]Result = undefined,
    res_head: std.atomic.Value(usize) align(CACHE_LINE) = std.atomic.Value(usize).init(0),
    res_tail: std.atomic.Value(usize) align(CACHE_LINE) = std.atomic.Value(usize).init(0),

    // Main-loop wakeup coordination (seq_cst Dekker protocol — zero lost wakeups).
    main_active: std.atomic.Value(bool) align(CACHE_LINE) = std.atomic.Value(bool).init(false),
    wakeup_pending: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    // Per-worker startup entropy seeds (wiped by each worker immediately on entry).
    worker_seeds: [MAX_HANDSHAKE_WORKERS][32]u8 = undefined,
    threads: [MAX_HANDSHAKE_WORKERS]std.Thread = undefined,
    worker_count: usize = 0,

    fn initInPlace(
        self: *HandshakePool,
        static_private: [32]u8,
        static_public: [32]u8,
        init_chaining_key: [32]u8,
        init_hash: [32]u8,
        wake_target: ?messages.Endpoint,
    ) void {
        self.static_private = static_private;
        self.static_public = static_public;
        self.init_chaining_key = init_chaining_key;
        self.init_hash = init_hash;
        self.wake_target = wake_target;
        self.wake_sock = if (wake_target) |ep|
            (if (ep.addr6 != null)
                Udp.UdpSocket.bindAddr6(@splat(0), 0) catch null
            else
                Udp.UdpSocket.bind(0) catch null)
        else
            null;

        for (&self.job_seqs, 0..) |*s, i| s.* = std.atomic.Value(usize).init(i);
        for (&self.jobs) |*j| {
            j.has_hint = false;
            j.hint_ss = std.mem.zeroes([32]u8);
        }
        self.job_head = std.atomic.Value(usize).init(0);
        self.job_tail = std.atomic.Value(usize).init(0);
        self.closed = std.atomic.Value(bool).init(false);
        self.job_waiters = std.atomic.Value(u32).init(0);
        self.job_mutex = .init;
        self.job_not_empty = .init;

        for (&self.res_seqs, 0..) |*s, i| s.* = std.atomic.Value(usize).init(i);
        for (&self.results) |*r| {
            r.precomputed_ss = std.mem.zeroes([32]u8);
        }
        self.res_head = std.atomic.Value(usize).init(0);
        self.res_tail = std.atomic.Value(usize).init(0);
        self.main_active = std.atomic.Value(bool).init(false);
        self.wakeup_pending = std.atomic.Value(bool).init(false);
        for (&self.worker_seeds) |*seed| seed.* = std.mem.zeroes([32]u8);
        self.worker_count = 0;
    }

    fn spawnWorkers(self: *HandshakePool, target_count: usize) usize {
        const count = @min(target_count, MAX_HANDSHAKE_WORKERS);
        var spawned: usize = 0;
        for (0..count) |idx| {
            if (!fillSecureEntropy(&self.worker_seeds[idx])) break;
            self.threads[spawned] = std.Thread.spawn(.{}, workerLoop, .{ self, idx }) catch {
                std.crypto.secureZero(u8, &self.worker_seeds[idx]);
                break;
            };
            spawned += 1;
        }
        self.worker_count = spawned;
        return spawned;
    }

    fn deinit(self: *HandshakePool, allocator: std.mem.Allocator) void {
        self.job_mutex.lockUncancelable(zio());
        self.closed.store(true, .release);
        self.job_not_empty.broadcast(zio());
        self.job_mutex.unlock(zio());

        for (self.threads[0..self.worker_count]) |t| {
            t.join();
        }
        self.worker_count = 0;

        if (self.wake_sock) |*sock| {
            sock.close();
            self.wake_sock = null;
        }
        std.crypto.secureZero(u8, &self.static_private);
        for (&self.worker_seeds) |*seed| std.crypto.secureZero(u8, seed);
        for (&self.jobs) |*j| std.crypto.secureZero(u8, &j.hint_ss);
        for (&self.results) |*r| std.crypto.secureZero(u8, &r.precomputed_ss);
        allocator.destroy(self);
    }

    fn tryEnqueue(self: *HandshakePool, job: *const Job) bool {
        const pos = self.job_tail.load(.monotonic);
        const idx = pos & JOB_MASK;
        const seq = self.job_seqs[idx].load(.acquire);
        const diff: isize = @bitCast(seq -% pos);
        if (diff != 0) return false; // bounded queue full

        self.job_tail.store(pos +% 1, .monotonic);
        self.jobs[idx] = job.*;
        // seq_cst publish pairs with workerLoop's seq_cst waiters.fetchAdd + tryDequeue.
        self.job_seqs[idx].store(pos +% 1, .seq_cst);
        if (self.job_waiters.load(.seq_cst) > 0) {
            self.job_mutex.lockUncancelable(zio());
            self.job_not_empty.signal(zio());
            self.job_mutex.unlock(zio());
        }
        return true;
    }

    fn tryDequeue(self: *HandshakePool, out: *Job) bool {
        var pos = self.job_head.load(.monotonic);
        while (true) {
            const idx = pos & JOB_MASK;
            // seq_cst pairs with dequeueBlocking's seq_cst job_waiters.fetchAdd +
            // tryEnqueue's seq_cst job_seqs.store (formal Dekker on ARMv8/RCpc).
            const seq = self.job_seqs[idx].load(.seq_cst);
            const diff: isize = @bitCast(seq -% (pos +% 1));
            if (diff == 0) {
                if (self.job_head.cmpxchgWeak(pos, pos +% 1, .monotonic, .monotonic)) |actual| {
                    pos = actual;
                    continue;
                }
                out.* = self.jobs[idx];
                std.crypto.secureZero(u8, &self.jobs[idx].hint_ss);
                self.job_seqs[idx].store(pos +% HANDSHAKE_JOB_QUEUE_SIZE, .release);
                return true;
            } else if (diff < 0) {
                return false; // empty
            } else {
                pos = self.job_head.load(.monotonic);
            }
        }
    }

    fn dequeueBlocking(self: *HandshakePool, out: *Job) bool {
        while (true) {
            if (self.closed.load(.acquire)) return false;
            if (self.tryDequeue(out)) return true;

            self.job_mutex.lockUncancelable(zio());
            _ = self.job_waiters.fetchAdd(1, .seq_cst);
            if (self.closed.load(.seq_cst)) {
                _ = self.job_waiters.fetchSub(1, .acq_rel);
                self.job_mutex.unlock(zio());
                return false;
            }
            if (self.tryDequeue(out)) {
                _ = self.job_waiters.fetchSub(1, .acq_rel);
                self.job_mutex.unlock(zio());
                return true;
            }
            self.job_not_empty.waitUncancelable(zio(), &self.job_mutex);
            _ = self.job_waiters.fetchSub(1, .acq_rel);
            self.job_mutex.unlock(zio());
        }
    }

    fn sendWakeup(self: *const HandshakePool) void {
        const sock = self.wake_sock orelse return;
        const target = self.wake_target orelse return;
        const sentinel = [1]u8{0};
        _ = sock.sendToEndpoint(&sentinel, target) catch {};
    }

    fn tryPushResult(self: *HandshakePool, res: *const Result) bool {
        var pos = self.res_tail.load(.monotonic);
        while (true) {
            const idx = pos & RES_MASK;
            const seq = self.res_seqs[idx].load(.acquire);
            const diff: isize = @bitCast(seq -% pos);
            if (diff == 0) {
                if (self.res_tail.cmpxchgWeak(pos, pos +% 1, .monotonic, .monotonic)) |actual| {
                    pos = actual;
                    continue;
                }
                self.results[idx] = res.*;
                // seq_cst publish pairs with main thread's seq_cst main_active=false + hasCompleted().
                self.res_seqs[idx].store(pos +% 1, .seq_cst);
                if (!self.main_active.load(.seq_cst)) {
                    if (!self.wakeup_pending.swap(true, .seq_cst)) {
                        self.sendWakeup();
                    }
                }
                return true;
            } else if (diff < 0) {
                return false; // full — never block workers
            } else {
                pos = self.res_tail.load(.monotonic);
            }
        }
    }

    fn hasCompleted(self: *const HandshakePool) bool {
        const pos = self.res_head.load(.monotonic);
        const seq = self.res_seqs[pos & RES_MASK].load(.seq_cst);
        const diff: isize = @bitCast(seq -% (pos +% 1));
        return diff == 0;
    }

    fn tryPopResult(self: *HandshakePool, out: *Result) bool {
        const pos = self.res_head.load(.monotonic);
        const idx = pos & RES_MASK;
        const seq = self.res_seqs[idx].load(.acquire);
        const diff: isize = @bitCast(seq -% (pos +% 1));
        if (diff != 0) return false;
        out.* = self.results[idx];
        std.crypto.secureZero(u8, &self.results[idx].precomputed_ss);
        self.res_head.store(pos +% 1, .monotonic);
        self.res_seqs[idx].store(pos +% HANDSHAKE_RESULT_QUEUE_SIZE, .release);
        return true;
    }

    fn processJob(self: *const HandshakePool, job: *const Job, csprng: *std.Random.DefaultCsprng) ?Result {
        const preamble = decryptInitiatorStaticFromState(
            self.static_private,
            self.init_chaining_key,
            self.init_hash,
            &job.msg,
        ) catch return null;

        var precomputed_ss: [32]u8 = if (job.has_hint and
            std.crypto.timing_safe.eql([32]u8, preamble.initiator_static, job.hint_wg))
            job.hint_ss
        else
            Noise.precomputeStaticStatic(self.static_private, preamble.initiator_static) catch return null;
        defer std.crypto.secureZero(u8, &precomputed_ss);

        var hs = Noise.Handshake{
            .static_private = self.static_private,
            .static_public = self.static_public,
            .remote_static = preamble.initiator_static,
            .precomputed_ss = precomputed_ss,
            .latest_timestamp = std.mem.zeroes([12]u8),
        };
        defer hs.deinit();
        hs.consumeInitiationFast(&job.msg, preamble) catch return null;

        var ephemeral_secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &ephemeral_secret);
        csprng.fill(&ephemeral_secret);
        const response = hs.createResponseWithEntropy(job.sender_index, ephemeral_secret) catch return null;

        return .{
            .initiator_static = preamble.initiator_static,
            .precomputed_ss = precomputed_ss,
            .timestamp = hs.latest_timestamp,
            .response = response,
            .src = job.src,
            .now_ns = job.now_ns,
        };
    }

    fn workerLoop(self: *HandshakePool, worker_idx: usize) void {
        var seed = self.worker_seeds[worker_idx];
        std.crypto.secureZero(u8, &self.worker_seeds[worker_idx]);
        var csprng = std.Random.DefaultCsprng.init(seed);
        std.crypto.secureZero(u8, &seed);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&csprng));

        var job: Job = undefined;
        while (self.dequeueBlocking(&job)) {
            defer std.crypto.secureZero(u8, &job.hint_ss);
            if (self.processJob(&job, &csprng)) |res_val| {
                var res = res_val;
                defer std.crypto.secureZero(u8, &res.precomputed_ss);
                _ = self.tryPushResult(&res);
            }
        }
    }
} else struct {};

pub const RelayCore = struct {
    allocator: std.mem.Allocator,
    config: Config,
    static_private: [32]u8,
    static_public: [32]u8,
    /// Precomputed WireGuard Noise IK static responder state (R-3).
    mac1_key: [32]u8,
    init_chaining_key: [32]u8,
    init_hash: [32]u8,
    admission: Admission,
    seed: u64,

    conns: Pool(Conn),
    unproven: Lru(Conn) = .{},
    proven: Lru(Conn) = .{},
    by_wg: KeyMap = .{},
    by_endpoint: EndpointMap = .{},

    claims: Pool(Claim),
    claim_lru: Lru(Claim) = .{},
    by_identity: KeyMap = .{},

    client_pkt_spec: BucketSpec,
    client_byte_spec: BucketSpec,
    forward_spec: BucketSpec,
    lru_touch_ns: i128,

    handshake_sources: SourceLimiter,
    status_sources: SourceLimiter,
    forward_budget: TokenBucket,
    next_index: u32,
    trust_epoch: u64 = 1,
    stats: Stats = .{},
    /// Lazily allocated Linux recvmmsg/sendmmsg buffers owned by this RelayCore.
    batch_io: if (builtin.target.os.tag == .linux) ?*BatchUdp.RelayBatchIo else void = if (builtin.target.os.tag == .linux) null else {},
    /// Lazily allocated stateless Noise initiation worker pool (R-5).
    handshake_pool: if (supports_handshake_pool) ?*HandshakePool else void = if (supports_handshake_pool) null else {},
    handshake_pool_attempted: bool = false,
    wake_target: ?messages.Endpoint = null,
    /// Main-thread diagnostics for R-5 async offload verification.
    async_enqueued: u64 = 0,
    async_queue_full_drops: u64 = 0,
    async_ss_hint_hits: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
        static_private: [32]u8,
        static_public: [32]u8,
        admission: Admission,
        now_ns: i128,
    ) !RelayCore {
        var seed_bytes: [12]u8 = undefined;
        zio().random(&seed_bytes);
        var conns = try Pool(Conn).init(allocator, config.max_clients);
        errdefer conns.deinit(allocator);
        var claims = try Pool(Claim).init(allocator, config.max_claims);
        errdefer claims.deinit(allocator);

        var mac1_key: [32]u8 = undefined;
        {
            var h = Blake2s256.init(.{});
            h.update("mac1----");
            h.update(&static_public);
            h.final(&mac1_key);
        }
        var init_chaining_key: [32]u8 = undefined;
        Blake2s256.hash(NOISE_CONSTRUCTION, &init_chaining_key, .{});
        var init_hash: [32]u8 = undefined;
        {
            var h = Blake2s256.init(.{});
            h.update(&init_chaining_key);
            h.update(NOISE_IDENTIFIER);
            h.final(&init_hash);
        }
        wg_crypto.mixHash(&init_hash, &static_public);

        const client_pkt_spec = BucketSpec.init(config.client_pps, config.client_burst);
        const client_byte_spec = BucketSpec.init(config.client_bytes_per_s, config.client_byte_burst);
        const forward_spec = BucketSpec.init(config.forward_pps, config.forward_burst);
        const min_timeout = @min(config.client_idle_timeout_ns, config.unproven_timeout_ns);
        const lru_touch_ns: i128 = @min(ns_per_s, @max(@as(i128, 1), @divTrunc(min_timeout, 4)));

        var core = RelayCore{
            .allocator = allocator,
            .config = config,
            .static_private = static_private,
            .static_public = static_public,
            .mac1_key = mac1_key,
            .init_chaining_key = init_chaining_key,
            .init_hash = init_hash,
            .admission = admission,
            .seed = std.mem.readInt(u64, seed_bytes[0..8], .little),
            .conns = conns,
            .claims = claims,
            .client_pkt_spec = client_pkt_spec,
            .client_byte_spec = client_byte_spec,
            .forward_spec = forward_spec,
            .lru_touch_ns = lru_touch_ns,
            .forward_budget = TokenBucket.full(forward_spec, now_ns),
            .handshake_sources = SourceLimiter.init(
                config.handshakes_per_source_per_s,
                config.handshake_source_burst,
                config.handshake_pps,
                config.handshake_burst,
                config.max_handshake_sources,
                config.trusted_handshake_source,
                now_ns,
            ),
            .status_sources = SourceLimiter.init(
                config.statuses_per_source_per_s,
                config.status_source_burst,
                config.status_pps,
                config.status_burst,
                config.max_handshake_sources,
                null,
                now_ns,
            ),
            .next_index = std.mem.readInt(u32, seed_bytes[8..12], .little),
        };
        errdefer core.deinitMaps();
        try core.by_wg.ensureTotalCapacityContext(allocator, config.max_clients, core.keyCtx());
        try core.by_endpoint.ensureTotalCapacityContext(allocator, config.max_clients, core.epCtx());
        try core.by_identity.ensureTotalCapacityContext(allocator, config.max_claims, core.keyCtx());
        try core.handshake_sources.map.ensureTotalCapacityContext(allocator, config.max_handshake_sources, core.epCtx());
        try core.status_sources.map.ensureTotalCapacityContext(allocator, config.max_handshake_sources, core.epCtx());
        return core;
    }

    pub fn getBatchIo(self: *RelayCore) if (builtin.target.os.tag == .linux) ?*BatchUdp.RelayBatchIo else void {
        if (comptime builtin.target.os.tag != .linux) return;
        if (self.batch_io) |io| return io;
        const io = self.allocator.create(BatchUdp.RelayBatchIo) catch return null;
        io.* = .{};
        io.initInPlace();
        self.batch_io = io;
        return io;
    }

    fn deinitMaps(self: *RelayCore) void {
        self.by_wg.deinit(self.allocator);
        self.by_endpoint.deinit(self.allocator);
        self.by_identity.deinit(self.allocator);
        self.handshake_sources.map.deinit(self.allocator);
        self.status_sources.map.deinit(self.allocator);
    }

    pub fn deinit(self: *RelayCore) void {
        if (comptime supports_handshake_pool) {
            if (self.handshake_pool) |pool| {
                pool.deinit(self.allocator);
                self.handshake_pool = null;
            }
        }
        if (comptime builtin.target.os.tag == .linux) {
            if (self.batch_io) |io| {
                self.allocator.destroy(io);
                self.batch_io = null;
            }
        }
        for (self.conns.items) |*conn| {
            if (conn.precomputed_ss) |*ss| {
                std.crypto.secureZero(u8, ss);
                conn.precomputed_ss = null;
            }
            if (conn.in_use) {
                std.crypto.secureZero(u8, &conn.latest_tai64n);
            }
        }
        self.deinitMaps();
        self.conns.deinit(self.allocator);
        self.claims.deinit(self.allocator);
        std.crypto.secureZero(u8, &self.static_private);
    }

    fn keyCtx(self: *const RelayCore) KeyContext([32]u8) {
        return .{ .seed = self.seed };
    }

    fn epCtx(self: *const RelayCore) KeyContext(EndpointKey) {
        return .{ .seed = self.seed ^ 0x9e3779b97f4a7c15 };
    }

    pub fn connCount(self: *const RelayCore) u32 {
        return self.unproven.len + self.proven.len;
    }

    pub fn provenCount(self: *const RelayCore) u32 {
        return self.proven.len;
    }

    pub fn claimCount(self: *const RelayCore) u32 {
        return self.claim_lru.len;
    }

    fn claimOf(self: *const RelayCore, identity: [32]u8) ?*Claim {
        const i = self.by_identity.getContext(identity, self.keyCtx()) orelse return null;
        return &self.claims.items[i];
    }

    fn connOf(self: *const RelayCore, wg: [32]u8) ?*Conn {
        const i = self.by_wg.getContext(wg, self.keyCtx()) orelse return null;
        return &self.conns.items[i];
    }

    fn resolveConnIndex(self: *const RelayCore, c: *const Claim) ?u32 {
        if (c.conn_idx != NONE) {
            const conn = &self.conns.items[c.conn_idx];
            if (conn.in_use and conn.generation == c.conn_gen) {
                return c.conn_idx;
            }
        }
        return self.by_wg.getContext(c.wg, self.keyCtx());
    }

    fn resolveConnIndexMut(self: *RelayCore, c: *Claim) ?u32 {
        if (c.conn_idx != NONE) {
            const conn = &self.conns.items[c.conn_idx];
            if (conn.in_use and conn.generation == c.conn_gen) {
                return c.conn_idx;
            }
        }
        const i = self.by_wg.getContext(c.wg, self.keyCtx()) orelse {
            c.conn_idx = NONE;
            c.conn_gen = 0;
            return null;
        };
        c.conn_idx = i;
        c.conn_gen = self.conns.items[i].generation;
        return i;
    }

    /// Where an identity can be reached, if its key is proven.
    pub fn endpointOf(self: *const RelayCore, identity: [32]u8) ?messages.Endpoint {
        const claim_ = self.claimOf(identity) orelse return null;
        const ci = self.resolveConnIndex(claim_) orelse return null;
        return self.conns.items[ci].endpoint;
    }

    pub fn keySourceOf(self: *const RelayCore, identity: [32]u8) ?KeySource {
        const claim_ = self.claimOf(identity) orelse return null;
        return claim_.key_source;
    }

    /// True when `identity` already holds a certificate-backed claim whose
    /// verified wire certificate digest matches `digest`. Callers must still
    /// enforce current org trust, revocation, and expiry checks.
    pub fn hasVerifiedCertDigest(self: *const RelayCore, identity: [32]u8, digest: [32]u8) bool {
        const claim_ = self.claimOf(identity) orelse return false;
        if (claim_.key_source != .certificate) return false;
        const cached = claim_.cert_digest orelse return false;
        return std.mem.eql(u8, &cached, &digest);
    }

    /// Admission sources changed (trust reload, revocation): every claim is
    /// re-checked on its next frame.
    pub fn bumpTrustEpoch(self: *RelayCore) void {
        self.trust_epoch +%= 1;
    }

    // ─── Claims ───

    pub const ClaimInput = struct {
        identity: [32]u8,
        /// The identity's own signature over its WireGuard key.
        wg_binding: ?messages.WgBinding = null,
        /// A certificate the sender presented; verified here before its bound
        /// WireGuard key is used.
        org_cert: ?*const [messages.ORG_CERT_WIRE_SIZE]u8 = null,
        /// True when the caller already verified `org_cert`'s Ed25519
        /// signature(s) for this exact packet. Trust, revocation, identity,
        /// and expiry checks still run unconditionally in `vouchedKey`.
        org_cert_verified: bool = false,
        /// A key learned another way (gossip); used only when derived from
        /// the identity, or with `legacy_wg_binding`.
        known_wg: ?[32]u8 = null,
    };

    /// Records that an admitted identity vouches for a WireGuard key. The
    /// caller has already checked admission. Returns false when no
    /// vouched-for key is available or the tables are full of proven work.
    pub fn claim(self: *RelayCore, input: ClaimInput, now_ns: i128) bool {
        const existing_i = self.by_identity.getContext(input.identity, self.keyCtx());
        const current: ?*Claim = if (existing_i) |idx| &self.claims.items[idx] else null;
        const vouched = self.vouchedKey(input, current) orelse return false;
        const conn_i = self.ensureConnIndex(vouched.wg, now_ns) orelse {
            self.stats.dropped[@backingInt(DropReason.overloaded)] += 1;
            return false;
        };
        const conn = &self.conns.items[conn_i];
        if (now_ns - conn.last_seen_ns >= self.lru_touch_ns) {
            conn.last_seen_ns = now_ns;
            self.touchConnIndex(conn_i);
        }

        if (existing_i) |i| {
            const c = &self.claims.items[i];
            c.wg = vouched.wg;
            c.conn_idx = conn_i;
            c.conn_gen = conn.generation;
            c.key_source = vouched.source;
            if (vouched.source == .certificate) {
                c.cert_expires_at = vouched.cert_expires_at;
                c.cert_org_pubkey = vouched.cert_org_pubkey;
                c.cert_issuer_pubkey = vouched.cert_issuer_pubkey;
                c.cert_digest = vouched.cert_digest;
            } else {
                c.cert_digest = null;
                if (vouched.cert_expires_at != 0) {
                    c.cert_expires_at = vouched.cert_expires_at;
                }
            }
            // The caller just admitted this identity (a renewed pass, a
            // reload that still trusts it), so the cached decision is fresh.
            c.trust_epoch = self.trust_epoch;
            if (now_ns - c.last_seen_ns >= self.lru_touch_ns) {
                c.last_seen_ns = now_ns;
                self.touchClaimIndex(i);
            }
            return true;
        }

        const i = self.allocateClaim() orelse {
            self.stats.dropped[@backingInt(DropReason.overloaded)] += 1;
            return false;
        };
        self.claims.items[i] = .{
            .identity = input.identity,
            .wg = vouched.wg,
            .conn_idx = conn_i,
            .conn_gen = conn.generation,
            .key_source = vouched.source,
            .cert_org_pubkey = vouched.cert_org_pubkey,
            .cert_issuer_pubkey = vouched.cert_issuer_pubkey,
            .cert_expires_at = vouched.cert_expires_at,
            .cert_digest = vouched.cert_digest,
            .trust_epoch = self.trust_epoch,
            .last_seen_ns = now_ns,
            .in_use = true,
        };
        self.by_identity.putContext(self.allocator, input.identity, i, self.keyCtx()) catch {
            self.claims.give(i);
            return false;
        };
        self.claim_lru.pushBack(self.claims.items, i);
        self.stats.claims += 1;
        return true;
    }

    const Vouched = struct {
        wg: [32]u8,
        source: KeySource,
        cert_expires_at: i64 = 0,
        cert_org_pubkey: ?[32]u8 = null,
        cert_issuer_pubkey: ?[32]u8 = null,
        cert_digest: ?[32]u8 = null,
    };

    fn vouchedKey(self: *const RelayCore, input: ClaimInput, current: ?*const Claim) ?Vouched {
        if (input.org_cert) |cert_wire| {
            const cert = Org.NodeCertificate.deserialize(cert_wire);
            // Only a trusted organisation's certificate vouches, whether or
            // not this key was recorded from one before: a certificate from an
            // organisation of the sender's own making must not rebind an
            // admitted identity to a key the sender holds.
            if (cert.boundWgPubkey()) |wg| if (self.admission.trustsOrg(self.admission.ctx, cert.org_pubkey)) {
                const incoming_issuer: ?[32]u8 = if (cert.isDelegated()) cert.issuer_pubkey else null;
                const not_revoked = !self.admission.orgRevokes(self.admission.ctx, cert.org_pubkey, input.identity) and
                    (if (incoming_issuer) |issuer| !self.admission.orgRevokes(self.admission.ctx, cert.org_pubkey, issuer) else true);
                const valid = not_revoked and
                    std.mem.eql(u8, &cert.node_pubkey, &input.identity) and
                    cert.isValidAt(wallSeconds(), self.config.cert_skew_s);
                if (valid) {
                    const digest = Org.certDigest(cert_wire);
                    const seen = if (current) |c| blk: {
                        const same_digest = if (c.cert_digest) |d| std.mem.eql(u8, &d, &digest) else false;
                        const same_org = if (c.cert_org_pubkey) |opk| std.mem.eql(u8, &opk, &cert.org_pubkey) else false;
                        const same_issuer = if (c.cert_issuer_pubkey) |ci|
                            if (incoming_issuer) |ii| std.mem.eql(u8, &ci, &ii) else false
                        else
                            incoming_issuer == null;
                        break :blk c.key_source == .certificate and
                            same_digest and
                            std.mem.eql(u8, &c.wg, &wg) and
                            c.cert_expires_at == cert.expires_at and
                            same_org and
                            same_issuer;
                    } else false;
                    if (seen or input.org_cert_verified or Org.verifyCertificate(&cert)) {
                        return .{
                            .wg = wg,
                            .source = .certificate,
                            .cert_expires_at = cert.expires_at,
                            .cert_org_pubkey = cert.org_pubkey,
                            .cert_issuer_pubkey = incoming_issuer,
                            .cert_digest = digest,
                        };
                    }
                }
            };
        }
        if (input.wg_binding) |binding| {
            // Verify only when the binding would change what is recorded.
            if (current) |c| {
                if (c.key_source == .binding and std.mem.eql(u8, &c.wg, &binding.wg_pubkey)) {
                    return .{ .wg = binding.wg_pubkey, .source = .binding };
                }
            }
            if (Binding.verify(input.identity, binding)) return .{ .wg = binding.wg_pubkey, .source = .binding };
        }
        if (current) |c| {
            // A bare ping keeps the key vouched for earlier.
            if (c.key_source != .legacy_gossip or self.config.legacy_wg_binding) {
                return .{
                    .wg = c.wg,
                    .source = c.key_source,
                    .cert_expires_at = c.cert_expires_at,
                    .cert_org_pubkey = c.cert_org_pubkey,
                    .cert_issuer_pubkey = c.cert_issuer_pubkey,
                    .cert_digest = c.cert_digest,
                };
            }
        }
        if (input.known_wg) |wg| {
            if (Binding.isDerived(input.identity, wg)) return .{ .wg = wg, .source = .derived };
            if (self.config.legacy_wg_binding) return .{ .wg = wg, .source = .legacy_gossip };
        }
        return null;
    }

    fn ensureConnIndex(self: *RelayCore, wg: [32]u8, now_ns: i128) ?u32 {
        if (self.by_wg.getContext(wg, self.keyCtx())) |existing_i| return existing_i;
        if (self.unproven.len >= self.config.max_unproven) self.evictOldestUnproven();
        const i = self.conns.take() orelse blk: {
            self.evictOldestUnproven();
            self.expireConns(now_ns, 4);
            break :blk self.conns.take() orelse return null;
        };
        const next_gen = self.conns.items[i].generation +% 1;
        const gen: u32 = if (next_gen == 0) 1 else next_gen;
        self.conns.items[i] = .{
            .wg = wg,
            .last_seen_ns = now_ns,
            .packets = TokenBucket.full(self.client_pkt_spec, now_ns),
            .bytes = TokenBucket.full(self.client_byte_spec, now_ns),
            .generation = gen,
            .in_use = true,
        };
        self.by_wg.putContext(self.allocator, wg, i, self.keyCtx()) catch {
            self.conns.give(i);
            return null;
        };
        self.unproven.pushBack(self.conns.items, i);
        return i;
    }

    fn evictOldestUnproven(self: *RelayCore) void {
        if (self.unproven.head == NONE) return;
        self.releaseConn(self.unproven.head);
        self.stats.evicted += 1;
    }

    /// Takes a claim slot, evicting the oldest claim whose key is not proven
    /// when the pool is full. A claim whose key is proven is never displaced:
    /// when only those remain the new claim is refused (overloaded). The scan
    /// is bounded by the pool and runs only on a full pool, at claim rate.
    fn allocateClaim(self: *RelayCore) ?u32 {
        if (self.claims.take()) |i| return i;
        var i = self.claim_lru.head;
        while (i != NONE) : (i = self.claims.items[i].next) {
            const c = &self.claims.items[i];
            const proven = if (self.resolveConnIndex(c)) |ci| self.conns.items[ci].endpoint != null else false;
            if (!proven) break;
        }
        if (i == NONE) return null;
        self.releaseClaim(i);
        self.stats.evicted += 1;
        return self.claims.take();
    }

    // ─── Endpoint proof ───

    fn verifyMac1Cached(self: *const RelayCore, msg: *const Noise.HandshakeInitiation) bool {
        const msg_bytes = std.mem.asBytes(msg);
        var expected: [16]u8 = undefined;
        Blake2s128.hash(msg_bytes[0..116], &expected, .{ .key = &self.mac1_key });
        return std.crypto.timing_safe.eql([16]u8, expected, msg.mac1);
    }

    fn decryptInitiatorStaticCached(self: *const RelayCore, msg: *const Noise.HandshakeInitiation) !Noise.NoisePreamble {
        return decryptInitiatorStaticFromState(self.static_private, self.init_chaining_key, self.init_hash, msg);
    }

    fn getOrComputePrecomputedSS(self: *const RelayCore, conn: *Conn) ![32]u8 {
        if (conn.precomputed_ss) |ss| return ss;
        const computed = std.crypto.dh.X25519.scalarmult(self.static_private, conn.wg) catch
            return error.WeakPublicKey;
        var all_zero = true;
        for (computed) |byte| {
            if (byte != 0) {
                all_zero = false;
                break;
            }
        }
        if (all_zero) return error.WeakPublicKey;
        conn.precomputed_ss = computed;
        return computed;
    }

    fn admitInitiation(
        self: *RelayCore,
        packet: []const u8,
        src: messages.Endpoint,
        now_ns: i128,
        out_msg: *Noise.HandshakeInitiation,
    ) bool {
        if (packet.len != @sizeOf(Noise.HandshakeInitiation)) return false;
        if (std.mem.readInt(u32, packet[0..4], .little) != 1) return false;
        @memcpy(std.mem.asBytes(out_msg), packet);
        if (!self.verifyMac1Cached(out_msg)) return false;
        if (!self.handshake_sources.allow(self.allocator, self.epCtx(), src, now_ns)) {
            self.stats.handshakes_refused += 1;
            return false;
        }
        return true;
    }

    fn finishInitiationSync(
        self: *RelayCore,
        msg: *const Noise.HandshakeInitiation,
        src: messages.Endpoint,
        now_ns: i128,
    ) ?Noise.HandshakeResponse {
        const preamble = self.decryptInitiatorStaticCached(msg) catch return null;
        const i = self.by_wg.getContext(preamble.initiator_static, self.keyCtx()) orelse return null;
        const conn = &self.conns.items[i];

        const precomputed_ss = self.getOrComputePrecomputedSS(conn) catch return null;
        var hs = Noise.Handshake{
            .static_private = self.static_private,
            .static_public = self.static_public,
            .remote_static = conn.wg,
            .precomputed_ss = precomputed_ss,
            .latest_timestamp = conn.latest_tai64n,
        };
        defer hs.deinit();
        hs.consumeInitiationFast(msg, preamble) catch return null;
        self.next_index +%= 1;
        const response = hs.createResponse(self.next_index) catch return null;

        conn.latest_tai64n = hs.latest_timestamp;
        self.prove(i, src, now_ns);
        return response;
    }

    /// Configures the local UDP wakeup endpoint used by the R-5 handshake pool
    /// to wake the event loop when a worker finishes while the loop is polling.
    /// Must be called before the first `submitInitiation` (lazily before spawn).
    pub fn setWakeupTarget(self: *RelayCore, target: ?messages.Endpoint) void {
        self.wake_target = target;
    }

    pub fn hasHandshakePool(self: *const RelayCore) bool {
        if (comptime !supports_handshake_pool) return false;
        return self.handshake_pool != null;
    }

    pub fn handshakeWorkerCount(self: *const RelayCore) usize {
        if (comptime !supports_handshake_pool) return 0;
        const pool = self.handshake_pool orelse return 0;
        return pool.worker_count;
    }

    pub fn markMainActive(self: *RelayCore) void {
        if (comptime !supports_handshake_pool) return;
        const pool = self.handshake_pool orelse return;
        pool.main_active.store(true, .seq_cst);
    }

    pub fn disarmAndMarkIdle(self: *RelayCore) void {
        if (comptime !supports_handshake_pool) return;
        const pool = self.handshake_pool orelse return;
        pool.wakeup_pending.store(false, .seq_cst);
        pool.main_active.store(false, .seq_cst);
    }

    pub fn hasCompletedInitiations(self: *const RelayCore) bool {
        if (comptime !supports_handshake_pool) return false;
        const pool = self.handshake_pool orelse return false;
        return pool.hasCompleted();
    }

    fn ensureHandshakePool(self: *RelayCore) if (supports_handshake_pool) ?*HandshakePool else void {
        if (comptime !supports_handshake_pool) return;
        if (self.handshake_pool) |p| return p;
        if (self.handshake_pool_attempted) return null;
        self.handshake_pool_attempted = true;

        const target_workers = resolvedHandshakeWorkers(self.config.handshake_workers);
        if (target_workers == 0) return null;

        const pool = self.allocator.create(HandshakePool) catch return null;
        pool.initInPlace(
            self.static_private,
            self.static_public,
            self.init_chaining_key,
            self.init_hash,
            self.wake_target,
        );
        // ensureHandshakePool runs on the main thread during active packet
        // processing; mark active before spawning so the first completion does
        // not emit a redundant self-wakeup while the batch is still draining.
        pool.main_active.store(true, .seq_cst);
        if (pool.spawnWorkers(target_workers) == 0) {
            pool.deinit(self.allocator);
            return null;
        }
        self.handshake_pool = pool;
        return pool;
    }

    /// Validates MAC1 and rate limits on the main thread, then offloads Noise IK
    /// X25519 crypto to the bounded worker pool (or runs synchronously when
    /// single-core / disabled). Never blocks and never allocates on queue full.
    pub fn submitInitiation(self: *RelayCore, packet: []const u8, src: messages.Endpoint, now_ns: i128) SubmitOutcome {
        var msg: Noise.HandshakeInitiation = undefined;
        if (!self.admitInitiation(packet, src, now_ns, &msg)) return .rejected;

        if (comptime supports_handshake_pool) {
            if (self.ensureHandshakePool()) |pool| {
                self.next_index +%= 1;
                var job = HandshakePool.Job{
                    .msg = msg,
                    .src = src,
                    .now_ns = now_ns,
                    .sender_index = self.next_index,
                    .has_hint = false,
                    .hint_wg = std.mem.zeroes([32]u8),
                    .hint_ss = std.mem.zeroes([32]u8),
                };
                defer std.crypto.secureZero(u8, &job.hint_ss);
                if (self.by_endpoint.getContext(EndpointKey.of(src), self.epCtx())) |ci| {
                    const conn = &self.conns.items[ci];
                    if (conn.precomputed_ss) |ss| {
                        job.has_hint = true;
                        job.hint_wg = conn.wg;
                        job.hint_ss = ss;
                        self.async_ss_hint_hits += 1;
                    }
                }
                if (pool.tryEnqueue(&job)) {
                    self.async_enqueued += 1;
                    return .queued;
                }
                self.async_queue_full_drops += 1;
                self.stats.handshakes_refused += 1;
                self.stats.dropped[@backingInt(DropReason.overloaded)] += 1;
                return .rejected;
            }
        }

        if (self.finishInitiationSync(&msg, src, now_ns)) |response| {
            return .{ .immediate = response };
        }
        return .rejected;
    }

    /// Drains completed worker handshakes on the main thread, enforcing claimed-key
    /// lookup and monotonic TAI64N anti-replay before committing endpoint proof.
    /// Returns the number of verified responses written to `out`.
    pub fn drainInitiationResults(self: *RelayCore, now_ns: i128, out: []CompletedResponse) usize {
        if (comptime !supports_handshake_pool) return 0;
        const pool = self.handshake_pool orelse return 0;
        var count: usize = 0;
        var res: HandshakePool.Result = undefined;
        while (count < out.len and pool.tryPopResult(&res)) {
            if (self.commitInitiationResult(&res, now_ns)) |completed| {
                out[count] = completed;
                count += 1;
            }
        }
        return count;
    }

    fn commitInitiationResult(
        self: *RelayCore,
        res: *HandshakePool.Result,
        now_ns: i128,
    ) ?CompletedResponse {
        defer std.crypto.secureZero(u8, &res.precomputed_ss);
        const i = self.by_wg.getContext(res.initiator_static, self.keyCtx()) orelse return null;
        const conn = &self.conns.items[i];
        if (std.mem.order(u8, &res.timestamp, &conn.latest_tai64n) != .gt) return null;
        if (conn.precomputed_ss == null) {
            conn.precomputed_ss = res.precomputed_ss;
        }
        conn.latest_tai64n = res.timestamp;
        self.prove(i, res.src, @max(res.now_ns, now_ns));
        return .{
            .response = res.response,
            .src = res.src,
        };
    }

    /// Answers a Noise initiation synchronously, proving the source endpoint for
    /// the initiator's WireGuard key. Returns the response to send back, or null
    /// when the packet is not a valid, fresh initiation for a claimed key.
    pub fn handleInitiation(self: *RelayCore, packet: []const u8, src: messages.Endpoint, now_ns: i128) ?Noise.HandshakeResponse {
        var msg: Noise.HandshakeInitiation = undefined;
        if (!self.admitInitiation(packet, src, now_ns, &msg)) return null;
        return self.finishInitiationSync(&msg, src, now_ns);
    }

    /// Marks a WireGuard key proven at an endpoint after a handshake another
    /// component verified (the userspace WireGuard device).
    pub fn markProven(self: *RelayCore, wg: [32]u8, src: messages.Endpoint, now_ns: i128) void {
        const i = self.by_wg.getContext(wg, self.keyCtx()) orelse return;
        self.prove(i, src, now_ns);
    }

    fn prove(self: *RelayCore, i: u32, src: messages.Endpoint, now_ns: i128) void {
        const conn = &self.conns.items[i];
        const key = EndpointKey.of(src);
        if (self.by_endpoint.getContext(key, self.epCtx())) |owner| {
            // A NAT mapping now belongs to another key.
            if (owner != i) self.unprove(owner);
        }
        if (conn.endpoint) |old| {
            if (!old.eql(src)) _ = self.by_endpoint.removeContext(EndpointKey.of(old), self.epCtx());
        }
        self.by_endpoint.putContext(self.allocator, key, i, self.epCtx()) catch return;
        if (conn.endpoint == null) {
            self.unproven.remove(self.conns.items, i);
            self.proven.pushBack(self.conns.items, i);
        }
        conn.endpoint = src;
        conn.last_seen_ns = now_ns;
        self.touchConnIndex(i);
        self.stats.proofs += 1;
    }

    fn unprove(self: *RelayCore, i: u32) void {
        const conn = &self.conns.items[i];
        const old = conn.endpoint orelse return;
        _ = self.by_endpoint.removeContext(EndpointKey.of(old), self.epCtx());
        conn.endpoint = null;
        self.proven.remove(self.conns.items, i);
        self.unproven.pushBack(self.conns.items, i);
    }

    /// The delivery status to send for a frame dropped for `reason`, or null
    /// when none applies or the status limits are spent.
    pub fn statusFor(self: *RelayCore, reason: DropReason, src: messages.Endpoint, now_ns: i128) ?AppStatus.Code {
        const code: AppStatus.Code = switch (reason) {
            .malformed => return null,
            // The endpoint is not (or no longer) proven for the sender's key.
            .unproven_sender, .spoofed_sender => .handshake_again,
            .not_admitted => .not_admitted,
            .rate_limited => .rate_limited,
            .unknown_destination => .offline,
            .overloaded => .overloaded,
        };
        if (self.config.status_pps <= 0) return null;
        if (!self.status_sources.allow(self.allocator, self.epCtx(), src, now_ns)) return null;
        return code;
    }

    // ─── Forwarding ───

    /// Decides where a frame from `src` claiming `sender` and addressed to
    /// `destination` goes. `len` is the frame size, charged to the sender.
    pub fn route(self: *RelayCore, sender: [32]u8, destination: [32]u8, len: usize, src: messages.Endpoint, now_ns: i128) Route {
        const decision = self.decide(sender, destination, len, src, now_ns);
        switch (decision) {
            .forward => self.stats.forwarded += 1,
            .drop => |reason| self.stats.dropped[@backingInt(reason)] += 1,
        }
        return decision;
    }

    fn decide(self: *RelayCore, sender: [32]u8, destination: [32]u8, len: usize, src: messages.Endpoint, now_ns: i128) Route {
        const ci = self.by_endpoint.getContext(EndpointKey.of(src), self.epCtx()) orelse return .{ .drop = .unproven_sender };
        const conn = &self.conns.items[ci];
        const claim_i = self.by_identity.getContext(sender, self.keyCtx()) orelse return .{ .drop = .spoofed_sender };
        const claim_ = &self.claims.items[claim_i];
        if (claim_.conn_idx != ci or claim_.conn_gen != conn.generation) {
            if (!std.mem.eql(u8, &claim_.wg, &conn.wg)) return .{ .drop = .spoofed_sender };
            claim_.conn_idx = ci;
            claim_.conn_gen = conn.generation;
        }
        if (!self.stillAdmitted(claim_)) return .{ .drop = .not_admitted };

        if (!conn.packets.take(self.client_pkt_spec, 1, now_ns)) return .{ .drop = .rate_limited };
        if (!conn.bytes.take(self.client_byte_spec, @intCast(len), now_ns)) return .{ .drop = .rate_limited };
        if (now_ns - conn.last_seen_ns >= self.lru_touch_ns) {
            conn.last_seen_ns = now_ns;
            self.touchConnIndex(ci);
        }
        // An active sender is neither the oldest claim nor an idle one.
        if (now_ns - claim_.last_seen_ns >= self.lru_touch_ns) {
            claim_.last_seen_ns = now_ns;
            self.touchClaimIndex(claim_i);
        }

        const dest_claim_i = self.by_identity.getContext(destination, self.keyCtx()) orelse return .{ .drop = .unknown_destination };
        const dest_claim = &self.claims.items[dest_claim_i];
        const dest_conn_i = self.resolveConnIndexMut(dest_claim) orelse return .{ .drop = .unknown_destination };
        const dest_ep = self.conns.items[dest_conn_i].endpoint orelse return .{ .drop = .unknown_destination };
        if (!self.forward_budget.take(self.forward_spec, 1, now_ns)) return .{ .drop = .overloaded };
        return .{ .forward = dest_ep };
    }

    fn stillAdmitted(self: *RelayCore, c: *Claim) bool {
        if (c.cert_expires_at != 0 and wallSeconds() >= c.cert_expires_at +| self.config.cert_skew_s) {
            // Certificate expired: only allow if independently admitted without it.
            if (!self.admission.admits(self.admission.ctx, c.identity)) return false;
            c.trust_epoch = self.trust_epoch;
            c.cert_expires_at = 0;
            c.cert_org_pubkey = null;
            c.cert_issuer_pubkey = null;
            c.cert_digest = null;
            return true;
        }
        if (c.trust_epoch == self.trust_epoch) return true;
        return self.recheck(c);
    }

    fn recheck(self: *RelayCore, c: *Claim) bool {
        if (c.cert_org_pubkey) |org_pk| {
            const org_ok = self.admission.trustsOrg(self.admission.ctx, org_pk) and
                !self.admission.orgRevokes(self.admission.ctx, org_pk, c.identity) and
                (if (c.cert_issuer_pubkey) |issuer| !self.admission.orgRevokes(self.admission.ctx, org_pk, issuer) else true);
            if (org_ok) {
                // SECURITY (P0-9): preserve `cert_expires_at` across trust_epoch
                // bumps so a reload or unrelated revocation never disables expiry.
                c.trust_epoch = self.trust_epoch;
                return true;
            }
            // Org is no longer trusted or node/issuer was revoked; check if
            // independently admitted (e.g., explicit authorized key).
            if (!self.admission.admits(self.admission.ctx, c.identity)) return false;
            c.trust_epoch = self.trust_epoch;
            c.cert_org_pubkey = null;
            c.cert_issuer_pubkey = null;
            c.cert_expires_at = 0;
            c.cert_digest = null;
            return true;
        }
        if (!self.admission.admits(self.admission.ctx, c.identity)) return false;
        c.trust_epoch = self.trust_epoch;
        return true;
    }

    // ─── Expiry ───

    /// Forgets connections and claims past their timeouts, oldest first, at
    /// most `budget` of each.
    pub fn expire(self: *RelayCore, now_ns: i128, budget: u32) void {
        self.expireConns(now_ns, budget);
        var left = budget;
        while (left > 0 and self.claim_lru.head != NONE) : (left -= 1) {
            const i = self.claim_lru.head;
            if (now_ns - self.claims.items[i].last_seen_ns < self.config.client_idle_timeout_ns) break;
            self.releaseClaim(i);
        }
    }

    fn expireConns(self: *RelayCore, now_ns: i128, budget: u32) void {
        var left = budget;
        while (left > 0 and self.unproven.head != NONE) : (left -= 1) {
            const i = self.unproven.head;
            if (now_ns - self.conns.items[i].last_seen_ns < self.config.unproven_timeout_ns) break;
            self.releaseConn(i);
        }
        left = budget;
        while (left > 0 and self.proven.head != NONE) : (left -= 1) {
            const i = self.proven.head;
            if (now_ns - self.conns.items[i].last_seen_ns < self.config.client_idle_timeout_ns) break;
            self.releaseConn(i);
        }
    }

    /// Forgets an identity at once (revocation, leave). Its key's proof stays
    /// until it expires, but no frame can name the identity as sender.
    pub fn forget(self: *RelayCore, identity: [32]u8) void {
        const i = self.by_identity.getContext(identity, self.keyCtx()) orelse return;
        self.releaseClaim(i);
    }

    fn touchConnIndex(self: *RelayCore, i: u32) void {
        const conn = &self.conns.items[i];
        if (conn.next == NONE) return;
        const list = if (conn.endpoint != null) &self.proven else &self.unproven;
        list.remove(self.conns.items, i);
        list.pushBack(self.conns.items, i);
    }

    fn touchClaimIndex(self: *RelayCore, i: u32) void {
        if (self.claims.items[i].next == NONE) return;
        self.claim_lru.remove(self.claims.items, i);
        self.claim_lru.pushBack(self.claims.items, i);
    }

    fn releaseConn(self: *RelayCore, i: u32) void {
        const conn = &self.conns.items[i];
        if (!conn.in_use) return;
        if (conn.endpoint) |ep| {
            _ = self.by_endpoint.removeContext(EndpointKey.of(ep), self.epCtx());
            self.proven.remove(self.conns.items, i);
        } else {
            self.unproven.remove(self.conns.items, i);
        }
        _ = self.by_wg.removeContext(conn.wg, self.keyCtx());
        if (conn.precomputed_ss) |*ss| {
            std.crypto.secureZero(u8, ss);
            conn.precomputed_ss = null;
        }
        std.crypto.secureZero(u8, &conn.latest_tai64n);
        conn.endpoint = null;
        self.conns.give(i);
    }

    fn releaseClaim(self: *RelayCore, i: u32) void {
        const c = &self.claims.items[i];
        if (!c.in_use) return;
        self.claim_lru.remove(self.claims.items, i);
        _ = self.by_identity.removeContext(c.identity, self.keyCtx());
        self.claims.give(i);
    }
};

// ─── Tests ───

const testing = std.testing;
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;

const TestAdmission = struct {
    denied: ?[32]u8 = null,
    /// The one organisation whose certificates vouch (none by default).
    trusted_org: ?[32]u8 = null,
    /// When set, `orgRevokes` reports this node as revoked under `trusted_org`.
    revoked_node: ?[32]u8 = null,

    fn admits(ctx: *anyopaque, identity: [32]u8) bool {
        const self: *TestAdmission = @ptrCast(@alignCast(ctx));
        if (self.denied) |d| return !std.mem.eql(u8, &d, &identity);
        return true;
    }

    fn trustsOrg(ctx: *anyopaque, org_pubkey: [32]u8) bool {
        const self: *TestAdmission = @ptrCast(@alignCast(ctx));
        const trusted = self.trusted_org orelse return false;
        return std.mem.eql(u8, &trusted, &org_pubkey);
    }

    fn orgRevokes(ctx: *anyopaque, org_pubkey: [32]u8, node: [32]u8) bool {
        const self: *TestAdmission = @ptrCast(@alignCast(ctx));
        const trusted = self.trusted_org orelse return false;
        const revoked = self.revoked_node orelse return false;
        return std.mem.eql(u8, &trusted, &org_pubkey) and std.mem.eql(u8, &revoked, &node);
    }

    fn get(self: *TestAdmission) Admission {
        return .{ .ctx = self, .admits = admits, .trustsOrg = trustsOrg, .orgRevokes = orgRevokes };
    }
};

/// A client identity as mobile contexts derive it: WireGuard key = clamped seed.
const TestClient = struct {
    identity: [32]u8,
    wg_private: [32]u8,
    wg_public: [32]u8,
    binding: messages.WgBinding,
    ts: u64 = 1,

    fn init(seed_byte: u8) !TestClient {
        const seed = @as([32]u8, @splat(seed_byte));
        const kp = try Ed25519.KeyPair.generateDeterministic(seed);
        var private = seed;
        private[0] &= 248;
        private[31] &= 127;
        private[31] |= 64;
        const public = X25519.recoverPublicKey(private);
        return .{
            .identity = kp.public_key.toBytes(),
            .wg_private = private,
            .wg_public = public,
            .binding = try Binding.signWithSeed(seed, public),
        };
    }

    fn claimInput(self: *const TestClient) RelayCore.ClaimInput {
        return .{ .identity = self.identity, .wg_binding = self.binding };
    }

    /// A Noise initiation with a strictly increasing TAI64N timestamp.
    fn initiation(self: *TestClient, relay_public: [32]u8) ![@sizeOf(Noise.HandshakeInitiation)]u8 {
        var hs = try Noise.Handshake.init(self.wg_private, self.wg_public, relay_public);
        defer hs.deinit();
        var ephemeral: [32]u8 = undefined;
        zio().random(&ephemeral);
        var ts = std.mem.zeroes([12]u8);
        std.mem.writeInt(u64, ts[0..8], 0x4000000000000000 + self.ts, .big);
        self.ts += 1;
        const msg = try hs.createInitiationWithEntropy(7, ephemeral, ts);
        return std.mem.toBytes(msg);
    }
};

const TestRelay = struct {
    admission: TestAdmission = .{},
    private: [32]u8,
    public: [32]u8,

    fn init() !TestRelay {
        var private = @as([32]u8, @splat(0x55));
        private[0] &= 248;
        private[31] &= 127;
        private[31] |= 64;
        return .{ .private = private, .public = X25519.recoverPublicKey(private) };
    }

    fn core(self: *TestRelay, config: Config) !RelayCore {
        return RelayCore.init(testing.allocator, config, self.private, self.public, self.admission.get(), 0);
    }
};

fn addr(last: u8, port: u16) messages.Endpoint {
    return messages.Endpoint.initV4(.{ 198, 51, 100, last }, port);
}

fn smallConfig() Config {
    return .{ .max_clients = 64, .max_unproven = 16, .max_claims = 128, .max_handshake_sources = 64 };
}

fn proveClient(core: *RelayCore, relay_public: [32]u8, client: *TestClient, at: messages.Endpoint, now: i128) !void {
    try testing.expect(core.claim(client.claimInput(), now));
    const init_bytes = try client.initiation(relay_public);
    try testing.expect(core.handleInitiation(&init_bytes, at, now) != null);
}

test "a proven client's frames reach a proven destination" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);

    const r = core.route(alice.identity, bob.identity, 200, addr(1, 4000), 1);
    try testing.expect(r == .forward);
    try testing.expect(r.forward.eql(addr(2, 4000)));
    try testing.expectEqual(@as(u32, 2), core.provenCount());
}

test "frames naming someone else as sender are dropped" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    var mallory = try TestClient.init(3);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    try proveClient(&core, relay.public, &mallory, addr(3, 4000), 0);

    try testing.expectEqual(Route{ .drop = .spoofed_sender }, core.route(alice.identity, bob.identity, 200, addr(3, 4000), 1));
    const stranger = try TestClient.init(4);
    try testing.expectEqual(Route{ .drop = .spoofed_sender }, core.route(stranger.identity, bob.identity, 200, addr(3, 4000), 1));
}

test "frames from an unproven endpoint are dropped" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    const alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try testing.expect(core.claim(alice.claimInput(), 0));
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);

    try testing.expectEqual(Route{ .drop = .unproven_sender }, core.route(alice.identity, bob.identity, 100, addr(1, 4000), 1));
    // Bob cannot reach Alice until she proves an endpoint either.
    try testing.expectEqual(Route{ .drop = .unknown_destination }, core.route(bob.identity, alice.identity, 100, addr(2, 4000), 1));
}

test "a replayed initiation cannot move a client to another endpoint" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);
    try testing.expect(core.claim(alice.claimInput(), 0));
    const captured = try alice.initiation(relay.public);
    try testing.expect(core.handleInitiation(&captured, addr(1, 4000), 0) != null);

    // An on-path observer replays the same initiation from its own address.
    try testing.expect(core.handleInitiation(&captured, addr(66, 5000), 1) == null);
    try testing.expect(core.endpointOf(alice.identity).?.eql(addr(1, 4000)));
}

test "a claim without a Noise handshake never forwards" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    const victim = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    // An attacker replays the victim's ping (binding included) from its endpoint.
    try testing.expect(core.claim(victim.claimInput(), 0));
    try testing.expectEqual(Route{ .drop = .unproven_sender }, core.route(victim.identity, bob.identity, 100, addr(66, 5000), 1));
}

test "a WireGuard key claimed without the owner's signature cannot be proven" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    const victim = try TestClient.init(1);
    var attacker = try TestClient.init(9);

    // The attacker claims the victim's identity with its own key, signed by itself.
    var forged = victim.claimInput();
    forged.wg_binding = attacker.binding;
    try testing.expect(!core.claim(forged, 0));
    // Or offers its key as an unsigned "known" key: refused unless derived.
    try testing.expect(!core.claim(.{ .identity = victim.identity, .known_wg = attacker.wg_public }, 0));

    const init_bytes = try attacker.initiation(relay.public);
    try testing.expect(core.handleInitiation(&init_bytes, addr(66, 5000), 0) == null);
    try testing.expect(core.endpointOf(victim.identity) == null);
}

test "vouching for someone else's key neither locks them out nor lets anyone send as them" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var victim = try TestClient.init(1);
    var bob = try TestClient.init(2);
    const attacker_seed = @as([32]u8, @splat(9));
    const attacker = try Ed25519.KeyPair.generateDeterministic(attacker_seed);

    // The attacker signs the victim's public WireGuard key as its own, first.
    const stolen = try Binding.signWithSeed(attacker_seed, victim.wg_public);
    try testing.expect(core.claim(.{ .identity = attacker.public_key.toBytes(), .wg_binding = stolen }, 0));

    // The victim still claims and proves its key.
    try proveClient(&core, relay.public, &victim, addr(1, 4000), 1);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 1);
    try testing.expect(core.route(victim.identity, bob.identity, 100, addr(1, 4000), 2) == .forward);
    try testing.expect(core.route(bob.identity, victim.identity, 100, addr(2, 4000), 2) == .forward);

    // The attacker cannot prove the key from its own endpoint, so its frames go nowhere.
    try testing.expectEqual(Route{ .drop = .unproven_sender }, core.route(attacker.public_key.toBytes(), bob.identity, 100, addr(66, 5000), 2));
}

test "derived keys and certificate-bound keys are vouched for" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();

    const daemon = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x31)));
    const derived = try X25519.publicKeyFromEd25519(daemon.public_key);
    try testing.expect(core.claim(.{ .identity = daemon.public_key.toBytes(), .known_wg = derived }, 0));
    try testing.expectEqual(KeySource.derived, core.keySourceOf(daemon.public_key.toBytes()).?);

    const org = Org.generateOrgKeyPair();
    relay.admission.trusted_org = org.public_key.toBytes();
    const node = try TestClient.init(4);
    const cert = try Org.issueCertificateV2(org, node.identity, node.wg_public, "n", 0);
    var wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&wire);
    try testing.expect(core.claim(.{ .identity = node.identity, .org_cert = &wire }, 0));
    try testing.expectEqual(KeySource.certificate, core.keySourceOf(node.identity).?);

    // A certificate for someone else does not vouch.
    const other = try TestClient.init(5);
    try testing.expect(!core.claim(.{ .identity = other.identity, .org_cert = &wire }, 0));
}

test "a certificate from an untrusted organisation does not vouch and cannot rebind an existing claim" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var victim = try TestClient.init(1);
    var bob = try TestClient.init(2);
    var attacker = try TestClient.init(9);
    try proveClient(&core, relay.public, &victim, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);

    // The attacker mints an organisation of its own and certifies the
    // victim's identity with a WireGuard key the attacker holds.
    const rogue = Org.generateOrgKeyPair();
    const cert = try Org.issueCertificateV2(rogue, victim.identity, attacker.wg_public, "v", 0);
    var wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&wire);

    // Presented on a ping in the victim's name, it leaves the earlier binding in place.
    try testing.expect(core.claim(.{ .identity = victim.identity, .org_cert = &wire }, 1));
    try testing.expectEqual(KeySource.binding, core.keySourceOf(victim.identity).?);
    // The attacker proves its own key, yet cannot send as the victim, and
    // the victim keeps receiving at its own endpoint.
    try testing.expect(core.claim(attacker.claimInput(), 1));
    const init_bytes = try attacker.initiation(relay.public);
    try testing.expect(core.handleInitiation(&init_bytes, addr(66, 5000), 1) != null);
    try testing.expectEqual(Route{ .drop = .spoofed_sender }, core.route(victim.identity, bob.identity, 100, addr(66, 5000), 2));
    const to_victim = core.route(bob.identity, victim.identity, 100, addr(2, 4000), 2);
    try testing.expect(to_victim == .forward and to_victim.forward.eql(addr(1, 4000)));

    // Without an earlier claim the certificate vouches for nothing at all.
    core.forget(victim.identity);
    try testing.expect(!core.claim(.{ .identity = victim.identity, .org_cert = &wire }, 3));
    try testing.expect(core.keySourceOf(victim.identity) == null);
    // The same certificate vouches once its organisation is trusted.
    relay.admission.trusted_org = rogue.public_key.toBytes();
    try testing.expect(core.claim(.{ .identity = victim.identity, .org_cert = &wire }, 3));
    try testing.expectEqual(KeySource.certificate, core.keySourceOf(victim.identity).?);
}

test "legacy gossip keys are accepted only when enabled" {
    var relay = try TestRelay.init();
    var plain = try relay.core(smallConfig());
    defer plain.deinit();
    var alice = try TestClient.init(1);
    try testing.expect(!plain.claim(.{ .identity = alice.identity, .known_wg = alice.wg_public }, 0));

    var config = smallConfig();
    config.legacy_wg_binding = true;
    var core = try relay.core(config);
    defer core.deinit();
    try testing.expect(core.claim(.{ .identity = alice.identity, .known_wg = alice.wg_public }, 0));
    const init_bytes = try alice.initiation(relay.public);
    try testing.expect(core.handleInitiation(&init_bytes, addr(1, 4000), 0) != null);
    // A signed binding later upgrades the source.
    try testing.expect(core.claim(alice.claimInput(), 1));
    try testing.expectEqual(KeySource.binding, core.keySourceOf(alice.identity).?);
}

test "a reused NAT mapping moves to the key that proved it last" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    var carol = try TestClient.init(3);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &carol, addr(3, 4000), 0);
    // Alice's mapping is reused for Bob.
    try proveClient(&core, relay.public, &bob, addr(1, 4000), 1);

    try testing.expect(core.endpointOf(alice.identity) == null);
    try testing.expectEqual(Route{ .drop = .spoofed_sender }, core.route(alice.identity, carol.identity, 100, addr(1, 4000), 2));
    try testing.expect(core.route(bob.identity, carol.identity, 100, addr(1, 4000), 2) == .forward);
    // Alice proves again from her new mapping.
    try proveClient(&core, relay.public, &alice, addr(1, 4001), 3);
    try testing.expect(core.route(alice.identity, carol.identity, 100, addr(1, 4001), 3) == .forward);
}

test "a flooding client is held to its budget and others keep flowing" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.client_pps = 10;
    config.client_burst = 20;
    var core = try relay.core(config);
    defer core.deinit();
    var flooder = try TestClient.init(1);
    var alice = try TestClient.init(2);
    var bob = try TestClient.init(3);
    try proveClient(&core, relay.public, &flooder, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &alice, addr(2, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(3, 4000), 0);

    var forwarded: u32 = 0;
    for (0..1000) |_| {
        if (core.route(flooder.identity, bob.identity, 100, addr(1, 4000), 1) == .forward) forwarded += 1;
    }
    try testing.expectEqual(@as(u32, 20), forwarded);
    try testing.expect(core.stats.droppedFor(.rate_limited) >= 980);
    for (0..10) |_| {
        try testing.expect(core.route(alice.identity, bob.identity, 100, addr(2, 4000), 1) == .forward);
    }
    // The budget refills with time.
    try testing.expect(core.route(flooder.identity, bob.identity, 100, addr(1, 4000), 1 + ns_per_s) == .forward);
}

test "byte budgets cap large frames separately from packet counts" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.client_bytes_per_s = 1000;
    config.client_byte_burst = 3000;
    var core = try relay.core(config);
    defer core.deinit();
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    var forwarded: u32 = 0;
    for (0..10) |_| {
        if (core.route(alice.identity, bob.identity, 1000, addr(1, 4000), 1) == .forward) forwarded += 1;
    }
    try testing.expectEqual(@as(u32, 3), forwarded);
}

test "the global forwarding budget is separate from client budgets" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.forward_pps = 1;
    config.forward_burst = 5;
    var core = try relay.core(config);
    defer core.deinit();
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    var forwarded: u32 = 0;
    for (0..10) |_| {
        if (core.route(alice.identity, bob.identity, 100, addr(1, 4000), 1) == .forward) forwarded += 1;
    }
    try testing.expectEqual(@as(u32, 5), forwarded);
    try testing.expectEqual(@as(u64, 5), core.stats.droppedFor(.overloaded));
}

test "a flood of unproven claims never displaces proven clients" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.max_clients = 8;
    config.max_unproven = 4;
    // One claim slot beyond the proven clients: every spammer recycles it.
    config.max_claims = 4;
    var core = try relay.core(config);
    defer core.deinit();
    var proven: [3]TestClient = undefined;
    for (&proven, 0..) |*c, n| {
        c.* = try TestClient.init(@intCast(n + 1));
        try proveClient(&core, relay.public, c, addr(@intCast(n + 1), 4000), 0);
    }
    for (0..100) |n| {
        const spammer = try TestClient.init(@intCast(n + 50));
        _ = core.claim(spammer.claimInput(), 1);
    }
    try testing.expectEqual(@as(u32, 3), core.provenCount());
    try testing.expect(core.connCount() <= 8);
    try testing.expectEqual(@as(u32, 4), core.claimCount());
    for (proven, 0..) |c, n| try testing.expect(core.endpointOf(c.identity).?.eql(addr(@intCast(n + 1), 4000)));
    try testing.expect(core.route(proven[0].identity, proven[1].identity, 100, addr(1, 4000), 2) == .forward);
}

test "when every claim's key is proven, new claims are refused rather than evicting one" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.max_clients = 8;
    config.max_unproven = 4;
    config.max_claims = 3;
    var core = try relay.core(config);
    defer core.deinit();
    var proven: [3]TestClient = undefined;
    for (&proven, 0..) |*c, n| {
        c.* = try TestClient.init(@intCast(n + 1));
        try proveClient(&core, relay.public, c, addr(@intCast(n + 1), 4000), 0);
    }
    for (0..40) |n| {
        const spammer = try TestClient.init(@intCast(n + 50));
        try testing.expect(!core.claim(spammer.claimInput(), 1));
    }
    try testing.expectEqual(@as(u64, 40), core.stats.droppedFor(.overloaded));
    try testing.expectEqual(@as(u32, 3), core.claimCount());
    try testing.expectEqual(@as(u32, 3), core.provenCount());
    for (proven, 0..) |c, n| try testing.expect(core.endpointOf(c.identity).?.eql(addr(@intCast(n + 1), 4000)));
    try testing.expect(core.route(proven[2].identity, proven[0].identity, 100, addr(3, 4000), 2) == .forward);
}

test "forwarding keeps an active client's claim from expiring" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    // Alice forwards frames without ever pinging again; Bob stays silent.
    try testing.expect(core.route(alice.identity, bob.identity, 100, addr(1, 4000), 60 * ns_per_s) == .forward);
    try testing.expect(core.route(alice.identity, bob.identity, 100, addr(1, 4000), 119 * ns_per_s) == .forward);

    core.expire(125 * ns_per_s, 64);
    try testing.expectEqual(@as(u32, 1), core.claimCount());
    try testing.expect(core.endpointOf(alice.identity) != null);
    try testing.expect(core.endpointOf(bob.identity) == null);
}

test "silent clients expire, unproven ones sooner" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);
    const bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try testing.expect(core.claim(bob.claimInput(), 0));

    core.expire(31 * ns_per_s, 64);
    try testing.expectEqual(@as(u32, 1), core.connCount());
    try testing.expect(core.endpointOf(alice.identity) != null);
    core.expire(121 * ns_per_s, 64);
    try testing.expectEqual(@as(u32, 0), core.connCount());
    try testing.expectEqual(@as(u32, 0), core.claimCount());
}

test "revoked identities stop forwarding after a trust change" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    relay.admission.denied = alice.identity;
    // Cached admission holds until the epoch changes.
    try testing.expect(core.route(alice.identity, bob.identity, 100, addr(1, 4000), 1) == .forward);
    core.bumpTrustEpoch();
    try testing.expectEqual(Route{ .drop = .not_admitted }, core.route(alice.identity, bob.identity, 100, addr(1, 4000), 2));
    try testing.expect(core.route(bob.identity, alice.identity, 100, addr(2, 4000), 2) == .forward);
    core.forget(alice.identity);
    try testing.expectEqual(Route{ .drop = .unknown_destination }, core.route(bob.identity, alice.identity, 100, addr(2, 4000), 3));
}

test "a fresh claim re-admits an identity after a trust change" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    relay.admission.denied = alice.identity;
    core.bumpTrustEpoch();
    try testing.expectEqual(Route{ .drop = .not_admitted }, core.route(alice.identity, bob.identity, 100, addr(1, 4000), 1));
    // Her next ping passed the caller's admission check (say, with a renewed pass).
    try testing.expect(core.claim(alice.claimInput(), 2));
    try testing.expect(core.route(alice.identity, bob.identity, 100, addr(1, 4000), 3) == .forward);
}

test "expired certificates stop vouching once past the skew" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    const org = Org.generateOrgKeyPair();
    relay.admission.trusted_org = org.public_key.toBytes();
    const node = try TestClient.init(4);
    const now = wallSeconds();
    var wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;

    const recent = try Org.issueCertificateV2(org, node.identity, node.wg_public, "n", now - 10);
    recent.serialize(&wire);
    try testing.expect(core.claim(.{ .identity = node.identity, .org_cert = &wire }, 0));

    const stale = try Org.issueCertificateV2(org, (try TestClient.init(5)).identity, node.wg_public, "n", now - 1000);
    stale.serialize(&wire);
    try testing.expect(!core.claim(.{ .identity = (try TestClient.init(5)).identity, .org_cert = &wire }, 0));
}

test "handshakes are limited per source address except a trusted gateway" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.handshakes_per_source_per_s = 1;
    config.handshake_source_burst = 2;
    config.trusted_handshake_source = blk: {
        var a = std.mem.zeroes([16]u8);
        a[0..4].* = .{ 127, 0, 0, 1 };
        break :blk a;
    };
    var core = try relay.core(config);
    defer core.deinit();

    var accepted: u32 = 0;
    for (0..4) |n| {
        var c = try TestClient.init(@intCast(n + 1));
        const at = addr(9, @intCast(4000 + n)); // one address, many ports
        try testing.expect(core.claim(c.claimInput(), 0));
        const bytes = try c.initiation(relay.public);
        if (core.handleInitiation(&bytes, at, 0) != null) accepted += 1;
    }
    try testing.expectEqual(@as(u32, 2), accepted);

    // Gateway sessions share 127.0.0.1 but are limited per port.
    accepted = 0;
    for (0..4) |n| {
        var c = try TestClient.init(@intCast(n + 20));
        const at = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, @intCast(40000 + n));
        try testing.expect(core.claim(c.claimInput(), 0));
        const bytes = try c.initiation(relay.public);
        if (core.handleInitiation(&bytes, at, 0) != null) accepted += 1;
    }
    try testing.expectEqual(@as(u32, 4), accepted);
}

test "a source over its handshake limit does not spend other sources' share" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.handshakes_per_source_per_s = 1;
    config.handshake_source_burst = 2;
    config.handshake_pps = 1000;
    config.handshake_burst = 4;
    var core = try relay.core(config);
    defer core.deinit();

    // One address floods well-formed (mac1-valid) initiations: two reach the
    // decryption step, the rest are refused at its own limit.
    var flooder = try TestClient.init(9);
    for (0..100) |_| {
        const bytes = try flooder.initiation(relay.public);
        try testing.expect(core.handleInitiation(&bytes, addr(66, 5000), 0) == null);
    }
    try testing.expectEqual(@as(u64, 98), core.stats.handshakes_refused);

    // The shared budget still has room for other addresses at the same instant.
    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    try testing.expectEqual(@as(u64, 98), core.stats.handshakes_refused);
}

test "the handshake response completes the client's Noise session" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    const alice = try TestClient.init(1);
    try testing.expect(core.claim(alice.claimInput(), 0));

    var hs = try Noise.Handshake.init(alice.wg_private, alice.wg_public, relay.public);
    defer hs.deinit();
    const msg = try hs.createInitiation(42);
    const response = core.handleInitiation(std.mem.asBytes(&msg), addr(1, 4000), 0) orelse return error.NoResponse;
    try hs.consumeResponse(&response);
    try testing.expectEqual(@as(u32, 42), std.mem.readInt(u32, std.mem.asBytes(&response)[8..12], .little));
}

test "dropped frames get rate-limited delivery statuses with matching codes" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.statuses_per_source_per_s = 1;
    config.status_source_burst = 2;
    var core = try relay.core(config);
    defer core.deinit();
    try testing.expectEqual(AppStatus.Code.handshake_again, core.statusFor(.unproven_sender, addr(1, 4000), 0).?);
    try testing.expectEqual(AppStatus.Code.offline, core.statusFor(.unknown_destination, addr(1, 4001), 0).?);
    // The third status for one address in the same instant is suppressed.
    try testing.expect(core.statusFor(.rate_limited, addr(1, 4002), 0) == null);
    try testing.expectEqual(AppStatus.Code.not_admitted, core.statusFor(.not_admitted, addr(2, 4000), 0).?);
    try testing.expect(core.statusFor(.malformed, addr(3, 4000), 0) == null);

    config.status_pps = 0;
    var silent = try relay.core(config);
    defer silent.deinit();
    try testing.expect(silent.statusFor(.unproven_sender, addr(1, 4000), 0) == null);
}

test "endpoint keys distinguish ports and fold IPv6 sources to /64" {
    const a = EndpointKey.of(messages.Endpoint.initV4(.{ 1, 2, 3, 4 }, 5));
    const b = EndpointKey.of(messages.Endpoint.initV4(.{ 1, 2, 3, 4 }, 6));
    try testing.expect(!std.mem.eql(u8, &a.bytes, &b.bytes));
    try testing.expectEqualSlices(u8, &EndpointKey.sourceOf(messages.Endpoint.initV4(.{ 1, 2, 3, 4 }, 5)).bytes, &EndpointKey.sourceOf(messages.Endpoint.initV4(.{ 1, 2, 3, 4 }, 6)).bytes);
    var v6a = std.mem.zeroes([16]u8);
    v6a[0] = 0x20;
    var v6b = v6a;
    v6b[15] = 9;
    try testing.expectEqualSlices(u8, &EndpointKey.sourceOf(messages.Endpoint.initV6(v6a, 1)).bytes, &EndpointKey.sourceOf(messages.Endpoint.initV6(v6b, 2)).bytes);
}

test "R-3 caches precomputed_ss on Conn, reuses on re-proof, and refreshes on WG key rotation" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();
    var alice = try TestClient.init(1);

    try testing.expect(core.claim(alice.claimInput(), 0));
    const conn_before = core.connOf(alice.wg_public).?;
    // Lazy: not computed until first Noise initiation passes MAC1 + static decrypt.
    try testing.expect(conn_before.precomputed_ss == null);

    // First handshake populates precomputed_ss and completes client Noise session.
    var hs1 = try Noise.Handshake.init(alice.wg_private, alice.wg_public, relay.public);
    defer hs1.deinit();
    var eph1: [32]u8 = undefined;
    zio().random(&eph1);
    var ts1 = std.mem.zeroes([12]u8);
    std.mem.writeInt(u64, ts1[0..8], 0x4000000000000001, .big);
    const init1 = try hs1.createInitiationWithEntropy(10, eph1, ts1);
    const resp1 = core.handleInitiation(std.mem.asBytes(&init1), addr(1, 4000), 10) orelse return error.NoResponse;
    try hs1.consumeResponse(&resp1);
    try testing.expect(conn_before.precomputed_ss != null);
    const expected_ss = try X25519.scalarmult(relay.private, alice.wg_public);
    try testing.expectEqualSlices(u8, &expected_ss, &conn_before.precomputed_ss.?);

    // Second handshake (re-proof) reuses cached precomputed_ss and completes cleanly.
    var hs2 = try Noise.Handshake.init(alice.wg_private, alice.wg_public, relay.public);
    defer hs2.deinit();
    var eph2: [32]u8 = undefined;
    zio().random(&eph2);
    var ts2 = std.mem.zeroes([12]u8);
    std.mem.writeInt(u64, ts2[0..8], 0x4000000000000002, .big);
    const init2 = try hs2.createInitiationWithEntropy(11, eph2, ts2);
    const resp2 = core.handleInitiation(std.mem.asBytes(&init2), addr(1, 4001), 20) orelse return error.NoResponse;
    try hs2.consumeResponse(&resp2);

    // Rotating Alice's WG key gets a new Conn with fresh precomputed_ss.
    var new_priv = @as([32]u8, @splat(0x79));
    new_priv[0] &= 248;
    new_priv[31] &= 127;
    new_priv[31] |= 64;
    const new_pub = X25519.recoverPublicKey(new_priv);
    const new_binding = try Binding.signWithSeed(@as([32]u8, @splat(1)), new_pub);
    try testing.expect(core.claim(.{ .identity = alice.identity, .wg_binding = new_binding }, 30));
    const conn_new = core.connOf(new_pub).?;
    try testing.expect(conn_new.precomputed_ss == null);

    var hs3 = try Noise.Handshake.init(new_priv, new_pub, relay.public);
    defer hs3.deinit();
    var eph3: [32]u8 = undefined;
    zio().random(&eph3);
    var ts3 = std.mem.zeroes([12]u8);
    std.mem.writeInt(u64, ts3[0..8], 0x4000000000000003, .big);
    const init3 = try hs3.createInitiationWithEntropy(12, eph3, ts3);
    const resp3 = core.handleInitiation(std.mem.asBytes(&init3), addr(1, 4002), 30) orelse return error.NoResponse;
    try hs3.consumeResponse(&resp3);
    const expected_new_ss = try X25519.scalarmult(relay.private, new_pub);
    try testing.expectEqualSlices(u8, &expected_new_ss, &conn_new.precomputed_ss.?);
}

test "R-4 Claim conn_idx generation check handles Conn eviction and slot reuse safely" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.max_clients = 4;
    config.max_unproven = 2;
    config.max_claims = 8;
    var core = try relay.core(config);
    defer core.deinit();

    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    var carol = try TestClient.init(3);
    var dave = try TestClient.init(4);

    try proveClient(&core, relay.public, &alice, addr(1, 4000), 0);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);
    // Carol claims (unproven) at slot X; Dave & Eve evict Carol's unproven Conn slot.
    try testing.expect(core.claim(carol.claimInput(), 0));
    try testing.expect(core.claim(dave.claimInput(), 0));
    var eve = try TestClient.init(5);
    try testing.expect(core.claim(eve.claimInput(), 0)); // evicts Carol's unproven Conn

    // Eve proves into Carol's recycled Conn slot (same slot index, bumped generation!).
    const eve_init = try eve.initiation(relay.public);
    try testing.expect(core.handleInitiation(&eve_init, addr(5, 4000), 1) != null);

    // Carol's stale Claim must NEVER alias Eve's proven Conn slot!
    try testing.expect(core.endpointOf(carol.identity) == null);
    try testing.expectEqual(Route{ .drop = .unknown_destination }, core.route(alice.identity, carol.identity, 100, addr(1, 4000), 2));
    try testing.expectEqual(Route{ .drop = .spoofed_sender }, core.route(carol.identity, bob.identity, 100, addr(5, 4000), 2));
    // Eve herself forwards cleanly.
    try testing.expect(core.route(eve.identity, bob.identity, 100, addr(5, 4000), 2) == .forward);
}

test "P0-9 recheck preserves cert_expires_at on trust_epoch bump and enforces expiry and org revocation" {
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.cert_skew_s = 60;
    var core = try relay.core(config);
    defer core.deinit();

    const org = Org.generateOrgKeyPair();
    relay.admission.trusted_org = org.public_key.toBytes();

    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    // Simulate an --opaque relay where `admits(alice)` returns false (not in
    // membership or authorized_keys) so admission relies solely on the org cert.
    relay.admission.denied = alice.identity;

    const now_s = wallSeconds();
    const expires_at = now_s + 100;
    const cert = try Org.issueCertificateV2(org, alice.identity, alice.wg_public, "alice", expires_at);
    var cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&cert_wire);

    try testing.expect(core.claim(.{ .identity = alice.identity, .org_cert = &cert_wire }, 0));
    const alice_init = try alice.initiation(relay.public);
    try testing.expect(core.handleInitiation(&alice_init, addr(1, 4000), 0) != null);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);

    // Trust epoch bump (e.g., unrelated reload): cert is still valid and org is
    // trusted, so Alice stays admitted AND her cert_expires_at is NOT zeroed!
    core.bumpTrustEpoch();
    try testing.expect(core.route(alice.identity, bob.identity, 100, addr(1, 4000), 1) == .forward);
    try testing.expectEqual(expires_at, core.claimOf(alice.identity).?.cert_expires_at);

    // Once past expiry + skew, Alice is dropped because cert_expires_at survived recheck().
    core.claimOf(alice.identity).?.cert_expires_at = now_s - config.cert_skew_s - 5;
    try testing.expectEqual(Route{ .drop = .not_admitted }, core.route(alice.identity, bob.identity, 100, addr(1, 4000), 2));

    // Restore valid expiry, then revoke Alice via org revocation + epoch bump -> dropped.
    core.claimOf(alice.identity).?.cert_expires_at = expires_at;
    relay.admission.revoked_node = alice.identity;
    core.bumpTrustEpoch();
    try testing.expectEqual(Route{ .drop = .not_admitted }, core.route(alice.identity, bob.identity, 100, addr(1, 4000), 3));

    // Unrevoke Alice, then untrust the org + epoch bump -> dropped.
    relay.admission.revoked_node = null;
    core.bumpTrustEpoch();
    try testing.expect(core.route(alice.identity, bob.identity, 100, addr(1, 4000), 4) == .forward);
    relay.admission.trusted_org = null;
    core.bumpTrustEpoch();
    try testing.expectEqual(Route{ .drop = .not_admitted }, core.route(alice.identity, bob.identity, 100, addr(1, 4000), 5));
}

test "R-4 integer TokenBucket supports fractional rates without float division" {
    const spec = BucketSpec.init(0.5, 2.0);
    var b = TokenBucket.full(spec, 0);
    try testing.expect(b.take(spec, 1, 0));
    try testing.expect(b.take(spec, 1, 0));
    try testing.expect(!b.take(spec, 1, 0));
    // After 1s at 0.5/s: only 0.5 tokens — still not enough for 1.
    try testing.expect(!b.take(spec, 1, ns_per_s));
    // After 2.1s at 0.5/s: >= 1 token — allowed!
    try testing.expect(b.take(spec, 1, 21 * (ns_per_s / 10)));
    try testing.expect(!b.take(spec, 1, 21 * (ns_per_s / 10)));
}

test "P0-9 forged non-delegated cert copy cannot strip cert_issuer_pubkey or bypass issuer revocation" {
    var relay = try TestRelay.init();
    var core = try relay.core(smallConfig());
    defer core.deinit();

    const org = Org.generateOrgKeyPair();
    const issuer = Org.generateOrgKeyPair();
    relay.admission.trusted_org = org.public_key.toBytes();

    var alice = try TestClient.init(1);
    var bob = try TestClient.init(2);
    // Simulate --opaque relay where admission depends solely on the delegated org cert.
    relay.admission.denied = alice.identity;

    const now_s = wallSeconds();
    const expires_at = now_s + 300;
    const cert = try Org.issueDelegatedCertificateV2(org, issuer, alice.identity, alice.wg_public, "alice", expires_at);
    var cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&cert_wire);

    try testing.expect(core.claim(.{ .identity = alice.identity, .org_cert = &cert_wire }, 0));
    const alice_init = try alice.initiation(relay.public);
    try testing.expect(core.handleInitiation(&alice_init, addr(1, 4000), 0) != null);
    try proveClient(&core, relay.public, &bob, addr(2, 4000), 0);

    // Delegated issuer is recorded on the claim.
    try testing.expectEqualSlices(u8, &issuer.public_key.toBytes(), &core.claimOf(alice.identity).?.cert_issuer_pubkey.?);

    // Attacker modifies the wire cert to clear CERT_FLAG_DELEGATED (byte 122 bit 0)
    // while keeping wg, expires_at, and org_pubkey identical (invalid signature).
    var forged = cert;
    forged.flags &= ~Org.CERT_FLAG_DELEGATED;
    forged.issuer_pubkey = std.mem.zeroes([32]u8);
    var forged_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    forged.serialize(&forged_wire);

    // Presenting the tampered cert must NOT match `seen` or strip `cert_issuer_pubkey`.
    try testing.expect(core.claim(.{ .identity = alice.identity, .org_cert = &forged_wire }, 1));
    try testing.expect(core.claimOf(alice.identity).?.cert_issuer_pubkey != null);
    try testing.expectEqualSlices(u8, &issuer.public_key.toBytes(), &core.claimOf(alice.identity).?.cert_issuer_pubkey.?);

    // Revoking the delegated issuer + bumping trust epoch must drop Alice's frames!
    relay.admission.revoked_node = issuer.public_key.toBytes();
    core.bumpTrustEpoch();
    try testing.expectEqual(Route{ .drop = .not_admitted }, core.route(alice.identity, bob.identity, 100, addr(1, 4000), 2));

    // A fresh claim presenting a cert from the revoked issuer must also be rejected.
    const carol = try TestClient.init(3);
    const carol_cert = try Org.issueDelegatedCertificateV2(org, issuer, carol.identity, carol.wg_public, "carol", expires_at);
    var carol_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    carol_cert.serialize(&carol_wire);
    try testing.expect(!core.claim(.{ .identity = carol.identity, .org_cert = &carol_wire }, 3));
}

fn drainAllForTest(core: *RelayCore, expected: usize, now_ns: i128, out: []CompletedResponse) usize {
    var total: usize = 0;
    for (0..500) |_| {
        if (total >= expected) break;
        const n = core.drainInitiationResults(now_ns, out[total..]);
        total += n;
        if (total >= expected) break;
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(2 * std.time.ns_per_ms), .awake) catch {};
    }
    return total;
}

test "R-5: parallel Noise worker pool completes handshakes, caches precomputed_ss, rejects replays, and shuts down cleanly" {
    if (comptime !supports_handshake_pool) return;
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.handshake_workers = 4;
    config.handshake_pps = 10_000;
    config.handshake_burst = 100;
    var core = try relay.core(config);
    defer core.deinit();

    const N = 16;
    var clients: [N]TestClient = undefined;
    var handshakes: [N]Noise.Handshake = undefined;
    var first_inits: [N][@sizeOf(Noise.HandshakeInitiation)]u8 = undefined;
    for (0..N) |i| {
        clients[i] = try TestClient.init(@intCast(i + 1));
        try testing.expect(core.claim(clients[i].claimInput(), 0));
        handshakes[i] = try Noise.Handshake.init(clients[i].wg_private, clients[i].wg_public, relay.public);
        var eph: [32]u8 = undefined;
        zio().random(&eph);
        var ts = std.mem.zeroes([12]u8);
        std.mem.writeInt(u64, ts[0..8], 0x4000000000000001 + @as(u64, @intCast(i)), .big);
        const msg = try handshakes[i].createInitiationWithEntropy(@intCast(100 + i), eph, ts);
        first_inits[i] = std.mem.toBytes(msg);
        const outcome = core.submitInitiation(&first_inits[i], addr(@intCast(i + 1), 4000), 10);
        try testing.expectEqual(SubmitOutcome.queued, outcome);
    }
    defer for (&handshakes) |*hs| hs.deinit();

    try testing.expectEqual(@as(usize, 4), core.handshakeWorkerCount());
    try testing.expectEqual(@as(u64, N), core.async_enqueued);

    var responses: [N]CompletedResponse = undefined;
    const got = drainAllForTest(&core, N, 20, &responses);
    try testing.expectEqual(@as(usize, N), got);
    try testing.expectEqual(@as(u32, N), core.provenCount());

    // Every response must complete the corresponding client's Noise IK session.
    for (responses[0..got]) |*item| {
        const recv_idx = std.mem.readInt(u32, std.mem.asBytes(&item.response)[8..12], .little);
        const idx = recv_idx - 100;
        try handshakes[idx].consumeResponse(&item.response);
        try testing.expect(core.connOf(clients[idx].wg_public).?.precomputed_ss != null);
    }

    // Re-proof from proven endpoint reuses cached precomputed_ss hint on worker.
    var hs_reproof = try Noise.Handshake.init(clients[0].wg_private, clients[0].wg_public, relay.public);
    defer hs_reproof.deinit();
    var eph_r: [32]u8 = undefined;
    zio().random(&eph_r);
    var ts_r = std.mem.zeroes([12]u8);
    std.mem.writeInt(u64, ts_r[0..8], 0x4000000000000100, .big);
    const reproof_msg = try hs_reproof.createInitiationWithEntropy(999, eph_r, ts_r);
    try testing.expectEqual(SubmitOutcome.queued, core.submitInitiation(std.mem.asBytes(&reproof_msg), addr(1, 4000), 30));
    try testing.expectEqual(@as(u64, 1), core.async_ss_hint_hits);
    var single: [1]CompletedResponse = undefined;
    try testing.expectEqual(@as(usize, 1), drainAllForTest(&core, 1, 40, &single));
    try hs_reproof.consumeResponse(&single[0].response);

    // Replaying an earlier initiation from an attacker address must NEVER commit or move proof.
    try testing.expectEqual(SubmitOutcome.queued, core.submitInitiation(&first_inits[0], addr(99, 5555), 50));
    // Give workers time to process and ensure commitInitiationResult rejects the stale TAI64N.
    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(30 * std.time.ns_per_ms), .awake) catch {};
    try testing.expectEqual(@as(usize, 0), core.drainInitiationResults(60, &single));
    try testing.expect(core.endpointOf(clients[0].identity).?.eql(addr(1, 4000)));
}

test "R-5: bad MAC1, malformed packets, and rate-limited floods are rejected BEFORE enqueue" {
    if (comptime !supports_handshake_pool) return;
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.handshake_workers = 2;
    config.handshakes_per_source_per_s = 1;
    config.handshake_source_burst = 2;
    var core = try relay.core(config);
    defer core.deinit();

    var client = try TestClient.init(7);
    try testing.expect(core.claim(client.claimInput(), 0));

    // Malformed length and wrong type never enqueue or spawn workers.
    var short_pkt: [32]u8 = @splat(0);
    std.mem.writeInt(u32, short_pkt[0..4], 1, .little);
    try testing.expectEqual(SubmitOutcome.rejected, core.submitInitiation(&short_pkt, addr(7, 4000), 0));

    var wrong_type: [@sizeOf(Noise.HandshakeInitiation)]u8 = @splat(0);
    std.mem.writeInt(u32, wrong_type[0..4], 2, .little);
    try testing.expectEqual(SubmitOutcome.rejected, core.submitInitiation(&wrong_type, addr(7, 4000), 0));

    // Bad MAC1 (corrupted last byte of mac1) rejected BEFORE rate limiter and BEFORE enqueue.
    var bad_mac1 = try client.initiation(relay.public);
    bad_mac1[116] ^= 0xFF;
    for (0..20) |_| {
        try testing.expectEqual(SubmitOutcome.rejected, core.submitInitiation(&bad_mac1, addr(7, 4000), 0));
    }
    try testing.expectEqual(@as(u64, 0), core.async_enqueued);
    try testing.expectEqual(@as(u64, 0), core.stats.handshakes_refused);
    try testing.expect(!core.hasHandshakePool());

    // Valid MAC1 obeys per-source burst (2), rejecting flood attempts BEFORE enqueue.
    for (0..2) |_| {
        const pkt = try client.initiation(relay.public);
        try testing.expectEqual(SubmitOutcome.queued, core.submitInitiation(&pkt, addr(7, 4000), 0));
    }
    for (0..10) |_| {
        const pkt = try client.initiation(relay.public);
        try testing.expectEqual(SubmitOutcome.rejected, core.submitInitiation(&pkt, addr(7, 4000), 0));
    }
    try testing.expectEqual(@as(u64, 2), core.async_enqueued);
    try testing.expectEqual(@as(u64, 10), core.stats.handshakes_refused);
}

test "R-5: bounded job queue drops cleanly when full without blocking or leaking" {
    if (comptime !supports_handshake_pool) return;
    var relay = try TestRelay.init();
    var config = smallConfig();
    config.handshake_workers = 2;
    config.handshakes_per_source_per_s = 100_000;
    config.handshake_source_burst = 10_000;
    config.handshake_pps = 100_000;
    config.handshake_burst = 10_000;
    var core = try relay.core(config);
    defer core.deinit();

    // Allocate a dormant pool (0 active worker threads) to fill all 512 slots deterministically.
    core.handshake_pool_attempted = true;
    const pool = try testing.allocator.create(HandshakePool);
    pool.initInPlace(core.static_private, core.static_public, core.init_chaining_key, core.init_hash, null);
    core.handshake_pool = pool;

    var client = try TestClient.init(9);
    try testing.expect(core.claim(client.claimInput(), 0));
    const valid_init = try client.initiation(relay.public);

    for (0..HANDSHAKE_JOB_QUEUE_SIZE) |_| {
        try testing.expectEqual(SubmitOutcome.queued, core.submitInitiation(&valid_init, addr(9, 4000), 0));
    }
    try testing.expectEqual(@as(u64, HANDSHAKE_JOB_QUEUE_SIZE), core.async_enqueued);
    try testing.expectEqual(@as(u64, 0), core.async_queue_full_drops);

    for (0..10) |_| {
        try testing.expectEqual(SubmitOutcome.rejected, core.submitInitiation(&valid_init, addr(9, 4000), 0));
    }
    try testing.expectEqual(@as(u64, 10), core.async_queue_full_drops);
    try testing.expectEqual(@as(u64, 10), core.stats.handshakes_refused);
    try testing.expectEqual(@as(u64, 10), core.stats.droppedFor(.overloaded));
}
