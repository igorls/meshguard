///! WireGuard device — manages per-peer tunnels and the TUN interface.
///!
///! This is the userspace equivalent of the kernel's wg_device.
///! It holds all peer tunnels, routes packets between TUN and UDP,
///! and manages handshake initiation and rekeying.
const std = @import("std");
const builtin = @import("builtin");
const noise = @import("noise.zig");
const tunnel = @import("tunnel.zig");
const messages = @import("../protocol/messages.zig");

fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn nowNs() i128 {
    return @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
}

pub const MAX_PEERS: usize = 64;

/// Minimum interval between outbound handshake initiations per peer (WireGuard REKEY_TIMEOUT).
pub const HANDSHAKE_RATE_LIMIT_NS: i128 = 5 * std.time.ns_per_s;

/// Hash table bucket count for index → peer mapping.
/// Must be power of 2. Sized for >= 2x the max number of active indices
/// (each of 64 peers can hold up to 4 indices: active + previous + next + pending init).
const INDEX_TABLE_SIZE: usize = 512;
const INDEX_HASH_SHIFT: u5 = @intCast(32 - @ctz(@as(u32, INDEX_TABLE_SIZE)));

/// Classifies incoming UDP packet by its first byte.
pub const PacketType = enum {
    wg_handshake_init, // Type 1
    wg_handshake_resp, // Type 2
    wg_cookie, // Type 3
    wg_transport, // Type 4
    swim, // SWIM gossip or holepunch
    stun, // STUN binding response
    unknown,

    pub fn classify(data: []const u8) PacketType {
        if (data.len < 4) return .unknown;

        // WireGuard messages: first byte is type, next 3 are zeros
        const msg_type = std.mem.readInt(u32, data[0..4], .little);

        // Optimization: Extract dominant data-plane case to explicit if branch to avoid jump table
        if (msg_type == 4) return .wg_transport;

        return switch (msg_type) {
            1 => .wg_handshake_init,
            2 => .wg_handshake_resp,
            3 => .wg_cookie,
            4 => unreachable,
            else => blk: {
                // STUN: check for magic cookie at bytes 4-7
                if (data.len >= 8) {
                    const magic = std.mem.readInt(u32, data[4..8], .big);
                    if (magic == 0x2112A442) break :blk .stun;
                }
                // Everything else is SWIM gossip
                break :blk .swim;
            },
        };
    }
};

/// Per-peer WG state.
pub const WgPeer = struct {
    /// Ed25519 identity pubkey (for membership lookup)
    identity_key: [32]u8,
    /// X25519 WG static public key
    wg_pubkey: [32]u8,
    /// Cached organization Ed25519 public key (if peer authenticated with an org cert).
    /// Lets the RX/TX data plane read org policy identity under the existing wg_dev
    /// lock without acquiring membership.lock or hashing per packet (DP-2).
    org_pubkey: ?[32]u8 = null,
    /// Mesh IP address (10.99.x.y)
    mesh_ip: [4]u8 = @splat(0),
    /// Mesh IPv6 address (fd99:6d67::/64)
    mesh_ip6: [16]u8 = @splat(0),
    /// Noise handshake state (owns outbound pending initiation + anti-replay timestamp)
    handshake: noise.Handshake,
    /// Active tunnel (used for TX encryption and primary RX decryption)
    active_tunnel: ?tunnel.Tunnel = null,
    /// Previous tunnel retained across a 120s rekey handover so in-flight packets
    /// encrypted under the prior keypair decrypt seamlessly until REJECT_AFTER_TIME (180s).
    previous_tunnel: ?tunnel.Tunnel = null,
    /// Unconfirmed responder tunnel (WireGuard §6.2) created when answering a rekey
    /// or simultaneous initiation; promoted to `active_tunnel` on first authenticated RX.
    next_tunnel: ?tunnel.Tunnel = null,
    /// True when receiving an authenticated transport packet matching `next_tunnel`
    /// should promote it to `active_tunnel`. Cleared on tie-break winner after
    /// `handleResponse` so a simultaneous loser's initiation cannot demote the winner.
    next_tunnel_promote_on_rx: bool = false,
    /// Most recently assigned local sender index for this peer
    sender_index: u32 = 0,
    /// Local sender index for an in-flight outbound initiation (`handshake.state == .created_initiation`).
    pending_init_index: u32 = 0,
    /// Peer's endpoint
    endpoint_addr: [4]u8 = @splat(0),
    endpoint_addr6: ?[16]u8 = null,
    endpoint_port: u16 = 0,
    /// Last handshake attempt time (for rate limiting)
    last_handshake_ns: i128 = 0,
    /// Number of handshake attempts
    handshake_attempts: u32 = 0,
    /// Bumped whenever a tunnel keypair is installed (see Tunnel.generation).
    tunnel_generation: u32 = 0,
    /// Per-peer Tx ring for parallel pipeline ordering (only used when --encrypt-workers > 0)
    tx_ring: @import("../net/pipeline.zig").PeerTxRing = .{},

    pub fn deinit(self: *WgPeer) void {
        self.handshake.deinit();
        if (self.active_tunnel) |*t| {
            t.deinit();
            self.active_tunnel = null;
        }
        if (self.previous_tunnel) |*t| {
            t.deinit();
            self.previous_tunnel = null;
        }
        if (self.next_tunnel) |*t| {
            t.deinit();
            self.next_tunnel = null;
        }
        self.next_tunnel_promote_on_rx = false;
        self.pending_init_index = 0;
    }

    pub fn endpoint(self: *const WgPeer) ?messages.Endpoint {
        if (self.endpoint_port == 0) return null;
        if (self.endpoint_addr6) |addr6| return messages.Endpoint.initV6(addr6, self.endpoint_port);
        if (std.mem.allEqual(u8, &self.endpoint_addr, 0)) return null;
        return messages.Endpoint.initV4(self.endpoint_addr, self.endpoint_port);
    }
};

/// Fixed-size open-addressed hash table for u32 → usize mapping.
/// Uses linear probing with tombstone-free deletion (robin hood style).
/// No allocator needed — all inline in the struct.
const IndexTable = struct {
    const EMPTY: u32 = 0; // 0 is never a valid sender_index (we start at 1)

    keys: [INDEX_TABLE_SIZE]u32 = @splat(EMPTY),
    values: [INDEX_TABLE_SIZE]u8 = @splat(0),

    fn hash(index: u32) usize {
        // Fibonacci hashing: multiply by golden ratio, extract TOP bits.
        // Using % extracts bottom bits which defeats the multiplication.
        return @as(usize, (index *% 0x9E3779B9) >> INDEX_HASH_SHIFT);
    }

    pub fn put(self: *IndexTable, index: u32, slot: usize) void {
        if (index == EMPTY) return; // Can't store the sentinel
        var pos = hash(index);
        var i: usize = 0;
        while (i < INDEX_TABLE_SIZE) : (i += 1) {
            if (self.keys[pos] == EMPTY or self.keys[pos] == index) {
                self.keys[pos] = index;
                self.values[pos] = @intCast(slot);
                return;
            }
            pos = (pos + 1) & (INDEX_TABLE_SIZE - 1);
        }
        // Table full — shouldn't happen with our sizing (512 >= 2 * 64 * 4)
    }

    pub fn get(self: *const IndexTable, index: u32) ?usize {
        if (index == EMPTY) return null;
        var pos = hash(index);
        var i: usize = 0;
        while (i < INDEX_TABLE_SIZE) : (i += 1) {
            if (self.keys[pos] == index) return @as(usize, self.values[pos]);
            if (self.keys[pos] == EMPTY) return null;
            pos = (pos + 1) & (INDEX_TABLE_SIZE - 1);
        }
        return null;
    }

    pub fn remove(self: *IndexTable, index: u32) void {
        if (index == EMPTY) return;
        var pos = hash(index);
        var i: usize = 0;
        while (i < INDEX_TABLE_SIZE) : (i += 1) {
            if (self.keys[pos] == index) {
                // Shift subsequent entries to maintain probe chain
                var empty_pos = pos;
                var j = (pos + 1) & (INDEX_TABLE_SIZE - 1);
                while (self.keys[j] != EMPTY) {
                    const ideal = hash(self.keys[j]);
                    // Check if key at j should be moved to empty_pos
                    // (it's closer to its ideal position)
                    if ((j -% ideal) & (INDEX_TABLE_SIZE - 1) >=
                        (j -% empty_pos) & (INDEX_TABLE_SIZE - 1))
                    {
                        self.keys[empty_pos] = self.keys[j];
                        self.values[empty_pos] = self.values[j];
                        empty_pos = j;
                    }
                    j = (j + 1) & (INDEX_TABLE_SIZE - 1);
                }
                self.keys[empty_pos] = EMPTY;
                return;
            }
            if (self.keys[pos] == EMPTY) return;
            pos = (pos + 1) & (INDEX_TABLE_SIZE - 1);
        }
    }
};

/// Static-key lookup table for O(1) handshake initiation routing.
/// Maps X25519 public key → peer slot index.
const StaticKeyTable = struct {
    /// Store first 8 bytes of pubkey as hash key for fast comparison
    keys: [MAX_PEERS][32]u8 = undefined,
    slots: [MAX_PEERS]usize = undefined,
    count: usize = 0,

    pub fn put(self: *StaticKeyTable, pubkey: [32]u8, slot: usize) void {
        // Update existing entry if present
        for (0..self.count) |i| {
            if (std.mem.eql(u8, &self.keys[i], &pubkey)) {
                self.slots[i] = slot;
                return;
            }
        }
        if (self.count < MAX_PEERS) {
            self.keys[self.count] = pubkey;
            self.slots[self.count] = slot;
            self.count += 1;
        }
    }

    pub fn get(self: *const StaticKeyTable, pubkey: [32]u8) ?usize {
        for (0..self.count) |i| {
            if (std.mem.eql(u8, &self.keys[i], &pubkey)) return self.slots[i];
        }
        return null;
    }

    pub fn remove(self: *StaticKeyTable, pubkey: [32]u8) void {
        for (0..self.count) |i| {
            if (std.mem.eql(u8, &self.keys[i], &pubkey)) {
                // Swap with last
                if (self.count > 1 and i < self.count - 1) {
                    self.keys[i] = self.keys[self.count - 1];
                    self.slots[i] = self.slots[self.count - 1];
                }
                self.count -= 1;
                return;
            }
        }
    }
};

/// Extract the host ID (u16) from a mesh IP address.
/// Mesh prefix is 10.99.0.0/16, so octets [2] and [3] form the host key.
fn meshIpHostId(ip: [4]u8) u16 {
    return (@as(u16, ip[2]) << 8) | @as(u16, ip[3]);
}

/// SECURITY (H4): token-bucket rate limiter for inbound WireGuard handshake
/// initiations. Each accepted init forces an X25519 on the (single) control
/// thread; the MAC1 key is public, so without this a forged-init flood starves
/// SWIM + the data plane. A small per-source table provides fairness; a global
/// bucket bounds total work even under source-address spoofing (the spoofing
/// case is fully addressed only by the planned cookie/MAC2 follow-up).
const HandshakeLimiter = struct {
    const SLOTS: usize = 512; // distinct source IPs tracked (hashed, evict-on-collision)
    const PER_SRC_BURST: u32 = 8;
    const PER_SRC_REFILL_NS: i128 = 250 * std.time.ns_per_ms; // 1 token / 250ms ≈ 4/s
    const GLOBAL_BURST: u32 = 256;
    const GLOBAL_REFILL_NS: i128 = 10 * std.time.ns_per_ms; // 1 token / 10ms = 100/s

    const Bucket = struct {
        ip: [4]u8 = .{ 0, 0, 0, 0 },
        tokens: u32 = PER_SRC_BURST,
        last_ns: i64 = 0,
    };

    mutex: std.Io.Mutex = .init,
    buckets: [SLOTS]Bucket = @splat(Bucket{}),
    global_tokens: u32 = GLOBAL_BURST,
    global_last_ns: i64 = 0,

    fn clampNs(now_ns: i128) i64 {
        return @intCast(std.math.clamp(now_ns, std.math.minInt(i64), std.math.maxInt(i64)));
    }

    fn refill(tokens: u32, max: u32, last_ns: *i64, now_i64: i64, interval_ns: i64) u32 {
        if (now_i64 <= last_ns.*) return tokens;
        const gained: u64 = @intCast(@divTrunc(now_i64 - last_ns.*, interval_ns));
        if (gained == 0) return tokens;
        last_ns.* +|= @as(i64, @intCast(@min(gained, @as(u64, std.math.maxInt(i64)) / @as(u64, @intCast(interval_ns))))) * interval_ns;
        const t: u64 = @as(u64, tokens) + gained;
        return if (t > max) max else @intCast(t);
    }

    /// Returns true if a handshake from `ip` may proceed (consuming a token).
    fn allow(self: *HandshakeLimiter, ip: [4]u8, now_ns: i128) bool {
        self.mutex.lockUncancelable(zio());
        defer self.mutex.unlock(zio());
        const now_i64 = clampNs(now_ns);

        // Global backstop first: bounds total X25519/sec even under spoofing.
        self.global_tokens = refill(self.global_tokens, GLOBAL_BURST, &self.global_last_ns, now_i64, @intCast(GLOBAL_REFILL_NS));
        if (self.global_tokens == 0) return false;

        // Per-source bucket (hash → slot, reset on collision with a different IP).
        const h = (((@as(usize, ip[0]) *% 131 +% @as(usize, ip[1])) *% 131 +% @as(usize, ip[2])) *% 131 +% @as(usize, ip[3]));
        const b = &self.buckets[h % SLOTS];
        if (!std.mem.eql(u8, &b.ip, &ip)) {
            b.* = .{ .ip = ip, .tokens = PER_SRC_BURST, .last_ns = now_i64 };
        } else {
            b.tokens = refill(b.tokens, PER_SRC_BURST, &b.last_ns, now_i64, @intCast(PER_SRC_REFILL_NS));
        }
        if (b.tokens == 0) return false;

        b.tokens -= 1;
        self.global_tokens -= 1;
        return true;
    }
};

/// Result of processing an inbound handshake initiation (we are responder).
pub const InitiationResult = struct {
    response: noise.HandshakeResponse,
    slot: usize,
    identity_key: [32]u8,
};

pub const AuthenticatedPeerResult = struct { slot: usize, identity_key: [32]u8 };

/// Result of decrypting a transport packet.
pub const DecryptResult = struct {
    slot: usize,
    len: usize,
    identity_key: [32]u8,
    org_pubkey: ?[32]u8 = null,
};

/// Result of decrypting a transport packet while the caller holds `WgDevice.lock` shared.
/// If `promote_index != 0`, the caller must invoke `promoteNextTunnel(slot, promote_index, now_ns)`
/// after releasing the shared lock so the responder's confirmed `next_tunnel` becomes active.
pub const LockedDecryptResult = struct {
    slot: usize,
    len: usize,
    identity_key: [32]u8,
    org_pubkey: ?[32]u8 = null,
    promote_index: u32 = 0,
};

/// Snapshot of peer routing metadata captured under a single `WgDevice.lock`.
pub const PeerRoute = struct {
    slot: usize,
    identity_key: [32]u8,
    org_pubkey: ?[32]u8,
    endpoint_addr: [4]u8,
    endpoint_addr6: ?[16]u8,
    endpoint_port: u16,
};

/// Rekey initiation emitted by `WgDevice.tickRekey` for the caller to send on UDP.
pub const RekeyInitiation = struct {
    slot: usize,
    identity_key: [32]u8,
    initiation: noise.HandshakeInitiation,
};

/// Test-only crypto-step identifiers used by lock-discipline regression tests to
/// verify that no X25519/Noise step ever runs while `WgDevice.lock` is held exclusively.
pub const TestCryptoStep = enum {
    decrypt_initiator_static,
    consume_initiation_fast,
    create_response,
    derive_transport_keys,
    create_initiation,
    consume_response,
    precompute_static_static,
};

pub var test_on_crypto_step: if (builtin.is_test) ?*const fn (*WgDevice, TestCryptoStep) void else void =
    if (builtin.is_test) null else {};

pub var test_force_candidate_index: if (builtin.is_test) ?u32 else void =
    if (builtin.is_test) null else {};

/// Userspace WireGuard device.
pub const WgDevice = struct {
    /// Our X25519 keypair
    static_private: [32]u8,
    static_public: [32]u8,
    /// Precomputed static Noise prefix + MAC1 key derived from `static_public` (R-3).
    static_prefix: noise.StaticPrefix = undefined,

    /// Per-peer state
    peers: [MAX_PEERS]?WgPeer = @splat(null),
    peer_count: usize = 0,

    /// Sender index → peer slot mapping (for fast lookup on incoming transport)
    /// Full u32 range support via open-addressed hash table
    index_map: IndexTable = .{},

    /// Static pubkey → peer slot mapping (for O(1) handshake initiation routing)
    /// Replaces O(N) iteration in handleInitiation
    static_map: StaticKeyTable = .{},

    /// Mesh IP → peer slot mapping (O(1) routing for data plane).
    /// Mesh prefix is 10.99.0.0/16, so the last 2 octets form a u16 host ID.
    /// Uses u8 with 0xFF sentinel (MAX_PEERS=64 fits in u8). 65536 bytes = 64KB.
    ip_to_slot: [65536]u8 = @splat(0xFF),

    /// Next sender index to assign (random-ish via wrapping increment)
    next_index: u32 = 0,

    /// SECURITY (H6): guards the peer table against concurrent access. Data-plane
    /// worker threads take the SHARED lock to encrypt/decrypt; the control thread
    /// (peer death → removePeer) and handshake handlers take the EXCLUSIVE lock.
    /// Without this, removePeer secureZeros key material and nils a slot while a
    /// worker is mid-encrypt, yielding torn reads / use-after-zero ciphertext on
    /// the wire (silent under ReleaseFast). The lock is the OUTERMOST lock on the
    /// data path (acquired before tx_ring push/send locks) so there is no
    /// ordering inversion.
    lock: std.Io.RwLock = .init,

    /// SECURITY (H4): per-source + global rate limit on inbound handshake
    /// initiations, checked before the expensive X25519. The MAC1 anti-DoS key is
    /// our public key, broadcast in cleartext gossip, so MAC1 alone cannot gate a
    /// forged-init flood. (A full WireGuard cookie/MAC2 reply — which also defends
    /// against source-spoofed floods — is a planned follow-up.)
    hs_limiter: HandshakeLimiter = .{},

    pub fn init(static_private: [32]u8, static_public: [32]u8) WgDevice {
        var device: WgDevice = undefined;
        device.initInPlace(static_private, static_public);
        return device;
    }

    /// Initialize caller-owned storage without a large by-value temporary.
    /// Mobile FFI callers keep this device inside their heap context.
    pub fn initInPlace(self: *WgDevice, static_private: [32]u8, static_public: [32]u8) void {
        self.static_private = static_private;
        self.static_public = static_public;
        self.static_prefix = noise.StaticPrefix.init(static_public);
        for (&self.peers) |*peer| peer.* = null;
        self.peer_count = 0;
        self.index_map = .{};
        self.static_map = .{};
        @memset(&self.ip_to_slot, 0xff);
        self.lock = .init;
        self.hs_limiter = .{};

        // Start with a random sender index for unpredictability.
        var seed: [4]u8 = undefined;
        zio().random(&seed);
        self.next_index = std.mem.readInt(u32, &seed, .little) | 1;
    }

    /// Securely zero the device static key and all peer key material.
    pub fn deinit(self: *WgDevice) void {
        self.lock.lockUncancelable(zio());
        defer self.lock.unlock(zio());
        for (&self.peers) |*slot| {
            if (slot.*) |*peer| {
                peer.deinit();
                slot.* = null;
            }
        }
        self.peer_count = 0;
        self.index_map = .{};
        self.static_map = .{};
        @memset(&self.ip_to_slot, 0xff);
        std.crypto.secureZero(u8, &self.static_private);
    }

    fn peerUsesIndex(peer: *const WgPeer, idx: u32) bool {
        if (idx == 0) return false;
        if (peer.pending_init_index == idx) return true;
        if (peer.active_tunnel) |*t| if (t.keys.sending_index == idx) return true;
        if (peer.previous_tunnel) |*t| if (t.keys.sending_index == idx) return true;
        if (peer.next_tunnel) |*t| if (t.keys.sending_index == idx) return true;
        return false;
    }

    fn unmapIndexIfUnused(self: *WgDevice, peer: *const WgPeer, idx: u32) void {
        if (idx != 0 and !peerUsesIndex(peer, idx)) {
            self.index_map.remove(idx);
        }
    }

    fn clearTunnelSlot(self: *WgDevice, peer: *const WgPeer, tun_slot: *?tunnel.Tunnel) void {
        if (tun_slot.*) |*t| {
            const old_idx = t.keys.sending_index;
            t.deinit();
            tun_slot.* = null;
            self.unmapIndexIfUnused(peer, old_idx);
        }
    }

    const MAX_INDEX_RETRIES: usize = 8;

    inline fn notifyTestCryptoStep(self: *WgDevice, step: TestCryptoStep) void {
        if (comptime builtin.is_test) {
            if (test_on_crypto_step) |cb| cb(self, step);
        }
    }

    /// Pick a random non-zero candidate local sender index that is not currently
    /// present in `self.index_map`. Safe to call while holding `self.lock` SHARED
    /// (does not mutate `self.next_index`). Callers MUST re-verify that the chosen
    /// index is still absent from `self.index_map` under exclusive `self.lock`
    /// before committing it.
    fn pickCandidateIndexLocked(self: *const WgDevice) u32 {
        if (comptime builtin.is_test) {
            if (test_force_candidate_index) |forced| {
                test_force_candidate_index = null;
                if (forced != 0) return forced;
            }
        }
        var attempts: usize = 0;
        while (attempts < 16) : (attempts += 1) {
            var raw: [4]u8 = undefined;
            zio().random(&raw);
            const idx = std.mem.readInt(u32, &raw, .little);
            if (idx == 0) continue; // 0 is the table sentinel
            if (self.index_map.get(idx) == null) return idx;
        }
        // Practically unreachable; probe linearly from a random non-zero starting point.
        var raw: [4]u8 = undefined;
        zio().random(&raw);
        var idx = std.mem.readInt(u32, &raw, .little) | 1;
        while (self.index_map.get(idx) != null) {
            idx +%= 1;
            if (idx == 0) idx = 1;
        }
        return idx;
    }

    /// Allocate a fresh sender index: random, like kernel WireGuard, so an index
    /// seen on the wire for one peer does not predict the ones we hand to others
    /// (forged responses must guess it), and never one that is currently mapped.
    fn allocIndex(self: *WgDevice) u32 {
        var attempts: usize = 0;
        while (attempts < 16) : (attempts += 1) {
            var raw: [4]u8 = undefined;
            zio().random(&raw);
            const idx = std.mem.readInt(u32, &raw, .little);
            if (idx == 0) continue; // 0 is the table sentinel
            if (self.index_map.get(idx) == null) return idx;
        }
        // Practically unreachable; fall back to the sequential counter.
        const idx = self.next_index;
        self.next_index +%= 1;
        if (self.next_index == 0) self.next_index = 1; // Never use 0 (sentinel)
        return idx;
    }

    /// Add or update a peer by their WG public key.
    /// Returns the peer slot index.
    pub fn addPeer(self: *WgDevice, identity_key: [32]u8, wg_pubkey: [32]u8, addr: [4]u8, port: u16) !usize {
        return self.addPeerWithMeshIp(identity_key, wg_pubkey, addr, port, .{ 0, 0, 0, 0 });
    }

    /// Add or update a peer with mesh IP for O(1) data-plane routing.
    pub fn addPeerWithMeshIp(self: *WgDevice, identity_key: [32]u8, wg_pubkey: [32]u8, addr: [4]u8, port: u16, mesh_ip: [4]u8) !usize {
        return self.addPeerWithEndpoint(identity_key, wg_pubkey, messages.Endpoint.initV4(addr, port), mesh_ip, @splat(0));
    }

    /// Add or update a peer with IPv4/IPv6 endpoint and mesh addresses.
    pub fn addPeerWithEndpoint(self: *WgDevice, identity_key: [32]u8, wg_pubkey: [32]u8, endpoint: messages.Endpoint, mesh_ip: [4]u8, mesh_ip6: [16]u8) !usize {
        const has_ip4 = (mesh_ip[0] != 0 or mesh_ip[1] != 0);
        const has_ip6 = !std.mem.allEqual(u8, &mesh_ip6, 0);

        // Precompute DH(static_private, wg_pubkey) outside exclusive self.lock
        // when the peer is not yet registered, so no X25519 runs under exclusive lock.
        var precomputed_ss: ?[32]u8 = null;
        defer if (precomputed_ss) |*ss| std.crypto.secureZero(u8, ss);

        const exists_hint = blk: {
            self.lock.lockSharedUncancelable(zio());
            defer self.lock.unlockShared(zio());
            break :blk self.static_map.get(wg_pubkey) != null;
        };
        if (!exists_hint) {
            self.notifyTestCryptoStep(.precompute_static_static);
            precomputed_ss = noise.precomputeStaticStatic(self.static_private, wg_pubkey) catch
                return error.WeakPublicKey;
        }

        while (true) {
            commit: {
                self.lock.lockUncancelable(zio()); // H6: exclusive — mutates the peer table
                defer self.lock.unlock(zio());

                // Check if peer already exists
                if (self.static_map.get(wg_pubkey)) |existing| {
                    if (self.peers[existing]) |*peer| {
                        if (has_ip4) {
                            const owner = self.ip_to_slot[meshIpHostId(mesh_ip)];
                            if (owner != 0xFF and owner != existing) return error.MeshIpCollision;
                        }
                        if (has_ip6) {
                            if (self.lookupByMeshIp6(mesh_ip6)) |owner6| {
                                if (owner6 != existing) return error.MeshIpCollision;
                            }
                        }
                        peer.endpoint_addr = endpoint.addr;
                        peer.endpoint_addr6 = endpoint.addr6;
                        peer.endpoint_port = endpoint.port;
                        // Update IPv4 mesh routing if provided
                        if (has_ip4) {
                            // Clear old mapping if mesh_ip changed
                            if (peer.mesh_ip[0] != 0 or peer.mesh_ip[1] != 0) {
                                const old_host = meshIpHostId(peer.mesh_ip);
                                self.ip_to_slot[old_host] = 0xFF;
                            }
                            peer.mesh_ip = mesh_ip;
                            self.ip_to_slot[meshIpHostId(mesh_ip)] = @intCast(existing);
                        }
                        // Update IPv6 mesh routing independently (do not wipe an existing IPv6
                        // address when a caller refreshes IPv4-only fields with zeroed mesh_ip6).
                        if (has_ip6) {
                            peer.mesh_ip6 = mesh_ip6;
                        }
                        return existing;
                    }
                }

                // Peer was removed concurrently after exists_hint was true: drop exclusive
                // lock to compute precomputed_ss unlocked, then retry.
                const ss = precomputed_ss orelse break :commit;

                // SECURITY: the 16-bit mesh host id (and IPv6 address) is first-claim. A second
                // identity whose key hashes to an occupied host id must not take over the routing
                // slot, which would hand it every packet addressed to the first peer and
                // let it source that peer's address.
                if (has_ip4) {
                    if (self.ip_to_slot[meshIpHostId(mesh_ip)] != 0xFF) return error.MeshIpCollision;
                }
                if (has_ip6) {
                    if (self.lookupByMeshIp6(mesh_ip6) != null) return error.MeshIpCollision;
                }

                // Find empty slot
                for (&self.peers, 0..) |*slot, i| {
                    if (slot.* == null) {
                        const handshake = noise.Handshake.initWithPrecomputedSS(
                            self.static_private,
                            self.static_public,
                            wg_pubkey,
                            ss,
                        ) catch return error.WeakPublicKey;
                        const sender_idx = self.allocIndex();
                        slot.* = .{
                            .identity_key = identity_key,
                            .wg_pubkey = wg_pubkey,
                            .mesh_ip = mesh_ip,
                            .mesh_ip6 = mesh_ip6,
                            .handshake = handshake,
                            .endpoint_addr = endpoint.addr,
                            .endpoint_addr6 = endpoint.addr6,
                            .endpoint_port = endpoint.port,
                            .sender_index = sender_idx,
                        };
                        self.peer_count += 1;
                        self.static_map.put(wg_pubkey, i);
                        // Register mesh IP routing
                        if (has_ip4) {
                            self.ip_to_slot[meshIpHostId(mesh_ip)] = @intCast(i);
                        }
                        return i;
                    }
                }
                return error.TooManyPeers;
            }

            // Compute precomputed_ss unlocked and retry commit.
            self.notifyTestCryptoStep(.precompute_static_static);
            precomputed_ss = noise.precomputeStaticStatic(self.static_private, wg_pubkey) catch
                return error.WeakPublicKey;
        }
    }

    /// Cache the peer's organization Ed25519 pubkey on `WgPeer` so the RX/TX
    /// data plane can enforce org-scoped service policies under `WgDevice.lock`
    /// without touching `membership.lock` per packet (DP-2).
    pub fn setPeerOrgPubkey(self: *WgDevice, wg_pubkey: [32]u8, org_pubkey: ?[32]u8) void {
        self.lock.lockUncancelable(zio());
        defer self.lock.unlock(zio());
        if (self.static_map.get(wg_pubkey)) |slot| {
            if (self.peers[slot]) |*peer| {
                peer.org_pubkey = org_pubkey;
            }
        }
    }

    /// Cache the peer's organization Ed25519 pubkey by peer Ed25519 identity key.
    pub fn setPeerOrgPubkeyByIdentity(self: *WgDevice, identity_key: [32]u8, org_pubkey: ?[32]u8) void {
        self.lock.lockUncancelable(zio());
        defer self.lock.unlock(zio());
        if (self.findByIdentity(identity_key)) |slot| {
            if (self.peers[slot]) |*peer| {
                peer.org_pubkey = org_pubkey;
            }
        }
    }

    /// Read a peer's cached organization Ed25519 pubkey (acquires shared lock).
    pub fn peerOrgPubkey(self: *WgDevice, slot: usize) ?[32]u8 {
        self.lock.lockSharedUncancelable(zio());
        defer self.lock.unlockShared(zio());
        return self.peerOrgPubkeyLocked(slot);
    }

    /// Read a peer's cached organization Ed25519 pubkey. Caller MUST hold `self.lock`.
    pub fn peerOrgPubkeyLocked(self: *const WgDevice, slot: usize) ?[32]u8 {
        if (slot >= MAX_PEERS) return null;
        const peer = if (self.peers[slot]) |*p| p else return null;
        return peer.org_pubkey;
    }

    /// True if we hold an established transport session (a completed handshake)
    /// for this peer. Lets the periodic handshake retransmit skip peers whose
    /// tunnel is already up, so only stalled/rejoining peers are re-initiated.
    /// Force a fresh handshake initiation to an already-registered peer, bypassing
    /// the "already established" short-circuit — used by the S2 restart-heal path to
    /// refresh a stale-but-unexpired session without tearing it down. initiateHandshake
    /// applies its own 5s rate limit and returns error.HandshakeRateLimited when hot.
    pub fn reinitiate(self: *WgDevice, wg_pubkey: [32]u8) !noise.HandshakeInitiation {
        return self.reinitiateAt(wg_pubkey, nowNs());
    }

    pub fn reinitiateAt(self: *WgDevice, wg_pubkey: [32]u8, now_ns: i128) !noise.HandshakeInitiation {
        const slot = blk: {
            self.lock.lockSharedUncancelable(zio());
            defer self.lock.unlockShared(zio());
            break :blk self.static_map.get(wg_pubkey) orelse return error.PeerNotFound;
        };
        return self.initiateHandshakeInternal(slot, wg_pubkey, now_ns, false);
    }

    pub fn hasActiveTunnel(self: *WgDevice, wg_pubkey: [32]u8) bool {
        return self.hasActiveTunnelAt(wg_pubkey, nowNs());
    }

    pub fn hasActiveTunnelAt(self: *WgDevice, wg_pubkey: [32]u8, now_ns: i128) bool {
        self.lock.lockSharedUncancelable(zio());
        defer self.lock.unlockShared(zio());
        if (self.static_map.get(wg_pubkey)) |slot| {
            if (self.peers[slot]) |*peer| {
                // Honor session expiry: a non-null but expired (>= REJECT_AFTER_TIME)
                // tunnel can no longer encrypt or decrypt, so it must NOT count as
                // active — otherwise the periodic handshake retransmit and re-init
                // gates skip it and the dead session is never re-established.
                if (peer.active_tunnel) |*t| return t.isValidAt(now_ns);
                return false;
            }
        }
        return false;
    }

    /// Collect slot indices of peers whose active tunnel requires proactive rekeying
    /// (`REKEY_AFTER_TIME = 120s`, `REKEY_AFTER_MESSAGES`, or latched `needs_rekey`).
    pub fn collectPeersNeedingRekey(self: *WgDevice, out_slots: []usize, now_ns: i128) usize {
        self.lock.lockSharedUncancelable(zio());
        defer self.lock.unlockShared(zio());
        var count: usize = 0;
        for (&self.peers, 0..) |*slot, i| {
            if (count >= out_slots.len) break;
            if (slot.*) |*peer| {
                if (peer.active_tunnel) |*t| {
                    if (t.needsRekey(now_ns)) {
                        out_slots[count] = i;
                        count += 1;
                    }
                }
            }
        }
        return count;
    }

    /// Expire and zero any `previous_tunnel` / `next_tunnel` past REJECT_AFTER_TIME (180s),
    /// unmapping their indices from `index_map`. If an `active_tunnel` has expired while
    /// a valid `next_tunnel` is waiting, promotes `next_tunnel` to `active_tunnel`.
    /// Returns the number of expired tunnels retired.
    pub fn expireStaleTunnels(self: *WgDevice, now_ns: i128) usize {
        self.lock.lockUncancelable(zio());
        defer self.lock.unlock(zio());
        return self.expireStaleTunnelsLocked(now_ns);
    }

    fn expireStaleTunnelsLocked(self: *WgDevice, now_ns: i128) usize {
        var expired: usize = 0;
        for (&self.peers) |*slot| {
            if (slot.*) |*peer| {
                if (peer.previous_tunnel) |*prev| {
                    if (!prev.isValidAt(now_ns)) {
                        self.clearTunnelSlot(peer, &peer.previous_tunnel);
                        expired += 1;
                    }
                }
                if (peer.next_tunnel) |*next| {
                    if (!next.isValidAt(now_ns)) {
                        self.clearTunnelSlot(peer, &peer.next_tunnel);
                        peer.next_tunnel_promote_on_rx = false;
                        expired += 1;
                    }
                }
                if (peer.active_tunnel) |*active| {
                    if (!active.isValidAt(now_ns)) {
                        if (peer.next_tunnel) |*next| {
                            if (next.isValidAt(now_ns)) {
                                const next_idx = next.keys.sending_index;
                                self.clearTunnelSlot(peer, &peer.active_tunnel);
                                peer.active_tunnel = peer.next_tunnel;
                                std.crypto.secureZero(u8, std.mem.asBytes(&peer.next_tunnel));
                                peer.next_tunnel = null;
                                peer.next_tunnel_promote_on_rx = false;
                                peer.sender_index = next_idx;
                                expired += 1;
                            }
                        }
                    }
                }
            }
        }
        return expired;
    }

    /// Periodic maintenance tick for event loops (`userspaceEventLoop`,
    /// `windowsEventLoop`, `macosEventLoop`):
    ///   1. Expires and zeroes `previous_tunnel` / `next_tunnel` past 180s in a
    ///      brief exclusive critical section (skipped entirely when nothing expired).
    ///   2. Collects rekey candidates under shared `self.lock`.
    ///   3. Initiates 120s rekey handshakes (respecting the 5s per-peer rate limit)
    ///      for each candidate outside any device-wide exclusive loop so data-plane
    ///      workers never stall on X25519 crypto across multiple peers.
    pub fn tickRekey(self: *WgDevice, out: []RekeyInitiation, now_ns: i128) usize {
        // Phase 1: Check whether any tunnel has expired under shared lock; only
        // take the exclusive lock when there is actual expiry work to perform.
        const any_expired = blk: {
            self.lock.lockSharedUncancelable(zio());
            defer self.lock.unlockShared(zio());
            for (&self.peers) |*slot| {
                if (slot.*) |*peer| {
                    if (peer.previous_tunnel) |*prev| {
                        if (!prev.isValidAt(now_ns)) break :blk true;
                    }
                    if (peer.next_tunnel) |*next| {
                        if (!next.isValidAt(now_ns)) break :blk true;
                    }
                    if (peer.active_tunnel) |*active| {
                        if (!active.isValidAt(now_ns)) {
                            if (peer.next_tunnel) |*next| {
                                if (next.isValidAt(now_ns)) break :blk true;
                            }
                        }
                    }
                }
            }
            break :blk false;
        };
        if (any_expired) {
            _ = self.expireStaleTunnels(now_ns);
        }

        if (out.len == 0) return 0;

        // Phase 2: Collect rekey candidates under shared lock.
        const RekeyCandidate = struct {
            slot: usize,
            wg_pubkey: [32]u8,
            identity_key: [32]u8,
        };
        var candidates: [MAX_PEERS]RekeyCandidate = undefined;
        var n_candidates: usize = 0;
        {
            self.lock.lockSharedUncancelable(zio());
            defer self.lock.unlockShared(zio());
            for (&self.peers, 0..) |*slot, i| {
                if (n_candidates >= out.len or n_candidates >= MAX_PEERS) break;
                if (slot.*) |*peer| {
                    const needs = if (peer.active_tunnel) |*t| t.needsRekey(now_ns) else false;
                    if (!needs) continue;
                    if (peer.last_handshake_ns != 0 and now_ns - peer.last_handshake_ns < HANDSHAKE_RATE_LIMIT_NS) {
                        continue;
                    }
                    candidates[n_candidates] = .{
                        .slot = i,
                        .wg_pubkey = peer.wg_pubkey,
                        .identity_key = peer.identity_key,
                    };
                    n_candidates += 1;
                }
            }
        }

        // Phase 3: Initiate each peer individually (unlocked crypto + brief commit).
        var count: usize = 0;
        for (candidates[0..n_candidates]) |cand| {
            if (count >= out.len) break;
            const init_msg = self.initiateHandshakeInternal(cand.slot, cand.wg_pubkey, now_ns, true) catch continue;
            out[count] = .{
                .slot = cand.slot,
                .identity_key = cand.identity_key,
                .initiation = init_msg,
            };
            count += 1;
        }
        return count;
    }

    /// Remove a peer by WG public key.
    pub fn removePeer(self: *WgDevice, wg_pubkey: [32]u8) void {
        self.lock.lockUncancelable(zio()); // H6: exclusive — zeroes keys + nils the slot
        defer self.lock.unlock(zio());
        if (self.static_map.get(wg_pubkey)) |slot| {
            if (self.peers[slot]) |*peer| {
                self.index_map.remove(peer.sender_index);
                self.index_map.remove(peer.pending_init_index);
                if (peer.active_tunnel) |*t| self.index_map.remove(t.keys.sending_index);
                if (peer.previous_tunnel) |*t| self.index_map.remove(t.keys.sending_index);
                if (peer.next_tunnel) |*t| self.index_map.remove(t.keys.sending_index);
                // Clear mesh IP routing
                if (peer.mesh_ip[0] != 0 or peer.mesh_ip[1] != 0) {
                    self.ip_to_slot[meshIpHostId(peer.mesh_ip)] = 0xFF;
                }
                self.static_map.remove(wg_pubkey);
                // Securely zero out key material before removal
                peer.deinit();
                self.peers[slot] = null;
                self.peer_count -|= 1;
            }
        }
    }

    /// Initiate a handshake with a peer.
    pub fn initiateHandshake(self: *WgDevice, slot: usize) !noise.HandshakeInitiation {
        return self.initiateHandshakeAt(slot, nowNs());
    }

    /// Initiate a handshake with a peer using an explicit monotonic timestamp.
    pub fn initiateHandshakeAt(self: *WgDevice, slot: usize, now_ns: i128) !noise.HandshakeInitiation {
        return self.initiateHandshakeInternal(slot, null, now_ns, false);
    }

    /// Initiate a rekey handshake for a peer, atomically clearing `active_tunnel.needs_rekey`
    /// upon commit under exclusive `self.lock`.
    pub fn initiateRekeyHandshakeAt(self: *WgDevice, slot: usize, expected_wg_pubkey: [32]u8, now_ns: i128) !noise.HandshakeInitiation {
        return self.initiateHandshakeInternal(slot, expected_wg_pubkey, now_ns, true);
    }

    /// Three-phase handshake initiation:
    ///   1. Shared lock: validate peer, pre-check 5s rate limit, snapshot key material, pick candidate index.
    ///   2. Unlocked: run `createInitiation` (X25519 + Noise AEAD) on stack-local `Handshake`.
    ///   3. Exclusive lock: re-verify peer identity, 5s rate limit, and candidate index uniqueness,
    ///      then commit `pending_init_index`, `sender_index`, `index_map`, and initiation state.
    fn initiateHandshakeInternal(
        self: *WgDevice,
        slot: usize,
        expected_wg_pubkey: ?[32]u8,
        now_ns: i128,
        clear_needs_rekey: bool,
    ) !noise.HandshakeInitiation {
        if (slot >= MAX_PEERS) return error.PeerNotFound;

        var attempt: usize = 0;
        while (attempt < MAX_INDEX_RETRIES) : (attempt += 1) {
            // Phase 1: Snapshot peer key material under shared lock.
            var peer_wg_pubkey: [32]u8 = undefined;
            var precomputed_ss: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &precomputed_ss);
            var preshared_key: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &preshared_key);
            var new_idx: u32 = 0;

            {
                self.lock.lockSharedUncancelable(zio());
                defer self.lock.unlockShared(zio());
                const peer = if (self.peers[slot]) |*p| p else return error.PeerNotFound;
                if (expected_wg_pubkey) |exp_pk| {
                    if (!std.mem.eql(u8, &peer.wg_pubkey, &exp_pk)) return error.PeerNotFound;
                }
                if (peer.last_handshake_ns != 0 and now_ns - peer.last_handshake_ns < HANDSHAKE_RATE_LIMIT_NS) {
                    return error.HandshakeRateLimited;
                }
                peer_wg_pubkey = peer.wg_pubkey;
                precomputed_ss = peer.handshake.precomputed_ss;
                preshared_key = peer.handshake.preshared_key;
                new_idx = self.pickCandidateIndexLocked();
            }

            // Phase 2: Run X25519 + Noise initiation crypto unlocked on stack-local state.
            var init_hs = try noise.Handshake.initWithPrecomputedSS(
                self.static_private,
                self.static_public,
                peer_wg_pubkey,
                precomputed_ss,
            );
            defer init_hs.deinit();
            init_hs.preshared_key = preshared_key;

            self.notifyTestCryptoStep(.create_initiation);
            const msg = try init_hs.createInitiation(new_idx);

            // Phase 3: Brief exclusive commit — re-verify peer identity, 5s rate limit, and index_map.
            {
                self.lock.lockUncancelable(zio());
                defer self.lock.unlock(zio());
                const peer = if (self.peers[slot]) |*p| p else return error.PeerNotFound;
                if (!std.mem.eql(u8, &peer.wg_pubkey, &peer_wg_pubkey)) return error.PeerNotFound;
                if (peer.last_handshake_ns != 0 and now_ns - peer.last_handshake_ns < HANDSHAKE_RATE_LIMIT_NS) {
                    return error.HandshakeRateLimited;
                }
                // Re-verify candidate index was not claimed by a concurrent handshake.
                if (self.index_map.get(new_idx) != null) continue;

                const old_pending = peer.pending_init_index;
                self.index_map.put(new_idx, slot);

                // Commit initiation transcript fields while preserving `latest_timestamp`
                // (a concurrent inbound initiation may have advanced it during Phase 2).
                peer.handshake.ephemeral_private = init_hs.ephemeral_private;
                peer.handshake.remote_ephemeral = std.mem.zeroes([32]u8);
                peer.handshake.chaining_key = init_hs.chaining_key;
                peer.handshake.hash = init_hs.hash;
                peer.handshake.sender_index = new_idx;
                peer.handshake.remote_index = 0;
                peer.handshake.state = .created_initiation;

                peer.pending_init_index = new_idx;
                peer.sender_index = new_idx;
                self.unmapIndexIfUnused(peer, old_pending);
                peer.last_handshake_ns = now_ns;
                peer.handshake_attempts += 1;
                if (clear_needs_rekey) {
                    if (peer.active_tunnel) |*t| t.clearNeedsRekey();
                }
                return msg;
            }
        }
        return error.IndexCollision;
    }

    /// Handle an incoming handshake initiation (we are responder).
    /// O(1) lookup via static key table instead of O(N) peer iteration.
    pub fn handleInitiation(self: *WgDevice, msg: *const noise.HandshakeInitiation, src_ip: [4]u8) !InitiationResult {
        return self.handleInitiationAt(msg, src_ip, nowNs());
    }

    pub fn handleInitiationAt(self: *WgDevice, msg: *const noise.HandshakeInitiation, src_ip: [4]u8, now_ns: i128) !InitiationResult {
        // Step 0: Verify MAC1 BEFORE expensive DH (cheap, precomputed key, no lock).
        if (!self.static_prefix.verifyMac1(msg)) {
            return error.InvalidMac;
        }

        // Step 0.5 (H4): rate-limit per source BEFORE the X25519 below.
        if (!self.hs_limiter.allow(src_ip, now_ns)) {
            return error.HandshakeRateLimited;
        }

        return self.handleInitiationAdmittedAtTime(msg, null, now_ns);
    }

    /// Direct path only: bind a fresh endpoint after authenticated Noise succeeds.
    pub fn handleInitiationFromEndpoint(self: *WgDevice, msg: *const noise.HandshakeInitiation, endpoint: messages.Endpoint) !InitiationResult {
        return self.handleInitiationFromEndpointAt(msg, endpoint, nowNs());
    }

    pub fn handleInitiationFromEndpointAt(self: *WgDevice, msg: *const noise.HandshakeInitiation, endpoint: messages.Endpoint, now_ns: i128) !InitiationResult {
        if (!self.static_prefix.verifyMac1(msg)) return error.InvalidMac;
        if (!self.hs_limiter.allow(endpoint.addr, now_ns)) return error.HandshakeRateLimited;
        return self.handleInitiationAdmittedAtTime(msg, endpoint, now_ns);
    }

    /// Process a handshake initiation that has ALREADY passed admission control
    /// (MAC1 + rate limit). Used by the FFI auto-register path to retry after
    /// registering the peer, WITHOUT charging the rate limiter a second time for
    /// the same legitimate handshake (the first attempt already consumed a token
    /// before failing with UnknownPeer).
    pub fn handleInitiationAdmitted(self: *WgDevice, msg: *const noise.HandshakeInitiation) !InitiationResult {
        return self.handleInitiationAdmittedAtTime(msg, null, nowNs());
    }

    /// Direct-path variant of `handleInitiationAdmitted`: binds `endpoint` atomically
    /// upon commit after Noise authentication succeeds.
    pub fn handleInitiationAdmittedFromEndpoint(self: *WgDevice, msg: *const noise.HandshakeInitiation, endpoint: messages.Endpoint) !InitiationResult {
        return self.handleInitiationAdmittedAtTime(msg, endpoint, nowNs());
    }

    fn handleInitiationAdmittedAtTime(self: *WgDevice, msg: *const noise.HandshakeInitiation, endpoint: ?messages.Endpoint, now_ns: i128) !InitiationResult {
        // Phase 0 (unlocked): Perform the Noise IK preamble (e, es, decrypt static)
        // using immutable `static_prefix` and `static_private` BEFORE acquiring any lock.
        // Unknown peers and bad AEAD packets are rejected without touching exclusive `self.lock`.
        self.notifyTestCryptoStep(.decrypt_initiator_static);
        var preamble = try self.static_prefix.decryptInitiatorStatic(
            self.static_private,
            msg,
        );
        defer std.crypto.secureZero(u8, std.mem.asBytes(&preamble));

        var attempt: usize = 0;
        while (attempt < MAX_INDEX_RETRIES) : (attempt += 1) {
            // Phase 1 (shared lock): O(1) lookup by decrypted static key, snapshot peer
            // key material and replay watermark, and pick a candidate response index.
            var peer_wg_pubkey: [32]u8 = undefined;
            var precomputed_ss: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &precomputed_ss);
            var preshared_key: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &preshared_key);
            var latest_timestamp: [noise.TIMESTAMP_LEN]u8 = undefined;
            var resp_idx: u32 = 0;

            {
                self.lock.lockSharedUncancelable(zio());
                defer self.lock.unlockShared(zio());
                const slot = self.static_map.get(preamble.initiator_static) orelse return error.UnknownPeer;
                const peer = if (self.peers[slot]) |*p| p else return error.PeerNotFound;
                peer_wg_pubkey = peer.wg_pubkey;
                precomputed_ss = peer.handshake.precomputed_ss;
                preshared_key = peer.handshake.preshared_key;
                latest_timestamp = peer.handshake.latest_timestamp;
                resp_idx = self.pickCandidateIndexLocked();
            }

            // Phase 2 (unlocked): Execute responder Noise transcript and key derivation
            // on stack-local state without holding `self.lock`.
            var resp_hs = try noise.Handshake.initWithPrecomputedSS(
                self.static_private,
                self.static_public,
                peer_wg_pubkey,
                precomputed_ss,
            );
            defer resp_hs.deinit();
            resp_hs.preshared_key = preshared_key;
            resp_hs.latest_timestamp = latest_timestamp;

            self.notifyTestCryptoStep(.consume_initiation_fast);
            try resp_hs.consumeInitiationFast(msg, preamble);

            self.notifyTestCryptoStep(.create_response);
            const response = try resp_hs.createResponse(resp_idx);

            // Derive transport keys (the stack copy is wiped on every exit path)
            self.notifyTestCryptoStep(.derive_transport_keys);
            var keys = try resp_hs.deriveTransportKeysAt(now_ns);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));

            // Phase 3 (exclusive lock): Re-verify peer identity, TAI64N replay watermark,
            // candidate index uniqueness, and active-tunnel state before committing.
            {
                self.lock.lockUncancelable(zio());
                defer self.lock.unlock(zio());

                const commit_slot = self.static_map.get(preamble.initiator_static) orelse return error.UnknownPeer;
                const peer = if (self.peers[commit_slot]) |*p| p else return error.PeerNotFound;
                if (!std.mem.eql(u8, &peer.wg_pubkey, &preamble.initiator_static)) return error.UnknownPeer;

                // Re-verify strict TAI64N anti-replay monotonicity under exclusive lock
                // so two concurrent duplicate initiations cannot both commit.
                if (std.mem.order(u8, &resp_hs.latest_timestamp, &peer.handshake.latest_timestamp) != .gt) {
                    return error.ReplayAttack;
                }

                // Re-verify candidate index was not claimed by a concurrent handshake.
                if (self.index_map.get(resp_idx) != null) continue;

                // Commit TAI64N replay watermark only after all validation succeeds.
                peer.handshake.latest_timestamp = resp_hs.latest_timestamp;

                // Check current initiation & active-tunnel state under exclusive lock.
                const was_initiating = (peer.handshake.state == .created_initiation);
                const has_live_active = if (peer.active_tunnel) |*t| t.isValidAt(now_ns) else false;

                if (!has_live_active and !was_initiating) {
                    // Normal initial handshake (or replacing an already-expired tunnel):
                    // install directly into active_tunnel so either side may send first.
                    self.clearTunnelSlot(peer, &peer.previous_tunnel);
                    self.clearTunnelSlot(peer, &peer.next_tunnel);
                    self.clearTunnelSlot(peer, &peer.active_tunnel);
                    const old_pending = peer.pending_init_index;
                    peer.pending_init_index = 0;
                    self.unmapIndexIfUnused(peer, old_pending);

                    peer.handshake.state = .created_response;
                    peer.tunnel_generation +%= 1;
                    peer.active_tunnel = tunnel.Tunnel.init(keys, peer.tunnel_generation);
                    peer.sender_index = resp_idx;
                    peer.next_tunnel_promote_on_rx = false;
                    self.index_map.put(resp_idx, commit_slot);
                } else {
                    // Live rekey handover OR simultaneous initiation:
                    // Keep `active_tunnel` (and any in-flight `peer.handshake` + `pending_init_index`)
                    // intact! Stage the new responder session in `next_tunnel` (WireGuard §6.2)
                    // so in-flight packets on the existing session suffer zero drops and the new
                    // keypair promotes on the first authenticated packet from the initiator.
                    self.clearTunnelSlot(peer, &peer.next_tunnel);
                    peer.tunnel_generation +%= 1;
                    peer.next_tunnel = tunnel.Tunnel.init(keys, peer.tunnel_generation);
                    peer.next_tunnel_promote_on_rx = true;
                    self.index_map.put(resp_idx, commit_slot);
                    if (!was_initiating) {
                        peer.handshake.state = .created_response;
                        peer.sender_index = resp_idx;
                    }
                }

                // NOTE: We do NOT insert remote sender_index into our index_map.
                // The index_map only contains indices WE generated. Remote indices
                // could be attacker-controlled and cause tunnel hijacking.

                if (endpoint) |ep| {
                    peer.endpoint_addr = ep.addr;
                    peer.endpoint_addr6 = ep.addr6;
                    peer.endpoint_port = ep.port;
                }
                return .{ .response = response, .slot = commit_slot, .identity_key = peer.identity_key };
            }
        }
        return error.IndexCollision;
    }

    /// Handle an incoming handshake response (we are initiator).
    pub fn handleResponse(self: *WgDevice, msg: *const noise.HandshakeResponse) !usize {
        return (try self.handleResponseAtTime(msg, null, nowNs())).slot;
    }

    pub fn handleResponseWithTime(self: *WgDevice, msg: *const noise.HandshakeResponse, now_ns: i128) !usize {
        return (try self.handleResponseAtTime(msg, null, now_ns)).slot;
    }

    pub fn handleResponseFromEndpoint(self: *WgDevice, msg: *const noise.HandshakeResponse, endpoint: messages.Endpoint) !AuthenticatedPeerResult {
        return self.handleResponseAtTime(msg, endpoint, nowNs());
    }

    pub fn handleResponseFromEndpointAt(self: *WgDevice, msg: *const noise.HandshakeResponse, endpoint: messages.Endpoint, now_ns: i128) !AuthenticatedPeerResult {
        return self.handleResponseAtTime(msg, endpoint, now_ns);
    }

    fn handleResponseAtTime(self: *WgDevice, msg: *const noise.HandshakeResponse, endpoint: ?messages.Endpoint, now_ns: i128) !AuthenticatedPeerResult {
        // Phase 0 (unlocked): MAC1 on a response is keyed with our public key: reject
        // forgeries before acquiring any lock or running the two X25519 ops in consumeResponse.
        if (!self.static_prefix.verifyMac1Response(msg)) return error.InvalidMac;

        // Look up by receiver_index (which is our sender_index)
        const recv_idx = std.mem.littleToNative(u32, msg.receiver_index);

        // Phase 1 (shared lock): Copy pending initiation state onto stack-local storage.
        var peer_slot: usize = 0;
        var expected_wg_pubkey: [32]u8 = undefined;
        var hs_copy: noise.Handshake = undefined;
        var hs_initialized = false;
        defer if (hs_initialized) hs_copy.deinit();

        {
            self.lock.lockSharedUncancelable(zio());
            defer self.lock.unlockShared(zio());
            peer_slot = self.index_map.get(recv_idx) orelse return error.UnknownIndex;
            const peer = if (self.peers[peer_slot]) |*p| p else return error.PeerNotFound;
            if (peer.handshake.state != .created_initiation) return error.InvalidState;
            if (peer.pending_init_index != recv_idx or peer.handshake.sender_index != recv_idx) {
                return error.IndexMismatch;
            }
            expected_wg_pubkey = peer.wg_pubkey;
            hs_copy = peer.handshake;
            hs_initialized = true;
        }

        // Phase 2 (unlocked): Run X25519 + AEAD response verification and key derivation
        // on the stack-local copy without holding `self.lock`.
        self.notifyTestCryptoStep(.consume_response);
        try hs_copy.consumeResponse(msg);

        // Derive transport keys (the stack copy is wiped on every exit path)
        self.notifyTestCryptoStep(.derive_transport_keys);
        var keys = try hs_copy.deriveTransportKeysAt(now_ns);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));

        // Phase 3 (exclusive lock): Re-verify peer identity and `pending_init_index`,
        // then rotate `active_tunnel` -> `previous_tunnel` and apply tie-breaker.
        self.lock.lockUncancelable(zio());
        defer self.lock.unlock(zio());

        const peer = if (self.peers[peer_slot]) |*p| p else return error.PeerNotFound;
        if (!std.mem.eql(u8, &peer.wg_pubkey, &expected_wg_pubkey)) return error.PeerNotFound;
        if (peer.handshake.state != .created_initiation) return error.InvalidState;
        if (peer.pending_init_index != recv_idx or peer.handshake.sender_index != recv_idx) {
            return error.IndexMismatch;
        }

        // Update peer.handshake PFS state while preserving `latest_timestamp`
        // (a concurrent inbound initiation may have advanced it during Phase 2).
        peer.handshake.clearPending();
        peer.handshake.sender_index = recv_idx;
        peer.handshake.remote_index = hs_copy.remote_index;
        peer.handshake.state = .consumed_response;

        // Ownership of `recv_idx` moves from `pending_init_index` to `active_tunnel`.
        peer.pending_init_index = 0;

        // P0-5 handover: rotate live `active_tunnel` -> `previous_tunnel` so in-flight
        // packets encrypted under the prior keypair continue decrypting until 180s.
        self.clearTunnelSlot(peer, &peer.previous_tunnel);
        if (peer.active_tunnel) |*old_active| {
            if (old_active.isValidAt(now_ns)) {
                peer.previous_tunnel = peer.active_tunnel;
                peer.active_tunnel = null;
            } else {
                self.clearTunnelSlot(peer, &peer.active_tunnel);
            }
        }

        peer.tunnel_generation +%= 1;
        peer.active_tunnel = tunnel.Tunnel.init(keys, peer.tunnel_generation);
        peer.sender_index = keys.sending_index;
        peer.handshake_attempts = 0;

        // Simultaneous-initiation convergence tie-breaker:
        // If we also responded to a concurrent initiation from this peer while
        // our own initiation was in flight, `next_tunnel` holds that responder
        // session. Both peers compare static public keys lexicographically:
        //   - Smaller pubkey wins: keeps its own initiated session as `active_tunnel`
        //     and leaves `next_tunnel` RX-only (`promote_on_rx = false`) so in-flight
        //     packets on the loser's session still decrypt without demoting the winner.
        //   - Larger pubkey yields: keeps `promote_on_rx = true` so the winner's first
        //     transport packet promotes `next_tunnel` -> `active_tunnel` cleanly.
        if (peer.next_tunnel != null) {
            peer.next_tunnel_promote_on_rx = (std.mem.order(u8, &self.static_public, &peer.wg_pubkey) == .gt);
        }

        // NOTE: We do NOT insert remote sender_index into our index_map.
        // Only locally-generated indices belong in the map.

        if (endpoint) |ep| {
            peer.endpoint_addr = ep.addr;
            peer.endpoint_addr6 = ep.addr6;
            peer.endpoint_port = ep.port;
        }
        return .{ .slot = peer_slot, .identity_key = peer.identity_key };
    }

    /// Promote a peer's confirmed `next_tunnel` -> `active_tunnel` under exclusive lock
    /// (moving the previous live `active_tunnel` -> `previous_tunnel` for zero-drop handover).
    /// Safe to call after releasing `self.lock` shared when `decryptTransportLocked` reports
    /// a non-zero `promote_index`.
    pub fn promoteNextTunnel(self: *WgDevice, slot: usize, expected_index: u32, now_ns: i128) void {
        if (slot >= MAX_PEERS or expected_index == 0) return;
        self.lock.lockUncancelable(zio());
        defer self.lock.unlock(zio());
        const peer = if (self.peers[slot]) |*p| p else return;
        const next_idx = if (peer.next_tunnel) |*nt| blk: {
            if (!peer.next_tunnel_promote_on_rx or nt.keys.sending_index != expected_index) return;
            break :blk nt.keys.sending_index;
        } else return;

        self.clearTunnelSlot(peer, &peer.previous_tunnel);
        if (peer.active_tunnel) |*old_active| {
            if (old_active.isValidAt(now_ns)) {
                peer.previous_tunnel = peer.active_tunnel;
                peer.active_tunnel = null;
            } else {
                self.clearTunnelSlot(peer, &peer.active_tunnel);
            }
        }

        peer.active_tunnel = peer.next_tunnel;
        std.crypto.secureZero(u8, std.mem.asBytes(&peer.next_tunnel));
        peer.next_tunnel = null;
        peer.next_tunnel_promote_on_rx = false;
        peer.sender_index = next_idx;

        // If a stale outbound initiation was still pending (e.g., our init was lost
        // while the peer initiated and confirmed), clear it and release its index.
        if (peer.handshake.state == .created_initiation) {
            peer.handshake.clearPending();
            const old_pending = peer.pending_init_index;
            peer.pending_init_index = 0;
            self.unmapIndexIfUnused(peer, old_pending);
        }
    }

    /// Encrypt an IP packet for a specific peer.
    pub fn encryptForPeer(self: *WgDevice, slot: usize, plaintext: []const u8, out: []u8) !usize {
        return self.encryptForPeerWithTime(slot, plaintext, out, nowNs());
    }

    /// Encrypt an IP packet for a specific peer with a caller-supplied monotonic
    /// timestamp (zero clock syscalls on the TX hot path).
    pub fn encryptForPeerWithTime(self: *WgDevice, slot: usize, plaintext: []const u8, out: []u8, now_ns: i128) !usize {
        self.lock.lockSharedUncancelable(zio()); // H6: shared — excludes removePeer
        defer self.lock.unlockShared(zio());
        return self.encryptForPeerLocked(slot, plaintext, out, now_ns);
    }

    /// Encrypt an IP packet for a specific peer while the caller already holds
    /// `self.lock` (shared or exclusive).
    pub fn encryptForPeerLocked(self: *WgDevice, slot: usize, plaintext: []const u8, out: []u8, now_ns: i128) !usize {
        if (slot >= MAX_PEERS) return error.PeerNotFound;
        const peer = if (self.peers[slot]) |*p| p else return error.PeerNotFound;
        const tun = if (peer.active_tunnel) |*t| t else return error.NoTunnel;
        return tun.encryptWithTime(plaintext, out, now_ns);
    }

    /// Decrypt an incoming transport packet.
    /// Returns: (peer_slot, decrypted_length, peer identity_key, cached org_pubkey).
    /// Metadata is captured under the lock so callers never have to re-read
    /// peers[slot] afterwards (which would race removePeer — see H6).
    pub fn decryptTransport(self: *WgDevice, packet: []const u8, out: []u8) !DecryptResult {
        return self.decryptTransportWithTime(packet, out, nowNs());
    }

    /// Decrypt an incoming transport packet using a caller-supplied monotonic
    /// timestamp (zero clock syscalls on the RX hot path).
    pub fn decryptTransportWithTime(self: *WgDevice, packet: []const u8, out: []u8, now_ns: i128) !DecryptResult {
        if (packet.len < 16) return error.PacketTooShort;

        var res: LockedDecryptResult = undefined;
        {
            self.lock.lockSharedUncancelable(zio()); // H6: shared — excludes removePeer
            defer self.lock.unlockShared(zio());
            res = try self.decryptTransportLocked(packet, out, now_ns);
        }
        if (res.promote_index != 0) {
            self.promoteNextTunnel(res.slot, res.promote_index, now_ns);
        }
        return .{
            .slot = res.slot,
            .len = res.len,
            .identity_key = res.identity_key,
            .org_pubkey = res.org_pubkey,
        };
    }

    /// Resolved peer and tunnel matching a WireGuard transport `receiver_index`.
    pub const ResolvedTunnel = struct {
        slot: usize,
        peer: *WgPeer,
        tun: *tunnel.Tunnel,
        matched_next: bool,
    };

    /// Resolve a WireGuard transport `receiver_index` to its peer slot and matching
    /// tunnel (`active_tunnel`, `previous_tunnel`, or `next_tunnel`).
    /// Caller MUST hold `self.lock` (shared or exclusive).
    pub fn resolveTransportTunnelLocked(self: *WgDevice, recv_idx: u32) !ResolvedTunnel {
        const peer_slot = self.index_map.get(recv_idx) orelse return error.UnknownIndex;
        const peer = if (self.peers[peer_slot]) |*p| p else return error.PeerNotFound;

        if (peer.active_tunnel) |*t| {
            if (t.keys.sending_index == recv_idx) {
                return .{ .slot = peer_slot, .peer = peer, .tun = t, .matched_next = false };
            }
        }
        if (peer.previous_tunnel) |*t| {
            if (t.keys.sending_index == recv_idx) {
                return .{ .slot = peer_slot, .peer = peer, .tun = t, .matched_next = false };
            }
        }
        if (peer.next_tunnel) |*t| {
            if (t.keys.sending_index == recv_idx) {
                return .{
                    .slot = peer_slot,
                    .peer = peer,
                    .tun = t,
                    .matched_next = peer.next_tunnel_promote_on_rx,
                };
            }
        }
        return error.NoTunnel;
    }

    /// SECURITY (H1): validate that an authenticated decrypted packet's inner IP
    /// source address belongs to `peer`.
    pub inline fn innerSourceAllowedForPeer(peer: *const WgPeer, plaintext: []const u8) bool {
        return innerSourceAllowed(peer.mesh_ip, peer.mesh_ip6, plaintext);
    }

    /// Decrypt an incoming transport packet while the caller ALREADY holds
    /// `self.lock` shared (DP-2 batch amortization). Checks `active_tunnel`,
    /// `previous_tunnel` (120s rekey handover), and `next_tunnel` (responder
    /// confirmation) by matching `receiver_index == keys.sending_index`.
    pub fn decryptTransportLocked(self: *WgDevice, packet: []const u8, out: []u8, now_ns: i128) !LockedDecryptResult {
        if (packet.len < 16) return error.PacketTooShort;

        // Look up peer by receiver_index (the local sender_index we assigned)
        const recv_idx = std.mem.readInt(u32, packet[4..8], .little);
        const resolved = try self.resolveTransportTunnelLocked(recv_idx);

        const identity_key = resolved.peer.identity_key;
        const org_pubkey = resolved.peer.org_pubkey;
        const len = try resolved.tun.decryptWithTime(packet, out, now_ns);

        // SECURITY (H1): RX cryptokey routing. A decrypted transport packet must
        // carry an inner SOURCE address that belongs to the peer it arrived from.
        if (!innerSourceAllowedForPeer(resolved.peer, out[0..len])) {
            return error.SourceSpoofed;
        }

        return .{
            .slot = resolved.slot,
            .len = len,
            .identity_key = identity_key,
            .org_pubkey = org_pubkey,
            .promote_index = if (resolved.matched_next) recv_idx else 0,
        };
    }

    /// Batch-decrypt up to `packets.len` transport packets under a SINGLE shared
    /// `self.lock` acquisition, a single caller-supplied `now_ns`, and a SINGLE
    /// post-AEAD `replay_lock` acquisition per contiguous same-tunnel run (DP-2 + W4-DP3).
    ///
    /// Valid decrypted packets are packed sequentially into `out_bufs[0..written]`
    /// with corresponding metadata in `out_results[0..written]`. Invalid, replayed,
    /// expired, or spoofed packets are skipped cleanly without advancing the replay
    /// window on unauthenticated traffic (W1 invariant).
    pub fn decryptTransportBatch(
        self: *WgDevice,
        packets: []const []const u8,
        out_bufs: []const []u8,
        out_results: []DecryptResult,
        now_ns: i128,
    ) usize {
        const cap = @min(out_bufs.len, out_results.len);
        if (cap == 0 or packets.len == 0) return 0;

        const PendingPromotion = struct { slot: usize, index: u32 };
        const Staged = struct {
            counter: u64,
            len: usize,
            buf_slot: usize, // sentinel `std.math.maxInt(usize)` if source-spoofed
            source_ok: bool,
        };
        const MAX_RUN: usize = 64;

        var promotions: [MAX_PEERS]PendingPromotion = undefined;
        var n_promotions: usize = 0;
        var written: usize = 0;

        {
            self.lock.lockSharedUncancelable(zio());
            defer self.lock.unlockShared(zio());

            var idx: usize = 0;
            while (idx < packets.len and written < cap) {
                const first = packets[idx];
                if (first.len < 16) {
                    idx += 1;
                    continue;
                }
                const run_recv_idx = std.mem.readInt(u32, first[4..8], .little);
                const resolved = self.resolveTransportTunnelLocked(run_recv_idx) catch {
                    idx += 1;
                    continue;
                };

                var staged: [MAX_RUN]Staged = undefined;
                var n_staged: usize = 0;
                const base_slot = written;
                var next_slot = base_slot;

                // Stage 1: AEAD authenticate + decrypt contiguous same-recv_idx run
                // without acquiring replay_lock (W1: forged packets never enter `staged`).
                while (idx < packets.len and next_slot < cap and n_staged < MAX_RUN) {
                    const pkt = packets[idx];
                    if (pkt.len < 16 or std.mem.readInt(u32, pkt[4..8], .little) != run_recv_idx) break;
                    idx += 1;

                    const dec = resolved.tun.decryptWithoutReplayLock(pkt, out_bufs[next_slot], now_ns) catch continue;
                    const source_ok = innerSourceAllowedForPeer(resolved.peer, out_bufs[next_slot][0..dec.len]);
                    if (source_ok) {
                        staged[n_staged] = .{
                            .counter = dec.counter,
                            .len = dec.len,
                            .buf_slot = next_slot,
                            .source_ok = true,
                        };
                        next_slot += 1;
                    } else {
                        staged[n_staged] = .{
                            .counter = dec.counter,
                            .len = 0,
                            .buf_slot = std.math.maxInt(usize),
                            .source_ok = false,
                        };
                    }
                    n_staged += 1;
                }

                // Stage 2: Commit all AEAD-authenticated counters under ONE replay_lock!
                if (n_staged > 0) {
                    const identity_key = resolved.peer.identity_key;
                    const org_pubkey = resolved.peer.org_pubkey;
                    var write_slot = base_slot;
                    var any_accepted = false;
                    var should_promote = false;

                    {
                        resolved.tun.replay_lock.lockUncancelable(zio());
                        defer resolved.tun.replay_lock.unlock(zio());

                        for (staged[0..n_staged]) |s| {
                            if (!resolved.tun.commitReplayLocked(s.counter)) continue;
                            any_accepted = true;
                            if (resolved.matched_next and s.source_ok) {
                                should_promote = true;
                            }
                            if (s.buf_slot != std.math.maxInt(usize)) {
                                if (write_slot != s.buf_slot) {
                                    @memcpy(out_bufs[write_slot][0..s.len], out_bufs[s.buf_slot][0..s.len]);
                                }
                                out_results[write_slot] = .{
                                    .slot = resolved.slot,
                                    .len = s.len,
                                    .identity_key = identity_key,
                                    .org_pubkey = org_pubkey,
                                };
                                write_slot += 1;
                            }
                        }
                    }

                    if (any_accepted) {
                        resolved.tun.touchRecv(now_ns);
                    }
                    written = write_slot;

                    if (should_promote) {
                        var seen = false;
                        for (promotions[0..n_promotions]) |p| {
                            if (p.slot == resolved.slot and p.index == run_recv_idx) {
                                seen = true;
                                break;
                            }
                        }
                        if (!seen and n_promotions < promotions.len) {
                            promotions[n_promotions] = .{ .slot = resolved.slot, .index = run_recv_idx };
                            n_promotions += 1;
                        }
                    }
                }
            }
        }

        for (promotions[0..n_promotions]) |p| {
            self.promoteNextTunnel(p.slot, p.index, now_ns);
        }
        return written;
    }

    /// Route an outbound IPv4 or IPv6 packet by destination address.
    /// Caller MUST hold `self.lock` (shared or exclusive).
    pub fn lookupByIpPacketLocked(self: *const WgDevice, ip_packet: []const u8) ?usize {
        if (ip_packet.len < 20) return null;
        return switch (ip_packet[0] >> 4) {
            4 => self.lookupByMeshIp(ip_packet[16..20].*),
            6 => if (ip_packet.len >= 40) self.lookupByMeshIp6(ip_packet[24..40].*) else null,
            else => null,
        };
    }

    /// Look up complete peer route metadata (slot, identity, cached org_pubkey,
    /// endpoint) for an outbound IPv4/IPv6 packet. Caller MUST hold `self.lock`.
    pub fn lookupRouteForPacketLocked(self: *const WgDevice, ip_packet: []const u8) ?PeerRoute {
        const slot = self.lookupByIpPacketLocked(ip_packet) orelse return null;
        const peer = if (self.peers[slot]) |*p| p else return null;
        return .{
            .slot = slot,
            .identity_key = peer.identity_key,
            .org_pubkey = peer.org_pubkey,
            .endpoint_addr = peer.endpoint_addr,
            .endpoint_addr6 = peer.endpoint_addr6,
            .endpoint_port = peer.endpoint_port,
        };
    }

    /// Look up complete peer route metadata for an outbound IPv4/IPv6 packet
    /// under a single shared `self.lock`.
    pub fn lookupRouteForPacket(self: *WgDevice, ip_packet: []const u8) ?PeerRoute {
        self.lock.lockSharedUncancelable(zio());
        defer self.lock.unlockShared(zio());
        return self.lookupRouteForPacketLocked(ip_packet);
    }

    /// Find a peer slot by identity key.
    pub fn findByIdentity(self: *const WgDevice, identity_key: [32]u8) ?usize {
        for (&self.peers, 0..) |*slot, i| {
            if (slot.*) |*peer| {
                if (std.mem.eql(u8, &peer.identity_key, &identity_key)) return i;
            }
        }
        return null;
    }

    /// Find a peer slot by WG public key (O(1) via static_map).
    pub fn findByWgPubkey(self: *const WgDevice, wg_pubkey: [32]u8) ?usize {
        return self.static_map.get(wg_pubkey);
    }

    /// O(1) mesh IP routing lookup for data plane.
    /// Extracts host ID from destination IP and does flat-array lookup.
    pub fn lookupByMeshIp(self: *const WgDevice, dst_ip: [4]u8) ?usize {
        const slot = self.ip_to_slot[meshIpHostId(dst_ip)];
        if (slot == 0xFF) return null;
        return @as(usize, slot);
    }

    /// Mesh IPv6 destination lookup for data plane (P0-3).
    /// Rejects the unspecified all-zero address (`::`) so peers without an IPv6
    /// mesh address assigned cannot accidentally match `::`.
    pub fn lookupByMeshIp6(self: *const WgDevice, dst_ip: [16]u8) ?usize {
        if (std.mem.allEqual(u8, &dst_ip, 0)) return null;
        for (&self.peers, 0..) |*slot, i| {
            if (slot.*) |*peer| {
                if (std.mem.eql(u8, &peer.mesh_ip6, &dst_ip)) return i;
            }
        }
        return null;
    }
};

/// SECURITY (H1): for a decrypted inner IPv4/IPv6 packet, returns true iff its
/// SOURCE address belongs to the peer it arrived from (RX cryptokey routing).
///
/// Only IPv4 (version nibble 4) and IPv6 (6) packets are constrained — those are
/// the ones routed onto the host IP stack, where a spoofed source matters. Empty
/// keepalives and NON-IP plaintext pass through: the FFI tunnel API frames app
/// payloads (leading-zero length header → version nibble 0) and delivers them to
/// an inbox, not the IP stack, so the source-IP rule does not apply. A zero peer
/// mesh IP means "unconstrained" (interop/test peers added without a derived
/// address); production peers always carry a derived 10.99/16 address.
fn innerSourceAllowed(peer_mesh_ip: [4]u8, peer_mesh_ip6: [16]u8, plaintext: []const u8) bool {
    if (plaintext.len == 0) return true; // WireGuard keepalive
    const version = plaintext[0] >> 4;
    switch (version) {
        4 => {
            if (plaintext.len < 20) return false; // too short to hold an IPv4 header
            const unset = (peer_mesh_ip[0] | peer_mesh_ip[1] | peer_mesh_ip[2] | peer_mesh_ip[3]) == 0;
            if (unset) return true;
            return std.mem.eql(u8, plaintext[12..16], &peer_mesh_ip);
        },
        6 => {
            if (plaintext.len < 40) return false; // too short to hold an IPv6 header
            const zero6 = @as([16]u8, @splat(0));
            if (std.mem.eql(u8, &peer_mesh_ip6, &zero6)) return true;
            return std.mem.eql(u8, plaintext[8..24], &peer_mesh_ip6);
        },
        else => return true, // non-IP framed payload (FFI tunnel inbox) — not IP-routed
    }
}

// ─── Tests ───

test "a second peer cannot claim an occupied mesh host id" {
    const X = std.crypto.dh.X25519;
    var device = WgDevice.init(@as([32]u8, @splat(3)), X.recoverPublicKey(@as([32]u8, @splat(3))));
    const first_wg = X.recoverPublicKey(@as([32]u8, @splat(4)));
    const second_wg = X.recoverPublicKey(@as([32]u8, @splat(5)));
    const mesh_ip = [4]u8{ 10, 99, 7, 7 };
    const endpoint = messages.Endpoint.initV4(.{ 198, 51, 100, 9 }, 51821);

    const first = try device.addPeerWithEndpoint(@as([32]u8, @splat(10)), first_wg, endpoint, mesh_ip, @splat(0));
    try std.testing.expectEqual(first, device.lookupByMeshIp(mesh_ip).?);

    // Same host id, different identity and key: refused, routing untouched.
    try std.testing.expectError(error.MeshIpCollision, device.addPeerWithEndpoint(@as([32]u8, @splat(11)), second_wg, endpoint, mesh_ip, @splat(0)));
    try std.testing.expectEqual(first, device.lookupByMeshIp(mesh_ip).?);
    try std.testing.expect(device.findByWgPubkey(second_wg) == null);

    // The owner may re-register itself, and the slot is released when it leaves.
    try std.testing.expectEqual(first, try device.addPeerWithEndpoint(@as([32]u8, @splat(10)), first_wg, endpoint, mesh_ip, @splat(0)));
    device.removePeer(first_wg);
    _ = try device.addPeerWithEndpoint(@as([32]u8, @splat(11)), second_wg, endpoint, mesh_ip, @splat(0));
}

test "a refreshing handshake keeps the live session index mapped until the response" {
    const X = std.crypto.dh.X25519;
    const secret_a = @as([32]u8, @splat(21));
    const secret_b = @as([32]u8, @splat(22));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    var a = WgDevice.init(secret_a, pub_a);
    var b = WgDevice.init(secret_b, pub_b);
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 1 }, 10001);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 2 }, 10002);
    const slot_ab = try a.addPeerWithEndpoint(@as([32]u8, @splat(1)), pub_b, ep_b, .{ 10, 99, 0, 2 }, @splat(0));
    _ = try b.addPeerWithEndpoint(@as([32]u8, @splat(2)), pub_a, ep_a, .{ 10, 99, 0, 1 }, @splat(0));

    // Establish a session.
    const init1 = try a.initiateHandshake(slot_ab);
    const resp1 = (try b.handleInitiation(&init1, ep_a.addr)).response;
    _ = try a.handleResponse(&resp1);
    const live_index = a.peers[slot_ab].?.sender_index;

    // Refresh: the live index stays mapped while the new handshake is pending.
    a.peers[slot_ab].?.last_handshake_ns = 0;
    const init2 = try a.initiateHandshake(slot_ab);
    try std.testing.expectEqual(slot_ab, a.index_map.get(live_index).?);
    try std.testing.expect(a.peers[slot_ab].?.sender_index != live_index);

    // A forged response for the pending index is rejected by MAC1 and changes nothing.
    var forged = resp1;
    forged.receiver_index = init2.sender_index;
    try std.testing.expectError(error.InvalidMac, a.handleResponse(&forged));
    try std.testing.expectEqual(slot_ab, a.index_map.get(live_index).?);

    // The genuine response completes the refresh: old live session moves into
    // `previous_tunnel` (staying mapped in `index_map` for in-flight handover)
    // until REJECT_AFTER_TIME (180s) expires it.
    const resp2 = (try b.handleInitiation(&init2, ep_a.addr)).response;
    _ = try a.handleResponse(&resp2);
    try std.testing.expectEqual(slot_ab, a.index_map.get(live_index).?);
    try std.testing.expect(a.peers[slot_ab].?.previous_tunnel != null);
    try std.testing.expectEqual(live_index, a.peers[slot_ab].?.previous_tunnel.?.keys.sending_index);
    try std.testing.expectEqual(@as(u32, 2), a.peers[slot_ab].?.tunnel_generation);
}

test "direct authenticated handshakes refresh endpoint without accepting invalid packets" {
    const X = std.crypto.dh.X25519;
    const secret_a = @as([32]u8, @splat(1));
    const secret_b = @as([32]u8, @splat(2));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    var a = WgDevice.init(secret_a, pub_a);
    var b = WgDevice.init(secret_b, pub_b);
    const identity_a = @as([32]u8, @splat(10));
    const identity_b = @as([32]u8, @splat(20));
    const old_a = messages.Endpoint.initV4(.{ 198, 51, 100, 1 }, 10001);
    const old_b = messages.Endpoint.initV4(.{ 198, 51, 100, 2 }, 10002);
    const new_a = messages.Endpoint.initV4(.{ 203, 0, 113, 1 }, 20001);
    const new_b = messages.Endpoint.initV4(.{ 203, 0, 113, 2 }, 20002);
    const sa = try a.addPeerWithEndpoint(identity_b, pub_b, old_b, @splat(0), @splat(0));
    const sb = try b.addPeerWithEndpoint(identity_a, pub_a, old_a, @splat(0), @splat(0));
    const initiation = try a.initiateHandshake(sa);
    var forged = initiation;
    forged.mac1[0] ^= 1;
    try std.testing.expectError(error.InvalidMac, b.handleInitiationFromEndpoint(&forged, new_a));
    try std.testing.expectEqual(old_a, b.peers[sb].?.endpoint().?);
    const accepted = try b.handleInitiationFromEndpoint(&initiation, new_a);
    try std.testing.expectEqual(identity_a, accepted.identity_key);
    try std.testing.expectEqual(new_a, b.peers[sb].?.endpoint().?);
    // A tampered response fails MAC1 (which covers the receiver index) before any lookup.
    var invalid_response = accepted.response;
    invalid_response.receiver_index = 0xffffffff;
    try std.testing.expectError(error.InvalidMac, a.handleResponseFromEndpoint(&invalid_response, new_b));
    try std.testing.expectEqual(old_b, a.peers[sa].?.endpoint().?);
    // A response with a valid MAC1 but an unknown index is still rejected.
    var unknown_index = accepted.response;
    unknown_index.receiver_index = 0xffffffff;
    noise.recomputeResponseMac1ForTest(&unknown_index, pub_a);
    try std.testing.expectError(error.UnknownIndex, a.handleResponseFromEndpoint(&unknown_index, new_b));
    try std.testing.expectEqual(old_b, a.peers[sa].?.endpoint().?);
    const response = try a.handleResponseFromEndpoint(&accepted.response, new_b);
    try std.testing.expectEqual(identity_b, response.identity_key);
    try std.testing.expectEqual(new_b, a.peers[sa].?.endpoint().?);
}

test "WgDevice add/remove peer" {
    const X25519 = std.crypto.dh.X25519;
    var secret: [32]u8 = undefined;
    zio().random(&secret);
    const pubkey = X25519.recoverPublicKey(secret);

    var dev = WgDevice.init(secret, pubkey);

    var peer_secret: [32]u8 = undefined;
    zio().random(&peer_secret);
    const peer_pub = X25519.recoverPublicKey(peer_secret);

    const slot = try dev.addPeer(@splat(0), peer_pub, .{ 10, 0, 0, 1 }, 51821);
    try std.testing.expectEqual(dev.peer_count, 1);
    try std.testing.expect(dev.peers[slot] != null);

    // Verify O(1) lookup works
    try std.testing.expectEqual(dev.findByWgPubkey(peer_pub), slot);

    dev.removePeer(peer_pub);
    try std.testing.expectEqual(dev.peer_count, 0);
    try std.testing.expectEqual(dev.findByWgPubkey(peer_pub), null);
}

test "handshake rate limiter throttles a single-source flood (H4 regression)" {
    var lim = HandshakeLimiter{};
    const ip = [4]u8{ 203, 0, 113, 7 };
    const t0: i128 = 1_000_000_000;

    // A burst from one source is capped at PER_SRC_BURST; extras are denied.
    var allowed: u32 = 0;
    var i: usize = 0;
    while (i < HandshakeLimiter.PER_SRC_BURST + 5) : (i += 1) {
        if (lim.allow(ip, t0)) allowed += 1;
    }
    try std.testing.expectEqual(HandshakeLimiter.PER_SRC_BURST, allowed);

    // Tokens refill over time — a later attempt succeeds again.
    try std.testing.expect(lim.allow(ip, t0 + HandshakeLimiter.PER_SRC_REFILL_NS + 1));

    // A different source has its own independent budget.
    try std.testing.expect(lim.allow(.{ 198, 51, 100, 9 }, t0));
}

test "innerSourceAllowed enforces RX cryptokey routing (H1 regression)" {
    const peer_ip = [4]u8{ 10, 99, 1, 2 };
    const zero6 = @as([16]u8, @splat(0));

    // Valid IPv4 packet whose source is the peer's own mesh IP → allowed.
    var pkt: [20]u8 = @splat(0);
    pkt[0] = 0x45; // IPv4, IHL=5
    @memcpy(pkt[12..16], &peer_ip);
    try std.testing.expect(innerSourceAllowed(peer_ip, zero6, &pkt));

    // Spoofed inner source → rejected.
    var spoof: [20]u8 = @splat(0);
    spoof[0] = 0x45;
    spoof[12] = 10;
    spoof[13] = 99;
    spoof[14] = 9;
    spoof[15] = 9;
    try std.testing.expect(!innerSourceAllowed(peer_ip, zero6, &spoof));

    // Empty keepalive → allowed.
    try std.testing.expect(innerSourceAllowed(peer_ip, zero6, &[_]u8{}));

    // Runt packet claiming IPv4 but too short → rejected (and no OOB read).
    try std.testing.expect(!innerSourceAllowed(peer_ip, zero6, &[_]u8{ 0x45, 0, 0 }));

    // Non-IP framed payload (e.g. FFI tunnel inbox, leading-zero header) → allowed:
    // the source-IP rule only applies to IP-routed packets.
    try std.testing.expect(innerSourceAllowed(peer_ip, zero6, &@as([20]u8, @splat(0x00))));

    // Unconstrained peer (zero mesh IP, e.g. interop) → not enforced.
    try std.testing.expect(innerSourceAllowed(.{ 0, 0, 0, 0 }, zero6, &spoof));

    // IPv6: matching source allowed, tampered source rejected.
    const peer6 = [16]u8{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    var p6: [40]u8 = @splat(0);
    p6[0] = 0x60; // IPv6
    @memcpy(p6[8..24], &peer6);
    try std.testing.expect(innerSourceAllowed(.{ 0, 0, 0, 0 }, peer6, &p6));
    p6[23] = 0x02; // tamper the source address
    try std.testing.expect(!innerSourceAllowed(.{ 0, 0, 0, 0 }, peer6, &p6));
}

test "IndexTable put/get/remove" {
    var table: IndexTable = .{};
    table.put(42, 5);
    try std.testing.expectEqual(table.get(42), 5);

    table.put(0xDEADBEEF, 10);
    try std.testing.expectEqual(table.get(0xDEADBEEF), 10);

    // Full u32 range
    table.put(0xFFFFFFFF, 99);
    try std.testing.expectEqual(table.get(0xFFFFFFFF), 99);

    table.remove(42);
    try std.testing.expectEqual(table.get(42), null);
    try std.testing.expectEqual(table.get(0xDEADBEEF), 10); // Still there
}

test "PacketType classification" {
    // WG Handshake Init (type 1)
    var init_pkt: [148]u8 = @splat(0);
    std.mem.writeInt(u32, init_pkt[0..4], 1, .little);
    try std.testing.expectEqual(PacketType.classify(&init_pkt), .wg_handshake_init);

    // WG Transport Data (type 4)
    var data_pkt: [32]u8 = @splat(0);
    std.mem.writeInt(u32, data_pkt[0..4], 4, .little);
    try std.testing.expectEqual(PacketType.classify(&data_pkt), .wg_transport);

    // STUN with magic cookie
    var stun_pkt: [20]u8 = @splat(0);
    std.mem.writeInt(u32, stun_pkt[4..8], 0x2112A442, .big);
    try std.testing.expectEqual(PacketType.classify(&stun_pkt), .stun);

    // SWIM (anything else with non-WG first 4 bytes)
    var swim_pkt = [_]u8{ 0x50, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    try std.testing.expectEqual(PacketType.classify(&swim_pkt), .swim);
}

fn makeTestIpv4Packet(src_ip: [4]u8, dst_ip: [4]u8, payload: []const u8, out: []u8) usize {
    const total_len: usize = 20 + payload.len;
    @memset(out[0..20], 0);
    out[0] = 0x45; // IPv4, IHL=5
    std.mem.writeInt(u16, out[2..4], @intCast(total_len), .big);
    out[9] = 17; // UDP
    @memcpy(out[12..16], &src_ip);
    @memcpy(out[16..20], &dst_ip);
    @memcpy(out[20..total_len], payload);
    return total_len;
}

fn makeTestIpv6Packet(src_ip6: [16]u8, dst_ip6: [16]u8, payload: []const u8, out: []u8) usize {
    const total_len: usize = 40 + payload.len;
    @memset(out[0..40], 0);
    out[0] = 0x60; // IPv6
    std.mem.writeInt(u16, out[4..6], @intCast(payload.len), .big);
    out[6] = 17; // UDP
    @memcpy(out[8..24], &src_ip6);
    @memcpy(out[24..40], &dst_ip6);
    @memcpy(out[40..total_len], payload);
    return total_len;
}

test "P0-5: 120s rekey trigger, previous_tunnel handover of in-flight packets, and 180s expiry" {
    const X = std.crypto.dh.X25519;
    const secret_a = @as([32]u8, @splat(31));
    const secret_b = @as([32]u8, @splat(32));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    const id_a = @as([32]u8, @splat(0xA1));
    const id_b = @as([32]u8, @splat(0xB2));
    const ip_a = [4]u8{ 10, 99, 1, 1 };
    const ip_b = [4]u8{ 10, 99, 1, 2 };
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 11 }, 51821);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 12 }, 51821);

    const a = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(b);
    a.initInPlace(secret_a, pub_a);
    defer a.deinit();
    b.initInPlace(secret_b, pub_b);
    defer b.deinit();

    const sa = try a.addPeerWithEndpoint(id_b, pub_b, ep_b, ip_b, @splat(0));
    const sb = try b.addPeerWithEndpoint(id_a, pub_a, ep_a, ip_a, @splat(0));

    const t0: i128 = 1_000 * std.time.ns_per_s;

    // 1. Establish session 1 at t0.
    const init1 = try a.initiateHandshakeAt(sa, t0);
    const resp1 = (try b.handleInitiationAt(&init1, ep_a.addr, t0)).response;
    _ = try a.handleResponseWithTime(&resp1, t0);

    const s1_index_a = a.peers[sa].?.active_tunnel.?.keys.sending_index;
    const s1_index_b = b.peers[sb].?.active_tunnel.?.keys.sending_index;

    // Not due for rekey before 120s.
    var due_slots: [4]usize = undefined;
    try std.testing.expectEqual(@as(usize, 0), a.collectPeersNeedingRekey(&due_slots, t0 + tunnel.REKEY_AFTER_TIME_NS - 1));

    // 2. At t0 + 120s: collectPeersNeedingRekey and tickRekey trigger seamlessly.
    const t_rekey = t0 + tunnel.REKEY_AFTER_TIME_NS;
    try std.testing.expectEqual(@as(usize, 1), a.collectPeersNeedingRekey(&due_slots, t_rekey));
    try std.testing.expectEqual(sa, due_slots[0]);

    var rekeys: [4]RekeyInitiation = undefined;
    const n_rekeys = a.tickRekey(&rekeys, t_rekey);
    try std.testing.expectEqual(@as(usize, 1), n_rekeys);
    try std.testing.expectEqual(sa, rekeys[0].slot);
    try std.testing.expectEqual(id_b, rekeys[0].identity_key);

    // Rate-limited immediately afterwards (within 5s).
    try std.testing.expectEqual(@as(usize, 0), a.tickRekey(&rekeys, t_rekey + std.time.ns_per_s));

    // B encrypts an in-flight packet under session 1 BEFORE A receives resp2.
    var raw_b1: [128]u8 = undefined;
    const raw_b1_len = makeTestIpv4Packet(ip_b, ip_a, "in-flight-from-B-s1", &raw_b1);
    var ct_b1: [256]u8 = undefined;
    const ct_b1_len = try b.encryptForPeerWithTime(sb, raw_b1[0..raw_b1_len], &ct_b1, t_rekey);

    // A encrypts an in-flight packet under session 1 BEFORE B promotes session 2.
    var raw_a1: [128]u8 = undefined;
    const raw_a1_len = makeTestIpv4Packet(ip_a, ip_b, "in-flight-from-A-s1", &raw_a1);
    var ct_a1: [256]u8 = undefined;
    const ct_a1_len = try a.encryptForPeerWithTime(sa, raw_a1[0..raw_a1_len], &ct_a1, t_rekey);

    // 3. Complete rekey handshake (session 2) at t_rekey.
    const resp2 = (try b.handleInitiationAt(&rekeys[0].initiation, ep_a.addr, t_rekey)).response;
    // B keeps session 1 active and stages session 2 in next_tunnel until confirmed.
    try std.testing.expect(b.peers[sb].?.next_tunnel != null);
    try std.testing.expectEqual(s1_index_b, b.peers[sb].?.active_tunnel.?.keys.sending_index);

    _ = try a.handleResponseWithTime(&resp2, t_rekey);
    // A promoted session 2 to active_tunnel and kept session 1 in previous_tunnel.
    try std.testing.expect(a.peers[sa].?.previous_tunnel != null);
    try std.testing.expectEqual(s1_index_a, a.peers[sa].?.previous_tunnel.?.keys.sending_index);
    try std.testing.expect(a.peers[sa].?.active_tunnel.?.keys.sending_index != s1_index_a);

    // 4. Delayed in-flight old-key packet from B arrives at A AFTER session 2 installed -> decrypts via previous_tunnel!
    var dec_buf: [256]u8 = undefined;
    const dec_b1 = try a.decryptTransportWithTime(ct_b1[0..ct_b1_len], &dec_buf, t_rekey + 50 * std.time.ns_per_ms);
    try std.testing.expectEqualSlices(u8, raw_b1[0..raw_b1_len], dec_buf[0..dec_b1.len]);

    // 5. A sends a new packet under session 2 -> B decrypts via next_tunnel and promotes session 2 -> active_tunnel!
    var raw_a2: [128]u8 = undefined;
    const raw_a2_len = makeTestIpv4Packet(ip_a, ip_b, "new-session-A-s2", &raw_a2);
    var ct_a2: [256]u8 = undefined;
    const ct_a2_len = try a.encryptForPeerWithTime(sa, raw_a2[0..raw_a2_len], &ct_a2, t_rekey + 60 * std.time.ns_per_ms);

    const dec_a2 = try b.decryptTransportWithTime(ct_a2[0..ct_a2_len], &dec_buf, t_rekey + 70 * std.time.ns_per_ms);
    try std.testing.expectEqualSlices(u8, raw_a2[0..raw_a2_len], dec_buf[0..dec_a2.len]);
    try std.testing.expect(b.peers[sb].?.next_tunnel == null);
    try std.testing.expect(b.peers[sb].?.previous_tunnel != null);
    try std.testing.expectEqual(s1_index_b, b.peers[sb].?.previous_tunnel.?.keys.sending_index);

    // 6. Delayed in-flight old-key packet from A arrives at B EVEN AFTER B promoted session 2 -> decrypts via B.previous_tunnel!
    const dec_a1 = try b.decryptTransportWithTime(ct_a1[0..ct_a1_len], &dec_buf, t_rekey + 80 * std.time.ns_per_ms);
    try std.testing.expectEqualSlices(u8, raw_a1[0..raw_a1_len], dec_buf[0..dec_a1.len]);

    // 7. B sends under session 2 -> A decrypts under A.active_tunnel (session 2)!
    var raw_b2: [128]u8 = undefined;
    const raw_b2_len = makeTestIpv4Packet(ip_b, ip_a, "new-session-B-s2", &raw_b2);
    var ct_b2: [256]u8 = undefined;
    const ct_b2_len = try b.encryptForPeerWithTime(sb, raw_b2[0..raw_b2_len], &ct_b2, t_rekey + 90 * std.time.ns_per_ms);
    const dec_b2 = try a.decryptTransportWithTime(ct_b2[0..ct_b2_len], &dec_buf, t_rekey + 100 * std.time.ns_per_ms);
    try std.testing.expectEqualSlices(u8, raw_b2[0..raw_b2_len], dec_buf[0..dec_b2.len]);

    // 8. At t0 + 180s (REJECT_AFTER_TIME): old session-1 packets are rejected and previous_tunnel is purged & unmapped!
    const t_expire_s1 = t0 + tunnel.REJECT_AFTER_TIME_NS;
    // Encrypt another packet with s1 (simulate a stale packet captured at t_rekey + 1s).
    var ct_b1_late: [256]u8 = undefined;
    const ct_b1_late_len = try b.peers[sb].?.previous_tunnel.?.encryptWithTime(raw_b1[0..raw_b1_len], &ct_b1_late, t_rekey + std.time.ns_per_s);
    try std.testing.expectError(error.KeyExpired, a.decryptTransportWithTime(ct_b1_late[0..ct_b1_late_len], &dec_buf, t_expire_s1));

    try std.testing.expectEqual(@as(usize, 1), a.expireStaleTunnels(t_expire_s1));
    try std.testing.expect(a.peers[sa].?.previous_tunnel == null);
    try std.testing.expect(a.index_map.get(s1_index_a) == null);
    try std.testing.expectEqual(@as(usize, 1), b.expireStaleTunnels(t_expire_s1));
    try std.testing.expect(b.peers[sb].?.previous_tunnel == null);
    try std.testing.expect(b.index_map.get(s1_index_b) == null);

    // Session 2 (born at t_rekey = t0 + 120s) is only 60s old at t_expire_s1 and still works!
    try std.testing.expect(a.hasActiveTunnelAt(pub_b, t_expire_s1));
    try std.testing.expect(b.hasActiveTunnelAt(pub_a, t_expire_s1));
    const ct_a2_after = try a.encryptForPeerWithTime(sa, raw_a2[0..raw_a2_len], &ct_a2, t_expire_s1);
    const dec_a2_after = try b.decryptTransportWithTime(ct_a2[0..ct_a2_after], &dec_buf, t_expire_s1);
    try std.testing.expectEqualSlices(u8, raw_a2[0..raw_a2_len], dec_buf[0..dec_a2_after.len]);
}

fn runSimultaneousHandshakeScenario(secret_a: [32]u8, secret_b: [32]u8) !void {
    const X = std.crypto.dh.X25519;
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    const id_a = @as([32]u8, @splat(0x11));
    const id_b = @as([32]u8, @splat(0x22));
    const ip_a = [4]u8{ 10, 99, 2, 1 };
    const ip_b = [4]u8{ 10, 99, 2, 2 };
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 21 }, 51821);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 22 }, 51821);

    const a = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(b);
    a.initInPlace(secret_a, pub_a);
    defer a.deinit();
    b.initInPlace(secret_b, pub_b);
    defer b.deinit();

    const sa = try a.addPeerWithEndpoint(id_b, pub_b, ep_b, ip_b, @splat(0));
    const sb = try b.addPeerWithEndpoint(id_a, pub_a, ep_a, ip_a, @splat(0));

    const t0: i128 = 2_000 * std.time.ns_per_s;

    // Both A and B initiate simultaneously before receiving the other's initiation!
    const init_a = try a.initiateHandshakeAt(sa, t0);
    const init_b = try b.initiateHandshakeAt(sb, t0);
    try std.testing.expectEqual(noise.HandshakeState.created_initiation, a.peers[sa].?.handshake.state);
    try std.testing.expectEqual(noise.HandshakeState.created_initiation, b.peers[sb].?.handshake.state);

    // Both receive the other's initiation while still waiting on their own initiation.
    // Previously `consumeInitiationFast` clobbered `handshake.state` before the guard!
    const resp_a = (try a.handleInitiationAt(&init_b, ep_b.addr, t0)).response;
    const resp_b = (try b.handleInitiationAt(&init_a, ep_a.addr, t0)).response;

    // Both peers preserved their outbound initiation state and pending index!
    try std.testing.expectEqual(noise.HandshakeState.created_initiation, a.peers[sa].?.handshake.state);
    try std.testing.expectEqual(noise.HandshakeState.created_initiation, b.peers[sb].?.handshake.state);

    // Both peers consume the other's response cleanly (no UnknownIndex or InvalidState!).
    _ = try a.handleResponseWithTime(&resp_b, t0);
    _ = try b.handleResponseWithTime(&resp_a, t0);

    try std.testing.expect(a.hasActiveTunnelAt(pub_b, t0));
    try std.testing.expect(b.hasActiveTunnelAt(pub_a, t0));

    // Bidirectional traffic immediately succeeds with zero drops on the very first packets.
    var raw_a: [128]u8 = undefined;
    var raw_b: [128]u8 = undefined;
    const raw_a_len = makeTestIpv4Packet(ip_a, ip_b, "hello-from-A", &raw_a);
    const raw_b_len = makeTestIpv4Packet(ip_b, ip_a, "hello-from-B", &raw_b);
    var ct_a: [256]u8 = undefined;
    var ct_b: [256]u8 = undefined;
    var dec: [256]u8 = undefined;

    const ct_a_len = try a.encryptForPeerWithTime(sa, raw_a[0..raw_a_len], &ct_a, t0 + 1);
    const ct_b_len = try b.encryptForPeerWithTime(sb, raw_b[0..raw_b_len], &ct_b, t0 + 1);

    const dec_at_b = try b.decryptTransportWithTime(ct_a[0..ct_a_len], &dec, t0 + 2);
    try std.testing.expectEqualSlices(u8, raw_a[0..raw_a_len], dec[0..dec_at_b.len]);

    const dec_at_a = try a.decryptTransportWithTime(ct_b[0..ct_b_len], &dec, t0 + 2);
    try std.testing.expectEqualSlices(u8, raw_b[0..raw_b_len], dec[0..dec_at_a.len]);

    // After the first exchange, both peers have deterministically converged to the
    // EXACT same winning keypair on `active_tunnel`!
    const a_keys = a.peers[sa].?.active_tunnel.?.keys;
    const b_keys = b.peers[sb].?.active_tunnel.?.keys;
    try std.testing.expectEqualSlices(u8, &a_keys.sending_key, &b_keys.receiving_key);
    try std.testing.expectEqualSlices(u8, &a_keys.receiving_key, &b_keys.sending_key);
    try std.testing.expectEqual(a_keys.sending_index, b_keys.receiving_index);
    try std.testing.expectEqual(a_keys.receiving_index, b_keys.sending_index);

    // Subsequent bidirectional packets flow directly over the converged active_tunnel.
    const ct_a2 = try a.encryptForPeerWithTime(sa, raw_a[0..raw_a_len], &ct_a, t0 + 10);
    const ct_b2 = try b.encryptForPeerWithTime(sb, raw_b[0..raw_b_len], &ct_b, t0 + 10);
    const dec_b2 = try b.decryptTransportWithTime(ct_a[0..ct_a2], &dec, t0 + 11);
    try std.testing.expectEqualSlices(u8, raw_a[0..raw_a_len], dec[0..dec_b2.len]);
    const dec_a2 = try a.decryptTransportWithTime(ct_b[0..ct_b2], &dec, t0 + 11);
    try std.testing.expectEqualSlices(u8, raw_b[0..raw_b_len], dec[0..dec_a2.len]);
}

test "P0-5: simultaneous handshake initiation from both peers converges cleanly with zero drops" {
    const s1 = @as([32]u8, @splat(41));
    const s2 = @as([32]u8, @splat(42));
    // Exercise both pubkey tie-break orientations (pub_a < pub_b and pub_a > pub_b).
    try runSimultaneousHandshakeScenario(s1, s2);
    try runSimultaneousHandshakeScenario(s2, s1);
}

test "P0-5: simultaneous 120s rekey + lost response + replayed initiation do not break convergence" {
    const X = std.crypto.dh.X25519;
    // Choose keys and also test lost-response fallback and replay resistance.
    const secret_a = @as([32]u8, @splat(61));
    const secret_b = @as([32]u8, @splat(62));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    const id_a = @as([32]u8, @splat(0x61));
    const id_b = @as([32]u8, @splat(0x62));
    const ip_a = [4]u8{ 10, 99, 4, 1 };
    const ip_b = [4]u8{ 10, 99, 4, 2 };
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 41 }, 51821);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 42 }, 51821);

    const a = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(b);
    a.initInPlace(secret_a, pub_a);
    defer a.deinit();
    b.initInPlace(secret_b, pub_b);
    defer b.deinit();

    const sa = try a.addPeerWithEndpoint(id_b, pub_b, ep_b, ip_b, @splat(0));
    const sb = try b.addPeerWithEndpoint(id_a, pub_a, ep_a, ip_a, @splat(0));

    const t0: i128 = 5_000 * std.time.ns_per_s;

    // Establish initial session S1.
    const init1 = try a.initiateHandshakeAt(sa, t0);
    const resp1 = (try b.handleInitiationAt(&init1, ep_a.addr, t0)).response;
    _ = try a.handleResponseWithTime(&resp1, t0);

    // At t0 + 120s, BOTH peers trigger simultaneous rekey via tickRekey!
    const t_rekey = t0 + tunnel.REKEY_AFTER_TIME_NS;
    var rekeys_a: [4]RekeyInitiation = undefined;
    var rekeys_b: [4]RekeyInitiation = undefined;
    try std.testing.expectEqual(@as(usize, 1), a.tickRekey(&rekeys_a, t_rekey));
    try std.testing.expectEqual(@as(usize, 1), b.tickRekey(&rekeys_b, t_rekey));

    // Replaying old init1 against B while B has a pending initiation must fail
    // with ReplayAttack and leave B's outbound initiation completely intact.
    try std.testing.expectError(error.ReplayAttack, b.handleInitiationAt(&init1, ep_a.addr, t_rekey));
    try std.testing.expectEqual(noise.HandshakeState.created_initiation, b.peers[sb].?.handshake.state);

    // Capture in-flight S1 packet from B before responses arrive.
    var raw_s1: [128]u8 = undefined;
    const raw_s1_len = makeTestIpv4Packet(ip_b, ip_a, "inflight-during-sim-rekey", &raw_s1);
    var ct_s1: [256]u8 = undefined;
    const ct_s1_len = try b.encryptForPeerWithTime(sb, raw_s1[0..raw_s1_len], &ct_s1, t_rekey);

    // Both receive the other's rekey initiation.
    const resp_a = (try a.handleInitiationAt(&rekeys_b[0].initiation, ep_b.addr, t_rekey)).response;
    const resp_b = (try b.handleInitiationAt(&rekeys_a[0].initiation, ep_a.addr, t_rekey)).response;
    _ = resp_a; // Simulate resp_a being DROPPED in the network!

    // Only A receives resp_b (B never receives resp_a).
    _ = try a.handleResponseWithTime(&resp_b, t_rekey);

    // In-flight S1 packet from B still decrypts at A via A.previous_tunnel!
    var dec: [256]u8 = undefined;
    const dec_s1 = try a.decryptTransportWithTime(ct_s1[0..ct_s1_len], &dec, t_rekey + 1);
    try std.testing.expectEqualSlices(u8, raw_s1[0..raw_s1_len], dec[0..dec_s1.len]);

    // A sends on its new active_tunnel -> B decrypts via B.next_tunnel and promotes it,
    // clearing B's stale pending initiation even though resp_a was lost!
    var raw_a: [128]u8 = undefined;
    const raw_a_len = makeTestIpv4Packet(ip_a, ip_b, "post-rekey-A", &raw_a);
    var ct_a: [256]u8 = undefined;
    const ct_a_len = try a.encryptForPeerWithTime(sa, raw_a[0..raw_a_len], &ct_a, t_rekey + 2);
    const dec_a = try b.decryptTransportWithTime(ct_a[0..ct_a_len], &dec, t_rekey + 3);
    try std.testing.expectEqualSlices(u8, raw_a[0..raw_a_len], dec[0..dec_a.len]);
    try std.testing.expectEqual(noise.HandshakeState.zeroed, b.peers[sb].?.handshake.state);

    // Both peers now share the exact same converged session!
    const ak = a.peers[sa].?.active_tunnel.?.keys;
    const bk = b.peers[sb].?.active_tunnel.?.keys;
    try std.testing.expectEqualSlices(u8, &ak.sending_key, &bk.receiving_key);
    try std.testing.expectEqualSlices(u8, &ak.receiving_key, &bk.sending_key);

    var raw_b: [128]u8 = undefined;
    const raw_b_len = makeTestIpv4Packet(ip_b, ip_a, "post-rekey-B", &raw_b);
    var ct_b: [256]u8 = undefined;
    const ct_b_len = try b.encryptForPeerWithTime(sb, raw_b[0..raw_b_len], &ct_b, t_rekey + 4);
    const dec_b = try a.decryptTransportWithTime(ct_b[0..ct_b_len], &dec, t_rekey + 5);
    try std.testing.expectEqualSlices(u8, raw_b[0..raw_b_len], dec[0..dec_b.len]);
}

test "P0-3 & DP-2: lookupByMeshIp6, IPv6 routing, cached org_pubkey, and decryptTransportBatch" {
    const X = std.crypto.dh.X25519;
    const secret_a = @as([32]u8, @splat(51));
    const secret_b = @as([32]u8, @splat(52));
    const secret_c = @as([32]u8, @splat(53));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    const pub_c = X.recoverPublicKey(secret_c);
    const id_a = @as([32]u8, @splat(0x31));
    const id_b = @as([32]u8, @splat(0x32));
    const id_c = @as([32]u8, @splat(0x33));
    const org_b = @as([32]u8, @splat(0x77));
    const ip4_a = [4]u8{ 10, 99, 3, 1 };
    const ip4_b = [4]u8{ 10, 99, 3, 2 };
    const ip6_a = [16]u8{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const ip6_b = [16]u8{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 31 }, 51821);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 32 }, 51821);
    const ep_c = messages.Endpoint.initV4(.{ 198, 51, 100, 33 }, 51821);

    const a = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(b);
    a.initInPlace(secret_a, pub_a);
    defer a.deinit();
    b.initInPlace(secret_b, pub_b);
    defer b.deinit();

    // Add peer C with unset IPv6 first, then peer B with IPv6.
    _ = try a.addPeerWithMeshIp(id_c, pub_c, ep_c.addr, ep_c.port, .{ 10, 99, 3, 3 });
    const sa = try a.addPeerWithEndpoint(id_b, pub_b, ep_b, ip4_b, ip6_b);
    const sb = try b.addPeerWithEndpoint(id_a, pub_a, ep_a, ip4_a, ip6_a);
    a.setPeerOrgPubkey(pub_b, org_b);

    // P0-3: lookupByMeshIp6 matches exact IPv6, rejects all-zero `::` even though peer C has zero mesh_ip6,
    // and enforces first-claim IPv6 collision protection.
    try std.testing.expectEqual(@as(?usize, null), a.lookupByMeshIp6(@splat(0)));
    try std.testing.expectEqual(@as(?usize, sa), a.lookupByMeshIp6(ip6_b));
    try std.testing.expectEqual(@as(?usize, null), a.lookupByMeshIp6(ip6_a));
    try std.testing.expectError(error.MeshIpCollision, a.addPeerWithEndpoint(id_c, pub_c, ep_c, .{ 10, 99, 3, 3 }, ip6_b));

    // Refreshing peer B with IPv4-only helper must NOT wipe its IPv6 routing entry.
    try std.testing.expectEqual(sa, try a.addPeerWithMeshIp(id_b, pub_b, ep_b.addr, ep_b.port, ip4_b));
    try std.testing.expectEqual(@as(?usize, sa), a.lookupByMeshIp6(ip6_b));

    // Unified IPv4 + IPv6 packet route lookup captures cached org_pubkey under one lock.
    var pkt6: [128]u8 = undefined;
    const pkt6_len = makeTestIpv6Packet(ip6_a, ip6_b, "ipv6-hello", &pkt6);
    const route6 = a.lookupRouteForPacket(pkt6[0..pkt6_len]).?;
    try std.testing.expectEqual(sa, route6.slot);
    try std.testing.expectEqual(id_b, route6.identity_key);
    try std.testing.expectEqual(@as(?[32]u8, org_b), route6.org_pubkey);
    try std.testing.expectEqual(org_b, a.peerOrgPubkey(sa).?);

    // Establish session and test decryptTransportBatch with mixed valid IPv6 + garbage + replay packets.
    const t0: i128 = 3_000 * std.time.ns_per_s;
    const init_msg = try a.initiateHandshakeAt(sa, t0);
    const resp_msg = (try b.handleInitiationAt(&init_msg, ep_a.addr, t0)).response;
    _ = try a.handleResponseWithTime(&resp_msg, t0);

    var raw1: [128]u8 = undefined;
    var raw2: [128]u8 = undefined;
    const len1 = makeTestIpv6Packet(ip6_b, ip6_a, "batch-pkt-1", &raw1);
    const len2 = makeTestIpv6Packet(ip6_b, ip6_a, "batch-pkt-2", &raw2);
    var ct1: [256]u8 = undefined;
    var ct2: [256]u8 = undefined;
    const ct1_len = try b.encryptForPeerWithTime(sb, raw1[0..len1], &ct1, t0 + 1);
    const ct2_len = try b.encryptForPeerWithTime(sb, raw2[0..len2], &ct2, t0 + 1);
    const bad_pkt = [_]u8{ 4, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4 };

    const batch_in = [_][]const u8{
        ct1[0..ct1_len],
        &bad_pkt,
        ct1[0..ct1_len], // duplicate replay of pkt 1 -> must be skipped
        ct2[0..ct2_len],
    };
    var out0: [256]u8 = undefined;
    var out1: [256]u8 = undefined;
    var out2: [256]u8 = undefined;
    const out_bufs = [_][]u8{ &out0, &out1, &out2 };
    var results: [3]DecryptResult = undefined;

    const written = a.decryptTransportBatch(&batch_in, &out_bufs, &results, t0 + 2);
    try std.testing.expectEqual(@as(usize, 2), written);
    try std.testing.expectEqual(sa, results[0].slot);
    try std.testing.expectEqual(id_b, results[0].identity_key);
    try std.testing.expectEqual(@as(?[32]u8, org_b), results[0].org_pubkey);
    try std.testing.expectEqualSlices(u8, raw1[0..len1], out0[0..results[0].len]);
    try std.testing.expectEqualSlices(u8, raw2[0..len2], out1[0..results[1].len]);
}

test "W4-DP3 decryptTransportBatch: invalid-MAC does not poison replay window, in-batch duplicates rejected, out-of-order succeeds" {
    const X = std.crypto.dh.X25519;
    const secret_a = @as([32]u8, @splat(71));
    const secret_b = @as([32]u8, @splat(72));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    const id_a = @as([32]u8, @splat(0x71));
    const id_b = @as([32]u8, @splat(0x72));
    const ip_a = [4]u8{ 10, 99, 7, 1 };
    const ip_b = [4]u8{ 10, 99, 7, 2 };
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 71 }, 51821);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 72 }, 51821);

    const a = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(b);
    a.initInPlace(secret_a, pub_a);
    defer a.deinit();
    b.initInPlace(secret_b, pub_b);
    defer b.deinit();

    const sa = try a.addPeerWithEndpoint(id_b, pub_b, ep_b, ip_b, @splat(0));
    const sb = try b.addPeerWithEndpoint(id_a, pub_a, ep_a, ip_a, @splat(0));

    const t0: i128 = 9_000 * std.time.ns_per_s;
    const init_msg = try a.initiateHandshakeAt(sa, t0);
    const resp_msg = (try b.handleInitiationAt(&init_msg, ep_a.addr, t0)).response;
    _ = try a.handleResponseWithTime(&resp_msg, t0);

    // Encrypt 5 distinct IPv4 packets from B -> A (counters 0..4)
    var raws: [5][128]u8 = undefined;
    var raw_lens: [5]usize = undefined;
    var cts: [5][256]u8 = undefined;
    var ct_lens: [5]usize = undefined;
    for (0..5) |i| {
        const tag = [_]u8{ 'P', 'K', 'T', @intCast('0' + i) };
        raw_lens[i] = makeTestIpv4Packet(ip_b, ip_a, &tag, &raws[i]);
        ct_lens[i] = try b.encryptForPeerWithTime(sb, raws[i][0..raw_lens[i]], &cts[i], t0 + 1);
    }

    // Forged high-counter packet targeting A's real recv_idx with bad MAC (W1 test)
    var forged = cts[0];
    std.mem.writeInt(u64, forged[8..16], 500_000, .little);
    forged[ct_lens[0] - 1] ^= 0xAA;

    // Batch: [forged(500k), pkt3, pkt1, dup(pkt3), pkt0, pkt2, dup(pkt1), pkt4]
    const batch_in = [_][]const u8{
        forged[0..ct_lens[0]],
        cts[3][0..ct_lens[3]],
        cts[1][0..ct_lens[1]],
        cts[3][0..ct_lens[3]], // in-batch duplicate -> rejected & compacted out
        cts[0][0..ct_lens[0]],
        cts[2][0..ct_lens[2]],
        cts[1][0..ct_lens[1]], // second in-batch duplicate -> rejected & compacted out
        cts[4][0..ct_lens[4]],
    };

    var outs: [8][256]u8 = undefined;
    var out_slices: [8][]u8 = undefined;
    for (0..8) |i| out_slices[i] = &outs[i];
    var results: [8]DecryptResult = undefined;

    const written = a.decryptTransportBatch(&batch_in, &out_slices, &results, t0 + 2);
    try std.testing.expectEqual(@as(usize, 5), written);

    // Exact compacted arrival order: pkt3, pkt1, pkt0, pkt2, pkt4
    const expected_order = [_]usize{ 3, 1, 0, 2, 4 };
    for (expected_order, 0..) |orig_i, out_i| {
        try std.testing.expectEqual(sa, results[out_i].slot);
        try std.testing.expectEqualSlices(u8, raws[orig_i][0..raw_lens[orig_i]], outs[out_i][0..results[out_i].len]);
    }

    // Replay window advanced to counter 4 (NOT forged 500_000)
    try std.testing.expectEqual(@as(u64, 4), a.peers[sa].?.active_tunnel.?.replay_window.counter);
}

test "lock discipline: handshake crypto never runs under exclusive WgDevice.lock" {
    const X = std.crypto.dh.X25519;
    const State = struct {
        var exclusive_violation: bool = false;
        var counts: [7]usize = @splat(0);

        fn onStep(dev: *WgDevice, step: TestCryptoStep) void {
            // If WgDevice.lock is held exclusively by the current thread, tryLockShared returns false.
            if (dev.lock.tryLockShared(zio())) {
                dev.lock.unlockShared(zio());
            } else {
                exclusive_violation = true;
            }
            counts[@intFromEnum(step)] += 1;
        }
    };

    State.exclusive_violation = false;
    State.counts = @splat(0);
    test_on_crypto_step = State.onStep;
    defer test_on_crypto_step = null;

    const secret_a = @as([32]u8, @splat(71));
    const secret_b = @as([32]u8, @splat(72));
    const secret_u = @as([32]u8, @splat(73));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    const pub_u = X.recoverPublicKey(secret_u);
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 71 }, 51821);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 72 }, 51822);

    const a = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(b);
    a.initInPlace(secret_a, pub_a);
    defer a.deinit();
    b.initInPlace(secret_b, pub_b);
    defer b.deinit();

    const sa = try a.addPeerWithEndpoint(@as([32]u8, @splat(0x72)), pub_b, ep_b, .{ 10, 99, 7, 2 }, @splat(0));
    _ = try b.addPeerWithEndpoint(@as([32]u8, @splat(0x71)), pub_a, ep_a, .{ 10, 99, 7, 1 }, @splat(0));

    const t0: i128 = 10_000 * std.time.ns_per_s;

    // 1. Unknown-peer MAC1-valid initiation rejects before exclusive lock.
    var hs_u = try noise.Handshake.init(secret_u, pub_u, pub_b);
    defer hs_u.deinit();
    const unknown_init = try hs_u.createInitiation(0x11223344);
    try std.testing.expectError(error.UnknownPeer, b.handleInitiationAt(&unknown_init, .{ 198, 51, 100, 99 }, t0));

    // 2. Full initiator -> responder -> response handshake.
    const init1 = try a.initiateHandshakeAt(sa, t0);
    const resp1 = (try b.handleInitiationAt(&init1, ep_a.addr, t0)).response;
    _ = try a.handleResponseWithTime(&resp1, t0);

    // 3. reinitiateAt after 5s rate-limit window.
    const t1 = t0 + HANDSHAKE_RATE_LIMIT_NS;
    _ = try a.reinitiateAt(pub_b, t1);

    // 4. tickRekey at 120s.
    var rekeys: [4]RekeyInitiation = undefined;
    try std.testing.expectEqual(@as(usize, 1), a.tickRekey(&rekeys, t0 + tunnel.REKEY_AFTER_TIME_NS));

    try std.testing.expect(!State.exclusive_violation);
    try std.testing.expect(State.counts[@intFromEnum(TestCryptoStep.precompute_static_static)] >= 2);
    try std.testing.expect(State.counts[@intFromEnum(TestCryptoStep.decrypt_initiator_static)] >= 2);
    try std.testing.expect(State.counts[@intFromEnum(TestCryptoStep.consume_initiation_fast)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestCryptoStep.create_response)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestCryptoStep.derive_transport_keys)] >= 2);
    try std.testing.expect(State.counts[@intFromEnum(TestCryptoStep.create_initiation)] >= 3);
    try std.testing.expect(State.counts[@intFromEnum(TestCryptoStep.consume_response)] >= 1);
}

test "index collision at commit retries cleanly without overwriting existing index_map entry" {
    const X = std.crypto.dh.X25519;
    const secret_a = @as([32]u8, @splat(81));
    const secret_b = @as([32]u8, @splat(82));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 81 }, 51821);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 82 }, 51822);

    const a = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(b);
    a.initInPlace(secret_a, pub_a);
    defer a.deinit();
    b.initInPlace(secret_b, pub_b);
    defer b.deinit();

    const sa = try a.addPeerWithEndpoint(@as([32]u8, @splat(0x82)), pub_b, ep_b, .{ 10, 99, 8, 2 }, @splat(0));
    const sb = try b.addPeerWithEndpoint(@as([32]u8, @splat(0x81)), pub_a, ep_a, .{ 10, 99, 8, 1 }, @splat(0));

    const t0: i128 = 20_000 * std.time.ns_per_s;
    const init1 = try a.initiateHandshakeAt(sa, t0);
    const resp1 = (try b.handleInitiationAt(&init1, ep_a.addr, t0)).response;
    _ = try a.handleResponseWithTime(&resp1, t0);

    const live_a_idx = a.peers[sa].?.active_tunnel.?.keys.sending_index;
    const live_b_idx = b.peers[sb].?.active_tunnel.?.keys.sending_index;

    // Force initiator candidate index to collide with A's live index.
    const t1 = t0 + HANDSHAKE_RATE_LIMIT_NS;
    test_force_candidate_index = live_a_idx;
    defer test_force_candidate_index = null;
    const init2 = try a.initiateHandshakeAt(sa, t1);
    const init2_idx = std.mem.littleToNative(u32, init2.sender_index);
    try std.testing.expect(init2_idx != live_a_idx);
    try std.testing.expectEqual(sa, a.index_map.get(live_a_idx).?);
    try std.testing.expectEqual(sa, a.index_map.get(init2_idx).?);

    // Force responder candidate index to collide with B's live index.
    test_force_candidate_index = live_b_idx;
    const resp2 = (try b.handleInitiationAt(&init2, ep_a.addr, t1)).response;
    const resp2_idx = std.mem.littleToNative(u32, resp2.sender_index);
    try std.testing.expect(resp2_idx != live_b_idx);
    try std.testing.expectEqual(sb, b.index_map.get(live_b_idx).?);
    try std.testing.expectEqual(sb, b.index_map.get(resp2_idx).?);

    // Remote sender indices must never be inserted into local index_map.
    if (resp2_idx != live_a_idx and resp2_idx != init2_idx) {
        try std.testing.expect(a.index_map.get(resp2_idx) == null);
    }

    _ = try a.handleResponseWithTime(&resp2, t1);
    try std.testing.expectEqual(@as(u32, 2), a.peers[sa].?.tunnel_generation);
}

test "concurrent handshake races: duplicate TAI64N replay, simultaneous initiation, and peer removal mid-handshake" {
    const X = std.crypto.dh.X25519;
    const secret_a = @as([32]u8, @splat(91));
    const secret_b = @as([32]u8, @splat(92));
    const pub_a = X.recoverPublicKey(secret_a);
    const pub_b = X.recoverPublicKey(secret_b);
    const ep_a = messages.Endpoint.initV4(.{ 198, 51, 100, 91 }, 51821);
    const ep_b = messages.Endpoint.initV4(.{ 198, 51, 100, 92 }, 51822);

    const a = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(WgDevice);
    defer std.testing.allocator.destroy(b);
    a.initInPlace(secret_a, pub_a);
    defer a.deinit();
    b.initInPlace(secret_b, pub_b);
    defer b.deinit();

    const sa = try a.addPeerWithEndpoint(@as([32]u8, @splat(0x92)), pub_b, ep_b, .{ 10, 99, 9, 2 }, @splat(0));
    _ = try b.addPeerWithEndpoint(@as([32]u8, @splat(0x91)), pub_a, ep_a, .{ 10, 99, 9, 1 }, @splat(0));

    // 1. Concurrent duplicate TAI64N replay race: 4 threads submit the exact same initiation.
    // Exactly one must succeed; the other 3 must get error.ReplayAttack.
    const t0: i128 = 30_000 * std.time.ns_per_s;
    const dup_init = try a.initiateHandshakeAt(sa, t0);

    var ok_count = std.atomic.Value(u32).init(0);
    var replay_count = std.atomic.Value(u32).init(0);
    var start_flag = std.atomic.Value(bool).init(false);

    const ReplayCtx = struct {
        dev: *WgDevice,
        msg: *const noise.HandshakeInitiation,
        ok: *std.atomic.Value(u32),
        replay: *std.atomic.Value(u32),
        go: *std.atomic.Value(bool),
    };
    var rctx = ReplayCtx{
        .dev = b,
        .msg = &dup_init,
        .ok = &ok_count,
        .replay = &replay_count,
        .go = &start_flag,
    };

    var threads: [4]std.Thread = undefined;
    for (&threads) |*th| {
        th.* = try std.Thread.spawn(.{}, struct {
            fn run(c: *ReplayCtx) void {
                while (!c.go.load(.acquire)) std.atomic.spinLoopHint();
                if (c.dev.handleInitiationAdmitted(c.msg)) |_| {
                    _ = c.ok.fetchAdd(1, .release);
                } else |err| {
                    if (err == error.ReplayAttack) {
                        _ = c.replay.fetchAdd(1, .release);
                    }
                }
            }
        }.run, .{&rctx});
    }
    start_flag.store(true, .release);
    for (&threads) |*th| th.join();

    try std.testing.expectEqual(@as(u32, 1), ok_count.load(.acquire));
    try std.testing.expectEqual(@as(u32, 3), replay_count.load(.acquire));

    // 2. Concurrent peer removal mid-handshake: one thread repeatedly initiates/handles
    // handshakes while another removes and re-adds the peer. Must never panic, leak, or corrupt.
    var stop = std.atomic.Value(bool).init(false);
    const ChurnCtx = struct {
        dev_a: *WgDevice,
        dev_b: *WgDevice,
        pub_b: [32]u8,
        ep_b: messages.Endpoint,
        stop: *std.atomic.Value(bool),
    };
    var cctx = ChurnCtx{
        .dev_a = a,
        .dev_b = b,
        .pub_b = pub_b,
        .ep_b = ep_b,
        .stop = &stop,
    };

    const remover = try std.Thread.spawn(.{}, struct {
        fn run(c: *ChurnCtx) void {
            var i: usize = 0;
            while (!c.stop.load(.acquire) and i < 80) : (i += 1) {
                c.dev_a.removePeer(c.pub_b);
                _ = c.dev_a.addPeerWithEndpoint(@as([32]u8, @splat(0x92)), c.pub_b, c.ep_b, .{ 10, 99, 9, 2 }, @splat(0)) catch {};
            }
            c.stop.store(true, .release);
        }
    }.run, .{&cctx});

    var iter: usize = 0;
    while (!stop.load(.acquire) and iter < 80) : (iter += 1) {
        const ts = t0 + @as(i128, @intCast(iter + 1)) * HANDSHAKE_RATE_LIMIT_NS;
        if (a.initiateHandshakeAt(0, ts)) |init_m| {
            if (b.handleInitiationAt(&init_m, ep_a.addr, ts)) |resp_m| {
                _ = a.handleResponseWithTime(&resp_m.response, ts) catch {};
            } else |_| {}
        } else |_| {}
    }
    stop.store(true, .release);
    remover.join();
}

