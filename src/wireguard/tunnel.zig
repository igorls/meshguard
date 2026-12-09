///! WireGuard transport layer — per-peer tunnel encryption/decryption.
///!
///! Handles Type 4 (Transport Data) packets:
///! - Encrypt outgoing IP packets with the sending key
///! - Decrypt incoming WG packets with the receiving key
///! - Anti-replay sliding window (2048-bit bitmap)
///! - Nonce counter management
///! - Key expiration and rekey scheduling
///!
///! Reference: drivers/net/wireguard/send.c, receive.c
const std = @import("std");
const noise = @import("noise.zig");
const atomic64 = @import("../atomic64.zig");

// Compile-time AEAD backend selection, resolved in build.zig and passed in via
// build_options so the source and the linker always agree (meshguard#102).
// Default (auto): libsodium on Linux desktop (AVX2 assembly, ~2× faster at MTU/
// bulk), std.crypto everywhere else. -Dcrypto-backend=std / -Dno-sodium forces
// the std.crypto path on Linux too (no libsodium link required).
const use_libsodium = @import("build_options").use_libsodium;

/// Returns a blocking Io instance for synchronous operations.
fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn nowNs() i128 {
    return @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
}

const aead = struct {
    const StdAead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

    pub fn encrypt(
        c: []u8,
        tag: *[16]u8,
        m: []const u8,
        ad: []const u8,
        npub: [12]u8,
        k: [32]u8,
    ) void {
        if (comptime use_libsodium) {
            const sodium = @import("../crypto/sodium.zig");
            sodium.encrypt(c, tag, m, ad, npub, k);
        } else {
            StdAead.encrypt(c[0..m.len], tag, m, if (ad.len > 0) ad else "", npub, k);
        }
    }

    pub fn decrypt(
        m: []u8,
        c: []const u8,
        tag: [16]u8,
        ad: []const u8,
        npub: [12]u8,
        k: [32]u8,
    ) !void {
        if (comptime use_libsodium) {
            const sodium = @import("../crypto/sodium.zig");
            return sodium.decrypt(m, c, tag, ad, npub, k);
        } else {
            StdAead.decrypt(m[0..c.len], c, tag, if (ad.len > 0) ad else "", npub, k) catch return error.AuthenticationFailed;
        }
    }
};

pub const AUTHTAG_LEN: usize = 16;
pub const TRANSPORT_HEADER_LEN: usize = 16; // sizeof(TransportHeader)

// ─── WireGuard protocol limits (from messages.h) ───

pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = std.math.maxInt(u64) - COUNTER_WINDOW_SIZE - 1;
pub const REKEY_AFTER_TIME_NS: i128 = 120 * std.time.ns_per_s; // 120 seconds
pub const REJECT_AFTER_TIME_NS: i128 = 180 * std.time.ns_per_s; // 180 seconds
pub const KEEPALIVE_TIMEOUT_NS: i128 = 10 * std.time.ns_per_s; // 10 seconds

// Anti-replay window
pub const COUNTER_WINDOW_SIZE: u64 = 2048;

/// Lazy timestamp update granularity (1 ms). Keepalive timeout is 10 s, so
/// skipping redundant atomic stores within the same millisecond eliminates
/// cross-core cache-line bouncing across parallel TX workers with 0.01% error.
const TIMESTAMP_UPDATE_GRANULARITY_NS: i64 = std.time.ns_per_ms;

fn clampTimestampNs(now_ns: i128) i64 {
    return @intCast(std.math.clamp(now_ns, std.math.minInt(i64), std.math.maxInt(i64)));
}

fn recordTimestamp(slot: *atomic64.Value(i64), now_ns: i128) void {
    const now_i64 = clampTimestampNs(now_ns);
    const prev = slot.load(.monotonic);
    if (prev == 0 or now_i64 -| prev >= TIMESTAMP_UPDATE_GRANULARITY_NS) {
        slot.store(now_i64, .monotonic);
    }
}

/// Per-peer tunnel state.
///
/// Mutable TX and RX fields are separated onto distinct 64-byte cache lines
/// (`align(64)`) to prevent cross-core MESI false sharing between parallel TX
/// encrypt workers and the RX decrypt thread. All original field names are
/// preserved at the top level for backwards compatibility.
pub const Tunnel = struct {
    /// Transport keys from completed handshake (read-only after creation)
    keys: noise.TransportKeys align(64),

    // ─── TX-only mutable cache lines ───

    /// Sending nonce counter (monotonically increasing, safe for multi-thread):
    /// one atomic fetch-add on 64-bit targets, a short locked section on 32-bit
    /// targets without 64-bit atomics. See atomic64.NonceCounter.
    send_counter: atomic64.NonceCounter align(64) = .init(0),

    /// Last time we sent data (monotonic ns, for keepalive scheduling).
    /// Isolated on its own cache line from both `send_counter` and RX state.
    last_send_ns: atomic64.Value(i64) align(64) = atomic64.Value(i64).init(0),

    // ─── Cold / read-mostly metadata (own cache line, isolated from RX) ───

    /// Identifies this key set. The device bumps it whenever a handshake replaces
    /// the tunnel; pipelined batches record the generation their nonces were
    /// reserved under so they are never encrypted with newer keys (nonce reuse).
    generation: u32 align(64) = 0,

    // ─── RX-only mutable cache lines ───

    /// Last time we received authenticated data (monotonic ns).
    /// Isolated on its own cache line from TX state and co-located with
    /// `replay_window` + `replay_lock` so RX decrypt touches minimal cache lines.
    last_recv_ns: atomic64.Value(i64) align(64) = atomic64.Value(i64).init(0),

    /// Anti-replay window for receiving (mutex-protected for multi-thread)
    replay_window: ReplayWindow = .{},

    /// Anti-replay window mutex (acquired ONCE post-AEAD for atomic check+update).
    replay_lock: std.Io.Mutex = .init,

    /// Whether this tunnel needs rekeying. Kept as `bool` for backwards
    /// compatibility with direct readers (e.g. FFI) and updated atomically
    /// only once age >= 120s or counter >= REKEY_AFTER_MESSAGES.
    needs_rekey: bool = false,

    /// Construct a fresh tunnel for a completed handshake keypair.
    pub fn init(keys: noise.TransportKeys, generation: u32) Tunnel {
        return .{
            .keys = keys,
            .generation = generation,
        };
    }

    /// Securely zero out key material.
    pub fn deinit(self: *Tunnel) void {
        std.crypto.secureZero(u8, &self.keys.sending_key);
        std.crypto.secureZero(u8, &self.keys.receiving_key);
    }

    /// Record a TX timestamp (monotonic ns) with lazy 1 ms deduplication.
    pub fn touchSend(self: *Tunnel, now_ns: i128) void {
        recordTimestamp(&self.last_send_ns, now_ns);
    }

    /// Record an RX timestamp (monotonic ns) with lazy 1 ms deduplication.
    pub fn touchRecv(self: *Tunnel, now_ns: i128) void {
        recordTimestamp(&self.last_recv_ns, now_ns);
    }

    pub fn lastSendNs(self: *const Tunnel) i128 {
        return self.last_send_ns.load(.monotonic);
    }

    pub fn lastRecvNs(self: *const Tunnel) i128 {
        return self.last_recv_ns.load(.monotonic);
    }

    /// Encrypt an outgoing IP packet into a WG transport message.
    /// Returns: [header(16) || encrypted_padded_data || tag(16)]
    pub fn encrypt(self: *Tunnel, plaintext: []const u8, out: []u8) !usize {
        return self.encryptWithTime(plaintext, out, nowNs());
    }

    /// Encrypt an outgoing IP packet using a caller-supplied monotonic timestamp
    /// (zero clock syscalls on the hot path).
    pub fn encryptWithTime(self: *Tunnel, plaintext: []const u8, out: []u8, now_ns: i128) !usize {
        // Reserve a nonce no other caller receives (atomic fetch-add on 64-bit)
        const counter = self.send_counter.reserve(1);

        if (counter >= REJECT_AFTER_MESSAGES) return error.KeyExpired;

        const elapsed = now_ns - self.keys.birthdate_ns;
        if (elapsed >= REJECT_AFTER_TIME_NS) return error.KeyExpired;
        if (elapsed >= REKEY_AFTER_TIME_NS or counter >= REKEY_AFTER_MESSAGES) {
            if (!@atomicLoad(bool, &self.needs_rekey, .monotonic)) {
                @atomicStore(bool, &self.needs_rekey, true, .monotonic);
            }
        }

        // Pad plaintext to multiple of 16 bytes (WG spec: prevents traffic analysis)
        const padding_len = (16 - (plaintext.len % 16)) % 16;
        const padded_len = plaintext.len + padding_len;
        const total_len = TRANSPORT_HEADER_LEN + padded_len + AUTHTAG_LEN;
        if (out.len < total_len) return error.BufferTooSmall;

        // Write transport header
        std.mem.writeInt(u32, out[0..4], 4, .little); // Type 4
        std.mem.writeInt(u32, out[4..8], self.keys.receiving_index, .little);
        std.mem.writeInt(u64, out[8..16], counter, .little);

        // Build 12-byte nonce: 4 zero bytes || 8-byte LE counter
        var nonce: [12]u8 = @splat(0);
        std.mem.writeInt(u64, nonce[4..12], counter, .little);

        // Copy plaintext + zero padding into output buffer temporarily
        const ct_start = TRANSPORT_HEADER_LEN;
        @memcpy(out[ct_start..][0..plaintext.len], plaintext);
        if (padding_len > 0) {
            @memset(out[ct_start + plaintext.len ..][0..padding_len], 0);
        }

        // Encrypt in-place: libaead ChaCha20-Poly1305 AVX2 assembly
        aead.encrypt(
            out[ct_start..][0..padded_len],
            out[ct_start + padded_len ..][0..AUTHTAG_LEN],
            out[ct_start..][0..padded_len],
            &.{}, // No additional data for transport
            nonce,
            self.keys.sending_key,
        );

        recordTimestamp(&self.last_send_ns, now_ns);

        return total_len;
    }

    /// Encrypt in-place with a pre-assigned nonce (for parallel pipeline).
    ///
    /// The caller (TUN reader) places the IP payload at buf[16..16+plaintext_len]
    /// and assigns nonces via send_counter.reserve(batch_count). The crypto worker then calls
    /// this to encrypt in-place and write the WG transport header at buf[0..16].
    ///
    /// Returns total length: header(16) + padded_ciphertext + tag(16).
    pub fn encryptPreassigned(self: *Tunnel, buf: []u8, plaintext_len: usize, nonce_val: u64) ?usize {
        return self.encryptPreassignedWithTime(buf, plaintext_len, nonce_val, nowNs());
    }

    /// Encrypt in-place with a pre-assigned nonce and caller-supplied timestamp
    /// (zero clock syscalls; hoist `now_ns` once per batch across TX workers).
    pub fn encryptPreassignedWithTime(self: *Tunnel, buf: []u8, plaintext_len: usize, nonce_val: u64, now_ns: i128) ?usize {
        if (nonce_val >= REJECT_AFTER_MESSAGES) return null;

        const elapsed = now_ns - self.keys.birthdate_ns;
        if (elapsed >= REJECT_AFTER_TIME_NS) return null;
        if (elapsed >= REKEY_AFTER_TIME_NS or nonce_val >= REKEY_AFTER_MESSAGES) {
            if (!@atomicLoad(bool, &self.needs_rekey, .monotonic)) {
                @atomicStore(bool, &self.needs_rekey, true, .monotonic);
            }
        }

        // Pad plaintext to multiple of 16 bytes
        const padding_len = (16 - (plaintext_len % 16)) % 16;
        const padded_len = plaintext_len + padding_len;
        const total_len = TRANSPORT_HEADER_LEN + padded_len + AUTHTAG_LEN;
        if (buf.len < total_len) return null;

        // Write transport header at buf[0..16]
        std.mem.writeInt(u32, buf[0..4], 4, .little); // Type 4
        std.mem.writeInt(u32, buf[4..8], self.keys.receiving_index, .little);
        std.mem.writeInt(u64, buf[8..16], nonce_val, .little);

        // Zero-pad after plaintext
        if (padding_len > 0) {
            @memset(buf[TRANSPORT_HEADER_LEN + plaintext_len ..][0..padding_len], 0);
        }

        // Build 12-byte nonce
        var nonce: [12]u8 = @splat(0);
        std.mem.writeInt(u64, nonce[4..12], nonce_val, .little);

        // Encrypt in-place (plaintext at buf[16..], ciphertext overwrites same region)
        aead.encrypt(
            buf[TRANSPORT_HEADER_LEN..][0..padded_len],
            buf[TRANSPORT_HEADER_LEN + padded_len ..][0..AUTHTAG_LEN],
            buf[TRANSPORT_HEADER_LEN..][0..padded_len],
            &.{},
            nonce,
            self.keys.sending_key,
        );

        recordTimestamp(&self.last_send_ns, now_ns);

        return total_len;
    }

    /// Decrypt an incoming WG transport message.
    /// Input: full WG packet including header.
    /// Returns: decrypted plaintext slice length.
    pub fn decrypt(self: *Tunnel, packet: []const u8, out: []u8) !usize {
        return self.decryptWithTime(packet, out, nowNs());
    }

    /// Result of AEAD-authenticating and decrypting a transport packet without
    /// acquiring `replay_lock` or mutating `replay_window`.
    ///
    /// SECURITY (W1): Callers MUST pass `counter` to `commitReplayLocked` or
    /// `commitReplayBatch` and discard the plaintext if rejected before delivery.
    pub const AuthenticatedDecrypt = struct {
        len: usize,
        counter: u64,
    };

    /// Authenticate and decrypt an incoming WG transport packet WITHOUT acquiring
    /// `replay_lock` or mutating `replay_window` (W4-DP3).
    ///
    /// Validates header, counter limit, key expiry, and AEAD authentication tag,
    /// then strips IP padding. If authentication fails, returns
    /// `error.DecryptionFailed` without ever touching replay state (W1 invariant).
    pub fn decryptWithoutReplayLock(
        self: *const Tunnel,
        packet: []const u8,
        out: []u8,
        now_ns: i128,
    ) !AuthenticatedDecrypt {
        if (packet.len < TRANSPORT_HEADER_LEN + AUTHTAG_LEN) return error.PacketTooShort;

        // Parse header
        const msg_type = std.mem.readInt(u32, packet[0..4], .little);
        if (msg_type != 4) return error.InvalidMessageType;

        const counter = std.mem.readInt(u64, packet[8..16], .little);

        // Counters past REJECT_AFTER_MESSAGES are never legitimately sent; accepting
        // one would park the replay window near 2^64 and reject every later packet.
        if (counter >= REJECT_AFTER_MESSAGES) return error.KeyExpired;

        // Check key expiration before AEAD
        const elapsed = now_ns - self.keys.birthdate_ns;
        if (elapsed >= REJECT_AFTER_TIME_NS) return error.KeyExpired;

        // Build nonce: 4 zero bytes || 8-byte LE counter
        var nonce: [12]u8 = @splat(0);
        std.mem.writeInt(u64, nonce[4..12], counter, .little);

        const ciphertext = packet[TRANSPORT_HEADER_LEN..];
        const plaintext_len = ciphertext.len - AUTHTAG_LEN;
        if (out.len < plaintext_len) return error.BufferTooSmall;

        // Authenticate and decrypt first (never touch replay_lock on forged traffic).
        aead.decrypt(
            out[0..plaintext_len],
            ciphertext[0..plaintext_len],
            ciphertext[plaintext_len..][0..AUTHTAG_LEN].*,
            &.{}, // No AD for transport
            nonce,
            self.keys.receiving_key,
        ) catch return error.DecryptionFailed;

        // Strip padding: parse IP header to get real packet length
        // Without this, padded bytes written to TUN may be rejected by the kernel
        if (plaintext_len >= 20) {
            const version = out[0] >> 4;
            var real_len: usize = plaintext_len;
            if (version == 4) {
                // IPv4: total length is at bytes 2-3 (big-endian)
                real_len = std.mem.readInt(u16, out[2..4], .big);
            } else if (version == 6 and plaintext_len >= 40) {
                // IPv6: payload length at bytes 4-5 + 40 byte header
                real_len = @as(usize, std.mem.readInt(u16, out[4..6], .big)) + 40;
            }
            return .{ .len = @min(plaintext_len, real_len), .counter = counter };
        }

        return .{ .len = plaintext_len, .counter = counter };
    }

    /// Atomically check and update `replay_window` for one ALREADY-AUTHENTICATED
    /// counter. Caller MUST hold `self.replay_lock`. Returns `false` if replayed
    /// or older than `COUNTER_WINDOW_SIZE`.
    pub inline fn commitReplayLocked(self: *Tunnel, counter: u64) bool {
        if (!self.replay_window.check(counter)) return false;
        self.replay_window.update(counter);
        return true;
    }

    /// Commit a batch of ALREADY-AUTHENTICATED counters under a single
    /// `replay_lock` acquisition and single `last_recv_ns` update (W4-DP3).
    /// Sets `accepted[i]` for each counter; duplicate counters within the same
    /// batch are rejected because each accepted counter updates the window before
    /// the next entry is checked.
    pub fn commitReplayBatch(
        self: *Tunnel,
        counters: []const u64,
        accepted: []bool,
        now_ns: i128,
    ) usize {
        std.debug.assert(counters.len == accepted.len);
        if (counters.len == 0) return 0;

        var ok_count: usize = 0;
        {
            self.replay_lock.lockUncancelable(zio());
            defer self.replay_lock.unlock(zio());
            for (counters, 0..) |c, i| {
                const ok = self.commitReplayLocked(c);
                accepted[i] = ok;
                if (ok) ok_count += 1;
            }
        }
        if (ok_count > 0) {
            recordTimestamp(&self.last_recv_ns, now_ns);
        }
        return ok_count;
    }

    /// Decrypt an incoming WG transport message using a caller-supplied monotonic
    /// timestamp (zero clock syscalls) and a single authoritative post-AEAD
    /// `replay_lock` acquisition (W1 + DP-2).
    pub fn decryptWithTime(self: *Tunnel, packet: []const u8, out: []u8, now_ns: i128) !usize {
        const dec = try self.decryptWithoutReplayLock(packet, out, now_ns);

        // Authoritative anti-replay (W1 + DP-2): single locked check()+update()
        // AFTER AEAD authentication succeeds. Eliminates the redundant pre-AEAD
        // lock acquisition while remaining 100% atomic across parallel RX workers.
        {
            self.replay_lock.lockUncancelable(zio());
            defer self.replay_lock.unlock(zio());
            if (!self.commitReplayLocked(dec.counter)) return error.ReplayedPacket;
        }
        recordTimestamp(&self.last_recv_ns, now_ns);

        return dec.len;
    }

    /// Check if this tunnel's keys are still valid.
    pub fn isValid(self: *const Tunnel) bool {
        return self.isValidAt(nowNs());
    }

    /// Check if this tunnel's keys are still valid at `now_ns`.
    pub fn isValidAt(self: *const Tunnel, now_ns: i128) bool {
        const elapsed = now_ns - self.keys.birthdate_ns;
        return elapsed < REJECT_AFTER_TIME_NS and
            self.send_counter.load() < REJECT_AFTER_MESSAGES;
    }

    /// True when the tunnel should proactively initiate a rekey:
    ///   - age >= REKEY_AFTER_TIME_NS (120s), OR
    ///   - send counter >= REKEY_AFTER_MESSAGES, OR
    ///   - `needs_rekey` flag was previously latched on TX.
    pub fn needsRekey(self: *const Tunnel, now_ns: i128) bool {
        if (@atomicLoad(bool, &self.needs_rekey, .monotonic)) return true;
        const elapsed = now_ns - self.keys.birthdate_ns;
        return elapsed >= REKEY_AFTER_TIME_NS or
            self.send_counter.load() >= REKEY_AFTER_MESSAGES;
    }

    /// Clear the latched `needs_rekey` flag atomically.
    pub fn clearNeedsRekey(self: *Tunnel) void {
        @atomicStore(bool, &self.needs_rekey, false, .monotonic);
    }

    /// Check if a keepalive should be sent.
    pub fn needsKeepalive(self: *const Tunnel) bool {
        return self.needsKeepaliveAt(nowNs());
    }

    /// Check if a keepalive should be sent at `now_ns`.
    pub fn needsKeepaliveAt(self: *const Tunnel, now_ns: i128) bool {
        const last = self.last_send_ns.load(.monotonic);
        if (last == 0) return false;
        const since_send = now_ns - @as(i128, last);
        return since_send >= KEEPALIVE_TIMEOUT_NS;
    }
};

/// Sliding window anti-replay protection.
/// Reference: noise.h struct noise_replay_counter
pub const ReplayWindow = struct {
    /// Highest counter value seen
    counter: u64 = 0,
    /// Bitmap of seen counters in [counter - WINDOW_SIZE + 1, counter]
    bitmap: [COUNTER_WINDOW_SIZE / 64]u64 = @splat(0),

    /// Check if a counter value is acceptable (not replayed, not too old).
    pub fn check(self: *const ReplayWindow, counter: u64) bool {
        if (counter > self.counter) return true; // New highest — always OK
        if (self.counter - counter >= COUNTER_WINDOW_SIZE) return false; // Too old

        // Check bitmap (index with usize: 32-bit targets cannot index by u64)
        const bit_index: usize = @intCast(counter % COUNTER_WINDOW_SIZE);
        const word_index = bit_index / 64;
        const bit_offset: u6 = @intCast(bit_index % 64);
        return (self.bitmap[word_index] & (@as(u64, 1) << bit_offset)) == 0;
    }

    /// Update the window after accepting a counter value.
    pub fn update(self: *ReplayWindow, counter: u64) void {
        if (counter > self.counter) {
            // New highest value — shift window
            const diff = counter - self.counter;
            if (diff >= COUNTER_WINDOW_SIZE) {
                // Complete reset
                @memset(&self.bitmap, 0);
            } else {
                // Shift bitmap by diff positions
                self.shiftBitmap(diff);
            }
            self.counter = counter;
        }
        // Set the bit for this counter
        const bit_index: usize = @intCast(counter % COUNTER_WINDOW_SIZE);
        const word_index = bit_index / 64;
        const bit_offset: u6 = @intCast(bit_index % 64);
        self.bitmap[word_index] |= @as(u64, 1) << bit_offset;
    }

    fn shiftBitmap(self: *ReplayWindow, shift: u64) void {
        // Clear bits that are shifting out of the window
        // For simplicity, when shift is large just zero everything
        if (shift >= COUNTER_WINDOW_SIZE) {
            @memset(&self.bitmap, 0);
            return;
        }

        // Optimization: For small shifts (common case), use simple loop (fast setup).
        // For large shifts (packet loss), use word-level clearing (avoid O(shift) loop).
        if (shift <= 64) {
            var i: u64 = 0;
            while (i < shift) : (i += 1) {
                const pos: usize = @intCast((self.counter + 1 + i) % COUNTER_WINDOW_SIZE);
                const word = pos / 64;
                const bit: u6 = @intCast(pos % 64);
                self.bitmap[word] &= ~(@as(u64, 1) << bit);
            }
            return;
        }

        // Large shift: clear words efficiently
        var current: usize = @intCast((self.counter + 1) % COUNTER_WINDOW_SIZE);
        var remaining = shift;

        while (remaining > 0) {
            const word_idx = current / 64;
            const bit_idx = current % 64;
            const bits_in_word = 64 - bit_idx;
            const to_clear: usize = @intCast(@min(remaining, bits_in_word));

            if (to_clear == 64) {
                // Clear entire word
                self.bitmap[word_idx] = 0;
            } else {
                // Clear range of bits: [bit_idx, bit_idx + to_clear)
                const mask = (@as(u64, 1) << @intCast(to_clear)) - 1;
                self.bitmap[word_idx] &= ~(mask << @intCast(bit_idx));
            }

            remaining -= to_clear;
            current = @intCast((current + to_clear) % COUNTER_WINDOW_SIZE);
        }
    }
};

// ─── Tests ───

test "transport encrypt/decrypt roundtrip" {
    const keys = noise.TransportKeys{
        .sending_key = @splat(0x42),
        .receiving_key = @splat(0x99),
        .sending_index = 1,
        .receiving_index = 2,
        .is_initiator = true,
        .birthdate_ns = nowNs(),
    };

    // Sender has keys as-is, receiver has them swapped
    var sender = Tunnel{ .keys = keys };
    var receiver = Tunnel{
        .keys = .{
            .sending_key = keys.receiving_key,
            .receiving_key = keys.sending_key,
            .sending_index = keys.receiving_index,
            .receiving_index = keys.sending_index,
            .is_initiator = false,
            .birthdate_ns = keys.birthdate_ns,
        },
    };

    const plaintext = "Hello, WireGuard tunnel!";
    var packet_buf: [256]u8 = undefined;
    var decrypt_buf: [256]u8 = undefined;

    // Encrypt
    const packet_len = try sender.encrypt(plaintext, &packet_buf);
    // Plaintext len is 24 ("Hello, WireGuard tunnel!"). Padded to 32.
    const padded_len = std.mem.alignForward(usize, plaintext.len, 16);
    try std.testing.expectEqual(packet_len, TRANSPORT_HEADER_LEN + padded_len + AUTHTAG_LEN);

    // Verify header
    try std.testing.expectEqual(std.mem.readInt(u32, packet_buf[0..4], .little), 4); // Type 4

    // Decrypt
    const decrypted_len = try receiver.decrypt(packet_buf[0..packet_len], &decrypt_buf);
    // Since plaintext is not a valid IP packet, decrypt() cannot determine true length from header.
    // It returns the full padded length.
    try std.testing.expectEqual(decrypted_len, padded_len);
    try std.testing.expectEqualSlices(u8, plaintext, decrypt_buf[0..plaintext.len]);
}

test "anti-replay window" {
    var w = ReplayWindow{};

    // Sequential counters should all be accepted
    try std.testing.expect(w.check(0));
    w.update(0);
    try std.testing.expect(w.check(1));
    w.update(1);
    try std.testing.expect(w.check(2));
    w.update(2);

    // Replay should be rejected
    try std.testing.expect(!w.check(0));
    try std.testing.expect(!w.check(1));
    try std.testing.expect(!w.check(2));

    // Out-of-order within window should work
    try std.testing.expect(w.check(5));
    w.update(5);
    try std.testing.expect(w.check(3)); // Still within window
    w.update(3);
    try std.testing.expect(w.check(4)); // Still within window
    w.update(4);

    // Way ahead should work and invalidate old
    w.update(COUNTER_WINDOW_SIZE + 100);
    try std.testing.expect(!w.check(0)); // Far too old
}

test "transport nonce counter increments" {
    const keys = noise.TransportKeys{
        .sending_key = @splat(0x42),
        .receiving_key = @splat(0x99),
        .sending_index = 1,
        .receiving_index = 2,
        .is_initiator = true,
        .birthdate_ns = nowNs(),
    };
    var tunnel = Tunnel{ .keys = keys };
    var buf: [256]u8 = undefined;

    _ = try tunnel.encrypt("test", &buf);
    try std.testing.expectEqual(tunnel.send_counter.load(), 1);
    _ = try tunnel.encrypt("test", &buf);
    try std.testing.expectEqual(tunnel.send_counter.load(), 2);
}

test "transport refuses to send past REJECT_AFTER_MESSAGES" {
    const keys = noise.TransportKeys{
        .sending_key = @splat(0x42),
        .receiving_key = @splat(0x99),
        .sending_index = 1,
        .receiving_index = 2,
        .is_initiator = true,
        .birthdate_ns = nowNs(),
    };
    var tunnel = Tunnel{ .keys = keys, .send_counter = .init(REJECT_AFTER_MESSAGES - 1) };
    var buf: [256]u8 = undefined;

    const len = try tunnel.encrypt("last", &buf);
    try std.testing.expectEqual(REJECT_AFTER_MESSAGES - 1, std.mem.readInt(u64, buf[8..16], .little));
    try std.testing.expect(len > TRANSPORT_HEADER_LEN);
    try std.testing.expect(!tunnel.isValid());
    try std.testing.expectError(error.KeyExpired, tunnel.encrypt("over", &buf));
    try std.testing.expectError(error.KeyExpired, tunnel.encrypt("over", &buf));
}

test "anti-replay window indexes every bit position" {
    // Walk the window across a word boundary and the bitmap wraparound with
    // both shift paths (<= 64 and > 64); the indices are usize on 32-bit targets.
    var w = ReplayWindow{};
    var c: u64 = 0;
    while (c < 3 * COUNTER_WINDOW_SIZE) : (c += 61) {
        try std.testing.expect(w.check(c));
        w.update(c);
        try std.testing.expect(!w.check(c));
    }
    const top = w.counter;
    w.update(top + 1000);
    try std.testing.expect(!w.check(top));
    try std.testing.expect(w.check(top + 1));
    try std.testing.expect(!w.check(top + 1000));
}

test "anti-replay window large shift" {
    var w = ReplayWindow{};

    // Fill window with some values
    // Window size 2048.
    // Set 0, 100, 200.
    w.update(0);
    w.update(100);
    w.update(200);
    try std.testing.expect(!w.check(0));
    try std.testing.expect(!w.check(100));
    try std.testing.expect(!w.check(200));

    // Shift by 1000 (large shift, triggers optimized path)
    // New max = 1200. Shift = 1000.
    // Range cleared: 201 ... 1200.
    // 0, 100, 200 remain (since they are < 201).
    w.update(1200);
    try std.testing.expect(!w.check(0)); // still in window, still seen
    try std.testing.expect(!w.check(100)); // still in window, still seen
    try std.testing.expect(!w.check(200)); // still in window, still seen
    try std.testing.expect(!w.check(1200)); // new max, seen

    // Shift by another 1000. New max = 2200.
    // Clears 1201...2200.
    // 0 is now outside window (2200 - 2048 = 152).
    // 100 is outside window.
    // 200 is inside window (200 >= 153).
    w.update(2200);

    // Check old values (check returns false if too old)
    try std.testing.expect(!w.check(0));
    try std.testing.expect(!w.check(100));

    // 200 should still be marked as seen?
    // Wait, 200 was set. It wasn't cleared by 1200 update.
    // And it wasn't cleared by 2200 update (cleared 1201..2200).
    // So 200 bit is still set.
    // check(200) -> false (seen).
    try std.testing.expect(!w.check(200));

    // Verify a value that was cleared is acceptable
    // 1500 was in the cleared range of the first large shift?
    // First shift: cleared 201..1200.
    // Second shift: cleared 1201..2200.
    // So 1500 was cleared in second shift.
    // It is within window [2200-2048+1, 2200] = [153, 2200].
    // So 1500 is valid range. And bit should be 0.
    try std.testing.expect(w.check(1500));
}

test "transport tunnel deinit zeros keys" {
    const keys = noise.TransportKeys{
        .sending_key = @splat(0x42),
        .receiving_key = @splat(0x99),
        .sending_index = 1,
        .receiving_index = 2,
        .is_initiator = true,
        .birthdate_ns = nowNs(),
    };
    var t = Tunnel{ .keys = keys };

    // Verify keys are set
    try std.testing.expectEqual(t.keys.sending_key[0], 0x42);
    try std.testing.expectEqual(t.keys.receiving_key[0], 0x99);

    // Deinit
    t.deinit();

    // Verify keys are zeroed
    var all_zeros = true;
    for (t.keys.sending_key) |b| {
        if (b != 0) all_zeros = false;
    }
    try std.testing.expect(all_zeros);

    all_zeros = true;
    for (t.keys.receiving_key) |b| {
        if (b != 0) all_zeros = false;
    }
    try std.testing.expect(all_zeros);
}

test "isValid honors session expiry (W3)" {
    const fresh = Tunnel{ .keys = .{
        .sending_key = @splat(0x11),
        .receiving_key = @splat(0x22),
        .sending_index = 1,
        .receiving_index = 2,
        .is_initiator = true,
        .birthdate_ns = nowNs(),
    } };
    try std.testing.expect(fresh.isValid());

    // A session past REJECT_AFTER_TIME can no longer en/decrypt; isValid must say so
    // (this is what lets hasActiveTunnel report it inactive so it gets re-established).
    const expired = Tunnel{ .keys = .{
        .sending_key = @splat(0x11),
        .receiving_key = @splat(0x22),
        .sending_index = 1,
        .receiving_index = 2,
        .is_initiator = true,
        .birthdate_ns = nowNs() - REJECT_AFTER_TIME_NS - std.time.ns_per_s,
    } };
    try std.testing.expect(!expired.isValid());
}

test "replayed transport packet is rejected (W1 atomic check+update)" {
    const keys = noise.TransportKeys{
        .sending_key = @splat(0x42),
        .receiving_key = @splat(0x99),
        .sending_index = 1,
        .receiving_index = 2,
        .is_initiator = true,
        .birthdate_ns = nowNs(),
    };
    var sender = Tunnel{ .keys = keys };
    var receiver = Tunnel{ .keys = .{
        .sending_key = keys.receiving_key,
        .receiving_key = keys.sending_key,
        .sending_index = keys.receiving_index,
        .receiving_index = keys.sending_index,
        .is_initiator = false,
        .birthdate_ns = keys.birthdate_ns,
    } };

    var pkt: [256]u8 = undefined;
    var out: [256]u8 = undefined;
    const n = try sender.encrypt("replay me", &pkt);

    _ = try receiver.decrypt(pkt[0..n], &out); // first delivery accepted
    // Same counter again -> rejected. Verifies the reordered check+update still marks
    // the counter so a replay is caught (single-thread correctness of the W1 fix).
    try std.testing.expectError(error.ReplayedPacket, receiver.decrypt(pkt[0..n], &out));
}

test "Tunnel separates TX and RX mutable state onto distinct 64-byte cache lines (DP-2)" {
    const keys_line = @offsetOf(Tunnel, "keys") / 64;
    const send_ctr_line = @offsetOf(Tunnel, "send_counter") / 64;
    const last_send_line = @offsetOf(Tunnel, "last_send_ns") / 64;
    const last_recv_line = @offsetOf(Tunnel, "last_recv_ns") / 64;
    const replay_lock_line = @offsetOf(Tunnel, "replay_lock") / 64;
    const replay_win_line = @offsetOf(Tunnel, "replay_window") / 64;
    const gen_line = @offsetOf(Tunnel, "generation") / 64;

    // TX mutable fields do not share cache lines with read-only keys, generation, or RX mutable state.
    try std.testing.expect(send_ctr_line != keys_line);
    try std.testing.expect(last_send_line != keys_line);
    try std.testing.expect(send_ctr_line != last_send_line);
    try std.testing.expect(last_send_line != last_recv_line);
    try std.testing.expect(last_send_line != replay_lock_line);
    try std.testing.expect(last_send_line != replay_win_line);
    try std.testing.expect(send_ctr_line != last_recv_line);
    try std.testing.expect(send_ctr_line != replay_lock_line);
    try std.testing.expect(gen_line != last_send_line);
    try std.testing.expect(gen_line != last_recv_line);
    try std.testing.expect(gen_line != replay_lock_line);
    // RX hot fields co-locate cleanly starting on the `last_recv_ns` cache line.
    try std.testing.expectEqual(last_recv_line, replay_win_line);
}

test "Tunnel needsRekey triggers at 120s or REKEY_AFTER_MESSAGES and encryptWithTime/decryptWithTime honor explicit clock" {
    const t0: i128 = 1_000_000 * std.time.ns_per_s;
    const keys = noise.TransportKeys{
        .sending_key = @splat(0x42),
        .receiving_key = @splat(0x99),
        .sending_index = 11,
        .receiving_index = 22,
        .is_initiator = true,
        .birthdate_ns = t0,
    };
    var sender = Tunnel.init(keys, 1);
    var receiver = Tunnel.init(.{
        .sending_key = keys.receiving_key,
        .receiving_key = keys.sending_key,
        .sending_index = keys.receiving_index,
        .receiving_index = keys.sending_index,
        .is_initiator = false,
        .birthdate_ns = t0,
    }, 1);

    // Before 120s: no rekey needed.
    try std.testing.expect(!sender.needsRekey(t0));
    try std.testing.expect(!sender.needsRekey(t0 + REKEY_AFTER_TIME_NS - 1));
    try std.testing.expect(sender.isValidAt(t0 + REKEY_AFTER_TIME_NS - 1));

    // At 120s: needsRekey triggers, still valid for encrypt/decrypt until 180s.
    const t_rekey = t0 + REKEY_AFTER_TIME_NS;
    try std.testing.expect(sender.needsRekey(t_rekey));
    try std.testing.expect(sender.isValidAt(t_rekey));

    var pkt: [256]u8 = undefined;
    var out: [256]u8 = undefined;
    const n = try sender.encryptWithTime("still alive at 120s", &pkt, t_rekey);
    try std.testing.expect(@atomicLoad(bool, &sender.needs_rekey, .monotonic));
    try std.testing.expectEqual(t_rekey, sender.lastSendNs());

    const dec_len = try receiver.decryptWithTime(pkt[0..n], &out, t_rekey);
    try std.testing.expect(dec_len >= "still alive at 120s".len);
    try std.testing.expectEqual(t_rekey, receiver.lastRecvNs());

    // Keepalive threshold checked against explicit time.
    try std.testing.expect(!sender.needsKeepaliveAt(t_rekey + KEEPALIVE_TIMEOUT_NS - 1));
    try std.testing.expect(sender.needsKeepaliveAt(t_rekey + KEEPALIVE_TIMEOUT_NS));

    // At 180s: hard expiry on both TX and RX.
    const t_expire = t0 + REJECT_AFTER_TIME_NS;
    try std.testing.expect(!sender.isValidAt(t_expire));
    try std.testing.expectError(error.KeyExpired, sender.encryptWithTime("expired", &pkt, t_expire));
    const n2 = try sender.encryptWithTime("sent just before expiry", &pkt, t_expire - 1);
    try std.testing.expectError(error.KeyExpired, receiver.decryptWithTime(pkt[0..n2], &out, t_expire));

    // Message-count threshold triggers needsRekey even at t0.
    var msg_tun = Tunnel.init(keys, 2);
    msg_tun.send_counter = .init(REKEY_AFTER_MESSAGES);
    try std.testing.expect(msg_tun.needsRekey(t0));

    // encryptPreassignedWithTime honors explicit clock for rekey & expiry and roundtrips.
    var pre_sender = Tunnel.init(keys, 3);
    var pre_receiver = Tunnel.init(.{
        .sending_key = keys.receiving_key,
        .receiving_key = keys.sending_key,
        .sending_index = keys.receiving_index,
        .receiving_index = keys.sending_index,
        .is_initiator = false,
        .birthdate_ns = t0,
    }, 3);
    var pre_buf: [256]u8 = undefined;
    const payload = "preassigned-dp2";
    @memcpy(pre_buf[TRANSPORT_HEADER_LEN..][0..payload.len], payload);
    const enc_len = pre_sender.encryptPreassignedWithTime(&pre_buf, payload.len, 0, t_rekey).?;
    try std.testing.expect(@atomicLoad(bool, &pre_sender.needs_rekey, .monotonic));
    const dec_pre = try pre_receiver.decryptWithTime(pre_buf[0..enc_len], &out, t_rekey);
    try std.testing.expect(dec_pre >= payload.len);
    try std.testing.expectEqualSlices(u8, payload, out[0..payload.len]);
    try std.testing.expectEqual(@as(?usize, null), pre_sender.encryptPreassignedWithTime(&pre_buf, payload.len, 1, t_expire));
}

test "W4-DP3 decryptWithoutReplayLock + commitReplayBatch: W1 invalid-MAC isolation, duplicate rejection, and out-of-order acceptance" {
    const t0: i128 = 5_000_000 * std.time.ns_per_s;
    const keys = noise.TransportKeys{
        .sending_key = @splat(0x5A),
        .receiving_key = @splat(0xA5),
        .sending_index = 101,
        .receiving_index = 202,
        .is_initiator = true,
        .birthdate_ns = t0,
    };
    var sender = Tunnel.init(keys, 1);
    var receiver = Tunnel.init(.{
        .sending_key = keys.receiving_key,
        .receiving_key = keys.sending_key,
        .sending_index = keys.receiving_index,
        .receiving_index = keys.sending_index,
        .is_initiator = false,
        .birthdate_ns = t0,
    }, 1);

    // Produce 6 valid packets with counters 0..5
    var pkts: [6][128]u8 = undefined;
    var pkt_lens: [6]usize = undefined;
    for (0..6) |i| {
        var msg: [24]u8 = undefined;
        @memset(&msg, @intCast('A' + i));
        pkt_lens[i] = try sender.encryptWithTime(&msg, &pkts[i], t0 + 1);
    }

    // Craft a forged packet with a huge counter (999_999) and invalid MAC tag:
    // if W1 were violated, it would advance the replay window and kill counters 0..5!
    var forged = pkts[0];
    std.mem.writeInt(u64, forged[8..16], 999_999, .little);
    forged[pkt_lens[0] - 1] ^= 0xFF; // corrupt auth tag

    // Also tamper a valid packet's ciphertext (counter 2)
    var tampered = pkts[2];
    tampered[TRANSPORT_HEADER_LEN] ^= 0x01;

    // Batch contains:
    //   [forged(999_999), valid(4), valid(1), dup(4), tampered(2), valid(3), valid(0), valid(2)]
    // Out-of-order: 4 -> 1 -> 3 -> 0 -> 2 (all within COUNTER_WINDOW_SIZE).
    const batch = [_][]const u8{
        forged[0..pkt_lens[0]],
        pkts[4][0..pkt_lens[4]],
        pkts[1][0..pkt_lens[1]],
        pkts[4][0..pkt_lens[4]], // duplicate of counter 4 within SAME batch
        tampered[0..pkt_lens[2]], // bad MAC on counter 2 — must NOT mark counter 2 seen!
        pkts[3][0..pkt_lens[3]],
        pkts[0][0..pkt_lens[0]],
        pkts[2][0..pkt_lens[2]], // authentic counter 2 — must STILL succeed!
    };

    var dec_bufs: [8][128]u8 = undefined;
    var auth_counters: [8]u64 = undefined;
    var auth_orig_idx: [8]usize = undefined;
    var n_auth: usize = 0;

    for (batch, 0..) |pkt, idx| {
        if (receiver.decryptWithoutReplayLock(pkt, &dec_bufs[idx], t0 + 2)) |dec| {
            auth_counters[n_auth] = dec.counter;
            auth_orig_idx[n_auth] = idx;
            n_auth += 1;
        } else |err| {
            try std.testing.expectEqual(error.DecryptionFailed, err);
        }
    }

    // Forged (0) and tampered (4) failed AEAD; 6 authenticated packets (including duplicate of 4) staged.
    try std.testing.expectEqual(@as(usize, 6), n_auth);
    // Replay window MUST still be untouched (W1) before commitReplayBatch!
    try std.testing.expectEqual(@as(u64, 0), receiver.replay_window.counter);
    try std.testing.expectEqual(@as(i128, 0), receiver.lastRecvNs());

    var accepted: [8]bool = @splat(false);
    const n_ok = receiver.commitReplayBatch(auth_counters[0..n_auth], accepted[0..n_auth], t0 + 50);

    // 5 unique valid counters accepted (4, 1, 3, 0, 2); in-batch duplicate (auth idx 2 -> orig idx 3) rejected!
    try std.testing.expectEqual(@as(usize, 5), n_ok);
    try std.testing.expectEqual(true, accepted[0]); // counter 4
    try std.testing.expectEqual(true, accepted[1]); // counter 1 (out-of-order)
    try std.testing.expectEqual(false, accepted[2]); // duplicate counter 4 in same batch
    try std.testing.expectEqual(true, accepted[3]); // counter 3 (out-of-order)
    try std.testing.expectEqual(true, accepted[4]); // counter 0 (out-of-order)
    try std.testing.expectEqual(true, accepted[5]); // counter 2 (after tampered(2) failed AEAD)

    // Replay window advanced ONLY to highest authentic counter (4), NOT forged 999_999!
    try std.testing.expectEqual(@as(u64, 4), receiver.replay_window.counter);
    try std.testing.expectEqual(t0 + 50, receiver.lastRecvNs());

    // Subsequent authentic counter 5 still decrypts cleanly via single-packet decryptWithTime;
    // replaying counter 1 is rejected.
    var out: [128]u8 = undefined;
    _ = try receiver.decryptWithTime(pkts[5][0..pkt_lens[5]], &out, t0 + 60);
    try std.testing.expectError(error.ReplayedPacket, receiver.decryptWithTime(pkts[1][0..pkt_lens[1]], &out, t0 + 60));
}
