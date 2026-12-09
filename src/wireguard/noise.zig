///! WireGuard Noise IK handshake implementation.
///!
///! Implements the Noise_IKpsk2 handshake pattern:
///!   <- s
///!   -> e, es, s, ss, {t}     (Handshake Initiation, Type 1, 148 bytes)
///!   <- e, ee, se, psk, {}    (Handshake Response, Type 2, 92 bytes)
///!
///! Reference: drivers/net/wireguard/noise.c
const std = @import("std");
const crypto = @import("crypto.zig");
const Blake2s256 = std.crypto.hash.blake2.Blake2s256;
const Blake2s128 = std.crypto.hash.blake2.Blake2s128;
const X25519 = std.crypto.dh.X25519;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn nowNs() i128 {
    return @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
}

// ─── Constants ───

pub const PUBLIC_KEY_LEN: usize = 32;
pub const TIMESTAMP_LEN: usize = 12; // TAI64N: 8 (seconds) + 4 (nanoseconds)
pub const AUTHTAG_LEN: usize = 16; // Poly1305 tag
pub const COOKIE_LEN: usize = 16;
pub const AEAD_LEN = AUTHTAG_LEN; // Encrypted empty payload = just the tag

/// WireGuard protocol construction string
const CONSTRUCTION: []const u8 = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// WireGuard protocol identifier
const IDENTIFIER: []const u8 = "WireGuard v1 zx2c4 Jason@zx2c4.com";

/// Precomputed Noise IK initial chaining key: Blake2s-256(CONSTRUCTION).
pub const INITIAL_CHAIN_KEY: [32]u8 = init: {
    @setEvalBranchQuota(20_000);
    var ck: [32]u8 = undefined;
    Blake2s256.hash(CONSTRUCTION, &ck, .{});
    break :init ck;
};

/// Precomputed Noise IK initial hash: Blake2s-256(INITIAL_CHAIN_KEY || IDENTIFIER).
pub const INITIAL_HASH: [32]u8 = init: {
    @setEvalBranchQuota(20_000);
    var h = Blake2s256.init(.{});
    h.update(&INITIAL_CHAIN_KEY);
    h.update(IDENTIFIER);
    var out: [32]u8 = undefined;
    h.final(&out);
    break :init out;
};

/// Precomputed static Noise responder prefix for a fixed local static public key.
/// Avoids recomputing `Blake2s("mac1----" || pubkey)` and `Blake2s(INITIAL_HASH || pubkey)`
/// on every inbound handshake initiation/response (e.g. RelayCore 15s re-proofs).
pub const StaticPrefix = struct {
    initial_chaining_key: [32]u8,
    responder_hash: [32]u8,
    mac1_key: [32]u8,

    pub fn init(our_static_public: [32]u8) StaticPrefix {
        var responder_hash = INITIAL_HASH;
        crypto.mixHash(&responder_hash, &our_static_public);
        return .{
            .initial_chaining_key = INITIAL_CHAIN_KEY,
            .responder_hash = responder_hash,
            .mac1_key = computeMac1Key(our_static_public),
        };
    }

    pub fn verifyMac1(self: *const StaticPrefix, msg: *const HandshakeInitiation) bool {
        return verifyMac1WithKey(&self.mac1_key, msg);
    }

    pub fn verifyMac1Response(self: *const StaticPrefix, msg: *const HandshakeResponse) bool {
        return verifyMac1ResponseWithKey(&self.mac1_key, msg);
    }

    pub fn decryptInitiatorStatic(
        self: *const StaticPrefix,
        our_static_private: [32]u8,
        msg: *const HandshakeInitiation,
    ) !NoisePreamble {
        return decryptInitiatorStaticWithPrefix(our_static_private, self, msg);
    }
};

fn isAllZero32(buf: [32]u8) bool {
    var acc: u8 = 0;
    for (buf) |byte| acc |= byte;
    return acc == 0;
}

/// Precompute static-static DH(static_private, remote_static) once per peer/client.
/// Rejects weak/low-order public keys whose shared secret is all zeros.
pub fn precomputeStaticStatic(static_private: [32]u8, remote_static: [32]u8) ![32]u8 {
    const precomputed = X25519.scalarmult(static_private, remote_static) catch
        return error.WeakPublicKey;
    if (isAllZero32(precomputed)) return error.WeakPublicKey;
    return precomputed;
}

/// Derive the WireGuard MAC1 key: Blake2s-256("mac1----" || static_public).
pub fn computeMac1Key(static_public: [32]u8) [32]u8 {
    var mac1_key: [32]u8 = undefined;
    var h = Blake2s256.init(.{});
    h.update("mac1----");
    h.update(&static_public);
    h.final(&mac1_key);
    return mac1_key;
}

// ─── Wire format (matching kernel messages.h exactly) ───

pub const MessageType = enum(u8) {
    invalid = 0,
    handshake_initiation = 1,
    handshake_response = 2,
    handshake_cookie = 3,
    transport_data = 4,
};

/// Handshake Initiation message (Type 1, 148 bytes total)
pub const HandshakeInitiation = extern struct {
    message_type: u32 align(1), // LE32, type=1 in first byte
    sender_index: u32 align(1), // LE32
    ephemeral: [PUBLIC_KEY_LEN]u8, // Unencrypted ephemeral public key
    encrypted_static: [PUBLIC_KEY_LEN + AUTHTAG_LEN]u8, // AEAD(static pubkey)
    encrypted_timestamp: [TIMESTAMP_LEN + AUTHTAG_LEN]u8, // AEAD(TAI64N timestamp)
    mac1: [COOKIE_LEN]u8,
    mac2: [COOKIE_LEN]u8,
};

/// Handshake Response message (Type 2, 92 bytes total)
pub const HandshakeResponse = extern struct {
    message_type: u32 align(1), // LE32, type=2
    sender_index: u32 align(1), // LE32
    receiver_index: u32 align(1), // LE32
    ephemeral: [PUBLIC_KEY_LEN]u8, // Unencrypted ephemeral public key
    encrypted_nothing: [AEAD_LEN]u8, // AEAD(empty)
    mac1: [COOKIE_LEN]u8,
    mac2: [COOKIE_LEN]u8,
};

/// Transport Data message header (Type 4)
pub const TransportHeader = extern struct {
    message_type: u32 align(1), // LE32, type=4
    receiver_index: u32 align(1), // LE32
    counter: u64 align(1), // LE64, nonce counter
    // followed by encrypted_data[]
};

// ─── Handshake state ───

pub const HandshakeState = enum {
    zeroed,
    created_initiation,
    consumed_initiation,
    created_response,
    consumed_response,
};

/// Per-peer transport keypair derived from a successful handshake.
pub const TransportKeys = struct {
    sending_key: [32]u8,
    receiving_key: [32]u8,
    sending_index: u32, // Our sender_index (for outgoing packets)
    receiving_index: u32, // Peer's sender_index (their receiver_index)
    is_initiator: bool,
    birthdate_ns: i128,
};

/// Noise IK handshake state.
pub const Handshake = struct {
    state: HandshakeState = .zeroed,

    // Our identity
    static_private: [32]u8,
    static_public: [32]u8,

    // Peer's identity
    remote_static: [32]u8,

    // Precomputed DH(static, remote_static) for performance
    precomputed_ss: [32]u8,

    // Pre-shared key (optional, all zeros if not used)
    preshared_key: [32]u8 = std.mem.zeroes([32]u8),

    // Handshake-in-progress state
    ephemeral_private: [32]u8 = undefined,
    remote_ephemeral: [32]u8 = undefined,
    hash: [32]u8 = undefined,
    chaining_key: [32]u8 = undefined,

    // Session indices
    sender_index: u32 = 0,
    remote_index: u32 = 0,

    // Anti-replay: latest timestamp from this peer
    latest_timestamp: [TIMESTAMP_LEN]u8 = std.mem.zeroes([TIMESTAMP_LEN]u8),

    /// Initialize a handshake with our identity and the peer's public key.
    pub fn init(
        static_private: [32]u8,
        static_public: [32]u8,
        remote_static: [32]u8,
    ) !Handshake {
        // Precompute DH(our_static, their_static)
        // Abort if the remote public key is a weak/low-order point (subgroup confinement)
        const precomputed = try precomputeStaticStatic(static_private, remote_static);
        return initWithPrecomputedSS(static_private, static_public, remote_static, precomputed);
    }

    /// Initialize a handshake reusing a cached DH(static_private, remote_static).
    /// Lets callers like RelayCore skip the redundant X25519 scalarmult on
    /// repeated endpoint re-proofs while still rejecting an all-zero secret.
    pub fn initWithPrecomputedSS(
        static_private: [32]u8,
        static_public: [32]u8,
        remote_static: [32]u8,
        precomputed_ss: [32]u8,
    ) !Handshake {
        if (isAllZero32(precomputed_ss)) return error.WeakPublicKey;
        return .{
            .static_private = static_private,
            .static_public = static_public,
            .remote_static = remote_static,
            .precomputed_ss = precomputed_ss,
        };
    }

    /// Clear in-flight handshake ephemeral state while preserving identity keys,
    /// precomputed DH(s, rs), preshared key, and anti-replay timestamp.
    pub fn clearPending(self: *Handshake) void {
        std.crypto.secureZero(u8, &self.ephemeral_private);
        std.crypto.secureZero(u8, &self.remote_ephemeral);
        std.crypto.secureZero(u8, &self.chaining_key);
        std.crypto.secureZero(u8, &self.hash);
        self.sender_index = 0;
        self.remote_index = 0;
        self.state = .zeroed;
    }

    /// Securely zero out all sensitive key material.
    pub fn deinit(self: *Handshake) void {
        std.crypto.secureZero(u8, &self.static_private);
        std.crypto.secureZero(u8, &self.precomputed_ss);
        std.crypto.secureZero(u8, &self.preshared_key);
        std.crypto.secureZero(u8, &self.ephemeral_private);
        std.crypto.secureZero(u8, &self.chaining_key);
        std.crypto.secureZero(u8, &self.hash);
        std.crypto.secureZero(u8, &self.remote_ephemeral);
        self.state = .zeroed;
    }

    /// Create a Handshake Initiation message (Type 1).
    /// We are the initiator: -> e, es, s, ss, {t}
    pub fn createInitiation(self: *Handshake, sender_index: u32) !HandshakeInitiation {
        return self.createInitiationWithEntropy(sender_index, generateSecret(), tai64nNow());
    }

    /// Portable initiator path: the host supplies fresh entropy and TAI64N time.
    /// This shares the native transcript and wire format without OS dependencies.
    pub fn createInitiationWithEntropy(self: *Handshake, sender_index: u32, ephemeral_secret: [32]u8, timestamp: [TIMESTAMP_LEN]u8) !HandshakeInitiation {
        var msg: HandshakeInitiation = undefined;
        msg.message_type = std.mem.nativeToLittle(u32, 1);
        msg.sender_index = std.mem.nativeToLittle(u32, sender_index);
        self.sender_index = sender_index;

        // Initialize chaining_key and hash from precomputed protocol constants
        self.chaining_key = INITIAL_CHAIN_KEY;
        self.hash = INITIAL_HASH;
        // hash = Blake2s(hash || remote_static)
        crypto.mixHash(&self.hash, &self.remote_static);

        // e: Generate ephemeral keypair
        self.ephemeral_private = ephemeral_secret;
        self.ephemeral_private[0] &= 248;
        self.ephemeral_private[31] &= 127;
        self.ephemeral_private[31] |= 64;
        const ephemeral_public = X25519.recoverPublicKey(self.ephemeral_private);
        msg.ephemeral = ephemeral_public;

        // Mix ephemeral into hash and chaining_key
        crypto.mixHash(&self.hash, &ephemeral_public);
        const ck_e = crypto.kdf1(self.chaining_key, &ephemeral_public);
        self.chaining_key = ck_e.ck;

        // es: DH(ephemeral, remote_static) -> mix into CK, derive key
        var dh_es = try X25519.scalarmult(self.ephemeral_private, self.remote_static);
        defer std.crypto.secureZero(u8, &dh_es);
        var ck_es = crypto.kdf2(self.chaining_key, &dh_es);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ck_es));
        self.chaining_key = ck_es.ck;
        var key = ck_es.key;
        defer std.crypto.secureZero(u8, &key);

        // s: Encrypt our static public key with key, AD=hash
        msg.encrypted_static = aead_encrypt_key(&key, &self.hash, &self.static_public);
        crypto.mixHash(&self.hash, &msg.encrypted_static);

        // ss: Mix precomputed DH(static, remote_static)
        var ck_ss = crypto.kdf2(self.chaining_key, &self.precomputed_ss);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ck_ss));
        self.chaining_key = ck_ss.ck;
        key = ck_ss.key;

        // {t}: Encrypt TAI64N timestamp
        msg.encrypted_timestamp = aead_encrypt_ts(&key, &self.hash, &timestamp);
        crypto.mixHash(&self.hash, &msg.encrypted_timestamp);

        // MAC1: Keyed-Blake2s(Blake2s("mac1----" || remote_static), msg_before_macs)
        // MAC2: all zeros (no cookie)
        computeMacs(&msg, self.remote_static);

        self.state = .created_initiation;
        return msg;
    }

    /// Consume a received Handshake Initiation (Type 1) as responder.
    /// Returns the decrypted initiator's public key if valid.
    pub fn consumeInitiation(self: *Handshake, msg: *const HandshakeInitiation) !void {
        const preamble = try decryptInitiatorStatic(self.static_private, self.static_public, msg);
        return self.consumeInitiationWithPrecomputedSS(msg, preamble, self.precomputed_ss);
    }

    /// Consume a Handshake Initiation using pre-computed NoisePreamble state.
    /// This avoids re-doing the expensive X25519 scalarmult that was already
    /// performed in decryptInitiatorStatic. Picks up from step 4 (ss, timestamp).
    pub fn consumeInitiationFast(self: *Handshake, msg: *const HandshakeInitiation, preamble: NoisePreamble) !void {
        return self.consumeInitiationWithPrecomputedSS(msg, preamble, self.precomputed_ss);
    }

    /// Consume a Handshake Initiation using a pre-computed NoisePreamble and a
    /// caller-cached DH(our_static, initiator_static) shared secret.
    /// Leaves `self` untouched if verification or replay check fails.
    pub fn consumeInitiationWithPrecomputedSS(
        self: *Handshake,
        msg: *const HandshakeInitiation,
        preamble: NoisePreamble,
        precomputed_ss: [32]u8,
    ) !void {
        if (isAllZero32(precomputed_ss)) return error.WeakPublicKey;

        var chaining_key = preamble.chaining_key;
        defer std.crypto.secureZero(u8, &chaining_key);
        var hash = preamble.hash;

        // Verify the decrypted static matches what we expect
        if (!std.crypto.timing_safe.eql([32]u8, preamble.initiator_static, self.remote_static)) {
            return error.UnknownPeer;
        }

        // ss: Mix precomputed DH(static, remote_static)
        var ck_ss = crypto.kdf2(chaining_key, &precomputed_ss);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ck_ss));
        chaining_key = ck_ss.ck;
        var key = ck_ss.key;
        defer std.crypto.secureZero(u8, &key);

        // {t}: Decrypt timestamp
        const timestamp = try aead_decrypt_ts(&key, &hash, &msg.encrypted_timestamp);
        crypto.mixHash(&hash, &msg.encrypted_timestamp);

        // Anti-replay: ensure timestamp is strictly newer
        if (std.mem.order(u8, &timestamp, &self.latest_timestamp) != .gt) {
            return error.ReplayAttack;
        }

        // Success — store state
        self.precomputed_ss = precomputed_ss;
        self.remote_ephemeral = preamble.ephemeral;
        self.latest_timestamp = timestamp;
        self.hash = hash;
        self.chaining_key = chaining_key;
        self.remote_index = std.mem.littleToNative(u32, msg.sender_index);
        self.state = .consumed_initiation;
    }

    /// Create a Handshake Response (Type 2) after consuming an initiation.
    /// We are the responder: <- e, ee, se, psk, {}
    pub fn createResponse(self: *Handshake, sender_index: u32) !HandshakeResponse {
        var ephemeral = generateSecret();
        defer std.crypto.secureZero(u8, &ephemeral);
        return self.createResponseWithEntropy(sender_index, ephemeral);
    }

    /// Deterministic responder path: caller supplies the 32-byte ephemeral secret.
    pub fn createResponseWithEntropy(self: *Handshake, sender_index: u32, ephemeral_secret: [32]u8) !HandshakeResponse {
        if (self.state != .consumed_initiation) return error.InvalidState;

        var msg: HandshakeResponse = undefined;
        msg.message_type = std.mem.nativeToLittle(u32, 2);
        msg.sender_index = std.mem.nativeToLittle(u32, sender_index);
        msg.receiver_index = std.mem.nativeToLittle(u32, self.remote_index);
        self.sender_index = sender_index;

        // e: Clamp and derive responder ephemeral
        self.ephemeral_private = ephemeral_secret;
        self.ephemeral_private[0] &= 248;
        self.ephemeral_private[31] &= 127;
        self.ephemeral_private[31] |= 64;
        const ephemeral_public = X25519.recoverPublicKey(self.ephemeral_private);
        msg.ephemeral = ephemeral_public;
        crypto.mixHash(&self.hash, &ephemeral_public);
        const ck_e = crypto.kdf1(self.chaining_key, &ephemeral_public);
        self.chaining_key = ck_e.ck;

        // ee: DH(responder_ephemeral, initiator_ephemeral)
        var dh_ee = try X25519.scalarmult(self.ephemeral_private, self.remote_ephemeral);
        defer std.crypto.secureZero(u8, &dh_ee);
        const ck_ee = crypto.kdf1(self.chaining_key, &dh_ee);
        self.chaining_key = ck_ee.ck;

        // se: DH(responder_ephemeral, initiator_static)
        var dh_se = try X25519.scalarmult(self.ephemeral_private, self.remote_static);
        defer std.crypto.secureZero(u8, &dh_se);
        const ck_se = crypto.kdf1(self.chaining_key, &dh_se);
        self.chaining_key = ck_se.ck;

        // psk: Mix pre-shared key
        var psk_result = crypto.kdf3(self.chaining_key, &self.preshared_key);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&psk_result));
        self.chaining_key = psk_result.ck;
        crypto.mixHash(&self.hash, &psk_result.key1);
        var key = psk_result.key2;
        defer std.crypto.secureZero(u8, &key);

        // {}: Encrypt empty payload
        msg.encrypted_nothing = aead_encrypt_empty(&key, &self.hash);
        crypto.mixHash(&self.hash, &msg.encrypted_nothing);

        // MACs
        computeMacsResponse(&msg, self.remote_static);

        self.state = .created_response;
        return msg;
    }

    /// Consume a Handshake Response (Type 2) as the initiator.
    pub fn consumeResponse(self: *Handshake, msg: *const HandshakeResponse) !void {
        if (self.state != .created_initiation) return error.InvalidState;

        // Verify receiver_index matches our sender_index
        const recv_idx = std.mem.littleToNative(u32, msg.receiver_index);
        if (recv_idx != self.sender_index) return error.IndexMismatch;

        // Work on copies and commit only after the AEAD authenticates the
        // response. A forged response (anyone can read our sender index off the
        // wire) must not disturb the pending transcript, or the genuine responder's
        // reply could never complete this handshake.
        var hash = self.hash;
        var chaining_key = self.chaining_key;
        defer std.crypto.secureZero(u8, &chaining_key);

        // e: Extract responder ephemeral
        const e = msg.ephemeral;
        crypto.mixHash(&hash, &e);
        const ck_e = crypto.kdf1(chaining_key, &e);
        chaining_key = ck_e.ck;

        // ee: DH(our_ephemeral, responder_ephemeral)
        var dh_ee = try X25519.scalarmult(self.ephemeral_private, e);
        defer std.crypto.secureZero(u8, &dh_ee);
        const ck_ee = crypto.kdf1(chaining_key, &dh_ee);
        chaining_key = ck_ee.ck;

        // se: DH(our_static, responder_ephemeral)
        var dh_se = try X25519.scalarmult(self.static_private, e);
        defer std.crypto.secureZero(u8, &dh_se);
        const ck_se = crypto.kdf1(chaining_key, &dh_se);
        chaining_key = ck_se.ck;

        // psk: Mix pre-shared key
        var psk_result = crypto.kdf3(chaining_key, &self.preshared_key);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&psk_result));
        chaining_key = psk_result.ck;
        crypto.mixHash(&hash, &psk_result.key1);
        var key = psk_result.key2;
        defer std.crypto.secureZero(u8, &key);

        // {}: Decrypt empty payload (verification)
        _ = try aead_decrypt_empty(&key, &hash, &msg.encrypted_nothing);
        crypto.mixHash(&hash, &msg.encrypted_nothing);

        self.hash = hash;
        self.chaining_key = chaining_key;
        self.remote_ephemeral = e;
        self.remote_index = std.mem.littleToNative(u32, msg.sender_index);
        self.state = .consumed_response;
    }

    /// Derive transport keys after a complete handshake.
    /// Call after consumeResponse (initiator) or createResponse (responder).
    pub fn deriveTransportKeys(self: *Handshake) !TransportKeys {
        return self.deriveTransportKeysAt(nowNs());
    }

    /// Derive transport keys with an explicit monotonic birthdate timestamp.
    pub fn deriveTransportKeysAt(self: *Handshake, now_ns: i128) !TransportKeys {
        if (self.state != .consumed_response and self.state != .created_response)
            return error.InvalidState;

        // Final KDF to derive sending and receiving keys
        var keys = crypto.kdf2(self.chaining_key, &.{});
        defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
        const is_initiator = (self.state == .consumed_response);

        // PFS: Destroy ephemeral secrets immediately after use
        std.crypto.secureZero(u8, &self.ephemeral_private);
        std.crypto.secureZero(u8, &self.chaining_key);
        std.crypto.secureZero(u8, &self.hash);
        std.crypto.secureZero(u8, &self.remote_ephemeral);

        return .{
            // Initiator sends with key1, receives with key2
            // Responder sends with key2, receives with key1
            .sending_key = if (is_initiator) keys.ck else keys.key,
            .receiving_key = if (is_initiator) keys.key else keys.ck,
            .sending_index = self.sender_index,
            .receiving_index = self.remote_index,
            .is_initiator = is_initiator,
            .birthdate_ns = now_ns,
        };
    }
};

// ─── AEAD helpers ───

/// AEAD encrypt a 32-byte public key: ChaCha20-Poly1305(key, nonce=0, ad=hash, plaintext)
fn aead_encrypt_key(key: *const [32]u8, hash: *const [32]u8, plaintext: *const [32]u8) [48]u8 {
    var ciphertext: [48]u8 = undefined;
    const nonce: [12]u8 = @splat(0);
    ChaCha20Poly1305.encrypt(
        ciphertext[0..32],
        ciphertext[32..48],
        plaintext,
        hash,
        nonce,
        key.*,
    );
    return ciphertext;
}

/// AEAD encrypt a 12-byte timestamp
fn aead_encrypt_ts(key: *const [32]u8, hash: *const [32]u8, plaintext: *const [TIMESTAMP_LEN]u8) [TIMESTAMP_LEN + AUTHTAG_LEN]u8 {
    var ciphertext: [TIMESTAMP_LEN + AUTHTAG_LEN]u8 = undefined;
    const nonce: [12]u8 = @splat(0);
    ChaCha20Poly1305.encrypt(
        ciphertext[0..TIMESTAMP_LEN],
        ciphertext[TIMESTAMP_LEN..][0..AUTHTAG_LEN],
        plaintext,
        hash,
        nonce,
        key.*,
    );
    return ciphertext;
}

fn aead_decrypt(key: *const [32]u8, hash: *const [32]u8, ciphertext: *const [48]u8) ![32]u8 {
    var plaintext: [32]u8 = undefined;
    const nonce: [12]u8 = @splat(0);
    ChaCha20Poly1305.decrypt(
        &plaintext,
        ciphertext[0..32],
        ciphertext[32..48].*,
        hash,
        nonce,
        key.*,
    ) catch return error.DecryptionFailed;
    return plaintext;
}

fn aead_decrypt_ts(key: *const [32]u8, hash: *const [32]u8, ciphertext: *const [28]u8) ![TIMESTAMP_LEN]u8 {
    var plaintext: [TIMESTAMP_LEN]u8 = undefined;
    const nonce: [12]u8 = @splat(0);
    ChaCha20Poly1305.decrypt(
        &plaintext,
        ciphertext[0..TIMESTAMP_LEN],
        ciphertext[TIMESTAMP_LEN..28].*,
        hash,
        nonce,
        key.*,
    ) catch return error.DecryptionFailed;
    return plaintext;
}

fn aead_encrypt_empty(key: *const [32]u8, hash: *const [32]u8) [AEAD_LEN]u8 {
    var tag: [AEAD_LEN]u8 = undefined;
    const nonce: [12]u8 = @splat(0);
    ChaCha20Poly1305.encrypt(
        &.{},
        &tag,
        &.{},
        hash,
        nonce,
        key.*,
    );
    return tag;
}

fn aead_decrypt_empty(key: *const [32]u8, hash: *const [32]u8, ciphertext: *const [AEAD_LEN]u8) !void {
    const nonce: [12]u8 = @splat(0);
    ChaCha20Poly1305.decrypt(
        &.{},
        &.{},
        ciphertext.*,
        hash,
        nonce,
        key.*,
    ) catch return error.DecryptionFailed;
}

// ─── TAI64N timestamp ───

fn tai64nNow() [TIMESTAMP_LEN]u8 {
    var output: [TIMESTAMP_LEN]u8 = undefined;

    const now_ns_total = std.Io.Timestamp.now(zio(), .real).toNanoseconds();
    const now_s: i64 = @intCast(@divFloor(now_ns_total, std.time.ns_per_s));
    const now_ns: u32 = @intCast(@mod(now_ns_total, std.time.ns_per_s));
    const tai_seconds: u64 = @intCast(now_s + 0x400000000000000A);
    std.mem.writeInt(u64, output[0..8], tai_seconds, .big);
    std.mem.writeInt(u32, output[8..12], now_ns, .big);
    return output;
}

/// Generate a random 32-byte secret (clamped for X25519).
fn generateSecret() [32]u8 {
    var secret: [32]u8 = undefined;
    zio().random(&secret);
    // Clamp for Curve25519
    secret[0] &= 248;
    secret[31] &= 127;
    secret[31] |= 64;
    return secret;
}

/// Intermediate Noise IK state from the preamble (e, es, s decryption).
/// Returned by decryptInitiatorStatic so consumeInitiationFast can continue
/// without re-doing the expensive X25519 scalarmult.
pub const NoisePreamble = struct {
    initiator_static: [32]u8,
    chaining_key: [32]u8,
    hash: [32]u8,
    ephemeral: [32]u8,
};

/// Decrypt the initiator's static public key from a Handshake Initiation message.
///
/// Returns a NoisePreamble containing the decrypted static key AND the intermediate
/// Noise state, so consumeInitiationFast can continue without re-doing X25519.
///
/// Reference: WireGuard spec §5.4.2, kernel noise.c:wg_noise_handshake_consume_initiation
pub fn decryptInitiatorStatic(
    our_static_private: [32]u8,
    our_static_public: [32]u8,
    msg: *const HandshakeInitiation,
) !NoisePreamble {
    var responder_hash = INITIAL_HASH;
    crypto.mixHash(&responder_hash, &our_static_public);
    return decryptInitiatorStaticFromState(our_static_private, INITIAL_CHAIN_KEY, responder_hash, msg);
}

/// Fast path for decryptInitiatorStatic using a precomputed StaticPrefix.
pub fn decryptInitiatorStaticWithPrefix(
    our_static_private: [32]u8,
    prefix: *const StaticPrefix,
    msg: *const HandshakeInitiation,
) !NoisePreamble {
    return decryptInitiatorStaticFromState(our_static_private, prefix.initial_chaining_key, prefix.responder_hash, msg);
}

fn decryptInitiatorStaticFromState(
    our_static_private: [32]u8,
    initial_chaining_key: [32]u8,
    responder_hash: [32]u8,
    msg: *const HandshakeInitiation,
) !NoisePreamble {
    var chaining_key = initial_chaining_key;
    var hash = responder_hash;

    // e: Extract ephemeral
    const e = msg.ephemeral;
    crypto.mixHash(&hash, &e);
    const ck_e = crypto.kdf1(chaining_key, &e);
    chaining_key = ck_e.ck;

    // es: DH(our_static_private, initiator_ephemeral)
    var dh_es = try X25519.scalarmult(our_static_private, e);
    defer std.crypto.secureZero(u8, &dh_es);
    var ck_es = crypto.kdf2(chaining_key, &dh_es);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ck_es));
    chaining_key = ck_es.ck; // MUST update CK before returning in NoisePreamble
    var key = ck_es.key;
    defer std.crypto.secureZero(u8, &key);

    // s: Decrypt initiator's static public key
    const initiator_static = try aead_decrypt(&key, &hash, &msg.encrypted_static);
    crypto.mixHash(&hash, &msg.encrypted_static);

    return .{
        .initiator_static = initiator_static,
        .chaining_key = chaining_key,
        .hash = hash,
        .ephemeral = e,
    };
}

/// Verify MAC1 on an incoming initiation message (DoS protection gate).
/// Must be called BEFORE the expensive X25519 decryptInitiatorStatic.
/// MAC1 is keyed with our own public key so we can verify without knowing the sender.
pub fn verifyMac1(our_static_public: [32]u8, msg: *const HandshakeInitiation) bool {
    const mac1_key = computeMac1Key(our_static_public);
    return verifyMac1WithKey(&mac1_key, msg);
}

/// Fast path for verifyMac1 using a precomputed mac1_key.
pub fn verifyMac1WithKey(mac1_key: *const [32]u8, msg: *const HandshakeInitiation) bool {
    const msg_bytes = std.mem.asBytes(msg);
    var expected: [16]u8 = undefined;
    Blake2s128.hash(msg_bytes[0..116], &expected, .{ .key = mac1_key });
    return std.crypto.timing_safe.eql([16]u8, expected, msg.mac1);
}

/// Verify MAC1 on an incoming handshake response. The responder keys it with the
/// initiator's (our) static public key, so a forged response is rejected before
/// the two X25519 operations in consumeResponse.
pub fn verifyMac1Response(our_static_public: [32]u8, msg: *const HandshakeResponse) bool {
    const mac1_key = computeMac1Key(our_static_public);
    return verifyMac1ResponseWithKey(&mac1_key, msg);
}

/// Fast path for verifyMac1Response using a precomputed mac1_key.
pub fn verifyMac1ResponseWithKey(mac1_key: *const [32]u8, msg: *const HandshakeResponse) bool {
    const msg_bytes = std.mem.asBytes(msg);
    var expected: [16]u8 = undefined;
    Blake2s128.hash(msg_bytes[0..60], &expected, .{ .key = mac1_key });
    return std.crypto.timing_safe.eql([16]u8, expected, msg.mac1);
}

/// Test helper: recompute MAC1 on a response after a test tampered with its fields.
pub fn recomputeResponseMac1ForTest(msg: *HandshakeResponse, initiator_static: [32]u8) void {
    computeMacsResponse(msg, initiator_static);
}

// ─── MAC computation ───

fn computeMacs(msg: *HandshakeInitiation, remote_static: [32]u8) void {
    // MAC1 = Keyed-Blake2s-128(key, msg_bytes_before_mac1)
    // where key = Blake2s-256("mac1----" || remote_static)
    // CRITICAL: Must use native Blake2s128 (16-byte output), NOT truncated Blake2s256.
    // Blake2 XORs outlen into the parameter block, so truncation produces wrong bits.
    const mac1_key = computeMac1Key(remote_static);
    const msg_bytes = std.mem.asBytes(msg);
    // MAC1 covers bytes 0..116 (everything before mac1 field)
    Blake2s128.hash(msg_bytes[0..116], &msg.mac1, .{ .key = &mac1_key });
    @memset(&msg.mac2, 0);
}

fn computeMacsResponse(msg: *HandshakeResponse, remote_static: [32]u8) void {
    const mac1_key = computeMac1Key(remote_static);
    const msg_bytes = std.mem.asBytes(msg);
    // MAC1 covers bytes 0..60 (everything before mac1 field in response)
    Blake2s128.hash(msg_bytes[0..60], &msg.mac1, .{ .key = &mac1_key });
    @memset(&msg.mac2, 0);
}

// ─── Tests ───

test "handshake roundtrip" {
    // Generate two keypairs
    const alice_private = generateSecret();
    const alice_public = X25519.recoverPublicKey(alice_private);
    const bob_private = generateSecret();
    const bob_public = X25519.recoverPublicKey(bob_private);

    // Alice initiates handshake with Bob
    var alice = try Handshake.init(alice_private, alice_public, bob_public);
    var bob = try Handshake.init(bob_private, bob_public, alice_public);

    // Alice creates initiation
    const initiation = try alice.createInitiation(42);
    try std.testing.expectEqual(initiation.message_type, std.mem.nativeToLittle(u32, 1));

    // Bob consumes initiation
    try bob.consumeInitiation(&initiation);
    try std.testing.expectEqual(bob.state, .consumed_initiation);

    // Bob creates response
    const response = try bob.createResponse(99);
    try std.testing.expectEqual(response.message_type, std.mem.nativeToLittle(u32, 2));

    // Alice consumes response
    try alice.consumeResponse(&response);
    try std.testing.expectEqual(alice.state, .consumed_response);

    // Both derive transport keys
    const alice_keys = try alice.deriveTransportKeys();
    const bob_keys = try bob.deriveTransportKeys();

    // Verify key agreement: Alice's sending = Bob's receiving, and vice versa
    try std.testing.expectEqualSlices(u8, &alice_keys.sending_key, &bob_keys.receiving_key);
    try std.testing.expectEqualSlices(u8, &alice_keys.receiving_key, &bob_keys.sending_key);

    // Verify indices
    try std.testing.expectEqual(alice_keys.sending_index, 42);
    try std.testing.expectEqual(bob_keys.sending_index, 99);
}

test "handshake replay protection" {
    const alice_private = generateSecret();
    const alice_public = X25519.recoverPublicKey(alice_private);
    const bob_private = generateSecret();
    const bob_public = X25519.recoverPublicKey(bob_private);

    var alice = try Handshake.init(alice_private, alice_public, bob_public);
    var bob = try Handshake.init(bob_private, bob_public, alice_public);

    // First handshake succeeds
    const init1 = try alice.createInitiation(1);
    try bob.consumeInitiation(&init1);

    // Replay of the same initiation should fail (timestamp not newer)
    const result = bob.consumeInitiation(&init1);
    try std.testing.expectError(error.ReplayAttack, result);
}

test "a forged response does not poison a pending initiation" {
    const alice_private = generateSecret();
    const alice_public = X25519.recoverPublicKey(alice_private);
    const bob_private = generateSecret();
    const bob_public = X25519.recoverPublicKey(bob_private);

    var alice = try Handshake.init(alice_private, alice_public, bob_public);
    var bob = try Handshake.init(bob_private, bob_public, alice_public);

    const initiation = try alice.createInitiation(7);
    try bob.consumeInitiation(&initiation);
    const genuine = try bob.createResponse(8);

    // An attacker who saw our sender index replies first with garbage.
    var forged = genuine;
    forged.ephemeral = X25519.recoverPublicKey(generateSecret());
    try std.testing.expectError(error.DecryptionFailed, alice.consumeResponse(&forged));
    try std.testing.expectEqual(HandshakeState.created_initiation, alice.state);
    // MAC1 on the forged response no longer matches its contents either.
    try std.testing.expect(!verifyMac1Response(alice_public, &forged));

    // The genuine response still completes the handshake with agreed keys.
    try std.testing.expect(verifyMac1Response(alice_public, &genuine));
    try alice.consumeResponse(&genuine);
    const alice_keys = try alice.deriveTransportKeys();
    const bob_keys = try bob.deriveTransportKeys();
    try std.testing.expectEqualSlices(u8, &alice_keys.sending_key, &bob_keys.receiving_key);
    try std.testing.expectEqualSlices(u8, &alice_keys.receiving_key, &bob_keys.sending_key);
}

test "wire format sizes" {
    // Verify our structs match the expected wire sizes
    try std.testing.expectEqual(@sizeOf(HandshakeInitiation), 148);
    try std.testing.expectEqual(@sizeOf(HandshakeResponse), 92);
    try std.testing.expectEqual(@sizeOf(TransportHeader), 16);
}

test "handshake deinit zeros state" {
    const alice_private = generateSecret();
    const alice_public = X25519.recoverPublicKey(alice_private);
    const bob_private = generateSecret();
    const bob_public = X25519.recoverPublicKey(bob_private);

    var alice = try Handshake.init(alice_private, alice_public, bob_public);

    // Simulate some state
    const initiation = try alice.createInitiation(42);
    _ = initiation;

    // Deinit
    alice.deinit();

    // Verify state is reset
    try std.testing.expectEqual(alice.state, .zeroed);

    // Check if secrets are zeroed
    var all_zeros = true;
    for (alice.static_private) |b| {
        if (b != 0) all_zeros = false;
    }
    try std.testing.expect(all_zeros);

    all_zeros = true;
    for (alice.ephemeral_private) |b| {
        if (b != 0) all_zeros = false;
    }
    try std.testing.expect(all_zeros);
}

test "R-3 precomputed StaticPrefix and precomputed_ss produce byte-for-byte identical responses" {
    const alice_private = generateSecret();
    const alice_public = X25519.recoverPublicKey(alice_private);
    const bob_private = generateSecret();
    const bob_public = X25519.recoverPublicKey(bob_private);

    // Verify comptime INITIAL_CHAIN_KEY and INITIAL_HASH match runtime Blake2s.
    var expected_ck: [32]u8 = undefined;
    Blake2s256.hash(CONSTRUCTION, &expected_ck, .{});
    try std.testing.expectEqualSlices(u8, &expected_ck, &INITIAL_CHAIN_KEY);

    var expected_hash: [32]u8 = undefined;
    var h = Blake2s256.init(.{});
    h.update(&expected_ck);
    h.update(IDENTIFIER);
    h.final(&expected_hash);
    try std.testing.expectEqualSlices(u8, &expected_hash, &INITIAL_HASH);

    // Build deterministic initiation from Alice.
    var alice_std = try Handshake.init(alice_private, alice_public, bob_public);
    var alice_fast = try Handshake.init(alice_private, alice_public, bob_public);
    const init_ephemeral = generateSecret();
    const init_ts = tai64nNow();
    const initiation = try alice_std.createInitiationWithEntropy(101, init_ephemeral, init_ts);
    const initiation_dup = try alice_fast.createInitiationWithEntropy(101, init_ephemeral, init_ts);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&initiation), std.mem.asBytes(&initiation_dup));

    // Responder deterministic ephemeral for byte-for-byte comparison.
    const resp_ephemeral = generateSecret();

    // Path 1: Standard full Handshake.init + verifyMac1 + decryptInitiatorStatic + consumeInitiationFast.
    try std.testing.expect(verifyMac1(bob_public, &initiation));
    const preamble_std = try decryptInitiatorStatic(bob_private, bob_public, &initiation);
    var bob_std = try Handshake.init(bob_private, bob_public, alice_public);
    try bob_std.consumeInitiationFast(&initiation, preamble_std);
    const resp_std = try bob_std.createResponseWithEntropy(202, resp_ephemeral);

    // Path 2: Direct consumeInitiation.
    var bob_direct = try Handshake.init(bob_private, bob_public, alice_public);
    try bob_direct.consumeInitiation(&initiation);
    const resp_direct = try bob_direct.createResponseWithEntropy(202, resp_ephemeral);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&resp_std), std.mem.asBytes(&resp_direct));

    // Path 3: R-3 StaticPrefix + precomputeStaticStatic + initWithPrecomputedSS + consumeInitiationWithPrecomputedSS.
    const bob_prefix = StaticPrefix.init(bob_public);
    const alice_prefix = StaticPrefix.init(alice_public);
    try std.testing.expect(bob_prefix.verifyMac1(&initiation));
    const preamble_fast = try bob_prefix.decryptInitiatorStatic(bob_private, &initiation);
    try std.testing.expectEqualSlices(u8, &preamble_std.initiator_static, &preamble_fast.initiator_static);
    try std.testing.expectEqualSlices(u8, &preamble_std.chaining_key, &preamble_fast.chaining_key);
    try std.testing.expectEqualSlices(u8, &preamble_std.hash, &preamble_fast.hash);

    const cached_ss = try precomputeStaticStatic(bob_private, alice_public);
    var bob_fast = try Handshake.initWithPrecomputedSS(bob_private, bob_public, alice_public, cached_ss);
    try bob_fast.consumeInitiationWithPrecomputedSS(&initiation, preamble_fast, cached_ss);
    const resp_fast = try bob_fast.createResponseWithEntropy(202, resp_ephemeral);

    // Byte-for-byte identical 92-byte response on the wire!
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&resp_std), std.mem.asBytes(&resp_fast));
    try std.testing.expect(alice_prefix.verifyMac1Response(&resp_fast));

    // Identical transport keys derived on both paths.
    try alice_std.consumeResponse(&resp_std);
    try alice_fast.consumeResponse(&resp_fast);
    const k_alice_std = try alice_std.deriveTransportKeysAt(12345);
    const k_alice_fast = try alice_fast.deriveTransportKeysAt(12345);
    const k_bob_std = try bob_std.deriveTransportKeysAt(12345);
    const k_bob_fast = try bob_fast.deriveTransportKeysAt(12345);
    try std.testing.expectEqualSlices(u8, &k_alice_std.sending_key, &k_alice_fast.sending_key);
    try std.testing.expectEqualSlices(u8, &k_alice_std.receiving_key, &k_alice_fast.receiving_key);
    try std.testing.expectEqualSlices(u8, &k_bob_std.sending_key, &k_bob_fast.sending_key);
    try std.testing.expectEqualSlices(u8, &k_bob_std.receiving_key, &k_bob_fast.receiving_key);
    try std.testing.expectEqualSlices(u8, &k_alice_fast.sending_key, &k_bob_fast.receiving_key);

    // Reject all-zero precomputed_ss (defense-in-depth).
    try std.testing.expectError(error.WeakPublicKey, Handshake.initWithPrecomputedSS(bob_private, bob_public, alice_public, @splat(0)));
}
