//! Organization trust management for meshguard.
//!
//! Provides hierarchical trust: an org Ed25519 keypair signs
//! NodeCertificates for member nodes. Any peer trusting the org
//! automatically trusts all nodes with valid certs.
//!
//! Deterministic mesh DNS:
//!   org_pubkey → Blake3[0..3].hex() → "*.a1b2c3.mesh"

const std = @import("std");
const builtin = @import("builtin");
const Ed25519 = std.crypto.sign.Ed25519;
const Blake3 = std.crypto.hash.Blake3;
const Keys = @import("keys.zig");
const messages = @import("../protocol/messages.zig");
const codec = @import("../protocol/codec.zig");

/// Read all available bytes from an Io.File into buf. Returns bytes read.
fn readFileBytes(f: std.Io.File, buf: []u8) !usize {
    var reader = f.reader(zio(), &.{});
    var total: usize = 0;
    while (total < buf.len) {
        const n = reader.interface.readSliceShort(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    return total;
}

/// Returns a blocking Io instance for synchronous operations.
fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn nowUnixSecs() i64 {
    return @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
}

// ─── Types ───

pub const OrgKeyPair = struct {
    public_key: Ed25519.PublicKey,
    secret_key: Ed25519.SecretKey,
};

pub const ORG_REVOKE_WIRE_SIZE: usize = 1 + 32 + 32 + 1 + 8 + 64;
pub const MAX_ORG_REVOKES: usize = 64;

pub const CERT_VERSION_V1: u8 = 1;
pub const CERT_VERSION_V2: u8 = 2;
pub const CERT_FLAG_DELEGATED: u8 = 1 << 0;
/// Clock difference tolerated between an issuer and a verifier, in seconds.
pub const DEFAULT_CERT_SKEW_S: i64 = 300;
pub const V1_CERT_WIRE_SIZE: usize = 186;

/// Fixed-size node certificate signed by an org key.
/// v1 occupies the first 186 bytes; v2 appends WG key binding and an optional
/// one-hop delegated issuer grant.
pub const NodeCertificate = struct {
    version: u8 = CERT_VERSION_V1,
    org_pubkey: [32]u8,
    node_pubkey: [32]u8,
    node_name: [32]u8, // DNS label, null-padded
    issued_at: i64,
    expires_at: i64, // 0 = never
    flags: u8 = 0, // reserved
    signature: [64]u8 = std.mem.zeroes([64]u8),
    wg_pubkey: [32]u8 = std.mem.zeroes([32]u8),
    issuer_pubkey: [32]u8 = std.mem.zeroes([32]u8),
    delegation_signature: [64]u8 = std.mem.zeroes([64]u8),

    pub const WIRE_SIZE: usize = messages.ORG_CERT_WIRE_SIZE;

    /// The portion of the cert that is signed (everything except signature + padding).
    /// version(1) + org_pubkey(32) + node_pubkey(32) + node_name(32) + issued_at(8) + expires_at(8) + flags(1) = 114 bytes
    const V1_SIGNED_LEN: usize = 114;
    const V2_SIGNED_LEN: usize = V1_SIGNED_LEN + 32 + 32;
    const DELEGATION_SIGNED_LEN: usize = 1 + 32 + 32 + 8 + 1;

    /// Serialize to a fixed-size wire buffer.
    pub fn serialize(self: *const NodeCertificate, out: *[WIRE_SIZE]u8) void {
        @memset(out, 0);
        var pos: usize = 0;
        out[pos] = self.version;
        pos += 1;
        @memcpy(out[pos..][0..32], &self.org_pubkey);
        pos += 32;
        @memcpy(out[pos..][0..32], &self.node_pubkey);
        pos += 32;
        @memcpy(out[pos..][0..32], &self.node_name);
        pos += 32;
        std.mem.writeInt(i64, out[pos..][0..8], self.issued_at, .little);
        pos += 8;
        std.mem.writeInt(i64, out[pos..][0..8], self.expires_at, .little);
        pos += 8;
        out[pos] = self.flags;
        pos += 1;
        @memcpy(out[pos..][0..64], &self.signature);
        pos += 64;
        pos += V1_CERT_WIRE_SIZE - pos;
        if (self.version >= CERT_VERSION_V2) {
            @memcpy(out[pos..][0..32], &self.wg_pubkey);
            pos += 32;
            @memcpy(out[pos..][0..32], &self.issuer_pubkey);
            pos += 32;
            @memcpy(out[pos..][0..64], &self.delegation_signature);
        }
    }

    /// Deserialize from a wire buffer.
    pub fn deserialize(data: *const [WIRE_SIZE]u8) NodeCertificate {
        var pos: usize = 0;
        const version = data[pos];
        pos += 1;
        const org_pubkey = data[pos..][0..32].*;
        pos += 32;
        const node_pubkey = data[pos..][0..32].*;
        pos += 32;
        const node_name = data[pos..][0..32].*;
        pos += 32;
        const issued_at = std.mem.readInt(i64, data[pos..][0..8], .little);
        pos += 8;
        const expires_at = std.mem.readInt(i64, data[pos..][0..8], .little);
        pos += 8;
        const flags = data[pos];
        pos += 1;
        const signature = data[pos..][0..64].*;
        pos += 64;
        pos += V1_CERT_WIRE_SIZE - pos;

        var wg_pubkey = std.mem.zeroes([32]u8);
        var issuer_pubkey = std.mem.zeroes([32]u8);
        var delegation_signature = std.mem.zeroes([64]u8);
        if (version >= CERT_VERSION_V2) {
            wg_pubkey = data[pos..][0..32].*;
            pos += 32;
            issuer_pubkey = data[pos..][0..32].*;
            pos += 32;
            delegation_signature = data[pos..][0..64].*;
        }

        return .{
            .version = version,
            .org_pubkey = org_pubkey,
            .node_pubkey = node_pubkey,
            .node_name = node_name,
            .issued_at = issued_at,
            .expires_at = expires_at,
            .flags = flags,
            .signature = signature,
            .wg_pubkey = wg_pubkey,
            .issuer_pubkey = issuer_pubkey,
            .delegation_signature = delegation_signature,
        };
    }

    fn signedPayloadV1(self: *const NodeCertificate) [V1_SIGNED_LEN]u8 {
        var buf: [V1_SIGNED_LEN]u8 = undefined;
        var pos: usize = 0;
        buf[pos] = self.version;
        pos += 1;
        @memcpy(buf[pos..][0..32], &self.org_pubkey);
        pos += 32;
        @memcpy(buf[pos..][0..32], &self.node_pubkey);
        pos += 32;
        @memcpy(buf[pos..][0..32], &self.node_name);
        pos += 32;
        std.mem.writeInt(i64, buf[pos..][0..8], self.issued_at, .little);
        pos += 8;
        std.mem.writeInt(i64, buf[pos..][0..8], self.expires_at, .little);
        pos += 8;
        buf[pos] = self.flags;
        return buf;
    }

    /// Extract the signed payload (for signing/verification).
    fn signedPayload(self: *const NodeCertificate) [V2_SIGNED_LEN]u8 {
        var buf: [V2_SIGNED_LEN]u8 = undefined;
        const v1 = self.signedPayloadV1();
        @memcpy(buf[0..V1_SIGNED_LEN], &v1);
        var pos: usize = V1_SIGNED_LEN;
        @memcpy(buf[pos..][0..32], &self.wg_pubkey);
        pos += 32;
        @memcpy(buf[pos..][0..32], &self.issuer_pubkey);
        return buf;
    }

    fn delegationPayload(self: *const NodeCertificate) [DELEGATION_SIGNED_LEN]u8 {
        var buf: [DELEGATION_SIGNED_LEN]u8 = undefined;
        var pos: usize = 0;
        buf[pos] = self.version;
        pos += 1;
        @memcpy(buf[pos..][0..32], &self.org_pubkey);
        pos += 32;
        @memcpy(buf[pos..][0..32], &self.issuer_pubkey);
        pos += 32;
        std.mem.writeInt(i64, buf[pos..][0..8], self.expires_at, .little);
        pos += 8;
        buf[pos] = self.flags;
        return buf;
    }

    /// Check if certificate is expired. Returns true if valid.
    pub fn isValid(self: *const NodeCertificate) bool {
        if (self.version != CERT_VERSION_V1 and self.version != CERT_VERSION_V2) return false;
        if (self.version == CERT_VERSION_V2 and std.mem.allEqual(u8, &self.wg_pubkey, 0)) return false;
        if (self.expires_at == 0) return true; // never expires
        return nowUnixSecs() < self.expires_at;
    }

    /// Valid at `now` (unix seconds), tolerating `skew` seconds of clock
    /// difference with the issuer: not before `issued_at - skew` and until
    /// `expires_at + skew`.
    pub fn isValidAt(self: *const NodeCertificate, now: i64, skew: i64) bool {
        if (self.version != CERT_VERSION_V1 and self.version != CERT_VERSION_V2) return false;
        if (self.version == CERT_VERSION_V2 and std.mem.allEqual(u8, &self.wg_pubkey, 0)) return false;
        if (self.issued_at > now +| skew) return false;
        if (self.expires_at == 0) return true;
        return now < self.expires_at +| skew;
    }

    pub fn isDelegated(self: *const NodeCertificate) bool {
        return self.version == CERT_VERSION_V2 and (self.flags & CERT_FLAG_DELEGATED) != 0;
    }

    pub fn boundWgPubkey(self: *const NodeCertificate) ?[32]u8 {
        if (self.version != CERT_VERSION_V2) return null;
        if (std.mem.allEqual(u8, &self.wg_pubkey, 0)) return null;
        return self.wg_pubkey;
    }

    /// Get the node name as a trimmed string (strips null padding).
    pub fn getName(self: *const NodeCertificate) []const u8 {
        return std.mem.trimEnd(u8, &self.node_name, "\x00");
    }
};

// ─── Org Keypair Management ───

/// Generate a new org Ed25519 keypair.
pub fn generateOrgKeyPair() OrgKeyPair {
    const kp = Ed25519.KeyPair.generate(zio());
    return .{
        .public_key = kp.public_key,
        .secret_key = kp.secret_key,
    };
}

/// Save an org keypair to the config_dir/org/ directory.
pub fn saveOrgKeyPair(allocator: std.mem.Allocator, config_dir: []const u8, kp: OrgKeyPair) !void {
    const org_dir = try std.fs.path.join(allocator, &.{ config_dir, "org" });
    defer allocator.free(org_dir);
    std.Io.Dir.cwd().createDirPath(zio(), org_dir) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };

    // Save secret key (base64, 0o600 permissions)
    const sk_path = try std.fs.path.join(allocator, &.{ org_dir, "org.key" });
    defer allocator.free(sk_path);

    var sk_buf: [88]u8 = undefined;
    defer std.crypto.secureZero(u8, &sk_buf);
    var sk_raw_bytes = kp.secret_key.toBytes();
    defer std.crypto.secureZero(u8, &sk_raw_bytes);
    const sk_b64 = std.base64.standard.Encoder.encode(&sk_buf, &sk_raw_bytes);

    const sk_file = try std.Io.Dir.createFileAbsolute(zio(), sk_path, .{});
    defer sk_file.close(zio());
    if (comptime @import("builtin").target.os.tag != .windows) {
        try sk_file.setPermissions(zio(), .fromMode(0o600));
    }
    try sk_file.writeStreamingAll(zio(), sk_b64);
    try sk_file.writeStreamingAll(zio(), "\n");

    // Save public key
    const pk_path = try std.fs.path.join(allocator, &.{ org_dir, "org.pub" });
    defer allocator.free(pk_path);

    var pk_buf: [44]u8 = undefined;
    const pk_b64 = std.base64.standard.Encoder.encode(&pk_buf, &kp.public_key.toBytes());

    const pk_file = try std.Io.Dir.createFileAbsolute(zio(), pk_path, .{});
    defer pk_file.close(zio());
    try pk_file.writeStreamingAll(zio(), pk_b64);
    try pk_file.writeStreamingAll(zio(), "\n");
}

/// Load an org keypair from config_dir/org/.
pub fn loadOrgKeyPair(allocator: std.mem.Allocator, config_dir: []const u8) !OrgKeyPair {
    const sk_path = try std.fs.path.join(allocator, &.{ config_dir, "org", "org.key" });
    defer allocator.free(sk_path);

    const sk_file = try std.Io.Dir.openFileAbsolute(zio(), sk_path, .{});
    defer sk_file.close(zio());

    var sk_raw: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &sk_raw);
    const sk_read = try readFileBytes(sk_file, &sk_raw);
    if (sk_read == sk_raw.len) {
        var probe: [1]u8 = undefined;
        if ((try readFileBytes(sk_file, &probe)) != 0) return error.InvalidKeyFile;
    }
    const sk_b64 = std.mem.trimEnd(u8, sk_raw[0..sk_read], "\n\r ");
    var sk_bytes = Keys.decodeBase64Exact(64, sk_b64) catch |err| switch (err) {
        error.InvalidLength => return error.InvalidKeyFile,
        else => return err,
    };
    defer std.crypto.secureZero(u8, &sk_bytes);

    const pk_path = try std.fs.path.join(allocator, &.{ config_dir, "org", "org.pub" });
    defer allocator.free(pk_path);

    const pk_file = try std.Io.Dir.openFileAbsolute(zio(), pk_path, .{});
    defer pk_file.close(zio());

    var pk_raw: [256]u8 = undefined;
    const pk_read = try readFileBytes(pk_file, &pk_raw);
    if (pk_read == pk_raw.len) {
        var probe: [1]u8 = undefined;
        if ((try readFileBytes(pk_file, &probe)) != 0) return error.InvalidKeyFile;
    }
    const pk_b64 = std.mem.trimEnd(u8, pk_raw[0..pk_read], "\n\r ");
    const pk_bytes = Keys.decodeBase64Exact(32, pk_b64) catch |err| switch (err) {
        error.InvalidLength => return error.InvalidKeyFile,
        else => return err,
    };

    return .{
        .secret_key = try Ed25519.SecretKey.fromBytes(sk_bytes),
        .public_key = try Ed25519.PublicKey.fromBytes(pk_bytes),
    };
}

// ─── Certificate Signing/Verification ───

/// Sign a node certificate with the org's private key.
pub fn signCertificate(cert: *NodeCertificate, org_secret: Ed25519.SecretKey) !void {
    const kp = try Ed25519.KeyPair.fromSecretKey(org_secret);
    if (cert.version == CERT_VERSION_V1) {
        const payload = cert.signedPayloadV1();
        const sig = try kp.sign(&payload, null);
        cert.signature = sig.toBytes();
        return;
    }
    const payload = cert.signedPayload();
    const sig = try kp.sign(&payload, null);
    cert.signature = sig.toBytes();
}

/// Compute a 32-byte Blake3 digest over the full serialized wire certificate.
pub fn certDigest(cert_wire: *const [NodeCertificate.WIRE_SIZE]u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Blake3.hash(cert_wire, &digest, .{});
    return digest;
}

/// Test-only counter incremented every time `verifyCertificate` is invoked.
/// Uses `usize` so 32-bit targets without 64-bit atomics (e.g. 32-bit ARM) compile.
/// Compiled out completely in non-test builds.
var test_verify_certificate_calls: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);

pub fn testVerifyCertificateCalls() u64 {
    if (!builtin.is_test) @compileError("testVerifyCertificateCalls is test-only");
    return test_verify_certificate_calls.load(.monotonic);
}

pub fn resetTestVerifyCertificateCalls() void {
    if (!builtin.is_test) @compileError("resetTestVerifyCertificateCalls is test-only");
    test_verify_certificate_calls.store(0, .monotonic);
}

/// Verify a node certificate's signature against the embedded org public key.
pub fn verifyCertificate(cert: *const NodeCertificate) bool {
    if (comptime builtin.is_test) {
        _ = test_verify_certificate_calls.fetchAdd(1, .monotonic);
    }
    if (cert.version == CERT_VERSION_V1) {
        const payload = cert.signedPayloadV1();
        const org_pk = Ed25519.PublicKey.fromBytes(cert.org_pubkey) catch return false;
        const sig = Ed25519.Signature.fromBytes(cert.signature);
        sig.verify(&payload, org_pk) catch return false;
        return true;
    }
    if (cert.version != CERT_VERSION_V2) return false;

    const payload = cert.signedPayload();
    const sig = Ed25519.Signature.fromBytes(cert.signature);
    if (cert.isDelegated()) {
        if (std.mem.allEqual(u8, &cert.issuer_pubkey, 0)) return false;
        const issuer_pk = Ed25519.PublicKey.fromBytes(cert.issuer_pubkey) catch return false;
        sig.verify(&payload, issuer_pk) catch return false;

        const grant_payload = cert.delegationPayload();
        const org_pk = Ed25519.PublicKey.fromBytes(cert.org_pubkey) catch return false;
        const grant_sig = Ed25519.Signature.fromBytes(cert.delegation_signature);
        grant_sig.verify(&grant_payload, org_pk) catch return false;
        return true;
    }

    const org_pk = Ed25519.PublicKey.fromBytes(cert.org_pubkey) catch return false;
    sig.verify(&payload, org_pk) catch return false;
    return true;
}

/// Create and sign a NodeCertificate for a node.
pub fn issueCertificate(
    org_kp: OrgKeyPair,
    node_pubkey: [32]u8,
    name: []const u8,
    expires_at: i64,
) !NodeCertificate {
    var node_name: [32]u8 = std.mem.zeroes([32]u8);
    const copy_len = @min(name.len, 32);
    @memcpy(node_name[0..copy_len], name[0..copy_len]);

    var cert = NodeCertificate{
        .org_pubkey = org_kp.public_key.toBytes(),
        .node_pubkey = node_pubkey,
        .node_name = node_name,
        .issued_at = nowUnixSecs(),
        .expires_at = expires_at,
    };

    try signCertificate(&cert, org_kp.secret_key);
    return cert;
}

pub fn issueCertificateV2(
    org_kp: OrgKeyPair,
    node_pubkey: [32]u8,
    wg_pubkey: [32]u8,
    name: []const u8,
    expires_at: i64,
) !NodeCertificate {
    if (std.mem.allEqual(u8, &wg_pubkey, 0)) return error.InvalidWireGuardKey;
    var cert = try issueCertificate(org_kp, node_pubkey, name, expires_at);
    cert.version = CERT_VERSION_V2;
    cert.wg_pubkey = wg_pubkey;
    cert.issuer_pubkey = std.mem.zeroes([32]u8);
    cert.delegation_signature = std.mem.zeroes([64]u8);
    try signCertificate(&cert, org_kp.secret_key);
    return cert;
}

pub fn issueDelegatedCertificateV2(
    org_kp: OrgKeyPair,
    issuer_kp: OrgKeyPair,
    node_pubkey: [32]u8,
    wg_pubkey: [32]u8,
    name: []const u8,
    expires_at: i64,
) !NodeCertificate {
    var cert = try issueCertificateV2(org_kp, node_pubkey, wg_pubkey, name, expires_at);
    cert.flags |= CERT_FLAG_DELEGATED;
    cert.issuer_pubkey = issuer_kp.public_key.toBytes();

    const grant_payload = cert.delegationPayload();
    const org_signer = try Ed25519.KeyPair.fromSecretKey(org_kp.secret_key);
    const grant_sig = try org_signer.sign(&grant_payload, null);
    cert.delegation_signature = grant_sig.toBytes();

    try signCertificate(&cert, issuer_kp.secret_key);
    return cert;
}

test "certificate validity tolerates clock skew both ways" {
    const org_kp = generateOrgKeyPair();
    var cert = try issueCertificateV2(org_kp, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), "n", 2_000);
    cert.issued_at = 1_000;
    try std.testing.expect(cert.isValidAt(1_500, 300));
    try std.testing.expect(cert.isValidAt(2_299, 300)); // just expired, within skew
    try std.testing.expect(!cert.isValidAt(2_300, 300));
    try std.testing.expect(cert.isValidAt(700, 300)); // issuer clock ahead
    try std.testing.expect(!cert.isValidAt(699, 300));
    cert.expires_at = 0;
    try std.testing.expect(cert.isValidAt(std.math.maxInt(i64) - 1, 300));
}

pub fn parseRevokeReason(reason: []const u8) ?u8 {
    if (std.mem.eql(u8, reason, "0") or std.mem.eql(u8, reason, "unspecified")) return 0;
    if (std.mem.eql(u8, reason, "1") or
        std.mem.eql(u8, reason, "key-compromised") or
        std.mem.eql(u8, reason, "key_compromised") or
        std.mem.eql(u8, reason, "compromised"))
    {
        return 1;
    }
    if (std.mem.eql(u8, reason, "2") or
        std.mem.eql(u8, reason, "admin-removed") or
        std.mem.eql(u8, reason, "admin_removed") or
        std.mem.eql(u8, reason, "removed"))
    {
        return 2;
    }
    return null;
}

pub fn revokeReasonName(reason: u8) []const u8 {
    return switch (reason) {
        0 => "unspecified",
        1 => "key-compromised",
        2 => "admin-removed",
        else => "unknown",
    };
}

/// Create and sign an OrgCertRevoke for a node.
pub fn issueOrgRevoke(
    org_kp: OrgKeyPair,
    node_pubkey: [32]u8,
    reason: u8,
    lamport: u64,
) !messages.OrgCertRevoke {
    var rev = messages.OrgCertRevoke{
        .org_pubkey = org_kp.public_key.toBytes(),
        .node_pubkey = node_pubkey,
        .reason = reason,
        .lamport = lamport,
        .signature = undefined,
    };
    const signed = codec.orgRevokeSignedBytes(rev);
    const kp = try Ed25519.KeyPair.fromSecretKey(org_kp.secret_key);
    const sig = try kp.sign(&signed, null);
    rev.signature = sig.toBytes();
    return rev;
}

// ─── Deterministic Mesh DNS ───

/// Derive a deterministic org domain from its public key.
/// Returns 6 hex chars: Blake3(pubkey)[0..3] → "a1b2c3"
pub fn deriveOrgDomain(org_pubkey: [32]u8) [6]u8 {
    var hash: [32]u8 = undefined;
    Blake3.hash(&org_pubkey, &hash, .{});
    const hex_chars = "0123456789abcdef";
    return .{
        hex_chars[hash[0] >> 4], hex_chars[hash[0] & 0xf],
        hex_chars[hash[1] >> 4], hex_chars[hash[1] & 0xf],
        hex_chars[hash[2] >> 4], hex_chars[hash[2] & 0xf],
    };
}

/// Format a full mesh domain: "node-1.a1b2c3.mesh"
pub fn formatMeshDomain(node_name: []const u8, org_domain: [6]u8, buf: []u8) []const u8 {
    return std.fmt.bufPrint(buf, "{s}.{s}.mesh", .{ node_name, org_domain }) catch return "?.mesh";
}

// ─── Certificate File I/O ───

/// Save a certificate to a file (binary, WIRE_SIZE bytes).
pub fn saveCertificate(allocator: std.mem.Allocator, path: []const u8, cert: *const NodeCertificate) !void {
    _ = allocator;
    var wire: [NodeCertificate.WIRE_SIZE]u8 = undefined;
    cert.serialize(&wire);
    const file = try std.Io.Dir.createFileAbsolute(zio(), path, .{});
    defer file.close(zio());
    try file.writeStreamingAll(zio(), &wire);
}

/// Load a certificate from a file.
pub fn loadCertificate(allocator: std.mem.Allocator, path: []const u8) !NodeCertificate {
    _ = allocator;
    const file = try std.Io.Dir.openFileAbsolute(zio(), path, .{});
    defer file.close(zio());

    var wire: [NodeCertificate.WIRE_SIZE]u8 = undefined;
    const n = try readFileBytes(file, &wire);
    if (n < V1_CERT_WIRE_SIZE) return error.InvalidCertificate;
    if (n < NodeCertificate.WIRE_SIZE) {
        @memset(wire[n..], 0);
    }
    return NodeCertificate.deserialize(&wire);
}

fn keyPrefixHex(pubkey: [32]u8, out: *[16]u8) []const u8 {
    return std.fmt.bufPrint(out, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{
        pubkey[0], pubkey[1], pubkey[2], pubkey[3],
        pubkey[4], pubkey[5], pubkey[6], pubkey[7],
    }) catch "revoke";
}

/// Save a revocation as a full encoded 0x42 wire message under config_dir/revoked/.
pub fn saveOrgRevoke(allocator: std.mem.Allocator, config_dir: []const u8, rev: messages.OrgCertRevoke) ![]const u8 {
    const revoke_dir = try std.fs.path.join(allocator, &.{ config_dir, "revoked" });
    defer allocator.free(revoke_dir);
    std.Io.Dir.cwd().createDirPath(zio(), revoke_dir) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };

    var hex_buf: [16]u8 = undefined;
    const hex = keyPrefixHex(rev.node_pubkey, &hex_buf);
    const filename = try std.fmt.allocPrint(allocator, "{s}.revoke", .{hex});
    defer allocator.free(filename);
    const path = try std.fs.path.join(allocator, &.{ revoke_dir, filename });
    errdefer allocator.free(path);

    var wire: [ORG_REVOKE_WIRE_SIZE]u8 = undefined;
    const written = try codec.encodeOrgCertRevoke(&wire, rev);
    if (written != ORG_REVOKE_WIRE_SIZE) return error.InvalidRevocation;

    const file = try std.Io.Dir.createFileAbsolute(zio(), path, .{});
    defer file.close(zio());
    try file.writeStreamingAll(zio(), &wire);
    return path;
}

pub fn loadOrgRevoke(allocator: std.mem.Allocator, path: []const u8) !messages.OrgCertRevoke {
    _ = allocator;
    const file = try std.Io.Dir.openFileAbsolute(zio(), path, .{});
    defer file.close(zio());

    var wire: [ORG_REVOKE_WIRE_SIZE]u8 = undefined;
    const n = try readFileBytes(file, &wire);
    if (n != ORG_REVOKE_WIRE_SIZE) return error.InvalidRevocation;

    const decoded = try codec.decode(&wire);
    return switch (decoded) {
        .org_cert_revoke => |rev| rev,
        else => error.InvalidRevocation,
    };
}

pub fn loadOrgRevocations(allocator: std.mem.Allocator, config_dir: []const u8) ![]messages.OrgCertRevoke {
    const revoke_dir = try std.fs.path.join(allocator, &.{ config_dir, "revoked" });
    defer allocator.free(revoke_dir);

    var revokes: std.ArrayList(messages.OrgCertRevoke) = .empty;
    errdefer revokes.deinit(allocator);

    const dir = std.Io.Dir.openDirAbsolute(zio(), revoke_dir, .{ .iterate = true }) catch |err| {
        if (err == error.FileNotFound) return try allocator.alloc(messages.OrgCertRevoke, 0);
        return err;
    };
    defer dir.close(zio());

    var iter = dir.iterate();
    while (try iter.next(zio())) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".revoke")) continue;

        const path = try std.fs.path.join(allocator, &.{ revoke_dir, entry.name });
        defer allocator.free(path);
        const rev = loadOrgRevoke(allocator, path) catch continue;
        try revokes.append(allocator, rev);
    }

    return try revokes.toOwnedSlice(allocator);
}

// ─── Tests ───

test "org keygen and cert sign/verify" {
    const org_kp = generateOrgKeyPair();
    const node_kp = Ed25519.KeyPair.generate(zio());

    var cert = try issueCertificate(
        org_kp,
        node_kp.public_key.toBytes(),
        "test-node",
        0, // never expires
    );

    // Verify round-trip
    try std.testing.expect(verifyCertificate(&cert));
    try std.testing.expect(cert.isValid());
    try std.testing.expectEqualStrings("test-node", cert.getName());

    // Tamper with cert → verification fails
    cert.node_name[0] = 'X';
    try std.testing.expect(!verifyCertificate(&cert));
}

test "cert serialize/deserialize round-trip" {
    const org_kp = generateOrgKeyPair();
    const node_kp = Ed25519.KeyPair.generate(zio());

    const cert = try issueCertificate(
        org_kp,
        node_kp.public_key.toBytes(),
        "my-server",
        1700000000,
    );

    var wire: [NodeCertificate.WIRE_SIZE]u8 = undefined;
    cert.serialize(&wire);

    const restored = NodeCertificate.deserialize(&wire);
    try std.testing.expect(verifyCertificate(&restored));
    try std.testing.expectEqual(cert.issued_at, restored.issued_at);
    try std.testing.expectEqual(cert.expires_at, restored.expires_at);
    try std.testing.expectEqualStrings(cert.getName(), restored.getName());
}

test "v2 cert binds WireGuard key and detects tampering" {
    const org_kp = generateOrgKeyPair();
    const node_kp = Ed25519.KeyPair.generate(zio());
    const wg_pubkey = @as([32]u8, @splat(0x44));

    const cert = try issueCertificateV2(
        org_kp,
        node_kp.public_key.toBytes(),
        wg_pubkey,
        "wg-bound",
        0,
    );

    try std.testing.expectEqual(CERT_VERSION_V2, cert.version);
    try std.testing.expect(verifyCertificate(&cert));
    try std.testing.expect(cert.isValid());
    try std.testing.expectEqualSlices(u8, &wg_pubkey, &cert.boundWgPubkey().?);
    try std.testing.expectError(
        error.InvalidWireGuardKey,
        issueCertificateV2(org_kp, node_kp.public_key.toBytes(), std.mem.zeroes([32]u8), "zero-wg", 0),
    );

    var wire: [NodeCertificate.WIRE_SIZE]u8 = undefined;
    cert.serialize(&wire);
    const restored = NodeCertificate.deserialize(&wire);
    try std.testing.expect(verifyCertificate(&restored));
    try std.testing.expectEqualSlices(u8, &wg_pubkey, &restored.boundWgPubkey().?);

    var tampered_wg = restored;
    tampered_wg.wg_pubkey[0] ^= 0x01;
    try std.testing.expect(!verifyCertificate(&tampered_wg));

    var tampered_issuer = restored;
    tampered_issuer.issuer_pubkey[0] ^= 0x01;
    try std.testing.expect(!verifyCertificate(&tampered_issuer));
}

test "delegated v2 cert verifies issuer and org grant signatures" {
    const org_kp = generateOrgKeyPair();
    const issuer_kp = generateOrgKeyPair();
    const node_kp = Ed25519.KeyPair.generate(zio());
    const wg_pubkey = @as([32]u8, @splat(0x45));

    const cert = try issueDelegatedCertificateV2(
        org_kp,
        issuer_kp,
        node_kp.public_key.toBytes(),
        wg_pubkey,
        "delegate",
        0,
    );

    try std.testing.expectEqual(CERT_VERSION_V2, cert.version);
    try std.testing.expect(cert.isDelegated());
    try std.testing.expect(verifyCertificate(&cert));
    try std.testing.expect(cert.isValid());
    try std.testing.expectEqualSlices(u8, &issuer_kp.public_key.toBytes(), &cert.issuer_pubkey);
    try std.testing.expectEqualSlices(u8, &wg_pubkey, &cert.boundWgPubkey().?);

    var tampered_leaf = cert;
    tampered_leaf.wg_pubkey[0] ^= 0x01;
    try std.testing.expect(!verifyCertificate(&tampered_leaf));

    var tampered_grant = cert;
    tampered_grant.expires_at = 123;
    try std.testing.expect(!verifyCertificate(&tampered_grant));

    var tampered_issuer = cert;
    tampered_issuer.issuer_pubkey[0] ^= 0x01;
    try std.testing.expect(!verifyCertificate(&tampered_issuer));
}

test "load certificate accepts legacy v1 wire size" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);
    const cert_path = try std.fs.path.join(allocator, &.{ tmp_path, "legacy.cert" });
    defer allocator.free(cert_path);

    const org_kp = generateOrgKeyPair();
    const node_kp = Ed25519.KeyPair.generate(zio());
    const cert = try issueCertificate(
        org_kp,
        node_kp.public_key.toBytes(),
        "legacy",
        0,
    );

    var wire: [NodeCertificate.WIRE_SIZE]u8 = undefined;
    cert.serialize(&wire);

    {
        const file = try std.Io.Dir.createFileAbsolute(zio(), cert_path, .{});
        defer file.close(zio());
        try file.writeStreamingAll(zio(), wire[0..V1_CERT_WIRE_SIZE]);
    }

    const loaded = try loadCertificate(allocator, cert_path);
    try std.testing.expectEqual(CERT_VERSION_V1, loaded.version);
    try std.testing.expect(verifyCertificate(&loaded));
    try std.testing.expect(loaded.isValid());
    try std.testing.expectEqual(@as(?[32]u8, null), loaded.boundWgPubkey());
}

test "deterministic org domain" {
    const org_kp = generateOrgKeyPair();
    const domain1 = deriveOrgDomain(org_kp.public_key.toBytes());
    const domain2 = deriveOrgDomain(org_kp.public_key.toBytes());
    try std.testing.expectEqualSlices(u8, &domain1, &domain2);

    // Different org → different domain
    const org_kp2 = generateOrgKeyPair();
    const domain3 = deriveOrgDomain(org_kp2.public_key.toBytes());
    try std.testing.expect(!std.mem.eql(u8, &domain1, &domain3));
}

test "format mesh domain" {
    var buf: [64]u8 = undefined;
    const result = formatMeshDomain("node-1", .{ 'a', '1', 'b', '2', 'c', '3' }, &buf);
    try std.testing.expectEqualStrings("node-1.a1b2c3.mesh", result);
}

test "org revoke signing uses canonical payload" {
    const org_kp = generateOrgKeyPair();
    const node_pubkey = @as([32]u8, @splat(0x42));
    const lamport: u64 = 0x0102030405060708;

    const rev = try issueOrgRevoke(org_kp, node_pubkey, 1, lamport);
    const signed = codec.orgRevokeSignedBytes(rev);
    const d = codec.ORG_REVOKE_SIGN_DOMAIN.len;

    try std.testing.expectEqualSlices(u8, codec.ORG_REVOKE_SIGN_DOMAIN, signed[0..d]);
    try std.testing.expectEqualSlices(u8, &node_pubkey, signed[d .. d + 32]);
    try std.testing.expectEqual(@as(u8, 1), signed[d + 32]);
    try std.testing.expectEqual(@as(u8, 0x08), signed[d + 33]);
    try std.testing.expectEqual(@as(u8, 0x07), signed[d + 34]);
    try std.testing.expectEqual(@as(u8, 0x06), signed[d + 35]);
    try std.testing.expectEqual(@as(u8, 0x05), signed[d + 36]);
    try std.testing.expectEqual(@as(u8, 0x04), signed[d + 37]);
    try std.testing.expectEqual(@as(u8, 0x03), signed[d + 38]);
    try std.testing.expectEqual(@as(u8, 0x02), signed[d + 39]);
    try std.testing.expectEqual(@as(u8, 0x01), signed[d + 40]);

    const sig = Ed25519.Signature.fromBytes(rev.signature);
    try sig.verify(&signed, org_kp.public_key);
}

test "org revoke save and load round-trip" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    const org_kp = generateOrgKeyPair();
    const node_pubkey = @as([32]u8, @splat(0x24));
    const rev = try issueOrgRevoke(org_kp, node_pubkey, 2, 123);

    const saved_path = try saveOrgRevoke(allocator, tmp_path, rev);
    defer allocator.free(saved_path);

    const loaded = try loadOrgRevoke(allocator, saved_path);
    try std.testing.expectEqualSlices(u8, &rev.org_pubkey, &loaded.org_pubkey);
    try std.testing.expectEqualSlices(u8, &rev.node_pubkey, &loaded.node_pubkey);
    try std.testing.expectEqual(rev.reason, loaded.reason);
    try std.testing.expectEqual(rev.lamport, loaded.lamport);
    try std.testing.expectEqualSlices(u8, &rev.signature, &loaded.signature);

    const all = try loadOrgRevocations(allocator, tmp_path);
    defer allocator.free(all);
    try std.testing.expectEqual(@as(usize, 1), all.len);
    try std.testing.expectEqualSlices(u8, &rev.node_pubkey, &all[0].node_pubkey);
}

test "org revoke reason parser" {
    try std.testing.expectEqual(@as(?u8, 0), parseRevokeReason("unspecified"));
    try std.testing.expectEqual(@as(?u8, 1), parseRevokeReason("key-compromised"));
    try std.testing.expectEqual(@as(?u8, 1), parseRevokeReason("1"));
    try std.testing.expectEqual(@as(?u8, 2), parseRevokeReason("admin_removed"));
    try std.testing.expectEqual(@as(?u8, null), parseRevokeReason("mystery"));
}

test "certificate verdicts match the shared fixtures" {
    // The browser gateway checks the same file (tests/web/gateway.test.mjs).
    const Fixture = struct {
        trusted_orgs: []const []const u8,
        skew: i64,
        cases: []const struct {
            name: []const u8,
            pass: []const u8,
            public_key: []const u8,
            wg_public_key: []const u8,
            now: i64,
            expect: []const u8,
        },
    };
    const parsed = try std.json.parseFromSlice(Fixture, std.testing.allocator, @embedFile("testdata/passes.json"), .{});
    defer parsed.deinit();
    const trusted = try Keys.decodeBase64Exact(32, parsed.value.trusted_orgs[0]);

    for (parsed.value.cases) |case| {
        var raw: [NodeCertificate.WIRE_SIZE]u8 = std.mem.zeroes([NodeCertificate.WIRE_SIZE]u8);
        const bytes = try std.fmt.hexToBytes(&raw, case.pass);
        try std.testing.expect(bytes.len == V1_CERT_WIRE_SIZE or bytes.len == NodeCertificate.WIRE_SIZE);
        const node = try Keys.decodeBase64Exact(32, case.public_key);
        const wg = try Keys.decodeBase64Exact(32, case.wg_public_key);

        const cert = NodeCertificate.deserialize(&raw);
        // Same order of checks as gateway/pass.mjs verifyPass.
        const verdict: []const u8 = if (!std.mem.eql(u8, &cert.org_pubkey, &trusted))
            "untrusted-org"
        else if (!std.mem.eql(u8, &cert.node_pubkey, &node))
            "wrong-identity"
        else if (cert.version == CERT_VERSION_V2 and !std.mem.eql(u8, &cert.wg_pubkey, &wg))
            "wrong-wireguard-key"
        else if (!cert.isValidAt(case.now, parsed.value.skew))
            "expired"
        else if (!verifyCertificate(&cert))
            "bad-signature"
        else
            "ok";
        std.testing.expectEqualStrings(case.expect, verdict) catch |err| {
            std.debug.print("fixture \"{s}\"\n", .{case.name});
            return err;
        };
    }
}

test "loadOrgKeyPair rejects unpadded, oversized, and malformed base64 key files" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    // Valid save + load round-trip first
    const kp = generateOrgKeyPair();
    try saveOrgKeyPair(allocator, tmp_path, kp);
    const loaded = try loadOrgKeyPair(allocator, tmp_path);
    try std.testing.expectEqualSlices(u8, &kp.public_key.toBytes(), &loaded.public_key.toBytes());
    try std.testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &loaded.secret_key.toBytes());

    var valid_sk_b64: [88]u8 = undefined;
    var valid_pk_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&valid_sk_b64, &kp.secret_key.toBytes());
    _ = std.base64.standard.Encoder.encode(&valid_pk_b64, &kp.public_key.toBytes());

    // Adversarial org.key files (unpadded 88, single-padded 88, oversized 200, >256, malformed)
    const unpadded_88: [88]u8 = @splat('A');
    const single_pad_88 = @as([87]u8, @splat('A')) ++ [_]u8{'='};
    const oversized_200: [200]u8 = @splat('A');
    const oversized_300: [300]u8 = @splat('A');
    const bad_sk_chars = [_]u8{'!'} ++ @as([85]u8, @splat('A')) ++ "==".*;
    const bad_sks = [_][]const u8{
        &unpadded_88,
        &single_pad_88,
        &oversized_200,
        &oversized_300,
        &bad_sk_chars,
    };
    for (bad_sks) |bad_sk| {
        try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "org/org.key", .data = bad_sk });
        try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "org/org.pub", .data = &valid_pk_b64 });
        try std.testing.expect(std.meta.isError(loadOrgKeyPair(allocator, tmp_path)));
    }

    // Restore valid org.key and test adversarial org.pub files
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "org/org.key", .data = &valid_sk_b64 });
    const unpadded_44: [44]u8 = @splat('A');
    const double_pad_44 = @as([42]u8, @splat('A')) ++ "==".*;
    const bad_pk_chars = [_]u8{'!'} ++ @as([42]u8, @splat('A')) ++ [_]u8{'='};
    const bad_pks = [_][]const u8{
        &unpadded_44,
        &double_pad_44,
        &oversized_200,
        &oversized_300,
        &bad_pk_chars,
    };
    for (bad_pks) |bad_pk| {
        try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "org/org.pub", .data = bad_pk });
        try std.testing.expect(std.meta.isError(loadOrgKeyPair(allocator, tmp_path)));
    }
}

test "loadOrgRevocations loads more than MAX_ORG_REVOKES without silent truncation" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    const org_kp = generateOrgKeyPair();
    const total: usize = MAX_ORG_REVOKES + 6;
    for (0..total) |i| {
        var node_pk: [32]u8 = @splat(0);
        std.mem.writeInt(u64, node_pk[0..8], @as(u64, @intCast(i + 1)), .big);
        const rev = try issueOrgRevoke(org_kp, node_pk, 1, @as(u64, @intCast(i + 1)));
        const saved = try saveOrgRevoke(allocator, tmp_path, rev);
        allocator.free(saved);
    }

    const loaded = try loadOrgRevocations(allocator, tmp_path);
    defer allocator.free(loaded);
    try std.testing.expectEqual(total, loaded.len);
}
