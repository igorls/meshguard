//! Ed25519 identity key management for meshguard.
//!
//! Each node has a persistent Ed25519 keypair used for:
//! - Signing gossip messages
//! - Mutual authentication handshakes
//! - Deriving deterministic mesh IPs

const std = @import("std");
const Ed25519 = std.crypto.sign.Ed25519;

/// Returns a blocking Io instance for synchronous file operations.
fn ioInstance() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

pub const PublicKey = Ed25519.PublicKey;
pub const SecretKey = Ed25519.SecretKey;

pub const Base64DecodeError = std.base64.Error || error{InvalidLength};

/// Decode standard Base64 `src` into an exact `[N]u8` array.
///
/// SECURITY: `std.base64.standard.Decoder.decode` does not bounds-check
/// `dest.len` in its tail loop (`std/base64.zig:270-284`). Checking only
/// `src.len == 44` (or `88`) still overflows `[32]u8` by 1 byte on 44 unpadded
/// chars (33 decoded bytes) and overflows `[64]u8` by 1-2 bytes on 88 unpadded
/// or single-padded chars (65-66 decoded bytes), while double-padded 44-char
/// inputs decode only 31 bytes and leave the last byte uninitialized. Always
/// verify `calcSizeForSlice(src) == N` before decoding.
pub fn decodeBase64Exact(comptime N: usize, src: []const u8) Base64DecodeError![N]u8 {
    const decoder = std.base64.standard.Decoder;
    const decoded_len = try decoder.calcSizeForSlice(src);
    if (decoded_len != N) return error.InvalidLength;

    var out: [N]u8 = undefined;
    errdefer std.crypto.secureZero(u8, &out);
    try decoder.decode(&out, src);
    return out;
}

/// Decode standard Base64 `src` into `dest`, verifying the decoded size fits
/// in `dest` before invoking `std.base64.standard.Decoder.decode`.
/// Returns the populated slice `dest[0..decoded_len]`.
pub fn decodeBase64Bounded(dest: []u8, src: []const u8) Base64DecodeError![]u8 {
    const decoder = std.base64.standard.Decoder;
    const decoded_len = try decoder.calcSizeForSlice(src);
    if (decoded_len > dest.len) return error.InvalidLength;

    try decoder.decode(dest[0..decoded_len], src);
    return dest[0..decoded_len];
}

/// Read a small key file into `buf` and trim trailing whitespace.
/// Rejects files larger than `buf.len` rather than silently truncating them.
fn readKeyFileTrimmed(file: std.Io.File, zio: std.Io, buf: []u8) ![]const u8 {
    var reader = file.reader(zio, &.{});
    var total: usize = 0;
    while (total < buf.len) {
        const n = reader.interface.readSliceShort(buf[total..]) catch return error.InvalidKeyFile;
        if (n == 0) break;
        total += n;
    }
    if (total == buf.len) {
        var probe: [1]u8 = undefined;
        const extra = reader.interface.readSliceShort(&probe) catch return error.InvalidKeyFile;
        if (extra != 0) return error.InvalidKeyFile;
    }
    return std.mem.trimEnd(u8, buf[0..total], "\n\r ");
}

pub const KeyPair = struct {
    public_key: PublicKey,
    secret_key: SecretKey,
};

const log = std.log.scoped(.identity);

/// True on targets whose file permissions are POSIX mode bits. Windows and
/// freestanding targets have no mode to restrict.
const has_posix_modes = @hasDecl(std.Io.File.Permissions, "fromMode");

/// Permissions for files that hold secret key material: owner read/write only.
pub fn secretFilePermissions() std.Io.File.Permissions {
    if (comptime !has_posix_modes) return .default_file;
    return .fromMode(0o600);
}

/// Restricts an already-open secret file to its owner. Creating a file with
/// owner-only permissions does not change the mode of a file that already
/// existed and was truncated, so writers call this too.
pub fn restrictSecretFile(file: std.Io.File, io: std.Io) !void {
    if (comptime !has_posix_modes) return;
    try file.setPermissions(io, .fromMode(0o600));
}

/// Warns when a secret file can be read by other users of the machine.
pub fn warnIfSecretFileExposed(file: std.Io.File, io: std.Io, path: []const u8) void {
    if (comptime !has_posix_modes) return;
    const info = file.stat(io) catch return;
    if (info.permissions.toMode() & 0o077 != 0) {
        log.warn("{s} is accessible to other users; restrict it with: chmod 600 {s}", .{ path, path });
    }
}

/// Generate a new Ed25519 identity keypair.
pub fn generate() KeyPair {
    const kp = Ed25519.KeyPair.generate(ioInstance());
    return KeyPair{
        .public_key = kp.public_key,
        .secret_key = kp.secret_key,
    };
}

/// Save an identity keypair to the config directory.
///   config_dir/identity.key  — secret key (64 bytes, base64-encoded)
///   config_dir/identity.pub  — public key (32 bytes, base64-encoded)
pub fn save(allocator: std.mem.Allocator, config_dir: []const u8, kp: KeyPair) !void {
    // Save secret key
    const sk_path = try std.fs.path.join(allocator, &.{ config_dir, "identity.key" });
    defer allocator.free(sk_path);

    var sk_buf: [88]u8 = undefined;
    defer std.crypto.secureZero(u8, &sk_buf);
    var sk_raw_bytes = kp.secret_key.toBytes();
    defer std.crypto.secureZero(u8, &sk_raw_bytes);
    const sk_b64 = std.base64.standard.Encoder.encode(&sk_buf, &sk_raw_bytes);

    // Owner-only (0o600) from creation, and tightened again in case the file
    // already existed with a wider mode.
    const zio = ioInstance();
    const sk_file = try std.Io.Dir.cwd().createFile(zio, sk_path, .{ .permissions = secretFilePermissions() });
    defer sk_file.close(zio);
    try restrictSecretFile(sk_file, zio);
    try sk_file.writeStreamingAll(zio, sk_b64);
    try sk_file.writeStreamingAll(zio, "\n");

    // Save public key
    const pk_path = try std.fs.path.join(allocator, &.{ config_dir, "identity.pub" });
    defer allocator.free(pk_path);

    var pk_buf: [44]u8 = undefined;
    const pk_b64 = std.base64.standard.Encoder.encode(&pk_buf, &kp.public_key.toBytes());

    const pk_file = try std.Io.Dir.cwd().createFile(zio, pk_path, .{});
    defer pk_file.close(zio);
    try pk_file.writeStreamingAll(zio, pk_b64);
    try pk_file.writeStreamingAll(zio, "\n");
}

/// Load an existing identity keypair from the config directory.
pub fn load(allocator: std.mem.Allocator, config_dir: []const u8) !KeyPair {
    // Load secret key
    const sk_path = try std.fs.path.join(allocator, &.{ config_dir, "identity.key" });
    defer allocator.free(sk_path);

    const zio = ioInstance();
    const sk_file = try std.Io.Dir.cwd().openFile(zio, sk_path, .{});
    defer sk_file.close(zio);
    warnIfSecretFileExposed(sk_file, zio, sk_path);

    var sk_raw: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &sk_raw);
    const sk_b64 = try readKeyFileTrimmed(sk_file, zio, &sk_raw);

    var sk_bytes = decodeBase64Exact(64, sk_b64) catch |err| switch (err) {
        error.InvalidLength => return error.InvalidKeyFile,
        else => return err,
    };
    defer std.crypto.secureZero(u8, &sk_bytes);

    const secret_key = try SecretKey.fromBytes(sk_bytes);

    // Load public key
    const pk_path = try std.fs.path.join(allocator, &.{ config_dir, "identity.pub" });
    defer allocator.free(pk_path);

    const pk_file = try std.Io.Dir.cwd().openFile(zio, pk_path, .{});
    defer pk_file.close(zio);

    var pk_raw: [256]u8 = undefined;
    const pk_b64 = try readKeyFileTrimmed(pk_file, zio, &pk_raw);

    const pk_bytes = decodeBase64Exact(32, pk_b64) catch |err| switch (err) {
        error.InvalidLength => return error.InvalidKeyFile,
        else => return err,
    };

    const public_key = try PublicKey.fromBytes(pk_bytes);

    return KeyPair{
        .public_key = public_key,
        .secret_key = secret_key,
    };
}

/// Sign a message with the node's identity key.
pub fn sign(message: []const u8, secret_key: SecretKey) ![64]u8 {
    const kp = try Ed25519.KeyPair.fromSecretKey(secret_key);
    const sig = try kp.sign(message, null);
    return sig.toBytes();
}

/// Verify a signed message against a public key.
pub fn verify(message: []const u8, signature_bytes: [64]u8, public_key: PublicKey) bool {
    const sig = Ed25519.Signature.fromBytes(signature_bytes);
    sig.verify(message, public_key) catch return false;
    return true;
}

/// Derive a deterministic mesh IP from a public key.
/// The mesh IP is 10.99.X.Y where X and Y come from a hash of the public key.
pub fn deriveMeshIp(public_key: PublicKey) [4]u8 {
    var hash: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(&public_key.toBytes(), &hash, .{});
    return .{ 10, 99, hash[0], hash[1] };
}

/// Format a mesh IP as a human-readable string.
pub fn formatMeshIp(ip: [4]u8, buf: []u8) []const u8 {
    const result = std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }) catch return "?.?.?.?";
    return result;
}

// ─── Tests ───

test "keygen produces valid keypair" {
    const kp = generate();
    // Public key should be derivable from secret key
    const derived = try Ed25519.KeyPair.fromSecretKey(kp.secret_key);
    try std.testing.expectEqualSlices(u8, &kp.public_key.toBytes(), &derived.public_key.toBytes());
}

test "sign and verify" {
    const kp = generate();
    const msg = "hello meshguard";
    const sig = try sign(msg, kp.secret_key);
    try std.testing.expect(verify(msg, sig, kp.public_key));
    try std.testing.expect(!verify("wrong message", sig, kp.public_key));
}

test "deterministic mesh IP" {
    const kp = generate();
    const ip1 = deriveMeshIp(kp.public_key);
    const ip2 = deriveMeshIp(kp.public_key);
    try std.testing.expectEqualSlices(u8, &ip1, &ip2);
    try std.testing.expectEqual(ip1[0], 10);
    try std.testing.expectEqual(ip1[1], 99);
}

test "mesh IP formatting" {
    var buf: [15]u8 = undefined;
    const ip = [4]u8{ 10, 99, 42, 200 };
    const result = formatMeshIp(ip, &buf);
    try std.testing.expectEqualStrings("10.99.42.200", result);
}

test "decodeBase64Exact and decodeBase64Bounded reject overflow and malformed inputs" {
    // Valid 32-byte and 64-byte round-trips
    const kp = generate();
    var pk_b64: [44]u8 = undefined;
    var sk_b64: [88]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&pk_b64, &kp.public_key.toBytes());
    _ = std.base64.standard.Encoder.encode(&sk_b64, &kp.secret_key.toBytes());

    const dec_pk = try decodeBase64Exact(32, &pk_b64);
    try std.testing.expectEqualSlices(u8, &kp.public_key.toBytes(), &dec_pk);
    const dec_sk = try decodeBase64Exact(64, &sk_b64);
    try std.testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &dec_sk);

    var bounded_buf: [32]u8 = undefined;
    const dec_bounded = try decodeBase64Bounded(&bounded_buf, &pk_b64);
    try std.testing.expectEqualSlices(u8, &kp.public_key.toBytes(), dec_bounded);

    // (a) Oversized Base64 inputs (200 chars -> 150 decoded bytes)
    const oversized: [200]u8 = @splat('A');
    try std.testing.expectError(error.InvalidLength, decodeBase64Exact(32, &oversized));
    try std.testing.expectError(error.InvalidLength, decodeBase64Exact(64, &oversized));
    try std.testing.expectError(error.InvalidLength, decodeBase64Bounded(&bounded_buf, &oversized));

    // (b) Exact-length unpadded / under-padded strings that previously overflowed the stack
    // 44 unpadded chars decode to 33 bytes into [32]u8 (1-byte overflow)
    const unpadded_44: [44]u8 = @splat('A');
    try std.testing.expectError(error.InvalidLength, decodeBase64Exact(32, &unpadded_44));
    try std.testing.expectError(error.InvalidLength, decodeBase64Bounded(&bounded_buf, &unpadded_44));

    // 88 unpadded chars decode to 66 bytes into [64]u8 (2-byte overflow)
    const unpadded_88: [88]u8 = @splat('A');
    try std.testing.expectError(error.InvalidLength, decodeBase64Exact(64, &unpadded_88));

    // 88 single-padded chars decode to 65 bytes into [64]u8 (1-byte overflow)
    const single_pad_88 = @as([87]u8, @splat('A')) ++ [_]u8{'='};
    try std.testing.expectError(error.InvalidLength, decodeBase64Exact(64, &single_pad_88));

    // 44 double-padded chars decode to 31 bytes (would leave tail byte uninitialized)
    const double_pad_44 = @as([42]u8, @splat('A')) ++ "==".*;
    try std.testing.expectError(error.InvalidLength, decodeBase64Exact(32, &double_pad_44));

    // (c) Malformed Base64 characters and bad padding
    const bad_char_32 = [_]u8{'!'} ++ @as([42]u8, @splat('A')) ++ [_]u8{'='};
    const bad_char_64 = [_]u8{'$'} ++ @as([85]u8, @splat('A')) ++ "==".*;
    const mid_pad_32 = @as([40]u8, @splat('A')) ++ "=AA=".*;
    const non_canon_32 = @as([42]u8, @splat('A')) ++ "B=".*;
    try std.testing.expectError(error.InvalidCharacter, decodeBase64Exact(32, &bad_char_32));
    try std.testing.expectError(error.InvalidCharacter, decodeBase64Exact(64, &bad_char_64));
    try std.testing.expectError(error.InvalidPadding, decodeBase64Exact(32, &mid_pad_32));
    try std.testing.expectError(error.InvalidPadding, decodeBase64Exact(32, &non_canon_32));
    try std.testing.expectError(error.InvalidPadding, decodeBase64Exact(32, "AAA"));
}

test "load rejects adversarial identity.key and identity.pub files" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const zio = ioInstance();
    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio, ".", allocator);
    defer allocator.free(tmp_path);

    // Valid save + load round-trip first
    const kp = generate();
    try save(allocator, tmp_path, kp);
    const loaded = try load(allocator, tmp_path);
    try std.testing.expectEqualSlices(u8, &kp.public_key.toBytes(), &loaded.public_key.toBytes());
    try std.testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &loaded.secret_key.toBytes());

    var valid_sk_b64: [88]u8 = undefined;
    var valid_pk_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&valid_sk_b64, &kp.secret_key.toBytes());
    _ = std.base64.standard.Encoder.encode(&valid_pk_b64, &kp.public_key.toBytes());

    // Adversarial identity.key payloads: unpadded 88, single-padded 88, oversized 200, >256, malformed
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
        try tmp_dir.dir.writeFile(zio, .{ .sub_path = "identity.key", .data = bad_sk });
        try tmp_dir.dir.writeFile(zio, .{ .sub_path = "identity.pub", .data = &valid_pk_b64 });
        try std.testing.expect(std.meta.isError(load(allocator, tmp_path)));
    }

    // Restore valid identity.key and test adversarial identity.pub payloads
    try tmp_dir.dir.writeFile(zio, .{ .sub_path = "identity.key", .data = &valid_sk_b64 });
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
        try tmp_dir.dir.writeFile(zio, .{ .sub_path = "identity.pub", .data = bad_pk });
        try std.testing.expect(std.meta.isError(load(allocator, tmp_path)));
    }
}
