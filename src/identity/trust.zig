//! Trust management for meshguard.
//!
//! Manages the authorized_keys/ directory — the set of Ed25519 public keys
//! that this node is willing to peer with. Adding/removing keys to this
//! directory controls mesh membership.
//!
//! Also manages trusted_orgs/ — org public keys whose signed certificates
//! allow automatic peering with all member nodes.

const std = @import("std");
const Keys = @import("keys.zig");
const Org = @import("org.zig");

/// Returns a blocking Io instance for synchronous operations.
fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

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

/// Open file by absolute path (replaces std.fs.openFileAbsolute).
fn openFileAbsolute(path: []const u8) !std.Io.File {
    return std.Io.Dir.cwd().openFile(zio(), path, .{});
}

/// Create file by absolute path (replaces std.fs.createFileAbsolute).
fn createFileAbsolute(path: []const u8) !std.Io.File {
    return std.Io.Dir.cwd().createFile(zio(), path, .{});
}

/// Delete file by absolute path (replaces std.fs.deleteFileAbsolute).
fn deleteFileAbsolute(path: []const u8) !void {
    return std.Io.Dir.cwd().deleteFile(zio(), path);
}

/// Open directory by absolute path (replaces std.fs.openDirAbsolute).
fn openDirAbsolute(path: []const u8) !std.Io.Dir {
    return std.Io.Dir.cwd().openDir(zio(), path, .{ .iterate = true });
}

/// Create directory path recursively (replaces std.fs.makeDirAbsolute).
fn makeDirPath(path: []const u8) !void {
    return std.Io.Dir.cwd().createDirPath(zio(), path);
}

pub const AuthorizedPeer = struct {
    name: []const u8,
    public_key: Keys.PublicKey,
};

/// A trusted organization whose signed certs are auto-accepted.
pub const TrustedOrg = struct {
    name: []const u8,
    public_key: [32]u8,
};

/// Result of adding an authorized key.
pub const AddResult = enum {
    added,
    updated_name,
    already_exists,
    name_conflict,
};

/// Information about an existing key found during dedup scanning.
pub const ExistingKeyInfo = struct {
    name: []const u8,
    key_matches: bool,
};

/// Base64 length of a 32-byte public key.
pub const PUBLIC_KEY_B64_LEN: usize = 44;
pub const MAX_NAME_LEN: usize = 64;

/// True when `name` is safe to use as a file name under the config directory:
/// 1-64 characters from [A-Za-z0-9._-], not starting with '-' or '.', so it can
/// neither escape the directory (`../identity`) nor look like a flag or hidden file.
pub fn isValidName(name: []const u8) bool {
    if (name.len == 0 or name.len > MAX_NAME_LEN) return false;
    if (name[0] == '-' or name[0] == '.') return false;
    for (name) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

fn requireValidName(name: []const u8) !void {
    if (!isValidName(name)) return error.InvalidName;
}

test "isValidName keeps names inside the config directory" {
    try std.testing.expect(isValidName("validator-3"));
    try std.testing.expect(isValidName("node_1.example"));
    try std.testing.expect(isValidName("A"));
    try std.testing.expect(!isValidName(""));
    try std.testing.expect(!isValidName("../identity"));
    try std.testing.expect(!isValidName("..")); // starts with '.'
    try std.testing.expect(!isValidName("a/b"));
    try std.testing.expect(!isValidName("a\\b"));
    try std.testing.expect(!isValidName("-flag"));
    try std.testing.expect(!isValidName(".hidden"));
    try std.testing.expect(!isValidName("with space"));
    try std.testing.expect(!isValidName("nul\x00byte"));
    var long_name: [65]u8 = undefined;
    @memset(&long_name, 'x');
    try std.testing.expect(!isValidName(&long_name));
    try std.testing.expect(isValidName(long_name[0..64]));
}

test "validateKey rejects keys that are not exactly 44 base64 characters" {
    var key_b64: [44]u8 = undefined;
    var pk: [32]u8 = undefined;
    // 45 characters: would have overflowed the 44-byte output copy before decoding.
    try std.testing.expect(validateKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", &key_b64, &pk) != null);
    try std.testing.expect(validateKey("AAAA", &key_b64, &pk) != null);
}

/// Validate a key input and return the base64 key string and auto-derived name.
/// Returns a user-friendly error message on failure, or null on success.
pub fn validateKey(key_or_path: []const u8, key_b64_out: *[44]u8, pk_bytes_out: *[32]u8) ?[]const u8 {
    var key_b64: []const u8 = undefined;
    var file_buf: [256]u8 = undefined; // Must outlive key_b64 slice

    if (std.fs.path.isAbsolute(key_or_path) or std.mem.endsWith(u8, key_or_path, ".pub")) {
        if (std.Io.Dir.cwd().openFile(zio(), key_or_path, .{})) |file| {
            defer file.close(zio());
            const read = readFileBytes(file, &file_buf) catch {
                return "failed to read key file";
            };
            if (read == file_buf.len) {
                var probe: [1]u8 = undefined;
                const extra = readFileBytes(file, &probe) catch {
                    return "failed to read key file";
                };
                if (extra != 0) return "invalid key length — expected 44 base64 characters";
            }
            key_b64 = std.mem.trimEnd(u8, file_buf[0..read], "\n\r ");
        } else |_| {
            // Standard Base64 uses '/', so ~1 in 64 valid 44-char public keys begin with '/'
            // and trigger isAbsolute() on POSIX. Only fail with "file not found" if the input
            // is not a valid 44-char Base64-encoded 32-byte key.
            if (key_or_path.len == PUBLIC_KEY_B64_LEN) {
                if (Keys.decodeBase64Exact(32, key_or_path)) |_| {
                    key_b64 = key_or_path;
                } else |_| {
                    return "file not found or cannot be opened";
                }
            } else {
                return "file not found or cannot be opened";
            }
        }
    } else {
        key_b64 = key_or_path;
    }

    // A 32-byte key is exactly 44 base64 characters. Check before decoding and
    // before copying into the 44-byte output buffer.
    if (key_b64.len != PUBLIC_KEY_B64_LEN) {
        return "invalid key length — expected 44 base64 characters";
    }

    // Validate base64 encoding and exact 32-byte decoded size (rejects 44 unpadded
    // chars that decode to 33 bytes and would overflow pk_bytes_out).
    const decoded = Keys.decodeBase64Exact(32, key_b64) catch {
        return "invalid base64 encoding — check that the key is complete and correct";
    };

    // Validate it's a valid Ed25519 public key
    _ = std.crypto.sign.Ed25519.PublicKey.fromBytes(decoded) catch {
        return "invalid Ed25519 public key";
    };

    pk_bytes_out.* = decoded;
    @memcpy(key_b64_out[0..key_b64.len], key_b64);

    return null;
}

/// Scan authorized_keys/ for an existing entry matching the given key content.
/// Returns the name of the existing entry if found, null otherwise.
pub fn findExistingByKey(allocator: std.mem.Allocator, config_dir: []const u8, target_b64: []const u8) !?[]const u8 {
    const auth_dir = try ensureAuthorizedKeysDir(allocator, config_dir);
    defer allocator.free(auth_dir);

    const dir = openDirAbsolute(auth_dir) catch |err| {
        if (err == error.FileNotFound) return null;
        return err;
    };
    defer dir.close(zio());

    var iter = dir.iterate();
    while (try iter.next(zio())) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".pub")) continue;

        const file_path = try std.fs.path.join(allocator, &.{ auth_dir, entry.name });
        defer allocator.free(file_path);

        const file = openFileAbsolute(file_path) catch continue;
        defer file.close(zio());

        var buf: [256]u8 = undefined;
        const read = readFileBytes(file, &buf) catch continue;
        const existing_b64 = std.mem.trimEnd(u8, buf[0..read], "\n\r ");

        if (std.mem.eql(u8, existing_b64, target_b64)) {
            return try allocator.dupe(u8, std.fs.path.stem(entry.name));
        }
    }
    return null;
}

/// Check if a name already exists in authorized_keys/ and whether the key matches.
pub fn checkNameConflict(allocator: std.mem.Allocator, config_dir: []const u8, name: []const u8, target_b64: []const u8) !?ExistingKeyInfo {
    const auth_dir = try ensureAuthorizedKeysDir(allocator, config_dir);
    defer allocator.free(auth_dir);

    const dest_name = try std.fmt.allocPrint(allocator, "{s}.pub", .{name});
    defer allocator.free(dest_name);

    const dest_path = try std.fs.path.join(allocator, &.{ auth_dir, dest_name });
    defer allocator.free(dest_path);

    const file = openFileAbsolute(dest_path) catch |err| {
        if (err == error.FileNotFound) return null;
        return err;
    };
    defer file.close(zio());

    var buf: [256]u8 = undefined;
    const read = try readFileBytes(file, &buf);
    const existing_b64 = std.mem.trimEnd(u8, buf[0..read], "\n\r ");

    return ExistingKeyInfo{
        .name = name,
        .key_matches = std.mem.eql(u8, existing_b64, target_b64),
    };
}

/// Add a public key to the authorized_keys directory.
/// `key_or_path` can be a base64 key string or a path to a .pub file.
/// `peer_name` optionally overrides the derived filename.
pub fn addAuthorizedKey(allocator: std.mem.Allocator, config_dir: []const u8, key_b64: []const u8, name: []const u8) !void {
    try requireValidName(name);
    const auth_dir = try ensureAuthorizedKeysDir(allocator, config_dir);
    defer allocator.free(auth_dir);

    const dest_name = try std.fmt.allocPrint(allocator, "{s}.pub", .{name});
    defer allocator.free(dest_name);

    const dest_path = try std.fs.path.join(allocator, &.{ auth_dir, dest_name });
    defer allocator.free(dest_path);

    const file = try createFileAbsolute(dest_path);
    defer file.close(zio());
    try file.writeStreamingAll(zio(), key_b64);
    try file.writeStreamingAll(zio(), "\n");
}

/// Remove an old key file when renaming (dedup).
pub fn removeKeyFile(allocator: std.mem.Allocator, config_dir: []const u8, name: []const u8) !void {
    try requireValidName(name);
    const auth_dir = try ensureAuthorizedKeysDir(allocator, config_dir);
    defer allocator.free(auth_dir);

    const del_name = try std.fmt.allocPrint(allocator, "{s}.pub", .{name});
    defer allocator.free(del_name);

    const del_path = try std.fs.path.join(allocator, &.{ auth_dir, del_name });
    defer allocator.free(del_path);

    deleteFileAbsolute(del_path) catch {};
}

/// Remove a public key from the authorized_keys directory.
/// `key_or_name` can be a key name (filename stem) or base64 key.
pub fn removeAuthorizedKey(allocator: std.mem.Allocator, config_dir: []const u8, key_or_name: []const u8) !void {
    const auth_dir = try ensureAuthorizedKeysDir(allocator, config_dir);
    defer allocator.free(auth_dir);

    // Anything that is not a valid name can only be a key: match it by content.
    if (!isValidName(key_or_name)) {
        try removeByKeyContent(allocator, auth_dir, key_or_name);
        return;
    }

    // Try to delete by name first
    const pub_name = try std.fmt.allocPrint(allocator, "{s}.pub", .{key_or_name});
    defer allocator.free(pub_name);

    const del_path = try std.fs.path.join(allocator, &.{ auth_dir, pub_name });
    defer allocator.free(del_path);

    deleteFileAbsolute(del_path) catch |err| {
        if (err == error.FileNotFound) {
            // Try matching by key content
            try removeByKeyContent(allocator, auth_dir, key_or_name);
            return;
        }
        return err;
    };
}

/// Load all authorized peers from the authorized_keys/ directory.
pub fn loadAuthorizedKeys(allocator: std.mem.Allocator, config_dir: []const u8) ![]AuthorizedPeer {
    const auth_dir = try ensureAuthorizedKeysDir(allocator, config_dir);
    defer allocator.free(auth_dir);

    var peers: std.ArrayList(AuthorizedPeer) = .empty;
    errdefer {
        for (peers.items) |peer| allocator.free(peer.name);
        peers.deinit(allocator);
    }

    const dir = openDirAbsolute(auth_dir) catch |err| {
        if (err == error.FileNotFound) return try allocator.alloc(AuthorizedPeer, 0);
        return err;
    };
    defer dir.close(zio());

    var iter = dir.iterate();
    while (try iter.next(zio())) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".pub")) continue;

        const file_path = try std.fs.path.join(allocator, &.{ auth_dir, entry.name });
        defer allocator.free(file_path);

        const file = openFileAbsolute(file_path) catch continue;
        defer file.close(zio());

        var buf: [256]u8 = undefined;
        const read = readFileBytes(file, &buf) catch continue;
        if (read == buf.len) {
            var probe: [1]u8 = undefined;
            if ((readFileBytes(file, &probe) catch 1) != 0) continue;
        }
        const key_b64 = std.mem.trimEnd(u8, buf[0..read], "\n\r ");
        const pk_bytes = Keys.decodeBase64Exact(32, key_b64) catch continue;
        const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(pk_bytes) catch continue;

        const name = try allocator.dupe(u8, std.fs.path.stem(entry.name));
        errdefer allocator.free(name);
        try peers.append(allocator, .{ .name = name, .public_key = pk });
    }

    return try peers.toOwnedSlice(allocator);
}

/// Check if a public key is in the authorized set.
/// Also checks org certificates: if the node has a valid cert from a trusted org, it's authorized.
pub fn isAuthorized(allocator: std.mem.Allocator, config_dir: []const u8, public_key: Keys.PublicKey) !bool {
    // Path 1: individual key trust
    const peers = try loadAuthorizedKeys(allocator, config_dir);
    defer {
        for (peers) |peer| {
            allocator.free(peer.name);
        }
        allocator.free(peers);
    }

    for (peers) |peer| {
        if (std.mem.eql(u8, &peer.public_key.toBytes(), &public_key.toBytes())) {
            return true;
        }
    }
    return false;
}

/// Check if a node with an org certificate is authorized.
/// Validates: cert signature, cert expiry, and org key in trusted_orgs/.
pub fn isAuthorizedByCert(allocator: std.mem.Allocator, config_dir: []const u8, cert: *const Org.NodeCertificate) !bool {
    // 1. Verify cert signature
    if (!Org.verifyCertificate(cert)) return false;

    // 2. Check expiry
    if (!cert.isValid()) return false;

    // 3. Check if the org is trusted
    return try isOrgTrusted(allocator, config_dir, cert.org_pubkey);
}

// ─── Org Trust Management ───

/// Check if an org public key is in trusted_orgs/.
pub fn isOrgTrusted(allocator: std.mem.Allocator, config_dir: []const u8, org_pubkey: [32]u8) !bool {
    const orgs = try loadTrustedOrgs(allocator, config_dir);
    defer {
        for (orgs) |org| {
            allocator.free(org.name);
        }
        allocator.free(orgs);
    }

    for (orgs) |org| {
        if (std.mem.eql(u8, &org.public_key, &org_pubkey)) {
            return true;
        }
    }
    return false;
}

/// Load all trusted orgs from trusted_orgs/ directory.
pub fn loadTrustedOrgs(allocator: std.mem.Allocator, config_dir: []const u8) ![]TrustedOrg {
    const org_dir = try std.fs.path.join(allocator, &.{ config_dir, "trusted_orgs" });
    defer allocator.free(org_dir);

    var orgs: std.ArrayList(TrustedOrg) = .empty;
    errdefer {
        for (orgs.items) |org| allocator.free(org.name);
        orgs.deinit(allocator);
    }

    const dir = openDirAbsolute(org_dir) catch |err| {
        if (err == error.FileNotFound) return try allocator.alloc(TrustedOrg, 0);
        return err;
    };
    defer dir.close(zio());

    var iter = dir.iterate();
    while (try iter.next(zio())) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".org")) continue;

        const file_path = try std.fs.path.join(allocator, &.{ org_dir, entry.name });
        defer allocator.free(file_path);

        const file = openFileAbsolute(file_path) catch continue;
        defer file.close(zio());

        var buf: [256]u8 = undefined;
        const read = readFileBytes(file, &buf) catch continue;
        if (read == buf.len) {
            var probe: [1]u8 = undefined;
            if ((readFileBytes(file, &probe) catch 1) != 0) continue;
        }
        const key_b64 = std.mem.trimEnd(u8, buf[0..read], "\n\r ");
        const pk_bytes = Keys.decodeBase64Exact(32, key_b64) catch continue;
        // An org key must be a usable Ed25519 point, like authorized peer keys.
        _ = std.crypto.sign.Ed25519.PublicKey.fromBytes(pk_bytes) catch continue;

        const name = try allocator.dupe(u8, std.fs.path.stem(entry.name));
        errdefer allocator.free(name);
        try orgs.append(allocator, .{ .name = name, .public_key = pk_bytes });
    }

    return try orgs.toOwnedSlice(allocator);
}

/// Add a trusted org to the trusted_orgs/ directory.
pub fn addTrustedOrg(allocator: std.mem.Allocator, config_dir: []const u8, key_b64: []const u8, name: []const u8) !void {
    try requireValidName(name);
    const org_dir = try std.fs.path.join(allocator, &.{ config_dir, "trusted_orgs" });
    defer allocator.free(org_dir);
    makeDirPath(org_dir) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };

    const dest_name = try std.fmt.allocPrint(allocator, "{s}.org", .{name});
    defer allocator.free(dest_name);

    const dest_path = try std.fs.path.join(allocator, &.{ org_dir, dest_name });
    defer allocator.free(dest_path);

    const file = try createFileAbsolute(dest_path);
    defer file.close(zio());
    try file.writeStreamingAll(zio(), key_b64);
    try file.writeStreamingAll(zio(), "\n");
}

/// Remove a trusted org from the trusted_orgs/ directory.
pub fn removeTrustedOrg(allocator: std.mem.Allocator, config_dir: []const u8, name: []const u8) !void {
    try requireValidName(name);
    const org_dir = try std.fs.path.join(allocator, &.{ config_dir, "trusted_orgs" });
    defer allocator.free(org_dir);

    const del_name = try std.fmt.allocPrint(allocator, "{s}.org", .{name});
    defer allocator.free(del_name);

    const del_path = try std.fs.path.join(allocator, &.{ org_dir, del_name });
    defer allocator.free(del_path);

    try deleteFileAbsolute(del_path);
}

/// Load this node's org certificate from config_dir/node.cert.
/// Returns null if no cert is present.
pub fn loadNodeCert(allocator: std.mem.Allocator, config_dir: []const u8) !?Org.NodeCertificate {
    const cert_path = try std.fs.path.join(allocator, &.{ config_dir, "node.cert" });
    defer allocator.free(cert_path);

    return Org.loadCertificate(allocator, cert_path) catch return null;
}

// ─── Internal helpers ───

fn ensureAuthorizedKeysDir(allocator: std.mem.Allocator, config_dir: []const u8) ![]const u8 {
    const auth_dir = try std.fs.path.join(allocator, &.{ config_dir, "authorized_keys" });
    makeDirPath(auth_dir) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };
    return auth_dir;
}

fn removeByKeyContent(allocator: std.mem.Allocator, auth_dir: []const u8, target_b64: []const u8) !void {
    const dir = try openDirAbsolute(auth_dir);
    defer dir.close(zio());

    var iter = dir.iterate();
    while (try iter.next(zio())) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".pub")) continue;

        const file_path = try std.fs.path.join(allocator, &.{ auth_dir, entry.name });
        defer allocator.free(file_path);

        const file = openFileAbsolute(file_path) catch continue;
        defer file.close(zio());

        var buf: [256]u8 = undefined;
        const read = readFileBytes(file, &buf) catch continue;
        const key_b64 = std.mem.trimEnd(u8, buf[0..read], "\n\r ");

        if (std.mem.eql(u8, key_b64, target_b64)) {
            try deleteFileAbsolute(file_path);
            return;
        }
    }

    return error.FileNotFound;
}

test "add and load authorized key" {
    // This test uses a tmp directory to avoid touching real config
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    // Generate a key and add it
    const kp = Keys.generate();
    var pk_buf: [44]u8 = undefined;
    const pk_b64 = std.base64.standard.Encoder.encode(&pk_buf, &kp.public_key.toBytes());

    try addAuthorizedKey(allocator, tmp_path, pk_b64, "test-peer");

    // Load and verify
    const peers = try loadAuthorizedKeys(allocator, tmp_path);
    defer {
        for (peers) |peer| {
            allocator.free(peer.name);
        }
        allocator.free(peers);
    }

    try std.testing.expectEqual(peers.len, 1);
    try std.testing.expectEqualSlices(u8, &peers[0].public_key.toBytes(), &kp.public_key.toBytes());
}

test "validateKey rejects unpadded 44-char, oversized, and malformed base64" {
    var key_b64: [44]u8 = @splat(0xCC);
    var pk: [32]u8 = @splat(0xDD);

    const unpadded_44: [44]u8 = @splat('A');
    const double_pad_44 = @as([42]u8, @splat('A')) ++ "==".*;
    const oversized_200: [200]u8 = @splat('A');
    const oversized_300: [300]u8 = @splat('A');
    const bad_chars = [_]u8{'!'} ++ @as([42]u8, @splat('A')) ++ [_]u8{'='};

    // 44 unpadded chars decode to 33 bytes — previously overflowed pk by 1 byte
    try std.testing.expect(validateKey(&unpadded_44, &key_b64, &pk) != null);
    // 44 double-padded chars decode to 31 bytes
    try std.testing.expect(validateKey(&double_pad_44, &key_b64, &pk) != null);
    // Oversized base64 string (200 chars)
    try std.testing.expect(validateKey(&oversized_200, &key_b64, &pk) != null);
    // Malformed base64 characters with valid length and padding
    try std.testing.expect(validateKey(&bad_chars, &key_b64, &pk) != null);
    // Outputs must remain unmodified on failure
    try std.testing.expect(std.mem.allEqual(u8, &key_b64, 0xCC));
    try std.testing.expect(std.mem.allEqual(u8, &pk, 0xDD));

    // Also test oversized/unpadded .pub files on disk
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    const bad_files = [_]struct { name: []const u8, data: []const u8 }{
        .{ .name = "unpadded.pub", .data = &unpadded_44 },
        .{ .name = "oversized.pub", .data = &oversized_200 },
        .{ .name = "huge.pub", .data = &oversized_300 },
        .{ .name = "malformed.pub", .data = &bad_chars },
    };
    for (bad_files) |bf| {
        try tmp_dir.dir.writeFile(zio(), .{ .sub_path = bf.name, .data = bf.data });
        const full = try std.fs.path.join(allocator, &.{ tmp_path, bf.name });
        defer allocator.free(full);
        try std.testing.expect(validateKey(full, &key_b64, &pk) != null);
    }

    // Valid key succeeds (including keys whose standard Base64 encoding starts with '/',
    // which std.fs.path.isAbsolute() would otherwise classify as a POSIX path).
    const kp = Keys.generate();
    var valid_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&valid_b64, &kp.public_key.toBytes());
    try std.testing.expectEqual(@as(?[]const u8, null), validateKey(&valid_b64, &key_b64, &pk));
    try std.testing.expectEqualSlices(u8, &kp.public_key.toBytes(), &pk);

    // Deterministic Ed25519 key whose Base64 starts with '/' (first byte >= 0xFC)
    var slash_seed: [32]u8 = @splat(0);
    var slash_kp: std.crypto.sign.Ed25519.KeyPair = undefined;
    var slash_b64: [44]u8 = undefined;
    var seed_idx: u32 = 0;
    while (true) : (seed_idx += 1) {
        std.mem.writeInt(u32, slash_seed[0..4], seed_idx, .little);
        slash_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(slash_seed) catch continue;
        _ = std.base64.standard.Encoder.encode(&slash_b64, &slash_kp.public_key.toBytes());
        if (slash_b64[0] == '/') break;
    }
    try std.testing.expectEqual(@as(?[]const u8, null), validateKey(&slash_b64, &key_b64, &pk));
    try std.testing.expectEqualSlices(u8, &slash_kp.public_key.toBytes(), &pk);
}

test "loadAuthorizedKeys and loadTrustedOrgs safely skip adversarial base64 files" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    try tmp_dir.dir.createDirPath(zio(), "authorized_keys");
    try tmp_dir.dir.createDirPath(zio(), "trusted_orgs");

    const peer_kp = Keys.generate();
    var peer_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&peer_b64, &peer_kp.public_key.toBytes());

    const org_kp = Keys.generate();
    var org_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&org_b64, &org_kp.public_key.toBytes());

    const unpadded_44: [44]u8 = @splat('A');
    const double_pad_44 = @as([42]u8, @splat('A')) ++ "==".*;
    const oversized_200: [200]u8 = @splat('A');
    const oversized_300: [300]u8 = @splat('A');
    const bad_chars = [_]u8{'!'} ++ @as([42]u8, @splat('A')) ++ [_]u8{'='};

    // Valid files alongside adversarial unpadded-44, double-padded-44, oversized, and malformed files
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "authorized_keys/good.pub", .data = &peer_b64 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "authorized_keys/unpadded.pub", .data = &unpadded_44 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "authorized_keys/shortpad.pub", .data = &double_pad_44 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "authorized_keys/oversized.pub", .data = &oversized_200 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "authorized_keys/huge.pub", .data = &oversized_300 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "authorized_keys/badchars.pub", .data = &bad_chars });

    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "trusted_orgs/good.org", .data = &org_b64 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "trusted_orgs/unpadded.org", .data = &unpadded_44 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "trusted_orgs/shortpad.org", .data = &double_pad_44 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "trusted_orgs/oversized.org", .data = &oversized_200 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "trusted_orgs/huge.org", .data = &oversized_300 });
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "trusted_orgs/badchars.org", .data = &bad_chars });

    const peers = try loadAuthorizedKeys(allocator, tmp_path);
    defer {
        for (peers) |p| allocator.free(p.name);
        allocator.free(peers);
    }
    try std.testing.expectEqual(@as(usize, 1), peers.len);
    try std.testing.expectEqualStrings("good", peers[0].name);
    try std.testing.expectEqualSlices(u8, &peer_kp.public_key.toBytes(), &peers[0].public_key.toBytes());

    const orgs = try loadTrustedOrgs(allocator, tmp_path);
    defer {
        for (orgs) |o| allocator.free(o.name);
        allocator.free(orgs);
    }
    try std.testing.expectEqual(@as(usize, 1), orgs.len);
    try std.testing.expectEqualStrings("good", orgs[0].name);
    try std.testing.expectEqualSlices(u8, &org_kp.public_key.toBytes(), &orgs[0].public_key);
}

test "loadAuthorizedKeys and loadTrustedOrgs load more than 64 entries without truncation" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    const kp = Keys.generate();
    var pk_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&pk_b64, &kp.public_key.toBytes());

    const total: usize = 70;
    for (0..total) |i| {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "entry-{d:0>3}", .{i});
        try addAuthorizedKey(allocator, tmp_path, &pk_b64, name);
        try addTrustedOrg(allocator, tmp_path, &pk_b64, name);
    }

    const peers = try loadAuthorizedKeys(allocator, tmp_path);
    defer {
        for (peers) |p| allocator.free(p.name);
        allocator.free(peers);
    }
    try std.testing.expectEqual(total, peers.len);

    const orgs = try loadTrustedOrgs(allocator, tmp_path);
    defer {
        for (orgs) |o| allocator.free(o.name);
        allocator.free(orgs);
    }
    try std.testing.expectEqual(total, orgs.len);
}
