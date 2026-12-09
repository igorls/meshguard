//! Binary codec for wire protocol messages (v1.0 frozen format).
//!
//! Format: [1B type][payload...]
//!
//! Ping:     [0x60][1B version=1][32B pubkey][8B seq][8B incarnation][1B gossip_count][N × gossip_entry][TLV*]
//! Ack:      [0x62][1B version=1][32B pubkey][8B seq][8B incarnation][1B gossip_count][N × gossip_entry][TLV*]
//! PingReq:  [0x61][1B version=1][32B sender][32B target][8B seq]
//!
//! GossipEntry endpoints: [1B has_ep][1B family: 4/6][16B addr][2B port]
//!
//! Ping/Ack trailing extensions are length-prefixed TLV records in any order:
//!   [1B tlv_type][2B tlv_len LE][value: tlv_len bytes]
//!   - 0x01 (org_cert):   186-byte v1 cert (zero-padded to 314B on decode) or 314-byte v2 cert
//!   - 0x02 (wg_binding): 96-byte signed WireGuard binding ([32B wg_pubkey][64B sig])
//! Unknown TLV types are skipped by advancing `tlv_len` bytes for forward compatibility.

const std = @import("std");
const messages = @import("messages.zig");

const ENDPOINT_SIZE = 1 + 1 + 16 + 2;
const GOSSIP_ENTRY_SIZE = 32 + 1 + 8 + ENDPOINT_SIZE + 1 + 32 + ENDPOINT_SIZE + 1; // 115 bytes
const TLV_HEADER_SIZE: usize = 1 + 2; // [tlv_type: u8][tlv_len: u16 LE]
const ORG_CERT_V1_WIRE_SIZE: usize = 186;
const ORG_CERT_EXTENSION_SIZE = TLV_HEADER_SIZE + messages.ORG_CERT_WIRE_SIZE;
const WG_BINDING_EXTENSION_SIZE = TLV_HEADER_SIZE + messages.WgBinding.WIRE_SIZE;
const PING_HEADER_SIZE = 1 + 1 + 32 + 8 + 8 + 1; // 51 bytes
const PING_REQ_WIRE_SIZE = 1 + 1 + 32 + 32 + 8; // 74 bytes

/// Domain-separation tags for org control message Ed25519 signatures.
pub const ORG_ALIAS_SIGN_DOMAIN = "meshguard-org-alias-v1\x00";
pub const ORG_REVOKE_SIGN_DOMAIN = "meshguard-org-revoke-v1\x00";
pub const ORG_VOUCH_SIGN_DOMAIN = "meshguard-org-vouch-v1\x00";

/// Ping/Ack datagrams stay within this size, below the 1280-byte IPv6
/// minimum MTU once IP and UDP headers are added.
pub const MAX_SWIM_DATAGRAM: usize = 1200;
/// Decoders keep at most this many gossip entries per message.
pub const MAX_DECODED_GOSSIP: usize = 8;

/// How many gossip entries fit next to the given extensions.
pub fn maxGossipEntries(has_org_cert: bool, has_wg_binding: bool) usize {
    const extensions = (if (has_org_cert) ORG_CERT_EXTENSION_SIZE else 0) +
        (if (has_wg_binding) WG_BINDING_EXTENSION_SIZE else 0);
    return @min(MAX_DECODED_GOSSIP, (MAX_SWIM_DATAGRAM - PING_HEADER_SIZE - extensions) / GOSSIP_ENTRY_SIZE);
}

fn extensionsSize(has_org_cert: bool, wg_binding: ?messages.WgBinding) usize {
    return (if (has_org_cert) ORG_CERT_EXTENSION_SIZE else 0) +
        (if (wg_binding != null) WG_BINDING_EXTENSION_SIZE else 0);
}

fn encodeExtensions(buf: []u8, has_org_cert: bool, org_cert: *const [messages.ORG_CERT_WIRE_SIZE]u8, wg_binding: ?messages.WgBinding) usize {
    var pos: usize = 0;
    if (has_org_cert) {
        buf[pos] = @backingInt(messages.SwimExtType.org_cert);
        pos += 1;
        std.mem.writeInt(u16, buf[pos..][0..2], @intCast(messages.ORG_CERT_WIRE_SIZE), .little);
        pos += 2;
        @memcpy(buf[pos..][0..messages.ORG_CERT_WIRE_SIZE], org_cert);
        pos += messages.ORG_CERT_WIRE_SIZE;
    }
    if (wg_binding) |binding| {
        buf[pos] = @backingInt(messages.SwimExtType.wg_binding);
        pos += 1;
        std.mem.writeInt(u16, buf[pos..][0..2], @intCast(messages.WgBinding.WIRE_SIZE), .little);
        pos += 2;
        @memcpy(buf[pos..][0..32], &binding.wg_pubkey);
        pos += 32;
        @memcpy(buf[pos..][0..64], &binding.signature);
        pos += 64;
    }
    return pos;
}

// ─── Encoding ───

/// Encode a Ping message into a buffer. Returns bytes written.
pub fn encodePing(buf: []u8, ping: messages.Ping) !usize {
    const required = PING_HEADER_SIZE + @as(usize, @min(ping.gossip.len, 255)) * GOSSIP_ENTRY_SIZE +
        extensionsSize(ping.has_org_cert, ping.wg_binding);
    if (buf.len < required) return error.BufferTooShort;

    var pos: usize = 0;

    // Type tag + wire version
    buf[pos] = @backingInt(messages.MessageType.ping);
    pos += 1;
    buf[pos] = messages.WIRE_PROTOCOL_VERSION;
    pos += 1;

    // Pubkey
    @memcpy(buf[pos..][0..32], &ping.sender_pubkey);
    pos += 32;

    // Sequence
    std.mem.writeInt(u64, buf[pos..][0..8], ping.seq, .little);
    pos += 8;

    // Incarnation
    std.mem.writeInt(u64, buf[pos..][0..8], ping.incarnation, .little);
    pos += 8;

    // Gossip entries
    const gossip_count: u8 = @intCast(@min(ping.gossip.len, 255));
    buf[pos] = gossip_count;
    pos += 1;

    for (ping.gossip[0..gossip_count]) |entry| {
        pos += try encodeGossipEntry(buf[pos..], entry);
    }

    pos += encodeExtensions(buf[pos..], ping.has_org_cert, &ping.org_cert, ping.wg_binding);
    return pos;
}

/// Encode an Ack message into a buffer. Returns bytes written.
pub fn encodeAck(buf: []u8, ack: messages.Ack) !usize {
    const required = PING_HEADER_SIZE + @as(usize, @min(ack.gossip.len, 255)) * GOSSIP_ENTRY_SIZE +
        extensionsSize(ack.has_org_cert, ack.wg_binding);
    if (buf.len < required) return error.BufferTooShort;

    var pos: usize = 0;

    buf[pos] = @backingInt(messages.MessageType.ack);
    pos += 1;
    buf[pos] = messages.WIRE_PROTOCOL_VERSION;
    pos += 1;

    @memcpy(buf[pos..][0..32], &ack.sender_pubkey);
    pos += 32;

    std.mem.writeInt(u64, buf[pos..][0..8], ack.seq, .little);
    pos += 8;

    // Incarnation
    std.mem.writeInt(u64, buf[pos..][0..8], ack.incarnation, .little);
    pos += 8;

    const gossip_count: u8 = @intCast(@min(ack.gossip.len, 255));
    buf[pos] = gossip_count;
    pos += 1;

    for (ack.gossip[0..gossip_count]) |entry| {
        pos += try encodeGossipEntry(buf[pos..], entry);
    }

    pos += encodeExtensions(buf[pos..], ack.has_org_cert, &ack.org_cert, ack.wg_binding);
    return pos;
}

/// Encode a PingReq message.
pub fn encodePingReq(buf: []u8, req: messages.PingReq) !usize {
    if (buf.len < PING_REQ_WIRE_SIZE) return error.BufferTooShort;

    var pos: usize = 0;

    buf[pos] = @backingInt(messages.MessageType.ping_req);
    pos += 1;
    buf[pos] = messages.WIRE_PROTOCOL_VERSION;
    pos += 1;

    @memcpy(buf[pos..][0..32], &req.sender_pubkey);
    pos += 32;

    @memcpy(buf[pos..][0..32], &req.target_pubkey);
    pos += 32;

    std.mem.writeInt(u64, buf[pos..][0..8], req.seq, .little);
    pos += 8;

    return pos;
}

/// Encode a HolepunchRequest. Returns bytes written.
pub fn encodeHolepunchRequest(buf: []u8, req: messages.HolepunchRequest) !usize {
    if (buf.len < 1 + 32 + 32 + ENDPOINT_SIZE + 16) return error.BufferTooShort;
    var pos: usize = 0;

    buf[pos] = @backingInt(messages.MessageType.holepunch_request);
    pos += 1;

    @memcpy(buf[pos..][0..32], &req.sender_pubkey);
    pos += 32;

    @memcpy(buf[pos..][0..32], &req.target_pubkey);
    pos += 32;

    pos += try encodeEndpoint(buf[pos..], req.public_endpoint);

    @memcpy(buf[pos..][0..16], &req.token);
    pos += 16;

    return pos;
}

/// Encode a HolepunchResponse. Returns bytes written.
pub fn encodeHolepunchResponse(buf: []u8, resp: messages.HolepunchResponse) !usize {
    if (buf.len < 1 + 32 + ENDPOINT_SIZE + 16) return error.BufferTooShort;
    var pos: usize = 0;

    buf[pos] = @backingInt(messages.MessageType.holepunch_response);
    pos += 1;

    @memcpy(buf[pos..][0..32], &resp.sender_pubkey);
    pos += 32;

    pos += try encodeEndpoint(buf[pos..], resp.public_endpoint);

    @memcpy(buf[pos..][0..16], &resp.token_echo);
    pos += 16;

    return pos;
}

// ─── Org Trust Encoding ───

/// Encode an OrgAliasAnnounce message.
/// Wire: [0x41][32B org_pubkey][32B alias][8B lamport][64B signature]
pub fn encodeOrgAliasAnnounce(buf: []u8, msg: messages.OrgAliasAnnounce) !usize {
    const required = 1 + 32 + 32 + 8 + 64;
    if (buf.len < required) return error.BufferTooShort;
    var pos: usize = 0;

    buf[pos] = @backingInt(messages.MessageType.org_alias_announce);
    pos += 1;

    @memcpy(buf[pos..][0..32], &msg.org_pubkey);
    pos += 32;

    @memcpy(buf[pos..][0..32], &msg.alias);
    pos += 32;

    std.mem.writeInt(u64, buf[pos..][0..8], msg.lamport, .little);
    pos += 8;

    @memcpy(buf[pos..][0..64], &msg.signature);
    pos += 64;

    return pos;
}

/// Encode an OrgCertRevoke message.
/// Wire: [0x42][32B org_pubkey][32B node_pubkey][1B reason][8B lamport][64B signature]
pub fn encodeOrgCertRevoke(buf: []u8, msg: messages.OrgCertRevoke) !usize {
    const required = 1 + 32 + 32 + 1 + 8 + 64;
    if (buf.len < required) return error.BufferTooShort;
    var pos: usize = 0;

    buf[pos] = @backingInt(messages.MessageType.org_cert_revoke);
    pos += 1;

    @memcpy(buf[pos..][0..32], &msg.org_pubkey);
    pos += 32;

    @memcpy(buf[pos..][0..32], &msg.node_pubkey);
    pos += 32;

    buf[pos] = msg.reason;
    pos += 1;

    std.mem.writeInt(u64, buf[pos..][0..8], msg.lamport, .little);
    pos += 8;

    @memcpy(buf[pos..][0..64], &msg.signature);
    pos += 64;

    return pos;
}

/// Encode an OrgTrustVouch message.
/// Wire: [0x43][32B org_pubkey][32B vouched_pubkey][8B lamport][64B signature]
pub fn encodeOrgTrustVouch(buf: []u8, msg: messages.OrgTrustVouch) !usize {
    const required = 1 + 32 + 32 + 8 + 64;
    if (buf.len < required) return error.BufferTooShort;
    var pos: usize = 0;

    buf[pos] = @backingInt(messages.MessageType.org_trust_vouch);
    pos += 1;

    @memcpy(buf[pos..][0..32], &msg.org_pubkey);
    pos += 32;

    @memcpy(buf[pos..][0..32], &msg.vouched_pubkey);
    pos += 32;

    std.mem.writeInt(u64, buf[pos..][0..8], msg.lamport, .little);
    pos += 8;

    @memcpy(buf[pos..][0..64], &msg.signature);
    pos += 64;

    return pos;
}

// ─── Canonical signed-payload builders for org control messages ───
//
// These define exactly which bytes the org's Ed25519 signature covers, so that
// both a future signer and the receive-side verifier agree. Layouts match the
// `signature:` comments in messages.zig; the lamport is little-endian to match
// the wire encoding above.

/// OrgAliasAnnounce signed payload: "meshguard-org-alias-v1\0" ‖ alias(32) ‖ lamport(8 LE).
pub fn orgAliasSignedBytes(msg: messages.OrgAliasAnnounce) [ORG_ALIAS_SIGN_DOMAIN.len + 40]u8 {
    var out: [ORG_ALIAS_SIGN_DOMAIN.len + 40]u8 = undefined;
    @memcpy(out[0..ORG_ALIAS_SIGN_DOMAIN.len], ORG_ALIAS_SIGN_DOMAIN);
    @memcpy(out[ORG_ALIAS_SIGN_DOMAIN.len..][0..32], &msg.alias);
    std.mem.writeInt(u64, out[ORG_ALIAS_SIGN_DOMAIN.len + 32 ..][0..8], msg.lamport, .little);
    return out;
}

/// OrgCertRevoke signed payload: "meshguard-org-revoke-v1\0" ‖ node_pubkey(32) ‖ reason(1) ‖ lamport(8 LE).
pub fn orgRevokeSignedBytes(msg: messages.OrgCertRevoke) [ORG_REVOKE_SIGN_DOMAIN.len + 41]u8 {
    var out: [ORG_REVOKE_SIGN_DOMAIN.len + 41]u8 = undefined;
    @memcpy(out[0..ORG_REVOKE_SIGN_DOMAIN.len], ORG_REVOKE_SIGN_DOMAIN);
    @memcpy(out[ORG_REVOKE_SIGN_DOMAIN.len..][0..32], &msg.node_pubkey);
    out[ORG_REVOKE_SIGN_DOMAIN.len + 32] = msg.reason;
    std.mem.writeInt(u64, out[ORG_REVOKE_SIGN_DOMAIN.len + 33 ..][0..8], msg.lamport, .little);
    return out;
}

/// OrgTrustVouch signed payload: "meshguard-org-vouch-v1\0" ‖ vouched_pubkey(32) ‖ lamport(8 LE).
pub fn orgVouchSignedBytes(msg: messages.OrgTrustVouch) [ORG_VOUCH_SIGN_DOMAIN.len + 40]u8 {
    var out: [ORG_VOUCH_SIGN_DOMAIN.len + 40]u8 = undefined;
    @memcpy(out[0..ORG_VOUCH_SIGN_DOMAIN.len], ORG_VOUCH_SIGN_DOMAIN);
    @memcpy(out[ORG_VOUCH_SIGN_DOMAIN.len..][0..32], &msg.vouched_pubkey);
    std.mem.writeInt(u64, out[ORG_VOUCH_SIGN_DOMAIN.len + 32 ..][0..8], msg.lamport, .little);
    return out;
}

fn encodeGossipEntry(buf: []u8, entry: messages.GossipEntry) !usize {
    var pos: usize = 0;

    @memcpy(buf[pos..][0..32], &entry.subject_pubkey);
    pos += 32;

    buf[pos] = @backingInt(entry.event);
    pos += 1;

    std.mem.writeInt(u64, buf[pos..][0..8], entry.lamport, .little);
    pos += 8;

    pos += try encodeEndpoint(buf[pos..], entry.endpoint);

    // WG public key
    if (entry.wg_pubkey) |wg_key| {
        buf[pos] = 1;
        pos += 1;
        @memcpy(buf[pos..][0..32], &wg_key);
        pos += 32;
    } else {
        buf[pos] = 0;
        pos += 1;
        @memset(buf[pos..][0..32], 0);
        pos += 32;
    }

    // Public endpoint (STUN-discovered)
    pos += try encodeEndpoint(buf[pos..], entry.public_endpoint);

    // NAT type
    buf[pos] = @backingInt(entry.nat_type);
    pos += 1;

    return pos;
}

fn encodeEndpoint(buf: []u8, endpoint: ?messages.Endpoint) !usize {
    if (buf.len < ENDPOINT_SIZE) return error.BufferTooShort;
    if (endpoint) |ep| {
        buf[0] = 1;
        if (ep.addr6) |addr6| {
            buf[1] = 6;
            @memcpy(buf[2..][0..16], &addr6);
        } else {
            buf[1] = 4;
            @memset(buf[2..][0..16], 0);
            @memcpy(buf[2..][0..4], &ep.addr);
        }
        std.mem.writeInt(u16, buf[18..][0..2], ep.port, .little);
    } else {
        @memset(buf[0..ENDPOINT_SIZE], 0);
    }
    return ENDPOINT_SIZE;
}

// ─── Decoding ───

pub const DecodeError = error{
    BufferTooShort,
    InvalidMessageType,
    InvalidGossipEvent,
    UnsupportedVersion,
    InvalidExtension,
};

/// Decoded message variant.
pub const DecodedMessage = union(enum) {
    ping: DecodedPing,
    ack: DecodedAck,
    ping_req: messages.PingReq,
    holepunch_request: messages.HolepunchRequest,
    holepunch_response: messages.HolepunchResponse,
    org_alias_announce: messages.OrgAliasAnnounce,
    org_cert_revoke: messages.OrgCertRevoke,
    org_trust_vouch: messages.OrgTrustVouch,
};

/// Decoded Ping with owned gossip slice.
pub const DecodedPing = struct {
    sender_pubkey: [32]u8,
    seq: u64,
    incarnation: u64 = 0,
    gossip_buf: [8]messages.GossipEntry = undefined,
    gossip_count: u8 = 0,
    org_cert: [messages.ORG_CERT_WIRE_SIZE]u8 = std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
    has_org_cert: bool = false,
    wg_binding: ?messages.WgBinding = null,

    pub fn gossip(self: *const DecodedPing) []const messages.GossipEntry {
        return self.gossip_buf[0..self.gossip_count];
    }
};

/// Decoded Ack with owned gossip slice.
pub const DecodedAck = struct {
    sender_pubkey: [32]u8,
    seq: u64,
    incarnation: u64 = 0,
    gossip_buf: [8]messages.GossipEntry = undefined,
    gossip_count: u8 = 0,
    org_cert: [messages.ORG_CERT_WIRE_SIZE]u8 = std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
    has_org_cert: bool = false,
    wg_binding: ?messages.WgBinding = null,

    pub fn gossip(self: *const DecodedAck) []const messages.GossipEntry {
        return self.gossip_buf[0..self.gossip_count];
    }
};

/// Decode a message from a wire buffer.
pub fn decode(data: []const u8) DecodeError!DecodedMessage {
    if (data.len < 1) return error.BufferTooShort;

    const msg_type = std.enums.fromInt(messages.MessageType, data[0]) orelse {
        return error.InvalidMessageType;
    };

    return switch (msg_type) {
        .ping => .{ .ping = try decodePing(data[1..]) },
        .ack => .{ .ack = try decodeAck(data[1..]) },
        .ping_req => .{ .ping_req = try decodePingReq(data[1..]) },
        .holepunch_request => .{ .holepunch_request = try decodeHolepunchRequest(data[1..]) },
        .holepunch_response => .{ .holepunch_response = try decodeHolepunchResponse(data[1..]) },
        .org_alias_announce => .{ .org_alias_announce = try decodeOrgAliasAnnounce(data[1..]) },
        .org_cert_revoke => .{ .org_cert_revoke = try decodeOrgCertRevoke(data[1..]) },
        .org_trust_vouch => .{ .org_trust_vouch = try decodeOrgTrustVouch(data[1..]) },
        else => error.InvalidMessageType,
    };
}

fn decodePing(data: []const u8) DecodeError!DecodedPing {
    if (data.len < 1) return error.BufferTooShort;
    if (data[0] != messages.WIRE_PROTOCOL_VERSION) return error.UnsupportedVersion;
    if (data.len < PING_HEADER_SIZE - 1) return error.BufferTooShort;

    var result = DecodedPing{
        .sender_pubkey = undefined,
        .seq = undefined,
    };

    @memcpy(&result.sender_pubkey, data[1..33]);
    result.seq = std.mem.readInt(u64, data[33..41], .little);
    result.incarnation = std.mem.readInt(u64, data[41..49], .little);

    const gossip_end = try decodeGossipEntries(data, &result.gossip_buf, &result.gossip_count);
    try decodeExtensions(data[gossip_end..], &result.org_cert, &result.has_org_cert, &result.wg_binding);

    return result;
}

fn decodeAck(data: []const u8) DecodeError!DecodedAck {
    if (data.len < 1) return error.BufferTooShort;
    if (data[0] != messages.WIRE_PROTOCOL_VERSION) return error.UnsupportedVersion;
    if (data.len < PING_HEADER_SIZE - 1) return error.BufferTooShort;

    var result = DecodedAck{
        .sender_pubkey = undefined,
        .seq = undefined,
    };

    @memcpy(&result.sender_pubkey, data[1..33]);
    result.seq = std.mem.readInt(u64, data[33..41], .little);
    result.incarnation = std.mem.readInt(u64, data[41..49], .little);

    const gossip_end = try decodeGossipEntries(data, &result.gossip_buf, &result.gossip_count);
    try decodeExtensions(data[gossip_end..], &result.org_cert, &result.has_org_cert, &result.wg_binding);

    return result;
}

/// Decodes up to MAX_DECODED_GOSSIP entries that follow the Ping/Ack header
/// and returns the byte offset immediately after all advertised entries.
fn decodeGossipEntries(
    data: []const u8,
    out: *[MAX_DECODED_GOSSIP]messages.GossipEntry,
    parsed_out: *u8,
) DecodeError!usize {
    const advertised: usize = data[49];
    const gossip_start: usize = PING_HEADER_SIZE - 1;
    const gossip_bytes = advertised * GOSSIP_ENTRY_SIZE;
    if (data.len - gossip_start < gossip_bytes) return error.BufferTooShort;

    const to_decode = @min(advertised, MAX_DECODED_GOSSIP);
    var pos: usize = gossip_start;
    var parsed: u8 = 0;
    for (0..to_decode) |i| {
        out[i] = try decodeGossipEntry(data[pos..]);
        pos += GOSSIP_ENTRY_SIZE;
        parsed += 1;
    }
    parsed_out.* = parsed;
    return gossip_start + gossip_bytes;
}

/// Decodes length-prefixed TLV extensions `[tlv_type: u8][tlv_len: u16 LE][value]`
/// following the gossip entries. Unknown TLV types are skipped cleanly; truncated
/// TLVs or invalid known-extension lengths are rejected cleanly.
fn decodeExtensions(
    trailer: []const u8,
    cert: *[messages.ORG_CERT_WIRE_SIZE]u8,
    has_cert: *bool,
    wg_binding: *?messages.WgBinding,
) DecodeError!void {
    var pos: usize = 0;
    while (pos < trailer.len) {
        if (trailer.len - pos < TLV_HEADER_SIZE) return error.BufferTooShort;
        const ext_type: messages.SwimExtType = @fromBackingInt(@intCast(trailer[pos]));
        const tlv_len: usize = std.mem.readInt(u16, trailer[pos + 1 ..][0..2], .little);
        pos += TLV_HEADER_SIZE;
        if (trailer.len - pos < tlv_len) return error.BufferTooShort;
        const value = trailer[pos..][0..tlv_len];
        pos += tlv_len;

        switch (ext_type) {
            .org_cert => {
                if (tlv_len != ORG_CERT_V1_WIRE_SIZE and tlv_len != messages.ORG_CERT_WIRE_SIZE) {
                    return error.InvalidExtension;
                }
                @memset(cert, 0);
                @memcpy(cert[0..tlv_len], value);
                has_cert.* = true;
            },
            .wg_binding => {
                if (tlv_len != messages.WgBinding.WIRE_SIZE) {
                    return error.InvalidExtension;
                }
                wg_binding.* = .{
                    .wg_pubkey = value[0..32].*,
                    .signature = value[32..96].*,
                };
            },
            _ => {
                // Unknown future TLV extension: skip cleanly.
            },
        }
    }
}

fn decodePingReq(data: []const u8) DecodeError!messages.PingReq {
    if (data.len < 1) return error.BufferTooShort;
    if (data[0] != messages.WIRE_PROTOCOL_VERSION) return error.UnsupportedVersion;
    if (data.len < PING_REQ_WIRE_SIZE - 1) return error.BufferTooShort;

    var result: messages.PingReq = undefined;
    @memcpy(&result.sender_pubkey, data[1..33]);
    @memcpy(&result.target_pubkey, data[33..65]);
    result.seq = std.mem.readInt(u64, data[65..73], .little);

    return result;
}

fn decodeHolepunchRequest(data: []const u8) DecodeError!messages.HolepunchRequest {
    if (data.len < 32 + 32 + ENDPOINT_SIZE + 16) return error.BufferTooShort;

    var result: messages.HolepunchRequest = undefined;
    @memcpy(&result.sender_pubkey, data[0..32]);
    @memcpy(&result.target_pubkey, data[32..64]);
    result.public_endpoint = decodeEndpoint(data[64..][0..ENDPOINT_SIZE]) orelse return error.BufferTooShort;
    @memcpy(&result.token, data[64 + ENDPOINT_SIZE ..][0..16]);

    return result;
}

fn decodeHolepunchResponse(data: []const u8) DecodeError!messages.HolepunchResponse {
    if (data.len < 32 + ENDPOINT_SIZE + 16) return error.BufferTooShort;

    var result: messages.HolepunchResponse = undefined;
    @memcpy(&result.sender_pubkey, data[0..32]);
    result.public_endpoint = decodeEndpoint(data[32..][0..ENDPOINT_SIZE]) orelse return error.BufferTooShort;
    @memcpy(&result.token_echo, data[32 + ENDPOINT_SIZE ..][0..16]);

    return result;
}

fn decodeGossipEntry(data: []const u8) DecodeError!messages.GossipEntry {
    if (data.len < GOSSIP_ENTRY_SIZE) return error.BufferTooShort;

    var entry: messages.GossipEntry = .{
        .subject_pubkey = undefined,
        .event = undefined,
        .lamport = undefined,
        .endpoint = null,
        .wg_pubkey = null,
        .public_endpoint = null,
        .nat_type = .unknown,
    };
    @memcpy(&entry.subject_pubkey, data[0..32]);
    entry.event = std.enums.fromInt(messages.MemberEvent, data[32]) orelse return error.InvalidGossipEvent;
    entry.lamport = std.mem.readInt(u64, data[33..41], .little);

    var pos: usize = 41;
    entry.endpoint = decodeEndpoint(data[pos..][0..ENDPOINT_SIZE]);
    pos += ENDPOINT_SIZE;

    // WG public key
    if (data[pos] == 1) {
        var wg_key: [32]u8 = undefined;
        @memcpy(&wg_key, data[pos + 1 ..][0..32]);
        entry.wg_pubkey = wg_key;
    }
    pos += 1 + 32;

    // Public endpoint
    entry.public_endpoint = decodeEndpoint(data[pos..][0..ENDPOINT_SIZE]);
    pos += ENDPOINT_SIZE;

    // NAT type
    entry.nat_type = std.enums.fromInt(messages.NatType, data[pos]) orelse .unknown;

    return entry;
}

fn decodeEndpoint(data: []const u8) ?messages.Endpoint {
    if (data.len < ENDPOINT_SIZE) return null;
    if (data[0] == 0) return null;
    const port = std.mem.readInt(u16, data[18..][0..2], .little);
    if (data[1] == 6) {
        var addr6: [16]u8 = undefined;
        @memcpy(&addr6, data[2..][0..16]);
        return messages.Endpoint.initV6(addr6, port);
    }
    var addr: [4]u8 = undefined;
    @memcpy(&addr, data[2..][0..4]);
    return messages.Endpoint.initV4(addr, port);
}

fn decodeOrgAliasAnnounce(data: []const u8) DecodeError!messages.OrgAliasAnnounce {
    if (data.len < 32 + 32 + 8 + 64) return error.BufferTooShort;

    var result: messages.OrgAliasAnnounce = undefined;
    @memcpy(&result.org_pubkey, data[0..32]);
    @memcpy(&result.alias, data[32..64]);
    result.lamport = std.mem.readInt(u64, data[64..72], .little);
    @memcpy(&result.signature, data[72..136]);

    return result;
}

fn decodeOrgCertRevoke(data: []const u8) DecodeError!messages.OrgCertRevoke {
    if (data.len < 32 + 32 + 1 + 8 + 64) return error.BufferTooShort;

    var result: messages.OrgCertRevoke = undefined;
    @memcpy(&result.org_pubkey, data[0..32]);
    @memcpy(&result.node_pubkey, data[32..64]);
    result.reason = data[64];
    result.lamport = std.mem.readInt(u64, data[65..73], .little);
    @memcpy(&result.signature, data[73..137]);

    return result;
}

fn decodeOrgTrustVouch(data: []const u8) DecodeError!messages.OrgTrustVouch {
    if (data.len < 32 + 32 + 8 + 64) return error.BufferTooShort;

    var result: messages.OrgTrustVouch = undefined;
    @memcpy(&result.org_pubkey, data[0..32]);
    @memcpy(&result.vouched_pubkey, data[32..64]);
    result.lamport = std.mem.readInt(u64, data[64..72], .little);
    @memcpy(&result.signature, data[72..136]);

    return result;
}

// ─── Tests ───

test "ping roundtrip" {
    const pubkey = @as([32]u8, @splat(0x42));
    const ping = messages.Ping{
        .sender_pubkey = pubkey,
        .seq = 12345,
        .gossip = &.{},
    };

    var buf: [512]u8 = undefined;
    const written = try encodePing(&buf, ping);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .ping => |p| {
            try std.testing.expectEqualSlices(u8, &pubkey, &p.sender_pubkey);
            try std.testing.expectEqual(p.seq, 12345);
            try std.testing.expectEqual(p.gossip_count, 0);
        },
        else => return error.InvalidMessageType,
    }
}

test "ack roundtrip" {
    const pubkey = @as([32]u8, @splat(0xAA));
    const ack = messages.Ack{
        .sender_pubkey = pubkey,
        .seq = 99,
        .gossip = &.{},
    };

    var buf: [512]u8 = undefined;
    const written = try encodeAck(&buf, ack);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .ack => |a| {
            try std.testing.expectEqual(a.seq, 99);
        },
        else => return error.InvalidMessageType,
    }
}

test "ping optional org cert extension roundtrip" {
    const pubkey = @as([32]u8, @splat(0x42));
    const cert = @as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xC7));
    const ping = messages.Ping{
        .sender_pubkey = pubkey,
        .seq = 12345,
        .gossip = &.{},
        .org_cert = cert,
        .has_org_cert = true,
    };

    var buf: [512]u8 = undefined;
    const written = try encodePing(&buf, ping);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .ping => |p| {
            try std.testing.expect(p.has_org_cert);
            try std.testing.expectEqualSlices(u8, &cert, &p.org_cert);
        },
        else => return error.InvalidMessageType,
    }
}

test "ack optional org cert extension roundtrip" {
    const pubkey = @as([32]u8, @splat(0xAA));
    const cert = @as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xAC));
    const ack = messages.Ack{
        .sender_pubkey = pubkey,
        .seq = 99,
        .gossip = &.{},
        .org_cert = cert,
        .has_org_cert = true,
    };

    var buf: [512]u8 = undefined;
    const written = try encodeAck(&buf, ack);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .ack => |a| {
            try std.testing.expect(a.has_org_cert);
            try std.testing.expectEqualSlices(u8, &cert, &a.org_cert);
        },
        else => return error.InvalidMessageType,
    }
}

test "ack accepts 186-byte v1 org cert together with wg_binding TLV" {
    const pubkey = @as([32]u8, @splat(0xAA));
    const legacy_cert = @as([ORG_CERT_V1_WIRE_SIZE]u8, @splat(0xA1));
    const wg_pub = @as([32]u8, @splat(0x5B));
    const wg_sig = @as([64]u8, @splat(0x7C));
    var buf: [PING_HEADER_SIZE + TLV_HEADER_SIZE + ORG_CERT_V1_WIRE_SIZE + WG_BINDING_EXTENSION_SIZE]u8 = undefined;
    var pos: usize = 0;

    buf[pos] = @backingInt(messages.MessageType.ack);
    pos += 1;
    buf[pos] = messages.WIRE_PROTOCOL_VERSION;
    pos += 1;
    @memcpy(buf[pos..][0..32], &pubkey);
    pos += 32;
    std.mem.writeInt(u64, buf[pos..][0..8], 99, .little);
    pos += 8;
    std.mem.writeInt(u64, buf[pos..][0..8], 0, .little);
    pos += 8;
    buf[pos] = 0; // gossip_count
    pos += 1;

    // TLV 1: 186-byte v1 org_cert
    buf[pos] = @backingInt(messages.SwimExtType.org_cert);
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], ORG_CERT_V1_WIRE_SIZE, .little);
    pos += 2;
    @memcpy(buf[pos..][0..legacy_cert.len], &legacy_cert);
    pos += legacy_cert.len;

    // TLV 2: 96-byte wg_binding following the v1 cert
    buf[pos] = @backingInt(messages.SwimExtType.wg_binding);
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], messages.WgBinding.WIRE_SIZE, .little);
    pos += 2;
    @memcpy(buf[pos..][0..32], &wg_pub);
    pos += 32;
    @memcpy(buf[pos..][0..64], &wg_sig);
    pos += 64;

    const decoded = try decode(buf[0..pos]);
    switch (decoded) {
        .ack => |a| {
            try std.testing.expect(a.has_org_cert);
            try std.testing.expectEqualSlices(u8, &legacy_cert, a.org_cert[0..legacy_cert.len]);
            try std.testing.expect(std.mem.allEqual(u8, a.org_cert[legacy_cert.len..], 0));
            try std.testing.expect(a.wg_binding != null);
            try std.testing.expectEqualSlices(u8, &wg_pub, &a.wg_binding.?.wg_pubkey);
            try std.testing.expectEqualSlices(u8, &wg_sig, &a.wg_binding.?.signature);
        },
        else => return error.InvalidMessageType,
    }
}

test "ping with gossip roundtrip" {
    const pubkey = @as([32]u8, @splat(0x01));
    const subject = @as([32]u8, @splat(0x02));

    const gossip = [_]messages.GossipEntry{.{
        .subject_pubkey = subject,
        .event = .alive,
        .lamport = 42,
        .endpoint = .{ .addr = .{ 10, 99, 1, 2 }, .port = 51821 },
    }};

    const ping = messages.Ping{
        .sender_pubkey = pubkey,
        .seq = 7,
        .gossip = &gossip,
    };

    var buf: [512]u8 = undefined;
    const written = try encodePing(&buf, ping);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .ping => |p| {
            try std.testing.expectEqual(p.gossip_count, 1);
            const g = p.gossip();
            try std.testing.expectEqual(g[0].event, .alive);
            try std.testing.expectEqual(g[0].lamport, 42);
            try std.testing.expect(g[0].endpoint != null);
            try std.testing.expectEqual(g[0].endpoint.?.port, 51821);
        },
        else => return error.InvalidMessageType,
    }
}

test "ping with IPv6 gossip endpoint roundtrip" {
    const pubkey = @as([32]u8, @splat(0x01));
    const subject = @as([32]u8, @splat(0x02));
    const addr6 = [16]u8{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

    const gossip = [_]messages.GossipEntry{.{
        .subject_pubkey = subject,
        .event = .alive,
        .lamport = 43,
        .endpoint = messages.Endpoint.initV6(addr6, 51821),
        .public_endpoint = messages.Endpoint.initV6(addr6, 51822),
    }};

    const ping = messages.Ping{
        .sender_pubkey = pubkey,
        .seq = 8,
        .gossip = &gossip,
    };

    var buf: [512]u8 = undefined;
    const written = try encodePing(&buf, ping);
    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .ping => |p| {
            const g = p.gossip();
            try std.testing.expect(g[0].endpoint.?.addr6 != null);
            const decoded_addr6 = g[0].endpoint.?.addr6.?;
            try std.testing.expectEqualSlices(u8, &addr6, &decoded_addr6);
            try std.testing.expectEqual(g[0].public_endpoint.?.port, 51822);
        },
        else => return error.InvalidMessageType,
    }
}

test "ping_req roundtrip" {
    const sender = @as([32]u8, @splat(0x01));
    const target = @as([32]u8, @splat(0x02));

    const req = messages.PingReq{
        .sender_pubkey = sender,
        .target_pubkey = target,
        .seq = 55,
    };

    var buf: [128]u8 = undefined;
    const written = try encodePingReq(&buf, req);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .ping_req => |r| {
            try std.testing.expectEqualSlices(u8, &sender, &r.sender_pubkey);
            try std.testing.expectEqualSlices(u8, &target, &r.target_pubkey);
            try std.testing.expectEqual(r.seq, 55);
        },
        else => return error.InvalidMessageType,
    }
}

test "org alias announce roundtrip" {
    const org_pk = @as([32]u8, @splat(0xAA));
    const alias_name = "acme\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    const sig = @as([64]u8, @splat(0x55));

    const msg = messages.OrgAliasAnnounce{
        .org_pubkey = org_pk,
        .alias = alias_name.*,
        .lamport = 100,
        .signature = sig,
    };

    var buf: [256]u8 = undefined;
    const written = try encodeOrgAliasAnnounce(&buf, msg);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .org_alias_announce => |a| {
            try std.testing.expectEqualSlices(u8, &org_pk, &a.org_pubkey);
            try std.testing.expectEqual(a.lamport, 100);
            try std.testing.expectEqualSlices(u8, a.alias[0..4], "acme");
        },
        else => return error.InvalidMessageType,
    }
}

test "org cert revoke roundtrip" {
    const org_pk = @as([32]u8, @splat(0xBB));
    const node_pk = @as([32]u8, @splat(0xCC));
    const sig = @as([64]u8, @splat(0xDD));

    const msg = messages.OrgCertRevoke{
        .org_pubkey = org_pk,
        .node_pubkey = node_pk,
        .reason = 1, // key_compromised
        .lamport = 42,
        .signature = sig,
    };

    var buf: [256]u8 = undefined;
    const written = try encodeOrgCertRevoke(&buf, msg);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .org_cert_revoke => |r| {
            try std.testing.expectEqualSlices(u8, &org_pk, &r.org_pubkey);
            try std.testing.expectEqualSlices(u8, &node_pk, &r.node_pubkey);
            try std.testing.expectEqual(r.reason, 1);
            try std.testing.expectEqual(r.lamport, 42);
        },
        else => return error.InvalidMessageType,
    }
}

test "org trust vouch roundtrip" {
    const org_pk = @as([32]u8, @splat(0xEE));
    const vouched_pk = @as([32]u8, @splat(0xFF));
    const sig = @as([64]u8, @splat(0x11));

    const msg = messages.OrgTrustVouch{
        .org_pubkey = org_pk,
        .vouched_pubkey = vouched_pk,
        .lamport = 777,
        .signature = sig,
    };

    var buf: [256]u8 = undefined;
    const written = try encodeOrgTrustVouch(&buf, msg);

    // Verify wire size: 1 + 32 + 32 + 8 + 64 = 137
    try std.testing.expectEqual(written, 137);

    const decoded = try decode(buf[0..written]);
    switch (decoded) {
        .org_trust_vouch => |v| {
            try std.testing.expectEqualSlices(u8, &org_pk, &v.org_pubkey);
            try std.testing.expectEqualSlices(u8, &vouched_pk, &v.vouched_pubkey);
            try std.testing.expectEqual(v.lamport, 777);
            try std.testing.expectEqualSlices(u8, &sig, &v.signature);
        },
        else => return error.InvalidMessageType,
    }
}

test "truncated TLV header or payload is rejected cleanly" {
    const pubkey = @as([32]u8, @splat(0x01));
    const ping = messages.Ping{ .sender_pubkey = pubkey, .seq = 7, .gossip = &.{} };

    var buf: [600]u8 = undefined;
    const written = try encodePing(&buf, ping);

    // 1-byte and 2-byte truncated TLV headers
    buf[written] = @backingInt(messages.SwimExtType.org_cert);
    try std.testing.expectError(error.BufferTooShort, decode(buf[0 .. written + 1]));
    buf[written + 1] = 0x10;
    try std.testing.expectError(error.BufferTooShort, decode(buf[0 .. written + 2]));

    // Complete TLV header claiming 16 bytes, but only 4 bytes follow
    buf[written + 2] = 0x00;
    @memset(buf[written + 3 .. written + 7], 0xEE);
    try std.testing.expectError(error.BufferTooShort, decode(buf[0 .. written + 7]));

    // Known org_cert TLV with invalid length (not 186 or 314)
    std.mem.writeInt(u16, buf[written + 1 ..][0..2], 4, .little);
    try std.testing.expectError(error.InvalidExtension, decode(buf[0 .. written + 7]));

    // Known wg_binding TLV with invalid length (not 96)
    buf[written] = @backingInt(messages.SwimExtType.wg_binding);
    std.mem.writeInt(u16, buf[written + 1 ..][0..2], 4, .little);
    try std.testing.expectError(error.InvalidExtension, decode(buf[0 .. written + 7]));

    // Truncated encoded wg_binding (missing last byte)
    const binding_len = try encodePing(&buf, .{
        .sender_pubkey = pubkey,
        .seq = 1,
        .gossip = &.{},
        .wg_binding = .{ .wg_pubkey = @as([32]u8, @splat(2)), .signature = @as([64]u8, @splat(3)) },
    });
    try std.testing.expectError(error.BufferTooShort, decode(buf[0 .. binding_len - 1]));
}

test "v2 cert and wg_binding decode in reversed TLV order" {
    const pubkey = @as([32]u8, @splat(0x42));
    const cert = @as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xC7));
    const binding = messages.WgBinding{
        .wg_pubkey = @as([32]u8, @splat(0x5A)),
        .signature = @as([64]u8, @splat(0xB5)),
    };

    var buf: [600]u8 = undefined;
    var pos = try encodePing(&buf, .{ .sender_pubkey = pubkey, .seq = 42, .gossip = &.{} });

    // Append wg_binding FIRST, then org_cert SECOND (reversed from default encoder order)
    buf[pos] = @backingInt(messages.SwimExtType.wg_binding);
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], messages.WgBinding.WIRE_SIZE, .little);
    pos += 2;
    @memcpy(buf[pos..][0..32], &binding.wg_pubkey);
    pos += 32;
    @memcpy(buf[pos..][0..64], &binding.signature);
    pos += 64;

    buf[pos] = @backingInt(messages.SwimExtType.org_cert);
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], messages.ORG_CERT_WIRE_SIZE, .little);
    pos += 2;
    @memcpy(buf[pos..][0..messages.ORG_CERT_WIRE_SIZE], &cert);
    pos += messages.ORG_CERT_WIRE_SIZE;

    const decoded = (try decode(buf[0..pos])).ping;
    try std.testing.expect(decoded.has_org_cert);
    try std.testing.expectEqualSlices(u8, &cert, &decoded.org_cert);
    try std.testing.expect(decoded.wg_binding != null);
    try std.testing.expectEqualSlices(u8, &binding.wg_pubkey, &decoded.wg_binding.?.wg_pubkey);
    try std.testing.expectEqualSlices(u8, &binding.signature, &decoded.wg_binding.?.signature);
}

test "unknown future TLV extensions are skipped cleanly" {
    const pubkey = @as([32]u8, @splat(0x42));
    const cert = @as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xC7));
    const binding = messages.WgBinding{
        .wg_pubkey = @as([32]u8, @splat(0x5A)),
        .signature = @as([64]u8, @splat(0xB5)),
    };

    var buf: [700]u8 = undefined;
    var pos = try encodePing(&buf, .{ .sender_pubkey = pubkey, .seq = 77, .gossip = &.{} });

    // Unknown TLV 0x7E (length 5) BEFORE known extensions
    buf[pos] = 0x7E;
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], 5, .little);
    pos += 2;
    @memcpy(buf[pos..][0..5], "hello");
    pos += 5;

    // Known org_cert
    buf[pos] = @backingInt(messages.SwimExtType.org_cert);
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], messages.ORG_CERT_WIRE_SIZE, .little);
    pos += 2;
    @memcpy(buf[pos..][0..messages.ORG_CERT_WIRE_SIZE], &cert);
    pos += messages.ORG_CERT_WIRE_SIZE;

    // Unknown TLV 0xFE (length 0) BETWEEN known extensions
    buf[pos] = 0xFE;
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], 0, .little);
    pos += 2;

    // Known wg_binding
    buf[pos] = @backingInt(messages.SwimExtType.wg_binding);
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], messages.WgBinding.WIRE_SIZE, .little);
    pos += 2;
    @memcpy(buf[pos..][0..32], &binding.wg_pubkey);
    pos += 32;
    @memcpy(buf[pos..][0..64], &binding.signature);
    pos += 64;

    // Unknown TLV 0x99 (length 12) AFTER known extensions
    buf[pos] = 0x99;
    pos += 1;
    std.mem.writeInt(u16, buf[pos..][0..2], 12, .little);
    pos += 2;
    @memset(buf[pos..][0..12], 0xAB);
    pos += 12;

    const decoded = (try decode(buf[0..pos])).ping;
    try std.testing.expectEqual(@as(u64, 77), decoded.seq);
    try std.testing.expect(decoded.has_org_cert);
    try std.testing.expectEqualSlices(u8, &cert, &decoded.org_cert);
    try std.testing.expect(decoded.wg_binding != null);
    try std.testing.expectEqualSlices(u8, &binding.wg_pubkey, &decoded.wg_binding.?.wg_pubkey);
    try std.testing.expectEqualSlices(u8, &binding.signature, &decoded.wg_binding.?.signature);
}

test "unsupported SWIM protocol version is rejected cleanly" {
    var buf: [256]u8 = undefined;

    const ping_len = try encodePing(&buf, .{ .sender_pubkey = @as([32]u8, @splat(1)), .seq = 1, .gossip = &.{} });
    for ([_]u8{ 0, 2, 255 }) |bad_ver| {
        buf[1] = bad_ver;
        try std.testing.expectError(error.UnsupportedVersion, decode(buf[0..ping_len]));
    }

    const ack_len = try encodeAck(&buf, .{ .sender_pubkey = @as([32]u8, @splat(2)), .seq = 2, .gossip = &.{} });
    for ([_]u8{ 0, 2, 255 }) |bad_ver| {
        buf[1] = bad_ver;
        try std.testing.expectError(error.UnsupportedVersion, decode(buf[0..ack_len]));
    }

    const req_len = try encodePingReq(&buf, .{
        .sender_pubkey = @as([32]u8, @splat(1)),
        .target_pubkey = @as([32]u8, @splat(2)),
        .seq = 3,
    });
    for ([_]u8{ 0, 2, 255 }) |bad_ver| {
        buf[1] = bad_ver;
        try std.testing.expectError(error.UnsupportedVersion, decode(buf[0..req_len]));
    }
}

test "org control signatures are domain-separated across message types" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x37)));
    const org_pk = kp.public_key.toBytes();
    const shared_32 = @as([32]u8, @splat(0x55));
    const lamport: u64 = 123456;

    const vouch = messages.OrgTrustVouch{
        .org_pubkey = org_pk,
        .vouched_pubkey = shared_32,
        .lamport = lamport,
        .signature = undefined,
    };
    const alias = messages.OrgAliasAnnounce{
        .org_pubkey = org_pk,
        .alias = shared_32,
        .lamport = lamport,
        .signature = undefined,
    };
    const revoke = messages.OrgCertRevoke{
        .org_pubkey = org_pk,
        .node_pubkey = shared_32,
        .reason = 1,
        .lamport = lamport,
        .signature = undefined,
    };

    const vouch_bytes = orgVouchSignedBytes(vouch);
    const alias_bytes = orgAliasSignedBytes(alias);
    const revoke_bytes = orgRevokeSignedBytes(revoke);

    try std.testing.expect(std.mem.startsWith(u8, &vouch_bytes, ORG_VOUCH_SIGN_DOMAIN));
    try std.testing.expect(std.mem.startsWith(u8, &alias_bytes, ORG_ALIAS_SIGN_DOMAIN));
    try std.testing.expect(std.mem.startsWith(u8, &revoke_bytes, ORG_REVOKE_SIGN_DOMAIN));

    const vouch_sig = try kp.sign(&vouch_bytes, null);
    try vouch_sig.verify(&vouch_bytes, kp.public_key);
    try std.testing.expectError(error.SignatureVerificationFailed, vouch_sig.verify(&alias_bytes, kp.public_key));
    try std.testing.expectError(error.SignatureVerificationFailed, vouch_sig.verify(&revoke_bytes, kp.public_key));

    const alias_sig = try kp.sign(&alias_bytes, null);
    try alias_sig.verify(&alias_bytes, kp.public_key);
    try std.testing.expectError(error.SignatureVerificationFailed, alias_sig.verify(&vouch_bytes, kp.public_key));
    try std.testing.expectError(error.SignatureVerificationFailed, alias_sig.verify(&revoke_bytes, kp.public_key));

    const revoke_sig = try kp.sign(&revoke_bytes, null);
    try revoke_sig.verify(&revoke_bytes, kp.public_key);
    try std.testing.expectError(error.SignatureVerificationFailed, revoke_sig.verify(&vouch_bytes, kp.public_key));
    try std.testing.expectError(error.SignatureVerificationFailed, revoke_sig.verify(&alias_bytes, kp.public_key));
}

test "SWIM ping and ack with leading zero pubkey bytes never collide with WireGuard types" {
    var zero_prefix_pk = @as([32]u8, @splat(0xAA));
    zero_prefix_pk[0] = 0x00;
    zero_prefix_pk[1] = 0x00;
    zero_prefix_pk[2] = 0x00;

    var buf: [256]u8 = undefined;
    const ping_len = try encodePing(&buf, .{ .sender_pubkey = zero_prefix_pk, .seq = 1, .gossip = &.{} });
    const ping_le32 = std.mem.readInt(u32, buf[0..4], .little);
    try std.testing.expect(ping_le32 < 1 or ping_le32 > 4);
    try std.testing.expectEqual(@as(u8, 0x60), buf[0]);
    try std.testing.expectEqual(messages.WIRE_PROTOCOL_VERSION, buf[1]);
    _ = try decode(buf[0..ping_len]);

    const ack_len = try encodeAck(&buf, .{ .sender_pubkey = zero_prefix_pk, .seq = 1, .gossip = &.{} });
    const ack_le32 = std.mem.readInt(u32, buf[0..4], .little);
    try std.testing.expect(ack_le32 < 1 or ack_le32 > 4);
    try std.testing.expectEqual(@as(u8, 0x62), buf[0]);
    try std.testing.expectEqual(messages.WIRE_PROTOCOL_VERSION, buf[1]);
    _ = try decode(buf[0..ack_len]);
}

fn testGossipEntry(i: u8) messages.GossipEntry {
    return .{
        .subject_pubkey = @as([32]u8, @splat(i)),
        .event = .alive,
        .lamport = i,
        .endpoint = messages.Endpoint.initV4(.{ 10, 0, 0, i }, 51821),
        .wg_pubkey = @as([32]u8, @splat(i +% 1)),
    };
}

test "ping and ack carry a WireGuard binding with or without a certificate" {
    const binding = messages.WgBinding{ .wg_pubkey = @as([32]u8, @splat(0x5A)), .signature = @as([64]u8, @splat(0xB5)) };
    const cert = @as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xC7));
    const gossip = [_]messages.GossipEntry{testGossipEntry(3)};

    for ([_]bool{ false, true }) |with_cert| {
        var buf: [1500]u8 = undefined;
        const ping_len = try encodePing(&buf, .{
            .sender_pubkey = @as([32]u8, @splat(0x42)),
            .seq = 5,
            .gossip = &gossip,
            .org_cert = if (with_cert) cert else std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
            .has_org_cert = with_cert,
            .wg_binding = binding,
        });
        const ping = (try decode(buf[0..ping_len])).ping;
        try std.testing.expectEqual(with_cert, ping.has_org_cert);
        if (with_cert) try std.testing.expectEqualSlices(u8, &cert, &ping.org_cert);
        try std.testing.expectEqual(@as(u8, 1), ping.gossip_count);
        try std.testing.expectEqualSlices(u8, &binding.wg_pubkey, &ping.wg_binding.?.wg_pubkey);
        try std.testing.expectEqualSlices(u8, &binding.signature, &ping.wg_binding.?.signature);

        const ack_len = try encodeAck(&buf, .{
            .sender_pubkey = @as([32]u8, @splat(0x43)),
            .seq = 6,
            .gossip = &gossip,
            .org_cert = cert,
            .has_org_cert = with_cert,
            .wg_binding = binding,
        });
        const ack = (try decode(buf[0..ack_len])).ack;
        try std.testing.expectEqual(with_cert, ack.has_org_cert);
        try std.testing.expectEqualSlices(u8, &binding.signature, &ack.wg_binding.?.signature);
    }
}

test "packets without a binding decode as before" {
    var buf: [1500]u8 = undefined;
    const len = try encodePing(&buf, .{ .sender_pubkey = @as([32]u8, @splat(1)), .seq = 1, .gossip = &.{} });
    const ping = (try decode(buf[0..len])).ping;
    try std.testing.expect(ping.wg_binding == null);
    try std.testing.expect(!ping.has_org_cert);
}

test "encoded TLV wire layout places org_cert and wg_binding with length prefixes" {
    const cert = @as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xC7));
    var buf: [1500]u8 = undefined;
    const len = try encodePing(&buf, .{
        .sender_pubkey = @as([32]u8, @splat(1)),
        .seq = 1,
        .gossip = &.{},
        .org_cert = cert,
        .has_org_cert = true,
        .wg_binding = .{ .wg_pubkey = @as([32]u8, @splat(2)), .signature = @as([64]u8, @splat(3)) },
    });
    try std.testing.expectEqual(@as(usize, PING_HEADER_SIZE + ORG_CERT_EXTENSION_SIZE + WG_BINDING_EXTENSION_SIZE), len);
    try std.testing.expectEqual(@backingInt(messages.SwimExtType.org_cert), buf[PING_HEADER_SIZE]);
    try std.testing.expectEqual(@as(u16, messages.ORG_CERT_WIRE_SIZE), std.mem.readInt(u16, buf[PING_HEADER_SIZE + 1 ..][0..2], .little));
    try std.testing.expectEqual(@backingInt(messages.SwimExtType.wg_binding), buf[PING_HEADER_SIZE + ORG_CERT_EXTENSION_SIZE]);
    try std.testing.expectEqual(@as(u16, messages.WgBinding.WIRE_SIZE), std.mem.readInt(u16, buf[PING_HEADER_SIZE + ORG_CERT_EXTENSION_SIZE + 1 ..][0..2], .little));
}

test "maximum gossip with every extension stays within the datagram budget" {
    var entries: [MAX_DECODED_GOSSIP]messages.GossipEntry = undefined;
    for (&entries, 0..) |*entry, i| entry.* = testGossipEntry(@intCast(i + 1));

    for ([_]bool{ false, true }) |with_cert| {
        for ([_]bool{ false, true }) |with_binding| {
            const count = maxGossipEntries(with_cert, with_binding);
            var buf: [1500]u8 = undefined;
            const len = try encodePing(&buf, .{
                .sender_pubkey = @as([32]u8, @splat(1)),
                .seq = 1,
                .gossip = entries[0..count],
                .has_org_cert = with_cert,
                .wg_binding = if (with_binding) messages.WgBinding{ .wg_pubkey = @as([32]u8, @splat(2)), .signature = @as([64]u8, @splat(3)) } else null,
            });
            try std.testing.expect(len <= MAX_SWIM_DATAGRAM);
            const ping = (try decode(buf[0..len])).ping;
            try std.testing.expectEqual(@as(u8, @intCast(count)), ping.gossip_count);
            try std.testing.expectEqual(with_binding, ping.wg_binding != null);
        }
    }
    try std.testing.expectEqual(@as(usize, 6), maxGossipEntries(true, true));
}
