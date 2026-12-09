//! Wire protocol message types for meshguard.
//!
//! All messages exchanged between meshguard nodes over the gossip port (51821).
//! Messages are serialized with a minimal binary codec (see codec.zig).

const std = @import("std");

pub const ORG_CERT_WIRE_SIZE: usize = 314;

/// Wire protocol version byte carried immediately after the type tag on SWIM
/// Ping, PingReq, and Ack messages.
pub const WIRE_PROTOCOL_VERSION: u8 = 1;

/// Length-prefixed TLV extension tags appended after gossip entries on SWIM
/// Ping and Ack: `[tlv_type: u8][tlv_len: u16 LE][value: tlv_len bytes]`.
pub const SwimExtType = enum(u8) {
    org_cert = 0x01,
    wg_binding = 0x02,
    _,
};

/// A node's WireGuard key with its own Ed25519 signature over it
/// (see identity/binding.zig). Optional trailer on Ping and Ack.
pub const WgBinding = struct {
    wg_pubkey: [32]u8,
    signature: [64]u8,

    pub const WIRE_SIZE: usize = 32 + 64;
};

/// Message type tag — first byte of every wire message.
pub const MessageType = enum(u8) {
    // ─── SWIM protocol ───
    // Kept disjoint from WireGuard LE32 types (0x01..0x04), STUN (0x00..0x3F),
    // Holepunch ("MGHP" = 0x4D), and other protocol tags (0x10..0x51).
    ping = 0x60,
    ping_req = 0x61,
    ack = 0x62,

    // ─── Handshake ───
    handshake_init = 0x10,
    handshake_resp = 0x11,
    handshake_complete = 0x12,

    // ─── Gossip payloads (piggybacked on SWIM) ───
    member_join = 0x20,
    member_leave = 0x21,
    member_suspect = 0x22,
    member_alive = 0x23,
    member_dead = 0x24,

    // ─── NAT traversal ───
    relay_request = 0x30,
    relay_data = 0x31,
    endpoint_update = 0x32,
    holepunch_request = 0x33,
    holepunch_response = 0x34,

    // ─── Org trust ───
    org_cert_present = 0x40,
    org_alias_announce = 0x41,
    org_cert_revoke = 0x42,
    org_trust_vouch = 0x43,

    _,
};

/// SWIM Ping message.
pub const Ping = struct {
    /// Sender's Ed25519 public key
    sender_pubkey: [32]u8,
    /// Monotonic sequence number
    seq: u64,
    /// Sender's incarnation — a per-process startup epoch (seconds) that
    /// increases every time the node restarts. Lets a peer that already knows
    /// us detect that we RESTARTED (higher incarnation than it has stored) and
    /// re-integrate us, healing the tunnel after a restart. 0 = not advertised.
    incarnation: u64 = 0,
    /// Piggybacked gossip updates
    gossip: []const GossipEntry,
    /// Org certificate extension appended after gossip, if present.
    org_cert: [ORG_CERT_WIRE_SIZE]u8 = std.mem.zeroes([ORG_CERT_WIRE_SIZE]u8),
    /// Whether org_cert contains a valid certificate.
    has_org_cert: bool = false,
    /// Sender's signed WireGuard key, appended after the certificate.
    wg_binding: ?WgBinding = null,
};

/// SWIM Ping-Req: ask another node to probe a target.
pub const PingReq = struct {
    sender_pubkey: [32]u8,
    target_pubkey: [32]u8,
    seq: u64,
};

/// SWIM Ack: response to Ping or Ping-Req.
pub const Ack = struct {
    sender_pubkey: [32]u8,
    seq: u64,
    /// Sender's incarnation (see Ping.incarnation). 0 = not advertised.
    incarnation: u64 = 0,
    gossip: []const GossipEntry,
    /// Org certificate extension appended after gossip, if present.
    org_cert: [ORG_CERT_WIRE_SIZE]u8 = std.mem.zeroes([ORG_CERT_WIRE_SIZE]u8),
    /// Whether org_cert contains a valid certificate.
    has_org_cert: bool = false,
    /// Sender's signed WireGuard key, appended after the certificate.
    wg_binding: ?WgBinding = null,
};

/// Handshake initiation: sent when two nodes first discover each other.
pub const HandshakeInit = struct {
    sender_pubkey: [32]u8,
    nonce: [32]u8,
    signature: [64]u8, // sign(nonce, sender_privkey)
    wg_pubkey: [32]u8, // sender's WireGuard public key
    mesh_ip: [4]u8, // sender's deterministic mesh IP
    wg_port: u16, // sender's WireGuard listen port
    gossip_port: u16, // sender's gossip listen port
    /// Org certificate, zeroes if none
    org_cert: [ORG_CERT_WIRE_SIZE]u8 = std.mem.zeroes([ORG_CERT_WIRE_SIZE]u8),
    /// Whether org_cert contains a valid certificate
    has_org_cert: bool = false,
};

/// Handshake response: sent back if the initiator is authorized.
pub const HandshakeResp = struct {
    sender_pubkey: [32]u8,
    nonce: [32]u8, // responder's nonce
    init_nonce: [32]u8, // echo of initiator's nonce
    signature: [64]u8, // sign(init_nonce ++ nonce, responder_privkey)
    wg_pubkey: [32]u8,
    mesh_ip: [4]u8,
    wg_port: u16,
    gossip_port: u16,
    /// Org certificate, zeroes if none
    org_cert: [ORG_CERT_WIRE_SIZE]u8 = std.mem.zeroes([ORG_CERT_WIRE_SIZE]u8),
    /// Whether org_cert contains a valid certificate
    has_org_cert: bool = false,
};

/// A single gossip entry piggybacked on SWIM messages.
pub const GossipEntry = struct {
    /// The node this entry is about
    subject_pubkey: [32]u8,
    /// What happened to this node
    event: MemberEvent,
    /// Lamport timestamp for crdt-like conflict resolution
    lamport: u64,
    /// Network endpoint (if known)
    endpoint: ?Endpoint,
    /// WireGuard X25519 public key (if known, for join/alive events)
    wg_pubkey: ?[32]u8 = null,
    /// STUN-discovered public endpoint (if known)
    public_endpoint: ?Endpoint = null,
    /// NAT type of this node
    nat_type: NatType = .unknown,
};

/// Membership events propagated via gossip.
pub const MemberEvent = enum(u8) {
    join = 0,
    alive = 1,
    suspect = 2,
    dead = 3,
    leave = 4,
};

/// NAT type classification (shared with STUN client).
pub const NatType = enum(u8) {
    public = 0,
    cone = 1,
    symmetric = 2,
    unknown = 3,
};

/// Network endpoint (IP:port pair).
pub const Endpoint = struct {
    addr: [4]u8 = @splat(0),
    addr6: ?[16]u8 = null,
    port: u16,

    pub fn initV4(addr: [4]u8, port: u16) Endpoint {
        return .{ .addr = addr, .port = port };
    }

    pub fn initV6(addr6: [16]u8, port: u16) Endpoint {
        return .{ .addr6 = addr6, .port = port };
    }

    pub fn isIpv6(self: Endpoint) bool {
        return self.addr6 != null;
    }

    pub fn format(self: Endpoint, buf: []u8) []const u8 {
        const result = if (self.addr6) |a6|
            std.fmt.bufPrint(buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}]:{d}", .{
                a6[0],     a6[1], a6[2],  a6[3],  a6[4],  a6[5],  a6[6],  a6[7],
                a6[8],     a6[9], a6[10], a6[11], a6[12], a6[13], a6[14], a6[15],
                self.port,
            })
        else
            std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}:{d}", .{
                self.addr[0], self.addr[1], self.addr[2], self.addr[3], self.port,
            });
        return result catch "?";
    }

    pub fn eql(a: Endpoint, b: Endpoint) bool {
        if (a.port != b.port) return false;
        if (a.addr6) |a6| {
            if (b.addr6) |b6| return std.mem.eql(u8, &a6, &b6);
            return false;
        }
        return b.addr6 == null and std.mem.eql(u8, &a.addr, &b.addr);
    }
};

/// Relay request: ask a public-IP node to relay traffic.
pub const RelayRequest = struct {
    sender_pubkey: [32]u8,
    target_pubkey: [32]u8,
};

/// Relay data: opaque WireGuard/Noise packet forwarded by identity metadata.
pub const RelayData = struct {
    sender_pubkey: [32]u8,
    target_pubkey: [32]u8,
    payload: []const u8,
};

/// Endpoint update: broadcast when a node's external IP changes.
pub const EndpointUpdate = struct {
    sender_pubkey: [32]u8,
    new_endpoint: Endpoint,
    signature: [64]u8, // sign(endpoint, sender_privkey)
};

/// Holepunch request: sent through a rendezvous peer to coordinate UDP hole punching.
pub const HolepunchRequest = struct {
    sender_pubkey: [32]u8,
    target_pubkey: [32]u8,
    public_endpoint: Endpoint,
    token: [16]u8, // random nonce for verification
};

/// Holepunch response: sent back through the rendezvous peer.
pub const HolepunchResponse = struct {
    sender_pubkey: [32]u8,
    public_endpoint: Endpoint,
    token_echo: [16]u8, // echo of request's token
};

// ─── Org trust messages ───

/// Org alias announcement — propagated via gossip.
/// Allows orgs to claim human-readable *.name.mesh domains.
pub const OrgAliasAnnounce = struct {
    org_pubkey: [32]u8,
    alias: [32]u8, // e.g. "acme", null-padded
    lamport: u64, // conflict resolution (earliest wins)
    signature: [64]u8, // sign("meshguard-org-alias-v1\0" ‖ alias ‖ lamport, org_privkey)
};

/// Org certificate revocation — broadcast to invalidate a node cert.
pub const OrgCertRevoke = struct {
    org_pubkey: [32]u8,
    node_pubkey: [32]u8,
    reason: u8, // 0=unspecified, 1=key_compromised, 2=admin_removed
    lamport: u64,
    signature: [64]u8, // sign("meshguard-org-revoke-v1\0" ‖ node_pubkey ‖ reason ‖ lamport, org_privkey)
};

/// Org trust vouch — org admin vouches for an external standalone node.
/// Propagated via gossip. All nodes trusting this org will auto-accept
/// the vouched node without individual key exchange.
pub const OrgTrustVouch = struct {
    org_pubkey: [32]u8,
    vouched_pubkey: [32]u8, // external node being vouched for
    lamport: u64,
    signature: [64]u8, // sign("meshguard-org-vouch-v1\0" ‖ vouched_pubkey ‖ lamport, org_privkey)
};

test "message type values" {
    try std.testing.expectEqual(@as(u8, 1), WIRE_PROTOCOL_VERSION);
    try std.testing.expectEqual(@as(u8, 0x01), @backingInt(SwimExtType.org_cert));
    try std.testing.expectEqual(@as(u8, 0x02), @backingInt(SwimExtType.wg_binding));
    try std.testing.expectEqual(@as(u8, 0x60), @backingInt(MessageType.ping));
    try std.testing.expectEqual(@as(u8, 0x61), @backingInt(MessageType.ping_req));
    try std.testing.expectEqual(@as(u8, 0x62), @backingInt(MessageType.ack));
    try std.testing.expectEqual(@as(u8, 0x10), @backingInt(MessageType.handshake_init));
    try std.testing.expectEqual(@as(u8, 0x30), @backingInt(MessageType.relay_request));
    try std.testing.expectEqual(@as(u8, 0x31), @backingInt(MessageType.relay_data));
    try std.testing.expectEqual(@as(u8, 0x33), @backingInt(MessageType.holepunch_request));
    try std.testing.expectEqual(@as(u8, 0x34), @backingInt(MessageType.holepunch_response));
    try std.testing.expectEqual(@as(u8, 0x43), @backingInt(MessageType.org_trust_vouch));
}
