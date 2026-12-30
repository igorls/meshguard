//! SWIM protocol implementation for meshguard.
//!
//! Single-threaded, poll-based gossip loop:
//!   1. Pick random alive peer → send PING
//!   2. Process received messages (PING/ACK/PING-REQ)
//!   3. Check pending pings for timeouts → escalate to PING-REQ
//!   4. Expire suspected peers → mark DEAD
//!   5. Piggyback gossip entries on outgoing messages

const std = @import("std");
const builtin = @import("builtin");
const Membership = @import("membership.zig");
const messages = @import("../protocol/messages.zig");
const codec = @import("../protocol/codec.zig");
const keys = @import("../identity/keys.zig");
const Org = @import("../identity/org.zig");
const Binding = @import("../identity/binding.zig");
const RelayCore = @import("../relay/core.zig");
const AppStatus = @import("../protocol/app_status.zig");
const Udp = @import("../net/udp.zig");
const is_linux = builtin.target.os.tag == .linux;
const is_windows = builtin.target.os.tag == .windows;
const BatchUdp = if (is_linux) @import("../net/batch_udp.zig") else struct {};
const Holepuncher = @import("../nat/holepunch.zig").Holepuncher;
const Relay = @import("../nat/relay.zig");
const atomic64 = @import("../atomic64.zig");
const log = std.log.scoped(.swim);

/// Periodic SWIM timer/expiry sweeps run at most once per 50 ms so high-rate
/// relay wakeups do not re-run timeouts/expiry/seed scans on every packet.
const TIMER_SWEEP_INTERVAL_NS: i128 = 50 * std.time.ns_per_ms;
/// Upper bound on datagrams drained in a single tickWithTimeout call so floods
/// cannot starve control commands or periodic expiry/reloads.
const MAX_DRAIN_PER_TICK: usize = 512;

// Max amount a single (possibly forged, unauthenticated) gossip entry may advance
// our Lamport clock. Prevents a maxInt(u64) entry from rocketing the clock to the
// ceiling (which breaks ordering and would overflow later increments); ~1B is far
// beyond any legitimate peer's lead.
const LAMPORT_MAX_REMOTE_JUMP: u64 = 1 << 30;

fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn nowNs() i128 {
    return @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
}

/// Per-process incarnation: wall-clock NANOSECONDS captured at startup.
/// Increases on every restart, so a peer that already knows us can tell we
/// RESTARTED (incarnation higher than it has stored) and re-integrate us — this
/// heals a WireGuard tunnel after one side restarts (the survivor otherwise
/// treats the rejoiner as already-known and never re-advertises itself).
///
/// Nanosecond resolution avoids two restarts inside the same second colliding.
/// CAVEAT: this is the REAL clock, so a large backwards wall-clock step (NTP or
/// manual set) between two restarts could leave the newer incarnation below the
/// stored one and miss the restart until the clock passes it again. Acceptable
/// for restart healing; a persisted monotonic counter would be fully robust.
fn incarnationNow() u64 {
    return @intCast(std.Io.Timestamp.now(zio(), .real).toNanoseconds());
}

// Max clock skew we tolerate when validating a peer's incarnation (its startup
// wall-clock, ns). An incarnation beyond our own clock by more than this is forged
// (a node cannot have started in the future); rejecting it bounds how far a spoofed
// value can advance our stored incarnation, so it can never be pushed to the u64
// ceiling nor ahead of a genuine future restart's (later) startup time.
const INCARNATION_SKEW_NS: u64 = 300 * std.time.ns_per_s; // 5 minutes

// Minimum time between two accepted restarts (incarnation bumps) of one peer.
// Ping/ack are not origin-authenticated and an accepted bump tears the peer's
// tunnel down and rebuilds it, so without this a spoofer could repeat the
// teardown at line rate. A genuine restart inside the window is picked up by
// the first ping after it.
const INCARNATION_BUMP_COOLDOWN_NS: i128 = 60 * std.time.ns_per_s;

// Org-scoped vouches kept in memory. Revocations and trust lists grow dynamically.
const MAX_VOUCHES: usize = 1024;
// Bounded direct-mapped cache of Blake3 digests of cryptographically verified
// org wire certificates. Serves as an O(1) fallback for --opaque v1 certs or
// callers without a RelayCore Claim (v2 opaque clients are also cached on
// RelayCore.Claim and mesh peers on Membership.Peer). Only populated after
// trust, revocation, expiry, and Ed25519 verification succeed, so forged cert
// floods never allocate or pollute it.
const VERIFIED_CERT_CACHE_SIZE: usize = 1024;
// A full table is an operator-visible error. The test runner fails any test
// that logs an error, so tests exercising the full-table paths log a warning.
const tableFullLog = if (builtin.is_test) log.warn else log.err;

pub const SwimConfig = struct {
    gossip_port: u16 = 51821,
    gossip_interval_ms: u32 = 5000, // 5s — reasonable for WAN
    ping_timeout_ms: u32 = 3000, // 3s — generous for WAN
    ping_req_count: u32 = 3,
    max_gossip_per_message: u32 = 8,
    max_gossip_broadcasts: u32 = 6, // how many times to broadcast each gossip entry
    // How often to re-advertise our own identity + wg_pubkey into gossip so a peer
    // that missed the one-shot registration-time advertisement still learns our WG
    // key (issue #114). 0 disables. Default 5s.
    self_readvertise_interval_ms: u32 = 5000,
    // How often retained org revocations are re-sent, once each, so peers that
    // missed the original broadcast learn them. 0 disables.
    org_revoke_readvertise_interval_ms: u32 = 300_000,
    // Budget for answers (ACKs) to incoming pings, separate from the send
    // budget for our own discovery traffic, so many clients pinging a relay
    // cannot starve its discovery or each other's liveness.
    reply_pps: u32 = 5000,
    reply_burst: u32 = 1000,
};

/// Runs on the event loop after `reload_requested` is set (SIGHUP, control
/// RELOAD): the daemon re-reads its trust files and calls `replaceTrust`.
pub const ReloadHook = struct {
    ctx: *anyopaque,
    run: *const fn (ctx: *anyopaque, swim: *SwimProtocol) void,
};

/// Callback interface for SWIM events (e.g. WireGuard peer management).
pub const EventHandler = struct {
    ctx: *anyopaque,
    onPeerJoin: *const fn (ctx: *anyopaque, peer: *const Membership.Peer) void,
    onPeerDead: *const fn (ctx: *anyopaque, pubkey: [32]u8) void,
    onPeerPunched: ?*const fn (ctx: *anyopaque, peer: *const Membership.Peer, endpoint: messages.Endpoint) void = null,
    onAppMessage: ?*const fn (ctx: *anyopaque, data: []const u8) void = null,
    onWgPacket: ?*const fn (ctx: *anyopaque, data: []const u8, addr: [4]u8, port: u16) void = null,
    onRelayWgPacket: ?*const fn (ctx: *anyopaque, data: []const u8, sender_pubkey: [32]u8, relay_endpoint: messages.Endpoint) void = null,
    /// A relay's 0x51 delivery status for a frame we sent (see protocol/app_status.zig).
    onAppStatus: ?*const fn (ctx: *anyopaque, data: []const u8, sender_endpoint: messages.Endpoint) void = null,
    /// Query whether a live WireGuard session currently exists for `wg_pubkey`.
    /// Used as an origin-authentication signal for restart detection (S2): SWIM
    /// ping/ack are not origin-authenticated, but holding a live tunnel proves the
    /// peer possesses its WG private key, which a spoofer cannot forge. Returns
    /// false when liveness is unknown (kernel WG / gossip-only / no device).
    hasActiveTunnel: ?*const fn (ctx: *anyopaque, wg_pubkey: [32]u8) bool = null,
    /// Re-initiate a WG handshake to a peer we still hold a (stale) session for,
    /// used by the S2 restart-heal path. The implementation must only act when it is
    /// the deterministic tie-break initiator toward the peer (to avoid a
    /// simultaneous-init race), and it is a handshake refresh — never a teardown.
    reinitiateHandshake: ?*const fn (ctx: *anyopaque, peer: *const Membership.Peer) void = null,
};

/// Gossip entry with broadcast remaining counter.
const GossipSlot = struct {
    entry: messages.GossipEntry,
    remaining: u32, // broadcasts remaining before expiry
};

const OrgControlSlot = struct {
    data: [Org.ORG_REVOKE_WIRE_SIZE]u8,
    len: u16,
    remaining: u32,
    next_peer_index: usize,
};
const MAX_ORG_CONTROL_QUEUE: usize = Org.MAX_ORG_REVOKES;

const OrgRevokedNode = struct {
    org_pubkey: [32]u8,
    node_pubkey: [32]u8,
};

/// Pending ping tracking.
const PendingPing = struct {
    target_pubkey: [32]u8,
    target_endpoint: messages.Endpoint,
    seq: u64,
    sent_at_ns: i128,
    escalated: bool, // whether we've already sent ping-req
    candidate_probe: bool, // unauthenticated candidate probes never PING-REQ
};

/// Pending indirect ping request tracking (when acting as a SWIM relay for another peer)
const PendingPingReq = struct {
    requester_pubkey: [32]u8,
    requester_endpoint: messages.Endpoint,
    target_pubkey: [32]u8,
    req_seq: u64,
    forwarded_seq: u64,
    sent_at_ns: i128,
};

/// Hard ceiling on SWIM control-plane send rate (packets/sec). Legitimate
/// gossip needs only a handful of pps even in a large mesh; this is generous
/// headroom while still bounding any flood to a level a router shrugs off.
const SEND_RATE_PPS: f64 = 500.0;
/// Token-bucket capacity (allowed short burst above the sustained rate).
const SEND_BURST: f64 = 100.0;
// Bounded quarantine for unproven gossip hints. A sustained fake-candidate flood
// can starve honest hints until SWIM re-gossips them, but the fixed cap is the
// security boundary that prevents one packet from buying unbounded probe work.
const MAX_CANDIDATE_PEERS: usize = 64;
const CANDIDATE_PROBE_INTERVAL_NS: i128 = 1_000_000_000;
const CANDIDATE_TTL_NS: i128 = 30_000_000_000;
const CANDIDATE_MAX_PROBES: u8 = 3;

const CandidatePeer = struct {
    pubkey: [32]u8,
    endpoint: messages.Endpoint,
    first_seen_ns: i128,
    last_probe_ns: i128 = 0,
    probe_count: u8 = 0,
};

/// How a node treats sealed frames (`0x50`, `0x31`) addressed to others.
pub const Forwarding = enum {
    /// Deliver frames addressed to us; forward nothing (mobile contexts).
    none,
    /// Forward for senders proven to the relay core, and otherwise only when
    /// the frame arrives from the endpoint we know for its sender.
    endpoint_match,
    /// Forward only for senders proven to the relay core (`--relay`).
    authenticated,
};

/// SWIM protocol state machine with event loop.
pub const SwimProtocol = struct {
    config: SwimConfig,
    membership: *Membership.MembershipTable,
    seq: u64,
    our_pubkey: [32]u8,
    our_wg_pubkey: [32]u8,
    our_mesh_ip: [4]u8,
    our_mesh_ip6: [16]u8,
    our_wg_port: u16,
    /// Our startup incarnation (see incarnationNow). Advertised in every
    /// ping/ack so peers can detect our restarts.
    our_incarnation: u64,
    socket: Udp.UdpSocket,
    handler: ?EventHandler,
    running: std.atomic.Value(bool),

    // NAT traversal state
    our_public_endpoint: ?messages.Endpoint = null,
    our_nat_type: messages.NatType = .unknown,
    stun_refresh_counter: u32 = 0,

    // Ping rate limiting
    last_ping_sent_ns: i128 = 0,
    /// Last periodic SWIM timer sweep timestamp (throttled to TIMER_SWEEP_INTERVAL_NS).
    last_timer_sweep_ns: i128 = 0,
    /// Active Linux recvmmsg/sendmmsg batch context during `drainSocketBatch`.
    active_batch_io: if (is_linux) ?*BatchUdp.RelayBatchIo else void = if (is_linux) null else {},
    /// True once an event loop (`tickWithTimeout` / `tickTimersOnly`) is driving
    /// this instance; direct synchronous unit tests keep `false`.
    event_loop_active: bool = false,
    /// True once `relay_core.setWakeupTarget` has been configured from `self.socket`.
    relay_wake_configured: bool = false,

    // Handshake-retransmit rate limiting (re-initiate stalled/rejoining peers)
    last_handshake_retransmit_ns: i128 = 0,
    last_self_readvertise_ns: i128 = 0,
    // Only the userspace WG data plane needs SWIM to re-drive handshakes; the
    // kernel WireGuard module retransmits its own (via keepalive), so enabling
    // this in kernel/gossip-only modes would just churn peers + spam logs.
    // Set true by the daemon only in userspace-TUN mode.
    retransmit_handshakes: bool = false,

    // Configured seed endpoints for initial discovery and periodic reconnection
    seeds: [16]messages.Endpoint = std.mem.zeroes([16]messages.Endpoint),
    seed_count: usize = 0,
    last_seed_ping_ns: i128 = 0,

    // Pending pings awaiting ACK
    pending: [16]PendingPing = std.mem.zeroes([16]PendingPing),
    pending_count: usize = 0,

    // Pending indirect ping requests forwarded for other peers
    pending_reqs: [16]PendingPingReq = std.mem.zeroes([16]PendingPingReq),
    pending_req_count: usize = 0,

    // Gossip queue with broadcast counters
    gossip_queue: [32]GossipSlot = std.mem.zeroes([32]GossipSlot),
    gossip_count: usize = 0,

    // Signed org control messages queued for best-effort broadcast to peers.
    org_control_queue: [MAX_ORG_CONTROL_QUEUE]OrgControlSlot = std.mem.zeroes([MAX_ORG_CONTROL_QUEUE]OrgControlSlot),
    org_control_count: usize = 0,

    // Verified/signed revocations retained dynamically for periodic re-broadcast.
    org_revokes: std.ArrayList(messages.OrgCertRevoke) = .empty,
    last_org_revoke_readvertise_ns: i128 = 0,
    // Where the next re-advertisement round starts in `org_revokes`.
    org_revoke_readvertise_cursor: usize = 0,

    // Unauthenticated gossip endpoint hints. These are never exposed as members,
    // never re-gossiped, and only exist to trigger bounded direct certificate probes.
    candidate_peers: [MAX_CANDIDATE_PEERS]CandidatePeer = std.mem.zeroes([MAX_CANDIDATE_PEERS]CandidatePeer),
    candidate_count: usize = 0,

    // Snapshot buffer for encoding (avoids use-after-free on gossip_queue drain)
    gossip_snap: [8]messages.GossipEntry = std.mem.zeroes([8]messages.GossipEntry),

    // Hole punching coordinator
    holepuncher: Holepuncher = .{},
    relay_limiter: Relay.IdentityRateLimiter = .{},
    last_punch_check_ns: i128 = 0,
    last_gossip_ns: i128 = 0,

    // Trust: authorized peer pubkeys (Ed25519), dynamically sized (no 64-key cap)
    authorized_keys: std.ArrayList([32]u8) = .empty,
    enforce_trust: bool = false,

    // Org trust: trusted org pubkeys, dynamically sized (no 16-org cap)
    trusted_orgs: std.ArrayList([32]u8) = .empty,

    // Org alias registry: org_pubkey → alias (in-memory, populated via gossip)
    alias_org_pubkeys: [16][32]u8 = std.mem.zeroes([16][32]u8),
    alias_names: [16][32]u8 = std.mem.zeroes([16][32]u8),
    alias_lamports: [16]u64 = std.mem.zeroes([16]u64),
    alias_count: usize = 0,

    // Org-scoped revoked node pubkeys (propagated via gossip or loaded from disk),
    // dynamically sized so revocations are never silently dropped.
    revoked_nodes: std.ArrayList(OrgRevokedNode) = .empty,
    // A revocation that could not be stored on allocation failure while it is
    // applied to current members (see applyOrgRevoke); consulted by orgRevokesNode.
    applying_revoke: ?OrgRevokedNode = null,

    // Vouched external nodes: org admin vouches for standalone nodes (propagated via gossip)
    vouched_org_keys: [MAX_VOUCHES][32]u8 = std.mem.zeroes([MAX_VOUCHES][32]u8),
    vouched_node_keys: [MAX_VOUCHES][32]u8 = std.mem.zeroes([MAX_VOUCHES][32]u8),
    vouched_count: usize = 0,

    // Bounded direct-mapped cache of verified wire-certificate Blake3 digests
    // (lazily allocated to VERIFIED_CERT_CACHE_SIZE slots on first verified cert).
    verified_cert_digests: ?[]?[32]u8 = null,

    // Node's own org certificate (if any, loaded at init)
    our_org_cert: ?[messages.ORG_CERT_WIRE_SIZE]u8 = null,

    // Our own signed WireGuard binding, sent on every ping and ack.
    our_wg_binding: ?messages.WgBinding = null,

    // Forwarding for others. Mobile contexts never forward; daemons install a
    // relay core that authenticates senders (see relay/core.zig).
    forwarding: Forwarding = .none,
    relay_core: ?*RelayCore.RelayCore = null,

    // Opaque relays keep clients (everyone but mesh peers at our seed
    // endpoints) out of membership and gossip: a client learns about the
    // relay and nothing about other clients.
    opaque_relay: bool = false,
    // Answer frames the relay does not forward with a 0x51 delivery status.
    delivery_status: bool = true,
    reply_tokens: f64 = 0,
    last_reply_refill_ns: i128 = 0,
    replies_dropped_ratelimit: u32 = 0,

    // Certificates are accepted this many seconds before issue and after
    // expiry, for clock differences with the issuer.
    cert_skew_s: i64 = Org.DEFAULT_CERT_SKEW_S,

    // Set from a signal handler or the control thread; consumed on the loop.
    reload_requested: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    reload_hook: ?ReloadHook = null,

    // Control-plane send rate limiting (token bucket). A hard ceiling on
    // SWIM/gossip packets/sec so a pathological inbound rate (e.g. a NAT
    // retransmit storm) can never be amplified into a network-melting flood.
    // Tunnel DATA does NOT pass through here — it uses the socket directly via
    // the FFI layer — so egress throughput is unaffected by this cap.
    send_tokens: f64 = SEND_BURST,
    last_token_refill_ns: i128 = 0,

    // Debug counters
    pkts_sent: u32 = 0,
    pkts_recv: u32 = 0,
    raw_recv: u32 = 0,
    tick_count: u32 = 0,
    acks_sent: u32 = 0,
    sends_dropped_ratelimit: u32 = 0,

    // Liveness tracking: timestamp of last received packet (epoch nanoseconds, i64)
    last_recv_ns: atomic64.Value(i64) = atomic64.Value(i64).init(0),

    pub fn init(
        membership: *Membership.MembershipTable,
        socket: Udp.UdpSocket,
        swim_config: SwimConfig,
        our_pubkey: [32]u8,
        our_wg_pubkey: [32]u8,
        our_mesh_ip: [4]u8,
        our_wg_port: u16,
        handler: ?EventHandler,
    ) SwimProtocol {
        return .{
            .config = swim_config,
            .membership = membership,
            .seq = 0,
            .our_pubkey = our_pubkey,
            .our_wg_pubkey = our_wg_pubkey,
            .our_mesh_ip = our_mesh_ip,
            .our_mesh_ip6 = @import("../wireguard/ip.zig").deriveIpv6FromPubkeyBytes(our_pubkey),
            .our_wg_port = our_wg_port,
            .our_incarnation = incarnationNow(),
            .socket = socket,
            .handler = handler,
            .running = std.atomic.Value(bool).init(true),
        };
    }

    /// Release dynamically allocated trust and revocation lists.
    pub fn deinit(self: *SwimProtocol) void {
        const allocator = self.membership.allocator;
        self.authorized_keys.deinit(allocator);
        self.trusted_orgs.deinit(allocator);
        self.org_revokes.deinit(allocator);
        self.revoked_nodes.deinit(allocator);
        if (self.verified_cert_digests) |cache| {
            allocator.free(cache);
            self.verified_cert_digests = null;
        }
    }

    /// Set the STUN-discovered public endpoint and NAT type.
    pub fn setPublicEndpoint(self: *SwimProtocol, endpoint: ?messages.Endpoint, nat_type: messages.NatType) void {
        self.our_public_endpoint = endpoint;
        self.our_nat_type = nat_type;
        self.enqueueSelfGossip();
    }

    /// Add an authorized peer pubkey. Call before run().
    pub fn addAuthorizedKey(self: *SwimProtocol, pubkey: [32]u8) void {
        for (self.authorized_keys.items) |existing| {
            if (std.mem.eql(u8, &existing, &pubkey)) return;
        }
        self.authorized_keys.append(self.membership.allocator, pubkey) catch |err| {
            tableFullLog("failed to store authorized key: {s}", .{@errorName(err)});
        };
    }

    /// Enable trust enforcement (only authorized peers can join).
    pub fn enableTrust(self: *SwimProtocol) void {
        self.enforce_trust = true;
    }

    fn orgRevokesNode(self: *const SwimProtocol, org_pubkey: [32]u8, node_pubkey: [32]u8) bool {
        for (self.revoked_nodes.items) |revoked| {
            if (std.mem.eql(u8, &revoked.org_pubkey, &org_pubkey) and
                std.mem.eql(u8, &revoked.node_pubkey, &node_pubkey))
            {
                return true;
            }
        }
        if (self.applying_revoke) |revoked| {
            return std.mem.eql(u8, &revoked.org_pubkey, &org_pubkey) and
                std.mem.eql(u8, &revoked.node_pubkey, &node_pubkey);
        }
        return false;
    }

    fn wallSeconds() i64 {
        return @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
    }

    fn certExpiryValid(self: *const SwimProtocol, expires_at: i64) bool {
        if (expires_at == 0) return true;
        return wallSeconds() < expires_at +| self.cert_skew_s;
    }

    fn certMetadataAuthorized(self: *const SwimProtocol, pubkey: [32]u8, cert: *const Org.NodeCertificate) bool {
        if (!std.mem.eql(u8, &cert.node_pubkey, &pubkey)) return false;
        if (!self.isOrgAuthorizedPeer(cert.org_pubkey)) return false;
        if (self.orgRevokesNode(cert.org_pubkey, pubkey)) return false;
        if (cert.isDelegated() and self.orgRevokesNode(cert.org_pubkey, cert.issuer_pubkey)) return false;
        if (!cert.isValidAt(wallSeconds(), self.cert_skew_s)) return false;
        return true;
    }

    fn verifiedCertSlot(digest: [32]u8) usize {
        return @as(usize, std.mem.readInt(u16, digest[0..2], .little)) & (VERIFIED_CERT_CACHE_SIZE - 1);
    }

    fn isVerifiedCertDigestCached(self: *const SwimProtocol, pubkey: [32]u8, digest: [32]u8) bool {
        if (self.membership.peers.get(pubkey)) |peer| {
            if (peer.cert_digest) |cached| {
                if (std.mem.eql(u8, &cached, &digest)) return true;
            }
        }
        if (self.relay_core) |core| {
            if (core.hasVerifiedCertDigest(pubkey, digest)) return true;
        }
        if (self.verified_cert_digests) |cache| {
            if (cache[verifiedCertSlot(digest)]) |cached| {
                if (std.mem.eql(u8, &cached, &digest)) return true;
            }
        }
        return false;
    }

    fn cacheVerifiedCertDigest(self: *SwimProtocol, digest: [32]u8) void {
        if (self.verified_cert_digests == null) {
            const cache = self.membership.allocator.alloc(?[32]u8, VERIFIED_CERT_CACHE_SIZE) catch return;
            @memset(cache, null);
            self.verified_cert_digests = cache;
        }
        self.verified_cert_digests.?[verifiedCertSlot(digest)] = digest;
    }

    fn certAuthorizesPeer(self: *const SwimProtocol, pubkey: [32]u8, cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8) bool {
        const cert = Org.NodeCertificate.deserialize(&cert_wire);
        if (!self.certMetadataAuthorized(pubkey, &cert)) return false;
        return Org.verifyCertificate(&cert);
    }

    fn certAuthorizesPeerCachedConst(self: *const SwimProtocol, pubkey: [32]u8, cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8) bool {
        const cert = Org.NodeCertificate.deserialize(&cert_wire);
        if (!self.certMetadataAuthorized(pubkey, &cert)) return false;
        const digest = Org.certDigest(&cert_wire);
        if (self.isVerifiedCertDigestCached(pubkey, digest)) return true;
        return Org.verifyCertificate(&cert);
    }

    fn peerCertAuthorizesLocked(self: *const SwimProtocol, pubkey: [32]u8, peer: Membership.Peer) bool {
        const org_pubkey = peer.org_pubkey orelse return false;
        const expires_at = peer.cert_expires_at orelse return false;
        if (!self.isOrgAuthorizedPeer(org_pubkey)) return false;
        if (!self.certExpiryValid(expires_at)) return false;
        if (self.orgRevokesNode(org_pubkey, pubkey)) return false;
        if (peer.cert_issuer_pubkey) |issuer| {
            if (self.orgRevokesNode(org_pubkey, issuer)) return false;
        }
        return true;
    }

    fn recordedCertAuthorizesPeer(self: *const SwimProtocol, pubkey: [32]u8) bool {
        const peer = self.membership.peers.get(pubkey) orelse return false;
        return self.peerCertAuthorizesLocked(pubkey, peer);
    }

    fn isAuthorizedMemberLocked(self: *const SwimProtocol, pubkey: [32]u8, peer: Membership.Peer) bool {
        if (!self.enforce_trust) return true;
        if (std.mem.eql(u8, &pubkey, &self.our_pubkey)) return true;
        for (self.authorized_keys.items) |key| {
            if (std.mem.eql(u8, &key, &pubkey)) return true;
        }
        if (self.peerCertAuthorizesLocked(pubkey, peer)) return true;
        for (0..self.vouched_count) |i| {
            if (std.mem.eql(u8, &self.vouched_node_keys[i], &pubkey)) {
                if (self.isOrgAuthorizedPeer(self.vouched_org_keys[i]) and
                    !self.orgRevokesNode(self.vouched_org_keys[i], pubkey))
                {
                    return true;
                }
            }
        }
        return false;
    }

    /// Evicts every currently alive or suspected peer that is no longer
    /// authorized under the current trust lists and revocations, marking it
    /// dead and firing `onPeerDead` outside `membership.lock` so tunnel
    /// callbacks cannot deadlock.
    fn evictUnauthorizedPeers(self: *SwimProtocol) void {
        if (!self.enforce_trust) return;
        var batch: [256][32]u8 = undefined;
        while (true) {
            var n: usize = 0;
            {
                self.membership.lock.lockSharedUncancelable(zio());
                defer self.membership.lock.unlockShared(zio());
                var iter = self.membership.peers.iterator();
                while (iter.next()) |member| {
                    const peer = member.value_ptr.*;
                    if (peer.state != .alive and peer.state != .suspected) continue;
                    if (self.isAuthorizedMemberLocked(member.key_ptr.*, peer)) continue;
                    batch[n] = member.key_ptr.*;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            for (batch[0..n]) |key| {
                self.membership.markDead(key);
                if (self.handler) |h| {
                    h.onPeerDead(h.ctx, key);
                }
            }
            if (n < batch.len) break;
        }
    }

    fn revokedOrgGrantAffectsPeer(rev: messages.OrgCertRevoke, pubkey: [32]u8, peer: Membership.Peer) bool {
        if (std.mem.eql(u8, &pubkey, &rev.node_pubkey)) return true;
        const org_pubkey = peer.org_pubkey orelse return false;
        if (!std.mem.eql(u8, &org_pubkey, &rev.org_pubkey)) return false;
        if (peer.cert_issuer_pubkey) |issuer| {
            return std.mem.eql(u8, &issuer, &rev.node_pubkey);
        }
        return false;
    }

    fn bindPeerWgKey(self: *SwimProtocol, pubkey: [32]u8, signed_wg: [32]u8, source: Membership.WgKeySource) void {
        const current = self.membership.peers.get(pubkey) orelse return;
        if (current.wg_pubkey) |existing| {
            if (std.mem.eql(u8, &existing, &signed_wg)) {
                if (self.membership.peers.getPtr(pubkey)) |peer| {
                    if (@backingInt(source) > @backingInt(peer.wg_key_source)) peer.wg_key_source = source;
                }
                return;
            }
            if (self.handler) |h| {
                h.onPeerDead(h.ctx, pubkey);
            }
        }
        if (self.membership.peers.getPtr(pubkey)) |peer| {
            peer.wg_pubkey = signed_wg;
            peer.wg_key_source = source;
            if (self.handler) |h| {
                h.onPeerJoin(h.ctx, peer);
            }
        }
    }

    /// Adopts the WireGuard key a peer signed itself. It replaces a key that
    /// third-party gossip claimed for the peer, never one that a trusted
    /// certificate binds. Verification runs only when the key would change.
    fn recordWgBinding(self: *SwimProtocol, pubkey: [32]u8, binding: messages.WgBinding) void {
        const peer = self.membership.peers.get(pubkey) orelse return;
        if (peer.wg_pubkey) |existing| {
            const same = std.mem.eql(u8, &existing, &binding.wg_pubkey);
            if (same and peer.wg_key_source != .gossip) return;
            if (!same and peer.wg_key_source == .certificate) return;
        }
        if (!Binding.verify(pubkey, binding)) return;
        self.bindPeerWgKey(pubkey, binding.wg_pubkey, .binding);
    }

    fn recordPeerCertificate(self: *SwimProtocol, pubkey: [32]u8, cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8) void {
        _ = self.recordPeerCertificateWithStatus(pubkey, cert_wire, false);
    }

    fn recordPeerCertificateWithStatus(self: *SwimProtocol, pubkey: [32]u8, cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8, already_verified: bool) bool {
        const cert = Org.NodeCertificate.deserialize(&cert_wire);
        if (!self.certMetadataAuthorized(pubkey, &cert)) return false;
        const digest = Org.certDigest(&cert_wire);
        const signed_wg = cert.boundWgPubkey();
        if (self.membership.peers.getPtr(pubkey)) |peer| {
            if (peer.cert_digest) |cached| {
                if (std.mem.eql(u8, &cached, &digest)) {
                    if (signed_wg) |wg| {
                        self.bindPeerWgKey(pubkey, wg, .certificate);
                    }
                    return true;
                }
            }
            if (!already_verified and !self.isVerifiedCertDigestCached(pubkey, digest)) {
                if (!Org.verifyCertificate(&cert)) return false;
            }
            peer.org_pubkey = cert.org_pubkey;
            peer.cert_issuer_pubkey = if (cert.isDelegated()) cert.issuer_pubkey else null;
            peer.org_node_name = cert.node_name;
            peer.cert_expires_at = cert.expires_at;
            peer.cert_digest = digest;
        } else {
            if (!already_verified and !self.isVerifiedCertDigestCached(pubkey, digest)) {
                if (!Org.verifyCertificate(&cert)) return false;
            }
        }
        self.cacheVerifiedCertDigest(digest);
        if (signed_wg) |wg| {
            self.bindPeerWgKey(pubkey, wg, .certificate);
        }
        return true;
    }

    const IncomingAuth = struct {
        authorized: bool,
        cert_verified: bool = false,
    };

    fn authorizeIncomingPeer(self: *SwimProtocol, pubkey: [32]u8, presented_cert: ?[messages.ORG_CERT_WIRE_SIZE]u8) IncomingAuth {
        if (!self.enforce_trust) return .{ .authorized = true };
        if (std.mem.eql(u8, &pubkey, &self.our_pubkey)) return .{ .authorized = true };
        for (self.authorized_keys.items) |key| {
            if (std.mem.eql(u8, &key, &pubkey)) return .{ .authorized = true };
        }
        if (self.recordedCertAuthorizesPeer(pubkey)) return .{ .authorized = true };
        if (presented_cert) |cert_wire| {
            const cert = Org.NodeCertificate.deserialize(&cert_wire);
            if (self.certMetadataAuthorized(pubkey, &cert)) {
                const digest = Org.certDigest(&cert_wire);
                if (self.isVerifiedCertDigestCached(pubkey, digest)) {
                    return .{ .authorized = true, .cert_verified = true };
                }
                if (Org.verifyCertificate(&cert)) {
                    self.cacheVerifiedCertDigest(digest);
                    return .{ .authorized = true, .cert_verified = true };
                }
            }
        }
        for (0..self.vouched_count) |i| {
            if (std.mem.eql(u8, &self.vouched_node_keys[i], &pubkey)) {
                if (self.isOrgAuthorizedPeer(self.vouched_org_keys[i]) and
                    !self.orgRevokesNode(self.vouched_org_keys[i], pubkey))
                {
                    return .{ .authorized = true };
                }
            }
        }
        return .{ .authorized = false };
    }

    /// Check if a pubkey is authorized.
    fn isAuthorizedPeer(self: *const SwimProtocol, pubkey: [32]u8, presented_cert: ?[messages.ORG_CERT_WIRE_SIZE]u8) bool {
        if (!self.enforce_trust) return true;
        // Always allow our own pubkey
        if (std.mem.eql(u8, &pubkey, &self.our_pubkey)) return true;
        // The all-zero "hello" sender is answered minimally by handleMessage
        // before any trust check and is authorized for nothing else.
        // Check authorized set (individual keys)
        for (self.authorized_keys.items) |key| {
            if (std.mem.eql(u8, &key, &pubkey)) return true;
        }
        // Check previously admitted org certificate
        if (self.recordedCertAuthorizesPeer(pubkey)) return true;
        // Check presented org certificate
        if (presented_cert) |cert_wire| {
            if (self.certAuthorizesPeerCachedConst(pubkey, cert_wire)) return true;
        }
        // Check if vouched by a trusted org
        for (0..self.vouched_count) |i| {
            if (std.mem.eql(u8, &self.vouched_node_keys[i], &pubkey)) {
                // Verify the vouching org is trusted
                if (self.isOrgAuthorizedPeer(self.vouched_org_keys[i]) and
                    !self.orgRevokesNode(self.vouched_org_keys[i], pubkey))
                {
                    return true;
                }
            }
        }
        return false;
    }

    /// Admission callback for the relay core.
    pub fn relayAdmission(self: *SwimProtocol) RelayCore.Admission {
        return .{
            .ctx = self,
            .admits = admitsForRelay,
            .trustsOrg = trustsOrgForRelay,
            .orgRevokes = orgRevokesForRelay,
        };
    }

    fn admitsForRelay(ctx: *anyopaque, identity: [32]u8) bool {
        const self: *SwimProtocol = @ptrCast(@alignCast(ctx));
        return self.isAuthorizedPeer(identity, null);
    }

    /// Certificates from these organizations may vouch for WireGuard keys at
    /// the relay core: the same trusted-org list that admits their holders.
    fn trustsOrgForRelay(ctx: *anyopaque, org_pubkey: [32]u8) bool {
        const self: *SwimProtocol = @ptrCast(@alignCast(ctx));
        return self.isOrgAuthorizedPeer(org_pubkey);
    }

    fn orgRevokesForRelay(ctx: *anyopaque, org_pubkey: [32]u8, node: [32]u8) bool {
        const self: *SwimProtocol = @ptrCast(@alignCast(ctx));
        return self.orgRevokesNode(org_pubkey, node);
    }

    fn sendPacketZeroCopy(self: *SwimProtocol, data: []const u8, ep: messages.Endpoint) void {
        if (comptime is_linux) {
            if (self.active_batch_io) |batch| {
                batch.queueZeroCopy(self.socket.fd, data, ep);
                return;
            }
        }
        _ = self.socket.sendToEndpoint(data, ep) catch {};
    }

    fn sendPacketCopy(self: *SwimProtocol, data: []const u8, ep: messages.Endpoint) bool {
        if (comptime is_linux) {
            if (self.active_batch_io) |batch| {
                return batch.queueCopy(self.socket.fd, data, ep);
            }
        }
        _ = self.socket.sendToEndpoint(data, ep) catch return false;
        return true;
    }

    fn resolveSelfWakeEndpoint(socket: Udp.UdpSocket) ?messages.Endpoint {
        const socket_valid = if (comptime is_windows)
            @intFromPtr(socket.fd) != Udp.win.INVALID_SOCKET
        else
            socket.fd >= 0;
        if (!socket_valid or socket.port == 0) return null;

        if (socket.ipv6) {
            var bound = std.mem.zeroes(Udp.SockAddrIn6);
            if (comptime is_linux) {
                var len: u32 = @sizeOf(Udp.SockAddrIn6);
                const rc = std.os.linux.getsockname(socket.fd, @ptrCast(&bound), &len);
                if (@as(isize, @bitCast(rc)) < 0) return null;
            } else if (comptime is_windows) {
                var len: c_int = @sizeOf(Udp.SockAddrIn6);
                if (Udp.win.getsockname(socket.fd, @ptrCast(&bound), &len) != 0) return null;
            } else {
                var len: std.posix.socklen_t = @sizeOf(Udp.SockAddrIn6);
                if (std.c.getsockname(socket.fd, @ptrCast(&bound), &len) != 0) return null;
            }
            const port = std.mem.bigToNative(u16, bound.port);
            if (port == 0) return null;
            var addr6 = bound.addr;
            if (std.mem.eql(u8, &addr6, &std.mem.zeroes([16]u8))) {
                addr6[15] = 1; // :: -> ::1
            }
            return messages.Endpoint.initV6(addr6, port);
        } else {
            var bound = std.mem.zeroes(Udp.SockAddrIn);
            if (comptime is_linux) {
                var len: u32 = @sizeOf(Udp.SockAddrIn);
                const rc = std.os.linux.getsockname(socket.fd, @ptrCast(&bound), &len);
                if (@as(isize, @bitCast(rc)) < 0) return null;
            } else if (comptime is_windows) {
                var len: c_int = @sizeOf(Udp.SockAddrIn);
                if (Udp.win.getsockname(socket.fd, @ptrCast(&bound), &len) != 0) return null;
            } else {
                var len: std.posix.socklen_t = @sizeOf(Udp.SockAddrIn);
                if (std.c.getsockname(socket.fd, @ptrCast(&bound), &len) != 0) return null;
            }
            const port = std.mem.bigToNative(u16, bound.port);
            if (port == 0) return null;
            var ip: [4]u8 = @bitCast(bound.addr);
            if (std.mem.eql(u8, &ip, &[_]u8{ 0, 0, 0, 0 })) {
                ip = .{ 127, 0, 0, 1 };
            }
            return messages.Endpoint.initV4(ip, port);
        }
    }

    /// Drains completed off-thread Noise initiations from `relay_core`, commits
    /// their endpoint proofs on the main thread, and sends their 92-byte replies.
    pub fn drainCompletedInitiations(self: *SwimProtocol, now_ns: i128) usize {
        const core = self.relay_core orelse return 0;
        if (!core.hasCompletedInitiations()) return 0;
        var total: usize = 0;
        var responses: [64]RelayCore.CompletedResponse = undefined;
        while (true) {
            const n = core.drainInitiationResults(now_ns, &responses);
            if (n == 0) break;
            for (responses[0..n]) |*item| {
                _ = self.sendPacketCopy(std.mem.asBytes(&item.response), item.src);
            }
            total += n;
            if (n < responses.len) break;
        }
        return total;
    }

    fn flushCompletedInitiations(self: *SwimProtocol, now_ns: i128) void {
        const core = self.relay_core orelse return;
        if (!core.hasCompletedInitiations()) return;
        if (comptime is_linux) {
            if (self.active_batch_io == null) {
                if (core.getBatchIo()) |batch| {
                    self.active_batch_io = batch;
                    defer {
                        batch.flush(self.socket.fd);
                        self.active_batch_io = null;
                    }
                    _ = self.drainCompletedInitiations(now_ns);
                    return;
                }
            }
        }
        _ = self.drainCompletedInitiations(now_ns);
    }

    fn beginActiveProcessing(self: *SwimProtocol) void {
        const core = self.relay_core orelse return;
        if (!core.hasHandshakePool()) return;
        core.markMainActive();
    }

    fn finishActiveProcessing(self: *SwimProtocol) void {
        const core = self.relay_core orelse return;
        if (!core.hasHandshakePool()) return;
        while (true) {
            core.disarmAndMarkIdle();
            if (!core.hasCompletedInitiations()) break;
            core.markMainActive();
            self.flushCompletedInitiations(nowNs());
        }
    }

    /// Answers a Noise initiation for a relay client the WireGuard device does
    /// not know. Returns true when it was answered or accepted by the async
    /// relay handshake worker pool.
    pub fn answerRelayInitiation(self: *SwimProtocol, packet: []const u8, src: messages.Endpoint) bool {
        return self.answerRelayInitiationAt(packet, src, nowNs());
    }

    fn answerRelayInitiationAt(self: *SwimProtocol, packet: []const u8, src: messages.Endpoint, now_ns: i128) bool {
        const core = self.relay_core orelse return false;
        if (self.forwarding == .authenticated and self.event_loop_active) {
            if (!self.relay_wake_configured) {
                self.relay_wake_configured = true;
                core.setWakeupTarget(resolveSelfWakeEndpoint(self.socket));
            }
            switch (core.submitInitiation(packet, src, now_ns)) {
                .queued => return true,
                .rejected => return false,
                .immediate => |response| return self.sendPacketCopy(std.mem.asBytes(&response), src),
            }
        }
        if (comptime is_linux) {
            if (self.active_batch_io) |batch| {
                // Flush queued forwards/replies before spending ~150 us on X25519
                // so a burst of Noise initiations does not delay earlier 0x50 frames.
                if (batch.tx.count > 0 and packet.len == 148) batch.flush(self.socket.fd);
            }
        }
        const response = core.handleInitiation(packet, src, now_ns) orelse return false;
        return self.sendPacketCopy(std.mem.asBytes(&response), src);
    }

    fn claimForRelay(self: *SwimProtocol, sender: [32]u8, binding: ?messages.WgBinding, cert: ?*const [messages.ORG_CERT_WIRE_SIZE]u8, cert_verified: bool, lookup_member: bool, now_ns: i128) void {
        const core = self.relay_core orelse return;
        const known_wg = if (!lookup_member or self.opaque_relay) null else if (self.membership.peers.get(sender)) |p| p.wg_pubkey else null;
        _ = core.claim(.{
            .identity = sender,
            .wg_binding = binding,
            .org_cert = cert,
            .org_cert_verified = cert_verified,
            .known_wg = known_wg,
        }, now_ns);
    }

    pub fn isKnownRelayParticipant(self: *const SwimProtocol, pubkey: [32]u8) bool {
        if (std.mem.eql(u8, &pubkey, &self.our_pubkey)) return true;
        return self.membership.peers.contains(pubkey);
    }

    pub fn isAllowedRelayParticipant(self: *const SwimProtocol, pubkey: [32]u8) bool {
        return self.isKnownRelayParticipant(pubkey) and self.isAuthorizedPeer(pubkey, null);
    }

    /// Check if a peer is authorized via org cert (checking peer's org cert against trusted orgs).
    pub fn isOrgAuthorizedPeer(self: *const SwimProtocol, org_pubkey: [32]u8) bool {
        for (self.trusted_orgs.items) |trusted| {
            if (std.mem.eql(u8, &trusted, &org_pubkey)) return true;
        }
        return false;
    }

    /// Add a trusted org pubkey.
    pub fn addTrustedOrg(self: *SwimProtocol, org_pubkey: [32]u8) void {
        for (self.trusted_orgs.items) |existing| {
            if (std.mem.eql(u8, &existing, &org_pubkey)) return;
        }
        self.trusted_orgs.append(self.membership.allocator, org_pubkey) catch |err| {
            tableFullLog("failed to store trusted org: {s}", .{@errorName(err)});
        };
    }

    /// Set this node's org certificate.
    /// Advertise our WireGuard key with our own signature over it, so peers can
    /// tell it from a key claimed for us by third-party gossip.
    pub fn setWgBinding(self: *SwimProtocol, binding: messages.WgBinding) void {
        self.our_wg_binding = binding;
    }

    /// Replaces the authorized keys and trusted organizations, as on a trust
    /// reload. Revocations, vouches and our own certificate are kept, and
    /// enforcement stays as configured, so emptied lists never open a node
    /// that enforced trust. Relay clients are re-checked on their next frame,
    /// and any currently alive or suspected members that are no longer
    /// authorized are immediately evicted (calling `onPeerDead` outside
    /// `membership.lock`).
    pub fn replaceTrust(self: *SwimProtocol, authorized: []const [32]u8, orgs: []const [32]u8) void {
        self.authorized_keys.clearRetainingCapacity();
        for (authorized) |key| self.addAuthorizedKey(key);
        self.trusted_orgs.clearRetainingCapacity();
        for (orgs) |org| self.addTrustedOrg(org);
        if (self.relay_core) |core| core.bumpTrustEpoch();
        self.evictUnauthorizedPeers();
    }

    /// Replaces the retained org revocations from an authoritative source (such
    /// as `revoked/*.revoke` on trust reload), verifies each Ed25519 signature
    /// against its issuing org key, bumps the relay trust epoch, and evicts any
    /// live or suspected peers whose org cert, delegated issuer, or vouch is now
    /// revoked.
    pub fn replaceRevocations(self: *SwimProtocol, revokes: []const messages.OrgCertRevoke) void {
        self.org_revokes.clearRetainingCapacity();
        self.revoked_nodes.clearRetainingCapacity();
        self.org_revoke_readvertise_cursor = 0;

        for (revokes) |rev| {
            const signed = codec.orgRevokeSignedBytes(rev);
            const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(rev.org_pubkey) catch continue;
            if (!keys.verify(&signed, rev.signature, pk)) continue;

            self.rememberOrgRevoke(rev);
            const entry = OrgRevokedNode{
                .org_pubkey = rev.org_pubkey,
                .node_pubkey = rev.node_pubkey,
            };
            if (!self.rememberRevokedNode(entry)) {
                self.applying_revoke = entry;
                self.evictUnauthorizedPeers();
                self.applying_revoke = null;
            }
            if (self.isOrgAuthorizedPeer(rev.org_pubkey)) {
                self.enqueueOrgRevokeBroadcast(rev, self.config.max_gossip_broadcasts);
            }
        }

        if (self.relay_core) |core| core.bumpTrustEpoch();
        self.evictUnauthorizedPeers();
    }

    fn runPendingReload(self: *SwimProtocol) void {
        if (!self.reload_requested.load(.monotonic)) return;
        if (!self.reload_requested.swap(false, .acq_rel)) return;
        if (self.reload_hook) |hook| hook.run(hook.ctx, self);
    }

    pub fn clearOrgCert(self: *SwimProtocol) void {
        self.our_org_cert = null;
    }

    /// Alias for `clearOrgCert` used when `node.cert` is removed on reload.
    pub fn clearOurOrgCert(self: *SwimProtocol) void {
        self.clearOrgCert();
    }

    pub fn setOrgCert(self: *SwimProtocol, cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8) void {
        self.our_org_cert = cert_wire;
    }

    /// Run the SWIM event loop (blocking). Call stop() to exit.
    pub fn run(self: *SwimProtocol) !void {
        while (self.running.load(.acquire)) {
            try self.tick();
        }
    }

    /// Stop the event loop.
    pub fn stop(self: *SwimProtocol) void {
        self.running.store(false, .release);
    }

    /// Broadcast a leave announcement to all alive peers.
    /// Called from signal handler before stop() — async-signal-safe.
    /// Best-effort: sends a PING with piggybacked leave gossip to every
    /// alive peer so they remove us immediately (no suspicion timeout).
    pub fn broadcastLeave(self: *SwimProtocol) void {
        self.membership.lamport +|= 1;

        const leave_gossip = [1]messages.GossipEntry{.{
            .subject_pubkey = self.our_pubkey,
            .event = .leave,
            .lamport = self.membership.lamport,
            .endpoint = null,
        }};

        const ping = messages.Ping{
            .sender_pubkey = self.our_pubkey,
            .seq = self.seq +% 1,
            .incarnation = self.our_incarnation,
            .gossip = &leave_gossip,
            .org_cert = self.our_org_cert orelse std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
            .has_org_cert = self.our_org_cert != null,
            .wg_binding = self.our_wg_binding,
        };

        var buf: [1500]u8 = undefined;
        const written = codec.encodePing(&buf, ping) catch return;

        // Send to every alive peer with a known endpoint
        var iter = self.membership.peers.iterator();
        while (iter.next()) |entry| {
            const peer = entry.value_ptr;
            if (peer.state == .alive or peer.state == .suspected) {
                if (peer.gossip_endpoint) |ep| {
                    self.gossipSend(buf[0..written], ep);
                }
            }
        }
    }

    /// Single iteration of the SWIM protocol.
    pub fn tick(self: *SwimProtocol) !void {
        // 1. Process incoming messages (poll with gossip_interval timeout)
        return self.tickWithTimeout(@min(@as(i32, @intCast(self.config.gossip_interval_ms)), 200));
    }

    /// One iteration waiting at most `poll_ms` for datagrams. Event loops that
    /// already waited on several descriptors pass 0.
    pub fn tickWithTimeout(self: *SwimProtocol, poll_ms: i32) !void {
        self.tick_count += 1;
        self.event_loop_active = true;
        const socket_valid = if (comptime is_windows)
            @intFromPtr(self.socket.fd) != Udp.win.INVALID_SOCKET
        else
            self.socket.fd >= 0;

        if (socket_valid) {
            if (poll_ms > 0) {
                // Drain any completed async handshakes and arm worker self-wakeups
                // before blocking inside pollRead so replies never wait out poll_ms.
                self.finishActiveProcessing();
                const should_drain = try self.socket.pollRead(poll_ms);
                self.beginActiveProcessing();
                if (should_drain) {
                    try self.drainSocket();
                }
            } else {
                // When poll_ms == 0 the caller already polled (or wants a direct
                // non-blocking drain); skip redundant pollRead(0) and go straight
                // to non-blocking recvmmsg / recvFrom.
                self.beginActiveProcessing();
                try self.drainSocket();
            }
        } else {
            self.beginActiveProcessing();
        }

        self.finishActiveProcessing();
        self.runPeriodicTimers(nowNs());
    }

    fn drainSocket(self: *SwimProtocol) !void {
        if (comptime is_linux) {
            if (self.relay_core) |core| {
                if (core.getBatchIo()) |batch| {
                    self.drainSocketBatch(batch);
                    return;
                }
            }
        }
        var drained: usize = 0;
        var recv_buf: [Relay.MAX_RELAY_DATAGRAM]u8 = undefined;
        while (drained < MAX_DRAIN_PER_TICK) : (drained += 1) {
            const result = try self.socket.recvFrom(&recv_buf);
            if (result == null) break;
            const recv = result.?;
            // Ignore 1-byte zero sentinel used by R-5 worker self-wakeup.
            if (recv.data.len == 1 and recv.data[0] == 0) continue;
            self.raw_recv += 1;
            self.handleMessageAt(recv.data, recv.endpoint(), nowNs());
        }
    }

    fn drainSocketBatch(self: *SwimProtocol, batch: *BatchUdp.RelayBatchIo) void {
        if (comptime !is_linux) unreachable;
        var drained: usize = 0;
        while (drained < MAX_DRAIN_PER_TICK) {
            const n = batch.rx.recvBatch(self.socket.fd);
            if (n == 0) break;
            const batch_now = nowNs();
            self.active_batch_io = batch;
            defer {
                batch.flush(self.socket.fd);
                self.active_batch_io = null;
            }
            for (0..n) |i| {
                const pkt = batch.rx.getPacket(i);
                // Ignore 1-byte zero sentinel used by R-5 worker self-wakeup.
                if (pkt.len == 1 and pkt[0] == 0) continue;
                self.raw_recv += 1;
                self.handleMessageAt(pkt, batch.rx.getEndpoint(i), batch_now);
            }
            _ = self.drainCompletedInitiations(batch_now);
            drained += n;
            if (n < BatchUdp.BATCH_SIZE) break;
        }
    }

    /// Periodic SWIM timers, expiry, and gossip maintenance. Reload requests
    /// always execute immediately; the remaining sweeps are throttled to
    /// TIMER_SWEEP_INTERVAL_NS so high-rate packet wakeups skip redundant work.
    fn runPeriodicTimers(self: *SwimProtocol, now_ns: i128) void {
        self.runPendingReload();
        if (self.last_timer_sweep_ns != 0 and now_ns - self.last_timer_sweep_ns < TIMER_SWEEP_INTERVAL_NS) {
            return;
        }
        self.last_timer_sweep_ns = now_ns;

        // 1. Check pending pings for timeouts
        self.checkTimeoutsAt(now_ns);

        // 2. Expire relay core entries and suspected peers
        if (self.relay_core) |core| core.expire(now_ns, 256);
        var expired_buf: [256][32]u8 = undefined;
        const expired_n = self.membership.expireSuspected(&expired_buf);
        for (expired_buf[0..expired_n]) |pubkey| {
            // Log the expiration
            std.debug.print("  peer expired (suspect timeout): {x:0>2}{x:0>2}...\n", .{ pubkey[0], pubkey[1] });

            // Notify handler (remove WG peer)
            if (self.handler) |h| {
                h.onPeerDead(h.ctx, pubkey);
            }
            self.enqueueGossip(.{
                .subject_pubkey = pubkey,
                .event = .dead,
                .lamport = self.membership.lamport,
                .endpoint = null,
            });
        }

        // 3. Pick a random alive peer and send PING (rate-limited)
        const interval_ns: i128 = @as(i128, self.config.gossip_interval_ms) * 1_000_000;
        if (now_ns - self.last_ping_sent_ns >= interval_ns) {
            if (self.membership.randomAlivePeer()) |peer| {
                if (peer.gossip_endpoint) |ep| {
                    self.sendPing(ep, peer.pubkey);
                    self.last_ping_sent_ns = now_ns;
                }
            }
        }

        // 4. Probe at most one unauthenticated candidate endpoint.
        self.retransmitStalledHandshakes(now_ns);
        self.readvertiseSelf(now_ns);
        self.readvertiseOrgRevokes(now_ns);
        self.broadcastOrgControlQueue();

        self.probeCandidatePeer(now_ns);

        // 5. Hole punch: send probes for active punches
        _ = self.holepuncher.sendProbes(&self.socket);
        self.holepuncher.expireTimeouts();

        // 6. Check for unreachable cone NAT peers (every 30s)
        const punch_check_interval: i128 = 30_000_000_000; // 30s
        if (now_ns - self.last_punch_check_ns >= punch_check_interval) {
            self.last_punch_check_ns = now_ns;
            self.checkUnreachablePeers();
        }

        // 7. Periodically re-ping seeds if isolated or to refresh rendezvous
        self.reconnectSeeds(now_ns);
    }

    fn reconnectSeeds(self: *SwimProtocol, now_ns: i128) void {
        if (self.seed_count == 0) return;
        const seed_interval_ns: i128 = if (self.membership.countAlive() == 0)
            2_000_000_000 // 2 seconds when isolated
        else
            15_000_000_000; // 15 seconds to keep seed rendezvous active
        if (now_ns - self.last_seed_ping_ns >= seed_interval_ns) {
            self.last_seed_ping_ns = now_ns;
            for (self.seeds[0..self.seed_count]) |seed| {
                self.sendPing(seed, @as([32]u8, @splat(0)));
            }
        }
    }

    /// Send initial PINGs to seed peers and record them for periodic reconnection.
    pub fn seedPeers(self: *SwimProtocol, seeds: []const messages.Endpoint) void {
        const to_copy = @min(seeds.len, self.seeds.len);
        for (0..to_copy) |i| {
            self.seeds[i] = seeds[i];
        }
        self.seed_count = to_copy;
        self.last_seed_ping_ns = nowNs();

        for (self.seeds[0..self.seed_count]) |seed| {
            // Send a ping to each seed — we don't know their pubkey yet,
            // so we use a zero pubkey as "hello" ping
            self.sendPing(seed, @as([32]u8, @splat(0)));
        }
    }

    /// Queue a signed org revocation for local application and peer broadcast.
    pub fn queueOrgCertRevoke(self: *SwimProtocol, rev: messages.OrgCertRevoke) void {
        self.rememberOrgRevoke(rev);
        self.enqueueOrgRevokeBroadcast(rev, self.config.max_gossip_broadcasts);
        if (self.isOrgAuthorizedPeer(rev.org_pubkey)) {
            self.applyOrgRevoke(rev, false);
        }
    }

    /// Process timers and gossip without polling the socket.
    /// Use this when an external event loop handles socket I/O.
    /// Note: external userspace TUN loops throttle `tickTimersOnly` to 50 ms,
    /// so we intentionally do NOT set `event_loop_active` here (only
    /// `tickWithTimeout`, driven on every UDP wakeup by dedicated relay and
    /// kernel event loops, enables async self-wakeup offload).
    pub fn tickTimersOnly(self: *SwimProtocol) void {
        self.beginActiveProcessing();
        self.finishActiveProcessing();
        self.runPeriodicTimers(nowNs());
    }

    /// Receive-only tick for suspended/background mode.
    /// Processes incoming packets (ACKs, messages, SOS, WireGuard handshakes)
    /// but does NOT send PINGs, beacons, or escalate suspicion. This keeps the
    /// node reachable while minimizing battery and network usage.
    pub fn tickReceiveOnly(self: *SwimProtocol) !void {
        self.tick_count += 1;

        // Poll socket for incoming packets (200ms timeout)
        const poll_ms: i32 = 200;
        if (try self.socket.pollRead(poll_ms)) {
            while (true) {
                var recv_buf: [Relay.MAX_RELAY_DATAGRAM]u8 = undefined;
                const result = try self.socket.recvFrom(&recv_buf);
                if (result == null) break;
                const recv = result.?;
                self.raw_recv += 1;
                self.handleMessage(recv.data, recv.endpoint());
            }
        }

        // Still clear timed-out pending pings (prevents accumulation)
        // but don't escalate to PING-REQ since we're in low-power mode.
        self.checkTimeouts();
    }

    /// Re-ping all alive peers to refresh state after resuming from suspend.
    /// Call this immediately after exiting suspended mode to catch up on
    /// peer liveness and exchange gossip.
    pub fn pingAllAlive(self: *SwimProtocol) void {
        var iter = self.membership.peers.iterator();
        while (iter.next()) |entry| {
            const peer = entry.value_ptr;
            if (peer.state == .alive or peer.state == .suspected) {
                if (peer.gossip_endpoint) |ep| {
                    self.sendPing(ep, peer.pubkey);
                }
            }
        }
    }

    /// Feed a received packet to SWIM from an external event loop.
    pub fn feedPacket(self: *SwimProtocol, data: []const u8, sender_addr: [4]u8, sender_port: u16) void {
        self.handleMessage(data, messages.Endpoint.initV4(sender_addr, sender_port));
    }

    // ─── Message handling ───

    pub fn feedPacketEndpoint(self: *SwimProtocol, data: []const u8, sender_endpoint: messages.Endpoint) void {
        self.handleMessage(data, sender_endpoint);
    }

    fn handleMessage(self: *SwimProtocol, data: []const u8, sender_endpoint: messages.Endpoint) void {
        self.handleMessageAt(data, sender_endpoint, nowNs());
    }

    fn handleMessageAt(self: *SwimProtocol, data: []const u8, sender_endpoint: messages.Endpoint, now_ns: i128) void {
        // Check for holepunch probes (raw UDP with MGHP magic, not SWIM-encoded)
        if (Holepuncher.decodeProbe(data)) |probe| {
            self.handleHolepunchProbe(probe, sender_endpoint);
            return;
        }

        if (data.len > 0 and data[0] == @backingInt(messages.MessageType.relay_data)) {
            self.handleRelayData(data, sender_endpoint, now_ns);
            return;
        }

        if (data.len > 0 and data[0] == AppStatus.TYPE) {
            if (self.handler) |h| {
                if (h.onAppStatus) |cb| cb(h.ctx, data, sender_endpoint);
            }
            return;
        }

        // Check for app messages (type 0x50) — relay or deliver locally
        // Wire: [0x50][32B dest][32B sender][12B nonce][N ciphertext][16B tag]
        if (data.len > 0 and data[0] == 0x50) {
            self.handleAppMessage(data, sender_endpoint, now_ns);
            return;
        }

        // Check for WireGuard packets (Type 1-4: LE32 header)
        // These are handled by the tunnel FFI layer via onWgPacket callback.
        if (data.len >= 4) {
            const msg_type = std.mem.readInt(u32, data[0..4], .little);
            if (msg_type == 1 and self.answerRelayInitiationAt(data, sender_endpoint, now_ns)) return;
            if (msg_type >= 1 and msg_type <= 4) {
                if (self.handler) |h| {
                    if (h.onWgPacket) |cb| {
                        cb(h.ctx, data, sender_endpoint.addr, sender_endpoint.port);
                    }
                }
                return;
            }
        }

        const decoded = codec.decode(data) catch return;
        self.pkts_recv += 1;
        self.last_recv_ns.store(@intCast(now_ns), .release);

        // Trust enforcement: check sender's pubkey against authorized set
        const sender_pubkey: [32]u8 = switch (decoded) {
            .ping => |p| p.sender_pubkey,
            .ack => |a| a.sender_pubkey,
            .ping_req => |r| r.sender_pubkey,
            .holepunch_request => |req| req.sender_pubkey,
            .holepunch_response => |resp| resp.sender_pubkey,
            .org_alias_announce => |ann| ann.org_pubkey,
            .org_cert_revoke => |rev| rev.org_pubkey,
            .org_trust_vouch => |v| v.org_pubkey,
        };
        // An anonymous (all-zero) sender can only say hello. It is answered
        // with a minimal ACK and nothing else runs for it: no gossip,
        // membership, probing or rendezvous.
        if (std.mem.eql(u8, &sender_pubkey, &@as([32]u8, @splat(0)))) {
            switch (decoded) {
                .ping => |p| self.sendMinimalAckAt(p.seq, sender_endpoint, now_ns),
                else => {},
            }
            return;
        }
        const presented_cert: ?[messages.ORG_CERT_WIRE_SIZE]u8 = switch (decoded) {
            .ping => |p| if (p.has_org_cert) p.org_cert else null,
            .ack => |a| if (a.has_org_cert) a.org_cert else null,
            else => null,
        };
        const org_control_message = switch (decoded) {
            .org_alias_announce, .org_cert_revoke, .org_trust_vouch => true,
            else => false,
        };
        const auth: IncomingAuth = if (!org_control_message)
            self.authorizeIncomingPeer(sender_pubkey, presented_cert)
        else
            .{ .authorized = true };
        if (!auth.authorized) return;

        if (self.opaque_relay and !self.isMeshEndpoint(sender_endpoint)) switch (decoded) {
            .ping => |p| return self.answerClientPing(&p, sender_endpoint, auth.cert_verified, now_ns),
            .ack => |a| return self.claimForRelay(a.sender_pubkey, a.wg_binding, if (a.has_org_cert) &a.org_cert else null, auth.cert_verified, false, now_ns),
            // No probing or rendezvous on behalf of clients: that would reveal other clients.
            .ping_req, .holepunch_request, .holepunch_response => return,
            .org_alias_announce, .org_cert_revoke, .org_trust_vouch => {},
        };

        switch (decoded) {
            .ping => |p| self.handlePing(&p, sender_endpoint, auth.cert_verified, now_ns),
            .ack => |a| self.handleAck(&a, sender_endpoint, auth.cert_verified, now_ns),
            .ping_req => |r| self.handlePingReq(r, sender_endpoint),
            .holepunch_request => |req| self.handleHolepunchRequest(req, sender_endpoint),
            .holepunch_response => |resp| self.handleHolepunchResponse(resp),
            .org_alias_announce => |ann| self.handleOrgAlias(ann),
            .org_cert_revoke => |rev| self.handleOrgRevoke(rev),
            .org_trust_vouch => |v| self.handleOrgVouch(v),
        }
    }

    fn handleRelayData(self: *SwimProtocol, data: []const u8, sender_endpoint: messages.Endpoint, now_ns: i128) void {
        const frame = Relay.decodeRelayData(data) catch return;
        if (!std.mem.eql(u8, &frame.target_pubkey, &self.our_pubkey)) {
            if (self.forwardingEndpoint(frame.sender_pubkey, frame.target_pubkey, data.len, sender_endpoint, null, now_ns)) |ep| {
                self.forwardSend(data, ep, now_ns);
            }
            return;
        }
        if (!self.isAllowedRelayParticipant(frame.sender_pubkey)) return;
        if (!self.relay_limiter.allow(frame.sender_pubkey, now_ns)) return;

        if (self.handler) |h| {
            if (h.onRelayWgPacket) |cb| {
                cb(h.ctx, frame.payload, frame.sender_pubkey, sender_endpoint);
            } else if (h.onWgPacket) |cb| {
                const msg_type = if (frame.payload.len >= 4) std.mem.readInt(u32, frame.payload[0..4], .little) else 0;
                if (msg_type == 4) cb(h.ctx, frame.payload, sender_endpoint.addr, sender_endpoint.port);
            }
        }
    }

    /// Where a frame for someone else should go, or null to drop it. See
    /// `Forwarding`. Frames forwarded by the relay core are budgeted there.
    fn forwardingEndpoint(self: *SwimProtocol, sender: [32]u8, destination: [32]u8, len: usize, src: messages.Endpoint, why: ?*?RelayCore.DropReason, now_ns: i128) ?ForwardTarget {
        if (self.forwarding == .none) return null;
        if (self.relay_core) |core| {
            switch (core.route(sender, destination, len, src, now_ns)) {
                .forward => |ep| return .{ .endpoint = ep, .budgeted = true },
                .drop => |reason| {
                    if (why) |out| out.* = reason;
                    if (self.forwarding == .authenticated) return null;
                    // Only "not known to the core" may fall back to the legacy check.
                    if (reason != .unproven_sender and reason != .unknown_destination) return null;
                },
            }
        } else if (self.forwarding == .authenticated) return null;

        // Legacy: the sender must be an admitted member whose known endpoint
        // is where the frame came from. Ping/ack never move a known endpoint,
        // so this rejects third parties naming someone else as sender.
        if (!self.isAllowedRelayParticipant(sender)) return null;
        if (!self.isAllowedRelayParticipant(destination)) return null;
        const from = self.membership.peers.get(sender) orelse return null;
        const known = from.gossip_endpoint orelse return null;
        if (!known.eql(src)) return null;
        if (!self.relay_limiter.allow(sender, now_ns)) return null;
        const to = self.membership.peers.get(destination) orelse return null;
        return .{ .endpoint = to.gossip_endpoint orelse to.public_endpoint orelse return null, .budgeted = false };
    }

    const ForwardTarget = struct { endpoint: messages.Endpoint, budgeted: bool };

    fn forwardSend(self: *SwimProtocol, data: []const u8, target: ForwardTarget, now_ns: i128) void {
        if (target.budgeted) {
            // The relay core already charged the sender and the global
            // forwarding budget; discovery keeps its own budget.
            self.sendPacketZeroCopy(data, target.endpoint);
            return;
        }
        _ = self.tryGossipSendAt(data, target.endpoint, now_ns);
    }

    /// Handle an incoming 0x50 app message: deliver locally or relay.
    /// Wire: [0x50][32B dest_pubkey][32B sender_pubkey][12B nonce][N ciphertext][16B tag]
    fn handleAppMessage(self: *SwimProtocol, data: []const u8, sender_endpoint: messages.Endpoint, now_ns: i128) void {
        // Min size: 1 + 32 + 32 + 12 + 0 + 16 = 93 (empty payload)
        if (data.len < 93) return;

        const dest_pubkey = data[1..33];

        // Is this message for us?
        if (std.mem.eql(u8, dest_pubkey, &self.our_pubkey)) {
            // Deliver locally via callback
            if (self.handler) |h| {
                if (h.onAppMessage) |cb| {
                    cb(h.ctx, data);
                }
            }
            return;
        }

        // Not for us: forward the sealed frame unchanged if its sender is
        // authentic (no per-message logging in this hot path).
        var why: ?RelayCore.DropReason = null;
        const target = self.forwardingEndpoint(data[33..65].*, dest_pubkey.*, data.len, sender_endpoint, &why, now_ns) orelse {
            if (why) |reason| self.sendDeliveryStatus(reason, data, sender_endpoint, now_ns);
            return;
        };
        self.forwardSend(data, target, now_ns);
    }

    /// Verify an org control message before acting on it.
    ///
    /// SECURITY (C2): org_cert_revoke/alias/vouch carry a 64-byte Ed25519
    /// signature that the receiver previously decoded but NEVER verified, so a
    /// single spoofed UDP datagram could revoke/evict any node or hijack an
    /// alias. We now require BOTH that the issuing org is trusted AND that the
    /// signature over the canonical payload verifies against the org pubkey.
    fn orgSignatureValid(self: *const SwimProtocol, org_pubkey: [32]u8, payload: []const u8, signature: [64]u8) bool {
        if (!self.isOrgAuthorizedPeer(org_pubkey)) return false;
        const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(org_pubkey) catch return false;
        return keys.verify(payload, signature, pk);
    }

    /// Handle an OrgAliasAnnounce: register or update org alias, with Lamport conflict resolution.
    fn handleOrgAlias(self: *SwimProtocol, ann: messages.OrgAliasAnnounce) void {
        const signed = codec.orgAliasSignedBytes(ann);
        if (!self.orgSignatureValid(ann.org_pubkey, &signed, ann.signature)) {
            log.warn("org alias rejected: invalid or untrusted org signature", .{});
            return;
        }
        const alias_name = std.mem.trimEnd(u8, &ann.alias, "\x00");

        // Check for existing alias with same name from a different org (conflict)
        for (0..self.alias_count) |i| {
            const existing_name = std.mem.trimEnd(u8, &self.alias_names[i], "\x00");
            if (std.mem.eql(u8, existing_name, alias_name)) {
                if (std.mem.eql(u8, &self.alias_org_pubkeys[i], &ann.org_pubkey)) {
                    // Same org, update lamport if newer
                    if (ann.lamport > self.alias_lamports[i]) {
                        self.alias_lamports[i] = ann.lamport;
                    }
                    return;
                }
                // Different org, same alias name — conflict!
                if (ann.lamport < self.alias_lamports[i]) {
                    // Incoming claim is earlier — overwrite
                    log.warn("org alias conflict: '{s}' reassigned (earlier Lamport timestamp wins)", .{alias_name});
                    self.alias_org_pubkeys[i] = ann.org_pubkey;
                    self.alias_lamports[i] = ann.lamport;
                } else {
                    log.warn("org alias conflict: '{s}' claim rejected (later Lamport timestamp)", .{alias_name});
                }
                return;
            }
        }

        // Check for existing entry for this org (different alias name)
        for (0..self.alias_count) |i| {
            if (std.mem.eql(u8, &self.alias_org_pubkeys[i], &ann.org_pubkey)) {
                // Rename only on a newer announcement: a replayed older one
                // must not roll the name back.
                if (ann.lamport <= self.alias_lamports[i]) return;
                self.alias_names[i] = ann.alias;
                self.alias_lamports[i] = ann.lamport;
                return;
            }
        }

        // New entry
        if (self.alias_count < self.alias_org_pubkeys.len) {
            self.alias_org_pubkeys[self.alias_count] = ann.org_pubkey;
            self.alias_names[self.alias_count] = ann.alias;
            self.alias_lamports[self.alias_count] = ann.lamport;
            self.alias_count += 1;
            log.info("org alias registered: '{s}'", .{alias_name});
        }
    }

    /// Handle an OrgCertRevoke: add the revoked node pubkey to the set.
    fn handleOrgRevoke(self: *SwimProtocol, rev: messages.OrgCertRevoke) void {
        self.applyOrgRevoke(rev, true);
    }

    fn applyOrgRevoke(self: *SwimProtocol, rev: messages.OrgCertRevoke, rebroadcast: bool) void {
        const signed = codec.orgRevokeSignedBytes(rev);
        if (!self.orgSignatureValid(rev.org_pubkey, &signed, rev.signature)) {
            log.warn("org revoke rejected: invalid or untrusted org signature", .{});
            return;
        }
        if (rebroadcast) {
            self.rememberOrgRevoke(rev);
        }
        if (self.orgRevokesNode(rev.org_pubkey, rev.node_pubkey)) return;

        // Add to revocation set. When the table cannot take it, the revocation
        // is still enforced against current members below, through
        // `applying_revoke`, but it will not be remembered.
        const entry = OrgRevokedNode{ .org_pubkey = rev.org_pubkey, .node_pubkey = rev.node_pubkey };
        if (self.rememberRevokedNode(entry)) {
            log.warn("node revoked by org (reason={d})", .{rev.reason});
        } else {
            tableFullLog("revocation table allocation failed ({d} entries): org revocation (reason={d}) is enforced against current members only and will not be remembered", .{ self.revoked_nodes.items.len, rev.reason });
            self.applying_revoke = entry;
        }
        defer self.applying_revoke = null;

        // If the revoked node, or any leaf cert issued by that node, is
        // currently authorized only by this org's cert/vouch, mark it dead.
        // Other orgs or explicit key trust are independent authorization
        // boundaries. Affected peers are collected in batches under shared lock
        // and evicted after releasing membership.lock so callbacks cannot deadlock.
        var batch: [256][32]u8 = undefined;
        while (true) {
            var n: usize = 0;
            {
                self.membership.lock.lockSharedUncancelable(zio());
                defer self.membership.lock.unlockShared(zio());
                var iter = self.membership.peers.iterator();
                while (iter.next()) |member| {
                    const peer = member.value_ptr.*;
                    if (peer.state != .alive and peer.state != .suspected) continue;
                    if (!revokedOrgGrantAffectsPeer(rev, member.key_ptr.*, peer)) continue;
                    if (self.isAuthorizedMemberLocked(member.key_ptr.*, peer)) continue;
                    batch[n] = member.key_ptr.*;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            for (batch[0..n]) |key| {
                self.membership.markDead(key);
                if (self.handler) |h| {
                    h.onPeerDead(h.ctx, key);
                }
            }
            if (n < batch.len) break;
        }
        if (self.relay_core) |core| core.bumpTrustEpoch();
        if (rebroadcast) {
            self.enqueueOrgRevokeBroadcast(rev, self.config.max_gossip_broadcasts);
        }
    }

    /// Records an org-scoped revocation for enforcement. Grows dynamically; on
    /// allocation failure it tries to reclaim an expired entry before failing.
    fn rememberRevokedNode(self: *SwimProtocol, entry: OrgRevokedNode) bool {
        if (self.orgRevokesNode(entry.org_pubkey, entry.node_pubkey)) return true;
        self.revoked_nodes.append(self.membership.allocator, entry) catch {
            if (!self.evictExpiredRevocation()) return false;
            self.revoked_nodes.append(self.membership.allocator, entry) catch return false;
        };
        return true;
    }

    fn evictExpiredRevocation(self: *SwimProtocol) bool {
        // Entries are appended in arrival order, so the first match is the oldest.
        for (self.revoked_nodes.items, 0..) |revoked, i| {
            const peer = self.membership.peers.get(revoked.node_pubkey) orelse continue;
            const org_pubkey = peer.org_pubkey orelse continue;
            if (!std.mem.eql(u8, &org_pubkey, &revoked.org_pubkey)) continue;
            const expires_at = peer.cert_expires_at orelse continue;
            if (expires_at == 0 or self.certExpiryValid(expires_at)) continue;
            _ = self.revoked_nodes.orderedRemove(i);
            return true;
        }
        return false;
    }

    /// Handle an OrgTrustVouch: org admin vouches for an external standalone node.
    /// All nodes trusting this org will auto-accept the vouched node.
    fn handleOrgVouch(self: *SwimProtocol, vouch: messages.OrgTrustVouch) void {
        // Only process vouches from trusted orgs with a valid signature.
        const signed = codec.orgVouchSignedBytes(vouch);
        if (!self.orgSignatureValid(vouch.org_pubkey, &signed, vouch.signature)) {
            log.warn("org vouch rejected: invalid or untrusted org signature", .{});
            return;
        }

        // Check if already vouched (same org + same node)
        for (0..self.vouched_count) |i| {
            if (std.mem.eql(u8, &self.vouched_node_keys[i], &vouch.vouched_pubkey) and
                std.mem.eql(u8, &self.vouched_org_keys[i], &vouch.org_pubkey))
            {
                return; // Already registered
            }
        }

        // Don't re-vouch a node already revoked by this same org. A different
        // trusted org's revocation does not cancel this org's authority.
        if (self.orgRevokesNode(vouch.org_pubkey, vouch.vouched_pubkey)) {
            log.warn("org vouch rejected: node is revoked", .{});
            return;
        }

        // Register the vouch
        if (self.vouched_count < self.vouched_org_keys.len) {
            self.vouched_org_keys[self.vouched_count] = vouch.org_pubkey;
            self.vouched_node_keys[self.vouched_count] = vouch.vouched_pubkey;
            self.vouched_count += 1;
            log.info("org vouched for external node", .{});
        } else {
            tableFullLog("vouch table full ({d} entries): org vouch dropped, the node is not admitted", .{self.vouched_org_keys.len});
        }
    }

    fn handlePing(self: *SwimProtocol, ping: *const codec.DecodedPing, sender_endpoint: messages.Endpoint, incoming_cert_verified: bool, now_ns: i128) void {
        // Only a member pinging from the endpoint we recorded for it gets the
        // full answer (gossip, certificate, binding: many times the ping's
        // size). Senders we do not know yet and spoofed sources get a minimal
        // ACK, so a ping cannot be amplified toward a third party. Decided
        // before the sender is registered below.
        const full_answer = self.isMemberAtEndpoint(ping.sender_pubkey, sender_endpoint);

        // Register sender FIRST so gossip callbacks see the real network address
        if (!std.mem.eql(u8, &ping.sender_pubkey, &@as([32]u8, @splat(0)))) {
            self.registerOrUpdatePeerEndpointAt(ping.sender_pubkey, sender_endpoint, now_ns);
            const cert_verified = if (ping.has_org_cert)
                self.recordPeerCertificateWithStatus(ping.sender_pubkey, ping.org_cert, incoming_cert_verified)
            else
                false;
            if (ping.wg_binding) |binding| {
                self.recordWgBinding(ping.sender_pubkey, binding);
            }
            self.claimForRelay(ping.sender_pubkey, ping.wg_binding, if (ping.has_org_cert) &ping.org_cert else null, cert_verified, true, now_ns);
            self.removeCandidatePeer(ping.sender_pubkey);
            // Authenticated contact: detect + heal a peer restart.
            self.handleSenderIncarnation(ping.sender_pubkey, ping.incarnation, sender_endpoint);
        }

        // Process piggybacked gossip (onPeerJoin may fire here)
        for (ping.gossip()) |entry| {
            self.applyGossip(entry);
        }

        if (!full_answer) return self.sendMinimalAckAt(ping.seq, sender_endpoint, now_ns);

        // Send ACK back
        const gossip = self.collectGossip();
        const ack = messages.Ack{
            .sender_pubkey = self.our_pubkey,
            .seq = ping.seq,
            .incarnation = self.our_incarnation,
            .gossip = gossip,
            .org_cert = self.our_org_cert orelse std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
            .has_org_cert = self.our_org_cert != null,
            .wg_binding = self.our_wg_binding,
        };

        var buf: [1500]u8 = undefined;
        const written = codec.encodeAck(&buf, ack) catch return;
        // Rate-limited send, no per-packet logging: an unconditional
        // std.debug.print here (one stderr syscall per inbound PING) was the
        // CPU sink that, under a NAT retransmit storm, pegged a core and helped
        // melt the LAN. Count instead.
        if (self.replySendAt(buf[0..written], sender_endpoint, now_ns)) self.acks_sent +%= 1;
    }

    fn handleAck(self: *SwimProtocol, ack: *const codec.DecodedAck, sender_endpoint: messages.Endpoint, incoming_cert_verified: bool, now_ns: i128) void {
        // Register sender FIRST so gossip callbacks see the real network address
        if (!std.mem.eql(u8, &ack.sender_pubkey, &@as([32]u8, @splat(0)))) {
            self.registerOrUpdatePeerEndpointAt(ack.sender_pubkey, sender_endpoint, now_ns);
            const cert_verified = if (ack.has_org_cert)
                self.recordPeerCertificateWithStatus(ack.sender_pubkey, ack.org_cert, incoming_cert_verified)
            else
                false;
            if (ack.wg_binding) |binding| {
                self.recordWgBinding(ack.sender_pubkey, binding);
            }
            self.claimForRelay(ack.sender_pubkey, ack.wg_binding, if (ack.has_org_cert) &ack.org_cert else null, cert_verified, true, now_ns);
            self.removeCandidatePeer(ack.sender_pubkey);
            // Authenticated contact: detect + heal a peer restart.
            self.handleSenderIncarnation(ack.sender_pubkey, ack.incarnation, sender_endpoint);
        }

        // Process piggybacked gossip (onPeerJoin may fire here)
        for (ack.gossip()) |entry| {
            self.applyGossip(entry);
        }

        // If this ACK satisfies an indirect ping request forwarded on behalf of another peer,
        // relay the ACK back to the original requester!
        var req_i: usize = 0;
        while (req_i < self.pending_req_count) {
            const pr = &self.pending_reqs[req_i];
            if (pr.forwarded_seq == ack.seq and std.mem.eql(u8, &pr.target_pubkey, &ack.sender_pubkey)) {
                // Target genuinely replied with a fresh live ACK!
                // Relay confirmation back to requester. Sender is OUR pubkey (relay),
                // so requester updates our endpoint, preserving target's endpoint unchanged.
                const relay_ack = messages.Ack{
                    .sender_pubkey = self.our_pubkey,
                    .seq = pr.req_seq,
                    .incarnation = self.our_incarnation,
                    .gossip = &.{},
                    .org_cert = std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
                    .has_org_cert = false,
                    .wg_binding = self.our_wg_binding,
                };
                var ack_buf: [1500]u8 = undefined;
                if (codec.encodeAck(&ack_buf, relay_ack)) |written| {
                    self.gossipSend(ack_buf[0..written], pr.requester_endpoint);
                    self.acks_sent +%= 1;
                } else |_| {}

                self.pending_reqs[req_i] = self.pending_reqs[self.pending_req_count - 1];
                self.pending_req_count -= 1;
            } else {
                req_i += 1;
            }
        }

        // Clear pending ping
        self.clearPending(ack.seq);
    }

    fn handlePingReq(self: *SwimProtocol, req: messages.PingReq, sender_endpoint: messages.Endpoint) void {
        const target = self.membership.peers.get(req.target_pubkey) orelse return;
        const target_ep = target.gossip_endpoint orelse target.public_endpoint orelse return;

        // Bounded capacity: evict oldest if full
        const now = nowNs();
        if (self.pending_req_count >= self.pending_reqs.len) {
            var oldest_idx: usize = 0;
            var oldest_time = self.pending_reqs[0].sent_at_ns;
            for (self.pending_reqs[1..self.pending_req_count], 1..) |pr, idx| {
                if (pr.sent_at_ns < oldest_time) {
                    oldest_time = pr.sent_at_ns;
                    oldest_idx = idx;
                }
            }
            self.pending_reqs[oldest_idx] = self.pending_reqs[self.pending_req_count - 1];
            self.pending_req_count -= 1;
        }

        const fwd_seq = self.seq + 1;
        self.pending_reqs[self.pending_req_count] = .{
            .requester_pubkey = req.sender_pubkey,
            .requester_endpoint = sender_endpoint,
            .target_pubkey = req.target_pubkey,
            .req_seq = req.seq,
            .forwarded_seq = fwd_seq,
            .sent_at_ns = now,
        };
        self.pending_req_count += 1;

        // Forward fresh PING to target
        self.sendPing(target_ep, req.target_pubkey);
    }

    // ─── Hole Punching ───

    fn handleHolepunchRequest(self: *SwimProtocol, req: messages.HolepunchRequest, sender_endpoint: messages.Endpoint) void {
        // Requests are unsigned. Act only for a current member, and only when
        // the request comes from an endpoint we recorded for a member: the
        // rendezvous forwarding it to us, or the initiator itself when we are
        // the rendezvous. Anyone else could otherwise start a punch toward an
        // endpoint of their choosing in a member's name.
        const initiator = self.membership.peers.get(req.sender_pubkey) orelse return;
        if (initiator.state == .dead or initiator.state == .left) return;
        if (!self.isMemberEndpoint(sender_endpoint)) return;

        // Are we the target?
        if (std.mem.eql(u8, &req.target_pubkey, &self.our_pubkey)) {
            // We're the target — respond with our public endpoint
            if (self.our_public_endpoint) |our_ep| {
                // Start probing the initiator's endpoint. A live session for
                // this peer keeps its token, so a request that would take it
                // over is neither accepted nor answered.
                if (!self.holepuncher.acceptRequest(self.our_pubkey, req, our_ep)) return;

                const resp = messages.HolepunchResponse{
                    .sender_pubkey = self.our_pubkey,
                    .public_endpoint = our_ep,
                    .token_echo = req.token,
                };
                var buf: [128]u8 = undefined;
                const written = codec.encodeHolepunchResponse(&buf, resp) catch return;
                // Send response back through the rendezvous (sender)
                self.gossipSend(buf[0..written], sender_endpoint);
            }
        } else {
            // We're the rendezvous — forward to the target
            if (self.membership.peers.get(req.target_pubkey)) |target| {
                if (target.gossip_endpoint) |ep| {
                    var buf: [128]u8 = undefined;
                    const written = codec.encodeHolepunchRequest(&buf, req) catch return;
                    self.gossipSend(buf[0..written], ep);
                }
            }
        }
    }

    fn handleHolepunchResponse(self: *SwimProtocol, resp: messages.HolepunchResponse) void {
        // Store the target's endpoint and start probing
        if (self.holepuncher.handleResponse(resp)) |_| {
            // Probing will be done in tick() via sendProbes()
            std.debug.print("  [punch] got response from {x:0>2}{x:0>2}..., starting probes\n", .{ resp.sender_pubkey[0], resp.sender_pubkey[1] });
        }
    }

    fn handleHolepunchProbe(self: *SwimProtocol, probe: @import("../nat/holepunch.zig").Probe, sender_endpoint: messages.Endpoint) void {
        // A probe arrived — the hole is punched!
        // Bind success to the active session token and expected peer endpoint.
        if (self.holepuncher.markProbeSuccess(probe, sender_endpoint)) |success| {
            if (self.membership.peers.getPtr(success.peer_pubkey)) |peer| {
                var ep_buf: [64]u8 = undefined;
                std.debug.print("  [punch] hole punched with {x:0>2}{x:0>2}... at {s}\n", .{
                    peer.pubkey[0], peer.pubkey[1], success.endpoint.format(&ep_buf),
                });
                if (self.handler) |h| {
                    if (h.onPeerPunched) |callback| {
                        callback(h.ctx, peer, success.endpoint);
                    }
                }
            }
        }
    }

    fn checkUnreachablePeers(self: *SwimProtocol) void {
        // Look for alive peers that are NATted and we haven't punched yet
        if (self.our_public_endpoint == null) return; // We need our own endpoint
        if (self.our_nat_type == .unknown) return;

        var iter = self.membership.peers.iterator();
        while (iter.next()) |entry| {
            const peer = entry.value_ptr;

            // Only try punch for alive, NATted peers that we can't directly reach
            if (peer.state != .alive) continue;
            if (peer.nat_type == .public) continue; // Can reach directly
            if (peer.nat_type == .unknown) continue; // Don't know yet
            if (peer.handshake_complete) continue; // Already connected

            // Don't punch symmetric NAT (will fail)
            if (peer.nat_type == .symmetric and self.our_nat_type == .symmetric) continue;

            // Find a rendezvous peer (public, with gossip endpoint)
            var rendezvous_ep: ?messages.Endpoint = null;
            var inner_iter = self.membership.peers.iterator();
            while (inner_iter.next()) |inner_entry| {
                const r = inner_entry.value_ptr;
                if (r.nat_type == .public and r.state == .alive) {
                    if (r.gossip_endpoint) |ep| {
                        rendezvous_ep = ep;
                        break;
                    }
                }
            }

            if (rendezvous_ep) |rvz_ep| {
                // Initiate hole punch
                if (self.holepuncher.initiate(self.our_pubkey, peer.pubkey, self.our_public_endpoint.?)) |req| {
                    std.debug.print("  [punch] initiating punch to {x:0>2}{x:0>2}... via rendezvous\n", .{ peer.pubkey[0], peer.pubkey[1] });
                    var buf: [128]u8 = undefined;
                    const written = codec.encodeHolepunchRequest(&buf, req) catch continue;
                    self.gossipSend(buf[0..written], rvz_ep);
                }
            }
        }
    }

    // ─── Peer management ───

    pub fn registerOrUpdatePeer(self: *SwimProtocol, pubkey: [32]u8, addr: [4]u8, port: u16) void {
        self.registerOrUpdatePeerEndpoint(pubkey, messages.Endpoint.initV4(addr, port));
    }

    pub fn registerOrUpdatePeerEndpoint(self: *SwimProtocol, pubkey: [32]u8, endpoint: messages.Endpoint) void {
        self.registerOrUpdatePeerEndpointAt(pubkey, endpoint, nowNs());
    }

    fn registerOrUpdatePeerEndpointAt(self: *SwimProtocol, pubkey: [32]u8, endpoint: messages.Endpoint, now_ns: i128) void {
        // Skip self
        if (std.mem.eql(u8, &pubkey, &self.our_pubkey)) return;
        // Skip zero pubkey (used for initial seed pings)
        if (std.mem.eql(u8, &pubkey, &@as([32]u8, @splat(0)))) return;

        const existing = self.membership.peers.get(pubkey);

        if (existing) |_| {
            // Already known — mark alive
            self.membership.markAlive(pubkey, null);
        } else {
            // O(1) fast reject when full of alive peers: avoids deriving mesh IPs,
            // bumping lamport, and acquiring the write lock on every client ping
            // once MAX_MEMBERS is reached (R-1).
            if (!self.membership.canAdmitNewPeer()) return;

            // New peer — add to membership table
            self.membership.lamport +|= 1;

            // For now, derive mesh IP from pubkey (same as our derivation)
            const ip_mod = @import("../wireguard/ip.zig");
            const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(pubkey) catch return;
            const mesh_ip = ip_mod.deriveFromPubkey(pk);
            const mesh_ip6 = ip_mod.deriveIpv6FromPubkey(pk);

            self.membership.upsert(.{
                .pubkey = pubkey,
                .name = "",
                .state = .alive,
                .gossip_endpoint = endpoint,
                .wg_pubkey = null, // Will be set via gossip wg_pubkey field
                .mesh_ip = mesh_ip,
                .mesh_ip6 = mesh_ip6,
                .wg_port = 51830,
                .lamport = self.membership.lamport,
                .last_seen_ns = now_ns,
                .suspected_at_ns = null,
                .last_rtt_ns = null,
                .handshake_complete = false,
            }) catch return;

            // Don't fire onPeerJoin yet — wait for wg_pubkey via gossip
            // The callback will fire from applyGossip when wg_pubkey is received

            // Enqueue (or refresh) our own advertisement: identity, WG pubkey,
            // public endpoint.
            self.enqueueSelfGossip();

            // Also enqueue gossip about the new peer (include wg/nat info if already known)
            const peer_info = self.membership.peers.get(pubkey);
            self.enqueueGossip(.{
                .subject_pubkey = pubkey,
                .event = .join,
                .lamport = self.membership.lamport,
                .endpoint = endpoint,
                .wg_pubkey = if (peer_info) |p| p.wg_pubkey else null,
                .public_endpoint = if (peer_info) |p| p.public_endpoint else null,
                .nat_type = if (peer_info) |p| p.nat_type else .unknown,
            });

            // Also enqueue gossip for other alive peers so the joining node learns existing peers immediately in ACK
            var peer_it = self.membership.peers.iterator();
            while (peer_it.next()) |p_entry| {
                if (self.gossip_count >= self.gossip_queue.len) break;
                const p = p_entry.value_ptr;
                if (p.state != .alive) continue;
                if (std.mem.eql(u8, &p.pubkey, &self.our_pubkey)) continue;
                if (std.mem.eql(u8, &p.pubkey, &pubkey)) continue;

                var already_queued = false;
                for (0..self.gossip_count) |q_i| {
                    if (std.mem.eql(u8, &self.gossip_queue[q_i].entry.subject_pubkey, &p.pubkey)) {
                        already_queued = true;
                        break;
                    }
                }
                if (already_queued) continue;

                self.enqueueGossip(.{
                    .subject_pubkey = p.pubkey,
                    .event = .alive,
                    .lamport = p.lamport,
                    .endpoint = p.gossip_endpoint orelse p.public_endpoint,
                    .wg_pubkey = p.wg_pubkey,
                    .public_endpoint = p.public_endpoint,
                    .nat_type = p.nat_type,
                });
            }
        }
    }

    /// Owner-loop entry point after a DIRECT authenticated WG handshake.
    /// Unsigned ping/ACK and third-party gossip never move a known endpoint.
    pub fn confirmAuthenticatedEndpoint(self: *SwimProtocol, pubkey: [32]u8, endpoint: messages.Endpoint) bool {
        if (!self.isAuthorizedPeer(pubkey, null)) return false;
        const snapshot = blk: {
            self.membership.lock.lockUncancelable(zio());
            defer self.membership.lock.unlock(zio());
            const peer = self.membership.peers.getPtr(pubkey) orelse return false;
            if (self.relay_core) |core| {
                if (peer.wg_pubkey) |wg| core.markProven(wg, endpoint, nowNs());
            }
            if (peer.gossip_endpoint) |old| {
                if (std.meta.eql(old, endpoint)) return true;
            }
            peer.gossip_endpoint = endpoint;
            self.membership.setStateLocked(peer, .alive);
            peer.last_seen_ns = nowNs();
            peer.suspected_at_ns = null;
            self.membership.lamport +|= 1;
            peer.lamport = self.membership.lamport;
            break :blk peer.*;
        };
        self.enqueueGossip(.{ .subject_pubkey = pubkey, .event = .alive, .lamport = snapshot.lamport, .endpoint = endpoint, .wg_pubkey = snapshot.wg_pubkey, .public_endpoint = snapshot.public_endpoint, .nat_type = snapshot.nat_type });
        return true;
    }

    // ─── PING/timeout management ───

    /// Rate-limited control-plane send (token bucket). ALL SWIM gossip/ping/
    /// ack/ping-req/holepunch/relay traffic goes through here so it can never
    /// be amplified into a flood. Over-budget packets are dropped (counted),
    /// which is correct for an unreliable gossip protocol. Tunnel DATA does not
    /// use this path, so egress throughput is unaffected.
    fn tryGossipSend(self: *SwimProtocol, data: []const u8, endpoint: messages.Endpoint) bool {
        return self.tryGossipSendAt(data, endpoint, nowNs());
    }

    fn tryGossipSendAt(self: *SwimProtocol, data: []const u8, endpoint: messages.Endpoint, now: i128) bool {
        if (self.last_token_refill_ns == 0) self.last_token_refill_ns = now;
        const delta = now - self.last_token_refill_ns;
        if (delta > 0) {
            const elapsed_u64: u64 = if (delta >= std.math.maxInt(u64)) std.math.maxInt(u64) else @intCast(delta);
            const elapsed_s: f64 = @as(f64, @floatFromInt(elapsed_u64)) * 1e-9;
            self.last_token_refill_ns = now;
            self.send_tokens = @min(SEND_BURST, self.send_tokens + elapsed_s * SEND_RATE_PPS);
        }
        if (self.send_tokens < 1.0) {
            self.sends_dropped_ratelimit +%= 1;
            return false; // over budget: drop to protect the network
        }
        self.send_tokens -= 1.0;
        if (!self.sendPacketCopy(data, endpoint)) return false;
        self.pkts_sent +%= 1;
        return true;
    }

    fn gossipSend(self: *SwimProtocol, data: []const u8, endpoint: messages.Endpoint) void {
        _ = self.tryGossipSend(data, endpoint);
    }

    /// Answers to other nodes' pings, under their own token bucket.
    fn replySend(self: *SwimProtocol, data: []const u8, endpoint: messages.Endpoint) bool {
        return self.replySendAt(data, endpoint, nowNs());
    }

    fn replySendAt(self: *SwimProtocol, data: []const u8, endpoint: messages.Endpoint, now: i128) bool {
        if (self.last_reply_refill_ns == 0) {
            self.last_reply_refill_ns = now;
            self.reply_tokens = @floatFromInt(self.config.reply_burst);
        }
        const delta = now - self.last_reply_refill_ns;
        if (delta > 0) {
            const elapsed_u64: u64 = if (delta >= std.math.maxInt(u64)) std.math.maxInt(u64) else @intCast(delta);
            const elapsed_s: f64 = @as(f64, @floatFromInt(elapsed_u64)) * 1e-9;
            self.last_reply_refill_ns = now;
            self.reply_tokens = @min(@as(f64, @floatFromInt(self.config.reply_burst)), self.reply_tokens + elapsed_s * @as(f64, @floatFromInt(self.config.reply_pps)));
        }
        if (self.reply_tokens < 1.0) {
            self.replies_dropped_ratelimit +%= 1;
            return false;
        }
        self.reply_tokens -= 1.0;
        if (!self.sendPacketCopy(data, endpoint)) return false;
        self.pkts_sent +%= 1;
        return true;
    }

    /// Mesh peers of an opaque relay are the nodes at our seed endpoints
    /// (other relays); everyone else is a client.
    fn isMeshEndpoint(self: *const SwimProtocol, endpoint: messages.Endpoint) bool {
        for (self.seeds[0..self.seed_count]) |seed| {
            if (seed.eql(endpoint)) return true;
        }
        return false;
    }

    /// True when `endpoint` is the gossip endpoint we recorded for a member.
    fn isMemberEndpoint(self: *const SwimProtocol, endpoint: messages.Endpoint) bool {
        var iter = self.membership.peers.iterator();
        while (iter.next()) |entry| {
            const known = entry.value_ptr.gossip_endpoint orelse continue;
            if (known.eql(endpoint)) return true;
        }
        return false;
    }

    /// True when `pubkey` is a member whose recorded gossip endpoint is `endpoint`.
    fn isMemberAtEndpoint(self: *const SwimProtocol, pubkey: [32]u8, endpoint: messages.Endpoint) bool {
        const peer = self.membership.peers.get(pubkey) orelse return false;
        const known = peer.gossip_endpoint orelse return false;
        return known.eql(endpoint);
    }

    /// Answers a ping with our identity, sequence and incarnation only: no
    /// gossip, certificate or binding. For anonymous senders and for senders
    /// we do not know at the endpoint they use, so an unauthenticated ping
    /// cannot be amplified into a full answer.
    fn sendMinimalAckAt(self: *SwimProtocol, seq: u64, endpoint: messages.Endpoint, now_ns: i128) void {
        var buf: [128]u8 = undefined;
        const written = codec.encodeAck(&buf, .{
            .sender_pubkey = self.our_pubkey,
            .seq = seq,
            .incarnation = self.our_incarnation,
            .gossip = &.{},
        }) catch return;
        if (self.replySendAt(buf[0..written], endpoint, now_ns)) self.acks_sent +%= 1;
    }

    /// An opaque relay's answer to a client ping: refresh the client's claim
    /// and describe only ourselves.
    fn answerClientPing(self: *SwimProtocol, ping: *const codec.DecodedPing, sender_endpoint: messages.Endpoint, cert_verified: bool, now_ns: i128) void {
        if (std.mem.eql(u8, &ping.sender_pubkey, &@as([32]u8, @splat(0)))) return;
        self.claimForRelay(ping.sender_pubkey, ping.wg_binding, if (ping.has_org_cert) &ping.org_cert else null, cert_verified, false, now_ns);
        const own = [1]messages.GossipEntry{.{
            .subject_pubkey = self.our_pubkey,
            .event = .alive,
            .lamport = self.membership.lamport,
            .endpoint = self.our_public_endpoint,
            .wg_pubkey = self.our_wg_pubkey,
            .public_endpoint = self.our_public_endpoint,
            .nat_type = self.our_nat_type,
        }};
        var buf: [1500]u8 = undefined;
        const written = codec.encodeAck(&buf, .{
            .sender_pubkey = self.our_pubkey,
            .seq = ping.seq,
            .incarnation = self.our_incarnation,
            .gossip = &own,
            .org_cert = self.our_org_cert orelse std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
            .has_org_cert = self.our_org_cert != null,
            .wg_binding = self.our_wg_binding,
        }) catch return;
        if (self.replySendAt(buf[0..written], sender_endpoint, now_ns)) self.acks_sent +%= 1;
    }

    /// Tells the sender of a 0x50 frame we dropped why, within the relay
    /// core's status limits.
    fn sendDeliveryStatus(self: *SwimProtocol, reason: RelayCore.DropReason, frame: []const u8, src: messages.Endpoint, now_ns: i128) void {
        if (!self.delivery_status) return;
        const core = self.relay_core orelse return;
        const code = core.statusFor(reason, src, now_ns) orelse return;
        const status = AppStatus.forFrame(frame, code) orelse return;
        var out: [AppStatus.SIZE]u8 = undefined;
        AppStatus.encode(&out, status);
        _ = self.sendPacketCopy(&out, src);
    }

    fn sendPing(self: *SwimProtocol, endpoint: messages.Endpoint, target_pubkey: [32]u8) void {
        self.sendPingWithGossip(endpoint, target_pubkey, true, false);
    }

    fn sendCandidatePing(self: *SwimProtocol, endpoint: messages.Endpoint, target_pubkey: [32]u8) void {
        self.sendPingWithGossip(endpoint, target_pubkey, false, true);
    }

    fn sendPingWithGossip(self: *SwimProtocol, endpoint: messages.Endpoint, target_pubkey: [32]u8, include_gossip: bool, candidate_probe: bool) void {
        self.seq += 1;
        const gossip: []const messages.GossipEntry = if (include_gossip) self.collectGossip() else &.{};

        const ping = messages.Ping{
            .sender_pubkey = self.our_pubkey,
            .seq = self.seq,
            .incarnation = self.our_incarnation,
            .gossip = gossip,
            .org_cert = self.our_org_cert orelse std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
            .has_org_cert = self.our_org_cert != null,
            .wg_binding = self.our_wg_binding,
        };

        var buf: [1500]u8 = undefined;
        const written = codec.encodePing(&buf, ping) catch return;
        self.gossipSend(buf[0..written], endpoint);

        // Track pending
        if (self.pending_count < self.pending.len) {
            self.pending[self.pending_count] = .{
                .target_pubkey = target_pubkey,
                .target_endpoint = endpoint,
                .seq = self.seq,
                .sent_at_ns = nowNs(),
                .escalated = false,
                .candidate_probe = candidate_probe,
            };
            self.pending_count += 1;
        }
    }

    fn clearPending(self: *SwimProtocol, seq: u64) void {
        var i: usize = 0;
        while (i < self.pending_count) {
            if (self.pending[i].seq == seq) {
                // If this was an authenticated probe (or indirect escalated probe), mark target alive
                if (!self.pending[i].candidate_probe) {
                    self.membership.markAlive(self.pending[i].target_pubkey, null);
                }
                // Remove by swapping with last
                self.pending[i] = self.pending[self.pending_count - 1];
                self.pending_count -= 1;
            } else {
                i += 1;
            }
        }
    }

    fn checkTimeouts(self: *SwimProtocol) void {
        self.checkTimeoutsAt(nowNs());
    }

    fn checkTimeoutsAt(self: *SwimProtocol, now: i128) void {
        const timeout_ns: i128 = @as(i128, self.config.ping_timeout_ms) * 1_000_000;

        var i: usize = 0;
        while (i < self.pending_count) {
            const pending = &self.pending[i];
            if (now - pending.sent_at_ns > timeout_ns) {
                if (pending.candidate_probe) {
                    self.pending[i] = self.pending[self.pending_count - 1];
                    self.pending_count -= 1;
                    continue;
                }
                if (!pending.escalated) {
                    // Escalate: mark suspected + send PING-REQ
                    pending.escalated = true;
                    self.membership.suspect(pending.target_pubkey);

                    // Send PING-REQ to random peers
                    self.sendPingReqs(pending.target_pubkey, pending.seq);

                    // Extend timeout for indirect phase
                    pending.sent_at_ns = now;
                    i += 1;
                } else {
                    // Indirect also timed out — remove pending
                    self.pending[i] = self.pending[self.pending_count - 1];
                    self.pending_count -= 1;
                }
            } else {
                i += 1;
            }
        }

        // Also clean up timed-out relayed ping requests (older than 5s)
        var pr_i: usize = 0;
        while (pr_i < self.pending_req_count) {
            if (now - self.pending_reqs[pr_i].sent_at_ns > 5 * std.time.ns_per_s) {
                self.pending_reqs[pr_i] = self.pending_reqs[self.pending_req_count - 1];
                self.pending_req_count -= 1;
            } else {
                pr_i += 1;
            }
        }
    }

    fn sendPingReqs(self: *SwimProtocol, target_pubkey: [32]u8, seq: u64) void {
        var sent: u32 = 0;
        var iter = self.membership.peers.iterator();
        while (iter.next()) |entry| {
            if (sent >= self.config.ping_req_count) break;
            if (std.mem.eql(u8, &entry.key_ptr.*, &target_pubkey)) continue;
            if (entry.value_ptr.state != .alive) continue;
            if (entry.value_ptr.gossip_endpoint == null) continue;

            const ep = entry.value_ptr.gossip_endpoint.?;
            const req = messages.PingReq{
                .sender_pubkey = self.our_pubkey,
                .target_pubkey = target_pubkey,
                .seq = seq,
            };

            var buf: [128]u8 = undefined;
            const written = codec.encodePingReq(&buf, req) catch continue;
            self.gossipSend(buf[0..written], ep);
            sent += 1;
        }
    }

    fn hasPendingPing(self: *const SwimProtocol, pubkey: [32]u8) bool {
        for (self.pending[0..self.pending_count]) |pending| {
            if (std.mem.eql(u8, &pending.target_pubkey, &pubkey)) return true;
        }
        return false;
    }

    fn removeCandidateAt(self: *SwimProtocol, index: usize) void {
        self.candidate_peers[index] = self.candidate_peers[self.candidate_count - 1];
        self.candidate_count -= 1;
    }

    fn removeCandidatePeer(self: *SwimProtocol, pubkey: [32]u8) void {
        var i: usize = 0;
        while (i < self.candidate_count) {
            if (std.mem.eql(u8, &self.candidate_peers[i].pubkey, &pubkey)) {
                self.removeCandidateAt(i);
            } else {
                i += 1;
            }
        }
    }

    fn learnCandidatePeer(self: *SwimProtocol, pubkey: [32]u8, endpoint: messages.Endpoint) void {
        if (self.membership.peers.getPtr(pubkey) != null) return;

        const now = nowNs();
        for (self.candidate_peers[0..self.candidate_count]) |*candidate| {
            if (std.mem.eql(u8, &candidate.pubkey, &pubkey)) {
                if (!messages.Endpoint.eql(candidate.endpoint, endpoint)) {
                    candidate.endpoint = endpoint;
                    candidate.last_probe_ns = 0;
                    candidate.probe_count = 0;
                }
                return;
            }
        }

        if (self.candidate_count < self.candidate_peers.len) {
            self.candidate_peers[self.candidate_count] = .{
                .pubkey = pubkey,
                .endpoint = endpoint,
                .first_seen_ns = now,
            };
            self.candidate_count += 1;
            return;
        }

        var oldest: usize = 0;
        for (self.candidate_peers[1..], 1..) |candidate, i| {
            if (candidate.first_seen_ns < self.candidate_peers[oldest].first_seen_ns) {
                oldest = i;
            }
        }
        self.candidate_peers[oldest] = .{
            .pubkey = pubkey,
            .endpoint = endpoint,
            .first_seen_ns = now,
        };
    }

    fn expireCandidatePeers(self: *SwimProtocol, now: i128) void {
        var i: usize = 0;
        while (i < self.candidate_count) {
            const candidate = self.candidate_peers[i];
            if (now - candidate.first_seen_ns > CANDIDATE_TTL_NS or candidate.probe_count >= CANDIDATE_MAX_PROBES) {
                self.removeCandidateAt(i);
            } else {
                i += 1;
            }
        }
    }

    fn probeCandidatePeer(self: *SwimProtocol, now: i128) void {
        self.expireCandidatePeers(now);
        if (self.pending_count >= self.pending.len) return;

        var i: usize = 0;
        while (i < self.candidate_count) : (i += 1) {
            const candidate = &self.candidate_peers[i];
            if (self.hasPendingPing(candidate.pubkey)) continue;
            if (candidate.last_probe_ns != 0 and now - candidate.last_probe_ns < CANDIDATE_PROBE_INTERVAL_NS) continue;

            self.sendCandidatePing(candidate.endpoint, candidate.pubkey);
            candidate.last_probe_ns = now;
            candidate.probe_count += 1;
            return;
        }
    }

    // ─── Gossip management ───

    fn collectGossip(self: *SwimProtocol) []const messages.GossipEntry {
        if (self.gossip_count == 0) return &.{};
        // Clamp to the snapshot buffer size as well: max_gossip_per_message is an
        // operator-settable config value and could exceed gossip_snap.len, which
        // would overflow the fixed buffer in the copy loop below.
        // Leave room for our certificate and binding within one datagram.
        const fits = codec.maxGossipEntries(self.our_org_cert != null, self.our_wg_binding != null);
        const count = @min(@min(@min(self.gossip_count, self.config.max_gossip_per_message), self.gossip_snap.len), fits);

        // Copy entries into snapshot buffer
        for (0..count) |i| {
            self.gossip_snap[i] = self.gossip_queue[i].entry;
        }

        // Decrement broadcast counters and remove expired entries
        var write: usize = 0;
        for (0..self.gossip_count) |read| {
            if (read < count) {
                // This entry was just sent — decrement. Saturating: guards against a
                // remaining==0 slot (max_gossip_broadcasts configured to 0) underflowing.
                self.gossip_queue[read].remaining -|= 1;
            }
            if (self.gossip_queue[read].remaining > 0) {
                if (write != read) {
                    self.gossip_queue[write] = self.gossip_queue[read];
                }
                write += 1;
            }
        }
        self.gossip_count = write;

        return self.gossip_snap[0..count];
    }

    fn enqueueGossip(self: *SwimProtocol, entry: messages.GossipEntry) void {
        if (self.gossip_count < self.gossip_queue.len) {
            self.gossip_queue[self.gossip_count] = .{
                .entry = entry,
                .remaining = self.config.max_gossip_broadcasts,
            };
            self.gossip_count += 1;
        }
    }

    fn orgRevokeKnown(self: *const SwimProtocol, rev: messages.OrgCertRevoke) bool {
        for (self.org_revokes.items) |known| {
            if (std.mem.eql(u8, &known.org_pubkey, &rev.org_pubkey) and
                std.mem.eql(u8, &known.node_pubkey, &rev.node_pubkey) and
                known.reason == rev.reason and
                known.lamport == rev.lamport and
                std.mem.eql(u8, &known.signature, &rev.signature))
            {
                return true;
            }
        }
        return false;
    }

    fn rememberOrgRevoke(self: *SwimProtocol, rev: messages.OrgCertRevoke) void {
        if (self.orgRevokeKnown(rev)) return;
        self.org_revokes.append(self.membership.allocator, rev) catch |err| {
            log.warn("failed to retain org revocation for re-broadcast: {s}", .{@errorName(err)});
        };
    }

    fn enqueueOrgRevokeBroadcast(self: *SwimProtocol, rev: messages.OrgCertRevoke, broadcasts: u32) void {
        var buf: [Org.ORG_REVOKE_WIRE_SIZE]u8 = undefined;
        const written = codec.encodeOrgCertRevoke(&buf, rev) catch return;
        self.enqueueOrgControl(buf[0..written], broadcasts);
    }

    fn enqueueOrgControl(self: *SwimProtocol, data: []const u8, broadcasts: u32) void {
        if (data.len > Org.ORG_REVOKE_WIRE_SIZE) return;
        for (self.org_control_queue[0..self.org_control_count]) |slot| {
            if (slot.len == data.len and std.mem.eql(u8, slot.data[0..slot.len], data)) return;
        }
        if (self.org_control_count >= self.org_control_queue.len) return;

        var slot = OrgControlSlot{
            .data = std.mem.zeroes([Org.ORG_REVOKE_WIRE_SIZE]u8),
            .len = @intCast(data.len),
            .remaining = broadcasts,
            .next_peer_index = 0,
        };
        @memcpy(slot.data[0..data.len], data);
        self.org_control_queue[self.org_control_count] = slot;
        self.org_control_count += 1;
    }

    fn orgControlRecipientCount(self: *const SwimProtocol) usize {
        var count: usize = 0;
        var iter = self.membership.peers.iterator();
        while (iter.next()) |entry| {
            if (entry.value_ptr.state == .dead) continue;
            if (entry.value_ptr.gossip_endpoint == null) continue;
            count += 1;
        }
        return count;
    }

    fn sendOrgControlFromCursor(self: *SwimProtocol, slot: *OrgControlSlot, recipient_count: usize) bool {
        var recipient_index: usize = 0;
        var iter = self.membership.peers.iterator();
        while (iter.next()) |entry| {
            if (entry.value_ptr.state == .dead) continue;
            const ep = entry.value_ptr.gossip_endpoint orelse continue;
            const current_index = recipient_index;
            recipient_index += 1;
            if (current_index < slot.next_peer_index) continue;

            if (!self.tryGossipSend(slot.data[0..slot.len], ep)) {
                slot.next_peer_index = current_index;
                return false;
            }
            slot.next_peer_index = current_index + 1;
        }
        return slot.next_peer_index >= recipient_count;
    }

    fn broadcastOrgControlQueue(self: *SwimProtocol) void {
        if (self.org_control_count == 0) return;

        var write: usize = 0;
        for (0..self.org_control_count) |read| {
            var slot = self.org_control_queue[read];
            const recipient_count = self.orgControlRecipientCount();
            if (recipient_count == 0) {
                slot.next_peer_index = 0;
            } else {
                if (slot.next_peer_index > recipient_count) slot.next_peer_index = recipient_count;
                if (self.sendOrgControlFromCursor(&slot, recipient_count)) {
                    slot.next_peer_index = 0;
                    slot.remaining -|= 1;
                }
            }

            if (slot.remaining > 0) {
                self.org_control_queue[write] = slot;
                write += 1;
            }
        }
        self.org_control_count = write;
    }

    /// Re-sends each retained revocation once per interval. The original
    /// broadcast already went out `max_gossip_broadcasts` times; this only
    /// reaches peers that joined or missed it since.
    fn readvertiseOrgRevokes(self: *SwimProtocol, now: i128) void {
        const total = self.org_revokes.items.len;
        if (total == 0) return;
        const interval_ns: i128 = @as(i128, self.config.org_revoke_readvertise_interval_ms) * 1_000_000;
        if (interval_ns <= 0) return;
        if (now - self.last_org_revoke_readvertise_ns < interval_ns) return;
        self.last_org_revoke_readvertise_ns = now;

        // Round-robin through the retained list, so every revocation is re-sent
        // in turn even when more are retained than the control queue holds.
        if (self.org_revoke_readvertise_cursor >= total) self.org_revoke_readvertise_cursor = 0;
        for (0..@min(total, MAX_ORG_CONTROL_QUEUE)) |_| {
            self.enqueueOrgRevokeBroadcast(self.org_revokes.items[self.org_revoke_readvertise_cursor], 1);
            self.org_revoke_readvertise_cursor = (self.org_revoke_readvertise_cursor + 1) % total;
        }
    }

    /// Enqueue a fresh advertisement of ourselves (identity + wg_pubkey +
    /// endpoint). Used both for the initial join and to re-advertise after a
    /// peer restarts, so the rejoiner re-learns us and can complete the WG
    /// handshake. Bounded and queued (max_gossip_broadcasts), unlike a
    /// per-packet injection.
    fn enqueueSelfGossip(self: *SwimProtocol) void {
        const entry = messages.GossipEntry{
            .subject_pubkey = self.our_pubkey,
            .event = .alive,
            .lamport = self.membership.lamport,
            .endpoint = self.our_public_endpoint orelse messages.Endpoint.initV6(self.our_mesh_ip6, self.config.gossip_port),
            .wg_pubkey = self.our_wg_pubkey,
            .public_endpoint = self.our_public_endpoint,
            .nat_type = self.our_nat_type,
        };
        // One queued advertisement of ourselves is enough: refresh it in place
        // rather than letting repeated triggers (forged suspect/dead entries
        // about us, joins, restarts) fill the queue with copies that crowd out
        // other gossip.
        for (self.gossip_queue[0..self.gossip_count]) |*slot| {
            if (slot.entry.event == .alive and std.mem.eql(u8, &slot.entry.subject_pubkey, &self.our_pubkey)) {
                slot.* = .{ .entry = entry, .remaining = self.config.max_gossip_broadcasts };
                return;
            }
        }
        self.enqueueGossip(entry);
    }

    /// Periodically re-advertise our own identity + wg_pubkey into gossip (issue
    /// #114). wg_pubkey is otherwise offered only at one-shot registration time, so a
    /// peer that missed it — a dropped advertisement, a staggered join, or a
    /// gossip-only -> userspace-WG transition where we had no key to give — never
    /// learns it and, in a 2-node mesh, has no third party to re-gossip it, so the
    /// tunnel never forms despite healthy SWIM. This is bounded/queued
    /// (enqueueSelfGossip -> max_gossip_broadcasts) and a no-op at the receiver for
    /// peers that already hold our key (applyGossip binds wg_pubkey set-once), so it
    /// heals the gap without disturbing established tunnels. One re-advert per interval.
    fn readvertiseSelf(self: *SwimProtocol, now_ns: i128) void {
        if (self.config.self_readvertise_interval_ms == 0) return; // disabled
        const interval_ns: i128 = @as(i128, self.config.self_readvertise_interval_ms) * 1_000_000;
        if (self.last_self_readvertise_ns != 0 and now_ns - self.last_self_readvertise_ns < interval_ns) return;
        // Only advance the timer if we can actually enqueue — a full gossip queue
        // would otherwise suppress the re-advertisement for a whole interval without
        // having queued anything (enqueueGossip is a silent no-op when full).
        if (self.gossip_count >= self.gossip_queue.len) return;
        self.last_self_readvertise_ns = now_ns;
        self.enqueueSelfGossip();

        // Also re-advertise our alive peers so other peers (especially newly connected
        // peers who joined after the initial join burst) learn about the rest of the mesh!
        var it = self.membership.peers.iterator();
        while (it.next()) |entry| {
            if (self.gossip_count >= self.gossip_queue.len) break;
            const peer = entry.value_ptr;
            if (peer.state != .alive) continue;
            if (std.mem.eql(u8, &peer.pubkey, &self.our_pubkey)) continue;

            // Check if this peer is already in the gossip queue to avoid duplicates
            var already_queued = false;
            for (0..self.gossip_count) |q_i| {
                if (std.mem.eql(u8, &self.gossip_queue[q_i].entry.subject_pubkey, &peer.pubkey)) {
                    already_queued = true;
                    break;
                }
            }
            if (already_queued) continue;

            self.enqueueGossip(.{
                .subject_pubkey = peer.pubkey,
                .event = .alive,
                .lamport = peer.lamport,
                .endpoint = peer.gossip_endpoint orelse peer.public_endpoint,
                .wg_pubkey = peer.wg_pubkey,
                .public_endpoint = peer.public_endpoint,
                .nat_type = peer.nat_type,
            });
        }
    }

    /// Detect and heal a peer restart signalled by a ping/ack. A higher incarnation
    /// than we have stored means the sender restarted with the same identity.
    ///
    /// SECURITY: called only from the ping/ack handlers (past isAuthorizedPeer), but
    /// that authenticates the CLAIMED identity, NOT the packet origin — SWIM ping/ack
    /// are unsigned, so a spoofer who knows a peer's public pubkey can forge a restart
    /// claim. Two guards defang that (see S2):
    ///   1. We reject an implausibly-future incarnation (a node cannot have started in
    ///      the future). This bounds how far a forged value can advance our stored
    ///      incarnation, so pinning it can never blind us to a genuine later restart
    ///      (which carries a still-later startup time) — and it can't reach the u64
    ///      ceiling. Because the pin is thus bounded, we pin unconditionally, which
    ///      also stops steady-state pings from re-entering the heal branch (no churn).
    ///   2. If we currently hold a LIVE WireGuard tunnel to the peer — which a spoofer
    ///      cannot forge (needs the peer's WG private key) — we do NOT tear it down.
    ///      To still heal a genuine restart of a tie-break LOSER (which won't
    ///      re-initiate itself, and whose survivor is the initiator), we re-initiate
    ///      the handshake ourselves via reinitiateHandshake — a refresh, not a
    ///      teardown (WG supersedes the stale session; a spoof costs at most one
    ///      device-rate-limited rekey). Verified: heal ~1 interval in both tie-break
    ///      directions.
    ///   3. The claim must come from the endpoint we recorded for the peer; unsigned
    ///      ping/ack never move that endpoint, so a spoofer elsewhere is ignored.
    ///   4. Accepted restarts are rate limited per peer (INCARNATION_BUMP_COOLDOWN_NS),
    ///      so the teardown cannot be repeated at line rate.
    /// A forged GOSSIP rejoin still cannot reach this path at all (never called from
    /// applyGossip).
    fn handleSenderIncarnation(self: *SwimProtocol, sender_pubkey: [32]u8, incarnation: u64, sender_endpoint: messages.Endpoint) void {
        if (incarnation == 0) return; // peer predates incarnation support
        if (std.mem.eql(u8, &sender_pubkey, &self.our_pubkey)) return;
        // Guard 1: reject an implausibly-future incarnation (bounds any pin to ~now).
        if (incarnation > incarnationNow() +| INCARNATION_SKEW_NS) return;
        const peer = self.membership.peers.getPtr(sender_pubkey) orelse return;
        // Guard 3: only the peer's recorded endpoint may speak for it.
        if (peer.gossip_endpoint) |known| {
            if (!known.eql(sender_endpoint)) return;
        }
        if (peer.incarnation == 0) {
            // First incarnation seen for this peer — record it (not a restart).
            peer.incarnation = incarnation;
            return;
        }
        if (incarnation <= peer.incarnation) return; // steady state
        // Guard 4: at most one accepted restart per cooldown. The stored
        // incarnation is not advanced meanwhile, so a genuine restart inside
        // the window is picked up by the first ping after it. A peer whose
        // restart was never accepted (0) is in no cooldown: the awake clock
        // counts from boot, so comparing against the zero sentinel would
        // drop every first restart claim during our first minute of uptime.
        const now = nowNs();
        if (peer.last_incarnation_bump_ns != 0 and now - peer.last_incarnation_bump_ns < INCARNATION_BUMP_COOLDOWN_NS) return;
        peer.last_incarnation_bump_ns = now;

        // Higher (and plausibly-timed) incarnation => the peer restarted. Pin it now
        // — safe because it is bounded to ~now above, so steady-state pings stop
        // re-entering this branch while a genuine later restart is still detected.
        peer.incarnation = incarnation;
        peer.handshake_complete = false;

        // Guard 2: if we hold a live tunnel to the peer, do NOT tear it down (a
        // spoofer cannot forge it; a real restart's stale session heals below without
        // a teardown). Re-initiate the handshake ourselves so a restarted tie-break
        // LOSER (which won't initiate) still heals; the handler restricts this to when
        // we are the initiator and the WG device rate-limits it.
        if (peer.wg_pubkey) |wg| {
            if (self.handler) |h| {
                if (h.hasActiveTunnel) |hasTunnel| {
                    if (hasTunnel(h.ctx, wg)) {
                        if (h.reinitiateHandshake) |reinit| reinit(h.ctx, peer);
                        return;
                    }
                }
            }
        }

        // No live tunnel — safe to fully rebuild: re-advertise ourselves so the
        // rejoiner re-learns our identity + wg_pubkey, then tear down the stale WG
        // peer (addPeerWithEndpoint would otherwise reuse the old completed slot) and
        // re-add it fresh so the deterministic initiator re-sends a handshake
        // initiation. The tick() retransmit covers the init/ack race.
        self.enqueueSelfGossip();
        if (self.handler) |h| {
            h.onPeerDead(h.ctx, sender_pubkey);
            // Re-fetch: onPeerDead may mutate membership (rehash) and dangle `peer`.
            if (self.membership.peers.getPtr(sender_pubkey)) |p| h.onPeerJoin(h.ctx, p);
        }
    }

    /// Periodically re-drive handshakes for alive peers whose tunnel is not yet
    /// up. Re-fires onPeerJoin, which the handler makes a no-op for peers with an
    /// established session (WgDevice.hasActiveTunnel) and a (re)initiation for
    /// stalled ones. Covers the post-restart init/ack race — our re-initiation
    /// can reach the rejoiner before it has re-learned us — and any dropped
    /// initial handshake. One pass per gossip interval.
    fn retransmitStalledHandshakes(self: *SwimProtocol, now_ns: i128) void {
        if (!self.retransmit_handshakes) return; // userspace-TUN only (see field)
        const interval_ns: i128 = @as(i128, self.config.gossip_interval_ms) * 1_000_000;
        if (now_ns - self.last_handshake_retransmit_ns < interval_ns) return;
        self.last_handshake_retransmit_ns = now_ns;
        const h = self.handler orelse return;
        var iter = self.membership.peers.iterator();
        while (iter.next()) |entry| {
            const peer = entry.value_ptr;
            if (peer.state != .alive) continue;
            if (peer.wg_pubkey == null) continue;
            if (peer.gossip_endpoint == null and peer.public_endpoint == null) continue;
            h.onPeerJoin(h.ctx, peer);
        }
    }

    /// React to an unauthenticated gossip claim that a third party is failing.
    /// Marks the subject suspected locally and actively probes it, so OUR failure
    /// detector — not a remote attacker — decides whether to evict. Only peers we
    /// currently consider alive are probed, which bounds any reflected traffic to
    /// endpoints already in our (capped) membership table.
    fn suspectAndProbe(self: *SwimProtocol, subject: [32]u8) void {
        const ep = blk: {
            const peer = self.membership.peers.getPtr(subject) orelse return;
            if (peer.state != .alive) return; // already suspected/dead, or unknown
            break :blk peer.gossip_endpoint;
        };
        self.membership.suspect(subject);
        if (ep) |e| self.sendPing(e, subject);
    }

    fn applyGossip(self: *SwimProtocol, entry: messages.GossipEntry) void {
        // Self-suspicion refutation: if someone suspects/kills us, broadcast alive
        if (std.mem.eql(u8, &entry.subject_pubkey, &self.our_pubkey)) {
            if (entry.event == .suspect or entry.event == .dead) {
                // Refute by broadcasting alive with higher Lamport clock.
                // SECURITY: entry.lamport is attacker-controlled (gossip is not
                // per-entry authenticated, and the sender gate is open by default),
                // so a single forged PING with lamport==u64 max would overflow this
                // add — a panic (safe builds) or clock corruption (fast builds) from
                // one packet. Saturate instead.
                // Absorb the remote clock for causality, but bound how far one
                // attacker-controlled entry can advance ours so a forged maxInt(u64)
                // can't pin our Lamport clock at the ceiling.
                const cap = self.membership.lamport +| LAMPORT_MAX_REMOTE_JUMP;
                self.membership.lamport = @max(self.membership.lamport, @min(entry.lamport, cap)) +| 1;
                // One queued refutation is enough: enqueueSelfGossip refreshes
                // an already queued advertisement of ourselves instead of adding
                // a copy per forged entry, which would flush the gossip queue.
                self.enqueueSelfGossip();
            }
            return;
        }
        // Skip zero-pubkey entries
        if (std.mem.eql(u8, &entry.subject_pubkey, &@as([32]u8, @splat(0)))) return;

        switch (entry.event) {
            .join, .alive => {
                if (!self.isAuthorizedPeer(entry.subject_pubkey, null)) {
                    if (entry.endpoint) |ep| {
                        self.learnCandidatePeer(entry.subject_pubkey, ep);
                    }
                    return;
                }

                // The gossip endpoint is only used to LEARN about brand-new peers.
                // For peers we already track, liveness is decided by our own
                // failure detector (direct ping/ack → markAlive), never by
                // unauthenticated gossip.
                const learn_ep = entry.endpoint orelse entry.public_endpoint;
                if (learn_ep) |ep| {
                    if (self.membership.peers.getPtr(entry.subject_pubkey) == null) {
                        self.registerOrUpdatePeerEndpoint(entry.subject_pubkey, ep);
                    }
                }

                // SECURITY (M6): do NOT let gossip clear local suspicion or
                // resurrect a peer our detector has marked down. A replayed/forged
                // `alive` used to reset suspected_at_ns, letting an attacker
                // indefinitely postpone failure detection (or revive a dead peer).
                // Only direct observation clears suspicion. We still absorb the
                // additive NAT/WG discovery metadata below.
                if (self.membership.peers.getPtr(entry.subject_pubkey)) |peer| {
                    // Update public endpoint if present
                    if (entry.public_endpoint) |pub_ep| {
                        peer.public_endpoint = pub_ep;
                    }
                    // Update NAT type
                    if (entry.nat_type != .unknown) {
                        peer.nat_type = entry.nat_type;
                        peer.is_relay_capable = (entry.nat_type == .public);
                    }

                    // Update WG pubkey if present in gossip. Third-party gossip
                    // vouches for nothing, so the key is taken only when it is
                    // derived from the subject's identity, as daemon keys are:
                    // only the identity holder can use such a key. Any other
                    // key waits for the subject's own signed binding or a
                    // trusted certificate (recordWgBinding, recordPeerCertificate),
                    // so gossip cannot build a tunnel for an identity toward an
                    // attacker's key and endpoint. onPeerJoin fires only then.
                    if (entry.wg_pubkey) |wg_key| {
                        if (peer.wg_pubkey == null and Binding.isDerived(entry.subject_pubkey, wg_key)) {
                            peer.wg_pubkey = wg_key;
                            peer.wg_key_source = .derived;
                            // Re-gossip this peer's alive event so all peers learn its WG pubkey
                            self.enqueueGossip(.{
                                .subject_pubkey = entry.subject_pubkey,
                                .event = .alive,
                                .lamport = peer.lamport,
                                .endpoint = peer.gossip_endpoint,
                                .wg_pubkey = wg_key,
                                .public_endpoint = peer.public_endpoint,
                                .nat_type = peer.nat_type,
                            });
                            // Fire onPeerJoin now that we have the WG key
                            if (self.handler) |h| {
                                h.onPeerJoin(h.ctx, peer);
                            }
                        }
                    }
                }
            },
            // SECURITY (H2): gossip entries are unauthenticated and the sender gate
            // is open by default, so a single packet could previously markDead any
            // third party and tear down its WireGuard tunnel. We now only DOWNGRADE
            // the claim to local suspicion and let our OWN failure detector confirm
            // it before any eviction. A live peer answers our probe and stays alive;
            // a genuinely dead/departed peer fails our probes and is reaped by
            // expireSuspected.
            .suspect, .dead, .leave => {
                self.suspectAndProbe(entry.subject_pubkey);
            },
        }
    }
};

// ─── Tests ───

test "swim creates sequential pings" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    // Bind to port 0 for an ephemeral port — works without root
    var socket = Udp.UdpSocket.bind(0) catch |err| {
        std.debug.print("Skipping test: could not bind UDP socket: {}\n", .{err});
        return;
    };
    defer socket.close();

    var swim = SwimProtocol.init(
        &membership,
        socket,
        .{}, // SwimConfig
        @as([32]u8, @splat(1)), // our_pubkey
        @as([32]u8, @splat(2)), // our_wg_pubkey
        .{ 127, 0, 0, 1 }, // our_mesh_ip
        51821, // our_wg_port
        null, // handler
    );

    const target_pubkey = @as([32]u8, @splat(3));
    const target = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 12345);

    // Send first ping
    swim.sendPing(target, target_pubkey);
    try std.testing.expectEqual(@as(u64, 1), swim.seq);
    try std.testing.expectEqual(@as(usize, 1), swim.pending_count);
    try std.testing.expectEqual(target_pubkey, swim.pending[0].target_pubkey);
    try std.testing.expectEqual(@as(u64, 1), swim.pending[0].seq);

    // Send second ping
    swim.sendPing(messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 12346), target_pubkey);
    try std.testing.expectEqual(@as(u64, 2), swim.seq);
    try std.testing.expectEqual(@as(usize, 2), swim.pending_count);
    try std.testing.expectEqual(@as(u64, 2), swim.pending[1].seq);
}

const test_peer_endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 40000);

/// The X25519 form of an Ed25519 identity: the WireGuard key a daemon derives.
fn derivedWgKey(ed25519_pubkey: [32]u8) [32]u8 {
    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(ed25519_pubkey) catch unreachable;
    return std.crypto.dh.X25519.publicKeyFromEd25519(pk) catch unreachable;
}

fn aliveTestPeer(pk: [32]u8) Membership.Peer {
    return .{
        .pubkey = pk,
        .name = "",
        .state = .alive,
        .gossip_endpoint = test_peer_endpoint,
        .wg_pubkey = null,
        .mesh_ip = .{ 10, 99, 0, 1 },
        .wg_port = 51830,
        .lamport = 1,
        .last_seen_ns = 0,
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = false,
    };
}

const JoinCounter = struct {
    count: usize = 0,
    dead_count: usize = 0,
    last_pubkey: ?[32]u8 = null,
};

const RelayDeliveryCounter = struct {
    count: usize = 0,
    payload: [64]u8 = @splat(0),
    payload_len: usize = 0,
    addr: [4]u8 = @splat(0),
    port: u16 = 0,
};

fn countPeerJoin(ctx: *anyopaque, peer: *const Membership.Peer) void {
    const counter: *JoinCounter = @ptrCast(@alignCast(ctx));
    counter.count += 1;
    counter.last_pubkey = peer.pubkey;
}

fn ignorePeerJoin(_: *anyopaque, _: *const Membership.Peer) void {}

fn ignorePeerDead(_: *anyopaque, _: [32]u8) void {}

fn countPeerDead(ctx: *anyopaque, _: [32]u8) void {
    const counter: *JoinCounter = @ptrCast(@alignCast(ctx));
    counter.dead_count += 1;
}

fn countRelayWgPacket(ctx: *anyopaque, data: []const u8, addr: [4]u8, port: u16) void {
    const counter: *RelayDeliveryCounter = @ptrCast(@alignCast(ctx));
    counter.count += 1;
    counter.payload_len = @min(data.len, counter.payload.len);
    @memcpy(counter.payload[0..counter.payload_len], data[0..counter.payload_len]);
    counter.addr = addr;
    counter.port = port;
}

fn inertTestSocket() Udp.UdpSocket {
    const fd: Udp.SocketHandle = if (builtin.target.os.tag == .windows)
        @as(Udp.SocketHandle, @ptrFromInt(std.math.maxInt(usize)))
    else
        @as(Udp.SocketHandle, -1);
    return .{ .fd = fd, .port = 0 };
}

fn issueCertWire(org_kp: Org.OrgKeyPair, node_pubkey: [32]u8, name: []const u8) ![messages.ORG_CERT_WIRE_SIZE]u8 {
    var cert = try Org.issueCertificate(org_kp, node_pubkey, name, 0);
    var cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&cert_wire);
    return cert_wire;
}

fn issueCertV2Wire(org_kp: Org.OrgKeyPair, node_pubkey: [32]u8, wg_pubkey: [32]u8, name: []const u8) ![messages.ORG_CERT_WIRE_SIZE]u8 {
    var cert = try Org.issueCertificateV2(org_kp, node_pubkey, wg_pubkey, name, 0);
    var cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&cert_wire);
    return cert_wire;
}

fn issueDelegatedCertV2Wire(org_kp: Org.OrgKeyPair, issuer_kp: Org.OrgKeyPair, node_pubkey: [32]u8, wg_pubkey: [32]u8, name: []const u8) ![messages.ORG_CERT_WIRE_SIZE]u8 {
    var cert = try Org.issueDelegatedCertificateV2(org_kp, issuer_kp, node_pubkey, wg_pubkey, name, 0);
    var cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&cert_wire);
    return cert_wire;
}

test "relay data addressed to us is delivered as opaque WG packet" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var delivery = RelayDeliveryCounter{};
    const our_pubkey = @as([32]u8, @splat(0x11));
    const sender_pubkey = @as([32]u8, @splat(0x22));
    try membership.upsert(.{
        .pubkey = sender_pubkey,
        .name = "",
        .state = .alive,
        .gossip_endpoint = messages.Endpoint.initV4(.{ 198, 51, 100, 9 }, 40000),
        .wg_pubkey = null,
        .mesh_ip = .{ 10, 99, 0x22, 0x22 },
        .mesh_ip6 = @splat(0),
        .wg_port = 51830,
        .lamport = 1,
        .last_seen_ns = nowNs(),
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = false,
    });
    const handler = EventHandler{
        .ctx = &delivery,
        .onPeerJoin = ignorePeerJoin,
        .onPeerDead = ignorePeerDead,
        .onWgPacket = countRelayWgPacket,
    };
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, our_pubkey, @as([32]u8, @splat(0x33)), .{ 127, 0, 0, 1 }, 51821, handler);

    var wg_payload = @as([32]u8, @splat(0));
    std.mem.writeInt(u32, wg_payload[0..4], 4, .little);
    var frame: [Relay.RELAY_FRAME_HEADER_SIZE + wg_payload.len]u8 = undefined;
    const frame_len = try Relay.encodeRelayData(&frame, sender_pubkey, our_pubkey, &wg_payload);

    swim.feedPacketEndpoint(frame[0..frame_len], messages.Endpoint.initV4(.{ 198, 51, 100, 9 }, 40000));

    try std.testing.expectEqual(@as(usize, 1), delivery.count);
    try std.testing.expectEqualSlices(u8, &wg_payload, delivery.payload[0..delivery.payload_len]);
    try std.testing.expectEqual([4]u8{ 198, 51, 100, 9 }, delivery.addr);
    try std.testing.expectEqual(@as(u16, 40000), delivery.port);
}

test "relay data from unknown sender is ignored" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var delivery = RelayDeliveryCounter{};
    const our_pubkey = @as([32]u8, @splat(0x11));
    const unknown_sender = @as([32]u8, @splat(0x44));
    const handler = EventHandler{
        .ctx = &delivery,
        .onPeerJoin = ignorePeerJoin,
        .onPeerDead = ignorePeerDead,
        .onWgPacket = countRelayWgPacket,
    };
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, our_pubkey, @as([32]u8, @splat(0x33)), .{ 127, 0, 0, 1 }, 51821, handler);

    var wg_payload = @as([32]u8, @splat(0));
    std.mem.writeInt(u32, wg_payload[0..4], 4, .little);
    var frame: [Relay.RELAY_FRAME_HEADER_SIZE + wg_payload.len]u8 = undefined;
    const frame_len = try Relay.encodeRelayData(&frame, unknown_sender, our_pubkey, &wg_payload);

    swim.feedPacketEndpoint(frame[0..frame_len], messages.Endpoint.initV4(.{ 198, 51, 100, 9 }, 40000));
    try std.testing.expectEqual(@as(usize, 0), delivery.count);
}

fn issueVouch(org_kp: Org.OrgKeyPair, node_pubkey: [32]u8, lamport: u64) messages.OrgTrustVouch {
    var vouch = messages.OrgTrustVouch{
        .org_pubkey = org_kp.public_key.toBytes(),
        .vouched_pubkey = node_pubkey,
        .lamport = lamport,
        .signature = undefined,
    };
    const signed = codec.orgVouchSignedBytes(vouch);
    vouch.signature = keys.sign(&signed, org_kp.secret_key) catch unreachable;
    return vouch;
}

test "only an admitted authenticated endpoint confirmation moves a known peer" {
    var membership = Membership.MembershipTable.init(std.testing.allocator, 5000);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    const key = @as([32]u8, @splat(3));
    const old = messages.Endpoint.initV4(.{ 198, 51, 100, 1 }, 10001);
    const changed = messages.Endpoint.initV4(.{ 203, 0, 113, 1 }, 20001);
    var peer = aliveTestPeer(key);
    peer.gossip_endpoint = old;
    try membership.upsert(peer);
    try std.testing.expect(!swim.confirmAuthenticatedEndpoint(key, changed));
    swim.addAuthorizedKey(key);
    swim.registerOrUpdatePeerEndpoint(key, changed); // unsigned observation
    try std.testing.expectEqual(old, membership.peers.get(key).?.gossip_endpoint.?);
    try std.testing.expect(swim.confirmAuthenticatedEndpoint(key, changed));
    try std.testing.expectEqual(changed, membership.peers.get(key).?.gossip_endpoint.?);
    try std.testing.expect(!swim.confirmAuthenticatedEndpoint(@as([32]u8, @splat(4)), changed));
}

test "peer restart is detected by incarnation and steady state is not" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var counter = JoinCounter{};
    var swim = SwimProtocol.init(
        &membership,
        inertTestSocket(),
        .{},
        @as([32]u8, @splat(1)), // our_pubkey
        @as([32]u8, @splat(2)), // our_wg_pubkey
        .{ 127, 0, 0, 1 },
        51821,
        .{ .ctx = &counter, .onPeerJoin = countPeerJoin, .onPeerDead = ignorePeerDead },
    );

    const peer_pk = @as([32]u8, @splat(3));
    try membership.upsert(aliveTestPeer(peer_pk));

    // First incarnation observed: recorded, NOT treated as a restart.
    swim.handleSenderIncarnation(peer_pk, 100, test_peer_endpoint);
    try std.testing.expectEqual(@as(u64, 100), membership.peers.get(peer_pk).?.incarnation);
    try std.testing.expectEqual(@as(usize, 0), counter.count);

    // Same incarnation (steady-state pings): no rejoin.
    swim.handleSenderIncarnation(peer_pk, 100, test_peer_endpoint);
    try std.testing.expectEqual(@as(usize, 0), counter.count);

    // Lower incarnation (reordered/stale packet): no rejoin, no downgrade.
    swim.handleSenderIncarnation(peer_pk, 50, test_peer_endpoint);
    try std.testing.expectEqual(@as(usize, 0), counter.count);
    try std.testing.expectEqual(@as(u64, 100), membership.peers.get(peer_pk).?.incarnation);

    // Higher incarnation => the peer RESTARTED: rejoin (onPeerJoin re-fires) and
    // the stored incarnation advances.
    swim.handleSenderIncarnation(peer_pk, 200, test_peer_endpoint);
    try std.testing.expectEqual(@as(usize, 1), counter.count);
    try std.testing.expectEqual(peer_pk, counter.last_pubkey.?);
    try std.testing.expectEqual(@as(u64, 200), membership.peers.get(peer_pk).?.incarnation);

    // Incarnation 0 (peer predates the feature) is ignored.
    swim.handleSenderIncarnation(peer_pk, 0, test_peer_endpoint);
    try std.testing.expectEqual(@as(usize, 1), counter.count);

    // Our own pubkey is ignored.
    swim.handleSenderIncarnation(@as([32]u8, @splat(1)), 999, test_peer_endpoint);
    try std.testing.expectEqual(@as(usize, 1), counter.count);

    // An unknown peer is ignored (no rejoin, no crash).
    swim.handleSenderIncarnation(@as([32]u8, @splat(9)), 999, test_peer_endpoint);
    try std.testing.expectEqual(@as(usize, 1), counter.count);
}

test "gossiped join cannot admit an unauthorized subject with wg key" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var joins = JoinCounter{};
    const handler = EventHandler{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = ignorePeerDead,
    };
    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, handler);
    defer swim.deinit();
    swim.enableTrust();
    swim.addTrustedOrg(@as([32]u8, @splat(0xA0)));

    const fake_kp = keys.generate();
    const fake_peer = fake_kp.public_key.toBytes();
    swim.applyGossip(.{
        .subject_pubkey = fake_peer,
        .event = .join,
        .lamport = 10,
        .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 40000),
        .wg_pubkey = @as([32]u8, @splat(0x66)),
    });

    try std.testing.expect(membership.peers.get(fake_peer) == null);
    try std.testing.expectEqual(@as(usize, 1), swim.candidate_count);
    try std.testing.expectEqual(fake_peer, swim.candidate_peers[0].pubkey);
    try std.testing.expectEqual(@as(usize, 0), joins.count);

    try membership.upsert(aliveTestPeer(fake_peer));
    swim.applyGossip(.{
        .subject_pubkey = fake_peer,
        .event = .alive,
        .lamport = 11,
        .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 40001),
        .wg_pubkey = @as([32]u8, @splat(0x77)),
    });

    try std.testing.expect(membership.peers.get(fake_peer).?.wg_pubkey == null);
    try std.testing.expectEqual(@as(usize, 0), joins.count);
}

test "unauthorized gossip candidates are capped and probed one at a time" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    swim.addTrustedOrg(@as([32]u8, @splat(0xA0)));

    var i: usize = 0;
    while (i < MAX_CANDIDATE_PEERS + 8) : (i += 1) {
        var subject = @as([32]u8, @splat(0x51));
        subject[0] = @intCast(i + 1);
        subject[31] = @intCast(0xA0 + i);
        swim.applyGossip(.{
            .subject_pubkey = subject,
            .event = .join,
            .lamport = @intCast(i + 1),
            .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, @intCast(41000 + i)),
            .wg_pubkey = @as([32]u8, @splat(0x66)),
        });
    }

    try std.testing.expectEqual(MAX_CANDIDATE_PEERS, swim.candidate_count);
    try std.testing.expectEqual(@as(usize, 0), membership.count());
    try std.testing.expectEqual(@as(usize, 0), swim.gossip_count);

    swim.send_tokens = 0;
    swim.last_token_refill_ns = nowNs();
    const dropped_before = swim.sends_dropped_ratelimit;
    swim.probeCandidatePeer(swim.last_token_refill_ns);

    try std.testing.expectEqual(dropped_before +% 1, swim.sends_dropped_ratelimit);
    try std.testing.expectEqual(@as(usize, 1), swim.pending_count);
}

test "candidate probes do not drain queued gossip" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    swim.addTrustedOrg(@as([32]u8, @splat(0xA0)));

    const candidate = @as([32]u8, @splat(0x32));
    swim.applyGossip(.{
        .subject_pubkey = candidate,
        .event = .join,
        .lamport = 1,
        .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 41900),
    });
    swim.enqueueGossip(.{
        .subject_pubkey = @as([32]u8, @splat(0x99)),
        .event = .alive,
        .lamport = 2,
        .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 41901),
    });
    try std.testing.expectEqual(@as(usize, 1), swim.candidate_count);
    try std.testing.expectEqual(@as(usize, 1), swim.gossip_count);
    const remaining_before = swim.gossip_queue[0].remaining;

    swim.send_tokens = 0;
    swim.last_token_refill_ns = nowNs();
    swim.probeCandidatePeer(swim.last_token_refill_ns);

    try std.testing.expectEqual(@as(usize, 1), swim.pending_count);
    try std.testing.expectEqual(@as(usize, 1), swim.gossip_count);
    try std.testing.expectEqual(remaining_before, swim.gossip_queue[0].remaining);
}

test "candidate probe timeout does not escalate to ping-req" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    swim.addTrustedOrg(@as([32]u8, @splat(0xA0)));
    try membership.upsert(aliveTestPeer(@as([32]u8, @splat(0x60))));

    const candidate = @as([32]u8, @splat(0x36));
    swim.applyGossip(.{
        .subject_pubkey = candidate,
        .event = .join,
        .lamport = 1,
        .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 41910),
    });

    swim.send_tokens = 0;
    swim.last_token_refill_ns = nowNs();
    swim.probeCandidatePeer(swim.last_token_refill_ns);
    try std.testing.expectEqual(@as(usize, 1), swim.pending_count);
    try std.testing.expect(swim.pending[0].candidate_probe);
    const dropped_after_probe = swim.sends_dropped_ratelimit;

    swim.pending[0].sent_at_ns = nowNs() - (@as(i128, swim.config.ping_timeout_ms) * 1_000_000) - 1;
    swim.checkTimeouts();

    try std.testing.expectEqual(@as(usize, 0), swim.pending_count);
    try std.testing.expectEqual(dropped_after_probe, swim.sends_dropped_ratelimit);
}

test "candidate with invalid cert never graduates and is evicted" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    swim.addTrustedOrg(@as([32]u8, @splat(0xA0)));

    const candidate = @as([32]u8, @splat(0x33));
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 42000);
    swim.applyGossip(.{
        .subject_pubkey = candidate,
        .event = .join,
        .lamport = 1,
        .endpoint = endpoint,
        .wg_pubkey = @as([32]u8, @splat(0x44)),
    });
    try std.testing.expectEqual(@as(usize, 1), swim.candidate_count);

    var ack_buf: [1500]u8 = undefined;
    const invalid_cert = std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8);
    const written = try codec.encodeAck(&ack_buf, .{
        .sender_pubkey = candidate,
        .seq = 1,
        .gossip = &.{},
        .org_cert = invalid_cert,
        .has_org_cert = true,
    });
    swim.handleMessage(ack_buf[0..written], endpoint);

    try std.testing.expectEqual(@as(usize, 0), membership.count());
    try std.testing.expectEqual(@as(usize, 1), swim.candidate_count);

    swim.candidate_peers[0].probe_count = CANDIDATE_MAX_PROBES;
    swim.probeCandidatePeer(nowNs());
    try std.testing.expectEqual(@as(usize, 0), swim.candidate_count);
}

test "candidate endpoint refresh resets probes but not lifetime" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    swim.addTrustedOrg(@as([32]u8, @splat(0xA0)));

    const candidate = @as([32]u8, @splat(0x34));
    const stale_endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 42100);
    const fresh_endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 42101);
    swim.applyGossip(.{
        .subject_pubkey = candidate,
        .event = .join,
        .lamport = 1,
        .endpoint = stale_endpoint,
    });
    const first_seen = swim.candidate_peers[0].first_seen_ns;
    swim.candidate_peers[0].probe_count = CANDIDATE_MAX_PROBES;
    swim.candidate_peers[0].last_probe_ns = first_seen + 1;

    swim.applyGossip(.{
        .subject_pubkey = candidate,
        .event = .alive,
        .lamport = 2,
        .endpoint = fresh_endpoint,
    });

    try std.testing.expect(messages.Endpoint.eql(swim.candidate_peers[0].endpoint, fresh_endpoint));
    try std.testing.expectEqual(first_seen, swim.candidate_peers[0].first_seen_ns);
    try std.testing.expectEqual(@as(u8, 0), swim.candidate_peers[0].probe_count);
    try std.testing.expectEqual(@as(i128, 0), swim.candidate_peers[0].last_probe_ns);

    const expiring_candidate = @as([32]u8, @splat(0x35));
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 42102);
    swim.applyGossip(.{
        .subject_pubkey = expiring_candidate,
        .event = .join,
        .lamport = 3,
        .endpoint = endpoint,
    });
    const expiring_index: usize = if (std.mem.eql(u8, &swim.candidate_peers[0].pubkey, &expiring_candidate)) 0 else 1;
    const expired_start = nowNs() - CANDIDATE_TTL_NS - 1;
    swim.candidate_peers[expiring_index].first_seen_ns = expired_start;
    swim.candidate_peers[expiring_index].probe_count = CANDIDATE_MAX_PROBES - 1;
    swim.applyGossip(.{
        .subject_pubkey = expiring_candidate,
        .event = .alive,
        .lamport = 4,
        .endpoint = endpoint,
    });

    try std.testing.expectEqual(expired_start, swim.candidate_peers[expiring_index].first_seen_ns);
    try std.testing.expectEqual(CANDIDATE_MAX_PROBES - 1, swim.candidate_peers[expiring_index].probe_count);
    swim.probeCandidatePeer(nowNs());
    try std.testing.expectEqual(@as(usize, 1), swim.candidate_count);
    try std.testing.expect(std.mem.eql(u8, &swim.candidate_peers[0].pubkey, &candidate));
}

test "cert-only gossip candidate is probed then graduates on direct cert" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var joins = JoinCounter{};
    const handler = EventHandler{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = ignorePeerDead,
    };
    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, handler);
    defer swim.deinit();
    swim.enableTrust();

    const org_kp = Org.generateOrgKeyPair();
    const org_pubkey = org_kp.public_key.toBytes();
    swim.addTrustedOrg(org_pubkey);

    const node_kp = keys.generate();
    const node_pubkey = node_kp.public_key.toBytes();
    const cert_wire = try issueCertWire(org_kp, node_pubkey, "node-1");
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43000);
    // A daemon's derived key: gossip may install it once the node is admitted.
    const wg_key = derivedWgKey(node_pubkey);

    swim.applyGossip(.{
        .subject_pubkey = node_pubkey,
        .event = .join,
        .lamport = 1,
        .endpoint = endpoint,
        .wg_pubkey = wg_key,
    });

    try std.testing.expectEqual(@as(usize, 0), membership.count());
    try std.testing.expectEqual(@as(usize, 1), swim.candidate_count);
    try std.testing.expectEqual(@as(usize, 0), joins.count);

    swim.probeCandidatePeer(nowNs());
    try std.testing.expectEqual(@as(usize, 1), swim.pending_count);
    try std.testing.expectEqual(node_pubkey, swim.pending[0].target_pubkey);

    var ack_buf: [1500]u8 = undefined;
    const written = try codec.encodeAck(&ack_buf, .{
        .sender_pubkey = node_pubkey,
        .seq = swim.pending[0].seq,
        .gossip = &.{},
        .org_cert = cert_wire,
        .has_org_cert = true,
    });
    swim.handleMessage(ack_buf[0..written], endpoint);

    const recorded = membership.peers.get(node_pubkey).?;
    try std.testing.expectEqualSlices(u8, &org_pubkey, &recorded.org_pubkey.?);
    try std.testing.expectEqual(@as(usize, 0), swim.candidate_count);
    try std.testing.expectEqual(@as(usize, 0), swim.pending_count);
    try std.testing.expect(recorded.wg_pubkey == null);
    try std.testing.expectEqual(@as(usize, 0), joins.count);

    swim.applyGossip(.{
        .subject_pubkey = node_pubkey,
        .event = .alive,
        .lamport = 2,
        .endpoint = endpoint,
        .wg_pubkey = wg_key,
    });

    try std.testing.expectEqualSlices(u8, &wg_key, &membership.peers.get(node_pubkey).?.wg_pubkey.?);
    try std.testing.expectEqual(@as(usize, 1), joins.count);
    try std.testing.expectEqualSlices(u8, &node_pubkey, &joins.last_pubkey.?);
}

test "v2 org cert binds WireGuard key on direct cert admission" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var joins = JoinCounter{};
    const handler = EventHandler{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = countPeerDead,
    };
    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, handler);
    defer swim.deinit();
    swim.enableTrust();

    const org_kp = Org.generateOrgKeyPair();
    const org_pubkey = org_kp.public_key.toBytes();
    swim.addTrustedOrg(org_pubkey);

    const node_kp = keys.generate();
    const node_pubkey = node_kp.public_key.toBytes();
    const signed_wg = @as([32]u8, @splat(0x91));
    const cert_wire = try issueCertV2Wire(org_kp, node_pubkey, signed_wg, "node-v2");
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43100);

    var ack_buf: [1500]u8 = undefined;
    const written = try codec.encodeAck(&ack_buf, .{
        .sender_pubkey = node_pubkey,
        .seq = 1,
        .gossip = &.{},
        .org_cert = cert_wire,
        .has_org_cert = true,
    });
    swim.handleMessage(ack_buf[0..written], endpoint);

    const recorded = membership.peers.get(node_pubkey).?;
    try std.testing.expectEqualSlices(u8, &org_pubkey, &recorded.org_pubkey.?);
    try std.testing.expectEqualSlices(u8, &signed_wg, &recorded.wg_pubkey.?);
    try std.testing.expectEqual(@as(usize, 1), joins.count);
    try std.testing.expectEqual(@as(usize, 0), joins.dead_count);
}

test "v2 org cert overrides preseeded gossip WireGuard key" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var joins = JoinCounter{};
    const handler = EventHandler{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = countPeerDead,
    };
    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, handler);
    defer swim.deinit();
    swim.enableTrust();

    const org_kp = Org.generateOrgKeyPair();
    swim.addTrustedOrg(org_kp.public_key.toBytes());

    const node_kp = keys.generate();
    const node_pubkey = node_kp.public_key.toBytes();
    swim.addAuthorizedKey(node_pubkey);

    // Gossip installs the node's derived key; the certificate binds another.
    const gossip_wg = derivedWgKey(node_pubkey);
    const signed_wg = @as([32]u8, @splat(0x92));
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43101);

    swim.applyGossip(.{
        .subject_pubkey = node_pubkey,
        .event = .join,
        .lamport = 1,
        .endpoint = endpoint,
        .wg_pubkey = gossip_wg,
    });
    try std.testing.expectEqualSlices(u8, &gossip_wg, &membership.peers.get(node_pubkey).?.wg_pubkey.?);
    try std.testing.expectEqual(@as(usize, 1), joins.count);

    const cert_wire = try issueCertV2Wire(org_kp, node_pubkey, signed_wg, "node-v2");
    var ack_buf: [1500]u8 = undefined;
    const written = try codec.encodeAck(&ack_buf, .{
        .sender_pubkey = node_pubkey,
        .seq = 2,
        .gossip = &.{},
        .org_cert = cert_wire,
        .has_org_cert = true,
    });
    swim.handleMessage(ack_buf[0..written], endpoint);

    const recorded = membership.peers.get(node_pubkey).?;
    try std.testing.expectEqualSlices(u8, &signed_wg, &recorded.wg_pubkey.?);
    try std.testing.expectEqual(@as(usize, 1), joins.dead_count);
    try std.testing.expectEqual(@as(usize, 2), joins.count);
}

test "delegated v2 org cert admits and intermediate revocation evicts leaf" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var joins = JoinCounter{};
    const handler = EventHandler{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = countPeerDead,
    };
    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, handler);
    defer swim.deinit();
    swim.enableTrust();

    const org_kp = Org.generateOrgKeyPair();
    const issuer_kp = Org.generateOrgKeyPair();
    const org_pubkey = org_kp.public_key.toBytes();
    const issuer_pubkey = issuer_kp.public_key.toBytes();
    swim.addTrustedOrg(org_pubkey);

    const node_kp = keys.generate();
    const node_pubkey = node_kp.public_key.toBytes();
    const signed_wg = @as([32]u8, @splat(0x93));
    const cert_wire = try issueDelegatedCertV2Wire(org_kp, issuer_kp, node_pubkey, signed_wg, "delegated");
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43102);

    var ack_buf: [1500]u8 = undefined;
    const written = try codec.encodeAck(&ack_buf, .{
        .sender_pubkey = node_pubkey,
        .seq = 3,
        .gossip = &.{},
        .org_cert = cert_wire,
        .has_org_cert = true,
    });
    swim.handleMessage(ack_buf[0..written], endpoint);

    var recorded = membership.peers.get(node_pubkey).?;
    try std.testing.expectEqualSlices(u8, &org_pubkey, &recorded.org_pubkey.?);
    try std.testing.expectEqualSlices(u8, &issuer_pubkey, &recorded.cert_issuer_pubkey.?);
    try std.testing.expectEqualSlices(u8, &signed_wg, &recorded.wg_pubkey.?);
    try std.testing.expect(swim.isAuthorizedPeer(node_pubkey, null));

    const revoke_issuer = try Org.issueOrgRevoke(org_kp, issuer_pubkey, 2, 50);
    swim.handleOrgRevoke(revoke_issuer);

    recorded = membership.peers.get(node_pubkey).?;
    try std.testing.expect(!swim.isAuthorizedPeer(node_pubkey, cert_wire));
    try std.testing.expect(recorded.state == .dead);
    try std.testing.expectEqual(@as(usize, 1), joins.dead_count);
}

test "gossiped join still admits an individually authorized subject" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const socket = inertTestSocket();

    var joins = JoinCounter{};
    const handler = EventHandler{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = ignorePeerDead,
    };
    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, handler);
    defer swim.deinit();
    swim.enableTrust();

    const peer_kp = keys.generate();
    const peer = peer_kp.public_key.toBytes();
    const wg_key = derivedWgKey(peer); // a daemon key, which gossip may install
    swim.addAuthorizedKey(peer);
    swim.applyGossip(.{
        .subject_pubkey = peer,
        .event = .join,
        .lamport = 10,
        .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 40000),
        .wg_pubkey = wg_key,
    });

    const recorded = membership.peers.get(peer).?;
    try std.testing.expectEqualSlices(u8, &wg_key, &recorded.wg_pubkey.?);
    try std.testing.expectEqual(Membership.WgKeySource.derived, recorded.wg_key_source);
    try std.testing.expectEqual(@as(usize, 1), joins.count);
    try std.testing.expectEqualSlices(u8, &peer, &joins.last_pubkey.?);
}

test "trusted org does not admit arbitrary peers without a cert" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var socket = Udp.UdpSocket.bind(0) catch return;
    defer socket.close();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    swim.addTrustedOrg(@as([32]u8, @splat(0xA0)));

    try std.testing.expect(!swim.isAuthorizedPeer(@as([32]u8, @splat(0x55)), null));
}

test "valid trusted org cert admits and records peer until revoked" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var socket = Udp.UdpSocket.bind(0) catch return;
    defer socket.close();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();

    const org_kp = Org.generateOrgKeyPair();
    const org_pubkey = org_kp.public_key.toBytes();
    swim.addTrustedOrg(org_pubkey);

    const node_kp = keys.generate();
    const node_pubkey = node_kp.public_key.toBytes();
    var cert = try Org.issueCertificate(org_kp, node_pubkey, "node-1", 0);
    var cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&cert_wire);

    try std.testing.expect(swim.isAuthorizedPeer(node_pubkey, cert_wire));
    try std.testing.expect(!swim.isAuthorizedPeer(@as([32]u8, @splat(0x66)), cert_wire));

    try membership.upsert(aliveTestPeer(node_pubkey));
    swim.recordPeerCertificate(node_pubkey, cert_wire);

    const recorded = membership.peers.get(node_pubkey).?;
    try std.testing.expect(recorded.org_pubkey != null);
    try std.testing.expectEqualSlices(u8, &org_pubkey, &recorded.org_pubkey.?);
    try std.testing.expectEqualSlices(u8, &cert.node_name, &recorded.org_node_name);
    try std.testing.expectEqual(@as(?i64, 0), recorded.cert_expires_at);
    try std.testing.expect(swim.isAuthorizedPeer(node_pubkey, null));

    try swim.revoked_nodes.append(allocator, .{
        .org_pubkey = org_pubkey,
        .node_pubkey = node_pubkey,
    });
    try std.testing.expect(!swim.isAuthorizedPeer(node_pubkey, null));
    try std.testing.expect(!swim.isAuthorizedPeer(node_pubkey, cert_wire));
}

test "org revoke requires a valid trusted-org signature (C2 regression)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var socket = Udp.UdpSocket.bind(0) catch return; // skip if no socket
    defer socket.close();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();

    const org_kp = keys.generate();
    const org_pubkey = org_kp.public_key.toBytes();
    swim.addTrustedOrg(org_pubkey);

    const victim = @as([32]u8, @splat(0x77));
    try membership.upsert(aliveTestPeer(victim));
    const victim_cert = try issueCertWire(.{
        .public_key = org_kp.public_key,
        .secret_key = org_kp.secret_key,
    }, victim, "victim");
    swim.recordPeerCertificate(victim, victim_cert);

    // (1) Forged: trusted org pubkey but an all-zero signature → rejected.
    const forged = messages.OrgCertRevoke{ .org_pubkey = org_pubkey, .node_pubkey = victim, .reason = 2, .lamport = 5, .signature = @as([64]u8, @splat(0)) };
    swim.handleOrgRevoke(forged);
    try std.testing.expect(membership.peers.get(victim).?.state == .alive);
    try std.testing.expectEqual(@as(usize, 0), swim.revoked_nodes.items.len);

    // (2) Valid: correctly signed by the trusted org → revoked + marked dead.
    var valid = messages.OrgCertRevoke{ .org_pubkey = org_pubkey, .node_pubkey = victim, .reason = 2, .lamport = 6, .signature = undefined };
    const signed = codec.orgRevokeSignedBytes(valid);
    valid.signature = keys.sign(&signed, org_kp.secret_key) catch unreachable;
    swim.handleOrgRevoke(valid);
    try std.testing.expect(membership.peers.get(victim).?.state == .dead);
    try std.testing.expectEqual(@as(usize, 1), swim.revoked_nodes.items.len);
    try std.testing.expectEqual(@as(usize, 1), swim.org_revokes.items.len);
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);

    // (3) Untrusted org with a valid self-signature → rejected.
    const evil_kp = keys.generate();
    const evil_pub = evil_kp.public_key.toBytes();
    const victim2 = @as([32]u8, @splat(0x88));
    try membership.upsert(aliveTestPeer(victim2));
    var evil = messages.OrgCertRevoke{ .org_pubkey = evil_pub, .node_pubkey = victim2, .reason = 2, .lamport = 7, .signature = undefined };
    const evil_signed = codec.orgRevokeSignedBytes(evil);
    evil.signature = keys.sign(&evil_signed, evil_kp.secret_key) catch unreachable;
    swim.handleOrgRevoke(evil);
    try std.testing.expect(membership.peers.get(victim2).?.state == .alive);
}

test "org revokes are scoped to certificate issuer" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();

    const org_a = Org.generateOrgKeyPair();
    const org_b = Org.generateOrgKeyPair();
    const org_a_pub = org_a.public_key.toBytes();
    const org_b_pub = org_b.public_key.toBytes();
    swim.addTrustedOrg(org_a_pub);
    swim.addTrustedOrg(org_b_pub);

    const node = @as([32]u8, @splat(0x89));
    const cert_b = try issueCertWire(org_b, node, "node-b");
    try membership.upsert(aliveTestPeer(node));
    swim.recordPeerCertificate(node, cert_b);
    try std.testing.expect(swim.isAuthorizedPeer(node, null));

    const revoke_from_a = try Org.issueOrgRevoke(org_a, node, 2, 20);
    swim.handleOrgRevoke(revoke_from_a);

    try std.testing.expectEqual(@as(usize, 1), swim.revoked_nodes.items.len);
    try std.testing.expect(swim.orgRevokesNode(org_a_pub, node));
    try std.testing.expect(swim.isAuthorizedPeer(node, null));
    try std.testing.expect(swim.isAuthorizedPeer(node, cert_b));
    try std.testing.expect(membership.peers.get(node).?.state == .alive);

    const revoke_from_b = try Org.issueOrgRevoke(org_b, node, 2, 21);
    swim.handleOrgRevoke(revoke_from_b);

    try std.testing.expectEqual(@as(usize, 2), swim.revoked_nodes.items.len);
    try std.testing.expect(swim.orgRevokesNode(org_b_pub, node));
    try std.testing.expect(!swim.isAuthorizedPeer(node, null));
    try std.testing.expect(!swim.isAuthorizedPeer(node, cert_b));
    try std.testing.expect(membership.peers.get(node).?.state == .dead);
}

test "org revokes are scoped to vouch issuer" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();

    const org_a = Org.generateOrgKeyPair();
    const org_b = Org.generateOrgKeyPair();
    const org_a_pub = org_a.public_key.toBytes();
    const org_b_pub = org_b.public_key.toBytes();
    swim.addTrustedOrg(org_a_pub);
    swim.addTrustedOrg(org_b_pub);

    const node = @as([32]u8, @splat(0x8a));
    swim.handleOrgVouch(issueVouch(org_b, node, 30));
    try membership.upsert(aliveTestPeer(node));
    try std.testing.expect(swim.isAuthorizedPeer(node, null));

    const revoke_from_a = try Org.issueOrgRevoke(org_a, node, 2, 31);
    swim.handleOrgRevoke(revoke_from_a);

    try std.testing.expectEqual(@as(usize, 1), swim.revoked_nodes.items.len);
    try std.testing.expect(swim.orgRevokesNode(org_a_pub, node));
    try std.testing.expect(swim.isAuthorizedPeer(node, null));
    try std.testing.expect(membership.peers.get(node).?.state == .alive);

    const revoke_from_b = try Org.issueOrgRevoke(org_b, node, 2, 32);
    swim.handleOrgRevoke(revoke_from_b);

    try std.testing.expectEqual(@as(usize, 2), swim.revoked_nodes.items.len);
    try std.testing.expect(swim.orgRevokesNode(org_b_pub, node));
    try std.testing.expect(!swim.isAuthorizedPeer(node, null));
    try std.testing.expect(membership.peers.get(node).?.state == .dead);
}

test "queued org revoke is applied locally and retained for broadcast" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();

    const org_kp = Org.generateOrgKeyPair();
    const org_pubkey = org_kp.public_key.toBytes();
    swim.addTrustedOrg(org_pubkey);

    const victim = @as([32]u8, @splat(0x79));
    try membership.upsert(aliveTestPeer(victim));
    const cert = try issueCertWire(org_kp, victim, "victim");
    swim.recordPeerCertificate(victim, cert);
    const rev = try Org.issueOrgRevoke(org_kp, victim, 2, 10);

    swim.queueOrgCertRevoke(rev);

    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);
    try std.testing.expectEqual(@as(usize, 1), swim.org_revokes.items.len);
    try std.testing.expectEqual(@as(usize, 1), swim.revoked_nodes.items.len);
    try std.testing.expect(membership.peers.get(victim).?.state == .dead);
}

test "retained org revoke can be re-advertised without duplicate queue entries" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{ .org_revoke_readvertise_interval_ms = 1 }, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();

    const org_kp = Org.generateOrgKeyPair();
    const victim = @as([32]u8, @splat(0x7a));
    const rev = try Org.issueOrgRevoke(org_kp, victim, 2, 11);

    swim.queueOrgCertRevoke(rev);
    try std.testing.expectEqual(@as(usize, 1), swim.org_revokes.items.len);
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);

    swim.readvertiseOrgRevokes(2_000_000);
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);

    swim.org_control_count = 0;
    swim.last_org_revoke_readvertise_ns = 0;
    swim.readvertiseOrgRevokes(2_000_000);
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);
}

test "org revoke fan-out resumes after rate-limit drops" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var socket = Udp.UdpSocket.bind(0) catch return;
    defer socket.close();

    var swim = SwimProtocol.init(&membership, socket, .{ .max_gossip_broadcasts = 1 }, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);

    var i: usize = 0;
    while (i < 3) : (i += 1) {
        var peer = aliveTestPeer(@as([32]u8, @splat(@intCast(i + 3))));
        peer.gossip_endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, @intCast(43000 + i));
        try membership.upsert(peer);
    }

    const data = @as([Org.ORG_REVOKE_WIRE_SIZE]u8, @splat(0x42));
    swim.enqueueOrgControl(&data, swim.config.max_gossip_broadcasts);
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);

    swim.send_tokens = 1;
    swim.last_token_refill_ns = nowNs();
    swim.broadcastOrgControlQueue();
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);
    try std.testing.expectEqual(@as(u32, 1), swim.org_control_queue[0].remaining);
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_queue[0].next_peer_index);
    try std.testing.expectEqual(@as(u64, 1), swim.pkts_sent);

    swim.send_tokens = 1;
    swim.last_token_refill_ns = nowNs();
    swim.broadcastOrgControlQueue();
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);
    try std.testing.expectEqual(@as(u32, 1), swim.org_control_queue[0].remaining);
    try std.testing.expectEqual(@as(usize, 2), swim.org_control_queue[0].next_peer_index);
    try std.testing.expectEqual(@as(u64, 2), swim.pkts_sent);

    swim.send_tokens = 1;
    swim.last_token_refill_ns = nowNs();
    swim.broadcastOrgControlQueue();
    try std.testing.expectEqual(@as(usize, 0), swim.org_control_count);
    try std.testing.expectEqual(@as(u64, 3), swim.pkts_sent);
}

test "gossiped dead does not instantly evict a third party (H2 regression)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var socket = Udp.UdpSocket.bind(0) catch return;
    defer socket.close();

    var swim = SwimProtocol.init(&membership, socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);

    const victim = @as([32]u8, @splat(0x55));
    try membership.upsert(aliveTestPeer(victim));

    // An unauthenticated gossip "dead" about a third party must only DOWNGRADE
    // to local suspicion (to be confirmed by our own probes), never instant-kill.
    swim.applyGossip(.{ .subject_pubkey = victim, .event = .dead, .lamport = 99, .endpoint = null });
    const p = membership.peers.get(victim).?;
    try std.testing.expect(p.state != .dead);
    try std.testing.expect(p.state == .suspected);

    // A replayed "alive" from gossip must NOT clear our local suspicion (M6).
    swim.applyGossip(.{ .subject_pubkey = victim, .event = .alive, .lamport = 100, .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 40000) });
    try std.testing.expect(membership.peers.get(victim).?.state == .suspected);
}

test "forged self-dead gossip with max Lamport does not overflow (S1)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);

    // Attacker-forged gossip claiming WE are dead, with a maxed-out Lamport clock.
    // Pre-fix: `@max(lamport, u64max) + 1` overflowed -> panic (safe builds) from one packet.
    swim.applyGossip(.{ .subject_pubkey = swim.our_pubkey, .event = .dead, .lamport = std.math.maxInt(u64), .endpoint = null });

    // Bounded advance instead of wrapping, and no crash. (The original S1 fix
    // saturated the store at maxInt; the P1 follow-up now clamps the absorbed
    // remote value so it never reaches the ceiling and later increments are safe.)
    try std.testing.expect(swim.membership.lamport > 0);
    try std.testing.expect(swim.membership.lamport < std.math.maxInt(u64));
}

test "collectGossip clamps to snapshot size and tolerates zero broadcasts (S3/S4)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    // Misconfiguration: per-message cap far above gossip_snap.len, and zero broadcasts.
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{ .max_gossip_per_message = 64, .max_gossip_broadcasts = 0 }, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);

    var i: u8 = 0;
    while (i < 20) : (i += 1) {
        swim.enqueueGossip(.{ .subject_pubkey = @as([32]u8, @splat(i)), .event = .alive, .lamport = 1, .endpoint = null });
    }

    // Pre-fix: count == 20 overflowed gossip_snap[8..]; remaining==0 underflowed on decrement.
    const out = swim.collectGossip();
    try std.testing.expect(out.len <= swim.gossip_snap.len);
}

test "periodic self re-advertise re-offers our wg_pubkey (heals #114)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    const our_wg = @as([32]u8, @splat(0xAB));
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{ .self_readvertise_interval_ms = 1000 }, @as([32]u8, @splat(1)), our_wg, .{ 127, 0, 0, 1 }, 51821, null);

    // Steady state: the one-shot registration-time advertisement has already drained.
    swim.gossip_count = 0;

    // Interval elapsed -> we re-offer our identity + wg_pubkey (exactly what a peer
    // stuck with a null wg_pubkey for us needs to initiate the handshake). Pre-fix
    // this never happened, so #114's 2-node tunnel never formed.
    swim.readvertiseSelf(5_000_000_000);
    try std.testing.expect(swim.gossip_count >= 1);
    const e = swim.gossip_queue[0].entry;
    try std.testing.expectEqual(swim.our_pubkey, e.subject_pubkey);
    try std.testing.expect(e.wg_pubkey != null);
    try std.testing.expectEqual(our_wg, e.wg_pubkey.?);

    // Rate-limited: a second call within the interval does NOT enqueue again.
    const before = swim.gossip_count;
    swim.readvertiseSelf(5_000_000_500); // 500ns later, far inside the 1s (1000ms) interval
    try std.testing.expectEqual(before, swim.gossip_count);
}

test "forged max Lamport gossip is clamped, not absorbed to the u64 ceiling (P1)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    swim.membership.lamport = 100;

    // Forged self-dead with an attacker-maxed Lamport clock.
    swim.applyGossip(.{ .subject_pubkey = swim.our_pubkey, .event = .dead, .lamport = std.math.maxInt(u64), .endpoint = null });

    // Bounded advance, NOT pinned at the ceiling — so later increments can't overflow.
    try std.testing.expect(swim.membership.lamport > 100);
    try std.testing.expect(swim.membership.lamport <= 100 +| LAMPORT_MAX_REMOTE_JUMP +| 1);
    try std.testing.expect(swim.membership.lamport < std.math.maxInt(u64));
}

test "Lamport increments saturate and never overflow (P1)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    const pk = @as([32]u8, @splat(3));
    try membership.upsert(aliveTestPeer(pk));

    // Drive the clock to the ceiling, then exercise every membership transition that
    // bumps it — suspect / markAlive / markDead each did `lamport += 1` (now `+|=`).
    // On an EXISTING peer these actually reach the increment, so a plain += would
    // overflow here (panic in safe builds). All must saturate at maxInt.
    membership.lamport = std.math.maxInt(u64);
    membership.suspect(pk);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), membership.lamport);
    membership.markAlive(pk, null);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), membership.lamport);
    membership.markDead(pk);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), membership.lamport);
}

const S2TestCtx = struct {
    join_count: usize = 0,
    dead_count: usize = 0,
    reinit_count: usize = 0,
    tunnel_live: bool = false,
};
fn s2OnJoin(ctx: *anyopaque, _: *const Membership.Peer) void {
    const c: *S2TestCtx = @ptrCast(@alignCast(ctx));
    c.join_count += 1;
}
fn s2OnDead(ctx: *anyopaque, _: [32]u8) void {
    const c: *S2TestCtx = @ptrCast(@alignCast(ctx));
    c.dead_count += 1;
}
fn s2HasTunnel(ctx: *anyopaque, _: [32]u8) bool {
    const c: *S2TestCtx = @ptrCast(@alignCast(ctx));
    return c.tunnel_live;
}
fn s2Reinit(ctx: *anyopaque, _: *const Membership.Peer) void {
    const c: *S2TestCtx = @ptrCast(@alignCast(ctx));
    c.reinit_count += 1;
}

test "S2: live-tunnel restart claim never tears down; heals via re-init" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var tctx = S2TestCtx{ .tunnel_live = true };
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &tctx,
        .onPeerJoin = s2OnJoin,
        .onPeerDead = s2OnDead,
        .hasActiveTunnel = s2HasTunnel,
        .reinitiateHandshake = s2Reinit,
    });

    const v = @as([32]u8, @splat(0x77));
    var p = aliveTestPeer(v);
    p.wg_pubkey = @as([32]u8, @splat(0x88)); // we hold V's WG key — a live tunnel is possible
    p.incarnation = 100;
    try membership.upsert(p);

    // Higher (plausible) incarnation while our tunnel to V is live. A spoofer cannot
    // forge V's live WG session, so we must NOT tear the tunnel down; we heal via a
    // handshake RE-INIT (covers a restarted tie-break loser), never a teardown.
    swim.handleSenderIncarnation(v, 12345, test_peer_endpoint);

    try std.testing.expectEqual(@as(usize, 0), tctx.dead_count); // never tears the tunnel down
    try std.testing.expectEqual(@as(usize, 0), tctx.join_count); // no rebuild
    try std.testing.expectEqual(@as(usize, 1), tctx.reinit_count); // heals via re-init instead
    // Incarnation is pinned (safe: it is bounded below the future clamp), so
    // steady-state pings won't re-enter this branch and churn re-inits.
    try std.testing.expectEqual(@as(u64, 12345), membership.peers.get(v).?.incarnation);
}

test "S2: implausibly-future incarnation is rejected (pin cannot be poisoned)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var tctx = S2TestCtx{ .tunnel_live = true };
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &tctx,
        .onPeerJoin = s2OnJoin,
        .onPeerDead = s2OnDead,
        .hasActiveTunnel = s2HasTunnel,
        .reinitiateHandshake = s2Reinit,
    });

    const v = @as([32]u8, @splat(0x77));
    var p = aliveTestPeer(v);
    p.wg_pubkey = @as([32]u8, @splat(0x88));
    p.incarnation = 100;
    try membership.upsert(p);

    // A node cannot have started in the future: maxInt(u64) is implausible -> rejected
    // outright, so a forged value can't pin our incarnation near the ceiling and blind
    // us to V's real restarts.
    swim.handleSenderIncarnation(v, std.math.maxInt(u64), test_peer_endpoint);
    try std.testing.expectEqual(@as(u64, 100), membership.peers.get(v).?.incarnation); // unchanged
    try std.testing.expectEqual(@as(usize, 0), tctx.reinit_count);
    try std.testing.expectEqual(@as(usize, 0), tctx.dead_count);
}

test "S2: genuine rejoin proceeds when no live tunnel (not over-gated)" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var tctx = S2TestCtx{ .tunnel_live = false }; // tunnel down/expired (e.g. past REJECT_AFTER_TIME)
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &tctx,
        .onPeerJoin = s2OnJoin,
        .onPeerDead = s2OnDead,
        .hasActiveTunnel = s2HasTunnel,
        .reinitiateHandshake = s2Reinit,
    });

    const v = @as([32]u8, @splat(0x77));
    var p = aliveTestPeer(v);
    p.wg_pubkey = @as([32]u8, @splat(0x88));
    p.incarnation = 100;
    try membership.upsert(p);

    swim.handleSenderIncarnation(v, 200, test_peer_endpoint);

    // No live tunnel to protect -> full rebuild (teardown + re-add) and the incarnation
    // advances. Proves the gate doesn't over-suppress recovery.
    try std.testing.expectEqual(@as(usize, 1), tctx.dead_count);
    try std.testing.expectEqual(@as(usize, 1), tctx.join_count);
    try std.testing.expectEqual(@as(usize, 0), tctx.reinit_count); // rebuild path, not re-init
    try std.testing.expectEqual(@as(u64, 200), membership.peers.get(v).?.incarnation);
}

test "restart claims need the peer's endpoint and are accepted once per cooldown" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var tctx = S2TestCtx{ .tunnel_live = false };
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &tctx,
        .onPeerJoin = s2OnJoin,
        .onPeerDead = s2OnDead,
        .hasActiveTunnel = s2HasTunnel,
        .reinitiateHandshake = s2Reinit,
    });
    try std.testing.expect(INCARNATION_BUMP_COOLDOWN_NS >= 60 * std.time.ns_per_s);

    const v = @as([32]u8, @splat(0x77));
    var p = aliveTestPeer(v);
    p.wg_pubkey = @as([32]u8, @splat(0x88));
    p.incarnation = 100;
    try membership.upsert(p);

    // A higher incarnation from anywhere but V's recorded endpoint is not V's.
    swim.handleSenderIncarnation(v, 200, messages.Endpoint.initV4(.{ 203, 0, 113, 7 }, 40000));
    try std.testing.expectEqual(@as(u64, 100), membership.peers.get(v).?.incarnation);
    try std.testing.expectEqual(@as(usize, 0), tctx.dead_count);

    // From V's endpoint it is accepted once, whatever our uptime: a peer
    // whose restart was never accepted is not in a cooldown...
    swim.handleSenderIncarnation(v, 200, test_peer_endpoint);
    try std.testing.expectEqual(@as(u64, 200), membership.peers.get(v).?.incarnation);
    try std.testing.expectEqual(@as(usize, 1), tctx.dead_count);
    try std.testing.expectEqual(@as(usize, 1), tctx.join_count);

    // ...and further bumps inside the cooldown are ignored, however many arrive.
    for (0..8) |i| swim.handleSenderIncarnation(v, 300 + @as(u64, @intCast(i)), test_peer_endpoint);
    try std.testing.expectEqual(@as(u64, 200), membership.peers.get(v).?.incarnation);
    try std.testing.expectEqual(@as(usize, 1), tctx.dead_count);
    try std.testing.expectEqual(@as(usize, 1), tctx.join_count);

    // Once the cooldown has passed, the restart is picked up.
    membership.peers.getPtr(v).?.last_incarnation_bump_ns -= INCARNATION_BUMP_COOLDOWN_NS;
    swim.handleSenderIncarnation(v, 300, test_peer_endpoint);
    try std.testing.expectEqual(@as(u64, 300), membership.peers.get(v).?.incarnation);
    try std.testing.expectEqual(@as(usize, 2), tctx.dead_count);
    try std.testing.expectEqual(@as(usize, 2), tctx.join_count);
}

test "gossip installs a WireGuard key only when it is derived from the identity" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var joins = JoinCounter{};
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = countPeerDead,
    });

    // Anyone can gossip any key for an identity. Such a key is not installed
    // and no tunnel is built, so the identity cannot be impersonated on the
    // data plane by whoever gossips first.
    const node_kp = keys.generate();
    const node_pubkey = node_kp.public_key.toBytes();
    const claimed_wg = @as([32]u8, @splat(0x5A));
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43110);
    swim.applyGossip(.{ .subject_pubkey = node_pubkey, .event = .join, .lamport = 1, .endpoint = endpoint, .wg_pubkey = claimed_wg });
    try std.testing.expect(membership.peers.get(node_pubkey).?.wg_pubkey == null);
    try std.testing.expectEqual(@as(usize, 0), joins.count);
    swim.applyGossip(.{ .subject_pubkey = node_pubkey, .event = .alive, .lamport = 2, .endpoint = endpoint, .wg_pubkey = claimed_wg });
    try std.testing.expect(membership.peers.get(node_pubkey).?.wg_pubkey == null);
    try std.testing.expectEqual(@as(usize, 0), joins.count);

    // The identity's own signed binding installs the key and builds the tunnel.
    var buf: [1500]u8 = undefined;
    swim.handleMessage(try ackWithBinding(&buf, node_pubkey, try testBinding(node_kp, claimed_wg), null), endpoint);
    const bound = membership.peers.get(node_pubkey).?;
    try std.testing.expectEqualSlices(u8, &claimed_wg, &bound.wg_pubkey.?);
    try std.testing.expectEqual(Membership.WgKeySource.binding, bound.wg_key_source);
    try std.testing.expectEqual(@as(usize, 1), joins.count);
    try std.testing.expectEqual(@as(usize, 0), joins.dead_count);

    // A daemon's key is the X25519 form of its identity: only its holder can
    // use it, so gossip may install it and the tunnel is built at once.
    const daemon_pubkey = keys.generate().public_key.toBytes();
    const derived_wg = derivedWgKey(daemon_pubkey);
    swim.applyGossip(.{ .subject_pubkey = daemon_pubkey, .event = .join, .lamport = 3, .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43111), .wg_pubkey = derived_wg });
    const daemon = membership.peers.get(daemon_pubkey).?;
    try std.testing.expectEqualSlices(u8, &derived_wg, &daemon.wg_pubkey.?);
    try std.testing.expectEqual(Membership.WgKeySource.derived, daemon.wg_key_source);
    try std.testing.expectEqual(@as(usize, 2), joins.count);
}

test "forged suspicion about us queues a single refutation" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);

    for (0..20) |i| {
        swim.enqueueGossip(.{ .subject_pubkey = @as([32]u8, @splat(@intCast(i + 10))), .event = .alive, .lamport = 1, .endpoint = null });
    }
    // Eight forged entries used to queue eight self-alive slots, so four pings
    // flushed the 32-slot queue. One refutation is kept and refreshed instead.
    const events = [_]messages.MemberEvent{ .suspect, .dead };
    for (0..8) |i| {
        swim.applyGossip(.{ .subject_pubkey = swim.our_pubkey, .event = events[i % 2], .lamport = @intCast(100 + i), .endpoint = null });
    }
    try std.testing.expectEqual(@as(usize, 21), swim.gossip_count);
    var self_entries: usize = 0;
    for (swim.gossip_queue[0..swim.gossip_count]) |slot| {
        if (std.mem.eql(u8, &slot.entry.subject_pubkey, &swim.our_pubkey)) {
            self_entries += 1;
            try std.testing.expectEqual(swim.membership.lamport, slot.entry.lamport);
            try std.testing.expectEqual(swim.config.max_gossip_broadcasts, slot.remaining);
        }
    }
    try std.testing.expectEqual(@as(usize, 1), self_entries);
    // The other gossip is still queued, in order.
    try std.testing.expectEqual(@as(u8, 10), swim.gossip_queue[0].entry.subject_pubkey[0]);
    try std.testing.expectEqual(@as(u8, 29), swim.gossip_queue[19].entry.subject_pubkey[0]);
}

fn issueAlias(org_kp: Org.OrgKeyPair, name: []const u8, lamport: u64) messages.OrgAliasAnnounce {
    var ann = messages.OrgAliasAnnounce{
        .org_pubkey = org_kp.public_key.toBytes(),
        .alias = std.mem.zeroes([32]u8),
        .lamport = lamport,
        .signature = undefined,
    };
    @memcpy(ann.alias[0..name.len], name);
    const signed = codec.orgAliasSignedBytes(ann);
    ann.signature = keys.sign(&signed, org_kp.secret_key) catch unreachable;
    return ann;
}

test "an org alias is renamed only by a newer announcement" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    const org_kp = Org.generateOrgKeyPair();
    swim.addTrustedOrg(org_kp.public_key.toBytes());

    swim.handleOrgAlias(issueAlias(org_kp, "acme", 5));
    try std.testing.expectEqual(@as(usize, 1), swim.alias_count);
    try std.testing.expectEqualStrings("acme", std.mem.trimEnd(u8, &swim.alias_names[0], "\x00"));

    // A replayed or stale announcement does not roll the name back.
    swim.handleOrgAlias(issueAlias(org_kp, "stale", 3));
    try std.testing.expectEqualStrings("acme", std.mem.trimEnd(u8, &swim.alias_names[0], "\x00"));
    try std.testing.expectEqual(@as(u64, 5), swim.alias_lamports[0]);
    swim.handleOrgAlias(issueAlias(org_kp, "stale", 5));
    try std.testing.expectEqualStrings("acme", std.mem.trimEnd(u8, &swim.alias_names[0], "\x00"));

    // A newer one renames.
    swim.handleOrgAlias(issueAlias(org_kp, "acme-eu", 6));
    try std.testing.expectEqualStrings("acme-eu", std.mem.trimEnd(u8, &swim.alias_names[0], "\x00"));
    try std.testing.expectEqual(@as(u64, 6), swim.alias_lamports[0]);
    try std.testing.expectEqual(@as(usize, 1), swim.alias_count);
}

test "revocations grow dynamically beyond 1024 and expired entries can be evicted" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var joins = JoinCounter{};
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = countPeerDead,
    });
    defer swim.deinit();
    swim.enableTrust();
    const org_kp = Org.generateOrgKeyPair();
    const org_pubkey = org_kp.public_key.toBytes();
    swim.addTrustedOrg(org_pubkey);

    // Seed 1024 revocations; the 1025th must STILL be stored dynamically and enforced.
    for (0..1024) |i| {
        var node = @as([32]u8, @splat(0x10));
        std.mem.writeInt(u32, node[0..4], @intCast(i), .little);
        try swim.revoked_nodes.append(allocator, .{ .org_pubkey = org_pubkey, .node_pubkey = node });
    }

    const victim = @as([32]u8, @splat(0x7c));
    try membership.upsert(aliveTestPeer(victim));
    swim.recordPeerCertificate(victim, try issueCertWire(org_kp, victim, "victim"));
    try std.testing.expect(swim.isAuthorizedPeer(victim, null));

    swim.handleOrgRevoke(try Org.issueOrgRevoke(org_kp, victim, 2, 40));
    try std.testing.expectEqual(@as(usize, 1025), swim.revoked_nodes.items.len);
    try std.testing.expect(swim.orgRevokesNode(org_pubkey, victim));
    try std.testing.expect(!swim.isAuthorizedPeer(victim, null));
    try std.testing.expect(swim.applying_revoke == null);
    try std.testing.expect(membership.peers.get(victim).?.state == .dead);
    try std.testing.expectEqual(@as(usize, 1), joins.dead_count);

    // Expired cert revocations can be reclaimed via evictExpiredRevocation.
    const expired_node = swim.revoked_nodes.items[0].node_pubkey;
    var expired = aliveTestPeer(expired_node);
    expired.org_pubkey = org_pubkey;
    expired.cert_expires_at = 1;
    try membership.upsert(expired);
    try std.testing.expect(swim.evictExpiredRevocation());
    try std.testing.expectEqual(@as(usize, 1024), swim.revoked_nodes.items.len);
    try std.testing.expect(!swim.orgRevokesNode(org_pubkey, expired_node));
}

fn testBinding(node_kp: keys.KeyPair, wg_pubkey: [32]u8) !messages.WgBinding {
    return Binding.sign(try std.crypto.sign.Ed25519.KeyPair.fromSecretKey(node_kp.secret_key), wg_pubkey);
}

fn ackWithBinding(buf: []u8, sender: [32]u8, binding: messages.WgBinding, cert: ?[messages.ORG_CERT_WIRE_SIZE]u8) ![]const u8 {
    const written = try codec.encodeAck(buf, .{
        .sender_pubkey = sender,
        .seq = 2,
        .gossip = &.{},
        .org_cert = cert orelse std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8),
        .has_org_cert = cert != null,
        .wg_binding = binding,
    });
    return buf[0..written];
}

test "a peer's own signed WireGuard key replaces one claimed by gossip" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var joins = JoinCounter{};
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &joins,
        .onPeerJoin = countPeerJoin,
        .onPeerDead = countPeerDead,
    });

    const node_kp = keys.generate();
    const node_pubkey = node_kp.public_key.toBytes();
    const claimed_wg = derivedWgKey(node_pubkey); // a daemon key, which gossip may install
    const own_wg = @as([32]u8, @splat(0x92));
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43102);

    swim.applyGossip(.{ .subject_pubkey = node_pubkey, .event = .join, .lamport = 1, .endpoint = endpoint, .wg_pubkey = claimed_wg });
    try std.testing.expectEqualSlices(u8, &claimed_wg, &membership.peers.get(node_pubkey).?.wg_pubkey.?);

    var buf: [1500]u8 = undefined;
    swim.handleMessage(try ackWithBinding(&buf, node_pubkey, try testBinding(node_kp, own_wg), null), endpoint);

    const peer = membership.peers.get(node_pubkey).?;
    try std.testing.expectEqualSlices(u8, &own_wg, &peer.wg_pubkey.?);
    try std.testing.expectEqual(Membership.WgKeySource.binding, peer.wg_key_source);
    try std.testing.expectEqual(@as(usize, 1), joins.dead_count);
    try std.testing.expectEqual(@as(usize, 2), joins.count);

    // Repeating the binding changes nothing; gossip can no longer replace it.
    swim.handleMessage(try ackWithBinding(&buf, node_pubkey, try testBinding(node_kp, own_wg), null), endpoint);
    swim.applyGossip(.{ .subject_pubkey = node_pubkey, .event = .alive, .lamport = 2, .endpoint = endpoint, .wg_pubkey = claimed_wg });
    try std.testing.expectEqualSlices(u8, &own_wg, &membership.peers.get(node_pubkey).?.wg_pubkey.?);
    try std.testing.expectEqual(@as(usize, 1), joins.dead_count);
}

test "a binding signed by someone else is ignored" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);

    const victim = keys.generate().public_key.toBytes();
    const attacker_kp = keys.generate();
    const victim_wg = derivedWgKey(victim); // a daemon key, which gossip may install
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43103);
    swim.applyGossip(.{ .subject_pubkey = victim, .event = .join, .lamport = 1, .endpoint = endpoint, .wg_pubkey = victim_wg });

    // The attacker claims the victim's identity with its own key, signed by itself.
    var buf: [1500]u8 = undefined;
    swim.handleMessage(try ackWithBinding(&buf, victim, try testBinding(attacker_kp, @as([32]u8, @splat(0x66))), null), endpoint);

    const peer = membership.peers.get(victim).?;
    try std.testing.expectEqualSlices(u8, &victim_wg, &peer.wg_pubkey.?);
    try std.testing.expectEqual(Membership.WgKeySource.derived, peer.wg_key_source);
}

test "a self-signed binding never overrides a certificate-bound key" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    const org_kp = Org.generateOrgKeyPair();
    swim.addTrustedOrg(org_kp.public_key.toBytes());

    const node_kp = keys.generate();
    const node_pubkey = node_kp.public_key.toBytes();
    const cert_wg = @as([32]u8, @splat(0x92));
    const other_wg = @as([32]u8, @splat(0x93));
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43104);

    var buf: [1500]u8 = undefined;
    const cert_wire = try issueCertV2Wire(org_kp, node_pubkey, cert_wg, "node");
    swim.handleMessage(try ackWithBinding(&buf, node_pubkey, try testBinding(node_kp, cert_wg), cert_wire), endpoint);
    try std.testing.expectEqual(Membership.WgKeySource.certificate, membership.peers.get(node_pubkey).?.wg_key_source);

    swim.handleMessage(try ackWithBinding(&buf, node_pubkey, try testBinding(node_kp, other_wg), null), endpoint);
    const peer = membership.peers.get(node_pubkey).?;
    try std.testing.expectEqualSlices(u8, &cert_wg, &peer.wg_pubkey.?);
    try std.testing.expectEqual(Membership.WgKeySource.certificate, peer.wg_key_source);
}

test "our pings and acks advertise our binding and fit one datagram" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    swim.setWgBinding(.{ .wg_pubkey = @as([32]u8, @splat(2)), .signature = @as([64]u8, @splat(9)) });
    swim.setOrgCert(@as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xC7)));

    for (0..12) |i| {
        swim.enqueueGossip(.{
            .subject_pubkey = @as([32]u8, @splat(@intCast(i + 10))),
            .event = .alive,
            .lamport = i,
            .endpoint = messages.Endpoint.initV4(.{ 10, 0, 0, @intCast(i) }, 51821),
            .wg_pubkey = @as([32]u8, @splat(@intCast(i + 40))),
        });
    }
    const gossip = swim.collectGossip();
    try std.testing.expectEqual(codec.maxGossipEntries(true, true), gossip.len);
}

fn testSleepMs(ms: u64) void {
    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(ms * std.time.ns_per_ms), .awake) catch {};
}

/// Receives the next datagram whose first byte is `kind` within a short
/// wait; other datagrams are skipped.
fn testReceive(socket: Udp.UdpSocket, buf: []u8, kind: u8) ?[]const u8 {
    var tries: usize = 0;
    while (tries < 50) : (tries += 1) {
        while (socket.recvFrom(buf) catch null) |r| {
            if (r.data.len > 0 and r.data[0] == kind) return r.data;
        }
        testSleepMs(2);
    }
    return null;
}

fn loopback(socket: Udp.UdpSocket) messages.Endpoint {
    return messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, socket.port);
}

fn testAppFrame(buf: []u8, dest: [32]u8, sender: [32]u8) []const u8 {
    buf[0] = 0x50;
    @memcpy(buf[1..33], &dest);
    @memcpy(buf[33..65], &sender);
    @memset(buf[65..120], 0xAB);
    return buf[0..120];
}

/// A relay with real loopback sockets for itself and two clients.
const ForwardFixture = struct {
    membership: Membership.MembershipTable,
    relay_socket: Udp.UdpSocket,
    alice_socket: Udp.UdpSocket,
    bob_socket: Udp.UdpSocket,

    fn init() !ForwardFixture {
        var relay_socket = try Udp.UdpSocket.bind(0);
        errdefer relay_socket.close();
        var alice_socket = try Udp.UdpSocket.bind(0);
        errdefer alice_socket.close();
        const bob_socket = try Udp.UdpSocket.bind(0);
        return .{
            .membership = Membership.MembershipTable.init(std.testing.allocator, 5000),
            .relay_socket = relay_socket,
            .alice_socket = alice_socket,
            .bob_socket = bob_socket,
        };
    }

    fn deinit(self: *ForwardFixture) void {
        self.membership.deinit();
        self.relay_socket.close();
        self.alice_socket.close();
        self.bob_socket.close();
    }
};

test "mobile contexts never forward frames addressed to others" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    try std.testing.expectEqual(Forwarding.none, swim.forwarding);

    const alice = @as([32]u8, @splat(0xA1));
    const bob = @as([32]u8, @splat(0xB0));
    swim.registerOrUpdatePeerEndpoint(alice, loopback(f.alice_socket));
    swim.registerOrUpdatePeerEndpoint(bob, loopback(f.bob_socket));

    var frame_buf: [256]u8 = undefined;
    swim.handleMessage(testAppFrame(&frame_buf, bob, alice), loopback(f.alice_socket));
    var buf: [1500]u8 = undefined;
    try std.testing.expect(testReceive(f.bob_socket, &buf, 0x50) == null);
}

test "endpoint-match forwarding refuses frames from anywhere but the sender's endpoint" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    swim.forwarding = .endpoint_match;

    const alice = @as([32]u8, @splat(0xA1));
    const bob = @as([32]u8, @splat(0xB0));
    swim.registerOrUpdatePeerEndpoint(alice, loopback(f.alice_socket));
    swim.registerOrUpdatePeerEndpoint(bob, loopback(f.bob_socket));

    var frame_buf: [256]u8 = undefined;
    var buf: [1500]u8 = undefined;
    const frame = testAppFrame(&frame_buf, bob, alice);
    // A third party naming Alice as sender is dropped.
    swim.handleMessage(frame, messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 9));
    try std.testing.expect(testReceive(f.bob_socket, &buf, 0x50) == null);
    // Alice's own endpoint is forwarded.
    swim.handleMessage(frame, loopback(f.alice_socket));
    const got = testReceive(f.bob_socket, &buf, 0x50) orelse return error.NotForwarded;
    try std.testing.expectEqualSlices(u8, frame, got);
}

const TestRelayClient = struct {
    identity: [32]u8,
    wg_private: [32]u8,
    wg_public: [32]u8,
    binding: messages.WgBinding,

    fn init(seed_byte: u8) !TestRelayClient {
        const seed = @as([32]u8, @splat(seed_byte));
        const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed);
        var private = seed;
        private[0] &= 248;
        private[31] &= 127;
        private[31] |= 64;
        const public = std.crypto.dh.X25519.recoverPublicKey(private);
        return .{ .identity = kp.public_key.toBytes(), .wg_private = private, .wg_public = public, .binding = try Binding.signWithSeed(seed, public) };
    }

    /// Pings the relay with its binding, then proves its endpoint with a
    /// Noise handshake, checking the relay's response.
    fn join(self: *const TestRelayClient, swim: *SwimProtocol, socket: Udp.UdpSocket, relay_wg: [32]u8) !void {
        var buf: [1500]u8 = undefined;
        const ping_len = try codec.encodePing(&buf, .{ .sender_pubkey = self.identity, .seq = 1, .gossip = &.{}, .wg_binding = self.binding });
        swim.handleMessage(buf[0..ping_len], loopback(socket));

        var hs = try WgNoise.Handshake.init(self.wg_private, self.wg_public, relay_wg);
        defer hs.deinit();
        const initiation = try hs.createInitiation(11);
        swim.handleMessage(std.mem.asBytes(&initiation), loopback(socket));
        const response = testReceive(socket, &buf, 2) orelse return error.NoHandshakeResponse;
        if (response.len != @sizeOf(WgNoise.HandshakeResponse)) return error.BadResponse;
        var msg: WgNoise.HandshakeResponse = undefined;
        @memcpy(std.mem.asBytes(&msg), response);
        try hs.consumeResponse(&msg);
    }
};

const WgNoise = @import("../wireguard/noise.zig");

test "authenticated relays forward only for senders proven by handshake" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    var relay_private = @as([32]u8, @splat(0x77));
    relay_private[0] &= 248;
    relay_private[31] &= 127;
    relay_private[31] |= 64;
    const relay_public = std.crypto.dh.X25519.recoverPublicKey(relay_private);

    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), relay_public, .{ 127, 0, 0, 1 }, 51821, null);
    var core = try RelayCore.RelayCore.init(std.testing.allocator, .{ .max_clients = 64, .max_unproven = 16, .max_claims = 64, .max_handshake_sources = 64 }, relay_private, relay_public, swim.relayAdmission(), nowNs());
    defer core.deinit();
    swim.relay_core = &core;
    swim.forwarding = .authenticated;

    const alice = try TestRelayClient.init(0x11);
    const bob = try TestRelayClient.init(0x22);
    try alice.join(&swim, f.alice_socket, relay_public);
    try bob.join(&swim, f.bob_socket, relay_public);
    try std.testing.expectEqual(@as(u32, 2), core.provenCount());

    var frame_buf: [256]u8 = undefined;
    var buf: [1500]u8 = undefined;
    const frame = testAppFrame(&frame_buf, bob.identity, alice.identity);
    swim.handleMessage(frame, loopback(f.alice_socket));
    const got = testReceive(f.bob_socket, &buf, 0x50) orelse return error.NotForwarded;
    try std.testing.expectEqualSlices(u8, frame, got);

    // Alice's identity from Bob's endpoint, and from an unproven endpoint.
    var spoof_buf: [256]u8 = undefined;
    swim.handleMessage(testAppFrame(&spoof_buf, bob.identity, alice.identity), loopback(f.bob_socket));
    swim.handleMessage(frame, messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 9));
    try std.testing.expect(testReceive(f.bob_socket, &buf, 0x50) == null);
    try std.testing.expectEqual(@as(u64, 1), core.stats.droppedFor(.spoofed_sender));
    try std.testing.expectEqual(@as(u64, 1), core.stats.droppedFor(.unproven_sender));
}

test "a trust reload replaces keys and never opens a node that enforced trust" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 100);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    const alice = @as([32]u8, @splat(0xA1));
    const bob = @as([32]u8, @splat(0xB0));
    const org = @as([32]u8, @splat(0x0C));
    swim.addAuthorizedKey(alice);
    swim.enableTrust();

    swim.replaceTrust(&.{}, &.{});
    try std.testing.expect(swim.enforce_trust);
    try std.testing.expect(!swim.isAuthorizedPeer(alice, null));

    swim.replaceTrust(&.{bob}, &.{org});
    try std.testing.expect(swim.isAuthorizedPeer(bob, null));
    try std.testing.expect(!swim.isAuthorizedPeer(alice, null));
    try std.testing.expect(swim.isOrgAuthorizedPeer(org));
}

test "reload requests run once on the event loop and re-check relay clients" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 100);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    var core = try RelayCore.RelayCore.init(allocator, .{ .max_clients = 16, .max_unproven = 4, .max_claims = 16, .max_handshake_sources = 16 }, @as([32]u8, @splat(0x40)), @as([32]u8, @splat(0x41)), swim.relayAdmission(), 0);
    defer core.deinit();
    swim.relay_core = &core;

    const Counter = struct {
        runs: usize = 0,
        fn run(raw: *anyopaque, s: *SwimProtocol) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.runs += 1;
            s.replaceTrust(&.{}, &.{});
        }
    };
    var counter = Counter{};
    swim.reload_hook = .{ .ctx = &counter, .run = Counter.run };

    swim.tickTimersOnly();
    try std.testing.expectEqual(@as(usize, 0), counter.runs);
    const epoch = core.trust_epoch;
    swim.reload_requested.store(true, .release);
    swim.tickTimersOnly();
    swim.tickTimersOnly();
    try std.testing.expectEqual(@as(usize, 1), counter.runs);
    try std.testing.expect(core.trust_epoch != epoch);
}

test "retained revocations are re-sent once per interval, not as fresh broadcasts" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 100);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{ .org_revoke_readvertise_interval_ms = 1 }, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    const org_kp = Org.generateOrgKeyPair();
    const rev = try Org.issueOrgRevoke(org_kp, @as([32]u8, @splat(0x7b)), 2, 12);
    swim.queueOrgCertRevoke(rev);
    try std.testing.expectEqual(swim.config.max_gossip_broadcasts, swim.org_control_queue[0].remaining);

    swim.org_control_count = 0;
    swim.readvertiseOrgRevokes(2_000_000);
    try std.testing.expectEqual(@as(usize, 1), swim.org_control_count);
    try std.testing.expectEqual(@as(u32, 1), swim.org_control_queue[0].remaining);
    // The default interval is minutes, not the self re-advertise seconds.
    try std.testing.expect((SwimConfig{}).org_revoke_readvertise_interval_ms >= 60_000);
}

const TestRelay = struct {
    private: [32]u8,
    public: [32]u8,

    fn init() !TestRelay {
        var private = @as([32]u8, @splat(0x77));
        private[0] &= 248;
        private[31] &= 127;
        private[31] |= 64;
        return .{ .private = private, .public = std.crypto.dh.X25519.recoverPublicKey(private) };
    }
};

test "opaque relays keep clients out of membership and describe only themselves" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    const relay = try TestRelay.init();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), relay.public, .{ 127, 0, 0, 1 }, 51821, null);
    var core = try RelayCore.RelayCore.init(std.testing.allocator, .{ .max_clients = 64, .max_unproven = 16, .max_claims = 64, .max_handshake_sources = 64 }, relay.private, relay.public, swim.relayAdmission(), nowNs());
    defer core.deinit();
    swim.relay_core = &core;
    swim.forwarding = .authenticated;
    swim.opaque_relay = true;
    swim.setPublicEndpoint(loopback(f.relay_socket), .public);

    const alice = try TestRelayClient.init(0x11);
    const bob = try TestRelayClient.init(0x22);
    try bob.join(&swim, f.bob_socket, relay.public);

    // Alice's ping is answered with the relay's own entry and nothing about Bob.
    var buf: [1500]u8 = undefined;
    const ping_len = try codec.encodePing(&buf, .{ .sender_pubkey = alice.identity, .seq = 9, .gossip = &.{}, .wg_binding = alice.binding });
    swim.handleMessage(buf[0..ping_len], loopback(f.alice_socket));
    var recv_buf: [1500]u8 = undefined;
    const ack_bytes = testReceive(f.alice_socket, &recv_buf, @backingInt(messages.MessageType.ack)) orelse return error.NoAck;
    const ack = (try codec.decode(ack_bytes)).ack;
    try std.testing.expectEqual(@as(u64, 9), ack.seq);
    try std.testing.expectEqual(@as(u8, 1), ack.gossip_count);
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(1)), &ack.gossip()[0].subject_pubkey);
    try std.testing.expectEqual(messages.NatType.public, ack.gossip()[0].nat_type);
    try std.testing.expect(ack.wg_binding == null); // our test relay set none
    try std.testing.expect(std.mem.indexOf(u8, ack_bytes, &bob.identity) == null);

    // Clients never enter membership, yet proven clients still reach each other.
    try alice.join(&swim, f.alice_socket, relay.public);
    try std.testing.expectEqual(@as(usize, 0), f.membership.peers.count());
    var frame_buf: [256]u8 = undefined;
    const frame = testAppFrame(&frame_buf, bob.identity, alice.identity);
    swim.handleMessage(frame, loopback(f.alice_socket));
    const got = testReceive(f.bob_socket, &recv_buf, 0x50) orelse return error.NotForwarded;
    try std.testing.expectEqualSlices(u8, frame, got);

    // Opaque relays do not probe or rendezvous on behalf of clients.
    const req_len = try codec.encodePingReq(&buf, .{ .sender_pubkey = alice.identity, .target_pubkey = bob.identity, .seq = 3 });
    swim.handleMessage(buf[0..req_len], loopback(f.alice_socket));
    try std.testing.expectEqual(@as(usize, 0), swim.pending_req_count);
}

test "frames the relay drops are answered with a delivery status" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    const relay = try TestRelay.init();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), relay.public, .{ 127, 0, 0, 1 }, 51821, null);
    var core = try RelayCore.RelayCore.init(std.testing.allocator, .{ .max_clients = 64, .max_unproven = 16, .max_claims = 64, .max_handshake_sources = 64 }, relay.private, relay.public, swim.relayAdmission(), nowNs());
    defer core.deinit();
    swim.relay_core = &core;
    swim.forwarding = .authenticated;

    const alice = try TestRelayClient.init(0x11);
    const bob = try TestRelayClient.init(0x22);
    var frame_buf: [256]u8 = undefined;
    var recv_buf: [1500]u8 = undefined;

    // Alice has not proven her endpoint: she is asked to handshake.
    const early = testAppFrame(&frame_buf, bob.identity, alice.identity);
    swim.handleMessage(early, loopback(f.alice_socket));
    const first = AppStatus.decode(testReceive(f.alice_socket, &recv_buf, AppStatus.TYPE) orelse return error.NoStatus).?;
    try std.testing.expectEqual(AppStatus.Code.handshake_again, first.code);
    try std.testing.expectEqualSlices(u8, &bob.identity, &first.destination);
    try std.testing.expectEqualSlices(u8, early[65..77], &first.nonce);

    // Proven, but Bob is not here: offline.
    try alice.join(&swim, f.alice_socket, relay.public);
    swim.handleMessage(testAppFrame(&frame_buf, bob.identity, alice.identity), loopback(f.alice_socket));
    const second = AppStatus.decode(testReceive(f.alice_socket, &recv_buf, AppStatus.TYPE) orelse return error.NoStatus).?;
    try std.testing.expectEqual(AppStatus.Code.offline, second.code);

    // Operators can turn statuses off.
    swim.delivery_status = false;
    swim.handleMessage(testAppFrame(&frame_buf, bob.identity, alice.identity), loopback(f.alice_socket));
    try std.testing.expect(testReceive(f.alice_socket, &recv_buf, AppStatus.TYPE) == null);
}

test "answers to pings have their own budget" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    // Our own discovery budget is spent; answers still go out.
    swim.send_tokens = 0;
    swim.last_token_refill_ns = nowNs();
    var buf: [512]u8 = undefined;
    const len = try codec.encodePing(&buf, .{ .sender_pubkey = @as([32]u8, @splat(0xA1)), .seq = 4, .gossip = &.{} });
    swim.handleMessage(buf[0..len], loopback(f.alice_socket));
    var recv_buf: [1500]u8 = undefined;
    const ack = testReceive(f.alice_socket, &recv_buf, @backingInt(messages.MessageType.ack)) orelse return error.NoAck;
    try std.testing.expectEqual(@as(u64, 4), (try codec.decode(ack)).ack.seq);
}

test "only members pinging from their recorded endpoint get a full answer" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    swim.setWgBinding(.{ .wg_pubkey = @as([32]u8, @splat(2)), .signature = @as([64]u8, @splat(9)) });
    swim.setOrgCert(@as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xC7)));
    swim.setPublicEndpoint(loopback(f.relay_socket), .public);
    const alice = @as([32]u8, @splat(0xA1));
    var buf: [1500]u8 = undefined;
    var recv_buf: [1500]u8 = undefined;

    // First contact: Alice is not a member yet, so she gets a minimal ACK (and
    // becomes a member at her endpoint).
    var len = try codec.encodePing(&buf, .{ .sender_pubkey = alice, .seq = 1, .gossip = &.{} });
    swim.handleMessage(buf[0..len], loopback(f.alice_socket));
    var ack = (try codec.decode(testReceive(f.alice_socket, &recv_buf, @backingInt(messages.MessageType.ack)) orelse return error.NoAck)).ack;
    try std.testing.expectEqual(@as(u64, 1), ack.seq);
    try std.testing.expectEqual(@as(u8, 0), ack.gossip_count);
    try std.testing.expect(!ack.has_org_cert);
    try std.testing.expect(ack.wg_binding == null);
    try std.testing.expect(f.membership.peers.get(alice) != null);

    // From her endpoint, a member gets gossip, our certificate and our binding.
    len = try codec.encodePing(&buf, .{ .sender_pubkey = alice, .seq = 2, .gossip = &.{} });
    swim.handleMessage(buf[0..len], loopback(f.alice_socket));
    ack = (try codec.decode(testReceive(f.alice_socket, &recv_buf, @backingInt(messages.MessageType.ack)) orelse return error.NoAck)).ack;
    try std.testing.expectEqual(@as(u64, 2), ack.seq);
    try std.testing.expect(ack.gossip_count > 0);
    try std.testing.expect(ack.has_org_cert);
    try std.testing.expect(ack.wg_binding != null);

    // Alice's identity from another source gets the minimal answer there.
    len = try codec.encodePing(&buf, .{ .sender_pubkey = alice, .seq = 3, .gossip = &.{} });
    swim.handleMessage(buf[0..len], loopback(f.bob_socket));
    ack = (try codec.decode(testReceive(f.bob_socket, &recv_buf, @backingInt(messages.MessageType.ack)) orelse return error.NoAck)).ack;
    try std.testing.expectEqual(@as(u64, 3), ack.seq);
    try std.testing.expectEqual(@as(u8, 0), ack.gossip_count);
    try std.testing.expect(!ack.has_org_cert);
    try std.testing.expect(ack.wg_binding == null);
}

test "an all-zero sender is authorized for nothing and its requests are dropped" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.setPublicEndpoint(loopback(f.relay_socket), .cone);
    const bob = @as([32]u8, @splat(0xB0));
    swim.registerOrUpdatePeerEndpoint(bob, loopback(f.bob_socket));
    const zero = @as([32]u8, @splat(0));
    var buf: [1500]u8 = undefined;
    var recv_buf: [1500]u8 = undefined;

    // A rendezvous request in nobody's name, even from a member's endpoint,
    // starts no session and gets no answer.
    var len = try codec.encodeHolepunchRequest(&buf, .{ .sender_pubkey = zero, .target_pubkey = swim.our_pubkey, .public_endpoint = loopback(f.alice_socket), .token = @as([16]u8, @splat(0x42)) });
    swim.handleMessage(buf[0..len], loopback(f.bob_socket));
    try std.testing.expectEqual(@as(usize, 0), swim.holepuncher.activeCount());
    try std.testing.expect(testReceive(f.bob_socket, &recv_buf, 0x34) == null);
    // Nor is one forwarded on its behalf.
    len = try codec.encodeHolepunchRequest(&buf, .{ .sender_pubkey = zero, .target_pubkey = bob, .public_endpoint = loopback(f.alice_socket), .token = @as([16]u8, @splat(0x42)) });
    swim.handleMessage(buf[0..len], loopback(f.bob_socket));
    try std.testing.expect(testReceive(f.bob_socket, &recv_buf, 0x33) == null);

    // An anonymous (all-zero) ping gets only a minimal ACK (no gossip, no cert,
    // no binding) and never registers a member, candidate, or gossip entry.
    const hint = [1]messages.GossipEntry{.{ .subject_pubkey = @as([32]u8, @splat(0xD1)), .event = .join, .lamport = 5, .endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 45000) }};
    len = try codec.encodePing(&buf, .{ .sender_pubkey = zero, .seq = 7, .gossip = &hint });
    swim.handleMessage(buf[0..len], loopback(f.alice_socket));
    const hello_ack_bytes = testReceive(f.alice_socket, &recv_buf, @backingInt(messages.MessageType.ack)) orelse return error.NoAck;
    const hello_ack = (try codec.decode(hello_ack_bytes)).ack;
    try std.testing.expectEqual(@as(u64, 7), hello_ack.seq);
    try std.testing.expectEqual(@as(u8, 0), hello_ack.gossip_count);
    try std.testing.expect(!hello_ack.has_org_cert);
    try std.testing.expect(hello_ack.wg_binding == null);
    try std.testing.expectEqual(@as(usize, 1), f.membership.count());
    try std.testing.expectEqual(@as(usize, 0), swim.candidate_count);

    // Under trust enforcement the zero identity is authorized for nothing, so
    // it cannot be admitted as a relay client either.
    swim.enableTrust();
    try std.testing.expect(!swim.isAuthorizedPeer(zero, null));
    try std.testing.expect(!swim.isAllowedRelayParticipant(zero));
}

test "holepunch requests act only for members and only from a member's endpoint" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    swim.setPublicEndpoint(loopback(f.relay_socket), .cone);

    const alice = @as([32]u8, @splat(0xA1));
    const bob = @as([32]u8, @splat(0xB0));
    const stranger = @as([32]u8, @splat(0xC3));
    swim.registerOrUpdatePeerEndpoint(alice, loopback(f.alice_socket));
    const attacker_ep = messages.Endpoint.initV4(.{ 203, 0, 113, 9 }, 4444);
    const token = @as([16]u8, @splat(0x42));
    var buf: [128]u8 = undefined;
    var recv_buf: [1500]u8 = undefined;

    // A non-member initiator, even from Alice's endpoint: nothing happens.
    var len = try codec.encodeHolepunchRequest(&buf, .{ .sender_pubkey = stranger, .target_pubkey = swim.our_pubkey, .public_endpoint = attacker_ep, .token = token });
    swim.handleMessage(buf[0..len], loopback(f.alice_socket));
    try std.testing.expectEqual(@as(usize, 0), swim.holepuncher.activeCount());
    try std.testing.expect(testReceive(f.alice_socket, &recv_buf, 0x34) == null);

    // Alice named as initiator, but from an endpoint that is no member's.
    len = try codec.encodeHolepunchRequest(&buf, .{ .sender_pubkey = alice, .target_pubkey = swim.our_pubkey, .public_endpoint = attacker_ep, .token = token });
    swim.handleMessage(buf[0..len], loopback(f.bob_socket));
    try std.testing.expectEqual(@as(usize, 0), swim.holepuncher.activeCount());
    try std.testing.expect(testReceive(f.bob_socket, &recv_buf, 0x34) == null);

    // From Alice's recorded endpoint: accepted and answered.
    len = try codec.encodeHolepunchRequest(&buf, .{ .sender_pubkey = alice, .target_pubkey = swim.our_pubkey, .public_endpoint = loopback(f.alice_socket), .token = token });
    swim.handleMessage(buf[0..len], loopback(f.alice_socket));
    try std.testing.expectEqual(@as(usize, 1), swim.holepuncher.activeCount());
    const resp = (try codec.decode(testReceive(f.alice_socket, &recv_buf, 0x34) orelse return error.NoResponse)).holepunch_response;
    try std.testing.expectEqualSlices(u8, &token, &resp.token_echo);

    // A second request in Alice's name with another token, pointing elsewhere,
    // neither takes the live session over nor is answered.
    len = try codec.encodeHolepunchRequest(&buf, .{ .sender_pubkey = alice, .target_pubkey = swim.our_pubkey, .public_endpoint = attacker_ep, .token = @as([16]u8, @splat(0x43)) });
    swim.handleMessage(buf[0..len], loopback(f.alice_socket));
    try std.testing.expectEqual(@as(usize, 1), swim.holepuncher.activeCount());
    try std.testing.expect(testReceive(f.alice_socket, &recv_buf, 0x34) == null);
    const session = swim.holepuncher.active[0].?;
    try std.testing.expectEqualSlices(u8, &token, &session.token);
    try std.testing.expect(messages.Endpoint.eql(loopback(f.alice_socket), session.target_public_endpoint.?));

    // As rendezvous: a request for Bob is forwarded only from a member's endpoint.
    swim.registerOrUpdatePeerEndpoint(bob, loopback(f.bob_socket));
    len = try codec.encodeHolepunchRequest(&buf, .{ .sender_pubkey = alice, .target_pubkey = bob, .public_endpoint = loopback(f.alice_socket), .token = token });
    swim.handleMessage(buf[0..len], messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 9));
    try std.testing.expect(testReceive(f.bob_socket, &recv_buf, 0x33) == null);
    swim.handleMessage(buf[0..len], loopback(f.alice_socket));
    try std.testing.expect(testReceive(f.bob_socket, &recv_buf, 0x33) != null);
}

test "a certificate from an untrusted org does not vouch for a relay key" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    const relay = try TestRelay.init();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), relay.public, .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    var core = try RelayCore.RelayCore.init(allocator, .{ .max_clients = 16, .max_unproven = 4, .max_claims = 16, .max_handshake_sources = 16 }, relay.private, relay.public, swim.relayAdmission(), nowNs());
    defer core.deinit();
    swim.relay_core = &core;

    // Open trust admits the node, but a v2 certificate from an org we do not
    // trust must not vouch for the WireGuard key it binds.
    const org_kp = Org.generateOrgKeyPair();
    const node_pubkey = keys.generate().public_key.toBytes();
    const cert_wire = try issueCertV2Wire(org_kp, node_pubkey, @as([32]u8, @splat(0x92)), "node");
    const endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 43120);
    var buf: [1500]u8 = undefined;
    var len = try codec.encodePing(&buf, .{ .sender_pubkey = node_pubkey, .seq = 1, .gossip = &.{}, .org_cert = cert_wire, .has_org_cert = true });
    swim.handleMessage(buf[0..len], endpoint);
    try std.testing.expectEqual(@as(u32, 0), core.claimCount());

    // Once the org is trusted, the same certificate vouches.
    swim.addTrustedOrg(org_kp.public_key.toBytes());
    len = try codec.encodePing(&buf, .{ .sender_pubkey = node_pubkey, .seq = 2, .gossip = &.{}, .org_cert = cert_wire, .has_org_cert = true });
    swim.handleMessage(buf[0..len], endpoint);
    try std.testing.expectEqual(@as(u32, 1), core.claimCount());
}

test "R-1 periodic SWIM timer sweep is throttled while reload requests stay immediate" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);

    // First sweep runs immediately and records last_timer_sweep_ns.
    const t0: i128 = 10_000_000_000;
    swim.runPeriodicTimers(t0);
    try std.testing.expectEqual(t0, swim.last_timer_sweep_ns);

    // Rapid wakeups within TIMER_SWEEP_INTERVAL_NS skip the periodic sweep.
    swim.runPeriodicTimers(t0 + 1_000_000);
    try std.testing.expectEqual(t0, swim.last_timer_sweep_ns);

    // Once TIMER_SWEEP_INTERVAL_NS elapses, the sweep runs again.
    const t1 = t0 + TIMER_SWEEP_INTERVAL_NS;
    swim.runPeriodicTimers(t1);
    try std.testing.expectEqual(t1, swim.last_timer_sweep_ns);
}

test "R-2 batched tickWithTimeout(0) forwards burst frames and replies via recvmmsg/sendmmsg" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    const relay = try TestRelay.init();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), relay.public, .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    var core = try RelayCore.RelayCore.init(std.testing.allocator, .{ .max_clients = 64, .max_unproven = 16, .max_claims = 64, .max_handshake_sources = 64 }, relay.private, relay.public, swim.relayAdmission(), nowNs());
    defer core.deinit();
    swim.relay_core = &core;
    swim.forwarding = .authenticated;
    swim.opaque_relay = true;

    const alice = try TestRelayClient.init(0x21);
    const bob = try TestRelayClient.init(0x22);
    try alice.join(&swim, f.alice_socket, relay.public);
    try bob.join(&swim, f.bob_socket, relay.public);

    // Send a burst of 8 sealed 0x50 frames from Alice to the relay socket, then
    // drain them via tickWithTimeout(0) (exercises Linux recvmmsg+sendmmsg in
    // one batch; retries briefly for OSes like macOS where loopback delivery
    // runs asynchronously in netisr).
    const relay_ep = loopback(f.relay_socket);
    for (0..8) |i| {
        var frame: [100]u8 = @splat(0x70);
        frame[0] = 0x50;
        frame[1..33].* = bob.identity;
        frame[33..65].* = alice.identity;
        frame[65] = @intCast(i);
        _ = try f.alice_socket.sendToEndpoint(&frame, relay_ep);
    }

    _ = try f.relay_socket.pollRead(100);
    var tries: usize = 0;
    while (core.stats.forwarded < 8 and tries < 50) : (tries += 1) {
        try swim.tickWithTimeout(0);
        if (core.stats.forwarded < 8) testSleepMs(2);
    }
    try std.testing.expectEqual(@as(u64, 8), core.stats.forwarded);

    var received: usize = 0;
    var recv_buf: [256]u8 = undefined;
    while (testReceive(f.bob_socket, &recv_buf, 0x50)) |_| {
        received += 1;
    }
    try std.testing.expectEqual(@as(usize, 8), received);
}

test "P0-11: ping and ack from pubkey starting with 00 00 00 are never misclassified as WireGuard" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();

    var wg_packets = RelayDeliveryCounter{};
    const handler = EventHandler{
        .ctx = &wg_packets,
        .onPeerJoin = ignorePeerJoin,
        .onPeerDead = ignorePeerDead,
        .onWgPacket = countRelayWgPacket,
    };
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, handler);
    defer swim.deinit();

    // Node whose Ed25519 pubkey begins with 0x00, 0x00, 0x00: under the old
    // 0x01..0x03 SWIM tags this formed WireGuard LE32 type 1/3 and was swallowed.
    var zero_prefix_pk = @as([32]u8, @splat(0x42));
    zero_prefix_pk[0] = 0x00;
    zero_prefix_pk[1] = 0x00;
    zero_prefix_pk[2] = 0x00;

    var buf: [512]u8 = undefined;
    var recv_buf: [512]u8 = undefined;
    const ping_len = try codec.encodePing(&buf, .{ .sender_pubkey = zero_prefix_pk, .seq = 11, .gossip = &.{} });
    swim.handleMessage(buf[0..ping_len], loopback(f.alice_socket));

    try std.testing.expectEqual(@as(usize, 0), wg_packets.count);
    try std.testing.expect(f.membership.peers.get(zero_prefix_pk) != null);
    const ack_bytes = testReceive(f.alice_socket, &recv_buf, @backingInt(messages.MessageType.ack)) orelse return error.NoAck;
    try std.testing.expectEqual(@as(u64, 11), (try codec.decode(ack_bytes)).ack.seq);

    var zero_prefix_pk2 = @as([32]u8, @splat(0x43));
    zero_prefix_pk2[0] = 0x00;
    zero_prefix_pk2[1] = 0x00;
    zero_prefix_pk2[2] = 0x00;
    const ack_len = try codec.encodeAck(&buf, .{ .sender_pubkey = zero_prefix_pk2, .seq = 12, .gossip = &.{} });
    swim.handleMessage(buf[0..ack_len], loopback(f.bob_socket));

    try std.testing.expectEqual(@as(usize, 0), wg_packets.count);
    try std.testing.expect(f.membership.peers.get(zero_prefix_pk2) != null);
}

test "P0-11: org trust vouch signature cannot replay as org alias announce and vice versa" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    const org_kp = Org.generateOrgKeyPair();
    swim.addTrustedOrg(org_kp.public_key.toBytes());

    // Valid OrgTrustVouch replayed into handleOrgAlias must fail verification.
    const vouch = issueVouch(org_kp, @as([32]u8, @splat(0x61)), 10);
    swim.handleOrgAlias(.{
        .org_pubkey = vouch.org_pubkey,
        .alias = vouch.vouched_pubkey,
        .lamport = vouch.lamport,
        .signature = vouch.signature,
    });
    try std.testing.expectEqual(@as(usize, 0), swim.alias_count);

    // Valid OrgAliasAnnounce replayed into handleOrgVouch must fail verification.
    const alias = issueAlias(org_kp, "acme", 20);
    swim.handleOrgVouch(.{
        .org_pubkey = alias.org_pubkey,
        .vouched_pubkey = alias.alias,
        .lamport = alias.lamport,
        .signature = alias.signature,
    });
    try std.testing.expectEqual(@as(usize, 0), swim.vouched_count);
}

const EvictRecorder = struct {
    membership: *Membership.MembershipTable,
    dead_keys: [16][32]u8 = std.mem.zeroes([16][32]u8),
    dead_count: usize = 0,
    lock_was_free: bool = true,

    fn onDead(ctx: *anyopaque, pubkey: [32]u8) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        // Prove membership.lock is NOT held when onPeerDead fires (prevents deadlock).
        if (self.membership.lock.tryLock(zio())) {
            self.membership.lock.unlock(zio());
        } else {
            self.lock_was_free = false;
        }
        if (self.dead_count < self.dead_keys.len) {
            self.dead_keys[self.dead_count] = pubkey;
            self.dead_count += 1;
        }
    }

    fn saw(self: *const @This(), pubkey: [32]u8) bool {
        for (self.dead_keys[0..self.dead_count]) |k| {
            if (std.mem.eql(u8, &k, &pubkey)) return true;
        }
        return false;
    }
};

test "P0-9: replaceTrust evicts newly unauthorized live and suspected peers and fires onPeerDead" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var rec = EvictRecorder{ .membership = &membership };
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &rec,
        .onPeerJoin = ignorePeerJoin,
        .onPeerDead = EvictRecorder.onDead,
    });
    defer swim.deinit();
    var core = try RelayCore.RelayCore.init(allocator, .{ .max_clients = 16, .max_unproven = 4, .max_claims = 16, .max_handshake_sources = 16 }, @as([32]u8, @splat(0x40)), @as([32]u8, @splat(0x41)), swim.relayAdmission(), 0);
    defer core.deinit();
    swim.relay_core = &core;
    swim.enableTrust();

    const org1 = Org.generateOrgKeyPair();
    const org2 = Org.generateOrgKeyPair();
    const peer_keep = @as([32]u8, @splat(0xA1));
    const peer_drop_key = @as([32]u8, @splat(0xA2));
    const peer_drop_org = @as([32]u8, @splat(0xA3));
    const peer_keep_suspected = @as([32]u8, @splat(0xA4));

    swim.addAuthorizedKey(peer_keep);
    swim.addAuthorizedKey(peer_drop_key);
    swim.addTrustedOrg(org1.public_key.toBytes());
    swim.addTrustedOrg(org2.public_key.toBytes());

    try membership.upsert(aliveTestPeer(peer_keep));
    try membership.upsert(aliveTestPeer(peer_drop_key));
    try membership.upsert(aliveTestPeer(peer_drop_org));
    swim.recordPeerCertificate(peer_drop_org, try issueCertWire(org1, peer_drop_org, "drop-org"));
    var suspected = aliveTestPeer(peer_keep_suspected);
    suspected.state = .suspected;
    try membership.upsert(suspected);
    swim.recordPeerCertificate(peer_keep_suspected, try issueCertWire(org2, peer_keep_suspected, "keep-org"));

    const epoch_before = core.trust_epoch;
    swim.replaceTrust(&.{peer_keep}, &.{org2.public_key.toBytes()});

    try std.testing.expect(core.trust_epoch != epoch_before);
    try std.testing.expect(rec.lock_was_free);
    try std.testing.expectEqual(@as(usize, 2), rec.dead_count);
    try std.testing.expect(rec.saw(peer_drop_key));
    try std.testing.expect(rec.saw(peer_drop_org));
    try std.testing.expect(membership.peers.get(peer_drop_key).?.state == .dead);
    try std.testing.expect(membership.peers.get(peer_drop_org).?.state == .dead);
    try std.testing.expect(membership.peers.get(peer_keep).?.state == .alive);
    try std.testing.expect(membership.peers.get(peer_keep_suspected).?.state == .suspected);
}

test "P0-9: replaceRevocations evicts newly revoked live peers and clearOurOrgCert clears cert" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var rec = EvictRecorder{ .membership = &membership };
    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, .{
        .ctx = &rec,
        .onPeerJoin = ignorePeerJoin,
        .onPeerDead = EvictRecorder.onDead,
    });
    defer swim.deinit();
    var core = try RelayCore.RelayCore.init(allocator, .{ .max_clients = 16, .max_unproven = 4, .max_claims = 16, .max_handshake_sources = 16 }, @as([32]u8, @splat(0x40)), @as([32]u8, @splat(0x41)), swim.relayAdmission(), 0);
    defer core.deinit();
    swim.relay_core = &core;
    swim.enableTrust();

    const org_kp = Org.generateOrgKeyPair();
    const issuer_kp = Org.generateOrgKeyPair();
    swim.addTrustedOrg(org_kp.public_key.toBytes());

    const direct_victim = @as([32]u8, @splat(0xB1));
    const delegated_victim = @as([32]u8, @splat(0xB2));
    const innocent = @as([32]u8, @splat(0xB3));

    try membership.upsert(aliveTestPeer(direct_victim));
    swim.recordPeerCertificate(direct_victim, try issueCertWire(org_kp, direct_victim, "direct"));
    try membership.upsert(aliveTestPeer(delegated_victim));
    swim.recordPeerCertificate(delegated_victim, try issueDelegatedCertV2Wire(org_kp, issuer_kp, delegated_victim, @as([32]u8, @splat(0x94)), "leaf"));
    try membership.upsert(aliveTestPeer(innocent));
    swim.recordPeerCertificate(innocent, try issueCertWire(org_kp, innocent, "innocent"));

    const rev_direct = try Org.issueOrgRevoke(org_kp, direct_victim, 1, 10);
    const rev_issuer = try Org.issueOrgRevoke(org_kp, issuer_kp.public_key.toBytes(), 2, 11);
    const forged_innocent = messages.OrgCertRevoke{
        .org_pubkey = org_kp.public_key.toBytes(),
        .node_pubkey = innocent,
        .reason = 2,
        .lamport = 12,
        .signature = @as([64]u8, @splat(0)),
    };

    const epoch_before = core.trust_epoch;
    swim.replaceRevocations(&.{ rev_direct, rev_issuer, forged_innocent });

    try std.testing.expect(core.trust_epoch != epoch_before);
    try std.testing.expect(rec.lock_was_free);
    try std.testing.expectEqual(@as(usize, 2), rec.dead_count);
    try std.testing.expect(rec.saw(direct_victim));
    try std.testing.expect(rec.saw(delegated_victim));
    try std.testing.expect(membership.peers.get(direct_victim).?.state == .dead);
    try std.testing.expect(membership.peers.get(delegated_victim).?.state == .dead);
    try std.testing.expect(membership.peers.get(innocent).?.state == .alive);
    try std.testing.expectEqual(@as(usize, 2), swim.revoked_nodes.items.len);
    try std.testing.expectEqual(@as(usize, 2), swim.org_revokes.items.len);

    // clearOurOrgCert clears a previously installed node certificate.
    swim.setOrgCert(@as([messages.ORG_CERT_WIRE_SIZE]u8, @splat(0xC7)));
    try std.testing.expect(swim.our_org_cert != null);
    swim.clearOurOrgCert();
    try std.testing.expect(swim.our_org_cert == null);
}

test "P0-10: dynamic trusted_orgs (25) and revocations (80) are never silently dropped" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();

    // Add 25 distinct trusted orgs (exceeding the old 16-org cap).
    var org_kps: [25]Org.OrgKeyPair = undefined;
    var org_pubs: [25][32]u8 = undefined;
    for (0..25) |i| {
        org_kps[i] = Org.generateOrgKeyPair();
        org_pubs[i] = org_kps[i].public_key.toBytes();
        swim.addTrustedOrg(org_pubs[i]);
    }
    try std.testing.expectEqual(@as(usize, 25), swim.trusted_orgs.items.len);
    for (org_pubs) |pub_key| {
        try std.testing.expect(swim.isOrgAuthorizedPeer(pub_key));
    }

    // replaceTrust with all 25 orgs also retains every single one.
    swim.replaceTrust(&.{}, &org_pubs);
    try std.testing.expectEqual(@as(usize, 25), swim.trusted_orgs.items.len);
    for (org_pubs) |pub_key| {
        try std.testing.expect(swim.isOrgAuthorizedPeer(pub_key));
    }

    // Issue and load 80 distinct revocations (exceeding the old 64-entry cap).
    var revokes: [80]messages.OrgCertRevoke = undefined;
    for (0..80) |i| {
        var node_pk = @as([32]u8, @splat(0x50));
        std.mem.writeInt(u32, node_pk[0..4], @intCast(i + 1), .little);
        revokes[i] = try Org.issueOrgRevoke(org_kps[i % 25], node_pk, 2, @intCast(i + 1));
    }
    swim.replaceRevocations(&revokes);
    try std.testing.expectEqual(@as(usize, 80), swim.org_revokes.items.len);
    try std.testing.expectEqual(@as(usize, 80), swim.revoked_nodes.items.len);
    for (revokes) |rev| {
        try std.testing.expect(swim.orgRevokesNode(rev.org_pubkey, rev.node_pubkey));
    }
}

test "R-5: async relay handshake pool answers UDP initiations promptly via self-wakeup and forwards frames" {
    var f = ForwardFixture.init() catch return;
    defer f.deinit();
    const relay = try TestRelay.init();
    var swim = SwimProtocol.init(&f.membership, f.relay_socket, .{}, @as([32]u8, @splat(1)), relay.public, .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    var core = try RelayCore.RelayCore.init(std.testing.allocator, .{
        .max_clients = 64,
        .max_unproven = 16,
        .max_claims = 64,
        .max_handshake_sources = 64,
        .handshake_workers = 2,
    }, relay.private, relay.public, swim.relayAdmission(), nowNs());
    defer core.deinit();
    swim.relay_core = &core;
    swim.forwarding = .authenticated;
    swim.opaque_relay = true;

    const alice = try TestRelayClient.init(0x31);
    const bob = try TestRelayClient.init(0x32);
    const relay_ep = loopback(f.relay_socket);

    // Send pings and Noise initiations over real loopback UDP sockets.
    var ping_buf: [512]u8 = undefined;
    const alice_ping = try codec.encodePing(&ping_buf, .{ .sender_pubkey = alice.identity, .seq = 1, .gossip = &.{}, .wg_binding = alice.binding });
    _ = try f.alice_socket.sendToEndpoint(ping_buf[0..alice_ping], relay_ep);
    const bob_ping = try codec.encodePing(&ping_buf, .{ .sender_pubkey = bob.identity, .seq = 1, .gossip = &.{}, .wg_binding = bob.binding });
    _ = try f.bob_socket.sendToEndpoint(ping_buf[0..bob_ping], relay_ep);

    var hs_a = try WgNoise.Handshake.init(alice.wg_private, alice.wg_public, relay.public);
    defer hs_a.deinit();
    var hs_b = try WgNoise.Handshake.init(bob.wg_private, bob.wg_public, relay.public);
    defer hs_b.deinit();
    const init_a = try hs_a.createInitiation(101);
    const init_b = try hs_b.createInitiation(102);
    _ = try f.alice_socket.sendToEndpoint(std.mem.asBytes(&init_a), relay_ep);
    _ = try f.bob_socket.sendToEndpoint(std.mem.asBytes(&init_b), relay_ep);

    // Drive the relay event loop via tickWithTimeout(200): the self-UDP wakeup
    // sentinel must unblock pollRead well before 200ms once workers finish.
    const start_ns = nowNs();
    var ticks: usize = 0;
    while (core.provenCount() < 2 and ticks < 40) : (ticks += 1) {
        try swim.tickWithTimeout(200);
    }
    const elapsed_ms = @divTrunc(nowNs() - start_ns, std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u32, 2), core.provenCount());
    try std.testing.expectEqual(@as(usize, 2), core.handshakeWorkerCount());
    try std.testing.expect(core.async_enqueued >= 2);
    // Sanity bound: must not sit through multiple 200ms poll timeouts.
    try std.testing.expect(elapsed_ms < 2000);

    var recv_buf: [1500]u8 = undefined;
    const resp_a_bytes = testReceive(f.alice_socket, &recv_buf, 2) orelse return error.NoHandshakeResponse;
    var resp_a: WgNoise.HandshakeResponse = undefined;
    @memcpy(std.mem.asBytes(&resp_a), resp_a_bytes);
    try hs_a.consumeResponse(&resp_a);

    const resp_b_bytes = testReceive(f.bob_socket, &recv_buf, 2) orelse return error.NoHandshakeResponse;
    var resp_b: WgNoise.HandshakeResponse = undefined;
    @memcpy(std.mem.asBytes(&resp_b), resp_b_bytes);
    try hs_b.consumeResponse(&resp_b);

    // Proven clients immediately forward 0x50 frames.
    var frame_buf: [256]u8 = undefined;
    const frame = testAppFrame(&frame_buf, bob.identity, alice.identity);
    _ = try f.alice_socket.sendToEndpoint(frame, relay_ep);
    var fwd_ticks: usize = 0;
    while (core.stats.forwarded < 1 and fwd_ticks < 20) : (fwd_ticks += 1) {
        try swim.tickWithTimeout(20);
    }
    try std.testing.expectEqual(@as(u64, 1), core.stats.forwarded);
    const got = testReceive(f.bob_socket, &recv_buf, 0x50) orelse return error.NotForwarded;
    try std.testing.expectEqualSlices(u8, frame, got);
}

test "certAuthorizesPeer rejects untrusted org and revoked node/issuer before Ed25519 verify" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();

    const untrusted_org = Org.generateOrgKeyPair();
    const trusted_org = Org.generateOrgKeyPair();
    const issuer_kp = Org.generateOrgKeyPair();
    swim.addTrustedOrg(trusted_org.public_key.toBytes());

    const node_a = keys.generate().public_key.toBytes();
    const node_b = keys.generate().public_key.toBytes();
    const node_c = keys.generate().public_key.toBytes();
    const wg_key = @as([32]u8, @splat(0x41));

    const untrusted_cert = try issueCertV2Wire(untrusted_org, node_a, wg_key, "untrusted");
    const revoked_node_cert = try issueCertV2Wire(trusted_org, node_b, wg_key, "revoked-node");
    const revoked_issuer_cert = try issueDelegatedCertV2Wire(trusted_org, issuer_kp, node_c, wg_key, "revoked-issuer");

    try swim.revoked_nodes.append(allocator, .{
        .org_pubkey = trusted_org.public_key.toBytes(),
        .node_pubkey = node_b,
    });
    try swim.revoked_nodes.append(allocator, .{
        .org_pubkey = trusted_org.public_key.toBytes(),
        .node_pubkey = issuer_kp.public_key.toBytes(),
    });

    const before = Org.testVerifyCertificateCalls();
    try std.testing.expect(!swim.certAuthorizesPeer(node_a, untrusted_cert));
    try std.testing.expect(!swim.certAuthorizesPeer(node_b, revoked_node_cert));
    try std.testing.expect(!swim.certAuthorizesPeer(node_c, revoked_issuer_cert));
    try std.testing.expectEqual(before, Org.testVerifyCertificateCalls());
}

test "repeated org-certified PING and ACK skip Ed25519 verify in mesh and opaque modes" {
    const allocator = std.testing.allocator;
    const org_kp = Org.generateOrgKeyPair();
    const issuer_kp = Org.generateOrgKeyPair();

    const CertKind = enum { v1, v2, delegated_v2 };
    for ([_]bool{ false, true }) |opaque_mode| {
        for ([_]CertKind{ .v1, .v2, .delegated_v2 }) |kind| {
            var membership = Membership.MembershipTable.init(allocator, 5000);
            defer membership.deinit();
            const relay = try TestRelay.init();
            var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), relay.public, .{ 127, 0, 0, 1 }, 51821, null);
            defer swim.deinit();
            swim.enableTrust();
            swim.addTrustedOrg(org_kp.public_key.toBytes());
            swim.opaque_relay = opaque_mode;
            swim.forwarding = .authenticated;

            var core = try RelayCore.RelayCore.init(allocator, .{
                .max_clients = 32,
                .max_unproven = 8,
                .max_claims = 32,
                .max_handshake_sources = 32,
            }, relay.private, relay.public, swim.relayAdmission(), nowNs());
            defer core.deinit();
            swim.relay_core = &core;

            const client = try TestRelayClient.init(0x55);
            const cert_wire = switch (kind) {
                .v1 => try issueCertWire(org_kp, client.identity, "node-v1"),
                .v2 => try issueCertV2Wire(org_kp, client.identity, client.wg_public, "node-v2"),
                .delegated_v2 => try issueDelegatedCertV2Wire(org_kp, issuer_kp, client.identity, client.wg_public, "node-del"),
            };
            const ep = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 44100);

            var buf: [1500]u8 = undefined;
            const ping1_len = try codec.encodePing(&buf, .{
                .sender_pubkey = client.identity,
                .seq = 1,
                .gossip = &.{},
                .org_cert = cert_wire,
                .has_org_cert = true,
                .wg_binding = client.binding,
            });

            // Initial admission: exactly ONE Org.verifyCertificate call.
            const before_initial = Org.testVerifyCertificateCalls();
            swim.handleMessage(buf[0..ping1_len], ep);
            try std.testing.expectEqual(@as(u64, 1), Org.testVerifyCertificateCalls() - before_initial);
            try std.testing.expectEqual(@as(u32, 1), core.claimCount());
            if (!opaque_mode) {
                const peer = membership.peers.get(client.identity) orelse return error.PeerMissing;
                try std.testing.expect(peer.cert_digest != null);
                try std.testing.expectEqualSlices(u8, &Org.certDigest(&cert_wire), &peer.cert_digest.?);
            }

            // Steady-state repeated PINGs and ACKs: ZERO Org.verifyCertificate calls.
            const before_steady = Org.testVerifyCertificateCalls();
            for (2..7) |seq| {
                const ping_len = try codec.encodePing(&buf, .{
                    .sender_pubkey = client.identity,
                    .seq = seq,
                    .gossip = &.{},
                    .org_cert = cert_wire,
                    .has_org_cert = true,
                    .wg_binding = client.binding,
                });
                swim.handleMessage(buf[0..ping_len], ep);

                const ack_len = try codec.encodeAck(&buf, .{
                    .sender_pubkey = client.identity,
                    .seq = seq,
                    .gossip = &.{},
                    .org_cert = cert_wire,
                    .has_org_cert = true,
                    .wg_binding = client.binding,
                });
                swim.handleMessage(buf[0..ack_len], ep);
            }
            try std.testing.expectEqual(@as(u64, 0), Org.testVerifyCertificateCalls() - before_steady);
        }
    }
}

test "rotating org cert to new bytes or new WG key triggers full Ed25519 verify before updating state" {
    const allocator = std.testing.allocator;
    const org_kp = Org.generateOrgKeyPair();

    for ([_]bool{ false, true }) |opaque_mode| {
        var membership = Membership.MembershipTable.init(allocator, 5000);
        defer membership.deinit();
        const relay = try TestRelay.init();
        var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), relay.public, .{ 127, 0, 0, 1 }, 51821, null);
        defer swim.deinit();
        swim.enableTrust();
        swim.addTrustedOrg(org_kp.public_key.toBytes());
        swim.opaque_relay = opaque_mode;
        swim.forwarding = .authenticated;

        var core = try RelayCore.RelayCore.init(allocator, .{
            .max_clients = 32,
            .max_unproven = 8,
            .max_claims = 32,
            .max_handshake_sources = 32,
        }, relay.private, relay.public, swim.relayAdmission(), nowNs());
        defer core.deinit();
        swim.relay_core = &core;

        const node_kp = keys.generate();
        const node_pk = node_kp.public_key.toBytes();
        const wg_a = @as([32]u8, @splat(0x61));
        const wg_b = @as([32]u8, @splat(0x62));
        const ep = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 44200);

        const cert_v1 = try issueCertV2Wire(org_kp, node_pk, wg_a, "node-a");
        const cert_same_wg_new_bytes = try issueCertV2Wire(org_kp, node_pk, wg_a, "node-a-renamed");
        const cert_new_wg = try issueCertV2Wire(org_kp, node_pk, wg_b, "node-b");

        var forged_new_wg = cert_new_wg;
        forged_new_wg[120] ^= 0xff; // corrupt signature

        var buf: [1500]u8 = undefined;
        // 1. Initial admission with cert_v1.
        var len = try codec.encodePing(&buf, .{ .sender_pubkey = node_pk, .seq = 1, .gossip = &.{}, .org_cert = cert_v1, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expectEqual(@as(u32, 1), core.claimCount());
        try std.testing.expect(core.hasVerifiedCertDigest(node_pk, Org.certDigest(&cert_v1)));

        // 2. Forged rotation must run verification and MUST NOT update Membership.Peer or RelayCore.
        const before_forged = Org.testVerifyCertificateCalls();
        len = try codec.encodePing(&buf, .{ .sender_pubkey = node_pk, .seq = 2, .gossip = &.{}, .org_cert = forged_new_wg, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expect(Org.testVerifyCertificateCalls() > before_forged);
        try std.testing.expect(core.hasVerifiedCertDigest(node_pk, Org.certDigest(&cert_v1)));
        if (!opaque_mode) {
            const peer = membership.peers.get(node_pk).?;
            try std.testing.expectEqualSlices(u8, &wg_a, &peer.wg_pubkey.?);
            try std.testing.expectEqualSlices(u8, &Org.certDigest(&cert_v1), &peer.cert_digest.?);
        }

        // 3. Valid rotation to new bytes (same WG key) triggers full verification and updates digest.
        const before_bytes = Org.testVerifyCertificateCalls();
        len = try codec.encodePing(&buf, .{ .sender_pubkey = node_pk, .seq = 3, .gossip = &.{}, .org_cert = cert_same_wg_new_bytes, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expectEqual(@as(u64, 1), Org.testVerifyCertificateCalls() - before_bytes);
        try std.testing.expect(core.hasVerifiedCertDigest(node_pk, Org.certDigest(&cert_same_wg_new_bytes)));
        if (!opaque_mode) {
            const peer = membership.peers.get(node_pk).?;
            try std.testing.expectEqualSlices(u8, &Org.certDigest(&cert_same_wg_new_bytes), &peer.cert_digest.?);
        }

        // 4. Valid rotation to new WG key triggers full verification and updates both Peer and RelayCore.
        const before_wg = Org.testVerifyCertificateCalls();
        len = try codec.encodePing(&buf, .{ .sender_pubkey = node_pk, .seq = 4, .gossip = &.{}, .org_cert = cert_new_wg, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expectEqual(@as(u64, 1), Org.testVerifyCertificateCalls() - before_wg);
        try std.testing.expect(core.hasVerifiedCertDigest(node_pk, Org.certDigest(&cert_new_wg)));
        if (!opaque_mode) {
            const peer = membership.peers.get(node_pk).?;
            try std.testing.expectEqualSlices(u8, &wg_b, &peer.wg_pubkey.?);
            try std.testing.expectEqualSlices(u8, &Org.certDigest(&cert_new_wg), &peer.cert_digest.?);
        }
    }
}

test "revocation, untrusting org, and expiry immediately reject cached certs with zero Ed25519 calls" {
    const allocator = std.testing.allocator;
    const ep = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 44300);
    const now_s = SwimProtocol.wallSeconds();

    for ([_]bool{ false, true }) |opaque_mode| {
        var membership = Membership.MembershipTable.init(allocator, 5000);
        defer membership.deinit();
        const relay = try TestRelay.init();
        var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), relay.public, .{ 127, 0, 0, 1 }, 51821, null);
        defer swim.deinit();
        swim.enableTrust();
        swim.opaque_relay = opaque_mode;
        swim.forwarding = .authenticated;

        var core = try RelayCore.RelayCore.init(allocator, .{
            .max_clients = 32,
            .max_unproven = 8,
            .max_claims = 32,
            .max_handshake_sources = 32,
        }, relay.private, relay.public, swim.relayAdmission(), nowNs());
        defer core.deinit();
        swim.relay_core = &core;

        const org_kp = Org.generateOrgKeyPair();
        const issuer_kp = Org.generateOrgKeyPair();
        swim.addTrustedOrg(org_kp.public_key.toBytes());

        // 1. Node revocation rejects immediately with 0 verify calls.
        const n1 = keys.generate().public_key.toBytes();
        const c1 = try issueCertV2Wire(org_kp, n1, @as([32]u8, @splat(0x71)), "n1");
        var buf: [1500]u8 = undefined;
        var len = try codec.encodePing(&buf, .{ .sender_pubkey = n1, .seq = 1, .gossip = &.{}, .org_cert = c1, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expect(swim.isAuthorizedPeer(n1, c1));

        swim.queueOrgCertRevoke(try Org.issueOrgRevoke(org_kp, n1, 2, 1));
        const before_rev_node = Org.testVerifyCertificateCalls();
        try std.testing.expect(!swim.isAuthorizedPeer(n1, c1));
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expectEqual(@as(u64, 0), Org.testVerifyCertificateCalls() - before_rev_node);

        // 2. Delegated issuer revocation rejects immediately with 0 verify calls.
        const n2 = keys.generate().public_key.toBytes();
        const c2 = try issueDelegatedCertV2Wire(org_kp, issuer_kp, n2, @as([32]u8, @splat(0x72)), "n2");
        len = try codec.encodePing(&buf, .{ .sender_pubkey = n2, .seq = 1, .gossip = &.{}, .org_cert = c2, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expect(swim.isAuthorizedPeer(n2, c2));

        swim.queueOrgCertRevoke(try Org.issueOrgRevoke(org_kp, issuer_kp.public_key.toBytes(), 2, 2));
        const before_rev_issuer = Org.testVerifyCertificateCalls();
        try std.testing.expect(!swim.isAuthorizedPeer(n2, c2));
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expectEqual(@as(u64, 0), Org.testVerifyCertificateCalls() - before_rev_issuer);

        // 3. Advancing past certificate expiry rejects immediately with 0 verify calls.
        const n3 = keys.generate().public_key.toBytes();
        var exp_cert = try Org.issueCertificateV2(org_kp, n3, @as([32]u8, @splat(0x73)), "n3", now_s - 10);
        var c3: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
        exp_cert.serialize(&c3);
        // Valid while cert_skew_s == 300.
        len = try codec.encodePing(&buf, .{ .sender_pubkey = n3, .seq = 1, .gossip = &.{}, .org_cert = c3, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expect(swim.isAuthorizedPeer(n3, c3));

        // Reduce skew to 0 so now_s >= expires_at + skew (cert is now expired).
        swim.cert_skew_s = 0;
        core.config.cert_skew_s = 0;
        const before_exp = Org.testVerifyCertificateCalls();
        try std.testing.expect(!swim.isAuthorizedPeer(n3, c3));
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expectEqual(@as(u64, 0), Org.testVerifyCertificateCalls() - before_exp);
        swim.cert_skew_s = Org.DEFAULT_CERT_SKEW_S;
        core.config.cert_skew_s = Org.DEFAULT_CERT_SKEW_S;

        // 4. Removing trusted org via replaceTrust rejects immediately with 0 verify calls.
        const n4 = keys.generate().public_key.toBytes();
        const c4 = try issueCertV2Wire(org_kp, n4, @as([32]u8, @splat(0x74)), "n4");
        len = try codec.encodePing(&buf, .{ .sender_pubkey = n4, .seq = 1, .gossip = &.{}, .org_cert = c4, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expect(swim.isAuthorizedPeer(n4, c4));

        swim.replaceTrust(&.{}, &.{});
        const before_untrust = Org.testVerifyCertificateCalls();
        try std.testing.expect(!swim.isAuthorizedPeer(n4, c4));
        swim.handleMessage(buf[0..len], ep);
        try std.testing.expectEqual(@as(u64, 0), Org.testVerifyCertificateCalls() - before_untrust);
    }
}

test "flood of forged certificates never allocates or grows verified cert cache" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var swim = SwimProtocol.init(&membership, inertTestSocket(), .{}, @as([32]u8, @splat(1)), @as([32]u8, @splat(2)), .{ 127, 0, 0, 1 }, 51821, null);
    defer swim.deinit();
    swim.enableTrust();
    const org_kp = Org.generateOrgKeyPair();
    swim.addTrustedOrg(org_kp.public_key.toBytes());

    const ep = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 44400);
    var buf: [1500]u8 = undefined;
    for (0..64) |i| {
        var fake_node = @as([32]u8, @splat(0x90));
        std.mem.writeInt(u32, fake_node[0..4], @intCast(i + 1), .little);
        var cert = try Org.issueCertificateV2(org_kp, fake_node, @as([32]u8, @splat(0x91)), "forged", 0);
        cert.signature[0] ^= 0xff;
        var wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
        cert.serialize(&wire);
        const len = try codec.encodePing(&buf, .{ .sender_pubkey = fake_node, .seq = i + 1, .gossip = &.{}, .org_cert = wire, .has_org_cert = true });
        swim.handleMessage(buf[0..len], ep);
    }
    try std.testing.expect(swim.verified_cert_digests == null);
}

test {
    if (comptime is_linux) {
        _ = BatchUdp;
    }
}
