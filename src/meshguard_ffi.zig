//! meshguard FFI — C-ABI surface for embedding in mobile and desktop apps.
//!
//! This module exposes a minimal C-compatible API for:
//!   - Lifecycle: init, join mesh via seed, leave, destroy
//!   - Messaging: send/receive encrypted app-level messages
//!   - Events: peer join/leave callbacks
//!
//! Built as libmeshguard-ffi.so (Linux, Android), libmeshguard-ffi.dylib /
//! a static library (macOS, iOS) and meshguard-ffi.dll (Windows), with the
//! same exports everywhere. Hosts call it from their own threads (JNI, Swift,
//! P/Invoke, ctypes, dart:ffi...) while each joined context runs its own
//! event-loop thread.
//! Does NOT include the WireGuard TUN dataplane — application-level
//! encrypted messaging and userspace tunnels over the context's UDP socket.

const std = @import("std");
const builtin = @import("builtin");
const lib = @import("lib.zig");
const AppPacket = @import("app_packet.zig");
const AppStatus = @import("protocol/app_status.zig");
const atomic64 = @import("atomic64.zig");

// isAndroid() matches Android Bionic targets.
const is_android = builtin.target.abi.isAndroid();
const is_mobile = is_android or builtin.target.os.tag == .ios;

// Mobile panic handler: Zig's default panic handler tries to load debug info
// from the library. On Android the library is embedded inside the APK, and on
// iOS simulator the default Mach-O unwinder can reference unavailable dyld
// private symbols. Override to simply abort.
pub const std_options: std.Options = .{
    .logFn = if (is_android) androidLogFn else std.log.defaultLog,
};

fn androidLogFn(
    comptime level: std.log.Level,
    comptime scope: @TypeOf(.enum_literal),
    comptime format: []const u8,
    args: anytype,
) void {
    _ = level;
    _ = scope;
    _ = format;
    _ = args;
    // On Android embedded in APK, logging is best-effort via std.debug.print
    // which writes to stderr (logcat picks it up).
}

pub const panic = if (is_mobile)
    std.debug.FullPanic(mobilePanic)
else
    std.debug.FullPanic(std.debug.defaultPanic);

fn mobilePanic(msg: []const u8, _: ?usize) noreturn {
    // Bypass debug-info-based stack traces completely.
    _ = msg;
    std.process.abort();
}

const Membership = lib.discovery.Membership;
const SwimProtocol = lib.discovery.Swim.SwimProtocol;
const EventHandler = lib.discovery.Swim.EventHandler;
const SwimConfig = lib.discovery.Swim.SwimConfig;
const LanDiscovery = lib.discovery.Lan.LanDiscovery;
const Udp = lib.net.Udp;
const noise = lib.wireguard.Noise;

fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

/// Fills a fresh identity seed from the operating system's entropy source.
/// Fails rather than degrade: `std.Io.random` falls back to seeding from the
/// pid and clock when no entropy is available, which no identity may rest on.
fn fillIdentitySeed(out: *[32]u8) error{EntropyUnavailable}!void {
    if (builtin.target.os.tag.isDarwin()) {
        std.c.arc4random_buf(out, out.len);
        return;
    }

    zio().randomSecure(out) catch return error.EntropyUnavailable;
}

const crypto = lib.wireguard.Crypto;
const Device = lib.wireguard.Device;
const WgDevice = Device.WgDevice;
const messages = @import("protocol/messages.zig");
const codec = @import("protocol/codec.zig");
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

/// C-ABI version exported by `meshguard_abi_version()`.
/// Bumped to 2 for the clean v1.0 C-ABI freeze (explicit output capacities,
/// uniform little-endian binary structs, zero-initialized outputs, NULL guards,
/// independent message callback delivery, epoch-ms timestamps, and trust APIs).
pub const MESHGUARD_ABI_VERSION: u32 = 2;

pub const MESHGUARD_PUBKEY_SIZE: u32 = 32;
pub const MESHGUARD_PUBKEY_B64_SIZE: u32 = 45;
pub const MESHGUARD_SEED_SIZE: u32 = 32;
pub const MESHGUARD_PEER_INFO_SIZE: u32 = 48;
pub const MESHGUARD_DEBUG_INFO_SIZE: u32 = 32;
pub const MESHGUARD_ROUTE_STATS_SIZE: u32 = 32;

pub const MESHGUARD_ERR_NULL_ARG: i32 = -1;
pub const MESHGUARD_ERR_BUFFER_TOO_SMALL: i32 = -12;

/// Returns the C-ABI version implemented by this library (`MESHGUARD_ABI_VERSION`).
export fn meshguard_abi_version() u32 {
    return MESHGUARD_ABI_VERSION;
}

fn nowEpochMs() i64 {
    const ns = std.Io.Timestamp.now(zio(), .real).toNanoseconds();
    if (ns <= 0) return 0;
    return @intCast(@divTrunc(ns, std.time.ns_per_ms));
}

fn recordPacketRecv(ctx: *MeshguardContext) void {
    const epoch_ms = nowEpochMs();
    if (epoch_ms > 0) {
        ctx.last_recv_epoch_ms.store(epoch_ms, .release);
    }
}

// ─── Opaque handle ───

/// Opaque context for a meshguard instance.
/// Owns the SWIM protocol, membership table, crypto keys,
/// and the background event loop thread.
pub const MeshguardContext = struct {
    // Identity
    ed25519_seed: [32]u8,
    ed25519_public: [32]u8,
    x25519_private: [32]u8,
    x25519_public: [32]u8,
    /// Our Ed25519 signature over x25519_public, advertised on pings and acks.
    wg_binding: messages.WgBinding,
    /// Organization certificate (for example a relay pass) set by the host.
    /// Written under `org_cert_lock` on the host thread; the event loop
    /// applies it to SWIM when `org_cert_dirty` is set.
    org_cert: ?[messages.ORG_CERT_WIRE_SIZE]u8,
    org_cert_lock: std.Io.Mutex,
    org_cert_dirty: std.atomic.Value(bool),

    // Contacts registered by the host: Ed25519 identity -> WireGuard key. They
    // seal and open app frames for peers a relay does not describe (opaque
    // relays) and take precedence over keys learned from gossip.
    contacts: std.AutoHashMapUnmanaged([32]u8, [32]u8),
    contacts_lock: std.Io.Mutex,
    contacts_only: std.atomic.Value(bool),

    // Frames recently sent through a relay, to match its delivery statuses.
    sent_frames: [256]SentFrame,
    sent_next: usize,
    sent_lock: std.Io.Mutex,
    on_delivery_status_cb: ?*const fn ([*]const u8, [*]const u8, u8) callconv(.c) void,
    // The same statuses for hosts that poll (`meshguard_recv_delivery_status`).
    status_inbox: [64]StatusEntry,
    status_write: std.atomic.Value(u32),
    status_read: std.atomic.Value(u32),

    // Trust enforcement policy set by the host (persists across leave/switch_relay).
    // Written under `trust_lock` on host threads; applied to SWIM on join and on
    // the event loop whenever `trust_dirty` is set.
    enforce_trust: std.atomic.Value(bool),
    authorized_keys: std.ArrayList([32]u8),
    trusted_orgs: std.ArrayList([32]u8),
    trust_lock: std.Io.Mutex,
    trust_dirty: std.atomic.Value(bool),

    // Last packet receive time (Unix epoch milliseconds), updated on the event loop
    // in both active and suspended modes and on authenticated app/WG/status packets.
    last_recv_epoch_ms: atomic64.Value(i64),

    // Atomic telemetry snapshots mirrored from SWIM by the event loop so
    // `meshguard_debug_info` never reads `c.swim` concurrently from host threads.
    dbg_has_swim: std.atomic.Value(u8),
    dbg_swim_gossip_port: std.atomic.Value(u16),
    dbg_pkts_sent: std.atomic.Value(u32),
    dbg_pkts_recv: std.atomic.Value(u32),
    dbg_raw_recv: std.atomic.Value(u32),
    dbg_tick_count: std.atomic.Value(u32),

    // Host-tunable timers (0 = default), read by the event loop.
    keepalive_ms: std.atomic.Value(u32),
    relay_proof_ms: std.atomic.Value(u32),

    // Networking
    membership: Membership.MembershipTable,
    swim: ?SwimProtocol,
    socket: ?Udp.UdpSocket,
    lan_discovery: ?LanDiscovery,
    event_loop_thread: ?std.Thread,
    running: std.atomic.Value(bool),
    suspended: std.atomic.Value(bool), // low-power mode: recv only, no send
    // Set by meshguard_resume() on the host thread; consumed by the event-loop
    // thread, which owns SWIM/LAN state, to perform the post-resume re-announce
    // without racing tick(). See meshguard_resume / eventLoop.
    resume_requested: std.atomic.Value(bool),

    // App routing is configured before join and remains immutable while running.
    app_relay_key: ?[32]u8,
    force_app_relay: bool,
    last_relay_auth_ns: i128,
    last_status_reproof_ns: i128,
    relay_proven: bool,
    app_direct_sent: atomic64.Value(u64),
    app_relay_sent: atomic64.Value(u64),
    app_route_failed: atomic64.Value(u64),
    app_duplicate_dropped: atomic64.Value(u64),
    app_seen: [128]AppSeen,
    app_seen_next: usize,

    // Callbacks (set by host app)
    on_message_cb: ?*const fn ([*]const u8, usize, [*]const u8) callconv(.c) void,
    on_peer_event_cb: ?*const fn (u8, [*]const u8) callconv(.c) void,
    // Called when meshguard_send() fails to deliver (peer unknown/dead/no endpoint).
    // Signature: void callback(dest_pubkey_ptr, data_ptr, data_len, error_code)
    on_undeliverable_cb: ?*const fn ([*]const u8, [*]const u8, u32, i32) callconv(.c) void,

    // App-level message inbox (ring buffer)
    inbox: [64]AppMessage,
    inbox_write: std.atomic.Value(u32),
    inbox_read: std.atomic.Value(u32),

    // WireGuard tunnel device (for encrypted audio/data tunnels)
    wg_device: ?WgDevice,
    // RwLock: exclusive for handshake/add/remove, shared for encrypt/decrypt
    wg_lock: std.Io.RwLock,

    // Tunnel data inbox (separate from app messages, higher throughput)
    tunnel_inbox: [256]TunnelMessage,
    tunnel_inbox_write: std.atomic.Value(u32),
    tunnel_inbox_read: std.atomic.Value(u32),

    // Allocator for this context's heap needs
    alloc: std.mem.Allocator,
};

// Initialize the heap allocation directly. Returning this large aggregate by
// value can create stack temporaries larger than a physical iOS host thread.
fn initContextStorage(ctx: *MeshguardContext, allocator: std.mem.Allocator) void {
    ctx.ed25519_seed = undefined;
    ctx.ed25519_public = undefined;
    ctx.x25519_private = undefined;
    ctx.x25519_public = undefined;
    ctx.wg_binding = undefined;
    ctx.org_cert = null;
    ctx.org_cert_lock = .init;
    ctx.org_cert_dirty = std.atomic.Value(bool).init(false);
    ctx.contacts = .empty;
    ctx.contacts_lock = .init;
    ctx.contacts_only = std.atomic.Value(bool).init(false);
    ctx.sent_frames = std.mem.zeroes([256]SentFrame);
    ctx.sent_next = 0;
    ctx.sent_lock = .init;
    ctx.on_delivery_status_cb = null;
    ctx.status_inbox = std.mem.zeroes([64]StatusEntry);
    ctx.status_write = std.atomic.Value(u32).init(0);
    ctx.status_read = std.atomic.Value(u32).init(0);
    ctx.keepalive_ms = std.atomic.Value(u32).init(0);
    ctx.enforce_trust = std.atomic.Value(bool).init(false);
    ctx.authorized_keys = .empty;
    ctx.trusted_orgs = .empty;
    ctx.trust_lock = .init;
    ctx.trust_dirty = std.atomic.Value(bool).init(false);
    ctx.last_recv_epoch_ms = atomic64.Value(i64).init(0);
    ctx.dbg_has_swim = std.atomic.Value(u8).init(0);
    ctx.dbg_swim_gossip_port = std.atomic.Value(u16).init(0);
    ctx.dbg_pkts_sent = std.atomic.Value(u32).init(0);
    ctx.dbg_pkts_recv = std.atomic.Value(u32).init(0);
    ctx.dbg_raw_recv = std.atomic.Value(u32).init(0);
    ctx.dbg_tick_count = std.atomic.Value(u32).init(0);
    ctx.relay_proof_ms = std.atomic.Value(u32).init(0);
    ctx.membership = Membership.MembershipTable.init(allocator, 15000);
    ctx.swim = null;
    ctx.socket = null;
    ctx.lan_discovery = null;
    ctx.event_loop_thread = null;
    ctx.running = std.atomic.Value(bool).init(false);
    ctx.suspended = std.atomic.Value(bool).init(false);
    ctx.resume_requested = std.atomic.Value(bool).init(false);
    ctx.app_relay_key = null;
    ctx.force_app_relay = false;
    ctx.last_relay_auth_ns = 0;
    ctx.last_status_reproof_ns = 0;
    ctx.relay_proven = false;
    ctx.app_direct_sent = atomic64.Value(u64).init(0);
    ctx.app_relay_sent = atomic64.Value(u64).init(0);
    ctx.app_route_failed = atomic64.Value(u64).init(0);
    ctx.app_duplicate_dropped = atomic64.Value(u64).init(0);
    @memset(std.mem.asBytes(&ctx.app_seen), 0);
    ctx.app_seen_next = 0;
    ctx.on_message_cb = null;
    ctx.on_peer_event_cb = null;
    ctx.on_undeliverable_cb = null;
    @memset(std.mem.asBytes(&ctx.inbox), 0);
    ctx.inbox_write = std.atomic.Value(u32).init(0);
    ctx.inbox_read = std.atomic.Value(u32).init(0);
    ctx.wg_device = null;
    ctx.wg_lock = .init;
    @memset(std.mem.asBytes(&ctx.tunnel_inbox), 0);
    ctx.tunnel_inbox_write = std.atomic.Value(u32).init(0);
    ctx.tunnel_inbox_read = std.atomic.Value(u32).init(0);
    ctx.alloc = allocator;
}

fn deinitSwim(c: *MeshguardContext) void {
    if (c.swim) |*swim| {
        if (comptime @hasDecl(SwimProtocol, "deinit")) {
            swim.deinit();
        }
    }
    c.swim = null;
}

fn closeContextSocket(ctx: *MeshguardContext) void {
    if (ctx.socket) |*s| {
        s.close();
    }
    ctx.socket = null;
}

fn destroyContext(ctx: *MeshguardContext) void {
    meshguard_leave(ctx);
    closeContextSocket(ctx);
    ctx.membership.deinit();
    ctx.contacts.deinit(ctx.alloc);
    ctx.authorized_keys.deinit(ctx.alloc);
    ctx.trusted_orgs.deinit(ctx.alloc);
    // Wipe key material before the memory returns to the allocator: every
    // peer's handshake and session keys, then the static secrets.
    if (ctx.wg_device) |*dev| {
        ctx.wg_lock.lockUncancelable(zio());
        for (&dev.peers) |*slot| {
            if (slot.*) |*peer| peer.deinit();
            slot.* = null;
        }
        std.crypto.secureZero(u8, &dev.static_private);
        ctx.wg_lock.unlock(zio());
    }
    std.crypto.secureZero(u8, &ctx.ed25519_seed);
    std.crypto.secureZero(u8, &ctx.x25519_private);
    ctx.alloc.destroy(ctx);
}

fn tunnelFramePayloadLen(frame_len: usize, encoded_payload_len: u16) ?usize {
    const payload_len: usize = @intCast(encoded_payload_len);
    if (payload_len + 4 > frame_len) return null;
    return payload_len;
}

const SentFrame = struct {
    valid: bool,
    destination: [32]u8,
    nonce: [12]u8,
};

const MAX_CONTACTS: u32 = 4096;
/// Relaxed background safety refresh once the pinned relay has proven our
/// endpoint (`< RelayCore.Config.client_idle_timeout_ns / 2` = 60s).
/// Event-driven `0x51 handshake_again` handles relay restarts/NAT changes immediately.
const DEFAULT_RELAY_PROOF_MS: u32 = 55_000;
/// Fast retry interval before the pinned relay has answered our initiation
/// (matches `WgDevice.HANDSHAKE_RATE_LIMIT_NS`).
const UNPROVEN_RELAY_PROOF_MS: u32 = 5_000;
/// Per-relay cooldown on `0x51 handshake_again`-triggered re-proofs so a burst
/// or malicious status stream cannot cause a handshake storm.
const RELAY_STATUS_REPROOF_COOLDOWN_NS: i128 = 1_500 * std.time.ns_per_ms;

/// Application-level encrypted message in the inbox.
const AppMessage = struct {
    sender_pubkey: [32]u8,
    data: [1024]u8,
    len: u16,
    valid: bool,
};

/// A delivery status waiting for the host to poll it.
const StatusEntry = struct {
    destination: [32]u8,
    nonce: [12]u8,
    code: u8,
    valid: bool,
};

/// Tunnel data message in the tunnel inbox.
const TunnelMessage = struct {
    sender_identity: [32]u8,
    data: [1500]u8,
    len: u16,
    valid: bool,
};

const AppSeen = struct {
    valid: bool,
    sender: [32]u8,
    nonce: [12]u8,
};

const AppRoute = struct {
    direct: ?messages.Endpoint,
    relay: ?messages.Endpoint,
};

fn appRoute(peer: Membership.Peer, relay: ?Membership.Peer, force_relay: bool) AppRoute {
    const relay_ep = if (relay) |r| r.gossip_endpoint orelse r.public_endpoint else null;
    if (force_relay) return .{ .direct = null, .relay = relay_ep };
    return .{
        .direct = if (peer.state == .alive or peer.state == .suspected) peer.gossip_endpoint orelse peer.public_endpoint else null,
        .relay = relay_ep,
    };
}

/// Advertise our binding, certificate, and trust policy on a freshly created SWIM.
fn prepareSwim(c: *MeshguardContext) void {
    const swim = if (c.swim) |*s| s else return;
    swim.setWgBinding(c.wg_binding);
    {
        c.org_cert_lock.lockUncancelable(zio());
        defer c.org_cert_lock.unlock(zio());
        if (c.org_cert) |cert| swim.setOrgCert(cert);
        c.org_cert_dirty.store(false, .release);
    }
    {
        c.trust_lock.lockUncancelable(zio());
        defer c.trust_lock.unlock(zio());
        swim.enforce_trust = c.enforce_trust.load(.acquire);
        swim.replaceTrust(c.authorized_keys.items, c.trusted_orgs.items);
        c.trust_dirty.store(false, .release);
    }
    c.dbg_has_swim.store(1, .release);
    c.dbg_swim_gossip_port.store(swim.config.gossip_port, .release);
    c.dbg_pkts_sent.store(0, .release);
    c.dbg_pkts_recv.store(0, .release);
    c.dbg_raw_recv.store(0, .release);
    c.dbg_tick_count.store(0, .release);
}

/// On the event loop: apply trust policy changes made by the host while running.
fn applyPendingTrust(c: *MeshguardContext, swim: *SwimProtocol) void {
    if (!c.trust_dirty.swap(false, .acq_rel)) return;
    var auth_copy: []const [32]u8 = &.{};
    var org_copy: []const [32]u8 = &.{};
    var auth_owned: ?[][32]u8 = null;
    var org_owned: ?[][32]u8 = null;
    defer {
        if (auth_owned) |buf| c.alloc.free(buf);
        if (org_owned) |buf| c.alloc.free(buf);
    }
    var enforce = false;
    {
        c.trust_lock.lockUncancelable(zio());
        defer c.trust_lock.unlock(zio());
        enforce = c.enforce_trust.load(.acquire);
        if (c.authorized_keys.items.len > 0) {
            auth_owned = c.alloc.dupe([32]u8, c.authorized_keys.items) catch {
                c.trust_dirty.store(true, .release);
                return;
            };
            auth_copy = auth_owned.?;
        }
        if (c.trusted_orgs.items.len > 0) {
            org_owned = c.alloc.dupe([32]u8, c.trusted_orgs.items) catch {
                c.trust_dirty.store(true, .release);
                return;
            };
            org_copy = org_owned.?;
        }
    }
    swim.enforce_trust = enforce;
    swim.replaceTrust(auth_copy, org_copy);
}

// ─── Trust enforcement ───

/// Enable or disable SWIM peer trust enforcement.
/// When enabled, only peers whose Ed25519 key was added via
/// `meshguard_add_authorized_key` or that present a valid certificate issued by
/// an org added via `meshguard_add_trusted_org` are admitted.
/// May be called before or after joining; changes apply on the event loop.
/// Returns 0 on success, -1 if ctx is NULL.
export fn meshguard_set_enforce_trust(ctx: ?*MeshguardContext, enforce: bool) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    c.enforce_trust.store(enforce, .release);
    c.trust_dirty.store(true, .release);
    return 0;
}

/// Returns true if trust enforcement is currently enabled for this context.
export fn meshguard_is_trust_enforced(ctx: ?*MeshguardContext) bool {
    const c = ctx orelse return false;
    return c.enforce_trust.load(.acquire);
}

/// Authorize a specific peer's 32-byte Ed25519 public key.
/// Idempotent if already present. Persists across leave/switch_relay.
/// Returns 0 on success, -1 on NULL arg, -3 on invalid Ed25519 key, -5 if table full/OOM.
export fn meshguard_add_authorized_key(ctx: ?*MeshguardContext, pubkey: ?[*]const u8) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const pk_ptr = pubkey orelse return MESHGUARD_ERR_NULL_ARG;
    const key = pk_ptr[0..32].*;
    _ = Ed25519.PublicKey.fromBytes(key) catch return -3;
    c.trust_lock.lockUncancelable(zio());
    defer c.trust_lock.unlock(zio());
    for (c.authorized_keys.items) |existing| {
        if (std.mem.eql(u8, &existing, &key)) return 0;
    }
    if (c.authorized_keys.items.len >= MAX_CONTACTS) return -5;
    c.authorized_keys.append(c.alloc, key) catch return -5;
    c.trust_dirty.store(true, .release);
    return 0;
}

/// Trust an organization's 32-byte Ed25519 public key for peer certificate admission.
/// Idempotent if already present. Persists across leave/switch_relay.
/// Returns 0 on success, -1 on NULL arg, -3 on invalid Ed25519 key, -5 if table full/OOM.
export fn meshguard_add_trusted_org(ctx: ?*MeshguardContext, org_pubkey: ?[*]const u8) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const pk_ptr = org_pubkey orelse return MESHGUARD_ERR_NULL_ARG;
    const key = pk_ptr[0..32].*;
    _ = Ed25519.PublicKey.fromBytes(key) catch return -3;
    c.trust_lock.lockUncancelable(zio());
    defer c.trust_lock.unlock(zio());
    for (c.trusted_orgs.items) |existing| {
        if (std.mem.eql(u8, &existing, &key)) return 0;
    }
    if (c.trusted_orgs.items.len >= MAX_CONTACTS) return -5;
    c.trusted_orgs.append(c.alloc, key) catch return -5;
    c.trust_dirty.store(true, .release);
    return 0;
}

/// Remove all authorized peer keys and trusted organizations.
/// Preserves the current `enforce_trust` setting (fail-closed if enabled).
/// Returns 0 on success, -1 if ctx is NULL.
export fn meshguard_clear_trust(ctx: ?*MeshguardContext) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    c.trust_lock.lockUncancelable(zio());
    defer c.trust_lock.unlock(zio());
    c.authorized_keys.clearRetainingCapacity();
    c.trusted_orgs.clearRetainingCapacity();
    c.trust_dirty.store(true, .release);
    return 0;
}

/// Validates a certificate for this context: v1 (186 bytes) or v2 (314),
/// issued to our Ed25519 key, binding our WireGuard key if v2, correctly
/// signed by its issuer, and valid now (allowing the usual clock skew).
/// Whether the issuer is trusted is for the relay to decide.
fn checkOwnCertificate(c: *const MeshguardContext, cert: []const u8) ?[messages.ORG_CERT_WIRE_SIZE]u8 {
    const Org = lib.identity.Org;
    if (cert.len != Org.V1_CERT_WIRE_SIZE and cert.len != messages.ORG_CERT_WIRE_SIZE) return null;
    var wire = std.mem.zeroes([messages.ORG_CERT_WIRE_SIZE]u8);
    @memcpy(wire[0..cert.len], cert);
    const parsed = Org.NodeCertificate.deserialize(&wire);
    if (!std.mem.eql(u8, &parsed.node_pubkey, &c.ed25519_public)) return null;
    if (parsed.boundWgPubkey()) |wg| {
        if (!std.mem.eql(u8, &wg, &c.x25519_public)) return null;
    } else if (parsed.version == Org.CERT_VERSION_V2) return null;
    const now: i64 = @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
    if (!parsed.isValidAt(now, Org.DEFAULT_CERT_SKEW_S)) return null;
    if (!Org.verifyCertificate(&parsed)) return null;
    return wire;
}

/// Install or replace this context's organization certificate, such as a
/// relay pass, while stopped or running. A running context advertises it from
/// its next ping and pings its peers and re-proves its relay endpoint at once.
/// Returns 0, -1 (no context), -3 (wrong length), or -4 (not this identity's,
/// badly signed, or not valid now).
export fn meshguard_set_org_cert(ctx: ?*MeshguardContext, cert: ?[*]const u8, len: u32) i32 {
    const c = ctx orelse return -1;
    const bytes = cert orelse return -3;
    if (len != lib.identity.Org.V1_CERT_WIRE_SIZE and len != messages.ORG_CERT_WIRE_SIZE) return -3;
    const wire = checkOwnCertificate(c, bytes[0..len]) orelse return -4;
    c.org_cert_lock.lockUncancelable(zio());
    c.org_cert = wire;
    c.org_cert_lock.unlock(zio());
    c.org_cert_dirty.store(true, .release);
    return 0;
}

/// Stop advertising an organization certificate. Returns 0 or -1.
export fn meshguard_clear_org_cert(ctx: ?*MeshguardContext) i32 {
    const c = ctx orelse return -1;
    c.org_cert_lock.lockUncancelable(zio());
    c.org_cert = null;
    c.org_cert_lock.unlock(zio());
    c.org_cert_dirty.store(true, .release);
    return 0;
}

/// On the event loop: apply a certificate the host changed.
fn applyPendingOrgCert(c: *MeshguardContext, swim: *SwimProtocol) void {
    if (!c.org_cert_dirty.swap(false, .acq_rel)) return;
    c.org_cert_lock.lockUncancelable(zio());
    const cert = c.org_cert;
    c.org_cert_lock.unlock(zio());
    if (cert) |wire| swim.setOrgCert(wire) else swim.clearOrgCert();
    // Present it now, and prove the relay endpoint again under it.
    swim.pingAllAlive();
    c.last_relay_auth_ns = 0;
    c.last_status_reproof_ns = 0;
    c.relay_proven = false;
}

/// Pin a relay identity and optionally require app messages to use it exclusively.
/// Configure before joining. A forced route fails closed while that relay is absent.
export fn meshguard_set_app_relay(ctx: ?*MeshguardContext, relay_pubkey: ?[*]const u8, force: bool) i32 {
    const c = ctx orelse return -1;
    if (c.running.load(.acquire)) return -2;
    if (force and relay_pubkey == null) return -3;
    c.app_relay_key = if (relay_pubkey) |key| key[0..32].* else null;
    c.force_app_relay = force;
    c.last_relay_auth_ns = 0;
    c.last_status_reproof_ns = 0;
    c.relay_proven = false;
    return 0;
}

/// Four LE u64 counters (32 bytes): direct UDP sends, relay UDP sends, failed routes, duplicate drops.
/// Counts represent socket sends, never confirmed delivery.
/// Returns 0 on success, -1 on NULL argument, -12 if `out_cap < 32`.
export fn meshguard_app_route_stats(ctx: ?*MeshguardContext, out: ?[*]u8, out_cap: u32) i32 {
    const out_ptr = out orelse return MESHGUARD_ERR_NULL_ARG;
    const c = ctx orelse {
        if (out_cap >= MESHGUARD_ROUTE_STATS_SIZE) @memset(out_ptr[0..MESHGUARD_ROUTE_STATS_SIZE], 0);
        return MESHGUARD_ERR_NULL_ARG;
    };
    if (out_cap < MESHGUARD_ROUTE_STATS_SIZE) return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    @memset(out_ptr[0..MESHGUARD_ROUTE_STATS_SIZE], 0);
    const values = [_]u64{
        c.app_direct_sent.load(.acquire),
        c.app_relay_sent.load(.acquire),
        c.app_route_failed.load(.acquire),
        c.app_duplicate_dropped.load(.acquire),
    };
    for (values, 0..) |value, i| std.mem.writeInt(u64, out_ptr[i * 8 ..][0..8], value, .little);
    return 0;
}

// ─── Lifecycle ───

/// Initialize a new meshguard instance.
/// Returns an opaque pointer, or null on failure.
///
/// `identity_seed`: 32 bytes of Ed25519 seed (from secure storage).
///                  Pass null to auto-generate a new identity.
/// `listen_port`:   UDP port for SWIM gossip (0 = ephemeral).
export fn meshguard_init(
    identity_seed: ?[*]const u8,
    listen_port: u16,
) ?*MeshguardContext {
    // Use c_allocator on Android (Bionic's malloc), GPA elsewhere
    const allocator = if (is_android)
        std.heap.c_allocator
    else blk: {
        // For non-Android, use GPA for debug safety
        break :blk std.heap.c_allocator; // TODO: restore GPA for desktop when needed
    };

    const ctx = allocator.create(MeshguardContext) catch return null;
    initContextStorage(ctx, allocator);

    // Identity: use provided seed or generate. The stack copies of the seed
    // and the keys derived from it are wiped on every exit path.
    var identity_seed_bytes: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &identity_seed_bytes);
    if (identity_seed) |seed| {
        @memcpy(&identity_seed_bytes, seed[0..32]);
    } else {
        fillIdentitySeed(&identity_seed_bytes) catch {
            destroyContext(ctx);
            return null;
        };
    }

    var kp = Ed25519.KeyPair.generateDeterministic(identity_seed_bytes) catch {
        destroyContext(ctx);
        return null;
    };
    defer std.crypto.secureZero(u8, &kp.secret_key.bytes);
    const pub_bytes = kp.public_key.toBytes();
    @memcpy(&ctx.ed25519_seed, &identity_seed_bytes);
    @memcpy(&ctx.ed25519_public, &pub_bytes);

    // Derive X25519 keys for Noise handshakes
    // Use first 32 bytes of Ed25519 seed, clamped for Curve25519
    var x_priv = ctx.ed25519_seed;
    defer std.crypto.secureZero(u8, &x_priv);
    x_priv[0] &= 248;
    x_priv[31] &= 127;
    x_priv[31] |= 64;
    ctx.x25519_private = x_priv;
    ctx.x25519_public = X25519.recoverPublicKey(x_priv);
    ctx.wg_binding = lib.identity.Binding.signWithSeed(ctx.ed25519_seed, ctx.x25519_public) catch {
        destroyContext(ctx);
        return null;
    };

    // Initialize WireGuard device for tunnel support
    ctx.wg_device = @as(WgDevice, undefined);
    WgDevice.initInPlace(&ctx.wg_device.?, ctx.x25519_private, ctx.x25519_public);

    // Bind UDP socket — use ephemeral port (0) on mobile for reliability
    ctx.socket = Udp.UdpSocket.bind(listen_port) catch {
        destroyContext(ctx);
        return null;
    };

    return ctx;
}

/// Initialize a new meshguard instance with an IPv6 UDP socket.
export fn meshguard_init_ipv6(
    identity_seed: ?[*]const u8,
    listen_port: u16,
) ?*MeshguardContext {
    const ctx = meshguard_init(identity_seed, listen_port) orelse return null;
    closeContextSocket(ctx);
    ctx.socket = Udp.UdpSocket.bindAddr6(@splat(0), listen_port) catch {
        destroyContext(ctx);
        return null;
    };
    return ctx;
}

/// Initialize, binding the UDP socket to a SPECIFIC local IPv4 address instead
/// of INADDR_ANY. On a multi-homed / public-IP host this binds the daemon only
/// to the intended interface, so it never listens on or sources traffic from
/// LAN interfaces. `bind_ip`: 4 address bytes (e.g. {187,16,79,234}).
/// Returns the context, or null on failure.
export fn meshguard_init_bind(
    identity_seed: ?[*]const u8,
    listen_port: u16,
    bind_ip: ?[*]const u8,
) ?*MeshguardContext {
    // C-ABI entrypoint: a caller can pass NULL. Null-check before any deref or
    // allocation so a bad pointer fails cleanly instead of crashing in @memcpy.
    const ip_ptr = bind_ip orelse return null;
    const ctx = meshguard_init(identity_seed, listen_port) orelse return null;
    closeContextSocket(ctx);
    var addr: [4]u8 = undefined;
    @memcpy(&addr, ip_ptr[0..4]);
    ctx.socket = Udp.UdpSocket.bindAddr(addr, listen_port) catch {
        destroyContext(ctx);
        return null;
    };
    return ctx;
}

/// Destroy a meshguard instance, stopping all networking.
export fn meshguard_destroy(ctx: ?*MeshguardContext) void {
    const c = ctx orelse return;
    destroyContext(c);
}

/// Get our Ed25519 public key (32 bytes).
/// Returns 0 on success, -1 on NULL argument, -12 if `out_cap < 32`.
export fn meshguard_get_pubkey(ctx: ?*MeshguardContext, out: ?[*]u8, out_cap: u32) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const out_ptr = out orelse return MESHGUARD_ERR_NULL_ARG;
    if (out_cap < MESHGUARD_PUBKEY_SIZE) return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    @memset(out_ptr[0..MESHGUARD_PUBKEY_SIZE], 0);
    @memcpy(out_ptr[0..32], &c.ed25519_public);
    return 0;
}

/// Get our WireGuard (X25519) public key (32 bytes), for example to request
/// a certificate that binds it.
/// Returns 0 on success, -1 on NULL argument, -12 if `out_cap < 32`.
export fn meshguard_get_wg_pubkey(ctx: ?*MeshguardContext, out: ?[*]u8, out_cap: u32) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const out_ptr = out orelse return MESHGUARD_ERR_NULL_ARG;
    if (out_cap < MESHGUARD_PUBKEY_SIZE) return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    @memset(out_ptr[0..MESHGUARD_PUBKEY_SIZE], 0);
    @memcpy(out_ptr[0..32], &c.x25519_public);
    return 0;
}

/// Get our Ed25519 public key as NUL-terminated base64 (45 bytes: 44 chars + NUL).
/// Returns 0 on success, -1 on NULL argument, -12 if `out_cap < 45`.
export fn meshguard_get_pubkey_b64(ctx: ?*MeshguardContext, out: ?[*]u8, out_cap: u32) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const out_ptr = out orelse return MESHGUARD_ERR_NULL_ARG;
    if (out_cap < MESHGUARD_PUBKEY_B64_SIZE) return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    @memset(out_ptr[0..MESHGUARD_PUBKEY_B64_SIZE], 0);
    var buf: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&buf, &c.ed25519_public);
    @memcpy(out_ptr[0..44], &buf);
    out_ptr[44] = 0;
    return 0;
}

/// Get our Ed25519 seed (32 bytes) for persistence.
/// The caller should store this securely (e.g., Android Keystore, iOS Keychain).
/// Returns 0 on success, -1 on NULL argument, -12 if `out_cap < 32`.
export fn meshguard_get_seed(ctx: ?*MeshguardContext, out: ?[*]u8, out_cap: u32) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const out_ptr = out orelse return MESHGUARD_ERR_NULL_ARG;
    if (out_cap < MESHGUARD_SEED_SIZE) return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    @memset(out_ptr[0..MESHGUARD_SEED_SIZE], 0);
    @memcpy(out_ptr[0..32], &c.ed25519_seed);
    return 0;
}

// ─── Mesh join/leave ───

/// Join the mesh by connecting to a seed peer.
///
/// `seed_ip`:   IPv4 address as 4 bytes (e.g., {1, 2, 3, 4}).
/// `seed_port`: UDP port of the seed peer.
///
/// Returns 0 on success, -1 on failure.
export fn meshguard_join(
    ctx: ?*MeshguardContext,
    seed_ip: ?[*]const u8,
    seed_port: u16,
) i32 {
    const c = ctx orelse return -1;
    const ip_ptr = seed_ip orelse return -1;
    if (c.running.load(.acquire)) return -2; // already running
    const socket = c.socket orelse return -3;

    // Derive mesh IP from our pubkey
    const ip_mod = @import("wireguard/ip.zig");
    const pk = Ed25519.PublicKey.fromBytes(c.ed25519_public) catch return -1;
    const mesh_ip = ip_mod.deriveFromPubkey(pk);

    // The actual gossip port is the seed's port (for the seed endpoint)
    const target_seed_port = if (seed_port == 0) @as(u16, 51821) else seed_port;

    // OUR gossip port is our actual bound port (could be ephemeral on mobile)
    const our_port = socket.port;

    // Create SWIM event handler
    const handler = EventHandler{
        .ctx = @ptrCast(c),
        .onPeerJoin = &onPeerJoinCallback,
        .onPeerDead = &onPeerDeadCallback,
        .onPeerPunched = null,
        .onAppMessage = &onAppMessageCallback,
        .onWgPacket = &onWgPacketCallback,
        .onRelayWgPacket = &onRelayWgPacketCallback,
        .hasActiveTunnel = &hasActiveTunnelCallback,
        .reinitiateHandshake = &reinitiateHandshakeCallback,
        .onAppStatus = &onAppStatusCallback,
    };

    // Initialize SWIM protocol — use OUR port, not the seed's port
    c.swim = SwimProtocol.init(
        &c.membership,
        socket,
        SwimConfig{
            .gossip_port = our_port, // Our actual bound port
            .gossip_interval_ms = 3000, // 3s for mobile (battery)
            .ping_timeout_ms = 5000, // 5s generous for mobile
        },
        c.ed25519_public,
        c.x25519_public,
        mesh_ip,
        our_port, // Our port for SWIM to advertise
        handler,
    );
    prepareSwim(c);

    // Seed the mesh — use the SEED's port for the seed endpoint
    var seed_addr: [4]u8 = undefined;
    @memcpy(&seed_addr, ip_ptr[0..4]);
    const seeds = [_]messages.Endpoint{messages.Endpoint.initV4(seed_addr, target_seed_port)};
    c.swim.?.seedPeers(&seeds);

    // Start event loop on a background thread
    c.running.store(true, .release);
    c.event_loop_thread = std.Thread.spawn(.{}, eventLoop, .{c}) catch {
        c.running.store(false, .release);
        deinitSwim(c);
        c.dbg_has_swim.store(0, .release);
        c.dbg_swim_gossip_port.store(0, .release);
        return -1;
    };

    return 0;
}

/// Join the mesh by connecting to an IPv6 seed peer.
export fn meshguard_join_ipv6(
    ctx: ?*MeshguardContext,
    seed_ip: ?[*]const u8,
    seed_port: u16,
) i32 {
    const c = ctx orelse return -1;
    const ip_ptr = seed_ip orelse return -1;
    if (c.running.load(.acquire)) return -2;
    const socket = c.socket orelse return -3;

    const ip_mod = @import("wireguard/ip.zig");
    const pk = Ed25519.PublicKey.fromBytes(c.ed25519_public) catch return -1;
    const mesh_ip = ip_mod.deriveFromPubkey(pk);
    const target_seed_port = if (seed_port == 0) @as(u16, 51821) else seed_port;
    const our_port = socket.port;

    const handler = EventHandler{
        .ctx = @ptrCast(c),
        .onPeerJoin = &onPeerJoinCallback,
        .onPeerDead = &onPeerDeadCallback,
        .onPeerPunched = null,
        .onAppMessage = &onAppMessageCallback,
        .onWgPacket = &onWgPacketCallback,
        .onRelayWgPacket = &onRelayWgPacketCallback,
        .hasActiveTunnel = &hasActiveTunnelCallback,
        .reinitiateHandshake = &reinitiateHandshakeCallback,
        .onAppStatus = &onAppStatusCallback,
    };

    c.swim = SwimProtocol.init(
        &c.membership,
        socket,
        SwimConfig{
            .gossip_port = our_port,
            .gossip_interval_ms = 3000,
            .ping_timeout_ms = 5000,
        },
        c.ed25519_public,
        c.x25519_public,
        mesh_ip,
        our_port,
        handler,
    );
    prepareSwim(c);

    var seed_addr6: [16]u8 = undefined;
    @memcpy(&seed_addr6, ip_ptr[0..16]);
    const seeds = [_]messages.Endpoint{messages.Endpoint.initV6(seed_addr6, target_seed_port)};
    c.swim.?.seedPeers(&seeds);

    c.running.store(true, .release);
    c.event_loop_thread = std.Thread.spawn(.{}, eventLoop, .{c}) catch {
        c.running.store(false, .release);
        deinitSwim(c);
        c.dbg_has_swim.store(0, .release);
        c.dbg_swim_gossip_port.store(0, .release);
        return -1;
    };

    return 0;
}

/// Join the mesh via LAN multicast discovery (no seed required).
/// Peers on the same LAN will discover each other automatically.
///
/// Returns 0 on success, -1 on failure.
export fn meshguard_join_lan(
    ctx: ?*MeshguardContext,
) i32 {
    const c = ctx orelse return -1;
    if (c.running.load(.acquire)) return -2; // already running

    // Derive mesh IP from our pubkey
    const ip_mod = @import("wireguard/ip.zig");
    const pk = Ed25519.PublicKey.fromBytes(c.ed25519_public) catch return -1;
    const mesh_ip = ip_mod.deriveFromPubkey(pk);

    // OUR gossip port is our actual bound port
    const socket = c.socket orelse return -3; // Socket not initialized
    const our_port = socket.port;

    // Create SWIM event handler
    const handler = EventHandler{
        .ctx = @ptrCast(c),
        .onPeerJoin = &onPeerJoinCallback,
        .onPeerDead = &onPeerDeadCallback,
        .onPeerPunched = null,
        .onAppMessage = &onAppMessageCallback,
        .onWgPacket = &onWgPacketCallback,
        .onRelayWgPacket = &onRelayWgPacketCallback,
        .hasActiveTunnel = &hasActiveTunnelCallback,
        .reinitiateHandshake = &reinitiateHandshakeCallback,
        .onAppStatus = &onAppStatusCallback,
    };

    // Initialize SWIM protocol
    c.swim = SwimProtocol.init(
        &c.membership,
        socket,
        SwimConfig{
            .gossip_port = our_port,
        },
        c.ed25519_public,
        c.x25519_public,
        mesh_ip,
        our_port,
        handler,
    );
    prepareSwim(c);

    // Trust is open by default (enforce_trust = false)
    // For production, add authorized keys before join

    // Initialize LAN discovery (multicast beacon with the default app ID)
    c.lan_discovery = LanDiscovery.init(
        c.ed25519_public,
        our_port,
        lib.discovery.Lan.APP_ID_DEFAULT,
        &onLanPeerDiscovered,
        @ptrCast(c),
    ) catch |err| blk: {
        std.debug.print("  ⚠️  LAN discovery init failed: {}\n", .{err});
        break :blk null;
    };

    if (c.lan_discovery != null) {
        std.debug.print("  🔍 LAN discovery active on 239.99.99.1:{d}\n", .{lib.discovery.Lan.MULTICAST_PORT});
    }

    // Start event loop on a background thread
    c.running.store(true, .release);
    c.event_loop_thread = std.Thread.spawn(.{}, eventLoop, .{c}) catch {
        c.running.store(false, .release);
        deinitSwim(c);
        c.dbg_has_swim.store(0, .release);
        c.dbg_swim_gossip_port.store(0, .release);
        if (c.lan_discovery) |*lan| lan.deinit();
        c.lan_discovery = null;
        return -1;
    };

    return 0;
}

/// Leave the mesh gracefully.
export fn meshguard_leave(ctx: ?*MeshguardContext) void {
    const c = ctx orelse return;
    if (!c.running.load(.acquire)) return;

    // Stop the event loop first: SWIM and LAN state belong to that thread,
    // so nothing below may touch them while it can still be ticking.
    c.running.store(false, .release);
    if (c.event_loop_thread) |t| {
        t.join();
    }
    c.event_loop_thread = null;

    // Broadcast leave to peers (the socket stays open until destroy).
    if (c.swim) |*swim| {
        swim.broadcastLeave();
        swim.stop();
    }

    // Stop LAN discovery
    if (c.lan_discovery) |*lan| {
        lan.deinit();
    }
    c.lan_discovery = null;

    deinitSwim(c);
    forgetNetwork(c);
}

/// After leaving: the next join may go through another relay, so drop every
/// peer, the WireGuard sessions with them, and the relay proof state. The
/// identity, contacts, certificate and settings stay.
fn forgetNetwork(c: *MeshguardContext) void {
    if (c.wg_device) |*dev| {
        var keys: [256][32]u8 = undefined;
        var n: usize = 0;
        {
            c.membership.lock.lockSharedUncancelable(zio());
            defer c.membership.lock.unlockShared(zio());
            var iter = c.membership.peers.iterator();
            while (iter.next()) |entry| {
                const wg = entry.value_ptr.wg_pubkey orelse continue;
                if (n == keys.len) break;
                keys[n] = wg;
                n += 1;
            }
        }
        c.wg_lock.lockUncancelable(zio());
        defer c.wg_lock.unlock(zio());
        for (keys[0..n]) |wg| dev.removePeer(wg);
    }
    c.membership.clear();
    c.last_relay_auth_ns = 0;
    c.last_status_reproof_ns = 0;
    c.relay_proven = false;
    c.last_recv_epoch_ms.store(0, .release);
    c.dbg_has_swim.store(0, .release);
    c.dbg_swim_gossip_port.store(0, .release);
    c.dbg_pkts_sent.store(0, .release);
    c.dbg_pkts_recv.store(0, .release);
    c.dbg_raw_recv.store(0, .release);
    c.dbg_tick_count.store(0, .release);
    c.sent_lock.lockUncancelable(zio());
    c.sent_frames = std.mem.zeroes([256]SentFrame);
    c.sent_lock.unlock(zio());
}

/// Moves this context to another relay: leaves the current network (if
/// joined), pins `relay_pubkey` and joins through `seed_ip:seed_port`. The
/// identity, contacts, trust policy and certificate carry over. Returns what
/// `meshguard_set_app_relay` or `meshguard_join` returns.
///
/// To use several relays at once, create one context per relay with the same
/// identity seed instead; each binds its own socket.
export fn meshguard_switch_relay(
    ctx: ?*MeshguardContext,
    relay_pubkey: ?[*]const u8,
    force: bool,
    seed_ip: ?[*]const u8,
    seed_port: u16,
) i32 {
    const c = ctx orelse return -1;
    const ip_ptr = seed_ip orelse return -1;
    if (force and relay_pubkey == null) return -3;
    meshguard_leave(c);
    const rc = meshguard_set_app_relay(c, relay_pubkey, force);
    if (rc != 0) return rc;
    return meshguard_join(c, ip_ptr, seed_port);
}

// ─── Messaging ───

/// Send an encrypted app-level message to a peer.
///
/// `peer_pubkey`: 32-byte Ed25519 public key of the recipient.
/// `data`:        message payload.
/// `len`:         payload length (max 1024 bytes).
///
/// Returns 0 on success, -1 on failure.
///
/// Wire format (0x50):
///   [1B type=0x50] [32B dest_pubkey] [32B sender_pubkey] [12B nonce] [N ciphertext] [16B tag]
export fn meshguard_send(
    ctx: ?*MeshguardContext,
    peer_pubkey: ?[*]const u8,
    data: ?[*]const u8,
    len: u32,
) i32 {
    return sendApp(ctx, peer_pubkey, data, len, null);
}

/// Like `meshguard_send`, and writes the frame's 12-byte nonce to `out_nonce`
/// so the host can match a delivery status (`meshguard_set_on_delivery_status`).
/// Returns -1 if `out_nonce` is NULL.
export fn meshguard_send_ex(
    ctx: ?*MeshguardContext,
    peer_pubkey: ?[*]const u8,
    data: ?[*]const u8,
    len: u32,
    out_nonce: ?[*]u8,
) i32 {
    const nonce_ptr = out_nonce orelse return MESHGUARD_ERR_NULL_ARG;
    return sendApp(ctx, peer_pubkey, data, len, nonce_ptr);
}

fn sendApp(ctx: ?*MeshguardContext, peer_pubkey: ?[*]const u8, data: ?[*]const u8, len: u32, out_nonce: ?[*]u8) i32 {
    const c = ctx orelse return -1;
    const peer_pk_ptr = peer_pubkey orelse return -1;
    const empty_payload: [0]u8 = .{};
    const payload_slice: []const u8 = if (len == 0)
        &empty_payload
    else if (data) |ptr|
        ptr[0..len]
    else
        return -1;
    if (!c.running.load(.acquire)) return -2;
    if (len > 1024) return -3;

    var target_key: [32]u8 = undefined;
    @memcpy(&target_key, peer_pk_ptr[0..32]);
    const contact_wg = contactKey(c, target_key);

    // Copy both entries under the membership lock; never retain iterator pointers.
    const snapshot = blk: {
        c.membership.lock.lockSharedUncancelable(zio());
        defer c.membership.lock.unlockShared(zio());
        const peer = c.membership.peers.get(target_key);
        var relay: ?Membership.Peer = null;
        if (c.app_relay_key) |pin| {
            if (!std.mem.eql(u8, &pin, &target_key) and !std.mem.eql(u8, &pin, &c.ed25519_public)) {
                if (c.membership.peers.get(pin)) |candidate| {
                    if (candidate.state == .alive and candidate.nat_type == .public and candidate.is_relay_capable) relay = candidate;
                }
            }
        } else if (lib.nat.Relay.selectRelayForPair(&c.membership.peers, c.ed25519_public, target_key)) |candidate| {
            relay = candidate.*;
        }
        break :blk .{ .peer = peer, .relay = relay };
    };
    const undeliverable_cb = @atomicLoad(?*const fn ([*]const u8, [*]const u8, u32, i32) callconv(.c) void, &c.on_undeliverable_cb, .acquire);
    // A contact that no relay describes (opaque relays) is reached through the relay only.
    const peer = snapshot.peer orelse if (contact_wg != null) contactOnlyPeer(target_key) else {
        if (undeliverable_cb) |cb| cb(peer_pk_ptr, payload_slice.ptr, len, -4);
        return -4;
    };
    const route = appRoute(peer, snapshot.relay, c.force_app_relay);
    if (route.direct == null and route.relay == null) {
        _ = c.app_route_failed.fetchAdd(1, .release);
        const rc: i32 = if (c.force_app_relay) -11 else -10;
        if (undeliverable_cb) |cb| cb(peer_pk_ptr, payload_slice.ptr, len, rc);
        return rc;
    }

    var msg_buf: [AppPacket.max_packet]u8 = undefined;
    var nonce: [12]u8 = undefined;
    // Fresh OS entropy for every nonce: under the static pairwise key a
    // repeated nonce would be fatal, so fail the send rather than fall back.
    zio().randomSecure(&nonce) catch return -7;
    const peer_x25519 = contact_wg orelse vouchedWgKey(target_key, peer) orelse {
        if (undeliverable_cb) |cb| cb(peer_pk_ptr, payload_slice.ptr, len, -6);
        return -6;
    };
    const total_len = AppPacket.seal(c.ed25519_public, c.x25519_private, target_key, peer_x25519, nonce, payload_slice, &msg_buf) catch return -7;
    const socket = c.socket orelse return -8;
    var sent_direct = false;
    if (route.direct) |ep| {
        if (socket.sendToEndpoint(msg_buf[0..total_len], ep)) |_| {
            sent_direct = true;
            _ = c.app_direct_sent.fetchAdd(1, .release);
        } else |_| {}
    }
    var sent_relay = false;
    if (c.force_app_relay or peer.nat_type != .public or !sent_direct) {
        if (route.relay) |ep| {
            if (socket.sendToEndpoint(msg_buf[0..total_len], ep)) |_| {
                sent_relay = true;
                _ = c.app_relay_sent.fetchAdd(1, .release);
                rememberSentFrame(c, target_key, nonce);
            } else |_| {}
        }
    }
    if (!sent_direct and !sent_relay) {
        _ = c.app_route_failed.fetchAdd(1, .release);
        return -9;
    }
    if (out_nonce) |out| @memcpy(out[0..12], &nonce);
    return 0;
}

// ─── Contacts ───

fn contactKey(c: *MeshguardContext, identity: [32]u8) ?[32]u8 {
    c.contacts_lock.lockUncancelable(zio());
    defer c.contacts_lock.unlock(zio());
    return c.contacts.get(identity);
}

/// A membership-shaped record for a contact we only know from the host:
/// no direct endpoint, so it is reached through the relay.
fn contactOnlyPeer(identity: [32]u8) Membership.Peer {
    return .{ .pubkey = identity, .name = "", .state = .dead, .gossip_endpoint = null, .wg_pubkey = null, .mesh_ip = .{ 0, 0, 0, 0 }, .wg_port = 0, .lamport = 0, .last_seen_ns = 0, .suspected_at_ns = null, .last_rtt_ns = null, .handshake_complete = false };
}

fn validContactKeys(ed25519: [32]u8, wg: [32]u8) bool {
    _ = Ed25519.PublicKey.fromBytes(ed25519) catch return false;
    // Reject low-order WireGuard keys: they make every shared secret predictable.
    const probe = [_]u8{0x48} ++ @as([30]u8, @splat(0x11)) ++ [_]u8{0x41};
    _ = X25519.scalarmult(probe, wg) catch return false;
    return true;
}

/// Register a contact: an identity and its WireGuard key, as learned by the
/// host (for example from a signed contact card). Frames to and from it use
/// this key, and it is reachable through the pinned relay even when the relay
/// does not describe it. Returns 0, -1 (no context), -3 (invalid key), or -5
/// (4096 contacts already registered).
export fn meshguard_add_contact(ctx: ?*MeshguardContext, ed25519: ?[*]const u8, wg: ?[*]const u8) i32 {
    const c = ctx orelse return -1;
    const ed_ptr = ed25519 orelse return -1;
    const wg_ptr = wg orelse return -1;
    const identity = ed_ptr[0..32].*;
    const wg_key = wg_ptr[0..32].*;
    if (!validContactKeys(identity, wg_key)) return -3;
    c.contacts_lock.lockUncancelable(zio());
    defer c.contacts_lock.unlock(zio());
    if (!c.contacts.contains(identity) and c.contacts.count() >= MAX_CONTACTS) return -5;
    c.contacts.put(c.alloc, identity, wg_key) catch return -5;
    return 0;
}

/// Forget a contact. Returns 0 when it was registered, 1 when it was not, -1 on NULL arg.
export fn meshguard_remove_contact(ctx: ?*MeshguardContext, ed25519: ?[*]const u8) i32 {
    const c = ctx orelse return -1;
    const ed_ptr = ed25519 orelse return -1;
    c.contacts_lock.lockUncancelable(zio());
    defer c.contacts_lock.unlock(zio());
    return if (c.contacts.remove(ed_ptr[0..32].*)) 0 else 1;
}

export fn meshguard_clear_contacts(ctx: ?*MeshguardContext) void {
    const c = ctx orelse return;
    c.contacts_lock.lockUncancelable(zio());
    defer c.contacts_lock.unlock(zio());
    c.contacts.clearRetainingCapacity();
}

export fn meshguard_contact_count(ctx: ?*MeshguardContext) u32 {
    const c = ctx orelse return 0;
    c.contacts_lock.lockUncancelable(zio());
    defer c.contacts_lock.unlock(zio());
    return c.contacts.count();
}

/// Accept app frames only from registered contacts; others are dropped before
/// any decryption work.
export fn meshguard_set_contacts_only(ctx: ?*MeshguardContext, enabled: bool) void {
    const c = ctx orelse return;
    c.contacts_only.store(enabled, .release);
}

// ─── Delivery status ───

fn rememberSentFrame(c: *MeshguardContext, destination: [32]u8, nonce: [12]u8) void {
    c.sent_lock.lockUncancelable(zio());
    defer c.sent_lock.unlock(zio());
    c.sent_frames[c.sent_next] = .{ .valid = true, .destination = destination, .nonce = nonce };
    c.sent_next = (c.sent_next + 1) % c.sent_frames.len;
}

/// True (and forgets it) when we recently sent this frame through a relay.
fn takeSentFrame(c: *MeshguardContext, destination: [32]u8, nonce: [12]u8) bool {
    c.sent_lock.lockUncancelable(zio());
    defer c.sent_lock.unlock(zio());
    for (&c.sent_frames) |*frame| {
        if (frame.valid and std.mem.eql(u8, &frame.destination, &destination) and std.mem.eql(u8, &frame.nonce, &nonce)) {
            frame.valid = false;
            return true;
        }
    }
    return false;
}

/// Delivery statuses are accepted only from the pinned relay's endpoint and
/// only for a frame we sent through it. "Handshake again" re-proves our relay
/// endpoint at once (bounded by a per-relay cooldown); the host hears about
/// every accepted status.
fn onAppStatusCallback(raw_ctx: *anyopaque, data: []const u8, src: messages.Endpoint) void {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    const now_ns: i128 = @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
    onAppStatusCallbackAt(ctx, data, src, now_ns);
}

fn onAppStatusCallbackAt(ctx: *MeshguardContext, data: []const u8, src: messages.Endpoint, now_ns: i128) void {
    const status = AppStatus.decode(data) orelse return;
    const pin = ctx.app_relay_key orelse return;
    const relay_ep = blk: {
        ctx.membership.lock.lockSharedUncancelable(zio());
        defer ctx.membership.lock.unlockShared(zio());
        const relay = ctx.membership.peers.get(pin) orelse return;
        break :blk relay.gossip_endpoint orelse relay.public_endpoint orelse return;
    };
    if (!relay_ep.eql(src)) return;
    if (!takeSentFrame(ctx, status.destination, status.nonce)) return;
    recordPacketRecv(ctx);
    if (status.code == .handshake_again) {
        if (ctx.last_status_reproof_ns == 0 or now_ns - ctx.last_status_reproof_ns >= RELAY_STATUS_REPROOF_COOLDOWN_NS) {
            ctx.last_status_reproof_ns = now_ns;
            ctx.relay_proven = false;
            ctx.last_relay_auth_ns = 0;
        }
    }
    enqueueStatus(ctx, status);
    const cb = @atomicLoad(?*const fn ([*]const u8, [*]const u8, u8) callconv(.c) void, &ctx.on_delivery_status_cb, .acquire);
    if (cb) |callback| callback(&status.destination, &status.nonce, @backingInt(status.code));
}

/// Single producer (the event loop); drops new statuses while the queue is full.
fn enqueueStatus(ctx: *MeshguardContext, status: AppStatus.Status) void {
    const read_idx = ctx.status_read.load(.acquire);
    const write_idx = ctx.status_write.load(.acquire);
    if (write_idx -% read_idx >= ctx.status_inbox.len) return;
    const slot = &ctx.status_inbox[write_idx % ctx.status_inbox.len];
    slot.destination = status.destination;
    slot.nonce = status.nonce;
    slot.code = @backingInt(status.code);
    @atomicStore(bool, &slot.valid, true, .release);
    _ = ctx.status_write.fetchAdd(1, .release);
}

/// Called on the event loop with (destination, nonce, code) when the pinned
/// relay reports a frame it did not forward: 1 offline, 2 destination not
/// admitted, 3 rate limited, 4 handshake again (re-proved automatically),
/// 5 not admitted, 6 relay overloaded. The pointers are valid only during the
/// call: hosts that handle statuses later, on another thread, poll
/// `meshguard_recv_delivery_status` instead.
export fn meshguard_set_on_delivery_status(
    ctx: ?*MeshguardContext,
    cb: ?*const fn ([*]const u8, [*]const u8, u8) callconv(.c) void,
) void {
    const c = ctx orelse return;
    @atomicStore(?*const fn ([*]const u8, [*]const u8, u8) callconv(.c) void, &c.on_delivery_status_cb, cb, .release);
}

/// Take the next delivery status, for hosts that poll rather than handle the
/// callback on the event loop. Writes the destination identity (32 bytes), the
/// frame's nonce (12 bytes) and the code. Up to 64 statuses wait; newer ones
/// are dropped while the queue is full. Returns 0 when one was taken, 1 when
/// none is waiting, -1 on NULL argument.
export fn meshguard_recv_delivery_status(
    ctx: ?*MeshguardContext,
    out_destination: ?[*]u8,
    out_nonce: ?[*]u8,
    out_code: ?*u8,
) i32 {
    const c = ctx orelse return -1;
    const dest_ptr = out_destination orelse return -1;
    const nonce_ptr = out_nonce orelse return -1;
    const code_ptr = out_code orelse return -1;
    const read_idx = c.status_read.load(.acquire);
    if (read_idx == c.status_write.load(.acquire)) return 1;
    const slot = &c.status_inbox[read_idx % c.status_inbox.len];
    if (!@atomicLoad(bool, &slot.valid, .acquire)) return 1;
    @memcpy(dest_ptr[0..32], &slot.destination);
    @memcpy(nonce_ptr[0..12], &slot.nonce);
    code_ptr.* = slot.code;
    @atomicStore(bool, &slot.valid, false, .release);
    _ = c.status_read.fetchAdd(1, .release);
    return 0;
}

// ─── Timers ───

/// Milliseconds between pings to the relay (and other peers) while active;
/// mobile contexts default to 3000. Longer saves battery; delivery statuses tell
/// the client when it must prove its endpoint again. Returns 0 or -3.
export fn meshguard_set_keepalive_interval(ctx: ?*MeshguardContext, ms: u32) i32 {
    const c = ctx orelse return -1;
    if (ms != 0 and (ms < 1000 or ms > 600_000)) return -3;
    c.keepalive_ms.store(ms, .release);
    return 0;
}

/// Interval between background safety proofs of our endpoint to the pinned relay
/// (default 55000 ms; `0x51 handshake_again` re-proves immediately). Returns 0 or -3.
export fn meshguard_set_relay_proof_interval(ctx: ?*MeshguardContext, ms: u32) i32 {
    const c = ctx orelse return -1;
    if (ms != 0 and (ms < 5000 or ms > 3_600_000)) return -3;
    c.relay_proof_ms.store(ms, .release);
    return 0;
}

/// Receive the next app-level message from the inbox.
///
/// `out_data`:       caller buffer for message payload (`out_cap` bytes; up to 1024 needed).
/// `out_cap`:        capacity of `out_data` in bytes.
/// `out_len`:        receives the actual message length (or required length on `-12`).
/// `out_sender`:     receives the 32-byte sender pubkey.
///
/// Returns 0 if a message was received, 1 if inbox empty, -1 on NULL argument,
/// or -12 (`MESHGUARD_ERR_BUFFER_TOO_SMALL`) if `out_cap < msg.len` (the message
/// stays queued and `*out_len` is set to the required byte count).
export fn meshguard_recv(
    ctx: ?*MeshguardContext,
    out_data: ?[*]u8,
    out_cap: u32,
    out_len: ?*u32,
    out_sender: ?[*]u8,
) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const data_ptr = out_data orelse return MESHGUARD_ERR_NULL_ARG;
    const len_ptr = out_len orelse return MESHGUARD_ERR_NULL_ARG;
    const sender_ptr = out_sender orelse return MESHGUARD_ERR_NULL_ARG;

    const read_idx = c.inbox_read.load(.acquire);
    const write_idx = c.inbox_write.load(.acquire);
    if (read_idx == write_idx) return 1; // empty

    const slot = read_idx % 64;
    const msg = &c.inbox[slot];
    if (!@atomicLoad(bool, &msg.valid, .acquire)) return 1;

    if (out_cap < msg.len) {
        len_ptr.* = msg.len;
        return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    }

    @memcpy(data_ptr[0..msg.len], msg.data[0..msg.len]);
    len_ptr.* = msg.len;
    @memcpy(sender_ptr[0..32], &msg.sender_pubkey);

    @atomicStore(bool, &msg.valid, false, .release);
    _ = c.inbox_read.fetchAdd(1, .release);

    return 0;
}

// ─── Callbacks ───

/// Set the callback for incoming messages.
/// Called from the SWIM event loop thread independently of `meshguard_recv`
/// inbox fullness (messages continue firing callbacks even if the 64-slot poll
/// queue is never drained).
///
/// Signature: void callback(data_ptr, data_len, sender_pubkey_ptr)
export fn meshguard_set_on_message(
    ctx: ?*MeshguardContext,
    cb: ?*const fn ([*]const u8, usize, [*]const u8) callconv(.c) void,
) void {
    const c = ctx orelse return;
    @atomicStore(?*const fn ([*]const u8, usize, [*]const u8) callconv(.c) void, &c.on_message_cb, cb, .release);
}

/// Set the callback for peer events.
/// Called from the SWIM event loop thread.
///
/// Signature: void callback(event_type, peer_pubkey_ptr)
///   event_type: 1 = peer_joined, 2 = peer_left
export fn meshguard_set_on_peer_event(
    ctx: ?*MeshguardContext,
    cb: ?*const fn (u8, [*]const u8) callconv(.c) void,
) void {
    const c = ctx orelse return;
    @atomicStore(?*const fn (u8, [*]const u8) callconv(.c) void, &c.on_peer_event_cb, cb, .release);
}

/// Set the callback for undeliverable messages.
/// Called synchronously from meshguard_send() when the message cannot be delivered
/// (peer unknown, dead, no endpoint, or no WG pubkey).
///
/// Signature: void callback(dest_pubkey_ptr, data_ptr, data_len, error_code)
///   error_code: -4 = unknown peer, -5 = no endpoint, -6 = no WG pubkey, -10 = peer dead/left
export fn meshguard_set_on_undeliverable(
    ctx: ?*MeshguardContext,
    cb: ?*const fn ([*]const u8, [*]const u8, u32, i32) callconv(.c) void,
) void {
    const c = ctx orelse return;
    @atomicStore(?*const fn ([*]const u8, [*]const u8, u32, i32) callconv(.c) void, &c.on_undeliverable_cb, cb, .release);
}

// ─── Query ───

/// Get the number of alive peers.
export fn meshguard_peer_count(ctx: ?*MeshguardContext) u32 {
    const c = ctx orelse return 0;
    // SECURITY (H7): read lock vs the SWIM thread mutating `peers`.
    c.membership.lock.lockSharedUncancelable(zio());
    defer c.membership.lock.unlockShared(zio());
    var count: u32 = 0;
    var iter = c.membership.peers.iterator();
    while (iter.next()) |entry| {
        if (entry.value_ptr.state == .alive) count += 1;
    }
    return count;
}

/// Check if the mesh is currently running.
export fn meshguard_is_running(ctx: ?*MeshguardContext) bool {
    const c = ctx orelse return false;
    return c.running.load(.acquire);
}

// ─── Background lifecycle ───

/// Enter low-power suspended mode.
/// The event loop continues to receive incoming packets (messages, SOS,
/// WireGuard handshakes) but stops sending PINGs and LAN beacons to
/// conserve battery. Call meshguard_resume() to restore full operation.
export fn meshguard_suspend(ctx: ?*MeshguardContext) void {
    const c = ctx orelse return;
    c.suspended.store(true, .release);
    std.debug.print("  ⏸️  meshguard suspended (receive-only mode)\n", .{});
}

/// Resume full mesh operation from suspended mode.
/// Immediately re-announces to all known peers and restores normal
/// gossip intervals to refresh peer states.
export fn meshguard_resume(ctx: ?*MeshguardContext) void {
    const c = ctx orelse return;
    const was_suspended = c.suspended.load(.acquire);
    c.suspended.store(false, .release);

    if (was_suspended) {
        std.debug.print("  ▶️  meshguard resumed — re-pinging all peers\n", .{});
        // Defer the actual re-announce (pingAllAlive + LAN beacon) to the event-loop
        // thread. Those mutate SWIM/LAN state the loop owns — seq, pending[], the
        // gossip queue, membership iteration — so running them here on the host thread
        // races the loop's tick() (torn pending_count, iterator invalidation). Flip an
        // atomic and let the loop do it next active tick, mirroring how suspend works.
        c.resume_requested.store(true, .release);
    }
}

/// Check if the mesh is currently in suspended (low-power) mode.
export fn meshguard_is_suspended(ctx: ?*MeshguardContext) bool {
    const c = ctx orelse return false;
    return c.suspended.load(.acquire);
}

/// Get the timestamp (Unix epoch milliseconds) of the last received packet.
/// Updated in both active and suspended modes. Returns 0 if no packets have been received.
/// Used by the host app for heartbeat/liveness detection.
export fn meshguard_last_recv_time(ctx: ?*MeshguardContext) u64 {
    const c = ctx orelse return 0;
    const ms = c.last_recv_epoch_ms.load(.acquire);
    if (ms <= 0) return 0;
    return @intCast(ms);
}

/// Get our actual bound UDP port.
export fn meshguard_get_bound_port(ctx: ?*MeshguardContext) u16 {
    const c = ctx orelse return 0;
    if (c.socket) |s| return s.port;
    return 0;
}

/// Debug info: write 32-byte little-endian diagnostic struct to `out` (zero-initialized).
///   [0..2]   bound_port (u16 LE)
///   [2..4]   total_peers (u16 LE)
///   [4..6]   alive_peers (u16 LE)
///   [6]      is_running (0/1)
///   [7]      has_swim (0/1)
///   [8..10]  swim_gossip_port (u16 LE)
///   [10..14] membership_size (u32 LE)
///   [14..18] pkts_sent (u32 LE)
///   [18..22] pkts_recv (u32 LE)
///   [22..26] raw_recv (u32 LE)
///   [26..30] tick_count (u32 LE)
///   [30..32] reserved (zeroed)
/// Returns 0 on success, -1 on NULL argument, -12 if `out_cap < 32`.
export fn meshguard_debug_info(ctx: ?*MeshguardContext, out: ?[*]u8, out_cap: u32) i32 {
    const out_ptr = out orelse return MESHGUARD_ERR_NULL_ARG;
    const c = ctx orelse {
        if (out_cap >= MESHGUARD_DEBUG_INFO_SIZE) @memset(out_ptr[0..MESHGUARD_DEBUG_INFO_SIZE], 0);
        return MESHGUARD_ERR_NULL_ARG;
    };
    if (out_cap < MESHGUARD_DEBUG_INFO_SIZE) return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    @memset(out_ptr[0..MESHGUARD_DEBUG_INFO_SIZE], 0);

    // SECURITY (H7): read lock over the membership reads below vs SWIM rehash.
    c.membership.lock.lockSharedUncancelable(zio());
    defer c.membership.lock.unlockShared(zio());

    // Bound port
    const bp = if (c.socket) |s| s.port else @as(u16, 0);
    std.mem.writeInt(u16, out_ptr[0..2], bp, .little);

    // Peer counts
    var total_count: usize = 0;
    var alive_count: usize = 0;
    var iter = c.membership.peers.iterator();
    while (iter.next()) |entry| {
        total_count += 1;
        if (entry.value_ptr.state == .alive) alive_count += 1;
    }
    const total: u16 = @intCast(@min(total_count, std.math.maxInt(u16)));
    const alive: u16 = @intCast(@min(alive_count, std.math.maxInt(u16)));
    std.mem.writeInt(u16, out_ptr[2..4], total, .little);
    std.mem.writeInt(u16, out_ptr[4..6], alive, .little);

    // Flags
    out_ptr[6] = if (c.running.load(.acquire)) 1 else 0;
    out_ptr[7] = c.dbg_has_swim.load(.acquire);

    // SWIM gossip port (mirrored atomically from event loop — P1-5)
    std.mem.writeInt(u16, out_ptr[8..10], c.dbg_swim_gossip_port.load(.acquire), .little);

    // Membership map size
    const ms: u32 = @intCast(c.membership.peers.count());
    std.mem.writeInt(u32, out_ptr[10..14], ms, .little);

    // Packet and tick counters (mirrored atomically from event loop — P1-5)
    std.mem.writeInt(u32, out_ptr[14..18], c.dbg_pkts_sent.load(.acquire), .little);
    std.mem.writeInt(u32, out_ptr[18..22], c.dbg_pkts_recv.load(.acquire), .little);
    std.mem.writeInt(u32, out_ptr[22..26], c.dbg_raw_recv.load(.acquire), .little);
    std.mem.writeInt(u32, out_ptr[26..30], c.dbg_tick_count.load(.acquire), .little);
    return 0;
}

/// Get pubkeys of all alive peers.
///
/// `out_pubkeys`: flat buffer for N × 32-byte pubkeys (must be >= max_peers × 32).
/// `max_peers`:   maximum peers to return.
///
/// Returns the actual number of alive peers written (0 on NULL arg or max_peers == 0).
export fn meshguard_get_peers(
    ctx: ?*MeshguardContext,
    out_pubkeys: ?[*]u8,
    max_peers: u32,
) u32 {
    const c = ctx orelse return 0;
    const out_ptr = out_pubkeys orelse return 0;
    if (max_peers == 0) return 0;
    // SECURITY (H7): read lock vs the SWIM thread mutating `peers`.
    c.membership.lock.lockSharedUncancelable(zio());
    defer c.membership.lock.unlockShared(zio());
    var count: u32 = 0;
    var iter = c.membership.peers.iterator();
    while (iter.next()) |entry| {
        if (count >= max_peers) break;
        if (entry.value_ptr.state == .alive) {
            const offset: usize = @as(usize, count) * 32;
            @memcpy(out_ptr[offset..][0..32], &entry.value_ptr.pubkey);
            count += 1;
        }
    }
    return count;
}

/// Get info about a specific peer by pubkey.
///
/// `peer_pubkey`: 32-byte Ed25519 public key.
/// `out_info`:    48-byte buffer (`out_cap >= 48`), zero-initialized before writing:
///   [0..4]   = IPv4 address (gossip endpoint, 4 raw octets)
///   [4..6]   = gossip port (u16 little-endian)
///   [6..10]  = mesh IPv4 (4 raw octets)
///   [10]     = state (0=alive, 1=suspected, 2=dead, 3=left)
///   [11]     = has_wg_pubkey (0/1)
///   [12..44] = wg_pubkey (32 bytes, zeroed if has_wg_pubkey == 0)
///   [44]     = connection_type (0=direct, 1=relayed, 2=unknown)
///   [45]     = nat_type (0=unknown, 1=public, 2=cone, 3=symmetric)
///   [46]     = is_relay_capable (0/1)
///   [47]     = reserved (always 0)
///
/// Returns 0 on success, -1 on NULL argument or peer not found,
/// or -12 (`MESHGUARD_ERR_BUFFER_TOO_SMALL`) if `out_cap < 48`.
export fn meshguard_get_peer_info(
    ctx: ?*MeshguardContext,
    peer_pubkey: ?[*]const u8,
    out_info: ?[*]u8,
    out_cap: u32,
) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const pk_ptr = peer_pubkey orelse return MESHGUARD_ERR_NULL_ARG;
    const info_ptr = out_info orelse return MESHGUARD_ERR_NULL_ARG;
    if (out_cap < MESHGUARD_PEER_INFO_SIZE) return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    @memset(info_ptr[0..MESHGUARD_PEER_INFO_SIZE], 0);

    var key: [32]u8 = undefined;
    @memcpy(&key, pk_ptr[0..32]);

    // SECURITY (H7): copy the peer out under a read lock vs SWIM-thread rehash.
    const peer = blk: {
        c.membership.lock.lockSharedUncancelable(zio());
        defer c.membership.lock.unlockShared(zio());
        break :blk c.membership.peers.get(key);
    } orelse return -1;

    // Gossip endpoint IP + little-endian port
    if (peer.gossip_endpoint) |ep| {
        @memcpy(info_ptr[0..4], &ep.addr);
        std.mem.writeInt(u16, info_ptr[4..6], ep.port, .little);
    }

    // Mesh IP
    @memcpy(info_ptr[6..10], &peer.mesh_ip);

    // State
    info_ptr[10] = switch (peer.state) {
        .alive => 0,
        .suspected => 1,
        .dead => 2,
        .left => 3,
    };

    // WG pubkey
    if (peer.wg_pubkey) |wgpk| {
        info_ptr[11] = 1;
        @memcpy(info_ptr[12..44], &wgpk);
    }

    // Connection type heuristic
    info_ptr[44] = switch (peer.nat_type) {
        .public => 0, // direct
        .cone => 0, // hole-punched direct
        .symmetric => 1, // likely relayed
        .unknown => 2, // unknown
    };

    // NAT type
    info_ptr[45] = switch (peer.nat_type) {
        .unknown => 0,
        .public => 1,
        .cone => 2,
        .symmetric => 3,
    };

    // Relay capability
    info_ptr[46] = if (peer.is_relay_capable) 1 else 0;
    // info_ptr[47] is already 0 from @memset above.

    return 0;
}

// ─── Hostname-based join ───

/// Join the mesh by connecting to a seed peer specified by hostname:port string.
///
/// `host_str`:  Null-terminated hostname:port string (e.g., "relay.example.org:51821").
///
/// Resolves the hostname via DNS A record, then delegates to meshguard_join().
/// Returns 0 on success, -1 on NULL argument or join failure, -11 on bad string or DNS failure.
export fn meshguard_join_host(
    ctx: ?*MeshguardContext,
    host_str: ?[*:0]const u8,
) i32 {
    const c = ctx orelse return -1;
    const host_ptr = host_str orelse return -1;

    // Find the string length (null-terminated)
    var str_len: usize = 0;
    while (host_ptr[str_len] != 0) : (str_len += 1) {
        if (str_len > 255) return -11; // hostname too long
    }
    const host_slice = host_ptr[0..str_len];

    // Split hostname:port
    const colon_idx = std.mem.lastIndexOfScalar(u8, host_slice, ':') orelse return -11;
    const hostname = host_slice[0..colon_idx];
    const port_str = host_slice[colon_idx + 1 ..];

    const port = std.fmt.parseInt(u16, port_str, 10) catch return -11;

    // Resolve hostname via DNS A record
    const dns = lib.net.Dns;
    const addr = dns.resolveA(hostname) orelse return -11;

    // Delegate to meshguard_join
    return meshguard_join(c, &addr, port);
}

// ─── Internal: Event loop ───

fn syncSwimTelemetry(
    ctx: *MeshguardContext,
    swim: *const SwimProtocol,
    prev_pkts_recv: *u32,
    prev_swim_recv_ns: *i64,
) void {
    const swim_recv_ns = swim.last_recv_ns.load(.acquire);
    if (swim.pkts_recv != prev_pkts_recv.* or (swim_recv_ns != prev_swim_recv_ns.* and swim_recv_ns > 0)) {
        prev_pkts_recv.* = swim.pkts_recv;
        prev_swim_recv_ns.* = swim_recv_ns;
        recordPacketRecv(ctx);
    }
    ctx.dbg_swim_gossip_port.store(swim.config.gossip_port, .release);
    ctx.dbg_pkts_sent.store(swim.pkts_sent, .release);
    ctx.dbg_pkts_recv.store(swim.pkts_recv, .release);
    ctx.dbg_raw_recv.store(swim.raw_recv, .release);
    ctx.dbg_tick_count.store(swim.tick_count, .release);
}

fn eventLoop(ctx: *MeshguardContext) void {
    var lan_beacon_counter: u32 = 0;
    var prev_pkts_recv: u32 = 0;
    var prev_swim_recv_ns: i64 = 0;
    // Opt-in diagnostics (MESHGUARD_STATS=1): once-per-second counter deltas, so
    // we can see WHICH path is hot (tick spin vs inbound flood vs rate-cap drops
    // vs hole-punch) without per-packet logging. No-op unless the env var is set.
    const stats_enabled = std.c.getenv("MESHGUARD_STATS") != null;
    var last_stats_ns: i128 = 0;
    var s_tick: u32 = 0;
    var s_recv: u32 = 0;
    var s_sent: u32 = 0;
    var s_raw: u32 = 0;
    var s_drop: u32 = 0;
    while (ctx.running.load(.acquire)) {
        const is_suspended = ctx.suspended.load(.acquire);

        if (ctx.swim) |*swim| {
            if (stats_enabled) {
                const now: i128 = @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
                if (now - last_stats_ns >= 1_000_000_000) {
                    last_stats_ns = now;
                    std.debug.print("[stats] tick/s={d} recv/s={d} sent/s={d} raw/s={d} dropped/s={d} punches={d}\n", .{
                        swim.tick_count -% s_tick,              swim.pkts_recv -% s_recv,
                        swim.pkts_sent -% s_sent,               swim.raw_recv -% s_raw,
                        swim.sends_dropped_ratelimit -% s_drop, swim.holepuncher.activeCount(),
                    });
                    s_tick = swim.tick_count;
                    s_recv = swim.pkts_recv;
                    s_sent = swim.pkts_sent;
                    s_raw = swim.raw_recv;
                    s_drop = swim.sends_dropped_ratelimit;
                }
            }
            if (is_suspended) {
                // SUSPENDED: receive-only mode
                // - Apply any host trust policy updates immediately
                // - Poll socket for incoming packets (messages, SOS, handshakes)
                // - Mirror last_recv_epoch_ms & atomic telemetry
                // - Process pending ping timeouts (prevent accumulation)
                // - Do NOT send PINGs or LAN beacons (saves battery)
                // - Sleep longer between ticks (~800ms in 200ms interruptible slices)
                applyPendingTrust(ctx, swim);
                swim.tickReceiveOnly() catch {};
                syncSwimTelemetry(ctx, swim, &prev_pkts_recv, &prev_swim_recv_ns);
                var slept_ms: u32 = 0;
                while (slept_ms < 800 and ctx.running.load(.acquire) and ctx.suspended.load(.acquire)) : (slept_ms += 200) {
                    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(200_000_000), .awake) catch {};
                }
            } else {
                // ACTIVE: full gossip + discovery
                applyPendingTrust(ctx, swim);
                applyPendingOrgCert(ctx, swim);
                const keepalive = ctx.keepalive_ms.load(.acquire);
                if (keepalive != 0) swim.config.gossip_interval_ms = keepalive;
                swim.tick() catch {};
                syncSwimTelemetry(ctx, swim, &prev_pkts_recv, &prev_swim_recv_ns);
                maintainPinnedRelayAuthentication(ctx);
                retryPendingTunnelHandshakes(ctx);

                // Honor a pending resume() (requested from the host thread): do the
                // immediate re-announce HERE, on the loop thread that owns SWIM/LAN
                // state, so it can't race tick().
                if (ctx.resume_requested.swap(false, .acq_rel)) {
                    swim.pingAllAlive();
                    ctx.relay_proven = false;
                    ctx.last_relay_auth_ns = 0;
                    ctx.last_status_reproof_ns = 0;
                    maintainPinnedRelayAuthentication(ctx);
                    if (ctx.lan_discovery) |*lan| lan.sendBeacon();
                }
            }

            // LAN discovery: only in active mode
            if (!is_suspended) {
                if (ctx.lan_discovery) |*lan| {
                    _ = lan.recvBeacons();
                    lan_beacon_counter += 1;
                    if (lan_beacon_counter >= 10) {
                        lan.sendBeacon();
                        lan_beacon_counter = 0;
                    }
                }
            }
        } else {
            // No SWIM instance — sleep briefly
            std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(100_000_000), .awake) catch {};
        }
    }
}

/// A peer's WireGuard key when the peer itself vouched for it: signed with
/// its identity (binding or certificate) or derived from it. A key that only
/// third-party gossip claimed could belong to anyone impersonating the peer,
/// so it seals no app frame and opens no tunnel. `identity` is the key the
/// peer was looked up by.
fn vouchedWgKey(identity: [32]u8, peer: Membership.Peer) ?[32]u8 {
    const wg_key = peer.wg_pubkey orelse return null;
    if (peer.wg_key_source != .gossip) return wg_key;
    if (lib.identity.Binding.isDerived(identity, wg_key)) return wg_key;
    return null;
}

/// The key to register a tunnel peer under when the network, not the host,
/// asks for it: a registered contact's key first, else one the peer vouched
/// for. In contacts-only mode nobody but a contact is registered.
fn autoRegisterWgKey(c: *MeshguardContext, peer: Membership.Peer) ?[32]u8 {
    if (contactKey(c, peer.pubkey)) |wg| return wg;
    if (c.contacts_only.load(.acquire)) return null;
    return vouchedWgKey(peer.pubkey, peer);
}

/// A pinned public relay needs a fresh authenticated source endpoint on join,
/// resume, relay switch, or `0x51 handshake_again` (plus a relaxed background
/// safety refresh within half the relay's 120s idle timeout). A bounded control
/// handshake uses the existing WG protocol; it carries no app data and never
/// counts as a direct app send.
fn maintainPinnedRelayAuthentication(ctx: *MeshguardContext) void {
    const pin = ctx.app_relay_key orelse return;
    const now: i128 = @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
    const configured_ms: i128 = switch (ctx.relay_proof_ms.load(.acquire)) {
        0 => DEFAULT_RELAY_PROOF_MS,
        else => |ms| ms,
    };
    const proof_ms: i128 = if (ctx.relay_proven) configured_ms else @min(configured_ms, UNPROVEN_RELAY_PROOF_MS);
    if (ctx.last_relay_auth_ns != 0 and now - ctx.last_relay_auth_ns < proof_ms * std.time.ns_per_ms) return;
    const peer = blk: {
        ctx.membership.lock.lockSharedUncancelable(zio());
        defer ctx.membership.lock.unlockShared(zio());
        break :blk ctx.membership.peers.get(pin) orelse return;
    };
    if (peer.state != .alive) return;
    const wg_key = contactKey(ctx, pin) orelse vouchedWgKey(pin, peer) orelse return;
    const ep = peer.gossip_endpoint orelse peer.public_endpoint orelse return;
    const initiation: ?noise.HandshakeInitiation = blk: {
        ctx.wg_lock.lockSharedUncancelable(zio());
        defer ctx.wg_lock.unlockShared(zio());
        const dev = if (ctx.wg_device) |*d| d else break :blk null;
        const slot = dev.addPeerWithEndpoint(pin, wg_key, ep, peer.mesh_ip, peer.mesh_ip6) catch break :blk null;
        break :blk dev.initiateHandshake(slot) catch null;
    };
    if (initiation) |init_msg| {
        ctx.last_relay_auth_ns = now;
        if (ctx.socket) |socket| _ = socket.sendToEndpoint(std.mem.asBytes(&init_msg), ep) catch return;
    }
}

/// Retransmit pending WireGuard tunnel handshakes (WireGuard REKEY_TIMEOUT = 5s,
/// up to 18 attempts = 90s) when a peer has not completed a tunnel yet (e.g.
/// initial UDP packet loss or responder hadn't yet received our signed WG binding).
/// Preserves lock ordering: releases `wg_lock` before calling `sendWgCiphertextToPeer`.
fn retryPendingTunnelHandshakes(ctx: *MeshguardContext) void {
    const now_ns: i128 = @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
    retryPendingTunnelHandshakesAt(ctx, now_ns);
}

fn retryPendingTunnelHandshakesAt(ctx: *MeshguardContext, now_ns: i128) void {
    if (ctx.wg_device == null or ctx.socket == null) return;
    const max_attempts: u32 = 18;

    const RetryCandidate = struct {
        slot: usize,
        identity_key: [32]u8,
        endpoint: ?messages.Endpoint,
    };
    const RetryItem = struct {
        identity_key: [32]u8,
        endpoint: ?messages.Endpoint,
        msg: noise.HandshakeInitiation,
    };
    var candidates: [Device.MAX_PEERS]RetryCandidate = undefined;
    var n_candidates: usize = 0;
    var items: [Device.MAX_PEERS]RetryItem = undefined;
    var count: usize = 0;

    {
        ctx.wg_lock.lockSharedUncancelable(zio());
        defer ctx.wg_lock.unlockShared(zio());
        const dev = if (ctx.wg_device) |*d| d else return;

        // Collect due peers under dev.lock shared, then release dev.lock before
        // running unlocked-crypto initiateHandshakeAt per candidate.
        {
            dev.lock.lockSharedUncancelable(zio());
            defer dev.lock.unlockShared(zio());
            for (dev.peers, 0..) |maybe_peer, slot| {
                const peer = maybe_peer orelse continue;
                if (peer.active_tunnel != null) continue;
                if (peer.handshake_attempts == 0 or peer.handshake_attempts >= max_attempts) continue;
                if (ctx.app_relay_key) |pin| {
                    if (std.mem.eql(u8, &pin, &peer.identity_key)) continue;
                }
                if (now_ns - peer.last_handshake_ns < Device.HANDSHAKE_RATE_LIMIT_NS) continue;
                candidates[n_candidates] = .{
                    .slot = slot,
                    .identity_key = peer.identity_key,
                    .endpoint = peer.endpoint(),
                };
                n_candidates += 1;
            }
        }

        for (candidates[0..n_candidates]) |cand| {
            const msg = dev.initiateHandshakeAt(cand.slot, now_ns) catch continue;
            items[count] = .{
                .identity_key = cand.identity_key,
                .endpoint = cand.endpoint,
                .msg = msg,
            };
            count += 1;
        }
    }

    for (items[0..count]) |*item| {
        const bytes: [*]const u8 = @ptrCast(&item.msg);
        _ = sendWgCiphertextToPeer(ctx, item.identity_key, bytes[0..@sizeOf(noise.HandshakeInitiation)], item.endpoint, null);
    }
}

/// Callback when a LAN peer is discovered via multicast beacon.
fn onLanPeerDiscovered(raw_ctx: *anyopaque, pubkey: [32]u8, addr: [4]u8, gossip_port: u16) void {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    if (ctx.swim) |*swim| {
        // Feed the LAN peer into SWIM — same as if we received a PING from them
        swim.registerOrUpdatePeer(pubkey, addr, gossip_port);
    }
}

// ─── Internal: SWIM event callbacks ───

fn onPeerJoinCallback(raw_ctx: *anyopaque, peer: *const Membership.Peer) void {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    const cb = @atomicLoad(?*const fn (u8, [*]const u8) callconv(.c) void, &ctx.on_peer_event_cb, .acquire);
    if (cb) |callback| {
        callback(1, &peer.pubkey); // 1 = joined
    }
}

fn onPeerDeadCallback(raw_ctx: *anyopaque, pubkey: [32]u8) void {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    const cb = @atomicLoad(?*const fn (u8, [*]const u8) callconv(.c) void, &ctx.on_peer_event_cb, .acquire);
    if (cb) |callback| {
        callback(2, &pubkey); // 2 = left/dead
    }
}

// ─── Internal: App-level message handling ───

/// Decrypt and deliver an incoming app message.
/// Called from the SWIM event loop when we receive a 0x50-type packet for us.
///
/// Delivery semantics (P0-12):
/// - If `on_message_cb` is set, it ALWAYS fires for every authenticated,
///   non-duplicate message — even when the 64-slot `meshguard_recv` poll inbox
///   is full (so callback-only hosts never stall after 64 messages).
/// - The message is also enqueued to the 64-slot poll inbox whenever space is
///   available (matching `on_delivery_status_cb` + `meshguard_recv_delivery_status`).
/// - If neither a callback is registered nor inbox space is available, the
///   message is dropped without consuming an `app_seen` deduplication entry.
pub fn handleAppMessage(ctx: *MeshguardContext, data: []const u8) void {
    // Format: [0x50] [32B dest_pubkey] [32B sender_pubkey] [12B nonce] [N ciphertext] [16B tag]
    if (data.len < 1 + 32 + 32 + 12 + 16) return;
    if (data[0] != 0x50) return;

    // dest at [1..33] (already verified by SWIM)
    const sender_pubkey = data[33..65];
    const nonce: [12]u8 = data[65..77].*;
    const payload_len = data.len - 77 - 16;
    if (payload_len > 1024) return;

    var peer_key: [32]u8 = undefined;
    @memcpy(&peer_key, sender_pubkey);
    // A registered contact's key wins; in contacts-only mode nobody else is
    // even decrypted.
    const peer_x25519 = contactKey(ctx, peer_key) orelse blk: {
        if (ctx.contacts_only.load(.acquire)) return;
        const peer = ctx.membership.peers.get(peer_key) orelse return;
        break :blk vouchedWgKey(peer_key, peer) orelse return;
    };
    var plaintext: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    _ = AppPacket.open(ctx.ed25519_public, ctx.x25519_private, peer_x25519, data, &plaintext) catch return;
    recordPacketRecv(ctx);

    for (ctx.app_seen) |seen| {
        if (seen.valid and std.mem.eql(u8, &seen.sender, sender_pubkey) and std.mem.eql(u8, &seen.nonce, &nonce)) {
            _ = ctx.app_duplicate_dropped.fetchAdd(1, .release);
            return;
        }
    }

    const cb = @atomicLoad(?*const fn ([*]const u8, usize, [*]const u8) callconv(.c) void, &ctx.on_message_cb, .acquire);
    const read_idx = ctx.inbox_read.load(.acquire);
    const write_idx = ctx.inbox_write.load(.acquire);
    const has_inbox_space = (write_idx -% read_idx) < ctx.inbox.len;

    // If neither callback nor poll inbox can accept the message, drop without
    // consuming a dedup cache slot.
    if (!has_inbox_space and cb == null) return;

    ctx.app_seen[ctx.app_seen_next] = .{ .valid = true, .sender = sender_pubkey[0..32].*, .nonce = nonce };
    ctx.app_seen_next = (ctx.app_seen_next + 1) % ctx.app_seen.len;

    if (has_inbox_space) {
        const slot = write_idx % ctx.inbox.len;
        ctx.inbox[slot].sender_pubkey = peer_key;
        ctx.inbox[slot].len = @intCast(payload_len);
        @memcpy(ctx.inbox[slot].data[0..payload_len], plaintext[0..payload_len]);
        @atomicStore(bool, &ctx.inbox[slot].valid, true, .release);
        _ = ctx.inbox_write.fetchAdd(1, .release);
    }

    // Fire callback independently of poll inbox fullness.
    if (cb) |callback| {
        callback(plaintext[0..payload_len].ptr, payload_len, sender_pubkey.ptr);
    }
}

/// Callback adapter: SWIM → FFI app message delivery
fn onAppMessageCallback(raw_ctx: *anyopaque, data: []const u8) void {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    handleAppMessage(ctx, data);
}

// ─── Internal: WireGuard tunnel packet handling ───

/// Callback adapter: SWIM → FFI WG packet dispatch
/// S2: report whether we hold a live userspace WG tunnel to `wg_pubkey`, so SWIM's
/// incarnation restart detection can use it as an origin-authentication signal (a
/// spoofer cannot forge a live WG session). False when no device exists yet.
fn hasActiveTunnelCallback(raw_ctx: *anyopaque, wg_pubkey: [32]u8) bool {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    ctx.wg_lock.lockSharedUncancelable(zio());
    defer ctx.wg_lock.unlockShared(zio());
    if (ctx.wg_device) |*dev| return dev.hasActiveTunnel(wg_pubkey);
    return false;
}

/// S2 heal: re-initiate a WG handshake to a restarted peer whose stale session we
/// still hold — only when we are the tie-break initiator, so we don't race a
/// simultaneous init. A refresh, not a teardown; device-rate-limited. No-op if the
/// peer isn't registered in our device.
fn reinitiateHandshakeCallback(raw_ctx: *anyopaque, peer: *const Membership.Peer) void {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    const wg_key = peer.wg_pubkey orelse return;
    const ep: messages.Endpoint = if (peer.gossip_endpoint) |e| e else if (peer.public_endpoint) |pe| pe else return;
    const init_msg: ?noise.HandshakeInitiation = blk: {
        ctx.wg_lock.lockSharedUncancelable(zio());
        defer ctx.wg_lock.unlockShared(zio());
        const dev = if (ctx.wg_device) |*d| d else break :blk null;
        if (std.mem.order(u8, &dev.static_public, &wg_key) != .lt) break :blk null; // only the initiator
        break :blk dev.reinitiate(wg_key) catch null;
    };
    if (init_msg) |msg| {
        _ = sendWgCiphertextToPeer(ctx, peer.pubkey, std.mem.asBytes(&msg), ep, null);
    }
}

fn relayEndpointForPeer(ctx: *MeshguardContext, target_pubkey: [32]u8) ?messages.Endpoint {
    if (ctx.swim != null) {
        const relay = lib.nat.Relay.selectRelayForPair(&ctx.membership.peers, ctx.ed25519_public, target_pubkey) orelse return null;
        return relay.gossip_endpoint orelse relay.public_endpoint;
    }
    return null;
}

fn sendRelayFrame(ctx: *MeshguardContext, target_pubkey: [32]u8, data: []const u8, relay_endpoint: messages.Endpoint) bool {
    var relay_buf: [lib.nat.Relay.MAX_RELAY_DATAGRAM]u8 = undefined;
    const relay_len = lib.nat.Relay.encodeRelayData(&relay_buf, ctx.ed25519_public, target_pubkey, data) catch return false;
    if (ctx.socket) |*sock| {
        _ = sock.sendToEndpoint(relay_buf[0..relay_len], relay_endpoint) catch return false;
        return true;
    }
    return false;
}

fn sendWgCiphertextToPeer(
    ctx: *MeshguardContext,
    target_pubkey: [32]u8,
    data: []const u8,
    direct_endpoint: ?messages.Endpoint,
    preferred_relay: ?messages.Endpoint,
) bool {
    if (preferred_relay) |relay_ep| return sendRelayFrame(ctx, target_pubkey, data, relay_ep);

    var target_nat: messages.NatType = .unknown;
    var relay_ep: ?messages.Endpoint = null;
    if (ctx.swim) |*swim| {
        ctx.membership.lock.lockSharedUncancelable(zio());
        if (ctx.membership.peers.get(target_pubkey)) |peer| target_nat = peer.nat_type;
        relay_ep = relayEndpointForPeer(ctx, target_pubkey);
        ctx.membership.lock.unlockShared(zio());

        const relay_available = relay_ep != null;
        if (direct_endpoint) |ep| {
            const path = lib.nat.Relay.choosePath(swim.our_nat_type, target_nat, true, relay_available);
            if (path == .direct or path == .holepunch or !relay_available) {
                if (ctx.socket) |*sock| {
                    _ = sock.sendToEndpoint(data, ep) catch return false;
                    return true;
                }
                return false;
            }
        }
    } else if (direct_endpoint) |ep| {
        if (ctx.socket) |*sock| {
            _ = sock.sendToEndpoint(data, ep) catch return false;
            return true;
        }
        return false;
    }

    if (relay_ep) |ep| return sendRelayFrame(ctx, target_pubkey, data, ep);
    return false;
}

fn onWgPacketCallback(raw_ctx: *anyopaque, data: []const u8, sender_addr: [4]u8, sender_port: u16) void {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    handleWgPacket(ctx, data, sender_addr, sender_port);
}

fn onRelayWgPacketCallback(raw_ctx: *anyopaque, data: []const u8, sender_pubkey: [32]u8, relay_endpoint: messages.Endpoint) void {
    const ctx: *MeshguardContext = @ptrCast(@alignCast(raw_ctx));
    handleRelayWgPacket(ctx, data, sender_pubkey, relay_endpoint);
}

const TestFfiStep = enum {
    wg_init_crypto,
    wg_init_membership_scan,
    wg_init_send_to,
    wg_resp_crypto,
    relay_init_crypto,
    relay_init_membership_lookup,
    relay_init_send_relay,
    relay_resp_crypto,
};

var test_on_ffi_step: if (builtin.is_test) ?*const fn (*MeshguardContext, TestFfiStep) void else void =
    if (builtin.is_test) null else {};

inline fn notifyTestFfiStep(ctx: *MeshguardContext, step: TestFfiStep) void {
    if (comptime builtin.is_test) {
        if (test_on_ffi_step) |cb| cb(ctx, step);
    }
}

/// Process incoming WireGuard packets (Type 1/2/4) for tunnel support.
fn handleWgPacket(ctx: *MeshguardContext, data: []const u8, sender_addr: [4]u8, sender_port: u16) void {
    if (data.len < 4) return;
    if (ctx.wg_device == null) return;

    const pkt_type = Device.PacketType.classify(data);
    switch (pkt_type) {
        .wg_handshake_init => {
            if (data.len < @sizeOf(noise.HandshakeInitiation)) return;
            const msg: *const noise.HandshakeInitiation = @ptrCast(@alignCast(data.ptr));
            const sender_ep = messages.Endpoint.initV4(sender_addr, sender_port);

            // Fast path: hold ctx.wg_lock SHARED (never exclusive!) so concurrent
            // meshguard_tunnel_send and transport decrypt never stall on X25519.
            // WgDevice synchronizes its own state internally via WgDevice.lock
            // with unlocked handshake crypto.
            var need_autoreg = false;
            var static_prefix: noise.StaticPrefix = undefined;
            var static_private: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &static_private);

            const first_result: ?Device.InitiationResult = blk: {
                ctx.wg_lock.lockSharedUncancelable(zio());
                defer ctx.wg_lock.unlockShared(zio());
                const dev = if (ctx.wg_device) |*d| d else return;
                notifyTestFfiStep(ctx, .wg_init_crypto);
                break :blk dev.handleInitiationFromEndpoint(msg, sender_ep) catch |err| {
                    if (err != error.UnknownPeer) return;
                    static_prefix = dev.static_prefix;
                    static_private = dev.static_private;
                    need_autoreg = true;
                    break :blk null;
                };
            };

            const result: Device.InitiationResult = if (first_result) |r| r else blk: {
                if (!need_autoreg) return;

                // Auto-register responder peer from membership table OUTSIDE ctx.wg_lock
                // (preserving membership.lock -> wg_lock order and avoiding exclusive locks).
                const AutoRegPeer = struct {
                    pubkey: [32]u8,
                    wg_pk: [32]u8,
                    ep: messages.Endpoint,
                    mesh_ip: [4]u8,
                };
                var matched: ?AutoRegPeer = null;

                if (static_prefix.verifyMac1(msg)) {
                    if (static_prefix.decryptInitiatorStatic(static_private, msg)) |preamble_val| {
                        var preamble = preamble_val;
                        defer std.crypto.secureZero(u8, std.mem.asBytes(&preamble));

                        notifyTestFfiStep(ctx, .wg_init_membership_scan);
                        ctx.membership.lock.lockSharedUncancelable(zio());
                        defer ctx.membership.lock.unlockShared(zio());
                        var iter = ctx.membership.peers.iterator();
                        while (iter.next()) |entry| {
                            const m_peer = entry.value_ptr;
                            const wg_pk = autoRegisterWgKey(ctx, m_peer.*) orelse continue;
                            if (!std.mem.eql(u8, &wg_pk, &preamble.initiator_static)) continue;
                            if (m_peer.gossip_endpoint) |ep| {
                                matched = .{
                                    .pubkey = m_peer.pubkey,
                                    .wg_pk = wg_pk,
                                    .ep = ep,
                                    .mesh_ip = m_peer.mesh_ip,
                                };
                            }
                            break;
                        }
                    } else |_| {}
                }

                // Retry after auto-registration under ctx.wg_lock SHARED.
                // Use the "admitted" path so the rate limiter is not charged a second time
                // for this one legitimate handshake (the first attempt already consumed a
                // token before failing with UnknownPeer).
                ctx.wg_lock.lockSharedUncancelable(zio());
                defer ctx.wg_lock.unlockShared(zio());
                const dev = if (ctx.wg_device) |*d| d else return;
                if (matched) |m| {
                    _ = dev.addPeerWithMeshIp(
                        m.pubkey,
                        m.wg_pk,
                        m.ep.addr,
                        m.ep.port,
                        m.mesh_ip,
                    ) catch {};
                }
                break :blk dev.handleInitiationAdmittedFromEndpoint(msg, sender_ep) catch return;
            };

            // Send handshake response back to the initiator OUTSIDE ctx.wg_lock.
            const resp_bytes: [*]const u8 = @ptrCast(&result.response);
            const socket = ctx.socket orelse return;
            notifyTestFfiStep(ctx, .wg_init_send_to);
            _ = socket.sendTo(resp_bytes[0..@sizeOf(noise.HandshakeResponse)], sender_addr, sender_port) catch return;
            recordPacketRecv(ctx);

            std.debug.print("  🔑 WG handshake init handled (slot {d}), response sent\n", .{result.slot});
        },
        .wg_handshake_resp => {
            if (data.len < @sizeOf(noise.HandshakeResponse)) return;
            const msg: *const noise.HandshakeResponse = @ptrCast(@alignCast(data.ptr));
            const sender_ep = messages.Endpoint.initV4(sender_addr, sender_port);

            // Hold ctx.wg_lock SHARED (WgDevice.handleResponseFromEndpoint runs crypto
            // unlocked and binds endpoint atomically under WgDevice.lock exclusive).
            const auth = blk: {
                ctx.wg_lock.lockSharedUncancelable(zio());
                defer ctx.wg_lock.unlockShared(zio());
                const dev = if (ctx.wg_device) |*d| d else return;
                notifyTestFfiStep(ctx, .wg_resp_crypto);
                break :blk dev.handleResponseFromEndpoint(msg, sender_ep) catch return;
            };

            if (ctx.app_relay_key) |pin| {
                if (std.mem.eql(u8, &pin, &auth.identity_key)) {
                    ctx.relay_proven = true;
                }
            }
            recordPacketRecv(ctx);

            std.debug.print("  🔑 WG handshake complete (slot {d}), tunnel ready\n", .{auth.slot});
        },
        .wg_transport => {
            // Incoming transport data — decrypt and enqueue to tunnel inbox
            // Shared lock: decrypt only reads keys, counter is atomic
            ctx.wg_lock.lockSharedUncancelable(zio());
            defer ctx.wg_lock.unlockShared(zio());

            var dev = &ctx.wg_device.?;
            var plaintext: [1500]u8 = undefined;
            const result = dev.decryptTransport(data, &plaintext) catch return;
            recordPacketRecv(ctx);

            // identity_key is captured inside decryptTransport under the device
            // lock, so we never re-read peers[slot] here (avoids the removePeer race).
            const sender_identity: [32]u8 = result.identity_key;

            // Strip the 4-byte length framing header.
            // Wire format: [2B reserved=0] [2B LE length] [payload]
            if (result.len < 4) return;
            if (plaintext[0] != 0 or plaintext[1] != 0) return; // Not our framing
            const payload_len = std.mem.readInt(u16, plaintext[2..4], .little);
            const payload_end = tunnelFramePayloadLen(result.len, payload_len) orelse return; // Corrupt frame
            enqueueTunnelMessage(ctx, sender_identity, plaintext[4..][0..payload_end]);
        },
        else => {}, // Cookie (Type 3) not implemented yet
    }
}

fn handleRelayWgPacket(ctx: *MeshguardContext, data: []const u8, sender_pubkey: [32]u8, relay_endpoint: messages.Endpoint) void {
    if (data.len < 4) return;
    if (ctx.wg_device == null) return;

    const pkt_type = Device.PacketType.classify(data);
    switch (pkt_type) {
        .wg_handshake_init => {
            if (data.len < @sizeOf(noise.HandshakeInitiation)) return;
            const msg: *const noise.HandshakeInitiation = @ptrCast(@alignCast(data.ptr));

            // Fast path: hold ctx.wg_lock SHARED so transport TX/RX never stall.
            var need_autoreg = false;
            const first_result: ?Device.InitiationResult = blk: {
                ctx.wg_lock.lockSharedUncancelable(zio());
                defer ctx.wg_lock.unlockShared(zio());
                const dev = if (ctx.wg_device) |*d| d else return;
                notifyTestFfiStep(ctx, .relay_init_crypto);
                break :blk dev.handleInitiation(msg, relay_endpoint.addr) catch |err| {
                    if (err != error.UnknownPeer) return;
                    need_autoreg = true;
                    break :blk null;
                };
            };

            const result: Device.InitiationResult = if (first_result) |r| r else blk: {
                if (!need_autoreg) return;

                // Look up peer in membership table OUTSIDE ctx.wg_lock.
                notifyTestFfiStep(ctx, .relay_init_membership_lookup);
                const maybe_peer: ?Membership.Peer = mblk: {
                    ctx.membership.lock.lockSharedUncancelable(zio());
                    defer ctx.membership.lock.unlockShared(zio());
                    break :mblk ctx.membership.peers.get(sender_pubkey);
                };

                const matched_wg_pk: ?[32]u8 = if (maybe_peer) |m_peer| autoRegisterWgKey(ctx, m_peer) else null;

                ctx.wg_lock.lockSharedUncancelable(zio());
                defer ctx.wg_lock.unlockShared(zio());
                const dev = if (ctx.wg_device) |*d| d else return;
                if (maybe_peer) |m_peer| {
                    if (matched_wg_pk) |wg_pk| {
                        const ep = m_peer.gossip_endpoint orelse m_peer.public_endpoint orelse relay_endpoint;
                        _ = dev.addPeerWithEndpoint(
                            m_peer.pubkey,
                            wg_pk,
                            ep,
                            m_peer.mesh_ip,
                            m_peer.mesh_ip6,
                        ) catch {};
                    }
                }

                break :blk dev.handleInitiationAdmitted(msg) catch return;
            };

            // Send handshake response via relay OUTSIDE ctx.wg_lock.
            const resp_bytes: [*]const u8 = @ptrCast(&result.response);
            notifyTestFfiStep(ctx, .relay_init_send_relay);
            _ = sendRelayFrame(ctx, sender_pubkey, resp_bytes[0..@sizeOf(noise.HandshakeResponse)], relay_endpoint);
            recordPacketRecv(ctx);

            std.debug.print("  🔑 WG handshake init handled via relay (slot {d})\n", .{result.slot});
        },
        .wg_handshake_resp => {
            if (data.len < @sizeOf(noise.HandshakeResponse)) return;
            const msg: *const noise.HandshakeResponse = @ptrCast(@alignCast(data.ptr));
            const slot = blk: {
                ctx.wg_lock.lockSharedUncancelable(zio());
                defer ctx.wg_lock.unlockShared(zio());
                const dev = if (ctx.wg_device) |*d| d else return;
                notifyTestFfiStep(ctx, .relay_resp_crypto);
                break :blk dev.handleResponse(msg) catch return;
            };
            recordPacketRecv(ctx);

            std.debug.print("  🔑 WG handshake complete via relay (slot {d}), tunnel ready\n", .{slot});
        },
        .wg_transport => {
            ctx.wg_lock.lockSharedUncancelable(zio());
            defer ctx.wg_lock.unlockShared(zio());

            var dev = &ctx.wg_device.?;
            var plaintext: [1500]u8 = undefined;
            const result = dev.decryptTransport(data, &plaintext) catch return;
            recordPacketRecv(ctx);
            const sender_identity: [32]u8 = result.identity_key;

            if (result.len < 4) return;
            if (plaintext[0] != 0 or plaintext[1] != 0) return;
            const payload_len = std.mem.readInt(u16, plaintext[2..4], .little);
            const payload_end = tunnelFramePayloadLen(result.len, payload_len) orelse return;
            enqueueTunnelMessage(ctx, sender_identity, plaintext[4..][0..payload_end]);
        },
        else => {},
    }
}

/// Enqueue a decrypted tunnel message to the tunnel inbox.
/// Finding #3: Capacity check + atomic valid flag to prevent torn reads.
fn enqueueTunnelMessage(ctx: *MeshguardContext, sender_identity: [32]u8, data: []const u8) void {
    if (data.len > 1500) return;

    const read_idx = ctx.tunnel_inbox_read.load(.acquire);
    const write_idx = ctx.tunnel_inbox_write.load(.acquire);
    if (write_idx -% read_idx >= 256) return; // Full — drop packet

    const slot = write_idx % 256;
    ctx.tunnel_inbox[slot].sender_identity = sender_identity;
    ctx.tunnel_inbox[slot].len = @intCast(data.len);
    @memcpy(ctx.tunnel_inbox[slot].data[0..data.len], data);

    // Set valid AFTER data is fully written (release barrier)
    @atomicStore(bool, &ctx.tunnel_inbox[slot].valid, true, .release);
    _ = ctx.tunnel_inbox_write.fetchAdd(1, .release);
}

// ─── Tunnel FFI exports ───

/// Open a WireGuard tunnel to a peer.
///
/// Looks up the peer by Ed25519 pubkey in the membership table,
/// registers them in the WgDevice, and sends a handshake initiation.
///
/// `peer_pubkey`: 32-byte Ed25519 public key of the peer.
///
/// Returns 0 on success, negative on error:
///   -1: null context
///   -2: not running
///   -3: peer not found in membership
///   -4: peer has no WG pubkey it vouched for (and is not a contact)
///   -5: peer has no endpoint
///   -6: failed to add peer to WG device
///   -7: handshake initiation failed
///   -8: failed to send handshake packet
export fn meshguard_tunnel_open(
    ctx: ?*MeshguardContext,
    peer_pubkey: ?[*]const u8,
) i32 {
    const c = ctx orelse return -1;
    const pk_ptr = peer_pubkey orelse return -1;
    if (!c.running.load(.acquire)) return -2;
    if (c.wg_device == null) return -1;

    var target_key: [32]u8 = undefined;
    @memcpy(&target_key, pk_ptr[0..32]);

    // Look up peer in membership table for endpoint and WG pubkey.
    // SECURITY (H7): copy under a read lock vs SWIM-thread rehash (released
    // before wg_lock below, preserving membership→wg_lock ordering).
    const peer = blk: {
        c.membership.lock.lockSharedUncancelable(zio());
        defer c.membership.lock.unlockShared(zio());
        break :blk c.membership.peers.get(target_key);
    } orelse return -3;
    // A registered contact's key first; otherwise one the peer vouched for.
    const peer_x25519 = contactKey(c, target_key) orelse vouchedWgKey(target_key, peer) orelse return -4;
    const ep = peer.gossip_endpoint orelse return -5;

    // Derive mesh IP for the peer
    const ip_mod = @import("wireguard/ip.zig");
    const pk = Ed25519.PublicKey.fromBytes(target_key) catch return -3;
    const mesh_ip = ip_mod.deriveFromPubkey(pk);

    // Shared ctx.wg_lock: WgDevice internally synchronizes addPeerWithMeshIp and
    // initiateHandshake (running X25519 crypto unlocked). Released BEFORE
    // sendWgCiphertextToPeer so membership.lock is never acquired under wg_lock.
    const init_msg: noise.HandshakeInitiation = blk: {
        c.wg_lock.lockSharedUncancelable(zio());
        defer c.wg_lock.unlockShared(zio());

        var dev = &c.wg_device.?;
        const slot = dev.addPeerWithMeshIp(target_key, peer_x25519, ep.addr, ep.port, mesh_ip) catch return -6;
        break :blk dev.initiateHandshake(slot) catch return -7;
    };

    // Send handshake initiation packet to peer
    const init_bytes: [*]const u8 = @ptrCast(&init_msg);
    if (!sendWgCiphertextToPeer(c, target_key, init_bytes[0..@sizeOf(noise.HandshakeInitiation)], ep, null)) return -8;

    std.debug.print("  \xf0\x9f\x94\x91 Tunnel handshake sent to {x:0>2}{x:0>2}...\n", .{ target_key[0], target_key[1] });
    return 0;
}

/// Send data through a WireGuard tunnel to a peer.
///
/// Encrypts the data with the peer's tunnel and sends it as a
/// WG Type 4 transport packet over UDP.
///
/// `peer_pubkey`: 32-byte Ed25519 public key of the peer.
/// `data`:        payload to send (may be NULL only if `len == 0`).
/// `len`:         payload length (max 1396 bytes: 1400 - 4 byte framing header).
///
/// Returns 0 on success, negative on error.
export fn meshguard_tunnel_send(
    ctx: ?*MeshguardContext,
    peer_pubkey: ?[*]const u8,
    data: ?[*]const u8,
    len: u32,
) i32 {
    const c = ctx orelse return -1;
    const pk_ptr = peer_pubkey orelse return -1;
    const empty_payload: [0]u8 = .{};
    const payload_slice: []const u8 = if (len == 0)
        &empty_payload
    else if (data) |ptr|
        ptr[0..len]
    else
        return -1;
    if (!c.running.load(.acquire)) return -2;
    if (len > 1396) return -3; // MTU limit (1400 - 4 byte framing header)
    if (c.wg_device == null) return -1;

    var target_key: [32]u8 = undefined;
    @memcpy(&target_key, pk_ptr[0..32]);

    // Shared lock for encrypt (keys are read-only, nonce is atomic).
    // Acquire dev.lock shared once across findByIdentity, encryptForPeerLocked,
    // needsRekey, and endpoint read so concurrent handshakes cannot race on dev.peers[slot].
    const data_len: usize = @intCast(len);
    var framed_buf: [1400]u8 = undefined;
    framed_buf[0] = 0;
    framed_buf[1] = 0;
    std.mem.writeInt(u16, framed_buf[2..4], @intCast(data_len), .little);
    @memcpy(framed_buf[4..][0..data_len], payload_slice);
    const framed_len = data_len + 4;

    var out_buf: [1500]u8 = undefined;
    var encrypted_len: usize = 0;
    var requires_rekey = false;
    var direct_ep: ?messages.Endpoint = null;

    {
        c.wg_lock.lockSharedUncancelable(zio());
        defer c.wg_lock.unlockShared(zio());

        var dev = &c.wg_device.?;
        dev.lock.lockSharedUncancelable(zio());
        defer dev.lock.unlockShared(zio());

        const slot = dev.findByIdentity(target_key) orelse return -4;
        const peer = if (dev.peers[slot]) |*p| p else return -4;

        const now_ns: i128 = @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
        encrypted_len = dev.encryptForPeerLocked(slot, framed_buf[0..framed_len], &out_buf, now_ns) catch return -5;
        requires_rekey = if (peer.active_tunnel) |*tun| tun.needsRekey(now_ns) else false;
        direct_ep = peer.endpoint();
    }

    // Send via UDP to peer's endpoint
    if (c.socket == null) return -6;
    if (!sendWgCiphertextToPeer(c, target_key, out_buf[0..encrypted_len], direct_ep, null)) return -7;

    // Rekey under shared ctx.wg_lock: WgDevice.initiateRekeyHandshakeAt runs X25519
    // crypto unlocked and atomically clears `needs_rekey` under a brief exclusive dev.lock.
    if (requires_rekey) {
        const rekey_send: ?struct { msg: noise.HandshakeInitiation, ep: ?messages.Endpoint } = blk: {
            c.wg_lock.lockSharedUncancelable(zio());
            defer c.wg_lock.unlockShared(zio());
            const rekey_dev = if (c.wg_device) |*wd| wd else break :blk null;
            const rekey_now: i128 = @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());

            const cand = cblk: {
                rekey_dev.lock.lockUncancelable(zio());
                defer rekey_dev.lock.unlock(zio());
                const rekey_slot = rekey_dev.findByIdentity(target_key) orelse break :cblk null;
                const rekey_peer = if (rekey_dev.peers[rekey_slot]) |*p| p else break :cblk null;
                const rekey_tun = if (rekey_peer.active_tunnel) |*t| t else break :cblk null;
                if (!rekey_tun.needsRekey(rekey_now)) break :cblk null;
                rekey_tun.clearNeedsRekey();
                break :cblk .{
                    .slot = rekey_slot,
                    .ep = rekey_peer.endpoint(),
                };
            } orelse break :blk null;

            const rekey_msg = rekey_dev.initiateHandshakeAt(cand.slot, rekey_now) catch break :blk null;
            break :blk .{ .msg = rekey_msg, .ep = cand.ep };
        };
        if (rekey_send) |rs| {
            const rekey_bytes: [*]const u8 = @ptrCast(&rs.msg);
            _ = sendWgCiphertextToPeer(c, target_key, rekey_bytes[0..@sizeOf(noise.HandshakeInitiation)], rs.ep, null);
        }
    }

    return 0;
}

/// Receive the next decrypted tunnel message.
///
/// `out_data`:   caller buffer for decrypted payload (`out_cap` bytes; up to 1500 needed).
/// `out_cap`:    capacity of `out_data` in bytes.
/// `out_len`:    receives the actual payload length (or required length on `-12`).
/// `out_sender`: receives the 32-byte Ed25519 pubkey of the sender.
///
/// Returns 0 if a message was received, 1 if inbox empty, -1 on NULL argument,
/// or -12 (`MESHGUARD_ERR_BUFFER_TOO_SMALL`) if `out_cap < msg.len` (the message
/// stays queued and `*out_len` is set to the required byte count).
export fn meshguard_tunnel_recv(
    ctx: ?*MeshguardContext,
    out_data: ?[*]u8,
    out_cap: u32,
    out_len: ?*u32,
    out_sender: ?[*]u8,
) i32 {
    const c = ctx orelse return MESHGUARD_ERR_NULL_ARG;
    const data_ptr = out_data orelse return MESHGUARD_ERR_NULL_ARG;
    const len_ptr = out_len orelse return MESHGUARD_ERR_NULL_ARG;
    const sender_ptr = out_sender orelse return MESHGUARD_ERR_NULL_ARG;

    const read_idx = c.tunnel_inbox_read.load(.acquire);
    const write_idx = c.tunnel_inbox_write.load(.acquire);
    if (read_idx == write_idx) return 1; // empty

    const slot = read_idx % 256;
    const msg = &c.tunnel_inbox[slot];

    // Atomic load of valid flag (acquire barrier matches producer's release)
    if (!@atomicLoad(bool, &msg.valid, .acquire)) return 1;

    if (out_cap < msg.len) {
        len_ptr.* = msg.len;
        return MESHGUARD_ERR_BUFFER_TOO_SMALL;
    }

    @memcpy(data_ptr[0..msg.len], msg.data[0..msg.len]);
    len_ptr.* = msg.len;
    @memcpy(sender_ptr[0..32], &msg.sender_identity);

    @atomicStore(bool, &msg.valid, false, .release);
    _ = c.tunnel_inbox_read.fetchAdd(1, .release);

    return 0;
}

/// Close a WireGuard tunnel to a peer.
///
/// Removes the peer from the WgDevice, clearing all tunnel state.
///
/// `peer_pubkey`: 32-byte Ed25519 public key of the peer.
export fn meshguard_tunnel_close(
    ctx: ?*MeshguardContext,
    peer_pubkey: ?[*]const u8,
) void {
    const c = ctx orelse return;
    const pk_ptr = peer_pubkey orelse return;
    if (c.wg_device == null) return;

    var target_key: [32]u8 = undefined;
    @memcpy(&target_key, pk_ptr[0..32]);

    // Exclusive lock: removing peer modifies device state
    c.wg_lock.lockUncancelable(zio());
    defer c.wg_lock.unlock(zio());

    var dev = &c.wg_device.?;

    // Find peer by identity key to get their WG pubkey
    if (dev.findByIdentity(target_key)) |slot| {
        if (dev.peers[slot]) |peer| {
            dev.removePeer(peer.wg_pubkey);
            std.debug.print("  \xf0\x9f\x94\x91 Tunnel closed with {x:0>2}{x:0>2}...\n", .{ target_key[0], target_key[1] });
        }
    }
}

test "destroyContext releases FFI-owned membership allocations" {
    const allocator = std.testing.allocator;
    const ctx = try allocator.create(MeshguardContext);
    initContextStorage(ctx, allocator);

    const peer_name = try allocator.dupe(u8, "ffi-peer");
    try ctx.membership.upsert(.{
        .pubkey = @as([32]u8, @splat(0x42)),
        .name = peer_name,
        .state = .alive,
        .gossip_endpoint = null,
        .wg_pubkey = null,
        .mesh_ip = .{ 10, 99, 0, 42 },
        .wg_port = 51830,
        .lamport = 1,
        .last_seen_ns = 0,
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = false,
    });

    destroyContext(ctx);
}

test "tunnel frame payload length guard widens before adding header" {
    try std.testing.expectEqual(@as(?usize, 0), tunnelFramePayloadLen(4, 0));
    try std.testing.expectEqual(@as(?usize, 1496), tunnelFramePayloadLen(1500, 1496));
    try std.testing.expectEqual(@as(?usize, null), tunnelFramePayloadLen(4, 65535));
    try std.testing.expectEqual(@as(?usize, null), tunnelFramePayloadLen(1500, 65535));
}

fn routeTestPeer(key: u8) Membership.Peer {
    return .{ .pubkey = @as([32]u8, @splat(key)), .name = "", .state = .alive, .gossip_endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 51000 + @as(u16, key)), .wg_pubkey = @as([32]u8, @splat(key)), .mesh_ip = .{ 10, 99, 0, key }, .wg_port = 0, .lamport = 1, .last_seen_ns = 1, .suspected_at_ns = null, .last_rtt_ns = null, .handshake_complete = false };
}

test "forced app relay route never falls back to direct" {
    const peer = routeTestPeer(1);
    const absent = appRoute(peer, null, true);
    try std.testing.expect(absent.direct == null and absent.relay == null);
    const relay = routeTestPeer(2);
    const forced = appRoute(peer, relay, true);
    try std.testing.expect(forced.direct == null);
    try std.testing.expectEqual(relay.gossip_endpoint.?, forced.relay.?);
    const automatic = appRoute(peer, relay, false);
    try std.testing.expect(automatic.direct != null and automatic.relay != null);
}

test "forced app relay requires an identity before join" {
    var ctx: MeshguardContext = undefined;
    initContextStorage(&ctx, std.testing.allocator);
    defer ctx.membership.deinit();
    try std.testing.expectEqual(@as(i32, -3), meshguard_set_app_relay(&ctx, null, true));
    var pin = @as([32]u8, @splat(2));
    try std.testing.expectEqual(@as(i32, 0), meshguard_set_app_relay(&ctx, &pin, true));
    ctx.running.store(true, .release);
    try std.testing.expectEqual(@as(i32, -2), meshguard_set_app_relay(&ctx, null, false));
}

test "authenticated direct and relay copies enqueue only once" {
    var seed_a = @as([32]u8, @splat(1));
    var seed_b = @as([32]u8, @splat(2));
    const sender = meshguard_init(&seed_a, 0) orelse return error.InitFailed;
    defer meshguard_destroy(sender);
    const receiver = meshguard_init(&seed_b, 0) orelse return error.InitFailed;
    defer meshguard_destroy(receiver);
    var peer = routeTestPeer(1);
    peer.pubkey = sender.ed25519_public;
    peer.wg_pubkey = sender.x25519_public;
    peer.wg_key_source = .binding;
    try receiver.membership.upsert(peer);
    const text = "native relay copy test";
    var packet: [93 + text.len]u8 = undefined;
    packet[0] = 0x50;
    @memcpy(packet[1..33], &receiver.ed25519_public);
    @memcpy(packet[33..65], &sender.ed25519_public);
    const nonce = @as([12]u8, @splat(7));
    @memcpy(packet[65..77], &nonce);
    const shared = try X25519.scalarmult(sender.x25519_private, receiver.x25519_public);
    var tag: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(packet[77..][0..text.len], &tag, text, &sender.ed25519_public, nonce, crypto.kdf2(shared, "meshguard-app-v1").key);
    @memcpy(packet[77 + text.len ..], &tag);
    var corrupt = packet;
    corrupt[corrupt.len - 1] ^= 1;
    handleAppMessage(receiver, &corrupt);
    try std.testing.expectEqual(@as(u32, 0), receiver.inbox_write.load(.acquire));
    handleAppMessage(receiver, &packet);
    handleAppMessage(receiver, &packet);
    try std.testing.expectEqual(@as(u32, 1), receiver.inbox_write.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), receiver.app_duplicate_dropped.load(.acquire));
    try std.testing.expectEqualStrings(text, receiver.inbox[0].data[0..text.len]);
}

fn smallStackLifecycle() !void {
    var seed = @as([32]u8, @splat(0x37));
    for (0..3) |_| {
        const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
        defer meshguard_destroy(ctx);
        if (ctx.wg_device == null or ctx.wg_device.?.peer_count != 0)
            return error.InvalidDevice;
        if (ctx.wg_device.?.next_index == 0) return error.InvalidIndex;
        for (ctx.wg_device.?.ip_to_slot) |slot| {
            if (slot != 0xff) return error.InvalidRoute;
        }
    }
    const random_ctx = meshguard_init(null, 0) orelse return error.InitFailed;
    meshguard_destroy(random_ctx);
}

test "FFI lifecycle fits a small mobile host thread stack" {
    // Unoptimized std.crypto arithmetic needs more stack than the ReleaseFast
    // mobile artifacts. Both limits remain below the old initializer's frame.
    const stack_size: usize = if (builtin.optimize == .debug) 1024 * 1024 else 256 * 1024;
    const thread = try std.Thread.spawn(.{ .stack_size = stack_size }, smallStackLifecycle, .{});
    thread.join();
}

test "a peer's WireGuard key is used only when signed or derived" {
    const relay = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(5)));
    const pin = relay.public_key.toBytes();
    var peer = routeTestPeer(3);

    peer.wg_pubkey = @as([32]u8, @splat(0x66));
    peer.wg_key_source = .gossip;
    try std.testing.expect(vouchedWgKey(pin, peer) == null);

    peer.wg_key_source = .binding;
    try std.testing.expectEqualSlices(u8, &peer.wg_pubkey.?, &vouchedWgKey(pin, peer).?);
    peer.wg_key_source = .certificate;
    try std.testing.expectEqualSlices(u8, &peer.wg_pubkey.?, &vouchedWgKey(pin, peer).?);

    const derived = try X25519.publicKeyFromEd25519(relay.public_key);
    peer.wg_pubkey = derived;
    peer.wg_key_source = .gossip;
    try std.testing.expectEqualSlices(u8, &derived, &vouchedWgKey(pin, peer).?);
}

test "tunnels open only to contacts or peers that vouched for their WireGuard key" {
    var seed = @as([32]u8, @splat(0x2b));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const other = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x2c)));
    var peer = routeTestPeer(0x2c);
    peer.pubkey = other.public_key;
    peer.wg_pubkey = other.wg_public; // a mobile-style key: not derived from the identity
    try ctx.membership.upsert(peer);
    // Exercise the lookups without an event loop.
    ctx.running.store(true, .release);
    defer ctx.running.store(false, .release);

    // Known only through gossip: refused.
    try std.testing.expectEqual(@as(i32, -4), meshguard_tunnel_open(ctx, &other.public_key));
    try std.testing.expectEqual(@as(usize, 0), ctx.wg_device.?.peer_count);
    // Vouched for by the peer itself: a handshake goes out.
    peer.wg_key_source = .binding;
    peer.lamport = 2;
    try ctx.membership.upsert(peer);
    try std.testing.expectEqual(@as(i32, 0), meshguard_tunnel_open(ctx, &other.public_key));
    try std.testing.expectEqual(@as(usize, 1), ctx.wg_device.?.peer_count);

    // A registered contact's key wins over whatever gossip says.
    const friend = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x2d)));
    var impostor = routeTestPeer(0x2d);
    impostor.pubkey = friend.public_key;
    impostor.wg_pubkey = @as([32]u8, @splat(0x77));
    try ctx.membership.upsert(impostor);
    try std.testing.expectEqual(@as(i32, -4), meshguard_tunnel_open(ctx, &friend.public_key));
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(ctx, &friend.public_key, &friend.wg_public));
    try std.testing.expectEqual(@as(i32, 0), meshguard_tunnel_open(ctx, &friend.public_key));
    try std.testing.expect(ctx.wg_device.?.hasActiveTunnel(friend.wg_public) == false);
    try std.testing.expect(ctx.wg_device.?.static_map.get(friend.wg_public) != null);
    try std.testing.expect(ctx.wg_device.?.static_map.get(@as([32]u8, @splat(0x77))) == null);
}

test "certificates are checked against this context before they are installed" {
    var seed = @as([32]u8, @splat(6));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const Org = lib.identity.Org;
    const org = Org.generateOrgKeyPair();
    const now: i64 = @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
    var wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;

    const good = try Org.issueCertificateV2(org, ctx.ed25519_public, ctx.x25519_public, "", now + 3600);
    good.serialize(&wire);
    try std.testing.expectEqual(@as(i32, 0), meshguard_set_org_cert(ctx, &wire, wire.len));
    try std.testing.expect(ctx.org_cert != null and ctx.org_cert_dirty.load(.acquire));

    const other_wg = try Org.issueCertificateV2(org, ctx.ed25519_public, @as([32]u8, @splat(9)), "", now + 3600);
    other_wg.serialize(&wire);
    try std.testing.expectEqual(@as(i32, -4), meshguard_set_org_cert(ctx, &wire, wire.len));

    const other_node = try Org.issueCertificateV2(org, @as([32]u8, @splat(8)), ctx.x25519_public, "", now + 3600);
    other_node.serialize(&wire);
    try std.testing.expectEqual(@as(i32, -4), meshguard_set_org_cert(ctx, &wire, wire.len));

    const expired = try Org.issueCertificateV2(org, ctx.ed25519_public, ctx.x25519_public, "", now - 3600);
    expired.serialize(&wire);
    try std.testing.expectEqual(@as(i32, -4), meshguard_set_org_cert(ctx, &wire, wire.len));

    good.serialize(&wire);
    wire[200] ^= 1;
    try std.testing.expectEqual(@as(i32, -4), meshguard_set_org_cert(ctx, &wire, wire.len));
    try std.testing.expectEqual(@as(i32, -3), meshguard_set_org_cert(ctx, &wire, 100));

    try std.testing.expectEqual(@as(i32, 0), meshguard_clear_org_cert(ctx));
    try std.testing.expect(ctx.org_cert == null);
}

test "a certificate set before join is advertised once the context runs" {
    var seed = @as([32]u8, @splat(7));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const Org = lib.identity.Org;
    const org = Org.generateOrgKeyPair();
    const now: i64 = @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
    var wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    const cert = try Org.issueCertificateV2(org, ctx.ed25519_public, ctx.x25519_public, "", now + 3600);
    cert.serialize(&wire);
    try std.testing.expectEqual(@as(i32, 0), meshguard_set_org_cert(ctx, &wire, wire.len));

    const loopback = [_]u8{ 127, 0, 0, 1 };
    try std.testing.expectEqual(@as(i32, 0), meshguard_join(ctx, &loopback, 9));
    defer meshguard_leave(ctx);
    try std.testing.expectEqualSlices(u8, &wire, &ctx.swim.?.our_org_cert.?);
    try std.testing.expectEqualSlices(u8, &ctx.wg_binding.signature, &ctx.swim.?.our_wg_binding.?.signature);
}

test "contexts advertise a binding for their own WireGuard key" {
    var seed = @as([32]u8, @splat(4));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    try std.testing.expectEqualSlices(u8, &ctx.x25519_public, &ctx.wg_binding.wg_pubkey);
    try std.testing.expect(lib.identity.Binding.verify(ctx.ed25519_public, ctx.wg_binding));
}

test "contacts are validated, counted and removed" {
    var seed = @as([32]u8, @splat(0x21));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const other = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x22)));

    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(ctx, &other.public_key, &other.wg_public));
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(ctx, &other.public_key, &other.wg_public));
    try std.testing.expectEqual(@as(u32, 1), meshguard_contact_count(ctx));
    const zero = @as([32]u8, @splat(0));
    try std.testing.expectEqual(@as(i32, -3), meshguard_add_contact(ctx, &other.public_key, &zero));
    var not_a_point = @as([32]u8, @splat(0xff));
    not_a_point[31] = 0x7f;
    try std.testing.expectEqual(@as(i32, -3), meshguard_add_contact(ctx, &not_a_point, &other.wg_public));

    try std.testing.expectEqual(@as(i32, 0), meshguard_remove_contact(ctx, &other.public_key));
    try std.testing.expectEqual(@as(i32, 1), meshguard_remove_contact(ctx, &other.public_key));
    _ = meshguard_add_contact(ctx, &other.public_key, &other.wg_public);
    meshguard_clear_contacts(ctx);
    try std.testing.expectEqual(@as(u32, 0), meshguard_contact_count(ctx));
}

fn sealedFrom(sender: AppPacket.Identity, ctx: *const MeshguardContext, text: []const u8, out: []u8) ![]const u8 {
    var nonce: [12]u8 = undefined;
    zio().random(&nonce);
    const n = try AppPacket.seal(sender.public_key, sender.wg_private, ctx.ed25519_public, ctx.x25519_public, nonce, text, out);
    return out[0..n];
}

test "frames from a contact open with its registered key, and contacts-only drops strangers" {
    var seed = @as([32]u8, @splat(0x23));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const friend = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x24)));
    const stranger = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x25)));
    var buf: [AppPacket.max_packet]u8 = undefined;

    // Not in membership and not a contact: nothing to open it with.
    handleAppMessage(ctx, try sealedFrom(friend, ctx, "hello", &buf));
    try std.testing.expectEqual(@as(u32, 0), ctx.inbox_write.load(.acquire));

    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(ctx, &friend.public_key, &friend.wg_public));
    handleAppMessage(ctx, try sealedFrom(friend, ctx, "hello", &buf));
    try std.testing.expectEqual(@as(u32, 1), ctx.inbox_write.load(.acquire));

    // A stranger whose key only third-party gossip claimed is refused: that
    // key could be anyone's.
    var known = routeTestPeer(0x25);
    known.pubkey = stranger.public_key;
    known.wg_pubkey = stranger.wg_public; // a mobile-style key: not derived from the identity
    try ctx.membership.upsert(known);
    handleAppMessage(ctx, try sealedFrom(stranger, ctx, "hi", &buf));
    try std.testing.expectEqual(@as(u32, 1), ctx.inbox_write.load(.acquire));

    // Once the stranger vouched for its own key it is accepted, unless
    // contacts-only is on.
    known.wg_key_source = .binding;
    known.lamport = 2;
    try ctx.membership.upsert(known);
    meshguard_set_contacts_only(ctx, true);
    handleAppMessage(ctx, try sealedFrom(stranger, ctx, "hi", &buf));
    try std.testing.expectEqual(@as(u32, 1), ctx.inbox_write.load(.acquire));
    meshguard_set_contacts_only(ctx, false);
    handleAppMessage(ctx, try sealedFrom(stranger, ctx, "hi", &buf));
    try std.testing.expectEqual(@as(u32, 2), ctx.inbox_write.load(.acquire));
}

const StatusProbe = struct {
    var calls: u32 = 0;
    var last_code: u8 = 0;
    fn record(_: [*]const u8, _: [*]const u8, code: u8) callconv(.c) void {
        calls += 1;
        last_code = code;
    }
};

test "delivery statuses count only from the pinned relay and for frames we sent" {
    var seed = @as([32]u8, @splat(0x26));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    var relay = routeTestPeer(0x31);
    try ctx.membership.upsert(relay);
    ctx.app_relay_key = relay.pubkey;
    meshguard_set_on_delivery_status(ctx, StatusProbe.record);
    StatusProbe.calls = 0;

    const dest = @as([32]u8, @splat(0x44));
    const nonce = @as([12]u8, @splat(0x55));
    var bytes: [AppStatus.SIZE]u8 = undefined;
    AppStatus.encode(&bytes, .{ .destination = dest, .nonce = nonce, .code = .handshake_again });
    const relay_ep = relay.gossip_endpoint.?;

    // Not a frame we sent.
    onAppStatusCallback(ctx, &bytes, relay_ep);
    try std.testing.expectEqual(@as(u32, 0), StatusProbe.calls);

    rememberSentFrame(ctx, dest, nonce);
    // From anywhere but the pinned relay.
    onAppStatusCallback(ctx, &bytes, messages.Endpoint.initV4(.{ 203, 0, 113, 9 }, 51821));
    try std.testing.expectEqual(@as(u32, 0), StatusProbe.calls);

    var got_dest: [32]u8 = undefined;
    var got_nonce: [12]u8 = undefined;
    var got_code: u8 = 0;
    // Refused statuses are not queued either.
    try std.testing.expectEqual(@as(i32, 1), meshguard_recv_delivery_status(ctx, &got_dest, &got_nonce, &got_code));

    ctx.last_relay_auth_ns = 12345;
    onAppStatusCallback(ctx, &bytes, relay_ep);
    try std.testing.expectEqual(@as(u32, 1), StatusProbe.calls);
    try std.testing.expectEqual(@as(u8, 4), StatusProbe.last_code);
    try std.testing.expectEqual(@as(i128, 0), ctx.last_relay_auth_ns); // re-prove at once

    // Each frame is matched once.
    onAppStatusCallback(ctx, &bytes, relay_ep);
    try std.testing.expectEqual(@as(u32, 1), StatusProbe.calls);

    // Polling hosts get the same status once.
    try std.testing.expectEqual(@as(i32, 0), meshguard_recv_delivery_status(ctx, &got_dest, &got_nonce, &got_code));
    try std.testing.expectEqualSlices(u8, &dest, &got_dest);
    try std.testing.expectEqualSlices(u8, &nonce, &got_nonce);
    try std.testing.expectEqual(@as(u8, 4), got_code);
    try std.testing.expectEqual(@as(i32, 1), meshguard_recv_delivery_status(ctx, &got_dest, &got_nonce, &got_code));
    try std.testing.expectEqual(@as(i32, -1), meshguard_recv_delivery_status(null, &got_dest, &got_nonce, &got_code));
    relay.state = .alive;
}

test "the delivery status queue holds 64 and drops newer statuses while full" {
    var seed = @as([32]u8, @splat(0x27));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const relay = routeTestPeer(0x32);
    try ctx.membership.upsert(relay);
    ctx.app_relay_key = relay.pubkey;
    const relay_ep = relay.gossip_endpoint.?;

    const dest = @as([32]u8, @splat(0x46));
    var bytes: [AppStatus.SIZE]u8 = undefined;
    for (0..70) |i| {
        var nonce = @as([12]u8, @splat(0));
        nonce[0] = @intCast(i);
        rememberSentFrame(ctx, dest, nonce);
        AppStatus.encode(&bytes, .{ .destination = dest, .nonce = nonce, .code = .offline });
        onAppStatusCallback(ctx, &bytes, relay_ep);
    }
    var got_dest: [32]u8 = undefined;
    var got_nonce: [12]u8 = undefined;
    var got_code: u8 = 0;
    for (0..64) |i| {
        try std.testing.expectEqual(@as(i32, 0), meshguard_recv_delivery_status(ctx, &got_dest, &got_nonce, &got_code));
        try std.testing.expectEqual(@as(u8, @intCast(i)), got_nonce[0]);
        try std.testing.expectEqual(@as(u8, 1), got_code);
    }
    try std.testing.expectEqual(@as(i32, 1), meshguard_recv_delivery_status(ctx, &got_dest, &got_nonce, &got_code));
}

test "leaving forgets the network but keeps identity and contacts" {
    var seed = @as([32]u8, @splat(0x28));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const friend = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x29)));
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(ctx, &friend.public_key, &friend.wg_public));
    const loopback = [_]u8{ 127, 0, 0, 1 };

    try std.testing.expectEqual(@as(i32, 0), meshguard_join(ctx, &loopback, 9));
    try ctx.membership.upsert(routeTestPeer(0x41));
    ctx.last_relay_auth_ns = 77;
    meshguard_leave(ctx);
    try std.testing.expectEqual(@as(usize, 0), ctx.membership.count());
    try std.testing.expectEqual(@as(i128, 0), ctx.last_relay_auth_ns);
    try std.testing.expectEqual(@as(u32, 1), meshguard_contact_count(ctx));

    // Switching to another relay joins again (and twice in a row is fine).
    var relay = @as([32]u8, @splat(0x42));
    try std.testing.expectEqual(@as(i32, 0), meshguard_switch_relay(ctx, &relay, true, &loopback, 10));
    try std.testing.expect(ctx.running.load(.acquire));
    try std.testing.expectEqualSlices(u8, &relay, &ctx.app_relay_key.?);
    try std.testing.expectEqual(@as(i32, 0), meshguard_switch_relay(ctx, &relay, true, &loopback, 11));
    meshguard_leave(ctx);
}

test "repeated join and leave cycles stay consistent under concurrent sends" {
    var seed = @as([32]u8, @splat(0x2a));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const loopback = [_]u8{ 127, 0, 0, 1 };
    var stop = std.atomic.Value(bool).init(false);
    const Sender = struct {
        fn run(c: *MeshguardContext, done: *std.atomic.Value(bool)) void {
            const target = @as([32]u8, @splat(0x55));
            const payload = "x";
            var dbg: [32]u8 = undefined;
            while (!done.load(.acquire)) {
                _ = meshguard_send(c, &target, payload, 1);
                _ = meshguard_last_recv_time(c);
                _ = meshguard_peer_count(c);
                _ = meshguard_debug_info(c, &dbg, dbg.len);
            }
        }
    };
    const thread = try std.Thread.spawn(.{}, Sender.run, .{ ctx, &stop });
    for (0..50) |i| {
        try std.testing.expectEqual(@as(i32, 0), meshguard_join(ctx, &loopback, @intCast(9 + i % 3)));
        meshguard_leave(ctx);
    }
    stop.store(true, .release);
    thread.join();
}

test "keepalive and relay proof intervals are bounded" {
    var seed = @as([32]u8, @splat(0x27));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    try std.testing.expectEqual(@as(i32, 0), meshguard_set_keepalive_interval(ctx, 25_000));
    try std.testing.expectEqual(@as(i32, -3), meshguard_set_keepalive_interval(ctx, 10));
    try std.testing.expectEqual(@as(i32, 0), meshguard_set_relay_proof_interval(ctx, 120_000));
    try std.testing.expectEqual(@as(i32, -3), meshguard_set_relay_proof_interval(ctx, 100));
    try std.testing.expectEqual(@as(u32, 25_000), ctx.keepalive_ms.load(.acquire));
}

const MsgCallbackProbe = struct {
    var calls: u32 = 0;
    var last_len: usize = 0;
    var last_byte: u8 = 0;
    var last_sender: [32]u8 = @splat(0);

    fn reset() void {
        calls = 0;
        last_len = 0;
        last_byte = 0;
        last_sender = @splat(0);
    }

    fn record(data: [*]const u8, len: usize, sender: [*]const u8) callconv(.c) void {
        calls += 1;
        last_len = len;
        last_byte = if (len > 0) data[0] else 0;
        @memcpy(&last_sender, sender[0..32]);
    }
};

test "P0-12: on_message_cb fires for 120 messages with zero meshguard_recv polling" {
    var seed = @as([32]u8, @splat(0x71));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const friend = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x72)));
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(ctx, &friend.public_key, &friend.wg_public));

    MsgCallbackProbe.reset();
    meshguard_set_on_message(ctx, MsgCallbackProbe.record);

    var buf: [AppPacket.max_packet]u8 = undefined;
    var last_packet: [AppPacket.max_packet]u8 = undefined;
    var last_packet_len: usize = 0;

    // Deliver 120 distinct authenticated messages without ever calling meshguard_recv.
    for (0..120) |i| {
        var nonce: [12]u8 = @splat(0);
        std.mem.writeInt(u32, nonce[0..4], @intCast(i + 1), .little);
        const payload = [_]u8{ @intCast(i & 0xFF), 'm', 'g' };
        const n = try AppPacket.seal(friend.public_key, friend.wg_private, ctx.ed25519_public, ctx.x25519_public, nonce, &payload, &buf);
        handleAppMessage(ctx, buf[0..n]);
        if (i == 119) {
            @memcpy(last_packet[0..n], buf[0..n]);
            last_packet_len = n;
        }
    }

    try std.testing.expectEqual(@as(u32, 120), MsgCallbackProbe.calls);
    try std.testing.expectEqual(@as(usize, 3), MsgCallbackProbe.last_len);
    try std.testing.expectEqual(@as(u8, 119), MsgCallbackProbe.last_byte);
    try std.testing.expectEqualSlices(u8, &friend.public_key, &MsgCallbackProbe.last_sender);

    // Duplicate of message #120 must still be suppressed even though inbox is full.
    handleAppMessage(ctx, last_packet[0..last_packet_len]);
    try std.testing.expectEqual(@as(u32, 120), MsgCallbackProbe.calls);
    try std.testing.expectEqual(@as(u64, 1), ctx.app_duplicate_dropped.load(.acquire));

    // The poll inbox still contains the first 64 messages in FIFO order.
    var out: [64]u8 = undefined;
    var out_len: u32 = 0;
    var out_sender: [32]u8 = undefined;
    for (0..64) |i| {
        try std.testing.expectEqual(@as(i32, 0), meshguard_recv(ctx, &out, out.len, &out_len, &out_sender));
        try std.testing.expectEqual(@as(u32, 3), out_len);
        try std.testing.expectEqual(@as(u8, @intCast(i)), out[0]);
        try std.testing.expectEqualSlices(u8, &friend.public_key, &out_sender);
    }
    try std.testing.expectEqual(@as(i32, 1), meshguard_recv(ctx, &out, out.len, &out_len, &out_sender));

    // Without a callback, once inbox fills to 64, #65 is dropped without poisoning app_seen.
    meshguard_set_on_message(ctx, null);
    for (0..64) |i| {
        var nonce: [12]u8 = @splat(0xA0);
        std.mem.writeInt(u32, nonce[0..4], @intCast(i + 1000), .little);
        const n = try AppPacket.seal(friend.public_key, friend.wg_private, ctx.ed25519_public, ctx.x25519_public, nonce, "fill", &buf);
        handleAppMessage(ctx, buf[0..n]);
    }
    var overflow_nonce: [12]u8 = @splat(0xB0);
    overflow_nonce[0] = 99;
    const ov_len = try AppPacket.seal(friend.public_key, friend.wg_private, ctx.ed25519_public, ctx.x25519_public, overflow_nonce, "retry", &buf);
    handleAppMessage(ctx, buf[0..ov_len]); // dropped (inbox full, no cb)
    // Drain 1 slot, then re-deliver the dropped packet: it must NOT be treated as duplicate.
    try std.testing.expectEqual(@as(i32, 0), meshguard_recv(ctx, &out, out.len, &out_len, &out_sender));
    const dup_before = ctx.app_duplicate_dropped.load(.acquire);
    handleAppMessage(ctx, buf[0..ov_len]);
    try std.testing.expectEqual(dup_before, ctx.app_duplicate_dropped.load(.acquire));
}

test "P0-12: meshguard_last_recv_time returns Unix epoch ms and updates in suspended mode" {
    var seed = @as([32]u8, @splat(0x73));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    try std.testing.expectEqual(@as(u64, 0), meshguard_last_recv_time(ctx));

    const loopback = [_]u8{ 127, 0, 0, 1 };
    const port = meshguard_get_bound_port(ctx);
    try std.testing.expect(port != 0);

    // Enter suspended mode BEFORE joining so eventLoop starts in tickReceiveOnly()
    // from its very first tick (guaranteeing both Pings are processed while suspended).
    meshguard_suspend(ctx);
    try std.testing.expect(meshguard_is_suspended(ctx));
    try std.testing.expectEqual(@as(i32, 0), meshguard_join(ctx, &loopback, 9));
    defer meshguard_leave(ctx);

    // Send a real SWIM Ping from a separate loopback UDP socket while ctx is suspended.
    var sender_sock = try Udp.UdpSocket.bindAddr(loopback, 0);
    defer sender_sock.close();
    const peer_id = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x74)));
    var ping_buf: [512]u8 = undefined;
    const ping_len = try codec.encodePing(&ping_buf, .{
        .sender_pubkey = peer_id.public_key,
        .seq = 1,
        .gossip = &.{},
    });
    _ = try sender_sock.sendTo(ping_buf[0..ping_len], loopback, port);

    // Wait up to 3s for suspended tickReceiveOnly to process the Ping and mirror epoch ms.
    var t1: u64 = 0;
    for (0..60) |_| {
        t1 = meshguard_last_recv_time(ctx);
        if (t1 > 0) break;
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(50_000_000), .awake) catch {};
    }
    try std.testing.expect(t1 > 1_700_000_000_000);
    const now_ms: u64 = @intCast(nowEpochMs());
    try std.testing.expect(t1 <= now_ms + 60_000);
    try std.testing.expect(t1 + 60_000 >= now_ms);

    // Send a second Ping while still suspended and verify timestamp advances.
    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(25_000_000), .awake) catch {};
    const ping2_len = try codec.encodePing(&ping_buf, .{
        .sender_pubkey = peer_id.public_key,
        .seq = 2,
        .gossip = &.{},
    });
    _ = try sender_sock.sendTo(ping_buf[0..ping2_len], loopback, port);

    var t2: u64 = t1;
    for (0..60) |_| {
        t2 = meshguard_last_recv_time(ctx);
        if (t2 > t1) break;
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(50_000_000), .awake) catch {};
    }
    try std.testing.expect(t2 > t1);

    // Leaving resets last_recv_time back to 0.
    meshguard_leave(ctx);
    try std.testing.expectEqual(@as(u64, 0), meshguard_last_recv_time(ctx));
}

test "P0-12: v1.0 C-ABI version, out_cap bounds, zero-init, and little-endian structs" {
    try std.testing.expectEqual(@as(u32, 2), meshguard_abi_version());

    var seed = @as([32]u8, @splat(0x75));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);

    // Identity getters enforce out_cap and zero-init.
    var pk32: [32]u8 = @splat(0xAA);
    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_get_pubkey(ctx, &pk32, 31));
    try std.testing.expectEqual(@as(i32, 0), meshguard_get_pubkey(ctx, &pk32, 32));
    try std.testing.expectEqualSlices(u8, &ctx.ed25519_public, &pk32);

    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_get_wg_pubkey(ctx, &pk32, 31));
    try std.testing.expectEqual(@as(i32, 0), meshguard_get_wg_pubkey(ctx, &pk32, 32));
    try std.testing.expectEqualSlices(u8, &ctx.x25519_public, &pk32);

    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_get_seed(ctx, &pk32, 31));
    try std.testing.expectEqual(@as(i32, 0), meshguard_get_seed(ctx, &pk32, 32));
    try std.testing.expectEqualSlices(u8, &seed, &pk32);

    var b64: [45]u8 = @splat(0xAA);
    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_get_pubkey_b64(ctx, &b64, 44));
    try std.testing.expectEqual(@as(i32, 0), meshguard_get_pubkey_b64(ctx, &b64, 45));
    try std.testing.expectEqual(@as(u8, 0), b64[44]);

    // meshguard_get_peer_info: out_cap, LE port, and zeroed trailing byte [47].
    var peer = routeTestPeer(0x76);
    peer.gossip_endpoint = messages.Endpoint.initV4(.{ 10, 20, 30, 40 }, 0x1234);
    try ctx.membership.upsert(peer);

    var info: [48]u8 = @splat(0xEE);
    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_get_peer_info(ctx, &peer.pubkey, &info, 47));
    try std.testing.expectEqual(@as(u8, 0xEE), info[0]); // untouched on too-small cap
    try std.testing.expectEqual(@as(i32, 0), meshguard_get_peer_info(ctx, &peer.pubkey, &info, 48));
    try std.testing.expectEqualSlices(u8, &.{ 10, 20, 30, 40 }, info[0..4]);
    try std.testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, info[4..6], .little));
    try std.testing.expectEqual(@as(u8, 0), info[47]);

    // meshguard_debug_info: out_cap, LE fields, zeroed trailing bytes [30..32].
    var dbg: [32]u8 = @splat(0xCC);
    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_debug_info(ctx, &dbg, 31));
    try std.testing.expectEqual(@as(i32, 0), meshguard_debug_info(ctx, &dbg, 32));
    try std.testing.expectEqual(meshguard_get_bound_port(ctx), std.mem.readInt(u16, dbg[0..2], .little));
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, dbg[2..4], .little));
    try std.testing.expectEqual(@as(u8, 0), dbg[30]);
    try std.testing.expectEqual(@as(u8, 0), dbg[31]);

    // meshguard_app_route_stats: out_cap and LE u64 counters.
    var stats: [32]u8 = @splat(0xDD);
    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_app_route_stats(ctx, &stats, 31));
    try std.testing.expectEqual(@as(i32, 0), meshguard_app_route_stats(ctx, &stats, 32));
    try std.testing.expectEqual(@as(u64, 0), std.mem.readInt(u64, stats[0..8], .little));

    // meshguard_recv: too-small out_cap returns -12, reports required len, does NOT drop msg.
    const friend = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x77)));
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(ctx, &friend.public_key, &friend.wg_public));
    var pkt_buf: [AppPacket.max_packet]u8 = undefined;
    handleAppMessage(ctx, try sealedFrom(friend, ctx, "hello-cap", &pkt_buf));

    var small_buf: [4]u8 = undefined;
    var req_len: u32 = 0;
    var sender_out: [32]u8 = undefined;
    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_recv(ctx, &small_buf, 4, &req_len, &sender_out));
    try std.testing.expectEqual(@as(u32, 9), req_len);
    var ok_buf: [16]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), meshguard_recv(ctx, &ok_buf, ok_buf.len, &req_len, &sender_out));
    try std.testing.expectEqualStrings("hello-cap", ok_buf[0..req_len]);

    // meshguard_tunnel_recv: too-small out_cap returns -12 without consuming, then succeeds.
    enqueueTunnelMessage(ctx, friend.public_key, "tunnel-frame");
    try std.testing.expectEqual(MESHGUARD_ERR_BUFFER_TOO_SMALL, meshguard_tunnel_recv(ctx, &small_buf, 4, &req_len, &sender_out));
    try std.testing.expectEqual(@as(u32, 12), req_len);
    try std.testing.expectEqual(@as(i32, 0), meshguard_tunnel_recv(ctx, &ok_buf, ok_buf.len, &req_len, &sender_out));
    try std.testing.expectEqualStrings("tunnel-frame", ok_buf[0..req_len]);
}

test "P0-12: every export handles NULL pointer arguments safely" {
    var seed = @as([32]u8, @splat(0x78));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    var buf: [64]u8 = @splat(0);
    var len: u32 = 0;
    var code: u8 = 0;

    try std.testing.expect(meshguard_init_bind(null, 0, null) == null);
    meshguard_destroy(null);
    try std.testing.expectEqual(@as(i32, -1), meshguard_get_pubkey(null, &buf, 32));
    try std.testing.expectEqual(@as(i32, -1), meshguard_get_pubkey(ctx, null, 32));
    try std.testing.expectEqual(@as(i32, -1), meshguard_get_wg_pubkey(ctx, null, 32));
    try std.testing.expectEqual(@as(i32, -1), meshguard_get_pubkey_b64(ctx, null, 45));
    try std.testing.expectEqual(@as(i32, -1), meshguard_get_seed(ctx, null, 32));
    try std.testing.expectEqual(@as(i32, -1), meshguard_join(ctx, null, 51821));
    try std.testing.expectEqual(@as(i32, -1), meshguard_join_ipv6(ctx, null, 51821));
    try std.testing.expectEqual(@as(i32, -1), meshguard_join_host(ctx, null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_join_lan(null));
    meshguard_leave(null);
    try std.testing.expectEqual(@as(i32, -1), meshguard_switch_relay(ctx, &buf, true, null, 51821));
    try std.testing.expectEqual(@as(i32, -3), meshguard_switch_relay(ctx, null, true, &buf, 51821));
    try std.testing.expectEqual(@as(i32, -1), meshguard_add_contact(ctx, null, &buf));
    try std.testing.expectEqual(@as(i32, -1), meshguard_add_contact(ctx, &buf, null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_remove_contact(ctx, null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_send(ctx, null, &buf, 1));
    try std.testing.expectEqual(@as(i32, -1), meshguard_send(ctx, &buf, null, 1));
    try std.testing.expectEqual(@as(i32, -2), meshguard_send(ctx, &buf, null, 0)); // len==0 with NULL data reaches state check cleanly
    try std.testing.expectEqual(@as(i32, -1), meshguard_send_ex(ctx, &buf, &buf, 1, null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_recv(ctx, null, 64, &len, &buf));
    try std.testing.expectEqual(@as(i32, -1), meshguard_recv(ctx, &buf, 64, null, &buf));
    try std.testing.expectEqual(@as(i32, -1), meshguard_recv(ctx, &buf, 64, &len, null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_recv_delivery_status(ctx, null, &buf, &code));
    try std.testing.expectEqual(@as(i32, -1), meshguard_recv_delivery_status(ctx, &buf, null, &code));
    try std.testing.expectEqual(@as(i32, -1), meshguard_recv_delivery_status(ctx, &buf, &buf, null));
    try std.testing.expectEqual(@as(u32, 0), meshguard_get_peers(ctx, null, 4));
    try std.testing.expectEqual(@as(i32, -1), meshguard_get_peer_info(ctx, null, &buf, 48));
    try std.testing.expectEqual(@as(i32, -1), meshguard_get_peer_info(ctx, &buf, null, 48));
    try std.testing.expectEqual(@as(i32, -1), meshguard_debug_info(ctx, null, 32));
    try std.testing.expectEqual(@as(i32, -1), meshguard_debug_info(null, &buf, 32));
    try std.testing.expectEqual(@as(i32, -1), meshguard_app_route_stats(ctx, null, 32));
    try std.testing.expectEqual(@as(i32, -1), meshguard_app_route_stats(null, &buf, 32));
    try std.testing.expectEqual(@as(i32, -1), meshguard_tunnel_open(ctx, null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_tunnel_send(ctx, null, &buf, 1));
    try std.testing.expectEqual(@as(i32, -1), meshguard_tunnel_send(ctx, &buf, null, 1));
    try std.testing.expectEqual(@as(i32, -2), meshguard_tunnel_send(ctx, &buf, null, 0));
    try std.testing.expectEqual(@as(i32, -1), meshguard_tunnel_recv(ctx, null, 64, &len, &buf));
    try std.testing.expectEqual(@as(i32, -1), meshguard_tunnel_recv(ctx, &buf, 64, null, &buf));
    try std.testing.expectEqual(@as(i32, -1), meshguard_tunnel_recv(ctx, &buf, 64, &len, null));
    meshguard_tunnel_close(ctx, null);
    try std.testing.expectEqual(@as(i32, -1), meshguard_set_enforce_trust(null, true));
    try std.testing.expect(!meshguard_is_trust_enforced(null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_add_authorized_key(ctx, null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_add_trusted_org(ctx, null));
    try std.testing.expectEqual(@as(i32, -1), meshguard_clear_trust(null));
}

test "P0-12: FFI trust enforcement admits authorized peers and trusted-org certs, rejects strangers" {
    var seed = @as([32]u8, @splat(0x79));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);

    const allowed = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x7A)));
    const stranger = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x7B)));
    const org_member = try AppPacket.Identity.fromSeed(@as([32]u8, @splat(0x7C)));
    const Org = lib.identity.Org;
    const org = Org.generateOrgKeyPair();
    const org_pub = org.public_key.toBytes();

    try std.testing.expect(!meshguard_is_trust_enforced(ctx));
    try std.testing.expectEqual(@as(i32, 0), meshguard_set_enforce_trust(ctx, true));
    try std.testing.expect(meshguard_is_trust_enforced(ctx));

    // Invalid non-canonical Ed25519 key is rejected with -3.
    var bad_key = @as([32]u8, @splat(0xFF));
    bad_key[31] = 0x7F;
    try std.testing.expectEqual(@as(i32, -3), meshguard_add_authorized_key(ctx, &bad_key));
    try std.testing.expectEqual(@as(i32, -3), meshguard_add_trusted_org(ctx, &bad_key));

    // Idempotent adds succeed.
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_authorized_key(ctx, &allowed.public_key));
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_authorized_key(ctx, &allowed.public_key));
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_trusted_org(ctx, &org_pub));
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_trusted_org(ctx, &org_pub));

    const loopback = [_]u8{ 127, 0, 0, 1 };
    const port = meshguard_get_bound_port(ctx);
    try std.testing.expectEqual(@as(i32, 0), meshguard_join(ctx, &loopback, 9));
    defer meshguard_leave(ctx);

    var sender_sock = try Udp.UdpSocket.bindAddr(loopback, 0);
    defer sender_sock.close();
    var ping_buf: [700]u8 = undefined;

    // 1. Stranger without cert or authorized key is rejected.
    const s_len = try codec.encodePing(&ping_buf, .{
        .sender_pubkey = stranger.public_key,
        .seq = 1,
        .gossip = &.{},
    });
    _ = try sender_sock.sendTo(ping_buf[0..s_len], loopback, port);
    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(150_000_000), .awake) catch {};
    try std.testing.expectEqual(@as(u32, 0), meshguard_peer_count(ctx));

    // 2. Authorized key peer is admitted.
    const a_len = try codec.encodePing(&ping_buf, .{
        .sender_pubkey = allowed.public_key,
        .seq = 2,
        .gossip = &.{},
    });
    _ = try sender_sock.sendTo(ping_buf[0..a_len], loopback, port);
    for (0..40) |_| {
        if (meshguard_peer_count(ctx) >= 1) break;
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(50_000_000), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u32, 1), meshguard_peer_count(ctx));

    // 3. Peer presenting a valid cert from trusted org is admitted.
    const now: i64 = @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
    const cert = try Org.issueCertificateV2(org, org_member.public_key, org_member.wg_public, "member", now + 3600);
    var cert_wire: [messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    cert.serialize(&cert_wire);
    const o_len = try codec.encodePing(&ping_buf, .{
        .sender_pubkey = org_member.public_key,
        .seq = 3,
        .gossip = &.{},
        .org_cert = cert_wire,
        .has_org_cert = true,
    });
    _ = try sender_sock.sendTo(ping_buf[0..o_len], loopback, port);
    for (0..40) |_| {
        if (meshguard_peer_count(ctx) >= 2) break;
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(50_000_000), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u32, 2), meshguard_peer_count(ctx));

    // 4. Clearing trust empties lists but keeps enforcement enabled (fail-closed) across leave/rejoin.
    try std.testing.expectEqual(@as(i32, 0), meshguard_clear_trust(ctx));
    try std.testing.expect(meshguard_is_trust_enforced(ctx));
    meshguard_leave(ctx);
    try std.testing.expectEqual(@as(i32, 0), meshguard_join(ctx, &loopback, 9));
    _ = try sender_sock.sendTo(ping_buf[0..a_len], loopback, port);
    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(150_000_000), .awake) catch {};
    try std.testing.expectEqual(@as(u32, 0), meshguard_peer_count(ctx));
}

test "P1-5: meshguard_tunnel_send clears needs_rekey atomically under exclusive lock" {
    var seed_a = @as([32]u8, @splat(0x7D));
    var seed_b = @as([32]u8, @splat(0x7E));
    const alice = meshguard_init(&seed_a, 0) orelse return error.InitFailed;
    defer meshguard_destroy(alice);
    const bob = meshguard_init(&seed_b, 0) orelse return error.InitFailed;
    defer meshguard_destroy(bob);

    const loopback = [_]u8{ 127, 0, 0, 1 };
    const bob_port = meshguard_get_bound_port(bob);
    const alice_port = meshguard_get_bound_port(alice);

    // Complete a direct Noise IK handshake between alice.wg_device and bob.wg_device.
    const slot_a = try alice.wg_device.?.addPeerWithMeshIp(bob.ed25519_public, bob.x25519_public, loopback, bob_port, .{ 10, 99, 0, 2 });
    _ = try bob.wg_device.?.addPeerWithMeshIp(alice.ed25519_public, alice.x25519_public, loopback, alice_port, .{ 10, 99, 0, 1 });
    const init_msg = try alice.wg_device.?.initiateHandshake(slot_a);
    const resp = try bob.wg_device.?.handleInitiation(&init_msg, loopback);
    _ = try alice.wg_device.?.handleResponse(&resp.response);

    // Mark active tunnel as needing rekey, send via meshguard_tunnel_send, and verify
    // rekey clears needs_rekey atomically and initiates a new handshake.
    alice.running.store(true, .release);
    defer alice.running.store(false, .release);
    @atomicStore(bool, &alice.wg_device.?.peers[slot_a].?.active_tunnel.?.needs_rekey, true, .release);
    const payload = "rekey-trigger";
    try std.testing.expectEqual(@as(i32, 0), meshguard_tunnel_send(alice, &bob.ed25519_public, payload, payload.len));
    try std.testing.expect(!@atomicLoad(bool, &alice.wg_device.?.peers[slot_a].?.active_tunnel.?.needs_rekey, .acquire));
}

test "FFI retries pending tunnel handshakes after REKEY_TIMEOUT" {
    var seed_a = @as([32]u8, @splat(0x7F));
    var seed_b = @as([32]u8, @splat(0x80));
    const alice = meshguard_init(&seed_a, 0) orelse return error.InitFailed;
    defer meshguard_destroy(alice);
    const bob = meshguard_init(&seed_b, 0) orelse return error.InitFailed;
    defer meshguard_destroy(bob);

    const loopback = [_]u8{ 127, 0, 0, 1 };
    const bob_port = meshguard_get_bound_port(bob);
    const slot_a = try alice.wg_device.?.addPeerWithMeshIp(bob.ed25519_public, bob.x25519_public, loopback, bob_port, .{ 10, 99, 0, 4 });
    const t0: i128 = 100 * std.time.ns_per_s;
    _ = try alice.wg_device.?.initiateHandshakeAt(slot_a, t0);
    try std.testing.expectEqual(@as(u32, 1), alice.wg_device.?.peers[slot_a].?.handshake_attempts);

    // Before REKEY_TIMEOUT (5s): must not retry.
    retryPendingTunnelHandshakesAt(alice, t0 + Device.HANDSHAKE_RATE_LIMIT_NS - 1);
    try std.testing.expectEqual(@as(u32, 1), alice.wg_device.?.peers[slot_a].?.handshake_attempts);

    // At REKEY_TIMEOUT (5s): must retransmit initiation to bob's socket.
    retryPendingTunnelHandshakesAt(alice, t0 + Device.HANDSHAKE_RATE_LIMIT_NS);
    try std.testing.expectEqual(@as(u32, 2), alice.wg_device.?.peers[slot_a].?.handshake_attempts);

    var recv_buf: [256]u8 = undefined;
    var got_init = false;
    for (0..50) |_| {
        if (bob.socket.?.recvFrom(&recv_buf) catch null) |r| {
            if (r.data.len == @sizeOf(noise.HandshakeInitiation) and r.data[0] == 1) {
                got_init = true;
                break;
            }
        }
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(2 * std.time.ns_per_ms), .awake) catch {};
    }
    try std.testing.expect(got_init);
}

test "W4-R2: event-driven 0x51 handshake_again triggers immediate re-proof with cooldown and safe TTL margin" {
    // Background safety refresh must remain strictly below half of RelayCore's idle TTL (120s).
    const relay_ttl_ms: u64 = @intCast(@divTrunc((lib.relay.Core.Config{}).client_idle_timeout_ns, std.time.ns_per_ms));
    try std.testing.expect(@as(u64, DEFAULT_RELAY_PROOF_MS) < relay_ttl_ms / 2);
    try std.testing.expect(DEFAULT_RELAY_PROOF_MS >= 30_000);

    var seed = @as([32]u8, @splat(0x81));
    const ctx = meshguard_init(&seed, 0) orelse return error.InitFailed;
    defer meshguard_destroy(ctx);
    const relay = routeTestPeer(0x82);
    try ctx.membership.upsert(relay);
    ctx.app_relay_key = relay.pubkey;
    const relay_ep = relay.gossip_endpoint.?;

    const dest = @as([32]u8, @splat(0x83));
    const nonce1 = @as([12]u8, @splat(1));
    const nonce2 = @as([12]u8, @splat(2));
    const nonce3 = @as([12]u8, @splat(3));
    rememberSentFrame(ctx, dest, nonce1);
    rememberSentFrame(ctx, dest, nonce2);
    rememberSentFrame(ctx, dest, nonce3);

    const t0: i128 = 100 * std.time.ns_per_s;
    ctx.relay_proven = true;
    ctx.last_relay_auth_ns = t0 - 10 * std.time.ns_per_s;

    var status1: [AppStatus.SIZE]u8 = undefined;
    AppStatus.encode(&status1, .{ .destination = dest, .nonce = nonce1, .code = .handshake_again });
    onAppStatusCallbackAt(ctx, &status1, relay_ep, t0);
    // First 0x51 handshake_again triggers re-proof immediately.
    try std.testing.expectEqual(@as(i128, 0), ctx.last_relay_auth_ns);
    try std.testing.expect(!ctx.relay_proven);

    // Simulate a re-proof sent right after t0; a second 0x51 within the cooldown must NOT re-trigger.
    ctx.last_relay_auth_ns = t0 + 10 * std.time.ns_per_ms;
    ctx.relay_proven = true;
    var status2: [AppStatus.SIZE]u8 = undefined;
    AppStatus.encode(&status2, .{ .destination = dest, .nonce = nonce2, .code = .handshake_again });
    onAppStatusCallbackAt(ctx, &status2, relay_ep, t0 + RELAY_STATUS_REPROOF_COOLDOWN_NS - 1);
    try std.testing.expectEqual(t0 + 10 * std.time.ns_per_ms, ctx.last_relay_auth_ns);
    try std.testing.expect(ctx.relay_proven);

    // Once the cooldown elapses, a fresh 0x51 handshake_again triggers re-proof again.
    var status3: [AppStatus.SIZE]u8 = undefined;
    AppStatus.encode(&status3, .{ .destination = dest, .nonce = nonce3, .code = .handshake_again });
    onAppStatusCallbackAt(ctx, &status3, relay_ep, t0 + RELAY_STATUS_REPROOF_COOLDOWN_NS);
    try std.testing.expectEqual(@as(i128, 0), ctx.last_relay_auth_ns);
    try std.testing.expect(!ctx.relay_proven);
}

test "FFI lock discipline: handleWgPacket and handleRelayWgPacket never hold exclusive ctx.wg_lock across crypto, membership scans, or sends" {
    const State = struct {
        var exclusive_violation: bool = false;
        var counts: [8]usize = @splat(0);

        fn onStep(ctx: *MeshguardContext, step: TestFfiStep) void {
            if (ctx.wg_lock.tryLockShared(zio())) {
                ctx.wg_lock.unlockShared(zio());
            } else {
                exclusive_violation = true;
            }
            counts[@intFromEnum(step)] += 1;
        }
    };

    State.exclusive_violation = false;
    State.counts = @splat(0);
    test_on_ffi_step = State.onStep;
    defer test_on_ffi_step = null;

    var seed_a = @as([32]u8, @splat(0x91));
    var seed_b = @as([32]u8, @splat(0x92));
    var seed_c = @as([32]u8, @splat(0x93));
    const alice = meshguard_init(&seed_a, 0) orelse return error.InitFailed;
    defer meshguard_destroy(alice);
    const bob = meshguard_init(&seed_b, 0) orelse return error.InitFailed;
    defer meshguard_destroy(bob);
    const carol = meshguard_init(&seed_c, 0) orelse return error.InitFailed;
    defer meshguard_destroy(carol);

    const loopback = [_]u8{ 127, 0, 0, 1 };
    const alice_port = meshguard_get_bound_port(alice);
    const bob_port = meshguard_get_bound_port(bob);
    const carol_port = meshguard_get_bound_port(carol);

    // 1. Direct path (handleWgPacket): Alice initiates to Bob; Bob does NOT have Alice
    // in wg_device yet, so Bob runs UnknownPeer -> membership scan -> auto-register -> socket.sendTo.
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(bob, &alice.ed25519_public, &alice.x25519_public));
    try bob.membership.upsert(.{
        .pubkey = alice.ed25519_public,
        .name = "",
        .state = .alive,
        .gossip_endpoint = messages.Endpoint.initV4(loopback, alice_port),
        .wg_pubkey = alice.x25519_public,
        .mesh_ip = .{ 10, 99, 9, 1 },
        .wg_port = alice_port,
        .lamport = 1,
        .last_seen_ns = 0,
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = false,
    });

    const slot_ab = try alice.wg_device.?.addPeerWithMeshIp(bob.ed25519_public, bob.x25519_public, loopback, bob_port, .{ 10, 99, 9, 2 });
    const direct_init = try alice.wg_device.?.initiateHandshake(slot_ab);
    handleWgPacket(bob, std.mem.asBytes(&direct_init), loopback, alice_port);

    // Receive Bob's response on Alice's UDP socket and feed it into Alice's handleWgPacket(.wg_handshake_resp).
    var recv_buf: [256]u8 = undefined;
    var direct_resp_len: usize = 0;
    for (0..50) |_| {
        if (alice.socket.?.recvFrom(&recv_buf) catch null) |r| {
            if (r.data.len == @sizeOf(noise.HandshakeResponse) and r.data[0] == 2) {
                direct_resp_len = r.data.len;
                break;
            }
        }
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(2 * std.time.ns_per_ms), .awake) catch {};
    }
    try std.testing.expectEqual(@sizeOf(noise.HandshakeResponse), direct_resp_len);
    handleWgPacket(alice, recv_buf[0..direct_resp_len], loopback, bob_port);
    try std.testing.expect(alice.wg_device.?.hasActiveTunnel(bob.x25519_public));

    // 2. Relay path (handleRelayWgPacket): Carol initiates to Bob via relay endpoint;
    // Bob auto-registers Carol from membership and sends via sendRelayFrame outside ctx.wg_lock.
    try std.testing.expectEqual(@as(i32, 0), meshguard_add_contact(bob, &carol.ed25519_public, &carol.x25519_public));
    const relay_ep = messages.Endpoint.initV4(loopback, carol_port);
    try bob.membership.upsert(.{
        .pubkey = carol.ed25519_public,
        .name = "",
        .state = .alive,
        .gossip_endpoint = relay_ep,
        .wg_pubkey = carol.x25519_public,
        .mesh_ip = .{ 10, 99, 9, 3 },
        .wg_port = carol_port,
        .lamport = 1,
        .last_seen_ns = 0,
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = false,
    });

    const slot_cb = try carol.wg_device.?.addPeerWithMeshIp(bob.ed25519_public, bob.x25519_public, loopback, bob_port, .{ 10, 99, 9, 2 });
    const relay_init = try carol.wg_device.?.initiateHandshake(slot_cb);
    handleRelayWgPacket(bob, std.mem.asBytes(&relay_init), carol.ed25519_public, relay_ep);

    // Receive the relay frame on Carol's socket, unwrap the WG response, and feed handleRelayWgPacket(.wg_handshake_resp).
    var relay_buf: [512]u8 = undefined;
    var relay_resp: [@sizeOf(noise.HandshakeResponse)]u8 = undefined;
    var got_relay_resp = false;
    for (0..50) |_| {
        if (carol.socket.?.recvFrom(&relay_buf) catch null) |r| {
            if (lib.nat.Relay.decodeRelayData(r.data)) |frame| {
                if (frame.payload.len == @sizeOf(noise.HandshakeResponse) and frame.payload[0] == 2) {
                    @memcpy(&relay_resp, frame.payload);
                    got_relay_resp = true;
                    break;
                }
            } else |_| {}
        }
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(2 * std.time.ns_per_ms), .awake) catch {};
    }
    try std.testing.expect(got_relay_resp);
    handleRelayWgPacket(carol, &relay_resp, bob.ed25519_public, relay_ep);
    try std.testing.expect(carol.wg_device.?.hasActiveTunnel(bob.x25519_public));

    // Verify zero exclusive ctx.wg_lock violations and full step coverage.
    try std.testing.expect(!State.exclusive_violation);
    try std.testing.expect(State.counts[@intFromEnum(TestFfiStep.wg_init_crypto)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestFfiStep.wg_init_membership_scan)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestFfiStep.wg_init_send_to)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestFfiStep.wg_resp_crypto)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestFfiStep.relay_init_crypto)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestFfiStep.relay_init_membership_lookup)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestFfiStep.relay_init_send_relay)] >= 1);
    try std.testing.expect(State.counts[@intFromEnum(TestFfiStep.relay_resp_crypto)] >= 1);
}

