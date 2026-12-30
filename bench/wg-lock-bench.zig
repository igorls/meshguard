///! Concurrent WireGuard data-plane latency & throughput benchmark under:
///!   1. Steady state (active TX + RX workers, no handshake churn)
///!   2. Simultaneous 120s batch rekeys across 16 peers (`tickRekey` + responder + response)
///!   3. MAC1-valid unknown-peer initiation flood (`handleInitiationAdmitted`)
///!
///! Measures how exclusive `WgDevice.lock` contention affects active tunnel TX/RX
///! throughput and tail latency (p50 / p95 / p99 / p99.9 / max µs).
const std = @import("std");
const meshguard = @import("meshguard");
const WgDevice = meshguard.wireguard.Device.WgDevice;
const RekeyInitiation = meshguard.wireguard.Device.RekeyInitiation;
const noise = meshguard.wireguard.Noise;
const messages = meshguard.protocol.Messages;
const X25519 = std.crypto.dh.X25519;

fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn nowNs() i128 {
    return @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
}

const NUM_PEERS: usize = 16;
const PAYLOAD_LEN: usize = 1280;
const SAMPLES_PER_THREAD: usize = 40_000;

const Stats = struct {
    ops: u64,
    elapsed_ns: u64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    p999_us: f64,
    max_us: f64,
    kpps: f64,
};

fn computeStats(latencies_ns: []u32, elapsed_ns: u64) Stats {
    std.mem.sort(u32, latencies_ns, {}, std.sort.asc(u32));
    const n = latencies_ns.len;
    const p50 = latencies_ns[(n * 50) / 100];
    const p95 = latencies_ns[(n * 95) / 100];
    const p99 = latencies_ns[(n * 99) / 100];
    const p999 = latencies_ns[(n * 999) / 1000];
    const max = latencies_ns[n - 1];
    const secs = @as(f64, @floatFromInt(elapsed_ns)) / 1e9;
    return .{
        .ops = n,
        .elapsed_ns = elapsed_ns,
        .p50_us = @as(f64, @floatFromInt(p50)) / 1000.0,
        .p95_us = @as(f64, @floatFromInt(p95)) / 1000.0,
        .p99_us = @as(f64, @floatFromInt(p99)) / 1000.0,
        .p999_us = @as(f64, @floatFromInt(p999)) / 1000.0,
        .max_us = @as(f64, @floatFromInt(max)) / 1000.0,
        .kpps = (@as(f64, @floatFromInt(n)) / secs) / 1000.0,
    };
}

fn makeKeypair(seed: u8) struct { priv: [32]u8, pubk: [32]u8 } {
    var priv: [32]u8 = @splat(seed);
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    return .{ .priv = priv, .pubk = X25519.recoverPublicKey(priv) };
}

const Scenario = enum {
    steady,
    batch_rekey_120s,
    mac1_unknown_flood,
};

const BenchEnv = struct {
    dev_a: WgDevice,
    peers_b: [NUM_PEERS]WgDevice,
    slots_a: [NUM_PEERS]usize,
    slots_b: [NUM_PEERS]usize,
    // Pre-built MAC1-valid unknown-peer initiation for flood scenario
    unknown_init: noise.HandshakeInitiation,
};

fn initEnv(alloc: std.mem.Allocator) !*BenchEnv {
    const env = try alloc.create(BenchEnv);
    const ka = makeKeypair(0x11);
    env.dev_a.initInPlace(ka.priv, ka.pubk);

    const t0: i128 = 10 * std.time.ns_per_s;
    for (0..NUM_PEERS) |i| {
        const kb = makeKeypair(@intCast(0x20 + i));
        env.peers_b[i].initInPlace(kb.priv, kb.pubk);

        var id_a: [32]u8 = @splat(0xA0);
        var id_b: [32]u8 = @splat(@intCast(0x40 + i));
        id_a[0] = 1;
        id_b[0] = @intCast(i + 2);

        const ep_a = messages.Endpoint.initV4(.{ 10, 0, 0, 1 }, 51820);
        const ep_b = messages.Endpoint.initV4(.{ 10, 0, 1, @intCast(i + 1) }, @intCast(51821 + i));

        env.slots_a[i] = try env.dev_a.addPeerWithEndpoint(id_b, kb.pubk, ep_b, @splat(0), @splat(0));
        env.slots_b[i] = try env.peers_b[i].addPeerWithEndpoint(id_a, ka.pubk, ep_a, @splat(0), @splat(0));

        const init_msg = try env.dev_a.initiateHandshakeAt(env.slots_a[i], t0);
        const resp = try env.peers_b[i].handleInitiationAt(&init_msg, ep_a.addr, t0);
        _ = try env.dev_a.handleResponseWithTime(&resp.response, t0);
    }

    // Build a valid MAC1 initiation from an unknown peer targeting dev_a.
    const ku = makeKeypair(0xEE);
    var hs_u = try noise.Handshake.init(ku.priv, ku.pubk, ka.pubk);
    defer hs_u.deinit();
    env.unknown_init = try hs_u.createInitiation(0x12345678);

    return env;
}

fn deinitEnv(alloc: std.mem.Allocator, env: *BenchEnv) void {
    env.dev_a.deinit();
    for (&env.peers_b) |*pb| pb.deinit();
    alloc.destroy(env);
}

const WorkerResult = struct {
    stats: Stats,
};

fn runScenario(alloc: std.mem.Allocator, scenario: Scenario) !struct { tx: Stats, rx: Stats, ctrl_ops: u64 } {
    const env = try initEnv(alloc);
    defer deinitEnv(alloc, env);

    const tx_lats = try alloc.alloc(u32, SAMPLES_PER_THREAD);
    defer alloc.free(tx_lats);
    const rx_lats = try alloc.alloc(u32, SAMPLES_PER_THREAD);
    defer alloc.free(rx_lats);

    // Active data-plane peer is peer 0; rekey churn hits all NUM_PEERS peers.
    const stop = try alloc.create(std.atomic.Value(bool));
    defer alloc.destroy(stop);
    stop.* = std.atomic.Value(bool).init(false);

    const ctrl_ops = try alloc.create(std.atomic.Value(u64));
    defer alloc.destroy(ctrl_ops);
    ctrl_ops.* = std.atomic.Value(u64).init(0);

    // Shared synthetic clock for the data plane (starts at t0 = 10s, stays in sync with rekeys)
    const sim_now = try alloc.create(std.atomic.Value(i64));
    defer alloc.destroy(sim_now);
    sim_now.* = std.atomic.Value(i64).init(@intCast(10 * std.time.ns_per_s));

    // Control thread: drives batch 120s rekeys or MAC1-valid unknown-peer floods
    const CtrlCtx = struct {
        env: *BenchEnv,
        scenario: Scenario,
        stop: *std.atomic.Value(bool),
        ops: *std.atomic.Value(u64),
        sim_now: *std.atomic.Value(i64),
    };
    var ctrl_ctx = CtrlCtx{
        .env = env,
        .scenario = scenario,
        .stop = stop,
        .ops = ctrl_ops,
        .sim_now = sim_now,
    };

    const ctrl_thread: ?std.Thread = switch (scenario) {
        .steady => null,
        .batch_rekey_120s, .mac1_unknown_flood => try std.Thread.spawn(.{}, struct {
            fn run(c: *CtrlCtx) void {
                var rekey_buf: [64]RekeyInitiation = undefined;
                var cur_t: i128 = 10 * std.time.ns_per_s;
                while (!c.stop.load(.acquire)) {
                    switch (c.scenario) {
                        .batch_rekey_120s => {
                            // Advance 121s so all 16 peers trigger 120s rekey together
                            cur_t += 121 * std.time.ns_per_s;
                            c.sim_now.store(@intCast(cur_t), .release);
                            const n = c.env.dev_a.tickRekey(&rekey_buf, cur_t);
                            for (rekey_buf[0..n]) |*rk| {
                                const peer_idx = rk.slot;
                                const resp = c.env.peers_b[peer_idx].handleInitiationAt(
                                    &rk.initiation,
                                    .{ 10, 0, 0, 1 },
                                    cur_t,
                                ) catch continue;
                                _ = c.env.dev_a.handleResponseWithTime(&resp.response, cur_t) catch continue;
                                // Confirm responder next_tunnel with a tiny keepalive so peer_b also promotes
                                var pkt: [64]u8 = undefined;
                                var plain: [64]u8 = undefined;
                                const elen = c.env.dev_a.encryptForPeerWithTime(peer_idx, &.{}, &pkt, cur_t) catch continue;
                                _ = c.env.peers_b[peer_idx].decryptTransportWithTime(pkt[0..elen], &plain, cur_t) catch continue;
                            }
                            _ = c.ops.fetchAdd(n, .release);
                        },
                        .mac1_unknown_flood => {
                            _ = c.env.dev_a.handleInitiationAdmitted(&c.env.unknown_init) catch {};
                            _ = c.ops.fetchAdd(1, .release);
                        },
                        .steady => unreachable,
                    }
                }
            }
        }.run, .{&ctrl_ctx}),
    };

    // TX worker thread: continuously encrypts 1280B packets on dev_a (peer 0)
    const TxCtx = struct {
        dev: *WgDevice,
        slot: usize,
        lats: []u32,
        sim_now: *std.atomic.Value(i64),
        elapsed_ns: u64 = 0,
    };
    var tx_ctx = TxCtx{
        .dev = &env.dev_a,
        .slot = env.slots_a[0],
        .lats = tx_lats,
        .sim_now = sim_now,
    };

    // RX worker thread: continuously encrypts on peer_b[1] and decrypts on dev_a
    const RxCtx = struct {
        dev_a: *WgDevice,
        dev_b: *WgDevice,
        slot_b: usize,
        lats: []u32,
        sim_now: *std.atomic.Value(i64),
        elapsed_ns: u64 = 0,
    };
    var rx_ctx = RxCtx{
        .dev_a = &env.dev_a,
        .dev_b = &env.peers_b[1],
        .slot_b = env.slots_b[1],
        .lats = rx_lats,
        .sim_now = sim_now,
    };

    const tx_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *TxCtx) void {
            var plaintext: [PAYLOAD_LEN]u8 = @splat(0x55);
            plaintext[0] = 0; // non-IP framed payload
            var out: [PAYLOAD_LEN + 64]u8 = undefined;
            const start = nowNs();
            for (c.lats) |*slot_lat| {
                const t_now: i128 = c.sim_now.load(.acquire);
                const t0 = nowNs();
                _ = c.dev.encryptForPeerWithTime(c.slot, &plaintext, &out, t_now) catch {};
                const dt = nowNs() - t0;
                slot_lat.* = @intCast(@min(@max(dt, 0), std.math.maxInt(u32)));
            }
            c.elapsed_ns = @intCast(@max(nowNs() - start, 1));
        }
    }.run, .{&tx_ctx});

    const rx_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *RxCtx) void {
            var plaintext: [PAYLOAD_LEN]u8 = @splat(0x66);
            plaintext[0] = 0;
            var wire: [PAYLOAD_LEN + 64]u8 = undefined;
            var dec: [PAYLOAD_LEN + 64]u8 = undefined;
            const start = nowNs();
            for (c.lats) |*slot_lat| {
                const t_now: i128 = c.sim_now.load(.acquire);
                const elen = c.dev_b.encryptForPeerWithTime(c.slot_b, &plaintext, &wire, t_now) catch continue;
                const t0 = nowNs();
                _ = c.dev_a.decryptTransportWithTime(wire[0..elen], &dec, t_now) catch {};
                const dt = nowNs() - t0;
                slot_lat.* = @intCast(@min(@max(dt, 0), std.math.maxInt(u32)));
            }
            c.elapsed_ns = @intCast(@max(nowNs() - start, 1));
        }
    }.run, .{&rx_ctx});

    tx_thread.join();
    rx_thread.join();
    stop.store(true, .release);
    if (ctrl_thread) |t| t.join();

    return .{
        .tx = computeStats(tx_lats, tx_ctx.elapsed_ns),
        .rx = computeStats(rx_lats, rx_ctx.elapsed_ns),
        .ctrl_ops = ctrl_ops.load(.acquire),
    };
}

pub fn main() !void {
    const alloc = std.heap.c_allocator;

    std.debug.print("=== WgDevice Concurrent Lock Contention Benchmark ({d} peers, {d}B payload, {d} ops/worker) ===\n", .{
        NUM_PEERS, PAYLOAD_LEN, SAMPLES_PER_THREAD,
    });

    inline for ([_]struct { name: []const u8, s: Scenario }{
        .{ .name = "steady", .s = .steady },
        .{ .name = "batch_rekey_120s", .s = .batch_rekey_120s },
        .{ .name = "mac1_unknown_flood", .s = .mac1_unknown_flood },
    }) |item| {
        const res = try runScenario(alloc, item.s);
        std.debug.print(
            "[{s}] ctrl_ops={d}\n" ++
                "  TX: {d:.1} kpps | p50={d:.2}us p95={d:.2}us p99={d:.2}us p99.9={d:.2}us max={d:.2}us\n" ++
                "  RX: {d:.1} kpps | p50={d:.2}us p95={d:.2}us p99={d:.2}us p99.9={d:.2}us max={d:.2}us\n",
            .{
                item.name,     res.ctrl_ops,
                res.tx.kpps,   res.tx.p50_us,
                res.tx.p95_us, res.tx.p99_us,
                res.tx.p999_us, res.tx.max_us,
                res.rx.kpps,   res.rx.p50_us,
                res.rx.p95_us, res.rx.p99_us,
                res.rx.p999_us, res.rx.max_us,
            },
        );
    }
}
