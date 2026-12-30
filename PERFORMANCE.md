# Performance Optimization Roadmap

This document captures MeshGuard's verified performance profile across the Zig `0.18.0-dev.1708` Wave 1 → Wave 2 → Wave 4 optimization waves, what has been tried, what worked (and what failed), and the remaining optimization opportunities.

## Current Standing

### Data-Plane Tunnel (WSL2 2-netns `veth` TUN, Wave 4 `166f8f9`)

Measured with Zig `0.18.0-dev.1708+99ab0934a` on an AMD Ryzen 9 9950X3D (16C/32T, 96 MiB L3, 47 GiB RAM), Ubuntu 24.04.4 LTS on WSL2 (`6.18.58.1-microsoft-standard-WSL2`), Docker `29.7.2`, 2-netns direct `veth` (`mg0` MTU 1420, `UdpRing` active with registered buffers, 4 MiB socket buffers, `iperf3`), and hardware PMU `perf` (**0 lost samples**). Raw `veth` ceiling: `45.035 Gbps` (`0.029 ms` ping avg; up to `57.871 Gbps` on an idle host).

> **Host-load note:** The final combined Wave 4 matrix (`166f8f9`) ran while Windows host CPU averaged **~52%**, causing occasional Hyper-V preemption outliers in `max` ping and extra scheduler contention on 16-thread (`w8`) configs. Back-to-back same-session Wave 2 vs Wave 4 A/B runs isolated code impact, and uncontested-host Wave 4 data-plane A/B peaks (`2542e3b`) are noted alongside for reference.

| Metric | Value (Wave 4 `166f8f9`) | Notes |
| --- | --- | --- |
| **Default auto-workers (`fast-std-default`, `auto` 4w)** | **5.20 / 4.61 Gbps** (`5.199 / 4.609`, 1/0 ret) | `ReleaseFast`, `-Dcrypto-backend=std`, `--encrypt-workers` omitted (`5.34 / 5.38 Gbps`, `0.309 ms` ping on uncontested host) |
| **Default auto-workers (`fast-sodium-default`, `auto` 4w)** | **4.35 / 4.30 Gbps** (`4.350 / 4.295`, 1/0 ret) | `ReleaseFast`, `-Dcrypto-backend=sodium` (`libsodium.so.23`), **+204% / +195%** over old default serial `w0` (`1.43 / 1.46 Gbps`) |
| **Peak single-stream (`fast-std-w8`, uncontested)** | **up to 5.69 / 5.60 Gbps** (`5.692 / 5.599`, 1/0 ret) | Uncontested-host Wave 4 A/B (`0.292 ms` ping avg, `0.218 / 0.362 ms` min/max); `4.524 / 4.551 Gbps` under ~52% host load |
| **Multi-stream (`fast-sodium-w8-p4`, `-P 4`)** | **4.33 / 4.33 Gbps** (`4.328 / 4.326`) | `0.342 ms` ping avg (`0.264 / 0.429 ms`), `15.4 MiB` peak RSS |
| **Ping latency (avg)** | **0.29–0.34 ms** (`0.22–0.26 ms` min) | `0.338 ms` (`0.231 / 0.455`) on `fast-std-default`, `0.342 ms` on `fast-sodium-w8-p4`, `0.369 ms` on `fast-sodium-default`, `0.292 ms` on uncontested `fast-std-w8` |
| **Peak RSS (Data-Plane)** | **15.2–16.1 MiB** (`ReleaseFast` default) | `15.2–17.4 MiB` across all `ReleaseFast` worker configs (**-78.5% to -81.2%** vs `80.8–81.2 MiB`); `50.2–50.3 MiB` on `ReleaseSafe` `w8` (**-40.5%** vs `84.4 MiB`) |
| **Binary size (`meshguard`)** | **9.32–9.71 MiB** | `ReleaseSafe-sodium` `9.32 MiB`, `ReleaseFast-sodium` `9.71 MiB` (**-77.5% to -78.3%** vs `42.88–43.20 MiB` after removing 34.4 MiB `.rodata`) |
| **Historical LXC baseline** | 3.93 / 3.94 Gbps, 0.194 ms avg | Earlier bare-metal LXC containers, localhost `veth`, 8 encrypt workers (pre-Wave-1) |

#### Data-Plane Progression: Wave 1 (`102d758`) → Wave 2 (`ceee72d`) → Wave 4 (`166f8f9`)

| Config | Wave 1 (`102d758`) Fwd / Rev (Ret) | Wave 2 (`ceee72d`) Fwd / Rev (Ret) | Wave 4 (`166f8f9`) Fwd / Rev (Ret) | Ping avg (min/max) ms (W4) | W4 Fwd TX / RX CPU | Peak RSS W2 → W4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw `veth` ceiling | 57.871 (0) | 30.982 (0) | 45.035 (1) | 0.029 (0.016/0.047) | — | — |
| **`safe-sodium-w8`** (`-P 1`) | 2.334 / 2.088 (309/698) | 4.151 / 4.043 (0/1) | **4.257 / 4.297 (2/0)** | 0.444 (0.220/5.979\*) | **1.31 / 1.24 c** | 84.4 → **50.3 MiB** |
| **`fast-sodium-w8`** (`-P 1`) | 2.338 / 2.344 (292/368) | 4.074 / 4.099 (1/3) | **4.242 / 4.124 (0/1)** | 0.377 (0.222/2.791\*) | **1.33 / 1.26 c** | 81.1 → **17.4 MiB** |
| **`fast-sodium-w8-p4`** (`-P 4`) | 2.148 / 1.940 (3234/2419) | 3.954 / 3.872 (322/491) | **4.328 / 4.326 (451/348)** | **0.342 (0.264/0.429)** | **1.55 / 1.27 c** | 81.2 → **15.4 MiB** |
| **`fast-sodium-default`** *(auto 4w)* | *(old def `w0`: 1.240 / 1.262)* | *(old def `w0`: 1.431 / 1.455)* | **4.350 / 4.295 (1/0)** | **0.369 (0.259/0.476)** | **1.15 / 1.27 c** | **16.1 MiB** |
| **`fast-sodium-w0`** *(explicit serial)* | 1.240 / 1.262 (11083/10754) | 1.431 / 1.455 (10366/10100) | 1.306 / 1.349 (10061/10531) | 0.403 (0.235/0.899) | 0.68 / 0.67 c | 11.7 → **11.2 MiB** |
| **`fast-std-w8`** (`-P 1`, `std`) | 2.672 / 2.750 (341/325) | 5.064 / 4.987 (1/1) | **4.524 / 4.551 (1/2)**\*\* | 0.544 (0.220/6.364\*) | **1.30 / 1.28 c** | 80.8 → **16.9 MiB** |
| **`fast-std-default`** *(auto 4w)* | — | — | **5.199 / 4.609 (1/0)** | **0.338 (0.231/0.455)** | **1.23 / 1.32 c** | **15.2 MiB** |
| **`fast-std-w8-p4`** (`-P 4`, `std`) | — | 3.476 / 4.316 (574/551) | **3.605 / 3.967 (600/501)** | **0.389 (0.223/0.698)** | **1.37 / 1.26 c** | 80.8 → **15.9 MiB** |

*\*Single-packet Hyper-V preemption spikes under ~52% Windows host load; clean runs without preemption (`fast-sodium-w8-p4`, `fast-sodium-default`, `fast-std-default`) show `0.338–0.369 ms` avg (`0.22–0.26 ms` min, `0.43–0.48 ms` max).*

*\*\*Under identical ~52% host load (back-to-back same-session 8 s `-P 1` A/B), `safe-sodium-w8` jumped **+20.1% / +20.3%** (`3.190/2.934 → 3.832/3.529 Gbps`), ping fell **-23.1%** (`0.662 → 0.509 ms`), RX CPU fell **-15%** (`1.47/1.43 → 1.25/1.22 c`), and Peak RSS fell **-40.5%** (`84.4 → 50.2 MiB`). On `fast-std`, `w8` spawns 16 threads/node (32 threads across both peers) and contends more on a 52%-loaded host (`4.680/4.873` W2 vs `4.524/4.551` W4, RX CPU **-16%**, RSS **-79.1%**), while `fast-std-default` (`auto` 4w) immediately hit **5.199 / 4.609 Gbps** (**+11.1%** fwd over W2 `w8`) and `0.338 ms` ping; on an uncontested host `fast-std-w8` hit **5.692 / 5.599 Gbps** and `0.292 ms` ping.*

### Data-Plane Concurrency Under Handshake, 120s Batch Rekey & MAC1-Valid Flood Churn

Measured with `zig build wg-lock-bench -Doptimize=ReleaseFast` (16 active peers, 1,280 B payload, 40,000 TX + 40,000 RX ops/worker concurrently contending with a control thread driving either simultaneous 16-peer 120s `tickRekey` handshakes or a continuous MAC1-valid unknown-peer initiation flood):

| Scenario | Direction | Before (exclusive lock across X25519) | After (unlocked crypto + brief commit) | Delta |
| --- | --- | ---: | ---: | ---: |
| **`steady`** (no churn) | TX | 460.1 kpps · p99 2.25 µs · p99.9 39.07 µs | 460.7 kpps · p99 2.18 µs · p99.9 29.45 µs | Baseline match |
| **`steady`** (no churn) | RX | 239.3 kpps · p99 2.26 µs · p99.9 36.89 µs | 231.7 kpps · p99 2.25 µs · p99.9 35.67 µs | Baseline match |
| **`batch_rekey_120s`** (16 peers) | TX | 170.4 kpps · p99 47.02 µs · p99.9 316.81 µs (max 2,704 µs) | **384.8 kpps · p99 21.08 µs · p99.9 95.99 µs (max 328 µs)** | **+125.8% kpps · -55.2% p99 · -69.7% p99.9 · -87.9% max** |
| **`batch_rekey_120s`** (16 peers) | RX | 91.6 kpps · p99 195.78 µs · p99.9 2,468.42 µs (max 3,062 µs) | **202.0 kpps · p99 26.32 µs · p99.9 103.85 µs (max 405 µs)** | **+120.5% kpps · -86.6% p99 · -95.8% p99.9 · -86.8% max** |
| **`mac1_unknown_flood`** | TX | 0.5 kpps · p95 14,996 µs · p99 39,055 µs (max 174,134 µs) | **470.6 kpps · p95 2.03 µs · p99 2.14 µs (max 123 µs)** | **~941× kpps · -99.99% p99 (steady-state parity)** |
| **`mac1_unknown_flood`** | RX | 0.4 kpps · p95 17,005 µs · p99 40,024 µs (max 225,595 µs) | **204.5 kpps · p95 2.10 µs · p99 2.25 µs (max 2,173 µs)** | **~511× kpps · -99.99% p99 (steady-state parity)** |

## Relay Forwarding

Authenticated relay forwarding (`meshguard up --gossip-only --open --relay`) measured with `bench/relay-load` on loopback: AMD Ryzen 9 9950X3D (32 threads, WSL2 Linux `6.18.58.1`), Zig `0.18.0-dev.1708`, 200-byte frames, each client sending to random contacts among 4. The generator and the relay share the host.

Two client re-proof modes are measured on Wave 4 (`166f8f9`):

- **`periodic`** (15 s periodic re-proof): isolates **W4-R1 / R-5** (`HandshakePool` bounded stateless Noise X25519 worker pool).
- **`event`** (immediate re-proof on `0x51 handshake_again` with 1.5 s per-relay cooldown + 55 s background safety refresh `< 120 s / 2` idle TTL): combines **W4-R1 + W4-R2**.

| Scenario | Mode | Wave 1 (`102d758`) p50/p95/p99 (µs) · CPU | Wave 2 (`ceee72d`) p50/p95/p99 (µs) · CPU | Wave 4 (`166f8f9`) p50/p95/p99 (µs) · CPU | p99 Δ (vs W2) / Notes | Proofs (W4) | Peak RSS W2 → W4 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`steady-200-safe`** (200 cl, 200/s) | periodic | 110/175/225 · 0.019c | 128/203/261 · 0.018c | 166/333/15,751\* · 0.022c | *(host spike\*)* | 269 | 7.7 → 9.0 MiB |
| **`steady-2k-safe`** (2k cl, 1k/s) | periodic | 66/126/309 · 0.101c | 78/149/293 · 0.081c | 93/338/7,550\* · 0.116c | *(host spike\*)* | 3,205 | 10.9 → 12.2 MiB |
| **`steady-2k-safe-event`** (2k cl, 1k/s) | **event** | — | — | 82/165/3,923\* · **0.096c** | *(-17% CPU vs periodic)* | **2,000** (-38%) | 12.0 MiB |
| **`steady-10k-safe`** (10k cl, 1k/s) | periodic | 65/349/518 · 0.320c | 69/306/440 · 0.232c | **67 / 136 / 201** · 0.297c\*\* | **-54.3%** (p95 -55.6%) | 20,397 | 21.6 → 22.4 MiB |
| **`steady-10k-safe-event`** (10k cl, 1k/s) | **event** | — | — | **65 / 114 / 151** (max 1,097) · **0.190c** | **-65.7%** (-70.8% vs W1) | **10,000** (-51%) | 22.6 MiB |
| **`steady-10k-fast`** (10k cl, 1k/s) | periodic | 66/231/327 · 0.249c | 74/225/310 · 0.173c | **63 / 123 / 175** (max 1,252) · 0.211c\*\* | **-43.5%** (p95 -45.3%) | 20,512 | 20.5 → 21.5 MiB |
| **`steady-10k-fast-event`** (10k cl, 1k/s) | **event** | — | — | 68/143/8,000\* · **0.153c** | *(-27.5% CPU vs per; 0 relay drops)* | **10,000** (-51%) | 21.7 MiB |
| **`abuse-2k-safe`** (10×5k flood + 20×500 spoof) | periodic | 47/79/326 · 0.235c | 50/100/313 · 0.203c | 48/90/670\* · 0.206c | Flood `10,990/872,512`; Spoof `0/195,603` | 3,373 | 11.1 → 12.0 MiB |
| **`storm-5k-safe`** (5k port churn) | periodic | 69/330/519 · 0.244c | 73/287/428 · 0.175c | **67 / 132 / 225** · 0.214c\*\* | **-47.4%** (-56.6% vs W1; re-proven `5,392 ms`) | 16,852 | 16.5 → 17.6 MiB |
| **`mobile3s-10k-safe`** (10k, 3s pings) | periodic | 59/354/542 · 0.451c | 61/305/442 · 0.272c | **57 / 126 / 257** · 0.326c\*\* | **-41.9%** (p95 -58.7%) | 20,361 | 21.3 → 22.4 MiB |
| **`opaque-mobile3s-10k-safe`** (`--opaque`, 3s, 5 spoof) | periodic | 59/376/619 · 0.303c | 59/313/471 · 0.266c | **57 / 127 / 392** · 0.331c\*\* | -16.8% (**p95 -59.4%**) | 20,471 | 16.7 → 17.9 MiB |
| **`opaque-mobile3s-10k-safe-event`** (`--opaque`, 3s, 5 spoof) | **event** | — | — | **55 / 90 / 133** (max 1,078) · **0.233c** | **-71.8%** (-78.5% vs W1; **-59.4% PMU cycles**; Spoof `0/49,285`) | **10,000** (-51%) | 18.0 MiB |
| **`opaque-mobile3s-10k-fast`** (`--opaque`, 3s, 5 spoof) | periodic | — | 59/204/284 · 0.203c | **57 / 125 / 339** · 0.259c\*\* | p95 **-38.7%** (`204 → 125 µs`) | 20,428 | 15.6 → 16.9 MiB |
| **`opaque-mobile3s-10k-fast-event`** (`--opaque`, 3s, 5 spoof) | **event** | — | — | **54 / 85 / 140** · **0.191c** | **-50.7%** vs W2 `periodic` (p95 -58.3%) | **10,000** (-51%) | 17.0 MiB |
| **`sat-opaque-2k-fast`** (`--opaque`, 2k cl, 50k/s) | periodic | 32/376/1,862 · 0.395c | 30/76/216 · 0.326c | **30 / 98 / 1,756\*** · 0.344c | **49,980.9 msg/s, 0% loss**, 1-core ceiling **~145k msg/s** (W2 idle: ~153k), **89.6% kernel UDP stack** | 2,671 | 7.9 → 9.2 MiB |

*\*Single-event 8–40 ms Hyper-V preemption outlier under ~52% Windows host load; `steady-10k-fast-event` forwarded `19,826 / 19,826` frames with 0 relay drops in `relay.status` (8 frames arrived past the 20 s loadgen cutoff during the 19 ms host blip).*

*\*\*Total `/proc/<pid>/stat` process CPU in `periodic` mode sums main thread + `HandshakePool` workers (+0.03–0.06 c worker wake/sync + host scheduling overhead), while **main-thread forwarding cycles dropped -50.4% to -52.2%** (see PMU table below). Peak RSS rose +0.8–1.3 MiB for `HandshakePool` worker stacks and bounded 512-slot rings.*

Findings:

- **Abuse is contained with 0% honest loss.** In `abuse-2k-safe`, flooders sent 872,512 frames; the relay forwarded 10,990 (their 50 frames/s budgets) and dropped the rest. Of 195,603 spoofed frames (and 49,285 in `opaque-mobile3s-10k-safe-event`), zero were delivered.
- **Worker offload eliminates main-thread X25519 stalls.** Moving stateless Noise initiations off `gossipOnlyEventLoop` (`R-5` `HandshakePool`) cut main-thread cycles **-50.4% to -52.2%** and cut `periodic`-mode p99 by **-41.9% to -54.3%** (`steady-10k-safe` `440 → 201 µs`, `storm-5k-safe` `428 → 225 µs` during live 5,000-client port churn).
- **Event-driven re-proof wipes out steady-state X25519 CPU.** With `W4-R2` (`0x51 handshake_again` + 55 s safety refresh), steady-state 10 s PMU cycles on `opaque-mobile3s-10k-safe-event` plunged **-59.4% vs Wave 2** (`11.69B → 4.74B`, **-65.0%** vs Wave 4 `periodic` `13.57B`) with **0.00% X25519** and `HandshakePool` workers 100% idle — achieving **`55 / 90 / 133 µs`** (`0.233 c`) on `ReleaseSafe` and **`54 / 85 / 140 µs`** (`0.191 c`) on `ReleaseFast`.
- **Saturation is kernel-bound, not userspace-bound.** At `49,980.9 msg/s` (`0%` loss, `sat-opaque-2k-fast`), **89.6%** of CPU is the Linux kernel UDP stack (`recvmmsg`/`sendmmsg`) and MeshGuard userspace `handleAppMessage` is only **10.42%** (extrapolated 1-core ceiling **~145–153k msg/s**).
- **Storm recovery is now policy-capped, not CPU-capped.** With `R-5` offloading handshakes, `storm-5k-safe` recovery (`5,392 ms`) is strictly bounded by the hardcoded `1,000/s` `RelayCore` global handshake budget rather than single-core X25519 throughput.
- **Answers need their own budget.** Mobile contexts ping their relay every 3 s: 3,300 pings/s at 10,000 clients. With a separate reply budget (`--reply-pps`, 5,000), all pings are answered cleanly.
- **Opaque relays are leaner.** Keeping clients out of membership and gossip (`--opaque`) saves **~20% RSS** at 10,000 clients (`17.9–18.0 MiB` vs `22.4–22.6 MiB`, `-4.5 to -4.6 MiB`). Before Wave 2 `R-1` eliminated `MembershipTable` O(N) scans it also saved ~33% CPU; post-`R-1`, non-opaque and opaque relays use comparable steady CPU.

### Browser sessions

`bench/relay-load/browser.mjs`: WASM browser identities with passes, each with
its own WebSocket session through a gateway process, to an opaque `--relay`
daemon. Same host, 200 sessions at 0.5 msg/s and 2,000 at 0.2 msg/s.

| Sessions | Ready | Loss | Latency p50 / p99 | Gateway CPU | Gateway peak RSS | Relay peak RSS |
|---|---|---|---|---|---|---|
| 200 | all, in 1.1 s | 0 | 0.9 ms / 3.8 ms | 0.16 core | 65 MiB | 6 MiB |
| 2,000 | all, in 11 s (ramped at 200/s) | 0 | 1.2 ms / 76 ms | 0.31 core | 81 MiB | 7 MiB |

Each session holds a WebSocket and a UDP socket, so the gateway's file
descriptor limit bounds it first: the previous unit file (`LimitNOFILE=256`,
`MemoryMax=128M`, `CPUQuota=50%`) allowed about 120 browsers. The unit file now
allows 65,536 descriptors, 1 GiB and two cores.

## Architecture Overview

```
                         TX PATH (Upload)
              ┌─────────────────────────────────────────────────────────────────────────┐
 TUN read ──► │ gsoSplit (SIMD csum) ──► encrypt (auto N workers) ──► sendmsg (UDP GSO) │ ──► UDP
              │       ~6–9% CPU             43.8–48.2% AEAD           ~15.5–17.1% CPU   │
              │                             (inline <=2 pkts)                           │
              └─────────────────────────────────────────────────────────────────────────┘

                         RX PATH (Download — single thread: 80–84% of RX proc CPU)
         ┌─────────────────────────────────────────────────────────────────────────────────────────────┐
 UDP ──► │ UdpRing (linked POLL_ADD→RECVMSG / GRO) ──► decrypt (batched replay_lock) ──► writev(TUN)   │
         │        ~1.0% wrapper overhead                  60.6% of RX thread AEAD       ~25% RX thread │
         └─────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Hardware PMU Profile (Post-Wave-4 `166f8f9`, 0 Lost Samples)

All profiles below were captured with hardware PMU `perf record -F 999 -e cycles -g` (**0 lost samples**). Earlier frame-pointer flamegraphs understated AEAD crypto at ~1.1%; hardware PMU profiling proves that once Wave 2 and Wave 4 eliminated `iou-wrk`/spinlocks, scalar checksums, lock churn, and extra copies, **pure AEAD crypto + kernel I/O dominate both TX and RX**.

### Data-Plane `perf` Shift (`safe-sodium-w8` & `fast-std-w8`)

| Node / Symbol (`--children` unless noted) | Wave 1 (`102d758`) | Wave 2 (`ceee72d`) | Wave 4 `safe-sodium-w8` | Wave 4 `fast-std-w8` | Post-Wave-4 Status |
| --- | ---: | ---: | ---: | ---: | --- |
| **TX:** `iou-wrk` + spinlock slowpath | 4.84% + 10.61% | 0.00% + <0.85% | **0.00% + 0.86%** | **0.00% + 1.32%** | ✅ Eliminated (`UdpRing` non-blocking batched submit) |
| **TX:** `net.offload.checksumNoFold` (self) | *(in `gsoSplit` 7.34%)* | **10.82% self** | **0.00% (<0.5%)** | **0.00% (<0.5%)** | ✅ Eliminated (`vpmovzxdq=19, vpaddq=23, shld=0`) |
| **TX:** `net.offload.gsoSplit` | 7.34% self | 13.04% tot (0.91% self) | **6.43% self** | **8.60% tot (6.17% self)** | Header mutation + copy (`memcpyFast` 2.5%) |
| **TX:** AEAD encrypt (`libsodium` / `std`) | 25.82% | 47.33% | **48.19%** (`encryptPreassignedWithTime` 49.50%) | **43.80%** (`ChaChaVecImpl` 20.8% + `xor` 12.3% + `Poly` 10.7%) | Dominant healthy TX work |
| **TX:** `flushPeerTxRing` (`sendmsg` GSO) | 12.23% | 13.33% | **15.52%** (`drainPeerTxRingOpportunistic` 15.60%) | **17.12%** | Kernel UDP GSO send |
| **RX:** `main.userspaceEventLoop` | 64.71% | 75.12% | **83.78%** | **80.37%** | Single RX thread (total RX proc CPU fell `1.55 → 1.24 c`) |
| **RX:** `Io.RwLock` (`wg_dev` + `orgPubkeyLocked`) | 1.91% | **0.00%** | **0.00%** | **0.00%** | ✅ Eliminated (batched lock + `ServiceFilter.isAllowAll()`) |
| **RX:** `Io.Mutex.lockUncancelable` (`replay_lock`) | ~1.5% (2×/pkt) | **1.83% self** | **0.00% (<0.5%)** | **0.00% (<0.5%)** | ✅ Eliminated (batched per contiguous `recv_idx` run) |
| **RX:** `processGroDatagram` (AEAD decrypt) | 30.20% (26.03%) | 51.90% (48.65%) | **53.26% (50.82% `libsodium`)** | **49.74% (48.71% `std.crypto`)** | **60.6% of saturated RX thread is pure AEAD decrypt; wrapper overhead is ~1.0%!** |
| **RX:** `flushDecryptedToTun` (`writev`) | 30.55% | 15.80% | **20.54%** (`writev` 19.39%) | **21.59%** (`writev` 20.42%) | Remaining ~25% of RX thread (kernel TUN/TCP stack) |

**Key Data-Plane Insight:** The saturated single RX thread (`userspaceEventLoop`) now spends **~84–86%** of its cycles in **pure AEAD decrypt (`60.6%`) + `writev(TUN)` (`~24–25%`)**, with only **~1.0%** MeshGuard wrapper overhead. Single-core AEAD decryption is now the real ceiling above ~5.5 Gbps.

### Relay Hardware PMU `perf` Shift (10 s Steady-State Window, 0 Lost Samples)

Wave 2 completely eliminated every pre-existing non-crypto relay hotspot (`MembershipTable` O(N) scans `36.32% → 0.00%`, `Noise.Handshake.init` `11.56% → 0.00%`, unconditional `libc.accept` `8.09% → 0.00%`, duplicate `libc.__poll` `8.21% → 0.00%`, and `answerClientPing` `10.73% → 2.92%`). Wave 4 then moved 100% of X25519 off the main thread (`R-5`) and eliminated steady-state X25519 completely in `event` mode (`W4-R2`):

| Scenario | Total PMU Cycles | Main Thread (`gossipOnlyEventLoop`) | Worker Pool (`HandshakePool`) | Top Remaining Symbols |
| --- | ---: | ---: | ---: | --- |
| **W2 `mobile3s-10k-safe` (`periodic`)** | 11.52B *(W1: ~20.4B)* | **99.80% (`11.50B`)** | 0% *(in-thread)* | X25519 `clampedMul` 57.3% blocking forwarding thread |
| **W4 `mobile3s-10k-safe` (`periodic`)** | 13.28B | **41.44% (`5.50B`, -52.2%)** | **58.37% (`7.75B`)** | Workers absorb 100% of X25519 (`clampedMul` 50.8%); main thread runs `drainSocket` 28.3% + `poll` |
| **W2 `opaque-mobile3s-10k-safe` (`periodic`)** | 11.69B | **99.81% (`11.67B`)** | 0% *(in-thread)* | X25519 `clampedMul` 57.0% blocking forwarding thread |
| **W4 `opaque-mobile3s-10k-safe` (`periodic`)** | 13.57B | **42.70% (`5.79B`, -50.4%)** | **57.16% (`7.75B`)** | Workers absorb 100% of X25519 (`clampedMul` 49.1%); main thread `drainSocket` 28.7% |
| **W4 `opaque-mobile3s-10k-safe-event` (`event`)** | **4.74B (-59.4% vs W2, -65.0% vs W4 per)** | **99.77% (`4.73B`)** | **0.00% (asleep)** | **0.00% X25519!** 76.8% kernel UDP/poll (`drainSocket` 69.2%, `poll` 26.7%), userspace `getIndex` 2.73% + `claimForRelay` 2.44% + `touchConnIndex` 1.51% + `forwardingEndpoint` 1.45% |
| **W4 `sat-opaque-2k-fast` (49,981 msg/s)** | 18.11B | ~100% | ~0% | **~89.6% kernel UDP stack**; userspace `handleAppMessage` = **10.42%** (`forwardingEndpoint` 3.60%, `resolveConnIndexMut` 1.84%, `forwardSend` 1.70%, `[32]u8` map 1.62%, `TokenBucket` map 1.30%) |

## What Has Been Tried

### ✅ Successful

| Optimization | Impact | Commit |
| --- | --- | --- |
| UDP GRO on control socket | **+27% DL, +31% UL** | `a36527d` |
| SO_BUSY_POLL (50μs) | +1% DL, +2% UL | `b362320` |
| GRO drain loop | +1% DL, +2% UL | `b362320` |
| CryptoQueue cache-line padding | +1% DL, +2% UL | `b362320` |
| Non-blocking `UdpRing` batched submit + 4 MiB socket buffers (`DP-1`) | **`iou-wrk` 4.84% & spinlocks 10.61% → 0%**, single-stream retransmits **-99.2% to -100%** (with `DP-2..4`: **+74–94% Gbps**, `fast-std-w8` **2.67/2.75 → 5.06/4.99 Gbps**) | `7947eaf` |
| Batched RX/TX locks, clocks & `ServiceFilter.isAllowAll()` fast-path (`DP-2`) | `Io.RwLock` (1.91%) & `orgPubkeyLocked` → **0%**, RX process CPU **-15% to -22%** | `1c93c42`, `9af293a`, `2b958e0` |
| Scatter-gather `writev` TUN GSO + 128-pkt coalescing window (`DP-3`) | Eliminated 64 KiB stack copy; `flushDecryptedToTun` RX share **30.55% → 15.80%** (-48% relative) | `7947eaf` |
| `MembershipTable` O(1) suspected/dead counters + throttled expiry (`R-1`) | Eliminated **36.32%** O(N) full-table scans; `mobile3s-10k-safe` CPU **0.451 → 0.272 c (-39.7%)**, 10 s cycles **~20.4B → 11.52B (-43.5%)** | `f63725d` |
| `recvmmsg`/`sendmmsg` relay batching + single `poll` & readiness-gated `control.poll` (`R-2`) | Duplicate `poll` (8.21%) & `libc.accept` (8.09%) → **0%**; 50k/s saturation p99 **1,862 → 216 µs (-88.4%)**, 1-core ceiling **126k → 153k msg/s (+21.4%)** | `f63725d`, `2b958e0` |
| Cached `precomputed_ss` + static Noise prefix on `RelayCore` (`R-3`) | `Noise.Handshake.init` (**11.56%**) → **0%**; `opaque-mobile3s-10k-safe` p99 **619 → 471 µs (-23.9%)** | `1c93c42`, `f63725d` |
| `u64` `TokenBucket` + cached `conn_idx` on `Claim` + lazy LRU touch (`R-4`) | `answerClientPing` **10.73% → 2.92%**; userspace `handleAppMessage` down to **9.71–10.42%** at 50k msg/s | `f63725d` |
| SIMD `checksumNoFold` unaligned vector pointer load (`W4-DP1`) | Verified `vpmovzxdq=19, vpaddq=23, shld=0`; TX self cycles **10.82% → 0.00%** (<0.5%) | `2542e3b` |
| `DataPlanePool` in-place init eliminating 34.4 MiB `.rodata` (`W4-DP2`) | Binary **42.9–43.2 → 9.32–9.71 MiB (-78%)**; Peak RSS **80.8–81.2 → 15.2–17.4 MiB (-79% to -81%)** `ReleaseFast`, **84.4 → 50.2 MiB (-40.5%)** `ReleaseSafe` | `2542e3b` |
| Safe auto `--encrypt-workers` default + linked `POLL_ADD→RECVMSG` `UdpRing` + inline low-PPS TX path (`W4-DP2`) | Default `fast-sodium` **1.43/1.46 → 4.35/4.30 Gbps (+204% / +195%)**, `fast-std-default` **5.20/4.61 Gbps**; low-PPS ping floor **-35% to -50%** (`0.22–0.26 ms` min, `0.29–0.34 ms` avg) | `2542e3b`, `237fcfe` |
| Batched RX `replay_lock` per contiguous same-`recv_idx` run (`W4-DP3`) | RX `Io.Mutex.lockUncancelable` **1.83% → 0.00%** (<0.5%); RX CPU **-15% to -20%** (`1.55–1.59 → 1.24–1.30 c`), same-session `safe-sodium-w8` **+20.1% / +20.3%** Gbps | `2542e3b` |
| `R-5` bounded stateless Noise X25519 worker pool (`HandshakePool`, `W4-R1`) | Moves **57.2–58.4%** of relay cycles (100% of X25519) off main thread (**-50.4% to -52.2%** main-thread cycles); `periodic` p99 **-41.9% to -54.3%** (`steady-10k-safe` `440 → 201 µs`, `storm-5k-safe` `428 → 225 µs`) | `166f8f9` |
| `W4-R2` event-driven `0x51 handshake_again` client re-proof + 55 s safety refresh | Steady-state `opaque-mobile3s-10k-safe-event` PMU cycles **11.69B → 4.74B (-59.4% vs W2, -65.0% vs W4 `periodic`)**, **0.00% X25519**, p99 **`133 µs`** (**-78.5% vs W1**); `steady-10k-safe-event` **`65/151 µs`**, **`0.190 c`** | `166f8f9` |

### ❌ Failed (Reverted)

| Optimization                       | Result      | Why                                                        |
| ---------------------------------- | ----------- | ---------------------------------------------------------- |
| SO_REUSEPORT parallel RX           | Neutral     | Single-peer = one UDP 4-tuple, kernel hashes to one worker |
| DecryptQueue dispatch              | **-42% UL** | Per-packet memcpy + CAS overhead > crypto savings          |
| gsoSplit header merge (3→2 memcpy) | **-14%**    | Runtime-sized copy defeated compiler SIMD codegen          |
| GROReceiver cmsg_buf zero removal  | **-14%**    | Stale cmsg data broke GRO segment_size parsing             |

## Future Optimization Opportunities

### Tier 1: High Impact (Architectural — Post-Wave-4 `perf` Bottlenecks)

#### 1. Multi-Core RX Scaling (`SO_REUSEPORT` / Parallel Batch Decrypt + Per-Worker TUN Queues)

- **Expected impact**: +50–100% download (multi-core scaling beyond ~5.5 Gbps)
- **Complexity**: High
- **Risk**: Medium (ordering, replay window atomicity)

After Wave 4, the single RX thread (`userspaceEventLoop`) spends **60.6%** of its cycles in pure AEAD decrypt and **~25%** in `writev(TUN)`, with only **1.0%** MeshGuard wrapper overhead — creating a hard single-core ceiling near **~5.5 Gbps** (and causing 4-stream `-P 4` runs to plateau at `3.6–4.3 Gbps`). Breaking past ~5.5 Gbps requires parallelizing RX decryption across cores:

- **Multi-peer workloads (`SO_REUSEPORT` + `IFF_MULTI_QUEUE` TUN):** Multiple RX threads each read from a GRO-enabled `SO_REUSEPORT` UDP socket, decrypt independently, and write to their own TUN queue. Different peers hash to different workers cleanly.
- **Single-peer / multi-stream workloads (batch-level parallel decrypt):** Because one peer shares a single UDP 4-tuple (so `SO_REUSEPORT` hashes all packets to one thread), breaking the single-peer ceiling requires dispatching whole **GRO super-batches** (not individual packets — see failed `DecryptQueue` above) across worker threads for parallel AEAD decrypt, then committing replay counters and issuing ordered `writev(TUN)` from the RX loop.

#### 2. Evaluate Default Linux Crypto Backend (`std.crypto` vs `libsodium` on Portable `x86_64_v3`)

- **Expected impact**: +15–24% tunnel throughput on SIMD x86_64 + zero runtime `.so` dependency
- **Complexity**: Low
- **Risk**: Low

On Zen 5 / AVX-512 & AVX2, Zig `0.18` `std.crypto` beats dynamic `libsodium.so.23` by **+15–24%** (`5.20 / 4.61 Gbps` vs `4.35 / 4.30 Gbps` on auto-default; `5.06 / 4.99` vs `4.07 / 4.10` in Wave 2 `w8`) by inlining native SIMD without a C-ABI PLT/GOT boundary. Before changing Linux `-Dcrypto-backend=auto`, benchmark portable `-Dcpu=x86_64_v3` (and `x86_64_v2` / `aarch64`) against `libsodium.so` to verify no regression on non-AVX-512 CPUs.

#### 3. `SO_REUSEPORT` Multi-Thread Relay Sharding (Beyond ~150k msg/s)

- **Expected impact**: Near-linear multi-core relay scaling past ~150k msg/s
- **Complexity**: High
- **Risk**: Medium (cross-shard destination lookup)

At `49,981 msg/s` (`sat-opaque-2k-fast`), **89.6%** of relay CPU is inside the Linux kernel UDP stack and MeshGuard userspace `handleAppMessage` is only **10.42%** (extrapolated 1-core ceiling **~145–153k msg/s**). Single-thread userspace micro-tuning can yield <5% total gain; scaling past ~150k msg/s requires `SO_REUSEPORT` multi-thread relay workers sharing a read-mostly/RCU routing table (or `io_uring` registered buffers / XDP).

### Tier 2: Medium Impact (Protocol & Operational)

#### 4. Configurable Relay Handshake Budget (`--handshake-pps`)

- **Expected impact**: 3–5× faster 5,000-client reconnect storm drain (`5.39 s → ~1–1.5 s`)
- **Complexity**: Low
- **Risk**: Low

With `R-5` `HandshakePool` offloading 100% of X25519 to worker threads, `storm-5k-safe` recovery time (`5,392 ms`) is now purely capped by the hardcoded `1,000/s` `RelayCore` global handshake rate limit rather than CPU. Exposing `--handshake-pps` lets high-capacity relays size storm recovery to their core count while keeping bounded queue-full drop protection.

#### 5. Connected UDP Sockets Per Peer

- **Expected impact**: +5–10% upload
- **Complexity**: Low
- **Risk**: Medium (mesh protocol changes needed)

Use `connect()` on per-peer UDP sockets so the kernel caches the route lookup. Currently every `sendmsg` does a full route lookup.

**Challenge**: Requires one socket per peer + multiplexing logic. The main gossip socket must remain unconnected for SWIM/STUN/handshake packets from unknown sources.

**Implementation plan**:

1. After WireGuard handshake completes, open a connected UDP socket to the peer's endpoint
2. Route transport packets through the connected socket
3. Keep the main socket for control-plane (SWIM, handshakes, STUN)
4. Handle endpoint changes (NAT rebinding) by reconnecting

#### 6. Kernel-Assisted Crypto (`AF_ALG`)

- **Expected impact**: Potentially +10–20% for non-AVX2/NEON hardware
- **Complexity**: Low
- **Risk**: Low

Use Linux `AF_ALG` socket interface to offload ChaCha20-Poly1305 to the kernel's crypto subsystem, which may use dedicated hardware crypto engines on some platforms.

**Note**: On x86_64 with AVX2/AVX-512, Zig `std.crypto` and `libsodium` already use hardware SIMD without syscall overhead per packet. This primarily benefits ARM or older x86 without SIMD that have dedicated kernel crypto accelerators.

### Tier 3: Speculative (Kernel Bypass)

#### 7. XDP/eBPF Packet Classification

- **Expected impact**: Unknown (potentially large for both tunnel and >150k msg/s relay)
- **Complexity**: Very High
- **Risk**: High

Attach an XDP program to classify incoming UDP packets at the NIC driver level, before they reach the kernel network stack. WireGuard transport packets (type 4) or opaque relay frames could be redirected to a dedicated receive queue, bypassing the normal socket path entirely.

#### 8. DPDK Bypass

- **Expected impact**: +100–300% (eliminates kernel entirely)
- **Complexity**: Very High
- **Risk**: High (loses kernel networking stack)

Full kernel bypass using DPDK for packet I/O. Eliminates all syscall overhead and kernel copies. Only viable for dedicated appliance deployments, not general-purpose mesh nodes.

## Methodology

### Benchmarking

```bash
# Single-stream throughput (10s, 8 encrypt workers — LXC)
bash docker/lxc-mg-bench.sh 10 8

# Compare against wireguard-go, kernel WG, boringtun
bash docker/lxc-4way-bench.sh 10

# Flamegraph + perf report (in-container, no sudo)
bash docker/perf-capture.sh 10 8

# Relay forwarding load test (periodic vs event-driven re-proof)
python3 bench/relay-load/run.py --binary zig-out/bin/meshguard \
  --loadgen zig-out/bin/relay-loadgen --clients 10000 --rate 0.1 \
  --keepalive 3 --spoofers 5 --spoof-pps 500 --duration 20 --warmup 120 \
  --relay-flag=--opaque --reprove-mode event
```

### Profiling Tips

1. Build with `ReleaseSafe` (or symbols preserved) for `perf` — preserves frame pointers and Zig function attribution
2. Use `perf record -F 999 -e cycles -g` (or `--call-graph dwarf,16384`) and verify **0 lost samples**
3. Run `perf` inside a `--privileged` Docker/LXC container (root, no `perf_event_paranoid` issues)
4. Inspect `objdump -d` on hot SIMD loops after compiler upgrades (e.g. Zig 0.18 / LLVM 23)
5. Look at `bench-results/flamegraph.svg` and `bench-results/perf-report.txt` for function-level breakdown

### Key Learnings

1. **Don't merge fixed-size memcpy calls** — the compiler generates SIMD intrinsics for known sizes. Runtime-sized copies use generic memcpy which is slower.
2. **cmsg buffers must be zeroed** — stale cmsg data from previous recvmsg calls causes incorrect GRO segment_size parsing.
3. **Per-packet cross-thread dispatch is expensive** — memcpy + CAS + condvar overhead for a 1500-byte packet exceeds the cost of just decrypting it inline.
4. **SO_REUSEPORT doesn't help single-peer VPN** — all packets share the same UDP 4-tuple, so the kernel hashes them to one worker.
5. **After eliminating syscall, lock, and copy overhead, AEAD crypto IS the single-core RX ceiling** — hardware PMU `perf` (0 lost samples) proves ChaCha20-Poly1305 accounts for **43.8–48.2% of TX** and **60.6% of the saturated single RX thread** (`48.7–50.8%` of total RX process cycles), with only **1.0%** MeshGuard wrapper overhead.
6. **Verify LLVM SIMD vectorization with `objdump -d`** — `@bitCast` of `[16]u8` slices in `checksumNoFold` mis-vectorized on Zig 0.18 / LLVM 23 into 220–286 scalar instructions (10.82% TX CPU); unaligned `@Vector` pointer loads restored `vpmovzxdq`/`vpaddq` and cut it to 0.00%.
7. **Avoid large zero-initialized struct literals on heap pools** — `data_pool.* = .{}` materialized a 34.4 MiB `.rodata` constant and inflated Peak RSS by 34–65 MiB; in-place field initialization cut binary size by **-78%** (`43 → 9.3–9.7 MiB`) and `ReleaseFast` RSS by **~80%** (`81 → 15–17 MiB`).
