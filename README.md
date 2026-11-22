# meshguard

[![CI](https://github.com/igorls/meshguard/actions/workflows/ci.yml/badge.svg)](https://github.com/igorls/meshguard/actions/workflows/ci.yml)
[![WASM](https://github.com/igorls/meshguard/actions/workflows/wasm.yml/badge.svg)](https://github.com/igorls/meshguard/actions/workflows/wasm.yml)
[![Release](https://img.shields.io/github/v/release/igorls/meshguard)](https://github.com/igorls/meshguard/releases/latest)
[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-blue)](https://igorls.github.io/meshguard/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Decentralized, serverless, WireGuard-compatible mesh VPN daemon and embedding core written in Zig.**

meshguard establishes encrypted WireGuard tunnels and authenticated application channels between trusted peers without a coordination server, hosted control plane, or central IP allocator. Built from a single zero-dependency Zig codebase, it ships as native CLI daemons, C-ABI embedding libraries across desktop and mobile platforms, and a WebAssembly browser runtime with a ciphertext-only gateway.

[Core properties](#core-properties) · [Platform support](#platform-support) · [Install](#install) · [Quick start](#quick-start) · [Trust and relays](#trust-and-relays) · [Performance](#performance) · [Architecture](#architecture) · [Build from source](#build-from-source) · [Documentation](#documentation) · [Project status](#project-status)

## Why meshguard

| Approach | Tradeoff |
| --- | --- |
| Hosted control plane | Convenient, but every node depends on a central coordinator. |
| Manual WireGuard config | Decentralized, but peer and key distribution degrades as meshes grow. |
| Open discovery overlay | Easy to join, but membership is not permissioned by default. |

meshguard sits in the middle: peers discover each other over SWIM gossip, traverse NATs, negotiate WireGuard tunnels automatically, and enforce explicit local or organization trust with no required server.

## Core properties

- **WireGuard-compatible data plane**: `Noise_IKpsk2` handshakes, `ChaCha20-Poly1305` transport, 2048-bit atomic anti-replay window, 120-second key rotation, and RX cryptokey routing — available in Linux kernel mode (`--kernel`) or portable userspace mode.
- **Ed25519 identity and trust lifecycle**: deterministic dual-stack mesh addressing derived via Blake3 (`10.99.0.0/16` IPv4 and `fd99:6d67::/64` IPv6 ULA), local `authorized_keys/`, hierarchical org PKI with v2 WireGuard-bound certificates (`org-sign --wg-pubkey`), signed vouches and issuer-scoped revocations (`org-vouch`, `org-revoke`), and live reload on `SIGHUP` or owner-only control `RELOAD`.
- **Serverless SWIM discovery and NAT traversal**: O(log N) SWIM gossip with confirmed failure detection, static/DNS TXT/mDNS/LAN multicast discovery, STUN, UPnP-IGD, coordinated UDP hole punching (`connect`), and restart-aware tunnel healing.
- **Authenticated and opaque relays**: fail-closed forwarding (`--relay`, `--opaque`) of sealed `0x50` application frames and `0x31` relayed WireGuard ciphertext only for endpoints proven by a Noise handshake, with per-client and global rate budgets plus `0x51` delivery status signaling.
- **Encrypted application channels and verified transfers**: isolated `MGAPP1` messaging channels (`appsend`/`apprecv`/`appinfo`), SHA-256 verified chunked transfers up to 32 MiB (`XFER*`) over the `0x50` path, and fail-closed port-level service policies (`meshguard service`).
- **Single zero-dependency Zig codebase**: `.dependencies = .{}` in `build.zig.zon`; builds native binaries, C-ABI libraries (`include/meshguard.h`), and a zero-import `wasm32-freestanding` core on Zig `std.crypto` (with optional `libsodium` AVX2 acceleration on Linux x86_64).

## Platform support

Every target below is built from this repository and shipped in [GitHub Releases](https://github.com/igorls/meshguard/releases/latest) with SHA-256 checksums (`checksums.txt`):

| Platform | Daemon / CLI | Embedding / Runtime | Notes |
| --- | --- | --- | --- |
| **Linux** (`amd64`, `arm64`; FFI also `armhf`) | Userspace TUN (default), kernel WireGuard (`--kernel`), `--gossip-only` / `--relay` / `--opaque` | C-ABI `libmeshguard-ffi.{so,a}` (glibc 2.28+, `std.crypto`) | `amd64` CLI uses optional AVX2 `libsodium`; `arm64` CLI and all FFI packages use `std.crypto`. |
| **macOS** (`arm64`, `x86_64`) | Userspace `utun`, `--gossip-only` relay | C-ABI `libmeshguard-ffi.{dylib,a}` (`arm64`, `x86_64`, universal) + `MeshGuardFFI` Clang module | macOS 13+ for FFI packages; `std.crypto`. |
| **Windows** (`amd64`) | Userspace Wintun (bundled `wintun.dll`), named pipe control socket | C-ABI `meshguard-ffi.dll` + `meshguard-ffi.lib` | `meshguard up` needs Administrator for Wintun; FFI needs neither Admin nor Wintun. |
| **FreeBSD** (`amd64`) | Userspace `tun(4)`, Unix control socket | C-ABI `libmeshguard-ffi.{so,a}` (FreeBSD 14.0+) | `std.crypto`; no kernel WireGuard mode. |
| **Android** (`arm64-v8a`, `armeabi-v7a`, `x86_64`) | — | C-ABI `libmeshguard-ffi.so` (`meshguard-ffi-android.zip`, API 24+, 16 KB aligned on 64-bit) | App messaging, relays, and userspace WireGuard data tunnels; no OS VPN/TUN interface. |
| **iOS** (`arm64` device & simulator) | — | C-ABI static `MeshGuardFFI.xcframework` (`meshguard-ffi-ios-xcframework.zip`, iOS 15+) | Swift/Obj-C via `MeshGuardFFI` module; app messaging, relays, and data tunnels (no OS VPN/TUN). |
| **Browser / WASM** (`wasm32-freestanding`) | — | `@meshguard/web` (`meshguard-web-<version>.tgz`) + `@meshguard/gateway` (`meshguard-gateway-<version>.tgz`) | Zero-import `meshguard.wasm` + JS/TS client (`MeshguardWasm`, `MeshguardRelayClient`); Bun 1.4.2+ ciphertext-only WSS-to-UDP gateway. |

All native C-ABI libraries share the public header [`include/meshguard.h`](include/meshguard.h), need no root/Administrator privileges, and create no TUN adapter. Browser packages are distributed as `npm pack` release tarballs on GitHub Releases (not published to the npm registry).

## Install

Prebuilt `v0.10.0` release binaries, C-ABI libraries, and browser tarballs do **not** require Zig. Both installers and `meshguard upgrade` verify downloads against the release `checksums.txt` before installing.

**Linux** (`amd64` / `arm64`, installs `/usr/local/bin/meshguard` and, on systemd hosts, the service unit):

```bash
curl -fsSL https://raw.githubusercontent.com/igorls/meshguard/main/install.sh | bash
```

**Windows PowerShell** (`amd64`, installs `meshguard.exe` + `wintun.dll` to `%LOCALAPPDATA%\meshguard\` and updates user `PATH`):

```powershell
irm https://raw.githubusercontent.com/igorls/meshguard/main/install.ps1 | iex
```

**macOS, FreeBSD, C-ABI libraries, and browser tarballs**: download directly from [GitHub Releases](https://github.com/igorls/meshguard/releases/latest) and verify with `sha256sum --check --ignore-missing checksums.txt`.

## Quick start

Generate an Ed25519 identity and exchange public keys with peers you want to trust:

```bash
meshguard keygen
meshguard export > my-node.pub
meshguard trust /path/to/peer.pub --name validator-3
```

Join the mesh (creating a TUN interface requires `sudo` on Linux/macOS/FreeBSD or an Administrator terminal on Windows):

```bash
# Userspace WireGuard (default across Linux, macOS, FreeBSD, Windows)
sudo meshguard up --seed 1.2.3.4:51821

# Linux kernel WireGuard mode
sudo meshguard up --seed 1.2.3.4:51821 --kernel

# Discovery / authenticated opaque relay only (no TUN interface or root required)
meshguard up --gossip-only --opaque
```

Inspect or stop a running node:

```bash
meshguard status
meshguard config show
meshguard down
```

Connect two peers behind NAT directly without a seed server (STUN + NTP-synced coordinated hole punch):

```bash
meshguard connect --generate
meshguard connect --join mg://...
```

See the [getting started guide](docs/guide/getting-started.md) and [CLI reference](docs/reference/cli.md) for all subcommands (`service`, `send`/`recv`, `appsend`/`apprecv`, `invite`/`join`/`agent`, `upgrade`).

## Trust and relays

meshguard enforces explicit trust locally and supports individual keys, organization certificates, or both together.

### Individual peer trust

```text
~/.config/meshguard/          # /etc/meshguard/ as root on POSIX; %APPDATA%\meshguard\ on Windows
├── identity.key              # Ed25519 secret key (mode 0600)
├── identity.pub              # Ed25519 public key
├── node.cert                 # Optional org-signed certificate (v1 186 B / v2 314 B)
├── authorized_keys/
│   └── validator-3.pub
└── trusted_orgs/
    └── example-org.org
```

How keys are distributed is intentionally out of scope (manual exchange, Ansible/Nix, Git sync, or external registries).

### Organization PKI and lifecycle

For fleets, sign node certificates with an organization key (pass `--wg-pubkey` to emit a v2 certificate binding the node's WireGuard key):

```bash
meshguard org-keygen
meshguard org-sign /path/to/node.pub --name node-1 --wg-pubkey /path/to/node.wg.pub
meshguard trust <org-pubkey> --org --name example-org
```

Org admins can vouch for external nodes (`meshguard org-vouch <node.pub>`) or issue issuer-scoped revocations (`meshguard org-revoke <node.pub> --reason admin-removed`). Running daemons and relays reload `authorized_keys/`, `trusted_orgs/`, and `node.cert` without restarting on `SIGHUP` or the owner-only `RELOAD` control command.

### Fail-closed relays

`meshguard up --relay` (and `--opaque`, which implies `--relay` and hides clients from each other's membership tables) refuses every peer when no authorized keys or trusted orgs are configured unless `--open` is passed explicitly. Relays forward ciphertext only after the sender proves possession of its bound WireGuard key with a Noise handshake. See [trust model](docs/guide/trust-model.md) and [relay forwarding](docs/reference/relay-forwarding.md).

## Performance

### Userspace WireGuard tunnel

Measured in LXC containers over localhost `veth` on Linux x86_64 with 8 encrypt workers and AVX2 `libsodium`:

| Metric | Result |
| --- | --- |
| **Download** | **3.93 Gbps** |
| **Upload** | **3.94 Gbps** |
| **Latency (avg)** | **0.194 ms** |

Flamegraph profiling shows `ChaCha20-Poly1305` crypto accounts for ~1.1% of CPU; data movement (`gsoSplit`, `memset`, `memcpy`) and syscalls are the primary cost.

### Authenticated relay and browser gateway

Measured on loopback (`x86_64` Linux, 32-thread WSL2 host, `ReleaseSafe` builds, 200-byte frames) using [`bench/relay-load`](bench/relay-load/README.md):

| Workload | Scale | Offered rate | Loss | Latency (p50 / p99) | CPU | Peak RSS |
| --- | --- | --- | --- | --- | --- | --- |
| Steady `--relay` | 2,000 clients | 1,000 msg/s | 0% | 80 µs / 593 µs | 0.10 core | 9 MiB |
| Steady `--relay` | 10,000 clients | 1,000 msg/s | 0% | 88 µs / 2.5 ms | 0.32 core | 17 MiB |
| Opaque `--opaque` (3 s pings, 5 spoofers) | 10,000 clients | 1,000 msg/s | 0% | 68 µs / 680 µs | 0.32 core | 13 MiB |
| Abuse (10 flooders @ 5k pps + 20 spoofers) | 2,000 clients | 1,000 msg/s | 0.1% | 53 µs / 402 µs | 0.25 core | 9 MiB |
| Browser sessions (`@meshguard/gateway` → `--opaque`) | 2,000 sessions | 0.2 msg/s per session | 0% | 1.2 ms / 76 ms | 0.31 core (gw) | 81 MiB gw / 7 MiB relay |

In the abuse benchmark, 0 of 296k spoofed frames were delivered and flooders were held to their 50 frames/s per-client budget (16k of 1.31M forwarded). In a 5,000-client simultaneous port-change storm, all clients re-proved within 4.9 s. See [PERFORMANCE.md](PERFORMANCE.md) for full methodology, profiling data, and remaining optimization work.

## Architecture

All control-plane and userspace data-plane traffic multiplexes onto a single UDP port (default `51821`), classified by packet header:

```text
UDP :51821 (single multiplexed socket)
 ├── WireGuard (types 1–4)     ──► Noise_IKpsk2 + ChaCha20-Poly1305 ──► TUN (mg0/utun/tun/Wintun) or FFI ring buffer
 ├── SWIM gossip               ──► Membership, failure detection, signed org certs/vouches/revocations
 ├── STUN (0x2112A442)         ──► Public endpoint discovery, NAT classification, coordinated hole punch
 └── App / Relay (0x50 / 0x31) ──► Authenticated & opaque forwarding, MGAPP1 channels, XFER* file transfers
```

Core modules under `src/`:

- `src/identity/` — Ed25519 keys, local trust store, v1/v2 org certificates, vouches, and revocations.
- `src/discovery/` — SWIM gossip reactor, membership table, static/DNS TXT/mDNS/LAN seed discovery.
- `src/wireguard/` — `Noise_IKpsk2` handshake, userspace transport engine, deterministic IPv4/IPv6 derivation, Linux netlink/kernel WG control.
- `src/nat/` — STUN, UPnP-IGD, coordinated UDP hole punching, and relay selection.
- `src/protocol/` & `src/relay/` — Binary wire codec, authenticated/opaque relay forwarding, delivery status (`0x51`), and rate budgets.
- `src/net/` — Non-blocking UDP, batched `recvmmsg`/`sendmmsg`, GSO/GRO, Linux `io_uring`, and OS TUN adapters (`tun`, `utun`, `fbsdtun`, `wintun`).
- `src/meshguard_ffi.zig`, `src/meshguard_wasm.zig`, `web/`, `gateway/` — C-ABI embedding runtime, zero-import WASM packet core, browser client, and Bun WSS-to-UDP gateway.

See [Architecture](docs/concepts/architecture.md), [Wire protocol](docs/concepts/wire-protocol.md), and [Module map](docs/reference/modules.md).

## Build from source

Building from source requires Zig **`0.18.0-dev.1708+99ab0934a`** (prebuilt `v0.10.0` releases do not require Zig).

```bash
# Debug and optimized native builds (outputs zig-out/bin/meshguard + C-ABI libs)
zig build
zig build -Doptimize=ReleaseFast

# Run core and C-ABI FFI tests
zig build test

# Build and test on Linux without libsodium (uses Zig std.crypto)
zig build -Dno-sodium=true -Doptimize=ReleaseFast
zig build test -Dno-sodium=true

# Build only the C-ABI embedding library
zig build ffi -Doptimize=ReleaseFast -Dcrypto-backend=std

# Build the Linux relay load generator (bench/relay-load)
zig build relay-loadgen -Doptimize=ReleaseSafe
```

Cross-compilation examples:

```bash
zig build -Dtarget=aarch64-linux-gnu -Doptimize=ReleaseFast -Dno-sodium=true
zig build -Dtarget=aarch64-macos -Doptimize=ReleaseFast
zig build -Dtarget=x86_64-freebsd -Doptimize=ReleaseFast
zig build -Dtarget=x86_64-windows -Doptimize=ReleaseFast
zig build -Dtarget=aarch64-ios -Doptimize=ReleaseFast
```

Browser runtime and release library packaging:

```bash
# Browser WASM core and smoke tests (requires Node.js 24)
zig build wasm wasm-test -Doptimize=ReleaseSmall

# Pack and verify @meshguard/web and @meshguard/gateway (requires Node.js, npm, Bun 1.4.2+)
./scripts/build-web.sh

# Package Linux, FreeBSD, and Android C-ABI libraries (Android requires ANDROID_NDK_HOME)
./scripts/build-libraries.sh
./scripts/test-libraries.sh

# Package macOS universal libraries and iOS XCFramework (macOS with Xcode tools)
./scripts/build-apple.sh
./scripts/test-apple-link.sh
```

Crypto backend selection uses `-Dcrypto-backend=auto|std|sodium` (default `auto` links `libsodium` on Linux desktop and uses `std.crypto` everywhere else; `-Dno-sodium=true` is an alias for `-Dcrypto-backend=std`).

## Documentation

Browse the live documentation site at **[igorls.github.io/meshguard](https://igorls.github.io/meshguard/)** ([Getting Started](https://igorls.github.io/meshguard/guide/getting-started) · [Architecture](https://igorls.github.io/meshguard/concepts/architecture) · [CLI Reference](https://igorls.github.io/meshguard/reference/cli)), or read the markdown sources in this repository:

- **Guides**: [Getting started](docs/guide/getting-started.md) · [Trust model](docs/guide/trust-model.md) · [Configuration](docs/guide/configuration.md) · [Service access control](docs/guide/services.md) · [Windows](docs/guide/windows-support.md) · [macOS](docs/guide/macos-support.md) · [FreeBSD](docs/guide/freebsd-support.md) · [Linux / FreeBSD embedding](docs/guide/linux-embedding.md) · [Android embedding](docs/guide/android-embedding.md) · [iOS / Apple embedding](docs/guide/ios-embedding.md) · [Browser / Web](docs/guide/browser.md)
- **Concepts**: [Architecture](docs/concepts/architecture.md) · [Identity & mesh IPs](docs/concepts/identity-and-trust.md) · [SWIM discovery](docs/concepts/swim-discovery.md) · [WireGuard integration](docs/concepts/wireguard-integration.md) · [NAT traversal](docs/concepts/nat-traversal.md) · [Wire protocol](docs/concepts/wire-protocol.md) · [Security model](docs/concepts/security.md)
- **Reference**: [CLI commands](docs/reference/cli.md) · [Module map](docs/reference/modules.md) · [Relay forwarding](docs/reference/relay-forwarding.md) · [Application channels](docs/reference/app-channels.md) · [Application transfers](docs/reference/app-transfers.md) · [Mobile app relay](docs/reference/mobile-app-relay.md) · [Browser WASM core](docs/reference/wasm-core.md) · [Browser relay](docs/reference/browser-relay.md)
- **Project**: [Performance](PERFORMANCE.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

Run the documentation site locally:

```bash
cd docs
bun install
bun run docs:dev
```

## Security

Do **not** open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) to report privately via GitHub Security Advisories or direct maintainer contact.

v0.10.0 incorporates two adversarial hardening passes across the control plane, data plane, FFI, and installers. See [docs/concepts/security.md](docs/concepts/security.md) and [docs/networking-adversarial-review-2026-06-06.md](docs/networking-adversarial-review-2026-06-06.md).

## Project status

**`v0.10.0`** is shipped (see [CHANGELOG.md](CHANGELOG.md)) with full desktop CLI/daemon binaries, C-ABI embedding libraries across all six target OS platforms, the WASM browser runtime and gateway, authenticated/opaque relays, signed WireGuard bindings, and verified application transfers.

Work toward **`v1.0.0`** focuses on wire-protocol, CLI, and C-ABI/WASM compatibility stabilization, remaining pre-v1.0 production hardening, and next-stage performance work tracked in [PERFORMANCE.md](PERFORMANCE.md) (`io_uring` UDP validation, batched relay receives, and reactive relay re-proof).

## License

MIT. See [LICENSE](LICENSE).

"WireGuard" and the "WireGuard" logo are [registered trademarks](https://www.wireguard.com/trademark-policy/) of Jason A. Donenfeld. meshguard is an independent, clean-room implementation of the [WireGuard protocol](https://www.wireguard.com/protocol/) and is not affiliated with or endorsed by the WireGuard project.
