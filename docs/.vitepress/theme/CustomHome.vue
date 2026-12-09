<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { withBase } from 'vitepress'
import MeshTopologyStage from './MeshTopologyStage.vue'

type InstallTargetId = 'linux' | 'windows' | 'wasm'
type WorkflowId = 'peer' | 'org' | 'relay' | 'browser'
type BenchTabId = 'relay' | 'browser'

interface InstallTarget {
  id: InstallTargetId
  label: string
  prompt: string
  command: string
  note: string
}

interface WorkflowLine {
  kind: 'comment' | 'cmd' | 'out' | 'accent' | 'blank'
  text?: string
  copy?: boolean
}

interface WorkflowStep {
  id: WorkflowId
  label: string
  filename: string
  copyLabel: string
  lines: WorkflowLine[]
  notes: Array<{ title: string; body: string }>
  docLabel: string
  docPath: string
}

const installTargets: InstallTarget[] = [
  {
    id: 'linux',
    label: 'Linux',
    prompt: '$',
    command: 'curl -fsSL https://raw.githubusercontent.com/igorls/meshguard/main/install.sh | bash',
    note: 'Verifies SHA-256 against release checksums.txt and installs to /usr/local/bin/meshguard.',
  },
  {
    id: 'windows',
    label: 'Windows',
    prompt: 'PS>',
    command: 'irm https://raw.githubusercontent.com/igorls/meshguard/main/install.ps1 | iex',
    note: 'Installs verified meshguard.exe and bundled wintun.dll into %LOCALAPPDATA%\\meshguard.',
  },
  {
    id: 'wasm',
    label: 'Browser WASM',
    prompt: '$',
    command:
      'curl -LO https://github.com/igorls/meshguard/releases/download/v0.10.0/meshguard-web-0.10.0.tgz',
    note: 'Ships @meshguard/web (meshguard.wasm, meshguard.mjs, relay-protocol.mjs, and TS types).',
  },
]

const activeInstall = ref<InstallTargetId>('linux')
const copiedInstall = ref(false)
let installTimer: ReturnType<typeof setTimeout> | undefined

const currentInstall = computed(
  () => installTargets.find((t) => t.id === activeInstall.value) ?? installTargets[0]
)

async function copyInstallCommand() {
  try {
    await navigator.clipboard.writeText(currentInstall.value.command)
    copiedInstall.value = true
    if (installTimer) clearTimeout(installTimer)
    installTimer = setTimeout(() => {
      copiedInstall.value = false
    }, 1800)
  } catch {
    copiedInstall.value = false
  }
}

const architecturePillars = [
  {
    title: 'Local and hierarchical trust',
    detail:
      'Keep peer admission strictly local with authorized_keys/ directories, or issue offline-signed Ed25519 organization certificates with v2 WireGuard key binding, gossip revocations (0x42), external vouches (0x43), and live SIGHUP trust reloads.',
    specs: 'authorized_keys/ · Org cert v2 (314 B) · SIGHUP / RELOAD',
    linkText: 'Trust model',
    link: '/guide/trust-model',
  },
  {
    title: 'SWIM discovery and NAT traversal',
    detail:
      'Nodes converge in O(log N) time using static seeds, DNS TXT records, or LAN mDNS. STUN reflexive discovery, UPnP-IGD, coordinated UDP hole punching (0x33 / 0x34), and authenticated opaque relays handle cone and symmetric NATs alike.',
    specs: 'SWIM gossip · UDP 51821 · STUN · Hole punch · --opaque relay',
    linkText: 'NAT traversal',
    link: '/concepts/nat-traversal',
  },
  {
    title: 'WireGuard data plane and deterministic addressing',
    detail:
      'Full Noise_IKpsk2 handshakes and ChaCha20-Poly1305 transport run in Linux kernel mode (--kernel) or a portable userspace engine with io_uring, UDP GRO, and TUN GSO. Dual-stack IPv4 (10.99.0.0/16) and IPv6 ULA (fd99:6d67::/64) addresses derive directly from each Ed25519 key via Blake3.',
    specs: 'Noise_IKpsk2 · ChaCha20-Poly1305 · Blake3 IPv4/IPv6',
    linkText: 'WireGuard integration',
    link: '/concepts/wireguard-integration',
  },
  {
    title: 'Application channels and verified transfers',
    detail:
      'Exchange end-to-end encrypted application payloads over isolated 0x50 channels (APPSEND / APPRECV) and transfer files up to 32 MiB with SHA-256 verification and restart resume (XFER*), even in --gossip-only mode with zero root or TUN requirements.',
    specs: '0x50 sealed frames · MGAPP1 channels · MGXF1 32 MiB transfers',
    linkText: 'Application channels',
    link: '/reference/app-channels',
  },
  {
    title: 'Hardened fail-closed defaults',
    detail:
      'Relays admit nobody without configured trust lists and require Noise proof before forwarding. Service port policies fail closed on parse errors, local control sockets check owner UID, key files write with 0600 permissions, and release installers verify checksums.txt.',
    specs: 'Fail-closed --relay · Owner-UID IPC · 0600 keys · SHA-256 releases',
    linkText: 'Security model',
    link: '/concepts/security',
  },
]

const workflows: WorkflowStep[] = [
  {
    id: 'peer',
    label: 'Peer mesh',
    filename: 'bootstrap-node.sh',
    copyLabel: 'Copy commands',
    lines: [
      { kind: 'comment', text: '# 1. Generate an Ed25519 node identity (0600 permissions)' },
      { kind: 'cmd', text: 'meshguard keygen', copy: true },
      { kind: 'out', text: 'Identity keypair generated in ~/.config/meshguard/' },
      { kind: 'blank' },
      { kind: 'comment', text: '# 2. Export your public key and trust a peer' },
      { kind: 'cmd', text: 'meshguard export > my-node.pub', copy: true },
      { kind: 'cmd', text: 'meshguard trust /path/to/peer.pub --name validator-3', copy: true },
      { kind: 'out', text: 'Peer trusted: validator-3' },
      { kind: 'blank' },
      { kind: 'comment', text: '# 3. Join the mesh (add --kernel on Linux for kernel WireGuard)' },
      { kind: 'cmd', text: 'sudo meshguard up --seed 1.2.3.4:51821', copy: true },
      { kind: 'accent', text: 'mesh IPs: 10.99.189.145, fd99:6d67::bd91 (mg0, mtu 1420)' },
      { kind: 'accent', text: 'peer joined: 10.99.42.17 validator-3 [Noise_IKpsk2 complete]' },
    ],
    notes: [
      {
        title: 'Deterministic dual-stack IPs',
        body: 'Every node computes its IPv4 and IPv6 addresses from its Ed25519 key via Blake3, eliminating DHCP and address registries.',
      },
      {
        title: 'Zero-seed direct pairing',
        body: 'Need two peers connected without a seed? Run meshguard connect --generate and meshguard connect --join mg://... for coordinated hole punching.',
      },
    ],
    docLabel: 'Read Getting Started',
    docPath: '/guide/getting-started',
  },
  {
    id: 'org',
    label: 'Org fleet',
    filename: 'org-pki.sh',
    copyLabel: 'Copy commands',
    lines: [
      { kind: 'comment', text: '# 1. Create an offline organization signing key' },
      { kind: 'cmd', text: 'meshguard org-keygen', copy: true },
      { kind: 'blank' },
      { kind: 'comment', text: '# 2. Issue a v2 certificate binding the node WireGuard key' },
      {
        kind: 'cmd',
        text: 'meshguard org-sign ./node.pub --name node-1 --wg-pubkey ./node.wg.pub',
        copy: true,
      },
      { kind: 'out', text: "Certificate signed for 'node-1' (version v2)." },
      {
        kind: 'out',
        text: '  saved to: ~/.config/meshguard/node-1.cert (copy to node as node.cert)',
      },
      { kind: 'blank' },
      { kind: 'comment', text: '# 3. Trust the org public key once across your fleet' },
      { kind: 'cmd', text: 'meshguard trust ./org.pub --org --name example-org', copy: true },
      { kind: 'accent', text: 'Trusted organization: example-org (auto-admits valid certs)' },
      { kind: 'blank' },
      { kind: 'comment', text: '# 4. Revoke a compromised node across SWIM gossip' },
      { kind: 'cmd', text: 'meshguard org-revoke ./node.pub', copy: true },
    ],
    notes: [
      {
        title: 'Signed WireGuard key bindings',
        body: 'v2 certificates bind each node identity to its WireGuard key, preventing third-party gossip from impersonating offline peers.',
      },
      {
        title: 'Mix individual and org trust',
        body: 'Combine authorized_keys/ with trusted_orgs/ and signed external vouches on the same daemon without running a central CA server.',
      },
    ],
    docLabel: 'Read Trust Model',
    docPath: '/guide/trust-model',
  },
  {
    id: 'relay',
    label: 'Opaque relay',
    filename: 'opaque-relay.sh',
    copyLabel: 'Copy commands',
    lines: [
      { kind: 'comment', text: '# 1. Admit only trusted org certificates or authorized keys' },
      { kind: 'cmd', text: 'meshguard trust ./org.pub --org --name example-org', copy: true },
      { kind: 'blank' },
      { kind: 'comment', text: '# 2. Start a gossip-only opaque relay (no TUN or root needed)' },
      {
        kind: 'cmd',
        text: 'meshguard up --gossip-only --opaque --reply-pps 5000',
        copy: true,
      },
      { kind: 'accent', text: 'opaque relay active: zero client gossip, Noise proof required' },
      { kind: 'out', text: 'per-client cap: 50 pps / 256 KiB/s · global cap: 20,000 pps' },
      { kind: 'blank' },
      { kind: 'comment', text: '# 3. Live-reload keys and org certs without dropping sessions' },
      { kind: 'cmd', text: 'kill -HUP $(pidof meshguard)', copy: true },
    ],
    notes: [
      {
        title: 'Fail-closed by default',
        body: 'With --relay or --opaque and no trusted keys or orgs configured, the daemon admits nobody instead of opening forwarding.',
      },
      {
        title: 'Zero client enumeration',
        body: 'Opaque relays answer client pings with only their own gossip entry, saving 25% CPU and memory while keeping client lists private.',
      },
    ],
    docLabel: 'Read Relay Forwarding',
    docPath: '/reference/relay-forwarding',
  },
  {
    id: 'browser',
    label: 'Browser WASM',
    filename: 'browser-client.mjs',
    copyLabel: 'Copy snippet',
    lines: [
      { kind: 'cmd', text: "import { MeshguardWasm } from '@meshguard/web';", copy: true },
      {
        kind: 'cmd',
        text: "import { MeshguardRelayClient } from '@meshguard/web/relay-protocol';",
        copy: true,
      },
      { kind: 'blank', copy: true },
      { kind: 'cmd', text: 'const core = await MeshguardWasm.load();', copy: true },
      { kind: 'cmd', text: 'const identity = core.createIdentity(seed32);', copy: true },
      { kind: 'blank', copy: true },
      { kind: 'cmd', text: 'const client = new MeshguardRelayClient({', copy: true },
      { kind: 'out', text: "  identity, url: 'wss://app.example.com/meshguard-web/ws',", copy: true },
      { kind: 'out', text: '  relay: { publicKey: relayKey, wgPublicKey: relayWgKey }, pass,', copy: true },
      { kind: 'cmd', text: '});', copy: true },
      { kind: 'cmd', text: 'const peer = client.addContact(peerKey, peerWgKey);', copy: true },
      {
        kind: 'accent',
        text: "client.addEventListener('message', (e) => handle(e.detail.data));",
        copy: true,
      },
      {
        kind: 'accent',
        text: "client.addEventListener('state', (e) => {",
        copy: true,
      },
      {
        kind: 'accent',
        text: "  if (e.detail.state === 'connected') client.send(peer, 'hello from wasm');",
        copy: true,
      },
      { kind: 'accent', text: '});', copy: true },
      { kind: 'cmd', text: 'client.connect();', copy: true },
    ],
    notes: [
      {
        title: 'Keys stay inside the browser',
        body: 'meshguard.wasm runs Ed25519 signing, Noise route proofs, and 0x50 AEAD sealing directly in page memory.',
      },
      {
        title: 'Interoperable with native peers',
        body: 'Browsers exchange encrypted messages with Linux, macOS, Windows, Android, and iOS nodes through @meshguard/gateway.',
      },
    ],
    docLabel: 'Read Browser Guide',
    docPath: '/guide/browser',
  },
]

const activeWorkflow = ref<WorkflowId>('peer')
const copiedWorkflow = ref(false)
let workflowTimer: ReturnType<typeof setTimeout> | undefined

const currentWorkflow = computed(
  () => workflows.find((w) => w.id === activeWorkflow.value) ?? workflows[0]
)

async function copyWorkflowCode() {
  const plain = currentWorkflow.value.lines
    .filter((l) => l.copy)
    .map((l) => (l.kind === 'blank' ? '' : (l.text ?? '')))
    .join('\n')
  try {
    await navigator.clipboard.writeText(plain)
    copiedWorkflow.value = true
    if (workflowTimer) clearTimeout(workflowTimer)
    workflowTimer = setTimeout(() => {
      copiedWorkflow.value = false
    }, 1800)
  } catch {
    copiedWorkflow.value = false
  }
}

const activeBenchTab = ref<BenchTabId>('relay')

const relayBenchRows = [
  {
    scenario: 'Steady mesh traffic',
    clients: '2,000',
    offered: '1,000 msg/s',
    loss: '0%',
    latency: '80 µs / 593 µs',
    cpu: '0.10 core',
    rss: '9 MiB',
  },
  {
    scenario: 'Steady mesh traffic',
    clients: '10,000',
    offered: '1,000 msg/s',
    loss: '0%',
    latency: '88 µs / 2.5 ms',
    cpu: '0.32 core',
    rss: '17 MiB',
  },
  {
    scenario: '10 flooders (5k pps) + 20 spoofers (500 pps)',
    clients: '2,000',
    offered: '1,000 msg/s',
    loss: '0.1% (0 spoofed)',
    latency: '53 µs / 402 µs',
    cpu: '0.25 core',
    rss: '9 MiB',
  },
  {
    scenario: 'Mobile 3 s keepalive pings',
    clients: '10,000',
    offered: '1,000 msg/s',
    loss: '0%',
    latency: 'p99 684 µs',
    cpu: '0.44 core',
    rss: '17 MiB',
  },
  {
    scenario: '--opaque relay, 3 s pings, 5 spoofers',
    clients: '10,000',
    offered: '1,000 msg/s',
    loss: '0%',
    latency: '68 µs / 680 µs',
    cpu: '0.32 core',
    rss: '13 MiB',
  },
]

const browserBenchRows = [
  {
    sessions: '200 WASM tabs',
    ready: 'All in 1.1 s',
    loss: '0%',
    latency: '0.9 ms / 3.8 ms',
    gatewayCpu: '0.16 core',
    gatewayRss: '65 MiB',
    relayRss: '6 MiB',
  },
  {
    sessions: '2,000 WASM tabs',
    ready: 'All in 11 s (200/s ramp)',
    loss: '0%',
    latency: '1.2 ms / 76 ms',
    gatewayCpu: '0.31 core',
    gatewayRss: '81 MiB',
    relayRss: '7 MiB',
  },
]

const platforms = [
  {
    name: 'Linux',
    arch: 'amd64, arm64, armhf (FFI)',
    runtime: 'Userspace TUN (UDP GRO, io_uring) or --kernel WireGuard; optional libsodium AVX2; C-ABI .so/.a.',
    linkText: 'Linux guide',
    link: '/guide/linux-embedding',
  },
  {
    name: 'macOS',
    arch: 'arm64, x86_64, universal FFI',
    runtime: 'Userspace utun daemon, gossip-only relay mode, C-ABI libraries and MeshGuardFFI Swift module.',
    linkText: 'macOS guide',
    link: '/guide/macos-support',
  },
  {
    name: 'Windows',
    arch: 'amd64',
    runtime: 'Userspace Wintun adapter, named-pipe control IPC, bundled wintun.dll, meshguard-ffi.dll + .lib.',
    linkText: 'Windows guide',
    link: '/guide/windows-support',
  },
  {
    name: 'FreeBSD',
    arch: 'amd64',
    runtime: 'Userspace tun(4) with dual-stack IPv4/IPv6 addressing and libmeshguard-ffi.so for native embedding.',
    linkText: 'FreeBSD guide',
    link: '/guide/freebsd-support',
  },
  {
    name: 'Android',
    arch: 'arm64-v8a, armeabi-v7a, x86_64',
    runtime: '16 KB page-aligned C-ABI shared libraries with contacts, delivery status, and encrypted tunnel channels.',
    linkText: 'Android guide',
    link: '/guide/android-embedding',
  },
  {
    name: 'iOS',
    arch: 'Device + simulator XCFramework',
    runtime: 'Static C-ABI library plus MeshGuardFFI Clang module for Swift with runtime org certificate loading.',
    linkText: 'iOS guide',
    link: '/guide/ios-embedding',
  },
  {
    name: 'Browser / Web',
    arch: 'WebAssembly + Bun gateway',
    runtime: '@meshguard/web (meshguard.wasm + TS types) and @meshguard/gateway ciphertext-only WSS bridge.',
    linkText: 'Browser guide',
    link: '/guide/browser',
  },
]

function onScroll() {
  if (typeof window === 'undefined') return
  document.documentElement.classList.toggle('mg-scrolled', window.scrollY > 12)
}

onMounted(() => {
  onScroll()
  window.addEventListener('scroll', onScroll, { passive: true })
})

onUnmounted(() => {
  window.removeEventListener('scroll', onScroll)
  document.documentElement.classList.remove('mg-scrolled')
  if (installTimer) clearTimeout(installTimer)
  if (workflowTimer) clearTimeout(workflowTimer)
})
</script>

<template>
  <div class="mg-home">
    <!-- SECTION 1: HERO + INTERACTIVE TOPOLOGY WORKBENCH -->
    <section class="mg-hero">
      <div class="mg-container mg-hero-inner">
        <div class="mg-hero-copy">
          <h1 class="mg-hero-title">
            Encrypted WireGuard meshes without a control plane.
          </h1>
          <p class="mg-hero-lead">
            Self-discovering P2P tunnels, NAT traversal, and opaque relays compiled from one Zig
            codebase for servers, mobile apps, and browsers.
          </p>

          <div class="mg-hero-cta-row">
            <a :href="withBase('/guide/getting-started')" class="mg-btn-primary">
              Get started
              <svg class="mg-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M3.5 8H12.5M8.75 4.25L12.5 8L8.75 11.75"
                  stroke="currentColor"
                  stroke-width="1.65"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </a>
            <a :href="withBase('/concepts/architecture')" class="mg-link-quiet">
              Read the architecture
            </a>
          </div>
        </div>

        <!-- Compact multi-platform install bar -->
        <div class="mg-install-tray">
          <div class="mg-install-top">
            <div class="mg-seg-group" role="tablist" aria-label="Install target">
              <button
                v-for="item in installTargets"
                :key="item.id"
                type="button"
                role="tab"
                :aria-selected="activeInstall === item.id"
                class="mg-seg-btn"
                :class="{ 'is-active': activeInstall === item.id }"
                @click="activeInstall = item.id; copiedInstall = false"
              >
                {{ item.label }}
              </button>
            </div>
            <span class="mg-install-meta">v0.10.0 · MIT · Single binary</span>
          </div>

          <div class="mg-install-row">
            <code class="mg-install-code">
              <span class="mg-install-prompt" aria-hidden="true">{{ currentInstall.prompt }}</span>
              <span>{{ currentInstall.command }}</span>
            </code>
            <button
              type="button"
              class="mg-copy-btn"
              :aria-label="copiedInstall ? 'Copied install command' : 'Copy install command'"
              @click="copyInstallCommand"
            >
              <svg
                v-if="!copiedInstall"
                class="mg-icon"
                viewBox="0 0 16 16"
                fill="none"
                aria-hidden="true"
              >
                <rect
                  x="5.5"
                  y="5.5"
                  width="8"
                  height="8"
                  rx="1.5"
                  stroke="currentColor"
                  stroke-width="1.5"
                />
                <path
                  d="M10.5 5.5V3.5C10.5 2.95 10.05 2.5 9.5 2.5H3.5C2.95 2.5 2.5 2.95 2.5 3.5V9.5C2.5 10.05 2.95 10.5 3.5 10.5H5.5"
                  stroke="currentColor"
                  stroke-width="1.5"
                  stroke-linecap="round"
                />
              </svg>
              <svg
                v-else
                class="mg-icon"
                viewBox="0 0 16 16"
                fill="none"
                aria-hidden="true"
              >
                <path
                  d="M3.25 8.5L6.5 11.75L12.75 4.75"
                  stroke="currentColor"
                  stroke-width="1.75"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
              <span>{{ copiedInstall ? 'Copied' : 'Copy' }}</span>
            </button>
          </div>
          <p class="mg-install-note">{{ currentInstall.note }}</p>
        </div>

        <!-- Wide interactive packet-path workbench -->
        <MeshTopologyStage />
      </div>
    </section>

    <!-- SECTION 2: ARCHITECTURAL SPECIFICATION LEDGER -->
    <section class="mg-section mg-section-ruled">
      <div class="mg-container mg-ledger-layout">
        <div class="mg-ledger-aside">
          <h2 class="mg-section-title">
            Built for networks that cannot depend on a central server
          </h2>
          <p class="mg-body">
            Most mesh VPNs trade autonomy for convenience, forcing every node behind a hosted
            control plane. MeshGuard keeps key material, peer authorization, and routing decisions
            local to each node or organization.
          </p>
          <a :href="withBase('/concepts/wire-protocol')" class="mg-inline-link">
            Inspect the binary wire protocol
            <svg class="mg-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path
                d="M3.5 8H12.5M8.75 4.25L12.5 8L8.75 11.75"
                stroke="currentColor"
                stroke-width="1.65"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </a>
        </div>

        <div class="mg-ledger-list">
          <article
            v-for="pillar in architecturePillars"
            :key="pillar.title"
            class="mg-ledger-row"
          >
            <div class="mg-ledger-head">
              <h3 class="mg-subhead">{{ pillar.title }}</h3>
              <a :href="withBase(pillar.link)" class="mg-row-link">
                {{ pillar.linkText }}
                <svg class="mg-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path
                    d="M4.5 11.5L11.5 4.5M6 4.5H11.5V10"
                    stroke="currentColor"
                    stroke-width="1.5"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  />
                </svg>
              </a>
            </div>
            <p class="mg-body">{{ pillar.detail }}</p>
            <p class="mg-spec-line">{{ pillar.specs }}</p>
          </article>
        </div>
      </div>
    </section>

    <!-- SECTION 3: INTERACTIVE WORKFLOW WALKTHROUGH -->
    <section class="mg-section mg-section-tinted">
      <div class="mg-container">
        <div class="mg-section-head">
          <h2 class="mg-section-title">Go from zero to a live encrypted mesh</h2>
          <div class="mg-seg-group" role="tablist" aria-label="MeshGuard workflows">
            <button
              v-for="wf in workflows"
              :key="wf.id"
              type="button"
              role="tab"
              :aria-selected="activeWorkflow === wf.id"
              class="mg-seg-btn"
              :class="{ 'is-active': activeWorkflow === wf.id }"
              @click="activeWorkflow = wf.id; copiedWorkflow = false"
            >
              {{ wf.label }}
            </button>
          </div>
        </div>

        <div class="mg-workflow-grid">
          <div class="mg-code-panel">
            <div class="mg-code-bar">
              <span class="mg-code-file">{{ currentWorkflow.filename }}</span>
              <button
                type="button"
                class="mg-copy-btn mg-copy-btn-subtle"
                :aria-label="copiedWorkflow ? 'Copied' : currentWorkflow.copyLabel"
                @click="copyWorkflowCode"
              >
                <svg
                  v-if="!copiedWorkflow"
                  class="mg-icon"
                  viewBox="0 0 16 16"
                  fill="none"
                  aria-hidden="true"
                >
                  <rect
                    x="5.5"
                    y="5.5"
                    width="8"
                    height="8"
                    rx="1.5"
                    stroke="currentColor"
                    stroke-width="1.5"
                  />
                  <path
                    d="M10.5 5.5V3.5C10.5 2.95 10.05 2.5 9.5 2.5H3.5C2.95 2.5 2.5 2.95 2.5 3.5V9.5C2.5 10.05 2.95 10.5 3.5 10.5H5.5"
                    stroke="currentColor"
                    stroke-width="1.5"
                    stroke-linecap="round"
                  />
                </svg>
                <svg
                  v-else
                  class="mg-icon"
                  viewBox="0 0 16 16"
                  fill="none"
                  aria-hidden="true"
                >
                  <path
                    d="M3.25 8.5L6.5 11.75L12.75 4.75"
                    stroke="currentColor"
                    stroke-width="1.75"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  />
                </svg>
                <span>{{ copiedWorkflow ? 'Copied' : currentWorkflow.copyLabel }}</span>
              </button>
            </div>
            <pre class="mg-code-pre"><code><template v-for="(line, idx) in currentWorkflow.lines" :key="idx"><span v-if="line.kind === 'comment'" class="tok-comment">{{ line.text }}
</span><span v-else-if="line.kind === 'cmd'" class="tok-cmd">{{ line.text }}
</span><span v-else-if="line.kind === 'accent'" class="tok-accent">{{ line.text }}
</span><span v-else-if="line.kind === 'out'" class="tok-out">{{ line.text }}
</span><span v-else>
</span></template></code></pre>
          </div>

          <div class="mg-workflow-notes">
            <div v-for="note in currentWorkflow.notes" :key="note.title" class="mg-note-item">
              <h3 class="mg-subhead">{{ note.title }}</h3>
              <p class="mg-body">{{ note.body }}</p>
            </div>

            <div class="mg-workflow-foot">
              <a :href="withBase(currentWorkflow.docPath)" class="mg-inline-link">
                {{ currentWorkflow.docLabel }}
                <svg class="mg-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path
                    d="M3.5 8H12.5M8.75 4.25L12.5 8L8.75 11.75"
                    stroke="currentColor"
                    stroke-width="1.65"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  />
                </svg>
              </a>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SECTION 4: MEASURED PERFORMANCE & RELAY SCALE -->
    <section class="mg-section mg-section-ruled">
      <div class="mg-container">
        <div class="mg-section-head">
          <div class="mg-section-head-copy">
            <h2 class="mg-section-title">Measured throughput and relay scale</h2>
            <p class="mg-body">
              Flamegraphs show ChaCha20-Poly1305 encryption uses roughly 1.1% CPU with AVX2
              libsodium. Performance work targets packet batching, UDP GRO, TUN GSO, and bounded
              relay budgets.
            </p>
          </div>
          <a
            href="https://github.com/igorls/meshguard/blob/main/PERFORMANCE.md"
            class="mg-inline-link"
            target="_blank"
            rel="noopener noreferrer"
          >
            Full methodology
            <svg class="mg-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path
                d="M4.5 11.5L11.5 4.5M6 4.5H11.5V10"
                stroke="currentColor"
                stroke-width="1.5"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </a>
        </div>

        <!-- Three ruled measurement bands (no boxed stat cards) -->
        <div class="mg-metrics-band">
          <div class="mg-metric-col">
            <div class="mg-metric-figure">3.94 Gbps</div>
            <div class="mg-metric-caption">
              Userspace Linux upload (3.93 Gbps download, 0.194 ms avg RTT across 8 encrypt
              workers on LXC veth).
            </div>
          </div>
          <div class="mg-metric-col">
            <div class="mg-metric-figure">10,000 clients</div>
            <div class="mg-metric-caption">
              Zero packet loss on an opaque relay with 3 s mobile pings and 5 active spoofers at
              0.32 CPU core and 13 MiB RSS.
            </div>
          </div>
          <div class="mg-metric-col">
            <div class="mg-metric-figure">2,000 browsers</div>
            <div class="mg-metric-caption">
              Concurrent WASM WebSocket sessions through @meshguard/gateway with zero loss and 7
              MiB relay memory.
            </div>
          </div>
        </div>

        <!-- Benchmark data table switcher -->
        <div class="mg-bench-header">
          <h3 class="mg-subhead">Verified load benchmarks (ReleaseSafe, loopback x86_64 Linux)</h3>
          <div class="mg-seg-group" role="tablist" aria-label="Benchmark datasets">
            <button
              type="button"
              role="tab"
              :aria-selected="activeBenchTab === 'relay'"
              class="mg-seg-btn"
              :class="{ 'is-active': activeBenchTab === 'relay' }"
              @click="activeBenchTab = 'relay'"
            >
              Relay forwarding
            </button>
            <button
              type="button"
              role="tab"
              :aria-selected="activeBenchTab === 'browser'"
              class="mg-seg-btn"
              :class="{ 'is-active': activeBenchTab === 'browser' }"
              @click="activeBenchTab = 'browser'"
            >
              Browser gateway
            </button>
          </div>
        </div>

        <div class="mg-table-scroll">
          <table v-if="activeBenchTab === 'relay'" class="mg-data-table">
            <thead>
              <tr>
                <th>Scenario</th>
                <th class="num">Clients</th>
                <th class="num">Offered</th>
                <th class="num">Loss</th>
                <th class="num">Latency p50 / p99</th>
                <th class="num">Relay CPU</th>
                <th class="num">Peak RSS</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in relayBenchRows" :key="`${row.scenario}-${row.clients}`">
                <td>{{ row.scenario }}</td>
                <td class="num mono">{{ row.clients }}</td>
                <td class="num mono">{{ row.offered }}</td>
                <td class="num mono">{{ row.loss }}</td>
                <td class="num mono">{{ row.latency }}</td>
                <td class="num mono">{{ row.cpu }}</td>
                <td class="num mono">{{ row.rss }}</td>
              </tr>
            </tbody>
          </table>

          <table v-else class="mg-data-table">
            <thead>
              <tr>
                <th>Sessions</th>
                <th>Ramp ready</th>
                <th class="num">Loss</th>
                <th class="num">Latency p50 / p99</th>
                <th class="num">Gateway CPU</th>
                <th class="num">Gateway RSS</th>
                <th class="num">Relay RSS</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in browserBenchRows" :key="row.sessions">
                <td>{{ row.sessions }}</td>
                <td class="mono">{{ row.ready }}</td>
                <td class="num mono">{{ row.loss }}</td>
                <td class="num mono">{{ row.latency }}</td>
                <td class="num mono">{{ row.gatewayCpu }}</td>
                <td class="num mono">{{ row.gatewayRss }}</td>
                <td class="num mono">{{ row.relayRss }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- SECTION 5: PLATFORM & EMBEDDING MATRIX -->
    <section class="mg-section mg-section-tinted">
      <div class="mg-container">
        <div class="mg-section-head">
          <div class="mg-section-head-copy">
            <h2 class="mg-section-title">One Zig core across servers, mobile, and browsers</h2>
            <p class="mg-body">
              Every v0.10.0 release builds standalone daemons, C-ABI libraries shipping meshguard.h,
              Apple Swift modules, and WebAssembly packages from the same Zig implementation.
            </p>
          </div>
          <a :href="withBase('/reference/modules')" class="mg-inline-link">
            Explore module map
            <svg class="mg-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path
                d="M3.5 8H12.5M8.75 4.25L12.5 8L8.75 11.75"
                stroke="currentColor"
                stroke-width="1.65"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </a>
        </div>

        <div class="mg-platform-list">
          <div v-for="p in platforms" :key="p.name" class="mg-platform-row">
            <div class="mg-platform-id">
              <span class="mg-platform-name">{{ p.name }}</span>
              <span class="mg-platform-arch">{{ p.arch }}</span>
            </div>
            <p class="mg-platform-desc">{{ p.runtime }}</p>
            <a :href="withBase(p.link)" class="mg-row-link">
              {{ p.linkText }}
              <svg class="mg-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M4.5 11.5L11.5 4.5M6 4.5H11.5V10"
                  stroke="currentColor"
                  stroke-width="1.5"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </a>
          </div>
        </div>
      </div>
    </section>

    <!-- SECTION 6: CLOSING CTA & STRUCTURED FOOTER -->
    <section class="mg-closing">
      <div class="mg-container mg-closing-inner">
        <div class="mg-closing-copy">
          <h2 class="mg-section-title">Deploy your first mesh in two minutes</h2>
          <p class="mg-body">
            Prebuilt binaries, C-ABI libraries, and browser packages ship on GitHub Releases with
            verified SHA-256 checksums.
          </p>
        </div>
        <div class="mg-closing-actions">
          <a :href="withBase('/guide/getting-started')" class="mg-btn-primary">
            Read Getting Started
            <svg class="mg-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path
                d="M3.5 8H12.5M8.75 4.25L12.5 8L8.75 11.75"
                stroke="currentColor"
                stroke-width="1.65"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </a>
          <div class="mg-closing-links">
            <a :href="withBase('/reference/cli')" class="mg-link-quiet">CLI Reference</a>
            <a :href="withBase('/reference/app-transfers')" class="mg-link-quiet">
              Verified Transfers
            </a>
            <a
              href="https://github.com/igorls/meshguard/releases/tag/v0.10.0"
              class="mg-link-quiet"
              target="_blank"
              rel="noopener noreferrer"
            >
              v0.10.0 Release Notes
            </a>
          </div>
        </div>
      </div>
    </section>

    <footer class="mg-footer">
      <div class="mg-container">
        <div class="mg-footer-grid">
          <div class="mg-footer-brand">
            <div class="mg-footer-wordmark">meshguard</div>
            <p class="mg-footer-blurb">
              Decentralized, serverless WireGuard-compatible mesh VPN daemon and embedding core
              written in Zig.
            </p>
          </div>

          <div class="mg-footer-col">
            <div class="mg-footer-heading">Guides</div>
            <ul>
              <li><a :href="withBase('/guide/getting-started')">Getting Started</a></li>
              <li><a :href="withBase('/guide/trust-model')">Trust Model</a></li>
              <li><a :href="withBase('/guide/configuration')">Configuration</a></li>
              <li><a :href="withBase('/guide/services')">Service Access Control</a></li>
              <li><a :href="withBase('/guide/browser')">Browser / Web</a></li>
            </ul>
          </div>

          <div class="mg-footer-col">
            <div class="mg-footer-heading">Architecture</div>
            <ul>
              <li><a :href="withBase('/concepts/architecture')">System Architecture</a></li>
              <li><a :href="withBase('/concepts/swim-discovery')">SWIM Discovery</a></li>
              <li><a :href="withBase('/concepts/nat-traversal')">NAT Traversal</a></li>
              <li><a :href="withBase('/concepts/wire-protocol')">Wire Protocol</a></li>
              <li><a :href="withBase('/concepts/security')">Security Model</a></li>
            </ul>
          </div>

          <div class="mg-footer-col">
            <div class="mg-footer-heading">Reference</div>
            <ul>
              <li><a :href="withBase('/reference/cli')">CLI Commands</a></li>
              <li><a :href="withBase('/reference/relay-forwarding')">Relay Forwarding</a></li>
              <li><a :href="withBase('/reference/app-channels')">Application Channels</a></li>
              <li><a :href="withBase('/reference/wasm-core')">Browser WASM Core</a></li>
              <li>
                <a
                  href="https://github.com/igorls/meshguard"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  GitHub Repository
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div class="mg-footer-legal">
          <p>
            Released under the
            <a
              href="https://github.com/igorls/meshguard/blob/main/LICENSE"
              target="_blank"
              rel="noopener noreferrer"
            >
              MIT License
            </a>
            · meshguard contributors
          </p>
          <p>
            WireGuard is a registered trademark of Jason A. Donenfeld. meshguard is an independent
            clean-room implementation of the WireGuard protocol.
          </p>
        </div>
      </div>
    </footer>
  </div>
</template>
