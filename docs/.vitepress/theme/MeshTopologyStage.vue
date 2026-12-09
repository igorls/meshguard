<script setup lang="ts">
import { computed, ref } from 'vue'

type ModeId = 'direct' | 'opaque' | 'browser'

interface TopologyNode {
  id: string
  name: string
  role: string
  addr: string
  detail: string
  tone: 'peer' | 'relay' | 'gateway' | 'seed'
}

interface TopologyScenario {
  id: ModeId
  label: string
  shortLabel: string
  summary: string
  wireTags: string
  cipherBoundary: string
  measuredNote: string
  nodes: {
    left: TopologyNode
    midTop?: TopologyNode
    midBottom?: TopologyNode
    right: TopologyNode
  }
  primaryLabel: string
  controlLabel: string
  steps: Array<{ hop: string; protocol: string; detail: string }>
}

const scenarios: TopologyScenario[] = [
  {
    id: 'direct',
    label: 'Direct P2P tunnel',
    shortLabel: 'Direct P2P',
    summary:
      'Peers behind cone NATs exchange endpoints over SWIM gossip, punch UDP holes together, and talk directly via WireGuard.',
    wireTags: 'SWIM 0x01 / 0x33 · Noise_IKpsk2 + ChaCha20',
    cipherBoundary: 'End-to-end encrypted between peer TUN interfaces. Seed never sees data packets.',
    measuredNote: '3.94 Gbps upload · 3.93 Gbps download · 0.194 ms RTT (8 workers, LXC veth)',
    nodes: {
      left: {
        id: 'validator-eu',
        name: 'validator-eu',
        role: 'Linux daemon (cone NAT)',
        addr: '10.99.18.4  /  fd99:6d67::1204',
        detail: 'Ed25519 + X25519 identity',
        tone: 'peer',
      },
      midTop: {
        id: 'seed-lon',
        name: 'seed-lon',
        role: 'SWIM rendezvous (gossip only)',
        addr: '203.0.113.10:51821',
        detail: 'Control plane only',
        tone: 'seed',
      },
      right: {
        id: 'edge-us',
        name: 'edge-us',
        role: 'macOS / Windows peer (cone NAT)',
        addr: '10.99.42.17  /  fd99:6d67::2a11',
        detail: 'Authorized key or org cert v2',
        tone: 'peer',
      },
    },
    primaryLabel: 'Direct UDP 51821 · Noise_IKpsk2 + ChaCha20-Poly1305',
    controlLabel: 'SWIM gossip + hole-punch coord (0x33 / 0x34)',
    steps: [
      {
        hop: 'validator-eu <-> seed-lon <-> edge-us',
        protocol: 'STUN + SWIM 0x33/0x34',
        detail: 'Discovers reflexive UDP endpoints and synchronizes punch timing.',
      },
      {
        hop: 'validator-eu <-> edge-us',
        protocol: 'WireGuard Noise_IKpsk2',
        detail: 'Establishes direct encrypted UDP tunnel; seed drops out of data path.',
      },
    ],
  },
  {
    id: 'opaque',
    label: 'Opaque relay',
    shortLabel: 'Opaque relay',
    summary:
      'Symmetric-NAT daemons and mobile FFI apps prove key possession to an opaque relay that forwards sealed frames with zero peer discovery.',
    wireTags: 'Noise proof · Sealed 0x50 & 0x31 ciphertext',
    cipherBoundary: 'Relay forwards ciphertext only and hides all other clients from membership.',
    measuredNote: '10,000 clients · 0% loss · 68 µs p50 · 0.32 CPU core · 13 MiB RSS',
    nodes: {
      left: {
        id: 'ios-app',
        name: 'ios-client',
        role: 'iOS / Android FFI (symmetric NAT)',
        addr: 'Org cert v2 · contacts only',
        detail: 'Re-proves endpoint via Noise',
        tone: 'peer',
      },
      midBottom: {
        id: 'relay-fra',
        name: 'relay-fra',
        role: 'meshguard up --opaque',
        addr: '198.51.100.24:51821',
        detail: 'Fail-closed trust + PPS budgets',
        tone: 'relay',
      },
      right: {
        id: 'office-win',
        name: 'workstation-win',
        role: 'Windows Wintun peer (symmetric NAT)',
        addr: '10.99.84.9  /  fd99:6d67::5409',
        detail: 'Verifies sender Ed25519 + AEAD',
        tone: 'peer',
      },
    },
    primaryLabel: 'Sealed 0x50 / 0x31 ciphertext (key-proven UDP)',
    controlLabel: 'Per-key budgets · zero client gossip',
    steps: [
      {
        hop: 'ios-client -> relay-fra',
        protocol: 'Noise proof + 0x50 sealed frame',
        detail: 'Client proves WG key possession at its NAT port; relay checks trust and budgets.',
      },
      {
        hop: 'relay-fra -> workstation-win',
        protocol: 'Blind ciphertext forward',
        detail: 'Relay forwards unmodified ciphertext without revealing other connected clients.',
      },
    ],
  },
  {
    id: 'browser',
    label: 'Browser WASM',
    shortLabel: 'Browser',
    summary:
      'Web apps generate keys and seal packets inside meshguard.wasm, bridging over challenge-signed WSS through the Bun gateway to native peers.',
    wireTags: 'meshguard.wasm · WSS pass · UDP relay',
    cipherBoundary: 'Private keys never leave browser memory; gateway and relay see ciphertext only.',
    measuredNote: '2,000 browser sessions · 0% loss · 1.2 ms p50 · 7 MiB relay RSS',
    nodes: {
      left: {
        id: 'browser-wasm',
        name: '@meshguard/web',
        role: 'Browser tab (meshguard.wasm)',
        addr: 'In-page Ed25519 + X25519',
        detail: 'Private key stays in browser',
        tone: 'peer',
      },
      midTop: {
        id: 'gateway-bun',
        name: '@meshguard/gateway',
        role: 'Bun WSS-to-UDP bridge',
        addr: 'WSS :443 -> loopback UDP',
        detail: 'Org pass auth · 1 UDP socket/tab',
        tone: 'gateway',
      },
      midBottom: {
        id: 'relay-core',
        name: 'native relay',
        role: 'meshguard up --opaque',
        addr: '127.0.0.1:51821',
        detail: 'Trusted handshake source',
        tone: 'relay',
      },
      right: {
        id: 'daemon-peer',
        name: 'native-peer',
        role: 'Daemon or mobile FFI app',
        addr: '10.99.189.145  /  0x50 channel',
        detail: 'Decrypts end-to-end payload',
        tone: 'peer',
      },
    },
    primaryLabel: 'WSS challenge-signed -> UDP 0x50 ciphertext -> E2E decrypt',
    controlLabel: 'Gateway verifies org pass; never holds session keys',
    steps: [
      {
        hop: '@meshguard/web -> @meshguard/gateway',
        protocol: 'WSS + org pass',
        detail: 'Browser seals 0x50 packet inside WASM and authenticates WebSocket session.',
      },
      {
        hop: '@meshguard/gateway -> native relay -> native-peer',
        protocol: 'UDP ciphertext bridge',
        detail: 'Gateway maps each session to a UDP socket; native peer decrypts end to end.',
      },
    ],
  },
]

const activeMode = ref<ModeId>('direct')

const current = computed(
  () => scenarios.find((s) => s.id === activeMode.value) ?? scenarios[0]
)
</script>

<template>
  <div class="topo-stage">
    <div class="topo-bar">
      <div class="topo-bar-title">
        <span class="topo-bar-name">Packet path inspector</span>
        <span class="topo-bar-wire">{{ current.wireTags }}</span>
      </div>

      <div class="topo-tabs" role="tablist" aria-label="MeshGuard routing scenarios">
        <button
          v-for="scenario in scenarios"
          :key="scenario.id"
          type="button"
          role="tab"
          :id="`topo-tab-${scenario.id}`"
          :aria-selected="activeMode === scenario.id"
          :aria-controls="`topo-panel-${scenario.id}`"
          class="topo-tab"
          :class="{ 'is-active': activeMode === scenario.id }"
          @click="activeMode = scenario.id"
        >
          <span class="topo-tab-full">{{ scenario.label }}</span>
          <span class="topo-tab-short">{{ scenario.shortLabel }}</span>
        </button>
      </div>
    </div>

    <div
      :id="`topo-panel-${current.id}`"
      role="tabpanel"
      :aria-labelledby="`topo-tab-${current.id}`"
      class="topo-canvas-wrap"
    >
      <!-- Desktop / tablet architectural SVG diagram -->
      <svg
        class="topo-svg"
        viewBox="0 0 920 286"
        fill="none"
        role="img"
        :aria-label="`${current.label}: ${current.summary}`"
      >
        <defs>
          <pattern id="mg-grid" width="32" height="32" patternUnits="userSpaceOnUse">
            <path
              d="M 32 0 L 0 0 0 32"
              stroke="var(--mg-grid-line)"
              stroke-width="1"
            />
          </pattern>
        </defs>

        <!-- Drafting coordinate grid -->
        <rect x="0" y="0" width="920" height="286" fill="url(#mg-grid)" />

        <!-- DIRECT P2P MODE -->
        <g v-if="activeMode === 'direct'">
          <!-- Control plane dashed arcs to seed -->
          <path
            d="M 248 156 C 290 156, 304 72, 344 72"
            class="edge-control"
          />
          <path
            d="M 576 72 C 616 72, 630 156, 672 156"
            class="edge-control"
          />
          <text x="460" y="132" text-anchor="middle" class="svg-edge-muted">
            SWIM 0x01 / hole-punch coord 0x33 · 0x34
          </text>

          <!-- Direct encrypted P2P WireGuard tunnel -->
          <path
            d="M 248 202 L 672 202"
            class="edge-tunnel-base"
          />
          <path
            d="M 248 202 L 672 202"
            class="edge-tunnel-flow"
          />
          <rect x="280" y="216" width="360" height="26" rx="4" class="svg-pill-bg" />
          <text x="460" y="233" text-anchor="middle" class="svg-edge-tunnel">
            Direct UDP 51821 · Noise_IKpsk2 + ChaCha20
          </text>

          <!-- Left peer node -->
          <g transform="translate(28, 122)">
            <rect width="220" height="114" rx="6" class="node-box node-peer" />
            <circle cx="18" cy="24" r="4.5" class="node-indicator-teal" />
            <text x="32" y="28" class="svg-node-name">validator-eu</text>
            <text x="16" y="50" class="svg-node-role">Linux daemon · cone NAT</text>
            <line x1="16" y1="64" x2="204" y2="64" class="node-divider" />
            <text x="16" y="83" class="svg-node-mono">10.99.18.4</text>
            <text x="16" y="100" class="svg-node-mono-muted">fd99:6d67::1204</text>
          </g>

          <!-- Seed node -->
          <g transform="translate(344, 18)">
            <rect width="232" height="90" rx="6" class="node-box node-muted" />
            <circle cx="18" cy="24" r="4" class="node-indicator-muted" />
            <text x="32" y="28" class="svg-node-name">seed-lon</text>
            <text x="16" y="50" class="svg-node-role">Gossip rendezvous only</text>
            <text x="16" y="73" class="svg-node-mono-muted">203.0.113.10:51821</text>
          </g>

          <!-- Right peer node -->
          <g transform="translate(672, 122)">
            <rect width="220" height="114" rx="6" class="node-box node-peer" />
            <circle cx="18" cy="24" r="4.5" class="node-indicator-teal" />
            <text x="32" y="28" class="svg-node-name">edge-us</text>
            <text x="16" y="50" class="svg-node-role">macOS / Windows · cone NAT</text>
            <line x1="16" y1="64" x2="204" y2="64" class="node-divider" />
            <text x="16" y="83" class="svg-node-mono">10.99.42.17</text>
            <text x="16" y="100" class="svg-node-mono-muted">fd99:6d67::2a11</text>
          </g>
        </g>

        <!-- OPAQUE RELAY MODE -->
        <g v-else-if="activeMode === 'opaque'">
          <!-- Symmetric NAT barrier markers -->
          <line x1="274" y1="42" x2="274" y2="232" class="nat-wall" />
          <text x="274" y="30" text-anchor="middle" class="svg-edge-muted">Symmetric NAT</text>
          <line x1="646" y1="42" x2="646" y2="232" class="nat-wall" />
          <text x="646" y="30" text-anchor="middle" class="svg-edge-muted">Symmetric NAT</text>

          <!-- Ciphertext relayed path -->
          <path d="M 248 142 L 340 142" class="edge-relay-base" />
          <path d="M 248 142 L 340 142" class="edge-relay-flow" />
          <path d="M 580 142 L 672 142" class="edge-relay-base" />
          <path d="M 580 142 L 672 142" class="edge-relay-flow" />

          <!-- End-to-end envelope bracket -->
          <path d="M 138 214 L 138 248 L 782 248 L 782 214" class="edge-e2e-bracket" />
          <rect x="284" y="234" width="352" height="26" rx="4" class="svg-pill-bg" />
          <text x="460" y="251" text-anchor="middle" class="svg-edge-tunnel">
            End-to-end sealed 0x50 / 0x31 ciphertext
          </text>

          <!-- Left mobile FFI peer -->
          <g transform="translate(28, 84)">
            <rect width="220" height="118" rx="6" class="node-box node-peer" />
            <circle cx="18" cy="24" r="4.5" class="node-indicator-teal" />
            <text x="32" y="28" class="svg-node-name">ios-client</text>
            <text x="16" y="50" class="svg-node-role">iOS / Android C-ABI FFI</text>
            <line x1="16" y1="66" x2="204" y2="66" class="node-divider" />
            <text x="16" y="85" class="svg-node-mono">Org cert v2 + contacts</text>
            <text x="16" y="102" class="svg-node-mono-muted">Proves WG key via Noise</text>
          </g>

          <!-- Center opaque relay -->
          <g transform="translate(340, 72)">
            <rect width="240" height="140" rx="6" class="node-box node-relay" />
            <circle cx="18" cy="24" r="4.5" class="node-indicator-copper" />
            <text x="32" y="28" class="svg-node-name">relay-fra</text>
            <text x="16" y="50" class="svg-node-role">meshguard up --opaque</text>
            <line x1="16" y1="66" x2="224" y2="66" class="node-divider" />
            <text x="16" y="85" class="svg-node-mono">Zero peer enumeration</text>
            <text x="16" y="103" class="svg-node-mono-muted">Per-key PPS / KiB budgets</text>
            <text x="16" y="121" class="svg-node-mono-copper">No plaintext · 13 MiB RSS</text>
          </g>

          <!-- Right peer -->
          <g transform="translate(672, 84)">
            <rect width="220" height="118" rx="6" class="node-box node-peer" />
            <circle cx="18" cy="24" r="4.5" class="node-indicator-teal" />
            <text x="32" y="28" class="svg-node-name">workstation-win</text>
            <text x="16" y="50" class="svg-node-role">Windows Wintun daemon</text>
            <line x1="16" y1="66" x2="204" y2="66" class="node-divider" />
            <text x="16" y="85" class="svg-node-mono">10.99.84.9</text>
            <text x="16" y="102" class="svg-node-mono-muted">AEAD verifies sender key</text>
          </g>
        </g>

        <!-- BROWSER WASM MODE -->
        <g v-else>
          <!-- Hop 1: Browser -> Gateway (WSS) -->
          <path d="M 212 134 L 252 134" class="edge-relay-base" />
          <path d="M 212 134 L 252 134" class="edge-relay-flow" />
          <text x="232" y="120" text-anchor="middle" class="svg-edge-muted">WSS</text>

          <!-- Hop 2: Gateway -> Native Relay (Loopback UDP) -->
          <path d="M 438 134 L 478 134" class="edge-relay-base" />
          <path d="M 438 134 L 478 134" class="edge-relay-flow" />
          <text x="458" y="120" text-anchor="middle" class="svg-edge-muted">UDP</text>

          <!-- Hop 3: Native Relay -> Native Peer -->
          <path d="M 672 134 L 712 134" class="edge-tunnel-base" />
          <path d="M 672 134 L 712 134" class="edge-tunnel-flow" />
          <text x="692" y="120" text-anchor="middle" class="svg-edge-muted">0x50</text>

          <!-- End-to-end boundary -->
          <path d="M 115 208 L 115 246 L 807 246 L 807 208" class="edge-e2e-bracket" />
          <rect x="248" y="232" width="424" height="26" rx="4" class="svg-pill-bg" />
          <text x="460" y="249" text-anchor="middle" class="svg-edge-tunnel">
            Private keys never leave browser · E2E ciphertext
          </text>

          <!-- Node 1: Browser WASM -->
          <g transform="translate(18, 74)">
            <rect width="194" height="122" rx="6" class="node-box node-peer" />
            <circle cx="16" cy="24" r="4.5" class="node-indicator-teal" />
            <text x="29" y="28" class="svg-node-name">@meshguard/web</text>
            <text x="14" y="50" class="svg-node-role">meshguard.wasm in page</text>
            <line x1="14" y1="66" x2="180" y2="66" class="node-divider" />
            <text x="14" y="86" class="svg-node-mono">Ed25519 + X25519</text>
            <text x="14" y="104" class="svg-node-mono-muted">Seals 0x50 packets</text>
          </g>

          <!-- Node 2: Gateway -->
          <g transform="translate(252, 74)">
            <rect width="186" height="122" rx="6" class="node-box node-relay" />
            <circle cx="16" cy="24" r="4.5" class="node-indicator-copper" />
            <text x="29" y="28" class="svg-node-name">gateway</text>
            <text x="14" y="50" class="svg-node-role">Bun WSS-to-UDP bridge</text>
            <line x1="14" y1="66" x2="172" y2="66" class="node-divider" />
            <text x="14" y="86" class="svg-node-mono">Verifies org pass</text>
            <text x="14" y="104" class="svg-node-mono-muted">1 UDP socket / session</text>
          </g>

          <!-- Node 3: Native Relay -->
          <g transform="translate(478, 74)">
            <rect width="194" height="122" rx="6" class="node-box node-muted" />
            <circle cx="16" cy="24" r="4" class="node-indicator-muted" />
            <text x="29" y="28" class="svg-node-name">native relay</text>
            <text x="14" y="50" class="svg-node-role">meshguard up --opaque</text>
            <line x1="14" y1="66" x2="180" y2="66" class="node-divider" />
            <text x="14" y="86" class="svg-node-mono">Routes by pubkey</text>
            <text x="14" y="104" class="svg-node-mono-muted">Ciphertext only</text>
          </g>

          <!-- Node 4: Native Peer -->
          <g transform="translate(712, 74)">
            <rect width="190" height="122" rx="6" class="node-box node-peer" />
            <circle cx="16" cy="24" r="4.5" class="node-indicator-teal" />
            <text x="29" y="28" class="svg-node-name">native-peer</text>
            <text x="14" y="50" class="svg-node-role">Daemon or mobile FFI</text>
            <line x1="14" y1="66" x2="176" y2="66" class="node-divider" />
            <text x="14" y="86" class="svg-node-mono">10.99.189.145</text>
            <text x="14" y="104" class="svg-node-mono-muted">Decrypts payload</text>
          </g>
        </g>
      </svg>

      <!-- Mobile-first crisp vertical flow (shown <= 720px so text never scales tiny) -->
      <div class="topo-mobile-flow">
        <div
          v-for="(step, idx) in current.steps"
          :key="idx"
          class="topo-mobile-step"
        >
          <div class="topo-mobile-head">
            <span class="topo-mobile-hop">{{ step.hop }}</span>
            <span class="topo-mobile-proto">{{ step.protocol }}</span>
          </div>
          <p class="topo-mobile-detail">{{ step.detail }}</p>
        </div>
      </div>
    </div>

    <div class="topo-footer">
      <div class="topo-footer-item">
        <span class="topo-footer-key">Security boundary</span>
        <span class="topo-footer-val">{{ current.cipherBoundary }}</span>
      </div>
      <div class="topo-footer-item">
        <span class="topo-footer-key">Measured baseline</span>
        <span class="topo-footer-val topo-mono">{{ current.measuredNote }}</span>
      </div>
    </div>
  </div>
</template>
