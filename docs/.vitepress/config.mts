import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'meshguard',
  description: 'Decentralized, serverless WireGuard mesh VPN daemon written in Zig',
  base: '/meshguard/',
  appearance: 'dark',
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/meshguard/favicon.svg' }],
    ['meta', { name: 'theme-color', content: '#0B0F14', media: '(prefers-color-scheme: dark)' }],
    ['meta', { name: 'theme-color', content: '#F4F6F8', media: '(prefers-color-scheme: light)' }],
    ['link', { rel: 'preconnect', href: 'https://fonts.googleapis.com' }],
    ['link', { rel: 'preconnect', href: 'https://fonts.gstatic.com', crossorigin: '' }],
    [
      'link',
      {
        rel: 'stylesheet',
        href: 'https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Schibsted+Grotesk:wght@400;500;600;700;800&display=swap',
      },
    ],
  ],
  themeConfig: {
    logo: {
      light: '/logo-light.svg',
      dark: '/logo-dark.svg',
      alt: 'meshguard emblem',
    },
    siteTitle: 'meshguard',

    nav: [
      { text: 'Guide', link: '/guide/getting-started' },
      { text: 'Concepts', link: '/concepts/architecture' },
      { text: 'Reference', link: '/reference/cli' },
      { text: 'v0.10.0', link: 'https://github.com/igorls/meshguard/releases/tag/v0.10.0' },
    ],

    sidebar: [
      {
        text: 'Guide',
        items: [
          { text: 'Getting Started', link: '/guide/getting-started' },
          { text: 'Trust Model', link: '/guide/trust-model' },
          { text: 'Configuration', link: '/guide/configuration' },
          { text: 'Service Access Control', link: '/guide/services' },
          { text: 'Windows', link: '/guide/windows-support' },
          { text: 'macOS', link: '/guide/macos-support' },
          { text: 'FreeBSD', link: '/guide/freebsd-support' },
          { text: 'Linux / FreeBSD Embedding', link: '/guide/linux-embedding' },
          { text: 'Android / Mobile', link: '/guide/android-embedding' },
          { text: 'iOS / Apple Embedding', link: '/guide/ios-embedding' },
          { text: 'Browser / Web', link: '/guide/browser' },
        ],
      },
      {
        text: 'Concepts',
        items: [
          { text: 'Architecture', link: '/concepts/architecture' },
          { text: 'Identity & Mesh IPs', link: '/concepts/identity-and-trust' },
          { text: 'SWIM Discovery', link: '/concepts/swim-discovery' },
          { text: 'WireGuard Integration', link: '/concepts/wireguard-integration' },
          { text: 'NAT Traversal', link: '/concepts/nat-traversal' },
          { text: 'Wire Protocol', link: '/concepts/wire-protocol' },
          { text: 'Security Model', link: '/concepts/security' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'CLI Commands', link: '/reference/cli' },
          { text: 'Module Map', link: '/reference/modules' },
          { text: 'Application Channels', link: '/reference/app-channels' },
          { text: 'Application Transfers', link: '/reference/app-transfers' },
          { text: 'Relay Forwarding', link: '/reference/relay-forwarding' },
          { text: 'Mobile FFI Relay Routing', link: '/reference/mobile-app-relay' },
          { text: 'Browser WASM Core', link: '/reference/wasm-core' },
          { text: 'Browser Relay', link: '/reference/browser-relay' },
        ],
      },
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/igorls/meshguard' },
    ],

    footer: {
      message: 'Released under the MIT License.',
      copyright: 'meshguard contributors',
    },

    search: {
      provider: 'local',
    },

    outline: 'deep',
  },
})
