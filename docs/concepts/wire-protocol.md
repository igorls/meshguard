# Wire Protocol

All meshguard gossip traffic uses a **binary wire protocol** on a single UDP port (default `51821`). Messages are serialized with a minimal type-tag-delimited codec.

## Message Format

Packets are classified by their **first 4 bytes** (little-endian u32):

- **WireGuard**: Types 1, 2, 3, 4 (little-endian u32: `0x01..0x04` followed by 3 zero bytes).
- **STUN**: RFC 5389 magic cookie (`0x2112A442`) at bytes 4-7 (first byte in `0x00..0x3F`).
- **SWIM / Protocol Codec**: Disjoint 1-byte tags (`0x31`–`0x62`), so no SWIM message can ever collide with WireGuard or STUN regardless of sender public key bytes.

SWIM and protocol codec messages use a **1-byte type tag**:

```
[1B type][payload...]
```

## SWIM / Protocol Codec Tags

The 1-byte tags below are handled after packet classification has ruled out
WireGuard and STUN. SWIM and hole-punch messages use `protocol/codec.zig`;
`RelayData` uses the ciphertext-only helpers in `nat/relay.zig`.

| Tag    | Name              | Category  | Direction       |
| ------ | ----------------- | --------- | --------------- |
| `0x31` | RelayData         | NAT       | A → Relay → B   |
| `0x33` | HolepunchRequest  | NAT       | A → Rendezvous  |
| `0x34` | HolepunchResponse | NAT       | B → Rendezvous  |
| `0x41` | OrgAliasAnnounce  | Org Trust | Gossip          |
| `0x42` | OrgCertRevoke     | Org Trust | Gossip          |
| `0x43` | OrgTrustVouch     | Org Trust | Gossip          |
| `0x60` | Ping              | SWIM      | A → B           |
| `0x61` | PingReq           | SWIM      | A → C (probe B) |
| `0x62` | Ack               | SWIM      | B → A           |

`messages.zig` reserves additional enum values for future protocol messages.
WireGuard handshake, cookie, and transport packets are classified by their
4-byte WireGuard type (`1`-`4`), not by this 1-byte table. The FFI app-message
path uses `0x50` and relay delivery status uses `0x51` outside this codec.

## Ping

```
[0x60][1B version=1][32B sender_pubkey][8B seq (LE)][8B incarnation (LE)][1B gossip_count][N × gossip_entry][TLV extensions...]
```

Minimum size: **51 bytes** (no gossip, no extensions). Decoders reject any `version != 1`.

## Ack

```
[0x62][1B version=1][32B sender_pubkey][8B seq (LE)][8B incarnation (LE)][1B gossip_count][N × gossip_entry][TLV extensions...]
```

Same format as Ping. The `seq` echoes the Ping's sequence number. Decoders reject any `version != 1`.

## PingReq

```
[0x61][1B version=1][32B sender_pubkey][32B target_pubkey][8B seq (LE)]
```

Fixed size: **74 bytes**. Asks the recipient to probe `target_pubkey` on behalf of the sender. Decoders reject any `version != 1`.

## GossipEntry

Piggybacked on Ping and Ack messages:

```
[32B subject_pubkey]
[1B event]               # join=0, alive=1, suspect=2, dead=3, leave=4
[8B lamport (LE)]
[1B has_endpoint][1B family][16B addr][2B port (LE)]
[1B has_wg_pubkey][32B wg_pubkey]
[1B has_public_endpoint][1B family][16B addr][2B port (LE)]
[1B nat_type]            # public=0, cone=1, symmetric=2, unknown=3
```

Fixed size: **115 bytes** per entry. Up to 8 entries are decoded per message.

## Ping/Ack extensions (TLV trailer)

Optional extensions follow the last gossip entry as zero or more length-prefixed
TLV records in any order:

```
[1B tlv_type][2B tlv_len (LE)][tlv_len bytes value]
```

Defined extension types (`SwimExtType`):

```
[0x01][u16 LE 186 or 314][NodeCertificate]          org certificate (v1 186B zero-padded to 314B on decode, or v2 314B)
[0x02][u16 LE 96][32B wg_pubkey][64B Ed25519 sig]   signed WireGuard binding
```

Because every extension carries an explicit 16-bit length, v1 (186B) and v2 (314B)
certificates can appear alongside `wg_binding` in any order, and unknown future
TLV types are skipped cleanly by advancing `tlv_len` bytes. Truncated TLV headers
or payloads, or malformed lengths on known tags, are rejected.

The binding is the sender's own signature over its WireGuard key:

```
Ed25519.sign("meshguard-wg-binding-v1\0" || sender_pubkey || wg_pubkey)
```

Gossip carries WireGuard keys for third parties without any signature, so a
key learned that way could belong to anyone. A receiver that gets a valid
binding from the key's owner adopts that key in place of a gossip-learned one;
a key bound by a trusted v2 certificate still takes precedence, and gossip
never replaces a signed key. Mobile clients use a pinned relay's WireGuard key
only when the relay signed it or it is the X25519 form of the relay's identity
(daemon keys are derived that way).

Encoders keep a Ping/Ack within **1200 bytes** (below the 1280-byte IPv6
minimum MTU once IP and UDP headers are added) by sending fewer gossip
entries next to the extensions: 8 with none or only a binding, 7 with only a
certificate, 6 with both.

## Delivery status (0x51)

A relay that does not forward a sealed `0x50` frame may answer its sender:

```
[0x51][32B destination][12B nonce of the dropped frame][1B code][1B reserved]   47 bytes
```

Codes: `1` offline (destination not reachable here), `2` destination not
admitted, `3` sender rate limited, `4` handshake again (the sender's endpoint is
not proven for its key), `5` sender not admitted, `6` relay overloaded. A
status goes only to the frame's source address and is never larger than the
frame. Clients should accept statuses only from their relay's endpoint and only
for a frame they recently sent (matching destination and nonce).

## HandshakeInitiation (Type 1)

Standard Noise_IKpsk2 initiation message.

```
[4B type (1)][4B sender_index]
[32B unencrypted_ephemeral]
[48B encrypted_static + auth]
[28B encrypted_timestamp + auth]
[16B mac1]
[16B mac2]
```

Total: **148 bytes**.

## HandshakeResponse (Type 2)

Standard Noise_IKpsk2 response message.

```
[4B type (2)][4B sender_index][4B receiver_index]
[32B unencrypted_ephemeral]
[16B encrypted_nothing + auth]
[16B mac1]
[16B mac2]
```

Total: **92 bytes**.

## RelayData

Opaque relay frame for WireGuard/Noise packets when direct and punched paths are
unavailable. The relay routes by identity metadata and forwards the payload
unchanged; it is not a WireGuard peer for the relayed tunnel.

```
[0x31][32B sender_pubkey][32B target_pubkey][2B payload_len (BE)][N WireGuard packet bytes]
```

The payload must be shaped like WireGuard message type `1`, `2`, `3`, or `4`
using the standard little-endian WireGuard type field. Non-WireGuard payloads
are rejected by the relay frame decoder.

## HolepunchRequest

```
[0x33][32B sender_pubkey][32B target_pubkey][20B public_endpoint][16B token]
```

Total: **101 bytes**.

## HolepunchResponse

```
[0x34][32B sender_pubkey][20B public_endpoint][16B token_echo]
```

Total: **69 bytes**.

## HolepunchProbe

Raw probe packet, not decoded by `protocol/codec.zig`:

```
["MGHP"][16B punch token]
```

The token is the same identity/session-bound nonce from the corresponding
HolepunchRequest/HolepunchResponse exchange.

## OrgAliasAnnounce

Propagated via gossip to claim a human-readable `*.name.mesh` domain for an org.

```
[0x41][32B org_pubkey][32B alias (null-padded)][8B lamport (LE)][64B signature]
```

Total: **137 bytes**. Conflicts resolved by Lamport timestamp (earliest wins).
Signature covers `"meshguard-org-alias-v1\0" ‖ alias(32) ‖ lamport(8 LE)` (63 bytes).

## OrgCertRevoke

Broadcast to invalidate a node certificate.

```
[0x42][32B org_pubkey][32B node_pubkey][1B reason][8B lamport (LE)][64B signature]
```

Total: **138 bytes**. Reason codes: `0`=unspecified, `1`=key_compromised, `2`=admin_removed.
Signature covers `"meshguard-org-revoke-v1\0" ‖ node_pubkey(32) ‖ reason(1) ‖ lamport(8 LE)` (65 bytes).

## OrgTrustVouch

Propagated via gossip. Org admin vouches for an external standalone node — all nodes trusting the org auto-accept the vouched peer.

```
[0x43][32B org_pubkey][32B vouched_pubkey][8B lamport (LE)][64B signature]
```

Total: **137 bytes**. Signature covers `"meshguard-org-vouch-v1\0" ‖ vouched_pubkey(32) ‖ lamport(8 LE)` (63 bytes). Revocable via OrgCertRevoke.

## FFI AppMessage

The FFI application-message path uses `0x50` for end-to-end encrypted
application-level messages. This is documented here because it shares the UDP
port, but it is not decoded by `protocol/codec.zig`.

```
[0x50][32B dest_pubkey][32B sender_pubkey][12B nonce][N ciphertext][16B tag]
```

Minimum size: **93 bytes** (empty payload). Maximum **plaintext**: 1024 bytes.

- **Key derivation**: X25519(sender_private, dest_wg_pubkey) → HKDF("meshguard-app-v1") → symmetric key
- **AD**: sender's Ed25519 public key
- **Routing**: intermediate peers forward the entire packet as-is (encrypted, opaque) to the destination by pubkey lookup
- **Delivery**: when `dest_pubkey` matches our own, the message is decrypted and delivered via callback
- **Optional application framing**: decrypted plaintext that starts with `MGAPP1 `
  is demuxed onto an isolated per-channel queue (`APPSEND`/`APPRECV`). Unframed
  plaintext stays on the legacy `SEND`/`RECV` queue. See
  [Application messaging channels](../reference/app-channels.md).

## Endpoint Encoding

All protocol-codec endpoints are fixed-width and can carry IPv4 or IPv6:

```
[1B present][1B family][16B addr][2B port (LE)]
```

- `present=0` = absent; remaining bytes are zero
- `family=4` = IPv4 stored in the first 4 bytes of the 16-byte address field
- `family=6` = IPv6 stored in all 16 address bytes

## Byte Order

Protocol-codec integers use **little-endian** encoding. WireGuard packets follow
the WireGuard wire format, and STUN packets follow RFC 5389.
