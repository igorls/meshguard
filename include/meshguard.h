#ifndef MESHGUARD_H
#define MESHGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * MeshGuard v1.0 frozen C-ABI (version 2).
 *
 * Verify compatibility after loading a dynamic library:
 *   if (meshguard_abi_version() != MESHGUARD_ABI_VERSION) { ... }
 */
#define MESHGUARD_ABI_VERSION 2u

/* Fixed buffer sizes for v1.0 C-ABI outputs. */
#define MESHGUARD_PUBKEY_SIZE 32u
#define MESHGUARD_PUBKEY_B64_SIZE 45u
#define MESHGUARD_SEED_SIZE 32u
#define MESHGUARD_NONCE_SIZE 12u
#define MESHGUARD_MAX_APP_PAYLOAD 1024u
#define MESHGUARD_MAX_TUNNEL_PAYLOAD 1396u
#define MESHGUARD_TUNNEL_RECV_BUF_SIZE 1500u
#define MESHGUARD_PEER_INFO_SIZE 48u
#define MESHGUARD_DEBUG_INFO_SIZE 32u
#define MESHGUARD_ROUTE_STATS_SIZE 32u

/* Common negative error codes shared across v1.0 C-ABI exports. */
#define MESHGUARD_ERR_NULL_ARG (-1)
#define MESHGUARD_ERR_INVALID_STATE (-2)
#define MESHGUARD_ERR_INVALID_ARG (-3)
#define MESHGUARD_ERR_BUFFER_TOO_SMALL (-12)

/* Opaque, owned context. Destroy exactly once after all host work stops. */
typedef struct MeshguardContext meshguard_context;

/*
 * Host contract: use one serial host queue per context and one consumer per
 * receive queue. Serialize all calls with join/leave/switch/destroy. Configure
 * callbacks while stopped. Network callbacks run on the internal event loop;
 * undeliverable callbacks run synchronously inside send/send_ex. Callback
 * pointers are borrowed until the callback returns. Do not call lifecycle
 * functions from a callback or synchronously wait for the host queue there.
 *
 * Every export validates NULL pointer arguments and returns an error code
 * (-1 / 0 / false / no-op) cleanly rather than dereferencing NULL.
 * All fixed-size binary info outputs are zero-initialized before writing, and
 * all multi-byte integers in binary info outputs are little-endian.
 */
typedef void (*meshguard_message_callback)(const uint8_t *data, size_t data_len,
                                           const uint8_t *sender_pubkey);
/* event_type: 1 joined, 2 left/dead; peer_pubkey: 32 bytes. */
typedef void (*meshguard_peer_event_callback)(uint8_t event_type,
                                              const uint8_t *peer_pubkey);
typedef void (*meshguard_undeliverable_callback)(const uint8_t *destination,
                                                 const uint8_t *data,
                                                 uint32_t data_len,
                                                 int32_t error_code);
/* destination: 32 bytes; nonce: 12 bytes; code: relay rejection/retry reason. */
typedef void (*meshguard_delivery_status_callback)(const uint8_t *destination,
                                                   const uint8_t *nonce,
                                                   uint8_t code);

/* Returns MESHGUARD_ABI_VERSION (2). */
uint32_t meshguard_abi_version(void);

/* Lifecycle: seed is 32 bytes or NULL to generate; port 0 is ephemeral. */
meshguard_context *meshguard_init(const uint8_t *identity_seed, uint16_t listen_port);
meshguard_context *meshguard_init_ipv6(const uint8_t *identity_seed, uint16_t listen_port);
/* bind_ip is a required 4-byte IPv4 address; NULL returns NULL. */
meshguard_context *meshguard_init_bind(const uint8_t *identity_seed,
                                       uint16_t listen_port, const uint8_t *bind_ip);
void meshguard_destroy(meshguard_context *ctx);

/*
 * Identity outputs: zero-initialized before writing.
 * Returns 0 on success, -1 on NULL argument, -12 if out_cap is too small.
 * Required capacities: 32 bytes for pubkey/wg_pubkey/seed, 45 bytes for
 * NUL-terminated base64 pubkey.
 */
int32_t meshguard_get_pubkey(meshguard_context *ctx, uint8_t *out, uint32_t out_cap);
int32_t meshguard_get_wg_pubkey(meshguard_context *ctx, uint8_t *out, uint32_t out_cap);
int32_t meshguard_get_pubkey_b64(meshguard_context *ctx, uint8_t *out, uint32_t out_cap);
/* Secret: persist the 32-byte seed in secure storage. */
int32_t meshguard_get_seed(meshguard_context *ctx, uint8_t *out, uint32_t out_cap);

/* Join returns 0 when the event loop starts, not proof of peer connectivity. */
/* seed_ip: 4 bytes for IPv4, 16 bytes for IPv6; seed_port 0 uses 51821. */
int32_t meshguard_join(meshguard_context *ctx, const uint8_t *seed_ip, uint16_t seed_port);
int32_t meshguard_join_ipv6(meshguard_context *ctx, const uint8_t *seed_ip,
                            uint16_t seed_port);
/* host_str is a NUL-terminated UTF-8 hostname:port; resolves a DNS A record. */
int32_t meshguard_join_host(meshguard_context *ctx, const uint8_t *host_str);
int32_t meshguard_join_lan(meshguard_context *ctx);
void meshguard_leave(meshguard_context *ctx);
/* IPv4 relay switch preserves identity, contacts, trust policy, cert and settings. */
int32_t meshguard_switch_relay(meshguard_context *ctx, const uint8_t *relay_pubkey,
                               bool force, const uint8_t *seed_ip, uint16_t seed_port);

/* Configure while stopped. relay_pubkey: 32 bytes or NULL when force is false. */
int32_t meshguard_set_app_relay(meshguard_context *ctx, const uint8_t *relay_pubkey,
                                bool force);
/* Certificate: 186-byte v1 or 314-byte v2, valid for this identity. */
int32_t meshguard_set_org_cert(meshguard_context *ctx, const uint8_t *cert, uint32_t len);
int32_t meshguard_clear_org_cert(meshguard_context *ctx);

/*
 * Trust enforcement (persists across leave/switch; may be updated while stopped
 * or running, with live changes applied on the event loop).
 * Default is open (enforce = false). When enabled, only peers whose 32-byte
 * Ed25519 key is authorized or that present a valid certificate from a trusted
 * org are admitted. meshguard_clear_trust removes all authorized keys and
 * trusted orgs while preserving the current enforce setting (fail-closed).
 * Returns 0 on success, -1 on NULL arg, -3 on invalid Ed25519 key, -5 if full.
 */
int32_t meshguard_set_enforce_trust(meshguard_context *ctx, bool enforce);
bool meshguard_is_trust_enforced(meshguard_context *ctx);
int32_t meshguard_add_authorized_key(meshguard_context *ctx, const uint8_t *pubkey);
int32_t meshguard_add_trusted_org(meshguard_context *ctx, const uint8_t *org_pubkey);
int32_t meshguard_clear_trust(meshguard_context *ctx);

/* Contacts: each identity and WireGuard public key is 32 bytes. */
int32_t meshguard_add_contact(meshguard_context *ctx, const uint8_t *ed25519,
                              const uint8_t *wg);
int32_t meshguard_remove_contact(meshguard_context *ctx, const uint8_t *ed25519);
void meshguard_clear_contacts(meshguard_context *ctx);
uint32_t meshguard_contact_count(meshguard_context *ctx);
void meshguard_set_contacts_only(meshguard_context *ctx, bool enabled);

/* Messaging: peer_pubkey is 32 bytes; payload is at most 1024 bytes. */
/* Return 0 means a socket send succeeded; recipient delivery needs a host ACK. */
int32_t meshguard_send(meshguard_context *ctx, const uint8_t *peer_pubkey,
                       const uint8_t *data, uint32_t len);
/* out_nonce must hold 12 bytes (non-NULL); written only on success. */
int32_t meshguard_send_ex(meshguard_context *ctx, const uint8_t *peer_pubkey,
                          const uint8_t *data, uint32_t len, uint8_t *out_nonce);
/*
 * Poll the 64-slot application-message inbox.
 * out_data holds out_cap bytes (up to MESHGUARD_MAX_APP_PAYLOAD = 1024 bytes);
 * out_sender holds 32 bytes.
 * Returns:
 *    0  message received (*out_len written)
 *    1  inbox empty
 *   -1  NULL argument
 *  -12  out_cap < message length (message stays queued; *out_len set to required size)
 */
int32_t meshguard_recv(meshguard_context *ctx, uint8_t *out_data, uint32_t out_cap,
                       uint32_t *out_len, uint8_t *out_sender);
/*
 * Register a push callback for incoming application messages (NULL clears it).
 * Runs on the event-loop thread independently of the 64-slot poll inbox:
 * callback-only hosts do not need to drain meshguard_recv and will continue
 * receiving messages past 64 deliveries with duplicate suppression intact.
 * Messages are also enqueued into meshguard_recv whenever inbox space permits.
 */
void meshguard_set_on_message(meshguard_context *ctx, meshguard_message_callback cb);
void meshguard_set_on_peer_event(meshguard_context *ctx, meshguard_peer_event_callback cb);
void meshguard_set_on_undeliverable(meshguard_context *ctx,
                                    meshguard_undeliverable_callback cb);
void meshguard_set_on_delivery_status(meshguard_context *ctx,
                                      meshguard_delivery_status_callback cb);
/* out_destination >= 32, out_nonce >= 12, out_code >= 1 byte.
 * 0 received, 1 empty, -1 error. Codes: 1 offline, 2 destination not admitted,
 * 3 rate limited, 4 handshake again, 5 sender not admitted, 6 overloaded.
 */
int32_t meshguard_recv_delivery_status(meshguard_context *ctx, uint8_t *out_destination,
                                       uint8_t *out_nonce, uint8_t *out_code);

/* keepalive: 1000..600000 ms; 0 uses the join default on the next join.
 * Setting keepalive to 0 while running retains the last applied interval.
 * proof: 5000..3600000 ms; 0 restores its 15000 ms default.
 */
int32_t meshguard_set_keepalive_interval(meshguard_context *ctx, uint32_t ms);
int32_t meshguard_set_relay_proof_interval(meshguard_context *ctx, uint32_t ms);
void meshguard_suspend(meshguard_context *ctx);
void meshguard_resume(meshguard_context *ctx);
bool meshguard_is_suspended(meshguard_context *ctx);
bool meshguard_is_running(meshguard_context *ctx);
/* Unix epoch milliseconds of the last received packet (active and suspended), or 0. */
uint64_t meshguard_last_recv_time(meshguard_context *ctx);
uint16_t meshguard_get_bound_port(meshguard_context *ctx);
uint32_t meshguard_peer_count(meshguard_context *ctx);
/* out_pubkeys must hold max_peers * 32 bytes; returns the count written. */
uint32_t meshguard_get_peers(meshguard_context *ctx, uint8_t *out_pubkeys,
                             uint32_t max_peers);
/*
 * Write a 48-byte zero-initialized peer record (all multi-byte integers LE):
 *   [0..4)   gossip endpoint IPv4 (4 raw octets, 0.0.0.0 if absent)
 *   [4..6)   gossip port (uint16_t little-endian)
 *   [6..10)  mesh IPv4 (4 raw octets)
 *   [10]     state (0=alive, 1=suspected, 2=dead, 3=left)
 *   [11]     has_wg_pubkey (0/1)
 *   [12..44) wg_pubkey (32 bytes, zeroed if has_wg_pubkey == 0)
 *   [44]     connection heuristic (0=direct, 1=relayed, 2=unknown)
 *   [45]     nat_type (0=unknown, 1=public, 2=cone, 3=symmetric)
 *   [46]     is_relay_capable (0/1)
 *   [47]     reserved (always 0)
 * Returns 0 on success, -1 on NULL arg or peer not found, -12 if out_cap < 48.
 */
int32_t meshguard_get_peer_info(meshguard_context *ctx, const uint8_t *peer_pubkey,
                                uint8_t *out_info, uint32_t out_cap);
/*
 * Write a 32-byte zero-initialized diagnostic record (all multi-byte integers LE):
 *   [0..2)   bound_port (uint16_t LE)
 *   [2..4)   total_peers (uint16_t LE)
 *   [4..6)   alive_peers (uint16_t LE)
 *   [6]      is_running (0/1)
 *   [7]      has_swim (0/1)
 *   [8..10)  swim_gossip_port (uint16_t LE)
 *   [10..14) membership_size (uint32_t LE)
 *   [14..18) pkts_sent (uint32_t LE)
 *   [18..22) pkts_recv (uint32_t LE)
 *   [22..26) raw_recv (uint32_t LE)
 *   [26..30) tick_count (uint32_t LE)
 *   [30..32) reserved (always 0)
 * Returns 0 on success, -1 on NULL argument, -12 if out_cap < 32.
 */
int32_t meshguard_debug_info(meshguard_context *ctx, uint8_t *out, uint32_t out_cap);
/*
 * Write 32 bytes (zero-initialized): four little-endian uint64_t counters:
 *   [0..8)   direct socket sends
 *   [8..16)  relay socket sends
 *   [16..24) failed routes
 *   [24..32) authenticated duplicate drops
 * Returns 0 on success, -1 on NULL argument, -12 if out_cap < 32.
 */
int32_t meshguard_app_route_stats(meshguard_context *ctx, uint8_t *out, uint32_t out_cap);

/* WireGuard userspace data tunnels; no operating-system TUN interface. */
int32_t meshguard_tunnel_open(meshguard_context *ctx, const uint8_t *peer_pubkey);
/* Payload limit is 1396 bytes (1400-byte frame minus its 4-byte header). */
int32_t meshguard_tunnel_send(meshguard_context *ctx, const uint8_t *peer_pubkey,
                              const uint8_t *data, uint32_t len);
/*
 * Poll the 256-slot WireGuard tunnel receive queue.
 * out_data holds out_cap bytes (up to MESHGUARD_TUNNEL_RECV_BUF_SIZE = 1500 bytes);
 * out_sender holds 32 bytes.
 * Returns 0 received, 1 empty, -1 NULL argument, -12 out_cap too small
 * (message stays queued and *out_len is set to the required byte count).
 */
int32_t meshguard_tunnel_recv(meshguard_context *ctx, uint8_t *out_data, uint32_t out_cap,
                              uint32_t *out_len, uint8_t *out_sender);
void meshguard_tunnel_close(meshguard_context *ctx, const uint8_t *peer_pubkey);

#ifdef __cplusplus
}
#endif

#endif /* MESHGUARD_H */
