# Security Threat Model (`darkfi-lightwalletd`)

This document outlines the security boundaries, defenses, and explicit non-goals of `darkfi-lightwalletd` (proto `3.0.0`).

---

## 1. Architecture & Trust Boundaries

```text
Untrusted Wallet Clients (Internet / Tor / Nym)
        │  TLS 1.3 + leaf cert SHA-256 pinning (optional Cloudflare / reverse proxy)
        ▼
darkfi-lightwalletd (HTTP/2 gRPC only — DarkFiLightWallet)
        │  Loopback JSON-RPC (pin_darkfid_dns = true)
        ▼
darkfid full node (trusted local consensus backend)
```

- **Zero-key shielded gRPC server:** `darkfi-lightwalletd` holds zero mnemonics, zero spending/viewing keys, zero decrypted balances, and zero Halo2 proving keys. All trial decryption, note state, Merkle witness verification, and transaction proving stay client-side inside `blackhawk`.
- **gRPC-only attack surface:** The server intentionally exposes no HTTP REST, SSE, or public MCP endpoint (AI agents connect locally via `blackhawk-mcp`; see [mcp-agents.md](mcp-agents.md)).
- **Derived sled cache:** On-disk `sled` stores derived compact blocks, periodic Money Merkle snapshots (`MERKLE_SNAPSHOT_INTERVAL = 1024`), the recipient-signed UnifOMR clue-key directory (`omr_clue_pubkeys`), and 24-hour TTL pending OMR clue hints / recipient-encrypted metadata (`MAX_OMR_METADATA_ENC_BYTES = 448`).

---

## 2. Wire & Parser Defenses (`BoundedProstCodec`)

`src/bounded_codec.rs` wraps tonic's protobuf decoder with `BoundedProstCodec`, validating per-message wire size limits, individual field byte caps, and repeated-field element/element-size caps **before** `prost::Message::decode` allocates. This stops wire-small amplification bombs (e.g., millions of packed zero heights in `HeightList.heights` or millions of empty `RawTransaction.extra_omr_clues` entries) without altering `proto/lightwallet.proto`.

---

## 3. UnifOMR v3 (`--features unifomr`, scheme `"unifomr-v2"`)

### Clue-Key Directory (`src/clue_ownership.rs`, `src/cache/omr.rs`)

- Keys are partitioned into 256 buckets (`CLUE_BUCKET_BITS = 8`, `MAX_CLUE_BUCKET_ENTRIES = 1024`, global cap `MAX_CLUE_PUBKEY_ENTRIES = 100_000`).
- `RegisterCluePublicKey` verifies a Schnorr ownership proof signed by the recipient's payment key over `domain || network || key_version || payment_pubkey || clue_public_key` (`key_version == 0` rejected; monotonic anti-replay). Senders re-verify the same proof on `GetClueKeyBucket`, so a compromised server cannot forge or substitute a clue public key.
- `GetClueKeyBucket` returns an entire 8-bit bucket so the server learns only the bucket, not the target recipient.
- Per-bucket mutexes serialize admission, rate-limit new keys (`64` per bucket per hour), and evict stale entries (`CLUE_KEY_STALE_SECS = 7 days`) only when capacity is reached.

### Fixed-Shape Message PIR (`src/pir_server.rs`, `src/server/rpc.rs`)

- Both Round 1 (`GetUnifOmrDigestFromPool`) and Round 2 (`FetchPirMessages`) require padded power-of-2 block ranges (`MIN_PADDED_RANGE_SPAN = 1024`, max `8192`) so sync cursors are not published.
- `FetchPirMessages` always streams exactly `PIR_MESSAGE_LIMBS` (`568`) limbs regardless of selection count and checks `expected_end_hash` against Round 1's `window_end_hash` (returning `ABORTED` on reorg).
- Separate `pir_permits` and `pir_windows` caches isolate Round-2 retrieval from Round-1 FHE workers and clue-window eviction. Window memory accounting (`pir_payload_bytes`) counts both `Vec<u8>` header overhead and allocated heap capacity.

### `DetectionKeyPool` Global LRU Tradeoff (`src/detection_pool.rs`)

- Pooled BFV detection keys (~30 MiB wire, ~64 MiB parsed NTT RAM) are kept strictly in RAM (never written to sled, never logged), keyed by OS-RNG 32-byte handles with a 24h TTL (`DETECTION_KEY_TTL_SECS = 86_400`).
- Per-peer caps (`MAX_DETECTION_HANDLES_PER_PEER = 2` per IPv4 / IPv6 `/64`), upload concurrency caps (`max_uploads_per_ip = 2`), and in-flight upload byte budgets (`upload_budget_mib = 512`) stop a single peer from monopolizing memory.
- **Global LRU tradeoff:** Once global capacity (`MAX_DETECTION_KEY_HANDLES = 4096` or `MAX_DETECTION_POOL_BYTES = 8 GiB`, configurable via `detection_pool_handles` / `detection_pool_mib`) is reached, new inserts evict the globally least-recently-used handle across all peers instead of rejecting new arrivals. This prevents permanent lockout by idle handles, at the tradeoff that sustained multi-IP churn can evict idle honest handles early and force clients to re-upload (`NOT_FOUND`). Public UnifOMR operators should size pool RAM for concurrent active wallets and pair with `omr_rate_limit_per_min` plus edge/L4 rate limits.

---

## 4. Rate Limits, Concurrency Caps & `trusted_proxies`

- `PeerRateLimiter` (`src/rate_limit.rs`) bounds tracked peer entries and fails closed if its mutex is ever poisoned. IPv6 addresses are masked to `/64` (`rate_limit_ip`) for rate limiting and pool caps so interface-ID rotation cannot bypass limits.
- Rate limiters are isolated by workload:
  - `rpc_rate_limiter` (default `120/min`, configurable via `rpc_rate_limit_per_min`): general read RPCs and `SendTransaction`.
  - `clue_read_rate_limiter` (`60/min` fixed): read-only `GetClueKeyBucket` directory lookups, independent of both `clue_rate_limiter` writes and configurable `rpc_rate_limit_per_min` so raising or disabling `rpc_rate_limit_per_min` cannot open a directory bandwidth scrape.
  - `clue_rate_limiter` (`32/min` fixed): write registrations only (`RegisterOmrClue`, `RegisterCluePublicKey`) so directory reads cannot starve clue writes.
  - `omr_rate_limiter` (default `30/min`): Round-1 detection-key upload and digest evaluation.
  - `pir_rate_limiter` (`4096 units/min`, charged `ceil(limbs * stripes / 8)`): Round-2 PIR retrieval.
- Process-wide concurrency caps (`max_connections = 512`, `max_streams_per_conn = 256`, `max_concurrent_stream_rpcs = 400`, `MAX_BLOCK_RANGE_STREAMS = 200`, `MAX_SUBSCRIBE_STREAMS = 512`, `max_concurrent_sendtx_mib = 16 MiB`) bound memory and socket fan-out.
- **`trusted_proxies` (`src/server/helpers.rs`):** `X-Forwarded-For` is ignored unless the TCP peer matches a configured exact IP or CIDR in `trusted_proxies`. Forwarded headers and hops are walked **right-to-left**, skipping trusted hops and failing closed to the TCP peer if a trailing unparseable hop is encountered, preventing client-spoofed leftmost hops or HTTP/2 multi-header spoofing.

---

## 5. Transport, TLS Pinning & Cloudflare Tunnel Security

- **Fail-closed cleartext rule:** Cleartext gRPC is allowed only on loopback (`127.0.0.1`, `::1`, `localhost`). Non-loopback binds refuse to start without `tls_cert_path` and `tls_key_path`.
- **Client leaf pinning:** Remote `https://` clients require a 32-byte leaf certificate DER SHA-256 pin ([TLS_PINNING.md](TLS_PINNING.md)).
- **Cloudflare Tunnel scripts (`scripts/install-cloudflare-tunnel-token.sh`, `scripts/setup-cloudflare-tunnel.sh`):**
  - Connector tokens are written under `umask 077` to a `0600` file (`~/.cloudflared/tunnel.token`) and passed via `--token-file` (never `--token` in process `argv` or plist). Generated tunnel configs and LaunchAgent plists are `0600`.
  - `TUNNEL_TRANSPORT_PROTOCOL=http2` / `protocol: http2` is enforced because QUIC drops gRPC status trailers.
  - Origin TLS verification is never unconditionally disabled (`noTLSVerify: true` is omitted).

---

## 6. `SendTransaction` ↔ `RegisterOmrClue` Peer Binding & Hint Isolation

- `SendTransaction` sanitizes `darkfid` errors before returning them to clients and records `(tx_hash -> exact canonical peer IP)` via `peer_ip(&request)` (not `/64`-masked `peer_rate_ip`) for `SEND_PEER_BIND_TTL` (`24h`, capped at `max_send_peer_entries = 100_000`).
- Out-of-band `RegisterOmrClue` requires an exact peer IP match to the prior `SendTransaction`, preventing unrelated hosts—even within the same IPv6 `/64`—from hijacking or attaching spoofed clues/metadata.
- Sharded per-`tx_hash` mutexes (`OMR_TX_LOCK_SHARDS = 64` in `src/cache/`) serialize `omr_clue_hints`, `omr_clue_hint_meta`, `omr_metadata_enc`, and `omr_metadata_enc_meta` across inserts, per-index rollback cleanup, block merges, and expiry sweeps, enforcing atomic first-writer-wins and preventing orphan-metadata deletion races.

---

## 7. Non-Goals

- **Network-layer IP anonymity without Tor/Nym:** A direct clearnet client reveals its IP address to the server/proxy; users requiring IP unlinkability must connect over Tor or Nym.
- **Compromised `darkfid` node or host root:** The server trusts its local `darkfid` backend and host OS/memory isolation.
- **L3/L4 volumetric DDoS absorption:** Volumetric SYN/UDP floods must be mitigated upstream (Cloudflare, DDoS scrubbing, HAProxy, kernel/iptables — see [deploy-hardening.md](deploy-hardening.md)).
- **Client wallet key security:** Seed storage, trial decryption, spend caps, and transaction proving belong to `blackhawk` and wallet apps.

---

## 8. Vulnerability Disclosure

Nighthawk Apps does **not** operate a bug bounty program. Report vulnerabilities privately to Nighthawk Apps only via [SECURITY.md](../SECURITY.md) — active primary channel: encrypted email to `nighthawkwallet@protonmail.com` (PGP `8c07e1261c5d9330287f4ec35aff0fd018b01972`), or GitHub Private Vulnerability Reporting once enabled on this repository.
