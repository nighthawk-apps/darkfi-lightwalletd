# Security Threat Model (`darkfi-lightwalletd`)

This document outlines the security boundaries, defenses, and explicit non-goals of `darkfi-lightwalletd` (proto `4.0.0`).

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
- **Derived sled cache:** On-disk `sled` stores derived compact blocks, periodic Money Merkle snapshots (`MERKLE_SNAPSHOT_INTERVAL = 1024`), the recipient-signed UnifOMR clue-key directory, message counts of closed 1,024-block ranges, and 24-hour TTL pending OMR clue hints / recipient-encrypted metadata (`MAX_OMR_METADATA_ENC_BYTES = 448`).

---

## 2. Wire & Parser Defenses (`BoundedProstCodec`)

`src/bounded_codec.rs` wraps tonic's protobuf decoder with `BoundedProstCodec`, validating per-message wire size limits, individual field byte caps, and repeated-field element/element-size caps **before** `prost::Message::decode` allocates. This stops wire-small amplification bombs (e.g., millions of packed zero heights in `HeightList.heights` or millions of empty `RawTransaction.extra_omr_clues` entries) without altering `proto/lightwallet.proto`.

---

## 3. UnifOMR v4 (`--features unifomr`, scheme `"unifomr-v4"`)

The protocol, its limits and what the server learns are in [unifomr-v4.md](unifomr-v4.md). This section lists the threats and what is left of them.

### Clue-key directory (`src/cache/directory.rs`, `src/clue_ownership.rs`)

- `RegisterCluePublicKey` verifies the recipient's Schnorr signature over `domain || network || key_version || payment_pubkey || clue_public_key`. Senders verify it again, so a compromised server cannot forge or substitute a key. Versions never go down, and a version never changes its key.
- `GetClueDirectorySnapshot` returns everything, so the server does not learn whom a sender looks up. It can leave entries out or serve an old copy. The payment then has no clue, and trial decryption finds it.
- **Filling the directory:** it holds 512 entries. One source can add 16 new addresses a day, and entries expire after 7 days without a new registration. **Residual risk:** someone with many source addresses can fill it and keep it full. New recipients are then refused with their own error, listed ones can still update, and clue keys can be shared in chat. Wallets behind one Tor exit share its limit.
- The registered payment addresses are public.

### Windows and retrieval (`src/server/omr.rs`)

- Digests and Round 2 accept only the windows that the published counts give. A wallet's request shows how far it has read, nothing else. Sync cursors within a window are not visible.
- Every window gets one Round-2 request and 24 response ciphertexts, also without a match. The request size depends only on public data.
- **Residual risk, observable halt:** a wallet with more than 20 matches in a window stops there. The server can see that and guess why. Anyone who knows a registered address can cause it by sending more than 20 payments into one window.
- **Residual risk, dishonest server:** it can withhold clues or messages, which trial decryption against the chain's commitments finds. It can corrupt one stored plaintext and watch whether a wallet stops. It can publish false counts, which changes only how much is downloaded.
- An output whose clue is invalid or whose record does not fit a slot gets none, so it cannot block a window. Bogus but valid clues only add to the message count. Each needs an output in a paid transaction.
- `expected_end_hash` ties Round 2 to Round 1. A reorg in between is `ABORTED`.

### Server resources (`src/session_pool.rs`, `src/server/omr.rs`)

- Session keys take 71.5 MiB and live only in memory, under random 32-byte handles, for 24 hours. They are never written to disk or logged.
- A source (IPv4, or IPv6 `/64`) has 2 sessions, 2 uploads and 1 Round-2 request at a time. All uploads share a byte budget. The version, network and scheme bytes are checked before the rest is read, and a slow upload does not occupy a worker.
- **Global LRU tradeoff:** when the pool is full (4,096 sessions or 8 GiB, which 114 sessions fill), a new session removes the least recently used one of any source. Idle sessions cannot lock others out. In return, someone with many addresses can push out honest sessions, and those wallets upload 31.1 MiB again. Size `detection_pool_mib` for the wallets you expect, and limit new connections in front of the server.
- Digests and Round 2 have separate workers. A window is prepared once, by one request at a time, and cached within a byte budget. The one Round-2 window that a wallet needs is built again when it is no longer cached.
- Keys and query ciphertexts have exactly one valid length each. Their parsers, the request decoder and the window rules are fuzzed ([fuzz/README.md](../fuzz/README.md)).

### Not post-quantum

Clues and queries use lattice cryptography. DarkFi payments do not: an attacker with a quantum computer is out of scope for notes, commitments, signatures and proofs, with or without UnifOMR.

---

## 4. Rate Limits, Concurrency Caps & `trusted_proxies`

- `PeerRateLimiter` (`src/rate_limit.rs`) bounds tracked peer entries and fails closed if its mutex is ever poisoned. IPv6 addresses are masked to `/64` (`rate_limit_ip`) for rate limiting and pool caps so interface-ID rotation cannot bypass limits.
- Rate limiters are isolated by workload:
  - `rpc_rate_limiter` (default `120/min`, configurable via `rpc_rate_limit_per_min`): general read RPCs and `SendTransaction`.
  - `directory_limiter` (`60 units/min` fixed; the info costs 1, a snapshot of up to 1.4 MB costs 10): directory reads, independent of the configurable `rpc_rate_limit_per_min`.
  - `clue_write_limiter` (`32/min` fixed): `RegisterCluePublicKey`. `new_clue_key_limiter` (`clue_dir_new_keys_per_day`, default 16): addresses that are new in the directory.
  - `digest_limiter` (`omr_rate_limit_per_min`, default `30/min`): session uploads and digests.
  - `pir_limiter` (`120/min` fixed, charged per query ciphertext) and one request in flight: Round 2.
- Process-wide concurrency caps (`max_connections = 512`, `max_streams_per_conn = 256`, `max_concurrent_stream_rpcs = 400`, `MAX_BLOCK_RANGE_STREAMS = 200`, `MAX_SUBSCRIBE_STREAMS = 512`, `max_concurrent_sendtx_mib = 16 MiB`) bound memory and socket fan-out.
- `max_concurrent_stream_rpcs_per_ip = 16` keeps one source (IPv4, or IPv6 `/64`) from taking all of the process-wide stream slots.
- `SendTransaction` relays only calls to the Money and DAO contracts, because a contract deployment costs `darkfid` seconds to minutes under its write lock. **Residual risk:** deployments that reach `darkfid` over P2P or in blocks cost the same. See the [decision record](OPERATIONS.md#anti-spam-decision-contract-deployments-2027-01-02).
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

## 6. Who May Attach Clues & Hint Isolation

- `SendTransaction` sanitizes `darkfid` errors before returning them to clients and records `(tx_hash -> exact canonical peer IP)` via `peer_ip(&request)` (not `/64`-masked `peer_rate_ip`) for `SEND_PEER_BIND_TTL` (`24h`, capped at `max_send_peer_entries = 100_000`).
- Clues travel only in `SendTransaction`. When a transaction is sent again, clues and metadata are taken only from the exact address that sent it first. Unrelated hosts, even within the same IPv6 `/64`, cannot attach spoofed ones to a transaction they saw on the network. Hosts that share an address, such as a Tor exit, are not told apart.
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
