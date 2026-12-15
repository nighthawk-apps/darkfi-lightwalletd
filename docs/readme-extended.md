# darkfi-lightwalletd — Extended Documentation

Full architecture, configuration, gRPC specification, feature matrices, infrastructure sizing, and benchmarks moved out of [`README.md`](../README.md).

## Architecture

```text
┌─────────────┐     gRPC (port 9067)     ┌─────────────────────┐     JSON-RPC     ┌──────────┐
│  Mobile /   │ ◄──────────────────────► │ darkfi-lightwalletd │ ◄──────────────► │ darkfid  │
│  Desktop /  │    Compact Blocks        │  (cache + detector) │    Full Blocks   │ (node)   │
│  Moonshine  │    OMR Digests / PIR     │  sled cache         │                  │          │
└─────────────┘                          └─────────────────────┘                  └──────────┘
```

The server:
1. Subscribes to new blocks from `darkfid` via JSON-RPC.
2. Strips ZK proofs, signatures, and PoW data into compact blocks.
3. Caches compact blocks in a local network-scoped sled database.
4. Serves compact records over gRPC for default trial decryption.
5. Runs experimental UnifOMR v2 detection and streaming Batch PIR only when compiled with `--features unifomr`.

## Workspace setup & build

`Cargo.toml` path-depends on sibling directories `../darkfi-nighthawk-testnet` (pin `679d20f5421ec08b11de6dc6014346ed0824423a` from `nighthawk24/darkfi` `nighthawk-testnet`: upstream `master` plus Nighthawk patches) and `../blackhawk`:

```text
parent/
  darkfi-nighthawk-testnet/   # pin 679d20f54 (or symlink to Android third_party/darkfi)
  blackhawk/                  # shared blackhawk-unifomr crate
  darkfi-lightwalletd/        # this repo
  moonshine/
  nighthawk-desktop/
  nighthawk-android-wallet/
  nighthawk-ios-wallet/
```

```bash
# Clean setup on macOS:
brew install protobuf
# Reuse Android's pinned DarkFi submodule instead of a second clone:
ln -sfn nighthawk-android-wallet/third_party/darkfi darkfi-nighthawk-testnet

# Fetch pin overrides:
DARKFI_DIR=/path/to/darkfi-nighthawk-testnet DARKFI_GIT_REF=<commit> ./scripts/fetch-darkfi.sh

# Build with all features & run tests:
cargo build --release --all-features
cargo test --release --features unifomr
```

## Configuration & TLS

Copy [`lightwalletd.toml.example`](../lightwalletd.toml.example) and set `network` explicitly (`testnet` or `mainnet`). Invalid TOML, missing files, or a `chain_name` mismatch exits immediately without silent defaults.

```toml
darkfid_endpoint = "tcp://127.0.0.1:18345"   # testnet; mainnet often 8345
# SECURITY: cleartext ONLY on loopback. Public binds REQUIRE TLS.
grpc_listen = "127.0.0.1:9067"
cache_path = "~/.local/share/darkfi/lightwalletd_cache"
poll_interval = 10
chain_name = "darkfi-testnet"
network = "testnet"                          # or "mainnet"

# Public / non-loopback example:
# grpc_listen = "0.0.0.0:9067"
# tls_cert_path = "~/.config/darkfi/lightwalletd.crt"
# tls_key_path = "~/.config/darkfi/lightwalletd.key"
```

Ops notes:
- `~` in `cache_path` / TLS paths expands via `$HOME`.
- Default cache root is scoped by network (`…/lightwalletd_cache/testnet` or `…/mainnet`) so networks never share a sled DB.
- UnifOMR detection keys must carry the matching network byte (`0x00` mainnet / `0x01` testnet).
- Cleartext on non-loopback hosts is refused at startup; generate certs and leaf DER SHA-256 pins with:

```bash
./scripts/generate_tls_cert.sh self-signed --domain studio.local
# or:
./scripts/generate_tls_cert.sh letsencrypt --domain lw.example.com --email ops@example.com
```

### Pointing clients

| Client | Configuration |
|---|---|
| **Moonshine** | `server_url = "http://127.0.0.1:9067"` or `https://…` with `tls_pin_sha256` |
| **Desktop** | Settings → Server URL + leaf SHA-256 pin (or loopback `http://127.0.0.1:9067`) |
| **Android** | App Settings / `-PLIGHTWALLET_TLS_PIN_SHA256=<64hex>` for remote HTTPS |
| **iOS** | App Settings / `LIGHTWALLET_TLS_PIN_SHA256` build setting / UserDefaults override |

Clients must target the same `network` / `chain_name` family as the server.

## gRPC API

Defined in [`proto/lightwallet.proto`](../proto/lightwallet.proto) (proto `3.0.0`).

| RPC | Purpose |
|---|---|
| `GetLightInfo` | Server/proto version, tip, `chain_name`, `omr_supported` |
| `GetBlock` / `GetBlockRange` | Compact blocks (`omit_omr_clues` supported) |
| `GetCompactBlocksAtHeights` | Sparse compact blocks |
| `GetChainTip` / `SubscribeBlocks` | Tip height + hash / live block stream |
| `SendTransaction` | Broadcast + optional `omr_clue` / `extra_omr_clues` → `clue_accepted` |
| `RegisterOmrClue` | Transitional peer-bound clue registration |
| `GetUnifOmrDigest` / `RegisterDetectionKey` / `GetUnifOmrDigestFromPool` | UnifOMR v2 Round 1 (`unifomr-v2`, scheme `0x05`) |
| `FetchPirMessages` | UnifOMR Round 2: fixed-shape PIR over the digest window's messages (always 568 limbs) |
| `RegisterCluePublicKey` / `GetClueKeyBucket` | UnifOMR clue-key directory (`2,596 B` seed-compressed keys, recipient-signed entries, 8-bit buckets) |
| `GetOmrCapabilities` | Disabled in default binary; advertises `"unifomr-v2"` with `--features unifomr` |
| `GetNullifiers` / `GetNoteCommitments` / `GetCheckpointSnapshot` | Spend, commitment, and instant checkpoint sync |

Streaming `DetectionKeyChunk` framing:
- First chunk carries header fields (`start_height`, `end_height`, `num_keys`, up to 16).
- Subsequent chunks stream raw detection-key bytes (`data`), delimiting each key with `key_done = true`.
- Pooled keys use `GetUnifOmrDigestFromPool(PoolDigestRequest)` with the 32-byte server handle.
- Multi-key `OmrDigestResponse.encrypted_digest` framing: repeated `[u32 LE len][digest bytes]`.

### Wire constants

| Field | Values |
|---|---|
| Network byte | Mainnet `0x00` · Testnet `0x01` |
| OMR scheme | **UnifOMR v2 `0x05`** (`"unifomr-v2"`) |
| Multi-address cap | **16** keys; SIMD slots = block heights |
| `func_code` (`CompactOutput` / `CompactOutputBody`) | `MoneyFunction` discriminant: `0` = `FeeV1`, `1` = `GenesisMintV1`, `2` = `PoWRewardV1`, `3` = `TransferV1`, `4` = `AuthTokenMintV1`, `5` = `AuthTokenFreezeV1`, `6` = `TokenMintV1`, `7` = `BurnV1` (proto `2.1.0`+ `CACHE_FORMAT_VERSION >= 2`). |

## Feature & privacy matrix

### Transport & access control

| Feature | Status | Notes |
|---|---|---|
| TLS off-loopback (S6) | ✅ | Cleartext only on `127.0.0.1` / `::1` / `localhost` |
| PEM TLS | ✅ | `tls_cert_path` + `tls_key_path` |
| OMR / PIR rate limits | ✅ | `omr_rate_limit_per_min` + proportional PIR limiter |
| Clue rate limit | ✅ | Tighter limit on `RegisterOmrClue` |
| Detection key size cap | ✅ | `40 MiB` per-key default cap (`~30.03 MiB` v2 keys); `512 MiB` upload budget |
| Max block range | ✅ | Caps range RPCs (`10,000` default) |

### Compact blocks, OMR & transactions

| Feature | Status | Notes |
|---|---|---|
| Proof/signature stripping | ✅ | Compact blocks only |
| Empty-height FHE slots (S19) | ✅ | Every height in range occupies a SIMD slot |
| Clue hint TTL (S21) | ✅ | Orphan hints expire after **24h** |
| First-empty / indexed clue apply (S20) | ✅ | One clue → first empty output or explicit index |
| Clue-key directory | ✅ | Recipient-signed entries returned by bucket; unregistered keys absent |
| Per-message SIMD packing | ✅ | One clue per SIMD slot (`slot_heights`), `ℓ=2` bit AND |
| Multi-key digest (S17) | ✅ | Cap **16** keys; offloaded to `spawn_blocking` |
| UnifOMR clue validation | ✅ | Size, parse, and noise bound verified |
| `SendTransaction` + `omr_clue` | ✅ | `extra_omr_clues` covers sender change; `clue_accepted` decoupled from tx broadcast |
| `RegisterOmrClue` peer bind (S12) | ✅ | Requires prior `SendTransaction` from same peer within 24h |

### Privacy invariants

- No wallet accounts or persistent session identity.
- Detection keys and match heights are never logged.
- Upstream `darkfid` errors are sanitized before returning to clients.

## Infrastructure sizing

Default **trial decryption** is cheap per client and supports `omit_omr_clues`. **UnifOMR v2** (`--features unifomr`) requires sizing for detection-key RAM (`~30.03 MiB` wire / `64 MiB` parsed NTT RAM in pool) and FHE CPU.

### Configurable caps (`lightwalletd.toml.example`)

| Cap | Default | Config key |
|---|---|---|
| Max TCP connections | 512 | `max_connections` |
| Max streams / connection | 256 | `max_streams_per_conn` |
| Global concurrent stream RPCs | 400 | `max_concurrent_stream_rpcs` |
| Concurrent block-range streams | 200 | `MAX_BLOCK_RANGE_STREAMS` |
| In-flight SendTransaction budget | 16 MiB | `max_concurrent_sendtx_mib` |
| OMR RPCs / min / IP | 30 | `omr_rate_limit_per_min` |
| Concurrent FHE digests | 2 | `fhe_workers` |
| Concurrent PIR workers | `max(fhe_workers, 4)` | derived from `fhe_workers` |
| FHE Rayon threads | `auto (<=16)` | `omr_rayon_threads` |
| Detection-key upload budget | 512 MiB | `upload_budget_mib` |
| Det-key upload deadline | 300 s | `upload_deadline_s` |
| Pooled detection keys | ≤4096 handles, 8 GiB, 24h TTL | `detection_pool_handles`, `detection_pool_mib`, `detection_key_ttl_secs` |
| Det-key / request | ≤40 MiB | `max_detection_key_bytes` |
| Compact-block range | ≤10,000 heights | `max_range_per_request` |

### Host specs (trial decryption — default binary)

| Resource | 100 clients | 1,000 simultaneous clients |
|---|---|---|
| CPU | 4 cores | 8–16 cores |
| RAM | 8 GB | 16–32 GB |
| Storage | 100 GB SSD | 200–500 GB NVMe |
| NIC | 100–200 Mbps | 500 Mbps–1 Gbps |

### Host specs (UnifOMR v2 — `--features unifomr`)

| Resource | 100 UnifOMR-capable clients | 1,000 UnifOMR-capable clients |
|---|---|---|
| CPU | 8+ cores (`fhe_workers ≈ cores/2`, ≥2 free for gRPC) | Multi-node fleet (~15–30 nodes if all digest frequently) |
| RAM | 32 GB (8 GiB key pool + upload budget + sled) | 64 GB+ per node |
| Storage | 200 GB NVMe | 500 GB–1 TB NVMe per node |
| NIC | 1 Gbps | 10 Gbps aggregate / edge-terminated |

Lab starting point (≤100 wallets): 8-core ARM/x86, 32 GB RAM, 200 GB NVMe, 1 Gbps, `request_timeout_s ≥ 300`, `fhe_workers = 4`, reverse-proxy body ≥ 80 MB ([`docs/deploy-hardening.md`](deploy-hardening.md)).

### Measured UnifOMR v2 timings (Void Linux x86_64, 2026-11-28)

Command: `cargo test --release --features unifomr --lib measure_hosting_timings -- --ignored --nocapture`

| Operation | UnifOMR v1 | UnifOMR v2 |
|---|---|---|
| Detection key size | 120.0 MiB | **30.03 MiB** (64 MiB parsed RAM) |
| `from_wallet` / `build_detection_key` | 21 ms / 759 ms | **7.90 ms / 121.94 ms** |
| `parse_detection_key` | 685.76 ms | **57.64 ms** (skipped on pooled hits) |
| Prepare 4,096 clues (amortized) | — | **117.65 ms** |
| Evaluate 4,096 clues per key | 717.15 ms | **41.78 ms** |
| Digest size (1 chunk = 4,096 clues) | 81,997 B | **40.0 KiB** (40,965 B) |
| Decrypt digest slots | — | **0.85 ms** |
| PIR query CT size | 122,910 B | **30.0 KiB** (30,769 B) |
| PIR evaluate 1 stripe (1 limb / 16-limb batch) | — | **0.31 ms / 5.01 ms** |
| Money-tree append 1,000 coins (Sinsemilla) | — | **122.01 ms** (`694 B` tree) |

## Compact-block Money-tree sync (Sinsemilla)

DarkFi's Money Merkle tree uses **Sinsemilla** `MerkleCRH` (`darkfi` `MerkleNode::combine`). Compact blocks carry Pedersen value commitments (`value_commit`) for spend proofs, while light clients append `coin` field elements into the tree:
- Tip tree on lightwalletd keeps the dummy `ZERO` leaf so roots match wallets (`empty_tip_tree`).
- Clients reject non-canonical coin bytes instead of silently shifting leaves.
- Supplemental trial decrypt walks compact blocks with `append_commitments = false` to avoid double-appending.
- Checkpoints and `GetNoteCommitments` replay handle fast catch-up ([`docs/wallet-sync-speed-plan.md`](wallet-sync-speed-plan.md)).
