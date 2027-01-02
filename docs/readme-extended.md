# darkfi-lightwalletd — Extended Documentation

Architecture, configuration, the gRPC API, feature matrices, sizing and benchmarks behind [`README.md`](../README.md).

## Architecture

```text
┌─────────────┐     gRPC (port 9067)     ┌─────────────────────┐     JSON-RPC     ┌──────────┐
│  Mobile /   │ ◄──────────────────────► │ darkfi-lightwalletd │ ◄──────────────► │ darkfid  │
│  Desktop /  │    Compact Blocks        │  (cache + detector) │    Full Blocks   │ (node)   │
│  Moonshine  │    OMR digests / PIR     │  sled cache         │                  │          │
└─────────────┘                          └─────────────────────┘                  └──────────┘
```

The server:
1. Subscribes to new blocks from `darkfid` via JSON-RPC.
2. Strips ZK proofs, signatures, and PoW data into compact blocks.
3. Caches compact blocks in a local network-scoped sled database.
4. Serves compact records over gRPC for default trial decryption.
5. Runs experimental UnifOMR v4 detection and retrieval only when compiled with `--features unifomr` ([specification](unifomr-v4.md)).

## Workspace setup & build

`Cargo.toml` path-depends on sibling directories `../darkfi-nighthawk-testnet` (pin `5d4ee050f62d6f4c36c4e0c87b09f7371fe04abd` from `nighthawk24/darkfi` `nighthawk-testnet`: upstream `master` plus Nighthawk patches) and `../blackhawk`:

```text
parent/
  darkfi-nighthawk-testnet/   # pin 5d4ee050f (or symlink to Android third_party/darkfi)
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
# Reuse blackhawk's pinned DarkFi submodule instead of a second clone:
ln -sfn blackhawk/third_party/darkfi darkfi-nighthawk-testnet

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
- UnifOMR session keys must carry the matching network byte (`0x00` mainnet / `0x01` testnet).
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

Defined in [`proto/lightwallet.proto`](../proto/lightwallet.proto) (proto `4.0.0`).

| RPC | Purpose |
|---|---|
| `GetLightInfo` | Server/proto version, tip, `chain_name`, `omr_supported` |
| `GetBlock` / `GetBlockRange` | Compact blocks (`omit_omr_clues` supported) |
| `GetCompactOutputBodies` | Outputs only, for trial decryption: what wallets sync with by default |
| `GetCompactOutputsByFunc` / `GetCompactDaoCalls` | Outputs of one Money function, such as token mints / compact DAO calls |
| `GetCompactBlocksAtHeights` | Sparse compact blocks |
| `GetChainTip` / `SubscribeBlocks` | Tip height + hash / live block stream |
| `GetTransaction` | A transaction by hash, from the chain or the mempool. Wallets use it to confirm a broadcast. `NOT_FOUND`: neither pending nor confirmed, and not accepted here in the last 30 minutes. In doubt: `UNAVAILABLE` |
| `SendTransaction` | Broadcast + optional `omr_clue` / `extra_omr_clues` → `clue_accepted`. Money and DAO calls only: any other contract is `PERMISSION_DENIED` |
| `GetOmrCapabilities` | Disabled in the default binary, `"unifomr-v4"` with `--features unifomr` |
| `GetOmrRangeCounts` | Message counts of closed 1,024-block ranges. Wallets derive the UnifOMR windows from them |
| `RegisterOmrSession` | Upload detection and evaluation key (32,606,986 bytes), get a handle for 24 hours |
| `GetOmrDigest` | UnifOMR Round 1: the encrypted digest of one published window. `window_end_hash` binds it to the chain |
| `FetchCompactPir` | UnifOMR Round 2: always 24 response ciphertexts, at most 20 messages. `ABORTED` after a reorg |
| `RegisterCluePublicKey` / `GetClueDirectoryInfo` / `GetClueDirectorySnapshot` | Clue-key directory: recipient-signed entries, at most 512, downloaded as a whole |
| `GetNullifiers` / `GetNoteCommitments` | Spends and coins of a padded range |
| `GetTreeState` / `GetCheckpointSnapshot` | Money tree at a height (`state_root = blake3(tree_data)`) / everything a wallet needs to start from a checkpoint |
| `LookupZkas` | ZK circuits of a contract |

### Wire constants

| Field | Values |
|---|---|
| Network byte | Mainnet `0x00` · Testnet `0x01` |
| OMR scheme | **UnifOMR `0x06`** (`"unifomr-v4"`). Clue, key and digest layouts: [`WIRE.md`](https://github.com/nighthawk-apps/blackhawk/blob/main/crates/blackhawk-unifomr/WIRE.md) |
| `func_code` (`CompactOutput` / `CompactOutputBody`) | `MoneyFunction` discriminant: `0` = `FeeV1`, `1` = `GenesisMintV1`, `2` = `PoWRewardV1`, `3` = `TransferV1`, `4` = `AuthTokenMintV1`, `5` = `AuthTokenFreezeV1`, `6` = `TokenMintV1`, `7` = `BurnV1`. |

## Feature & privacy matrix

### Transport & access control

| Feature | Status | Notes |
|---|---|---|
| TLS off-loopback | ✅ | Cleartext only on `127.0.0.1` / `::1` / `localhost` |
| PEM TLS | ✅ | `tls_cert_path` + `tls_key_path` |
| UnifOMR rate limits | ✅ | Uploads and digests (`omr_rate_limit_per_min`), Round 2 by query size, directory reads and writes: each has its own budget |
| Session upload size | ✅ | Exactly 32,606,986 bytes; `512 MiB` upload budget |
| Max block range | ✅ | Caps range RPCs (`10,000` default) |

### Compact blocks, OMR & transactions

| Feature | Status | Notes |
|---|---|---|
| Proof/signature stripping | ✅ | Compact blocks only |
| Clue hint TTL | ✅ | Orphan hints expire after **24h** |
| First-empty / indexed clue apply | ✅ | One clue → first empty output or explicit index |
| Clue-key directory | ✅ | Recipient-signed entries, whole snapshot, 512 entries; unregistered keys absent |
| Per-message SIMD packing | ✅ | One clue per SIMD slot (`slot_heights`), `ℓ=2` bit AND |
| Published windows only | ✅ | Digests and Round 2 accept exactly the windows that the public counts give |
| Match cap | ✅ | At most 20 messages per window; the wallet stops at the block that does not fit |
| UnifOMR clue validation | ✅ | Size, parse, and noise bound verified |
| `SendTransaction` + `omr_clue` | ✅ | `extra_omr_clues` covers sender change; `clue_accepted` decoupled from tx broadcast |
| Clue sender bind | ✅ | Only the address that sent a transaction first can attach clues to it (24h) |

### Privacy invariants

- No wallet accounts. A UnifOMR session handle links one wallet's requests until it expires (24 hours).
- Session keys stay in memory. They and their handles are never logged. The server cannot read a digest, so it does not know matches.
- Upstream `darkfid` errors are sanitized before returning to clients.

## Infrastructure sizing

Default **trial decryption** is cheap per client and supports `omit_omr_clues`. **UnifOMR** (`--features unifomr`) needs RAM for session keys (31.1 MiB uploaded, 71.5 MiB in memory each) and prepared windows, and CPU for FHE.

### Configurable caps (`lightwalletd.toml.example`)

| Cap | Default | Config key |
|---|---|---|
| General RPCs / min / IP | 120 | `rpc_rate_limit_per_min` |
| Max TCP connections | 512 | `max_connections` |
| Max streams / connection | 256 | `max_streams_per_conn` |
| Global concurrent stream RPCs | 400 | `max_concurrent_stream_rpcs` |
| Concurrent stream RPCs / IP | 16 | `max_concurrent_stream_rpcs_per_ip` |
| Concurrent block-range streams | 200 | `MAX_BLOCK_RANGE_STREAMS` |
| In-flight SendTransaction budget | 16 MiB | `max_concurrent_sendtx_mib` |
| Session uploads and digests / min / IP | 30 | `omr_rate_limit_per_min` |
| Concurrent FHE digests | 2 | `fhe_workers` |
| Concurrent Round-2 answers | 2 | `fhe_workers` |
| Round-2 query ciphertexts / min / IP | 120 | fixed (`PIR_UNITS_PER_MIN`) |
| FHE Rayon threads | `auto (<=16)` | `omr_rayon_threads` |
| Session upload budget | 512 MiB | `upload_budget_mib` |
| Session upload deadline | 300 s | `upload_deadline_s` |
| Sessions in memory | ≤4096, 8 GiB (114 sessions), 24h TTL | `detection_pool_handles`, `detection_pool_mib`, `detection_key_ttl_secs` |
| Prepared windows | 1,152 MiB | `omr_window_cache_mib` |
| Window messages for Round 2 | 256 MiB | fixed (`DATABASE_CACHE_BYTES`) |
| New clue-directory addresses / day / IP | 16 | `clue_dir_new_keys_per_day` |
| Compact-block range | ≤10,000 heights | fixed (`MAX_BLOCKS_PER_REQUEST`) |

### Host specs (trial decryption — default binary)

| Resource | 100 clients | 1,000 simultaneous clients |
|---|---|---|
| CPU | 4 cores | 8–16 cores |
| RAM | 8 GB | 16–32 GB |
| Storage | 100 GB SSD | 200–500 GB NVMe |
| NIC | 100–200 Mbps | 500 Mbps–1 Gbps |

### Host specs (UnifOMR — `--features unifomr`)

| Resource | 100 UnifOMR-capable clients | 1,000 UnifOMR-capable clients |
|---|---|---|
| CPU | 8+ cores (`fhe_workers ≈ cores/2`, ≥2 free for gRPC) | Several nodes. Work out the number from the [measured times](#measured-unifomr-timings) and your chain's traffic |
| RAM | 32 GB (8 GiB sessions + 512 MiB uploads + 1.4 GiB window caches + sled) | 64 GB+ per node |
| Storage | 200 GB NVMe | 500 GB–1 TB NVMe per node |
| NIC | 1 Gbps | 10 Gbps aggregate / edge-terminated |

Lab starting point (≤100 wallets): 8-core ARM/x86, 32 GB RAM, 200 GB NVMe, 1 Gbps, `request_timeout_s ≥ 300`, `fhe_workers = 4`, reverse-proxy body ≥ 40 MB ([`docs/deploy-hardening.md`](deploy-hardening.md)).

### Measured UnifOMR timings

`cargo test --release --locked --features unifomr --lib -- --ignored --nocapture measure_hosting`, on a Ryzen 7 PRO 7840U with 16 threads (Void Linux, 2026-12-30). Times are the mean of 3 to 5 runs after one warm-up run. Preparing a window was timed once after the warm-up.

| Session | Measured |
|---|---|
| Upload (detection key and evaluation key) | 32,606,986 B |
| In server memory | 74,973,184 B (71.5 MiB) |
| Wallet: build detection key / evaluation key | 34.48 ms / 20.65 ms |
| Server: parse detection key / evaluation key | 4.42 ms / 7.50 ms |

| Window | 4,096 messages | 32,768 messages |
|---|---|---|
| Prepare (once per window, then cached) | 21.03 ms, 64 MiB | 176.11 ms, 512 MiB |
| Digest for one wallet | 21.11 ms | 33.75 ms |
| Digest size | 40,965 B | 327,685 B |
| Messages in memory for Round 2 | 2.9 MiB | 23.6 MiB |
| Round-2 answer | 252.15 ms | 1,865.70 ms |
| Round-2 request / response | 110,745 B / 885,504 B | 701,385 B / 885,504 B |

Digests and answers use all threads of the pool, so requests that run at the same time share them. A wallet that reads one window of 4,096 messages needs one digest and one answer, 273 ms on this machine.

## Compact-block Money-tree sync (Sinsemilla)

DarkFi's Money Merkle tree uses **Sinsemilla** `MerkleCRH` (`darkfi` `MerkleNode::combine`). Compact blocks carry Pedersen value commitments (`value_commit`) for spend proofs, while light clients append `coin` field elements into the tree:
- Tip tree on lightwalletd keeps the dummy `ZERO` leaf so roots match wallets (`empty_tip_tree`).
- Clients reject non-canonical coin bytes instead of silently shifting leaves.
- `GetCheckpointSnapshot` gives a new or restored wallet the tree at its birthday, and `GetNoteCommitments` replays the coins after it. The server keeps a tree snapshot every 1,024 blocks.
