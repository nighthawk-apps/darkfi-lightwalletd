# Changelog

All notable changes to `darkfi-lightwalletd` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Unreleased changes are added as fragments under [`changelog.d/`](changelog.d/README.md).

## [0.3.29] - 2026-12-31

### Changed

- Pin blackhawk v0.4.15 (7526604) in CI and fuzz workflows for the Nighthawk 3.5.1 train.

## [0.3.28] - 2026-12-30

### Security

- One source address can add 16 new payment addresses a day to the clue-key directory, so a single host cannot fill it.
- A block range that ends at the largest possible height is padded to 1,024 blocks, not 1,025.

### Added

- `GetLightInfo` advertises `dao_vote_commitments` (field 12). Wallets use this flag to require a server that sends 4-part DAO vote payloads with yes and weight commitments. A missing flag means an older server.
- UnifOMR v4 (`--features unifomr`, scheme `unifomr-v4`), specified in `docs/unifomr-v4.md`. A wallet uploads its detection and evaluation keys once a day with `RegisterOmrSession` (31.1 MiB), reads a digest with `GetOmrDigest` and up to 20 messages per window with `FetchCompactPir`. The answer always has 24 ciphertexts, 885,504 bytes, also when nothing matched. It is meant for busy chains: on a quiet chain it costs more total traffic than normal sync.
- `GetOmrRangeCounts` publishes the message count of every closed range of 1,024 blocks. Server and wallets derive the same UnifOMR windows from it. Quiet ranges are downloaded in full.
- `GetClueDirectoryInfo` and `GetClueDirectorySnapshot`: senders download the whole clue-key directory, so the server does not learn whom they pay. It holds at most 512 addresses for now and refuses new ones with `FAILED_PRECONDITION` when it is full.
- Settings `omr_window_cache_mib` (default 1152) and `clue_dir_new_keys_per_day` (default 16).
- Fuzz targets for requests, session uploads, UnifOMR windows, clue-key registrations, block ranges and proxy headers (`fuzz/README.md`). CI runs them on every pull request and longer each night.

### Changed

- The gRPC protocol is `4.0.0`. Update the server and the wallets together: they refuse each other's versions.
- The cache has a new format. The first start after this update deletes the cached blocks and reads them from darkfid again. It also drops the clues and clue keys of the old scheme. Wallets register again with their next UnifOMR session.
- Pruning keeps whole groups of 4,096 blocks, because a UnifOMR window needs all of its blocks.
- `upload_budget_mib` must be at least 32 and `detection_pool_mib` at least 72, the size of one session.

### Removed

- The UnifOMR v3 calls `RegisterDetectionKey`, `GetUnifOmrDigestFromPool`, `FetchPirMessages`, `GetClueKeyBucket` and `RegisterOmrClue`. Clues travel only in `SendTransaction`.
- The setting `max_detection_key_bytes`. A session upload has exactly one valid size.

## [0.3.27] - 2026-12-28

### Security

- `scripts/setup-cloudflare-tunnel.sh --with-caddy` writes a Caddyfile that keeps the client address via global `servers { trusted_proxies static 127.0.0.1/32 ::1/128; trusted_proxies_strict }` and sets `caPool` on the Cloudflare tunnel origin request. Caddy dropped the `X-Forwarded-For` header from cloudflared, so every wallet behind the tunnel counted as one client: they shared one rate limit, and the check that only the sender may attach clues to a transaction let everyone through. Servers set up before this need that global `servers` block in `~/.cloudflared/Caddyfile-lwd` and a restart of Caddy.
- `scripts/setup-cloudflare-tunnel.sh --with-caddy` writes a Caddyfile that keeps no log. Caddy's default log recorded the IP address and headers of every client whose stream broke off. Servers set up before this need the `log { output discard }` block in `~/.cloudflared/Caddyfile-lwd` and a restart of Caddy.
- `scripts/setup-cloudflare-tunnel.sh --with-caddy` needs the Cloudflare Origin CA root as `~/.cloudflared/origin_ca_rsa_root.pem`, or the file that `CF_ORIGIN_CA_POOL` names, so cloudflared can check the certificate of Caddy. The scripts write their config files readable for the owner only.
- UnifOMR gives no slot to an output whose note is larger than a PIR entry. Anyone could send such a note to a registered wallet, which then failed on the same window until UnifOMR was switched off. The payment is still found by trial decryption.
- `SendTransaction` binds a transaction to its sender before the broadcast, not after darkfid answers. Someone who saw the transaction on the network could resend it while the sender's request was still waiting, or after its answer got lost. They then took over the binding and the sender's clues were deleted. The binding is released when darkfid refuses the transaction.
- `SendTransaction` no longer reports a refused resend as failed when the answer to the first broadcast got lost in the last 30 minutes. darkfid may hold the transaction in an unconfirmed proposal, so the answer is `UNAVAILABLE`.
- Two requests that send the same transaction at once no longer undo each other. A refusal of one deleted the binding and the clues of the other that was still waiting for darkfid. When the table of senders cannot be read, no clues are attached.
- `CompactDaoCall` payloads of votes carry the yes-vote commitment and the sum of the input vote commitments. Wallets check a decrypted vote against them, so a server cannot show votes that are not on the chain like this. Wallets of an earlier release cannot read the new vote payload, and new wallets do not read the old one: update the server and the wallets together.

### Changed

- The block cache has a new format. The first start after this update deletes the cached blocks and reads them from darkfid again. Registered clue keys, and the clues of blocks from the last 24 hours, are kept.
- Rewrote the documentation against the code, removed finished audits and plans, and added `scripts/check-docs.py` to CI. It fails when a linked file is missing, or when a version, protocol number, DarkFi pin or removed feature in the docs is out of date.
- The start screen shows the `darkfi-lightwalletd` logo in plain ASCII with the name under it. When stdout is not a terminal, such as a log file, journald or a container log, it is left out, so no color codes end up in logs.
- The terminal window and tab are titled `darkfi-lightwalletd` while the server runs, and the old title comes back when it stops.

### Fixed

- A build after `git pull` now picks up a changed `lightwallet.proto` and reports the new commit. The build script only watched the name of the current branch.
- `SendTransaction` looks for the transaction in darkfid's mempool and chain when `tx.broadcast` answers with an error. darkfid can store a transaction and then fail to relay it, and it refuses one it already has. A transaction it holds is now reported as accepted, with its clues kept. Wallets were told the broadcast failed and could spend the same coins again. A lookup that fails answers `UNAVAILABLE`.
- `SendTransaction` answers `UNAVAILABLE` and keeps the clues when darkfid accepted a transaction that is then in neither the mempool nor a confirmed block. An unconfirmed proposal may hold it. This was reported as a failure.
- `GetTransaction` answers `NOT_FOUND` only when darkfid says the transaction is neither pending nor confirmed, and this server did not see it accepted in the last 30 minutes. A failed lookup, or a pending transaction whose bytes this server does not have, is `UNAVAILABLE`.
- A resent transaction whose clue is already stored reports `clue_accepted`. A resend from another address cannot take over the peer binding or attach clues.
- `GetCompactOutputBodies` and `GetCompactOutputsByFunc` send the block time with every output (`timestamp`, field 10). Wallets sync from these streams, so without it they could not show a date for any transaction. Older wallets ignore the field.
- The bytes of the transactions that wallets sent in the last 30 minutes take at most 32 MiB of memory. It was up to 10,000 transactions of any size. When the bytes had to go, the server still knows that it saw the transaction, so `GetTransaction` answers `UNAVAILABLE` and not `NOT_FOUND`.
- `scripts/setup-cloudflare-tunnel.sh` and `scripts/install-cloudflare-tunnel-token.sh` wait until the old tunnel agent is unloaded before they start the new one. launchd can refuse the start in between, and the tunnel then stayed down. After 30 seconds they stop with an error.

## [0.3.24] - 2026-12-22

### Security

- Serialize per-`tx_hash` OMR clue-hint and encrypted-metadata writes, expiry checks, rollback cleanup, and sweeps under sharded locks (`OMR_TX_LOCK_SHARDS = 64`), enforcing atomic first-writer-wins (`store_omr_clue_hint_if_absent` / `store_omr_metadata_enc_if_absent`).
- Bind `SendTransaction` to `RegisterOmrClue` peer ownership using the exact canonical peer IP (`peer_ip`) rather than the IPv6 `/64`-masked rate-limit key (`peer_rate_ip`).
- Isolate read-only `GetClueKeyBucket` behind its own fixed `60/min` per-peer rate limiter (`clue_read_rate_limiter`), independent of both `clue_rate_limiter` (`32/min` writes) and configurable `rpc_rate_limit_per_min`.
- Account for `Vec<u8>` header overhead and heap capacity in Round-2 PIR window memory tracking (`pir_payload_bytes`), and document the `DetectionKeyPool` global LRU eviction tradeoff.
- Harden Cloudflare Tunnel install/setup scripts (`--token-file` with `0600` permissions, `http2` transport, removing `noTLSVerify: true`, and avoiding shell history / recommending rotation of prior `--token` credentials).
- Pin GitHub Actions workflow steps to full commit SHAs with `contents: read` permissions, update `serde` to `1.0.230`, and add `SECURITY.md`, `docs/security-threat-model.md`, `.github/CODEOWNERS`, and `.github/dependabot.yml`.

### Added

- Document MCP connector setup via `blackhawk-mcp` and why `darkfi-lightwalletd` remains gRPC-only in `docs/mcp-agents.md`.

### Fixed

- `SendTransaction` answers `UNAVAILABLE` when darkfid's reply is lost after the transaction was handed over, instead of reporting a rejection. The transaction may be in the mempool, and wallets now keep it as pending.
- `scripts/deploy-studio-lwd.sh`: a rollback waits until the failed service is unloaded before it starts the previous one, so a failed deploy no longer leaves the server stopped.

### Dependencies

- DarkFi moves to `5d4ee050f` on `nighthawk-testnet`, which merges upstream `master` `28d5dfe67`. Arti now comes from the revision DarkFi pins, and the `rsa` 0.9 advisory (RUSTSEC-2023-0071) no longer applies.

## [0.3.23] - 2026-12-21

### Changed

- OMR block cache keeps round-window metadata needed for strict UnifOMR reorg checks; additional RPC and unit tests cover the paths.
- Studio deploy script builds with the `unifomr` feature and verifies `GetOmrCapabilities` after restart.

### Dependencies

- CI and lockfile pin blackhawk `0.4.8` (`1a7cee6eb1`); refresh for compatible crate updates.

## [0.3.22] - 2026-12-16

### Security

- `FetchPirMessages` checks the padded range, query count and query ciphertexts before it reads any block, and loads payloads through its own small cache instead of preparing a Round-1 clue window. A flood of Round-2 requests no longer burns FHE preparation CPU or evicts the windows `GetUnifOmrDigestFromPool` reuses. `GetUnifOmrDigestFromPool` rejects unpadded ranges before the pool lookup.
- Round 2 is bound to the Round-1 chain: `OmrDigestResponse.window_end_hash` carries the hash of the window's last covered block, and `PirMessagesRequest.expected_end_hash`, when set, must be 32 bytes and match it. Otherwise the server answers `ABORTED` rather than serving another chain's messages after a reorg. Proto `3.0.0`, in lockstep with blackhawk.
- Clue-key directory buckets: inserts into a bucket are serialized, so the 1024-entry cap cannot be raced past, and `GetClueKeyBucket` no longer truncates. A full bucket answers `RESOURCE_EXHAUSTED`. Each entry records when it was last registered. A full bucket evicts its stalest entry only if that entry has not been refreshed for 7 days. Each bucket admits at most 64 new keys per hour. `RegisterCluePublicKey` requires an exact 2,596-byte UnifOMR clue key that parses, and answers `UNIMPLEMENTED` without the `unifomr` feature. The directory moves to a new sled tree, `lightwalletd_omr_clue_key_buckets_v2`. On startup the server drops the old `lightwalletd_omr_clue_key_buckets` tree, so wallets must register their clue keys again after the upgrade.

### Fixed

- `scripts/e2e_localnet_clients.sh`: every wallet now registers its UnifOMR clue key (FFI wallets with one strict sync right after init, Moonshine with one strict sync after funding), so UnifOMR senders find recipients. Moonshine wallets are created with `--birthday 0` (create used the configured live server's tip, beyond any localnet height) and default to a name derived from `$WORK` (override with `MOON_WALLET`). Moonshine sends wait up to 90 s for unconfirmed change and retry on rate limits, the localnet lightwalletd disables its per-IP rate limits, and syncs retry when rate limited.

### Dependencies

- DarkFi pin `4567ceb9b`: `nighthawk24/darkfi` `nighthawk-testnet` with upstream `master` `0cd5c5d66` merged in, plus `zstd-safe` 7.4.2 so `drk` builds next to Arti 0.49, and `serde` 1.0.230 in DarkFi's lockfile (1.0.229 is yanked).
- Lockfile refreshed to the newest semver-compatible crates, including `tokio` 1.54.2, `tonic` 0.14.11, `hyper` 1.13.1 and `rustls` 0.23.49. CI builds `blackhawk-unifomr` from blackhawk 0.4.6 (`7ff2d3a88a`).

## [0.3.21] - 2026-12-11

### Security

- UnifOMR clue-key directory: `GetClueKeyBucket` (replacing `GetCluePublicKey`) returns every registration in the requested 8-bit bucket with the recipient's own ownership proof, which senders verify against the payment key. The server learns only the bucket and can no longer substitute a key. Decoy keys (which the server could open), the directory attestation key, its pepper and `LightInfo.directory_attest_pubkey` are removed; an unregistered recipient is simply absent. Proto `3.0.0`.
- UnifOMR Round 2 is `FetchPirMessages` (replacing `FetchPirBatch`, `FetchPirBatchStream` and the unpooled `GetUnifOmrDigest`): PIR over the digest window's clue-carrying outputs in slot order, one bounded entry per output, always streaming 568 limbs, so the request and response do not reveal whether or how much a wallet matched. `MAX_OMR_MESSAGES` is now 32768 (8 PIR stripes) and stored `omr_metadata_enc` is capped at 448 bytes.

### Changed

- Rust edition 2024 with MSRV 1.97. Clue-hint and metadata slot counters use `Atomic*::try_update` instead of the deprecated `fetch_update`, and config tests no longer mutate `HOME` (tilde expansion takes the home folder as a parameter).

### Removed

- Startup cache migrations for pre-release formats: renamed `_v1`/`_v2` trees and meta keys, `v3`-prefixed clue public key rows, and tip snapshots stored only in META. A node whose cache predates 0.3.17 must run 0.3.17 once first, or clear its cache directory and resync.
- The `tip_merkle_schema` meta key and the startup rebuild of pre-sentinel tip Merkle snapshots, unused dead helpers, and legacy `func_code` notes. An unreadable tip tree is still rebuilt from cached coins on startup.

### Dependencies

- DarkFi pin `8d2a24c48` (Arti 0.49). Arti's transitive `rusqlite` moves to 0.42, which bundles SQLite 3.54.1 and clears RUSTSEC-2026-0459.

## [0.3.20] - 2026-12-07

### Security

- UnifOMR server paths: tighter PIR stream limits and rate accounting, detection-key pool admission, clue window caching, and `output_index` validation on broadcast.

### Fixed

- Pre-broadcast OMR clue rows are kept when the darkfid reply is lost, because the transaction may still have gone out. They are dropped only on an explicit RPC rejection.
- gRPC through Cloudflare Tunnel: `cloudflared` is forced onto HTTP/2 (QUIC strips trailers), origin SNI and Host headers are set, and the docs cover the dashboard's gRPC switch and Caddy `h2c` `reverse_proxy` settings.

## [0.3.19] - 2026-12-05

### Security

- Enforce global `max_concurrent_stream_rpcs` budget (default `400`, `0` disables) across all streaming RPCs (`GetBlockRange`, `GetCompactOutputBodies`, `GetCompactOutputsByFunc`, `GetCompactDaoCalls`, `GetCompactBlocksAtHeights`, `GetNoteCommitments`, `GetNullifiers`, `GetCheckpointSnapshot`, `SubscribeBlocks`, `FetchPirBatchStream`, `GetUnifOmrDigest`, `RegisterDetectionKey`), rejecting excess streams with `UNAVAILABLE` and tracking `active_streams` / `stream_rejected` via RAII guards.
- Enforce aggregate `max_concurrent_sendtx_mib` in-flight byte budget (default `16 MiB`, `0` disables) across `SendTransaction` payload validation, OMR clue handling, broadcast, and mempool confirmation, rejecting excess concurrent sends with `UNAVAILABLE` and tracking `sendtx_rejected`.
- Add `BoundedProstCodec` pre-decode protobuf wire scanner enforcing per-message wire byte caps and repeated-element caps (`HeightList.heights`, `RawTransaction.extra_omr_clues`, `BatchPirRequest.query_ciphertexts`, clue fields) prior to `prost` decoding, lower non-`unifomr` `max_decoding_message_size` floor to `2 MiB`, and reject empty `SendTransaction.data` and control characters in `LookupZkas.contract_id`.
- Advertise HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` (`max_streams`) and bound HTTP/2 header list size (`16 KiB`), pending accept reset streams (`20`), and local error reset streams (`64`) in the tonic server builder, and enable `TCP_NODELAY` on accepted connections in `LimitedIncoming`.
- Harden `Config::finalize` to validate `grpc_listen`, `darkfid_endpoint`, `trusted_proxies` IPs/CIDRs, TLS cert/key pairing, and optional `[limits]` overrides.

### Added

- Adopt `changelog.d/` fragment workflow with `scripts/check-changelog.py`, `scripts/combine-changelog.py`, `CONTRIBUTING.md`, initial `CHANGELOG.md`, and CI validation.

### Dependencies

- Upgrade `tonic` (`0.12` -> `0.14.9`), `tonic-prost` / `tonic-prost-build` (`0.14.9`), `prost` (`0.13` -> `0.14.6`), and `toml` (`0.9` -> `1.2.3`), removing transitive `rustls-pemfile` (`RUSTSEC-2025-0134`), `tower` 0.4, and `socket2` 0.5 duplicates.
- Update lockfile dependencies including `curve25519-dalek` `5.1.0` (`RUSTSEC-2026-0620` 5.x fix), `blake3` `1.8.9`, `rustls` `0.23.48`, `h2` `0.4.21`, and `hyper` `1.13.0`, remove unused direct dependencies (`async-trait`, `bs58`, gating `async-stream` under `unifomr`), and align `deny.toml`.

## [0.3.18] - 2026-12-02

Baseline release prior to adopting [`changelog.d/`](changelog.d/README.md) fragments.

- Released `0.3.18` in lockstep with `blackhawk` `0.4.2` (proto `2.2.0`), preserving
  pre-broadcast OMR clue hints on indeterminate mempool confirm and matching the
  public Caddy origin for `testnet.lightwalletd.com`.
