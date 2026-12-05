# Changelog

All notable changes to `darkfi-lightwalletd` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Unreleased changes are added as fragments under [`changelog.d/`](changelog.d/README.md).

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
