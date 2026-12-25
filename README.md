# darkfi-lightwalletd

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/lightwalletd-chalk.svg">
  <img src="docs/images/lightwalletd-pencil.svg" width="160" height="160" alt="darkfi-lightwalletd logo">
</picture>

Privacy-preserving gRPC light-wallet server for the **DarkFi** network. Indexes blocks from `darkfid` into compact blocks in sled and serves light clients over gRPC.

**0.3.25** · gRPC proto `3.0.0` · DarkFi pin `5d4ee050f` (Arti 0.49) · Shared UnifOMR via [`blackhawk-unifomr`](https://github.com/nighthawk-apps/blackhawk) `0.4.11` · Aligns with Nighthawk Android `3.3.05`, iOS `3.3.05`, Desktop `3.3.6`, and Moonshine `3.3.5`. Public testnet clients use `https://testnet.lightwalletd.com`.

## Overview

- **Default binary:** Compact-block sync for wallet trial decryption (`omit_omr_clues` strips unused OMR clues on `GetCompactOutputBodies`), nullifiers, note commitments, checkpoints, and mempool-verified broadcast.
- **Opt-in UnifOMR (`--features unifomr`):** Experimental UnifOMR v3 (scheme `unifomr-v2` on the wire): detector (`~30 MiB` seeded raw-NTT det-keys, `40 KiB` digests, parsed key pool) + fixed-shape message PIR (`FetchPirMessages`) and a recipient-signed, bucketed clue-key directory (`GetClueKeyBucket`).
- **Fail-closed transport:** Cleartext is permitted only on loopback (`127.0.0.1` / `::1` / `localhost`); public binds require TLS PEM certs.

## Prerequisites & build

Requires **Rust 1.97+** (edition 2024), **`protoc`** (`brew install protobuf`), a running **`darkfid`** JSON-RPC node, and sibling checkouts of `../darkfi-nighthawk-testnet` (`5d4ee050f`) and `../blackhawk`.

```bash
# Clones/updates sibling darkfi-nighthawk-testnet and builds the default binary
./scripts/build.sh
# Binary: ./target/release/darkfi-lightwalletd

# Optional: build with experimental UnifOMR
./scripts/build.sh --features unifomr

# Tests, without and with UnifOMR
cargo test --locked --all-targets
cargo test --locked --release --features unifomr
```

## Quick run

Copy [`lightwalletd.toml.example`](lightwalletd.toml.example) to `lightwalletd.toml`, set `network` (`testnet` or `mainnet`) and `darkfid_endpoint`, then start:

```bash
./target/release/darkfi-lightwalletd --config lightwalletd.toml
```

Generate self-signed or Let's Encrypt certs and leaf SHA-256 TLS pin for non-loopback hosts:

```bash
./scripts/generate_tls_cert.sh self-signed --domain studio.local
```

## Documentation

- [Extended README](docs/readme-extended.md) — architecture, full config & client wiring, gRPC API & wire constants, feature/privacy matrices, infrastructure sizing, and UnifOMR benchmarks
- [MCP & AI Agent Connector Guide](docs/mcp-agents.md) — why `darkfi-lightwalletd` stays gRPC-only and how AI agents connect via `blackhawk-mcp`
- [Operations guide](docs/OPERATIONS.md) · [TLS pinning](docs/TLS_PINNING.md) · [Deploy hardening](docs/deploy-hardening.md) · [Connectivity triage](docs/connectivity-triage.md)
- [UnifOMR limits](docs/unifomr_mvp_limits.md) · [Verification checklist](docs/verification-checklist.md)
- [Threat model](docs/security-threat-model.md) · [Localnet and testnet reference](docs/TESTNET_REFERENCE.md) · [Proposals for upstream DarkFi](docs/DARKFI_PROPOSALS.md)
- [Changelog](CHANGELOG.md) · [Contributing & Releasing](CONTRIBUTING.md)

## Related projects

[`blackhawk`](https://github.com/nighthawk-apps/blackhawk) · [`moonshine`](https://github.com/nighthawk-apps/moonshine) · [`nighthawk-desktop`](https://github.com/nighthawk-apps/nighthawk-desktop) · [`nighthawk-android-wallet`](https://github.com/nighthawk-apps/nighthawk-android-wallet) · [`nighthawk-ios-wallet`](https://github.com/nighthawk-apps/nighthawk-ios-wallet)

## License

Copyright (C) 2026 Nighthawk Apps — **AGPL-3.0-or-later** ([`LICENSE`](LICENSE), [`COPYRIGHT`](COPYRIGHT)).
