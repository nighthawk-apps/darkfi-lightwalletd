# darkfi-lightwalletd

Privacy-preserving gRPC light-wallet server for the **DarkFi** network. Indexes blocks from `darkfid` into compact blocks in sled and serves light clients over gRPC.

**0.3.22** · gRPC proto `3.0.0` · DarkFi pin `4567ceb9b` (Arti 0.49) · Shared UnifOMR via [`blackhawk-unifomr`](https://github.com/nighthawk-apps/blackhawk) `0.4.7` · Aligns with Nighthawk Android `3.3.02`, iOS `3.3.02`, Desktop `3.3.2`, and Moonshine `3.3.2`. Public testnet clients use `https://testnet.lightwalletd.com`.

## Overview

- **Default binary:** Compact-block sync for wallet trial decryption (`omit_omr_clues` strips unused OMR clues on `GetCompactOutputBodies`), nullifiers, note commitments, checkpoints, and mempool-verified broadcast.
- **Opt-in UnifOMR (`--features unifomr`):** Experimental `unifomr-v2` detector (`~30 MiB` seeded raw-NTT det-keys, `40 KiB` digests, parsed key pool) + fixed-shape message PIR (`FetchPirMessages`) and a recipient-signed, bucketed clue-key directory (`GetClueKeyBucket`).
- **Fail-closed transport:** Cleartext is permitted only on loopback (`127.0.0.1` / `::1` / `localhost`); public binds require TLS PEM certs.

## Prerequisites & build

Requires **Rust 1.97+** (edition 2024), **`protoc`** (`brew install protobuf`), a running **`darkfid`** JSON-RPC node, and sibling checkouts of `../darkfi-nighthawk-testnet` (`4567ceb9b`) and `../blackhawk`.

```bash
# Clones/updates sibling darkfi-nighthawk-testnet and builds the default binary
./scripts/build.sh
# Binary: ./target/release/darkfi-lightwalletd

# Optional: build with experimental UnifOMR
./scripts/build.sh --features unifomr

# Unit tests
cargo test --release --lib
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
- [UnifOMR limits](docs/unifomr_mvp_limits.md) · [Sync speed plan](docs/wallet-sync-speed-plan.md) · [Verification checklist](docs/verification-checklist.md)
- [Changelog](CHANGELOG.md) · [Contributing & Releasing](CONTRIBUTING.md)

## Related projects

[`blackhawk`](../blackhawk) · [`moonshine`](../moonshine) · [`nighthawk-desktop`](../nighthawk-desktop) · [`nighthawk-android-wallet`](../nighthawk-android-wallet) · [`nighthawk-ios-wallet`](../nighthawk-ios-wallet)

## License

Copyright (C) 2026 Nighthawk Apps — **AGPL-3.0-or-later** ([`LICENSE`](LICENSE), [`COPYRIGHT`](COPYRIGHT)).
