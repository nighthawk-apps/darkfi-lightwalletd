# What proves each feature

Automated checks run on every push. Run the manual ones before a release.

## Automated

| Feature | Command |
|---|---|
| Default server: compact blocks, padding, limits, reorgs, TLS rules, config | `cargo test --locked --all-targets` |
| UnifOMR server: range counts, windows, sessions, both rounds, clue-key directory | `cargo test --locked --release --features unifomr` |
| Parsers and window rules hold for random input | `scripts/fuzz.sh all 60` ([targets](../fuzz/README.md)) |
| Lints and advisories | `cargo clippy` for both feature sets, `cargo deny --locked --all-features check advisories sources` |
| Docs match the code | `python3 scripts/check-docs.py` |

## Against a running server

Start a server on `127.0.0.1:9067` first. The scripts refuse the public testnet address.

| Feature | Command |
|---|---|
| UnifOMR: directory, session upload, range counts. Digest and Round 2 only if the chain has a window | `scripts/e2e_unifomr_matrix.sh` |
| Payments between Moonshine and the Blackhawk wallets on localnet | `scripts/e2e_localnet_clients.sh` |
| Many mixed payments on localnet, UnifOMR and trial decryption | `scripts/e2e_1000_mixed.sh` |
| Transactions that are already on testnet | `E2E_TX_HASHES="…" scripts/e2e_tx_matrix.sh` |
| An AI agent on the public testnet, read-only | `blackhawk/scripts/mcp-agent-e2e.py` |

## By hand, on devices

- [ ] A payment from each client reaches each other client and confirms.
- [ ] A payment to an unregistered recipient arrives with trial decryption.
- [ ] With UnifOMR on, a chain with a window: both rounds find a payment, and more than 20 stop with a clear message.
- [ ] A restart, a rescan and a return from the background lose no payment and duplicate none.
- [ ] A failed send or sync shows as failed.
- [ ] Release logs hold no seed, key, address or transaction ID.
