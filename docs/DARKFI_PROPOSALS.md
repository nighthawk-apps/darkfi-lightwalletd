# Proposals for upstream DarkFi

Changes that would help every DarkFi wallet and belong in [DarkFi itself](https://git.dark.fi/darkrenaissance/darkfi). They are open for discussion there; Nighthawk works without them.

## 1. Secret zeroization in wallet key paths

**Problem.** Mnemonic → `SecretKey` derivation and note decryption paths often
leave seed material in `String` / heap buffers without `zeroize`.

**Recommended fix.** Adopt `zeroize` / `ZeroizeOnDrop` on seed buffers in
`bin/drk` key import and money secret loaders; prefer borrowing over cloning
mnemonics across plugin boundaries.

**Why.** Reduces secret lifetime in process memory for all frontends (app, drk CLI).

## 2. Exclusive wallet mutation locking

**Problem.** Wallet DB mutations (spend marking, coin insert, keygen) can race
under shared locks when sync and send run concurrently.

**Recommended fix.** Document and enforce a single-writer wallet mutex API in
`Drk` (or make `WalletDb` ops explicitly serialized with clear async semantics)
so FFI/GUI layers do not invent divergent locking.

**Why.** Prevents TOCTOU between sync coin discovery and spend marking.

## 3. Optional compact-block / scan cache encryption

**Problem.** Compact-block caches and Merkle/scan side stores are often plaintext
on disk even when the wallet DB is encrypted.

**Recommended fix.** Provide an optional encrypted sled/sqlite cache keyed from
the wallet passphrase (or a derived subkey), with clear docs that caches are
recoverable by resync if lost.

**Why.** Reduces forensic recovery of sync interest / note ciphertext blobs.

## 4. Address / payment-key ownership proofs as a reusable primitive

**Problem.** Nighthawk LWD now requires Schnorr ownership proofs for UnifOMR
clue-PK directory registration (`DarkFi-UnifOMR-v4-CluePK`). Similar patterns
will recur for any off-chain directory keyed by payment pubkey.

**Recommended fix.** Export a small SDK helper:
`sign_payment_binding(sk, domain, payload) / verify_payment_binding(pk, …)`
with domain separation constants, rather than each app inventing transcripts.

**Why.** Avoids divergent Schnorr transcripts across ecosystem services.

## 5. Transaction “hint” commitments for off-chain metadata

**Problem.** UnifOMR clues sit outside the consensus-signed tx bytes, enabling
first-writer races on light servers.

**Recommended fix (long-term).** Consensus-native or tx-committed clue/hint
commitment (e.g. hash of clue bound into a signed ephemeral field or output
metadata), so light servers can reject unbound clues.

**Why.** Removes class of unsigned-hint poisoning without trusting LWD peer bind.

## Not for upstream

- The UniFFI interface (`blackhawk`)
- UnifOMR, the lightwalletd gRPC API and its clue-key directory
- Certificate pinning for lightwalletd clients
- App settings and screens
