# OMR Privacy Policy

UnifOMR-only (`scheme=0x05`).

## Session unlinkability

- UnifOMR detection keys are fresh BFV ciphertexts each request; ciphertext
  bytes differ even for the same wallet.
- Clue-key lookups (`GetClueKeyBucket`) return a whole 8-bit bucket of
  recipient-signed entries, so the server learns the bucket, not the
  recipient. There are no decoys: an unregistered recipient is absent and
  the sender sends without a clue.

## Timing / size padding

- Block range requests are padded to power-of-2 buckets (`pad_block_range`).
- UnifOMR digest evaluation uses a minimum processing delay so match count
  does not leak via latency.
- PIR stripe responses are length-prefixed.

## Fallback policy

1. Attempt UnifOMR via `GetUnifOmrDigestFromPool` + `FetchPirMessages`.
2. On OMR miss / failure threshold → trial decrypt compact blocks from
   lightwalletd (not darkfid). This covers recipients with no registered
   clue key.
3. Direct `darkfid.scan_blocks` is disabled on the mobile production path.

## At-rest notes

- Wallet secrets and seed material remain in the platform secure store /
  OS keychain; never logged.
