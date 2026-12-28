# UnifOMR: parameters, limits and guarantees

This is the reference for every Nighthawk repository; the others link here. The file name is from the first prototype.

UnifOMR v3 is an **experimental opt-in**. Wallets sync by padded trial decryption unless the user turns UnifOMR on, and the server offers it only when built with `--features unifomr`. "v3" is the protocol that came with proto `3.0.0`: recipient-signed clue-key buckets and fixed-shape message PIR. The scheme string on the wire stays `unifomr-v2`, because the clue cryptography did not change. Byte layouts are in [`WIRE.md`](https://github.com/nighthawk-apps/blackhawk/blob/main/crates/blackhawk-unifomr/WIRE.md).

**Current release:** lightwalletd 0.3.27, `blackhawk` 0.4.13, Moonshine 3.4.1, desktop 3.4.1, Android 3.4.01, iOS 3.4.01.

## What each mode receives

| Payment | Trial decryption (default) | UnifOMR (opt-in) |
|---|---|---|
| Sent with a clue, through the lightwalletd you use | Received | Received |
| Sent without a clue (`drk`, or the recipient never registered) | Received | **Not seen** |
| Sent through another lightwalletd | Received | **Not seen** |
| Sent with a note larger than 544 bytes. No Nighthawk wallet makes one: their memos end at 255 bytes | Received | **Not seen** |

In UnifOMR mode a wallet never calls `GetCompactOutputBodies` and never falls back to trial decryption. After five failures in a row it stops and shows an error. A rescan with UnifOMR off finds what it missed; in Moonshine, `moonshine sync --force-trial` does the same.

- **A rescan with UnifOMR on** finds only the payments of the table's UnifOMR column. Payments that trial decryption had found before are missing until you rescan with UnifOMR off.
- **Additional addresses:** a wallet registers and asks for its first 16 addresses. Payments to further ones are not seen. A wallet restored from its phrase learns how many addresses it had from trial decryption only, so restore with UnifOMR off.

## Cryptographic parameters

Paper Table 1 **Param2** (ePrint 2026/910), defined in `blackhawk-unifomr/src/params.rs`:

| Parameter | Value |
|---|---|
| `n` (`CLUE_N`) | 1024 |
| `q` (`CLUE_Q`, also the BFV plaintext modulus) | 1,032,193 |
| `h` (`CLUE_H`) | 80 |
| `r` (`CLUE_ERROR_BOUND`, tail bound) | 84 |
| Error distribution (`CLUE_ERROR_SIGMA`) | discrete Gaussian, σ = 0.5 |
| `ℓ` (`CLUE_ELL`, every bit is evaluated) | 2 |
| `r′` (`R_PRIME`) | 149 |
| BFV degree `D` | 4096 |
| BFV modulus | one 60-bit `Q_0`; message PIR uses `[32, 28]` bits |

| Size | Value |
|---|---|
| Detection key | about 30.03 MiB sent, about 64 MiB in server memory |
| Digest | 40 KiB for each group of 4,096 messages |
| Clue key | 2,596 bytes |
| Messages in a window | at most 32,768 (`MAX_OMR_MESSAGES`, 8 PIR stripes) |

A wrong match for one message needs both bits in range: `((2r′ + 1) / q)²` ≈ 8.4 × 10⁻⁸, about 2⁻²³·⁵. The noise of a true match has σ ≈ 5.5, so `r′` is about 27σ and a missed match is negligible.

## How a window works

1. **Key.** `RegisterDetectionKey` streams the key in chunks of about 1 MiB and returns a random 32-byte handle. The server keeps the key only in memory, for 24 hours.
2. **Digest.** `GetUnifOmrDigestFromPool` evaluates a padded power-of-two window. Each message has its own SIMD slot, so many clues at one height cannot hide another. The answer is switched from `Q_0` to `q` to stay small.
3. **Messages.** `FetchPirMessages` always streams 568 limbs for each stripe, with an all-zero selection when nothing matched. The server learns the window, not whether anything matched.
4. **Reorg check.** Round 2 carries `expected_end_hash` from Round 1's `window_end_hash`. The server answers `ABORTED` if the chain changed in between.

If a window holds more messages than the limit, the server stops at a whole height and sets `complete = false`. The wallet moves its cursor only to the last height the digest covered.

## Differences from the paper

- **Two rounds.** The paper puts the payload in the digest. Here a second round fetches messages by multi-hot SealPIR, about 18.6 MB for each stripe of a window.
- **Clue-key directory.** A DarkFi address has no room for a 2.6 KB key, so the server keeps a directory. Each entry has a Schnorr proof by the recipient's payment key over `domain ‖ network ‖ key_version ‖ payment_key ‖ clue_key`. Senders check it, so the server cannot swap a key. A lookup returns a whole bucket of 256, so the server learns the bucket, not the recipient. There are no decoys: an unregistered recipient is absent. The Nighthawk apps then stop a transfer with an error, as long as UnifOMR is on; Moonshine and DAO payments go out without a clue.
- **Clues are off-chain.** They stay for 24 hours on the server that relayed the transaction. This is why trial decryption is the default.

## Server limits

These do not depend on the cryptographic parameters. Do not remove them.

| Limit | Value |
|---|---|
| Detection key size | 40 MiB for each key (`max_detection_key_bytes`), 80 MiB and 16 keys for each upload |
| Keys in the pool | 4,096 handles or 8 GiB, two handles for each peer |
| Uploads | 512 MiB in flight, two for each IP, 300 s deadline |
| Digest requests | 30 a minute for each IP (`omr_rate_limit_per_min`) |
| Message PIR | 4,096 units a minute for each IP, one at a time |
| Clue-key directory | 1,024 entries in a bucket, 64 new keys an hour for each bucket |
| Clue hints | 24 hours, accepted only from the peer that sent the transaction |

`RegisterCluePublicKey` rejects `key_version` 0 and any version lower than the stored one. An equal version is accepted only for the same clue key. Wallets always send 1, because the clue key does not rotate.

## Compatibility

The wire layout, `slot_heights`, `omit_omr_clues`, `FetchPirMessages` and `GetClueKeyBucket` change together. Server and wallets must have the same major proto version. All clients use the `blackhawk-unifomr` crate, so there is one implementation.

The end-to-end check is `scripts/e2e_unifomr_matrix.sh`, against a server on `127.0.0.1:9067`.
