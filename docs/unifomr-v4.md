# UnifOMR v4

This is the reference for UnifOMR in every Nighthawk repository. The others link here. Byte layouts, parameters and test vectors are in [`WIRE.md`](https://github.com/nighthawk-apps/blackhawk/blob/main/crates/blackhawk-unifomr/WIRE.md) of the `blackhawk-unifomr` crate, which server and wallets share.

UnifOMR (ePrint 2026/910) lets a wallet find its payments without trial-decrypting every output, and without telling the server which outputs are its own. It is an **experimental opt-in**. Wallets sync by padded trial decryption unless the user turns UnifOMR on, and trial decryption is also the way back when UnifOMR cannot continue. A server offers it only when built with `--features unifomr`.

The scheme name is `unifomr-v4` and it belongs to proto `4.0.0`. Nothing from an earlier version is accepted: [compatibility](#compatibility).

**Current versions:** lightwalletd 0.3.29, `blackhawk` 0.4.15, Moonshine 3.5.1, desktop 3.5.1, Android 3.5.01, iOS 3.5.01.

## When to use it

UnifOMR v4 is meant for **busy chains**. On a quiet chain it costs more total traffic than normal sync.

- **Daily key cost.** A wallet uploads 32,606,986 bytes (31.1 MiB) of session keys every 24 hours, however little happens on the chain.
- **Per window.** A window covers up to 4,096 blocks with 2,560 to 32,768 messages. Its cost depends only on the number of messages:

| Messages in the window | Round 1 download | Round 2 upload | Round 2 download |
|---|---|---|---|
| 4,096 | 40,965 B digest | 110,745 B | 885,504 B |
| 32,768 | 327,685 B digest | 701,385 B | 885,504 B |

  Slot heights add 4 bytes and 2 bytes for each block of the window to Round 1. These are message sizes without gRPC framing.
- **Quiet ranges** are downloaded in full and trial-decrypted, as in normal sync. A chain that never has 2,560 messages in 4,096 blocks has no windows at all, and UnifOMR then only adds the key upload. Wallets should not upload keys before the counts show a window.

## What each mode receives

| Payment | Trial decryption (default) | UnifOMR, quiet range | UnifOMR, window |
|---|---|---|---|
| Sent with a clue, through the lightwalletd you use | Received | Received | Received |
| Sent without a clue (`drk`, or the recipient is not in the directory) | Received | Received | **Not seen** |
| Sent through another lightwalletd | Received | Received | **Not seen** |
| Sent with a note larger than 544 bytes. No Nighthawk wallet makes one | Received | Received | **Not seen** |
| More than 20 matches in one window | Received | Received | **The wallet stops** at the block that does not fit: [overflow](#overflow) |

Payments that a window did not show are found by a rescan with UnifOMR off.

**Clues are off-chain.** They are not part of a DarkFi transaction. The server that relays a transaction keeps its clues for up to 24 hours and stores them with the block when it confirms. Other servers never see them, and a server that rebuilds its cache loses the clues of older blocks. This is why trial decryption is the default.

**DarkFi payments are not post-quantum.** Clues, detection keys and queries use lattice cryptography. The payments they point to do not: their notes, commitments, signatures and proofs rest on elliptic curves. UnifOMR does not change that.

## Terms

- **Clue:** 2,573 bytes that a sender attaches to an output. Only the holder of the recipient's detection secret can tell whom it is for.
- **Message:** an output with a valid clue whose encoded record fits a 1,170-byte slot. An output that fails either test has no slot and is not counted.
- **Range:** 1,024 blocks. Range `r` is heights `1024r` to `1024r + 1023`. It is closed when its last height is at or below the tip.
- **Window:** consecutive blocks that wallets read with UnifOMR, as derived from the published counts.

## RPCs

All are in [`proto/lightwallet.proto`](../proto/lightwallet.proto).

| RPC | Purpose |
|---|---|
| `GetOmrCapabilities` | Whether UnifOMR is on, and the scheme name. The only one of these that a server without UnifOMR answers. The others return `UNIMPLEMENTED` |
| `GetOmrRangeCounts` | Message counts of closed ranges |
| `RegisterOmrSession` | Upload the session keys, get a handle |
| `GetOmrDigest` | Round 1: the encrypted digest of one window |
| `FetchCompactPir` | Round 2: up to 20 messages of the same window |
| `RegisterCluePublicKey` | Publish the clue key of a payment address |
| `GetClueDirectoryInfo` | Mode, content hash and size of the directory |
| `GetClueDirectorySnapshot` | The whole directory |

| Status | Meaning | What a wallet does |
|---|---|---|
| `INVALID_ARGUMENT` | Malformed request, or keys of another version or network | Stops with an error |
| `NOT_FOUND` | The session handle is unknown or expired | Registers again |
| `FAILED_PRECONDITION` | Counts, digest, Round 2: not a published window, or blocks were pruned. Clue key: the directory is full | Reads the counts again. For a clue key: keeps working and can share the key in chat |
| `ABORTED` | The window's last block changed, or its blocks are not one chain | Starts the window again from Round 1 |
| `ALREADY_EXISTS` | A newer version of this clue key is stored, or another key at this version | Shows an error |
| `RESOURCE_EXHAUSTED` | A rate or source limit | Waits and retries |
| `UNAVAILABLE` | Ranges are still being counted, or no worker was free for 30 seconds | Retries |

None of these errors may lead to `GetCompactOutputBodies`, to another scheme or to a direct connection. A wallet that is still behind says so.

## Range counts and windows

The server counts the messages of every closed range. `GetOmrRangeCounts(first_range)` returns up to 512 consecutive counts together with the tip they belong to. The answer may hold fewer ranges than are closed: ask again from the next one. A range with more than 32,768 messages also carries its 1,024 per-block counts.

Wallets and server run the same function, `blackhawk_unifomr::plan_sync`, on these counts. In each group of four ranges it takes the smallest aligned window with at least 2,560 messages:

1. every single range that reaches 2,560;
2. then each pair without a window in it that reaches 2,560;
3. then the whole group, if it has no window in it and reaches 2,560.

Pairs and groups count only once all their ranges are closed. A range above 32,768 messages is split between blocks into runs of at most 32,768. A run of 2,560 or more is a window.

**Everything else is downloaded in full** with `GetCompactOutputBodies` and trial-decrypted: quiet ranges, short runs, the blocks after the last closed range, and a single block with more than 32,768 messages. This is the only case in which a wallet in UnifOMR mode calls `GetCompactOutputBodies`. The server accepts such a run also when it is shorter than a padded bucket, because it is published.

The choice uses public data only. It never depends on matches, balances or earlier results, so a request says no more than how far a wallet has read. A server that publishes false counts can change how much is downloaded, not what a wallet reveals. A wallet rejects a window whose slot heights disagree with the published count.

## Session

`RegisterOmrSession` streams `detection_key || evaluation_key`, 31,490,055 and 1,116,931 bytes, in chunks of up to 4 MiB (1 MiB is recommended). The version, network and scheme bytes at the front are checked first, so a wrong client fails before it has sent 31 MiB.

The server answers with a random 32-byte handle and an expiry time, 24 hours by default. The handle is not derived from the keys. Keys live only in memory: they are never written to disk or logged, and a restart drops them.

A wallet encrypts its detection key anew for each session, and derives the evaluation key's secret from its seed and a new random salt. One session belongs to one wallet. Its one detection key covers all of the wallet's addresses.

## Round 1: detection

`GetOmrDigest(handle, window)` returns the BFV digest with one SIMD slot for each message, the slot heights (`start_height`, then a message count for each block) and `window_end_hash`. The wallet decrypts the digest and learns which slots are its own. A false match has a probability of about 8.4 × 10⁻⁸ per message.

The range must be exactly one published window. A wallet that starts inside one asks for the whole window and skips the messages of blocks it already has.

## Round 2: retrieval

A wallet sends **exactly one** `FetchCompactPir` request per window, also when nothing matched or too much did. The number of query ciphertexts depends only on the window's message count and its last block hash. The answer always holds 24 ciphertexts, one per bucket.

Messages are packed seven to a plaintext and stored in 4 of 24 buckets, which are derived from `window_end_hash`. The query selects one plaintext in every bucket. A bucket without a match selects a random one, so the server sees the same request in all cases.

`expected_end_hash` must be the hash from Round 1. After a reorg the server answers `ABORTED` and the wallet starts the window again.

The wallet checks everything it decrypts: lengths, padding, heights, block hashes and repeated coins. One failure rejects the whole window. It then checks the coins against the note commitments of the chain before it credits them.

### Overflow

**A window returns at most 20 messages.** Change from the wallet's own payments counts too. When more than 20 match, or the matches cannot be given distinct buckets, the wallet credits every block before the first one that does not fit. It must not mark that block as read.

**The halt is observable.** The request itself looks like any other. But a wallet that stops there, or that later downloads this old range for trial decryption, shows the server that something unusual happened in that window, and the server can guess why. Someone who knows an address in the directory can cause this on purpose by sending it more than 20 payments in one window. It costs them the fees and can neither take nor hide funds: a rescan with UnifOMR off reads the block.

## Clue-key directory

A sender needs the recipient's 2,596-byte clue key. A DarkFi address has no room for it, so the server keeps a directory.

- **Registration.** `RegisterCluePublicKey` carries the payment key, the clue key, a version and the recipient's Schnorr signature over `DarkFi-UnifOMR-v4-CluePK || network || version || payment key || clue key`. The server returns the signature unchanged and senders verify it, so the server cannot swap a key.
- **Versions** start at 1 and never go down. A version never changes its key.
- **Lookup.** The published mode is 1: senders download the whole directory and look the recipient up locally. The server does not learn whom they pay. Wallets reject every other mode, including 0. A sender whose copy has the current `epoch_id` needs no download, and recomputes that hash after each one.
- **Not listed.** There are no decoys. An unknown recipient gets a payment without a clue, which trial decryption finds.
- **Expiry.** An entry that was not registered again for 7 days is removed. Wallets register when they start a session.

**The directory holds at most 512 entries.** The limit is temporary: a full download does not scale, and a private lookup for larger directories is not part of v4. A full directory refuses new addresses with `FAILED_PRECONDITION`, and updates of listed addresses still work. A clue key can also be shared in an encrypted chat, which needs no directory.

One source address (IPv4, or IPv6 `/64`) can add 16 new payment addresses a day (`clue_dir_new_keys_per_day`). Someone with many source addresses can still fill the directory. Wallets behind one Tor exit share its limit.

## Attaching clues

A sender passes the recipient's clue in `RawTransaction.omr_clue`, with the index of its output, and the clues of its own change outputs in `extra_omr_clues`. `SendResponse.clue_accepted` says whether they were stored. A refused clue never fails the payment.

There is no separate call to attach a clue. Only the address that sent a transaction first can attach clues to it, also when it sends it again.

## What the server learns

- **From every UnifOMR wallet:** its network address (unless it uses Tor or Nym), when it starts a session, and which published windows it reads. All requests of one session share a handle, so they can be linked for up to 24 hours.
- **Not:** which messages match, how many, or whether any did. The exceptions are the observable halt above and the next point.
- **A server that cheats** can leave out clues, messages or directory entries. The wallet then misses payments in UnifOMR mode, and trial decryption against the chain's commitments finds them. It can also corrupt one stored plaintext and watch whether a wallet stops, which hints at what the wallet selected. Wallets answer such a failure with a visible error, not with a retry elsewhere.
- **Directory registrations** link a payment address to the source address that registered it. The list of registered payment addresses is public.

## Server limits

Settings are described in [`lightwalletd.toml.example`](../lightwalletd.toml.example).

| Limit | Value |
|---|---|
| Session upload | Exactly 32,606,986 bytes, at most 4,096 chunks. 2 at a time for each source (`max_uploads_per_ip`), 512 MiB in flight (`upload_budget_mib`), 300 s in total (`upload_deadline_s`), 60 s between chunks |
| Sessions | 2 for each source, 4,096 (`detection_pool_handles`), 8 GiB (`detection_pool_mib`), 24 hours (`detection_key_ttl_secs`). One takes 71.5 MiB, so 8 GiB hold 114. The least recently used one makes room |
| Uploads and digests | 30 a minute for each source (`omr_rate_limit_per_min`) |
| Round 2 | 120 query ciphertexts a minute for each source, 1 request at a time |
| Workers | 2 for keys and digests, 2 for Round 2 (`fhe_workers` each), on shared threads (`omr_rayon_threads`) |
| Prepared windows | 1,152 MiB (`omr_window_cache_mib`). A window takes 64 MiB for every 4,096 messages |
| Messages for Round 2 | 256 MiB |
| Clue-key registrations | 32 a minute for each source, 16 new addresses a day (`clue_dir_new_keys_per_day`) |
| Directory reads | 60 units a minute for each source. The info costs 1, a snapshot 10 |
| Clue hints | 24 hours, only from the first sender of the transaction |

Pruning keeps whole groups of 4,096 blocks, because a window needs all of its blocks. Measured times and sizes are in the [extended README](readme-extended.md#measured-unifomr-timings).

## Compatibility

Server and wallets need the same major proto version. There is no translation between versions:

- Clues, clue keys, detection keys and digests of v1 to v3 (scheme byte `0x05`) are refused.
- A server that is updated from proto 3 drops the old clue keys and clues, and reads the blocks from darkfid again.
- Wallets publish their clue key again with the first session.

The history of earlier versions is in the [crate's README](https://github.com/nighthawk-apps/blackhawk/blob/main/crates/blackhawk-unifomr/README.md#version-history). The check against a running server is `scripts/e2e_unifomr_matrix.sh`.
