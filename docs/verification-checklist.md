# Verification checklist (UnifOMR / Nighthawk)

Use against a **standalone** `darkfi-lightwalletd` built with `unifomr`. The default binary is trial decryption and does not serve this checklist. Tick when proven.

## Protocol / sync

- [x] UnifOMR any-match: multi-clue height matches when own clue is not first (unit test)
- [x] Register clue PK for all wallet payment addresses (moonshine + mobile)
- [x] UnifOMR detection_keys cap raised to 16
- [x] Matrix: both registered / only sender / only receiver / neither — `GetClueKeyBucket` → UnifOMR clue, or no clue when the recipient is absent (`scripts/e2e_unifomr_matrix.sh`)
- [x] `GetUnifOmrDigestFromPool` decrypt round-trip on live LWD (64MB gRPC / 48MB key limits)
- [x] Fixed-shape message PIR `FetchPirMessages` (568 limbs every window; all-zero selection when nothing matched)
- [x] RLWE `n=1024` (paper Param2) with negacyclic mul
- [x] Android n=1024 parity (FFI / client crypto aligned with LWD)
- [x] PIR assemble length (length-prefixed SealPIR limbs / CompactBlock reassembly)
- [x] `R_PRIME=149` (paper `r′`) shipped; digest CTs modulus-switched to last BFV level (see `docs/unifomr_mvp_limits.md`)
- [x] Param2 `CLUE_ERROR_BOUND=84` / `CLUE_Q=1032193` active (archived MVP `r=2` not in use)
- [x] Clue hint 24h TTL (orphan `SendTransaction` clues)
- [x] Bucketed clue-key lookup `GetClueKeyBucket` with recipient-signed entries (no decoys, no attestation key)
- [x] Live e2e registration matrix on testnet LWD cache (both / recv_only / send_only / neither + `GetUnifOmrDigestFromPool`)
- [x] iOS/Android UnifOMR any-match unit parity (`test_unifomr_any_match_second_clue`)
- [ ] Receiver with clue PK registered receives via UnifOMR (`GetUnifOmrDigestFromPool` + `FetchPirMessages`) funded e2e
  - 2026-09-21: started live funded matrix (`scripts/e2e_funded_100_tx_matrix.sh`); broadcast UnifOMR sample txs `098e732e…` and `7280d595…` via local LWD 0.2.2. Blocked on spendable DRK for full 100-tx (alice/bob/carol/dave notes orphaned after merkle rebuild; need faucet/mining top-up).
- [ ] Sender with registered recipient builds UnifOMR clue and sees tx in history (funded)
- [ ] Sender without LWD / UnifOMR path fails closed (no legacy scheme)
- [ ] Receiver without UnifOMR matches discovers via trial decrypt
- [ ] Matrix: Android == iOS == Moonshine funded send/receive parity
- [ ] No duplicate notes after fallback
- [ ] No misses after restart, rescan, background/foreground
- [ ] No false-success UI when sync/broadcast failed
- [ ] Reorg fires UI callback / surfaces message; history consistent
- [ ] Tip regression on Moonshine rewinds sync height

## Privacy / security

- [x] Alternate LWD paths work without MoneyNote memo signaling (RPC + `omr_clue` / envelope)
- [x] Clue PK register/get rate-limited on LWD
- [x] Clue directory buckets: 1024-entry cap held under concurrent registration, full bucket → `RESOURCE_EXHAUSTED`, only keys unrefreshed for 7 days are evicted, 64 new keys per bucket per hour (unit tests)
- [x] `FetchPirMessages` rejects unpadded ranges and malformed queries before reading blocks, and never evicts Round-1 windows (unit tests)
- [x] Round 2 bound to the Round-1 chain: `window_end_hash` / `expected_end_hash`, `ABORTED` after a reorg (unit tests)
- [x] Payment memo not logged in clear at INFO (boolean only)
- [x] Instrumented tests do not log seed phrases
- [x] `darkfid_rpc_url` default unset (no hardcoded `:18345`)
- [x] iOS bootstrap network follows `STEALTH_MAINNET` / `STEALTH_TESTNET`
- [x] Android `useTor` follows `routeOutboundThroughTor`
- [x] Android `generateDmKeypair` uses UniFFI
- [x] Reorg callback wired (iOS `SDKSynchronizerLive`, Android `NativeDarkfiSynchronizer`)
- [x] Docs state UnifOMR `0x05`, no pool, no SQLCipher overclaim
- [ ] No PII/keys/addresses/txids in **release** builds (manual log review)
- [ ] Secrets only in Keychain / encrypted DataStore (manual review)
- [x] Documented MVP limits accepted for ship (`docs/unifomr_mvp_limits.md`)

## Build

- [x] UniFFI Kotlin/Swift regenerated after UDL (`darkfid_rpc_url`, `DmKeypair`)
- [x] Rebuild Android `.so` / iOS xcframework after FFI changes before release
- [x] Live registration matrix on testnet LWD (localnet darkfid optional; funded send/receive still open)
