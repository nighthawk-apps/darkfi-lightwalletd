# darkfi-lightwalletd Operations Runbook

Operational guide for the Nighthawk DarkFi testnet lightwallet stack on Mac Studio (loopback gRPC behind **Cloudflare Tunnel** to `testnet.lightwalletd.com`).

---

## 1. Mac Studio `launchd` Service Stack

These run as user LaunchAgents under `~/Library/LaunchAgents/` (user `hawk`, repos in `~/GitHub/`):

| LaunchAgent Label | Purpose | Endpoint / Binding | Logs |
|---|---|---|---|
| `org.darkfi.darkfid` | DarkFi testnet full node (Tor P2P, RandomX validation, JSON-RPC, Stratum) | JSON-RPC `127.0.0.1:18345`<br>Stratum `127.0.0.1:18347` | `~/Library/Logs/darkfi/darkfid.*` |
| `org.darkfi.lightwalletd` | Compact-block & OMR gRPC server | gRPC `127.0.0.1:9067` (h2c loopback) | `~/Library/Logs/darkfi/lightwalletd.*` |
| `com.caddy.lightwalletd` | h2 TLS origin for cloudflared | `127.0.0.1:8443` → `9067` | None. `caddy.*` gets only the lines from starting and stopping |
| `com.cloudflare.lightwalletd` | Public HTTPS tunnel | `https://testnet.lightwalletd.com:443` → Caddy | `~/Library/Logs/darkfi/cloudflared.*` |
| `org.darkfi.xmrig` | Testnet CPU miner, optional. Off when the machine is needed for other work | `127.0.0.1:18347` | `~/Library/Logs/darkfi/xmrig.*` |

### Service Supervision Commands

Always manage `darkfid` and `lightwalletd` exclusively via `launchctl` — **never** run a second manual `darkfid` process alongside `org.darkfi.darkfid` (doing so causes `FjallError: Locked` restart loops).

```bash
launchctl list | grep -E 'darkfi|cloudflare|caddy'

# Restart lightwalletd cleanly after a binary or config update
launchctl kickstart -k "gui/$(id -u)/org.darkfi.lightwalletd"

# Restart darkfid (graceful stop + launchd restart)
launchctl kickstart -k "gui/$(id -u)/org.darkfi.darkfid"

# Temporarily stop / reload a LaunchAgent
launchctl bootout "gui/$(id -u)/org.darkfi.lightwalletd"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.darkfi.lightwalletd.plist"
```

### Cloudflare Tunnel gRPC (public `testnet.lightwalletd.com`)

Wallets hit **`https://testnet.lightwalletd.com:443`** with gRPC over HTTP/2. Three requirements:

1. **Zone setting:** Cloudflare dashboard → **Network** → **gRPC** → **On** (for `lightwalletd.com`).
2. **Connector transport:** `cloudflared` must use **HTTP/2 to the edge**, not QUIC (QUIC drops gRPC trailers → clients see `server closed the stream without sending trailers`). The repo script sets `protocol: http2` in `~/.cloudflared/nighthawk-lwd-testnet.yml` and `TUNNEL_TRANSPORT_PROTOCOL=http2` in `com.cloudflare.lightwalletd` LaunchAgent.
3. **Origin hop:** Prefer `LWD_ORIGIN_TLS_PORT=8443 ./scripts/setup-cloudflare-tunnel.sh --with-caddy` so cloudflared → **Caddy TLS (h2)** → **lightwalletd h2c :9067**. Caddy template uses `flush_interval -1` and `transport http { versions h2c 2 }`. It needs the Origin Certificate (`origin.pem`, `origin-key.pem`) and the Cloudflare Origin CA root (`origin_ca_rsa_root.pem`, or the file in `CF_ORIGIN_CA_POOL`) in `~/.cloudflared`.

**Caddy keeps no log on purpose.** Its default log records the IP address and headers of every client whose stream breaks off, so the template sends it to `output discard`. Do not take that out on a public server. To look for a fault, run Caddy by hand with a copy of the file that has another `log` block, and delete the output afterwards. `admin off` disables `caddy reload`, so restart it after a change: `launchctl kickstart -k "gui/$(id -u)/com.caddy.lightwalletd"`.

Regenerate tunnel + Caddy after pulling this repo:

```bash
cd ~/GitHub/darkfi-lightwalletd
LWD_PUBLIC_HOST=testnet.lightwalletd.com ./scripts/setup-cloudflare-tunnel.sh --with-caddy
```

Smoke from any host:

```bash
grpcurl -import-path proto -proto lightwallet.proto \
  testnet.lightwalletd.com:443 darkfi.lightwallet.DarkFiLightWallet/GetLightInfo
```

Loopback origin (Studio only):

```bash
grpcurl -insecure -import-path proto -proto lightwallet.proto \
  127.0.0.1:8443 darkfi.lightwallet.DarkFiLightWallet/GetLightInfo
```

### Build & Deploy `darkfi-lightwalletd` on Mac Studio

Use the **stable** Rust toolchain on macOS (nightly breaks `branches 0.4.6`). The public testnet server runs with UnifOMR, so build with `--features unifomr`; clients keep UnifOMR opt-in. A default build turns UnifOMR off for every client.

```bash
cd ~/GitHub/darkfi-lightwalletd
RUSTUP_TOOLCHAIN=stable cargo build --release --locked --features unifomr
./scripts/deploy-studio-lwd.sh
~/bin/darkfi-lightwalletd --version
grpcurl -import-path proto -proto lightwallet.proto -d '{}' \
  testnet.lightwalletd.com:443 darkfi.lightwallet.DarkFiLightWallet/GetOmrCapabilities
```

`GetOmrCapabilities` must answer `"enabled": true` and `"scheme": "unifomr-v4"`. The deploy script defaults `STUDIO_REPO_DIR` to the checkout root locally (or `~/GitHub/darkfi-lightwalletd` on `--remote` unless overridden). It refuses a binary whose `--version` lacks `+unifomr` before it stops the running service. After the restart it checks loopback listen and `GetOmrCapabilities` (needs `grpcurl`), rolls back to the previous binary on any failure, and removes the `.prev` backups on success. The build needs `../blackhawk` at the commit in `.github/workflows/ci.yml` `BLACKHAWK_PIN` and `../darkfi-nighthawk-testnet` at `scripts/darkfi.rev`.

> **CPU headroom note (`org.darkfi.xmrig`):** Run `xmrig` on one core only (`-t 1 --randomx-init=1`). The machine has other main work. launchd restarts the miner, so set this in the plist, then `launchctl bootout` and `bootstrap` the service.

---

## 2. `trusted_proxies` & rate limits behind the tunnel

Because cloudflared/Caddy terminate TLS and forward gRPC over loopback, `~/.config/darkfi/lightwalletd.toml` **must** list loopback in `trusted_proxies`:

```toml
grpc_listen = "127.0.0.1:9067"
trusted_proxies = ["127.0.0.1", "::1"]

# Multi-tester public testnet budgets (per client IP per minute)
rpc_rate_limit_per_min = 600
omr_rate_limit_per_min = 30
max_connections = 512
max_streams_per_conn = 256
```

### How Peer Accounting Works
- When the TCP source IP matches `trusted_proxies` (including IPv4-mapped IPv6 `::ffff:127.0.0.1`), `darkfi-lightwalletd` walks **all** `x-forwarded-for` HTTP/2 metadata headers and comma-separated hops **right-to-left**, skipping trusted proxy entries and selecting the **rightmost untrusted IP**.
- Client-spoofed leftmost hops or prepended HTTP/2 `x-forwarded-for` headers are ignored, preventing attackers from bypassing per-IP rate limits behind the tunnel.
- Direct connections from untrusted peers ignore `x-forwarded-for` completely and use the TCP peer address.
- Caddy has its own `trusted_proxies`, and by default it drops the `x-forwarded-for` that cloudflared sends. The template sets `servers { trusted_proxies static 127.0.0.1/32 ::1/128; trusted_proxies_strict }`. In a `~/.cloudflared/Caddyfile-lwd` without that block, every wallet counts as `127.0.0.1`: they share one rate limit, and `SendTransaction` cannot tell the sender of a transaction from someone who sends it again with other clues. Add the block and restart Caddy.
- Without `trusted_proxies = ["127.0.0.1", "::1"]`, every external tester behind the tunnel would share one `127.0.0.1` bucket and one per-IP stream cap (16), and lock each other out during initial sync.

### Observability (`lightwalletd::metrics`)
Every 60 seconds, `darkfi-lightwalletd` emits a lock-free `INFO` summary line:

```text
INFO lightwalletd::metrics: summary: rpc_requests=1420 (+84) rate_limited=0 (+0) active_streams=2 stream_rejected=0 stream_rejected_per_ip=0 sendtx_rejected=0 omr_digests=0 omr_ms=0 pir_reqs=0 pir_query_cts=0 pir_ms=0 tip_height=91840 tip_age=7s
```

- Watch `rate_limited`, `stream_rejected`, `stream_rejected_per_ip`, and `sendtx_rejected` deltas during tester bursts; raise `rpc_rate_limit_per_min`, `max_concurrent_stream_rpcs`, `max_concurrent_stream_rpcs_per_ip`, or `max_concurrent_sendtx_mib` if healthy wallets hit `RESOURCE_EXHAUSTED` or `UNAVAILABLE`.
- Watch `tip_age`: if `tip_age` grows beyond ~120s, check `org.darkfi.darkfid` health (`ChainPoller` backs off exponentially up to `max_backoff_secs = 300s` when `darkfid` is unreachable and logs an error after 5 minutes).

---

## 3. Log Rotation & Disk Monitoring

### Log Verbosity
Keep `RUST_LOG=info` in `org.darkfi.lightwalletd.plist` (set automatically by `scripts/deploy-studio-lwd.sh`). Do **not** leave `-vv` or `RUST_LOG=trace` enabled in production — `h2` HTTP/2 frame logging can grow logs by gigabytes per day.

### Log Rotation (`newsyslog` on macOS)
Create `/etc/newsyslog.d/darkfi.conf` (root-owned, `0644`) to rotate logs at 50 MB and keep 5 compressed archives without restarting `launchd` agents (`N` = no signal, or use `copytruncate` semantics):

```text
# logfilename                                          [owner:group]  mode count size(KB) when flags
/Users/hawk/Library/Logs/darkfi/lightwalletd.out.log   hawk:staff     644  5     51200    *    JCN
/Users/hawk/Library/Logs/darkfi/lightwalletd.err.log   hawk:staff     644  5     51200    *    JCN
/Users/hawk/Library/Logs/darkfi/darkfid.stdout         hawk:staff     644  3     51200    *    JCN
/Users/hawk/Library/Logs/darkfi/darkfid.stderr         hawk:staff     644  3     51200    *    JCN
```

Validate with `sudo newsyslog -n -v`. If LaunchAgents hold open file descriptors across rotation, periodically truncate in place (`: > ~/Library/Logs/darkfi/lightwalletd.out.log`) or bounce the agent during a maintenance window.

### Disk Space Monitoring
Alert if root volume free space drops below **20 GiB** or **15% free**:

```bash
df -h /
du -sh ~/Library/Logs/darkfi ~/.local/share/darkfi/* ~/GitHub/*/target 2>/dev/null
```

Safe cleanup targets when reclaiming space:
- Stale Rust debug build directories (`~/GitHub/*/target/debug`) and old Xcode `DerivedData`.
- Rotated / stale log files under `~/Library/Logs/darkfi/`.
- **Never** delete live `darkfid` data or `~/.local/share/darkfi/lightwalletd_cache/testnet` while the service is running. If `lightwalletd_cache` must be rebuilt from scratch, stop `org.darkfi.lightwalletd` first, remove the cache directory, and restart (compact blocks rebuild automatically from `darkfid`; registered clue public keys are lost, and wallets register them again on their next session).
- An update that changes the cache format rebuilds the blocks by itself at the first start, and keeps the clue keys and recent clues. The update from proto 3 to 4 also drops those, because the old scheme is gone, and wallets register again. Update the server and the wallets together: they refuse each other's versions. Wallets see an old tip until it is done, so do not stop the service during the rebuild. The changelog names such updates.

---

## 4. TLS Leaf Certificate Pin Rotation Runbook

Nighthawk clients enforce **fail-closed leaf DER SHA-256 certificate pinning** on remote `https://` endpoints (see [`TLS_PINNING.md`](TLS_PINNING.md)).

- **Current live testnet endpoint:** `https://testnet.lightwalletd.com:443`
- **Current leaf pin:** `83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1` (Cloudflare Universal SSL edge certificate, valid from 2027-01-01 20:25 WITA until **2027-04-01** 21:24 WITA; Cloudflare renewed it early, ahead of the previous 2027-02-01 expiry). Wallets that ship before then need the next pin as well.
- **Backup leaf pin:** `929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2` (the leaf retired on 2027-01-01). Clients ship it next to the current pin, so a Cloudflare rollback to that certificate still connects. It does not cover the next renewal: Cloudflare chooses the next key and renewal time, so a true next-renewal backup needs a certificate we control.

### Step 1: Compute the Live Leaf DER SHA-256 Pin & Expiry

```bash
# Using the helper script:
./scripts/print_tls_pin.sh --host testnet.lightwalletd.com:443

# Or directly with openssl (prints validity window + 64-hex lowercase DER SHA-256 pin):
HOST="testnet.lightwalletd.com"
openssl s_client -servername "$HOST" -connect "$HOST:443" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates

openssl s_client -servername "$HOST" -connect "$HOST:443" </dev/null 2>/dev/null \
  | openssl x509 -outform DER \
  | openssl dgst -sha256 -hex
```

### Step 2: Roll Primary & Previous Pins Across Clients

Clients that support dual-pin rotation accept both a **primary** pin and a **previous/backup** pin so rolling updates do not break in-flight builds:

1. **Before rotation (planned self-hosted cert renewal):**
   - Generate or stage the next certificate, compute its 64-hex leaf DER SHA-256 pin (`NEW_PIN`).
   - Ship a lockstep client release setting `primary = NEW_PIN` and `previous = CURRENT_PIN` (or vice versa during overlap) across:
     - `nighthawk-android-wallet` (`gradle.properties` / `LIGHTWALLET_TLS_PIN_SHA256` + `LIGHTWALLET_TLS_PIN_PREVIOUS_SHA256` if configured)
     - `nighthawk-ios-wallet` (`project.pbxproj` / `LightwalletTlsPin.swift`)
     - `nighthawk-desktop` (default pin constants + `prefs.json` override)
     - `moonshine` (default testnet pin constant)
     - `nighthawk-android-wallet/docs/VERSION_LOCKSTEP.md`, `docs/OPERATIONS.md` and `docs/mcp-agents.md` here, and Mac Studio `~/.local/share/darkfi/studio-lwd-endpoint.env`
   - Deploy the new certificate on the server and restart `lightwalletd` / TLS terminator.
2. **After unexpected edge certificate rotation:**
   - Compute `NEW_PIN` with Step 1 immediately.
   - Move the expired pin to `previous` (or retire it once expired) and set `primary = NEW_PIN` in all four clients, `VERSION_LOCKSTEP.md`, and `studio-lwd-endpoint.env`.
3. **Verify Fail-Closed Behavior:**
   - Confirm a client configured with `NEW_PIN` succeeds (`moonshine status` / `GetLightInfo`).
   - Confirm a client configured with a deliberately wrong 64-hex pin fails closed (non-zero exit, connection refused before gRPC RPCs execute).

Enable **gRPC** for `lightwalletd.com` in the Cloudflare dashboard (**Network → gRPC**).

---

## Anti-spam decision: contract deployments (2027-01-02)

**Context.** On January 2 the testnet was flooded with contract deployments. Each `DeployV1` transaction carried about 6 deploys, and each of their circuits cost `darkfid` about 12 s of CPU for halo2 `Params` and keygen. A single transaction held darkfid's write lock for up to 76 s and stalled its RPC. Rate limits could not help: the sends were already under 3 per 10 s.

**Decision.** The public gateway relays only calls to the Money and DAO contracts.

- `SendTransaction` refuses a transaction with no calls, or with any call to another contract (deployments included), with `PERMISSION_DENIED` and `contract not accepted by this gateway`. Bytes that are not a transaction get `INVALID_ARGUMENT` and `malformed transaction`. Neither reaches `darkfid`.
- One client IP (IPv4, or IPv6 `/64`) may have 16 streaming RPCs open at a time: `max_concurrent_stream_rpcs_per_ip`, default `16`, `0` disables it. More get `UNAVAILABLE` and `too many active streaming requests from this IP; retry shortly`, and count in `stream_rejected_per_ip`. Clients behind one NAT or Tor exit share the cap.

**Trade-off.** Custom contracts cannot be deployed or called through `testnet.lightwalletd.com`. Users can submit those transactions through their own `darkfid`. Consensus is not affected: blocks with such transactions stay valid, and are synced and served as before. The filter covers only this gateway. Our `darkfid` still validates deployments that arrive over P2P or in blocks, at the same cost.

**Deliberately not done.**

- No local caps on circuits, `k`, or gas: a node with its own validity rules can fork off the network.
- Validation was not moved off the write lock.
- Blocking the sender's IP address was declined.
- The watchdog does not restart `darkfid` on RPC timeouts.

**Companion `darkfid` work (under test, not live).** A mempool-only pre-check, a `Params` cache, and Wasmer 7.6.0.

**Emergency switch.** To stop all sends through the gateway, set this in the `darkfid` config and restart `org.darkfi.darkfid`. Every wallet then gets `Transaction broadcast failed`, for payments too. Sync goes on, and so do transactions from P2P.

```toml
[network_config."testnet".rpc]
rpc_disabled_methods = ["tx.broadcast"]
```

**Rolling back lightwalletd.** If only the stream cap is the problem, set `max_concurrent_stream_rpcs_per_ip` higher (or to `0`) in `~/.config/darkfi/lightwalletd.toml` and restart `org.darkfi.lightwalletd`. The contract filter has no setting. To remove it, deploy the last commit without it, `01a2e0f`, which lets deployments through again. The deploy script goes back by itself only when a deploy fails, and keeps no older binary after a good one. The old binary ignores the new setting, and the cache format is the same.

```bash
cd ~/GitHub/darkfi-lightwalletd
git checkout 01a2e0f
RUSTUP_TOOLCHAIN=stable cargo build --release --locked --features unifomr
./scripts/deploy-studio-lwd.sh
git checkout main
```

**Revisit** when DarkFi upstream reprices keygen or caps the circuits per transaction.
