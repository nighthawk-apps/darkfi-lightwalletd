# Deploy Hardening for Public darkfi-lightwalletd

Application limits (connection cap, SendTransaction size, rate limits) are configured in TOML — see `lightwalletd.toml.example`. This document covers **ops-layer** defenses in front of a public bind.

## Recommended topology

```
Internet → DDoS scrubbing → HAProxy (L4 conn limits)
         → nginx (TLS 1.3 + gRPC rate limits)
         → darkfi-lightwalletd on 127.0.0.1:9067
         → darkfid on 127.0.0.1:18345
```

## HAProxy (L4)

- Cap new connections per IP (e.g. 20 / 10s) and concurrent per IP (e.g. 50).
- Enable SYN cookies; set client/server timeouts ≤ 30s for abandoned streams.

## nginx (L7 TLS termination)

- `ssl_protocols TLSv1.3;`
- `limit_conn` / `limit_req` per `$binary_remote_addr`
- `client_max_body_size 40m;` (a UnifOMR session upload is 31.1 MiB; the nginx default of 1m rejects `RegisterOmrSession`)
- `grpc_read_timeout` / `grpc_send_timeout` ≤ 300s (must match `request_timeout_s`; Param2 FHE + Tor can exceed 60s)
- Proxy to `grpc://127.0.0.1:9067`
- Set `X-Forwarded-For` to the *immediate* client IP (do **not** use
  `$proxy_add_x_forwarded_for`, which appends and lets a client spoof the
  leftmost hop). Example: `proxy_set_header X-Forwarded-For $remote_addr;`
- List the nginx/HAProxy listen IPs in lightwalletd `trusted_proxies`.
  The server walks `X-Forwarded-For` right-to-left and skips trusted hops.

## Kernel / iptables

- `net.ipv4.tcp_syncookies=1`
- Rate-limit NEW TCP to the public gRPC port
- `rp_filter=1` against spoofing

## Application checklist

1. `grpc_listen = "127.0.0.1:9067"` behind the reverse proxy (or public bind **with** `tls_cert_path` + `tls_key_path`).
2. Set global/per-connection limits from `lightwalletd.toml.example` (either top-level keys or under `[limits]`):
   - `max_connections = 512`, `max_streams_per_conn = 256`: HTTP/2 transport ceiling per connection. Keep HAProxy `maxconn` ≥ `max_connections` and nginx `keepalive_requests` / `http2_max_concurrent_streams` at least as high as `max_streams_per_conn` so healthy wallets are not torn down at L7.
   - `max_concurrent_stream_rpcs = 400` (`0` disables): process-wide cap across all streaming RPCs (`GetBlockRange`, `GetCompactOutputBodies`, `GetCompactOutputsByFunc`, `GetCompactDaoCalls`, `GetCompactBlocksAtHeights`, `GetNoteCommitments`, `GetNullifiers`, `GetCheckpointSnapshot`, `SubscribeBlocks`, `RegisterOmrSession`), failing fast with `UNAVAILABLE` above the cap while `active_streams` exposes live pressure. Note `max_connections × max_streams_per_conn` (512 × 256) is deliberately bounded by `max_concurrent_stream_rpcs = 400` and per-range `MAX_BLOCK_RANGE_STREAMS = 200`. Keep nginx/HAProxy aggregate upstream concurrency limits (`worker_connections`, `limit_conn`) above `max_concurrent_stream_rpcs`.
   - `max_concurrent_stream_rpcs_per_ip = 16` (`0` disables): the same RPCs per client IP (IPv4, or IPv6 `/64`), also failing fast with `UNAVAILABLE` and counted in `stream_rejected_per_ip`. Set `trusted_proxies` behind a reverse proxy, or all clients together share the 16.
   - `max_concurrent_sendtx_mib = 16` (`0` disables): aggregate byte budget for concurrent `SendTransaction` payloads (tx + OMR clues/metadata) across mempool confirmation, failing fast with `UNAVAILABLE` above the budget.
   - `omr_rate_limit_per_min` / `rpc_rate_limit_per_min` per client IP.
   - UnifOMR memory: `detection_pool_mib` (8 GiB) holds 114 sessions of 71.5 MiB, `omr_window_cache_mib` (1,152 MiB) holds two of the largest windows, and uploads take up to `upload_budget_mib` (512 MiB). Lower the pool on a small host. Its minimum is one session.
3. Point `darkfid_endpoint` at loopback; prefer IP pin at startup when a hostname is used. **Breaking:** a non-loopback `darkfid_endpoint` is refused at startup unless `allow_remote_darkfid = true`. darkfid JSON-RPC is cleartext, so opt in only on a trusted network.
4. Never run production with `omr_rate_limit_per_min = 0` on a public listen.
5. Publish the leaf-cert SHA-256 pin to wallet release builds ([TLS_PINNING.md](TLS_PINNING.md)).
6. Set `request_timeout_s = 300` (or higher for slow Tor/Nym links) and ensure nginx/HAProxy `grpc_read_timeout` / `grpc_send_timeout` are ≥ `request_timeout_s` — a UnifOMR session upload is 31.1 MiB and needs the headroom over Tor/Nym.
