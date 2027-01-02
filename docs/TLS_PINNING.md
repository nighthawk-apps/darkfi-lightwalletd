# TLS certificate pinning

Remote `https://` / `tcp+tls://` lightwalletd endpoints **require** a TLS pin.
Without it, Nighthawk clients **fail closed** at bootstrap / connect.

The verifier also checks leaf **notBefore/notAfter** and **hostname (SAN/CN)**
after the SHA-256 pin matches.

## Current testnet pins (2027-01-02)

Public endpoint `https://testnet.lightwalletd.com:443`:

| Pin | Leaf SHA-256 (DER) | Note |
|---|---|---|
| Current | `83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1` | Cloudflare edge certificate, valid 2027-01-01 20:25 WITA to 2027-04-01 21:24 WITA |
| Backup | `929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2` | Leaf retired on 2027-01-01; covers a Cloudflare rollback only |

Android and iOS ship the backup in `LIGHTWALLET_TLS_PIN_PREVIOUS_SHA256`.
Desktop and Moonshine ship current and backup concatenated (128 hex chars).
Moonshine accepts 1 to 4 concatenated pins; the blackhawk core used by
Android, iOS and desktop accepts 1 to 4 as well.

The backup does not cover the next renewal. Cloudflare chooses the next key and
renewal time, so a true next-renewal backup needs a certificate we control.

## Release builds

Android release Gradle tasks fail unless `LIGHTWALLET_TLS_PIN_SHA256` is a real
64-hex pin (not empty / placeholder).

## What to pin

SHA-256 of the server's **leaf certificate DER** (not SPKI, not the public key).

```bash
# Preferred: provision + print pin in one step
./scripts/generate_tls_cert.sh self-signed --domain lw.local
# → writes scripts/certs/LIGHTWALLET_TLS_PIN_SHA256.txt + client-pins.env

./scripts/generate_tls_cert.sh letsencrypt \
  --domain lw.example.com --email ops@example.com
# optional: --webroot /var/www/html  (instead of standalone :80)

# Pin only (existing PEM or live host)
./scripts/print_tls_pin.sh --cert /path/to/server.crt
./scripts/print_tls_pin.sh --host lw.example.com:9067
```

Manual equivalent:

```bash
openssl x509 -in lightwalletd.crt -outform DER | openssl dgst -sha256 -hex
# → use the 64 hex chars (lowercase) as LIGHTWALLET_TLS_PIN_SHA256
```

## lightwalletd (server)

Cleartext is only allowed on loopback. For public binds set both:

```toml
grpc_listen = "0.0.0.0:9067"
tls_cert_path = "/path/to/certs/server.crt"
tls_key_path = "/path/to/certs/server.key"
```

A ready-to-merge snippet is written next to the certs as
`scripts/certs/lightwalletd-tls.snippet.toml`.

## Android

```bash
./gradlew :app:assembleDarkfitestnetRelease -PLIGHTWALLET_TLS_PIN_SHA256=<64hex>
```

Or `gradle.properties`:

```properties
LIGHTWALLET_TLS_PIN_SHA256=<64hex>
```

Runtime override (debug / settings): SharedPreferences
`darkfi_lightwallet_security` → key `lightwallet_tls_pin_sha256`.

## iOS

```
LIGHTWALLET_TLS_PIN_SHA256 = <64hex>
```

Info.plist key `LightwalletTlsPinSha256` expands `$(LIGHTWALLET_TLS_PIN_SHA256)`.

Runtime override: UserDefaults key `lightwallet_tls_pin_sha256`.

## Desktop

Settings → **LWD TLS pin**, or `prefs.json` field `lightwalletTlsPinSha256`
(64 hex). Bootstrap fails closed for remote HTTPS without a valid 32-byte pin.

## Loopback / localnet

Leave the pin empty and use `http://127.0.0.1:9067` (cleartext loopback only).

Rotation steps are in [OPERATIONS.md](OPERATIONS.md#4-tls-leaf-certificate-pin-rotation-runbook).
