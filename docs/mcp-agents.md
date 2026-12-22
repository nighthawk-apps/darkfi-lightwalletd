# Connecting AI Agents & MCP Clients to `darkfi-lightwalletd`

## Why `darkfi-lightwalletd` Stays gRPC-Only (And Uses `blackhawk-mcp` on the Client Side)

`darkfi-lightwalletd` exposes **only** the stateless `DarkFiLightWallet` gRPC service defined in [`proto/lightwallet.proto`](../proto/lightwallet.proto) (proto `3.0.0`) — it intentionally does **not** run a public HTTP MCP endpoint:

1. **Shielded-only privacy boundary:** `darkfi-lightwalletd` holds zero mnemonics, zero spending/viewing keys, zero decrypted balances, and zero Halo2 proof keys. All trial decryption, note state, Merkle verification, and transaction proving stay client-side inside `blackhawk`.
2. **Tight public attack surface & Cloudflare compatibility:** Keeping the server strictly HTTP/2 gRPC preserves leaf-certificate TLS pinning, per-IP OMR/PIR/RPC rate limits, stream caps, and Cloudflare HTTP/2 gRPC proxying without opening an extra unauthenticated HTTP/SSE surface on the server.
3. **One client connector for agents:** AI agents connect through [`blackhawk-mcp`](https://github.com/nighthawk-apps/blackhawk/tree/main/crates/blackhawk-mcp) over local stdio. `blackhawk-mcp` uses `blackhawk::lightwallet_client::LightwalletClient` directly for walletless network queries and optionally opens `blackhawk::DarkfiWalletHandle` locally with read-only defaults and hard per-transaction spend caps.

---

## Connector Setup (`blackhawk-mcp`)

Build `blackhawk-mcp` from a recursive `blackhawk` checkout:

```bash
git clone --recursive https://github.com/nighthawk-apps/blackhawk.git
cd blackhawk
cargo build --release -p blackhawk-mcp
```

### Public Testnet (`https://testnet.lightwalletd.com:443`)

Always pin the live leaf certificate DER SHA-256 hash before connecting:

```bash
# From this repo:
./scripts/print_tls_pin.sh --host testnet.lightwalletd.com:443

# Or anywhere with openssl:
echo | openssl s_client -connect testnet.lightwalletd.com:443 -servername testnet.lightwalletd.com 2>/dev/null \
  | openssl x509 -outform DER | openssl dgst -sha256 -hex
```

MCP host JSON snippet (walletless network-query mode):

```json
{
  "mcpServers": {
    "darkfi": {
      "command": "/path/to/blackhawk/target/release/blackhawk-mcp",
      "args": [
        "--network", "testnet",
        "--lightwallet-url", "https://testnet.lightwalletd.com:443",
        "--tls-pin", "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2"
      ]
    }
  }
}
```

### Sync method

Wallets opened by `blackhawk-mcp` sync by **trial decryption**, the standard method and the default: they request padded ranges of compact outputs and decrypt them locally, so this server does not learn which notes match. No server feature or registration is needed. UnifOMR is experimental, opt-in on the client (`--strict-omr-only`), and needs a server built with `--features unifomr`.

### Local Development Node (`http://127.0.0.1:9067`)

Cleartext HTTP is permitted on loopback (`127.0.0.1`, `localhost`, `::1`) without TLS pins:

```json
{
  "mcpServers": {
    "darkfi-localnet": {
      "command": "/path/to/blackhawk/target/release/blackhawk-mcp",
      "args": [
        "--network", "localnet",
        "--lightwallet-url", "http://127.0.0.1:9067"
      ]
    }
  }
}
```

See `blackhawk`'s [`crates/blackhawk-mcp/README.md`](https://github.com/nighthawk-apps/blackhawk/blob/main/crates/blackhawk-mcp/README.md) for the full **30-tool catalog** (network queries, wallet balance/history/transfers, custom token generation/minting/freezing, and DAO creation/funding/proposals/voting/execution) plus creating a wallet for the agent (`--new-seed`), the order of calls, what to do after a failed send, active-wallet flags (`--wallet-dir`, `DARKFI_WALLET_MNEMONIC_FILE`, `DARKFI_WALLET_PASS_FILE`) and opt-in capability gates (`--allow-spend`, `--max-send-atomic`, `--allow-token-admin`, `--allow-dao-write`, `--allow-dao-key-export`).

---

## gRPC Wire & Protocol Contract for Direct Agents

If an agent or tool calls `DarkFiLightWallet` (`proto/lightwallet.proto`) directly instead of going through `blackhawk-mcp`:

1. **Proto `3.0.0` major-version check:** Call `GetLightInfo` first and require `proto_version` major `3` (`proto_major_mismatch(server, "3.0.0") == false`). Check that `network` is `"testnet"` or `"mainnet"` (a localnet server answers `"testnet"`), and that it agrees with `chain_name` (`darkfi-testnet`, `darkfi-localnet`, `darkfi-mainnet`).
2. **Cloudflare `application/grpc` content-type rule:** Behind Cloudflare (`testnet.lightwalletd.com:443`), send `content-type: application/grpc` (not `application/grpc; charset=utf-8`, which causes Cloudflare to drop `grpc-status` trailers).
3. **Mandatory leaf TLS pinning:** Non-loopback `https://` endpoints require 32-byte leaf DER SHA-256 pinning (supporting 1–4 concatenated pins across certificate rotations).
4. **Core public `DarkFiLightWallet` RPCs (the 7 network tools above wrap the first subset; sync/OMR RPCs are called internally by `blackhawk`):**
   - `GetLightInfo`, `GetChainTip`, `SubscribeBlocks`
   - `GetBlock`, `GetBlockRange`, `GetCompactOutputBodies` (`omit_omr_clues: true` supported), `GetCompactOutputsByFunc`, `GetCompactDaoCalls`, `GetCompactBlocksAtHeights`
   - `GetTransaction`, `SendTransaction`, `RegisterOmrClue` (transitional peer-bound fallback; prefer attaching `omr_clue` on `SendTransaction`)
   - `GetNoteCommitments`, `GetNullifiers` (padded bucket ranges), `GetTreeState` (`state_root = blake3(tree_data)`), `GetCheckpointSnapshot`
   - `LookupZkas`
   - Optional UnifOMR (`--features unifomr`): `GetOmrCapabilities` (`"unifomr-v2"`), `RegisterDetectionKey`, `GetUnifOmrDigestFromPool`, `FetchPirMessages`, `RegisterCluePublicKey`, `GetClueKeyBucket`
