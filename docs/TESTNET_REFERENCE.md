# Running a full stack: localnet and testnet

DarkFi's own guide is [Running a node](https://dark.fi/book/testnet/node.html). This page adds lightwalletd and a wallet.

```
xmrig ──Stratum──▶ darkfid ──JSON-RPC──▶ darkfi-lightwalletd ──gRPC──▶ wallets
```

| Port | Localnet | Testnet | Mainnet |
|---|---|---|---|
| darkfid P2P | 48340 | 18340 | 8340 |
| darkfid JSON-RPC | 48345 | 18345 | 8345 |
| darkfid management RPC | 48346 | 18346 | 8346 |
| darkfid Stratum | 48347 | 18347 | 8347 |
| lightwalletd gRPC | 9067 | 9067 | 9067 |

| | Localnet | Testnet |
|---|---|---|
| Block target | 10 s, fixed difficulty 1 | 120 s, RandomX |
| Confirmations | 1 | 6 |

## Localnet in one command

```bash
COUNT=10 ./scripts/e2e_localnet_clients.sh
```

It starts darkfid, a miner and a UnifOMR lightwalletd, then sends payments between Moonshine and the Blackhawk wallets.

## Localnet by hand

Build from the pinned DarkFi tree (`scripts/fetch-darkfi.sh` puts it in `../darkfi-nighthawk-testnet`):

```bash
cd ../darkfi-nighthawk-testnet
make darkfid drk
cd contrib/localnet/darkfid-single-node
./init-wallet.sh
../../../darkfid -c darkfid.toml
```

In a second terminal, mine to the wallet:

```bash
xmrig -r 1000 -R 20 -o 127.0.0.1:48347 -t 1 -u "$(../../../drk -c drk.toml wallet address)"
```

In a third, start lightwalletd:

```bash
cat > /tmp/lwd-localnet.toml <<'EOF'
darkfid_endpoint = "tcp://127.0.0.1:48345"
grpc_listen = "127.0.0.1:9067"
cache_path = "/tmp/lwd-localnet-cache"
poll_interval = 5
chain_name = "darkfi-localnet"
network = "localnet"
EOF
cargo run --release -- --config /tmp/lwd-localnet.toml
```

Then point a wallet at `http://127.0.0.1:9067`. With Moonshine: `moonshine wallet create`, `moonshine sync`, `moonshine balance`.

## Testnet

Start `darkfid` once to write `~/.config/darkfi/darkfid_config.toml`, start it again, and wait for `Blockchain synced!`. Then copy `lightwalletd.toml.example` to `~/.config/darkfi/lightwalletd.toml` and start lightwalletd. The example is already set for testnet.

To mine, enable `[network_config."testnet".stratum_rpc]` in the darkfid config.

Testnet can be reset. After a reset, delete darkfid's database, lightwalletd's cache folder and the wallets' sync state.

## darkfid methods that lightwalletd calls

`blockchain.last_confirmed_block`, `blockchain.get_block`, `blockchain.get_tx`, `blockchain.block_target`, `blockchain.get_difficulty`, `blockchain.lookup_zkas`, `blockchain.get_contract_state`, `blockchain.get_contract_state_key`, `tx.pending`, `tx.broadcast`.
