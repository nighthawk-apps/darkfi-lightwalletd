# When a wallet cannot sync

The path is darkfid → darkfi-lightwalletd → wallet. Work from left to right.

| Check | Command | Healthy |
|---|---|---|
| darkfid answers | `printf '%s\n' '{"jsonrpc":"2.0","method":"ping","params":[],"id":1}' \| nc -w2 127.0.0.1 18345` | `"result":"pong"` |
| darkfid moves | `blockchain.last_confirmed_block`, twice, a few minutes apart | The height grows |
| lightwalletd answers | `grpcurl -plaintext -import-path proto -proto lightwallet.proto 127.0.0.1:9067 darkfi.lightwallet.DarkFiLightWallet/GetLightInfo` | `protoVersion` is `3.0.0`, the tip is within a few blocks of darkfid's |
| The public address answers | The same call to `testnet.lightwalletd.com:443`, without `-plaintext` | The same tip |
| The certificate pin is current | `./scripts/print_tls_pin.sh --host testnet.lightwalletd.com:443` | It equals the pin in the wallets |
| A client can connect | `moonshine doctor` | Every line passes |

## Common causes

- **`Poll failed: Connection refused`** in the lightwalletd log: darkfid is down. The server keeps serving its cache, so wallets see an old tip.
- **The tip does not move, but both services are up:** nobody is mining, or the node has no peers. Look for connected peers in the darkfid log.
- **darkfid reports a lower tip than the cache:** darkfid was reset. The server finds the last common block and rewinds by itself.
- **A setting has no effect:** it is misspelled or in the wrong section. Compare with `lightwalletd.toml.example`. The cache key is `cache_path`.
- **`FjallError: Locked`:** a second darkfid uses the same database. Keep one.
- **`server closed the stream without sending trailers`:** the Cloudflare tunnel runs over QUIC. See [OPERATIONS.md](OPERATIONS.md).

To rebuild the cache, stop lightwalletd, delete its `cache_path` folder and start it again. It refills from darkfid. Wallets register their clue keys again on the next session.

## What wallets do

| Situation | Wallet |
|---|---|
| Server unreachable | Retries, waiting from 5 seconds to 5 minutes. It shows that it is not synced |
| Server on a different major proto version | Stops with a version message |
| Server's tip is old | Shows the server's tip. It cannot know that newer blocks exist |
| Reorg | Rewinds to the last common block, scans again, and tells the user |
| Too many requests | Waits and retries |
| Certificate does not match the pin | Refuses to connect |
| UnifOMR on, and the server does not offer it | Shows an error. It does not switch to trial decryption by itself |
| Send without a connection | The send fails, and the app says so |

For a phone on a local server, forward the port: `adb reverse tcp:9067 tcp:9067`.
