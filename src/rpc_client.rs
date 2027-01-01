/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! JSON-RPC client for communicating with a `darkfid` full node.

use std::time::Duration;

use darkfi::{blockchain::block_store::BlockInfo, util::encoding::base64};
use darkfi_serial::deserialize_async;
use tinyjson::JsonValue;
use tracing::{debug, info};
use url::Url;

use crate::error::{LightWalletError, Result};

/// Client for communicating with a darkfid full node via JSON-RPC.
pub struct DarkfidRpcClient {
    /// The URL of the darkfid JSON-RPC endpoint
    endpoint: Url,
    /// Resolved host:port (DNS pinned at construction when enabled).
    connect_addr: String,
    /// Connect + read timeout.
    timeout: Duration,
}

impl DarkfidRpcClient {
    /// Create a new RPC client. Optionally pin DNS at construction.
    pub async fn new(endpoint: Url, timeout: Duration, pin_dns: bool) -> Result<Self> {
        let host = endpoint.host_str().unwrap_or("127.0.0.1").to_string();
        let port = endpoint.port().unwrap_or(18345);
        let connect_addr = if pin_dns {
            pin_darkfid_addr(&host, port).await?
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            endpoint,
            connect_addr,
            timeout,
        })
    }

    /// Convenience for tests (loopback, 15s timeout, no pin).
    pub fn new_simple(endpoint: Url) -> Self {
        let host = endpoint.host_str().unwrap_or("127.0.0.1");
        let port = endpoint.port().unwrap_or(18345);
        Self {
            connect_addr: format!("{host}:{port}"),
            endpoint,
            timeout: Duration::from_secs(15),
        }
    }

    /// Configured RPC timeout duration.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Fetch a block at the given height from darkfid.
    pub async fn get_block(&self, height: u32) -> Result<BlockInfo> {
        debug!(target: "lightwalletd::rpc_client", "Fetching block at height {height}");

        let params = JsonValue::Array(vec![JsonValue::Number(height as f64)]);
        let response = match self.request_raw("blockchain.get_block", params).await {
            Ok(resp) => resp,
            Err(RpcCallError::JsonRpc { code, message, raw }) => {
                if code == Some(DARKFID_ERR_UNKNOWN_BLOCK_HEIGHT)
                    || message.contains("Did not find block height")
                {
                    return Err(LightWalletError::BlockNotFound(height));
                }
                return Err(LightWalletError::RpcError(raw));
            }
            Err(RpcCallError::Other(e)) => return Err(e),
        };

        let block_b64 = response.get::<String>().ok_or_else(|| {
            LightWalletError::RpcError(format!("Expected string response for get_block({height})"))
        })?;

        let block_bytes = base64::decode(block_b64).ok_or_else(|| {
            LightWalletError::SerializationError(format!(
                "Failed to decode base64 for block at height {height}"
            ))
        })?;

        let block_info: BlockInfo = deserialize_async(&block_bytes).await.map_err(|e| {
            LightWalletError::SerializationError(format!(
                "Failed to deserialize BlockInfo at height {height}: {e}"
            ))
        })?;

        if block_info.header.height != height {
            return Err(LightWalletError::RpcError(format!(
                "darkfid get_block({height}) returned header height {}",
                block_info.header.height
            )));
        }

        Ok(block_info)
    }

    /// Get the last confirmed block height and header hash.
    pub async fn get_last_confirmed_block(&self) -> Result<(u32, String)> {
        debug!(target: "lightwalletd::rpc_client", "Fetching last confirmed block");

        let params = JsonValue::Array(vec![]);
        let response = self
            .request("blockchain.last_confirmed_block", params)
            .await?;

        let arr = response.get::<Vec<JsonValue>>().ok_or_else(|| {
            LightWalletError::RpcError(
                "Expected array response for last_confirmed_block".to_string(),
            )
        })?;

        if arr.len() != 2 {
            return Err(LightWalletError::RpcError(format!(
                "Expected 2-element array, got {}",
                arr.len()
            )));
        }

        let height_u64 = json_exact_u64(&arr[0], "height")?;
        let height = u32::try_from(height_u64).map_err(|_| {
            LightWalletError::RpcError(format!(
                "last_confirmed_block height {height_u64} exceeds u32"
            ))
        })?;

        let hash = arr[1]
            .get::<String>()
            .ok_or_else(|| LightWalletError::RpcError("Expected string for hash".to_string()))?
            .clone();

        Ok((height, hash))
    }

    /// Get the current block target time in seconds.
    pub async fn get_block_target(&self) -> Result<u32> {
        debug!(target: "lightwalletd::rpc_client", "Fetching block target");

        let params = JsonValue::Array(vec![]);
        let response = self.request("blockchain.block_target", params).await?;

        let target_u64 = json_exact_u64(&response, "block_target")?;
        let target = u32::try_from(target_u64).map_err(|_| {
            LightWalletError::RpcError(format!("block_target {target_u64} exceeds u32"))
        })?;

        Ok(target)
    }

    /// Get the network difficulty at the given block height.
    ///
    /// `darkfid`'s `blockchain.get_difficulty` expects `params: [height]` and
    /// returns `[difficulty, cumulative_difficulty]`.
    pub async fn get_difficulty(&self, height: u32) -> Result<String> {
        debug!(
            target: "lightwalletd::rpc_client",
            "Fetching difficulty at height {height}"
        );

        let params = JsonValue::Array(vec![JsonValue::Number(height as f64)]);
        let response = self.request("blockchain.get_difficulty", params).await?;

        parse_difficulty_response(&response)
    }

    /// Submit a signed transaction to the network.
    pub async fn broadcast_tx(&self, tx_bytes: &[u8]) -> Result<String> {
        info!(target: "lightwalletd::rpc_client", "Broadcasting transaction");

        let tx_b64 = base64::encode(tx_bytes);
        let params = JsonValue::Array(vec![JsonValue::String(tx_b64.to_string())]);
        let response = self.request("tx.broadcast", params).await?;

        let tx_hash = response
            .get::<String>()
            .ok_or_else(|| {
                LightWalletError::RpcError("Expected string response for tx.broadcast".to_string())
            })?
            .clone();

        Ok(tx_hash)
    }

    /// Fetch a confirmed transaction by its hash.
    ///
    /// [`LightWalletError::TxNotFound`] means darkfid says it is not in a
    /// confirmed block. It may still be pending, or in an unconfirmed proposal.
    ///
    /// Pinned darkfid `blockchain.get_tx` looks the hash up with `strict =
    /// true`. A miss is `Error::TransactionNotFound`, and the handler returns
    /// `JsonError::new(InternalError, None, id)`, which serializes as JSON-RPC
    /// `-32603` / `"internal error"`. A store failure uses the same pair, so
    /// the two cannot be told apart here.
    pub async fn get_tx(&self, tx_hash: &str) -> Result<Vec<u8>> {
        debug!(target: "lightwalletd::rpc_client", "Fetching transaction");

        let params = JsonValue::Array(vec![JsonValue::String(tx_hash.to_string())]);
        let response = match self.request_raw("blockchain.get_tx", params).await {
            Ok(response) => response,
            // darkfid's only answer for an unknown hash on `blockchain.get_tx`.
            // It also gives `-32603` / `"internal error"` when the store fails.
            Err(RpcCallError::JsonRpc { code, .. }) if code == Some(JSONRPC_INTERNAL_ERROR) => {
                return Err(LightWalletError::TxNotFound(tx_hash.to_string()));
            }
            Err(RpcCallError::JsonRpc { raw, .. }) => return Err(LightWalletError::RpcError(raw)),
            Err(RpcCallError::Other(e)) => return Err(e),
        };

        let tx_b64 = response.get::<String>().ok_or_else(|| {
            LightWalletError::RpcError(format!("Expected string response for get_tx({tx_hash})"))
        })?;

        let tx_bytes = base64::decode(tx_b64).ok_or_else(|| {
            LightWalletError::SerializationError(format!(
                "Failed to decode base64 for tx {tx_hash}"
            ))
        })?;

        Ok(tx_bytes)
    }

    /// Fetch hashes of transactions currently in the darkfid mempool.
    pub async fn get_pending_tx_hashes(&self) -> Result<Vec<String>> {
        debug!(target: "lightwalletd::rpc_client", "Fetching pending mempool tx hashes");

        let response = self.request("tx.pending", JsonValue::Array(vec![])).await?;
        let arr = response.get::<Vec<JsonValue>>().ok_or_else(|| {
            LightWalletError::RpcError("Expected array response for tx.pending".to_string())
        })?;

        let mut hashes = Vec::with_capacity(arr.len());
        for entry in arr {
            let s = entry.get::<String>().ok_or_else(|| {
                LightWalletError::RpcError("Expected string tx hash in tx.pending".to_string())
            })?;
            hashes.push(s.to_ascii_lowercase());
        }

        Ok(hashes)
    }

    /// Lookup zkas bincodes for a given contract ID.
    pub async fn lookup_zkas(&self, contract_id: &str) -> Result<Vec<(String, Vec<u8>)>> {
        debug!(target: "lightwalletd::rpc_client", "Looking up zkas");

        let params = JsonValue::Array(vec![JsonValue::String(contract_id.to_string())]);
        let response = match self.request_raw("blockchain.lookup_zkas", params).await {
            Ok(resp) => resp,
            Err(RpcCallError::JsonRpc { code, message, raw }) => {
                // `-32602` (invalid params) is darkfid rejecting the
                // client-supplied contract ID, so the contract is not found.
                if code == Some(DARKFID_ERR_CONTRACT_ZKAS_DB_NOT_FOUND)
                    || code == Some(JSONRPC_INVALID_PARAMS)
                    || message.contains("zkas database not found")
                {
                    return Err(LightWalletError::ContractZkasNotFound(
                        contract_id.to_string(),
                    ));
                }
                return Err(LightWalletError::RpcError(raw));
            }
            Err(RpcCallError::Other(e)) => return Err(e),
        };

        let arr = response.get::<Vec<JsonValue>>().ok_or_else(|| {
            LightWalletError::RpcError("Expected array response for lookup_zkas".to_string())
        })?;

        let mut result = Vec::new();
        for item in arr {
            let pair = item.get::<Vec<JsonValue>>().ok_or_else(|| {
                LightWalletError::RpcError("Expected [ns, bincode] pair".to_string())
            })?;

            if pair.len() != 2 {
                continue;
            }

            let ns = pair[0]
                .get::<String>()
                .ok_or_else(|| LightWalletError::RpcError("Expected string namespace".to_string()))?
                .clone();

            let bincode_b64 = pair[1]
                .get::<String>()
                .ok_or_else(|| LightWalletError::RpcError("Expected string bincode".to_string()))?;

            let bincode = base64::decode(bincode_b64).ok_or_else(|| {
                LightWalletError::SerializationError("Failed to decode zkas bincode".to_string())
            })?;

            result.push((ns, bincode));
        }

        Ok(result)
    }

    /// Send a JSON-RPC request to darkfid and return the result value.
    async fn request(&self, method: &str, params: JsonValue) -> Result<JsonValue> {
        match self.request_raw(method, params).await {
            Ok(v) => Ok(v),
            Err(RpcCallError::JsonRpc { raw, .. }) => Err(LightWalletError::RpcError(raw)),
            Err(RpcCallError::Other(e)) => Err(e),
        }
    }

    async fn request_raw(
        &self,
        method: &str,
        params: JsonValue,
    ) -> std::result::Result<JsonValue, RpcCallError> {
        use darkfi::rpc::jsonrpc::JsonRequest;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpStream;

        let connect_fut = TcpStream::connect(&self.connect_addr);
        let mut stream = tokio::time::timeout(self.timeout, connect_fut)
            .await
            .map_err(|_| {
                RpcCallError::Other(LightWalletError::ConnectFailed(format!(
                    "Timeout connecting to darkfid at {}",
                    self.connect_addr
                )))
            })?
            .map_err(|e| {
                RpcCallError::Other(LightWalletError::ConnectFailed(format!(
                    "Failed to connect to {} ({}): {}",
                    self.endpoint, self.connect_addr, e
                )))
            })?;

        // Prefer nodelay for request/response RPC.
        let _ = stream.set_nodelay(true);

        let req = JsonRequest::new(method, params);

        let req_str = req.stringify().map_err(|e| {
            RpcCallError::Other(LightWalletError::SerializationError(format!(
                "Failed to stringify request: {}",
                e
            )))
        })?;

        tokio::time::timeout(self.timeout, async {
            stream.write_all(req_str.as_bytes()).await?;
            stream.write_all(b"\n").await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| {
            RpcCallError::Other(LightWalletError::ConnectionError(
                "Timeout writing darkfid RPC request".into(),
            ))
        })?
        .map_err(|e| {
            RpcCallError::Other(LightWalletError::ConnectionError(format!(
                "Failed to write request: {}",
                e
            )))
        })?;

        // Cap the JSON line. `read_line` grows without bound until `\n`, so a
        // peer that never sends one can fill memory inside the read timeout.
        // 32 MiB covers a compact block response and rejects a stream.
        const MAX_RPC_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;
        let mut reader = BufReader::new(stream).take(MAX_RPC_RESPONSE_BYTES);
        let mut line = String::new();
        tokio::time::timeout(self.timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| {
                RpcCallError::Other(LightWalletError::ConnectionError(
                    "Timeout reading darkfid RPC response".into(),
                ))
            })?
            .map_err(|e| {
                RpcCallError::Other(LightWalletError::ConnectionError(format!(
                    "Failed to read response: {}",
                    e
                )))
            })?;

        if line.is_empty() {
            return Err(RpcCallError::Other(LightWalletError::ConnectionError(
                "Empty response from server".to_string(),
            )));
        }
        if !line.ends_with('\n') {
            return Err(RpcCallError::Other(LightWalletError::ConnectionError(
                "darkfid RPC response exceeded 32 MiB or was truncated".into(),
            )));
        }

        let parsed: JsonValue = line.parse().map_err(|e| {
            RpcCallError::Other(LightWalletError::SerializationError(format!(
                "Failed to parse response JSON: {}",
                e
            )))
        })?;

        let result = parsed
            .get::<std::collections::HashMap<String, JsonValue>>()
            .ok_or_else(|| {
                RpcCallError::Other(LightWalletError::SerializationError(
                    "Expected JSON object response".to_string(),
                ))
            })?;

        if let Some(err) = result.get("error") {
            let (code, message) = extract_jsonrpc_error_fields(err);
            return Err(RpcCallError::JsonRpc {
                code,
                message,
                raw: format!("{err:?}"),
            });
        }

        result.get("result").cloned().ok_or_else(|| {
            RpcCallError::Other(LightWalletError::RpcError(
                "Missing result field".to_string(),
            ))
        })
    }
}

/// `darkfid` JSON-RPC error code `RpcError::UnknownBlockHeight` ("Did not find block height").
pub(crate) const DARKFID_ERR_UNKNOWN_BLOCK_HEIGHT: i64 = -32121;

/// `darkfid` JSON-RPC error code `RpcError::ContractZkasDbNotFound`.
pub(crate) const DARKFID_ERR_CONTRACT_ZKAS_DB_NOT_FOUND: i64 = -32200;

/// JSON-RPC "invalid params" (`-32602`).
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Resolve `host:port` once and return the pinned `SocketAddr` string.
///
/// Empty answers and lookup failures fail closed so later RPCs cannot
/// re-resolve a hostname an attacker could retarget.
async fn pin_darkfid_addr(host: &str, port: u16) -> Result<String> {
    pin_darkfid_addr_with(host, port, |host, port| async move {
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .map(|addrs| addrs.collect())
    })
    .await
}

/// Pin `host:port`, resolving hostnames through `resolve`.
///
/// `url::Url::host_str` keeps the brackets around an IPv6 literal
/// (`[::1]`), which no resolver accepts, so they are stripped first. An IP
/// literal needs no DNS and is pinned as it is.
async fn pin_darkfid_addr_with<F, Fut>(host: &str, port: u16, resolve: F) -> Result<String>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Vec<std::net::SocketAddr>>>,
{
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, port).to_string());
    }
    match resolve(bare.to_string(), port).await {
        Ok(addrs) => {
            if let Some(addr) = addrs.into_iter().next() {
                let pinned = addr.to_string();
                info!(
                    target: "lightwalletd::rpc_client",
                    "darkfid DNS pinned: {host}:{port} → {pinned}"
                );
                Ok(pinned)
            } else {
                Err(LightWalletError::ConfigError(format!(
                    "DNS pin: no addresses for {host}"
                )))
            }
        }
        Err(e) => Err(LightWalletError::ConfigError(format!(
            "DNS pin failed for {host}: {e}"
        ))),
    }
}

/// JSON-RPC "internal error" (`-32603`).
///
/// Pinned darkfid `blockchain.get_tx` returns this both when the hash is
/// missing (`TransactionNotFound`) and when the store fails. The RPC handler
/// maps either case to `JsonError::new(InternalError, ...)`, which serializes
/// as `-32603` / `"internal error"`.
const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// Parse a JSON number as an exact unsigned integer.
///
/// `tinyjson` stores every number as `f64`. This rejects non-numbers, NaN,
/// infinities, negatives, fractions, and values that do not round-trip through
/// `u64`.
fn json_exact_u64(value: &JsonValue, field: &str) -> Result<u64> {
    let n = *value.get::<f64>().ok_or_else(|| {
        LightWalletError::RpcError(format!("Expected unsigned integer for {field}"))
    })?;
    json_f64_as_exact_u64(n).ok_or_else(|| {
        LightWalletError::RpcError(format!(
            "{field} must be an exact unsigned integer, got {n}"
        ))
    })
}

/// Convert a JSON `f64` to `u64` only when it is a finite integer in range.
fn json_f64_as_exact_u64(n: f64) -> Option<u64> {
    if !n.is_finite() || n < 0.0 || n.fract() != 0.0 {
        return None;
    }
    // Integers above 2^53 are not all exactly representable as `f64`.
    const MAX_EXACT_INT: f64 = 9_007_199_254_740_992.0; // 2^53
    if n > MAX_EXACT_INT {
        return None;
    }
    let as_u64 = n as u64;
    if as_u64 as f64 != n {
        return None;
    }
    Some(as_u64)
}

enum RpcCallError {
    JsonRpc {
        code: Option<i64>,
        message: String,
        raw: String,
    },
    Other(LightWalletError),
}

fn extract_jsonrpc_error_fields(err: &JsonValue) -> (Option<i64>, String) {
    if let Some(obj) = err.get::<std::collections::HashMap<String, JsonValue>>() {
        let code = obj
            .get("code")
            .and_then(|v| v.get::<f64>())
            .map(|&n| n as i64);
        let message = obj
            .get("message")
            .and_then(|v| v.get::<String>())
            .cloned()
            .unwrap_or_default();
        (code, message)
    } else if let Some(s) = err.get::<String>() {
        (None, s.clone())
    } else {
        (None, String::new())
    }
}

fn format_difficulty_f64(n: f64) -> Result<String> {
    if !n.is_finite() {
        return Err(LightWalletError::RpcError(
            "Non-finite difficulty value".to_string(),
        ));
    }
    if n == 0.0 {
        return Ok("0".to_string());
    }
    if n.fract() == 0.0 {
        Ok(format!("{n:.0}"))
    } else {
        Ok(n.to_string())
    }
}

fn parse_difficulty_response(response: &JsonValue) -> Result<String> {
    match response {
        JsonValue::Array(arr) => match arr.first() {
            Some(JsonValue::Number(n)) => format_difficulty_f64(*n),
            Some(JsonValue::String(s)) => Ok(s.clone()),
            _ => Err(LightWalletError::RpcError(
                "Expected [difficulty, cumulative_difficulty] array for difficulty".to_string(),
            )),
        },
        JsonValue::String(s) => Ok(s.clone()),
        JsonValue::Number(n) => format_difficulty_f64(*n),
        _ => Err(LightWalletError::RpcError(
            "Expected array, string, or number for difficulty".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn parse_difficulty_handles_array_and_fallbacks() {
        let arr = JsonValue::Array(vec![JsonValue::Number(123.0), JsonValue::Number(456.0)]);
        assert_eq!(parse_difficulty_response(&arr).unwrap(), "123");

        let big = JsonValue::Array(vec![
            JsonValue::Number(1_000_000_000_000.0),
            JsonValue::Number(9_000_000_000_000.0),
        ]);
        assert_eq!(parse_difficulty_response(&big).unwrap(), "1000000000000");

        let frac = JsonValue::Array(vec![JsonValue::Number(12.5), JsonValue::Number(25.0)]);
        assert_eq!(parse_difficulty_response(&frac).unwrap(), "12.5");

        let str_arr = JsonValue::Array(vec![JsonValue::String("999".into())]);
        assert_eq!(parse_difficulty_response(&str_arr).unwrap(), "999");

        assert_eq!(
            parse_difficulty_response(&JsonValue::String("42".into())).unwrap(),
            "42"
        );
        assert_eq!(
            parse_difficulty_response(&JsonValue::Number(77.0)).unwrap(),
            "77"
        );
        assert!(parse_difficulty_response(&JsonValue::Array(vec![])).is_err());
    }

    #[tokio::test]
    async fn get_difficulty_sends_height_param_and_parses_array() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();

            let parsed: JsonValue = line.parse().unwrap();
            let obj = parsed
                .get::<std::collections::HashMap<String, JsonValue>>()
                .unwrap();
            assert_eq!(
                obj.get("method").and_then(|v| v.get::<String>()).unwrap(),
                "blockchain.get_difficulty"
            );
            let params = obj
                .get("params")
                .and_then(|v| v.get::<Vec<JsonValue>>())
                .unwrap();
            assert_eq!(params.len(), 1);
            assert_eq!(*params[0].get::<f64>().unwrap() as u32, 42);
            let id = *obj.get("id").and_then(|v| v.get::<f64>()).unwrap() as i64;

            let resp =
                format!(r#"{{"jsonrpc":"2.0","result":[12345.0,99999.0],"id":{id}}}"#) + "\n";
            w.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = DarkfidRpcClient::new_simple(Url::parse(&format!("tcp://{addr}")).unwrap());
        let diff = client.get_difficulty(42).await.unwrap();
        assert_eq!(diff, "12345");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn get_block_maps_32121_to_block_not_found() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let resp = r#"{"jsonrpc":"2.0","error":{"code":-32121,"message":"Did not find block height"},"id":1}"#.to_string() + "\n";
            w.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = DarkfidRpcClient::new_simple(Url::parse(&format!("tcp://{addr}")).unwrap());
        let err = client.get_block(500).await.unwrap_err();
        assert!(matches!(err, LightWalletError::BlockNotFound(500)));
        assert!(err.is_not_found());
        server.await.unwrap();
    }

    /// Serve one JSON-RPC request with a fixed `result` or `error` payload.
    async fn spawn_jsonrpc_once(payload: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let parsed: JsonValue = line.parse().unwrap();
            let obj = parsed
                .get::<std::collections::HashMap<String, JsonValue>>()
                .unwrap();
            let id = *obj.get("id").and_then(|v| v.get::<f64>()).unwrap() as i64;
            let resp = format!(r#"{{"jsonrpc":"2.0",{payload},"id":{id}}}"#) + "\n";
            w.write_all(resp.as_bytes()).await.unwrap();
        });
        format!("tcp://{addr}")
    }

    /// Pinned darkfid `blockchain.get_tx` answers a missing hash with
    /// `-32603` / `"internal error"` (`TransactionNotFound` mapped through
    /// `InternalError`). That maps to [`LightWalletError::TxNotFound`].
    #[tokio::test]
    async fn get_tx_maps_darkfid_internal_error_to_tx_not_found() {
        let url =
            spawn_jsonrpc_once(r#""error":{"code":-32603,"message":"internal error"}"#.to_string())
                .await;
        let client = DarkfidRpcClient::new_simple(Url::parse(&url).unwrap());
        let err = client.get_tx("ab").await.unwrap_err();
        assert!(matches!(err, LightWalletError::TxNotFound(_)));
        assert!(err.is_not_found());
    }

    /// A `blockchain.get_tx` error that is not darkfid's `-32603` miss stays
    /// an RPC failure.
    #[tokio::test]
    async fn get_tx_propagates_non_internal_rpc_error() {
        let url = spawn_jsonrpc_once(
            r#""error":{"code":-32120,"message":"Blockchain is not synced"}"#.to_string(),
        )
        .await;
        let client = DarkfidRpcClient::new_simple(Url::parse(&url).unwrap());
        let err = client.get_tx("ab").await.unwrap_err();
        assert!(
            matches!(err, LightWalletError::RpcError(_)),
            "expected RpcError, got {err}"
        );
        assert!(!err.is_not_found());
        assert!(!matches!(err, LightWalletError::TxNotFound(_)));
    }

    /// Tip height must be an exact unsigned integer; fractions and negatives fail.
    #[tokio::test]
    async fn last_confirmed_block_rejects_non_integer_height() {
        let hash = "00".repeat(32);
        for height_json in ["-1", "1.5", "10.9"] {
            let url = spawn_jsonrpc_once(format!(r#""result":[{height_json},"{hash}"]"#)).await;
            let client = DarkfidRpcClient::new_simple(Url::parse(&url).unwrap());
            let err = client.get_last_confirmed_block().await.unwrap_err();
            assert!(
                matches!(err, LightWalletError::RpcError(_)),
                "height {height_json} should be rejected, got {err}"
            );
        }
    }

    /// An integer tip height within `u32` is accepted.
    #[tokio::test]
    async fn last_confirmed_block_accepts_integer_height() {
        let hash = "11".repeat(32);
        let url = spawn_jsonrpc_once(format!(r#""result":[42,"{hash}"]"#)).await;
        let client = DarkfidRpcClient::new_simple(Url::parse(&url).unwrap());
        let (height, got_hash) = client.get_last_confirmed_block().await.unwrap();
        assert_eq!(height, 42);
        assert_eq!(got_hash, hash);
    }

    /// Tip height above `u32::MAX` is rejected instead of saturating.
    #[tokio::test]
    async fn last_confirmed_block_rejects_height_above_u32() {
        let hash = "00".repeat(32);
        let too_big = (u32::MAX as u64) + 1;
        let url = spawn_jsonrpc_once(format!(r#""result":[{too_big},"{hash}"]"#)).await;
        let client = DarkfidRpcClient::new_simple(Url::parse(&url).unwrap());
        let err = client.get_last_confirmed_block().await.unwrap_err();
        assert!(matches!(err, LightWalletError::RpcError(_)));
    }

    /// Block target must be an exact unsigned integer; floats and negatives fail.
    #[tokio::test]
    async fn block_target_rejects_non_integer() {
        for target_json in ["-1", "1.5", "20.25"] {
            let url = spawn_jsonrpc_once(format!(r#""result":{target_json}"#)).await;
            let client = DarkfidRpcClient::new_simple(Url::parse(&url).unwrap());
            let err = client.get_block_target().await.unwrap_err();
            assert!(
                matches!(err, LightWalletError::RpcError(_)),
                "block_target {target_json} should be rejected, got {err}"
            );
        }
    }

    /// An integer block target is accepted.
    #[tokio::test]
    async fn block_target_accepts_integer() {
        let url = spawn_jsonrpc_once(r#""result":20"#.to_string()).await;
        let client = DarkfidRpcClient::new_simple(Url::parse(&url).unwrap());
        assert_eq!(client.get_block_target().await.unwrap(), 20);
    }

    /// Non-finite JSON numbers cannot appear on the wire; the converter still
    /// rejects NaN if a `JsonValue` is constructed with one.
    #[test]
    fn json_exact_u64_rejects_nan_and_fraction() {
        assert!(json_f64_as_exact_u64(f64::NAN).is_none());
        assert!(json_f64_as_exact_u64(f64::INFINITY).is_none());
        assert!(json_f64_as_exact_u64(-1.0).is_none());
        assert!(json_f64_as_exact_u64(1.5).is_none());
        assert_eq!(json_f64_as_exact_u64(0.0), Some(0));
        assert_eq!(
            json_f64_as_exact_u64(u32::MAX as f64),
            Some(u32::MAX as u64)
        );
    }

    /// DNS pin of loopback succeeds and does not keep the hostname.
    #[tokio::test]
    async fn pin_darkfid_dns_resolves_loopback() {
        let client = DarkfidRpcClient::new(
            Url::parse("tcp://127.0.0.1:18345").unwrap(),
            Duration::from_secs(1),
            true,
        )
        .await
        .unwrap();
        assert_eq!(client.connect_addr, "127.0.0.1:18345");
    }

    /// A failed DNS pin must not fall back to later hostname re-resolution.
    /// The resolver is injected, so the test does not depend on real DNS.
    #[tokio::test]
    async fn pin_darkfid_dns_fails_closed_on_lookup_error() {
        let err = pin_darkfid_addr_with("darkfid-pin-fail.invalid", 18345, |host, _| async move {
            Err(std::io::Error::other(format!(
                "injected lookup failure for {host}"
            )))
        })
        .await
        .expect_err("DNS pin lookup failure must not construct a client");
        assert!(
            matches!(err, LightWalletError::ConfigError(_)),
            "expected fail-closed ConfigError, got {err}"
        );
        assert!(err.to_string().contains("DNS pin"), "{err}");
    }

    /// `tcp://[::1]:port` pins the IPv6 loopback literal without DNS.
    #[tokio::test]
    async fn pin_darkfid_dns_accepts_bracketed_ipv6_literal() {
        let client = DarkfidRpcClient::new(
            Url::parse("tcp://[::1]:18345").unwrap(),
            Duration::from_secs(1),
            true,
        )
        .await
        .unwrap();
        assert_eq!(client.connect_addr, "[::1]:18345");

        let pinned = pin_darkfid_addr_with("[2001:db8::7]", 18345, |_, _| async {
            panic!("an IP literal must not be resolved")
        })
        .await
        .unwrap();
        assert_eq!(pinned, "[2001:db8::7]:18345");
    }

    /// An injected empty answer fails closed too.
    #[tokio::test]
    async fn pin_darkfid_dns_fails_closed_on_empty_answer() {
        let err = pin_darkfid_addr_with("darkfid.example", 18345, |_, _| async { Ok(Vec::new()) })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no addresses"), "{err}");
    }

    /// With pinning off, construction does not require a successful lookup.
    #[tokio::test]
    async fn unpinned_client_keeps_hostname_without_lookup() {
        let client = DarkfidRpcClient::new(
            Url::parse("tcp://darkfid-pin-fail.invalid:18345").unwrap(),
            Duration::from_secs(1),
            false,
        )
        .await
        .unwrap();
        assert_eq!(client.connect_addr, "darkfid-pin-fail.invalid:18345");
    }

    /// darkfid `-32200` is a genuine missing zkas db, not a generic RPC failure.
    #[tokio::test]
    async fn lookup_zkas_maps_32200_to_contract_not_found() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let resp = concat!(
                r#"{"jsonrpc":"2.0","error":{"code":-32200,"#,
                r#""message":"zkas database not found for given contract"},"id":1}"#,
                "\n"
            )
            .to_string();
            w.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = DarkfidRpcClient::new_simple(Url::parse(&format!("tcp://{addr}")).unwrap());
        let err = client.lookup_zkas("missing").await.unwrap_err();
        assert!(matches!(err, LightWalletError::ContractZkasNotFound(_)));
        assert!(err.is_not_found());
        server.await.unwrap();
    }

    /// Internal darkfid errors stay RPC failures so LookupZkas cannot call them missing.
    #[tokio::test]
    async fn lookup_zkas_propagates_internal_darkfid_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let resp = concat!(
                r#"{"jsonrpc":"2.0","error":{"code":-32603,"#,
                r#""message":"Internal kvdb error iterating db"},"id":1}"#,
                "\n"
            )
            .to_string();
            w.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = DarkfidRpcClient::new_simple(Url::parse(&format!("tcp://{addr}")).unwrap());
        let err = client.lookup_zkas("any").await.unwrap_err();
        assert!(matches!(err, LightWalletError::RpcError(_)));
        assert!(!err.is_not_found());
        server.await.unwrap();
    }

    /// A `tx.pending` dump with more than 16,384 hashes is still answered.
    /// The response is already bounded to 32 MiB before it is parsed, and a
    /// count cap checked after parsing only turned lookups into errors.
    #[tokio::test]
    async fn get_pending_tx_hashes_accepts_mempool_above_16384() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = 16_385;

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let hashes: Vec<String> = (0..count).map(|i| format!("\"{i:064x}\"")).collect();
            let resp = format!(
                r#"{{"jsonrpc":"2.0","result":[{}],"id":1}}"#,
                hashes.join(",")
            ) + "\n";
            w.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = DarkfidRpcClient::new_simple(Url::parse(&format!("tcp://{addr}")).unwrap());
        let hashes = client.get_pending_tx_hashes().await.unwrap();
        assert_eq!(hashes.len(), count);
        assert_eq!(hashes[count - 1], format!("{:064x}", count - 1));
        server.await.unwrap();
    }
}
