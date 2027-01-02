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

//! Configuration for darkfi-lightwalletd.

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// One session upload (32,606,986 bytes), rounded up.
const MIN_UPLOAD_BUDGET_MIB: usize = 32;
/// One session in memory, rounded up.
const MIN_SESSION_POOL_MIB: u64 = 72;

/// Configuration file structure, loaded from TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// darkfid JSON-RPC endpoint URL
    #[serde(default = "default_darkfid_endpoint")]
    pub darkfid_endpoint: String,

    /// gRPC listen address for wallet clients
    #[serde(default = "default_grpc_listen")]
    pub grpc_listen: String,

    /// Path to the sled cache database (supports `~` expansion)
    #[serde(default = "default_cache_path")]
    pub cache_path: String,

    /// Poll interval in seconds for checking new blocks from darkfid
    #[serde(default = "default_poll_interval")]
    pub poll_interval: u64,

    /// Chain name identifier returned in `GetLightInfo`
    #[serde(default = "default_chain_name")]
    pub chain_name: String,

    /// Network mode: `"mainnet"` or `"testnet"`.
    #[serde(default = "default_network")]
    pub network: String,

    /// Max UnifOMR digest requests per peer IP per minute.
    /// Set to 0 to disable (not recommended for public listen).
    #[serde(default = "default_omr_rate_limit_per_min")]
    pub omr_rate_limit_per_min: u32,

    /// Max GetBlockRange / SendTransaction requests per peer IP per minute.
    #[serde(default = "default_rpc_rate_limit_per_min")]
    pub rpc_rate_limit_per_min: u32,

    /// Max concurrent accepted TCP connections (0 = unlimited).
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,

    /// Max concurrent RPCs per HTTP/2 connection.
    #[serde(default = "default_max_streams_per_conn")]
    pub max_streams_per_conn: u32,

    /// Max raw transaction bytes accepted by SendTransaction.
    #[serde(default = "default_max_tx_bytes")]
    pub max_tx_bytes: usize,

    /// gRPC request timeout in seconds (0 = no timeout).
    #[serde(default = "default_request_timeout_s")]
    pub request_timeout_s: u64,

    /// darkfid JSON-RPC connect/read timeout in seconds.
    #[serde(default = "default_darkfid_rpc_timeout_s")]
    pub darkfid_rpc_timeout_s: u64,

    /// Pin darkfid DNS at startup (resolve once, never re-resolve).
    #[serde(default = "default_pin_darkfid_dns")]
    pub pin_darkfid_dns: bool,

    /// Allow `darkfid_endpoint` hosts other than loopback.
    ///
    /// Default `false`: darkfid JSON-RPC is cleartext, so a remote host needs
    /// an explicit opt-in. Loopback (`127.0.0.1`, `localhost`, `::1`) stays
    /// allowed without this flag.
    #[serde(default)]
    pub allow_remote_darkfid: bool,

    /// Optional path to PEM TLS certificate for gRPC.
    #[serde(default)]
    pub tls_cert_path: Option<String>,

    /// Optional path to PEM TLS private key for gRPC.
    #[serde(default)]
    pub tls_key_path: Option<String>,

    /// TCP peers (exact IP or IPv4 CIDR) from which `X-Forwarded-For` is trusted.
    /// Empty (default): ignore the header and use the TCP source address.
    /// Set to `["127.0.0.1"]` when nginx/HAProxy terminates TLS on loopback.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,

    /// Rate-limiter map size that triggers stale-IP GC (default 4096).
    #[serde(default = "default_rate_limit_gc_threshold")]
    pub rate_limit_gc_threshold: usize,

    /// Hard cap on SendTransaction peer bindings (default 100_000).
    #[serde(default = "default_max_send_peer_entries")]
    pub max_send_peer_entries: usize,

    /// Bytes of all UnifOMR session uploads in progress, in MiB (default 512). One takes 32.
    #[serde(default = "default_upload_budget_mib")]
    pub upload_budget_mib: usize,

    /// Concurrent session uploads accepted from one IP (default 2).
    #[serde(default = "default_max_uploads_per_ip")]
    pub max_uploads_per_ip: usize,

    /// Digests computed at once, and Round-2 answers computed at once (default 2 each).
    #[serde(default = "default_fhe_workers")]
    pub fhe_workers: usize,

    /// Most UnifOMR sessions in memory (default 4096).
    #[serde(default = "default_detection_pool_handles")]
    pub detection_pool_handles: usize,

    /// RAM for UnifOMR sessions, in MiB (default 8192 = 8 GiB). One takes about 72.
    #[serde(default = "default_detection_pool_mib")]
    pub detection_pool_mib: u64,

    /// Deadline of a whole session upload in seconds (default 300).
    #[serde(default = "default_upload_deadline_s")]
    pub upload_deadline_s: u64,

    /// Lifetime of a UnifOMR session in seconds (default 86400 = 24h).
    #[serde(default = "default_detection_key_ttl_secs")]
    pub detection_key_ttl_secs: u64,

    /// Max Rayon worker threads dedicated to FHE OMR/PIR compute (0 = auto <= 16).
    #[serde(default = "default_omr_rayon_threads")]
    pub omr_rayon_threads: usize,

    /// RAM for prepared UnifOMR windows, in MiB (default 1152). One takes 64 per
    /// 4,096 messages, so 512 at most. A window that does not fit is prepared
    /// again for every digest.
    #[serde(default = "default_omr_window_cache_mib")]
    pub omr_window_cache_mib: usize,

    /// New payment addresses one source (IPv4, or IPv6 `/64`) may add to the
    /// clue-key directory per day (default 16, 0 = no limit).
    #[serde(default = "default_clue_dir_new_keys_per_day")]
    pub clue_dir_new_keys_per_day: u32,

    /// Process-wide cap on concurrent active streaming RPCs across all connections (0 = disabled).
    #[serde(default = "default_max_concurrent_stream_rpcs")]
    pub max_concurrent_stream_rpcs: usize,

    /// Cap on concurrent active streaming RPCs of one client IP (IPv4, or IPv6 `/64`;
    /// default 16, 0 = disabled).
    #[serde(default = "default_max_concurrent_stream_rpcs_per_ip")]
    pub max_concurrent_stream_rpcs_per_ip: usize,

    /// Aggregate in-flight `SendTransaction` payload memory budget in MiB (0 = disabled).
    #[serde(default = "default_max_concurrent_sendtx_mib")]
    pub max_concurrent_sendtx_mib: usize,

    /// Optional `[limits]` TOML table overrides for operator convenience.
    #[serde(default)]
    pub limits: LimitsConfig,
}

/// Optional `[limits]` table in `lightwalletd.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    /// Overrides top-level `max_concurrent_stream_rpcs` when set.
    pub max_concurrent_stream_rpcs: Option<usize>,
    /// Overrides top-level `max_concurrent_stream_rpcs_per_ip` when set.
    pub max_concurrent_stream_rpcs_per_ip: Option<usize>,
    /// Overrides top-level `max_concurrent_sendtx_mib` when set.
    pub max_concurrent_sendtx_mib: Option<usize>,
}

fn default_darkfid_endpoint() -> String {
    "tcp://127.0.0.1:18345".to_string()
}

fn default_grpc_listen() -> String {
    // SECURITY: Default to localhost. Operators MUST explicitly set 0.0.0.0
    // to expose the gRPC server — and MUST also set TLS.
    "127.0.0.1:9067".to_string()
}

/// True if `host` is a loopback name or address.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "0:0:0:0:0:0:0:1")
}

/// True if the gRPC listen host is loopback-only (cleartext allowed).
pub fn is_loopback_listen(addr: &str) -> bool {
    let host = addr
        .rsplit_once(':')
        .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
        .unwrap_or(addr);
    is_loopback_host(host)
}

/// Accept `tcp`/`http`/`https` darkfid URLs on loopback, or remotely with opt-in.
///
/// The JSON-RPC client connects by host and port. `tcp` is the documented
/// default; `http` and `https` are accepted as URL wrappers for the same
/// transport. Other schemes (`ftp`, `file`, …) are rejected. A non-loopback
/// host is cleartext on the wire, so it requires `allow_remote_darkfid`.
pub fn validate_darkfid_endpoint(endpoint: &str, allow_remote: bool) -> Result<(), String> {
    let url = url::Url::parse(endpoint)
        .map_err(|e| format!("invalid darkfid_endpoint `{endpoint}`: {e}"))?;
    match url.scheme() {
        "tcp" | "http" | "https" => {}
        other => {
            return Err(format!(
                "darkfid_endpoint scheme `{other}` is not allowed (use tcp, http, or https)"
            ));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| format!("darkfid_endpoint `{endpoint}` is missing a host"))?;
    if !is_loopback_host(host) && !allow_remote {
        return Err(format!(
            "darkfid_endpoint host `{host}` is not loopback; \
             set allow_remote_darkfid = true to opt in"
        ));
    }
    Ok(())
}

fn default_cache_path() -> String {
    "~/.local/share/darkfi/lightwalletd_cache".to_string()
}

fn default_poll_interval() -> u64 {
    10
}

fn default_chain_name() -> String {
    "darkfi-testnet".to_string()
}

fn default_network() -> String {
    "testnet".to_string()
}

fn default_omr_rate_limit_per_min() -> u32 {
    30
}

fn default_rpc_rate_limit_per_min() -> u32 {
    120
}

fn default_max_connections() -> u32 {
    512
}

fn default_max_streams_per_conn() -> u32 {
    256
}

fn default_max_tx_bytes() -> usize {
    2_000_000
}

fn default_request_timeout_s() -> u64 {
    // 5 minutes leaves plenty of headroom for UnifOMR session uploads over Tor.
    300
}

fn default_darkfid_rpc_timeout_s() -> u64 {
    15
}

fn default_pin_darkfid_dns() -> bool {
    true
}

fn default_rate_limit_gc_threshold() -> usize {
    4096
}

fn default_max_send_peer_entries() -> usize {
    100_000
}

fn default_upload_budget_mib() -> usize {
    512
}

fn default_max_uploads_per_ip() -> usize {
    2
}

fn default_fhe_workers() -> usize {
    2
}

fn default_detection_pool_handles() -> usize {
    4096
}

fn default_detection_pool_mib() -> u64 {
    8192
}

fn default_upload_deadline_s() -> u64 {
    300
}

fn default_detection_key_ttl_secs() -> u64 {
    86_400
}

fn default_omr_rayon_threads() -> usize {
    0
}

fn default_omr_window_cache_mib() -> usize {
    1152
}

fn default_clue_dir_new_keys_per_day() -> u32 {
    16
}

fn default_max_concurrent_stream_rpcs() -> usize {
    400
}

fn default_max_concurrent_stream_rpcs_per_ip() -> usize {
    16
}

fn default_max_concurrent_sendtx_mib() -> usize {
    16
}

/// Expand a leading `~/` to the user home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    expand_tilde_in(path, home_dir())
}

/// [`expand_tilde`] against an explicit home folder (`None` leaves `~/` paths as-is).
fn expand_tilde_in(path: &str, home: Option<PathBuf>) -> PathBuf {
    if path == "~" {
        return home.unwrap_or_else(|| PathBuf::from("."));
    }
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = home
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// UnifOMR / OMR wire network byte: mainnet `0x00`, testnet `0x01`.
pub fn network_byte(network: &str) -> Result<u8, String> {
    match network.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Ok(0x00),
        "testnet" | "localnet" => Ok(0x01),
        other => Err(format!(
            "invalid network `{other}` (expected mainnet or testnet)"
        )),
    }
}

fn expected_chain_name(network: &str) -> &'static str {
    match network {
        "mainnet" => "darkfi-mainnet",
        _ => "darkfi-testnet",
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            darkfid_endpoint: default_darkfid_endpoint(),
            grpc_listen: default_grpc_listen(),
            cache_path: default_cache_path(),
            poll_interval: default_poll_interval(),
            chain_name: default_chain_name(),
            network: default_network(),
            omr_rate_limit_per_min: default_omr_rate_limit_per_min(),
            rpc_rate_limit_per_min: default_rpc_rate_limit_per_min(),
            max_connections: default_max_connections(),
            max_streams_per_conn: default_max_streams_per_conn(),
            max_tx_bytes: default_max_tx_bytes(),
            request_timeout_s: default_request_timeout_s(),
            darkfid_rpc_timeout_s: default_darkfid_rpc_timeout_s(),
            pin_darkfid_dns: default_pin_darkfid_dns(),
            allow_remote_darkfid: false,
            tls_cert_path: None,
            tls_key_path: None,
            trusted_proxies: Vec::new(),
            rate_limit_gc_threshold: default_rate_limit_gc_threshold(),
            max_send_peer_entries: default_max_send_peer_entries(),
            upload_budget_mib: default_upload_budget_mib(),
            max_uploads_per_ip: default_max_uploads_per_ip(),
            fhe_workers: default_fhe_workers(),
            detection_pool_handles: default_detection_pool_handles(),
            detection_pool_mib: default_detection_pool_mib(),
            upload_deadline_s: default_upload_deadline_s(),
            detection_key_ttl_secs: default_detection_key_ttl_secs(),
            omr_rayon_threads: default_omr_rayon_threads(),
            omr_window_cache_mib: default_omr_window_cache_mib(),
            clue_dir_new_keys_per_day: default_clue_dir_new_keys_per_day(),
            max_concurrent_stream_rpcs: default_max_concurrent_stream_rpcs(),
            max_concurrent_stream_rpcs_per_ip: default_max_concurrent_stream_rpcs_per_ip(),
            max_concurrent_sendtx_mib: default_max_concurrent_sendtx_mib(),
            limits: LimitsConfig::default(),
        }
    }
}

impl Config {
    /// Load config from a TOML file. Fails hard on missing file or parse errors.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        let cfg: Config = toml::from_str(&content)
            .map_err(|e| format!("failed to parse config {}: {e}", path.display()))?;
        cfg.finalize()
    }

    /// Normalize network/chain_name, expand `~` paths, scope default cache by network.
    pub fn finalize(mut self) -> Result<Self, String> {
        let net = self.network.trim().to_ascii_lowercase();
        match net.as_str() {
            "mainnet" | "testnet" => self.network = net,
            "localnet" => {
                self.network = "testnet".to_string();
            }
            other => {
                return Err(format!(
                    "network must be \"mainnet\" or \"testnet\", got `{other}`"
                ));
            }
        }
        let _ = network_byte(&self.network)?;

        let chain = self.chain_name.trim().to_ascii_lowercase();
        let expected = expected_chain_name(&self.network);
        if chain.is_empty() || chain == default_chain_name() {
            self.chain_name = expected.to_string();
        } else {
            self.chain_name = self.chain_name.trim().to_string();
            let lower = self.chain_name.to_ascii_lowercase();
            let ok = match self.network.as_str() {
                "mainnet" => {
                    lower.contains("mainnet")
                        && !lower.contains("testnet")
                        && !lower.contains("localnet")
                }
                "testnet" => {
                    (lower.contains("testnet") || lower.contains("localnet"))
                        && !lower.contains("mainnet")
                }
                _ => false,
            };
            if !ok {
                return Err(format!(
                    "chain_name `{}` is inconsistent with network `{}` \
                     (expected something like `{expected}`)",
                    self.chain_name, self.network
                ));
            }
        }

        if self.poll_interval == 0 {
            return Err("poll_interval must be >= 1".into());
        }
        if let Some(v) = self.limits.max_concurrent_stream_rpcs {
            self.max_concurrent_stream_rpcs = v;
        }
        if let Some(v) = self.limits.max_concurrent_stream_rpcs_per_ip {
            self.max_concurrent_stream_rpcs_per_ip = v;
        }
        if let Some(v) = self.limits.max_concurrent_sendtx_mib {
            self.max_concurrent_sendtx_mib = v;
        }
        if self.darkfid_endpoint.trim().is_empty() {
            return Err("darkfid_endpoint must not be empty".into());
        }
        validate_darkfid_endpoint(self.darkfid_endpoint.trim(), self.allow_remote_darkfid)?;
        if self.grpc_listen.trim().is_empty() {
            return Err("grpc_listen must not be empty".into());
        }
        self.grpc_listen
            .trim()
            .parse::<std::net::SocketAddr>()
            .map_err(|e| format!("invalid grpc_listen `{}`: {e}", self.grpc_listen))?;
        if self.tls_cert_path.is_some() != self.tls_key_path.is_some() {
            return Err("both tls_cert_path and tls_key_path must be set together".into());
        }
        for proxy in &self.trusted_proxies {
            if !crate::server::is_valid_proxy_entry(proxy) {
                return Err(format!("invalid trusted_proxies entry `{proxy}`"));
            }
        }
        if self.max_tx_bytes == 0 {
            return Err("max_tx_bytes must be >= 1".into());
        }
        if self.max_streams_per_conn == 0 {
            return Err("max_streams_per_conn must be >= 1".into());
        }
        if self.rate_limit_gc_threshold == 0 {
            return Err("rate_limit_gc_threshold must be >= 1".into());
        }
        if self.max_send_peer_entries == 0 {
            return Err("max_send_peer_entries must be >= 1".into());
        }
        if self.upload_budget_mib < MIN_UPLOAD_BUDGET_MIB {
            return Err(format!(
                "upload_budget_mib must be >= {MIN_UPLOAD_BUDGET_MIB} (one session upload)"
            ));
        }
        if self.max_uploads_per_ip == 0 {
            return Err("max_uploads_per_ip must be >= 1".into());
        }
        if self.fhe_workers == 0 {
            return Err("fhe_workers must be >= 1".into());
        }
        if self.detection_pool_handles == 0 {
            return Err("detection_pool_handles must be >= 1".into());
        }
        if self.detection_pool_mib < MIN_SESSION_POOL_MIB {
            return Err(format!(
                "detection_pool_mib must be >= {MIN_SESSION_POOL_MIB} (one session)"
            ));
        }
        if self.upload_deadline_s == 0 {
            return Err("upload_deadline_s must be >= 1".into());
        }

        let raw_cache = self.cache_path.clone();
        let mut cache = expand_tilde(&raw_cache);

        let is_default_cache = raw_cache.trim() == default_cache_path()
            || cache.file_name().and_then(|s| s.to_str()) == Some("lightwalletd_cache");
        if is_default_cache {
            cache = cache.join(&self.network);
        }
        self.cache_path = cache.to_string_lossy().into_owned();

        if let Some(p) = self.tls_cert_path.take() {
            self.tls_cert_path = Some(expand_tilde(&p).to_string_lossy().into_owned());
        }
        if let Some(p) = self.tls_key_path.take() {
            self.tls_key_path = Some(expand_tilde(&p).to_string_lossy().into_owned());
        }

        Ok(self)
    }

    /// Wire network byte for UnifOMR detection keys.
    pub fn omr_network_byte(&self) -> u8 {
        network_byte(&self.network).expect("network validated in finalize()")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_detect() {
        assert!(is_loopback_listen("127.0.0.1:9067"));
        assert!(is_loopback_listen("localhost:9067"));
        assert!(!is_loopback_listen("0.0.0.0:9067"));
        assert!(!is_loopback_listen("192.168.1.1:9067"));
    }

    #[test]
    fn expand_tilde_home() {
        let home = Some(PathBuf::from("/tmp/lwd-home-test"));
        let p = expand_tilde_in("~/cache/db", home.clone());
        assert_eq!(p, PathBuf::from("/tmp/lwd-home-test/cache/db"));
        assert_eq!(
            expand_tilde_in("~", home),
            PathBuf::from("/tmp/lwd-home-test")
        );
        assert_eq!(expand_tilde_in("~/x", None), PathBuf::from("~/x"));
    }

    #[test]
    fn finalize_testnet_scopes_cache() {
        let cfg = Config {
            network: "testnet".into(),
            chain_name: "darkfi-testnet".into(),
            cache_path: "~/.local/share/darkfi/lightwalletd_cache".into(),
            ..Config::default()
        }
        .finalize()
        .unwrap();
        assert!(cfg.cache_path.ends_with("lightwalletd_cache/testnet"));
        assert_eq!(cfg.omr_network_byte(), 0x01);
        assert_eq!(cfg.max_tx_bytes, 2_000_000);
        assert_eq!(cfg.fhe_workers, 2);
        assert_eq!(cfg.detection_pool_handles, 4096);
        assert_eq!(cfg.detection_pool_mib, 8192);
        assert_eq!(cfg.upload_deadline_s, 300);
    }

    #[test]
    fn finalize_rejects_fhe_pool_knobs_too_small_for_one_session() {
        for bad in [
            Config {
                fhe_workers: 0,
                ..Config::default()
            },
            Config {
                detection_pool_handles: 0,
                ..Config::default()
            },
            Config {
                upload_budget_mib: MIN_UPLOAD_BUDGET_MIB - 1,
                ..Config::default()
            },
            Config {
                detection_pool_mib: MIN_SESSION_POOL_MIB - 1,
                ..Config::default()
            },
            Config {
                upload_deadline_s: 0,
                ..Config::default()
            },
        ] {
            assert!(bad.finalize().is_err());
        }
    }

    #[test]
    fn finalize_mainnet_auto_chain_name() {
        let cfg = Config {
            network: "mainnet".into(),
            chain_name: "darkfi-testnet".into(),
            cache_path: "~/.local/share/darkfi/lightwalletd_cache".into(),
            ..Config::default()
        }
        .finalize()
        .unwrap();
        assert_eq!(cfg.chain_name, "darkfi-mainnet");
        assert!(cfg.cache_path.ends_with("lightwalletd_cache/mainnet"));
        assert_eq!(cfg.omr_network_byte(), 0x00);
    }

    #[test]
    fn finalize_rejects_mismatched_chain() {
        let err = Config {
            network: "mainnet".into(),
            chain_name: "darkfi-testnet-custom".into(),
            ..Config::default()
        }
        .finalize()
        .unwrap_err();
        assert!(err.contains("inconsistent"));
    }

    #[test]
    fn finalize_rejects_bad_network() {
        let err = Config {
            network: "devnet".into(),
            ..Config::default()
        }
        .finalize()
        .unwrap_err();
        assert!(err.contains("mainnet") || err.contains("testnet"));
    }

    #[test]
    fn finalize_rejects_zero_resource_caps() {
        let err = Config {
            network: "testnet".into(),
            chain_name: "darkfi-testnet".into(),
            rate_limit_gc_threshold: 0,
            ..Config::default()
        }
        .finalize()
        .unwrap_err();
        assert!(err.contains("rate_limit_gc_threshold"));
    }

    #[test]
    fn explicit_cache_path_not_auto_scoped_unless_basename() {
        let cfg = Config {
            network: "testnet".into(),
            chain_name: "darkfi-testnet".into(),
            cache_path: "/var/lib/lwd-testnet".into(),
            ..Config::default()
        }
        .finalize()
        .unwrap();
        assert_eq!(cfg.cache_path, "/var/lib/lwd-testnet");
    }

    #[test]
    fn example_toml_parses_and_finalizes() {
        let cfg = toml::from_str::<Config>(include_str!("../lightwalletd.toml.example"))
            .unwrap()
            .finalize()
            .unwrap();
        assert_eq!(cfg.max_concurrent_stream_rpcs, 400);
        assert_eq!(
            cfg.max_concurrent_stream_rpcs_per_ip,
            crate::server::DEFAULT_MAX_CONCURRENT_STREAM_RPCS_PER_IP
        );
        assert_eq!(cfg.max_concurrent_sendtx_mib, 16);
    }

    #[test]
    fn limits_section_and_top_level_zero_work() {
        let top_zero = toml::from_str::<Config>(
            r#"
network = "testnet"
chain_name = "darkfi-testnet"
max_concurrent_stream_rpcs = 0
max_concurrent_stream_rpcs_per_ip = 0
max_concurrent_sendtx_mib = 0
"#,
        )
        .unwrap()
        .finalize()
        .unwrap();
        assert_eq!(top_zero.max_concurrent_stream_rpcs, 0);
        assert_eq!(top_zero.max_concurrent_stream_rpcs_per_ip, 0);
        assert_eq!(top_zero.max_concurrent_sendtx_mib, 0);

        let table_cfg = toml::from_str::<Config>(
            r#"
network = "testnet"
chain_name = "darkfi-testnet"

[limits]
max_concurrent_stream_rpcs = 250
max_concurrent_stream_rpcs_per_ip = 24
max_concurrent_sendtx_mib = 8
"#,
        )
        .unwrap()
        .finalize()
        .unwrap();
        assert_eq!(table_cfg.max_concurrent_stream_rpcs, 250);
        assert_eq!(table_cfg.max_concurrent_stream_rpcs_per_ip, 24);
        assert_eq!(table_cfg.max_concurrent_sendtx_mib, 8);
    }

    #[test]
    fn finalize_rejects_bad_listen_endpoint_tls_and_proxy() {
        assert!(
            Config {
                grpc_listen: "not-an-addr".into(),
                ..Config::default()
            }
            .finalize()
            .is_err()
        );

        assert!(
            Config {
                darkfid_endpoint: "not a url".into(),
                ..Config::default()
            }
            .finalize()
            .is_err()
        );

        assert!(
            Config {
                tls_cert_path: Some("/tmp/cert.pem".into()),
                tls_key_path: None,
                ..Config::default()
            }
            .finalize()
            .is_err()
        );

        for bad_proxy in ["127.0.0", "10.0.0.0/33", "::1/129", "abc/24"] {
            assert!(
                Config {
                    trusted_proxies: vec![bad_proxy.into()],
                    ..Config::default()
                }
                .finalize()
                .is_err(),
                "expected {bad_proxy} to fail validation"
            );
        }
        assert!(
            Config {
                trusted_proxies: vec!["127.0.0.1".into(), "10.0.0.0/8".into(), "::1/128".into()],
                ..Config::default()
            }
            .finalize()
            .is_ok()
        );
    }

    /// Default `tcp://` loopback and documented `http://` wrappers still finalize.
    #[test]
    fn finalize_accepts_loopback_darkfid_tcp_http_https() {
        for endpoint in [
            "tcp://127.0.0.1:18345",
            "tcp://localhost:18345",
            "tcp://[::1]:18345",
            "http://127.0.0.1:18345",
            "https://127.0.0.1:18345",
        ] {
            let cfg = Config {
                darkfid_endpoint: endpoint.into(),
                ..Config::default()
            }
            .finalize()
            .unwrap_or_else(|e| panic!("{endpoint} should finalize: {e}"));
            assert_eq!(cfg.darkfid_endpoint, endpoint);
        }
        assert!(Config::default().finalize().is_ok());
    }

    /// Unexpected schemes such as `ftp://` are rejected even on loopback.
    #[test]
    fn finalize_rejects_unexpected_darkfid_schemes() {
        for endpoint in [
            "ftp://127.0.0.1:18345",
            "file:///tmp/darkfid.sock",
            "ws://127.0.0.1:18345",
        ] {
            let err = Config {
                darkfid_endpoint: endpoint.into(),
                ..Config::default()
            }
            .finalize()
            .unwrap_err();
            assert!(
                err.contains("scheme") || err.contains("invalid darkfid_endpoint"),
                "{endpoint}: {err}"
            );
        }
    }

    /// Remote cleartext darkfid needs `allow_remote_darkfid`; loopback does not.
    #[test]
    fn finalize_rejects_remote_darkfid_without_opt_in() {
        let err = Config {
            darkfid_endpoint: "tcp://192.0.2.10:18345".into(),
            ..Config::default()
        }
        .finalize()
        .unwrap_err();
        assert!(err.contains("allow_remote_darkfid"), "{err}");

        let cfg = Config {
            darkfid_endpoint: "tcp://192.0.2.10:18345".into(),
            allow_remote_darkfid: true,
            ..Config::default()
        }
        .finalize()
        .unwrap();
        assert_eq!(cfg.darkfid_endpoint, "tcp://192.0.2.10:18345");
    }
}
