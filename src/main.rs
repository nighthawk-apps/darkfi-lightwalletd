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

//! darkfi-lightwalletd main entry point.
//!
//! Usage:
//!   darkfi-lightwalletd [--config <path>] [-v | -vv] [--version | -V] [--help | -h]
//!
//! The server:
//! 1. Loads configuration from TOML file
//! 2. Opens/creates the sled cache database
//! 3. Connects to darkfid via JSON-RPC
//! 4. Starts the chain poller (syncs blocks from darkfid -> cache)
//! 5. Starts the gRPC server (serves compact blocks to wallet clients)

use std::sync::Arc;

use tonic::transport::Server;
use tracing::{error, info, warn};
use url::Url;

use darkfi_lightwalletd::{
    cache::Cache,
    chain_poller::{ChainPoller, ChainPollerConfig},
    config::{self, Config},
    proto::dark_fi_light_wallet_server::DarkFiLightWalletServer,
    rpc_client::DarkfidRpcClient,
    server::LightWalletService,
};

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Run {
        config_path: Option<String>,
        verbosity: u8,
    },
    Help,
    Version,
}

/// `+unifomr` marks a build with the `unifomr` feature, so a deploy can refuse
/// a binary that strict UnifOMR wallets cannot sync from before it stops the
/// running service.
fn version_string() -> String {
    format!(
        "darkfi-lightwalletd {} ({}){}",
        env!("CARGO_PKG_VERSION"),
        option_env!("GIT_HASH").unwrap_or("unknown"),
        if cfg!(feature = "unifomr") {
            " +unifomr"
        } else {
            ""
        }
    )
}

fn usage_text() -> &'static str {
    "Usage: darkfi-lightwalletd [OPTIONS]\n\
     \n\
     Options:\n\
       --config <PATH>    Path to TOML configuration file\n\
       -v, --verbose      Increase log verbosity (-v = debug, -vv = trace)\n\
       -V, --version      Print version and exit\n\
       -h, --help         Print this help message and exit\n\
     \n\
     Environment:\n\
       RUST_LOG           Tracing filter directive (e.g. info,lightwalletd=debug)\n"
}

fn parse_cli_args<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter().skip(1);
    let mut config_path: Option<String> = None;
    let mut verbosity: u8 = 0;

    while let Some(arg) = iter.next() {
        let arg = arg.as_ref();
        match arg {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--config" => {
                let Some(path) = iter.next() else {
                    return Err("missing value for --config".to_string());
                };
                let path = path.as_ref();
                if path.is_empty() || path.starts_with('-') {
                    return Err(format!("invalid value for --config: `{path}`"));
                }
                config_path = Some(path.to_string());
            }
            _ if arg.starts_with("--config=") => {
                let path = &arg["--config=".len()..];
                if path.is_empty() {
                    return Err("missing value for --config=".to_string());
                }
                config_path = Some(path.to_string());
            }
            "--verbose" => {
                verbosity = verbosity.saturating_add(1);
            }
            _ if arg.starts_with("-v") && arg[1..].bytes().all(|b| b == b'v') => {
                verbosity = verbosity.saturating_add((arg.len() - 1).min(u8::MAX as usize) as u8);
            }
            other => {
                return Err(format!("unknown argument: `{other}`"));
            }
        }
    }

    Ok(CliAction::Run {
        config_path,
        verbosity,
    })
}

fn init_tracing(verbosity: u8) {
    let default_filter = match verbosity {
        0 => "info",
        1 => "info,lightwalletd=debug,darkfi_lightwalletd=debug",
        _ => "debug,lightwalletd=trace,darkfi_lightwalletd=trace",
    };
    let filter = match tracing_subscriber::EnvFilter::try_from_default_env() {
        Ok(env) if verbosity == 0 => env,
        Ok(mut env) => {
            let level = if verbosity == 1 { "debug" } else { "trace" };
            if let Ok(d) = format!("lightwalletd={level}").parse() {
                env = env.add_directive(d);
            }
            if let Ok(d) = format!("darkfi_lightwalletd={level}").parse() {
                env = env.add_directive(d);
            }
            env
        }
        Err(_) => tracing_subscriber::EnvFilter::new(default_filter),
    };
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// Cyberpunk teal `#5CE1FF` and wallpaper pink `#C94BB8`.
const CYBER_TEAL: (u8, u8, u8) = (0x5C, 0xE1, 0xFF);
const CYBER_PINK: (u8, u8, u8) = (0xC9, 0x4B, 0xB8);

/// Three-line wordmark: nighthawk × darkfi / lightwalletd server.
const HEADER_ART: &str = r#"
┌─ nighthawk  ×  darkfi ─┐
│  lightwalletd server   │
└────────────────────────┘
"#;

fn nighthawk_header() -> String {
    paint_cyberpunk(HEADER_ART)
}

/// Sweep glyphs from teal to pink and back. Each row is phase-shifted so the
/// two cyberpunk colors change across the wordmark.
fn paint_cyberpunk(art: &str) -> String {
    let mut out = String::new();
    for (row, line) in art.trim_matches('\n').lines().enumerate() {
        for (col, ch) in line.chars().enumerate() {
            if ch == ' ' {
                out.push(' ');
                continue;
            }
            let phase = (col as f64 + row as f64 * 7.0) * std::f64::consts::TAU / 28.0;
            let t = (phase.cos() + 1.0) * 0.5;
            let r = blend(CYBER_TEAL.0, CYBER_PINK.0, t);
            let g = blend(CYBER_TEAL.1, CYBER_PINK.1, t);
            let b = blend(CYBER_TEAL.2, CYBER_PINK.2, t);
            out.push_str(&format!("\x1b[38;2;{r};{g};{b}m{ch}"));
        }
        out.push_str("\x1b[0m\n");
    }
    out
}

fn blend(from: u8, to: u8, t: f64) -> u8 {
    (from as f64 + (to as f64 - from as f64) * t).round() as u8
}

fn format_tip_age(fetched_unix: u64, now_unix: u64) -> String {
    if fetched_unix == 0 {
        "unknown".to_string()
    } else {
        format!("{}s", now_unix.saturating_sub(fetched_unix))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (config_path, verbosity) = match parse_cli_args(std::env::args()) {
        Ok(CliAction::Help) => {
            print!("{}", usage_text());
            return Ok(());
        }
        Ok(CliAction::Version) => {
            println!("{}", version_string());
            return Ok(());
        }
        Ok(CliAction::Run {
            config_path,
            verbosity,
        }) => (config_path, verbosity),
        Err(msg) => {
            eprintln!("error: {msg}\n\n{}", usage_text());
            std::process::exit(2);
        }
    };

    // Initialize tracing (honors RUST_LOG plus -v / -vv verbosity flags)
    init_tracing(verbosity);

    print!("{}", nighthawk_header());

    info!(target: "lightwalletd", "darkfi-lightwalletd v{} ({})", env!("CARGO_PKG_VERSION"), option_env!("GIT_HASH").unwrap_or("unknown"));
    info!(target: "lightwalletd", "Anonymous. Uncensored. Sovereign.");

    // Load config from --config <path> CLI argument, or use defaults (then finalize).
    let config = if let Some(path) = config_path {
        info!(target: "lightwalletd", "Loading config from: {}", path);
        Config::load_from_file(&path).unwrap_or_else(|e| {
            error!(target: "lightwalletd", "Config error: {e}");
            std::process::exit(1);
        })
    } else {
        info!(target: "lightwalletd", "No --config specified, using defaults.");
        Config::default().finalize().unwrap_or_else(|e| {
            error!(target: "lightwalletd", "Default config error: {e}");
            std::process::exit(1);
        })
    };

    info!(
        target: "lightwalletd",
        "darkfid endpoint: {}",
        config.darkfid_endpoint
    );
    info!(
        target: "lightwalletd",
        "gRPC listen: {}",
        config.grpc_listen
    );
    info!(
        target: "lightwalletd",
        "Cache path: {}",
        config.cache_path
    );
    info!(
        target: "lightwalletd",
        "Network: {} (omr byte {:#04x}, chain_name={})",
        config.network,
        config.omr_network_byte(),
        config.chain_name
    );

    // Open cache
    let cache = match Cache::new(&config.cache_path) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            error!(target: "lightwalletd", "Failed to open cache: {e}");
            std::process::exit(1);
        }
    };

    // Report cache state
    match cache.get_tip() {
        Ok(Some((height, _))) => {
            info!(
                target: "lightwalletd",
                "Cache contains blocks up to height {height}"
            );
        }
        Ok(None) => {
            info!(target: "lightwalletd", "Cache is empty, will sync from genesis");
        }
        Err(e) => {
            error!(target: "lightwalletd", "Failed to read cache tip: {e}");
            std::process::exit(1);
        }
    }

    // Parse darkfid endpoint
    let endpoint = match Url::parse(&config.darkfid_endpoint) {
        Ok(u) => u,
        Err(e) => {
            error!(
                target: "lightwalletd",
                "Invalid darkfid endpoint URL: {e}"
            );
            std::process::exit(1);
        }
    };

    // Create RPC client (DNS pin + timeouts)
    let rpc_client = match DarkfidRpcClient::new(
        endpoint,
        std::time::Duration::from_secs(config.darkfid_rpc_timeout_s.max(1)),
        config.pin_darkfid_dns,
    )
    .await
    {
        Ok(c) => Arc::new(c),
        Err(e) => {
            error!(target: "lightwalletd", "Failed to create darkfid RPC client: {e}");
            std::process::exit(1);
        }
    };

    match rpc_client.get_last_confirmed_block().await {
        Ok((height, _)) => {
            info!(
                target: "lightwalletd",
                "darkfid backend reachable (last_confirmed_block height {height})"
            );
            if let Err(e) = rpc_client.get_block(height).await {
                error!(
                    target: "lightwalletd",
                    "darkfid backend check failed (blockchain.get_block): {e}"
                );
                std::process::exit(1);
            }
        }
        Err(e) => {
            error!(
                target: "lightwalletd",
                "darkfid backend check failed (blockchain.last_confirmed_block): {e}"
            );
            std::process::exit(1);
        }
    }

    #[cfg(feature = "unifomr")]
    info!(
        target: "lightwalletd",
        "UnifOMR enabled (RegisterDetectionKey + GetUnifOmrDigestFromPool + FetchPirMessages + GetClueKeyBucket)"
    );
    #[cfg(not(feature = "unifomr"))]
    info!(
        target: "lightwalletd",
        "Trial decrypt is the default path (GetCompactOutputBodies, GetNullifiers, GetCompactDaoCalls). UnifOMR is not in this build."
    );

    // Shared tip watch: poller notifies, SubscribeBlocks wakes.
    let initial_tip = cache.get_tip().ok().flatten().map(|(h, _)| h).unwrap_or(0);
    let (tip_tx, tip_rx) = tokio::sync::watch::channel(initial_tip);

    // Create gRPC service with rate limits + tx size cap
    let mut service = LightWalletService::with_limits(
        Arc::clone(&cache),
        Arc::clone(&rpc_client),
        config.chain_name.clone(),
        config.omr_network_byte(),
        config.omr_rate_limit_per_min,
        config.rpc_rate_limit_per_min,
        config.max_tx_bytes,
        tip_rx,
        config.trusted_proxies.clone(),
    );
    service.apply_resource_caps(
        config.max_detection_key_bytes,
        config.max_send_peer_entries,
        config.rate_limit_gc_threshold,
        config.upload_budget_mib,
        config.max_uploads_per_ip,
    );
    service.apply_fhe_pool_config(
        config.fhe_workers,
        config.detection_pool_handles,
        config.detection_pool_mib,
        config.upload_deadline_s,
        config.detection_key_ttl_secs,
        config.omr_rayon_threads,
    );
    service.apply_stream_and_sendtx_limits(
        config.max_concurrent_stream_rpcs,
        config.max_concurrent_sendtx_mib,
    );

    // Periodic 60s INFO metrics summary using lock-free atomic counters.
    let service_metrics = service.metrics();
    let metrics_cache = Arc::clone(&cache);
    let metrics_handle = tokio::spawn(async move {
        let period = std::time::Duration::from_secs(60);
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prev_requests = 0u64;
        let mut prev_rate_limited = 0u64;
        loop {
            interval.tick().await;
            let snap = service_metrics.snapshot();
            let req_delta = snap.rpc_requests.saturating_sub(prev_requests);
            let rl_delta = snap.rate_limited.saturating_sub(prev_rate_limited);
            prev_requests = snap.rpc_requests;
            prev_rate_limited = snap.rate_limited;
            let tip_height = metrics_cache
                .get_tip()
                .ok()
                .flatten()
                .map(|(h, _)| h.to_string())
                .unwrap_or_else(|| "none".to_string());
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let tip_age =
                format_tip_age(metrics_cache.tip_fetched_unix().ok().unwrap_or(0), now_unix);
            info!(
                target: "lightwalletd::metrics",
                "summary: rpc_requests={} (+{}) rate_limited={} (+{}) active_streams={} stream_rejected={} sendtx_rejected={} omr_digests={} omr_ms={} pir_reqs={} pir_limbs={} pir_ms={} tip_height={} tip_age={}",
                snap.rpc_requests,
                req_delta,
                snap.rate_limited,
                rl_delta,
                snap.active_streams,
                snap.stream_rejected,
                snap.sendtx_rejected,
                snap.omr_digest_requests,
                snap.omr_digest_ms_total,
                snap.pir_requests,
                snap.pir_limbs_total,
                snap.pir_ms_total,
                tip_height,
                tip_age,
            );
        }
    });

    // Start chain poller in background
    let poller = ChainPoller::new(
        Arc::clone(&rpc_client),
        Arc::clone(&cache),
        ChainPollerConfig {
            poll_interval_secs: config.poll_interval,
            ..Default::default()
        },
        tip_tx,
    );

    let poller_handle = tokio::spawn(async move {
        info!(target: "lightwalletd", "Chain poller started");
        poller.run().await;
    });

    let max_tx_bytes = config.max_tx_bytes;

    // Parse gRPC listen address
    let grpc_addr = config.grpc_listen.parse().unwrap_or_else(|e| {
        error!(target: "lightwalletd", "Invalid gRPC listen address: {e}");
        std::process::exit(1);
    });

    info!(
        target: "lightwalletd",
        "Starting gRPC server on {grpc_addr} (omr_rate={}/min rpc_rate={}/min max_conn={} max_stream_rpcs={} max_tx={} max_sendtx_mib={})",
        config.omr_rate_limit_per_min,
        config.rpc_rate_limit_per_min,
        config.max_connections,
        config.max_concurrent_stream_rpcs,
        config.max_tx_bytes,
        config.max_concurrent_sendtx_mib
    );

    let max_connections = config.max_connections as usize;
    let max_streams = config.max_streams_per_conn as usize;
    let request_timeout_s = config.request_timeout_s;

    // TLS (S6): required for any non-loopback bind. Cleartext only on 127.0.0.1 / ::1.
    let tls_identity = match (&config.tls_cert_path, &config.tls_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let cert = std::fs::read(cert_path).unwrap_or_else(|e| {
                error!(target: "lightwalletd", "Failed to read TLS cert {cert_path}: {e}");
                std::process::exit(1);
            });
            let key = std::fs::read(key_path).unwrap_or_else(|e| {
                error!(target: "lightwalletd", "Failed to read TLS key {key_path}: {e}");
                std::process::exit(1);
            });
            info!(target: "lightwalletd", "TLS enabled for gRPC");
            Some(tonic::transport::Identity::from_pem(cert, key))
        }
        (None, None) => {
            if !config::is_loopback_listen(&config.grpc_listen) {
                error!(
                    target: "lightwalletd",
                    "Refusing cleartext gRPC on non-loopback listen `{}`. \
                     Set tls_cert_path + tls_key_path, or bind 127.0.0.1 / ::1 only (S6).",
                    config.grpc_listen
                );
                std::process::exit(1);
            }
            warn!(
                target: "lightwalletd",
                "gRPC cleartext on loopback only ({})",
                config.grpc_listen
            );
            None
        }
        _ => {
            error!(
                target: "lightwalletd",
                "Both tls_cert_path and tls_key_path must be set together"
            );
            std::process::exit(1);
        }
    };

    // Start gRPC server with graceful shutdown + connection/stream limits
    let server_handle = tokio::spawn(async move {
        let mut builder = Server::builder();
        if let Some(identity) = tls_identity {
            let tls = tonic::transport::ServerTlsConfig::new().identity(identity);
            builder = match builder.tls_config(tls) {
                Ok(b) => b,
                Err(e) => {
                    error!(target: "lightwalletd", "Invalid TLS config: {e}");
                    return Err::<(), String>(format!("invalid TLS config: {e}"));
                }
            };
        }
        let max_h2_streams = u32::try_from(max_streams.max(1)).unwrap_or(u32::MAX);
        builder = builder
            .concurrency_limit_per_connection(max_streams.max(1))
            .max_concurrent_streams(Some(max_h2_streams))
            .http2_max_header_list_size(Some(16 * 1024))
            .http2_max_pending_accept_reset_streams(Some(20))
            .http2_max_local_error_reset_streams(Some(64))
            .http2_adaptive_window(Some(true))
            .http2_keepalive_interval(Some(std::time::Duration::from_secs(30)))
            .http2_keepalive_timeout(Some(std::time::Duration::from_secs(10)))
            .tcp_keepalive(Some(std::time::Duration::from_secs(60)));
        if request_timeout_s > 0 {
            builder = builder.timeout(std::time::Duration::from_secs(request_timeout_s));
        }

        let max_decode = if cfg!(feature = "unifomr") {
            max_tx_bytes
                .saturating_add(4 * 1024 * 1024 + 512 * 1024)
                .max(8 * 1024 * 1024)
        } else {
            max_tx_bytes.saturating_add(256 * 1024).max(2 * 1024 * 1024)
        };
        let max_encode = if cfg!(feature = "unifomr") {
            32 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        };
        let svc = DarkFiLightWalletServer::new(service)
            .max_decoding_message_size(max_decode)
            .max_encoding_message_size(max_encode);

        let shutdown = async {
            #[cfg(unix)]
            {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("Failed to install SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c()
                    .await
                    .expect("Failed to install CTRL+C handler");
            }
            info!(target: "lightwalletd", "Received shutdown signal");
        };

        let serve_result = if max_connections > 0 {
            match tokio::net::TcpListener::bind(grpc_addr).await {
                Ok(listener) => {
                    info!(target: "lightwalletd", "gRPC listening on {grpc_addr}");
                    let incoming = darkfi_lightwalletd::limited_incoming::LimitedTcpIncoming::new(
                        listener,
                        max_connections,
                    );
                    builder
                        .add_service(svc)
                        .serve_with_incoming_shutdown(incoming, shutdown)
                        .await
                }
                Err(e) => {
                    error!(target: "lightwalletd", "Failed to bind {grpc_addr}: {e}");
                    return Err(format!("bind {grpc_addr}: {e}"));
                }
            }
        } else {
            info!(target: "lightwalletd", "gRPC listening on {grpc_addr}");
            builder
                .add_service(svc)
                .serve_with_shutdown(grpc_addr, shutdown)
                .await
        };

        if let Err(e) = serve_result {
            error!(target: "lightwalletd", "gRPC server error: {e}");
            return Err(format!("gRPC server error: {e}"));
        }
        Ok(())
    });

    // Wait for either task to complete
    let mut exit_err: Option<String> = None;
    tokio::select! {
        res = poller_handle => {
            error!(target: "lightwalletd", "Chain poller exited unexpectedly: {res:?}");
            exit_err = Some("chain poller exited unexpectedly".to_string());
        }
        res = server_handle => {
            match res {
                Ok(Ok(())) => info!(target: "lightwalletd", "gRPC server stopped"),
                Ok(Err(e)) => exit_err = Some(e),
                Err(e) => exit_err = Some(format!("server task panicked: {e}")),
            }
        }
    }
    metrics_handle.abort();

    // Flush cache on shutdown
    info!(target: "lightwalletd", "Flushing cache...");
    if let Err(e) = cache.flush() {
        error!(target: "lightwalletd", "Failed to flush cache: {e}");
    }

    if let Some(err) = exit_err {
        error!(target: "lightwalletd", "Exiting non-zero due to fatal error: {err}");
        std::process::exit(1);
    }

    info!(target: "lightwalletd", "Shutdown complete");
    Ok(())
}

#[cfg(test)]
mod header_tests {
    use super::paint_cyberpunk;

    #[test]
    fn header_shifts_between_cyberpunk_teal_and_pink() {
        let painted = paint_cyberpunk(&"#".repeat(48));
        let mut saw_teal = false;
        let mut saw_pink = false;
        for code in painted.split("\u{1b}[38;2;").skip(1) {
            let rgb = code.split('m').next().unwrap();
            let mut parts = rgb.split(';');
            let r: u8 = parts.next().unwrap().parse().unwrap();
            let g: u8 = parts.next().unwrap().parse().unwrap();
            let b: u8 = parts.next().unwrap().parse().unwrap();
            if r < 120 && g > 180 && b > 220 {
                saw_teal = true;
            }
            if r > 170 && g < 120 && (150..220).contains(&b) {
                saw_pink = true;
            }
        }
        assert!(saw_teal, "expected cyberpunk teal #5CE1FF");
        assert!(saw_pink, "expected cyberpunk pink #C94BB8");

        let header = super::nighthawk_header();
        let plain = strip_ansi(&header);
        assert_eq!(plain.trim_matches('\n').lines().count(), 3);
        assert!(plain.contains("nighthawk"));
        assert!(plain.contains("darkfi"));
        assert!(plain.contains("lightwalletd server"));
        assert!(header.contains("\u{1b}[38;2;"));
        assert!(!header.contains("\u{1b}[33m"));
    }

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(ch) = chars.next() {
            if ch == '\u{1b}' {
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn cli_args_parse_flags_and_reject_unknown() {
        use super::{CliAction, parse_cli_args, version_string};

        assert_eq!(
            parse_cli_args(["lwd"]).unwrap(),
            CliAction::Run {
                config_path: None,
                verbosity: 0,
            }
        );
        assert_eq!(
            parse_cli_args(["lwd", "--config", "/etc/lwd.toml", "-vv"]).unwrap(),
            CliAction::Run {
                config_path: Some("/etc/lwd.toml".into()),
                verbosity: 2,
            }
        );
        assert_eq!(
            parse_cli_args(["lwd", "--config=/etc/lwd.toml", "-v", "--verbose"]).unwrap(),
            CliAction::Run {
                config_path: Some("/etc/lwd.toml".into()),
                verbosity: 2,
            }
        );
        assert_eq!(parse_cli_args(["lwd", "--help"]).unwrap(), CliAction::Help);
        assert_eq!(parse_cli_args(["lwd", "-h"]).unwrap(), CliAction::Help);
        assert_eq!(
            parse_cli_args(["lwd", "--version"]).unwrap(),
            CliAction::Version
        );
        assert_eq!(parse_cli_args(["lwd", "-V"]).unwrap(), CliAction::Version);
        assert_eq!(
            version_string().ends_with(" +unifomr"),
            cfg!(feature = "unifomr")
        );
        assert!(parse_cli_args(["lwd", "--config"]).is_err());
        assert!(parse_cli_args(["lwd", "--unknown-flag"]).is_err());
        assert!(parse_cli_args(["lwd", "extra-positional"]).is_err());
    }

    #[test]
    fn format_tip_age_handles_unknown_and_elapsed() {
        assert_eq!(super::format_tip_age(0, 1_700_000_000), "unknown");
        assert_eq!(super::format_tip_age(1_700_000_000, 1_700_000_012), "12s");
        assert_eq!(super::format_tip_age(1_700_000_050, 1_700_000_012), "0s");
    }
}
