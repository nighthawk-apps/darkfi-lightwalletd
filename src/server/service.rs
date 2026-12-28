use super::*;

/// Server state shared across all gRPC handlers.
pub struct LightWalletService {
    /// Local compact block cache
    pub(super) cache: Arc<Cache>,
    /// RPC client for proxying to darkfid
    pub(super) rpc_client: Arc<DarkfidRpcClient>,
    /// Server version string
    pub(super) version: String,
    /// Chain name
    pub(super) chain_name: String,
    /// UnifOMR wire network byte (`0x00` mainnet / `0x01` testnet)
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) network_byte: u8,
    /// Per-peer UnifOMR digest rate limiter (S6)
    pub(super) omr_rate_limiter: Arc<PeerRateLimiter>,
    /// Per-peer FetchPirMessages limiter (charged per limb and stripe)
    pub(super) pir_rate_limiter: Arc<PeerRateLimiter>,
    /// Per-peer OMR clue write limiter (`RegisterOmrClue` / `RegisterCluePublicKey`).
    /// Read-only `GetClueKeyBucket` uses `clue_read_rate_limiter` instead.
    pub(super) clue_rate_limiter: Arc<PeerRateLimiter>,
    /// Fixed per-peer read-only `GetClueKeyBucket` limiter (60/min), independent
    /// of both `clue_rate_limiter` writes and configurable `rpc_rate_limit_per_min`.
    pub(super) clue_read_rate_limiter: Arc<PeerRateLimiter>,
    /// Per-peer RPC rate limiter (`GetBlockRange`, `SendTransaction`, etc.).
    pub(super) rpc_rate_limiter: Arc<PeerRateLimiter>,
    /// Max raw transaction bytes after envelope strip.
    pub(super) max_tx_bytes: usize,
    /// Recent SendTransaction peers keyed by tx hash (S12 peer bind).
    pub(super) recent_send_peers: Arc<Mutex<SendPeerTable>>,
    /// Transactions darkfid took or may have taken in the last [`RECENT_TX_TTL`].
    pub(super) recent_txs: Arc<Mutex<HashMap<[u8; 32], RecentTx>>>,
    /// Tip height watch from the chain poller (wakes SubscribeBlocks).
    pub(super) tip_notify: tokio::sync::watch::Receiver<u32>,
    /// In-flight block-range streams across every connection.
    pub(super) block_range_permits: Arc<tokio::sync::Semaphore>,
    /// Concurrent `SubscribeBlocks` streams across every connection.
    pub(super) subscribe_permits: Arc<tokio::sync::Semaphore>,
    /// Global process-wide concurrency cap across all active streaming RPCs (`None` = disabled).
    pub(super) stream_permits: Option<Arc<tokio::sync::Semaphore>>,
    /// Global aggregate byte budget for concurrent `SendTransaction` payloads.
    pub(super) sendtx_budget: Arc<SendTxBudget>,
    /// Limits concurrent FHE digest/registration `spawn_blocking` workers.
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) fhe_permits: Arc<tokio::sync::Semaphore>,
    /// Separate permit pool for millisecond `FetchPirMessages` limbs so multi-second
    /// digests do not starve Round-2 PIR fetches.
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) pir_permits: Arc<tokio::sync::Semaphore>,
    /// Whole detection-key upload deadline (configurable for Tor/Nym links).
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) upload_deadline: Duration,
    /// TCP peers from which `X-Forwarded-For` is trusted (empty = ignore the header).
    pub(super) trusted_proxies: Vec<String>,
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) max_detection_key_bytes: usize,
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) max_detection_keys_total_bytes: usize,
    pub(super) max_send_peer_entries: usize,
    /// In-memory detection keys. Not persisted. Handles are never logged.
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) detection_pool: Arc<Mutex<DetectionKeyPool>>,
    /// Wakes tests observing SubscribeBlocks enqueue attempts.
    pub(super) tip_notice: Arc<tokio::sync::Notify>,
    /// Round-1 prepared clue windows keyed by evaluated `(start, end)`. Not digests.
    #[cfg(feature = "unifomr")]
    pub(super) clue_windows: Arc<Mutex<ClueWindowCache>>,
    /// Round-2 PIR entries for windows not in `clue_windows`.
    #[cfg(feature = "unifomr")]
    pub(super) pir_windows: Arc<Mutex<PirPayloadCache>>,
    /// Byte budget for in-flight detection-key uploads (one permit per byte).
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) upload_bytes: Arc<tokio::sync::Semaphore>,
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) upload_slots: Arc<Mutex<HashMap<IpAddr, usize>>>,
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) max_uploads_per_ip: usize,
    /// In-flight FetchPirMessages count per IP.
    #[cfg(feature = "unifomr")]
    pub(super) pir_inflight: Arc<Mutex<HashMap<IpAddr, usize>>>,
    /// Concurrent `SubscribeBlocks` streams per peer IP.
    pub(super) subscribe_slots: Arc<Mutex<HashMap<IpAddr, usize>>>,
    /// Block range permit pool.
    pub(super) tip_facts: Arc<Mutex<Option<CachedTipFacts>>>,
    /// Serializes the fallback darkfid read when the poller has not stored facts yet.
    pub(super) tip_fact_fetch: Arc<tokio::sync::Mutex<()>>,
    /// Lock-free atomic metrics counters for periodic INFO summaries.
    pub(super) metrics: Arc<ServiceMetrics>,
    /// Configurable TTL for registered detection-key handles.
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub(super) detection_key_ttl_secs: u64,
    /// Bounded Rayon thread pool dedicated to FHE OMR/PIR compute.
    #[cfg(feature = "unifomr")]
    pub(super) fhe_rayon_pool: Arc<rayon::ThreadPool>,
}

#[cfg(feature = "unifomr")]
fn build_fhe_rayon_pool(threads: usize) -> rayon::ThreadPool {
    let n = if threads == 0 {
        std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4)
            .clamp(1, 16)
    } else {
        threads.clamp(1, 64)
    };
    rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .thread_name(|i| format!("omr-fhe-{i}"))
        .build()
        .expect("build OMR FHE rayon thread pool")
}

impl LightWalletService {
    pub fn new(
        cache: Arc<Cache>,
        rpc_client: Arc<DarkfidRpcClient>,
        chain_name: String,
        network_byte: u8,
        tip_notify: tokio::sync::watch::Receiver<u32>,
    ) -> Self {
        Self::with_limits(
            cache,
            rpc_client,
            chain_name,
            network_byte,
            30,
            120,
            DEFAULT_MAX_TX_BYTES,
            tip_notify,
            Vec::new(),
        )
    }

    /// Create a service with custom rate limits and tx size cap.
    #[allow(clippy::too_many_arguments)]
    pub fn with_limits(
        cache: Arc<Cache>,
        rpc_client: Arc<DarkfidRpcClient>,
        chain_name: String,
        network_byte: u8,
        omr_rate_limit_per_min: u32,
        rpc_rate_limit_per_min: u32,
        max_tx_bytes: usize,
        tip_notify: tokio::sync::watch::Receiver<u32>,
        trusted_proxies: Vec<String>,
    ) -> Self {
        Self {
            cache,
            rpc_client,
            version: format!(
                "{} ({})",
                env!("CARGO_PKG_VERSION"),
                option_env!("GIT_HASH").unwrap_or("unknown")
            ),
            chain_name,
            network_byte,
            omr_rate_limiter: Arc::new(PeerRateLimiter::new(
                omr_rate_limit_per_min,
                Duration::from_secs(60),
            )),
            // One FetchPirMessages request is charged PIR_MESSAGE_LIMBS x stripes / 8
            // units, so this budget allows a few full retrievals per minute.
            pir_rate_limiter: Arc::new(PeerRateLimiter::new(
                PIR_RATE_LIMIT_PER_MIN,
                Duration::from_secs(60),
            )),
            clue_rate_limiter: Arc::new(PeerRateLimiter::new(32, Duration::from_secs(60))),
            clue_read_rate_limiter: Arc::new(PeerRateLimiter::new(
                CLUE_READ_RATE_LIMIT_PER_MIN,
                Duration::from_secs(60),
            )),
            rpc_rate_limiter: Arc::new(PeerRateLimiter::new(
                rpc_rate_limit_per_min,
                Duration::from_secs(60),
            )),
            max_tx_bytes,
            recent_send_peers: Arc::new(Mutex::new(SendPeerTable::new())),
            recent_txs: Arc::new(Mutex::new(HashMap::new())),
            tip_notify,
            block_range_permits: Arc::new(tokio::sync::Semaphore::new(MAX_BLOCK_RANGE_STREAMS)),
            subscribe_permits: Arc::new(tokio::sync::Semaphore::new(MAX_SUBSCRIBE_STREAMS)),
            stream_permits: Some(Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_MAX_CONCURRENT_STREAM_RPCS,
            ))),
            sendtx_budget: Arc::new(SendTxBudget::new(
                DEFAULT_MAX_CONCURRENT_SENDTX_MIB
                    .saturating_mul(1024 * 1024)
                    .max(max_tx_bytes),
            )),
            fhe_permits: Arc::new(tokio::sync::Semaphore::new(DEFAULT_FHE_PERMITS)),
            pir_permits: Arc::new(tokio::sync::Semaphore::new(DEFAULT_FHE_PERMITS.max(4))),
            #[cfg(feature = "unifomr")]
            upload_deadline: UPLOAD_DEADLINE,
            #[cfg(not(feature = "unifomr"))]
            upload_deadline: Duration::from_secs(300),
            trusted_proxies,
            max_detection_key_bytes: MAX_DETECTION_KEY_BYTES,
            max_detection_keys_total_bytes: MAX_DETECTION_KEYS_TOTAL_BYTES,
            max_send_peer_entries: MAX_SEND_PEER_ENTRIES,
            detection_pool: Arc::new(Mutex::new(DetectionKeyPool::new())),
            tip_notice: Arc::new(tokio::sync::Notify::new()),
            #[cfg(feature = "unifomr")]
            clue_windows: Arc::new(Mutex::new(ClueWindowCache::new())),
            #[cfg(feature = "unifomr")]
            pir_windows: Arc::new(Mutex::new(PirPayloadCache::new())),
            upload_bytes: Arc::new(tokio::sync::Semaphore::new(upload_budget_permits(
                DEFAULT_UPLOAD_BUDGET_MIB,
            ))),
            upload_slots: Arc::new(Mutex::new(HashMap::new())),
            max_uploads_per_ip: DEFAULT_MAX_UPLOADS_PER_IP,
            #[cfg(feature = "unifomr")]
            pir_inflight: Arc::new(Mutex::new(HashMap::new())),
            subscribe_slots: Arc::new(Mutex::new(HashMap::new())),
            tip_facts: Arc::new(Mutex::new(None)),
            tip_fact_fetch: Arc::new(tokio::sync::Mutex::new(())),
            metrics: Arc::new(ServiceMetrics::new()),
            detection_key_ttl_secs: detection_pool::DETECTION_KEY_TTL_SECS,
            #[cfg(feature = "unifomr")]
            fhe_rayon_pool: Arc::new(build_fhe_rayon_pool(0)),
        }
    }

    /// Lock-free atomic metrics counters shared with the periodic reporter task.
    pub fn metrics(&self) -> Arc<ServiceMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Override DoS caps from operator config (defaults stay conservative).
    pub fn apply_resource_caps(
        &mut self,
        max_detection_key_bytes: usize,
        max_send_peer_entries: usize,
        rate_limit_gc_threshold: usize,
        upload_budget_mib: usize,
        max_uploads_per_ip: usize,
    ) {
        let single_cap = max_detection_key_bytes.max(1);
        self.max_detection_key_bytes = single_cap;
        self.max_detection_keys_total_bytes = single_cap
            .saturating_mul(2)
            .max(MAX_DETECTION_KEYS_TOTAL_BYTES);
        self.max_send_peer_entries = max_send_peer_entries.max(1);
        self.upload_bytes = Arc::new(tokio::sync::Semaphore::new(upload_budget_permits(
            upload_budget_mib,
        )));
        self.max_uploads_per_ip = max_uploads_per_ip.max(1);
        self.omr_rate_limiter
            .set_gc_threshold(rate_limit_gc_threshold);
        self.pir_rate_limiter
            .set_gc_threshold(rate_limit_gc_threshold);
        self.clue_rate_limiter
            .set_gc_threshold(rate_limit_gc_threshold);
        self.clue_read_rate_limiter
            .set_gc_threshold(rate_limit_gc_threshold);
        self.rpc_rate_limiter
            .set_gc_threshold(rate_limit_gc_threshold);
    }

    /// Override FHE worker concurrency, detection-key pool limits, TTL, and thread count.
    pub fn apply_fhe_pool_config(
        &mut self,
        fhe_workers: usize,
        detection_pool_handles: usize,
        detection_pool_mib: u64,
        upload_deadline_s: u64,
        detection_key_ttl_secs: u64,
        omr_rayon_threads: usize,
    ) {
        let workers = fhe_workers.max(1);
        self.fhe_permits = Arc::new(tokio::sync::Semaphore::new(workers));
        self.pir_permits = Arc::new(tokio::sync::Semaphore::new(workers.max(4)));
        let pool_bytes = detection_pool_mib.max(1).saturating_mul(1 << 20);
        self.detection_pool = Arc::new(Mutex::new(DetectionKeyPool::with_limits(
            detection_pool_handles.max(1),
            pool_bytes,
        )));
        self.upload_deadline = Duration::from_secs(upload_deadline_s.max(1));
        self.detection_key_ttl_secs = detection_key_ttl_secs.max(1);
        #[cfg(feature = "unifomr")]
        {
            self.fhe_rayon_pool = Arc::new(build_fhe_rayon_pool(omr_rayon_threads));
        }
        #[cfg(not(feature = "unifomr"))]
        let _ = omr_rayon_threads;
    }

    /// Override global concurrent streaming RPC cap and aggregate in-flight `SendTransaction` memory budget.
    pub fn apply_stream_and_sendtx_limits(
        &mut self,
        max_concurrent_stream_rpcs: usize,
        max_concurrent_sendtx_mib: usize,
    ) {
        self.stream_permits = if max_concurrent_stream_rpcs == 0 {
            None
        } else {
            Some(Arc::new(tokio::sync::Semaphore::new(
                max_concurrent_stream_rpcs,
            )))
        };
        let budget_bytes = if max_concurrent_sendtx_mib == 0 {
            0
        } else {
            max_concurrent_sendtx_mib
                .saturating_mul(1024 * 1024)
                .max(self.max_tx_bytes)
        };
        self.sendtx_budget = Arc::new(SendTxBudget::new(budget_bytes));
    }

    /// Acquire a global streaming RPC slot and register `active_streams` (RAII guarded).
    #[allow(clippy::result_large_err)]
    pub(super) fn acquire_stream_guard(&self) -> Result<ActiveStreamGuard, Status> {
        let permit = match &self.stream_permits {
            Some(sem) => match Arc::clone(sem).try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    self.metrics.record_stream_rejected();
                    tracing::warn!(
                        target: "lightwalletd::server",
                        active_streams = self.metrics.active_streams.load(Ordering::Relaxed),
                        "global streaming RPC cap reached; rejecting stream"
                    );
                    return Err(Status::unavailable(
                        "too many active streaming requests; retry shortly",
                    ));
                }
            },
            None => None,
        };
        Ok(self.metrics.track_stream_with_permit(permit))
    }

    /// Reserve `bytes` against the aggregate in-flight `SendTransaction` memory budget.
    #[allow(clippy::result_large_err)]
    pub(super) fn acquire_sendtx_budget(
        &self,
        bytes: usize,
    ) -> Result<Option<SendTxBudgetGuard>, Status> {
        self.sendtx_budget.try_reserve(bytes).map_err(|()| {
            self.metrics.record_sendtx_rejected();
            tracing::warn!(
                target: "lightwalletd::server",
                bytes,
                "concurrent SendTransaction byte budget full; rejecting tx"
            );
            Status::unavailable("too many transactions being sent at once; retry shortly")
        })
    }

    #[cfg(test)]
    pub(super) fn set_sendtx_budget_bytes_for_test(&mut self, limit_bytes: usize) {
        self.sendtx_budget = Arc::new(SendTxBudget::new(limit_bytes));
    }

    pub(super) fn peer_ip<T>(&self, request: &Request<T>) -> IpAddr {
        let remote = request
            .remote_addr()
            .map(|a| a.ip())
            .unwrap_or_else(|| IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        resolve_peer_ip(remote, request.metadata(), &self.trusted_proxies)
    }

    pub(super) fn peer_rate_ip<T>(&self, request: &Request<T>) -> IpAddr {
        rate_limit_ip(self.peer_ip(request))
    }

    pub(super) fn remember_send_peer(&self, tx_hash: [u8; 32], peer: IpAddr) {
        if let Ok(mut table) = self.recent_send_peers.lock() {
            self.bind_send_peer(&mut table, tx_hash, peer);
        }
    }

    fn bind_send_peer(&self, table: &mut SendPeerTable, tx_hash: [u8; 32], peer: IpAddr) {
        let now = Instant::now();
        if let Some(entry) = table.entries.get_mut(&tx_hash) {
            entry.peer = peer;
            entry.at = now;
            return;
        }
        if now.duration_since(table.last_gc) >= SEND_PEER_GC_INTERVAL
            || table.entries.len() >= self.max_send_peer_entries
        {
            table
                .entries
                .retain(|_, entry| now.duration_since(entry.at) < SEND_PEER_BIND_TTL);
            table.last_gc = now;
        }
        // M2: hard-cap to prevent unbounded growth under sustained traffic.
        if table.entries.len() >= self.max_send_peer_entries {
            let evict_count = table.entries.len() - self.max_send_peer_entries + 1;
            for hash in oldest(table.entries.iter().map(|(k, e)| (*k, e.at)), evict_count) {
                table.entries.remove(&hash);
            }
        }
        table.entries.insert(
            tx_hash,
            SendPeer {
                peer,
                at: now,
                running: 0,
                clue_rows: Vec::new(),
                metadata_row: false,
            },
        );
    }

    /// Bind a transaction that is about to be broadcast to `peer`, unless it is
    /// bound already. Once darkfid has the transaction others can see and resend
    /// it, so the binding cannot wait for its answer, which may be late or never
    /// come.
    ///
    /// `None` means that `peer` may not attach data to it: another peer sent it
    /// first, or the table cannot be read.
    pub(super) fn claim_send_peer(
        &self,
        tx_hash: [u8; 32],
        peer: IpAddr,
    ) -> Option<SendAttempt<'_>> {
        let mut table = self.recent_send_peers.lock().ok()?;
        match table.bound(&tx_hash) {
            Some(bound) if bound != peer => return None,
            Some(_) => {}
            None => self.bind_send_peer(&mut table, tx_hash, peer),
        }
        table.entries.get_mut(&tx_hash)?.running += 1;
        Some(SendAttempt { svc: self, tx_hash })
    }

    /// darkfid refused this broadcast and does not have the transaction. Delete
    /// what was stored for it and free the binding, unless another broadcast of
    /// the same transaction still runs or got through: both belong to that one
    /// then.
    pub(super) fn drop_refused_send(
        &self,
        attempt: SendAttempt<'_>,
        clue_rows: Vec<u32>,
        metadata_row: bool,
    ) {
        let hash = attempt.tx_hash;
        // Held until the rows are gone, so that no new broadcast adds its own.
        let Ok(mut table) = self.recent_send_peers.lock() else {
            return;
        };
        // Read under the lock: a broadcast that got through is remembered before
        // it stops counting as running.
        let sent = self.was_sent(&hash);
        let Some(entry) = table.entries.get_mut(&hash) else {
            return;
        };
        entry.clue_rows.extend(clue_rows);
        entry.metadata_row |= metadata_row;
        if sent || entry.running > 1 {
            return;
        }
        let Some(entry) = table.entries.remove(&hash) else {
            return;
        };
        // Its drop would count down the next broadcast of this transaction.
        std::mem::forget(attempt);
        let mut dropped = Ok(());
        if !entry.clue_rows.is_empty() {
            dropped = self
                .cache
                .remove_omr_clue_hint_indices(&hash, &entry.clue_rows);
        }
        if entry.metadata_row {
            dropped = dropped.and(self.cache.remove_omr_metadata_enc(&hash));
        }
        if let Err(e) = dropped {
            tracing::warn!(
                target: "lightwalletd::server",
                "Failed to drop the OMR data of a rejected tx: {e}"
            );
        }
    }

    pub(super) fn send_peer_matches(&self, tx_hash: &[u8; 32], peer: IpAddr) -> bool {
        self.recent_send_peers
            .lock()
            .is_ok_and(|table| table.bound(tx_hash) == Some(peer))
    }

    /// Remember a transaction that darkfid took or may have taken.
    pub(super) fn remember_sent_tx(&self, tx_hash: [u8; 32], raw: Vec<u8>) {
        let Ok(mut txs) = self.recent_txs.lock() else {
            return;
        };
        let at = Instant::now();
        txs.retain(|_, tx| tx.at.elapsed() < RECENT_TX_TTL);
        txs.remove(&tx_hash);
        if txs.len() >= MAX_RECENT_TXS {
            let evict_count = txs.len() - MAX_RECENT_TXS + 1;
            for hash in oldest(txs.iter().map(|(k, tx)| (*k, tx.at)), evict_count) {
                txs.remove(&hash);
            }
        }
        txs.insert(tx_hash, RecentTx { raw, at });
        // The hash alone still shows that the transaction is not gone.
        let mut bytes: usize = txs.values().map(|tx| tx.raw.len()).sum();
        if bytes > MAX_RECENT_TX_BYTES {
            for hash in oldest(txs.iter().map(|(k, tx)| (*k, tx.at)), usize::MAX) {
                if bytes <= MAX_RECENT_TX_BYTES {
                    break;
                }
                if let Some(tx) = txs.get_mut(&hash) {
                    bytes -= std::mem::take(&mut tx.raw).len();
                }
            }
        }
    }

    /// Whether darkfid took this transaction, or may have, a short time ago.
    pub(super) fn was_sent(&self, tx_hash: &[u8; 32]) -> bool {
        self.recent_txs.lock().is_ok_and(|txs| {
            txs.get(tx_hash)
                .is_some_and(|tx| tx.at.elapsed() < RECENT_TX_TTL)
        })
    }

    /// The bytes of a transaction sent here, if they are still kept.
    pub(super) fn sent_tx_bytes(&self, tx_hash: &[u8; 32]) -> Option<Vec<u8>> {
        let txs = self.recent_txs.lock().ok()?;
        let tx = txs.get(tx_hash)?;
        (tx.at.elapsed() < RECENT_TX_TTL && !tx.raw.is_empty()).then(|| tx.raw.clone())
    }

    /// Ask darkfid once where a transaction is. An error means it could not say.
    pub(super) async fn lookup_tx(
        &self,
        tx_hash_hex: &str,
    ) -> Result<TxLookup, crate::error::LightWalletError> {
        use crate::error::LightWalletError;
        // Mempool first: a transaction moves from there to the chain, so the
        // other order can miss it in both.
        let pending = match self.rpc_client.get_pending_tx_hashes().await {
            Ok(pending) if pending.iter().any(|h| h == tx_hash_hex) => {
                return Ok(TxLookup::Pending);
            }
            Err(e) if e.is_connection() => return Err(e),
            other => other,
        };
        match self.rpc_client.get_tx(tx_hash_hex).await {
            Ok(raw_tx) => Ok(TxLookup::OnChain(raw_tx)),
            Err(LightWalletError::TxNotFound(_)) => pending.map(|_| TxLookup::Absent),
            Err(e) => Err(e),
        }
    }

    pub(super) async fn confirm_tx_in_mempool_or_chain(
        &self,
        tx_hash_hex: &str,
    ) -> Result<bool, crate::error::LightWalletError> {
        let needle = tx_hash_hex.trim().to_ascii_lowercase();
        let mut last = Ok(false);
        for attempt in 0..4 {
            last = match self.lookup_tx(&needle).await {
                Ok(TxLookup::Absent) => Ok(false),
                Ok(_) => return Ok(true),
                Err(e) if e.is_connection() => return Err(e),
                Err(e) => Err(e),
            };
            if attempt < 3 {
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        }
        last
    }

    /// What a JSON-RPC error on `tx.broadcast` means for the transaction.
    ///
    /// darkfid stores a transaction before it cleans up and relays it, and
    /// answers with an error when one of those fails. It also refuses a
    /// transaction it already has. One look is enough: the store came first.
    pub(super) async fn followup_broadcast_error(
        &self,
        tx_hash: &[u8; 32],
    ) -> PreBroadcastFollowup {
        match self.lookup_tx(&hex::encode(tx_hash)).await {
            Ok(TxLookup::Absent) if !self.was_sent(tx_hash) => {
                PreBroadcastFollowup::BroadcastFailed
            }
            // Accepted here before, so an unconfirmed proposal may hold it.
            Ok(TxLookup::Absent) => PreBroadcastFollowup::BroadcastIndeterminate,
            Ok(_) => PreBroadcastFollowup::Confirmed,
            Err(e) => {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "Could not check a transaction after a broadcast error: {e}"
                );
                PreBroadcastFollowup::BroadcastIndeterminate
            }
        }
    }

    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    #[allow(clippy::result_large_err)]
    pub(super) fn check_omr_rate_limit(&self, peer: IpAddr, n: u32) -> Result<(), Status> {
        if self.omr_rate_limiter.check_n(peer, n.max(1)) {
            Ok(())
        } else {
            self.metrics.record_rate_limited();
            Err(Status::resource_exhausted(
                "OMR digest rate limit exceeded; retry later",
            ))
        }
    }

    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    #[allow(clippy::result_large_err)]
    pub(super) fn check_pir_rate_limit(&self, peer: IpAddr) -> Result<(), Status> {
        self.check_pir_rate_limit_n(peer, 1)
    }

    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    #[allow(clippy::result_large_err)]
    pub(super) fn check_pir_rate_limit_n(&self, peer: IpAddr, cost: u32) -> Result<(), Status> {
        if self.pir_rate_limiter.check_n(peer, cost.max(1)) {
            Ok(())
        } else {
            self.metrics.record_rate_limited();
            Err(Status::resource_exhausted(
                "PIR rate limit exceeded; retry later",
            ))
        }
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn check_clue_rate_limit<T>(&self, request: &Request<T>) -> Result<(), Status> {
        if self.clue_rate_limiter.check(self.peer_rate_ip(request)) {
            Ok(())
        } else {
            self.metrics.record_rate_limited();
            Err(Status::resource_exhausted(
                "OMR clue registration rate limit exceeded; retry later",
            ))
        }
    }

    /// Enforce the fixed per-peer rate limit for read-only `GetClueKeyBucket` lookups.
    #[allow(clippy::result_large_err)]
    pub(super) fn check_clue_read_rate_limit<T>(&self, request: &Request<T>) -> Result<(), Status> {
        if self
            .clue_read_rate_limiter
            .check(self.peer_rate_ip(request))
        {
            Ok(())
        } else {
            self.metrics.record_rate_limited();
            Err(Status::resource_exhausted(
                "OMR clue directory read rate limit exceeded; retry later",
            ))
        }
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn check_rpc_rate_limit<T>(&self, request: &Request<T>) -> Result<(), Status> {
        if self.rpc_rate_limiter.check(self.peer_rate_ip(request)) {
            Ok(())
        } else {
            self.metrics.record_rate_limited();
            Err(Status::resource_exhausted(
                "RPC rate limit exceeded; retry later",
            ))
        }
    }

    /// Wait up to 10s for a process-wide block-range slot. The permit must
    /// live until the stream task finishes.
    #[allow(clippy::result_large_err)]
    pub(super) async fn acquire_block_range(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, Status> {
        let sem = Arc::clone(&self.block_range_permits);
        match tokio::time::timeout(BLOCK_RANGE_WAIT, sem.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(Status::unavailable("block-range limiter closed")),
            Err(_) => {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "block-range capacity full ({MAX_BLOCK_RANGE_STREAMS})"
                );
                Err(Status::unavailable(
                    "too many block-range streams; retry shortly",
                ))
            }
        }
    }

    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    #[allow(clippy::result_large_err)]
    pub(super) fn try_slot(
        slots: &Arc<Mutex<HashMap<IpAddr, usize>>>,
        peer: IpAddr,
        cap: usize,
    ) -> Result<SlotGuard, Status> {
        let mut map = slots.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(peer).or_insert(0);
        if *n >= cap {
            return Err(Status::resource_exhausted(
                "too many concurrent requests from this address",
            ));
        }
        *n += 1;
        drop(map);
        Ok(SlotGuard {
            peer,
            slots: Arc::clone(slots),
        })
    }

    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) fn begin_detection_key_upload(&self, peer: IpAddr) -> Result<SlotGuard, Status> {
        self.check_omr_rate_limit(peer, 1)?;
        Self::try_slot(&self.upload_slots, peer, self.max_uploads_per_ip).map_err(|_| {
            Status::resource_exhausted(
                "too many concurrent detection-key uploads from this address",
            )
        })
    }

    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) fn reserve_upload_bytes(
        &self,
        bytes: usize,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, Status> {
        if bytes == 0 {
            return Ok(None);
        }
        let count = u32::try_from(bytes).map_err(|_| {
            Status::resource_exhausted("detection-key upload exceeds the byte budget")
        })?;
        let permit = Arc::clone(&self.upload_bytes)
            .try_acquire_many_owned(count)
            .map_err(|_| {
                Status::resource_exhausted("detection-key upload byte budget exhausted")
            })?;
        Ok(Some(permit))
    }

    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) async fn acquire_fhe_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, Status> {
        match tokio::time::timeout(
            FHE_PERMIT_WAIT,
            Arc::clone(&self.fhe_permits).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(Status::unavailable("FHE workers unavailable")),
            Err(_) => Err(Status::unavailable("timed out waiting for an FHE worker")),
        }
    }

    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) async fn acquire_pir_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, Status> {
        match tokio::time::timeout(
            FHE_PERMIT_WAIT,
            Arc::clone(&self.pir_permits).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(Status::unavailable("PIR workers unavailable")),
            Err(_) => Err(Status::unavailable("timed out waiting for a PIR worker")),
        }
    }

    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) fn begin_pir(&self, peer: IpAddr) -> Result<SlotGuard, Status> {
        Self::try_slot(&self.pir_inflight, peer, MAX_PIR_INFLIGHT_PER_IP).map_err(|_| {
            Status::resource_exhausted(
                "too many in-flight FetchPirMessages requests from this address",
            )
        })
    }

    pub(super) async fn block_target_for_tip(&self, height: u32, hash: [u8; 32]) -> u32 {
        block_target_from(
            &self.tip_facts,
            &self.cache,
            &self.tip_fact_fetch,
            &self.rpc_client,
            height,
            hash,
            Duration::from_secs(2),
        )
        .await
    }

    pub(super) async fn difficulty_for_tip(&self, height: u32, hash: [u8; 32]) -> String {
        match load_tip_fact(
            &self.tip_facts,
            &self.cache,
            &self.tip_fact_fetch,
            &self.rpc_client,
            (height, hash),
            TipFact::Difficulty,
            Duration::from_secs(2),
        )
        .await
        {
            TipFactValue::Difficulty(difficulty) => difficulty,
            TipFactValue::BlockTarget(_) => String::new(),
        }
    }

    /// Store a validated SendTransaction clue; `true` if this call stored it.
    ///
    /// S3: atomic first-writer-wins under the cache per-tx lock — an existing
    /// hint is never overwritten.
    pub(super) fn store_send_clue_hint(
        &self,
        hash: &[u8; 32],
        clue: Vec<u8>,
        output_index: u32,
    ) -> bool {
        match self
            .cache
            .store_omr_clue_hint_if_absent(hash, clue, Some(output_index))
        {
            Ok(true) => true,
            Ok(false) => {
                tracing::info!(
                    target: "lightwalletd::server",
                    "OMR clue already present for tx output {output_index}; first-writer-wins, not overwriting"
                );
                false
            }
            Err(e) => {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "Failed to store OMR clue hint: {e}"
                );
                false
            }
        }
    }

    /// Store opaque recipient-encrypted OMR metadata; `true` if this call stored it.
    ///
    /// Atomic first-writer-wins under the cache per-tx lock — an existing
    /// metadata entry is never overwritten.
    pub(super) fn store_send_metadata_enc(
        &self,
        hash: &[u8; 32],
        metadata_enc: Vec<u8>,
        output_index: u32,
    ) -> bool {
        match self
            .cache
            .store_omr_metadata_enc_if_absent(hash, metadata_enc, Some(output_index))
        {
            Ok(true) => true,
            Ok(false) => {
                tracing::info!(
                    target: "lightwalletd::server",
                    "OMR metadata_enc already present for tx; first-writer-wins, not overwriting"
                );
                false
            }
            Err(e) => {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "Failed to store OMR metadata_enc: {e}"
                );
                false
            }
        }
    }

    /// Validate a sender-supplied UnifOMR clue (requires `unifomr`).
    pub(super) fn validate_omr_clue(omr_clue: &[u8]) -> Result<(), String> {
        #[cfg(feature = "unifomr")]
        {
            crate::unifomr::validate_unifomr_clue(omr_clue)
        }
        #[cfg(not(feature = "unifomr"))]
        {
            let _ = omr_clue;
            Err("UnifOMR clue validation requires the unifomr feature".into())
        }
    }

    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    #[allow(clippy::result_large_err)]
    pub(super) fn pool_lock(&self) -> Result<std::sync::MutexGuard<'_, DetectionKeyPool>, Status> {
        self.detection_pool
            .lock()
            .map_err(|_| Status::internal("detection key pool unavailable"))
    }

    /// Read `start..=end` as one continuous chain and map each block.
    ///
    /// Returns the mapped blocks and the hash of block `end`. Aborts when a
    /// height is missing, the chain does not link, or block `end` changes
    /// while the window is read.
    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) fn read_clue_window<T>(
        cache: &Cache,
        start: u32,
        end: u32,
        mut map: impl FnMut(&CompactBlock) -> T,
    ) -> Result<ClueWindowRead<T>, Status> {
        let end_hash = cache
            .get_block_hash(end)
            .map_err(cache_status)?
            .ok_or_else(|| Status::aborted("chain discontinuity during OMR clue read"))?;
        let expected = (end.saturating_sub(start)).saturating_add(1) as usize;
        let mut blocks = Vec::with_capacity(expected.min(1024));
        let mut prev: Option<CompactBlock> = None;
        for height in start..=end {
            let block = cache
                .get_compact_block(height)
                .map_err(cache_status)?
                .ok_or_else(|| Status::aborted("chain discontinuity during OMR clue read"))?;
            if let Some(ref p) = prev {
                check_successor(p, &block)?;
            }
            blocks.push((height, map(&block)));
            prev = Some(block);
        }
        let last_hash = prev.map(|b| b.hash);
        let end_hash_after = cache.get_block_hash(end).map_err(cache_status)?;
        if last_hash != Some(end_hash) || end_hash_after != Some(end_hash) {
            return Err(Status::aborted("chain tip shifted during OMR clue read"));
        }
        Ok((blocks, end_hash))
    }

    /// Round-2 PIR entry for output `index` of `tx`, or `None` when it is larger
    /// than an entry can be. Such an output gets no slot in either round, as if it
    /// had no clue: a client that selected it could never finish the window, and
    /// anyone can send one.
    #[cfg(feature = "unifomr")]
    fn pir_entry(
        block: &CompactBlock,
        tx: &crate::compact_block::CompactTx,
        index: usize,
        output: &crate::compact_block::CompactOutput,
    ) -> Option<Vec<u8>> {
        crate::unifomr::PirMessage {
            height: block.height,
            block_hash: block.hash,
            prev_hash: block.prev_hash,
            tx_hash: tx.tx_hash,
            output_index: index as u32,
            func_code: output.func_code,
            coin: output.coin,
            encrypted_note: output.encrypted_note.clone(),
            omr_metadata_enc: output.omr_metadata_enc.clone(),
        }
        .encode()
    }

    /// Round 1: the prepared BFV-NTT clue window for `start..=end` and the
    /// hash of block `end`, from `clue_windows` or built and cached there.
    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) fn prepared_clue_window(
        cache: &Cache,
        clue_windows: &Mutex<ClueWindowCache>,
        detector: &crate::unifomr::UnifOmrDetector,
        fhe_pool: &rayon::ThreadPool,
        start: u32,
        end: u32,
    ) -> Result<(Arc<FlattenedClueWindow>, [u8; 32]), Status> {
        if let Some(end_hash) = cache.get_block_hash(end).map_err(cache_status)?
            && let Ok(guard) = clue_windows.lock()
            && let Some(hit) = guard.get(start, end, end_hash)
        {
            return Ok((hit, end_hash));
        }
        let (notes, end_hash) = Self::read_clue_window(cache, start, end, |block| {
            block
                .txs
                .iter()
                .flat_map(|tx| {
                    tx.outputs.iter().enumerate().filter_map(move |(idx, o)| {
                        let clue = crate::unifomr::ClueNote {
                            omr_clue: o.omr_clue.clone(),
                        };
                        Some((clue, Self::pir_entry(block, tx, idx, o)?))
                    })
                })
                .collect::<Vec<_>>()
        })?;
        let (mut messages, mut slot_heights, mut pir_payloads) =
            crate::unifomr::flatten_messages_with(&notes);
        drop(notes);
        let (kept, truncated) = whole_height_cut(&slot_heights).map_err(|e| {
            tracing::warn!(
                target: "lightwalletd::server",
                "OMR window message cap exceeded ({start}..={end}): {e}"
            );
            Status::resource_exhausted("OMR window message cap exceeded")
        })?;
        messages.truncate(kept);
        slot_heights.truncate(kept);
        pir_payloads.truncate(kept);
        let slot_heights_wire = crate::unifomr::pack_slot_heights(&slot_heights);
        drop(slot_heights);
        let prepared = fhe_pool
            .install(|| detector.prepare_window(&messages))
            .map_err(|e| {
                tracing::error!(
                    target: "lightwalletd::server",
                    "prepare UnifOMR window failed ({start}..={end}): {e}"
                );
                Status::internal("failed to prepare UnifOMR window")
            })?;
        let window = Arc::new(FlattenedClueWindow {
            prepared: Arc::new(prepared),
            slot_heights_wire,
            truncated,
            pir_payloads: Arc::new(pir_payloads),
        });
        if let Ok(mut guard) = clue_windows.lock() {
            let bytes = ClueWindowCache::window_bytes(&window);
            guard.insert(start, end, end_hash, Arc::clone(&window), bytes);
        }
        Ok((window, end_hash))
    }

    /// Round 2: the PIR entries of `start..=end` on the chain whose block
    /// `end` has `end_hash`, in Round 1's slot order.
    ///
    /// Reads a prepared Round-1 window when one is cached, without changing
    /// that cache. Otherwise reads only the entries (clues are checked, never
    /// BFV-prepared) and caches them in `pir_windows`.
    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) fn pir_window_payloads(
        cache: &Cache,
        clue_windows: &Mutex<ClueWindowCache>,
        pir_windows: &Mutex<PirPayloadCache>,
        start: u32,
        end: u32,
        end_hash: [u8; 32],
    ) -> Result<Arc<Vec<Vec<u8>>>, Status> {
        if let Ok(guard) = clue_windows.lock()
            && let Some(hit) = guard.get(start, end, end_hash)
        {
            return Ok(Arc::clone(&hit.pir_payloads));
        }
        if let Ok(guard) = pir_windows.lock()
            && let Some(hit) = guard.get(start, end, end_hash)
        {
            return Ok(hit);
        }
        // The same slot rule as in Round 1: one slot per output that fits an
        // entry and whose clue parses and validates.
        let (entries, read_hash) = Self::read_clue_window(cache, start, end, |block| {
            block
                .txs
                .iter()
                .flat_map(|tx| {
                    tx.outputs
                        .iter()
                        .enumerate()
                        .filter(|(_, o)| {
                            !o.omr_clue.is_empty()
                                && crate::unifomr::validate_unifomr_clue(&o.omr_clue).is_ok()
                        })
                        .filter_map(move |(idx, o)| Self::pir_entry(block, tx, idx, o))
                })
                .collect::<Vec<_>>()
        })?;
        if read_hash != end_hash {
            return Err(Status::aborted("chain changed during PIR window read"));
        }
        let mut slot_heights = Vec::new();
        let mut payloads = Vec::new();
        for (height, block_entries) in entries {
            for entry in block_entries {
                slot_heights.push(height);
                payloads.push(entry);
            }
        }
        let (kept, _) = whole_height_cut(&slot_heights)
            .map_err(|_| Status::resource_exhausted("OMR window message cap exceeded"))?;
        payloads.truncate(kept);
        let payloads = Arc::new(payloads);
        if let Ok(mut guard) = pir_windows.lock() {
            let bytes = pir_payload_bytes(&payloads);
            guard.insert(start, end, end_hash, Arc::clone(&payloads), bytes);
        }
        Ok(payloads)
    }

    /// Evaluate pre-parsed BFV detection keys over a padded window, using the
    /// cached `PreparedClueWindow`.
    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) async fn evaluate_parsed_keys(
        &self,
        parsed_keys: Vec<Arc<crate::unifomr::ParsedDetectionKey>>,
        start: u32,
        end: u32,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<proto::OmrDigestResponse, Status> {
        let (start, end) = require_padded_block_range(&self.cache, start, end)?;
        let (eval_end, range_complete) = digest_evaluable_end(&self.cache, start, end)?;
        let cache = Arc::clone(&self.cache);
        let clue_windows = Arc::clone(&self.clue_windows);
        let fhe_pool = Arc::clone(&self.fhe_rayon_pool);
        let network_byte = self.network_byte;
        let started = Instant::now();
        #[allow(clippy::result_large_err)]
        let (encrypted_digest, truncated, slot_heights_wire, window_end_hash) =
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let detector = crate::unifomr::UnifOmrDetector::new(network_byte).map_err(|e| {
                    tracing::error!(target: "lightwalletd::server", "UnifOMR init error: {e}");
                    Status::internal("UnifOMR detector initialization failed")
                })?;
                let (window, window_end_hash) = match eval_end {
                    Some(eval_end) => {
                        let (window, hash) = Self::prepared_clue_window(
                            &cache,
                            &clue_windows,
                            &detector,
                            &fhe_pool,
                            start,
                            eval_end,
                        )?;
                        (window, hash.to_vec())
                    }
                    None => {
                        let empty_prepared = detector.prepare_window(&[]).map_err(|e| {
                            tracing::error!(
                                target: "lightwalletd::server",
                                "UnifOMR empty prepare error: {e}"
                            );
                            Status::internal("failed to prepare empty UnifOMR window")
                        })?;
                        let window = Arc::new(FlattenedClueWindow {
                            prepared: Arc::new(empty_prepared),
                            slot_heights_wire: Vec::new(),
                            truncated: false,
                            pir_payloads: Arc::new(Vec::new()),
                        });
                        (window, Vec::new())
                    }
                };
                let digest = fhe_pool
                    .install(|| -> Result<Vec<u8>, String> {
                        if parsed_keys.len() == 1 {
                            detector
                                .evaluate_prepared(&parsed_keys[0], &window.prepared)
                                .map_err(String::from)
                        } else {
                            let mut out = Vec::new();
                            for key in &parsed_keys {
                                let d = detector.evaluate_prepared(key, &window.prepared)?;
                                out.extend_from_slice(&(d.len() as u32).to_le_bytes());
                                out.extend_from_slice(&d);
                            }
                            Ok(out)
                        }
                    })
                    .map_err(|e| {
                        Status::invalid_argument(format!("UnifOMR detection error: {e}"))
                    })?;
                Ok::<_, Status>((
                    digest,
                    window.truncated,
                    window.slot_heights_wire.clone(),
                    window_end_hash,
                ))
            })
            .await
            .map_err(|e| {
                tracing::error!(target: "lightwalletd::server", "UnifOMR worker join error: {e}");
                Status::internal("UnifOMR worker failed")
            })??;

        let elapsed = started.elapsed();
        self.metrics.record_omr_digest(elapsed.as_millis() as u64);
        const MIN_RESPONSE_TIME: Duration = Duration::from_millis(100);
        if elapsed < MIN_RESPONSE_TIME {
            tokio::time::sleep(MIN_RESPONSE_TIME - elapsed).await;
        }

        Ok(proto::OmrDigestResponse {
            encrypted_digest,
            complete: range_complete && !truncated,
            slot_heights: slot_heights_wire,
            // Hash of the last block the digest covered (the request's
            // end_height unless the cache has a hole). Round 2 echoes it.
            window_end_hash,
        })
    }

    /// Read a detection-key upload for registration. The digest window comes
    /// later, on `PoolDigestRequest`.
    #[cfg(feature = "unifomr")]
    #[allow(clippy::result_large_err)]
    pub(super) async fn read_detection_key_upload(
        &self,
        mut stream: tonic::Streaming<proto::DetectionKeyChunk>,
        peer: IpAddr,
        slot: SlotGuard,
    ) -> Result<DetectionKeyUpload, Status> {
        use tokio_stream::StreamExt;

        let mut num_keys = 0;
        let mut header_received = false;
        let mut current_key = Vec::new();
        let mut keys = Vec::new();
        let mut total_key_bytes = 0usize;
        let mut chunk_count = 0usize;
        const MAX_DETECTION_CHUNKS: usize = 4096;
        let mut byte_permits: Vec<tokio::sync::OwnedSemaphorePermit> = Vec::new();
        let upload_deadline_secs = self.upload_deadline.as_secs();
        let deadline = tokio::time::Instant::now() + self.upload_deadline;

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(Status::deadline_exceeded(format!(
                    "UnifOMR detection-key upload exceeded {upload_deadline_secs}s"
                )));
            }
            let idle_cap = if header_received {
                DETECTION_KEY_CHUNK_IDLE_TIMEOUT
            } else {
                FIRST_CHUNK_IDLE_TIMEOUT
            };
            let wait = idle_cap.min(remaining);
            let next = tokio::time::timeout(wait, stream.next())
                .await
                .map_err(|_| {
                    if wait < idle_cap {
                        Status::deadline_exceeded(format!(
                            "UnifOMR detection-key upload exceeded {upload_deadline_secs}s"
                        ))
                    } else {
                        Status::deadline_exceeded("UnifOMR detection-key upload stalled")
                    }
                })?;
            let Some(chunk_res) = next else { break };
            let chunk = chunk_res?;
            chunk_count += 1;
            if chunk_count > MAX_DETECTION_CHUNKS {
                return Err(Status::invalid_argument(
                    "UnifOMR detection-key upload exceeded max chunk count",
                ));
            }

            if !header_received {
                num_keys = chunk.num_keys;
                header_received = true;

                if num_keys == 0 {
                    return Err(Status::invalid_argument("num_keys must be > 0"));
                }
                if num_keys > 16 {
                    return Err(Status::invalid_argument(
                        "Too many UnifOMR detection_keys (max 16)",
                    ));
                }
                if num_keys > 1 {
                    self.check_omr_rate_limit(peer, num_keys - 1)?;
                }
                keys.reserve(num_keys as usize);
            } else if chunk.data.is_empty() && !chunk.key_done {
                return Err(Status::invalid_argument(
                    "empty non-terminating detection key chunk not allowed",
                ));
            }

            total_key_bytes = total_key_bytes.saturating_add(chunk.data.len());
            if total_key_bytes > self.max_detection_keys_total_bytes {
                return Err(Status::invalid_argument(format!(
                    "UnifOMR detection_keys total size too large: {total_key_bytes} bytes \
                     (max {})",
                    self.max_detection_keys_total_bytes
                )));
            }
            if let Some(permit) = self.reserve_upload_bytes(chunk.data.len())? {
                byte_permits.push(permit);
            }
            current_key.extend_from_slice(&chunk.data);

            if current_key.len() > self.max_detection_key_bytes {
                return Err(Status::invalid_argument(format!(
                    "UnifOMR detection key[{}] too large: {} bytes",
                    keys.len(),
                    current_key.len()
                )));
            }

            if chunk.key_done {
                if current_key.is_empty() {
                    return Err(Status::invalid_argument("empty detection key not allowed"));
                }
                if keys.len() >= num_keys as usize {
                    return Err(Status::invalid_argument(format!(
                        "Received more than num_keys ({num_keys}) detection keys"
                    )));
                }
                keys.push(std::mem::take(&mut current_key));
            }
        }

        if !header_received {
            return Err(Status::invalid_argument("Empty stream"));
        }
        if !current_key.is_empty() {
            return Err(Status::invalid_argument(
                "Stream ended before key_done = true for the last key",
            ));
        }
        if keys.len() != num_keys as usize {
            return Err(Status::invalid_argument(format!(
                "Expected {} keys, but received {}",
                num_keys,
                keys.len()
            )));
        }
        if keys.iter().any(|k| k.is_empty()) {
            return Err(Status::invalid_argument("empty detection key not allowed"));
        }
        if let Some(max_len) = keys.iter().map(|k| k.len()).max()
            && keys.len().saturating_mul(max_len) > self.max_detection_keys_total_bytes
        {
            return Err(Status::invalid_argument(
                "UnifOMR detection_keys count×size exceeds total size budget",
            ));
        }

        // The upload is network I/O. The FHE permit is taken by the caller
        // after this returns, so a slow body cannot pin a worker slot.
        // `reservation` is held by the caller until the buffered keys are done.
        let reservation = UploadReservation {
            _bytes: byte_permits,
            _slot: slot,
        };
        Ok(DetectionKeyUpload { keys, reservation })
    }
}

/// Mapped blocks of one window, by height, and the hash of its last block.
#[cfg(feature = "unifomr")]
pub(super) type ClueWindowRead<T> = (Vec<(u32, T)>, [u8; 32]);

#[cfg(feature = "unifomr")]
pub(super) struct DetectionKeyUpload {
    pub(super) keys: Vec<Vec<u8>>,
    pub(super) reservation: UploadReservation,
}
