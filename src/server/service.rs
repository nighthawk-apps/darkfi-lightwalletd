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
    /// Per-peer RPC rate limiter (`GetBlockRange`, `SendTransaction`, etc.).
    pub(super) rpc_rate_limiter: Arc<PeerRateLimiter>,
    /// Max raw transaction bytes.
    pub(super) max_tx_bytes: usize,
    /// Recent SendTransaction peers keyed by tx hash (S12 peer bind).
    pub(super) recent_send_peers: Arc<Mutex<SendPeerTable>>,
    /// Transactions darkfid took or may have taken in the last [`RECENT_TX_TTL`].
    pub(super) recent_txs: Arc<Mutex<HashMap<[u8; 32], RecentTx>>>,
    /// Last bounded `tx.pending` snapshot, reused to confirm a pending hash.
    pub(super) mempool_index: Arc<std::sync::Mutex<MempoolIndexState>>,
    /// Tip height watch from the chain poller (wakes SubscribeBlocks).
    pub(super) tip_notify: tokio::sync::watch::Receiver<u32>,
    /// In-flight block-range streams across every connection.
    pub(super) block_range_permits: Arc<tokio::sync::Semaphore>,
    /// Concurrent `SubscribeBlocks` streams across every connection.
    pub(super) subscribe_permits: Arc<tokio::sync::Semaphore>,
    /// Global process-wide concurrency cap across all active streaming RPCs (`None` = disabled).
    pub(super) stream_permits: Option<Arc<tokio::sync::Semaphore>>,
    /// Active streaming RPCs per client IP. An IP without streams has no entry.
    pub(super) stream_slots: Arc<Mutex<HashMap<IpAddr, usize>>>,
    /// Cap on each count in `stream_slots` (0 = disabled).
    pub(super) max_streams_per_ip: usize,
    /// Global aggregate byte budget for concurrent `SendTransaction` payloads.
    pub(super) sendtx_budget: Arc<SendTxBudget>,
    /// TCP peers from which `X-Forwarded-For` is trusted (empty = ignore the header).
    pub(super) trusted_proxies: Vec<String>,
    pub(super) max_send_peer_entries: usize,
    /// Wakes tests observing SubscribeBlocks enqueue attempts.
    pub(super) tip_notice: Arc<tokio::sync::Notify>,
    /// Concurrent `SubscribeBlocks` streams per peer IP.
    pub(super) subscribe_slots: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub(super) tip_facts: Arc<Mutex<Option<CachedTipFacts>>>,
    /// Serializes the fallback darkfid read when the poller has not stored facts yet.
    pub(super) tip_fact_fetch: Arc<tokio::sync::Mutex<()>>,
    /// Lock-free atomic metrics counters for periodic INFO summaries.
    pub(super) metrics: Arc<ServiceMetrics>,
    /// Sessions, workers, caches and limits of the UnifOMR requests.
    #[cfg(feature = "unifomr")]
    pub(super) omr: Arc<super::omr::OmrState>,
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
    #[cfg_attr(not(feature = "unifomr"), allow(unused_variables))]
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
            rpc_rate_limiter: Arc::new(PeerRateLimiter::new(
                rpc_rate_limit_per_min,
                Duration::from_secs(60),
            )),
            max_tx_bytes,
            recent_send_peers: Arc::new(Mutex::new(SendPeerTable::new())),
            recent_txs: Arc::new(Mutex::new(HashMap::new())),
            mempool_index: Arc::new(Mutex::new(MempoolIndexState::default())),
            tip_notify,
            block_range_permits: Arc::new(tokio::sync::Semaphore::new(MAX_BLOCK_RANGE_STREAMS)),
            subscribe_permits: Arc::new(tokio::sync::Semaphore::new(MAX_SUBSCRIBE_STREAMS)),
            stream_permits: Some(Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_MAX_CONCURRENT_STREAM_RPCS,
            ))),
            stream_slots: Arc::new(Mutex::new(HashMap::new())),
            max_streams_per_ip: DEFAULT_MAX_CONCURRENT_STREAM_RPCS_PER_IP,
            sendtx_budget: Arc::new(SendTxBudget::new(
                DEFAULT_MAX_CONCURRENT_SENDTX_MIB
                    .saturating_mul(1024 * 1024)
                    .max(max_tx_bytes),
            )),
            trusted_proxies,
            max_send_peer_entries: MAX_SEND_PEER_ENTRIES,
            tip_notice: Arc::new(tokio::sync::Notify::new()),
            subscribe_slots: Arc::new(Mutex::new(HashMap::new())),
            tip_facts: Arc::new(Mutex::new(None)),
            tip_fact_fetch: Arc::new(tokio::sync::Mutex::new(())),
            metrics: Arc::new(ServiceMetrics::new()),
            #[cfg(feature = "unifomr")]
            omr: Arc::new(super::omr::OmrState::new(
                network_byte,
                &crate::config::Config {
                    omr_rate_limit_per_min,
                    ..Default::default()
                },
            )),
        }
    }

    /// Lock-free atomic metrics counters shared with the periodic reporter task.
    pub fn metrics(&self) -> Arc<ServiceMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Override DoS caps from operator config (defaults stay conservative).
    pub fn apply_resource_caps(
        &mut self,
        max_send_peer_entries: usize,
        rate_limit_gc_threshold: usize,
    ) {
        self.max_send_peer_entries = max_send_peer_entries.max(1);
        self.rpc_rate_limiter
            .set_gc_threshold(rate_limit_gc_threshold);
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

    /// Override the concurrent streaming RPC cap per client IP (0 = disabled).
    pub fn apply_per_ip_stream_cap(&mut self, max_concurrent_stream_rpcs_per_ip: usize) {
        self.max_streams_per_ip = max_concurrent_stream_rpcs_per_ip;
    }

    /// Acquire a streaming RPC slot of `peer` and a global one, and register
    /// `active_streams` (RAII guarded). `peer` is the [`Self::peer_rate_ip`].
    #[allow(clippy::result_large_err)]
    pub(super) fn acquire_stream_guard(&self, peer: IpAddr) -> Result<ActiveStreamGuard, Status> {
        let peer_slot = match self.max_streams_per_ip {
            0 => None,
            cap => match Self::try_slot(&self.stream_slots, peer, cap) {
                Ok(slot) => Some(slot),
                Err(_) => {
                    self.metrics.record_stream_rejected_per_ip();
                    // Like everywhere else, the address stays out of the log.
                    tracing::warn!(
                        target: "lightwalletd::server",
                        cap,
                        "per-IP streaming RPC cap reached; rejecting stream"
                    );
                    // Wallets retry this code and text on the same connection.
                    return Err(Status::unavailable(
                        "too many active streaming requests from this IP; retry shortly",
                    ));
                }
            },
        };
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
        Ok(self.metrics.track_stream(permit, peer_slot))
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
    ///
    /// `GetTransaction` may reuse a short-lived mempool snapshot to confirm a
    /// hash is pending. A miss on that snapshot refreshes `tx.pending` so a
    /// hash that entered the mempool after the dump is not reported gone.
    pub(super) async fn lookup_tx(
        &self,
        tx_hash_hex: &str,
    ) -> Result<TxLookup, crate::error::LightWalletError> {
        self.lookup_tx_with(tx_hash_hex, false).await
    }

    /// Same as [`Self::lookup_tx`], but always refresh the mempool snapshot.
    ///
    /// Broadcast confirmation and post-error follow-up need a current view:
    /// a cached empty set from a moment earlier would hide a just-accepted tx.
    pub(super) async fn lookup_tx_fresh(
        &self,
        tx_hash_hex: &str,
    ) -> Result<TxLookup, crate::error::LightWalletError> {
        self.lookup_tx_with(tx_hash_hex, true).await
    }

    /// Look up `tx_hash_hex` in the mempool snapshot, then on chain.
    async fn lookup_tx_with(
        &self,
        tx_hash_hex: &str,
        refresh_mempool: bool,
    ) -> Result<TxLookup, crate::error::LightWalletError> {
        use crate::error::LightWalletError;
        let needle = tx_hash_hex.trim().to_ascii_lowercase();
        // Mempool first: a transaction moves from there to the chain, so the
        // other order can miss it in both.
        let pending = match self.mempool_contains(&needle, refresh_mempool).await {
            Ok(true) => return Ok(TxLookup::Pending),
            Err(e) if e.is_connection() => return Err(e),
            other => other,
        };
        match self.rpc_client.get_tx(&needle).await {
            Ok(raw_tx) => Ok(TxLookup::OnChain(raw_tx)),
            Err(LightWalletError::TxNotFound(_)) => pending.map(|_| TxLookup::Absent),
            Err(e) => Err(e),
        }
    }

    /// Whether `needle` is in the mempool.
    ///
    /// A snapshot younger than [`MEMPOOL_INDEX_TTL`] may confirm that a hash
    /// is pending. A miss on a reused snapshot is not proof of absence, so
    /// this dumps `tx.pending` again before returning false unless the dump
    /// started after this call asked for one. `refresh` always needs a dump
    /// that started after this call.
    ///
    /// Concurrent callers share one in-flight dump. The snapshot lock is not
    /// held while `tx.pending` is fetched.
    async fn mempool_contains(
        &self,
        needle: &str,
        refresh: bool,
    ) -> Result<bool, crate::error::LightWalletError> {
        let asked_at = Instant::now();
        // Set once this call has a dump that started after it asked. A miss
        // on that dump is a real absence.
        let mut dumped_for_this_call = false;
        loop {
            enum Step {
                Answer(bool),
                Wait(tokio::sync::watch::Receiver<Option<MempoolFetchOutcome>>),
                Lead(
                    Instant,
                    tokio::sync::watch::Sender<Option<MempoolFetchOutcome>>,
                ),
            }
            let step = {
                let mut state = self.lock_mempool_index();
                let fresh_hit = !refresh
                    && !dumped_for_this_call
                    && state.snapshot.as_ref().is_some_and(|idx| {
                        idx.fetched_at.elapsed() < MEMPOOL_INDEX_TTL && idx.hashes.contains(needle)
                    });
                if fresh_hit {
                    Step::Answer(true)
                } else if dumped_for_this_call {
                    Step::Answer(
                        state
                            .snapshot
                            .as_ref()
                            .is_some_and(|idx| idx.hashes.contains(needle)),
                    )
                } else if let Some(flight) = state.inflight.as_ref() {
                    if flight.started_at >= asked_at {
                        Step::Wait(flight.done.clone())
                    } else {
                        // Began before this call: wait for it, then look again.
                        Step::Wait(flight.done.clone())
                    }
                } else {
                    let started_at = Instant::now();
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    state.inflight = Some(MempoolFetch {
                        started_at,
                        done: rx,
                    });
                    Step::Lead(started_at, tx)
                }
            };
            match step {
                Step::Answer(found) => return Ok(found),
                Step::Wait(mut done) => {
                    let mut finished = None;
                    loop {
                        if let Some(outcome) = done.borrow().clone() {
                            finished = Some(outcome);
                            break;
                        }
                        if done.changed().await.is_err() {
                            // The leader was cancelled (for example its client
                            // went away). Its drop guard cleared the in-flight
                            // marker, so look again and fetch or join anew.
                            break;
                        }
                    }
                    let Some(outcome) = finished else {
                        continue;
                    };
                    if outcome.started_at >= asked_at {
                        match outcome.result {
                            Ok(_) => dumped_for_this_call = true,
                            Err(e) => return Err(shared_mempool_error(&e)),
                        }
                    }
                    // Otherwise the dump predates this call; loop and start or
                    // join a newer one.
                }
                Step::Lead(started_at, tx) => {
                    let mut clear_on_drop = ClearInflightOnDrop {
                        state: &self.mempool_index,
                        armed: true,
                    };
                    let fetched = self.rpc_client.get_pending_tx_hashes().await;
                    let outcome = match fetched {
                        Ok(hashes) => {
                            let snapshot = Arc::new(CachedMempoolIndex {
                                hashes: hashes.into_iter().collect(),
                                fetched_at: Instant::now(),
                            });
                            let mut state = self.lock_mempool_index();
                            state.snapshot = Some(Arc::clone(&snapshot));
                            state.inflight = None;
                            MempoolFetchOutcome {
                                started_at,
                                result: Ok(snapshot),
                            }
                        }
                        Err(e) => {
                            self.lock_mempool_index().inflight = None;
                            MempoolFetchOutcome {
                                started_at,
                                result: Err(Arc::new(e)),
                            }
                        }
                    };
                    clear_on_drop.armed = false;
                    let _ = tx.send(Some(outcome.clone()));
                    match outcome.result {
                        Ok(_) => dumped_for_this_call = true,
                        Err(e) => return Err(shared_mempool_error(&e)),
                    }
                }
            }
        }
    }

    /// Lock the mempool snapshot bookkeeping. Never held across an await.
    fn lock_mempool_index(&self) -> std::sync::MutexGuard<'_, MempoolIndexState> {
        self.mempool_index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) async fn confirm_tx_in_mempool_or_chain(
        &self,
        tx_hash_hex: &str,
    ) -> Result<bool, crate::error::LightWalletError> {
        let needle = tx_hash_hex.trim().to_ascii_lowercase();
        let mut last = Ok(false);
        for attempt in 0..4 {
            last = match self.lookup_tx_fresh(&needle).await {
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
        match self.lookup_tx_fresh(&hex::encode(tx_hash)).await {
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
}

/// Clears a cancelled leader's in-flight marker so later callers do not wait
/// on a dump that will never finish.
struct ClearInflightOnDrop<'a> {
    state: &'a Mutex<MempoolIndexState>,
    armed: bool,
}

impl Drop for ClearInflightOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .inflight = None;
        }
    }
}
