use super::*;

pub(super) fn block_hash_vec(cache: &Cache, height: u32) -> Vec<u8> {
    cache
        .get_block_hash(height)
        .ok()
        .flatten()
        .map(|h| h.to_vec())
        .unwrap_or_default()
}

/// Retained snapshot row. `state_root` is blake3(tree_data): the compact cache
/// has no header money-tree root to check against.
pub(super) fn persisted_tree_state(
    height: u32,
    tree_data: Vec<u8>,
    block_hash: Vec<u8>,
) -> proto::TreeState {
    let state_root = blake3::hash(&tree_data).as_bytes().to_vec();
    proto::TreeState {
        height,
        tree_data,
        block_hash,
        state_root,
        is_checkpoint: true,
    }
}

pub(super) fn snapshot_miss_status(height: u32, tip: u32, lower: Option<u32>) -> Status {
    let detail = match lower {
        Some(snap) => format!("greatest snapshot <= {height} is {snap}"),
        None => format!("no snapshot at or below {height}"),
    };
    Status::failed_precondition(format!(
        "GetTreeState height {height} is not a retained snapshot (tip {tip}); {detail}"
    ))
}

/// blake3(height LE || tree_data || nullifier_index) — lockstep with mobile FFI.
pub(super) fn snapshot_integrity_hash(
    height: u32,
    tree_data: &[u8],
    nullifier_index: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&height.to_le_bytes());
    hasher.update(tree_data);
    hasher.update(nullifier_index);
    *hasher.finalize().as_bytes()
}

/// Maximum number of blocks allowed in a single range request.
/// Prevents DoS via unbounded range requests that would load
/// the entire cache into memory.
pub(super) const MAX_BLOCKS_PER_REQUEST: u32 = 10_000;
/// Max heights in a sparse GetCompactBlocksAtHeights request.
pub(crate) const MAX_SPARSE_HEIGHTS: usize = 512;
/// A client that stops reading ends the stream instead of pinning the task.
pub(super) const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(60);
/// Process-wide cap on block-range streams. Extra requests wait, then fail.
pub(super) const MAX_BLOCK_RANGE_STREAMS: usize = 200;
pub(super) const BLOCK_RANGE_WAIT: Duration = Duration::from_secs(10);
/// Process-wide cap on concurrent `SubscribeBlocks` streams.
pub(super) const MAX_SUBSCRIBE_STREAMS: usize = 512;
/// Default global cap on concurrent streaming RPCs across all handlers (0 = disabled).
pub(crate) const DEFAULT_MAX_CONCURRENT_STREAM_RPCS: usize = 400;
/// Default cap on concurrent streaming RPCs of one client IP (0 = disabled).
pub(crate) const DEFAULT_MAX_CONCURRENT_STREAM_RPCS_PER_IP: usize = 16;
/// Default aggregate in-flight `SendTransaction` memory budget in MiB (0 = disabled).
pub(crate) const DEFAULT_MAX_CONCURRENT_SENDTX_MIB: usize = 16;
/// Longest UnifOMR clue on the wire. This and the next three limits repeat
/// constants of `blackhawk-unifomr`, because the request decoder also needs
/// them in builds without the feature (`server_limits_match_the_core`).
pub(crate) const MAX_OMR_CLUE_BYTES: usize = 4096;
/// Most query ciphertexts of a `CompactPirRequest`, and their exact size.
pub(crate) const MAX_OMR_QUERY_CIPHERTEXTS: usize = 24;
pub(crate) const OMR_QUERY_CIPHERTEXT_BYTES: usize = 36_915;
/// Max opaque recipient OMR metadata on SendTransaction, so that every stored
/// row fits a Round-2 message.
pub(crate) const MAX_OMR_METADATA_ENC_BYTES: usize = 448;
/// Extra OMR clue hints on SendTransaction. DarkFi allows 20 calls per
/// transaction; 64 leaves room for a few outputs per call and still stops
/// the quadratic hint rewrite.
pub(crate) const MAX_EXTRA_OMR_CLUES: usize = 64;
/// Decode limit of `CluePublicKeyRegistration.clue_public_key`.
pub(crate) const MAX_CLUE_PUBLIC_KEY_BYTES: usize = 2596;
/// Decode limit of `CluePublicKeyRegistration.ownership_proof`.
pub(crate) const MAX_OWNERSHIP_PROOF_BYTES: usize = 64;
/// Compact-block wire version reported by GetLightInfo.
/// Bump when the compact format or RPC contract changes. Wallets accept only
/// this version.
pub(super) const LIGHTWALLET_PROTO_VERSION: &str = "4.0.0";

/// Default max raw tx bytes (overridden by Config.max_tx_bytes).
pub(super) const DEFAULT_MAX_TX_BYTES: usize = 2_000_000;
/// Minimum span for GetNoteCommitments, GetNullifiers, and GetCompactOutputBodies.
/// Matches the client pad rule: span is a power of two of at least this size.
pub(crate) const MIN_PADDED_RANGE_SPAN: u32 = 1024;
/// A client pads against the tip it saw at the start of its sync cycle. A
/// bucket it cut short at that tip may end this many blocks below ours. Kept
/// well under one bucket so a raw cursor range is not mistaken for a cut bucket.
pub(super) const MAX_PADDED_TIP_LAG: u32 = 64;
/// SubscribeBlocks keeps one unsent ChainTip. Further tips are skipped, not dropped.
pub(super) const SUBSCRIBE_TIP_BUFFER: usize = 1;
/// Max characters in LookupZkas contract id (base58 + headroom).
pub(super) const MAX_CONTRACT_ID_CHARS: usize = 128;

/// How long only the first sender of a transaction may attach clues to it (S12).
pub(super) const SEND_PEER_BIND_TTL: Duration = Duration::from_secs(86_400);
/// Minimum interval between full-map GC scans of `recent_send_peers`.
pub(super) const SEND_PEER_GC_INTERVAL: Duration = Duration::from_secs(60);
/// Hard cap on `recent_send_peers` entries to prevent unbounded memory growth (M2).
pub(super) const MAX_SEND_PEER_ENTRIES: usize = 100_000;

/// How long a sent transaction counts as possibly pending.
pub(super) const RECENT_TX_TTL: Duration = Duration::from_secs(1800);
/// Reuse one `tx.pending` snapshot for this long so repeated `GetTransaction`
/// hits on a pending hash share a mempool dump. A miss on a reused snapshot
/// is not proof of absence: the mempool may have changed since the dump.
pub(super) const MEMPOOL_INDEX_TTL: Duration = Duration::from_secs(1);
/// Most transactions remembered as sent.
pub(super) const MAX_RECENT_TXS: usize = 10_000;
/// Most bytes kept of them. A single one can have `max_tx_bytes`.
pub(super) const MAX_RECENT_TX_BYTES: usize = 32 * 1024 * 1024;

/// The `count` oldest keys, oldest first.
pub(super) fn oldest(
    entries: impl Iterator<Item = ([u8; 32], Instant)>,
    count: usize,
) -> Vec<[u8; 32]> {
    let mut entries: Vec<_> = entries.collect();
    entries.sort_by_key(|(_, at)| *at);
    entries
        .into_iter()
        .take(count)
        .map(|(key, _)| key)
        .collect()
}

/// Lock-free atomic metrics counters for periodic INFO summaries.
#[derive(Default)]
pub struct ServiceMetrics {
    pub(super) rpc_requests: AtomicU64,
    pub(super) rate_limited: AtomicU64,
    pub(super) active_streams: AtomicUsize,
    pub(super) stream_rejected: AtomicU64,
    pub(super) stream_rejected_per_ip: AtomicU64,
    pub(super) sendtx_rejected: AtomicU64,
    pub(super) omr_digest_requests: AtomicU64,
    pub(super) omr_digest_ms_total: AtomicU64,
    pub(super) pir_requests: AtomicU64,
    pub(super) pir_query_cts_total: AtomicU64,
    pub(super) pir_ms_total: AtomicU64,
}

/// Point-in-time snapshot of [`ServiceMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub rpc_requests: u64,
    pub rate_limited: u64,
    pub active_streams: usize,
    pub stream_rejected: u64,
    pub stream_rejected_per_ip: u64,
    pub sendtx_rejected: u64,
    pub omr_digest_requests: u64,
    pub omr_digest_ms_total: u64,
    pub pir_requests: u64,
    pub pir_query_cts_total: u64,
    pub pir_ms_total: u64,
}

impl ServiceMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_request(&self) {
        self.rpc_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rate_limited(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_stream_rejected(&self) {
        self.stream_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_stream_rejected_per_ip(&self) {
        self.stream_rejected_per_ip.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sendtx_rejected(&self) {
        self.sendtx_rejected.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub fn record_omr_digest(&self, elapsed_ms: u64) {
        self.omr_digest_requests.fetch_add(1, Ordering::Relaxed);
        self.omr_digest_ms_total
            .fetch_add(elapsed_ms, Ordering::Relaxed);
    }

    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub fn record_pir(&self, query_cts: usize, elapsed_ms: u64) {
        self.pir_requests.fetch_add(1, Ordering::Relaxed);
        self.pir_query_cts_total
            .fetch_add(query_cts as u64, Ordering::Relaxed);
        self.pir_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            rpc_requests: self.rpc_requests.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            stream_rejected: self.stream_rejected.load(Ordering::Relaxed),
            stream_rejected_per_ip: self.stream_rejected_per_ip.load(Ordering::Relaxed),
            sendtx_rejected: self.sendtx_rejected.load(Ordering::Relaxed),
            omr_digest_requests: self.omr_digest_requests.load(Ordering::Relaxed),
            omr_digest_ms_total: self.omr_digest_ms_total.load(Ordering::Relaxed),
            pir_requests: self.pir_requests.load(Ordering::Relaxed),
            pir_query_cts_total: self.pir_query_cts_total.load(Ordering::Relaxed),
            pir_ms_total: self.pir_ms_total.load(Ordering::Relaxed),
        }
    }

    pub(super) fn track_stream(
        self: &Arc<Self>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        peer_slot: Option<SlotGuard>,
    ) -> ActiveStreamGuard {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        ActiveStreamGuard {
            metrics: Arc::clone(self),
            _permit: permit,
            _peer_slot: peer_slot,
        }
    }
}

pub(super) struct ActiveStreamGuard {
    pub(super) metrics: Arc<ServiceMetrics>,
    pub(super) _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    pub(super) _peer_slot: Option<SlotGuard>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.metrics.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Global byte budget bounding aggregate in-flight `SendTransaction` payloads.
#[derive(Debug)]
pub(super) struct SendTxBudget {
    in_flight: AtomicUsize,
    limit_bytes: usize,
}

impl SendTxBudget {
    pub(super) fn new(limit_bytes: usize) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            limit_bytes,
        }
    }

    pub(super) fn try_reserve(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<Option<SendTxBudgetGuard>, ()> {
        if self.limit_bytes == 0 || bytes == 0 {
            return Ok(None);
        }
        let mut cur = self.in_flight.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return Err(());
            };
            if next > self.limit_bytes {
                return Err(());
            }
            match self.in_flight.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(Some(SendTxBudgetGuard {
                        budget: Arc::clone(self),
                        bytes,
                    }));
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[cfg(test)]
    pub(super) fn in_flight_bytes(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }
}

pub(super) struct SendTxBudgetGuard {
    budget: Arc<SendTxBudget>,
    bytes: usize,
}

impl Drop for SendTxBudgetGuard {
    fn drop(&mut self) {
        self.budget
            .in_flight
            .fetch_sub(self.bytes, Ordering::Release);
    }
}

/// The first sender of a transaction.
pub(super) struct SendPeer {
    pub(super) peer: IpAddr,
    pub(super) at: Instant,
    /// Broadcasts of this sender that have no answer yet.
    pub(super) running: usize,
    /// Clue rows stored for broadcasts that darkfid refused while another ran.
    pub(super) clue_rows: Vec<u32>,
    /// The same for the metadata row.
    pub(super) metadata_row: bool,
}

pub(super) struct SendPeerTable {
    pub(super) entries: HashMap<[u8; 32], SendPeer>,
    pub(super) last_gc: Instant,
}

impl SendPeerTable {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_gc: Instant::now(),
        }
    }

    /// The sender this transaction is bound to.
    pub(super) fn bound(&self, tx_hash: &[u8; 32]) -> Option<IpAddr> {
        let entry = self.entries.get(tx_hash)?;
        (entry.at.elapsed() < SEND_PEER_BIND_TTL).then_some(entry.peer)
    }
}

/// A running broadcast of the peer that sent the transaction first.
pub(super) struct SendAttempt<'a> {
    pub(super) svc: &'a LightWalletService,
    pub(super) tx_hash: [u8; 32],
}

impl Drop for SendAttempt<'_> {
    fn drop(&mut self) {
        if let Ok(mut table) = self.svc.recent_send_peers.lock()
            && let Some(entry) = table.entries.get_mut(&self.tx_hash)
        {
            entry.running = entry.running.saturating_sub(1);
        }
    }
}

/// A transaction this server sent, for as long as it can be pending.
pub(super) struct RecentTx {
    /// Empty when it had to make room for others.
    pub(super) raw: Vec<u8>,
    pub(super) at: Instant,
}

/// Inclusive height span as `u64` so `end = u32::MAX` cannot wrap the cap.
#[allow(clippy::result_large_err)]
pub(super) fn height_span(start: u32, end: u32) -> Result<u64, Status> {
    if start > end {
        return Err(Status::invalid_argument(format!(
            "Invalid height range: start={start} > end={end}"
        )));
    }
    Ok((end as u64) - (start as u64) + 1)
}

/// `end == 0` means "through the cached tip". Any other end is clamped to the tip.
#[allow(clippy::result_large_err)]
pub(super) fn resolve_block_range(
    cache: &crate::cache::Cache,
    start: u32,
    end: u32,
) -> Result<(u32, u32), Status> {
    let tip = match cache.get_tip() {
        Ok(Some((tip, _))) => tip,
        Ok(None) => return Err(Status::unavailable("No blocks cached yet")),
        Err(e) => return Err(cache_status(e)),
    };
    let end = if end == 0 { tip } else { end.min(tip) };
    if start > end {
        return Err(Status::invalid_argument("block range start exceeds tip"));
    }
    reject_oversized_window(start, end)?;
    Ok((start, end))
}

/// Expand `[start, end]` into a padded bucket the server will accept.
///
/// Span is at least 1024 and a power of two, and at most 8192 (the largest
/// power of two that fits in the 10_000 block cap). The window ends at
/// `end.min(tip)` and grows backward. A tip below block 1023 has no full
/// bucket; the whole chain `0..=end` is returned instead.
pub fn pad_block_range(start: u32, end: u32, tip: u32) -> (u32, u32) {
    let end = end.min(tip);
    let start = start.min(end);
    let raw = (end as u64).saturating_sub(start as u64).saturating_add(1);
    let mut span = raw.max(MIN_PADDED_RANGE_SPAN as u64);
    if !span.is_power_of_two() {
        span = span.next_power_of_two();
    }
    // 16384 exceeds MAX_BLOCKS_PER_REQUEST (10_000).
    const MAX_BUCKET: u64 = 8192;
    if span > MAX_BUCKET {
        span = MAX_BUCKET;
    }
    let room = (tip as u64).saturating_add(1);
    while span > room && span > 1 {
        span >>= 1;
    }
    if span < MIN_PADDED_RANGE_SPAN as u64 {
        return (0, end);
    }
    let span_u = span as u32;
    if (end as u64).saturating_add(1) >= span {
        return (end - (span_u - 1), end);
    }
    (0, span_u.saturating_sub(1))
}

#[allow(clippy::result_large_err)]
pub(super) fn reject_oversized_window(start: u32, end: u32) -> Result<u64, Status> {
    let span = height_span(start, end)?;
    if span > MAX_BLOCKS_PER_REQUEST as u64 {
        return Err(Status::invalid_argument(format!(
            "Range too large: {span} blocks requested, max is {MAX_BLOCKS_PER_REQUEST}"
        )));
    }
    Ok(span)
}

/// Why `start..=end` is not a padded bucket, or `None` when it is valid.
///
/// Valid ranges are what the client `pad_block_range` emits. `end` is at or
/// before the tip and `span = end - start + 1` is at most `max_range`. Either
/// the span is a power of two of at least [`MIN_PADDED_RANGE_SPAN`], or the
/// bucket was cut short at the client's tip: `start` sits on a bucket
/// boundary and `end` is within [`MAX_PADDED_TIP_LAG`] of our tip. A short
/// unpadded cursor range is rejected.
pub(super) fn padded_range_rejection(
    start: u32,
    end: u32,
    tip: u32,
    max_range: u32,
) -> Option<String> {
    if start > end {
        return Some(format!("Invalid height range: start={start} > end={end}"));
    }
    if end > tip {
        return Some(format!("range end {end} is past tip {tip}"));
    }
    let span = (end as u64) - (start as u64) + 1;
    if span > max_range as u64 {
        return Some(format!(
            "Range too large: {span} blocks requested, max is {max_range}"
        ));
    }
    if span >= MIN_PADDED_RANGE_SPAN as u64 && span.is_power_of_two() {
        return None;
    }
    // Cut short at the tip: one bucket of size B >= span aligned to B, or two
    // buckets of size B aligned to B. Both put `start` on a multiple of
    // max(B_full / 2, MIN) where B_full is the full span rounded up.
    let full = span.max(MIN_PADDED_RANGE_SPAN as u64).next_power_of_two();
    let align = (full / 2).max(MIN_PADDED_RANGE_SPAN as u64);
    if !(start as u64).is_multiple_of(align) {
        return Some(format!(
            "range span {span} must be a power of two of at least {MIN_PADDED_RANGE_SPAN}, \
             or a bucket aligned to {align} that ends at the tip"
        ));
    }
    if (end as u64) + (MAX_PADDED_TIP_LAG as u64) < tip as u64 {
        return Some(format!(
            "range {start}..={end} is a partial bucket that does not end at the tip {tip}"
        ));
    }
    None
}

#[allow(clippy::result_large_err)]
pub(super) fn require_padded_block_range(
    cache: &Cache,
    start: u32,
    end: u32,
) -> Result<(u32, u32), Status> {
    let tip = match cache.get_tip() {
        Ok(Some((tip, _))) => tip,
        Ok(None) => return Err(Status::unavailable("No blocks cached yet")),
        Err(e) => return Err(cache_status(e)),
    };
    match padded_range_rejection(start, end, tip, MAX_BLOCKS_PER_REQUEST) {
        None => Ok((start, end)),
        Some(reason) => Err(Status::invalid_argument(reason)),
    }
}

pub(super) fn cache_status(e: impl std::fmt::Display) -> Status {
    tracing::error!(target: "lightwalletd::server", "cache error: {e}");
    Status::internal("cache error")
}

pub(super) fn backend_unavailable() -> Status {
    Status::unavailable("backend unavailable")
}

/// Bounded mempool hash set reused to confirm a pending `GetTransaction` hash.
pub(super) struct CachedMempoolIndex {
    /// Lowercase hex hashes from the last `tx.pending` dump.
    pub(super) hashes: HashSet<String>,
    /// When that dump was stored.
    pub(super) fetched_at: Instant,
}

/// A finished `tx.pending` dump, shared by every caller that waited for it.
#[derive(Clone)]
pub(super) struct MempoolFetchOutcome {
    /// When the dump started. A caller only trusts a dump that started after
    /// the caller decided it needed one.
    pub(super) started_at: Instant,
    pub(super) result:
        std::result::Result<Arc<CachedMempoolIndex>, Arc<crate::error::LightWalletError>>,
}

/// One in-flight `tx.pending` dump.
pub(super) struct MempoolFetch {
    pub(super) started_at: Instant,
    pub(super) done: tokio::sync::watch::Receiver<Option<MempoolFetchOutcome>>,
}

/// Mempool snapshot cache with single-flight refresh.
///
/// The mutex guards only this bookkeeping and is never held across an await,
/// so a slow `tx.pending` dump does not block callers that can answer from
/// the snapshot. Callers that need a dump share the one in flight when it
/// started after they asked.
#[derive(Default)]
pub(super) struct MempoolIndexState {
    pub(super) snapshot: Option<Arc<CachedMempoolIndex>>,
    pub(super) inflight: Option<MempoolFetch>,
}

/// Rebuild a caller's error from a shared fetch failure.
pub(super) fn shared_mempool_error(
    e: &crate::error::LightWalletError,
) -> crate::error::LightWalletError {
    use crate::error::LightWalletError;
    match e {
        LightWalletError::ConnectionError(m) => LightWalletError::ConnectionError(m.clone()),
        LightWalletError::ConnectFailed(m) => LightWalletError::ConnectFailed(m.clone()),
        other => LightWalletError::RpcError(other.to_string()),
    }
}

/// Where darkfid has a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TxLookup {
    /// In a confirmed block. Holds the raw transaction.
    OnChain(Vec<u8>),
    Pending,
    /// In neither answer. darkfid takes a transaction out of its mempool when a
    /// proposal includes it, and shows it on chain only once that block is
    /// confirmed, so this alone does not mean the transaction is gone.
    Absent,
}

/// Outcome of `broadcast_tx` plus the mempool/chain lookup that follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PreBroadcastFollowup {
    /// `broadcast_tx` itself failed, and darkfid does not have the transaction.
    BroadcastFailed,
    /// `broadcast_tx` lost the connection or got an unreadable reply. darkfid
    /// may already hold the transaction. Keep the clue until the TTL.
    BroadcastIndeterminate,
    /// darkfid accepted the tx, and it is not in the mempool or on chain. An
    /// unconfirmed proposal may hold it ([`TxLookup::Absent`]). Keep the clue.
    NotConfirmed,
    /// The node answered, and the tx is in the mempool or on chain.
    Confirmed,
    /// Confirm lost the connection after `broadcast_tx` returned a hash.
    /// The transaction may already have propagated.
    ConfirmConnectionError,
    /// Confirm failed for a reason other than a connection drop, and the node
    /// did not say the transaction is absent. Keep the clue until the TTL.
    ConfirmIndeterminate,
}

/// Whether clue hints and encrypted metadata stored before broadcast should be deleted.
///
/// Only a transaction darkfid refused and does not have loses them. Everything
/// else keeps the rows, and the 24h TTL reaps them.
pub(super) fn drop_pre_broadcast_rows(followup: PreBroadcastFollowup) -> bool {
    followup == PreBroadcastFollowup::BroadcastFailed
}

/// Stream compact blocks one sled read at a time; abort on holes, mixed forks,
/// or client disconnect (do not materialize the whole window).
pub(super) async fn send_stream<T: Send>(
    tx: &tokio::sync::mpsc::Sender<Result<T, Status>>,
    msg: Result<T, Status>,
) -> bool {
    matches!(
        tokio::time::timeout(STREAM_SEND_TIMEOUT, tx.send(msg)).await,
        Ok(Ok(()))
    )
}

pub(super) fn spawn_compact_range<T, F>(
    cache: Arc<Cache>,
    start: u32,
    end: u32,
    permit: tokio::sync::OwnedSemaphorePermit,
    stream_guard: ActiveStreamGuard,
    map: F,
) -> tokio_stream::wrappers::ReceiverStream<Result<T, Status>>
where
    T: Send + 'static,
    F: Fn(&CompactBlock) -> T + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(128);
    tokio::spawn(async move {
        let _permit = permit;
        let _stream_guard = stream_guard;
        let mut prev: Option<CompactBlock> = None;
        for height in start..=end {
            if tx.is_closed() {
                return;
            }
            let block = match cache.get_compact_block(height) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    let _ = send_stream(&tx, Err(discontinuity_status())).await;
                    return;
                }
                Err(e) => {
                    let _ = send_stream(&tx, Err(cache_status(e))).await;
                    return;
                }
            };
            if let Some(ref p) = prev {
                if let Err(st) = check_successor(p, &block) {
                    let _ = send_stream(&tx, Err(st)).await;
                    return;
                }
            } else if block.height != start {
                let _ = send_stream(&tx, Err(discontinuity_status())).await;
                return;
            }
            if !send_stream(&tx, Ok(map(&block))).await {
                return;
            }
            prev = Some(block);
            tokio::task::yield_now().await;
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// One [`proto::CompactOutputBody`] per Money output. Nullifiers are omitted.
pub(super) fn spawn_output_bodies(
    cache: Arc<Cache>,
    start: u32,
    end: u32,
    omit_omr_clues: bool,
    permit: tokio::sync::OwnedSemaphorePermit,
    stream_guard: ActiveStreamGuard,
) -> tokio_stream::wrappers::ReceiverStream<Result<proto::CompactOutputBody, Status>> {
    let (tx, rx) = tokio::sync::mpsc::channel(128);
    tokio::spawn(async move {
        let _permit = permit;
        let _stream_guard = stream_guard;
        let mut prev: Option<CompactBlock> = None;
        for height in start..=end {
            if tx.is_closed() {
                return;
            }
            let block = match cache.get_compact_block(height) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    let _ = send_stream(&tx, Err(discontinuity_status())).await;
                    return;
                }
                Err(e) => {
                    let _ = send_stream(&tx, Err(cache_status(e))).await;
                    return;
                }
            };
            if let Some(ref p) = prev {
                if let Err(st) = check_successor(p, &block) {
                    let _ = send_stream(&tx, Err(st)).await;
                    return;
                }
            } else if block.height != start {
                let _ = send_stream(&tx, Err(discontinuity_status())).await;
                return;
            }
            for tx_body in &block.txs {
                for output in &tx_body.outputs {
                    let body = proto::CompactOutputBody {
                        height: block.height,
                        hash: block.hash.to_vec(),
                        prev_hash: block.prev_hash.to_vec(),
                        coin: output.coin.to_vec(),
                        encrypted_note: output.encrypted_note.clone(),
                        omr_clue: if omit_omr_clues {
                            Vec::new()
                        } else {
                            output.omr_clue.clone()
                        },
                        omr_metadata_enc: output.omr_metadata_enc.clone(),
                        tx_hash: tx_body.tx_hash.to_vec(),
                        func_code: u32::from(output.func_code),
                        timestamp: block.timestamp,
                    };
                    if !send_stream(&tx, Ok(body)).await {
                        return;
                    }
                }
            }
            prev = Some(block);
            tokio::task::yield_now().await;
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Money outputs whose `func_code` matches, plus auth-token events with no coin.
pub(super) fn spawn_outputs_by_func(
    cache: Arc<Cache>,
    start: u32,
    end: u32,
    func_code: u32,
    omit_omr_clues: bool,
    permit: tokio::sync::OwnedSemaphorePermit,
    stream_guard: ActiveStreamGuard,
) -> tokio_stream::wrappers::ReceiverStream<Result<proto::CompactOutputBody, Status>> {
    let (tx, rx) = tokio::sync::mpsc::channel(128);
    tokio::spawn(async move {
        let _permit = permit;
        let _stream_guard = stream_guard;
        let mut prev: Option<CompactBlock> = None;
        for height in start..=end {
            if tx.is_closed() {
                return;
            }
            let block = match cache.get_compact_block(height) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    let _ = send_stream(&tx, Err(discontinuity_status())).await;
                    return;
                }
                Err(e) => {
                    let _ = send_stream(&tx, Err(cache_status(e))).await;
                    return;
                }
            };
            if let Some(ref p) = prev {
                if let Err(st) = check_successor(p, &block) {
                    let _ = send_stream(&tx, Err(st)).await;
                    return;
                }
            } else if block.height != start {
                let _ = send_stream(&tx, Err(discontinuity_status())).await;
                return;
            }
            for tx_body in &block.txs {
                for output in &tx_body.outputs {
                    if u32::from(output.func_code) != func_code {
                        continue;
                    }
                    let body = proto::CompactOutputBody {
                        height: block.height,
                        hash: block.hash.to_vec(),
                        prev_hash: block.prev_hash.to_vec(),
                        coin: output.coin.to_vec(),
                        encrypted_note: output.encrypted_note.clone(),
                        omr_clue: if omit_omr_clues {
                            Vec::new()
                        } else {
                            output.omr_clue.clone()
                        },
                        omr_metadata_enc: output.omr_metadata_enc.clone(),
                        tx_hash: tx_body.tx_hash.to_vec(),
                        func_code,
                        timestamp: block.timestamp,
                    };
                    if !send_stream(&tx, Ok(body)).await {
                        return;
                    }
                }
            }
            for event in &block.func_events {
                if u32::from(event.func_code) != func_code {
                    continue;
                }
                let body = proto::CompactOutputBody {
                    height: block.height,
                    hash: block.hash.to_vec(),
                    prev_hash: block.prev_hash.to_vec(),
                    coin: vec![0u8; 32],
                    encrypted_note: Vec::new(),
                    omr_clue: Vec::new(),
                    omr_metadata_enc: Vec::new(),
                    tx_hash: event.tx_hash.to_vec(),
                    func_code,
                    timestamp: block.timestamp,
                };
                if !send_stream(&tx, Ok(body)).await {
                    return;
                }
            }
            prev = Some(block);
            tokio::task::yield_now().await;
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

pub(super) fn spawn_dao_calls(
    cache: Arc<Cache>,
    start: u32,
    end: u32,
    permit: tokio::sync::OwnedSemaphorePermit,
    stream_guard: ActiveStreamGuard,
) -> tokio_stream::wrappers::ReceiverStream<Result<proto::CompactDaoCall, Status>> {
    let (tx, rx) = tokio::sync::mpsc::channel(128);
    tokio::spawn(async move {
        let _permit = permit;
        let _stream_guard = stream_guard;
        let mut prev: Option<CompactBlock> = None;
        for height in start..=end {
            if tx.is_closed() {
                return;
            }
            let block = match cache.get_compact_block(height) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    let _ = send_stream(&tx, Err(discontinuity_status())).await;
                    return;
                }
                Err(e) => {
                    let _ = send_stream(&tx, Err(cache_status(e))).await;
                    return;
                }
            };
            if let Some(ref p) = prev {
                if let Err(st) = check_successor(p, &block) {
                    let _ = send_stream(&tx, Err(st)).await;
                    return;
                }
            } else if block.height != start {
                let _ = send_stream(&tx, Err(discontinuity_status())).await;
                return;
            }
            for call in &block.dao_calls {
                let body = proto::CompactDaoCall {
                    height: block.height,
                    tx_hash: call.tx_hash.to_vec(),
                    kind: call.kind,
                    bulla: call.bulla.clone(),
                    payload: call.payload.clone(),
                };
                if !send_stream(&tx, Ok(body)).await {
                    return;
                }
            }
            prev = Some(block);
            tokio::task::yield_now().await;
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1` -> `127.0.0.1`)
/// so dual-stack listeners and `X-Forwarded-For` hops match `trusted_proxies`
/// and share a single per-IP rate-limit bucket.
pub(super) fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Normalize client IP for rate limiting & per-peer caps: IPv6 clients are
/// grouped by `/64` prefix so rotating interface IDs cannot bypass limits.
pub(super) fn rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & (!0u128 << 64);
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

/// Validate an exact IP or IPv4/IPv6 CIDR entry for `trusted_proxies`.
pub fn is_valid_proxy_entry(entry: &str) -> bool {
    let entry = entry.trim();
    if entry.parse::<IpAddr>().is_ok() {
        return true;
    }
    let Some((base, bits)) = entry.split_once('/') else {
        return false;
    };
    let Ok(bits) = bits.parse::<u32>() else {
        return false;
    };
    if base.parse::<Ipv4Addr>().is_ok() {
        return bits <= 32;
    }
    if base.parse::<Ipv6Addr>().is_ok() {
        return bits <= 128;
    }
    false
}

/// True if `ip` matches an allow-list entry (exact address or IPv4/IPv6 CIDR).
pub(super) fn ip_matches_proxy_entry(ip: IpAddr, entry: &str) -> bool {
    let ip = canonical_ip(ip);
    let entry = entry.trim();
    if let Ok(exact) = entry.parse::<IpAddr>() {
        return ip == canonical_ip(exact);
    }
    let Some((base, bits)) = entry.split_once('/') else {
        return false;
    };
    let Ok(bits) = bits.parse::<u32>() else {
        return false;
    };
    if let (IpAddr::V4(ip4), Ok(base4)) = (ip, base.parse::<Ipv4Addr>())
        && bits <= 32
    {
        let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
        return (u32::from(ip4) & mask) == (u32::from(base4) & mask);
    }
    if let (IpAddr::V6(ip6), Ok(base6)) = (ip, base.parse::<Ipv6Addr>())
        && bits <= 128
    {
        let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
        return (u128::from(ip6) & mask) == (u128::from(base6) & mask);
    }
    false
}

/// Parse one `X-Forwarded-For` hop (bare IPv4/IPv6, bracketed IPv6, or `ip:port`).
pub(super) fn parse_forwarded_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    if let Ok(ip) = hop.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Ok(sa) = hop.parse::<SocketAddr>() {
        return Some(canonical_ip(sa.ip()));
    }
    if let Some(inner) = hop.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<Ipv6Addr>()
    {
        return Some(canonical_ip(IpAddr::V6(ip)));
    }
    None
}

/// Client IP from one or more `X-Forwarded-For` header values when the TCP peer
/// is a trusted proxy.
///
/// Walks headers and comma-separated hops **right-to-left** and skips entries
/// that match `trusted` (the proxies themselves). nginx, cloudflared, and similar proxies append
/// the immediate client IP at the right end (or as a later HTTP/2 header), so
/// leftmost hops are client-controlled and must never be trusted. If an
/// unparseable non-empty hop is encountered before an untrusted IP, stops and
/// returns `None` (falling back to the TCP peer) rather than trusting a spoofed
/// IP further left.
pub(super) fn client_ip_from_forwarded_headers<'a, I>(
    headers: I,
    trusted: &[String],
) -> Option<IpAddr>
where
    I: DoubleEndedIterator<Item = &'a str>,
{
    for header in headers.rev() {
        for hop in header.split(',').rev() {
            let hop = hop.trim();
            if hop.is_empty() {
                continue;
            }
            let ip = parse_forwarded_hop(hop)?;
            if trusted.iter().any(|e| ip_matches_proxy_entry(ip, e)) {
                continue;
            }
            return Some(ip);
        }
    }
    None
}

#[cfg(test)]
pub(super) fn client_ip_from_forwarded(header: &str, trusted: &[String]) -> Option<IpAddr> {
    client_ip_from_forwarded_headers(std::iter::once(header), trusted)
}

/// Resolve the effective client IP from the TCP peer address and gRPC metadata.
pub(super) fn resolve_peer_ip(
    remote: IpAddr,
    metadata: &tonic::metadata::MetadataMap,
    trusted_proxies: &[String],
) -> IpAddr {
    let remote = canonical_ip(remote);
    if trusted_proxies.is_empty() {
        return remote;
    }
    let trusted = trusted_proxies
        .iter()
        .any(|e| ip_matches_proxy_entry(remote, e));
    if !trusted {
        return remote;
    }
    let xff_headers: Vec<&str> = metadata
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    client_ip_from_forwarded_headers(xff_headers.into_iter(), trusted_proxies).unwrap_or(remote)
}

pub(super) struct CachedTipFacts {
    pub(super) height: u32,
    pub(super) hash: [u8; 32],
    pub(super) block_target: Option<u32>,
    pub(super) difficulty: Option<String>,
    pub(super) retry_after: Option<Instant>,
}

#[derive(Clone, Copy)]
pub(super) enum TipFact {
    BlockTarget,
    Difficulty,
}

#[derive(Clone)]
pub(super) enum TipFactValue {
    BlockTarget(u32),
    Difficulty(String),
}

/// One counted slot of `peer`. The last one to drop removes its entry.
pub(super) struct SlotGuard {
    pub(super) peer: IpAddr,
    pub(super) slots: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        // Same recovery as `try_slot`, or the slot would stay taken for good.
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = slots.get_mut(&self.peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                slots.remove(&self.peer);
            }
        }
    }
}

pub(super) fn tip_fact_hit(
    facts: &Mutex<Option<CachedTipFacts>>,
    height: u32,
    hash: [u8; 32],
    fact: TipFact,
) -> Option<TipFactValue> {
    let guard = facts.lock().unwrap_or_else(|e| e.into_inner());
    let cached = guard.as_ref()?;
    if cached.height != height || cached.hash != hash {
        return None;
    }
    match fact {
        TipFact::BlockTarget => cached.block_target.map(TipFactValue::BlockTarget),
        TipFact::Difficulty => cached.difficulty.clone().map(TipFactValue::Difficulty),
    }
}

pub(super) fn store_tip_fact(
    facts: &Mutex<Option<CachedTipFacts>>,
    height: u32,
    hash: [u8; 32],
    value: TipFactValue,
) {
    let mut guard = facts.lock().unwrap_or_else(|e| e.into_inner());
    let same_tip = guard
        .as_ref()
        .is_some_and(|entry| entry.height == height && entry.hash == hash);
    if !same_tip {
        *guard = Some(CachedTipFacts {
            height,
            hash,
            block_target: None,
            difficulty: None,
            retry_after: None,
        });
    }
    let Some(entry) = guard.as_mut() else {
        return;
    };
    entry.retry_after = None;
    match value {
        TipFactValue::BlockTarget(target) => entry.block_target = Some(target),
        TipFactValue::Difficulty(difficulty) => entry.difficulty = Some(difficulty),
    }
}

fn note_tip_fact_failure(facts: &Mutex<Option<CachedTipFacts>>, height: u32, hash: [u8; 32]) {
    let mut guard = facts.lock().unwrap_or_else(|e| e.into_inner());
    let until = Some(Instant::now() + Duration::from_secs(5));
    if let Some(entry) = guard.as_mut()
        && entry.height == height
        && entry.hash == hash
    {
        entry.retry_after = until;
        return;
    }
    *guard = Some(CachedTipFacts {
        height,
        hash,
        block_target: None,
        difficulty: None,
        retry_after: until,
    });
}

fn tip_fact_in_backoff(facts: &Mutex<Option<CachedTipFacts>>, height: u32, hash: [u8; 32]) -> bool {
    let guard = facts.lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = guard.as_ref() else {
        return false;
    };
    entry.height == height
        && entry.hash == hash
        && entry.retry_after.is_some_and(|t| Instant::now() < t)
}

pub(super) fn persisted_tip_fact(
    cache: &Cache,
    height: u32,
    hash: [u8; 32],
    fact: TipFact,
) -> Option<TipFactValue> {
    let (target, difficulty) = cache.tip_chain_facts_for(height, &hash).ok().flatten()?;
    Some(match fact {
        TipFact::BlockTarget => TipFactValue::BlockTarget(target),
        TipFact::Difficulty => TipFactValue::Difficulty(difficulty),
    })
}

pub(super) async fn load_tip_fact(
    facts: &Mutex<Option<CachedTipFacts>>,
    cache: &Cache,
    fetch: &tokio::sync::Mutex<()>,
    rpc: &DarkfidRpcClient,
    tip: (u32, [u8; 32]),
    fact: TipFact,
    wait: Duration,
) -> TipFactValue {
    let (height, hash) = tip;
    if let Some(hit) = tip_fact_hit(facts, height, hash, fact) {
        return hit;
    }
    if let Some(hit) = persisted_tip_fact(cache, height, hash, fact) {
        store_tip_fact(facts, height, hash, hit.clone());
        return hit;
    }
    if tip_fact_in_backoff(facts, height, hash) {
        return match fact {
            TipFact::BlockTarget => TipFactValue::BlockTarget(0),
            TipFact::Difficulty => TipFactValue::Difficulty(String::new()),
        };
    }
    // Bound lock contention across SubscribeBlocks / GetChainTip when darkfid stalls.
    let Ok(_guard) = tokio::time::timeout(wait.max(Duration::from_secs(1)), fetch.lock()).await
    else {
        return match fact {
            TipFact::BlockTarget => TipFactValue::BlockTarget(0),
            TipFact::Difficulty => TipFactValue::Difficulty(String::new()),
        };
    };
    if let Some(hit) = tip_fact_hit(facts, height, hash, fact) {
        return hit;
    }
    if let Some(hit) = persisted_tip_fact(cache, height, hash, fact) {
        store_tip_fact(facts, height, hash, hit.clone());
        return hit;
    }
    if tip_fact_in_backoff(facts, height, hash) {
        return match fact {
            TipFact::BlockTarget => TipFactValue::BlockTarget(0),
            TipFact::Difficulty => TipFactValue::Difficulty(String::new()),
        };
    }
    match fact {
        TipFact::BlockTarget => {
            let target = tokio::time::timeout(wait, rpc.get_block_target())
                .await
                .ok()
                .and_then(Result::ok);
            if let Some(target) = target {
                store_tip_fact(facts, height, hash, TipFactValue::BlockTarget(target));
                return TipFactValue::BlockTarget(target);
            }
            note_tip_fact_failure(facts, height, hash);
            TipFactValue::BlockTarget(0)
        }
        TipFact::Difficulty => {
            let difficulty = tokio::time::timeout(wait, rpc.get_difficulty(height))
                .await
                .ok()
                .and_then(Result::ok);
            if let Some(difficulty) = difficulty {
                store_tip_fact(
                    facts,
                    height,
                    hash,
                    TipFactValue::Difficulty(difficulty.clone()),
                );
                return TipFactValue::Difficulty(difficulty);
            }
            note_tip_fact_failure(facts, height, hash);
            TipFactValue::Difficulty(String::new())
        }
    }
}

pub(super) async fn block_target_from(
    facts: &Mutex<Option<CachedTipFacts>>,
    cache: &Cache,
    fetch: &tokio::sync::Mutex<()>,
    rpc: &DarkfidRpcClient,
    height: u32,
    hash: [u8; 32],
    wait: Duration,
) -> u32 {
    match load_tip_fact(
        facts,
        cache,
        fetch,
        rpc,
        (height, hash),
        TipFact::BlockTarget,
        wait,
    )
    .await
    {
        TipFactValue::BlockTarget(target) => target,
        TipFactValue::Difficulty(_) => 0,
    }
}

/// What a wallet pads must be what the server accepts.
#[cfg(fuzzing)]
#[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
pub(crate) fn fuzz_padded_range(start: u32, end: u32, tip: u32) {
    let (padded_start, padded_end) = pad_block_range(start, end, tip);
    assert!(padded_start <= padded_end && padded_end <= tip);
    // A bucket cut short at an old tip is only valid close to our tip.
    if padded_end - padded_start + 1 >= MIN_PADDED_RANGE_SPAN {
        let refused = padded_range_rejection(padded_start, padded_end, tip, MAX_BLOCKS_PER_REQUEST);
        assert_eq!(refused, None);
    }
    if padded_range_rejection(start, end, tip, MAX_BLOCKS_PER_REQUEST).is_none() {
        assert!(start <= end && end <= tip && end - start < MAX_BLOCKS_PER_REQUEST);
    }
}

/// The address from `X-Forwarded-For` is never one of the proxies.
#[cfg(fuzzing)]
#[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
pub(crate) fn fuzz_forwarded(headers: &str, trusted: &str) {
    let trusted: Vec<String> = trusted
        .split(' ')
        .filter(|entry| is_valid_proxy_entry(entry))
        .map(String::from)
        .collect();
    if let Some(ip) = client_ip_from_forwarded_headers(headers.lines(), &trusted) {
        assert!(
            !trusted
                .iter()
                .any(|entry| ip_matches_proxy_entry(ip, entry))
        );
        assert_eq!(rate_limit_ip(ip), rate_limit_ip(rate_limit_ip(ip)));
    }
}
