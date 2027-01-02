/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

//! UnifOMR v4 on the server: published range counts, session keys, digests
//! (Round 1) and message retrieval (Round 2). The protocol is
//! `docs/unifomr-v4.md`.
//!
//! The server only evaluates published windows: the ones that
//! `blackhawk_unifomr::plan_sync` derives from the public range counts. The
//! wallets run the same function, so a request says no more than how far a
//! wallet has read.

use std::collections::VecDeque;

use blackhawk_unifomr::{
    CompactPirDatabase, CompactPirEvalKey, CompactPirQuery, DET_KEY_VERSION,
    DETECTION_KEY_WIRE_LEN, DirectoryEntry, DirectoryMode, KeyUpdateError, MAX_DIRECTORY_ENTRIES,
    MAX_WINDOW_BLOCKS, PIR_EVAL_KEY_WIRE_LEN, ParsedDetectionKey, PirMessage, PreparedClueWindow,
    RANGE_BLOCKS, RangeCount, Retrieval, RlweCiphertext, SCHEME_UNIFOMR_V4, Segment, SlotHeights,
    UnifOmrDetector, closed_range_count, deserialize_public_key, group_first_range,
    needs_block_counts, parse_and_validate_clue, parse_detection_key, plan_sync,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_stream::{Stream, StreamExt};

use super::*;
use crate::cache::ClueStoreError;
use crate::config::Config;
use crate::session_pool::{SessionHandle, SessionPool};

/// `detection_key || evaluation_key`.
pub const SESSION_UPLOAD_BYTES: usize = DETECTION_KEY_WIRE_LEN + PIR_EVAL_KEY_WIRE_LEN;
/// First bytes of a detection key, before and after the network byte.
const KEY_HEADER_LEN: usize = 3;
/// Most messages in one upload stream. At 8 KiB each they still hold the keys.
const MAX_UPLOAD_CHUNKS: usize = 4096;
/// Longest wait for the first bytes of an upload.
const FIRST_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest wait between two chunks of an upload.
const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest wait for a free worker, before UNAVAILABLE. A large window can keep
/// one busy for several seconds.
const WORKER_WAIT: Duration = Duration::from_secs(30);
/// Requests one address has in Round 2 at the same time.
const MAX_PIR_INFLIGHT_PER_IP: usize = 1;
/// Round-2 budget of one address per minute. A request costs one unit per
/// query ciphertext.
const PIR_UNITS_PER_MIN: u32 = 120;
/// Clue-key registrations of one address per minute.
const CLUE_WRITES_PER_MIN: u32 = 32;
/// Directory read budget of one address per minute.
const DIRECTORY_UNITS_PER_MIN: u32 = 60;
/// Cost of one snapshot (up to 1.4 MB) from that budget. The info costs 1.
const DIRECTORY_SNAPSHOT_UNITS: u32 = 10;
/// Counts in one `GetOmrRangeCounts` response.
const MAX_RANGES_PER_RESPONSE: u32 = 512;
/// Ranges one request may count itself when the background task is not there
/// yet: one group.
const MAX_RANGES_COUNTED_PER_REQUEST: usize = 4;
/// RAM for the messages of recent windows, for Round 2. A full window takes
/// up to about 36 MiB.
const DATABASE_CACHE_BYTES: usize = 256 * 1024 * 1024;
/// A digest takes at least this long to answer.
const MIN_DIGEST_TIME: Duration = Duration::from_millis(100);

type BlockHash = [u8; 32];

/// The keys of one session, ready to use.
struct SessionKeys {
    detection: ParsedDetectionKey,
    eval: CompactPirEvalKey,
}

/// One window as Round 1 needs it.
struct DigestWindow {
    prepared: PreparedClueWindow,
    /// Encoded [`SlotHeights`].
    slot_heights: Vec<u8>,
}

/// State of the UnifOMR handlers, shared with their blocking workers.
pub(super) struct OmrState {
    network: u8,
    sessions: Mutex<SessionPool<SessionKeys>>,
    session_ttl_secs: u64,
    upload_deadline: Duration,
    /// Bytes of all uploads in progress, one permit each.
    upload_bytes: Arc<Semaphore>,
    upload_slots: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_uploads_per_ip: usize,
    pir_slots: Arc<Mutex<HashMap<IpAddr, usize>>>,
    /// Key parsing and digests.
    digest_workers: Arc<Semaphore>,
    /// Round 2 has its own workers, so waiting digests cannot block it.
    pir_workers: Arc<Semaphore>,
    /// Threads of both.
    threads: rayon::ThreadPool,
    /// One window is built at a time. Requests for the same one then find it
    /// in the cache.
    build: Mutex<()>,
    /// One range is counted at a time.
    count: Mutex<()>,
    windows: Mutex<WindowCache<DigestWindow>>,
    databases: Mutex<WindowCache<CompactPirDatabase>>,
    digest_limiter: PeerRateLimiter,
    pir_limiter: PeerRateLimiter,
    clue_write_limiter: PeerRateLimiter,
    /// New addresses in the directory, per source and day.
    new_clue_key_limiter: PeerRateLimiter,
    directory_limiter: PeerRateLimiter,
}

/// Bytes and address slot of an upload, held until its keys are parsed.
struct UploadReservation {
    _bytes: OwnedSemaphorePermit,
    _slot: SlotGuard,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn worker_pool(threads: usize) -> rayon::ThreadPool {
    let n = match threads {
        0 => std::thread::available_parallelism().map_or(4, |p| p.get().min(16)),
        n => n.min(64),
    };
    rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .thread_name(|i| format!("omr-fhe-{i}"))
        .build()
        .expect("build OMR FHE rayon thread pool")
}

async fn worker(workers: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, Status> {
    match tokio::time::timeout(WORKER_WAIT, Arc::clone(workers).acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => Err(Status::unavailable(
            "timed out waiting for a UnifOMR worker",
        )),
    }
}

/// Run `f` off the async threads. It holds `held` until it ends, also when the
/// client goes away.
async fn blocking<T: Send + 'static>(
    held: impl Send + 'static,
    f: impl FnOnce() -> Result<T, Status> + Send + 'static,
) -> Result<T, Status> {
    tokio::task::spawn_blocking(move || {
        let _held = held;
        f()
    })
    .await
    .map_err(|e| {
        tracing::error!(target: "lightwalletd::server", "UnifOMR worker failed: {e}");
        Status::internal("UnifOMR worker failed")
    })?
}

fn internal(what: &str, e: impl std::fmt::Display) -> Status {
    tracing::error!(target: "lightwalletd::server", "{what}: {e}");
    Status::internal("UnifOMR evaluation failed")
}

fn array32(bytes: &[u8], what: &str) -> Result<[u8; 32], Status> {
    bytes
        .try_into()
        .map_err(|_| Status::invalid_argument(format!("{what} must be 32 bytes")))
}

/// The messages of a block: every output whose clue is valid and that fits a
/// Round-2 slot, in block order. Range counts, digests and Round 2 all use this
/// one rule, so their slots agree.
///
/// An output that does not fit gets no slot, as if it had no clue. Anyone can
/// send one, and a wallet that selected it could never finish the window.
fn block_messages(block: &CompactBlock) -> impl Iterator<Item = (RlweCiphertext, Vec<u8>)> + '_ {
    block.txs.iter().flat_map(move |tx| {
        tx.outputs
            .iter()
            .enumerate()
            .filter(|(_, output)| !output.omr_clue.is_empty())
            .filter_map(move |(index, output)| {
                let clue = parse_and_validate_clue(&output.omr_clue).ok()?;
                let message = PirMessage {
                    height: block.height,
                    block_hash: block.hash,
                    prev_hash: block.prev_hash,
                    tx_hash: tx.tx_hash,
                    output_index: u32::try_from(index).ok()?,
                    func_code: output.func_code,
                    coin: output.coin,
                    encrypted_note: output.encrypted_note.clone(),
                    omr_metadata_enc: output.omr_metadata_enc.clone(),
                };
                Some((clue, message.encode()?))
            })
    })
}

/// Call `visit` for each block of `start..=end`, and return the hash of the
/// last one. ABORTED when a block is missing or the blocks are not one chain.
fn read_blocks(
    cache: &Cache,
    start: u32,
    end: u32,
    mut visit: impl FnMut(&CompactBlock),
) -> Result<BlockHash, Status> {
    let mut prev: Option<CompactBlock> = None;
    for height in start..=end {
        let block = cache
            .get_compact_block(height)
            .map_err(cache_status)?
            .filter(|b| b.height == height)
            .ok_or_else(discontinuity_status)?;
        if let Some(prev) = &prev {
            check_successor(prev, &block)?;
        }
        visit(&block);
        prev = Some(block);
    }
    let last = prev.map(|b| b.hash);
    // A reorg may have replaced the window while it was read.
    match cache.get_block_hash(end).map_err(cache_status)? {
        Some(hash) if last == Some(hash) => Ok(hash),
        _ => Err(discontinuity_status()),
    }
}

/// The count of a closed range, stored or counted now.
///
/// `may_count` is asked before the expensive way. `None` when it said no.
fn range_count(
    state: &OmrState,
    cache: &Cache,
    range: u32,
    may_count: impl FnOnce() -> bool,
) -> Result<Option<RangeCount>, Status> {
    let start = range * RANGE_BLOCKS;
    let end = start + (RANGE_BLOCKS - 1);
    let stored = || {
        let Some(end_hash) = cache.get_block_hash(end).map_err(cache_status)? else {
            return Err(Status::unavailable("a block of the range is missing"));
        };
        cache
            .omr_range_count(range, &end_hash)
            .map_err(cache_status)
    };
    if let Some(count) = stored()? {
        return Ok(Some(count));
    }
    if !may_count() {
        return Ok(None);
    }
    let _counting = lock(&state.count);
    if let Some(count) = stored()? {
        return Ok(Some(count));
    }
    let mut blocks = Vec::with_capacity(RANGE_BLOCKS as usize);
    let end_hash = read_blocks(cache, start, end, |block| {
        blocks.push(block_messages(block).count() as u32);
    })?;
    let total = blocks.iter().sum();
    let count = RangeCount {
        total,
        blocks: needs_block_counts(total).then_some(blocks),
    };
    cache
        .store_omr_range_count(range, &end_hash, &count)
        .map_err(cache_status)?;
    Ok(Some(count))
}

fn tip_height(cache: &Cache) -> Result<u32, Status> {
    match cache.get_tip().map_err(cache_status)? {
        Some((height, _)) => Ok(height),
        None => Err(Status::unavailable("No blocks cached yet")),
    }
}

/// FAILED_PRECONDITION when `height` was pruned.
fn require_retained(cache: &Cache, height: u32) -> Result<(), Status> {
    let pruned_below = cache.pruned_below_height().map_err(cache_status)?;
    if height < pruned_below {
        return Err(Status::failed_precondition(format!(
            "blocks below {pruned_below} were pruned on this server"
        )));
    }
    Ok(())
}

/// The published segment `start..=end`, if it is one.
///
/// Matches against the plan of the segment's group at our tip. Windows never
/// change as the tip advances, so a wallet with an older tip gets a match too.
/// Missing counts are only made up for when `may_count` is set.
fn published_segment(
    state: &OmrState,
    cache: &Cache,
    start: u32,
    end: u32,
    may_count: bool,
) -> Result<Option<Segment>, Status> {
    let tip = tip_height(cache)?;
    if start > end || end > tip {
        return Ok(None);
    }
    let first = group_first_range(start);
    require_retained(cache, first * RANGE_BLOCKS)?;
    let closed = closed_range_count(tip).min(first + MAX_WINDOW_BLOCKS / RANGE_BLOCKS);
    if closed <= first {
        return Ok(None);
    }
    let mut counts = Vec::new();
    for range in first..closed {
        let Some(count) = range_count(state, cache, range, || may_count)? else {
            return Ok(None);
        };
        counts.push(count);
    }
    find_segment(first, &counts, start, end)
}

/// The segment `start..=end` in the plan of a group's closed ranges.
fn find_segment(
    first_range: u32,
    counts: &[RangeCount],
    start: u32,
    end: u32,
) -> Result<Option<Segment>, Status> {
    let from = first_range * RANGE_BLOCKS;
    let last = from + (counts.len() as u32 * RANGE_BLOCKS - 1);
    let plan = plan_sync(from, last, counts).map_err(|e| internal("window plan failed", e))?;
    Ok(plan
        .into_iter()
        .find(|s| (s.start_height, s.end_height) == (start, end)))
}

/// The UnifOMR window `start..=end`, or FAILED_PRECONDITION.
fn published_window(
    state: &OmrState,
    cache: &Cache,
    start: u32,
    end: u32,
) -> Result<Segment, Status> {
    published_segment(state, cache, start, end, true)?
        .filter(|s| s.retrieval == Retrieval::Unifomr)
        .ok_or_else(|| {
            Status::failed_precondition(format!(
                "{start}..={end} is not a published UnifOMR window; read the range counts again"
            ))
        })
}

/// Whether the published counts leave `start..=end` to a full download.
///
/// Such a run can be shorter than a padded bucket: a piece of a split range
/// or a single block with too many messages.
pub(super) fn is_published_full_segment(
    state: &OmrState,
    cache: &Cache,
    start: u32,
    end: u32,
) -> bool {
    published_full_segment(state, cache, start, end).unwrap_or(false)
}

fn published_full_segment(
    state: &OmrState,
    cache: &Cache,
    start: u32,
    end: u32,
) -> Result<bool, Status> {
    let tip = tip_height(cache)?;
    if start > end || end > tip {
        return Ok(false);
    }
    let range = start / RANGE_BLOCKS;
    if end / RANGE_BLOCKS == range && end - start < RANGE_BLOCKS - 1 {
        if range >= closed_range_count(tip) {
            return Ok(false);
        }
        require_retained(cache, range * RANGE_BLOCKS)?;
        let Some(count) = range_count(state, cache, range, || false)? else {
            return Ok(false);
        };
        if !needs_block_counts(count.total) {
            return Ok(false);
        }
        let first = group_first_range(start);
        let mut counts = vec![RangeCount::from(0); (range - first) as usize];
        counts.push(count);
        return Ok(find_segment(first, &counts, start, end)?
            .is_some_and(|s| s.retrieval == Retrieval::Full));
    }
    Ok(published_segment(state, cache, start, end, false)?
        .is_some_and(|s| s.retrieval == Retrieval::Full))
}

/// Count every closed range that has no stored count yet.
fn count_closed_ranges(state: &OmrState, cache: &Cache) -> Result<(), Status> {
    let Some((tip, _)) = cache.get_tip().map_err(cache_status)? else {
        return Ok(());
    };
    let first = cache
        .pruned_below_height()
        .map_err(cache_status)?
        .div_ceil(RANGE_BLOCKS);
    for range in first..closed_range_count(tip) {
        range_count(state, cache, range, || true)?;
    }
    Ok(())
}

/// The messages of a published window, and the hash of its last block.
struct WindowMessages {
    clues: Vec<RlweCiphertext>,
    messages: Vec<Vec<u8>>,
    slot_heights: SlotHeights,
    end_hash: BlockHash,
}

fn read_window(cache: &Cache, window: &Segment) -> Result<WindowMessages, Status> {
    let mut clues = Vec::new();
    let mut messages = Vec::new();
    let mut counts = Vec::new();
    let end_hash = read_blocks(cache, window.start_height, window.end_height, |block| {
        let before = messages.len();
        for (clue, message) in block_messages(block) {
            clues.push(clue);
            messages.push(message);
        }
        counts.push((messages.len() - before) as u32);
    })?;
    if window.messages != u32::try_from(messages.len()).ok() {
        return Err(Status::aborted("chain changed since the range was counted"));
    }
    let slot_heights = SlotHeights::from_counts(window.start_height, counts.into_iter())
        .map_err(|e| internal("slot heights failed", e))?;
    Ok(WindowMessages {
        clues,
        messages,
        slot_heights,
        end_hash,
    })
}

impl OmrState {
    pub(super) fn new(network: u8, config: &Config) -> Self {
        let limiter = |limit, secs| {
            PeerRateLimiter::with_gc_threshold(
                limit,
                Duration::from_secs(secs),
                config.rate_limit_gc_threshold,
            )
        };
        let workers = config.fhe_workers.max(1);
        let mib = |n: usize| n.saturating_mul(1 << 20);
        Self {
            network,
            sessions: Mutex::new(SessionPool::new(
                config.detection_pool_handles,
                config.detection_pool_mib.saturating_mul(1 << 20),
            )),
            session_ttl_secs: config.detection_key_ttl_secs.max(1),
            upload_deadline: Duration::from_secs(config.upload_deadline_s.max(1)),
            upload_bytes: Arc::new(Semaphore::new(
                mib(config.upload_budget_mib).min(Semaphore::MAX_PERMITS),
            )),
            upload_slots: Arc::default(),
            max_uploads_per_ip: config.max_uploads_per_ip.max(1),
            pir_slots: Arc::default(),
            digest_workers: Arc::new(Semaphore::new(workers)),
            pir_workers: Arc::new(Semaphore::new(workers)),
            threads: worker_pool(config.omr_rayon_threads),
            build: Mutex::new(()),
            count: Mutex::new(()),
            windows: Mutex::new(WindowCache::new(mib(config.omr_window_cache_mib))),
            databases: Mutex::new(WindowCache::new(DATABASE_CACHE_BYTES)),
            digest_limiter: limiter(config.omr_rate_limit_per_min, 60),
            pir_limiter: limiter(PIR_UNITS_PER_MIN, 60),
            clue_write_limiter: limiter(CLUE_WRITES_PER_MIN, 60),
            new_clue_key_limiter: limiter(config.clue_dir_new_keys_per_day, 86_400),
            directory_limiter: limiter(DIRECTORY_UNITS_PER_MIN, 60),
        }
    }

    fn session(&self, handle: &SessionHandle) -> Result<Arc<SessionKeys>, Status> {
        lock(&self.sessions)
            .get(handle, unix_now())
            .ok_or_else(|| Status::not_found("session handle not found or expired"))
    }

    fn reserve_upload_bytes(&self, bytes: usize) -> Result<OwnedSemaphorePermit, Status> {
        u32::try_from(bytes)
            .ok()
            .and_then(|n| {
                Arc::clone(&self.upload_bytes)
                    .try_acquire_many_owned(n)
                    .ok()
            })
            .ok_or_else(|| Status::resource_exhausted("too many session uploads; retry later"))
    }

    /// Collect the keys of one upload.
    async fn read_upload<S>(
        &self,
        mut stream: S,
        slot: SlotGuard,
    ) -> Result<(Vec<u8>, UploadReservation), Status>
    where
        S: Stream<Item = Result<proto::OmrSessionKeyChunk, Status>> + Unpin,
    {
        let header = [DET_KEY_VERSION, self.network, SCHEME_UNIFOMR_V4];
        let deadline = tokio::time::Instant::now() + self.upload_deadline;
        let mut prefix = [0u8; KEY_HEADER_LEN];
        let mut prefix_len = 0usize;
        let mut permit: Option<OwnedSemaphorePermit> = None;
        let mut keys: Vec<u8> = Vec::new();
        for chunk_index in 0.. {
            let idle = if chunk_index == 0 {
                FIRST_CHUNK_IDLE_TIMEOUT
            } else {
                CHUNK_IDLE_TIMEOUT
            };
            let until = deadline.min(tokio::time::Instant::now() + idle);
            let Some(chunk) = tokio::time::timeout_at(until, stream.next())
                .await
                .map_err(|_| Status::deadline_exceeded("session upload is too slow"))?
            else {
                break;
            };
            let data = chunk?.data;
            if data.is_empty() || chunk_index == MAX_UPLOAD_CHUNKS {
                return Err(Status::invalid_argument(
                    "empty chunk or too many chunks in session upload",
                ));
            }
            let received = if permit.is_some() {
                keys.len()
            } else {
                prefix_len
            };
            if data.len() > SESSION_UPLOAD_BYTES - received {
                return Err(Status::invalid_argument(format!(
                    "session upload must be {SESSION_UPLOAD_BYTES} bytes, got more"
                )));
            }
            if permit.is_none() {
                let take = (KEY_HEADER_LEN - prefix_len).min(data.len());
                prefix[prefix_len..prefix_len + take].copy_from_slice(&data[..take]);
                prefix_len += take;
                // An old wallet or one of the other network learns this before
                // reserving upload budget or allocating for the keys.
                if prefix[..prefix_len] != header[..prefix_len] {
                    return Err(Status::invalid_argument(
                        "not a UnifOMR v4 detection key for this network",
                    ));
                }
                if prefix_len == KEY_HEADER_LEN {
                    permit = Some(self.reserve_upload_bytes(SESSION_UPLOAD_BYTES)?);
                    keys = Vec::with_capacity(SESSION_UPLOAD_BYTES);
                    keys.extend_from_slice(&prefix);
                    keys.extend_from_slice(&data[take..]);
                }
            } else {
                keys.extend_from_slice(&data);
            }
        }
        let received = if permit.is_some() {
            keys.len()
        } else {
            prefix_len
        };
        let Some(bytes) = permit.filter(|_| received == SESSION_UPLOAD_BYTES) else {
            return Err(Status::invalid_argument(format!(
                "session upload must be {SESSION_UPLOAD_BYTES} bytes, got {received}"
            )));
        };
        let reservation = UploadReservation {
            _bytes: bytes,
            _slot: slot,
        };
        Ok((keys, reservation))
    }

    fn parse_session(&self, keys: &[u8]) -> Result<SessionKeys, String> {
        let detector = UnifOmrDetector::new(self.network)?;
        let (detection, eval) = keys
            .split_at_checked(DETECTION_KEY_WIRE_LEN)
            .ok_or("session keys are too short")?;
        let (detection, eval) = self.threads.install(|| {
            rayon::join(
                || parse_detection_key(detection, &detector.params),
                || CompactPirEvalKey::from_bytes(eval),
            )
        });
        let ((network, detection), eval) = (detection?, eval?);
        if network != self.network || eval.network() != self.network {
            return Err("session keys belong to another network".into());
        }
        Ok(SessionKeys { detection, eval })
    }

    fn cached_window(&self, window: &Segment, end_hash: &BlockHash) -> Option<Arc<DigestWindow>> {
        lock(&self.windows).get(window, end_hash)
    }

    fn cached_database(
        &self,
        window: &Segment,
        end_hash: &BlockHash,
    ) -> Option<Arc<CompactPirDatabase>> {
        lock(&self.databases).get(window, end_hash)
    }

    fn cache_database(
        &self,
        window: &Segment,
        messages: Vec<Vec<u8>>,
        end_hash: &BlockHash,
    ) -> Result<Arc<CompactPirDatabase>, Status> {
        let database = CompactPirDatabase::new(Arc::new(messages), end_hash)
            .map_err(|e| internal("PIR database failed", e))?;
        let bytes = database.approx_bytes();
        let database = Arc::new(database);
        lock(&self.databases).insert(window, end_hash, &database, bytes);
        Ok(database)
    }

    /// Round 1's form of a window. Also keeps its messages for the Round 2
    /// that follows.
    fn digest_window(
        &self,
        cache: &Cache,
        window: &Segment,
    ) -> Result<(Arc<DigestWindow>, BlockHash), Status> {
        let end_hash = cache
            .get_block_hash(window.end_height)
            .map_err(cache_status)?
            .ok_or_else(discontinuity_status)?;
        if let Some(hit) = self.cached_window(window, &end_hash) {
            return Ok((hit, end_hash));
        }
        let _building = lock(&self.build);
        if let Some(hit) = self.cached_window(window, &end_hash) {
            return Ok((hit, end_hash));
        }
        let read = read_window(cache, window)?;
        let detector =
            UnifOmrDetector::new(self.network).map_err(|e| internal("detector failed", e))?;
        let prepared = self
            .threads
            .install(|| detector.prepare_window(&read.clues))
            .map_err(|e| internal("prepare window failed", e))?;
        self.cache_database(window, read.messages, &read.end_hash)?;
        let bytes = prepared.approx_bytes();
        let built = Arc::new(DigestWindow {
            prepared,
            slot_heights: read.slot_heights.to_bytes(),
        });
        lock(&self.windows).insert(window, &read.end_hash, &built, bytes);
        Ok((built, read.end_hash))
    }

    /// Round 2's form of the window whose last block is `end_hash`.
    fn database(
        &self,
        cache: &Cache,
        window: &Segment,
        end_hash: &BlockHash,
    ) -> Result<Arc<CompactPirDatabase>, Status> {
        if let Some(hit) = self.cached_database(window, end_hash) {
            return Ok(hit);
        }
        let _building = lock(&self.build);
        if let Some(hit) = self.cached_database(window, end_hash) {
            return Ok(hit);
        }
        let read = read_window(cache, window)?;
        if read.end_hash != *end_hash {
            return Err(window_changed());
        }
        self.cache_database(window, read.messages, end_hash)
    }
}

fn window_changed() -> Status {
    Status::aborted("the window's last block changed; request its digest again")
}

impl LightWalletService {
    /// Replace the UnifOMR limits, workers and caches. Drops every session.
    pub fn apply_omr_config(&mut self, config: &Config) {
        self.omr = Arc::new(OmrState::new(self.omr.network, config));
    }

    /// Count closed ranges in the background: at once, and after every new tip.
    pub fn spawn_omr_range_counts(&self) -> tokio::task::JoinHandle<()> {
        let state = Arc::clone(&self.omr);
        let cache = Arc::clone(&self.cache);
        let mut tip = self.tip_notify.clone();
        tokio::spawn(async move {
            loop {
                tip.mark_unchanged();
                let (state, cache) = (Arc::clone(&state), Arc::clone(&cache));
                let counted = blocking((), move || count_closed_ranges(&state, &cache)).await;
                if let Err(e) = counted {
                    // Tried again at the next tip.
                    tracing::warn!(
                        target: "lightwalletd::server",
                        "Counting UnifOMR ranges stopped: {}",
                        e.message()
                    );
                }
                if tip.changed().await.is_err() {
                    return;
                }
            }
        })
    }

    fn omr_limit<T>(
        &self,
        limiter: &PeerRateLimiter,
        request: &Request<T>,
        cost: u32,
    ) -> Result<IpAddr, Status> {
        let peer = self.peer_rate_ip(request);
        if limiter.check_n(peer, cost) {
            return Ok(peer);
        }
        self.metrics.record_rate_limited();
        Err(Status::resource_exhausted(
            "UnifOMR rate limit exceeded; retry later",
        ))
    }

    pub(super) async fn omr_range_counts(
        &self,
        request: Request<proto::OmrRangeCountsRequest>,
    ) -> Result<Response<proto::OmrRangeCounts>, Status> {
        self.check_rpc_rate_limit(&request)?;
        let first = request.into_inner().first_range;
        let (state, cache) = (Arc::clone(&self.omr), Arc::clone(&self.cache));
        blocking((), move || {
            let tip_height = tip_height(&cache)?;
            let closed = closed_range_count(tip_height);
            let mut ranges = Vec::new();
            if first < closed {
                require_retained(&cache, first * RANGE_BLOCKS)?;
                let mut to_count = MAX_RANGES_COUNTED_PER_REQUEST;
                for range in first..closed.min(first + MAX_RANGES_PER_RESPONSE) {
                    let may_count = || {
                        let may = to_count > 0;
                        to_count = to_count.saturating_sub(1);
                        may
                    };
                    let Some(count) = range_count(&state, &cache, range, may_count)? else {
                        break;
                    };
                    ranges.push(proto::OmrRangeCount {
                        total: count.total,
                        blocks: count.blocks.unwrap_or_default(),
                    });
                }
                if ranges.is_empty() {
                    return Err(Status::unavailable("still counting; retry shortly"));
                }
            }
            Ok(Response::new(proto::OmrRangeCounts { tip_height, ranges }))
        })
        .await
    }

    /// `stream` is separate from the request so that tests can drive it.
    pub(super) async fn omr_register_session<S>(
        &self,
        request: Request<S>,
    ) -> Result<Response<proto::OmrSessionHandle>, Status>
    where
        S: Stream<Item = Result<proto::OmrSessionKeyChunk, Status>> + Unpin,
    {
        let peer = self.omr_limit(&self.omr.digest_limiter, &request, 1)?;
        let slot = Self::try_slot(&self.omr.upload_slots, peer, self.omr.max_uploads_per_ip)?;
        let _stream_guard = self.acquire_stream_guard(peer)?;
        // The worker is taken after the upload, so a slow one occupies none.
        let (keys, reservation) = self.omr.read_upload(request.into_inner(), slot).await?;
        let permit = worker(&self.omr.digest_workers).await?;
        let state = Arc::clone(&self.omr);
        let handle = blocking((permit, reservation), move || {
            let parsed = state.parse_session(&keys).map_err(|e| {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "OMR session key parse failed: {e}"
                );
                Status::invalid_argument("invalid OMR session keys")
            })?;
            drop(keys);
            let bytes = parsed.detection.approx_bytes() + parsed.eval.approx_bytes();
            let now = unix_now();
            let expires_unix = now.saturating_add(state.session_ttl_secs);
            let handle = lock(&state.sessions)
                .insert(peer, parsed, bytes as u64, expires_unix, now)
                .ok_or_else(|| Status::resource_exhausted("no room for a session"))?;
            Ok(proto::OmrSessionHandle {
                handle: handle.to_vec(),
                expires_unix,
            })
        })
        .await?;
        Ok(Response::new(handle))
    }

    pub(super) async fn omr_digest(
        &self,
        request: Request<proto::OmrDigestRequest>,
    ) -> Result<Response<proto::OmrDigestResponse>, Status> {
        self.omr_limit(&self.omr.digest_limiter, &request, 1)?;
        let req = request.into_inner();
        let handle = array32(&req.handle, "handle")?;
        let session = self.omr.session(&handle)?;
        let permit = worker(&self.omr.digest_workers).await?;
        let started = Instant::now();
        let (state, cache) = (Arc::clone(&self.omr), Arc::clone(&self.cache));
        let response = blocking(permit, move || {
            let window = published_window(&state, &cache, req.start_height, req.end_height)?;
            let (built, end_hash) = state.digest_window(&cache, &window)?;
            let detector =
                UnifOmrDetector::new(state.network).map_err(|e| internal("detector failed", e))?;
            let encrypted_digest = state
                .threads
                .install(|| detector.evaluate_prepared(&session.detection, &built.prepared))
                .map_err(|e| internal("digest failed", e))?;
            Ok(proto::OmrDigestResponse {
                encrypted_digest,
                slot_heights: built.slot_heights.clone(),
                window_end_hash: end_hash.to_vec(),
            })
        })
        .await?;
        let elapsed = started.elapsed();
        self.metrics.record_omr_digest(elapsed.as_millis() as u64);
        tokio::time::sleep(MIN_DIGEST_TIME.saturating_sub(elapsed)).await;
        Ok(Response::new(response))
    }

    pub(super) async fn omr_fetch_pir(
        &self,
        request: Request<proto::CompactPirRequest>,
    ) -> Result<Response<proto::CompactPirResponse>, Status> {
        let count = request.get_ref().query_ciphertexts.len();
        let cost = count.clamp(1, MAX_OMR_QUERY_CIPHERTEXTS) as u32;
        let peer = self.omr_limit(&self.omr.pir_limiter, &request, cost)?;
        let req = request.into_inner();
        let handle = array32(&req.handle, "handle")?;
        let expected = array32(&req.expected_end_hash, "expected_end_hash")?;
        if !(1..=MAX_OMR_QUERY_CIPHERTEXTS).contains(&count)
            || req
                .query_ciphertexts
                .iter()
                .any(|ct| ct.len() != OMR_QUERY_CIPHERTEXT_BYTES)
        {
            return Err(Status::invalid_argument(format!(
                "expected 1 to {MAX_OMR_QUERY_CIPHERTEXTS} query ciphertexts of \
                 {OMR_QUERY_CIPHERTEXT_BYTES} bytes"
            )));
        }
        let session = self.omr.session(&handle)?;
        let slot = Self::try_slot(&self.omr.pir_slots, peer, MAX_PIR_INFLIGHT_PER_IP)?;
        let permit = worker(&self.omr.pir_workers).await?;
        let started = Instant::now();
        let (state, cache) = (Arc::clone(&self.omr), Arc::clone(&self.cache));
        let bucket_ciphertexts = blocking((permit, slot), move || {
            // Before the window check: after a reorg the counts can differ too,
            // and the wallet has to learn that its digest is void.
            let end_hash = cache.get_block_hash(req.end_height).map_err(cache_status)?;
            if end_hash != Some(expected) {
                return Err(window_changed());
            }
            let window = published_window(&state, &cache, req.start_height, req.end_height)?;
            let query = CompactPirQuery::parse(&req.query_ciphertexts).map_err(|e| {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "OMR PIR query parse failed: {e}"
                );
                Status::invalid_argument("invalid OMR query")
            })?;
            let database = state.database(&cache, &window, &expected)?;
            let wanted = database.layout().query_ciphertexts();
            if query.len() != wanted {
                return Err(Status::invalid_argument(format!(
                    "this window takes {wanted} query ciphertexts, got {}",
                    query.len()
                )));
            }
            state
                .threads
                .install(|| database.answer(&session.eval, &query))
                .map_err(|e| internal("PIR answer failed", e))
        })
        .await?;
        self.metrics
            .record_pir(count, started.elapsed().as_millis() as u64);
        Ok(Response::new(proto::CompactPirResponse {
            bucket_ciphertexts,
        }))
    }

    pub(super) async fn omr_register_clue_key(
        &self,
        request: Request<proto::CluePublicKeyRegistration>,
    ) -> Result<Response<proto::Empty>, Status> {
        let peer = self.omr_limit(&self.omr.clue_write_limiter, &request, 1)?;
        let req = request.into_inner();
        let entry = DirectoryEntry {
            payment_pubkey: array32(&req.payment_pubkey, "payment_pubkey")?,
            key_version: req.key_version,
            clue_public_key: req.clue_public_key,
            ownership_proof: req.ownership_proof,
        };
        deserialize_public_key(&entry.clue_public_key).map_err(|e| {
            tracing::warn!(
                target: "lightwalletd::server",
                "OMR clue_public_key parse failed: {e}"
            );
            Status::invalid_argument("invalid clue_public_key")
        })?;
        // Binds this server's network and the version, so a registration cannot
        // be replayed on another network or as another version.
        crate::clue_ownership::verify_clue_pk_ownership(
            self.omr.network,
            entry.key_version,
            &entry.payment_pubkey,
            &entry.clue_public_key,
            &entry.ownership_proof,
        )
        .map_err(Status::invalid_argument)?;
        self.cache
            .store_clue_key(&entry, || self.omr.new_clue_key_limiter.check(peer))
            .map_err(|e| {
                let message = e.to_string();
                match e {
                    ClueStoreError::Malformed(_)
                    | ClueStoreError::Refused(KeyUpdateError::ZeroVersion) => {
                        Status::invalid_argument(message)
                    }
                    ClueStoreError::Refused(
                        KeyUpdateError::Rollback { .. } | KeyUpdateError::Conflict { .. },
                    ) => Status::already_exists(message),
                    ClueStoreError::Refused(KeyUpdateError::DirectoryFull) => {
                        tracing::warn!(target: "lightwalletd::server", "The clue directory is full");
                        Status::failed_precondition(message)
                    }
                    ClueStoreError::SourceLimit => Status::resource_exhausted(message),
                    ClueStoreError::Cache(e) => cache_status(e),
                }
            })?;
        Ok(Response::new(proto::Empty {}))
    }

    pub(super) async fn omr_directory_info(
        &self,
        request: Request<proto::Empty>,
    ) -> Result<Response<proto::ClueDirectoryInfo>, Status> {
        self.omr_limit(&self.omr.directory_limiter, &request, 1)?;
        let directory = self
            .cache
            .clue_directory(self.omr.network)
            .map_err(cache_status)?;
        Ok(Response::new(proto::ClueDirectoryInfo {
            mode: DirectoryMode::Snapshot.to_wire(),
            epoch_id: directory.epoch_id.to_vec(),
            entry_count: directory.entries.len() as u32,
            max_entries: MAX_DIRECTORY_ENTRIES as u32,
        }))
    }

    pub(super) async fn omr_directory_snapshot(
        &self,
        request: Request<proto::Empty>,
    ) -> Result<Response<proto::ClueDirectorySnapshot>, Status> {
        self.omr_limit(
            &self.omr.directory_limiter,
            &request,
            DIRECTORY_SNAPSHOT_UNITS,
        )?;
        let directory = self
            .cache
            .clue_directory(self.omr.network)
            .map_err(cache_status)?;
        let entries = directory
            .entries
            .iter()
            .map(|e| proto::ClueKeyEntry {
                payment_pubkey: e.payment_pubkey.to_vec(),
                clue_public_key: e.clue_public_key.clone(),
                key_version: e.key_version,
                ownership_proof: e.ownership_proof.clone(),
            })
            .collect();
        Ok(Response::new(proto::ClueDirectorySnapshot {
            epoch_id: directory.epoch_id.to_vec(),
            entries,
        }))
    }
}

struct CachedWindow<V> {
    heights: (u32, u32),
    end_hash: BlockHash,
    messages: u32,
    value: Arc<V>,
    bytes: usize,
}

/// Values of recent windows within a byte budget, least recently used first.
struct WindowCache<V> {
    max_bytes: usize,
    entries: VecDeque<CachedWindow<V>>,
}

impl<V> WindowCache<V> {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            entries: VecDeque::new(),
        }
    }

    fn get(&mut self, window: &Segment, end_hash: &BlockHash) -> Option<Arc<V>> {
        let heights = (window.start_height, window.end_height);
        let messages = window.messages?;
        let at = self.entries.iter().position(|e| {
            e.heights == heights && e.end_hash == *end_hash && e.messages == messages
        })?;
        let entry = self.entries.remove(at)?;
        let value = Arc::clone(&entry.value);
        self.entries.push_back(entry);
        Some(value)
    }

    fn insert(&mut self, window: &Segment, end_hash: &BlockHash, value: &Arc<V>, bytes: usize) {
        let heights = (window.start_height, window.end_height);
        self.entries.retain(|e| e.heights != heights);
        let Some(messages) = window.messages else {
            return;
        };
        if bytes > self.max_bytes {
            return;
        }
        while self.entries.iter().map(|e| e.bytes).sum::<usize>() > self.max_bytes - bytes {
            self.entries.pop_front();
        }
        self.entries.push_back(CachedWindow {
            heights,
            end_hash: *end_hash,
            messages,
            value: Arc::clone(value),
            bytes,
        });
    }
}

/// Read an upload that the fuzzer made up. It is always refused, and frees
/// everything it had reserved.
#[cfg(fuzzing)]
pub(crate) fn fuzz_session_upload(chunks: Vec<Vec<u8>>) {
    static STATE: std::sync::LazyLock<(OmrState, tokio::runtime::Runtime)> =
        std::sync::LazyLock::new(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("build runtime");
            (OmrState::new(1, &Config::default()), runtime)
        });
    let (state, runtime) = &*STATE;
    let before = state.upload_bytes.available_permits();
    let peer = Ipv4Addr::LOCALHOST.into();
    let slot = LightWalletService::try_slot(&state.upload_slots, peer, 1).expect("free slot");
    let stream = tokio_stream::iter(chunks).map(|data| Ok(proto::OmrSessionKeyChunk { data }));
    let refused = runtime.block_on(state.read_upload(stream, slot)).err();
    assert_eq!(
        refused.map(|e| e.code()),
        Some(tonic::Code::InvalidArgument)
    );
    assert_eq!(state.upload_bytes.available_permits(), before);
    assert!(lock(&state.upload_slots).is_empty());
}

/// Look `start..=end` up in the plan of these counts. A window has a message
/// count that both rounds can handle.
#[cfg(fuzzing)]
pub(crate) fn fuzz_window(counts: &[RangeCount], start: u32, end: u32) {
    let Ok(Some(segment)) = find_segment(0, counts, start, end) else {
        return;
    };
    assert_eq!((segment.start_height, segment.end_height), (start, end));
    let messages = segment.messages.expect("closed ranges are counted") as usize;
    if segment.retrieval == Retrieval::Unifomr {
        let allowed =
            blackhawk_unifomr::MIN_WINDOW_MESSAGES as usize..=blackhawk_unifomr::MAX_OMR_MESSAGES;
        assert!(allowed.contains(&messages));
        assert!(end - start < MAX_WINDOW_BLOCKS);
    }
}

#[cfg(test)]
#[path = "omr_tests.rs"]
mod tests;
