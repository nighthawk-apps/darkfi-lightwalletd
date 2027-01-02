use super::*;
use darkfi_sdk::crypto::{DAO_CONTRACT_ID, MONEY_CONTRACT_ID};

/// Relay only transactions whose calls all go to the Money and DAO contracts.
///
/// darkfid runs halo2 keygen for a deployed contract while it holds its write
/// lock, so a single deployment can stall every other request for over a minute.
fn require_accepted_contracts(tx: Option<&darkfi::tx::Transaction>) -> Result<(), Status> {
    let Some(tx) = tx else {
        return Err(Status::invalid_argument("malformed transaction"));
    };
    let accepted = [*MONEY_CONTRACT_ID, *DAO_CONTRACT_ID];
    if tx.calls.is_empty()
        || tx
            .calls
            .iter()
            .any(|c| !accepted.contains(&c.data.contract_id))
    {
        tracing::warn!(
            target: "lightwalletd::server",
            calls = tx.calls.len(),
            "Rejecting a transaction that is not made of Money and DAO calls only"
        );
        return Err(Status::permission_denied(
            "contract not accepted by this gateway",
        ));
    }
    Ok(())
}

/// Reject clue or metadata indexes that sit past the compact output list.
fn reject_oob_compact_output_index(
    tx: Option<&darkfi::tx::Transaction>,
    primary_index: u32,
    primary_attached: bool,
    extra: &[proto::OutputOmrClue],
) -> Result<(), Status> {
    let Some(tx) = tx else {
        return Err(Status::invalid_argument("invalid output_index"));
    };
    let count = crate::block_processor::compact_output_count(tx)
        .map_err(|_| Status::invalid_argument("invalid output_index"))?;
    let oob = |idx: u32| (idx as usize) >= count;
    if primary_attached && oob(primary_index) {
        return Err(Status::invalid_argument("invalid output_index"));
    }
    if extra
        .iter()
        .any(|c| !c.omr_clue.is_empty() && oob(c.output_index))
    {
        return Err(Status::invalid_argument("invalid output_index"));
    }
    Ok(())
}

/// Hand a request to the UnifOMR module, or answer UNIMPLEMENTED in a build
/// without it.
macro_rules! omr {
    ($svc:ident . $method:ident ( $request:ident )) => {{
        $svc.metrics.record_request();
        #[cfg(feature = "unifomr")]
        {
            $svc.$method($request).await
        }
        #[cfg(not(feature = "unifomr"))]
        {
            let _ = $request;
            Err(Status::unimplemented(
                "this server was built without UnifOMR",
            ))
        }
    }};
}

#[tonic::async_trait]
impl DarkFiLightWallet for LightWalletService {
    type GetBlockRangeStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::CompactBlock, Status>>;

    type GetCompactOutputBodiesStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::CompactOutputBody, Status>>;

    /// Stream one compact output body per Money output in a padded range.
    async fn get_compact_output_bodies(
        &self,
        request: Request<proto::BlockRange>,
    ) -> Result<Response<Self::GetCompactOutputBodiesStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let range = request.into_inner();
        let (start, end) = self.output_bodies_range(range.start_height, range.end_height)?;
        let stream_guard = self.acquire_stream_guard(peer)?;
        let permit = self.acquire_block_range().await?;
        Ok(Response::new(spawn_output_bodies(
            Arc::clone(&self.cache),
            start,
            end,
            range.omit_omr_clues,
            permit,
            stream_guard,
        )))
    }

    type GetCompactOutputsByFuncStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::CompactOutputBody, Status>>;

    /// Money outputs of one function code, plus auth-token events with an empty note.
    async fn get_compact_outputs_by_func(
        &self,
        request: Request<proto::FuncBlockRange>,
    ) -> Result<Response<Self::GetCompactOutputsByFuncStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;
        let stream_guard = self.acquire_stream_guard(peer)?;
        let permit = self.acquire_block_range().await?;
        Ok(Response::new(spawn_outputs_by_func(
            Arc::clone(&self.cache),
            start,
            end,
            range.func_code,
            false,
            permit,
            stream_guard,
        )))
    }

    type GetCompactDaoCallsStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::CompactDaoCall, Status>>;

    /// DAO mint, propose, vote, exec, and auth-transfer records. Proofs are omitted.
    async fn get_compact_dao_calls(
        &self,
        request: Request<proto::BlockRange>,
    ) -> Result<Response<Self::GetCompactDaoCallsStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;
        let stream_guard = self.acquire_stream_guard(peer)?;
        let permit = self.acquire_block_range().await?;
        Ok(Response::new(spawn_dao_calls(
            Arc::clone(&self.cache),
            start,
            end,
            permit,
            stream_guard,
        )))
    }

    /// Stream compact blocks in a height range.
    async fn get_block_range(
        &self,
        request: Request<proto::BlockRange>,
    ) -> Result<Response<Self::GetBlockRangeStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let range = request.into_inner();
        let (start, end) = resolve_block_range(&self.cache, range.start_height, range.end_height)?;

        let stream_guard = self.acquire_stream_guard(peer)?;
        let permit = self.acquire_block_range().await?;
        Ok(Response::new(spawn_compact_range(
            Arc::clone(&self.cache),
            start,
            end,
            permit,
            stream_guard,
            CompactBlock::to_proto,
        )))
    }

    /// Get a single compact block by height.
    async fn get_block(
        &self,
        request: Request<proto::BlockHeight>,
    ) -> Result<Response<proto::CompactBlock>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let height = request.into_inner().height;

        match self.cache.get_compact_block(height) {
            Ok(Some(block)) => Ok(Response::new(block.to_proto())),
            Ok(None) => Err(Status::not_found(format!(
                "Block not found at height {height}"
            ))),
            Err(e) => Err(cache_status(e)),
        }
    }

    type GetCompactBlocksAtHeightsStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::CompactBlock, Status>>;

    /// Stream compact blocks at specific heights (sparse fetch).
    ///
    /// Rejects empty lists and lists over [`MAX_SPARSE_HEIGHTS`]. Server
    /// sorts/dedups. Returns NOT_FOUND if any requested height is missing
    /// so tip advance stays correct.
    async fn get_compact_blocks_at_heights(
        &self,
        request: Request<proto::HeightList>,
    ) -> Result<Response<Self::GetCompactBlocksAtHeightsStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let mut heights = request.into_inner().heights;
        if heights.is_empty() {
            return Err(Status::invalid_argument(
                "HeightList.heights must not be empty",
            ));
        }
        if heights.len() > MAX_SPARSE_HEIGHTS {
            return Err(Status::invalid_argument(format!(
                "Too many heights: {} requested, max is {MAX_SPARSE_HEIGHTS}",
                heights.len()
            )));
        }

        heights.sort_unstable();
        heights.dedup();

        // Acquire a global stream slot and block-range permit before running
        // blocking sled reads, and hold both until streaming completes.
        let stream_guard = self.acquire_stream_guard(peer)?;
        let permit = self.acquire_block_range().await?;
        let cache = Arc::clone(&self.cache);
        #[allow(clippy::result_large_err)]
        let blocks = tokio::task::spawn_blocking(move || {
            let mut blocks = Vec::with_capacity(heights.len());
            for &h in &heights {
                match cache.get_compact_block(h) {
                    Ok(Some(block)) => blocks.push(block),
                    Ok(None) => {
                        return Err(Status::not_found(format!("Block not found at height {h}")));
                    }
                    Err(e) => return Err(cache_status(e)),
                }
            }
            for w in blocks.windows(2) {
                check_adjacent_pair(&w[0], &w[1])?;
            }
            Ok::<Vec<CompactBlock>, Status>(blocks)
        })
        .await
        .map_err(|e| Status::internal(format!("block fetch worker join error: {e}")))??;

        let (tx, rx) = tokio::sync::mpsc::channel(128);

        tokio::spawn(async move {
            let _permit = permit;
            let _stream_guard = stream_guard;
            for block in blocks {
                if tx.is_closed() {
                    return;
                }
                if !send_stream(&tx, Ok(block.to_proto())).await {
                    break;
                }
            }
        });

        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    /// Get the current chain tip.
    async fn get_chain_tip(
        &self,
        request: Request<proto::Empty>,
    ) -> Result<Response<proto::ChainTip>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        for attempt in 0..2 {
            match self.cache.get_tip() {
                Ok(Some((height, hash))) => {
                    let block = self.cache.get_compact_block(height).map_err(cache_status)?;
                    if let Some(ref b) = block {
                        if b.hash != hash {
                            if attempt == 0 {
                                continue;
                            }
                            return Err(Status::aborted("concurrent chain tip update"));
                        }
                    } else if attempt == 0 {
                        continue;
                    } else {
                        return Err(Status::aborted("concurrent chain tip update"));
                    }
                    let timestamp = block.as_ref().map(|b| b.timestamp).unwrap_or(0);
                    let prev_hash = block.map(|b| b.prev_hash.to_vec()).unwrap_or_default();

                    let block_target = self.block_target_for_tip(height, hash).await;

                    return Ok(Response::new(proto::ChainTip {
                        height,
                        hash: hash.to_vec(),
                        timestamp,
                        block_target,
                        prev_hash,
                    }));
                }
                Ok(None) => return Err(Status::unavailable("No blocks cached yet")),
                Err(e) => return Err(cache_status(e)),
            }
        }
        Err(Status::aborted("concurrent chain tip update"))
    }

    type SubscribeBlocksStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::ChainTip, Status>>;

    /// Stream [`proto::ChainTip`] when the poller watch fires.
    ///
    /// A slow client is not disconnected. If the one-slot buffer is full the
    /// notice is skipped; the next tip the client reads covers the gap.
    async fn subscribe_blocks(
        &self,
        request: Request<proto::Empty>,
    ) -> Result<Response<Self::SubscribeBlocksStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let peer_slot = Self::try_slot(&self.subscribe_slots, peer, 8).map_err(|_| {
            Status::resource_exhausted("too many SubscribeBlocks streams from peer")
        })?;
        let permit = Arc::clone(&self.subscribe_permits)
            .try_acquire_owned()
            .map_err(|_| {
                Status::resource_exhausted("too many active SubscribeBlocks streams; retry later")
            })?;
        let stream_guard = self.acquire_stream_guard(peer)?;
        let cache = Arc::clone(&self.cache);
        let rpc = Arc::clone(&self.rpc_client);
        let tip_facts = Arc::clone(&self.tip_facts);
        let tip_fact_fetch = Arc::clone(&self.tip_fact_fetch);
        let mut tip_rx = self.tip_notify.clone();
        let notice = Arc::clone(&self.tip_notice);
        let (tx, rx) = tokio::sync::mpsc::channel(SUBSCRIBE_TIP_BUFFER);

        tokio::spawn(async move {
            let _peer_slot = peer_slot;
            let _permit = permit;
            let _stream_guard = stream_guard;
            loop {
                tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    changed = tip_rx.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                }
                // Wakeup only. The payload is the cache tip, so a rewind is visible.
                let _watched = *tip_rx.borrow_and_update();

                let Some((height, hash)) = cache.get_tip().unwrap_or(None) else {
                    notice.notify_one();
                    continue;
                };
                let block = match cache.get_compact_block(height) {
                    Ok(Some(b)) if b.hash == hash => b,
                    Ok(Some(_)) | Ok(None) => {
                        tracing::warn!(
                            target: "lightwalletd::server",
                            "SubscribeBlocks skipped torn or missing tip block"
                        );
                        notice.notify_one();
                        continue;
                    }
                    Err(e) => {
                        tracing::error!(
                            target: "lightwalletd::server",
                            "SubscribeBlocks cache error: {e}"
                        );
                        notice.notify_one();
                        continue;
                    }
                };
                let block_target = block_target_from(
                    &tip_facts,
                    &cache,
                    &tip_fact_fetch,
                    &rpc,
                    height,
                    hash,
                    Duration::from_millis(200),
                )
                .await;
                let chain_tip = proto::ChainTip {
                    height,
                    hash: hash.to_vec(),
                    timestamp: block.timestamp,
                    block_target,
                    prev_hash: block.prev_hash.to_vec(),
                };
                match tx.try_send(Ok(chain_tip)) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        tracing::debug!(
                            target: "lightwalletd::server",
                            "SubscribeBlocks client is behind; skipping this tip notice"
                        );
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
                }
                notice.notify_one();
            }
        });

        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    /// Get a full transaction by hash. `NOT_FOUND` only when darkfid says it is
    /// neither pending nor confirmed, and this server did not see it accepted
    /// in the last half hour. Any doubt is `UNAVAILABLE`.
    async fn get_transaction(
        &self,
        request: Request<proto::TxHash>,
    ) -> Result<Response<proto::RawTransaction>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let hash = request.into_inner().hash;
        let hash: [u8; 32] = hash.as_slice().try_into().map_err(|_| {
            Status::invalid_argument(format!(
                "transaction hash must be 32 bytes, got {}",
                hash.len()
            ))
        })?;
        let hash_hex = hex::encode(hash);

        let found = |data| {
            Ok(Response::new(proto::RawTransaction {
                data,
                ..Default::default()
            }))
        };
        match self.rpc_client.get_tx(&hash_hex).await {
            Ok(tx_bytes) => return found(tx_bytes),
            Err(crate::error::LightWalletError::TxNotFound(_)) => {}
            Err(_) => return Err(backend_unavailable()),
        }
        // Wallets take NOT_FOUND as a sign that the transaction is gone, so it
        // needs darkfid to say so, and no sign that a proposal may hold it.
        let was_sent = self.was_sent(&hash);
        match self.lookup_tx(&hash_hex).await {
            Ok(TxLookup::OnChain(tx_bytes)) => found(tx_bytes),
            Ok(TxLookup::Pending) => match self.sent_tx_bytes(&hash) {
                Some(tx_bytes) => found(tx_bytes),
                None => Err(Status::unavailable(
                    "transaction is pending; its bytes are not available here",
                )),
            },
            Ok(TxLookup::Absent) if !was_sent => Err(Status::not_found("transaction not found")),
            Ok(TxLookup::Absent) | Err(_) => Err(backend_unavailable()),
        }
    }

    /// Submit a signed transaction.
    ///
    /// SECURITY: Error messages are sanitized to prevent leaking darkfid
    /// internal state (RPC errors, stack traces, contract names) to the
    /// wallet client.
    async fn send_transaction(
        &self,
        request: Request<proto::RawTransaction>,
    ) -> Result<Response<proto::SendResponse>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        // Exact canonical peer IP for the first-sender binding
        // (rate limiting above uses `/64`-grouped `peer_rate_ip`).
        let peer = self.peer_ip(&request);
        let mut req = request.into_inner();
        let extra_clue_bytes: usize = req.extra_omr_clues.iter().map(|c| c.omr_clue.len()).sum();
        let in_flight_bytes = req
            .data
            .len()
            .saturating_add(req.omr_clue.len())
            .saturating_add(req.omr_metadata_enc.len())
            .saturating_add(extra_clue_bytes);
        if req.extra_omr_clues.len() > MAX_EXTRA_OMR_CLUES {
            return Err(Status::invalid_argument(format!(
                "extra_omr_clues length {} exceeds limit {}",
                req.extra_omr_clues.len(),
                MAX_EXTRA_OMR_CLUES
            )));
        }
        if req.omr_clue_output_index == u32::MAX
            && (!req.omr_clue.is_empty() || !req.omr_metadata_enc.is_empty())
        {
            return Err(Status::invalid_argument("invalid output_index"));
        }
        if req
            .extra_omr_clues
            .iter()
            .any(|c| c.output_index == u32::MAX)
        {
            return Err(Status::invalid_argument("invalid output_index"));
        }
        let needs_output_index = !req.omr_clue.is_empty()
            || !req.omr_metadata_enc.is_empty()
            || req.extra_omr_clues.iter().any(|c| !c.omr_clue.is_empty());
        let tx_data = std::mem::take(&mut req.data);
        let mut omr_clue = std::mem::take(&mut req.omr_clue);
        let mut metadata_enc = std::mem::take(&mut req.omr_metadata_enc);

        if tx_data.is_empty() {
            return Err(Status::invalid_argument("transaction data cannot be empty"));
        }
        if tx_data.len() > self.max_tx_bytes {
            return Err(Status::invalid_argument(format!(
                "transaction size {} exceeds limit {}",
                tx_data.len(),
                self.max_tx_bytes
            )));
        }
        // Reserve global in-flight payload bytes across deserialize, OMR clue
        // validation, broadcast_tx, and mempool confirm (RAII released on drop).
        let _sendtx_guard = self.acquire_sendtx_budget(in_flight_bytes)?;

        // Pre-compute tx hash so we can index OMR clues & metadata before the block lands.
        let deserialized_tx = darkfi_serial::deserialize::<darkfi::tx::Transaction>(&tx_data).ok();
        require_accepted_contracts(deserialized_tx.as_ref())?;
        if needs_output_index {
            reject_oob_compact_output_index(
                deserialized_tx.as_ref(),
                req.omr_clue_output_index,
                !omr_clue.is_empty() || !metadata_enc.is_empty(),
                &req.extra_omr_clues,
            )?;
        }
        let tx_hash_for_clue = deserialized_tx.as_ref().map(|tx| *tx.hash().inner());

        // Validate primary clue, extra clues (even if primary is empty), and metadata up front.
        let primary_clue_present = !omr_clue.is_empty();
        if primary_clue_present {
            // S12: a clue that does not parse is never stored.
            if let Err(e) = Self::validate_omr_clue(&omr_clue) {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "Rejecting OMR clue on SendTransaction: {e}"
                );
                omr_clue.clear();
            }
        }

        let mut pending_extra_clues: Vec<(u32, Vec<u8>)> = Vec::new();
        for extra in &req.extra_omr_clues {
            if extra.omr_clue.is_empty() {
                continue;
            }
            if let Err(e) = Self::validate_omr_clue(&extra.omr_clue) {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "Rejecting extra OMR clue on SendTransaction: {e}"
                );
                continue;
            }
            pending_extra_clues.push((extra.output_index, extra.omr_clue.clone()));
        }

        let mut pending_metadata_enc = if metadata_enc.len() > MAX_OMR_METADATA_ENC_BYTES {
            tracing::warn!(
                target: "lightwalletd::server",
                "Rejecting omr_metadata_enc: {} bytes (max {MAX_OMR_METADATA_ENC_BYTES})",
                metadata_enc.len()
            );
            Vec::new()
        } else {
            std::mem::take(&mut metadata_enc)
        };

        // S22: surface whether the attached clue was accepted (tx may still succeed).
        let mut clue_accepted = false;
        let mut added_clue_indices: Vec<u32> = Vec::new();
        let mut stored_metadata_pre_broadcast = false;

        // Anyone can resend a transaction they saw. Only its first sender may
        // attach data to it.
        let attempt = tx_hash_for_clue.and_then(|hash| self.claim_send_peer(hash, peer));
        let resent_by_other = tx_hash_for_clue.is_some() && attempt.is_none();

        if let Some(hash) = tx_hash_for_clue
            && !resent_by_other
        {
            // Stored before broadcast: the tx can be mined (and the block
            // indexed) before broadcast_tx returns.
            // A resend finds its own clue already stored. That counts as accepted.
            let already_stored = |idx, clue: &[u8]| {
                self.cache
                    .omr_clue_hint_is(&hash, idx, clue)
                    .unwrap_or(false)
            };
            if !omr_clue.is_empty() {
                let idx = req.omr_clue_output_index;
                let clue = std::mem::take(&mut omr_clue);
                if already_stored(idx, &clue) {
                    clue_accepted = true;
                } else if self.store_send_clue_hint(&hash, clue, idx) {
                    clue_accepted = true;
                    added_clue_indices.push(idx);
                }
            }
            for (idx, clue) in std::mem::take(&mut pending_extra_clues) {
                let stored = already_stored(idx, &clue)
                    || self.store_send_clue_hint(&hash, clue, idx) && {
                        added_clue_indices.push(idx);
                        true
                    };
                if stored && !primary_clue_present {
                    clue_accepted = true;
                }
            }
            if !pending_metadata_enc.is_empty() {
                stored_metadata_pre_broadcast = self.store_send_metadata_enc(
                    &hash,
                    std::mem::take(&mut pending_metadata_enc),
                    req.omr_clue_output_index,
                );
            }
        }

        let broadcast_timeout = self.rpc_client.timeout();
        let answer =
            tokio::time::timeout(broadcast_timeout, self.rpc_client.broadcast_tx(&tx_data)).await;
        let (tx_hash, followup) = match answer {
            Ok(Ok(tx_hash)) => {
                let followup = match self.confirm_tx_in_mempool_or_chain(&tx_hash).await {
                    Ok(true) => PreBroadcastFollowup::Confirmed,
                    Ok(false) => PreBroadcastFollowup::NotConfirmed,
                    Err(e) if e.is_connection() => PreBroadcastFollowup::ConfirmConnectionError,
                    Err(_) => PreBroadcastFollowup::ConfirmIndeterminate,
                };
                (tx_hash, followup)
            }
            Ok(Err(e)) => {
                use crate::error::LightWalletError;
                tracing::error!(
                    target: "lightwalletd::server",
                    "Transaction broadcast failed: {e}"
                );
                match (e, tx_hash_for_clue) {
                    (LightWalletError::RpcError(_), Some(hash)) => (
                        hex::encode(hash),
                        self.followup_broadcast_error(&hash).await,
                    ),
                    // Never sent, or not a transaction darkfid can parse either.
                    (LightWalletError::ConnectFailed(_) | LightWalletError::RpcError(_), _) => {
                        (String::new(), PreBroadcastFollowup::BroadcastFailed)
                    }
                    // A lost or unreadable answer may follow darkfid accepting it.
                    _ => (String::new(), PreBroadcastFollowup::BroadcastIndeterminate),
                }
            }
            Err(_elapsed) => {
                let secs = broadcast_timeout.as_secs();
                tracing::error!(
                    target: "lightwalletd::server",
                    "Transaction broadcast timed out after {secs} seconds"
                );
                // darkfid may have it, so a refused resend is not "failed".
                if !resent_by_other && let Some(hash) = tx_hash_for_clue {
                    self.remember_sent_tx(hash, tx_data);
                }
                return Err(Status::deadline_exceeded(format!(
                    "Transaction broadcast timeout after {secs}s"
                )));
            }
        };

        if drop_pre_broadcast_rows(followup)
            && let Some(attempt) = attempt
        {
            self.drop_refused_send(attempt, added_clue_indices, stored_metadata_pre_broadcast);
        }
        if followup == PreBroadcastFollowup::BroadcastFailed {
            return Ok(Response::new(proto::SendResponse {
                tx_hash: Vec::new(),
                error: "Transaction broadcast failed".to_string(),
                clue_accepted: false,
            }));
        }
        if followup == PreBroadcastFollowup::BroadcastIndeterminate {
            // An answer would read as a rejection, and the wallet would
            // spend the same coins again. The same goes for a refused resend.
            if !resent_by_other && let Some(hash) = tx_hash_for_clue {
                self.remember_sent_tx(hash, tx_data);
            }
            return Err(backend_unavailable());
        }

        // From here on darkfid has accepted the transaction.
        let tx_hash_bytes = hex::decode(&tx_hash).unwrap_or_else(|_| {
            tracing::warn!(
                target: "lightwalletd::server",
                "Darkfid returned non-hex tx_hash: redacted (len={})",
                tx_hash.len()
            );
            Vec::new()
        });
        let hash = tx_hash_for_clue.or_else(|| <[u8; 32]>::try_from(tx_hash_bytes.as_slice()).ok());

        // Remember the raw tx so GetTransaction can serve it while it is pending,
        // and does not call it gone while an unconfirmed proposal holds it.
        if let Some(hash) = hash
            && !(resent_by_other && self.was_sent(&hash))
        {
            self.remember_sent_tx(hash, tx_data);
        }

        // S12: remember which peer submitted this tx, so that nobody else can
        // attach clues by sending it again.
        if let Some(hash) = hash
            && !resent_by_other
        {
            self.remember_send_peer(hash, peer);
        }

        // Store any validated clues / metadata whose tx hash only darkfid could tell us
        // (already taken above if `tx_hash_for_clue` was `Some`, so never stored twice).
        if let Some(hash) = hash
            && !resent_by_other
            && self.send_peer_matches(&hash, peer)
        {
            if !omr_clue.is_empty() {
                clue_accepted =
                    self.store_send_clue_hint(&hash, omr_clue, req.omr_clue_output_index);
            }
            for (idx, clue) in pending_extra_clues {
                if self.store_send_clue_hint(&hash, clue, idx) && !primary_clue_present {
                    clue_accepted = true;
                }
            }
            if !pending_metadata_enc.is_empty() {
                let _ = self.store_send_metadata_enc(
                    &hash,
                    pending_metadata_enc,
                    req.omr_clue_output_index,
                );
            }
        }

        if followup != PreBroadcastFollowup::Confirmed {
            // It cannot be found just now. A proposal may have taken it.
            return Err(backend_unavailable());
        }
        Ok(Response::new(proto::SendResponse {
            tx_hash: tx_hash_bytes,
            error: String::new(),
            clue_accepted,
        }))
    }

    type GetNoteCommitmentsStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::NoteCommitmentUpdate, Status>>;

    /// Get note commitments for a block range.
    async fn get_note_commitments(
        &self,
        request: Request<proto::BlockRange>,
    ) -> Result<Response<Self::GetNoteCommitmentsStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;

        let stream_guard = self.acquire_stream_guard(peer)?;
        let permit = self.acquire_block_range().await?;
        Ok(Response::new(spawn_compact_range(
            Arc::clone(&self.cache),
            start,
            end,
            permit,
            stream_guard,
            |block| proto::NoteCommitmentUpdate {
                height: block.height,
                coins: block
                    .txs
                    .iter()
                    .flat_map(|tx| tx.outputs.iter().map(|o| o.coin.to_vec()))
                    .collect(),
            },
        )))
    }

    type GetNullifiersStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::NullifierUpdate, Status>>;

    /// Get nullifiers for a block range.
    async fn get_nullifiers(
        &self,
        request: Request<proto::BlockRange>,
    ) -> Result<Response<Self::GetNullifiersStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;

        let stream_guard = self.acquire_stream_guard(peer)?;
        let permit = self.acquire_block_range().await?;
        Ok(Response::new(spawn_compact_range(
            Arc::clone(&self.cache),
            start,
            end,
            permit,
            stream_guard,
            |block| proto::NullifierUpdate {
                height: block.height,
                nullifiers: block
                    .txs
                    .iter()
                    .flat_map(|tx| tx.nullifiers.iter().map(|n| n.to_vec()))
                    .collect(),
            },
        )))
    }

    /// Merkle tree at the tip or a retained snapshot.
    ///
    /// Other heights are `FAILED_PRECONDITION`. The status text includes the
    /// greatest stored snapshot `<=` the request.
    async fn get_tree_state(
        &self,
        request: Request<proto::BlockHeight>,
    ) -> Result<Response<proto::TreeState>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let height = request.into_inner().height;
        let tip = self
            .cache
            .get_tip()
            .map_err(cache_status)?
            .map(|(h, _)| h)
            .unwrap_or(0);

        if height == tip {
            return match self.cache.get_tip_tree_state().map_err(cache_status)? {
                Some((tree_height, tree_data)) if tree_height == tip => {
                    let block_hash = block_hash_vec(&self.cache, tree_height);
                    Ok(Response::new(persisted_tree_state(
                        tree_height,
                        tree_data,
                        block_hash,
                    )))
                }
                Some((tree_height, _)) => Err(Status::failed_precondition(format!(
                    "Tip Merkle tree height {tree_height} does not match tip {tip}; resync required"
                ))),
                None => {
                    if tip == 0 {
                        // Nothing indexed yet: match Cache::empty_tip_tree() sentinel leaf.
                        let tree = Cache::empty_tip_tree();
                        let tree_data = darkfi_serial::serialize(&tree);
                        let state_root = blake3::hash(&tree_data).as_bytes().to_vec();
                        Ok(Response::new(proto::TreeState {
                            height: 0,
                            tree_data,
                            block_hash: vec![],
                            state_root,
                            is_checkpoint: false,
                        }))
                    } else {
                        Err(Status::not_found(
                            "Tip Merkle tree not available yet; wait for chain poller to index blocks",
                        ))
                    }
                }
            };
        }

        if let Some(tree_data) = self.cache.merkle_snapshot(height).map_err(cache_status)? {
            let block_hash = block_hash_vec(&self.cache, height);
            return Ok(Response::new(persisted_tree_state(
                height, tree_data, block_hash,
            )));
        }

        let lower = self
            .cache
            .greatest_snapshot_at_or_below(height)
            .map_err(cache_status)?
            .map(|(h, _)| h);
        Err(snapshot_miss_status(height, tip, lower))
    }

    type GetCheckpointSnapshotStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::CheckpointSnapshot, Status>>;

    /// Stream a retained snapshot in 1 MiB `tree_data` chunks.
    ///
    /// `preferred_height == 0` is the latest snapshot. Otherwise the greatest
    /// snapshot at or below that height. `NOT_FOUND` when none exist.
    async fn get_checkpoint_snapshot(
        &self,
        request: Request<proto::CheckpointRequest>,
    ) -> Result<Response<Self::GetCheckpointSnapshotStream>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let peer = self.peer_rate_ip(&request);
        let preferred = request.into_inner().preferred_height;
        let stream_guard = self.acquire_stream_guard(peer)?;
        let permit = self.acquire_block_range().await?;
        let found = if preferred == 0 {
            self.cache.latest_snapshot().map_err(cache_status)?
        } else {
            self.cache
                .greatest_snapshot_at_or_below(preferred)
                .map_err(cache_status)?
        };
        let Some((tree_height, tree_data)) = found else {
            return Err(Status::not_found(
                "no checkpoint snapshot at or below the requested height",
            ));
        };

        let block_hash = block_hash_vec(&self.cache, tree_height);
        // CompactBlock does not store the header money-tree root. state_root
        // stays blake3(tree_data); see the snapshot unit test.
        let state_root = blake3::hash(&tree_data).as_bytes().to_vec();
        let snapshot_hash = snapshot_integrity_hash(tree_height, &tree_data, &[]).to_vec();
        let (tx, rx) = tokio::sync::mpsc::channel(16);

        tokio::spawn(async move {
            let _permit = permit;
            let _stream_guard = stream_guard;
            const CHUNK_SIZE: usize = 1024 * 1024;
            let total_chunks = if tree_data.is_empty() {
                1
            } else {
                tree_data.len().div_ceil(CHUNK_SIZE)
            };

            for i in 0..total_chunks {
                if tx.is_closed() {
                    break;
                }
                let start = i * CHUNK_SIZE;
                let end = std::cmp::min(start + CHUNK_SIZE, tree_data.len());
                let chunk_data = if tree_data.is_empty() {
                    vec![]
                } else {
                    tree_data[start..end].to_vec()
                };
                let snapshot = proto::CheckpointSnapshot {
                    height: tree_height,
                    block_hash: block_hash.clone(),
                    state_root: state_root.clone(),
                    tree_data: chunk_data,
                    nullifier_index: vec![],
                    scan_cursor: tree_height,
                    snapshot_hash: snapshot_hash.clone(),
                };
                if !send_stream(&tx, Ok(snapshot)).await {
                    break;
                }
            }
        });

        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    /// Lookup zkas bincodes for a contract.
    async fn lookup_zkas(
        &self,
        request: Request<proto::ContractId>,
    ) -> Result<Response<proto::ZkasResponse>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let contract_id = request.into_inner().id;
        if contract_id.is_empty()
            || contract_id.len() > MAX_CONTRACT_ID_CHARS
            || !contract_id.is_ascii()
            || contract_id
                .bytes()
                .any(|b| b <= b' ' || b == b'\\' || b == b'"' || b == 0x7f)
        {
            return Err(Status::invalid_argument("invalid contract id"));
        }

        match self.rpc_client.lookup_zkas(&contract_id).await {
            Ok(bincodes) => {
                let proto_bincodes: Vec<proto::ZkasBincode> = bincodes
                    .into_iter()
                    .map(|(ns, bc)| proto::ZkasBincode {
                        namespace: ns,
                        bincode: bc,
                    })
                    .collect();
                Ok(Response::new(proto::ZkasResponse {
                    bincodes: proto_bincodes,
                }))
            }
            Err(e) if e.is_connection() => Err(backend_unavailable()),
            Err(e) if e.is_not_found() => Err(Status::not_found("contract not found")),
            Err(_) => Err(Status::internal("zkas lookup failed")),
        }
    }

    /// Get server metadata.
    async fn get_light_info(
        &self,
        request: Request<proto::Empty>,
    ) -> Result<Response<proto::LightInfo>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        let (height, hash) = self
            .cache
            .get_tip()
            .map_err(cache_status)?
            .unwrap_or((0, [0u8; 32]));

        // darkfid RPC can stall during heavy sync; never block LightInfo forever.
        // Both values are cached until the tip height or hash changes.
        let block_target = self.block_target_for_tip(height, hash).await;
        let difficulty = self.difficulty_for_tip(height, hash).await;

        Ok(Response::new(proto::LightInfo {
            version: self.version.clone(),
            chain_name: self.chain_name.clone(),
            block_height: height,
            block_target,
            difficulty,
            omr_supported: cfg!(feature = "unifomr"),
            best_block_hash: hash.to_vec(),
            backend_version: format!(
                "lightwalletd {} ({})",
                env!("CARGO_PKG_VERSION"),
                option_env!("GIT_HASH").unwrap_or("unknown")
            ),
            proto_version: LIGHTWALLET_PROTO_VERSION.to_string(),
            tip_fetched_unix: self.cache.tip_fetched_unix().map_err(cache_status)?,
            dao_vote_commitments: true,
        }))
    }

    /// Get OMR capabilities.
    ///
    /// The default server build reports UnifOMR disabled. Wallets then use
    /// padded trial decryption. `unifomr` is the only build that advertises
    /// the experimental scheme.
    async fn get_omr_capabilities(
        &self,
        request: Request<proto::Empty>,
    ) -> Result<Response<proto::OmrCapabilities>, Status> {
        self.metrics.record_request();
        self.check_rpc_rate_limit(&request)?;
        #[cfg(feature = "unifomr")]
        {
            Ok(Response::new(proto::OmrCapabilities {
                enabled: true,
                scheme: crate::unifomr::UNIFOMR_SCHEME_NAME.to_string(),
            }))
        }
        #[cfg(not(feature = "unifomr"))]
        {
            Ok(Response::new(proto::OmrCapabilities {
                enabled: false,
                scheme: String::new(),
            }))
        }
    }

    /// Published message counts of closed 1,024-block ranges.
    async fn get_omr_range_counts(
        &self,
        request: Request<proto::OmrRangeCountsRequest>,
    ) -> Result<Response<proto::OmrRangeCounts>, Status> {
        omr!(self.omr_range_counts(request))
    }

    /// Store the uploaded detection and evaluation keys under a new handle.
    async fn register_omr_session(
        &self,
        request: Request<tonic::Streaming<proto::OmrSessionKeyChunk>>,
    ) -> Result<Response<proto::OmrSessionHandle>, Status> {
        omr!(self.omr_register_session(request))
    }

    /// Round 1: the encrypted digest of one published window.
    async fn get_omr_digest(
        &self,
        request: Request<proto::OmrDigestRequest>,
    ) -> Result<Response<proto::OmrDigestResponse>, Status> {
        omr!(self.omr_digest(request))
    }

    /// Round 2: 24 bucket ciphertexts, whatever the request selects.
    async fn fetch_compact_pir(
        &self,
        request: Request<proto::CompactPirRequest>,
    ) -> Result<Response<proto::CompactPirResponse>, Status> {
        omr!(self.omr_fetch_pir(request))
    }

    /// Publish a recipient-signed clue public key in the directory.
    async fn register_clue_public_key(
        &self,
        request: Request<proto::CluePublicKeyRegistration>,
    ) -> Result<Response<proto::Empty>, Status> {
        omr!(self.omr_register_clue_key(request))
    }

    /// How to read the clue-key directory, and its current content hash.
    async fn get_clue_directory_info(
        &self,
        request: Request<proto::Empty>,
    ) -> Result<Response<proto::ClueDirectoryInfo>, Status> {
        omr!(self.omr_directory_info(request))
    }

    /// The whole clue-key directory.
    async fn get_clue_directory_snapshot(
        &self,
        request: Request<proto::Empty>,
    ) -> Result<Response<proto::ClueDirectorySnapshot>, Status> {
        omr!(self.omr_directory_snapshot(request))
    }
}

impl LightWalletService {
    /// A padded bucket, or a run of blocks that the published UnifOMR counts
    /// leave to a full download.
    #[allow(clippy::result_large_err)]
    fn output_bodies_range(&self, start: u32, end: u32) -> Result<(u32, u32), Status> {
        let padded = require_padded_block_range(&self.cache, start, end);
        #[cfg(feature = "unifomr")]
        if padded.is_err()
            && super::omr::is_published_full_segment(&self.omr, &self.cache, start, end)
        {
            return Ok((start, end));
        }
        padded
    }
}
