use super::*;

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
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;
        let stream_guard = self.acquire_stream_guard()?;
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
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;
        let stream_guard = self.acquire_stream_guard()?;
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
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;
        let stream_guard = self.acquire_stream_guard()?;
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
        let range = request.into_inner();
        let (start, end) = resolve_block_range(&self.cache, range.start_height, range.end_height)?;

        let stream_guard = self.acquire_stream_guard()?;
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
        let stream_guard = self.acquire_stream_guard()?;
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
        let peer_slot = Self::try_slot(&self.subscribe_slots, self.peer_rate_ip(&request), 8)
            .map_err(|_| {
                Status::resource_exhausted("too many SubscribeBlocks streams from peer")
            })?;
        let permit = Arc::clone(&self.subscribe_permits)
            .try_acquire_owned()
            .map_err(|_| {
                Status::resource_exhausted("too many active SubscribeBlocks streams; retry later")
            })?;
        let stream_guard = self.acquire_stream_guard()?;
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
        let sent_here = self.cached_mempool_tx(&hash);
        match self.lookup_tx(&hash_hex).await {
            Ok(TxLookup::OnChain(tx_bytes)) => found(tx_bytes),
            Ok(TxLookup::Pending) => match sent_here {
                Some(tx_bytes) => found(tx_bytes),
                None => Err(Status::unavailable(
                    "transaction is pending; its bytes are not available here",
                )),
            },
            Ok(TxLookup::Absent) if sent_here.is_none() => {
                Err(Status::not_found("transaction not found"))
            }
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
        // Exact canonical peer IP for SendTransaction↔RegisterOmrClue binding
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
            && (!req.omr_clue.is_empty()
                || !req.omr_metadata_enc.is_empty()
                || req.data.starts_with(crate::omr_envelope::OMR_ENVELOPE_TAG))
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
        let (tx_data, mut omr_clue, mut metadata_enc) =
            if req.data.starts_with(crate::omr_envelope::OMR_ENVELOPE_TAG) {
                let env = crate::omr_envelope::parse_envelope(&req.data).ok_or_else(|| {
                    Status::invalid_argument("malformed OMR envelope on SendTransaction")
                })?;
                let clue = if req.omr_clue.is_empty() && !env.fhe_clue.is_empty() {
                    env.fhe_clue.to_vec()
                } else {
                    std::mem::take(&mut req.omr_clue)
                };
                let memo = if req.omr_metadata_enc.is_empty() && !env.omr_memo.is_empty() {
                    env.omr_memo.to_vec()
                } else {
                    std::mem::take(&mut req.omr_metadata_enc)
                };
                (env.raw_tx.to_vec(), clue, memo)
            } else {
                (
                    std::mem::take(&mut req.data),
                    std::mem::take(&mut req.omr_clue),
                    std::mem::take(&mut req.omr_metadata_enc),
                )
            };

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
        let tx_hash_for_clue = darkfi_serial::deserialize::<darkfi::tx::Transaction>(&tx_data)
            .ok()
            .map(|tx| *tx.hash().inner());

        // Validate primary clue, extra clues (even if primary is empty), and metadata up front.
        let primary_clue_present = !omr_clue.is_empty();
        if primary_clue_present {
            // S12: validate on SendTransaction the same as RegisterOmrClue.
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
        // attach data to it, as in RegisterOmrClue.
        let resent_by_other_before =
            tx_hash_for_clue.is_some_and(|hash| self.sent_by_other_peer(&hash, peer));

        if let Some(hash) = tx_hash_for_clue
            && !resent_by_other_before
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

        let cleanup_pre_broadcast = |hash: &[u8; 32]| {
            if !added_clue_indices.is_empty()
                && let Err(e) = self
                    .cache
                    .remove_omr_clue_hint_indices(hash, &added_clue_indices)
            {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "Failed to drop OMR clue hint for rejected tx: {e}"
                );
            }
            if stored_metadata_pre_broadcast
                && let Err(e) = self.cache.remove_omr_metadata_enc(hash)
            {
                tracing::warn!(
                    target: "lightwalletd::server",
                    "Failed to drop OMR metadata_enc for rejected tx: {e}"
                );
            }
        };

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
                if (resent_by_other_before
                    || tx_hash_for_clue.is_some_and(|hash| self.sent_by_other_peer(&hash, peer)))
                    && let Some(hash) = tx_hash_for_clue
                {
                    cleanup_pre_broadcast(&hash);
                }
                return Err(Status::deadline_exceeded(format!(
                    "Transaction broadcast timeout after {secs}s"
                )));
            }
        };

        // Anyone can resend a transaction they saw. Only its first sender may
        // attach data to it, as in RegisterOmrClue.
        let resent_by_other = resent_by_other_before
            || tx_hash_for_clue.is_some_and(|hash| self.sent_by_other_peer(&hash, peer));
        if (drop_pre_broadcast_rows(followup) || resent_by_other)
            && let Some(hash) = tx_hash_for_clue
        {
            cleanup_pre_broadcast(&hash);
        }
        if resent_by_other && !added_clue_indices.is_empty() {
            clue_accepted = false;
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
            // spend the same coins again.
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
        if let Some(hash) = hash {
            self.remember_mempool_tx(hash, tx_data);
        }

        // S12: remember which peer submitted this tx so RegisterOmrClue
        // can be bound to the same peer when clue arrives out-of-band.
        if let Some(hash) = hash
            && !resent_by_other
        {
            self.remember_send_peer(hash, peer);
        }

        // Store any validated clues / metadata whose tx hash only darkfid could tell us
        // (already taken above if `tx_hash_for_clue` was `Some`, so never stored twice).
        if let Some(hash) = hash
            && !resent_by_other
            && !self.sent_by_other_peer(&hash, peer)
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
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;

        let stream_guard = self.acquire_stream_guard()?;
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
        let range = request.into_inner();
        let (start, end) =
            require_padded_block_range(&self.cache, range.start_height, range.end_height)?;

        let stream_guard = self.acquire_stream_guard()?;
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
        let preferred = request.into_inner().preferred_height;
        let stream_guard = self.acquire_stream_guard()?;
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
            Err(_) => Err(Status::not_found("contract not found")),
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
                false_positive_rate: 1e-7,
                max_range_per_request: 10_000,
            }))
        }
        #[cfg(not(feature = "unifomr"))]
        {
            Ok(Response::new(proto::OmrCapabilities {
                enabled: false,
                scheme: String::new(),
                false_positive_rate: 0.0,
                max_range_per_request: 0,
            }))
        }
    }

    /// Register a sender-supplied UnifOMR clue for a pending transaction.
    ///
    /// Transitional until consensus-native `CompactOutput.omr_clue`. Validates
    /// clue size/structure via `validate_unifomr_clue` before storing (S12). When
    /// the tx was previously submitted via SendTransaction, Register must come
    /// from the same peer within the bind TTL.
    async fn register_omr_clue(
        &self,
        request: Request<proto::OmrClueRegistration>,
    ) -> Result<Response<proto::Empty>, Status> {
        self.metrics.record_request();
        // Prefer clue-on-SendTransaction; standalone Register is transitional and rate-limited.
        self.check_clue_rate_limit(&request)?;
        let peer = self.peer_ip(&request);

        let req = request.into_inner();
        if req.tx_hash.len() != 32 {
            return Err(Status::invalid_argument(format!(
                "tx_hash must be 32 bytes, got {}",
                req.tx_hash.len()
            )));
        }
        if req.omr_clue.is_empty() && req.omr_metadata_enc.is_empty() {
            return Err(Status::invalid_argument(
                "omr_clue and omr_metadata_enc cannot both be empty",
            ));
        }
        if req.omr_clue_output_index == u32::MAX {
            return Err(Status::invalid_argument("invalid output_index"));
        }
        if req.omr_metadata_enc.len() > MAX_OMR_METADATA_ENC_BYTES {
            return Err(Status::invalid_argument(format!(
                "omr_metadata_enc too large: {} bytes (max {MAX_OMR_METADATA_ENC_BYTES})",
                req.omr_metadata_enc.len()
            )));
        }

        // Reject poison / oversized clues before they enter the sled hint cache (S12).
        if !req.omr_clue.is_empty()
            && let Err(e) = Self::validate_omr_clue(&req.omr_clue)
        {
            return Err(Status::invalid_argument(format!("omr_clue rejected: {e}")));
        }

        let mut hash = [0u8; 32];
        hash.copy_from_slice(&req.tx_hash);

        // S12: RegisterOmrClue must follow SendTransaction from the same peer.
        // Unbound Register (no prior Send binding) is rejected — prefer attaching
        // the clue on SendTransaction. Mobile darkfid-broadcast fallback will
        // warn if Register fails; SendTransaction remains the primary path.
        if !self.send_peer_matches(&hash, peer) {
            return Err(Status::failed_precondition(
                "RegisterOmrClue requires a prior SendTransaction from this peer; \
                 attach omr_clue on SendTransaction instead",
            ));
        }

        if !req.omr_clue.is_empty() {
            let stored = self
                .cache
                .store_omr_clue_hint_if_absent(&hash, req.omr_clue, Some(req.omr_clue_output_index))
                .map_err(|e| Status::internal(format!("Failed to store OMR clue: {e}")))?;
            if !stored {
                // S3: first-writer-wins per output index — do not overwrite.
                tracing::info!(
                    target: "lightwalletd::server",
                    "OMR clue already present for RegisterOmrClue output {}; first-writer-wins",
                    req.omr_clue_output_index
                );
            }
        }

        if !req.omr_metadata_enc.is_empty() {
            let stored = self
                .cache
                .store_omr_metadata_enc_if_absent(
                    &hash,
                    req.omr_metadata_enc,
                    Some(req.omr_clue_output_index),
                )
                .map_err(|e| Status::internal(format!("Failed to store OMR metadata_enc: {e}")))?;
            if !stored {
                tracing::info!(
                    target: "lightwalletd::server",
                    "OMR metadata_enc already present for RegisterOmrClue; first-writer-wins"
                );
            }
        }

        Ok(Response::new(proto::Empty {}))
    }

    async fn register_detection_key(
        &self,
        request: Request<tonic::Streaming<proto::DetectionKeyChunk>>,
    ) -> Result<Response<proto::DetectionKeyHandle>, Status> {
        self.metrics.record_request();
        #[cfg(not(feature = "unifomr"))]
        {
            let _ = request;
            return Err(Status::unimplemented(
                "UnifOMR requires the unifomr feature",
            ));
        }
        #[cfg(feature = "unifomr")]
        {
            let peer = self.peer_rate_ip(&request);
            let slot = self.begin_detection_key_upload(peer)?;
            let _stream_guard = self.acquire_stream_guard()?;
            let upload = self
                .read_detection_key_upload(request.into_inner(), peer, slot)
                .await?;
            let _reservation = upload.reservation;
            let network_byte = self.network_byte;
            let max_key_bytes = self.max_detection_key_bytes;
            let max_total_bytes = self.max_detection_keys_total_bytes;
            if upload.keys.iter().any(|k| k.len() > max_key_bytes) {
                return Err(Status::invalid_argument(
                    "detection key exceeds the per-key size cap",
                ));
            }
            let raw_bytes: usize = upload.keys.iter().map(|k| k.len()).sum();
            let estimated_parsed_bytes = (upload.keys.len() as u64)
                .saturating_mul(detection_pool::ESTIMATED_PARSED_KEY_BYTES);
            self.pool_lock()?
                .can_accept_parsed_bytes(
                    raw_bytes,
                    estimated_parsed_bytes,
                    max_total_bytes,
                    detection_pool::unix_now(),
                )
                .map_err(|e| match e {
                    PoolReject::Full => Status::resource_exhausted("detection key pool is full"),
                    PoolReject::TooLarge => {
                        Status::invalid_argument("detection key exceeds the size cap")
                    }
                    PoolReject::Empty => Status::invalid_argument("empty detection key"),
                })?;
            let permit = self.acquire_fhe_permit().await?;
            let keys = upload.keys;
            let fhe_pool = Arc::clone(&self.fhe_rayon_pool);
            // Parse once off the async runtime and retain parsed NTT polynomials
            // so GetUnifOmrDigestFromPool skips parsing (~64 MiB parsed RAM vs 30 MiB wire repeat).
            let parsed_keys = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let detector = crate::unifomr::UnifOmrDetector::new(network_byte)
                    .map_err(|e| e.to_string())?;
                fhe_pool.install(|| {
                    let mut out = Vec::with_capacity(keys.len());
                    for key in &keys {
                        let (net, parsed) =
                            crate::unifomr::parse_detection_key(key, &detector.params)?;
                        if net != network_byte {
                            return Err(
                                "detection key network does not match this server".to_string()
                            );
                        }
                        out.push(Arc::new(parsed));
                    }
                    Ok::<_, String>(out)
                })
            })
            .await
            .map_err(|e| Status::internal(format!("UnifOMR worker join error: {e}")))?
            .map_err(|e| Status::invalid_argument(format!("detection key: {e}")))?;

            let now = detection_pool::unix_now();
            let expires_unix = detection_pool::expiry_from_ttl(now, self.detection_key_ttl_secs);
            let pooled = PooledDetectionKey {
                keys: Vec::new(),
                parsed_keys,
                network_byte,
                expires_unix,
                byte_length: raw_bytes,
            };
            let handle = self
                .pool_lock()?
                .insert_for_peer(peer, pooled, max_total_bytes, now)
                .map_err(|e| match e {
                    PoolReject::Full => Status::resource_exhausted("detection key pool is full"),
                    PoolReject::TooLarge => {
                        Status::invalid_argument("detection key exceeds the size cap")
                    }
                    PoolReject::Empty => Status::invalid_argument("empty detection key"),
                })?;
            Ok(Response::new(proto::DetectionKeyHandle {
                handle: handle.to_vec(),
                expires_unix,
            }))
        }
    }

    async fn get_unif_omr_digest_from_pool(
        &self,
        request: Request<proto::PoolDigestRequest>,
    ) -> Result<Response<proto::OmrDigestResponse>, Status> {
        self.metrics.record_request();
        #[cfg(not(feature = "unifomr"))]
        {
            let _ = request;
            return Err(Status::unimplemented(
                "UnifOMR requires the unifomr feature",
            ));
        }
        #[cfg(feature = "unifomr")]
        {
            let peer = self.peer_rate_ip(&request);
            // Rate-limit before handle validation or sled reads (tip/range check).
            self.check_omr_rate_limit(peer, 1)?;
            let req = request.into_inner();
            if req.handle.len() != 32 {
                return Err(Status::invalid_argument(
                    "detection key handle must be 32 bytes",
                ));
            }
            let mut handle = [0u8; 32];
            handle.copy_from_slice(&req.handle);
            // An unpadded range would publish the scan cursor. Refuse it
            // before any pool lookup or FHE work.
            require_padded_block_range(&self.cache, req.start_height, req.end_height)?;
            let pooled = {
                let mut pool = self.pool_lock()?;
                pool.lookup(&handle, detection_pool::unix_now())
            };
            let Some(pooled) = pooled else {
                return Err(Status::not_found(
                    "detection key handle not found or expired",
                ));
            };
            if pooled.network_byte != self.network_byte {
                return Err(Status::invalid_argument(
                    "detection key network does not match this server",
                ));
            }
            let extra = (pooled.parsed_keys.len() as u32).saturating_sub(1);
            if extra > 0 {
                self.check_omr_rate_limit(peer, extra)?;
            }
            let permit = self.acquire_fhe_permit().await?;
            let response = self
                .evaluate_parsed_keys(pooled.parsed_keys, req.start_height, req.end_height, permit)
                .await?;
            Ok(Response::new(response))
        }
    }

    type FetchPirMessagesStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::PirMessagesChunk, Status>>;

    /// Round 2: fixed-shape PIR over the digest window's messages. Always
    /// streams exactly `PIR_MESSAGE_LIMBS` limbs, so the response does not
    /// depend on what (or whether) the client selected.
    ///
    /// The range must be the padded bucket Round 1 evaluated. Queries are
    /// shape-checked and parsed before any block is read, and the window is
    /// read as PIR entries only: Round 2 never BFV-prepares clues and never
    /// inserts into the Round-1 clue-window cache. A non-empty
    /// `expected_end_hash` must match the window's end block, else ABORTED.
    async fn fetch_pir_messages(
        &self,
        request: Request<proto::PirMessagesRequest>,
    ) -> Result<Response<Self::FetchPirMessagesStream>, Status> {
        self.metrics.record_request();
        #[cfg(not(feature = "unifomr"))]
        {
            let _ = request;
            return Err(Status::unimplemented(
                "UnifOMR PIR requires the unifomr feature",
            ));
        }
        #[cfg(feature = "unifomr")]
        {
            const STREAM_BATCH_LIMBS: usize = 32;
            const MAX_PIR_STREAM_DURATION: Duration = Duration::from_secs(300);
            let limbs = crate::unifomr::PIR_MESSAGE_LIMBS;

            let peer = self.peer_rate_ip(&request);
            self.check_pir_rate_limit(peer)?;
            let req = request.into_inner();
            let (start, end) =
                require_padded_block_range(&self.cache, req.start_height, req.end_height)?;
            let expected_end_hash = parse_expected_end_hash(&req.expected_end_hash)?;
            check_pir_query_shape(&req.query_ciphertexts)?;
            let stripes = req.query_ciphertexts.len();
            // Charge the whole fixed-size retrieval up front.
            let rate_cost = ((limbs * stripes) as u32).div_ceil(8).max(1);
            if rate_cost > 1 {
                self.check_pir_rate_limit_n(peer, rate_cost - 1)?;
            }
            let stream_guard = self.acquire_stream_guard()?;
            let pir_slot = self.begin_pir(peer)?;

            let parse_permit = self.acquire_pir_permit().await?;
            let cache = Arc::clone(&self.cache);
            let clue_windows = Arc::clone(&self.clue_windows);
            let pir_windows = Arc::clone(&self.pir_windows);
            let fhe_pool = Arc::clone(&self.fhe_rayon_pool);
            let metrics = Arc::clone(&self.metrics);
            let pir_permits = Arc::clone(&self.pir_permits);
            let queries = req.query_ciphertexts;

            let (payloads, server, parsed) = tokio::task::spawn_blocking({
                let fhe_pool = Arc::clone(&fhe_pool);
                move || {
                    let _permit = parse_permit;
                    // Parse first: a malformed query costs no block reads and
                    // no cache slot.
                    let server = crate::pir_server::BatchPirServer::with_unifomr_params()
                        .map_err(|e| Box::new(Status::internal(format!("PIR init error: {e}"))))?;
                    let parsed = fhe_pool
                        .install(|| server.parse_queries(&queries))
                        .map_err(|e| {
                            Box::new(Status::invalid_argument(format!("PIR query error: {e}")))
                        })?;
                    drop(queries);
                    // The same window the digest evaluated, so slots line up.
                    let (eval_end, _) =
                        digest_evaluable_end(&cache, start, end).map_err(Box::new)?;
                    let Some(eval_end) = eval_end else {
                        return Err(Box::new(Status::invalid_argument(
                            "PIR window has no messages",
                        )));
                    };
                    let end_hash = cache
                        .get_block_hash(eval_end)
                        .map_err(|e| Box::new(cache_status(e)))?
                        .ok_or_else(|| {
                            Box::new(Status::aborted("PIR window end block is missing; retry"))
                        })?;
                    if expected_end_hash.is_some_and(|expected| expected != end_hash) {
                        return Err(Box::new(Status::aborted(
                            "chain changed since the digest; request the window's digest again",
                        )));
                    }
                    let payloads = Self::pir_window_payloads(
                        &cache,
                        &clue_windows,
                        &pir_windows,
                        start,
                        eval_end,
                        end_hash,
                    )
                    .map_err(Box::new)?;
                    let expected = crate::unifomr::message_stripes(payloads.len())
                        .map_err(|e| Box::new(Status::invalid_argument(e.to_string())))?;
                    if payloads.is_empty() || parsed.len() != expected {
                        return Err(Box::new(Status::invalid_argument(format!(
                            "window has {} messages: expected {expected} stripe queries, got {}",
                            payloads.len(),
                            parsed.len()
                        ))));
                    }
                    Ok::<_, Box<Status>>((payloads, Arc::new(server), Arc::new(parsed)))
                }
            })
            .await
            .map_err(|e| Status::internal(format!("PIR worker join error: {e}")))?
            .map_err(|e| *e)?;

            let (tx, rx) = tokio::sync::mpsc::channel(64);
            tokio::spawn(async move {
                let _pir_slot = pir_slot;
                let _stream_guard = stream_guard;
                let started = Instant::now();
                let stream_deadline = tokio::time::Instant::now() + MAX_PIR_STREAM_DURATION;
                let message_count = payloads.len();
                let mut batch_start = 0usize;
                while batch_start < limbs {
                    if tx.is_closed() {
                        return;
                    }
                    if tokio::time::Instant::now() >= stream_deadline {
                        let _ = send_stream(
                            &tx,
                            Err(Status::deadline_exceeded("PIR stream exceeded deadline")),
                        )
                        .await;
                        return;
                    }
                    let batch_end = (batch_start + STREAM_BATCH_LIMBS).min(limbs);
                    let batch_permit = match tokio::time::timeout(
                        FHE_PERMIT_WAIT,
                        Arc::clone(&pir_permits).acquire_owned(),
                    )
                    .await
                    {
                        Ok(Ok(p)) => p,
                        _ => {
                            let _ = send_stream(
                                &tx,
                                Err(Status::unavailable("timed out waiting for a PIR worker")),
                            )
                            .await;
                            return;
                        }
                    };
                    let payloads = Arc::clone(&payloads);
                    let server = Arc::clone(&server);
                    let parsed = Arc::clone(&parsed);
                    let fhe_pool = Arc::clone(&fhe_pool);
                    let rows = tokio::task::spawn_blocking(move || {
                        let _permit = batch_permit;
                        let limb_dbs: Vec<Vec<u64>> = (batch_start..batch_end)
                            .map(|idx| crate::pir_server::limb_column(&payloads, idx))
                            .collect();
                        fhe_pool.install(|| {
                            server.evaluate_parsed_limb_range(&parsed, &limb_dbs, message_count)
                        })
                    })
                    .await;
                    let rows = match rows {
                        Ok(Ok(rows)) => rows,
                        Ok(Err(e)) => {
                            let status = Status::invalid_argument(format!("PIR evaluation: {e}"));
                            let _ = send_stream(&tx, Err(status)).await;
                            return;
                        }
                        Err(e) => {
                            let status = Status::internal(format!("PIR worker join error: {e}"));
                            let _ = send_stream(&tx, Err(status)).await;
                            return;
                        }
                    };
                    for (offset, payload_ciphertexts) in rows.into_iter().enumerate() {
                        let chunk = proto::PirMessagesChunk {
                            limb_index: (batch_start + offset) as u32,
                            payload_ciphertexts,
                        };
                        if !send_stream(&tx, Ok(chunk)).await {
                            return;
                        }
                    }
                    batch_start = batch_end;
                }
                metrics.record_pir(limbs, started.elapsed().as_millis() as u64);
            });
            Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
                rx,
            )))
        }
    }

    /// Register a recipient-signed UnifOMR clue public key in the directory.
    ///
    /// Only `unifomr` builds keep a directory; others answer UNIMPLEMENTED
    /// without storing anything. The key must be an exact-length UnifOMR
    /// public key, signed by the payment key for this network.
    async fn register_clue_public_key(
        &self,
        request: Request<proto::CluePublicKeyRegistration>,
    ) -> Result<Response<proto::Empty>, Status> {
        self.metrics.record_request();
        #[cfg(not(feature = "unifomr"))]
        {
            let _ = request;
            return Err(Status::unimplemented(
                "UnifOMR clue directory requires the unifomr feature",
            ));
        }
        #[cfg(feature = "unifomr")]
        {
            self.check_clue_rate_limit(&request)?;
            let req = request.into_inner();
            let pk = <[u8; 32]>::try_from(req.payment_pubkey.as_slice())
                .map_err(|_| Status::invalid_argument("payment_pubkey must be 32 bytes"))?;
            if req.clue_public_key.len() != crate::unifomr::CLUE_PK_WIRE_LEN {
                return Err(Status::invalid_argument(format!(
                    "clue_public_key must be {} bytes, got {}",
                    crate::unifomr::CLUE_PK_WIRE_LEN,
                    req.clue_public_key.len()
                )));
            }
            if req.ownership_proof.is_empty() {
                return Err(Status::invalid_argument("ownership_proof required"));
            }
            if req.ownership_proof.len() > MAX_OWNERSHIP_PROOF_BYTES {
                return Err(Status::invalid_argument(format!(
                    "ownership_proof too large: {} bytes (max {MAX_OWNERSHIP_PROOF_BYTES})",
                    req.ownership_proof.len()
                )));
            }
            // The ownership proof binds this server's network byte (no
            // cross-network replay) and the client's monotonic key_version
            // (no stale-registration replay). key_version 0 is refused.
            crate::clue_ownership::verify_clue_pk_ownership(
                self.network_byte,
                req.key_version,
                &pk,
                &req.clue_public_key,
                &req.ownership_proof,
            )
            .map_err(Status::invalid_argument)?;
            crate::unifomr::deserialize_public_key(&req.clue_public_key).map_err(|e| {
                Status::invalid_argument(format!("invalid UnifOMR clue public key: {e}"))
            })?;
            self.cache
                .store_clue_public_key(
                    &pk,
                    &req.clue_public_key,
                    req.key_version,
                    &req.ownership_proof,
                )
                .map_err(|e| match e {
                    ClueStoreError::Rejected(msg) => {
                        Status::invalid_argument(format!("Failed to store clue pk: {msg}"))
                    }
                    ClueStoreError::Exhausted(msg) => Status::resource_exhausted(msg),
                    ClueStoreError::Cache(e) => cache_status(e),
                })?;
            Ok(Response::new(proto::Empty {}))
        }
    }

    async fn get_clue_key_bucket(
        &self,
        request: Request<proto::ClueKeyBucketRequest>,
    ) -> Result<Response<proto::ClueKeyBucket>, Status> {
        self.metrics.record_request();
        // Read-only directory lookup uses its own fixed 60/min per-peer limiter,
        // keeping write registrations (`RegisterCluePublicKey` / `RegisterOmrClue`)
        // isolated in `clue_rate_limiter` while capping bucket-scrape bandwidth
        // even if `rpc_rate_limit_per_min` is raised or set to 0.
        self.check_clue_read_rate_limit(&request)?;
        let bucket = request.into_inner().bucket;
        if bucket >= crate::clue_ownership::CLUE_BUCKET_COUNT {
            return Err(Status::invalid_argument(format!(
                "bucket {bucket} out of range (0..{})",
                crate::clue_ownership::CLUE_BUCKET_COUNT
            )));
        }
        let entries = self
            .cache
            .list_clue_bucket(bucket)
            .map_err(cache_status)?
            .into_iter()
            .map(
                |(payment_pubkey, key_version, ownership_proof, clue_public_key)| {
                    proto::ClueKeyEntry {
                        payment_pubkey: payment_pubkey.to_vec(),
                        clue_public_key,
                        key_version,
                        ownership_proof,
                    }
                },
            )
            .collect();
        Ok(Response::new(proto::ClueKeyBucket { entries }))
    }
}
