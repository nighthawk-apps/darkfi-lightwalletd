use super::*;

impl Cache {
    #[cfg(test)]
    pub(crate) fn set_max_omr_metadata_enc_entries(&self, max: usize) {
        self.max_omr_metadata_enc_entries
            .store(max, Ordering::Relaxed);
    }

    /// Drop orphan OMR clue hints older than [`OMR_CLUE_HINT_TTL_SECS`] (S21).
    ///
    /// The full meta-tree scan runs at most once per 60s. A read of one tx
    /// hash still drops that entry when it is expired.
    pub fn prune_expired_omr_clue_hints(&self) -> Result<()> {
        let now = omr_hint_unix_now();
        #[cfg(feature = "unifomr")]
        if let Err(e) = self.sweep_clue_directory(now) {
            debug!(target: "lightwalletd::cache", "stale clue-key sweep failed: {e}");
        }
        let prev = self.omr_hint_sweep_unix.load(Ordering::Relaxed);
        if prev != 0 && now.saturating_sub(prev) < OMR_CLUE_HINT_SWEEP_SECS {
            return Ok(());
        }
        if self
            .omr_hint_sweep_unix
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return Ok(());
        }
        if let Err(e) = self.sweep_expired_omr_clue_hints_at(now) {
            let _ = self.omr_hint_sweep_unix.compare_exchange(
                now,
                prev,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            return Err(e);
        }
        Ok(())
    }

    pub(super) fn sweep_expired_omr_clue_hints_at(&self, now: u64) -> Result<()> {
        let mut expired = Vec::new();
        for item in self.omr_clue_hint_meta.iter() {
            let (key, value) = item?;
            if omr_hint_meta_expired(value.as_ref(), now) {
                expired.push(key.to_vec());
            }
        }
        for key in expired {
            let _guard = self.lock_omr_tx(key.as_slice());
            if let Some(value) = self.omr_clue_hint_meta.get(key.as_slice())?
                && omr_hint_meta_expired(value.as_ref(), now)
            {
                self.delete_omr_clue_hint_locked(key.as_slice())?;
            }
        }

        // Sweep orphan clue hints that lack TTL meta (crash between meta and hint).
        let mut orphan_hints = Vec::new();
        for item in self.omr_clue_hints.iter() {
            let (key, _) = item?;
            if self.omr_clue_hint_meta.get(key.as_ref())?.is_none() {
                orphan_hints.push(key.to_vec());
            }
        }
        for key in orphan_hints {
            let _guard = self.lock_omr_tx(key.as_slice());
            if self.omr_clue_hint_meta.get(key.as_slice())?.is_some() {
                continue;
            }
            self.delete_omr_clue_hint_locked(key.as_slice())?;
        }

        let mut expired_meta = Vec::new();
        for item in self.omr_metadata_enc_meta.iter() {
            let (key, value) = item?;
            if omr_metadata_enc_row_expired(Some(value.as_ref()), now) {
                expired_meta.push(key.to_vec());
            }
        }
        for key in expired_meta {
            let _guard = self.lock_omr_tx(key.as_slice());
            if let Some(value) = self.omr_metadata_enc_meta.get(key.as_slice())?
                && omr_metadata_enc_row_expired(Some(value.as_ref()), now)
            {
                self.delete_omr_metadata_enc_locked(key.as_slice())?;
            }
        }

        // Ciphertext with no TTL meta (a crash between the two writes) would
        // never expire; drop it.
        let mut orphaned = Vec::new();
        for item in self.omr_metadata_enc.iter() {
            let (key, _) = item?;
            if self.omr_metadata_enc_meta.get(key.as_ref())?.is_none() {
                orphaned.push(key.to_vec());
            }
        }
        for key in orphaned {
            let _guard = self.lock_omr_tx(key.as_slice());
            // A store may have written TTL meta after this key was queued.
            if self.omr_metadata_enc_meta.get(key.as_slice())?.is_some() {
                continue;
            }
            self.delete_omr_metadata_enc_locked(key.as_slice())?;
        }
        Ok(())
    }

    /// Drop this tx's hint when its meta row is expired or missing. Does not scan
    /// the tree. Caller MUST hold `self.lock_omr_tx(tx_hash)`.
    pub(super) fn drop_omr_clue_hint_if_expired_locked(&self, tx_hash: &[u8; 32]) -> Result<bool> {
        let now = omr_hint_unix_now();
        match self.omr_clue_hint_meta.get(tx_hash.as_slice())? {
            Some(value) if !omr_hint_meta_expired(value.as_ref(), now) => Ok(false),
            Some(_) => self.delete_omr_clue_hint_locked(tx_hash.as_slice()),
            None => {
                if self.omr_clue_hints.get(tx_hash.as_slice())?.is_some() {
                    self.delete_omr_clue_hint_locked(tx_hash.as_slice())
                } else {
                    Ok(false)
                }
            }
        }
    }

    /// Drop this tx's encrypted OMR metadata when its TTL has elapsed or is
    /// missing. Caller MUST hold `self.lock_omr_tx(tx_hash)`.
    pub(super) fn drop_omr_metadata_enc_if_expired_locked(
        &self,
        tx_hash: &[u8; 32],
    ) -> Result<bool> {
        let now = omr_hint_unix_now();
        match self.omr_metadata_enc_meta.get(tx_hash.as_slice())? {
            Some(value) if !omr_metadata_enc_row_expired(Some(value.as_ref()), now) => Ok(false),
            Some(_) => self.delete_omr_metadata_enc_locked(tx_hash.as_slice()),
            None => {
                if self.omr_metadata_enc.get(tx_hash.as_slice())?.is_some() {
                    self.delete_omr_metadata_enc_locked(tx_hash.as_slice())
                } else {
                    Ok(false)
                }
            }
        }
    }

    /// Merge pending OMR clues into compact block outputs.
    ///
    /// S20: apply each stored clue to the output index it names.
    ///
    /// Hints are kept until [`OMR_CLUE_HINT_TTL_SECS`] expiry rather than
    /// consumed: a reorg rewinds the block and darkfid re-serves it with empty
    /// clues, so the hint must still be there to re-merge. Merging is
    /// idempotent per output. Named indexes each receive their hint, even when
    /// the ciphertext bytes match (change and fee clues are the same RLWE
    /// public key). An unindexed hint still fills only the first empty output.
    pub fn apply_omr_clue_hints(&self, block: &mut CompactBlock) -> Result<()> {
        for tx in &mut block.txs {
            let tx_hash: [u8; 32] = tx.tx_hash;
            let _guard = self.lock_omr_tx(tx_hash.as_slice());

            // Merge FHE clues, one per output index. An expired hint for this
            // tx is dropped here without scanning the rest of the meta tree.
            if !self.drop_omr_clue_hint_if_expired_locked(&tx_hash)?
                && let Some(stored_bytes) = self.omr_clue_hints.get(tx_hash.as_slice())?
            {
                let clues = decode_omr_clue_hints(&stored_bytes);
                if clues.is_empty() || clues.iter().all(|(_, c)| c.is_empty()) {
                    self.delete_omr_clue_hint_locked(tx_hash.as_slice())?;
                } else {
                    for (output_index, clue) in clues {
                        if clue.is_empty() {
                            continue;
                        }
                        // Unindexed hints must not be stamped onto every
                        // empty output. Named indexes are independent:
                        // identical clue bytes still belong on each one.
                        if output_index.is_none() && tx.outputs.iter().any(|o| o.omr_clue == clue) {
                            continue;
                        }
                        let target = match output_index {
                            Some(idx) => tx.outputs.get_mut(idx as usize),
                            None => tx.outputs.iter_mut().find(|o| o.omr_clue.is_empty()),
                        };
                        if let Some(output) = target
                            && output.omr_clue.is_empty()
                        {
                            output.omr_clue = clue;
                        }
                    }
                }
            }

            // Merge recipient-encrypted OMR metadata (kept until TTL expiry so
            // reorgs can re-merge it, matching omr_clue_hints).
            if !self.drop_omr_metadata_enc_if_expired_locked(&tx_hash)?
                && let Some(stored_meta) = self.omr_metadata_enc.get(tx_hash.as_slice())?
            {
                let (output_index, meta_enc) = parse_stored_omr_clue_hint(&stored_meta);
                if meta_enc.is_empty() {
                    self.delete_omr_metadata_enc_locked(tx_hash.as_slice())?;
                } else if output_index.is_some()
                    || !tx.outputs.iter().any(|o| o.omr_metadata_enc == meta_enc)
                {
                    let target = match output_index {
                        Some(idx) => tx.outputs.get_mut(idx as usize),
                        None => tx
                            .outputs
                            .iter_mut()
                            .find(|o| o.omr_metadata_enc.is_empty()),
                    };
                    if let Some(output) = target
                        && output.omr_metadata_enc.is_empty()
                    {
                        output.omr_metadata_enc = meta_enc;
                    }
                }
            }
        }
        Ok(())
    }
}

pub(super) fn omr_hint_unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn omr_hint_meta_expired(value: &[u8], now: u64) -> bool {
    if value.len() < 8 {
        return true;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&value[..8]);
    let stored_at = u64::from_le_bytes(buf);
    now.saturating_sub(stored_at) > OMR_CLUE_HINT_TTL_SECS
}

/// `None` is a ciphertext row with no TTL meta. Those are not kept.
pub(super) fn omr_metadata_enc_row_expired(meta: Option<&[u8]>, now: u64) -> bool {
    match meta {
        Some(value) => omr_hint_meta_expired(value, now),
        None => true,
    }
}

pub(super) fn height_from_snapshot_key(key: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = key.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Stored clue hints are an `MCL1` list of `(output_index, clue)`.
pub(super) const OMR_CLUE_LIST_MAGIC: &[u8; 4] = b"MCL1";

/// Length-prefixed list of `(output_index, clue)`. `u32::MAX` means first empty.
pub(super) fn encode_omr_clue_hints(clues: &[(Option<u32>, Vec<u8>)]) -> Vec<u8> {
    let mut out = OMR_CLUE_LIST_MAGIC.to_vec();
    for (idx, clue) in clues {
        let i = idx.unwrap_or(u32::MAX);
        let len = u32::try_from(clue.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&i.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        let n = len as usize;
        out.extend_from_slice(&clue[..n.min(clue.len())]);
    }
    out
}

pub(super) fn decode_omr_clue_hints(stored: &[u8]) -> Vec<(Option<u32>, Vec<u8>)> {
    if !stored.starts_with(OMR_CLUE_LIST_MAGIC) {
        return Vec::new();
    }
    let mut rest = &stored[4..];
    let mut out = Vec::new();
    while rest.len() >= 8 {
        let idx = u32::from_le_bytes(rest[0..4].try_into().unwrap_or([0; 4]));
        let len = u32::from_le_bytes(rest[4..8].try_into().unwrap_or([0; 4])) as usize;
        let Some(end) = 8usize.checked_add(len) else {
            break;
        };
        if rest.len() < end {
            break;
        }
        let clue = rest[8..end].to_vec();
        rest = &rest[end..];
        let index = if idx == u32::MAX { None } else { Some(idx) };
        out.push((index, clue));
    }
    out
}

pub(super) fn parse_stored_omr_clue_hint(stored: &[u8]) -> (Option<u32>, Vec<u8>) {
    if stored.len() < 4 {
        return (None, Vec::new());
    }
    let idx = u32::from_le_bytes(stored[..4].try_into().unwrap_or([0; 4]));
    let clue = stored[4..].to_vec();
    if idx == u32::MAX {
        (None, clue)
    } else {
        (Some(idx), clue)
    }
}
