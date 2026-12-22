use super::*;

/// Registry key: the payment key's directory bucket, then the key itself.
fn clue_registry_key(bucket: u32, payment_pubkey: &[u8; 32]) -> [u8; 34] {
    let mut key = [0u8; 34];
    key[..2].copy_from_slice(&(bucket as u16).to_be_bytes());
    key[2..].copy_from_slice(payment_pubkey);
    key
}

/// Sanity bounds on stored registration fields. RegisterCluePublicKey admits
/// only exact-length UnifOMR keys and short Schnorr proofs.
const MAX_STORED_CLUE_PK_BYTES: usize = 65_536;
const MAX_STORED_OWNERSHIP_PROOF_BYTES: usize = 65_536;

const CLUE_BUCKET_FULL: &str = "clue key directory bucket is full";
const CLUE_REGISTRY_FULL: &str = "clue public key registry is full";
const CLUE_BUCKET_RATE_LIMITED: &str =
    "clue key directory bucket is admitting new keys too fast; retry later";

/// One parsed directory row (see [`Cache::omr_clue_pubkeys`] for the layout).
pub(super) struct ClueRow<'a> {
    pub(super) key_version: u64,
    pub(super) refreshed_unix: u64,
    pub(super) ownership_proof: &'a [u8],
    pub(super) clue_pk: &'a [u8],
}

/// Leading tag of every v2 directory row. A row without it is unreadable.
pub(super) const CLUE_ROW_MAGIC: &[u8; 4] = b"CLD2";

/// Magic, key_version, refreshed_unix, proof_len.
const CLUE_ROW_HEADER_LEN: usize = CLUE_ROW_MAGIC.len() + 8 + 8 + 4;

pub(super) fn encode_clue_row(
    key_version: u64,
    refreshed_unix: u64,
    ownership_proof: &[u8],
    clue_pk: &[u8],
) -> Vec<u8> {
    let mut value = Vec::with_capacity(CLUE_ROW_HEADER_LEN + ownership_proof.len() + clue_pk.len());
    value.extend_from_slice(CLUE_ROW_MAGIC);
    value.extend_from_slice(&key_version.to_le_bytes());
    value.extend_from_slice(&refreshed_unix.to_le_bytes());
    value.extend_from_slice(&(ownership_proof.len() as u32).to_le_bytes());
    value.extend_from_slice(ownership_proof);
    value.extend_from_slice(clue_pk);
    value
}

/// Parse a v2 directory row. `None` for a missing magic, `key_version` 0,
/// or an empty proof or clue key.
pub(super) fn parse_clue_row(v: &[u8]) -> Option<ClueRow<'_>> {
    let v = v.strip_prefix(CLUE_ROW_MAGIC.as_slice())?;
    let key_version = u64::from_le_bytes(v.get(0..8)?.try_into().ok()?);
    let refreshed_unix = u64::from_le_bytes(v.get(8..16)?.try_into().ok()?);
    let proof_len = u32::from_le_bytes(v.get(16..20)?.try_into().ok()?) as usize;
    let proof_end = 20usize.checked_add(proof_len)?;
    let ownership_proof = v.get(20..proof_end)?;
    let clue_pk = v.get(proof_end..)?;
    if key_version == 0 || ownership_proof.is_empty() || clue_pk.is_empty() {
        return None;
    }
    Some(ClueRow {
        key_version,
        refreshed_unix,
        ownership_proof,
        clue_pk,
    })
}

impl ClueBucketState {
    /// Whether the bucket may admit one more new payment key at `now`.
    fn has_new_key_credit(&mut self, now: u64) -> bool {
        if now < self.window_start
            || now.saturating_sub(self.window_start) >= CLUE_BUCKET_RATE_WINDOW_SECS
        {
            self.window_start = now;
            self.new_keys = 0;
        }
        self.new_keys < CLUE_BUCKET_NEW_KEYS_PER_WINDOW
    }
}

impl Cache {
    /// Store a UnifOMR clue public key and its ownership proof for a payment
    /// key, stamped with the current time.
    ///
    /// Monotonic anti-replay: a lower `key_version` is rejected. An equal
    /// version replaces the proof only when the clue public key is unchanged
    /// (Schnorr proofs are randomized). A different clue key at the same
    /// version is rejected. A higher version replaces the row. `0` is rejected.
    /// Every accepted call refreshes the row's timestamp.
    ///
    /// A new payment key needs room in its bucket and in the directory. When
    /// either is full, the bucket's least recently refreshed row is evicted if
    /// it is older than [`CLUE_KEY_STALE_SECS`]; otherwise the call fails with
    /// [`ClueStoreError::Exhausted`]. Each bucket also admits at most
    /// [`CLUE_BUCKET_NEW_KEYS_PER_WINDOW`] new keys per window.
    pub fn store_clue_public_key(
        &self,
        payment_pubkey: &[u8; 32],
        clue_pk: &[u8],
        key_version: u64,
        ownership_proof: &[u8],
    ) -> std::result::Result<(), ClueStoreError> {
        self.store_clue_public_key_at(
            payment_pubkey,
            clue_pk,
            key_version,
            ownership_proof,
            omr_hint_unix_now(),
        )
    }

    /// [`Self::store_clue_public_key`] at an explicit unix time.
    pub(crate) fn store_clue_public_key_at(
        &self,
        payment_pubkey: &[u8; 32],
        clue_pk: &[u8],
        key_version: u64,
        ownership_proof: &[u8],
        now: u64,
    ) -> std::result::Result<(), ClueStoreError> {
        if clue_pk.is_empty() || clue_pk.len() > MAX_STORED_CLUE_PK_BYTES {
            return Err(ClueStoreError::Rejected(
                "invalid clue public key size".into(),
            ));
        }
        if ownership_proof.is_empty() || ownership_proof.len() > MAX_STORED_OWNERSHIP_PROOF_BYTES {
            return Err(ClueStoreError::Rejected(
                "invalid ownership proof size".into(),
            ));
        }
        if key_version == 0 {
            return Err(ClueStoreError::Rejected(
                "clue key_version 0 is rejected".into(),
            ));
        }
        let bucket = crate::clue_ownership::clue_key_bucket(payment_pubkey);
        let key = clue_registry_key(bucket, payment_pubkey);
        let value = encode_clue_row(key_version, now, ownership_proof, clue_pk);
        self.store_clue_row(bucket, key, value, key_version, clue_pk, now, true)
    }

    /// Insert or refresh one validated row. With `may_sweep`, a full directory
    /// is swept once for stale keys in every bucket before giving up.
    #[allow(clippy::too_many_arguments)]
    fn store_clue_row(
        &self,
        bucket: u32,
        key: [u8; 34],
        value: Vec<u8>,
        key_version: u64,
        clue_pk: &[u8],
        now: u64,
        may_sweep: bool,
    ) -> std::result::Result<(), ClueStoreError> {
        // Every write to the bucket holds this lock, so the room check, the
        // eviction, and the insert cannot interleave with another
        // registration and push the bucket past its cap.
        let mut state = self.clue_buckets[bucket as usize]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(existing) = self.omr_clue_pubkeys.get(key)? {
            // A row that does not parse is replaced.
            if let Some(row) = parse_clue_row(&existing) {
                if key_version < row.key_version {
                    return Err(ClueStoreError::Rejected(format!(
                        "stale clue registration: key_version {key_version} < registered {}",
                        row.key_version
                    )));
                }
                if key_version == row.key_version && row.clue_pk != clue_pk {
                    return Err(ClueStoreError::Rejected(
                        "clue public key already registered at this key_version".into(),
                    ));
                }
            }
            // Refresh or rotation: the key keeps its slot.
            self.omr_clue_pubkeys.insert(key, value)?;
            return Ok(());
        }

        if !state.has_new_key_credit(now) {
            return Err(ClueStoreError::Exhausted(CLUE_BUCKET_RATE_LIMITED));
        }
        let mut rows = 0usize;
        let mut stalest: Option<(sled::IVec, u64)> = None;
        for item in self.omr_clue_pubkeys.scan_prefix(&key[..2]) {
            let (k, v) = item?;
            rows += 1;
            // A row that does not parse sorts first.
            let refreshed = parse_clue_row(&v).map_or(0, |row| row.refreshed_unix);
            if stalest.as_ref().is_none_or(|(_, t)| refreshed < *t) {
                stalest = Some((k, refreshed));
            }
        }
        let reserved =
            rows < crate::clue_ownership::MAX_CLUE_BUCKET_ENTRIES && self.reserve_clue_slot();
        let mut batch = sled::Batch::default();
        if !reserved {
            let full = if rows >= crate::clue_ownership::MAX_CLUE_BUCKET_ENTRIES {
                CLUE_BUCKET_FULL
            } else {
                CLUE_REGISTRY_FULL
            };
            match stalest {
                Some((old, refreshed)) if now.saturating_sub(refreshed) >= CLUE_KEY_STALE_SECS => {
                    debug!(
                        target: "lightwalletd::cache",
                        "Evicting a stale clue key from bucket {bucket} for a new registration"
                    );
                    batch.remove(old);
                }
                _ if may_sweep && rows < crate::clue_ownership::MAX_CLUE_BUCKET_ENTRIES => {
                    // The directory is full but this bucket has room. Stale
                    // keys in other buckets must not hold it full forever.
                    // Release this bucket first: the sweep takes each bucket
                    // lock in turn, and two are never held at once.
                    drop(state);
                    if self.prune_stale_clue_pubkeys_at(now)? == 0 {
                        return Err(ClueStoreError::Exhausted(CLUE_REGISTRY_FULL));
                    }
                    return self.store_clue_row(
                        bucket,
                        key,
                        value,
                        key_version,
                        clue_pk,
                        now,
                        false,
                    );
                }
                _ => return Err(ClueStoreError::Exhausted(full)),
            }
        }
        batch.insert(&key[..], value);
        if let Err(e) = self.omr_clue_pubkeys.apply_batch(batch) {
            if reserved {
                self.clue_pubkey_count.fetch_sub(1, Ordering::AcqRel);
            }
            return Err(e.into());
        }
        state.new_keys += 1;
        Ok(())
    }

    /// Sweep stale (or malformed) clue-pubkey rows across all buckets so empty
    /// buckets cannot stay permanently locked once global capacity is reached.
    /// Locks at most one bucket mutex at a time to avoid deadlock.
    pub(crate) fn sweep_stale_clue_pubkeys_at(&self, now: u64) -> Result<usize> {
        let mut removed = 0usize;
        for (bucket, lock) in self.clue_buckets.iter().enumerate() {
            let Ok(prefix) = u16::try_from(bucket).map(u16::to_be_bytes) else {
                break;
            };
            let _state = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut batch = sled::Batch::default();
            let mut bucket_removed = 0usize;
            for item in self.omr_clue_pubkeys.scan_prefix(prefix) {
                let (k, v) = item?;
                let stale = parse_clue_row(&v).is_none_or(|row| {
                    now.saturating_sub(row.refreshed_unix) >= CLUE_KEY_STALE_SECS
                });
                if stale {
                    batch.remove(k);
                    bucket_removed += 1;
                }
            }
            if bucket_removed > 0 {
                self.omr_clue_pubkeys.apply_batch(batch)?;
                saturating_sub_count(&self.clue_pubkey_count, bucket_removed);
                removed += bucket_removed;
            }
        }
        if removed > 0 {
            debug!(
                target: "lightwalletd::cache",
                "Swept {removed} stale clue-pubkey entries across directory buckets"
            );
        }
        Ok(removed)
    }

    /// Throttled wrapper around [`Self::sweep_stale_clue_pubkeys_at`].
    pub fn prune_stale_clue_pubkeys_at(&self, now: u64) -> Result<usize> {
        let prev = self.clue_pubkey_sweep_unix.load(Ordering::Relaxed);
        if prev != 0 && now >= prev && now.saturating_sub(prev) < CLUE_PUBKEY_SWEEP_SECS {
            return Ok(0);
        }
        if self
            .clue_pubkey_sweep_unix
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return Ok(0);
        }
        match self.sweep_stale_clue_pubkeys_at(now) {
            Ok(n) => Ok(n),
            Err(e) => {
                let _ = self.clue_pubkey_sweep_unix.compare_exchange(
                    now,
                    prev,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
                Err(e)
            }
        }
    }

    /// Take one directory slot unless the directory is at its cap.
    fn reserve_clue_slot(&self) -> bool {
        let cap = self.max_clue_pubkey_entries.load(Ordering::Relaxed);
        self.clue_pubkey_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < cap).then_some(cur + 1)
            })
            .is_ok()
    }

    #[cfg(test)]
    pub(crate) fn set_max_clue_pubkey_entries(&self, max: usize) {
        self.max_clue_pubkey_entries.store(max, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn clue_pubkey_count(&self) -> usize {
        self.clue_pubkey_count.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn set_max_omr_metadata_enc_entries(&self, max: usize) {
        self.max_omr_metadata_enc_entries
            .store(max, Ordering::Relaxed);
    }

    /// Lookup clue PK + ownership proof + key_version.
    pub fn get_clue_public_key_entry(
        &self,
        payment_pubkey: &[u8; 32],
    ) -> Result<Option<CluePublicKeyEntry>> {
        let bucket = crate::clue_ownership::clue_key_bucket(payment_pubkey);
        Ok(self
            .omr_clue_pubkeys
            .get(clue_registry_key(bucket, payment_pubkey))?
            .and_then(|v| {
                parse_clue_row(&v).map(|r| {
                    (
                        r.key_version,
                        r.ownership_proof.to_vec(),
                        r.clue_pk.to_vec(),
                    )
                })
            }))
    }

    /// Every registration in one directory bucket. Inserts are serialized per
    /// bucket, so a bucket never holds more than
    /// [`crate::clue_ownership::MAX_CLUE_BUCKET_ENTRIES`] rows.
    pub fn list_clue_bucket(&self, bucket: u32) -> Result<Vec<ClueBucketEntry>> {
        if bucket >= crate::clue_ownership::CLUE_BUCKET_COUNT {
            return Err(LightWalletError::CacheError(format!(
                "clue key bucket {bucket} out of range"
            )));
        }
        let prefix = (bucket as u16).to_be_bytes();
        let mut out = Vec::new();
        for row in self.omr_clue_pubkeys.scan_prefix(prefix) {
            let (k, v) = row?;
            let Ok(payment_pubkey) = <[u8; 32]>::try_from(&k[2..]) else {
                continue;
            };
            if let Some(r) = parse_clue_row(&v) {
                out.push((
                    payment_pubkey,
                    r.key_version,
                    r.ownership_proof.to_vec(),
                    r.clue_pk.to_vec(),
                ));
            }
        }
        Ok(out)
    }

    /// Drop orphan OMR clue hints older than [`OMR_CLUE_HINT_TTL_SECS`] (S21).
    ///
    /// The full meta-tree scan runs at most once per 60s. A read of one tx
    /// hash still drops that entry when it is expired.
    pub fn prune_expired_omr_clue_hints(&self) -> Result<()> {
        let now = omr_hint_unix_now();
        // M16: periodic stale clue-pubkey sweep alongside hint expiry.
        if let Err(e) = self.prune_stale_clue_pubkeys_at(now) {
            debug!(
                target: "lightwalletd::cache",
                "stale clue-pubkey sweep failed: {e}"
            );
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

/// Lowers a row counter by `n` without wrapping below zero. A plain compare-exchange
/// loop: `fetch_update` is deprecated on current Rust, and this builds on the 1.97 MSRV.
fn saturating_sub_count(counter: &AtomicUsize, n: usize) {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        match counter.compare_exchange_weak(
            cur,
            cur.saturating_sub(n),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}
