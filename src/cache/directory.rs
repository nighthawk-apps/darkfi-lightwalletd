/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

//! The UnifOMR clue-key directory on disk.
//!
//! One sled tree, keyed by payment public key, holds at most
//! [`MAX_DIRECTORY_ENTRIES`] registrations. The rules for accepting a key are
//! `blackhawk_unifomr::directory`'s, shared with the wallets.

use std::sync::{Arc, MutexGuard};

use blackhawk_unifomr::{
    CLUE_PK_WIRE_LEN, DirectoryEntry, DirectoryEpochId, KeyUpdate, KeyUpdateError,
    MAX_DIRECTORY_ENTRIES, OWNERSHIP_PROOF_LEN, check_directory_space, check_key_update,
    directory_epoch_id,
};

use super::*;

/// `payment_pubkey` → [`encode_row`].
const CLUE_DIRECTORY_TREE: &str = "lightwalletd_unifomr_v4_clue_dir";

/// A registration that was not refreshed for this long is removed. Wallets
/// register again when they start a session.
pub const CLUE_KEY_STALE_SECS: u64 = 7 * 86_400;

/// Shortest time between two searches for stale registrations.
const STALE_SWEEP_SECS: u64 = 60;

/// Row: `refreshed_unix u64 || key_version u64 || proof || clue key`, integers
/// little-endian.
const ROW_LEN: usize = 16 + OWNERSHIP_PROOF_LEN + CLUE_PK_WIRE_LEN;

/// The directory's content at one moment, as senders download it.
#[derive(Debug)]
pub struct DirectorySnapshot {
    pub epoch_id: DirectoryEpochId,
    /// In ascending order of payment key.
    pub entries: Vec<DirectoryEntry>,
}

/// Why a registration was not stored.
#[derive(Debug, thiserror::Error)]
pub enum ClueStoreError {
    /// Key or proof of the wrong length.
    #[error("{0}")]
    Malformed(&'static str),
    /// Version rule or full directory.
    #[error(transparent)]
    Refused(#[from] KeyUpdateError),
    /// The source registered too many new addresses.
    #[error("too many new clue keys from this address; retry later")]
    SourceLimit,
    #[error(transparent)]
    Cache(#[from] LightWalletError),
}

impl From<sled::Error> for ClueStoreError {
    fn from(e: sled::Error) -> Self {
        Self::Cache(e.into())
    }
}

pub(super) struct ClueDirectory {
    tree: sled::Tree,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Dropped by every change of the content.
    snapshot: Option<Arc<DirectorySnapshot>>,
    last_sweep_unix: u64,
}

fn encode_row(refreshed_unix: u64, entry: &DirectoryEntry) -> Vec<u8> {
    let mut row = Vec::with_capacity(ROW_LEN);
    row.extend_from_slice(&refreshed_unix.to_le_bytes());
    row.extend_from_slice(&entry.key_version.to_le_bytes());
    row.extend_from_slice(&entry.ownership_proof);
    row.extend_from_slice(&entry.clue_public_key);
    row
}

/// The refresh time and entry of a row; `None` when it is not one of ours.
pub(super) fn decode_row(key: &[u8], row: &[u8]) -> Option<(u64, DirectoryEntry)> {
    if row.len() != ROW_LEN {
        return None;
    }
    let (refreshed, rest) = row.split_first_chunk::<8>()?;
    let (version, rest) = rest.split_first_chunk::<8>()?;
    let (proof, clue_pk) = rest.split_at_checked(OWNERSHIP_PROOF_LEN)?;
    let entry = DirectoryEntry {
        payment_pubkey: key.try_into().ok()?,
        key_version: u64::from_le_bytes(*version),
        clue_public_key: clue_pk.to_vec(),
        ownership_proof: proof.to_vec(),
    };
    (entry.key_version > 0).then_some((u64::from_le_bytes(*refreshed), entry))
}

impl ClueDirectory {
    pub(super) fn open(db: &sled::Db) -> Result<Self> {
        Ok(Self {
            tree: db.open_tree(CLUE_DIRECTORY_TREE)?,
            state: Mutex::new(State::default()),
        })
    }

    /// Held for every read-check-write, so the size limit cannot be passed.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sweep(&self, state: &mut State, now: u64) -> Result<usize> {
        if now.saturating_sub(state.last_sweep_unix) < STALE_SWEEP_SECS {
            return Ok(0);
        }
        let mut stale = Vec::new();
        for item in self.tree.iter() {
            let (key, row) = item?;
            if decode_row(&key, &row)
                .is_none_or(|(at, _)| now.saturating_sub(at) >= CLUE_KEY_STALE_SECS)
            {
                stale.push(key);
            }
        }
        for key in &stale {
            // Before the change, so an error cannot leave an old snapshot.
            state.snapshot = None;
            self.tree.remove(key)?;
        }
        state.last_sweep_unix = now;
        if !stale.is_empty() {
            debug!(target: "lightwalletd::cache", "Removed {} stale clue keys", stale.len());
        }
        Ok(stale.len())
    }
}

impl Cache {
    /// Register or refresh a clue key whose ownership proof was verified.
    ///
    /// `admit` is asked once, and only when a new address would be added.
    pub fn store_clue_key(
        &self,
        entry: &DirectoryEntry,
        admit: impl FnOnce() -> bool,
    ) -> std::result::Result<KeyUpdate, ClueStoreError> {
        self.store_clue_key_at(entry, admit, omr_hint_unix_now())
    }

    pub(crate) fn store_clue_key_at(
        &self,
        entry: &DirectoryEntry,
        admit: impl FnOnce() -> bool,
        now: u64,
    ) -> std::result::Result<KeyUpdate, ClueStoreError> {
        if entry.clue_public_key.len() != CLUE_PK_WIRE_LEN {
            return Err(ClueStoreError::Malformed(
                "clue public key has the wrong length",
            ));
        }
        if entry.ownership_proof.len() != OWNERSHIP_PROOF_LEN {
            return Err(ClueStoreError::Malformed(
                "ownership proof has the wrong length",
            ));
        }
        let dir = &self.clue_directory;
        let mut state = dir.lock();
        dir.sweep(&mut state, now)?;
        let key = entry.payment_pubkey;
        let known = dir
            .tree
            .get(key)?
            .and_then(|row| decode_row(&key, &row))
            .map(|(_, known)| known);
        let update = check_key_update(
            known
                .as_ref()
                .map(|k| (k.key_version, k.clue_public_key.as_slice())),
            entry.key_version,
            &entry.clue_public_key,
        )?;
        match (update, known) {
            // Keep the stored proof. Signatures are randomized, so taking the
            // new one would change the epoch at every refresh and make every
            // sender download the directory again.
            (KeyUpdate::Unchanged, Some(known)) => {
                dir.tree.insert(key, encode_row(now, &known))?;
            }
            _ => {
                check_directory_space(update, dir.tree.len())?;
                if update == KeyUpdate::New && !admit() {
                    return Err(ClueStoreError::SourceLimit);
                }
                state.snapshot = None;
                dir.tree.insert(key, encode_row(now, entry))?;
            }
        }
        Ok(update)
    }

    /// The whole directory. Shared until the content changes.
    pub fn clue_directory(&self, network: u8) -> Result<Arc<DirectorySnapshot>> {
        self.clue_directory_at(network, omr_hint_unix_now())
    }

    pub(crate) fn clue_directory_at(
        &self,
        network: u8,
        now: u64,
    ) -> Result<Arc<DirectorySnapshot>> {
        let dir = &self.clue_directory;
        let mut state = dir.lock();
        dir.sweep(&mut state, now)?;
        if let Some(snapshot) = &state.snapshot {
            return Ok(Arc::clone(snapshot));
        }
        let mut entries = Vec::new();
        for item in dir.tree.iter() {
            let (key, row) = item?;
            entries.extend(decode_row(&key, &row).map(|(_, entry)| entry));
        }
        // Rows are only added below the limit; a longer snapshot would be
        // rejected by every wallet.
        entries.truncate(MAX_DIRECTORY_ENTRIES);
        let snapshot = Arc::new(DirectorySnapshot {
            epoch_id: directory_epoch_id(network, &entries),
            entries,
        });
        state.snapshot = Some(Arc::clone(&snapshot));
        Ok(snapshot)
    }

    /// Remove registrations older than [`CLUE_KEY_STALE_SECS`]. Does nothing
    /// when called again within a minute.
    pub(super) fn sweep_clue_directory(&self, now: u64) -> Result<usize> {
        let mut state = self.clue_directory.lock();
        self.clue_directory.sweep(&mut state, now)
    }

    #[cfg(test)]
    pub(crate) fn insert_raw_clue_row(&self, key: &[u8], row: &[u8]) {
        let mut state = self.clue_directory.lock();
        state.snapshot = None;
        self.clue_directory.tree.insert(key, row).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackhawk_unifomr::{find_directory_entry, validate_directory_snapshot};

    /// Later than the sweep that opening the cache does.
    static NOW: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| omr_hint_unix_now() + 1_000);

    /// A wallet's clue key.
    fn clue_key(wallet: u8) -> Vec<u8> {
        let (_, pk) = blackhawk_unifomr::clue_keypair_from_wallet(&[wallet; 32], 1).unwrap();
        blackhawk_unifomr::serialize_public_key(&pk)
    }

    static CLUE_KEYS: std::sync::LazyLock<[Vec<u8>; 3]> =
        std::sync::LazyLock::new(|| [7, 8, 9].map(clue_key));

    fn open() -> (tempfile::TempDir, Cache) {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
        (dir, cache)
    }

    fn entry(address: u32, key_version: u64, key: u8) -> DirectoryEntry {
        let mut payment_pubkey = [0; 32];
        payment_pubkey[..4].copy_from_slice(&address.to_be_bytes());
        DirectoryEntry {
            payment_pubkey,
            key_version,
            clue_public_key: CLUE_KEYS[usize::from(key - 7)].clone(),
            ownership_proof: vec![key; OWNERSHIP_PROOF_LEN],
        }
    }

    fn put(
        cache: &Cache,
        entry: &DirectoryEntry,
        now: u64,
    ) -> std::result::Result<KeyUpdate, ClueStoreError> {
        cache.store_clue_key_at(entry, || true, now)
    }

    #[test]
    fn snapshots_verify_and_change_only_with_the_content() {
        let (_dir, cache) = open();
        assert!(cache.clue_directory(1).unwrap().entries.is_empty());
        for address in [3, 1, 2] {
            put(&cache, &entry(address, 1, 7), *NOW).unwrap();
        }
        let first = cache.clue_directory(1).unwrap();
        validate_directory_snapshot(1, &first.epoch_id, &first.entries).unwrap();
        assert!(Arc::ptr_eq(&first, &cache.clue_directory(1).unwrap()));

        // A refresh has a new signature. The stored one stays, so senders do
        // not download the directory again.
        let mut refresh = entry(2, 1, 7);
        refresh.ownership_proof = vec![8; OWNERSHIP_PROOF_LEN];
        assert_eq!(
            put(&cache, &refresh, *NOW + 9).unwrap(),
            KeyUpdate::Unchanged
        );
        let same = cache.clue_directory(1).unwrap();
        assert_eq!(
            (&same.epoch_id, &same.entries),
            (&first.epoch_id, &first.entries)
        );

        let newer = entry(2, 2, 9);
        put(&cache, &newer, *NOW).unwrap();
        let second = cache.clue_directory(1).unwrap();
        assert_ne!(second.epoch_id, first.epoch_id);
        let listed = find_directory_entry(&second.entries, &newer.payment_pubkey);
        assert_eq!(listed, Some(&newer));
    }

    #[test]
    fn versions_never_go_back_or_change_their_key() {
        let (_dir, cache) = open();
        put(&cache, &entry(1, 5, 7), *NOW).unwrap();
        let refused = |e: &DirectoryEntry| match put(&cache, e, *NOW) {
            Err(ClueStoreError::Refused(reason)) => reason,
            other => panic!("{other:?}"),
        };
        assert!(matches!(
            refused(&entry(1, 4, 7)),
            KeyUpdateError::Rollback {
                known: 5,
                offered: 4
            }
        ));
        assert!(matches!(
            refused(&entry(1, 5, 8)),
            KeyUpdateError::Conflict(5)
        ));
        assert!(matches!(
            refused(&entry(2, 0, 8)),
            KeyUpdateError::ZeroVersion
        ));
        let mut short = entry(3, 1, 8);
        short.clue_public_key.pop();
        assert!(matches!(
            put(&cache, &short, *NOW),
            Err(ClueStoreError::Malformed(_))
        ));
        assert_eq!(cache.clue_directory(1).unwrap().entries, [entry(1, 5, 7)]);
    }

    #[test]
    fn a_full_directory_takes_updates_but_no_new_address() {
        let (_dir, cache) = open();
        for address in 0..MAX_DIRECTORY_ENTRIES as u32 {
            put(&cache, &entry(address, 1, 7), *NOW).unwrap();
        }
        let full = || match put(&cache, &entry(9_999, 1, 7), *NOW) {
            Err(ClueStoreError::Refused(reason)) => reason,
            other => panic!("{other:?}"),
        };
        assert!(matches!(full(), KeyUpdateError::DirectoryFull));
        assert_eq!(
            put(&cache, &entry(0, 2, 8), *NOW).unwrap(),
            KeyUpdate::Replace
        );
        assert_eq!(
            put(&cache, &entry(1, 1, 7), *NOW).unwrap(),
            KeyUpdate::Unchanged
        );
        assert!(matches!(full(), KeyUpdateError::DirectoryFull));

        // Only the refreshed address outlives the rest, and there is room again.
        let later = *NOW + CLUE_KEY_STALE_SECS;
        put(&cache, &entry(1, 1, 7), later - 100).unwrap();
        put(&cache, &entry(9_999, 1, 7), later).unwrap();
        let listed: Vec<_> = cache.clue_directory(1).unwrap().entries.clone();
        assert_eq!(listed, [entry(1, 1, 7), entry(9_999, 1, 7)]);
    }

    #[test]
    fn only_new_addresses_count_against_the_source() {
        let (_dir, cache) = open();
        let refused = cache.store_clue_key_at(&entry(1, 1, 7), || false, *NOW);
        assert!(matches!(refused, Err(ClueStoreError::SourceLimit)));
        assert!(cache.clue_directory(1).unwrap().entries.is_empty());
        put(&cache, &entry(1, 1, 7), *NOW).unwrap();
        let ask = || -> bool { panic!("a listed address needs no admission") };
        cache.store_clue_key_at(&entry(1, 1, 7), ask, *NOW).unwrap();
        cache.store_clue_key_at(&entry(1, 2, 8), ask, *NOW).unwrap();
    }

    #[test]
    fn concurrent_registrations_never_overfill() {
        let (_dir, cache) = open();
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let cache = &cache;
                scope.spawn(move || {
                    for address in 0..200 {
                        let _ = put(cache, &entry(thread * 1_000 + address, 1, 7), *NOW);
                    }
                });
            }
        });
        let directory = cache.clue_directory(1).unwrap();
        assert_eq!(directory.entries.len(), MAX_DIRECTORY_ENTRIES);
        validate_directory_snapshot(1, &directory.epoch_id, &directory.entries).unwrap();
    }

    #[test]
    fn foreign_rows_are_not_listed_and_are_swept() {
        let (_dir, cache) = open();
        cache.insert_raw_clue_row(b"short", &[0; ROW_LEN]);
        cache.insert_raw_clue_row(&[1; 32], b"row");
        cache.insert_raw_clue_row(&[2; 32], &[0; ROW_LEN]);
        assert!(cache.clue_directory(1).unwrap().entries.is_empty());
        assert_eq!(cache.sweep_clue_directory(*NOW).unwrap(), 3);
        assert_eq!(cache.sweep_clue_directory(*NOW + 1).unwrap(), 0);
    }

    #[test]
    fn the_directory_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let cache = Cache::new(path).unwrap();
        put(&cache, &entry(1, 3, 7), *NOW).unwrap();
        cache.flush().unwrap();
        drop(cache);
        let cache = crate::cache::tests::reopen_cache(path);
        assert_eq!(cache.clue_directory(1).unwrap().entries, [entry(1, 3, 7)]);
    }

    #[test]
    fn clue_directory_sweeps_expired_entries_on_read() {
        let (_dir, cache) = open();
        put(&cache, &entry(1, 1, 7), *NOW).unwrap();
        let before = cache.clue_directory_at(1, *NOW).unwrap();
        assert_eq!(before.entries.len(), 1);
        assert_eq!(
            cache
                .clue_directory_at(1, *NOW + CLUE_KEY_STALE_SECS - 1)
                .unwrap()
                .entries
                .len(),
            1
        );
        let after = cache
            .clue_directory_at(1, *NOW + CLUE_KEY_STALE_SECS + STALE_SWEEP_SECS)
            .unwrap();
        assert!(after.entries.is_empty());
        assert_ne!(after.epoch_id, before.epoch_id);

        // Also expires directly without an intermediate read.
        let t = *NOW + CLUE_KEY_STALE_SECS + STALE_SWEEP_SECS;
        put(&cache, &entry(2, 1, 8), t).unwrap();
        assert_eq!(cache.clue_directory_at(1, t).unwrap().entries.len(), 1);
        assert!(
            cache
                .clue_directory_at(1, t + CLUE_KEY_STALE_SECS)
                .unwrap()
                .entries
                .is_empty()
        );
    }
}
