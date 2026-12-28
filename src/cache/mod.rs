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

//! Cache layer for the lightwallet server.
//!
//! Uses sled 0.34 to store:
//! - Compact blocks indexed by height
//! - Block hash ↔ height bidirectional index
//! - Money-tree snapshots (`merkle_snapshots`): one serialized tree every
//!   1024 blocks, plus the current tip. Prune does not delete these.
//! - Server metadata (chain tip, version)
//!
//! Blocks are derived from the darkfid full node and can be rebuilt from
//! scratch if corrupted or deleted. Clues and clue keys come from wallets.
//!
//! A new `CACHE_FORMAT_VERSION` deletes the cached blocks at the next start, and
//! they are read from darkfid again. Clues of recent blocks came from wallets, so
//! they are kept. sled is unmaintained; another store would need the same step.

// Using bincode for compact block serialization (serde-based) to avoid
// lifetime issues with darkfi_serial's async derive macros.
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tracing::{debug, error, info, warn};

use crate::{
    compact_block::CompactBlock,
    error::{LightWalletError, Result},
};

mod blocks;
mod omr;
#[allow(unused_imports)]
use omr::*;
#[cfg(test)]
mod tests;

// sled tree names
pub(super) const META_TREE: &str = "lightwalletd_meta";
pub(super) const COMPACT_BLOCKS_TREE: &str = "lightwalletd_compact_blocks";
pub(super) const BLOCK_HASHES_TREE: &str = "lightwalletd_block_hashes";
pub(super) const HASH_TO_HEIGHT_TREE: &str = "lightwalletd_hash_to_height";
pub(super) const NULLIFIERS_TREE: &str = "lightwalletd_nullifiers";
pub(super) const COINS_TREE: &str = "lightwalletd_coins";
/// Height (u32 big-endian) → serialized `MerkleTree`.
///
/// Disk: one tree per [`MERKLE_SNAPSHOT_INTERVAL`] blocks, plus the current
/// tip. A non-aligned previous tip is replaced when the chain advances.
pub(super) const MERKLE_SNAPSHOTS_TREE: &str = "lightwalletd_merkle_snapshots";
pub(super) const OMR_CLUE_HINTS_TREE: &str = "lightwalletd_omr_clue_hints";
pub(super) const OMR_CLUE_HINT_META_TREE: &str = "lightwalletd_omr_clue_hint_meta";
/// `bucket (u16 BE) || payment_pubkey` → registration. The bucket prefix lets
/// GetClueKeyBucket list one bucket with a prefix scan.
pub(super) const OMR_CLUE_PUBKEYS_TREE: &str = "lightwalletd_omr_clue_key_buckets_v2";
/// Clue-key directory rows from v0.3.21 and earlier, with a 12-byte header and
/// no magic prefix. [`Cache::new`] drops this tree on open.
pub(super) const LEGACY_OMR_CLUE_PUBKEYS_TREE: &str = "lightwalletd_omr_clue_key_buckets";
pub(super) const OMR_METADATA_ENC_TREE: &str = "lightwalletd_omr_metadata_enc";
pub(super) const OMR_METADATA_ENC_META_TREE: &str = "lightwalletd_omr_metadata_enc_meta";

/// Stored clue public key registry entry: `(key_version, ownership_proof, clue_pk)`.
pub type CluePublicKeyEntry = (u64, Vec<u8>, Vec<u8>);

/// One directory row: `(payment_pubkey, key_version, ownership_proof, clue_pk)`.
pub type ClueBucketEntry = ([u8; 32], u64, Vec<u8>, Vec<u8>);

/// Hard cap on registered entries in `omr_clue_pubkeys` to bound sled disk growth.
pub const MAX_CLUE_PUBKEY_ENTRIES: usize = 100_000;

/// A clue-key registration not refreshed for this long is stale.
///
/// When a new payment key finds its bucket (or the whole directory) full, the
/// least recently refreshed entry of that bucket is evicted if it is stale.
/// Fresher entries are never evicted: the registration fails as full instead.
/// Payment keys are free to generate, so without eviction a bucket filled once
/// would refuse every later recipient in it for good.
pub const CLUE_KEY_STALE_SECS: u64 = 7 * 86_400;

/// Minimum interval between full cross-bucket stale clue-pubkey sweeps.
pub const CLUE_PUBKEY_SWEEP_SECS: u64 = 60;

/// Sharded per-`tx_hash` mutex count for serializing OMR clue-hint and
/// encrypted-metadata mutations together with their TTL meta trees.
pub(super) const OMR_TX_LOCK_SHARDS: usize = 64;

/// New payment keys one directory bucket admits per
/// [`CLUE_BUCKET_RATE_WINDOW_SECS`]. Refreshes and key rotations of an
/// already registered payment key are not counted. Filling an empty bucket
/// takes at least 1024 / 64 windows (16 hours).
pub const CLUE_BUCKET_NEW_KEYS_PER_WINDOW: u32 = 64;

/// Length of the per-bucket new-key window.
pub const CLUE_BUCKET_RATE_WINDOW_SECS: u64 = 3_600;

/// Why [`Cache::store_clue_public_key`] did not store a registration.
#[derive(Debug, thiserror::Error)]
pub enum ClueStoreError {
    /// Malformed, stale, or conflicting registration.
    #[error("{0}")]
    Rejected(String),
    /// No room: the bucket or the directory is full of fresh entries, or the
    /// bucket's new-key budget for this window is spent.
    #[error("{0}")]
    Exhausted(&'static str),
    /// Storage failure.
    #[error(transparent)]
    Cache(#[from] LightWalletError),
}

impl From<sled::Error> for ClueStoreError {
    fn from(e: sled::Error) -> Self {
        Self::Cache(e.into())
    }
}

/// New-key admission for one clue-directory bucket. Its mutex also
/// serializes every write to the bucket.
#[derive(Default)]
pub(super) struct ClueBucketState {
    /// Unix seconds the current new-key window started.
    pub(super) window_start: u64,
    /// New payment keys admitted in the current window.
    pub(super) new_keys: u32,
}

/// Hard cap on pending `omr_metadata_enc` rows. Same order as
/// [`MAX_CLUE_PUBKEY_ENTRIES`]. A new tx hash is refused when the registry is
/// full; an existing hash may still be replaced.
pub const MAX_OMR_METADATA_ENC_ENTRIES: usize = 100_000;

/// On-disk cache layout version. Bump when compact-block bincode, a stored DAO
/// payload or tree names change incompatibly. A new store is stamped with it; a mismatch
/// clears derived block rows so the poller rebuilds them from darkfid (clue
/// keys are kept).
pub(super) const CACHE_FORMAT_VERSION: u32 = 3;

/// OMR clue hints expire this many seconds after they were stored (S21).
///
/// Hints are not consumed on merge, so this bounds both slow confirms and the
/// reorg window in which a rewound block can get its clue re-merged.
pub const OMR_CLUE_HINT_TTL_SECS: u64 = 86_400;
/// Full hint-meta scan period. A single expired key is still dropped on read.
pub(super) const OMR_CLUE_HINT_SWEEP_SECS: u64 = 60;
/// Max opaque recipient OMR metadata size (DoS / cache bloat).
pub const MAX_OMR_METADATA_ENC_BYTES: usize = 448;

// Meta keys
pub(super) const META_TIP_HEIGHT: &[u8] = b"tip_height";
pub(super) const META_TIP_HASH: &[u8] = b"tip_hash";
pub(super) const META_TIP_MERKLE_TREE: &[u8] = b"tip_merkle_tree";
pub(super) const META_TIP_MERKLE_HEIGHT: &[u8] = b"tip_merkle_height";
pub(super) const META_CACHE_FORMAT: &[u8] = b"cache_format";
pub(super) const META_TIP_FETCHED_UNIX: &[u8] = b"tip_fetched_unix";
/// Height the in-progress rewind must reach. Cleared only after the tip matches.
pub(super) const META_REWINDING_TO: &[u8] = b"rewinding_to";
/// `height || hash || block_target || difficulty` for the tip those facts describe.
pub(super) const META_TIP_CHAIN_FACTS: &[u8] = b"tip_chain_facts";
pub(super) const META_PRUNED_BELOW_HEIGHT: &[u8] = b"pruned_below_height";

/// Checkpoints retained in the tip Money Merkle tree (matches wallet clients).
pub(super) const TIP_TREE_CHECKPOINTS: usize = 100;

/// Write a Money-tree snapshot every this many blocks, and always at the tip.
///
/// Matches the client's minimum padded bucket. Disk cost is one serialized
/// `MerkleTree` per 1024 blocks, plus the current tip (replaced in place when
/// the tip is not itself a 1024 boundary).
pub const MERKLE_SNAPSHOT_INTERVAL: u32 = 1024;

/// In-memory tip Money tree. `height` is the block this tree already includes.
pub(super) struct LiveTipTree {
    pub(super) height: Option<u32>,
    pub(super) tree: darkfi_sdk::crypto::MerkleTree,
    /// Persisted bytes did not deserialize. The next append rebuilds from coins.
    pub(super) load_failed: bool,
}

/// Cache layer backed by sled, storing compact blocks and indices.
pub struct Cache {
    /// The sled database
    pub(super) db: sled::Db,
    /// Compact blocks: height (u32 big-endian) → serialized CompactBlock
    pub(super) compact_blocks: sled::Tree,
    /// Block hashes: height (u32 big-endian) → hash ([u8; 32])
    pub(super) block_hashes: sled::Tree,
    /// Reverse index: hash ([u8; 32]) → height (u32 big-endian)
    pub(super) hash_to_height: sled::Tree,
    /// Nullifiers per height: height (u32 big-endian) → serialized Vec<[u8; 32]>
    pub(super) nullifiers: sled::Tree,
    /// Coin commitments per height: height (u32 big-endian) → serialized Vec<[u8; 32]>
    pub(super) coins: sled::Tree,
    /// Money-tree snapshots: height (u32 big-endian) → serialized MerkleTree.
    /// Not deleted by [`Cache::prune_below_height`].
    pub(super) merkle_snapshots: sled::Tree,
    /// Pending OMR clues keyed by tx hash (32 bytes) → clue bytes
    pub(super) omr_clue_hints: sled::Tree,
    /// Parallel tree: tx_hash → u64 LE unix timestamp when the hint was stored (S21).
    pub(super) omr_clue_hint_meta: sled::Tree,
    /// UnifOMR clue-key directory: `bucket (u16 BE) || payment_pubkey` →
    /// `"CLD2" || key_version u64 LE || refreshed_unix u64 LE ||
    /// proof_len u32 LE || ownership_proof || clue_pk`.
    pub(super) omr_clue_pubkeys: sled::Tree,
    /// Pending recipient-encrypted OMR metadata: tx_hash (32) → [output_index:u32 LE] || enc_bytes
    pub(super) omr_metadata_enc: sled::Tree,
    /// Parallel tree: tx_hash → u64 LE unix timestamp when `omr_metadata_enc` was stored.
    pub(super) omr_metadata_enc_meta: sled::Tree,
    /// Server metadata
    pub(super) meta: sled::Tree,
    /// Live tip Money tree. Loaded from sled on open; appends mutate this
    /// instead of deserializing the tip on every block.
    pub(super) tip_tree: Mutex<LiveTipTree>,
    /// Unix seconds of the last full OMR clue-hint meta scan.
    pub(super) omr_hint_sweep_unix: AtomicU64,
    /// Unix seconds of the last full cross-bucket stale clue-pubkey sweep.
    pub(super) clue_pubkey_sweep_unix: AtomicU64,
    /// Live entry count in `omr_clue_pubkeys` (avoids O(N) sled scans on insert).
    pub(super) clue_pubkey_count: AtomicUsize,
    /// One lock per clue-directory bucket, indexed by bucket number. Held for
    /// the whole check, eviction, and insert of a registration.
    pub(super) clue_buckets: Box<[Mutex<ClueBucketState>]>,
    /// Sharded per-`tx_hash` locks serializing `omr_clue_hints` /
    /// `omr_clue_hint_meta` and `omr_metadata_enc` / `omr_metadata_enc_meta`
    /// mutations, reads-with-expiry, and sweeps so data and TTL rows never race.
    pub(super) omr_tx_locks: Box<[Mutex<()>]>,
    /// Maximum number of distinct payment pubkeys permitted in `omr_clue_pubkeys`.
    pub(super) max_clue_pubkey_entries: AtomicUsize,
    /// Approximate live entry count in `omr_metadata_enc`.
    pub(super) omr_metadata_enc_count: AtomicUsize,
    /// Maximum number of distinct tx hashes permitted in `omr_metadata_enc`.
    pub(super) max_omr_metadata_enc_entries: AtomicUsize,
    /// Approximate live entry count in `omr_clue_hints` (avoids O(N) sled scans on insert).
    pub(super) omr_clue_hints_count: AtomicUsize,
}
