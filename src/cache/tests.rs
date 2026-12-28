#[allow(unused_imports)]
use super::*;
use crate::compact_block::{CompactBlock, CompactOutput, CompactTx};

/// sled's db flock is released when the last tree drops, which can lag
/// a few milliseconds behind `drop` while other tests are saturating the
/// machine. Retry only that contention.
fn retry_on_sled_lock<T, E: std::fmt::Display>(
    path: &str,
    mut open: impl FnMut() -> std::result::Result<T, E>,
) -> T {
    let mut last = None;
    for _ in 0..40 {
        match open() {
            Ok(val) => return val,
            Err(e) => {
                let msg = e.to_string();
                if !msg.contains("could not acquire lock") {
                    panic!("reopen {path}: {msg}");
                }
                last = Some(msg);
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
    panic!("sled lock not released for {path}: {last:?}");
}

fn reopen_cache(path: &str) -> Cache {
    retry_on_sled_lock(path, || Cache::new(path))
}

fn reopen_sled(path: &str) -> sled::Db {
    retry_on_sled_lock(path, || sled::open(path))
}

/// Generate a deterministic 32-byte coin value that is always a valid
/// canonical `pallas::Base` field element.  We hash the height with
/// blake3 and clear the top two bits so the value is < p (the pallas
/// base-field modulus is ~2^254, so clearing bits 255+254 is sufficient).
fn make_valid_coin(height: u32) -> [u8; 32] {
    let mut coin = *blake3::hash(&height.to_le_bytes()).as_bytes();
    coin[31] &= 0x3F; // clear top 2 bits → value < 2^254 < p
    coin
}

fn make_test_block(height: u32) -> CompactBlock {
    CompactBlock {
        height,
        hash: [height as u8; 32],
        prev_hash: [height.wrapping_sub(1) as u8; 32],
        timestamp: 1000 + height as u64,
        txs: vec![CompactTx {
            tx_hash: [height as u8; 32],
            outputs: vec![CompactOutput {
                coin: make_valid_coin(height),
                encrypted_note: vec![0xAA; 100],
                value_commit: vec![0xBB; 33],
                token_commit: [0xCC; 32],
                omr_clue: vec![],
                omr_metadata_enc: vec![],
                func_code: 0,
            }],
            nullifiers: vec![[height as u8; 32]],
            fee: 100,
        }],
        dao_calls: vec![],
        func_events: vec![],
    }
}

fn make_empty_block(height: u32) -> CompactBlock {
    CompactBlock {
        height,
        hash: [height as u8; 32],
        prev_hash: [height.wrapping_sub(1) as u8; 32],
        timestamp: 1000 + height as u64,
        txs: vec![],
        dao_calls: vec![],
        func_events: vec![],
    }
}

fn make_multi_output_block(height: u32, n_outputs: usize) -> CompactBlock {
    let outputs = (0..n_outputs)
        .map(|i| CompactOutput {
            coin: make_valid_coin(height.wrapping_add(i as u32).wrapping_mul(1000)),
            encrypted_note: vec![0xAA; 100],
            value_commit: vec![0xBB; 33],
            token_commit: [0xCC; 32],
            omr_clue: vec![],
            omr_metadata_enc: vec![],
            func_code: 0,
        })
        .collect();
    CompactBlock {
        height,
        hash: [height as u8; 32],
        prev_hash: [height.wrapping_sub(1) as u8; 32],
        timestamp: 1000 + height as u64,
        txs: vec![CompactTx {
            tx_hash: [height as u8; 32],
            outputs,
            nullifiers: vec![],
            fee: 100,
        }],
        dao_calls: vec![],
        func_events: vec![],
    }
}

#[test]
fn missing_tip_block_is_repaired_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    {
        let cache = Cache::new(&path).unwrap();
        cache.insert_compact_block(&make_test_block(0)).unwrap();
        cache.insert_compact_block(&make_test_block(1)).unwrap();
        cache.insert_compact_block(&make_test_block(2)).unwrap();
        assert_eq!(cache.get_tip().unwrap().unwrap().0, 2);
    }
    {
        let db = reopen_sled(&path);
        let blocks = db.open_tree("lightwalletd_compact_blocks").unwrap();
        blocks.remove(2u32.to_be_bytes()).unwrap();
        db.flush().unwrap();
    }
    let cache = reopen_cache(&path);
    let (height, _) = cache.get_tip().unwrap().unwrap();
    assert_eq!(height, 1);
    assert!(cache.get_compact_block(2).unwrap().is_none());
    assert!(cache.get_compact_block(1).unwrap().is_some());
}

#[test]
fn tip_chain_facts_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let hash = [7u8; 32];
    assert!(cache.tip_chain_facts_for(1, &hash).unwrap().is_none());
    cache.set_tip_chain_facts(1, &hash, 20, "123").unwrap();
    assert_eq!(
        cache.tip_chain_facts_for(1, &hash).unwrap().unwrap(),
        (20, "123".into())
    );
    assert!(cache.tip_chain_facts_for(2, &hash).unwrap().is_none());
    assert!(cache.tip_chain_facts_for(1, &[8u8; 32]).unwrap().is_none());
}

#[test]
fn interrupted_rewind_resumes_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    {
        let cache = Cache::new(&path).unwrap();
        cache.insert_compact_block(&make_test_block(0)).unwrap();
        cache.insert_compact_block(&make_test_block(1)).unwrap();
        cache.insert_compact_block(&make_test_block(2)).unwrap();
    }
    {
        let db = reopen_sled(&path);
        let meta = db.open_tree(META_TREE).unwrap();
        meta.insert(META_REWINDING_TO, &1u32.to_be_bytes()).unwrap();
        db.flush().unwrap();
    }
    let cache = reopen_cache(&path);
    let (height, _) = cache.get_tip().unwrap().unwrap();
    assert_eq!(height, 1);
    assert!(cache.get_compact_block(2).unwrap().is_none());
    assert!(cache.get_compact_block(1).unwrap().is_some());
    assert!(cache.meta.get(META_REWINDING_TO).unwrap().is_none());
}

#[test]
fn first_missing_hash_finds_a_hole() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    cache.insert_compact_block(&make_test_block(0)).unwrap();
    cache.insert_compact_block(&make_test_block(1)).unwrap();
    cache.insert_compact_block(&make_test_block(3)).unwrap();
    assert_eq!(cache.first_missing_hash(0, 3).unwrap(), Some(2));
    assert_eq!(cache.first_missing_hash(0, 1).unwrap(), None);
}

#[test]
fn tip_fetched_unix_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    assert_eq!(cache.tip_fetched_unix().unwrap(), 0);
    cache.set_tip_fetched_unix(1_700_000_000).unwrap();
    assert_eq!(cache.tip_fetched_unix().unwrap(), 1_700_000_000);
}

#[test]
fn test_notes_range_includes_empty_heights() {
    // S19: empty / missing heights must still occupy a slot.
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    cache.insert_compact_block(&make_test_block(10)).unwrap();
    cache.insert_compact_block(&make_empty_block(11)).unwrap();
    cache.insert_compact_block(&make_test_block(12)).unwrap();

    let notes = cache.get_encrypted_notes_range(10, 13).unwrap();
    assert_eq!(notes.len(), 4);
    assert_eq!(notes[0].0, 10);
    assert_eq!(notes[0].1.len(), 1);
    assert_eq!(notes[1].0, 11);
    assert!(notes[1].1.is_empty());
    assert_eq!(notes[2].0, 12);
    assert_eq!(notes[2].1.len(), 1);
    assert_eq!(notes[3].0, 13);
    assert!(notes[3].1.is_empty());
}

#[test]
fn test_notes_range_skips_ciphertext_when_clue_present() {
    // P2: detector path only needs encrypted_note when omr_clue is empty.
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let mut with_clue = make_test_block(20);
    with_clue.txs[0].outputs[0].omr_clue = vec![0x11; 16];
    let mut no_clue = make_test_block(21);
    no_clue.txs[0].outputs[0].omr_clue.clear();

    cache.insert_compact_block(&with_clue).unwrap();
    cache.insert_compact_block(&no_clue).unwrap();

    let notes = cache.get_encrypted_notes_range(20, 21).unwrap();
    assert!(notes[0].1[0].encrypted_note.is_empty());
    assert!(!notes[0].1[0].omr_clue.is_empty());
    assert!(!notes[1].1[0].encrypted_note.is_empty());
    assert!(notes[1].1[0].omr_clue.is_empty());
}

#[test]
fn test_omr_clue_hint_first_writer_wins() {
    // S3: existing clue must not be overwritten.
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let tx_hash = [9u8; 32];
    let first = vec![0xAAu8; 16];
    let second = vec![0xBBu8; 16];
    cache
        .store_omr_clue_hint(&tx_hash, first.clone(), None)
        .unwrap();
    assert!(cache.has_omr_clue_hint(&tx_hash).unwrap());

    // Simulate server first-writer-wins: skip store when hint exists.
    if !cache.has_omr_clue_hint(&tx_hash).unwrap() {
        cache
            .store_omr_clue_hint(&tx_hash, second.clone(), None)
            .unwrap();
    }

    // Apply to block and verify first clue was kept.
    let mut block = make_multi_output_block(1, 1);
    block.txs[0].tx_hash = tx_hash;
    cache.apply_omr_clue_hints(&mut block).unwrap();
    assert_eq!(block.txs[0].outputs[0].omr_clue, first);
    assert_ne!(block.txs[0].outputs[0].omr_clue, second);
}

#[test]
fn test_omr_clue_hint_applies_to_first_empty_only() {
    // S20: one clue must not be copied onto every empty output.
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let clue = vec![0x42u8; 16];
    let tx_hash = [7u8; 32];
    cache
        .store_omr_clue_hint(&tx_hash, clue.clone(), None)
        .unwrap();

    let mut block = make_multi_output_block(1, 3);
    block.txs[0].tx_hash = tx_hash;
    cache.apply_omr_clue_hints(&mut block).unwrap();

    assert_eq!(block.txs[0].outputs[0].omr_clue, clue);
    assert!(block.txs[0].outputs[1].omr_clue.is_empty());
    assert!(block.txs[0].outputs[2].omr_clue.is_empty());
    assert!(
        cache.has_omr_clue_hint(&tx_hash).unwrap(),
        "hint kept until TTL"
    );

    // Re-applying to an already-merged block must not attach it again.
    cache.apply_omr_clue_hints(&mut block).unwrap();
    assert_eq!(block.txs[0].outputs[0].omr_clue, clue);
    assert!(block.txs[0].outputs[1].omr_clue.is_empty());
    assert!(block.txs[0].outputs[2].omr_clue.is_empty());
}

#[test]
fn test_same_clue_bytes_apply_to_each_named_output() {
    // Change and fee hints are encryptions to the same key and may share
    // bytes. Each named output still needs its own copy or that output
    // is absent from the digest.
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let clue = vec![0x42u8; 16];
    let tx_hash = [8u8; 32];
    cache
        .store_omr_clue_hint(&tx_hash, clue.clone(), Some(1))
        .unwrap();
    cache
        .store_omr_clue_hint(&tx_hash, clue.clone(), Some(2))
        .unwrap();

    let mut block = make_multi_output_block(1, 3);
    block.txs[0].tx_hash = tx_hash;
    cache.apply_omr_clue_hints(&mut block).unwrap();

    assert!(block.txs[0].outputs[0].omr_clue.is_empty());
    assert_eq!(block.txs[0].outputs[1].omr_clue, clue);
    assert_eq!(block.txs[0].outputs[2].omr_clue, clue);
}

#[test]
fn test_omr_clue_hint_survives_reorg() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    for h in 0..5 {
        cache.insert_compact_block(&make_test_block(h)).unwrap();
    }
    let clue = vec![0x5Au8; 16];
    let mut block = make_multi_output_block(5, 2);
    let tx_hash = [0xE5u8; 32];
    block.txs[0].tx_hash = tx_hash;
    cache
        .store_omr_clue_hint(&tx_hash, clue.clone(), None)
        .unwrap();

    cache.insert_compact_block(&block).unwrap();
    let stored = cache.get_compact_block(5).unwrap().unwrap();
    assert_eq!(stored.txs[0].outputs[0].omr_clue, clue);

    cache.rewind_to_height(4).unwrap();
    assert!(cache.get_compact_block(5).unwrap().is_none());

    // darkfid re-serves the block without clues.
    cache.insert_compact_block(&block).unwrap();
    let stored = cache.get_compact_block(5).unwrap().unwrap();
    assert_eq!(stored.txs[0].outputs[0].omr_clue, clue);
    assert!(stored.txs[0].outputs[1].omr_clue.is_empty());
}

#[test]
fn test_omr_clue_hint_applies_to_explicit_output_index() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let clue = vec![0x99u8; 16];
    let tx_hash = [8u8; 32];
    cache
        .store_omr_clue_hint(&tx_hash, clue.clone(), Some(2))
        .unwrap();

    let mut block = make_multi_output_block(1, 3);
    block.txs[0].tx_hash = tx_hash;
    cache.apply_omr_clue_hints(&mut block).unwrap();

    assert!(block.txs[0].outputs[0].omr_clue.is_empty());
    assert!(block.txs[0].outputs[1].omr_clue.is_empty());
    assert_eq!(block.txs[0].outputs[2].omr_clue, clue);
}

#[test]
fn test_cache_insert_and_retrieve() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let block = make_test_block(42);
    cache.insert_compact_block(&block).unwrap();

    let retrieved = cache.get_compact_block(42).unwrap().unwrap();
    assert_eq!(retrieved.height, 42);
    assert_eq!(retrieved.hash, block.hash);
    assert_eq!(retrieved.txs.len(), 1);

    let tip = cache.get_tip().unwrap().unwrap();
    assert_eq!(tip.0, 42);
    assert_eq!(tip.1, block.hash);
}

#[test]
fn test_cache_range_query() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    for h in 0..10 {
        cache.insert_compact_block(&make_test_block(h)).unwrap();
    }

    let range = cache.get_compact_blocks_range(3, 7).unwrap();
    assert_eq!(range.len(), 5);
    assert_eq!(range[0].height, 3);
    assert_eq!(range[4].height, 7);
}

#[test]
fn test_cache_rewind() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    for h in 0..10 {
        cache.insert_compact_block(&make_test_block(h)).unwrap();
    }

    cache.rewind_to_height(5).unwrap();

    // Blocks 0-5 should exist
    assert!(cache.get_compact_block(5).unwrap().is_some());
    // Blocks 6-9 should be deleted
    assert!(cache.get_compact_block(6).unwrap().is_none());
    assert!(cache.get_compact_block(9).unwrap().is_none());

    let tip = cache.get_tip().unwrap().unwrap();
    assert_eq!(tip.0, 5);
}

#[test]
fn historical_genesis_insert_does_not_rewind_tip() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    cache.insert_compact_block(&make_test_block(1)).unwrap();
    cache.insert_compact_block(&make_test_block(2)).unwrap();
    assert_eq!(cache.get_tip().unwrap().unwrap().0, 2);

    cache.insert_compact_block(&make_test_block(0)).unwrap();
    assert_eq!(
        cache.get_tip().unwrap().unwrap().0,
        2,
        "backfilling height 0 must not rewind tip"
    );
    assert!(cache.get_compact_block(0).unwrap().is_some());
    let backfilled = cache.get_tip_tree_state().unwrap().unwrap().1;

    let dir_seq = tempfile::tempdir().unwrap();
    let sequential = Cache::new(dir_seq.path().to_str().unwrap()).unwrap();
    for h in 0..3 {
        sequential
            .insert_compact_block(&make_test_block(h))
            .unwrap();
    }
    assert_eq!(
        sequential.get_tip_tree_state().unwrap().unwrap().1,
        backfilled,
        "backfill must replay coins after the surviving snapshot"
    );
}

#[test]
fn test_cache_prune_below_height() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    for h in 0..20 {
        cache.insert_compact_block(&make_test_block(h)).unwrap();
    }

    // Prune blocks below height 10
    cache.prune_below_height(10).unwrap();

    // Blocks 0-9 should be deleted
    for h in 0..10 {
        assert!(
            cache.get_compact_block(h).unwrap().is_none(),
            "Block {h} should have been pruned"
        );
    }

    // Blocks 10-19 should still exist
    for h in 10..20 {
        assert!(
            cache.get_compact_block(h).unwrap().is_some(),
            "Block {h} should still exist"
        );
    }

    // Tip should be unchanged
    let tip = cache.get_tip().unwrap().unwrap();
    assert_eq!(tip.0, 19);
}

#[test]
fn test_cache_prune_with_retention() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    for h in 0..100 {
        cache.insert_compact_block(&make_test_block(h)).unwrap();
    }

    // Prune with retention window of 50 (tip=99, prune below 49)
    cache.prune_with_retention(50).unwrap();

    // Block 48 should be pruned
    assert!(cache.get_compact_block(48).unwrap().is_none());
    // Block 49 should still exist
    assert!(cache.get_compact_block(49).unwrap().is_some());
    // Block 99 should still exist
    assert!(cache.get_compact_block(99).unwrap().is_some());
}

#[test]
fn snapshot_retained_on_interval_and_tip_rewind_drops_higher_prune_keeps() {
    // CompactBlock does not carry the block header's money-tree root, so
    // snapshot state_root stays blake3(tree_data). See the server snapshot
    // test — do not invent a second root here.
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    for h in 0..=(MERKLE_SNAPSHOT_INTERVAL + 1) {
        cache.insert_compact_block(&make_empty_block(h)).unwrap();
    }
    let tip = MERKLE_SNAPSHOT_INTERVAL + 1;
    assert_eq!(cache.get_tip().unwrap().unwrap().0, tip);
    assert_eq!(
        cache.snapshot_heights().unwrap(),
        vec![0, MERKLE_SNAPSHOT_INTERVAL, tip],
        "interval boundary and the current tip, not every height"
    );
    let (meta_h, meta_tree) = cache.get_tip_tree_state().unwrap().unwrap();
    assert_eq!(meta_h, tip);
    assert_eq!(cache.merkle_snapshot(tip).unwrap().unwrap(), meta_tree);

    cache.rewind_to_height(1000).unwrap();
    assert_eq!(cache.get_tip().unwrap().unwrap().0, 1000);
    assert!(cache.get_compact_block(tip).unwrap().is_none());
    assert!(
        cache
            .merkle_snapshot(MERKLE_SNAPSHOT_INTERVAL)
            .unwrap()
            .is_none()
    );
    assert!(cache.merkle_snapshot(tip).unwrap().is_none());
    assert_eq!(cache.snapshot_heights().unwrap(), vec![0, 1000]);
    assert!(cache.merkle_snapshot(0).unwrap().is_some());

    cache.prune_below_height(10).unwrap();
    assert!(
        cache.get_compact_block(0).unwrap().is_none(),
        "prune drops the compact block"
    );
    assert!(
        cache.merkle_snapshot(0).unwrap().is_some(),
        "prune keeps the snapshot"
    );
    assert!(cache.merkle_snapshot(1000).unwrap().is_some());
    assert_eq!(cache.snapshot_heights().unwrap(), vec![0, 1000]);
}

#[test]
fn test_cache_prune_zero_is_noop() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    cache.insert_compact_block(&make_test_block(0)).unwrap();
    cache.prune_below_height(0).unwrap();

    // Block 0 should still exist
    assert!(cache.get_compact_block(0).unwrap().is_some());
}

#[test]
fn test_cache_overwrite_same_height() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let block_v1 = make_test_block(100);
    cache.insert_compact_block(&block_v1).unwrap();

    // Insert a different block at the same height (simulate reorg)
    let mut block_v2 = make_test_block(100);
    block_v2.hash = [0xFF; 32]; // different hash
    cache.insert_compact_block(&block_v2).unwrap();

    let retrieved = cache.get_compact_block(100).unwrap().unwrap();
    assert_eq!(retrieved.hash, [0xFF; 32], "latest insert should win");
}

#[test]
fn test_cache_range_ordering_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    // Insert out of order
    for h in [5u32, 3, 1, 4, 2] {
        cache.insert_compact_block(&make_test_block(h)).unwrap();
    }

    let range = cache.get_compact_blocks_range(1, 5).unwrap();
    assert_eq!(range.len(), 5);
    for (i, block) in range.iter().enumerate() {
        assert_eq!(
            block.height,
            (i + 1) as u32,
            "blocks should be in ascending order"
        );
    }
}

#[test]
fn test_clue_public_key_roundtrip_strips_u64_version() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let payment_pk = [0x11u8; 32];
    // UnifOMR clue public key wire length; the pattern must not equal a
    // mis-read of the row header.
    let clue_pk: Vec<u8> = (0..2_596u32).map(|i| (i % 251) as u8).collect();
    let key_version = 1_785_630_000u64; // LE: low 4 nonzero, high 4 zero
    let proof = vec![0xABu8; 64];

    cache
        .store_clue_public_key(&payment_pk, &clue_pk, key_version, &proof)
        .unwrap();
    let (ver, got_proof, got_clue) = cache
        .get_clue_public_key_entry(&payment_pk)
        .unwrap()
        .unwrap();
    assert_eq!(ver, key_version);
    assert_eq!(got_proof, proof);
    assert_eq!(got_clue, clue_pk);

    // Same version + same key is idempotent.
    cache
        .store_clue_public_key(&payment_pk, &clue_pk, key_version, &proof)
        .unwrap();
    assert_eq!(
        cache
            .get_clue_public_key_entry(&payment_pk)
            .unwrap()
            .unwrap()
            .2,
        clue_pk
    );
    // The row is listed in exactly its own directory bucket.
    let bucket = crate::clue_ownership::clue_key_bucket(&payment_pk);
    let listed = cache.list_clue_bucket(bucket).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, payment_pk);
    assert_eq!(listed[0].3, clue_pk);
    let other = (bucket + 1) % crate::clue_ownership::CLUE_BUCKET_COUNT;
    assert!(cache.list_clue_bucket(other).unwrap().is_empty());
    assert!(
        cache
            .list_clue_bucket(crate::clue_ownership::CLUE_BUCKET_COUNT)
            .is_err()
    );
}

#[test]
fn empty_tip_tree_matches_wallet_zero_sentinel() {
    use darkfi_sdk::crypto::{MerkleNode, MerkleTree};
    use darkfi_sdk::pasta::group::ff::Field;
    use darkfi_sdk::pasta::pallas;
    let tip = Cache::empty_tip_tree();
    let mut wallet = MerkleTree::new(u32::MAX as usize);
    wallet.append(MerkleNode::from(pallas::Base::ZERO));
    assert_eq!(tip.root(0).unwrap(), wallet.root(0).unwrap());
}

#[test]
fn coin_to_merkle_node_accepts_canonical_bytes() {
    let coin = make_valid_coin(7);
    assert!(Cache::coin_to_merkle_node(&coin).is_ok());
    let mut bad = [0xFFu8; 32];
    bad[31] = 0xFF;
    // All-0xFF is not a canonical pallas::Base.
    assert!(Cache::coin_to_merkle_node(&bad).is_err());
}

#[test]
fn tip_merkle_reloads_across_restart() {
    let dir_fresh = tempfile::tempdir().unwrap();
    let dir_restart = tempfile::tempdir().unwrap();
    let fresh = Cache::new(dir_fresh.path().to_str().unwrap()).unwrap();
    for h in 0..6 {
        fresh.insert_compact_block(&make_test_block(h)).unwrap();
    }
    {
        let cache = Cache::new(dir_restart.path().to_str().unwrap()).unwrap();
        for h in 0..3 {
            cache.insert_compact_block(&make_test_block(h)).unwrap();
        }
        cache.flush().unwrap();
    }
    let restarted = reopen_cache(dir_restart.path().to_str().unwrap());
    for h in 3..6 {
        restarted.insert_compact_block(&make_test_block(h)).unwrap();
    }
    assert_eq!(
        fresh.get_tip_tree_state().unwrap(),
        restarted.get_tip_tree_state().unwrap()
    );
}

#[test]
fn expired_omr_clue_hint_dropped_on_read_without_full_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let tx_hash = [0x42u8; 32];
    cache
        .store_omr_clue_hint(&tx_hash, vec![1, 2, 3], Some(0))
        .unwrap();
    assert!(cache.has_omr_clue_hint(&tx_hash).unwrap());
    cache.omr_hint_sweep_unix.store(u64::MAX, Ordering::Relaxed);
    cache
        .omr_clue_hint_meta
        .insert(tx_hash.as_slice(), &0u64.to_le_bytes())
        .unwrap();
    assert!(!cache.has_omr_clue_hint(&tx_hash).unwrap());
    assert!(
        !cache
            .omr_clue_hints
            .contains_key(tx_hash.as_slice())
            .unwrap()
    );
    assert!(!cache.omr_clue_index_taken(&tx_hash, 0).unwrap());
}

#[test]
fn cache_format_stamped_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let cache = Cache::new(path).unwrap();
    let raw = cache
        .meta
        .get(META_CACHE_FORMAT)
        .unwrap()
        .expect("format key");
    let ver = u32::from_be_bytes(raw.as_ref().try_into().unwrap());
    assert_eq!(ver, CACHE_FORMAT_VERSION);
    drop(cache);
    let _reopen = reopen_cache(path);
}

/// darkfid sends blocks without clues. A rebuild for a new format has to take
/// them from the blocks it deletes.
#[test]
fn a_new_cache_format_keeps_the_clues_of_the_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let cache = Cache::new(path).unwrap();
    let from_darkfid = make_multi_output_block(0, 2);
    let mut block = from_darkfid.clone();
    block.txs[0].outputs[1].omr_clue = vec![0x5A; 16];
    block.txs[0].outputs[1].omr_metadata_enc = vec![0x5B; 16];
    cache.insert_compact_block(&block).unwrap();
    let old = (CACHE_FORMAT_VERSION - 1).to_be_bytes();
    cache.meta.insert(META_CACHE_FORMAT, &old).unwrap();
    drop(cache);

    let cache = reopen_cache(path);
    assert!(cache.get_tip().unwrap().is_none());
    assert!(cache.get_compact_block(0).unwrap().is_none());
    cache.insert_compact_block(&from_darkfid).unwrap();
    let outputs = &cache.get_compact_block(0).unwrap().unwrap().txs[0].outputs;
    assert!(outputs[0].omr_clue.is_empty());
    assert_eq!(outputs[1].omr_clue, [0x5A; 16]);
    assert_eq!(outputs[1].omr_metadata_enc, [0x5B; 16]);
}

#[test]
fn clue_key_version_one_replaces_proof_and_rejects_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let payment_pk = [0x22u8; 32];
    let clue = vec![1u8, 2, 3, 4];
    assert!(
        cache
            .store_clue_public_key(&payment_pk, &clue, 0, &[1])
            .is_err()
    );
    cache
        .store_clue_public_key(&payment_pk, &clue, 1, &[9])
        .unwrap();
    cache
        .store_clue_public_key(&payment_pk, &clue, 1, &[8, 8])
        .unwrap();
    let (ver, proof, got) = cache
        .get_clue_public_key_entry(&payment_pk)
        .unwrap()
        .unwrap();
    assert_eq!(ver, 1);
    assert_eq!(proof, vec![8, 8]);
    assert_eq!(got, clue);
    assert!(
        cache
            .store_clue_public_key(&payment_pk, &[9], 1, &[1])
            .is_err()
    );
    cache
        .store_clue_public_key(&payment_pk, &[7], 2, &[3])
        .unwrap();
    let (ver, _, got) = cache
        .get_clue_public_key_entry(&payment_pk)
        .unwrap()
        .unwrap();
    assert_eq!(ver, 2);
    assert_eq!(got, vec![7]);
    assert!(
        cache
            .store_clue_public_key(&payment_pk, &[7], 1, &[3])
            .is_err()
    );
}

#[test]
fn same_height_overwrite_does_not_duplicate_merkle_leaves() {
    let once_dir = tempfile::tempdir().unwrap();
    let twice_dir = tempfile::tempdir().unwrap();
    let once = Cache::new(once_dir.path().to_str().unwrap()).unwrap();
    once.insert_compact_block(&make_test_block(0)).unwrap();
    let twice = Cache::new(twice_dir.path().to_str().unwrap()).unwrap();
    twice.insert_compact_block(&make_test_block(0)).unwrap();
    let mut again = make_test_block(0);
    again.hash = [0xAB; 32];
    twice.insert_compact_block(&again).unwrap();
    assert_eq!(
        once.get_tip_tree_state().unwrap(),
        twice.get_tip_tree_state().unwrap()
    );
}

#[test]
fn corrupt_tip_tree_is_rebuilt_before_append() {
    let broken_dir = tempfile::tempdir().unwrap();
    let fresh_dir = tempfile::tempdir().unwrap();
    let broken_path = broken_dir.path().to_str().unwrap();
    {
        let cache = Cache::new(broken_path).unwrap();
        for h in 0..4 {
            cache.insert_compact_block(&make_test_block(h)).unwrap();
        }
        cache
            .meta
            .insert(META_TIP_MERKLE_TREE, b"not-a-tree")
            .unwrap();
        cache.flush().unwrap();
    }
    let cache = reopen_cache(broken_path);
    cache.insert_compact_block(&make_test_block(4)).unwrap();
    let fresh = Cache::new(fresh_dir.path().to_str().unwrap()).unwrap();
    for h in 0..5 {
        fresh.insert_compact_block(&make_test_block(h)).unwrap();
    }
    assert_eq!(
        cache.get_tip_tree_state().unwrap(),
        fresh.get_tip_tree_state().unwrap()
    );
}

#[test]
fn omr_metadata_enc_survives_reorg_and_expires_on_ttl_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    for h in 0..4 {
        cache.insert_compact_block(&make_test_block(h)).unwrap();
    }
    let tx_hash = [0xE7u8; 32];
    let memo = b"encrypted-recipient-memo-payload".to_vec();
    cache
        .store_omr_metadata_enc(&tx_hash, memo.clone(), Some(0))
        .unwrap();
    assert!(cache.has_omr_metadata_enc(&tx_hash).unwrap());

    let mut block = make_multi_output_block(4, 2);
    block.txs[0].tx_hash = tx_hash;

    // First confirm merges the memo and retains it for potential reorgs.
    cache.insert_compact_block(&block).unwrap();
    let stored = cache.get_compact_block(4).unwrap().unwrap();
    assert_eq!(stored.txs[0].outputs[0].omr_metadata_enc, memo);
    assert!(stored.txs[0].outputs[1].omr_metadata_enc.is_empty());
    assert!(
        cache.has_omr_metadata_enc(&tx_hash).unwrap(),
        "metadata_enc must be retained until TTL expiry"
    );

    // Reorg rewinds block 4, then darkfid re-serves it without metadata.
    cache.rewind_to_height(3).unwrap();
    assert!(cache.get_compact_block(4).unwrap().is_none());
    cache.insert_compact_block(&block).unwrap();
    let remerged = cache.get_compact_block(4).unwrap().unwrap();
    assert_eq!(
        remerged.txs[0].outputs[0].omr_metadata_enc, memo,
        "memo must re-merge after reorg"
    );

    // Expire past the 24h TTL and verify sweep removes both data and timestamp rows.
    let now = omr_hint_unix_now();
    let expired_ts = now.saturating_sub(OMR_CLUE_HINT_TTL_SECS + 10);
    cache
        .omr_metadata_enc_meta
        .insert(tx_hash.as_slice(), &expired_ts.to_le_bytes())
        .unwrap();
    cache.sweep_expired_omr_clue_hints_at(now).unwrap();
    assert!(!cache.has_omr_metadata_enc(&tx_hash).unwrap());
    assert!(
        cache
            .omr_metadata_enc
            .get(tx_hash.as_slice())
            .unwrap()
            .is_none()
    );
    assert!(
        cache
            .omr_metadata_enc_meta
            .get(tx_hash.as_slice())
            .unwrap()
            .is_none()
    );
}

#[test]
fn omr_metadata_enc_row_without_ttl_counts_as_expired() {
    let now = 1_000_000u64;
    assert!(!omr_metadata_enc_row_expired(Some(&now.to_le_bytes()), now));
    let still_live = now - OMR_CLUE_HINT_TTL_SECS;
    assert!(!omr_metadata_enc_row_expired(
        Some(&still_live.to_le_bytes()),
        now
    ));
    let expired = still_live - 1;
    assert!(omr_metadata_enc_row_expired(
        Some(&expired.to_le_bytes()),
        now
    ));
    assert!(omr_metadata_enc_row_expired(Some(&[1, 2, 3]), now));
    assert!(omr_metadata_enc_row_expired(None, now));
}

#[test]
fn omr_metadata_enc_rejects_a_new_tx_when_entry_cap_is_full() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    cache.set_max_omr_metadata_enc_entries(1);

    let first = [0x31u8; 32];
    let second = [0x32u8; 32];
    cache
        .store_omr_metadata_enc(&first, b"memo-1".to_vec(), Some(0))
        .unwrap();
    let err = cache
        .store_omr_metadata_enc(&second, b"memo-2".to_vec(), Some(0))
        .unwrap_err();
    assert!(
        err.to_string().contains("omr metadata registry is full"),
        "{err}"
    );
    assert!(cache.has_omr_metadata_enc(&first).unwrap());
    assert!(!cache.has_omr_metadata_enc(&second).unwrap());

    // First writer wins: a repeat store for the live hash neither consumes a
    // free slot nor overwrites the original metadata.
    assert!(
        !cache
            .store_omr_metadata_enc_if_absent(&first, b"memo-1b".to_vec(), Some(1))
            .unwrap()
    );
    assert!(cache.has_omr_metadata_enc(&first).unwrap());
    assert!(!cache.has_omr_metadata_enc(&second).unwrap());
    let mut block = make_multi_output_block(1, 2);
    block.txs[0].tx_hash = first;
    cache.apply_omr_clue_hints(&mut block).unwrap();
    assert_eq!(block.txs[0].outputs[0].omr_metadata_enc, b"memo-1");
    assert!(block.txs[0].outputs[1].omr_metadata_enc.is_empty());
}

#[test]
fn legacy_omr_metadata_enc_without_meta_does_not_survive_startup_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let legacy = [0x11u8; 32];
    let live = [0x22u8; 32];
    {
        let db = sled::open(path).unwrap();
        let data = db.open_tree(OMR_METADATA_ENC_TREE).unwrap();
        let meta = db.open_tree(OMR_METADATA_ENC_META_TREE).unwrap();
        let mut legacy_row = 0u32.to_le_bytes().to_vec();
        legacy_row.extend_from_slice(b"legacy-memo");
        data.insert(legacy, legacy_row).unwrap();
        let mut live_row = 0u32.to_le_bytes().to_vec();
        live_row.extend_from_slice(b"live-memo");
        data.insert(live, live_row).unwrap();
        meta.insert(live, &omr_hint_unix_now().to_le_bytes())
            .unwrap();
        db.flush().unwrap();
    }

    let cache = reopen_cache(path);
    assert!(
        cache.omr_metadata_enc.get(legacy).unwrap().is_none(),
        "legacy ciphertext with no TTL must be deleted on startup sweep"
    );
    assert!(cache.omr_metadata_enc_meta.get(legacy).unwrap().is_none());
    assert!(
        cache.has_omr_metadata_enc(&live).unwrap(),
        "a row with a fresh TTL survives the same sweep"
    );
}

#[test]
fn legacy_omr_metadata_enc_without_meta_is_dropped_on_read() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let legacy = [0x44u8; 32];
    let mut row = 0u32.to_le_bytes().to_vec();
    row.extend_from_slice(b"legacy-memo");
    cache.omr_metadata_enc.insert(legacy, row).unwrap();

    assert!(!cache.has_omr_metadata_enc(&legacy).unwrap());
    assert!(cache.omr_metadata_enc.get(legacy).unwrap().is_none());

    // The uncounted delete must not wrap the admission counter.
    cache
        .store_omr_metadata_enc(&legacy, b"fresh".to_vec(), Some(0))
        .unwrap();
    assert!(cache.has_omr_metadata_enc(&legacy).unwrap());
}

#[test]
fn rewind_to_height_sweeps_every_derived_tree_and_handles_u32_max() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    for h in 0..=5u32 {
        cache.insert_compact_block(&make_test_block(h)).unwrap();
    }
    // Simulate a crash mid-rewind: compact_blocks[4] and [5] were deleted,
    // leaving orphan rows in block_hashes, hash_to_height, nullifiers, coins.
    cache.compact_blocks.remove(4u32.to_be_bytes()).unwrap();
    cache.compact_blocks.remove(5u32.to_be_bytes()).unwrap();
    let orphan_hash4 = [4u8; 32];
    let orphan_hash5 = [5u8; 32];
    assert!(cache.get_block_hash(4).unwrap().is_some());
    assert!(cache.nullifiers.get(5u32.to_be_bytes()).unwrap().is_some());
    assert!(cache.coins.get(5u32.to_be_bytes()).unwrap().is_some());

    cache.rewind_to_height(2).unwrap();

    assert_eq!(cache.get_tip().unwrap().unwrap().0, 2);
    for h in 3..=5u32 {
        assert!(cache.get_compact_block(h).unwrap().is_none());
        assert!(cache.get_block_hash(h).unwrap().is_none());
        assert!(cache.nullifiers.get(h.to_be_bytes()).unwrap().is_none());
        assert!(cache.coins.get(h.to_be_bytes()).unwrap().is_none());
    }
    assert!(cache.hash_to_height.get(orphan_hash4).unwrap().is_none());
    assert!(cache.hash_to_height.get(orphan_hash5).unwrap().is_none());

    // u32::MAX must not overflow `height + 1`; with no block at u32::MAX it
    // cleanly repairs to the highest block still on disk (height 2).
    cache.rewind_to_height(u32::MAX).unwrap();
    assert_eq!(cache.get_tip().unwrap().unwrap().0, 2);
}

#[test]
fn insert_overwrite_cleans_stale_hash_nullifiers_and_coins() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();

    let original = make_test_block(0);
    let old_hash = original.hash;
    cache.insert_compact_block(&original).unwrap();
    assert!(cache.hash_to_height.get(old_hash).unwrap().is_some());
    assert!(cache.nullifiers.get(0u32.to_be_bytes()).unwrap().is_some());
    assert!(cache.coins.get(0u32.to_be_bytes()).unwrap().is_some());

    // Overwrite height 0 with an empty block and a new hash.
    let mut replacement = make_empty_block(0);
    replacement.hash = [0xEE; 32];
    cache.insert_compact_block(&replacement).unwrap();

    assert!(cache.hash_to_height.get(old_hash).unwrap().is_none());
    assert_eq!(
        cache
            .hash_to_height
            .get([0xEE; 32])
            .unwrap()
            .unwrap()
            .as_ref(),
        &0u32.to_be_bytes()
    );
    assert!(cache.nullifiers.get(0u32.to_be_bytes()).unwrap().is_none());
    assert!(cache.coins.get(0u32.to_be_bytes()).unwrap().is_none());
    // Tip tree should now equal the empty sentinel tree (no coins left at height 0).
    let (_, tree_data) = cache.get_tip_tree_state().unwrap().unwrap();
    assert_eq!(
        tree_data,
        darkfi_serial::serialize(&Cache::empty_tip_tree())
    );
}

#[test]
fn open_reconciles_tip_merkle_mismatch_and_empty_reset_clears_merkle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    let expected_tree = {
        let cache = Cache::new(&path).unwrap();
        for h in 0..=3u32 {
            cache.insert_compact_block(&make_test_block(h)).unwrap();
        }
        let expected = cache.get_tip_tree_state().unwrap().unwrap();
        // Simulate crash leaving META_TIP_MERKLE_HEIGHT behind META_TIP_HEIGHT.
        cache
            .meta
            .insert(META_TIP_MERKLE_HEIGHT, &1u32.to_be_bytes())
            .unwrap();
        cache.flush().unwrap();
        expected
    };

    let reopened = reopen_cache(&path);
    assert_eq!(
        reopened.get_tip_tree_state().unwrap().unwrap(),
        expected_tree,
        "Cache::new must rebuild tip Merkle tree when tip_height != tip_merkle_height"
    );
    drop(reopened);

    // Now delete all compact blocks to trigger repair_missing_tip empty reset.
    {
        let db = reopen_sled(&path);
        db.open_tree(COMPACT_BLOCKS_TREE).unwrap().clear().unwrap();
        db.flush().unwrap();
    }
    let empty = reopen_cache(&path);
    assert!(empty.get_tip().unwrap().is_none());
    assert!(empty.get_tip_tree_state().unwrap().is_none());
    assert!(empty.latest_snapshot().unwrap().is_none());
}

#[test]
fn reconcile_rebuilds_unreadable_tip_merkle_tree() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap().to_string();
    let expected_tip = {
        let cache = Cache::new(&path).unwrap();
        cache.insert_compact_block(&make_empty_block(0)).unwrap();
        cache.insert_compact_block(&make_test_block(1)).unwrap();
        cache.insert_compact_block(&make_test_block(2)).unwrap();
        let expected_tip = cache.get_tip_tree_state().unwrap().unwrap();
        // A torn write leaves bytes that do not decode as a Merkle tree.
        cache
            .meta
            .insert(META_TIP_MERKLE_TREE, b"not a merkle tree".as_slice())
            .unwrap();
        cache.flush().unwrap();
        expected_tip
    };

    let reopened = reopen_cache(&path);
    assert_eq!(
        reopened.get_tip_tree_state().unwrap().unwrap(),
        expected_tip
    );
}

/// `count` distinct payment keys in directory bucket `bucket`.
fn payment_keys_in_bucket(bucket: u32, count: usize, tag: u8) -> Vec<[u8; 32]> {
    let mut out = Vec::with_capacity(count);
    let mut i = 0u64;
    while out.len() < count {
        i += 1;
        let mut h = blake3::Hasher::new();
        h.update(&[tag]);
        h.update(&i.to_le_bytes());
        let key = *h.finalize().as_bytes();
        if crate::clue_ownership::clue_key_bucket(&key) == bucket {
            out.push(key);
        }
    }
    out
}

const T0: u64 = 1_800_000_000;

/// Store `keys` from `start` on, at most the per-bucket rate per window.
fn fill_bucket(cache: &Cache, keys: &[[u8; 32]], start: u64) -> u64 {
    let per_window = CLUE_BUCKET_NEW_KEYS_PER_WINDOW as usize;
    let mut at = start;
    for (i, key) in keys.iter().enumerate() {
        at = start + (i / per_window) as u64 * CLUE_BUCKET_RATE_WINDOW_SECS;
        cache
            .store_clue_public_key_at(key, &[1; 8], 1, &[2; 4], at)
            .unwrap();
    }
    at
}

#[test]
fn clue_bucket_admits_a_bounded_number_of_new_keys_per_window() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let limit = CLUE_BUCKET_NEW_KEYS_PER_WINDOW as usize;
    let keys = payment_keys_in_bucket(3, limit + 2, 0x01);
    for key in &keys[..limit] {
        cache
            .store_clue_public_key_at(key, &[1; 8], 1, &[2; 4], T0)
            .unwrap();
    }
    let err = cache
        .store_clue_public_key_at(&keys[limit], &[1; 8], 1, &[2; 4], T0 + 10)
        .unwrap_err();
    assert!(
        matches!(err, ClueStoreError::Exhausted(msg) if msg.contains("too fast")),
        "{err:?}"
    );
    // Refreshes and rotations of registered keys are not new keys.
    cache
        .store_clue_public_key_at(&keys[0], &[1; 8], 1, &[3; 4], T0 + 11)
        .unwrap();
    cache
        .store_clue_public_key_at(&keys[1], &[9; 8], 2, &[3; 4], T0 + 12)
        .unwrap();
    // Another bucket has its own budget.
    let elsewhere = payment_keys_in_bucket(4, 1, 0x02);
    cache
        .store_clue_public_key_at(&elsewhere[0], &[1; 8], 1, &[2; 4], T0 + 13)
        .unwrap();
    // The next window admits new keys again.
    cache
        .store_clue_public_key_at(
            &keys[limit],
            &[1; 8],
            1,
            &[2; 4],
            T0 + CLUE_BUCKET_RATE_WINDOW_SECS,
        )
        .unwrap();
    assert_eq!(cache.list_clue_bucket(3).unwrap().len(), limit + 1);
}

#[test]
fn clue_bucket_full_of_fresh_keys_refuses_then_evicts_the_stalest() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let max = crate::clue_ownership::MAX_CLUE_BUCKET_ENTRIES;
    let keys = payment_keys_in_bucket(9, max + 2, 0x03);
    let last = fill_bucket(&cache, &keys[..max], T0);
    let now = last + CLUE_BUCKET_RATE_WINDOW_SECS;
    let err = cache
        .store_clue_public_key_at(&keys[max], &[1; 8], 1, &[2; 4], now)
        .unwrap_err();
    assert!(
        matches!(err, ClueStoreError::Exhausted(msg) if msg.contains("bucket is full")),
        "{err:?}"
    );
    assert_eq!(cache.list_clue_bucket(9).unwrap().len(), max);

    // The first window's keys are refreshed, so they are not the stalest.
    for key in &keys[..CLUE_BUCKET_NEW_KEYS_PER_WINDOW as usize] {
        cache
            .store_clue_public_key_at(key, &[1; 8], 1, &[2; 4], now)
            .unwrap();
    }
    // One second before the second window's keys turn stale, nothing fits.
    let per_window = CLUE_BUCKET_NEW_KEYS_PER_WINDOW as usize;
    let stale_at = T0 + CLUE_BUCKET_RATE_WINDOW_SECS + CLUE_KEY_STALE_SECS;
    assert!(matches!(
        cache.store_clue_public_key_at(&keys[max], &[1; 8], 1, &[2; 4], stale_at - 1),
        Err(ClueStoreError::Exhausted(_))
    ));
    // Then one of them makes room.
    cache
        .store_clue_public_key_at(&keys[max], &[1; 8], 1, &[2; 4], stale_at)
        .unwrap();
    let rows = cache.list_clue_bucket(9).unwrap();
    assert_eq!(rows.len(), max);
    assert!(rows.iter().any(|r| r.0 == keys[max]));
    let gone: Vec<_> = keys[..max]
        .iter()
        .filter(|k| cache.get_clue_public_key_entry(k).unwrap().is_none())
        .collect();
    assert_eq!(gone.len(), 1);
    assert!(
        keys[per_window..2 * per_window].contains(gone[0]),
        "the least recently refreshed stale row is evicted"
    );
    assert_eq!(cache.clue_pubkey_count(), max);
}

#[test]
fn clue_registry_full_evicts_only_stale_keys_from_the_same_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    cache.set_max_clue_pubkey_entries(2);
    let a = payment_keys_in_bucket(10, 2, 0x04);
    let b = payment_keys_in_bucket(11, 1, 0x05);
    let c = payment_keys_in_bucket(12, 1, 0x06);
    cache
        .store_clue_public_key_at(&a[0], &[1; 8], 1, &[2; 4], T0)
        .unwrap();
    cache
        .store_clue_public_key_at(&b[0], &[1; 8], 1, &[2; 4], T0)
        .unwrap();
    let err = cache
        .store_clue_public_key_at(&a[1], &[1; 8], 1, &[2; 4], T0 + 60)
        .unwrap_err();
    assert!(
        matches!(err, ClueStoreError::Exhausted(msg) if msg.contains("registry is full")),
        "{err:?}"
    );
    let later = T0 + CLUE_KEY_STALE_SECS;
    // M16: Once entries in buckets 10 and 11 go stale, an empty bucket (12) can
    // register after the cross-bucket stale sweep frees global capacity.
    cache
        .store_clue_public_key_at(&c[0], &[1; 8], 1, &[2; 4], later)
        .unwrap();
    assert!(cache.get_clue_public_key_entry(&a[0]).unwrap().is_none());
    assert!(cache.get_clue_public_key_entry(&b[0]).unwrap().is_none());
    assert!(cache.get_clue_public_key_entry(&c[0]).unwrap().is_some());
    assert_eq!(cache.clue_pubkey_count(), 1);

    // Fresh entries in another bucket are never evicted.
    cache
        .store_clue_public_key_at(&b[0], &[1; 8], 1, &[2; 4], later + 10)
        .unwrap();
    assert_eq!(cache.clue_pubkey_count(), 2);
    let err = cache
        .store_clue_public_key_at(&a[1], &[1; 8], 1, &[2; 4], later + 20)
        .unwrap_err();
    assert!(
        matches!(err, ClueStoreError::Exhausted(msg) if msg.contains("registry is full")),
        "{err:?}"
    );
    assert!(cache.get_clue_public_key_entry(&b[0]).unwrap().is_some());
    assert!(cache.get_clue_public_key_entry(&c[0]).unwrap().is_some());
    assert_eq!(cache.clue_pubkey_count(), 2);
}

#[test]
fn concurrent_clue_registrations_never_overfill_a_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let max = crate::clue_ownership::MAX_CLUE_BUCKET_ENTRIES;
    let free = 24usize;
    let racers = 48usize;
    let keys = payment_keys_in_bucket(77, max - free + racers, 0x07);
    let last = fill_bucket(&cache, &keys[..max - free], T0);
    let now = last + CLUE_BUCKET_RATE_WINDOW_SECS;
    let barrier = std::sync::Barrier::new(racers);
    let granted = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for key in &keys[max - free..] {
            let (cache, barrier, granted) = (&cache, &barrier, &granted);
            scope.spawn(move || {
                barrier.wait();
                match cache.store_clue_public_key_at(key, &[1; 8], 1, &[2; 4], now) {
                    Ok(()) => {
                        granted.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(ClueStoreError::Exhausted(_)) => {}
                    Err(e) => panic!("unexpected error: {e}"),
                }
            });
        }
    });
    assert_eq!(granted.load(Ordering::Relaxed), free);
    assert_eq!(cache.list_clue_bucket(77).unwrap().len(), max);
    assert_eq!(
        cache
            .omr_clue_pubkeys
            .scan_prefix(77u16.to_be_bytes())
            .count(),
        max
    );
    assert_eq!(cache.clue_pubkey_count(), max);
}

#[test]
fn malformed_clue_rows_are_replaced_and_evicted_first() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let keys = payment_keys_in_bucket(5, 2, 0x08);
    let mut row_key = 5u16.to_be_bytes().to_vec();
    row_key.extend_from_slice(&keys[0]);
    cache.omr_clue_pubkeys.insert(&row_key, &[0xFF; 7]).unwrap();
    cache.clue_pubkey_count.store(1, Ordering::Relaxed);
    assert!(cache.list_clue_bucket(5).unwrap().is_empty());
    assert!(cache.get_clue_public_key_entry(&keys[0]).unwrap().is_none());

    // With the directory full, a new key in the bucket evicts the malformed row.
    cache.set_max_clue_pubkey_entries(1);
    cache
        .store_clue_public_key_at(&keys[1], &[1; 8], 1, &[2; 4], T0)
        .unwrap();
    assert!(cache.omr_clue_pubkeys.get(&row_key).unwrap().is_none());
    assert_eq!(cache.list_clue_bucket(5).unwrap().len(), 1);

    // The registered key's own malformed row is replaced in place.
    let mut own = 5u16.to_be_bytes().to_vec();
    own.extend_from_slice(&keys[1]);
    cache.omr_clue_pubkeys.insert(&own, &[0xFF; 7]).unwrap();
    cache
        .store_clue_public_key_at(&keys[1], &[4; 8], 1, &[5; 4], T0 + 1)
        .unwrap();
    let (version, proof, clue) = cache.get_clue_public_key_entry(&keys[1]).unwrap().unwrap();
    assert_eq!((version, proof, clue), (1, vec![5; 4], vec![4; 8]));
}

/// A v0.3.21 directory row: `key_version u64 LE || proof_len u32 LE ||
/// ownership_proof || clue_pk`, with no magic and no refresh time.
fn legacy_clue_row(key_version: u64, proof: &[u8], clue_pk: &[u8]) -> Vec<u8> {
    let mut row = key_version.to_le_bytes().to_vec();
    row.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    row.extend_from_slice(proof);
    row.extend_from_slice(clue_pk);
    row
}

#[test]
fn legacy_clue_directory_tree_is_dropped_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let keys = payment_keys_in_bucket(21, 3, 0x09);
    {
        let db = reopen_sled(path);
        let legacy = db.open_tree(LEGACY_OMR_CLUE_PUBKEYS_TREE).unwrap();
        for (i, key) in keys.iter().enumerate() {
            let mut row_key = 21u16.to_be_bytes().to_vec();
            row_key.extend_from_slice(key);
            legacy
                .insert(
                    row_key,
                    legacy_clue_row(i as u64 + 1, &[2; 64], &[1; 2_596]),
                )
                .unwrap();
        }
        assert_eq!(legacy.len(), keys.len());
        db.flush().unwrap();
    }

    let cache = reopen_cache(path);
    let legacy_name: &[u8] = LEGACY_OMR_CLUE_PUBKEYS_TREE.as_bytes();
    assert!(
        !cache
            .db
            .tree_names()
            .iter()
            .any(|name| name.as_ref() == legacy_name),
        "the legacy tree is dropped"
    );
    assert_eq!(cache.clue_pubkey_count(), 0);
    assert!(cache.omr_clue_pubkeys.is_empty());
    assert!(cache.list_clue_bucket(21).unwrap().is_empty());
    for key in &keys {
        assert!(cache.get_clue_public_key_entry(key).unwrap().is_none());
    }

    // The v2 tree is kept across a restart.
    cache
        .store_clue_public_key_at(&keys[0], &[1; 8], 1, &[2; 4], T0)
        .unwrap();
    assert_eq!(cache.clue_pubkey_count(), 1);
    drop(cache);
    let cache = reopen_cache(path);
    assert_eq!(cache.clue_pubkey_count(), 1);
    assert_eq!(cache.list_clue_bucket(21).unwrap().len(), 1);
}

#[test]
fn clue_rows_need_magic_and_a_nonzero_version() {
    let row = encode_clue_row(7, T0, &[2; 4], &[1; 8]);
    assert_eq!(&row[..4], CLUE_ROW_MAGIC);
    let parsed = parse_clue_row(&row).unwrap();
    assert_eq!(
        (
            parsed.key_version,
            parsed.refreshed_unix,
            parsed.ownership_proof,
            parsed.clue_pk
        ),
        (7, T0, &[2u8; 4][..], &[1u8; 8][..])
    );

    // The v0.3.21 layout: 12-byte header, no magic.
    assert!(parse_clue_row(&legacy_clue_row(7, &[2; 64], &[1; 2_596])).is_none());
    // The v2 layout without its magic.
    assert!(parse_clue_row(&row[4..]).is_none());
    // Another magic.
    let mut other = row.clone();
    other[..4].copy_from_slice(b"CLD1");
    assert!(parse_clue_row(&other).is_none());
    // Truncated rows.
    assert!(parse_clue_row(&[]).is_none());
    assert!(parse_clue_row(CLUE_ROW_MAGIC).is_none());
    assert!(parse_clue_row(&row[..4 + 20]).is_none());
    // key_version 0.
    assert!(parse_clue_row(&encode_clue_row(0, T0, &[2; 4], &[1; 8])).is_none());
}

#[test]
fn concurrent_clue_hint_store_and_remove_retains_meta_across_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let clue0 = vec![0xA0u8; 16];
    let clue1 = vec![0xB1u8; 16];

    for round in 0..200u32 {
        let mut tx_hash = [0u8; 32];
        tx_hash[..4].copy_from_slice(&round.to_le_bytes());
        tx_hash[4] = 0x5A;

        cache
            .store_omr_clue_hint(&tx_hash, clue0.clone(), Some(0))
            .unwrap();

        let barrier = std::sync::Barrier::new(3);
        std::thread::scope(|scope| {
            let (cache, barrier, clue1) = (&cache, &barrier, &clue1);
            scope.spawn(move || {
                barrier.wait();
                cache.remove_omr_clue_hint_indices(&tx_hash, &[0]).unwrap();
            });
            scope.spawn(move || {
                barrier.wait();
                cache
                    .store_omr_clue_hint(&tx_hash, clue1.clone(), Some(1))
                    .unwrap();
            });
            scope.spawn(move || {
                barrier.wait();
                cache
                    .sweep_expired_omr_clue_hints_at(omr_hint_unix_now())
                    .unwrap();
            });
        });

        // Surviving clue for index 1 must retain TTL metadata and survive sweeps.
        assert!(
            cache.omr_clue_index_taken(&tx_hash, 1).unwrap(),
            "round {round}: clue index 1 lost during concurrent remove/sweep"
        );
        assert!(
            cache
                .omr_clue_hint_meta
                .get(tx_hash.as_slice())
                .unwrap()
                .is_some(),
            "round {round}: surviving clue lost TTL metadata"
        );

        cache
            .sweep_expired_omr_clue_hints_at(omr_hint_unix_now())
            .unwrap();
        assert!(
            cache.omr_clue_index_taken(&tx_hash, 1).unwrap(),
            "round {round}: surviving clue was wrongly swept as orphan"
        );

        let mut block = make_multi_output_block(round + 1, 2);
        block.txs[0].tx_hash = tx_hash;
        cache.apply_omr_clue_hints(&mut block).unwrap();
        assert_eq!(block.txs[0].outputs[1].omr_clue, clue1);
    }
}

#[test]
fn concurrent_omr_metadata_enc_enforces_first_writer_wins_and_retains_meta() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let tx_hash = [0x6Eu8; 32];
    let threads = 8usize;
    let barrier = std::sync::Barrier::new(threads);
    let winners = std::sync::Mutex::new(Vec::<(usize, Vec<u8>)>::new());

    std::thread::scope(|scope| {
        for i in 0..threads {
            let (cache, barrier, winners) = (&cache, &barrier, &winners);
            scope.spawn(move || {
                let payload = format!("memo-writer-{i}").into_bytes();
                barrier.wait();
                if cache
                    .store_omr_metadata_enc_if_absent(&tx_hash, payload.clone(), Some(i as u32))
                    .unwrap()
                {
                    winners.lock().unwrap().push((i, payload));
                }
            });
        }
    });

    let winners = winners.into_inner().unwrap();
    assert_eq!(
        winners.len(),
        1,
        "exactly one concurrent writer must win first-writer-wins"
    );
    let (win_idx, win_payload) = &winners[0];
    assert!(
        cache
            .omr_metadata_enc_meta
            .get(tx_hash.as_slice())
            .unwrap()
            .is_some()
    );
    cache
        .sweep_expired_omr_clue_hints_at(omr_hint_unix_now())
        .unwrap();
    assert!(cache.has_omr_metadata_enc(&tx_hash).unwrap());

    let mut block = make_multi_output_block(1, threads);
    block.txs[0].tx_hash = tx_hash;
    cache.apply_omr_clue_hints(&mut block).unwrap();
    assert_eq!(
        block.txs[0].outputs[*win_idx].omr_metadata_enc,
        *win_payload
    );
}

/// Verify 8 concurrent callers racing to claim the same `(tx_hash, output_index)`
/// via `store_omr_clue_hint_if_absent` produce exactly one winner, retain TTL
/// metadata, and survive `sweep_expired_omr_clue_hints_at`.
#[test]
fn concurrent_omr_clue_hint_same_index_enforces_first_writer_wins_and_retains_meta() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let threads = 8usize;
    let target_index = 1u32;

    for round in 0..16u32 {
        let mut tx_hash = [0u8; 32];
        tx_hash[..4].copy_from_slice(&round.to_le_bytes());
        tx_hash[4] = 0x7Cu8;

        let barrier = std::sync::Barrier::new(threads);
        let winners = std::sync::Mutex::new(Vec::<(usize, Vec<u8>)>::new());

        std::thread::scope(|scope| {
            for i in 0..threads {
                let (cache, barrier, winners) = (&cache, &barrier, &winners);
                scope.spawn(move || {
                    let clue = vec![0xC0u8.wrapping_add(i as u8); 16];
                    barrier.wait();
                    if cache
                        .store_omr_clue_hint_if_absent(&tx_hash, clue.clone(), Some(target_index))
                        .unwrap()
                    {
                        winners.lock().unwrap().push((i, clue));
                    }
                });
            }
        });

        let winners = winners.into_inner().unwrap();
        assert_eq!(
            winners.len(),
            1,
            "round {round}: exactly one concurrent writer must win the same (tx_hash, output_index)"
        );
        let (_, win_clue) = &winners[0];
        assert_eq!(
            cache.omr_clue_hints_count.load(Ordering::Acquire),
            round as usize + 1,
            "round {round}: losing racers must not leak clue-hint admission slots"
        );
        assert!(
            cache
                .omr_clue_hint_meta
                .get(tx_hash.as_slice())
                .unwrap()
                .is_some(),
            "round {round}: winning clue hint must retain TTL metadata"
        );

        cache
            .sweep_expired_omr_clue_hints_at(omr_hint_unix_now())
            .unwrap();
        assert!(
            cache.omr_clue_index_taken(&tx_hash, target_index).unwrap(),
            "round {round}: winning clue hint must survive expiry sweep"
        );
        assert!(
            cache
                .omr_clue_hint_meta
                .get(tx_hash.as_slice())
                .unwrap()
                .is_some(),
            "round {round}: TTL metadata must survive expiry sweep"
        );

        let mut block = make_multi_output_block(round + 1, 3);
        block.txs[0].tx_hash = tx_hash;
        cache.apply_omr_clue_hints(&mut block).unwrap();
        assert!(block.txs[0].outputs[0].omr_clue.is_empty());
        assert_eq!(
            block.txs[0].outputs[target_index as usize].omr_clue,
            *win_clue
        );
        assert!(block.txs[0].outputs[2].omr_clue.is_empty());
    }
}
