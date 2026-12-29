#[allow(unused_imports)]
use super::*;

#[cfg(not(feature = "unifomr"))]
#[test]
fn trial_decrypt_is_the_default_build() {
    const { assert!(!cfg!(feature = "unifomr")) };
}

#[cfg(feature = "unifomr")]
#[test]
fn unifomr_stays_behind_an_explicit_feature() {
    const { assert!(cfg!(feature = "unifomr")) };
}

#[test]
fn end_height_zero_resolves_to_cached_tip() {
    let dir = tempfile::tempdir().unwrap();
    let cache = crate::cache::Cache::new(dir.path().to_str().unwrap()).unwrap();
    assert!(resolve_block_range(&cache, 0, 0).is_err());

    cache
        .insert_compact_block(&crate::compact_block::CompactBlock {
            height: 40,
            hash: [9u8; 32],
            prev_hash: [0u8; 32],
            timestamp: 1,
            txs: vec![],
            dao_calls: vec![],
            func_events: vec![],
        })
        .unwrap();
    assert_eq!(resolve_block_range(&cache, 0, 0).unwrap(), (0, 40));
    assert_eq!(resolve_block_range(&cache, 10, 0).unwrap(), (10, 40));
    assert_eq!(resolve_block_range(&cache, 0, 10_000).unwrap(), (0, 40));
    assert!(resolve_block_range(&cache, 41, 0).is_err());

    cache
        .insert_compact_block(&crate::compact_block::CompactBlock {
            height: 20_000,
            hash: [8u8; 32],
            prev_hash: [0u8; 32],
            timestamp: 2,
            txs: vec![],
            dao_calls: vec![],
            func_events: vec![],
        })
        .unwrap();
    assert!(resolve_block_range(&cache, 0, 0).is_err());
    assert_eq!(
        resolve_block_range(&cache, 19_000, 0).unwrap(),
        (19_000, 20_000)
    );
}

#[test]
fn digest_stops_before_first_missing_height() {
    let dir = tempfile::tempdir().unwrap();
    let cache = crate::cache::Cache::new(dir.path().to_str().unwrap()).unwrap();
    assert_eq!(digest_evaluable_end(&cache, 0, 5).unwrap(), (None, false));

    for h in [10u32, 11, 12, 14, 15] {
        cache
            .insert_compact_block(&crate::compact_block::CompactBlock {
                height: h,
                hash: [h as u8; 32],
                prev_hash: [h.wrapping_sub(1) as u8; 32],
                timestamp: h as u64,
                txs: vec![],
                dao_calls: vec![],
                func_events: vec![],
            })
            .unwrap();
    }
    // Fully cached window below the tip.
    assert_eq!(
        digest_evaluable_end(&cache, 10, 12).unwrap(),
        (Some(12), true)
    );
    // Interior hole at 13: evaluate only 10..=12, never 14/15.
    assert_eq!(
        digest_evaluable_end(&cache, 10, 15).unwrap(),
        (Some(12), false)
    );
    // Hole at the window start: nothing evaluable.
    assert_eq!(digest_evaluable_end(&cache, 13, 15).unwrap(), (None, false));
    // End beyond tip: truncate at tip, incomplete.
    assert_eq!(
        digest_evaluable_end(&cache, 14, 20).unwrap(),
        (Some(15), false)
    );
    // Start beyond tip.
    assert_eq!(digest_evaluable_end(&cache, 16, 20).unwrap(), (None, false));
    // Hole at 0 below the first cached block.
    assert_eq!(digest_evaluable_end(&cache, 0, 12).unwrap(), (None, false));
}

#[test]
fn height_span_rejects_wraparound() {
    assert!(height_span(0, u32::MAX).unwrap() > MAX_BLOCKS_PER_REQUEST as u64);
    assert!(reject_oversized_window(0, u32::MAX).is_err());
    assert!(reject_oversized_window(10, 9).is_err());
    assert_eq!(reject_oversized_window(1, 1).unwrap(), 1);
    assert_eq!(reject_oversized_window(1, 10_000).unwrap(), 10_000);
    assert!(reject_oversized_window(1, 10_001).is_err());
}

#[test]
fn snapshot_integrity_hash_covers_height_tree_and_nullifiers() {
    let a = snapshot_integrity_hash(10, b"tree", b"nf");
    let b = snapshot_integrity_hash(10, b"tree", b"nf");
    assert_eq!(a, b);
    assert_ne!(snapshot_integrity_hash(11, b"tree", b"nf"), a);
    assert_ne!(snapshot_integrity_hash(10, b"TREE", b"nf"), a);
    assert_ne!(snapshot_integrity_hash(10, b"tree", b"NF"), a);
    assert_ne!(blake3::hash(b"tree").as_bytes(), &a);
}

#[test]
fn trusted_proxy_match_exact_and_cidr() {
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(ip_matches_proxy_entry(loopback, "127.0.0.1"));
    assert!(ip_matches_proxy_entry(loopback, "127.0.0.0/8"));
    assert!(!ip_matches_proxy_entry(loopback, "10.0.0.0/8"));
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    assert!(ip_matches_proxy_entry(v6, "::1"));
    assert!(ip_matches_proxy_entry(v6, "::1/128"));
    assert!(ip_matches_proxy_entry(
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        "fd00::/8"
    ));
    assert!(!ip_matches_proxy_entry(v6, "fd00::/8"));
    let trusted = vec!["127.0.0.1".to_string()];
    // nginx appends; leftmost hop is client-spoofable and must be ignored.
    assert_eq!(
        client_ip_from_forwarded("1.2.3.4, 203.0.113.9, 127.0.0.1", &trusted),
        "203.0.113.9".parse::<IpAddr>().ok()
    );
    assert_eq!(
        client_ip_from_forwarded("203.0.113.9", &trusted),
        "203.0.113.9".parse::<IpAddr>().ok()
    );
}

fn test_block(height: u32, prev: u8) -> crate::compact_block::CompactBlock {
    let mut hash = [0u8; 32];
    hash[..4].copy_from_slice(&height.to_be_bytes());
    crate::compact_block::CompactBlock {
        height,
        hash,
        prev_hash: [prev; 32],
        timestamp: 1_000 + height as u64,
        txs: vec![],
        dao_calls: vec![],
        func_events: vec![],
    }
}

fn test_service(cache: Arc<Cache>) -> (LightWalletService, tokio::sync::watch::Sender<u32>) {
    let (tx, rx) = tokio::sync::watch::channel(0u32);
    let endpoint = url::Url::parse("http://127.0.0.1:9").unwrap();
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(endpoint));
    let svc = LightWalletService::with_limits(
        cache,
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );
    (svc, tx)
}

#[test]
fn padded_range_accepts_power_of_two_bucket_and_rejects_short() {
    // Exactly 1024, ending at the tip.
    assert!(padded_range_rejection(0, 1023, 1023, MAX_BLOCKS_PER_REQUEST).is_none());
    // Power of two, not aligned to zero, ending before the tip.
    assert!(padded_range_rejection(100, 1123, 5_000, MAX_BLOCKS_PER_REQUEST).is_none());
    assert!(padded_range_rejection(0, 8191, 8191, MAX_BLOCKS_PER_REQUEST).is_none());
    // Short unpadded range.
    assert!(padded_range_rejection(0, 100, 10_000, MAX_BLOCKS_PER_REQUEST).is_some());
    // 512 is a power of two but below the 1024 minimum.
    assert!(padded_range_rejection(0, 511, 10_000, MAX_BLOCKS_PER_REQUEST).is_some());
    // 1025 is not a power of two.
    assert!(padded_range_rejection(0, 1024, 10_000, MAX_BLOCKS_PER_REQUEST).is_some());
    // 16384 is a power of two but above max_range (10_000).
    assert!(padded_range_rejection(0, 16_383, 100_000, MAX_BLOCKS_PER_REQUEST).is_some());
    // Ends past the tip.
    assert!(padded_range_rejection(0, 1023, 100, MAX_BLOCKS_PER_REQUEST).is_some());
    assert!(padded_range_rejection(5, 4, 10, MAX_BLOCKS_PER_REQUEST).is_some());

    // A short cursor near a high tip pads to a bucket the server accepts.
    let (padded_start, padded_end) = pad_block_range(4990, 5000, 5000);
    assert!(padded_start <= 4990 && padded_end == 5000);
    assert!(
        padded_range_rejection(padded_start, padded_end, 5000, MAX_BLOCKS_PER_REQUEST).is_none()
    );
    let span = padded_end - padded_start + 1;
    assert!(span >= MIN_PADDED_RANGE_SPAN && span.is_power_of_two());
    // The unpadded cursor itself is still rejected.
    assert!(padded_range_rejection(4990, 5000, 5000, MAX_BLOCKS_PER_REQUEST).is_some());
    // A chain shorter than one bucket is served whole, from genesis only.
    let (short_start, short_end) = pad_block_range(0, 10, 10);
    assert_eq!((short_start, short_end), (0, 10));
    assert!(padded_range_rejection(short_start, short_end, 10, MAX_BLOCKS_PER_REQUEST).is_none());
    assert!(padded_range_rejection(5, 10, 10, MAX_BLOCKS_PER_REQUEST).is_some());
}

#[test]
fn padded_range_accepts_client_buckets_cut_at_the_tip() {
    // Client pad_block_range(4990, 5000, 5000): bucket 4096..=5119 cut at the tip.
    assert!(padded_range_rejection(4096, 5000, 5000, MAX_BLOCKS_PER_REQUEST).is_none());
    // The client's tip trails ours by a few blocks.
    assert!(padded_range_rejection(4096, 5000, 5003, MAX_BLOCKS_PER_REQUEST).is_none());
    // Two 1024 buckets cut at the tip (client pad of 1500..=2500).
    assert!(padded_range_rejection(1024, 2600, 2600, MAX_BLOCKS_PER_REQUEST).is_none());
    // Two full 1024 buckets.
    assert!(padded_range_rejection(1024, 3071, 50_000, MAX_BLOCKS_PER_REQUEST).is_none());
    // A partial bucket far below the tip publishes the cursor.
    assert!(padded_range_rejection(4096, 4990, 50_000, MAX_BLOCKS_PER_REQUEST).is_some());
    assert!(padded_range_rejection(4096, 5000, 5065, MAX_BLOCKS_PER_REQUEST).is_some());
    assert!(padded_range_rejection(4096, 5000, 5064, MAX_BLOCKS_PER_REQUEST).is_none());
    // A partial bucket must start on its boundary.
    assert!(padded_range_rejection(4097, 5000, 5000, MAX_BLOCKS_PER_REQUEST).is_some());
    assert!(padded_range_rejection(1536, 2600, 2600, MAX_BLOCKS_PER_REQUEST).is_some());
}

#[test]
fn require_padded_block_range_rejects_unpadded_against_tip() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    assert!(require_padded_block_range(&cache, 0, 1023).is_err());

    cache.insert_compact_block(&test_block(3000, 0)).unwrap();
    assert_eq!(
        require_padded_block_range(&cache, 0, 1023).unwrap(),
        (0, 1023)
    );
    assert!(require_padded_block_range(&cache, 0, 100).is_err());
    // span = 3000 - 1977 + 1 = 1024, end == tip.
    assert!(require_padded_block_range(&cache, 1977, 3000).is_ok());
    assert!(require_padded_block_range(&cache, 1976, 3000).is_err());
}

#[tokio::test]
async fn checkpoint_snapshot_at_or_below_birthday_and_tree_state_miss() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    cache.insert_compact_block(&test_block(0, 0)).unwrap();
    cache.insert_compact_block(&test_block(1, 1)).unwrap();
    cache.insert_compact_block(&test_block(2, 2)).unwrap();
    let (svc, _) = test_service(Arc::clone(&cache));

    let miss =
        DarkFiLightWallet::get_tree_state(&svc, Request::new(proto::BlockHeight { height: 1 }))
            .await
            .unwrap_err();
    assert_eq!(miss.code(), tonic::Code::FailedPrecondition);
    assert!(
        miss.message().contains("greatest snapshot <= 1 is 0"),
        "status text: {}",
        miss.message()
    );

    let tip_state =
        DarkFiLightWallet::get_tree_state(&svc, Request::new(proto::BlockHeight { height: 2 }))
            .await
            .unwrap()
            .into_inner();
    assert!(tip_state.is_checkpoint);
    assert_eq!(tip_state.height, 2);

    let snap0 =
        DarkFiLightWallet::get_tree_state(&svc, Request::new(proto::BlockHeight { height: 0 }))
            .await
            .unwrap()
            .into_inner();
    assert!(snap0.is_checkpoint);
    assert_eq!(snap0.height, 0);

    use tokio_stream::StreamExt;
    let mut stream = DarkFiLightWallet::get_checkpoint_snapshot(
        &svc,
        Request::new(proto::CheckpointRequest {
            preferred_height: 1,
        }),
    )
    .await
    .unwrap()
    .into_inner();
    let mut tree_data = Vec::new();
    let mut height = None;
    let mut state_root = Vec::new();
    let mut snapshot_hash = Vec::new();
    let mut scan_cursor = 0u32;
    while let Some(chunk) = stream.next().await {
        let snap = chunk.unwrap();
        if height.is_none() {
            height = Some(snap.height);
            state_root = snap.state_root.clone();
            snapshot_hash = snap.snapshot_hash.clone();
            scan_cursor = snap.scan_cursor;
        }
        assert!(snap.nullifier_index.is_empty());
        assert_eq!(snap.scan_cursor, snap.height);
        tree_data.extend_from_slice(&snap.tree_data);
    }
    let height = height.unwrap();
    assert!(height <= 1, "birthday 1 must not receive a later snapshot");
    assert_eq!(height, 0);
    assert_eq!(scan_cursor, height);
    assert_eq!(
        snapshot_hash,
        snapshot_integrity_hash(height, &tree_data, &[]).to_vec()
    );
    // Gap: CompactBlock has no block-header money-tree / coin root.
    // state_root stays blake3(tree_data). Do not invent a second root
    // until darkfid exposes that field on the cached compact block.
    assert_eq!(state_root, blake3::hash(&tree_data).as_bytes().to_vec());

    let mut latest = DarkFiLightWallet::get_checkpoint_snapshot(
        &svc,
        Request::new(proto::CheckpointRequest {
            preferred_height: 0,
        }),
    )
    .await
    .unwrap()
    .into_inner();
    let first = latest.next().await.unwrap().unwrap();
    assert_eq!(
        first.height, 2,
        "preferred 0 is the latest snapshot, the tip"
    );
    assert_eq!(first.scan_cursor, 2);

    let empty_dir = tempfile::tempdir().unwrap();
    let empty = Arc::new(Cache::new(empty_dir.path().to_str().unwrap()).unwrap());
    let (empty_svc, _) = test_service(empty);
    let missing = DarkFiLightWallet::get_checkpoint_snapshot(
        &empty_svc,
        Request::new(proto::CheckpointRequest {
            preferred_height: 5,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(missing.code(), tonic::Code::NotFound);
}

#[cfg(feature = "unifomr")]
#[tokio::test]
async fn pool_digest_missing_and_expired_handles_are_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    cache.insert_compact_block(&test_block(1023, 0)).unwrap();
    let (svc, _) = test_service(cache);

    // An unpadded range is refused before the handle is looked up.
    let unpadded = DarkFiLightWallet::get_unif_omr_digest_from_pool(
        &svc,
        Request::new(proto::PoolDigestRequest {
            handle: vec![9u8; 32],
            start_height: 0,
            end_height: 10,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(unpadded.code(), tonic::Code::InvalidArgument);

    let missing = DarkFiLightWallet::get_unif_omr_digest_from_pool(
        &svc,
        Request::new(proto::PoolDigestRequest {
            handle: vec![9u8; 32],
            start_height: 0,
            end_height: 1023,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(missing.code(), tonic::Code::NotFound);

    let bad_len = DarkFiLightWallet::get_unif_omr_digest_from_pool(
        &svc,
        Request::new(proto::PoolDigestRequest {
            handle: vec![1, 2, 3],
            start_height: 0,
            end_height: 10,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_len.code(), tonic::Code::InvalidArgument);

    let handle = {
        let mut pool = svc.detection_pool.lock().unwrap();
        pool.insert(
            PooledDetectionKey {
                keys: vec![Arc::new(vec![1, 2, 3])],
                #[cfg(feature = "unifomr")]
                parsed_keys: Vec::new(),
                network_byte: 1,
                expires_unix: 10,
                byte_length: 3,
            },
            svc.max_detection_key_bytes,
            0,
        )
        .unwrap()
    };
    let expired = DarkFiLightWallet::get_unif_omr_digest_from_pool(
        &svc,
        Request::new(proto::PoolDigestRequest {
            handle: handle.to_vec(),
            start_height: 0,
            end_height: 1023,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(expired.code(), tonic::Code::NotFound);
    assert!(
        expired.message().contains("expired") || expired.message().contains("not found"),
        "{}",
        expired.message()
    );
}

#[cfg(feature = "unifomr")]
#[tokio::test]
async fn pool_digest_rate_limits_before_range_or_handle_checks() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (mut svc, _) = test_service(cache);
    svc.omr_rate_limiter = Arc::new(PeerRateLimiter::new(1, Duration::from_secs(60)));

    let first = DarkFiLightWallet::get_unif_omr_digest_from_pool(
        &svc,
        Request::new(proto::PoolDigestRequest {
            handle: vec![1, 2],
            start_height: 0,
            end_height: 10,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(first.code(), tonic::Code::InvalidArgument);

    let second = DarkFiLightWallet::get_unif_omr_digest_from_pool(
        &svc,
        Request::new(proto::PoolDigestRequest {
            handle: vec![1, 2],
            start_height: 0,
            end_height: 10,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(second.code(), tonic::Code::ResourceExhausted);
}

#[tokio::test]
async fn subscribe_blocks_skips_unsent_tip_instead_of_dropping() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, tip_tx) = test_service(Arc::clone(&cache));
    let notice = Arc::clone(&svc.tip_notice);

    let mut stream = DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap()
        .into_inner();

    cache.insert_compact_block(&test_block(1, 0x11)).unwrap();
    tip_tx.send(1).unwrap();
    tokio::time::timeout(Duration::from_secs(2), notice.notified())
        .await
        .expect("first tip notice blocked");

    // Client has not read. The one-slot buffer is full; this must not
    // wait 30s or close the subscription.
    cache.insert_compact_block(&test_block(2, 0x22)).unwrap();
    tip_tx.send(2).unwrap();
    tokio::time::timeout(Duration::from_secs(2), notice.notified())
        .await
        .expect("slow client caused a 30s drop or a blocked send");

    use tokio_stream::StreamExt;
    let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("subscription closed")
        .expect("subscription ended")
        .unwrap();
    assert_eq!(first.height, 1);
    assert_eq!(first.prev_hash, vec![0x11; 32]);
    assert_eq!(first.hash, test_block(1, 0x11).hash.to_vec());

    cache.insert_compact_block(&test_block(3, 0x33)).unwrap();
    tip_tx.send(3).unwrap();
    let third = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("subscription dropped after a skipped tip")
        .expect("subscription ended")
        .unwrap();
    assert_eq!(third.height, 3);
    assert_eq!(third.prev_hash, vec![0x33; 32]);
    assert_eq!(third.hash, test_block(3, 0x33).hash.to_vec());
}

#[tokio::test]
async fn compact_output_bodies_are_one_per_output_in_a_padded_range() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let mut prev_hash = [0u8; 32];
    for height in 0u32..1023 {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&height.to_be_bytes());
        cache
            .insert_compact_block(&crate::compact_block::CompactBlock {
                height,
                hash,
                prev_hash,
                timestamp: height as u64,
                txs: vec![],
                dao_calls: vec![],
                func_events: vec![],
            })
            .unwrap();
        prev_hash = hash;
    }
    let coin_a = [0x11u8; 32];
    let coin_b = [0x22u8; 32];
    let mut tip_hash = [0u8; 32];
    tip_hash[..4].copy_from_slice(&1023u32.to_be_bytes());
    cache
        .insert_compact_block(&crate::compact_block::CompactBlock {
            height: 1023,
            hash: tip_hash,
            prev_hash,
            timestamp: 1023,
            txs: vec![crate::compact_block::CompactTx {
                tx_hash: [0x44; 32],
                outputs: vec![
                    crate::compact_block::CompactOutput {
                        coin: coin_a,
                        encrypted_note: vec![1, 2],
                        value_commit: vec![3],
                        token_commit: [4; 32],
                        omr_clue: vec![5],
                        omr_metadata_enc: vec![6],
                        func_code: 0,
                    },
                    crate::compact_block::CompactOutput {
                        coin: coin_b,
                        encrypted_note: vec![7],
                        value_commit: vec![],
                        token_commit: [8; 32],
                        omr_clue: vec![],
                        omr_metadata_enc: vec![9, 9],
                        func_code: 0,
                    },
                ],
                nullifiers: vec![[0xAB; 32]],
                fee: 7,
            }],
            dao_calls: vec![],
            func_events: vec![],
        })
        .unwrap();
    let (svc, _) = test_service(Arc::clone(&cache));

    let rejected = DarkFiLightWallet::get_compact_output_bodies(
        &svc,
        Request::new(proto::BlockRange {
            start_height: 0,
            end_height: 10,
            omit_omr_clues: false,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(rejected.code(), tonic::Code::InvalidArgument);

    use tokio_stream::StreamExt;
    let mut stream = DarkFiLightWallet::get_compact_output_bodies(
        &svc,
        Request::new(proto::BlockRange {
            start_height: 0,
            end_height: 1023,
            omit_omr_clues: false,
        }),
    )
    .await
    .unwrap()
    .into_inner();
    let mut bodies = Vec::new();
    while let Some(item) = stream.next().await {
        bodies.push(item.expect("connected padded range"));
    }
    assert_eq!(
        bodies.len(),
        2,
        "one message per output, nullifiers not included"
    );
    assert_eq!(bodies[0].height, 1023);
    assert_eq!(bodies[0].hash, tip_hash.to_vec());
    assert_eq!(bodies[0].prev_hash, prev_hash.to_vec());
    assert_eq!(bodies[0].coin, coin_a.to_vec());
    assert_eq!(bodies[0].encrypted_note, vec![1, 2]);
    assert_eq!(bodies[0].omr_clue, vec![5]);
    assert_eq!(bodies[0].omr_metadata_enc, vec![6]);
    assert_eq!(bodies[0].tx_hash, vec![0x44; 32]);
    assert!(bodies.iter().all(|body| body.timestamp == 1023));
    assert_eq!(bodies[1].coin, coin_b.to_vec());
    assert_eq!(bodies[1].hash, tip_hash.to_vec());
    assert!(bodies[1].omr_clue.is_empty());

    // Trial-decrypt clients set omit_omr_clues = true to strip clue overhead while
    // keeping coin, encrypted_note, omr_metadata_enc, tx_hash, and func_code intact.
    let mut stream_omit = DarkFiLightWallet::get_compact_output_bodies(
        &svc,
        Request::new(proto::BlockRange {
            start_height: 0,
            end_height: 1023,
            omit_omr_clues: true,
        }),
    )
    .await
    .unwrap()
    .into_inner();
    let mut omitted = Vec::new();
    while let Some(item) = stream_omit.next().await {
        omitted.push(item.expect("omitted padded range"));
    }
    assert_eq!(omitted.len(), 2);
    assert!(omitted[0].omr_clue.is_empty());
    assert_eq!(omitted[0].coin, coin_a.to_vec());
    assert_eq!(omitted[0].encrypted_note, vec![1, 2]);
    assert_eq!(omitted[0].omr_metadata_enc, vec![6]);
    assert_eq!(omitted[1].coin, coin_b.to_vec());
}

#[cfg(feature = "unifomr")]
#[test]
fn clue_window_cache_keeps_notes_not_digest_bytes() {
    let mut cache = ClueWindowCache::new();
    let detector = crate::unifomr::UnifOmrDetector::new(0x01).unwrap();
    let ct = crate::unifomr::RlweCiphertext {
        a: vec![1u64; crate::unifomr::CLUE_N],
        b: vec![3u64; crate::unifomr::CLUE_ELL],
    };
    let prepared = Arc::new(detector.prepare_window(&[ct]).unwrap());
    let window = Arc::new(FlattenedClueWindow {
        prepared,
        slot_heights_wire: crate::unifomr::pack_slot_heights(&[4]),
        truncated: false,
        pir_payloads: Arc::new(vec![vec![1, 2, 3]]),
    });
    let hash = [7u8; 32];
    let bytes = ClueWindowCache::window_bytes(&window);
    cache.insert(0, 1023, hash, Arc::clone(&window), bytes);
    let hit = cache.get(0, 1023, hash).unwrap();
    assert!(Arc::ptr_eq(&hit, &window));
    assert_eq!(hit.prepared.message_count(), 1);
    assert_eq!(hit.slot_heights_wire, window.slot_heights_wire);
    assert!(cache.get(0, 1023, [8u8; 32]).is_none());
}

async fn spawn_mock_darkfid(pending_contains_hash: bool, hash_hex: String) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hash_hex = hash_hex.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let id = line
                    .parse::<tinyjson::JsonValue>()
                    .ok()
                    .and_then(|v| v.get::<HashMap<String, tinyjson::JsonValue>>().cloned())
                    .and_then(|m| m.get("id").and_then(|i| i.get::<f64>().copied()))
                    .unwrap_or(1.0) as i64;
                let resp = if line.contains("\"tx.broadcast\"") {
                    format!(r#"{{"jsonrpc":"2.0","result":"{hash_hex}","id":{id}}}"#) + "\n"
                } else if line.contains("\"tx.pending\"") {
                    if pending_contains_hash {
                        format!(r#"{{"jsonrpc":"2.0","result":["{hash_hex}"],"id":{id}}}"#) + "\n"
                    } else {
                        format!(r#"{{"jsonrpc":"2.0","result":[],"id":{id}}}"#) + "\n"
                    }
                } else if line.contains("\"blockchain.get_tx\"") {
                    format!(
                        r#"{{"jsonrpc":"2.0","error":{{"code":-32603,"message":"not found"}},"id":{id}}}"#
                    ) + "\n"
                } else {
                    format!(r#"{{"jsonrpc":"2.0","result":null,"id":{id}}}"#) + "\n"
                };
                let _ = w.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

/// Broadcast returns a hash, then the listener is closed so confirm cannot connect.
async fn spawn_mock_darkfid_broadcast_ok_then_refuse(hash_hex: String) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        // Later confirm RPCs must fail to connect. Drop the listener before
        // the broadcast response is written so the client cannot sneak in.
        drop(listener);
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let id = line
            .parse::<tinyjson::JsonValue>()
            .ok()
            .and_then(|v| v.get::<HashMap<String, tinyjson::JsonValue>>().cloned())
            .and_then(|m| m.get("id").and_then(|i| i.get::<f64>().copied()))
            .unwrap_or(1.0) as i64;
        let resp = format!(r#"{{"jsonrpc":"2.0","result":"{hash_hex}","id":{id}}}"#) + "\n";
        let _ = w.write_all(resp.as_bytes()).await;
        let _ = w.shutdown().await;
    });
    format!("http://{addr}")
}

/// Broadcast succeeds, then `tx.pending` returns an RPC error while `blockchain.get_tx` says not found.
async fn spawn_mock_darkfid_broadcast_ok_then_pending_rpc_error(hash_hex: String) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hash_hex = hash_hex.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let id = line
                    .parse::<tinyjson::JsonValue>()
                    .ok()
                    .and_then(|v| v.get::<HashMap<String, tinyjson::JsonValue>>().cloned())
                    .and_then(|m| m.get("id").and_then(|i| i.get::<f64>().copied()))
                    .unwrap_or(1.0) as i64;
                let resp = if line.contains("\"tx.broadcast\"") {
                    format!(r#"{{"jsonrpc":"2.0","result":"{hash_hex}","id":{id}}}"#) + "\n"
                } else if line.contains("\"tx.pending\"") {
                    format!(
                        r#"{{"jsonrpc":"2.0","error":{{"code":-32603,"message":"mempool busy"}},"id":{id}}}"#
                    ) + "\n"
                } else if line.contains("\"blockchain.get_tx\"") {
                    format!(
                        r#"{{"jsonrpc":"2.0","error":{{"code":-32603,"message":"not found"}},"id":{id}}}"#
                    ) + "\n"
                } else {
                    format!(r#"{{"jsonrpc":"2.0","result":null,"id":{id}}}"#) + "\n"
                };
                let _ = w.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn send_transaction_confirms_mempool_and_get_transaction_serves_it() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let expected_hash = [0xABu8; 32];
    let hash_hex = hex::encode(expected_hash);
    let url_str = spawn_mock_darkfid(true, hash_hex).await;
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
        url::Url::parse(&url_str).unwrap(),
    ));
    let svc = LightWalletService::with_limits(
        cache,
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );
    let raw_tx = vec![1u8, 2, 3, 4];
    let send_resp = svc
        .send_transaction(Request::new(proto::RawTransaction {
            data: raw_tx.clone(),
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(
        send_resp.error.is_empty(),
        "expected mempool confirmation, got {}",
        send_resp.error
    );
    assert_eq!(send_resp.tx_hash, expected_hash.to_vec());

    let got = svc
        .get_transaction(Request::new(proto::TxHash {
            hash: expected_hash.to_vec(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(got.data, raw_tx);
}

#[tokio::test]
async fn send_transaction_is_unavailable_when_missing_from_mempool() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let hash_hex = hex::encode([0xCDu8; 32]);
    let url_str = spawn_mock_darkfid(false, hash_hex).await;
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
        url::Url::parse(&url_str).unwrap(),
    ));
    let svc = LightWalletService::with_limits(
        cache,
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );
    let status = svc
        .send_transaction(Request::new(proto::RawTransaction {
            data: vec![9u8, 8, 7],
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        }))
        .await
        .unwrap_err();
    // darkfid accepted it. A proposal may already hold it.
    assert_eq!(status.code(), tonic::Code::Unavailable);
}

#[tokio::test]
async fn get_tree_state_and_omr_capabilities_enforce_rpc_rate_limit() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let endpoint = url::Url::parse("http://127.0.0.1:9").unwrap();
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(endpoint));
    // Allow only 2 RPC calls per minute per peer.
    let svc = LightWalletService::with_limits(
        cache,
        rpc,
        "test".into(),
        0x01,
        10,
        2,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );

    let state =
        DarkFiLightWallet::get_tree_state(&svc, Request::new(proto::BlockHeight { height: 0 }))
            .await
            .unwrap()
            .into_inner();
    // Empty tip fallback must match Cache::empty_tip_tree() sentinel leaf.
    assert_eq!(
        state.tree_data,
        darkfi_serial::serialize(&Cache::empty_tip_tree())
    );

    let _caps = DarkFiLightWallet::get_omr_capabilities(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap();

    // 3rd call from the same peer must be rate-limited on both endpoints.
    let err_tree =
        DarkFiLightWallet::get_tree_state(&svc, Request::new(proto::BlockHeight { height: 0 }))
            .await
            .unwrap_err();
    assert_eq!(err_tree.code(), tonic::Code::ResourceExhausted);

    let err_caps = DarkFiLightWallet::get_omr_capabilities(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap_err();
    assert_eq!(err_caps.code(), tonic::Code::ResourceExhausted);
}

#[cfg(not(feature = "unifomr"))]
#[tokio::test]
async fn pool_digest_returns_unimplemented_without_fhe_feature() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(cache);
    let err = DarkFiLightWallet::get_unif_omr_digest_from_pool(
        &svc,
        Request::new(proto::PoolDigestRequest {
            handle: vec![1, 2, 3],
            start_height: 0,
            end_height: 10,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unimplemented);
}

#[tokio::test]
async fn subscribe_blocks_enforces_dedicated_semaphore_cap() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (mut svc, _) = test_service(cache);
    svc.subscribe_permits = Arc::new(tokio::sync::Semaphore::new(2));

    let s1 = DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap();
    let _s2 = DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap();
    let err = DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);

    // Dropping an active stream frees a slot once its task observes tx.closed().
    drop(s1);
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn register_omr_clue_wires_and_bounds_metadata_enc() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(Arc::clone(&cache));
    let tx_hash = [0x55u8; 32];
    let peer = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    svc.remember_send_peer(tx_hash, peer);

    // Oversized metadata is rejected before storage.
    let too_big = DarkFiLightWallet::register_omr_clue(
        &svc,
        Request::new(proto::OmrClueRegistration {
            tx_hash: tx_hash.to_vec(),
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![0xAB; MAX_OMR_METADATA_ENC_BYTES + 1],
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(too_big.code(), tonic::Code::InvalidArgument);

    // Valid metadata-only registration succeeds for bound peer.
    let memo = b"encrypted-memo".to_vec();
    DarkFiLightWallet::register_omr_clue(
        &svc,
        Request::new(proto::OmrClueRegistration {
            tx_hash: tx_hash.to_vec(),
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: memo.clone(),
        }),
    )
    .await
    .unwrap();
    assert!(cache.has_omr_metadata_enc(&tx_hash).unwrap());
}

#[tokio::test]
async fn send_transaction_keeps_pre_broadcast_metadata_when_accepted_but_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let tx = darkfi::tx::Transaction {
        calls: vec![],
        proofs: vec![],
        signatures: vec![],
    };
    let tx_hash = *tx.hash().inner();
    let raw_tx = darkfi_serial::serialize(&tx);
    let url_str = spawn_mock_darkfid(false, hex::encode(tx_hash)).await;
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
        url::Url::parse(&url_str).unwrap(),
    ));
    let svc = LightWalletService::with_limits(
        Arc::clone(&cache),
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );

    let status = DarkFiLightWallet::send_transaction(
        &svc,
        Request::new(proto::RawTransaction {
            data: raw_tx,
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: b"memo-for-proposed-tx".to_vec(),
            extra_omr_clues: vec![],
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert!(
        cache.has_omr_metadata_enc(&tx_hash).unwrap(),
        "a proposal may hold an accepted tx, so its metadata_enc must stay"
    );
}

#[test]
fn confirm_connection_error_keeps_pre_broadcast_rows() {
    assert!(!drop_pre_broadcast_rows(
        PreBroadcastFollowup::ConfirmConnectionError
    ));
    assert!(!drop_pre_broadcast_rows(
        PreBroadcastFollowup::ConfirmIndeterminate
    ));
    assert!(!drop_pre_broadcast_rows(PreBroadcastFollowup::Confirmed));
    assert!(!drop_pre_broadcast_rows(PreBroadcastFollowup::NotConfirmed));
    assert!(drop_pre_broadcast_rows(
        PreBroadcastFollowup::BroadcastFailed
    ));
    assert!(!drop_pre_broadcast_rows(
        PreBroadcastFollowup::BroadcastIndeterminate
    ));
}

/// Reads `tx.broadcast`, then closes without a reply (darkfid may have taken the tx).
/// A primary clue (output 0) and one extra clue (output 1) for
/// SendTransaction. Valid UnifOMR clues in `unifomr` builds; elsewhere the
/// server cannot validate clues and must store none.
fn send_clues() -> (Vec<u8>, Vec<proto::OutputOmrClue>) {
    #[cfg(feature = "unifomr")]
    let (primary, extra) = {
        let (_, pk) = crate::unifomr::clue_keypair_from_wallet(&[0x42u8; 32], 0x01).unwrap();
        let mut rng = rand::rng();
        (
            crate::unifomr::serialize_clue(&pk.encrypt_zeros(&mut rng)),
            crate::unifomr::serialize_clue(&pk.encrypt_zeros(&mut rng)),
        )
    };
    #[cfg(not(feature = "unifomr"))]
    let (primary, extra) = (vec![0xC1u8; 64], vec![0xC2u8; 64]);
    (
        primary,
        vec![proto::OutputOmrClue {
            output_index: 1,
            omr_clue: extra,
        }],
    )
}

/// Whether both `send_clues` hints are stored for `tx_hash`.
fn send_clue_hints_stored(cache: &Cache, tx_hash: &[u8; 32]) -> bool {
    let primary = cache.omr_clue_index_taken(tx_hash, 0).unwrap();
    let extra = cache.omr_clue_index_taken(tx_hash, 1).unwrap();
    assert_eq!(primary, extra, "primary and extra clue hints diverged");
    primary
}

async fn spawn_mock_darkfid_broadcast_no_reply() -> String {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let _ = reader.read_line(&mut line).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn send_transaction_keeps_pre_broadcast_metadata_when_broadcast_reply_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let tx = darkfi::tx::Transaction {
        calls: vec![],
        proofs: vec![],
        signatures: vec![],
    };
    let tx_hash = *tx.hash().inner();
    let raw_tx = darkfi_serial::serialize(&tx);
    let url_str = spawn_mock_darkfid_broadcast_no_reply().await;
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
        url::Url::parse(&url_str).unwrap(),
    ));
    let svc = LightWalletService::with_limits(
        Arc::clone(&cache),
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );

    let (primary_clue, extra_clues) = send_clues();
    let status = DarkFiLightWallet::send_transaction(
        &svc,
        Request::new(proto::RawTransaction {
            data: raw_tx,
            omr_clue: primary_clue,
            omr_clue_output_index: 0,
            omr_metadata_enc: b"memo-for-lost-broadcast-reply".to_vec(),
            extra_omr_clues: extra_clues,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert!(
        cache.has_omr_metadata_enc(&tx_hash).unwrap(),
        "a lost broadcast reply must keep pre-broadcast metadata until the TTL"
    );
    assert_eq!(
        send_clue_hints_stored(&cache, &tx_hash),
        cfg!(feature = "unifomr"),
        "a lost broadcast reply must keep pre-broadcast clue hints until the TTL"
    );
}

#[tokio::test]
async fn send_transaction_drops_pre_broadcast_metadata_on_broadcast_rpc_rejection() {
    let (url, _) = spawn_scripted_darkfid(
        r#""error":{"code":-32603,"message":"rejected"}"#,
        &[RPC_NO_PENDING],
        &[RPC_NOT_FOUND],
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let tx = darkfi::tx::Transaction {
        calls: vec![],
        proofs: vec![],
        signatures: vec![],
    };
    let tx_hash = *tx.hash().inner();
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
        url::Url::parse(&url).unwrap(),
    ));
    let svc = LightWalletService::with_limits(
        Arc::clone(&cache),
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );

    let (primary_clue, extra_clues) = send_clues();
    let resp = DarkFiLightWallet::send_transaction(
        &svc,
        Request::new(proto::RawTransaction {
            data: darkfi_serial::serialize(&tx),
            omr_clue: primary_clue,
            omr_clue_output_index: 0,
            omr_metadata_enc: b"memo-for-rejected-broadcast".to_vec(),
            extra_omr_clues: extra_clues,
        }),
    )
    .await
    .unwrap()
    .into_inner();
    assert_eq!(resp.error, "Transaction broadcast failed");
    assert!(
        !cache.has_omr_metadata_enc(&tx_hash).unwrap(),
        "a JSON-RPC broadcast rejection must drop pre-broadcast metadata"
    );
    assert!(
        !send_clue_hints_stored(&cache, &tx_hash),
        "a JSON-RPC broadcast rejection must drop pre-broadcast clue hints"
    );
}

#[tokio::test]
async fn send_transaction_keeps_pre_broadcast_metadata_on_confirm_connection_error() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let tx = darkfi::tx::Transaction {
        calls: vec![],
        proofs: vec![],
        signatures: vec![],
    };
    let tx_hash = *tx.hash().inner();
    let raw_tx = darkfi_serial::serialize(&tx);
    let url_str = spawn_mock_darkfid_broadcast_ok_then_refuse(hex::encode(tx_hash)).await;
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
        url::Url::parse(&url_str).unwrap(),
    ));
    let svc = LightWalletService::with_limits(
        Arc::clone(&cache),
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );

    let (primary_clue, extra_clues) = send_clues();
    let err = DarkFiLightWallet::send_transaction(
        &svc,
        Request::new(proto::RawTransaction {
            data: raw_tx,
            omr_clue: primary_clue,
            omr_clue_output_index: 0,
            omr_metadata_enc: b"memo-for-unconfirmed-transport".to_vec(),
            extra_omr_clues: extra_clues,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert!(
        cache.has_omr_metadata_enc(&tx_hash).unwrap(),
        "confirm connection error must keep pre-broadcast metadata until the TTL"
    );
    assert_eq!(
        send_clue_hints_stored(&cache, &tx_hash),
        cfg!(feature = "unifomr"),
        "a confirm connection error must keep pre-broadcast clue hints until the TTL"
    );
}

#[tokio::test]
async fn send_transaction_keeps_pre_broadcast_metadata_on_confirm_rpc_error() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let tx = darkfi::tx::Transaction {
        calls: vec![],
        proofs: vec![],
        signatures: vec![],
    };
    let tx_hash = *tx.hash().inner();
    let raw_tx = darkfi_serial::serialize(&tx);
    let url_str =
        spawn_mock_darkfid_broadcast_ok_then_pending_rpc_error(hex::encode(tx_hash)).await;
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
        url::Url::parse(&url_str).unwrap(),
    ));
    let svc = LightWalletService::with_limits(
        Arc::clone(&cache),
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );

    let (primary_clue, extra_clues) = send_clues();
    let err = DarkFiLightWallet::send_transaction(
        &svc,
        Request::new(proto::RawTransaction {
            data: raw_tx,
            omr_clue: primary_clue,
            omr_clue_output_index: 0,
            omr_metadata_enc: b"memo-for-indeterminate-confirm".to_vec(),
            extra_omr_clues: extra_clues,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert!(
        cache.has_omr_metadata_enc(&tx_hash).unwrap(),
        "indeterminate confirm RPC error must keep pre-broadcast metadata until the TTL"
    );
    assert_eq!(
        send_clue_hints_stored(&cache, &tx_hash),
        cfg!(feature = "unifomr"),
        "indeterminate confirm RPC error must keep pre-broadcast clue hints until the TTL"
    );
}

/// A default build keeps no clue directory: registration is UNIMPLEMENTED
/// and stores nothing, whatever the payload.
#[cfg(not(feature = "unifomr"))]
#[tokio::test]
async fn register_clue_public_key_is_unimplemented_without_unifomr() {
    use darkfi::util::pcg::Pcg32;
    use darkfi_sdk::crypto::Keypair;

    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(Arc::clone(&cache));
    let kp = Keypair::random(&mut Pcg32::new(1));
    let pk = kp.public.to_bytes();
    let blob = vec![0xCCu8; MAX_CLUE_PUBLIC_KEY_BYTES];
    let proof = crate::clue_ownership::sign_clue_pk_ownership(&kp.secret, 0x01, 1, &pk, &blob);
    let err = DarkFiLightWallet::register_clue_public_key(
        &svc,
        Request::new(proto::CluePublicKeyRegistration {
            payment_pubkey: pk.to_vec(),
            clue_public_key: blob,
            ownership_proof: proof,
            key_version: 1,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unimplemented);
    assert!(cache.get_clue_public_key_entry(&pk).unwrap().is_none());
    assert_eq!(cache.clue_pubkey_count(), 0);
    let bucket = crate::clue_ownership::clue_key_bucket(&pk);
    let listed = DarkFiLightWallet::get_clue_key_bucket(
        &svc,
        Request::new(proto::ClueKeyBucketRequest { bucket }),
    )
    .await
    .unwrap()
    .into_inner();
    assert!(listed.entries.is_empty());
}

#[cfg(feature = "unifomr")]
fn unifomr_clue_pk(seed: u8) -> Vec<u8> {
    let (_, cpk) = crate::unifomr::clue_keypair_from_wallet(&[seed; 32], 0x01).unwrap();
    crate::unifomr::serialize_public_key(&cpk)
}

#[cfg(feature = "unifomr")]
fn clue_registration(
    kp: &darkfi_sdk::crypto::Keypair,
    network: u8,
    key_version: u64,
    clue_pk: &[u8],
) -> proto::CluePublicKeyRegistration {
    let pk = kp.public.to_bytes();
    proto::CluePublicKeyRegistration {
        payment_pubkey: pk.to_vec(),
        clue_public_key: clue_pk.to_vec(),
        ownership_proof: crate::clue_ownership::sign_clue_pk_ownership(
            &kp.secret,
            network,
            key_version,
            &pk,
            clue_pk,
        ),
        key_version,
    }
}

/// A keypair whose payment key falls in directory bucket `bucket`.
#[cfg(feature = "unifomr")]
fn keypair_in_bucket(bucket: u32, seed: &mut u64) -> darkfi_sdk::crypto::Keypair {
    use darkfi::util::pcg::Pcg32;
    loop {
        *seed += 1;
        let kp = darkfi_sdk::crypto::Keypair::random(&mut Pcg32::new(*seed));
        if crate::clue_ownership::clue_key_bucket(&kp.public.to_bytes()) == bucket {
            return kp;
        }
    }
}

/// `count` distinct 32-byte payment keys in `bucket`, for filling the
/// directory below the RPC layer.
#[cfg(feature = "unifomr")]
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

/// Fill `bucket` with `count` rows refreshed at or after `oldest`, keeping
/// under the per-bucket new-key rate.
#[cfg(feature = "unifomr")]
fn fill_clue_bucket(cache: &Cache, bucket: u32, count: usize, oldest: u64) -> Vec<[u8; 32]> {
    let keys = payment_keys_in_bucket(bucket, count, 0xF1);
    let per_window = crate::cache::CLUE_BUCKET_NEW_KEYS_PER_WINDOW as usize;
    for (i, key) in keys.iter().enumerate() {
        let at = oldest + (i / per_window) as u64 * crate::cache::CLUE_BUCKET_RATE_WINDOW_SECS;
        cache
            .store_clue_public_key_at(key, &[0x5A; 16], 1, &[0xA5; 8], at)
            .unwrap();
    }
    keys
}

#[cfg(feature = "unifomr")]
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// RegisterCluePublicKey refuses every forged, replayed, or malformed
/// registration with INVALID_ARGUMENT and stores none of them.
#[cfg(feature = "unifomr")]
#[tokio::test]
async fn register_clue_public_key_rejects_adversarial_registrations() {
    use darkfi::util::pcg::Pcg32;
    use darkfi_sdk::crypto::Keypair;

    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(Arc::clone(&cache));
    let kp = Keypair::random(&mut Pcg32::new(1));
    let other = Keypair::random(&mut Pcg32::new(2));
    let pk = kp.public.to_bytes();
    let clue = unifomr_clue_pk(0x11);
    assert_eq!(clue.len(), crate::unifomr::CLUE_PK_WIRE_LEN);

    let register = |req: proto::CluePublicKeyRegistration| {
        DarkFiLightWallet::register_clue_public_key(&svc, Request::new(req))
    };

    let mut cases: Vec<(&str, proto::CluePublicKeyRegistration)> = Vec::new();
    // Signed by another key.
    let mut forged = clue_registration(&other, 0x01, 1, &clue);
    forged.payment_pubkey = pk.to_vec();
    cases.push(("forged signature", forged));
    // Signed for mainnet, sent to a testnet server.
    cases.push(("wrong network", clue_registration(&kp, 0x00, 1, &clue)));
    // Valid proof for kp, presented for another payment key.
    let mut wrong_payment = clue_registration(&kp, 0x01, 1, &clue);
    wrong_payment.payment_pubkey = other.public.to_bytes().to_vec();
    cases.push(("wrong payment pubkey", wrong_payment));
    // Clue bytes changed after signing.
    let mut tampered = clue_registration(&kp, 0x01, 1, &clue);
    tampered.clue_public_key[100] ^= 0x01;
    cases.push(("tampered clue", tampered));
    // Signed for one version, claims another.
    let mut replayed = clue_registration(&kp, 0x01, 1, &clue);
    replayed.key_version = 2;
    cases.push(("version replay", replayed));
    cases.push(("key_version 0", clue_registration(&kp, 0x01, 0, &clue)));
    // Exact length and correctly signed, but not an RLWE public key.
    let mut bad_header = clue.clone();
    bad_header[0] ^= 0xFF;
    cases.push((
        "bad RLWE header",
        clue_registration(&kp, 0x01, 1, &bad_header),
    ));
    let mut bad_degree = clue.clone();
    bad_degree[2] ^= 0x01;
    cases.push((
        "bad RLWE degree",
        clue_registration(&kp, 0x01, 1, &bad_degree),
    ));
    // Wrong lengths, signed over exactly those bytes.
    cases.push((
        "short key",
        clue_registration(&kp, 0x01, 1, &clue[..clue.len() - 1]),
    ));
    let mut long = clue.clone();
    long.push(0);
    cases.push(("long key", clue_registration(&kp, 0x01, 1, &long)));
    cases.push((
        "arbitrary blob",
        clue_registration(&kp, 0x01, 1, &vec![0xCC; MAX_CLUE_PUBLIC_KEY_BYTES]),
    ));
    let mut short_payment = clue_registration(&kp, 0x01, 1, &clue);
    short_payment.payment_pubkey.pop();
    cases.push(("31-byte payment key", short_payment));
    let mut off_curve = clue_registration(&kp, 0x01, 1, &clue);
    off_curve.payment_pubkey = vec![0xFF; 32];
    cases.push(("payment key off the curve", off_curve));
    let mut no_proof = clue_registration(&kp, 0x01, 1, &clue);
    no_proof.ownership_proof.clear();
    cases.push(("empty proof", no_proof));
    let mut garbage_proof = clue_registration(&kp, 0x01, 1, &clue);
    garbage_proof.ownership_proof = vec![0x42; 64];
    cases.push(("garbage proof", garbage_proof));
    let mut huge_proof = clue_registration(&kp, 0x01, 1, &clue);
    huge_proof.ownership_proof = vec![0x42; MAX_OWNERSHIP_PROOF_BYTES + 1];
    cases.push(("oversized proof", huge_proof));

    for (name, req) in cases {
        let err = register(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{name}: {err:?}");
    }
    assert!(cache.get_clue_public_key_entry(&pk).unwrap().is_none());
    assert!(
        cache
            .get_clue_public_key_entry(&other.public.to_bytes())
            .unwrap()
            .is_none()
    );
    assert_eq!(cache.clue_pubkey_count(), 0);

    // The honest registration still goes through, and versions stay monotonic.
    register(clue_registration(&kp, 0x01, 1, &clue))
        .await
        .unwrap();
    let rotated = unifomr_clue_pk(0x22);
    let conflict = register(clue_registration(&kp, 0x01, 1, &rotated))
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), tonic::Code::InvalidArgument);
    assert!(
        conflict
            .message()
            .contains("already registered at this key_version")
    );
    register(clue_registration(&kp, 0x01, 2, &rotated))
        .await
        .unwrap();
    let stale = register(clue_registration(&kp, 0x01, 1, &clue))
        .await
        .unwrap_err();
    assert_eq!(stale.code(), tonic::Code::InvalidArgument);
    assert!(stale.message().contains("stale clue registration"));
    let (version, _, stored) = cache.get_clue_public_key_entry(&pk).unwrap().unwrap();
    assert_eq!((version, stored), (2, rotated));
    assert_eq!(cache.clue_pubkey_count(), 1);
}

/// A bucket full of fresh registrations answers RESOURCE_EXHAUSTED; once its
/// oldest entry is stale, a new key evicts it instead.
#[cfg(feature = "unifomr")]
#[tokio::test]
async fn register_clue_public_key_full_bucket_is_resource_exhausted_until_stale() {
    let max = crate::clue_ownership::MAX_CLUE_BUCKET_ENTRIES;
    let clue = unifomr_clue_pk(0x33);
    let mut seed = 0x5EED;
    let bucket = 17;
    let windows = (max / crate::cache::CLUE_BUCKET_NEW_KEYS_PER_WINDOW as usize) as u64;
    let fill_span = windows * crate::cache::CLUE_BUCKET_RATE_WINDOW_SECS;

    // Fresh: every row is younger than CLUE_KEY_STALE_SECS.
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    fill_clue_bucket(&cache, bucket, max, unix_now() - fill_span - 60);
    let (svc, _) = test_service(Arc::clone(&cache));
    let kp = keypair_in_bucket(bucket, &mut seed);
    let err = DarkFiLightWallet::register_clue_public_key(
        &svc,
        Request::new(clue_registration(&kp, 0x01, 1, &clue)),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted, "{err:?}");
    assert!(err.message().contains("bucket is full"), "{err:?}");
    assert!(
        cache
            .get_clue_public_key_entry(&kp.public.to_bytes())
            .unwrap()
            .is_none()
    );
    let listed = DarkFiLightWallet::get_clue_key_bucket(
        &svc,
        Request::new(proto::ClueKeyBucketRequest { bucket }),
    )
    .await
    .unwrap()
    .into_inner();
    assert_eq!(listed.entries.len(), max, "full bucket is listed whole");

    // Stale: the oldest rows passed CLUE_KEY_STALE_SECS, so the new key fits.
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let oldest = unix_now() - crate::cache::CLUE_KEY_STALE_SECS - fill_span - 60;
    let filled = fill_clue_bucket(&cache, bucket, max, oldest);
    let (svc, _) = test_service(Arc::clone(&cache));
    DarkFiLightWallet::register_clue_public_key(
        &svc,
        Request::new(clue_registration(&kp, 0x01, 1, &clue)),
    )
    .await
    .unwrap();
    assert!(
        cache
            .get_clue_public_key_entry(&kp.public.to_bytes())
            .unwrap()
            .is_some()
    );
    assert_eq!(cache.list_clue_bucket(bucket).unwrap().len(), max);
    let evicted = filled
        .iter()
        .filter(|k| cache.get_clue_public_key_entry(k).unwrap().is_none())
        .count();
    assert_eq!(evicted, 1, "exactly one stale row makes room");
}

/// Concurrent registrations into one nearly full bucket cannot race past
/// MAX_CLUE_BUCKET_ENTRIES: exactly the free slots are granted.
#[cfg(feature = "unifomr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_register_clue_public_key_never_overfills_a_bucket() {
    let max = crate::clue_ownership::MAX_CLUE_BUCKET_ENTRIES;
    let free = 6usize;
    let racers = 16usize;
    let bucket = 200;
    let windows = (max / crate::cache::CLUE_BUCKET_NEW_KEYS_PER_WINDOW as usize) as u64;
    let fill_span = windows * crate::cache::CLUE_BUCKET_RATE_WINDOW_SECS;

    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    fill_clue_bucket(&cache, bucket, max - free, unix_now() - fill_span - 60);
    let (svc, _) = test_service(Arc::clone(&cache));
    let svc = Arc::new(svc);
    let clue = Arc::new(unifomr_clue_pk(0x44));
    let mut seed = 0xACE;
    let keys: Vec<_> = (0..racers)
        .map(|_| keypair_in_bucket(bucket, &mut seed))
        .collect();
    let barrier = Arc::new(tokio::sync::Barrier::new(racers));
    let mut tasks = Vec::new();
    for kp in keys {
        let svc = Arc::clone(&svc);
        let clue = Arc::clone(&clue);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let req = clue_registration(&kp, 0x01, 1, &clue);
            barrier.wait().await;
            DarkFiLightWallet::register_clue_public_key(&*svc, Request::new(req)).await
        }));
    }
    let mut granted = 0usize;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => granted += 1,
            Err(e) => assert_eq!(e.code(), tonic::Code::ResourceExhausted, "{e:?}"),
        }
    }
    assert_eq!(granted, free);
    assert_eq!(cache.list_clue_bucket(bucket).unwrap().len(), max);
    assert_eq!(cache.clue_pubkey_count(), max);
}

/// A bucket lookup returns the recipient's own registration proof, which the
/// sender verifies against the payment key; unregistered keys are absent.
#[cfg(feature = "unifomr")]
#[tokio::test]
async fn clue_key_bucket_returns_recipient_signed_entries() {
    use darkfi::util::pcg::Pcg32;
    use darkfi_sdk::crypto::Keypair;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(Arc::clone(&cache));

    let clue_bytes = unifomr_clue_pk(0x11);
    let kp = Keypair::random(&mut Pcg32::new(7));
    let pk = kp.public.to_bytes();
    let proof =
        crate::clue_ownership::sign_clue_pk_ownership(&kp.secret, 0x01, 1, &pk, &clue_bytes);
    DarkFiLightWallet::register_clue_public_key(
        &svc,
        Request::new(proto::CluePublicKeyRegistration {
            payment_pubkey: pk.to_vec(),
            clue_public_key: clue_bytes.clone(),
            ownership_proof: proof,
            key_version: 1,
        }),
    )
    .await
    .unwrap();

    let bucket = crate::clue_ownership::clue_key_bucket(&pk);
    let resp = DarkFiLightWallet::get_clue_key_bucket(
        &svc,
        Request::new(proto::ClueKeyBucketRequest { bucket }),
    )
    .await
    .unwrap()
    .into_inner();
    let entry = resp
        .entries
        .iter()
        .find(|e| e.payment_pubkey == pk.to_vec())
        .expect("registered key is in its bucket");
    assert_eq!(entry.clue_public_key, clue_bytes);
    crate::clue_ownership::verify_clue_pk_ownership(
        0x01,
        entry.key_version,
        &pk,
        &entry.clue_public_key,
        &entry.ownership_proof,
    )
    .expect("sender verifies the recipient's own proof");
    // A substituted key would not verify against the recipient's payment key.
    assert!(
        crate::clue_ownership::verify_clue_pk_ownership(
            0x01,
            entry.key_version,
            &pk,
            &[0xEEu8; 32],
            &entry.ownership_proof,
        )
        .is_err()
    );

    // Another bucket does not list it, and out-of-range buckets are refused.
    let other = (bucket + 1) % crate::clue_ownership::CLUE_BUCKET_COUNT;
    let resp = DarkFiLightWallet::get_clue_key_bucket(
        &svc,
        Request::new(proto::ClueKeyBucketRequest { bucket: other }),
    )
    .await
    .unwrap()
    .into_inner();
    assert!(resp.entries.iter().all(|e| e.payment_pubkey != pk.to_vec()));
    let err = DarkFiLightWallet::get_clue_key_bucket(
        &svc,
        Request::new(proto::ClueKeyBucketRequest {
            bucket: crate::clue_ownership::CLUE_BUCKET_COUNT,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
}

#[test]
fn peer_ip_handles_spoofed_xff_trusted_proxies_ipv6_and_multi_header() {
    use tonic::metadata::MetadataMap;

    let trusted = vec!["127.0.0.1".to_string(), "::1".to_string()];
    let loopback4: IpAddr = "127.0.0.1".parse().unwrap();
    let loopback6: IpAddr = "::1".parse().unwrap();
    let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    let direct_peer: IpAddr = "198.51.100.77".parse().unwrap();

    // 1. Untrusted direct peer: spoofed XFF must be completely ignored.
    let mut meta = MetadataMap::new();
    meta.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
    assert_eq!(resolve_peer_ip(direct_peer, &meta, &trusted), direct_peer);

    // 2. Empty trusted_proxies: XFF ignored even from loopback.
    assert_eq!(resolve_peer_ip(loopback4, &meta, &[]), loopback4);

    // 3. Trusted loopback proxy with spoofed leftmost IP: rightmost untrusted wins.
    let mut spoofed = MetadataMap::new();
    spoofed.insert(
        "x-forwarded-for",
        "1.2.3.4, 203.0.113.9, 127.0.0.1".parse().unwrap(),
    );
    assert_eq!(
        resolve_peer_ip(loopback4, &spoofed, &trusted),
        "203.0.113.9".parse::<IpAddr>().unwrap()
    );

    // 4. Multi-header HTTP/2 XFF (client sends spoofed header, proxy appends second header):
    //    rightmost header must win instead of metadata.get() returning the first spoofed value.
    let mut multi = MetadataMap::new();
    multi.append("x-forwarded-for", "1.2.3.4".parse().unwrap());
    multi.append("x-forwarded-for", "203.0.113.55".parse().unwrap());
    assert_eq!(
        resolve_peer_ip(loopback4, &multi, &trusted),
        "203.0.113.55".parse::<IpAddr>().unwrap()
    );

    // 5. Trailing unparseable garbage must not fall through to a spoofed IP to its left.
    let mut garbage = MetadataMap::new();
    garbage.insert("x-forwarded-for", "1.2.3.4, not-an-ip".parse().unwrap());
    assert_eq!(resolve_peer_ip(loopback4, &garbage, &trusted), loopback4);

    // 6. IPv6 client behind IPv6 loopback proxy (`::1`).
    let mut v6_client = MetadataMap::new();
    v6_client.insert(
        "x-forwarded-for",
        "1.2.3.4, 2001:db8::42, ::1".parse().unwrap(),
    );
    assert_eq!(
        resolve_peer_ip(loopback6, &v6_client, &trusted),
        "2001:db8::42".parse::<IpAddr>().unwrap()
    );

    // 7. IPv4-mapped IPv6 proxy peer (`::ffff:127.0.0.1`) matches `"127.0.0.1"`
    //    and canonicalizes IPv4-mapped client hops.
    let mut mapped_client = MetadataMap::new();
    mapped_client.insert("x-forwarded-for", "::ffff:203.0.113.88".parse().unwrap());
    assert_eq!(
        resolve_peer_ip(mapped_loopback, &mapped_client, &trusted),
        "203.0.113.88".parse::<IpAddr>().unwrap()
    );

    // 8. All-trusted XFF chain falls back to the proxy peer IP.
    let mut all_trusted = MetadataMap::new();
    all_trusted.insert("x-forwarded-for", "127.0.0.1, ::1".parse().unwrap());
    assert_eq!(
        resolve_peer_ip(loopback4, &all_trusted, &trusted),
        loopback4
    );
}

#[test]
fn per_ip_rate_limiting_isolates_clients_behind_trusted_loopback_proxy() {
    use tonic::metadata::MetadataMap;

    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let endpoint = url::Url::parse("http://127.0.0.1:9").unwrap();
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(endpoint));
    let trusted = vec!["127.0.0.1".to_string(), "::1".to_string()];
    let svc = LightWalletService::with_limits(
        cache,
        rpc,
        "test".into(),
        0x01,
        10,
        2,
        DEFAULT_MAX_TX_BYTES,
        rx,
        trusted.clone(),
    );
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();

    // Client A exhausts its 2/min bucket; rotating spoofed leftmost XFF
    // hops must still map to Client A (198.51.100.10) and stay blocked.
    let mut meta_a1 = MetadataMap::new();
    meta_a1.insert(
        "x-forwarded-for",
        "10.0.0.1, 198.51.100.10".parse().unwrap(),
    );
    let ip_a1 = resolve_peer_ip(loopback, &meta_a1, &trusted);

    let mut meta_a2 = MetadataMap::new();
    meta_a2.insert(
        "x-forwarded-for",
        "10.0.0.2, 198.51.100.10".parse().unwrap(),
    );
    let ip_a2 = resolve_peer_ip(loopback, &meta_a2, &trusted);

    let mut meta_a3 = MetadataMap::new();
    meta_a3.insert(
        "x-forwarded-for",
        "10.0.0.3, 198.51.100.10".parse().unwrap(),
    );
    let ip_a3 = resolve_peer_ip(loopback, &meta_a3, &trusted);

    assert_eq!(ip_a1, "198.51.100.10".parse::<IpAddr>().unwrap());
    assert_eq!(ip_a1, ip_a2);
    assert_eq!(ip_a2, ip_a3);
    assert!(svc.rpc_rate_limiter.check(ip_a1));
    assert!(svc.rpc_rate_limiter.check(ip_a2));
    assert!(
        !svc.rpc_rate_limiter.check(ip_a3),
        "client A must not bypass rate limit by spoofing leftmost XFF"
    );

    // Client B behind the same tunnel loopback proxy gets its own fresh bucket.
    let mut meta_b = MetadataMap::new();
    meta_b.insert("x-forwarded-for", "203.0.113.20".parse().unwrap());
    let ip_b = resolve_peer_ip(loopback, &meta_b, &trusted);
    assert_eq!(ip_b, "203.0.113.20".parse::<IpAddr>().unwrap());
    assert!(svc.rpc_rate_limiter.check(ip_b));
    assert!(svc.rpc_rate_limiter.check(ip_b));
    assert!(!svc.rpc_rate_limiter.check(ip_b));
}

#[tokio::test]
async fn service_metrics_counts_requests_rate_limits_and_active_streams() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let endpoint = url::Url::parse("http://127.0.0.1:9").unwrap();
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(endpoint));
    // Allow 2 RPCs/min so the 3rd triggers rate_limited.
    let svc = LightWalletService::with_limits(
        cache,
        rpc,
        "test".into(),
        0x01,
        10,
        2,
        DEFAULT_MAX_TX_BYTES,
        rx,
        Vec::new(),
    );
    let metrics = svc.metrics();
    assert_eq!(
        metrics.snapshot(),
        MetricsSnapshot {
            rpc_requests: 0,
            rate_limited: 0,
            active_streams: 0,
            stream_rejected: 0,
            sendtx_rejected: 0,
            omr_digest_requests: 0,
            omr_digest_ms_total: 0,
            pir_requests: 0,
            pir_limbs_total: 0,
            pir_ms_total: 0,
        }
    );

    let stream = DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap();
    assert_eq!(metrics.snapshot().rpc_requests, 1);
    assert_eq!(metrics.snapshot().active_streams, 1);

    let _ = DarkFiLightWallet::get_omr_capabilities(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap();
    let err = DarkFiLightWallet::get_omr_capabilities(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);

    let snap = metrics.snapshot();
    assert_eq!(snap.rpc_requests, 3);
    assert_eq!(snap.rate_limited, 1);
    assert_eq!(snap.active_streams, 1);

    drop(stream);
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(metrics.snapshot().active_streams, 0);
}

#[cfg(feature = "unifomr")]
#[tokio::test]
async fn unifomr_pooled_digest_and_fixed_shape_pir_e2e() {
    use tokio_stream::StreamExt;

    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());

    let alice = [0x42u8; 32];
    let bob = [0x99u8; 32];
    let alice_client = crate::unifomr::UnifOmrClient::from_wallet(&alice, 0x01).unwrap();
    let (_, alice_pk) = crate::unifomr::clue_keypair_from_wallet(&alice, 0x01).unwrap();
    let (_, bob_pk) = crate::unifomr::clue_keypair_from_wallet(&bob, 0x01).unwrap();

    let mut rng = rand::rng();
    let mut prev_hash = [0u8; 32];
    let target_height = 512u32;
    let tip_height = 1023u32;
    for height in 0u32..=tip_height {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&height.to_be_bytes());
        let clue = if height == target_height {
            crate::unifomr::serialize_clue(&alice_pk.encrypt_zeros(&mut rng))
        } else {
            crate::unifomr::serialize_clue(&bob_pk.encrypt_zeros(&mut rng))
        };
        let txs = if height == target_height || height % 256 == 0 {
            let coin = if height == target_height {
                let mut c = [0u8; 32];
                c[0] = 0x77;
                c
            } else {
                let mut c = [0u8; 32];
                c[0] = 0x22;
                c
            };
            vec![crate::compact_block::CompactTx {
                tx_hash: [height as u8; 32],
                outputs: vec![crate::compact_block::CompactOutput {
                    coin,
                    encrypted_note: vec![if height == target_height { 0xAB } else { 0x01 }; 320],
                    value_commit: vec![0x33; 33],
                    token_commit: [0x44; 32],
                    omr_clue: clue,
                    omr_metadata_enc: vec![0x55; 64],
                    func_code: 0,
                }],
                nullifiers: Vec::new(),
                fee: 100,
            }]
        } else {
            Vec::new()
        };
        cache
            .insert_compact_block(&crate::compact_block::CompactBlock {
                height,
                hash,
                prev_hash,
                timestamp: 1_780_000_000 + height as u64,
                txs,
                dao_calls: Vec::new(),
                func_events: Vec::new(),
            })
            .unwrap();
        prev_hash = hash;
    }

    let (svc, _) = test_service(Arc::clone(&cache));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let server_handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(proto::dark_fi_light_wallet_server::DarkFiLightWalletServer::new(svc))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let mut client = proto::dark_fi_light_wallet_client::DarkFiLightWalletClient::connect(format!(
        "http://{addr}"
    ))
    .await
    .unwrap();

    // Capabilities advertise the UnifOMR scheme and LightInfo reports 3.0.0.
    let info = client
        .get_light_info(proto::Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.proto_version, "3.0.0");
    assert!(info.dao_vote_commitments);
    let caps = client
        .get_omr_capabilities(proto::Empty {})
        .await
        .unwrap()
        .into_inner();
    assert!(caps.enabled);
    assert_eq!(caps.scheme, crate::unifomr::UNIFOMR_SCHEME_NAME);

    // 1. Upload the detection key once via RegisterDetectionKey.
    let det_key = alice_client.build_detection_key(0x01).unwrap();
    let chunks: Vec<proto::DetectionKeyChunk> = det_key
        .chunks(1024 * 1024)
        .enumerate()
        .map(|(i, sl)| {
            let is_last = (i + 1) * (1024 * 1024) >= det_key.len();
            proto::DetectionKeyChunk {
                num_keys: if i == 0 { 1 } else { 0 },
                data: sl.to_vec(),
                key_done: is_last,
            }
        })
        .collect();
    let reg = client
        .register_detection_key(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reg.handle.len(), 32);

    // 2. Fetch compact OMR digest from pooled handle.
    let digest_resp = client
        .get_unif_omr_digest_from_pool(proto::PoolDigestRequest {
            handle: reg.handle,
            start_height: 0,
            end_height: tip_height,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(digest_resp.complete);
    assert_eq!(
        digest_resp.window_end_hash,
        cache.get_block_hash(tip_height).unwrap().unwrap().to_vec(),
        "window_end_hash is the hash of the digest's last block"
    );
    let slot_heights = crate::unifomr::unpack_slot_heights(&digest_resp.slot_heights).unwrap();
    let matched = alice_client
        .decrypt_matching_heights(&digest_resp.encrypted_digest, &slot_heights)
        .unwrap();
    assert_eq!(matched, vec![target_height]);

    // 3. Round-2 PIR over the window's messages: one request, a fixed number
    // of limbs, for the match and for an empty (dummy) selection alike.
    let message_count = slot_heights.len();
    let selected = alice_client
        .decrypt_matching_slots(&digest_resp.encrypted_digest, message_count)
        .unwrap();
    assert_eq!(selected.len(), 1);
    let pir_client = crate::pir_server::BatchPirClient::from_wallet(&alice, 0x01).unwrap();
    let mut shapes = Vec::new();
    for selection in [selected.clone(), Vec::new()] {
        let queries = pir_client
            .message_queries(&selection, message_count)
            .unwrap();
        let query_shape: Vec<usize> = queries.iter().map(Vec::len).collect();
        let mut stream = client
            .fetch_pir_messages(proto::PirMessagesRequest {
                start_height: 0,
                end_height: tip_height,
                query_ciphertexts: queries,
                expected_end_hash: digest_resp.window_end_hash.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        let mut responses = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.unwrap();
            assert_eq!(chunk.limb_index as usize, responses.len());
            responses.push(chunk.payload_ciphertexts);
        }
        assert_eq!(responses.len(), crate::unifomr::PIR_MESSAGE_LIMBS);
        shapes.push((query_shape, responses.len()));
        let messages = pir_client
            .decode_messages(&responses, &selection, message_count)
            .unwrap();
        if let Some(message) = messages.first() {
            assert_eq!(message.height, target_height);
            let mut expected_coin = [0u8; 32];
            expected_coin[0] = 0x77;
            assert_eq!(message.coin, expected_coin);
        } else {
            assert!(selection.is_empty());
        }
    }
    assert_eq!(
        shapes[0], shapes[1],
        "match and no-match requests look alike"
    );

    server_handle.abort();
}

/// Raw protobuf wire wrapper for sending crafted over-limit / amplification
/// payloads over a real HTTP/2 gRPC connection to exercise `BoundedProstCodec`.
#[derive(Clone, Default, Debug)]
struct RawWireMessage(Vec<u8>);

impl prost::Message for RawWireMessage {
    fn encode_raw(&self, buf: &mut impl prost::bytes::BufMut)
    where
        Self: Sized,
    {
        buf.put_slice(&self.0);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: prost::encoding::WireType,
        buf: &mut impl prost::bytes::Buf,
        ctx: prost::encoding::DecodeContext,
    ) -> Result<(), prost::DecodeError>
    where
        Self: Sized,
    {
        prost::encoding::skip_field(wire_type, tag, buf, ctx)
    }

    fn encoded_len(&self) -> usize {
        self.0.len()
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

#[tokio::test]
async fn bounded_codec_rejects_amplified_wire_payloads_over_grpc() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let mut prev = [0u8; 32];
    for h in 0..=5 {
        let mut b = test_block(h, 0);
        b.prev_hash = prev;
        prev = b.hash;
        cache.insert_compact_block(&b).unwrap();
    }
    let (svc, _) = test_service(Arc::clone(&cache));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let server_handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(proto::dark_fi_light_wallet_server::DarkFiLightWalletServer::new(svc))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();

    // 1. Packed HeightList with 513 zero uint32s (~517 wire bytes) rejected pre-decode.
    let mut height_bomb = vec![(1 << 3) | 2, 0x81, 0x04];
    height_bomb.resize(height_bomb.len() + MAX_SPARSE_HEIGHTS + 1, 0x00);
    let mut grpc = tonic::client::Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let err = grpc
        .server_streaming(
            tonic::Request::new(RawWireMessage(height_bomb)),
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/darkfi.lightwallet.DarkFiLightWallet/GetCompactBlocksAtHeights",
            ),
            crate::bounded_codec::BoundedProstCodec::<RawWireMessage, proto::CompactBlock>::default(
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    // 2. RawTransaction with 65 empty extra_omr_clues (~130 wire bytes) rejected pre-decode.
    let mut clue_bomb = vec![(1 << 3) | 2, 2, 0x01, 0x02];
    for _ in 0..=MAX_EXTRA_OMR_CLUES {
        clue_bomb.push((5 << 3) | 2);
        clue_bomb.push(0x00);
    }
    grpc.ready().await.unwrap();
    let err = grpc
        .unary(
            tonic::Request::new(RawWireMessage(clue_bomb)),
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/darkfi.lightwallet.DarkFiLightWallet/SendTransaction",
            ),
            crate::bounded_codec::BoundedProstCodec::<RawWireMessage, proto::SendResponse>::default(
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    // 3. PirMessagesRequest with 9 empty query ciphertexts rejected pre-decode.
    let mut pir_bomb = Vec::new();
    for _ in 0..=MAX_PIR_STRIPES {
        pir_bomb.push((3 << 3) | 2);
        pir_bomb.push(0x00);
    }
    grpc.ready().await.unwrap();
    let err = grpc
        .server_streaming(
            tonic::Request::new(RawWireMessage(pir_bomb)),
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/darkfi.lightwallet.DarkFiLightWallet/FetchPirMessages",
            ),
            crate::bounded_codec::BoundedProstCodec::<RawWireMessage, proto::PirMessagesChunk>::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    // 4. Oversized BlockRange (> 64 B) rejected pre-decode.
    let range_bomb = vec![0x08u8; 65];
    grpc.ready().await.unwrap();
    let err = grpc
        .server_streaming(
            tonic::Request::new(RawWireMessage(range_bomb)),
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/darkfi.lightwallet.DarkFiLightWallet/GetBlockRange",
            ),
            crate::bounded_codec::BoundedProstCodec::<RawWireMessage, proto::CompactBlock>::default(
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    // 5. Typed client checks handler rejections for empty SendTransaction data & bad LookupZkas.
    let mut client =
        proto::dark_fi_light_wallet_client::DarkFiLightWalletClient::new(channel.clone());
    let err = client
        .send_transaction(proto::RawTransaction {
            data: vec![],
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    let err = client
        .lookup_zkas(proto::ContractId {
            id: "abc\nnewline".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    let _ = <RawWireMessage as prost::Message>::encoded_len;
    server_handle.abort();
}

#[tokio::test]
async fn global_stream_cap_governs_streams_and_frees_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let mut prev = [0u8; 32];
    for h in 0..=200 {
        let mut b = test_block(h, 0);
        b.prev_hash = prev;
        prev = b.hash;
        cache.insert_compact_block(&b).unwrap();
    }

    let (mut svc, _tip) = test_service(Arc::clone(&cache));
    svc.apply_stream_and_sendtx_limits(3, 16);
    let metrics = svc.metrics();

    // Hold 3 active streams: 2 SubscribeBlocks + 1 backpressured GetBlockRange (201 blocks > 128 chan buf).
    let s1 = DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap();
    let _s2 = DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap();
    let _s3 = DarkFiLightWallet::get_block_range(
        &svc,
        Request::new(proto::BlockRange {
            start_height: 0,
            end_height: 200,
            omit_omr_clues: false,
        }),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(metrics.snapshot().active_streams, 3);

    // 4th stream fails immediately with UNAVAILABLE across all streaming RPCs.
    let err = DarkFiLightWallet::get_block_range(
        &svc,
        Request::new(proto::BlockRange {
            start_height: 0,
            end_height: 200,
            omit_omr_clues: false,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(metrics.snapshot().stream_rejected, 1);

    let err_sub = DarkFiLightWallet::subscribe_blocks(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap_err();
    assert_eq!(err_sub.code(), tonic::Code::Unavailable);
    assert_eq!(metrics.snapshot().stream_rejected, 2);

    // Dropping one active stream frees both active_streams and the global permit.
    drop(s1);
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(metrics.snapshot().active_streams, 2);

    let _s4 = DarkFiLightWallet::get_checkpoint_snapshot(
        &svc,
        Request::new(proto::CheckpointRequest {
            preferred_height: 0,
        }),
    )
    .await
    .unwrap();
}

async fn spawn_gated_darkfid(
    hash_hex: String,
    release_rx: tokio::sync::watch::Receiver<usize>,
) -> (String, Arc<AtomicUsize>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&calls);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hash_hex = hash_hex.clone();
            let mut rx = release_rx.clone();
            let calls = Arc::clone(&calls_srv);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let id = line
                    .parse::<tinyjson::JsonValue>()
                    .ok()
                    .and_then(|v| v.get::<HashMap<String, tinyjson::JsonValue>>().cloned())
                    .and_then(|m| m.get("id").and_then(|i| i.get::<f64>().copied()))
                    .unwrap_or(1.0) as i64;
                if line.contains("\"tx.broadcast\"") {
                    let seq = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    while *rx.borrow() < seq {
                        if rx.changed().await.is_err() {
                            return;
                        }
                    }
                    let resp =
                        format!(r#"{{"jsonrpc":"2.0","result":"{hash_hex}","id":{id}}}"#) + "\n";
                    let _ = w.write_all(resp.as_bytes()).await;
                } else {
                    let resp =
                        format!(r#"{{"jsonrpc":"2.0","result":"{hash_hex}","id":{id}}}"#) + "\n";
                    let _ = w.write_all(resp.as_bytes()).await;
                }
            });
        }
    });
    (format!("http://{addr}"), calls)
}

#[tokio::test]
async fn sendtx_byte_budget_bounds_concurrent_in_flight_sends() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let expected_hash = [0xEFu8; 32];
    let hash_hex = hex::encode(expected_hash);
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(0usize);
    let (url_str, calls) = spawn_gated_darkfid(hash_hex, gate_rx).await;

    let parsed = url::Url::parse(&url_str).unwrap();
    let rpc_client = Arc::new(DarkfidRpcClient::new_simple(parsed));
    let (_tip_tx, tip_rx) = tokio::sync::watch::channel(0u32);
    let mut svc = LightWalletService::with_limits(
        Arc::clone(&cache),
        rpc_client,
        "darkfi-testnet".to_string(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        tip_rx,
        Vec::new(),
    );
    svc.set_sendtx_budget_bytes_for_test(1000);
    let svc = Arc::new(svc);

    let make_req = |len: usize| {
        Request::new(proto::RawTransaction {
            data: vec![0x55; len],
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        })
    };

    // Launch two concurrent 450-byte sends (900 <= 1000); both block at broadcast gate.
    let s1 = {
        let svc = Arc::clone(&svc);
        tokio::spawn(async move { svc.send_transaction(make_req(450)).await })
    };
    let s2 = {
        let svc = Arc::clone(&svc);
        tokio::spawn(async move { svc.send_transaction(make_req(450)).await })
    };

    tokio::time::timeout(Duration::from_secs(2), async {
        while calls.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(svc.sendtx_budget.in_flight_bytes(), 900);

    // 3rd send requiring 200 bytes (total 1100 > 1000) fails immediately with UNAVAILABLE.
    let err = svc.send_transaction(make_req(200)).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(svc.metrics().snapshot().sendtx_rejected, 1);

    // Release 1st send -> frees 450 bytes on completion.
    gate_tx.send(1).unwrap();
    let res1 = s1.await.unwrap();
    assert!(res1.is_ok());
    assert_eq!(svc.sendtx_budget.in_flight_bytes(), 450);

    // Now another 450-byte send fits (450 + 450 <= 1000) and runs cleanly.
    gate_tx.send(3).unwrap();
    let res2 = s2.await.unwrap();
    assert!(res2.is_ok());
    let res3 = svc.send_transaction(make_req(450)).await;
    assert!(res3.is_ok());
    assert_eq!(svc.sendtx_budget.in_flight_bytes(), 0);
}

/// Blocks `0..=tip`, each linked to the one before. Every height in
/// `clue_heights` carries one output with a valid UnifOMR clue to `pk`, whose
/// coin starts with the height (LE).
#[cfg(feature = "unifomr")]
fn insert_clue_chain(cache: &Cache, tip: u32, clue_heights: &[u32]) {
    insert_clue_chain_with(cache, tip, clue_heights, |_| 320);
}

/// [`insert_clue_chain`] with the note size of each height.
#[cfg(feature = "unifomr")]
fn insert_clue_chain_with(
    cache: &Cache,
    tip: u32,
    clue_heights: &[u32],
    note_len: impl Fn(u32) -> usize,
) {
    let (_, pk) = crate::unifomr::clue_keypair_from_wallet(&[0x42u8; 32], 0x01).unwrap();
    let mut rng = rand::rng();
    let mut prev_hash = [0u8; 32];
    for height in 0..=tip {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&height.to_be_bytes());
        let txs = if clue_heights.contains(&height) {
            let mut coin = [0u8; 32];
            coin[..4].copy_from_slice(&height.to_le_bytes());
            vec![crate::compact_block::CompactTx {
                tx_hash: [height as u8; 32],
                outputs: vec![crate::compact_block::CompactOutput {
                    coin,
                    encrypted_note: vec![0x01; note_len(height)],
                    value_commit: vec![0x33; 33],
                    token_commit: [0x44; 32],
                    omr_clue: crate::unifomr::serialize_clue(&pk.encrypt_zeros(&mut rng)),
                    omr_metadata_enc: vec![0x55; 64],
                    func_code: 0,
                }],
                nullifiers: Vec::new(),
                fee: 100,
            }]
        } else {
            Vec::new()
        };
        cache
            .insert_compact_block(&crate::compact_block::CompactBlock {
                height,
                hash,
                prev_hash,
                timestamp: 1_780_000_000 + height as u64,
                txs,
                dao_calls: Vec::new(),
                func_events: Vec::new(),
            })
            .unwrap();
        prev_hash = hash;
    }
}

/// A prepared Round-1 window of one dummy clue, carrying `pir_payloads`.
#[cfg(feature = "unifomr")]
fn sentinel_clue_window(pir_payloads: Vec<Vec<u8>>) -> Arc<FlattenedClueWindow> {
    let detector = crate::unifomr::UnifOmrDetector::new(0x01).unwrap();
    let ct = crate::unifomr::RlweCiphertext {
        a: vec![1u64; crate::unifomr::CLUE_N],
        b: vec![3u64; crate::unifomr::CLUE_ELL],
    };
    Arc::new(FlattenedClueWindow {
        prepared: Arc::new(detector.prepare_window(&[ct]).unwrap()),
        slot_heights_wire: crate::unifomr::pack_slot_heights(&[4]),
        truncated: false,
        pir_payloads: Arc::new(pir_payloads),
    })
}

#[cfg(feature = "unifomr")]
fn pir_request(
    start_height: u32,
    end_height: u32,
    query_ciphertexts: Vec<Vec<u8>>,
    expected_end_hash: Vec<u8>,
) -> Request<proto::PirMessagesRequest> {
    Request::new(proto::PirMessagesRequest {
        start_height,
        end_height,
        query_ciphertexts,
        expected_end_hash,
    })
}

#[cfg(feature = "unifomr")]
async fn pir_error(svc: &LightWalletService, req: Request<proto::PirMessagesRequest>) -> Status {
    match DarkFiLightWallet::fetch_pir_messages(svc, req).await {
        Ok(_) => panic!("FetchPirMessages unexpectedly accepted the request"),
        Err(status) => status,
    }
}

/// Every limb of a successful FetchPirMessages stream, in order.
#[cfg(feature = "unifomr")]
async fn pir_limbs(
    svc: &LightWalletService,
    req: Request<proto::PirMessagesRequest>,
) -> Vec<Vec<Vec<u8>>> {
    use tokio_stream::StreamExt;
    let mut stream = DarkFiLightWallet::fetch_pir_messages(svc, req)
        .await
        .unwrap()
        .into_inner();
    let mut limbs = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.unwrap();
        assert_eq!(chunk.limb_index as usize, limbs.len());
        limbs.push(chunk.payload_ciphertexts);
    }
    assert_eq!(limbs.len(), crate::unifomr::PIR_MESSAGE_LIMBS);
    limbs
}

#[cfg(feature = "unifomr")]
fn clue_window_keys(svc: &LightWalletService) -> Vec<(u32, u32)> {
    let mut keys: Vec<_> = svc
        .clue_windows
        .lock()
        .unwrap()
        .order
        .iter()
        .copied()
        .collect();
    keys.sort_unstable();
    keys
}

/// Malformed Round-2 requests are refused before any block is read: the
/// Round-1 clue-window cache keeps every entry and nothing is cached.
#[cfg(feature = "unifomr")]
#[tokio::test]
async fn fetch_pir_messages_rejects_bad_requests_before_reading_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    insert_clue_chain(&cache, 1023, &[100, 512, 900]);
    let (svc, _) = test_service(Arc::clone(&cache));
    let sentinel = sentinel_clue_window(vec![vec![1, 2, 3]]);
    {
        let mut windows = svc.clue_windows.lock().unwrap();
        for i in 0..8u32 {
            windows.insert(i * 2048, i * 2048 + 1023, [9; 32], Arc::clone(&sentinel), 1);
        }
    }
    let before = clue_window_keys(&svc);
    assert_eq!(before.len(), 8);

    let pir_client = crate::pir_server::BatchPirClient::from_seed([1u8; 32]).unwrap();
    let query = pir_client.message_queries(&[], 3).unwrap();
    assert_eq!(query.len(), 1);
    let end_hash = cache.get_block_hash(1023).unwrap().unwrap().to_vec();
    let cases = [
        ("unpadded range", pir_request(0, 100, query.clone(), vec![])),
        (
            "unaligned range",
            pir_request(5, 1023, query.clone(), end_hash.clone()),
        ),
        (
            "range past tip",
            pir_request(0, 2047, query.clone(), vec![]),
        ),
        ("start after end", pir_request(10, 5, query.clone(), vec![])),
        ("no queries", pir_request(0, 1023, Vec::new(), vec![])),
        (
            "too many stripes",
            pir_request(0, 1023, vec![query[0].clone(); MAX_PIR_STRIPES + 1], vec![]),
        ),
        (
            "oversized query",
            pir_request(0, 1023, vec![vec![0; MAX_PIR_QUERY_CT_BYTES + 1]], vec![]),
        ),
        (
            "malformed query",
            pir_request(0, 1023, vec![vec![0xAB; 1000]], end_hash.clone()),
        ),
        (
            "empty query bytes",
            pir_request(0, 1023, vec![Vec::new()], end_hash.clone()),
        ),
        (
            "short end hash",
            pir_request(0, 1023, query.clone(), vec![0x11; 31]),
        ),
        (
            "long end hash",
            pir_request(0, 1023, query.clone(), vec![0x11; 33]),
        ),
    ];
    for (name, req) in cases {
        let err = pir_error(&svc, req).await;
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{name}: {err:?}");
        assert_eq!(
            clue_window_keys(&svc),
            before,
            "{name} touched clue_windows"
        );
        assert_eq!(svc.pir_windows.lock().unwrap().len(), 0, "{name} cached");
    }
}

/// Round 2 serves only the chain Round 1 saw: a mismatched end hash is
/// ABORTED before the window is read, the matching one is served, and after a
/// reorg the old hash is refused. Round 2 never prepares a Round-1 window.
#[cfg(feature = "unifomr")]
#[tokio::test]
async fn fetch_pir_messages_binds_the_round1_end_hash() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    insert_clue_chain(&cache, 1023, &[100, 512, 900]);
    let (svc, _) = test_service(Arc::clone(&cache));
    let end_hash = cache.get_block_hash(1023).unwrap().unwrap();
    let pir_client = crate::pir_server::BatchPirClient::from_seed([2u8; 32]).unwrap();
    let selected = [1usize];
    let queries = pir_client.message_queries(&selected, 3).unwrap();

    let err = pir_error(&svc, pir_request(0, 1023, queries.clone(), vec![0xEE; 32])).await;
    assert_eq!(err.code(), tonic::Code::Aborted, "{err:?}");
    assert_eq!(svc.pir_windows.lock().unwrap().len(), 0);

    let limbs = pir_limbs(
        &svc,
        pir_request(0, 1023, queries.clone(), end_hash.to_vec()),
    )
    .await;
    let messages = pir_client.decode_messages(&limbs, &selected, 3).unwrap();
    assert_eq!(messages[0].height, 512);
    assert_eq!(messages[0].block_hash, block_hash_at(&cache, 512));
    assert_eq!(
        svc.clue_windows.lock().unwrap().len(),
        0,
        "Round 2 prepared"
    );
    assert_eq!(svc.pir_windows.lock().unwrap().len(), 1);

    // An empty expected_end_hash skips the check.
    pir_limbs(&svc, pir_request(0, 1023, queries.clone(), Vec::new())).await;

    // Reorg: block 1023 is replaced by another block.
    cache.rewind_to_height(1022).unwrap();
    let mut replacement = test_block(1023, 0);
    replacement.hash = [0xAA; 32];
    replacement.prev_hash = block_hash_at(&cache, 1022);
    cache.insert_compact_block(&replacement).unwrap();
    let err = pir_error(
        &svc,
        pir_request(0, 1023, queries.clone(), end_hash.to_vec()),
    )
    .await;
    assert_eq!(err.code(), tonic::Code::Aborted, "{err:?}");
    let limbs = pir_limbs(&svc, pir_request(0, 1023, queries, vec![0xAA; 32])).await;
    let messages = pir_client.decode_messages(&limbs, &selected, 3).unwrap();
    assert_eq!(messages[0].height, 512);
}

#[cfg(feature = "unifomr")]
fn block_hash_at(cache: &Cache, height: u32) -> [u8; 32] {
    cache.get_block_hash(height).unwrap().unwrap()
}

/// Valid queries for the wrong number of stripes are refused, and the window
/// read for that check is never BFV-prepared.
#[cfg(feature = "unifomr")]
#[tokio::test]
async fn fetch_pir_messages_rejects_the_wrong_stripe_count() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    insert_clue_chain(&cache, 1023, &[100, 512, 900]);
    let (svc, _) = test_service(Arc::clone(&cache));
    let pir_client = crate::pir_server::BatchPirClient::from_seed([3u8; 32]).unwrap();
    let two_stripes = pir_client
        .message_queries(&[], crate::unifomr::BFV_DEGREE + 1)
        .unwrap();
    assert_eq!(two_stripes.len(), 2);
    let err = pir_error(
        &svc,
        pir_request(0, 1023, two_stripes, block_hash_at(&cache, 1023).to_vec()),
    )
    .await;
    assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err:?}");
    assert!(err.message().contains("expected 1 stripe"), "{err:?}");
    assert_eq!(svc.clue_windows.lock().unwrap().len(), 0);
}

/// Round 2 neither evicts nor fills a full Round-1 cache, and reads a
/// prepared Round-1 window's entries without caching them again.
#[cfg(feature = "unifomr")]
#[tokio::test]
async fn fetch_pir_messages_keeps_and_reuses_round1_windows() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    insert_clue_chain(&cache, 1023, &[100, 512, 900]);
    let end_hash = block_hash_at(&cache, 1023);
    let pir_client = crate::pir_server::BatchPirClient::from_seed([4u8; 32]).unwrap();
    let selected = [2usize];
    let queries = pir_client.message_queries(&selected, 3).unwrap();

    // A full Round-1 cache of other windows survives a Round-2 fetch.
    let (svc, _) = test_service(Arc::clone(&cache));
    let sentinel = sentinel_clue_window(vec![vec![1, 2, 3]]);
    {
        let mut windows = svc.clue_windows.lock().unwrap();
        for i in 1..=8u32 {
            windows.insert(i * 2048, i * 2048 + 1023, [9; 32], Arc::clone(&sentinel), 1);
        }
    }
    let before = clue_window_keys(&svc);
    let limbs = pir_limbs(
        &svc,
        pir_request(0, 1023, queries.clone(), end_hash.to_vec()),
    )
    .await;
    assert_eq!(
        pir_client.decode_messages(&limbs, &selected, 3).unwrap()[0].height,
        900
    );
    assert_eq!(clue_window_keys(&svc), before);
    assert_eq!(svc.pir_windows.lock().unwrap().len(), 1);

    // A prepared Round-1 window for the same chain is read, not copied.
    let payloads = {
        let scratch = Mutex::new(PirPayloadCache::new());
        LightWalletService::pir_window_payloads(
            &cache,
            &Mutex::new(ClueWindowCache::new()),
            &scratch,
            0,
            1023,
            end_hash,
        )
        .unwrap()
    };
    assert_eq!(payloads.len(), 3);
    let (svc, _) = test_service(Arc::clone(&cache));
    svc.clue_windows.lock().unwrap().insert(
        0,
        1023,
        end_hash,
        sentinel_clue_window(payloads.to_vec()),
        1,
    );
    let limbs = pir_limbs(&svc, pir_request(0, 1023, queries, end_hash.to_vec())).await;
    assert_eq!(
        pir_client.decode_messages(&limbs, &selected, 3).unwrap()[0].height,
        900
    );
    assert_eq!(svc.pir_windows.lock().unwrap().len(), 0);
    assert_eq!(svc.clue_windows.lock().unwrap().len(), 1);
}

/// Anyone can send a wallet a note that fits no PIR entry. With a slot in the
/// window, the wallet would select it and never finish that window.
#[cfg(feature = "unifomr")]
#[test]
fn an_oversized_note_gets_no_slot_in_either_round() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::new(dir.path().to_str().unwrap()).unwrap();
    let largest = crate::unifomr::MAX_PIR_NOTE_BYTES;
    insert_clue_chain_with(&cache, 1023, &[100, 512, 900], |height| match height {
        512 => largest + 1,
        _ => largest,
    });
    let (window, end_hash) = LightWalletService::prepared_clue_window(
        &cache,
        &Mutex::new(ClueWindowCache::new()),
        &crate::unifomr::UnifOmrDetector::new(0x01).unwrap(),
        &rayon::ThreadPoolBuilder::new().build().unwrap(),
        0,
        1023,
    )
    .unwrap();
    assert_eq!(
        crate::unifomr::unpack_slot_heights(&window.slot_heights_wire).unwrap(),
        [100, 900]
    );
    let payloads = LightWalletService::pir_window_payloads(
        &cache,
        &Mutex::new(ClueWindowCache::new()),
        &Mutex::new(PirPayloadCache::new()),
        0,
        1023,
        end_hash,
    )
    .unwrap();
    assert_eq!(payloads, window.pir_payloads);
    assert!(payloads.iter().all(|entry| !entry.is_empty()));
}

/// Round 1 and Round 2 share `whole_height_cut`; it keeps the slots that
/// blackhawk-unifomr's `cap_messages_to_whole_heights` keeps.
#[cfg(feature = "unifomr")]
#[test]
fn whole_height_cut_matches_blackhawk_cap() {
    let max = crate::unifomr::MAX_OMR_MESSAGES;
    let empty = || crate::unifomr::RlweCiphertext {
        a: Vec::new(),
        b: Vec::new(),
    };
    let cases: Vec<Vec<u32>> = vec![
        Vec::new(),
        (0..max as u32).collect(),
        (0..=max as u32).collect(),
        // A height straddling the cap is dropped whole.
        (0..max as u32 - 3)
            .chain(std::iter::repeat_n(u32::MAX - 1, 8))
            .collect(),
        // One height larger than the cap cannot be cut.
        vec![7; max + 1],
    ];
    for heights in cases {
        let mut messages: Vec<_> = heights.iter().map(|_| empty()).collect();
        let mut capped = heights.clone();
        let theirs = crate::unifomr::cap_messages_to_whole_heights(&mut messages, &mut capped);
        match (whole_height_cut(&heights), theirs) {
            (Ok((kept, truncated)), Ok(their_truncated)) => {
                assert_eq!(kept, capped.len());
                assert_eq!(truncated, their_truncated);
            }
            (Err(_), Err(_)) => {}
            (ours, theirs) => panic!("{ours:?} vs {theirs:?}"),
        }
    }
}

#[tokio::test]
async fn send_transaction_ipv6_peer_bind_uses_exact_ip_not_slash64() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let tx = darkfi::tx::Transaction {
        calls: vec![],
        proofs: vec![],
        signatures: vec![],
    };
    let tx_hash = *tx.hash().inner();
    let raw_tx = darkfi_serial::serialize(&tx);
    let url_str = spawn_mock_darkfid(true, hex::encode(tx_hash)).await;
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
        url::Url::parse(&url_str).unwrap(),
    ));
    // Trust `0.0.0.0` (tonic Request's default unset remote_addr) so XFF sets
    // the resolved client IPv6 address through `peer_ip` and `peer_rate_ip`.
    let svc = LightWalletService::with_limits(
        Arc::clone(&cache),
        rpc,
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        vec!["0.0.0.0".to_string()],
    );

    let mut send_req = Request::new(proto::RawTransaction {
        data: raw_tx,
        omr_clue: vec![],
        omr_clue_output_index: 0,
        omr_metadata_enc: vec![],
        extra_omr_clues: vec![],
    });
    send_req
        .metadata_mut()
        .insert("x-forwarded-for", "2001:db8::1234".parse().unwrap());
    let send_resp = DarkFiLightWallet::send_transaction(&svc, send_req)
        .await
        .unwrap()
        .into_inner();
    assert!(send_resp.error.is_empty(), "{send_resp:?}");
    assert_eq!(send_resp.tx_hash, tx_hash);

    // Another host in the same IPv6 /64 must be rejected.
    let mut other_req = Request::new(proto::OmrClueRegistration {
        tx_hash: tx_hash.to_vec(),
        omr_clue: vec![],
        omr_clue_output_index: 0,
        omr_metadata_enc: b"hijack-attempt".to_vec(),
    });
    other_req
        .metadata_mut()
        .insert("x-forwarded-for", "2001:db8::5678".parse().unwrap());
    let err = DarkFiLightWallet::register_omr_clue(&svc, other_req)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);

    // The masked /64 prefix itself must also not match `2001:db8::1234`.
    let mut prefix_req = Request::new(proto::OmrClueRegistration {
        tx_hash: tx_hash.to_vec(),
        omr_clue: vec![],
        omr_clue_output_index: 0,
        omr_metadata_enc: b"prefix-attempt".to_vec(),
    });
    prefix_req
        .metadata_mut()
        .insert("x-forwarded-for", "2001:db8::".parse().unwrap());
    let err = DarkFiLightWallet::register_omr_clue(&svc, prefix_req)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);

    // The exact submitting IPv6 address must succeed.
    let mut sender_req = Request::new(proto::OmrClueRegistration {
        tx_hash: tx_hash.to_vec(),
        omr_clue: vec![],
        omr_clue_output_index: 0,
        omr_metadata_enc: b"legit-memo".to_vec(),
    });
    sender_req
        .metadata_mut()
        .insert("x-forwarded-for", "2001:db8::1234".parse().unwrap());
    DarkFiLightWallet::register_omr_clue(&svc, sender_req)
        .await
        .unwrap();
    assert!(cache.has_omr_metadata_enc(&tx_hash).unwrap());
}

/// Verify `GetClueKeyBucket` enforces its own fixed 60/min per-peer read cap
/// independently of both `clue_rate_limiter` writes (32/min) and configurable
/// `rpc_rate_limit_per_min` (whether `0`, `600`, or `1`).
#[tokio::test]
async fn get_clue_key_bucket_uses_fixed_read_limiter_isolated_from_writes_and_rpc_limit() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let endpoint = url::Url::parse("http://127.0.0.1:9").unwrap();
    let rpc = Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(endpoint));

    let peer_str = "203.0.113.42";
    let peer_ip: IpAddr = peer_str.parse().unwrap();

    // Even when `rpc_rate_limit_per_min = 0` (unlimited general RPCs),
    // GetClueKeyBucket must stay capped at CLUE_READ_RATE_LIMIT_PER_MIN (60/min)
    // and never starve write registrations in `clue_rate_limiter`.
    let (_tx0, rx0) = tokio::sync::watch::channel(0u32);
    let svc_unlimited_rpc = LightWalletService::with_limits(
        Arc::clone(&cache),
        Arc::clone(&rpc),
        "test".into(),
        0x01,
        30,
        0,
        DEFAULT_MAX_TX_BYTES,
        rx0,
        vec!["0.0.0.0".to_string()],
    );

    for i in 0..CLUE_READ_RATE_LIMIT_PER_MIN {
        let mut req = Request::new(proto::ClueKeyBucketRequest {
            bucket: i % crate::clue_ownership::CLUE_BUCKET_COUNT,
        });
        req.metadata_mut()
            .insert("x-forwarded-for", peer_str.parse().unwrap());
        DarkFiLightWallet::get_clue_key_bucket(&svc_unlimited_rpc, req)
            .await
            .unwrap_or_else(|e| panic!("GetClueKeyBucket call {i} failed unexpectedly: {e}"));
    }

    let mut over_req = Request::new(proto::ClueKeyBucketRequest { bucket: 0 });
    over_req
        .metadata_mut()
        .insert("x-forwarded-for", peer_str.parse().unwrap());
    let err = DarkFiLightWallet::get_clue_key_bucket(&svc_unlimited_rpc, over_req)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);

    // Exhausting GetClueKeyBucket must not block RegisterOmrClue writes.
    let tx_hash = [0x91u8; 32];
    svc_unlimited_rpc.remember_send_peer(tx_hash, peer_ip);
    let mut reg_clue_req = Request::new(proto::OmrClueRegistration {
        tx_hash: tx_hash.to_vec(),
        omr_clue: vec![],
        omr_clue_output_index: 0,
        omr_metadata_enc: b"memo-after-bucket-reads".to_vec(),
    });
    reg_clue_req
        .metadata_mut()
        .insert("x-forwarded-for", peer_str.parse().unwrap());
    DarkFiLightWallet::register_omr_clue(&svc_unlimited_rpc, reg_clue_req)
        .await
        .expect("RegisterOmrClue must not share rate limit with GetClueKeyBucket");

    // Exhausting GetClueKeyBucket must also not block RegisterCluePublicKey writes.
    #[cfg(feature = "unifomr")]
    {
        use darkfi::util::pcg::Pcg32;
        use darkfi_sdk::crypto::Keypair;

        let clue_bytes = unifomr_clue_pk(0x77);
        let kp = Keypair::random(&mut Pcg32::new(77));
        let pk = kp.public.to_bytes();
        let proof =
            crate::clue_ownership::sign_clue_pk_ownership(&kp.secret, 0x01, 1, &pk, &clue_bytes);
        let mut reg_pk_req = Request::new(proto::CluePublicKeyRegistration {
            payment_pubkey: pk.to_vec(),
            clue_public_key: clue_bytes,
            ownership_proof: proof,
            key_version: 1,
        });
        reg_pk_req
            .metadata_mut()
            .insert("x-forwarded-for", peer_str.parse().unwrap());
        DarkFiLightWallet::register_clue_public_key(&svc_unlimited_rpc, reg_pk_req)
            .await
            .expect("RegisterCluePublicKey must not share rate limit with GetClueKeyBucket");
    }

    // Raising `rpc_rate_limit_per_min` (e.g., 600/min) must likewise not raise
    // the GetClueKeyBucket ceiling above 60/min.
    let (_tx_high, rx_high) = tokio::sync::watch::channel(0u32);
    let svc_high_rpc = LightWalletService::with_limits(
        Arc::clone(&cache),
        Arc::clone(&rpc),
        "test".into(),
        0x01,
        30,
        600,
        DEFAULT_MAX_TX_BYTES,
        rx_high,
        vec!["0.0.0.0".to_string()],
    );
    for i in 0..CLUE_READ_RATE_LIMIT_PER_MIN {
        let mut req = Request::new(proto::ClueKeyBucketRequest {
            bucket: i % crate::clue_ownership::CLUE_BUCKET_COUNT,
        });
        req.metadata_mut()
            .insert("x-forwarded-for", peer_str.parse().unwrap());
        DarkFiLightWallet::get_clue_key_bucket(&svc_high_rpc, req)
            .await
            .unwrap_or_else(|e| panic!("high-rpc GetClueKeyBucket call {i} failed: {e}"));
    }
    let mut high_over_req = Request::new(proto::ClueKeyBucketRequest { bucket: 0 });
    high_over_req
        .metadata_mut()
        .insert("x-forwarded-for", peer_str.parse().unwrap());
    let err = DarkFiLightWallet::get_clue_key_bucket(&svc_high_rpc, high_over_req)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);

    // Conversely, exhausting GetClueKeyBucket must not consume general RPC
    // credits (`rpc_rate_limiter`), nor be throttled by a tighter RPC limit.
    let (_tx_tight, rx_tight) = tokio::sync::watch::channel(0u32);
    let svc_tight_rpc = LightWalletService::with_limits(
        Arc::clone(&cache),
        rpc,
        "test".into(),
        0x01,
        30,
        1,
        DEFAULT_MAX_TX_BYTES,
        rx_tight,
        vec!["0.0.0.0".to_string()],
    );
    for i in 0..CLUE_READ_RATE_LIMIT_PER_MIN {
        let mut req = Request::new(proto::ClueKeyBucketRequest {
            bucket: i % crate::clue_ownership::CLUE_BUCKET_COUNT,
        });
        req.metadata_mut()
            .insert("x-forwarded-for", peer_str.parse().unwrap());
        DarkFiLightWallet::get_clue_key_bucket(&svc_tight_rpc, req)
            .await
            .unwrap_or_else(|e| panic!("tight-rpc GetClueKeyBucket call {i} failed: {e}"));
    }
    let mut caps_req = Request::new(proto::Empty {});
    caps_req
        .metadata_mut()
        .insert("x-forwarded-for", peer_str.parse().unwrap());
    DarkFiLightWallet::get_omr_capabilities(&svc_tight_rpc, caps_req)
        .await
        .expect("GetClueKeyBucket must not consume general rpc_rate_limiter budget");
}

#[cfg(feature = "unifomr")]
#[test]
fn pir_payload_bytes_counts_vec_headers_and_capacity() {
    let hdr = std::mem::size_of::<Vec<u8>>();
    assert_eq!(pir_payload_bytes(&[]), 0);

    // Empty vectors still occupy their `Vec<u8>` header slot in the spine.
    let empties = vec![Vec::new(); 4];
    assert_eq!(pir_payload_bytes(&empties), 4 * hdr);

    // Spare capacity is accounted for, not just `len()`.
    let mut spare = Vec::with_capacity(128);
    spare.extend_from_slice(&[1, 2, 3]);
    assert!(spare.capacity() >= 128);
    assert_eq!(
        pir_payload_bytes(std::slice::from_ref(&spare)),
        hdr + spare.capacity()
    );
    assert!(pir_payload_bytes(std::slice::from_ref(&spare)) > hdr + spare.len());

    let spare_cap = spare.capacity();
    let exact = vec![0xAAu8; 16];
    let exact_cap = exact.capacity();
    let mixed = vec![Vec::new(), spare, exact];
    assert_eq!(
        pir_payload_bytes(&mixed),
        hdr + (hdr + spare_cap) + (hdr + exact_cap)
    );
}

/// Once darkfid has read the transaction, a lost answer says nothing about it.
/// "Transaction broadcast failed" would let the wallet spend the coins again.
#[tokio::test]
async fn a_lost_broadcast_answer_is_not_reported_as_a_rejection() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    use tokio::io::{AsyncBufReadExt, BufReader};
    let send = |addr: std::net::SocketAddr| async move {
        let dir = tempfile::tempdir().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(0u32);
        let svc = LightWalletService::with_limits(
            Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap()),
            Arc::new(crate::rpc_client::DarkfidRpcClient::new_simple(
                url::Url::parse(&format!("http://{addr}")).unwrap(),
            )),
            "test".into(),
            0x01,
            10_000,
            10_000,
            DEFAULT_MAX_TX_BYTES,
            rx,
            Vec::new(),
        );
        let tx = proto::RawTransaction {
            data: vec![1, 2, 3, 4],
            ..Default::default()
        };
        svc.send_transaction(Request::new(tx)).await
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hangs_up = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut line = String::new();
        let _ = BufReader::new(stream).read_line(&mut line).await;
        line
    });
    let status = send(addr).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert!(hangs_up.await.unwrap().contains("tx.broadcast"));

    // Nobody is listening now, so the transaction was certainly not sent.
    let refused = send(addr).await.unwrap().into_inner();
    assert_eq!(refused.error, "Transaction broadcast failed");
}

const RPC_NOT_FOUND: &str = r#""error":{"code":-32603,"message":"internal error"}"#;
const RPC_NO_PENDING: &str = r#""result":[]"#;

/// darkfid answering `tx.broadcast`, `tx.pending` and `blockchain.get_tx` with
/// fixed JSON-RPC members (`"result":...` or `"error":...`). Each method takes
/// its answers in order and repeats the last one. Returns the address and the
/// methods called so far.
async fn spawn_scripted_darkfid(
    broadcast: &str,
    pending: &[&str],
    get_tx: &[&str],
) -> (String, Arc<Mutex<Vec<&'static str>>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let own = |s: &[&str]| s.iter().map(ToString::to_string).collect::<Vec<_>>();
    let script = [
        ("tx.broadcast", vec![broadcast.to_string()]),
        ("tx.pending", own(pending)),
        ("blockchain.get_tx", own(get_tx)),
    ];
    let calls = Arc::new(Mutex::new(Vec::new()));
    let calls_srv = Arc::clone(&calls);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            let _ = BufReader::new(r).read_line(&mut line).await;
            let Some((method, answers)) = script
                .iter()
                .find(|(method, _)| line.contains(&format!("\"{method}\"")))
            else {
                continue;
            };
            let nth = {
                let mut calls = calls_srv.lock().unwrap();
                calls.push(*method);
                calls.iter().filter(|m| *m == method).count() - 1
            };
            let answer = &answers[nth.min(answers.len() - 1)];
            let resp = format!("{{\"jsonrpc\":\"2.0\",{answer},\"id\":1}}\n");
            let _ = w.write_all(resp.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), calls)
}

fn service_for(cache: &Arc<Cache>, url: &str) -> LightWalletService {
    let (_tx, rx) = tokio::sync::watch::channel(0u32);
    LightWalletService::with_limits(
        Arc::clone(cache),
        Arc::new(DarkfidRpcClient::new_simple(url::Url::parse(url).unwrap())),
        "test".into(),
        0x01,
        10_000,
        10_000,
        DEFAULT_MAX_TX_BYTES,
        rx,
        // tonic's default remote address, so `x-forwarded-for` sets the peer.
        vec!["0.0.0.0".to_string()],
    )
}

fn empty_tx() -> (Vec<u8>, [u8; 32]) {
    let tx = darkfi::tx::Transaction {
        calls: vec![],
        proofs: vec![],
        signatures: vec![],
    };
    (darkfi_serial::serialize(&tx), *tx.hash().inner())
}

fn send_from(
    peer: &str,
    clues: &(Vec<u8>, Vec<proto::OutputOmrClue>),
) -> Request<proto::RawTransaction> {
    let mut req = Request::new(proto::RawTransaction {
        data: empty_tx().0,
        omr_clue: clues.0.clone(),
        omr_clue_output_index: 0,
        omr_metadata_enc: b"memo".to_vec(),
        extra_omr_clues: clues.1.clone(),
    });
    req.metadata_mut()
        .insert("x-forwarded-for", peer.parse().unwrap());
    req
}

/// darkfid stores a transaction before it can still answer with an error, and
/// answers a resend with an error too. If it holds the transaction, the wallet
/// must hear "accepted", or it spends the same coins again.
#[tokio::test]
async fn a_broadcast_error_for_a_transaction_darkfid_holds_is_an_acceptance() {
    let (raw_tx, tx_hash) = empty_tx();
    let in_mempool = format!(r#""result":["{}"]"#, hex::encode(tx_hash));
    let on_chain = format!(
        r#""result":"{}""#,
        darkfi::util::encoding::base64::encode(&raw_tx)
    );
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    for (pending, get_tx) in [
        (in_mempool.as_str(), RPC_NOT_FOUND),
        (RPC_NO_PENDING, on_chain.as_str()),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
        let (url, _) = spawn_scripted_darkfid(
            r#""error":{"code":-32603,"message":"internal error"}"#,
            &[pending],
            &[get_tx],
        )
        .await;
        let svc = service_for(&cache, &url);
        let resp = svc
            .send_transaction(send_from("203.0.113.7", &send_clues()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.error, "");
        assert_eq!(resp.tx_hash, tx_hash);
        assert_eq!(resp.clue_accepted, cfg!(feature = "unifomr"));
        assert!(cache.has_omr_metadata_enc(&tx_hash).unwrap());
        assert_eq!(
            send_clue_hints_stored(&cache, &tx_hash),
            cfg!(feature = "unifomr")
        );
        assert_eq!(svc.sent_tx_bytes(&tx_hash), Some(raw_tx.clone()));
        assert!(svc.send_peer_matches(&tx_hash, peer));
    }
}

/// A failed check does not show that the transaction is gone.
#[tokio::test]
async fn a_broadcast_error_that_cannot_be_checked_is_unavailable() {
    let (_, tx_hash) = empty_tx();
    let busy = r#""error":{"code":-32120,"message":"Blockchain is not synced"}"#;
    for (pending, get_tx) in [(busy, RPC_NOT_FOUND), (RPC_NO_PENDING, busy)] {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
        let (url, _) = spawn_scripted_darkfid(busy, &[pending], &[get_tx]).await;
        let status = service_for(&cache, &url)
            .send_transaction(send_from("203.0.113.7", &send_clues()))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(cache.has_omr_metadata_enc(&tx_hash).unwrap());
        assert_eq!(
            send_clue_hints_stored(&cache, &tx_hash),
            cfg!(feature = "unifomr")
        );
    }
}

/// An ordinary rejection stays one, and costs one look at mempool and chain.
#[tokio::test]
async fn a_broadcast_error_for_an_absent_transaction_is_a_rejection() {
    let (_, tx_hash) = empty_tx();
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, calls) = spawn_scripted_darkfid(
        r#""error":{"code":-32110,"message":"Failed simulating transaction state change"}"#,
        &[RPC_NO_PENDING],
        &[RPC_NOT_FOUND],
    )
    .await;
    let resp = service_for(&cache, &url)
        .send_transaction(send_from("203.0.113.7", &send_clues()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.error, "Transaction broadcast failed");
    assert!(resp.tx_hash.is_empty());
    assert!(!cache.has_omr_metadata_enc(&tx_hash).unwrap());
    assert!(!send_clue_hints_stored(&cache, &tx_hash));
    assert_eq!(
        *calls.lock().unwrap(),
        ["tx.broadcast", "tx.pending", "blockchain.get_tx"]
    );
}

/// The sender may send again. Anyone else who has the transaction may not take
/// over its peer binding or attach data to it.
#[tokio::test]
async fn a_resend_keeps_the_first_senders_binding_and_clues() {
    let (_, tx_hash) = empty_tx();
    let in_mempool = format!(r#""result":["{}"]"#, hex::encode(tx_hash));
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, _) = spawn_scripted_darkfid(
        r#""error":{"code":-32110,"message":"Failed simulating transaction state change"}"#,
        &[in_mempool.as_str()],
        &[RPC_NOT_FOUND],
    )
    .await;
    let svc = service_for(&cache, &url);
    let sender: IpAddr = "203.0.113.7".parse().unwrap();
    svc.remember_send_peer(tx_hash, sender);

    let resp = svc
        .send_transaction(send_from("198.51.100.9", &send_clues()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.tx_hash, tx_hash);
    assert!(!resp.clue_accepted);
    assert!(svc.send_peer_matches(&tx_hash, sender));
    assert!(!cache.has_omr_metadata_enc(&tx_hash).unwrap());
    assert!(!send_clue_hints_stored(&cache, &tx_hash));

    // The sender's own resend finds its clue already stored. That is not a
    // refused clue.
    let clues = send_clues();
    for _ in 0..2 {
        let resp = svc
            .send_transaction(send_from("203.0.113.7", &clues))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.tx_hash, tx_hash);
        assert_eq!(resp.clue_accepted, cfg!(feature = "unifomr"));
        assert!(cache.has_omr_metadata_enc(&tx_hash).unwrap());
    }
}

/// darkfid may have taken the transaction although its answer got lost. Others
/// can see it then, but it stays bound to the one who sent it.
#[tokio::test]
async fn a_lost_answer_leaves_the_transaction_bound_to_its_sender() {
    let (_, tx_hash) = empty_tx();
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let url = spawn_mock_darkfid_broadcast_no_reply().await;
    let mut svc = service_for(&cache, &url);
    let status = svc
        .send_transaction(send_from("203.0.113.7", &send_clues()))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert!(svc.send_peer_matches(&tx_hash, "203.0.113.7".parse().unwrap()));

    // darkfid refuses the resend as already seen, and an unconfirmed proposal
    // holds the transaction. That is not a failed broadcast.
    let (url, _) = spawn_scripted_darkfid(
        r#""error":{"code":-32110,"message":"Failed simulating transaction state change"}"#,
        &[RPC_NO_PENDING],
        &[RPC_NOT_FOUND],
    )
    .await;
    svc.rpc_client = Arc::new(DarkfidRpcClient::new_simple(url::Url::parse(&url).unwrap()));
    let status = svc
        .send_transaction(send_from("203.0.113.7", &send_clues()))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);

    // Someone else resends it, and this time the answer arrives.
    let hash_hex = hex::encode(tx_hash);
    let (url, _) = spawn_scripted_darkfid(
        &format!(r#""result":"{hash_hex}""#),
        &[&format!(r#""result":["{hash_hex}"]"#)],
        &[RPC_NOT_FOUND],
    )
    .await;
    svc.rpc_client = Arc::new(DarkfidRpcClient::new_simple(url::Url::parse(&url).unwrap()));
    let resp = svc
        .send_transaction(send_from("198.51.100.9", &send_clues()))
        .await
        .unwrap()
        .into_inner();
    assert!(!resp.clue_accepted);
    assert!(svc.send_peer_matches(&tx_hash, "203.0.113.7".parse().unwrap()));
}

/// A transaction darkfid refused is nobody's: the next sender may bind it.
#[tokio::test]
async fn a_refused_transaction_is_not_bound() {
    let (_, tx_hash) = empty_tx();
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, _) = spawn_scripted_darkfid(
        r#""error":{"code":-32603,"message":"rejected"}"#,
        &[RPC_NO_PENDING],
        &[RPC_NOT_FOUND],
    )
    .await;
    let svc = service_for(&cache, &url);
    let resp = svc
        .send_transaction(send_from("203.0.113.7", &send_clues()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.error, "Transaction broadcast failed");
    assert!(!svc.send_peer_matches(&tx_hash, "203.0.113.7".parse().unwrap()));
}

/// Wallets read NOT_FOUND as "this transaction is gone", so only darkfid
/// saying so on both counts may produce it.
#[tokio::test]
async fn get_transaction_is_not_found_only_when_darkfid_says_so() {
    let (raw_tx, tx_hash) = empty_tx();
    let in_mempool = format!(r#""result":["{}"]"#, hex::encode(tx_hash));
    let on_chain = format!(
        r#""result":"{}""#,
        darkfi::util::encoding::base64::encode(&raw_tx)
    );
    let busy = r#""error":{"code":-32120,"message":"Blockchain is not synced"}"#;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let get = |pending: Vec<&str>, get_tx: Vec<&str>| {
        let cache = Arc::clone(&cache);
        let pending: Vec<String> = pending.into_iter().map(Into::into).collect();
        let get_tx: Vec<String> = get_tx.into_iter().map(Into::into).collect();
        async move {
            let pending: Vec<&str> = pending.iter().map(String::as_str).collect();
            let get_tx: Vec<&str> = get_tx.iter().map(String::as_str).collect();
            let (url, _) = spawn_scripted_darkfid(busy, &pending, &get_tx).await;
            service_for(&cache, &url)
                .get_transaction(Request::new(proto::TxHash {
                    hash: tx_hash.to_vec(),
                }))
                .await
                .map(|r| r.into_inner().data)
                .map_err(|s| s.code())
        }
    };
    use tonic::Code::{NotFound, Unavailable};
    assert_eq!(
        get(vec![RPC_NO_PENDING], vec![RPC_NOT_FOUND]).await,
        Err(NotFound)
    );
    // The mempool could not be read.
    assert_eq!(get(vec![busy], vec![RPC_NOT_FOUND]).await, Err(Unavailable));
    // Pending, but this server never saw the bytes (it restarted).
    assert_eq!(
        get(vec![&in_mempool], vec![RPC_NOT_FOUND]).await,
        Err(Unavailable)
    );
    // The chain could not be read.
    assert_eq!(
        get(vec![RPC_NO_PENDING], vec![busy]).await,
        Err(Unavailable)
    );
    // Confirmed between the two questions.
    assert_eq!(
        get(vec![RPC_NO_PENDING], vec![RPC_NOT_FOUND, &on_chain]).await,
        Ok(raw_tx)
    );
}

/// A block proposal takes a transaction out of darkfid's mempool, and the
/// chain lookup shows it only once that block is confirmed. In between it is
/// alive and in neither answer, so one we know was accepted is not "gone".
#[tokio::test]
async fn an_accepted_transaction_in_neither_answer_is_unavailable_not_gone() {
    let (_, tx_hash) = empty_tx();
    let accepted = format!(r#""result":"{}""#, hex::encode(tx_hash));
    let rejected =
        r#""error":{"code":-32110,"message":"Failed simulating transaction state change"}"#;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, _) = spawn_scripted_darkfid(&accepted, &[RPC_NO_PENDING], &[RPC_NOT_FOUND]).await;
    let mut svc = service_for(&cache, &url);
    let assert_kept = || {
        assert!(cache.has_omr_metadata_enc(&tx_hash).unwrap());
        assert_eq!(
            send_clue_hints_stored(&cache, &tx_hash),
            cfg!(feature = "unifomr")
        );
    };

    let status = svc
        .send_transaction(send_from("203.0.113.7", &send_clues()))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert_kept();

    let get = Request::new(proto::TxHash {
        hash: tx_hash.to_vec(),
    });
    let status = svc.get_transaction(get).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);

    // darkfid refuses the resend as already seen.
    let (url, _) = spawn_scripted_darkfid(rejected, &[RPC_NO_PENDING], &[RPC_NOT_FOUND]).await;
    svc.rpc_client = Arc::new(DarkfidRpcClient::new_simple(url::Url::parse(&url).unwrap()));
    let status = svc
        .send_transaction(send_from("203.0.113.7", &send_clues()))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert_kept();
}

/// darkfid where every `tx.broadcast` waits until the test answers it. It has
/// no transaction in its mempool or chain.
async fn spawn_waiting_darkfid() -> (
    String,
    tokio::sync::mpsc::Receiver<tokio::sync::oneshot::Sender<String>>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (broadcasts, rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let broadcasts = broadcasts.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut line = String::new();
                let _ = BufReader::new(r).read_line(&mut line).await;
                let answer = if line.contains("\"tx.broadcast\"") {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    broadcasts.send(tx).await.unwrap();
                    rx.await.unwrap()
                } else if line.contains("\"tx.pending\"") {
                    RPC_NO_PENDING.to_string()
                } else {
                    RPC_NOT_FOUND.to_string()
                };
                let resp = format!("{{\"jsonrpc\":\"2.0\",{answer},\"id\":1}}\n");
                let _ = w.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), rx)
}

/// A wallet that retries has two broadcasts running. When darkfid refuses the
/// first, the clues and the binding belong to the second. Only when that is
/// refused too, both go away.
#[tokio::test]
async fn a_refused_send_leaves_the_data_to_the_one_still_running() {
    let (_, tx_hash) = empty_tx();
    let refused =
        r#""error":{"code":-32110,"message":"Failed simulating transaction state change"}"#;
    let accepted = format!(r#""result":"{}""#, hex::encode(tx_hash));
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    for (second, kept) in [(accepted.as_str(), true), (refused, false)] {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
        let (url, mut broadcasts) = spawn_waiting_darkfid().await;
        let svc = Arc::new(service_for(&cache, &url));
        let clues = send_clues();
        let send = || {
            let (svc, request) = (Arc::clone(&svc), send_from("203.0.113.7", &clues));
            tokio::spawn(async move { svc.send_transaction(request).await })
        };
        let assert_kept = |kept: bool| {
            assert_eq!(svc.send_peer_matches(&tx_hash, peer), kept);
            assert_eq!(cache.has_omr_metadata_enc(&tx_hash).unwrap(), kept);
            assert_eq!(
                send_clue_hints_stored(&cache, &tx_hash),
                kept && cfg!(feature = "unifomr")
            );
        };

        let first_call = send();
        let first_answer = broadcasts.recv().await.unwrap();
        let second_call = send();
        let second_answer = broadcasts.recv().await.unwrap();

        first_answer.send(refused.into()).unwrap();
        let resp = first_call.await.unwrap().unwrap().into_inner();
        assert_eq!(resp.error, "Transaction broadcast failed");
        assert_kept(true);

        second_answer.send(second.into()).unwrap();
        let _ = second_call.await.unwrap();
        assert_kept(kept);
    }
}

/// The other broadcast gets through while the refused one waits for the table.
#[tokio::test]
async fn a_send_accepted_at_the_last_moment_keeps_its_data() {
    let (_, tx_hash) = empty_tx();
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let svc = service_for(&cache, "http://127.0.0.1:1");
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    let refused = svc.claim_send_peer(tx_hash, peer).unwrap();

    std::thread::scope(|scope| {
        let mut table = svc.recent_send_peers.lock().unwrap();
        table.entries.get_mut(&tx_hash).unwrap().running += 1;
        let dropping = scope.spawn(|| svc.drop_refused_send(refused, Vec::new(), false));
        // Long enough for the thread to reach the lock.
        std::thread::sleep(Duration::from_millis(200));
        svc.remember_sent_tx(tx_hash, vec![1]);
        table.entries.get_mut(&tx_hash).unwrap().running -= 1;
        drop(table);
        dropping.join().unwrap();
    });
    assert!(svc.send_peer_matches(&tx_hash, peer));
}

/// Without the table nobody can tell who sent the transaction first.
#[tokio::test]
async fn an_unreadable_peer_table_lets_nobody_attach_clues() {
    let (_, tx_hash) = empty_tx();
    let hash_hex = hex::encode(tx_hash);
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, _) = spawn_scripted_darkfid(
        &format!(r#""result":"{hash_hex}""#),
        &[&format!(r#""result":["{hash_hex}"]"#)],
        &[RPC_NOT_FOUND],
    )
    .await;
    let svc = service_for(&cache, &url);
    let table = Arc::clone(&svc.recent_send_peers);
    let _ = std::thread::spawn(move || {
        let _guard = table.lock().unwrap();
        panic!("poison recent_send_peers");
    })
    .join();

    let resp = svc
        .send_transaction(send_from("203.0.113.7", &send_clues()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.tx_hash, tx_hash);
    assert!(!resp.clue_accepted);
    assert!(!cache.has_omr_metadata_enc(&tx_hash).unwrap());
    assert!(!send_clue_hints_stored(&cache, &tx_hash));
}

/// The bytes of old transactions make room for new ones. The server still has to
/// know that it sent them, or `GetTransaction` calls a pending one gone.
#[tokio::test]
async fn a_sent_transaction_without_its_bytes_is_not_gone() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, _) = spawn_scripted_darkfid(RPC_NOT_FOUND, &[RPC_NO_PENDING], &[RPC_NOT_FOUND]).await;
    let svc = service_for(&cache, &url);
    let hash = |n: u8| [n; 32];
    for n in 0..=16 {
        svc.remember_sent_tx(hash(n), vec![n; 2 * 1024 * 1024]);
    }
    assert!(svc.sent_tx_bytes(&hash(0)).is_none());
    assert_eq!(svc.sent_tx_bytes(&hash(1)).unwrap().len(), 2 * 1024 * 1024);
    let get = async |n: u8| {
        let hash = hash(n).to_vec();
        let request = Request::new(proto::TxHash { hash });
        svc.get_transaction(request).await.unwrap_err().code()
    };
    assert_eq!(get(0).await, tonic::Code::Unavailable);
    assert_eq!(get(99).await, tonic::Code::NotFound);
}

/// LightInfo advertises 4-part DAO vote commitment support so clients can reject
/// pre-0.3.27 servers (whose omitted field decodes as false) instead of silently
/// dropping votes.
#[tokio::test]
async fn get_light_info_advertises_dao_vote_commitments() {
    assert!(!proto::LightInfo::default().dao_vote_commitments);

    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(Arc::clone(&cache));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let server_handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(proto::dark_fi_light_wallet_server::DarkFiLightWalletServer::new(svc))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let mut client = proto::dark_fi_light_wallet_client::DarkFiLightWalletClient::connect(format!(
        "http://{addr}"
    ))
    .await
    .unwrap();
    let info = client
        .get_light_info(proto::Empty {})
        .await
        .unwrap()
        .into_inner();
    server_handle.abort();

    assert_eq!(info.proto_version, LIGHTWALLET_PROTO_VERSION);
    assert!(info.dao_vote_commitments);
}
