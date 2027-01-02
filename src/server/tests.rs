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
fn padding_works_at_the_last_height() {
    let last = u32::MAX;
    assert_eq!(pad_block_range(last, last, last), (last - 1023, last));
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
                        r#"{{"jsonrpc":"2.0","error":{{"code":-32603,"message":"internal error"}},"id":{id}}}"#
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
                        r#"{{"jsonrpc":"2.0","error":{{"code":-32603,"message":"internal error"}},"id":{id}}}"#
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
    let (raw_tx, expected_hash) = empty_tx();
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
    let (raw_tx, tx_hash) = empty_tx();
    let url_str = spawn_mock_darkfid(false, hex::encode(tx_hash)).await;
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
            data: raw_tx,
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

/// A build without UnifOMR answers every request of it, except for the
/// capabilities, with UNIMPLEMENTED.
#[cfg(not(feature = "unifomr"))]
#[tokio::test]
async fn omr_requests_are_unimplemented_without_unifomr() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(cache);
    let caps = svc
        .get_omr_capabilities(Request::new(proto::Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(caps, proto::OmrCapabilities::default());
    let codes = [
        svc.get_omr_range_counts(Request::new(Default::default()))
            .await
            .err(),
        svc.get_omr_digest(Request::new(Default::default()))
            .await
            .err(),
        svc.fetch_compact_pir(Request::new(Default::default()))
            .await
            .err(),
        svc.register_clue_public_key(Request::new(Default::default()))
            .await
            .err(),
        svc.get_clue_directory_info(Request::new(Default::default()))
            .await
            .err(),
        svc.get_clue_directory_snapshot(Request::new(Default::default()))
            .await
            .err(),
    ]
    .map(|e| e.map(|e| e.code()));
    assert_eq!(codes, [Some(tonic::Code::Unimplemented); 6]);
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
async fn send_transaction_keeps_pre_broadcast_metadata_when_accepted_but_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (raw_tx, tx_hash) = empty_tx();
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
    let (raw_tx, tx_hash) = empty_tx();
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
    let (raw_tx, tx_hash) = empty_tx();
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
            data: raw_tx,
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
    let (raw_tx, tx_hash) = empty_tx();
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
    let (raw_tx, tx_hash) = empty_tx();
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
            stream_rejected_per_ip: 0,
            sendtx_rejected: 0,
            omr_digest_requests: 0,
            omr_digest_ms_total: 0,
            pir_requests: 0,
            pir_query_cts_total: 0,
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

    // 3. CompactPirRequest with 25 empty query ciphertexts rejected pre-decode.
    let mut pir_bomb = Vec::new();
    for _ in 0..=MAX_OMR_QUERY_CIPHERTEXTS {
        pir_bomb.push((5 << 3) | 2);
        pir_bomb.push(0x00);
    }
    grpc.ready().await.unwrap();
    let err = grpc
        .unary(
            tonic::Request::new(RawWireMessage(pir_bomb)),
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/darkfi.lightwallet.DarkFiLightWallet/FetchCompactPir",
            ),
            crate::bounded_codec::BoundedProstCodec::<RawWireMessage, proto::CompactPirResponse>::default(),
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
    let (raw_tx, _) = empty_tx();
    let len = raw_tx.len();
    // Room for two of them, not for a third.
    svc.set_sendtx_budget_bytes_for_test(2 * len + len / 2);
    let svc = Arc::new(svc);

    let make_req = || {
        Request::new(proto::RawTransaction {
            data: raw_tx.clone(),
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        })
    };

    // Launch two concurrent sends that fit; both block at broadcast gate.
    let s1 = {
        let (svc, req) = (Arc::clone(&svc), make_req());
        tokio::spawn(async move { svc.send_transaction(req).await })
    };
    let s2 = {
        let (svc, req) = (Arc::clone(&svc), make_req());
        tokio::spawn(async move { svc.send_transaction(req).await })
    };

    tokio::time::timeout(Duration::from_secs(2), async {
        while calls.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(svc.sendtx_budget.in_flight_bytes(), 2 * len);

    // A 3rd send is over the budget and fails immediately with UNAVAILABLE.
    let err = svc.send_transaction(make_req()).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(svc.metrics().snapshot().sendtx_rejected, 1);

    // Release 1st send -> frees its bytes on completion.
    gate_tx.send(1).unwrap();
    let res1 = s1.await.unwrap();
    assert!(res1.is_ok());
    assert_eq!(svc.sendtx_budget.in_flight_bytes(), len);

    // Now another send fits and runs cleanly.
    gate_tx.send(3).unwrap();
    let res2 = s2.await.unwrap();
    assert!(res2.is_ok());
    let res3 = svc.send_transaction(make_req()).await;
    assert!(res3.is_ok());
    assert_eq!(svc.sendtx_budget.in_flight_bytes(), 0);
}

#[tokio::test]
async fn send_transaction_ipv6_peer_bind_uses_exact_ip_not_slash64() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (raw_tx, tx_hash) = empty_tx();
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
        data: raw_tx.clone(),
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

    // Only the exact submitting address may attach data by sending the
    // transaction again: not another host of the same /64, nor the /64 prefix.
    for (from, accepted) in [
        ("2001:db8::5678", false),
        ("2001:db8::", false),
        ("2001:db8::1234", true),
    ] {
        let mut resend = Request::new(proto::RawTransaction {
            data: raw_tx.clone(),
            omr_metadata_enc: b"memo".to_vec(),
            ..Default::default()
        });
        resend
            .metadata_mut()
            .insert("x-forwarded-for", from.parse().unwrap());
        DarkFiLightWallet::send_transaction(&svc, resend)
            .await
            .unwrap();
        assert_eq!(
            cache.has_omr_metadata_enc(&tx_hash).unwrap(),
            accepted,
            "{from}"
        );
    }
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
            data: empty_tx().0,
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

/// Pinned darkfid `blockchain.get_tx` miss: `-32603` / `"internal error"`.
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

/// Dummy AEAD note for TokenMint compact outputs in SendTransaction tests.
fn dummy_note() -> darkfi_sdk::crypto::note::AeadEncryptedNote {
    use darkfi_sdk::crypto::{PublicKey, SecretKey};
    use darkfi_sdk::pasta::pallas;
    darkfi_sdk::crypto::note::AeadEncryptedNote {
        ciphertext: vec![0x11, 0x22, 0x33, 0x44],
        ephem_public: PublicKey::from_secret(SecretKey::from(pallas::Base::from(4u64))),
    }
}

/// One TokenMint Money call that indexes as a single compact output.
fn token_mint_call(seed: u64) -> darkfi_sdk::tx::ContractCall {
    use darkfi_money_contract::{
        MoneyFunction,
        model::{Coin, MoneyTokenMintParamsV1},
    };
    use darkfi_sdk::crypto::MONEY_CONTRACT_ID;
    use darkfi_sdk::pasta::pallas;
    let params = MoneyTokenMintParamsV1 {
        coin: Coin::from(pallas::Base::from(seed)),
        enc_note: dummy_note(),
    };
    let mut data = vec![MoneyFunction::TokenMintV1 as u8];
    data.extend(darkfi_serial::serialize(&params));
    darkfi_sdk::tx::ContractCall {
        contract_id: *MONEY_CONTRACT_ID,
        data,
    }
}

/// Unproven transaction with these calls.
fn tx_with_calls(
    calls: impl IntoIterator<Item = darkfi_sdk::tx::ContractCall>,
) -> darkfi::tx::Transaction {
    use darkfi_sdk::dark_tree::DarkLeaf;
    darkfi::tx::Transaction {
        calls: calls
            .into_iter()
            .map(|data| DarkLeaf {
                data,
                parent_index: None,
                children_indexes: vec![],
            })
            .collect(),
        proofs: vec![],
        signatures: vec![],
    }
}

/// Transaction with `n` compact TokenMint outputs (indexes `0..n`).
fn tx_with_compact_outputs(n: u64) -> darkfi::tx::Transaction {
    tx_with_calls((1..=n).map(token_mint_call))
}

/// Serialized two-output transaction used by SendTransaction clue tests.
///
/// Clue helpers attach indexes 0 and 1, so the tx must expose two compact outputs.
fn empty_tx() -> (Vec<u8>, [u8; 32]) {
    let tx = tx_with_compact_outputs(2);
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

/// LightInfo advertises dao_vote_commitments (darkfi-lightwalletd >= 0.3.28)
/// so clients can reject servers that do not advertise it (an omitted field
/// decodes as false) instead of silently dropping votes.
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

/// GetLightInfo must keep height and hash from the same tip snapshot.
#[tokio::test]
async fn get_light_info_tip_height_and_hash_stay_paired() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    cache.insert_compact_block(&test_block(0, 0)).unwrap();
    cache.insert_compact_block(&test_block(1, 0)).unwrap();
    let (height, hash) = cache.get_tip().unwrap().unwrap();
    cache.tear_legacy_tip_height_for_test(0);

    let (svc, _) = test_service(Arc::clone(&cache));
    let info = DarkFiLightWallet::get_light_info(&svc, Request::new(proto::Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.block_height, height);
    assert_eq!(info.best_block_hash, hash.to_vec());
    let block = cache.get_compact_block(info.block_height).unwrap().unwrap();
    assert_eq!(info.best_block_hash, block.hash.to_vec());
}

/// SendTransaction rejects a clue or metadata index past the compact output list.
#[tokio::test]
async fn send_transaction_rejects_out_of_bounds_output_index() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(cache);
    let tx = tx_with_compact_outputs(1);
    let raw = darkfi_serial::serialize(&tx);

    let err = DarkFiLightWallet::send_transaction(
        &svc,
        Request::new(proto::RawTransaction {
            data: raw.clone(),
            omr_clue: vec![0xC1; 64],
            omr_clue_output_index: 1,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert_eq!(err.message(), "invalid output_index");

    let err = DarkFiLightWallet::send_transaction(
        &svc,
        Request::new(proto::RawTransaction {
            data: raw.clone(),
            omr_clue: vec![],
            omr_clue_output_index: 1,
            omr_metadata_enc: b"memo".to_vec(),
            extra_omr_clues: vec![],
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert_eq!(err.message(), "invalid output_index");

    let err = DarkFiLightWallet::send_transaction(
        &svc,
        Request::new(proto::RawTransaction {
            data: raw,
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![proto::OutputOmrClue {
                output_index: 1,
                omr_clue: vec![0xC2; 64],
            }],
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert_eq!(err.message(), "invalid output_index");
}

/// Spawn a darkfid mock that answers `blockchain.lookup_zkas` with `answer`.
async fn spawn_lookup_zkas_darkfid(answer: &str) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let answer = answer.to_string();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            let _ = BufReader::new(r).read_line(&mut line).await;
            let resp = format!("{{\"jsonrpc\":\"2.0\",{answer},\"id\":1}}\n");
            let _ = w.write_all(resp.as_bytes()).await;
        }
    });
    format!("http://{addr}")
}

/// LookupZkas maps darkfid `-32200` to NOT_FOUND and internal errors to INTERNAL.
#[tokio::test]
async fn lookup_zkas_maps_not_found_separately_from_internal_errors() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());

    let missing = spawn_lookup_zkas_darkfid(concat!(
        r#""error":{"code":-32200,"#,
        r#""message":"zkas database not found for given contract"}"#
    ))
    .await;
    let err = service_for(&cache, &missing)
        .lookup_zkas(Request::new(proto::ContractId {
            id: "BZHKGQ26bzmBithTQYTJtjo2QdCqpkR9tjSBopT4yf4o".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound);

    let internal = spawn_lookup_zkas_darkfid(
        r#""error":{"code":-32603,"message":"Internal kvdb error iterating db"}"#,
    )
    .await;
    let err = service_for(&cache, &internal)
        .lookup_zkas(Request::new(proto::ContractId {
            id: "BZHKGQ26bzmBithTQYTJtjo2QdCqpkR9tjSBopT4yf4o".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal);

    // darkfid answers `-32602` when it rejects the client-supplied contract ID.
    let invalid =
        spawn_lookup_zkas_darkfid(r#""error":{"code":-32602,"message":"invalid params"}"#).await;
    let err = service_for(&cache, &invalid)
        .lookup_zkas(Request::new(proto::ContractId {
            id: "BZHKGQ26bzmBithTQYTJtjo2QdCqpkR9tjSBopT4yf4o".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound);

    let dir2 = tempfile::tempdir().unwrap();
    let cache2 = Arc::new(Cache::new(dir2.path().to_str().unwrap()).unwrap());
    let (svc, _) = test_service(cache2);
    let err = DarkFiLightWallet::lookup_zkas(
        &svc,
        Request::new(proto::ContractId {
            id: "BZHKGQ26bzmBithTQYTJtjo2QdCqpkR9tjSBopT4yf4o".into(),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
}

/// Two `GetTransaction` misses both see a current empty mempool. A reused
/// snapshot must not be treated as proof that a later hash is gone.
#[tokio::test]
async fn get_transaction_misses_refresh_before_reporting_not_found() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, calls) =
        spawn_scripted_darkfid(RPC_NOT_FOUND, &[RPC_NO_PENDING], &[RPC_NOT_FOUND]).await;
    let svc = service_for(&cache, &url);

    for n in [0x11u8, 0x22] {
        let status = svc
            .get_transaction(Request::new(proto::TxHash { hash: vec![n; 32] }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    let pending_calls = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|method| **method == "tx.pending")
        .count();
    assert!(
        pending_calls >= 2,
        "a cached miss must dump tx.pending again before NOT_FOUND, got {pending_calls}"
    );
}

/// Repeated `GetTransaction` hits on a pending hash share one `tx.pending` dump.
#[tokio::test]
async fn get_transaction_pending_hits_reuse_one_mempool_snapshot() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let (_, tx_hash) = empty_tx();
    let in_mempool = format!(r#""result":["{}"]"#, hex::encode(tx_hash));
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, calls) =
        spawn_scripted_darkfid(RPC_NOT_FOUND, &[&in_mempool], &[RPC_NOT_FOUND]).await;
    let svc = service_for(&cache, &url);

    for _ in 0..2 {
        let pending = svc
            .get_transaction(Request::new(proto::TxHash {
                hash: tx_hash.to_vec(),
            }))
            .await
            .unwrap_err();
        assert_eq!(pending.code(), tonic::Code::Unavailable);
    }

    let pending_calls = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|method| **method == "tx.pending")
        .count();
    assert_eq!(
        pending_calls, 1,
        "pending GetTransaction hits must share one mempool snapshot"
    );
}

/// A hash that is in the cached mempool snapshot is still reported pending.
/// A later miss refreshes so a hash that is not in that snapshot can still
/// be reported gone only after darkfid says so.
#[tokio::test]
async fn get_transaction_still_sees_a_pending_hash_from_the_snapshot() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let (_, tx_hash) = empty_tx();
    let in_mempool = format!(r#""result":["{}"]"#, hex::encode(tx_hash));
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, calls) =
        spawn_scripted_darkfid(RPC_NOT_FOUND, &[&in_mempool], &[RPC_NOT_FOUND]).await;
    let svc = service_for(&cache, &url);

    let pending = svc
        .get_transaction(Request::new(proto::TxHash {
            hash: tx_hash.to_vec(),
        }))
        .await
        .unwrap_err();
    assert_eq!(pending.code(), tonic::Code::Unavailable);

    let missing = svc
        .get_transaction(Request::new(proto::TxHash {
            hash: vec![0x33; 32],
        }))
        .await
        .unwrap_err();
    assert_eq!(missing.code(), tonic::Code::NotFound);

    let pending_calls = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|method| **method == "tx.pending")
        .count();
    assert!(
        pending_calls >= 2,
        "a miss after a cached pending hit must dump tx.pending again, got {pending_calls}"
    );
}

/// A hash that enters the mempool after an empty snapshot must not be
/// reported `NOT_FOUND`. Unfixed code reused that snapshot for one second
/// and treated the miss as gone.
#[tokio::test]
async fn get_transaction_sees_a_hash_that_entered_the_mempool_after_the_snapshot() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let (_, tx_hash) = empty_tx();
    let in_mempool = format!(r#""result":["{}"]"#, hex::encode(tx_hash));
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, calls) = spawn_scripted_darkfid(
        RPC_NOT_FOUND,
        &[RPC_NO_PENDING, &in_mempool],
        &[RPC_NOT_FOUND],
    )
    .await;
    let svc = service_for(&cache, &url);

    let miss = svc
        .get_transaction(Request::new(proto::TxHash {
            hash: vec![0x55; 32],
        }))
        .await
        .unwrap_err();
    assert_eq!(miss.code(), tonic::Code::NotFound);

    let pending = svc
        .get_transaction(Request::new(proto::TxHash {
            hash: tx_hash.to_vec(),
        }))
        .await
        .unwrap_err();
    assert_eq!(
        pending.code(),
        tonic::Code::Unavailable,
        "a pending hash missing from a reused snapshot must not be NOT_FOUND"
    );

    let pending_calls = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|method| **method == "tx.pending")
        .count();
    assert!(
        pending_calls >= 2,
        "GetTransaction must refresh tx.pending after a cached miss, got {pending_calls}"
    );
}

/// Broadcast confirmation refreshes `tx.pending` so a cached empty snapshot
/// cannot hide a transaction darkfid just accepted.
#[tokio::test]
async fn send_transaction_confirm_refreshes_a_cached_empty_mempool() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let (raw_tx, tx_hash) = empty_tx();
    let hash_hex = hex::encode(tx_hash);
    let in_mempool = format!(r#""result":["{hash_hex}"]"#);
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, calls) = spawn_scripted_darkfid(
        &format!(r#""result":"{hash_hex}""#),
        &[RPC_NO_PENDING, &in_mempool],
        &[RPC_NOT_FOUND],
    )
    .await;
    let svc = service_for(&cache, &url);

    let miss = svc
        .get_transaction(Request::new(proto::TxHash {
            hash: vec![0x44; 32],
        }))
        .await
        .unwrap_err();
    assert_eq!(miss.code(), tonic::Code::NotFound);

    let resp = svc
        .send_transaction(Request::new(proto::RawTransaction {
            data: raw_tx,
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(
        resp.error.is_empty(),
        "confirm must refresh the mempool, got {}",
        resp.error
    );
    assert_eq!(resp.tx_hash, tx_hash.to_vec());

    let pending_calls = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|method| **method == "tx.pending")
        .count();
    assert!(
        pending_calls >= 2,
        "confirm must dump tx.pending again after a cached miss, got {pending_calls}"
    );
}

/// Slow darkfid for concurrency tests: every `tx.pending` takes `delay`.
/// `tx.broadcast` accepts and returns `broadcast_hash`; `tx.pending` lists
/// that hash once it was broadcast. `blockchain.get_tx` says not found.
async fn spawn_slow_darkfid(delay: Duration, broadcast_hash: String) -> (String, Arc<AtomicUsize>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pending_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&pending_calls);
    let broadcast = Arc::new(std::sync::atomic::AtomicBool::new(false));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            let broadcast = Arc::clone(&broadcast);
            let broadcast_hash = broadcast_hash.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut line = String::new();
                let _ = BufReader::new(r).read_line(&mut line).await;
                let answer = if line.contains("\"tx.pending\"") {
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    if broadcast.load(Ordering::SeqCst) {
                        format!(r#""result":["{broadcast_hash}"]"#)
                    } else {
                        r#""result":[]"#.to_string()
                    }
                } else if line.contains("\"tx.broadcast\"") {
                    broadcast.store(true, Ordering::SeqCst);
                    format!(r#""result":"{broadcast_hash}""#)
                } else {
                    RPC_NOT_FOUND.to_string()
                };
                let resp = format!("{{\"jsonrpc\":\"2.0\",{answer},\"id\":1}}\n");
                let _ = w.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), pending_calls)
}

/// Concurrent unknown `GetTransaction` lookups share one slow `tx.pending`
/// dump, and a `SendTransaction` confirmation is not queued behind them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_mempool_misses_share_one_slow_dump() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let (raw_tx, tx_hash) = empty_tx();
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let delay = Duration::from_millis(200);
    let (url, pending_calls) = spawn_slow_darkfid(delay, hex::encode(tx_hash)).await;
    let svc = Arc::new(service_for(&cache, &url));

    let started = Instant::now();
    let mut lookups = Vec::new();
    for n in 0..20u8 {
        let svc = Arc::clone(&svc);
        lookups.push(tokio::spawn(async move {
            svc.get_transaction(Request::new(proto::TxHash {
                hash: vec![n.wrapping_add(1); 32],
            }))
            .await
            .unwrap_err()
            .code()
        }));
    }
    for lookup in lookups {
        assert_eq!(lookup.await.unwrap(), tonic::Code::NotFound);
    }
    let elapsed = started.elapsed();
    let fetches = pending_calls.load(Ordering::SeqCst);
    eprintln!("20 concurrent misses: {elapsed:?}, {fetches} tx.pending calls");
    assert!(
        elapsed < Duration::from_millis(1500),
        "20 concurrent misses took {elapsed:?}"
    );
    assert!(
        fetches <= 3,
        "20 concurrent misses must share dumps, got {fetches} tx.pending calls"
    );

    // SendTransaction behind 40 lookups.
    let before = pending_calls.load(Ordering::SeqCst);
    let started = Instant::now();
    let mut lookups = Vec::new();
    for n in 0..40u8 {
        let svc = Arc::clone(&svc);
        lookups.push(tokio::spawn(async move {
            let _ = svc
                .get_transaction(Request::new(proto::TxHash {
                    hash: vec![n.wrapping_add(100); 32],
                }))
                .await;
        }));
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let resp = svc
        .send_transaction(Request::new(proto::RawTransaction {
            data: raw_tx,
            omr_clue: vec![],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        }))
        .await
        .unwrap()
        .into_inner();
    let send_elapsed = started.elapsed();
    for lookup in lookups {
        lookup.await.unwrap();
    }
    let fetches = pending_calls.load(Ordering::SeqCst) - before;
    eprintln!("send behind 40 lookups: {send_elapsed:?}, {fetches} tx.pending calls");
    assert!(
        resp.error.is_empty(),
        "send behind lookups must confirm, got {}",
        resp.error
    );
    assert!(
        send_elapsed < Duration::from_millis(2000),
        "SendTransaction behind 40 lookups took {send_elapsed:?}"
    );
    assert!(
        fetches <= 6,
        "lookups and confirmation must share dumps, got {fetches} tx.pending calls"
    );
}

/// A cancelled dump leader must not fail the lookups that joined its dump.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_mempool_leader_does_not_fail_joined_lookups() {
    use proto::dark_fi_light_wallet_server::DarkFiLightWallet;
    let (_, tx_hash) = empty_tx();
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (url, pending_calls) =
        spawn_slow_darkfid(Duration::from_millis(400), hex::encode(tx_hash)).await;
    let svc = Arc::new(service_for(&cache, &url));

    let leader_svc = Arc::clone(&svc);
    let leader = tokio::spawn(async move {
        leader_svc
            .get_transaction(Request::new(proto::TxHash {
                hash: vec![0x11; 32],
            }))
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let waiter_svc = Arc::clone(&svc);
    let waiter = tokio::spawn(async move {
        waiter_svc
            .get_transaction(Request::new(proto::TxHash {
                hash: vec![0x22; 32],
            }))
            .await
            .unwrap_err()
            .code()
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    leader.abort();
    let code = waiter.await.unwrap();
    assert_eq!(
        code,
        tonic::Code::NotFound,
        "a joined lookup must not fail because the dump leader was cancelled"
    );
    eprintln!(
        "cancelled leader: waiter {code:?}, {} tx.pending calls",
        pending_calls.load(Ordering::SeqCst)
    );
}

/// A call that the gateway filter tells apart by `contract_id` alone.
fn contract_call(
    contract_id: darkfi_sdk::crypto::ContractId,
    func_code: u8,
) -> darkfi_sdk::tx::ContractCall {
    darkfi_sdk::tx::ContractCall {
        contract_id,
        data: vec![func_code, 0xAA],
    }
}

/// Bytes that are no transaction never reach darkfid, whatever is attached.
#[tokio::test]
async fn send_transaction_rejects_malformed_bytes_without_asking_darkfid() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let (raw_tx, tx_hash) = empty_tx();
    let accepted = format!(r#""result":"{}""#, hex::encode(tx_hash));
    let (url, calls) = spawn_scripted_darkfid(&accepted, &[RPC_NO_PENDING], &[RPC_NOT_FOUND]).await;
    let svc = service_for(&cache, &url);

    let truncated = raw_tx[..raw_tx.len() - 1].to_vec();
    let trailing_byte = [&raw_tx[..], &[0]].concat();
    for data in [vec![1, 2, 3, 4], vec![0xFF; 64], truncated, trailing_byte] {
        for omr_metadata_enc in [vec![], b"memo".to_vec()] {
            let request = Request::new(proto::RawTransaction {
                data: data.clone(),
                omr_metadata_enc,
                ..Default::default()
            });
            let err = svc.send_transaction(request).await.unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
            assert_eq!(err.message(), "malformed transaction");
        }
    }
    assert!(calls.lock().unwrap().is_empty());
}

/// One call outside Money and DAO is enough, wherever it is in the transaction.
#[tokio::test]
async fn send_transaction_rejects_other_contracts_without_asking_darkfid() {
    use darkfi_sdk::crypto::{
        ContractId, DAO_CONTRACT_ID, DEPLOYOOOR_CONTRACT_ID, MONEY_CONTRACT_ID, SecretKey,
    };
    use darkfi_sdk::pasta::pallas;
    let money = || contract_call(*MONEY_CONTRACT_ID, 0x00);
    let dao = || contract_call(*DAO_CONTRACT_ID, 0x01);
    let deploy = || contract_call(*DEPLOYOOOR_CONTRACT_ID, 0x00);
    assert!(deploy().is_deployment());
    let custom_id = ContractId::derive(SecretKey::from(pallas::Base::from(7u64)));
    let custom = || contract_call(custom_id, 0x00);

    for calls in [
        vec![],
        vec![deploy()],
        vec![contract_call(*DEPLOYOOOR_CONTRACT_ID, 0x01)],
        vec![custom()],
        vec![money(), deploy()],
        vec![deploy(), money()],
        vec![money(), dao(), custom()],
        vec![money(), custom(), dao()],
    ] {
        let tx = tx_with_calls(calls);
        let tx_hash = *tx.hash().inner();
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
        let (url, rpc_calls) = spawn_scripted_darkfid(
            &format!(r#""result":"{}""#, hex::encode(tx_hash)),
            &[RPC_NO_PENDING],
            &[RPC_NOT_FOUND],
        )
        .await;
        let svc = service_for(&cache, &url);
        for omr_metadata_enc in [vec![], b"memo".to_vec()] {
            let request = Request::new(proto::RawTransaction {
                data: darkfi_serial::serialize(&tx),
                omr_metadata_enc,
                ..Default::default()
            });
            let err = svc.send_transaction(request).await.unwrap_err();
            assert_eq!(err.code(), tonic::Code::PermissionDenied, "{:?}", tx.calls);
            assert_eq!(err.message(), "contract not accepted by this gateway");
        }
        assert!(rpc_calls.lock().unwrap().is_empty());
        // Nothing is kept for it either.
        assert!(!cache.has_omr_metadata_enc(&tx_hash).unwrap());
        assert!(!svc.was_sent(&tx_hash));
        assert!(svc.recent_send_peers.lock().unwrap().entries.is_empty());
    }
}

#[tokio::test]
async fn send_transaction_relays_money_and_dao_calls() {
    use darkfi_sdk::crypto::{DAO_CONTRACT_ID, MONEY_CONTRACT_ID};
    let money = || contract_call(*MONEY_CONTRACT_ID, 0x00);
    let dao = || contract_call(*DAO_CONTRACT_ID, 0x01);

    for calls in [
        vec![money()],
        vec![money(), money()],
        vec![dao()],
        vec![dao(), money()],
        vec![money(), dao(), money()],
    ] {
        let tx = tx_with_calls(calls);
        let tx_hash = *tx.hash().inner();
        let hash_hex = hex::encode(tx_hash);
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
        let (url, rpc_calls) = spawn_scripted_darkfid(
            &format!(r#""result":"{hash_hex}""#),
            &[&format!(r#""result":["{hash_hex}"]"#)],
            &[RPC_NOT_FOUND],
        )
        .await;
        let resp = service_for(&cache, &url)
            .send_transaction(Request::new(proto::RawTransaction {
                data: darkfi_serial::serialize(&tx),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.error, "", "{:?}", tx.calls);
        assert_eq!(resp.tx_hash, tx_hash);
        assert_eq!(rpc_calls.lock().unwrap()[0], "tx.broadcast");
    }
}

const PER_IP_STREAM_CAP_MESSAGE: &str =
    "too many active streaming requests from this IP; retry shortly";

/// A chain `0..=tip` without transactions, and a service that takes the client
/// address from `x-forwarded-for`.
fn stream_cap_service(
    dir: &tempfile::TempDir,
    tip: u32,
) -> (LightWalletService, tokio::sync::watch::Sender<u32>) {
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    let mut prev = [0u8; 32];
    for height in 0..=tip {
        let mut block = test_block(height, 0);
        block.prev_hash = prev;
        prev = block.hash;
        cache.insert_compact_block(&block).unwrap();
    }
    let (mut svc, tip_tx) = test_service(cache);
    // tonic's default remote address, so `x-forwarded-for` sets the peer.
    svc.trusted_proxies = vec!["0.0.0.0".to_string()];
    (svc, tip_tx)
}

fn request_from<T>(peer: &str, message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("x-forwarded-for", peer.parse().unwrap());
    request
}

/// Streams of `peer` that hold a slot, or `None` if it has no entry at all.
fn streams_of(svc: &LightWalletService, peer: &str) -> Option<usize> {
    let peer = rate_limit_ip(peer.parse().unwrap());
    svc.stream_slots.lock().unwrap().get(&peer).copied()
}

/// A stream task notices that its client is gone a moment later.
async fn wait_for_streams(svc: &LightWalletService, peer: &str, expected: Option<usize>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while streams_of(svc, peer) != expected {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{peer}: {:?} streams", streams_of(svc, peer)));
}

fn assert_per_ip_rejection<T>(result: Result<T, Status>, what: &str) {
    let err = result.err().unwrap_or_else(|| panic!("{what} got through"));
    assert_eq!(err.code(), tonic::Code::Unavailable, "{what}");
    assert_eq!(err.message(), PER_IP_STREAM_CAP_MESSAGE, "{what}");
}

/// One address at its cap does not get in the way of the others, and gets its
/// slots back when its streams end.
#[tokio::test]
async fn per_ip_stream_cap_rejects_one_ip_and_frees_its_slot_on_drop() {
    let (a, b) = ("203.0.113.7", "198.51.100.9");
    let dir = tempfile::tempdir().unwrap();
    // 201 blocks do not fit the channel of 128, so an unread range stays open.
    let (mut svc, _tip) = stream_cap_service(&dir, 200);
    svc.apply_per_ip_stream_cap(2);
    let metrics = svc.metrics();
    let subscribe = async |peer| {
        svc.subscribe_blocks(request_from(peer, proto::Empty {}))
            .await
    };
    let range = async |peer| {
        svc.get_block_range(request_from(peer, proto::BlockRange::default()))
            .await
    };

    // Different calls count towards the same cap.
    let first = subscribe(a).await.unwrap();
    let second = range(a).await.unwrap();
    assert_eq!(streams_of(&svc, a), Some(2));
    assert_per_ip_rejection(subscribe(a).await, "SubscribeBlocks");
    assert_per_ip_rejection(range(a).await, "GetBlockRange");
    assert_eq!(streams_of(&svc, a), Some(2));
    let snap = metrics.snapshot();
    assert_eq!((snap.stream_rejected_per_ip, snap.stream_rejected), (2, 0));
    assert_eq!(snap.active_streams, 2);

    // Another address still has its whole cap.
    let other = [subscribe(b).await.unwrap(), subscribe(b).await.unwrap()];
    assert_per_ip_rejection(subscribe(b).await, "SubscribeBlocks");

    drop(first);
    wait_for_streams(&svc, a, Some(1)).await;
    let third = subscribe(a).await.unwrap();
    assert_per_ip_rejection(subscribe(a).await, "SubscribeBlocks");

    // Addresses without a stream leave nothing behind.
    drop((second, third));
    wait_for_streams(&svc, a, None).await;
    assert_eq!(streams_of(&svc, b), Some(2));
    drop(other);
    wait_for_streams(&svc, b, None).await;
    assert!(svc.stream_slots.lock().unwrap().is_empty());
    assert_eq!(metrics.snapshot().active_streams, 0);
}

/// The address is the one that the rate limits use: a spoofed left hop does not
/// help, and the hosts of one IPv6 `/64` share the cap.
#[tokio::test]
async fn per_ip_stream_cap_uses_the_rate_limit_address() {
    let dir = tempfile::tempdir().unwrap();
    let (mut svc, _tip) = stream_cap_service(&dir, 0);
    svc.apply_per_ip_stream_cap(1);
    let subscribe = async |peer| {
        svc.subscribe_blocks(request_from(peer, proto::Empty {}))
            .await
    };

    let _v4 = subscribe("10.0.0.1, 203.0.113.7").await.unwrap();
    assert_per_ip_rejection(subscribe("10.0.0.2, 203.0.113.7").await, "spoofed hop");
    let _v6 = subscribe("2001:db8::1234").await.unwrap();
    assert_per_ip_rejection(subscribe("2001:db8::5678").await, "same /64");
    let _other_v6 = subscribe("2001:db8:0:1::1").await.unwrap();

    // Without a trusted proxy the header says nothing.
    svc.trusted_proxies.clear();
    let subscribe = async |peer| {
        svc.subscribe_blocks(request_from(peer, proto::Empty {}))
            .await
    };
    let _direct = subscribe("192.0.2.1").await.unwrap();
    assert_per_ip_rejection(subscribe("192.0.2.2").await, "untrusted header");
}

/// Every streaming call of the service asks for a slot of its client.
#[tokio::test]
async fn per_ip_stream_cap_covers_every_streaming_rpc() {
    let peer = "203.0.113.7";
    let dir = tempfile::tempdir().unwrap();
    let (mut svc, _tip) = stream_cap_service(&dir, 10);
    svc.apply_per_ip_stream_cap(1);
    let held = svc.acquire_stream_guard(peer.parse().unwrap()).unwrap();

    let range = || {
        request_from(
            peer,
            proto::BlockRange {
                start_height: 0,
                end_height: 10,
                omit_omr_clues: false,
            },
        )
    };
    let by_func = || {
        request_from(
            peer,
            proto::FuncBlockRange {
                start_height: 0,
                end_height: 10,
                ..Default::default()
            },
        )
    };
    let heights = || request_from(peer, proto::HeightList { heights: vec![1] });
    let checkpoint = || request_from(peer, proto::CheckpointRequest::default());
    let empty = || request_from(peer, proto::Empty {});

    assert_per_ip_rejection(svc.get_block_range(range()).await, "GetBlockRange");
    assert_per_ip_rejection(
        svc.get_compact_output_bodies(range()).await,
        "GetCompactOutputBodies",
    );
    assert_per_ip_rejection(
        svc.get_compact_outputs_by_func(by_func()).await,
        "GetCompactOutputsByFunc",
    );
    assert_per_ip_rejection(
        svc.get_compact_dao_calls(range()).await,
        "GetCompactDaoCalls",
    );
    assert_per_ip_rejection(
        svc.get_compact_blocks_at_heights(heights()).await,
        "GetCompactBlocksAtHeights",
    );
    assert_per_ip_rejection(
        svc.get_note_commitments(range()).await,
        "GetNoteCommitments",
    );
    assert_per_ip_rejection(svc.get_nullifiers(range()).await, "GetNullifiers");
    assert_per_ip_rejection(
        svc.get_checkpoint_snapshot(checkpoint()).await,
        "GetCheckpointSnapshot",
    );
    assert_per_ip_rejection(svc.subscribe_blocks(empty()).await, "SubscribeBlocks");
    assert_eq!(svc.metrics().snapshot().stream_rejected_per_ip, 9);

    // The cap was the only thing in the way.
    drop(held);
    svc.get_block_range(range()).await.unwrap();
}

#[test]
fn per_ip_stream_cap_defaults_to_16_and_zero_disables_it() {
    let dir = tempfile::tempdir().unwrap();
    let (mut svc, _tip) = stream_cap_service(&dir, 0);
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    let mut held: Vec<_> = (0..16)
        .map(|_| svc.acquire_stream_guard(peer).unwrap())
        .collect();
    assert_per_ip_rejection(svc.acquire_stream_guard(peer), "17th stream");
    held.pop();
    held.push(svc.acquire_stream_guard(peer).unwrap());
    held.clear();

    svc.apply_per_ip_stream_cap(0);
    held.extend((0..40).map(|_| svc.acquire_stream_guard(peer).unwrap()));
    assert!(svc.stream_slots.lock().unwrap().is_empty());
}

/// A stream that the global cap refuses does not count for its address.
#[test]
fn a_stream_over_the_global_cap_keeps_no_per_ip_slot() {
    let dir = tempfile::tempdir().unwrap();
    let (mut svc, _tip) = stream_cap_service(&dir, 0);
    svc.apply_stream_and_sendtx_limits(1, 16);
    let _held = svc
        .acquire_stream_guard("203.0.113.7".parse().unwrap())
        .unwrap();
    let err = svc
        .acquire_stream_guard("198.51.100.9".parse().unwrap())
        .err()
        .unwrap();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(
        err.message(),
        "too many active streaming requests; retry shortly"
    );
    assert_eq!(streams_of(&svc, "198.51.100.9"), None);
    let snap = svc.metrics().snapshot();
    assert_eq!((snap.stream_rejected, snap.stream_rejected_per_ip), (1, 0));
}
