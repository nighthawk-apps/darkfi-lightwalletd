/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

use blackhawk_unifomr::{
    BucketLayout, CompactPirClient, MAX_OMR_MESSAGES, PIR_BUCKETS, PIR_RESPONSE_CIPHERTEXT_BYTES,
    Schedule, UnifOmrClient, clue_keypair_from_wallet, serialize_clue, serialize_public_key,
    validate_directory_snapshot,
};
use darkfi::util::pcg::Pcg32;
use darkfi_sdk::crypto::Keypair;
use tonic::Code;

use super::*;
use crate::compact_block::{CompactOutput, CompactTx};
use proto::dark_fi_light_wallet_client::DarkFiLightWalletClient;
use proto::dark_fi_light_wallet_server::DarkFiLightWalletServer;

const NETWORK: u8 = 0x01;
const WALLET: [u8; 32] = [0x42; 32];

fn clue_for(wallet: [u8; 32]) -> Vec<u8> {
    let (_, pk) = clue_keypair_from_wallet(&wallet, NETWORK).unwrap();
    serialize_clue(&pk.encrypt_zeros(&mut rand::rng()))
}

fn output(serial: u32, omr_clue: Vec<u8>) -> CompactOutput {
    let mut coin = [0; 32];
    coin[..4].copy_from_slice(&serial.to_le_bytes());
    CompactOutput {
        coin,
        encrypted_note: vec![1; 320],
        value_commit: vec![3; 33],
        token_commit: [4; 32],
        omr_clue,
        omr_metadata_enc: vec![5; 64],
        func_code: 3,
    }
}

/// Add the blocks `heights` on top of what is there. `fork` changes their hash.
fn add_blocks(
    cache: &Cache,
    heights: std::ops::RangeInclusive<u32>,
    fork: u8,
    mut outputs: impl FnMut(u32) -> Vec<CompactOutput>,
) {
    let hash = |height: u32, fork: u8| {
        *blake3::hash(&[&height.to_le_bytes()[..], &[fork]].concat()).as_bytes()
    };
    let mut prev_hash = heights
        .start()
        .checked_sub(1)
        .map_or([0; 32], |h| cache.get_block_hash(h).unwrap().unwrap());
    for height in heights {
        let outputs = outputs(height);
        let block = CompactBlock {
            height,
            hash: hash(height, fork),
            prev_hash,
            timestamp: u64::from(height),
            txs: if outputs.is_empty() {
                Vec::new()
            } else {
                vec![CompactTx {
                    tx_hash: [7; 32],
                    outputs,
                    nullifiers: Vec::new(),
                    fee: 1,
                }]
            },
            dao_calls: Vec::new(),
            func_events: Vec::new(),
        };
        cache.insert_compact_block(&block).unwrap();
        prev_hash = block.hash;
    }
}

fn test_cache(tip: u32) -> (tempfile::TempDir, Arc<Cache>) {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::new(dir.path().to_str().unwrap()).unwrap());
    add_blocks(&cache, 0..=tip, 0, |_| Vec::new());
    (dir, cache)
}

fn service(cache: &Arc<Cache>, config: &Config) -> LightWalletService {
    let (_, tip) = tokio::sync::watch::channel(0);
    let rpc = DarkfidRpcClient::new_simple("http://127.0.0.1:9".parse().unwrap());
    let cache = Arc::clone(cache);
    let mut svc = LightWalletService::new(cache, Arc::new(rpc), "test".into(), NETWORK, tip);
    svc.rpc_rate_limiter = Arc::new(PeerRateLimiter::new(0, Duration::from_secs(60)));
    svc.apply_omr_config(config);
    svc
}

fn code<T: std::fmt::Debug>(result: Result<T, Status>) -> Code {
    result.unwrap_err().code()
}

async fn counts(
    svc: &LightWalletService,
    first_range: u32,
) -> Result<proto::OmrRangeCounts, Status> {
    let request = Request::new(proto::OmrRangeCountsRequest { first_range });
    Ok(svc.get_omr_range_counts(request).await?.into_inner())
}

fn totals(counts: &proto::OmrRangeCounts) -> Vec<u32> {
    counts.ranges.iter().map(|r| r.total).collect()
}

#[test]
fn server_limits_match_the_core() {
    assert_eq!(MAX_OMR_QUERY_CIPHERTEXTS, PIR_BUCKETS);
    assert_eq!(
        OMR_QUERY_CIPHERTEXT_BYTES,
        blackhawk_unifomr::PIR_QUERY_CIPHERTEXT_BYTES
    );
    assert_eq!(
        MAX_CLUE_PUBLIC_KEY_BYTES,
        blackhawk_unifomr::CLUE_PK_WIRE_LEN
    );
    assert_eq!(
        MAX_OWNERSHIP_PROOF_BYTES,
        blackhawk_unifomr::OWNERSHIP_PROOF_LEN
    );
    // The largest window needs no more ciphertexts than the decoder lets in.
    let layout = BucketLayout::new(MAX_OMR_MESSAGES, &[1; 32]).unwrap();
    assert!(layout.query_ciphertexts() <= MAX_OMR_QUERY_CIPHERTEXTS);
}

#[tokio::test]
async fn counts_cover_closed_ranges_and_only_outputs_with_a_slot() {
    let (_dir, cache) = test_cache(4);
    let clue = clue_for(WALLET);
    add_blocks(&cache, 5..=2100, 0, |height| match height {
        5 => {
            let mut broken = clue.clone();
            broken[0] ^= 1;
            let mut oversized = output(4, clue.clone());
            oversized.encrypted_note = vec![1; blackhawk_unifomr::MAX_PIR_NOTE_BYTES + 1];
            vec![
                output(1, clue.clone()),
                output(2, Vec::new()),
                output(3, broken),
                oversized,
                output(5, clue.clone()),
            ]
        }
        2050 => vec![output(6, clue.clone())],
        _ => Vec::new(),
    });
    let svc = service(&cache, &Config::default());
    let all = counts(&svc, 0).await.unwrap();
    assert_eq!((all.tip_height, totals(&all)), (2100, vec![2, 0]));
    assert!(all.ranges.iter().all(|r| r.blocks.is_empty()));
    // Range 2 is still open at the tip.
    for first in [2, 3, u32::MAX] {
        assert!(counts(&svc, first).await.unwrap().ranges.is_empty());
    }

    // Another chain: the old count does not belong to it.
    cache.rewind_to_height(1000).unwrap();
    add_blocks(&cache, 1001..=1023, 1, |_| vec![output(9, clue.clone())]);
    assert_eq!(totals(&counts(&svc, 0).await.unwrap()), [25]);

    // The same block again, read after its clues expired.
    add_blocks(&cache, 1023..=1023, 1, |_| Vec::new());
    assert_eq!(totals(&counts(&svc, 0).await.unwrap()), [24]);

    cache.prune_below_height(1).unwrap();
    assert_eq!(code(counts(&svc, 0).await), Code::FailedPrecondition);
}

#[tokio::test]
async fn a_request_counts_one_group_and_the_task_counts_the_rest() {
    let (_dir, cache) = test_cache(7 * RANGE_BLOCKS - 1);
    let svc = service(&cache, &Config::default());
    assert_eq!(totals(&counts(&svc, 0).await.unwrap()), [0; 4]);
    count_closed_ranges(&svc.omr, &cache).unwrap();
    assert_eq!(totals(&counts(&svc, 0).await.unwrap()), [0; 7]);
    assert_eq!(totals(&counts(&svc, 4).await.unwrap()), [0; 3]);
}

/// Stored counts stand in for blocks full of outputs.
#[tokio::test]
async fn only_published_segments_are_served() {
    let (_dir, cache) = test_cache(6 * RANGE_BLOCKS + 10);
    // One block that never fits, then runs of 819 blocks and the rest.
    let mut split = vec![40; RANGE_BLOCKS as usize];
    split[0] = MAX_OMR_MESSAGES as u32 + 1;
    let split = RangeCount {
        total: split.iter().sum(),
        blocks: Some(split),
    };
    let rows = [3_000.into(), 10.into(), 1_300.into(), 1_400.into(), split];
    for (range, count) in (0..).zip(&rows) {
        let end = cache
            .get_block_hash((range + 1) * RANGE_BLOCKS - 1)
            .unwrap()
            .unwrap();
        cache.store_omr_range_count(range, &end, count).unwrap();
    }
    let svc = service(&cache, &Config::default());
    let page = counts(&svc, 4).await.unwrap();
    assert_eq!(page.ranges[0].blocks.len(), RANGE_BLOCKS as usize);
    assert_eq!(page.ranges[1], proto::OmrRangeCount::default());

    let split_at = 4 * RANGE_BLOCKS;
    let windows = [
        (0, 1023),
        (2048, 4095),
        (split_at + 1, split_at + 819),
        (split_at + 820, split_at + 1023),
    ];
    for (start, end) in windows {
        published_window(&svc.omr, &cache, start, end).unwrap();
        assert!(!is_published_full_segment(&svc.omr, &cache, start, end));
    }
    // Not a window: a full segment, parts, joins, the open tip, nonsense.
    let others = [
        (1024, 2047),
        (split_at, split_at),
        (0, 1022),
        (1, 1023),
        (0, 4095),
        (2048, 3071),
        (split_at, split_at + 1023),
        (6 * RANGE_BLOCKS, 6 * RANGE_BLOCKS + 10),
        (9, 3),
        (0, u32::MAX),
    ];
    for (start, end) in others {
        let refused = published_window(&svc.omr, &cache, start, end);
        assert_eq!(code(refused), Code::FailedPrecondition, "{start}..={end}");
    }

    // The single block is shorter than a padded bucket but must be readable.
    let bodies = |start_height, end_height| {
        svc.get_compact_output_bodies(Request::new(proto::BlockRange {
            start_height,
            end_height,
            omit_omr_clues: true,
        }))
    };
    assert!(bodies(split_at, split_at).await.is_ok());
    for (start, end) in [(split_at + 1, split_at + 1), windows[2]] {
        let refused = bodies(start, end).await.err().map(|e| e.code());
        assert_eq!(refused, Some(Code::InvalidArgument));
    }
}

#[tokio::test]
async fn short_full_segment_of_split_range_succeeds_with_uncounted_sibling() {
    let mut blocks = vec![40; RANGE_BLOCKS as usize];
    blocks[0] = MAX_OMR_MESSAGES as u32 + 1;
    // 819 * 40 = 32,760; adding 10 at index 820 exceeds 32,768 so the tail starts at 820.
    blocks[820] = 10;
    for b in &mut blocks[821..] {
        *b = 1;
    }
    let split = RangeCount {
        total: blocks.iter().sum(),
        blocks: Some(blocks),
    };

    // Range 4 is counted and split; sibling range 5 is closed and uncounted.
    let (_dir, cache) = test_cache(6 * RANGE_BLOCKS + 10);
    let end4 = cache.get_block_hash(5 * RANGE_BLOCKS - 1).unwrap().unwrap();
    cache.store_omr_range_count(4, &end4, &split).unwrap();
    let svc = service(&cache, &Config::default());
    async fn bodies(
        svc: &LightWalletService,
        start_height: u32,
        end_height: u32,
    ) -> Result<
        Response<<LightWalletService as DarkFiLightWallet>::GetCompactOutputBodiesStream>,
        Status,
    > {
        svc.get_compact_output_bodies(Request::new(proto::BlockRange {
            start_height,
            end_height,
            omit_omr_clues: true,
        }))
        .await
    }
    let r4 = 4 * RANGE_BLOCKS;
    assert!(bodies(&svc, r4, r4).await.is_ok());
    assert!(bodies(&svc, r4 + 820, r4 + RANGE_BLOCKS - 1).await.is_ok());
    for (start, end) in [(r4 + 1, r4 + 819), (r4 + 1, r4 + 1)] {
        assert_eq!(code(bodies(&svc, start, end).await), Code::InvalidArgument);
    }

    // Range 5 (offset 1 inside group 4..8) is counted and split; range 4 is uncounted.
    let (_dir2, cache2) = test_cache(6 * RANGE_BLOCKS + 10);
    let end5 = cache2
        .get_block_hash(6 * RANGE_BLOCKS - 1)
        .unwrap()
        .unwrap();
    cache2.store_omr_range_count(5, &end5, &split).unwrap();
    let svc2 = service(&cache2, &Config::default());
    let r5 = 5 * RANGE_BLOCKS;
    assert!(bodies(&svc2, r5, r5).await.is_ok());
    assert!(bodies(&svc2, r5 + 820, r5 + RANGE_BLOCKS - 1).await.is_ok());
}

fn session_keys(wallet: [u8; 32], network: u8) -> Vec<u8> {
    let detection = UnifOmrClient::from_wallet(&wallet, network).unwrap();
    let mut keys = detection.build_detection_key(network).unwrap();
    let pir = CompactPirClient::from_wallet(&wallet, network, &[1; 32]).unwrap();
    keys.extend(pir.build_eval_key(network).unwrap());
    keys
}

fn chunks(keys: &[u8]) -> Vec<proto::OmrSessionKeyChunk> {
    keys.chunks(1 << 20)
        .map(|data| proto::OmrSessionKeyChunk {
            data: data.to_vec(),
        })
        .collect()
}

async fn upload(svc: &LightWalletService, keys: Vec<Vec<u8>>) -> Result<(), Status> {
    let stream = tokio_stream::iter(keys).map(|data| Ok(proto::OmrSessionKeyChunk { data }));
    svc.omr_register_session(Request::new(stream)).await?;
    Ok(())
}

#[tokio::test]
async fn malformed_uploads_are_refused_early_and_free_their_reservation() {
    let (_dir, cache) = test_cache(0);
    let config = Config {
        upload_budget_mib: 32,
        omr_rate_limit_per_min: 0,
        ..Config::default()
    };
    let svc = service(&cache, &config);
    let header = [DET_KEY_VERSION, NETWORK, SCHEME_UNIFOMR_V4];
    let first = |bytes: [u8; 3]| [&bytes[..], &[0; 100]].concat();
    let mut too_many_chunks = vec![
        vec![DET_KEY_VERSION],
        vec![NETWORK],
        vec![SCHEME_UNIFOMR_V4],
    ];
    too_many_chunks.extend(vec![vec![0]; MAX_UPLOAD_CHUNKS - 2]);
    let refused = [
        vec![],
        vec![vec![]],
        vec![first(header), vec![]],
        // v2, the other network, another scheme, and a header in pieces.
        vec![first([3, NETWORK, 5])],
        vec![first([DET_KEY_VERSION, 0, SCHEME_UNIFOMR_V4])],
        vec![first([DET_KEY_VERSION, NETWORK, 5])],
        vec![vec![DET_KEY_VERSION], vec![0]],
        // Too short, too long, too many chunks (with valid header).
        vec![first(header)],
        vec![vec![0; SESSION_UPLOAD_BYTES + 1]],
        too_many_chunks,
    ];
    for keys in refused {
        assert_eq!(code(upload(&svc, keys).await), Code::InvalidArgument);
    }
    assert_eq!(svc.omr.upload_bytes.available_permits(), 32 << 20);
    assert!(lock(&svc.omr.upload_slots).is_empty());

    // With a budget smaller than one session, an invalid header is still
    // refused as InvalidArgument before reserving permits, while a valid
    // 3-byte header reserves the full SESSION_UPLOAD_BYTES and fails with
    // ResourceExhausted.
    let small = service(
        &cache,
        &Config {
            upload_budget_mib: 1,
            omr_rate_limit_per_min: 0,
            ..Config::default()
        },
    );
    assert_eq!(
        code(upload(&small, vec![first([3, NETWORK, 5])]).await),
        Code::InvalidArgument
    );
    assert_eq!(
        code(upload(&small, vec![header.to_vec()]).await),
        Code::ResourceExhausted
    );
    assert_eq!(small.omr.upload_bytes.available_permits(), 1 << 20);
    assert!(lock(&small.omr.upload_slots).is_empty());
}

#[tokio::test]
async fn concurrent_three_byte_header_uploads_enforce_full_upload_budget() {
    let (_dir, cache) = test_cache(0);
    let config = Config {
        upload_budget_mib: 32,
        max_uploads_per_ip: 2,
        omr_rate_limit_per_min: 0,
        ..Config::default()
    };
    let svc = Arc::new(service(&cache, &config));
    let header = vec![DET_KEY_VERSION, NETWORK, SCHEME_UNIFOMR_V4];
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tx.send(Ok(proto::OmrSessionKeyChunk {
        data: header.clone(),
    }))
    .await
    .unwrap();
    let svc1 = Arc::clone(&svc);
    let first = tokio::spawn(async move {
        let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
        svc1.omr_register_session(Request::new(stream)).await
    });

    let expected_left = (32 << 20) - SESSION_UPLOAD_BYTES;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while svc.omr.upload_bytes.available_permits() != expected_left {
        assert!(
            tokio::time::Instant::now() < deadline,
            "permits never dropped to {expected_left} (got {})",
            svc.omr.upload_bytes.available_permits()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert_eq!(
        code(upload(&svc, vec![header]).await),
        Code::ResourceExhausted
    );
    drop(tx);
    assert_eq!(code(first.await.unwrap()), Code::InvalidArgument);
    assert_eq!(svc.omr.upload_bytes.available_permits(), 32 << 20);
    assert!(lock(&svc.omr.upload_slots).is_empty());
}

/// A session upload counts towards the streams of its client.
#[tokio::test]
async fn an_upload_needs_a_stream_slot_of_its_client() {
    let (_dir, cache) = test_cache(0);
    let config = Config {
        omr_rate_limit_per_min: 0,
        ..Config::default()
    };
    let mut svc = service(&cache, &config);
    svc.apply_per_ip_stream_cap(1);
    // tonic's default remote address, which `upload` has too.
    let held = svc
        .acquire_stream_guard(Ipv4Addr::UNSPECIFIED.into())
        .unwrap();
    let err = upload(&svc, vec![]).await.unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(
        err.message(),
        "too many active streaming requests from this IP; retry shortly"
    );
    assert!(lock(&svc.omr.upload_slots).is_empty());

    drop(held);
    assert_eq!(code(upload(&svc, vec![]).await), Code::InvalidArgument);
    assert!(lock(&svc.stream_slots).is_empty());
}

#[tokio::test]
async fn session_key_parse_errors_are_not_returned_to_the_client() {
    let (_dir, cache) = test_cache(0);
    let config = Config {
        omr_rate_limit_per_min: 0,
        ..Config::default()
    };
    let svc = service(&cache, &config);
    // Full-length upload with a valid v4 header and a zero body. Parse fails
    // with a dimension/length detail that must stay off the client status.
    let mut keys = vec![0u8; SESSION_UPLOAD_BYTES];
    keys[0] = DET_KEY_VERSION;
    keys[1] = NETWORK;
    keys[2] = SCHEME_UNIFOMR_V4;
    let stream = tokio_stream::iter(chunks(&keys)).map(Ok);
    let err = svc
        .omr_register_session(Request::new(stream))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(err.message(), "invalid OMR session keys");
    assert!(!err.message().contains("expected"));
    assert!(!err.message().contains("det key"));
}

fn pir_request(
    handle: &[u8],
    (start_height, end_height): (u32, u32),
    end_hash: &[u8],
    query_ciphertexts: Vec<Vec<u8>>,
) -> proto::CompactPirRequest {
    proto::CompactPirRequest {
        handle: handle.to_vec(),
        start_height,
        end_height,
        expected_end_hash: end_hash.to_vec(),
        query_ciphertexts,
    }
}

#[tokio::test]
async fn bad_requests_are_refused_before_any_work() {
    let (_dir, cache) = test_cache(0);
    let svc = service(&cache, &Config::default());
    let ct = vec![0; OMR_QUERY_CIPHERTEXT_BYTES];
    let fetch = |handle: &'static [u8], end_hash: &'static [u8], cts: Vec<Vec<u8>>| {
        svc.fetch_compact_pir(Request::new(pir_request(handle, (0, 1023), end_hash, cts)))
    };
    let hash: &'static [u8] = &[1; 32];
    for (handle, end_hash, cts) in [
        (&hash[1..], hash, vec![ct.clone()]),
        (hash, &hash[1..], vec![ct.clone()]),
        (hash, &[][..], vec![ct.clone()]),
        (hash, hash, vec![]),
        (hash, hash, vec![ct[1..].to_vec()]),
        (hash, hash, vec![ct.clone(); 25]),
    ] {
        assert_eq!(
            code(fetch(handle, end_hash, cts).await),
            Code::InvalidArgument
        );
    }
    assert_eq!(
        code(fetch(hash, hash, vec![ct.clone()]).await),
        Code::NotFound
    );
    // 1 + 1 + 1 + 1 + 1 + 24 + 1 of 120 units are used.
    for _ in 0..3 {
        let _ = fetch(hash, hash, vec![ct.clone(); 24]).await;
    }
    assert_eq!(
        code(fetch(hash, hash, vec![ct.clone(); 24]).await),
        Code::ResourceExhausted
    );

    for (handle, expected) in [
        (vec![1; 31], Code::InvalidArgument),
        (vec![1; 32], Code::NotFound),
    ] {
        let request = proto::OmrDigestRequest {
            handle,
            start_height: 0,
            end_height: 1023,
        };
        assert_eq!(
            code(svc.get_omr_digest(Request::new(request)).await),
            expected
        );
    }
}

/// Both rounds over loopback gRPC, with a session that a wallet would make.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(debug_assertions, ignore = "FHE is too slow without optimizations")]
async fn a_wallet_reads_a_window_in_two_rounds_of_fixed_shape() {
    const PER_BLOCK: u32 = 3;
    const MESSAGES: u32 = 900 * PER_BLOCK;
    let mine = [0u32, 1_000, 1_001, MESSAGES - 1];
    let (_dir, cache) = test_cache(0);
    let (own, other) = (clue_for(WALLET), clue_for([9; 32]));
    let outputs = |height: u32| {
        // Blocks 1 to 900 have messages.
        (0..if height <= 900 { PER_BLOCK } else { 0 })
            .map(|i| {
                let slot = (height - 1) * PER_BLOCK + i;
                let clue = if mine.contains(&slot) { &own } else { &other };
                output(slot, clue.clone())
            })
            .collect()
    };
    add_blocks(&cache, 1..=2050, 0, outputs);

    let config = Config {
        omr_rate_limit_per_min: 0,
        ..Config::default()
    };
    let svc = service(&cache, &config);
    let state = Arc::clone(&svc.omr);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(DarkFiLightWalletServer::new(svc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    let mut client = DarkFiLightWalletClient::connect(url).await.unwrap();

    // Keys of the other network, then ours.
    let detection = UnifOmrClient::from_wallet(&WALLET, NETWORK).unwrap();
    let pir = CompactPirClient::from_wallet(&WALLET, NETWORK, &[1; 32]).unwrap();
    let keys = session_keys(WALLET, NETWORK);
    assert_eq!(keys.len(), 32_606_986);
    let mut mixed = keys.clone();
    let eval_other = pir.build_eval_key(0).unwrap();
    mixed[DETECTION_KEY_WIRE_LEN..].copy_from_slice(&eval_other);
    let refused = client
        .register_omr_session(tokio_stream::iter(chunks(&mixed)))
        .await;
    assert_eq!(code(refused), Code::InvalidArgument);
    let handle = client
        .register_omr_session(tokio_stream::iter(chunks(&keys)))
        .await
        .unwrap()
        .into_inner()
        .handle;

    let window = (0, 1023);
    let digest_request = |(start_height, end_height): (u32, u32)| proto::OmrDigestRequest {
        handle: handle.clone(),
        start_height,
        end_height,
    };
    let refused = client.get_omr_digest(digest_request((1024, 2047))).await;
    assert_eq!(code(refused), Code::FailedPrecondition);
    let digest = client
        .get_omr_digest(digest_request(window))
        .await
        .unwrap()
        .into_inner();
    let heights = SlotHeights::from_bytes(&digest.slot_heights, window.0, window.1).unwrap();
    assert_eq!(heights.message_count(), MESSAGES as usize);
    let slots = detection
        .decrypt_matching_slots(&digest.encrypted_digest, heights.message_count())
        .unwrap();
    assert_eq!(slots, mine.map(|s| s as usize));

    let end_hash: BlockHash = digest.window_end_hash.as_slice().try_into().unwrap();
    assert_eq!(cache.get_block_hash(1023).unwrap(), Some(end_hash));
    let layout = BucketLayout::new(heights.message_count(), &end_hash).unwrap();
    let mut shapes = Vec::new();
    for wanted in [slots.as_slice(), &[]] {
        // The second pass builds the database again from the blocks.
        lock(&state.databases).entries.clear();
        let schedule = Schedule::new(&layout, &heights, wanted).unwrap();
        let request = pir.build_request(&layout, &schedule).unwrap();
        let cts = request.ciphertexts().to_vec();
        shapes.push(cts.iter().map(Vec::len).collect::<Vec<_>>());
        let answer = client
            .fetch_compact_pir(pir_request(&handle, window, &end_hash, cts))
            .await
            .unwrap()
            .into_inner()
            .bucket_ciphertexts;
        assert_eq!(
            answer.iter().map(Vec::len).collect::<Vec<_>>(),
            [PIR_RESPONSE_CIPHERTEXT_BYTES; PIR_BUCKETS]
        );
        let messages = pir
            .decode_response(&layout, &heights, &request, &answer)
            .unwrap();
        let mut got: Vec<_> = messages.iter().map(|(slot, m)| (*slot, m.coin)).collect();
        got.sort_unstable();
        let coins: Vec<_> = wanted
            .iter()
            .map(|&s| (s as u32, output(s as u32, Vec::new()).coin))
            .collect();
        assert_eq!(got, coins);
    }
    assert_eq!(shapes[0], shapes[1]);

    // A valid shape with one ciphertext too many, then bytes that are none.
    let schedule = Schedule::new(&layout, &heights, &[]).unwrap();
    let cts = pir
        .build_request(&layout, &schedule)
        .unwrap()
        .ciphertexts()
        .to_vec();
    let too_many = [cts.clone(), cts[..1].to_vec()].concat();
    let garbage = vec![vec![0xFF; OMR_QUERY_CIPHERTEXT_BYTES]; cts.len()];
    for bad in [too_many, garbage] {
        let refused = client
            .fetch_compact_pir(pir_request(&handle, window, &end_hash, bad))
            .await;
        assert_eq!(code(refused), Code::InvalidArgument);
    }
    let busy = LightWalletService::try_slot(&state.pir_slots, Ipv4Addr::LOCALHOST.into(), 1);
    let refused = client
        .fetch_compact_pir(pir_request(&handle, window, &end_hash, cts.clone()))
        .await;
    assert_eq!(code(refused), Code::ResourceExhausted);
    drop(busy);

    // A reorg inside the window voids the digest that the wallet holds.
    cache.rewind_to_height(1000).unwrap();
    add_blocks(&cache, 1001..=1030, 1, |_| Vec::new());
    let refused = client
        .fetch_compact_pir(pir_request(&handle, window, &end_hash, cts))
        .await;
    assert_eq!(code(refused), Code::Aborted);
    let again = client
        .get_omr_digest(digest_request(window))
        .await
        .unwrap()
        .into_inner();
    assert_ne!(again.window_end_hash, end_hash);
    assert_eq!(again.slot_heights, digest.slot_heights);
    server.abort();
}

fn registration(
    keys: &Keypair,
    network: u8,
    key_version: u64,
    seed: u8,
) -> proto::CluePublicKeyRegistration {
    let (_, pk) = clue_keypair_from_wallet(&[seed; 32], network).unwrap();
    let clue_public_key = serialize_public_key(&pk);
    let payment_pubkey = keys.public.to_bytes();
    proto::CluePublicKeyRegistration {
        ownership_proof: crate::clue_ownership::sign_clue_pk_ownership(
            &keys.secret,
            network,
            key_version,
            &payment_pubkey,
            &clue_public_key,
        ),
        payment_pubkey: payment_pubkey.to_vec(),
        clue_public_key,
        key_version,
    }
}

#[tokio::test]
async fn the_directory_lists_signed_keys_and_names_each_refusal() {
    let (_dir, cache) = test_cache(0);
    let config = Config {
        clue_dir_new_keys_per_day: 2,
        ..Config::default()
    };
    let svc = service(&cache, &config);
    let register = |r| svc.register_clue_public_key(Request::new(r));
    let keys: Vec<_> = (1..=4)
        .map(|n| Keypair::random(&mut Pcg32::new(n)))
        .collect();

    let good = registration(&keys[0], NETWORK, 2, 1);
    let edit = |f: fn(&mut proto::CluePublicKeyRegistration)| {
        let mut r = good.clone();
        f(&mut r);
        r
    };
    for bad in [
        edit(|r| r.payment_pubkey.truncate(31)),
        edit(|r| r.clue_public_key.truncate(2595)),
        edit(|r| r.ownership_proof.truncate(63)),
        edit(|r| r.ownership_proof.clear()),
        edit(|r| r.key_version = 3),
        edit(|r| r.key_version = 0),
        edit(|r| r.clue_public_key[100] ^= 1),
        // Signed for the other network, and by somebody else.
        registration(&keys[0], 0, 2, 1),
        proto::CluePublicKeyRegistration {
            payment_pubkey: keys[1].public.to_bytes().to_vec(),
            ..good.clone()
        },
    ] {
        assert_eq!(code(register(bad).await), Code::InvalidArgument);
    }
    register(good.clone()).await.unwrap();
    register(good.clone()).await.unwrap();
    // Rollback, and another key at the same version.
    for (version, seed) in [(1, 1), (2, 2)] {
        let refused = register(registration(&keys[0], NETWORK, version, seed)).await;
        assert_eq!(code(refused), Code::AlreadyExists);
    }
    register(registration(&keys[1], NETWORK, 1, 2))
        .await
        .unwrap();
    let refused = register(registration(&keys[2], NETWORK, 1, 3)).await;
    assert_eq!(code(refused), Code::ResourceExhausted, "two per source");

    let info = svc
        .get_clue_directory_info(Request::new(Default::default()))
        .await
        .unwrap()
        .into_inner();
    let snapshot = svc
        .get_clue_directory_snapshot(Request::new(Default::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((info.mode, info.entry_count, info.max_entries), (1, 2, 512));
    assert_eq!(info.epoch_id, snapshot.epoch_id);
    let entries: Vec<_> = snapshot
        .entries
        .into_iter()
        .map(|e| DirectoryEntry {
            payment_pubkey: e.payment_pubkey.try_into().unwrap(),
            key_version: e.key_version,
            clue_public_key: e.clue_public_key,
            ownership_proof: e.ownership_proof,
        })
        .collect();
    let epoch = snapshot.epoch_id.try_into().unwrap();
    validate_directory_snapshot(NETWORK, &epoch, &entries).unwrap();

    // Full: a different error than any other refusal.
    for n in 0..MAX_DIRECTORY_ENTRIES as u64 {
        let entry = DirectoryEntry {
            payment_pubkey: *blake3::hash(&n.to_le_bytes()).as_bytes(),
            ..entries[0].clone()
        };
        let _ = cache.store_clue_key(&entry, || true);
    }
    let refused = register(registration(&keys[3], NETWORK, 1, 4)).await;
    assert_eq!(code(refused), Code::FailedPrecondition);
    register(registration(&keys[0], NETWORK, 3, 5))
        .await
        .unwrap();
}

#[tokio::test]
async fn directory_downloads_have_their_own_budget() {
    let (_dir, cache) = test_cache(0);
    let svc = service(&cache, &Config::default());
    for _ in 0..DIRECTORY_UNITS_PER_MIN / DIRECTORY_SNAPSHOT_UNITS {
        svc.get_clue_directory_snapshot(Request::new(Default::default()))
            .await
            .unwrap();
    }
    let info = svc
        .get_clue_directory_info(Request::new(Default::default()))
        .await;
    assert_eq!(code(info), Code::ResourceExhausted);
}

#[test]
fn window_cache_keeps_recent_windows_within_its_budget() {
    let window = |start_height| Segment {
        start_height,
        end_height: start_height + 1023,
        messages: Some(1),
        retrieval: Retrieval::Unifomr,
    };
    let mut cache = WindowCache::new(100);
    let value = Arc::new(());
    cache.insert(&window(0), &[1; 32], &value, 40);
    cache.insert(&window(1024), &[1; 32], &value, 40);
    assert!(cache.get(&window(0), &[1; 32]).is_some());
    assert!(cache.get(&window(0), &[2; 32]).is_none(), "another chain");
    let recounted = Segment {
        messages: Some(2),
        ..window(0)
    };
    assert!(
        cache.get(&recounted, &[1; 32]).is_none(),
        "same end_hash, different message count"
    );
    cache.insert(&window(2048), &[1; 32], &value, 40);
    assert!(cache.get(&window(1024), &[1; 32]).is_none(), "least recent");
    assert!(cache.get(&window(0), &[1; 32]).is_some());
    // A reorg or recount replaces the window. One above the budget is not kept.
    cache.insert(&recounted, &[1; 32], &value, 40);
    assert!(cache.get(&window(0), &[1; 32]).is_none());
    assert!(cache.get(&recounted, &[1; 32]).is_some());
    assert_eq!(cache.entries.len(), 2);
    cache.insert(&window(0), &[2; 32], &value, 60);
    assert_eq!(cache.entries.len(), 2);
    cache.insert(&window(4096), &[1; 32], &value, 101);
    assert_eq!(cache.entries.len(), 2);
}

#[tokio::test]
#[cfg_attr(debug_assertions, ignore = "FHE is too slow without optimizations")]
async fn same_chain_block_overwrite_without_clue_refreshes_both_rounds() {
    let (_dir, cache) = test_cache(0);
    let clue = clue_for(WALLET);
    add_blocks(&cache, 1..=1023, 0, |height| match height {
        1..=853 => (0..3)
            .map(|i| output(height * 10 + i, clue.clone()))
            .collect(),
        854 => vec![output(8540, clue.clone())],
        1023 => vec![output(10230, clue.clone())],
        _ => Vec::new(),
    });
    let svc = service(&cache, &Config::default());
    assert_eq!(totals(&counts(&svc, 0).await.unwrap()), [2561]);
    let w1 = published_window(&svc.omr, &cache, 0, 1023).unwrap();
    assert_eq!(w1.messages, Some(2561));
    let (built1, end_hash) = svc.omr.digest_window(&cache, &w1).unwrap();
    let db1 = svc.omr.database(&cache, &w1, &end_hash).unwrap();
    assert_eq!(
        SlotHeights::from_bytes(&built1.slot_heights, 0, 1023)
            .unwrap()
            .message_count(),
        2561
    );
    assert_eq!(db1.layout().message_count(), 2561);

    // Rewrite block 1023 on the same chain (identical hash) without its clue.
    add_blocks(&cache, 1023..=1023, 0, |_| Vec::new());
    assert_eq!(cache.get_block_hash(1023).unwrap(), Some(end_hash));
    assert_eq!(totals(&counts(&svc, 0).await.unwrap()), [2560]);
    let w2 = published_window(&svc.omr, &cache, 0, 1023).unwrap();
    assert_eq!(w2.messages, Some(2560));

    // Check Round 2 before rebuilding Round 1 so both caches are verified independently.
    let db2 = svc.omr.database(&cache, &w2, &end_hash).unwrap();
    assert_eq!(db2.layout().message_count(), 2560);
    let (built2, end_hash2) = svc.omr.digest_window(&cache, &w2).unwrap();
    assert_eq!(end_hash2, end_hash);
    assert_eq!(
        SlotHeights::from_bytes(&built2.slot_heights, 0, 1023)
            .unwrap()
            .message_count(),
        2560
    );
}
