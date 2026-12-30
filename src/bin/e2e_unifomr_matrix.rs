//! Live UnifOMR v4 matrix against a running lightwalletd.
//!
//! Cases (verification checklist):
//! - registered → the directory snapshot verifies and holds the
//!   recipient-signed clue key, which builds a UnifOMR clue
//! - unregistered → absent from the snapshot (the sender sends without a clue)
//! - session upload, published range counts and the windows they give
//! - for the last window: the digest decrypts, and Round 2 has the same request
//!   and response shape for the wallet's matches and for none
//!
//! A quiet chain has no window. Then the matrix checks that the server refuses
//! a digest outside the published windows, and says that it skipped the rounds.
//!
//! Usage:
//!   E2E_LWD_URL=http://127.0.0.1:9067 cargo run --release --features unifomr --bin e2e_unifomr_matrix
//!
//! Prints `MATRIX_PASS:…` / `MATRIX_FAIL:…` lines for the wrapper script.

use darkfi::util::pcg::Pcg32;
use darkfi_lightwalletd::proto::dark_fi_light_wallet_client::DarkFiLightWalletClient;
use darkfi_lightwalletd::proto::{
    CluePublicKeyRegistration, CompactPirRequest, Empty, OmrDigestRequest, OmrRangeCountsRequest,
    OmrSessionKeyChunk,
};
use darkfi_lightwalletd::unifomr::{
    BucketLayout, CLUE_KEY_VERSION, CompactPirClient, DirectoryEntry, DirectoryMode, PIR_BUCKETS,
    PIR_RESPONSE_CIPHERTEXT_BYTES, RangeCount, Retrieval, SCHEME_UNIFOMR_V4, Schedule, Segment,
    SlotHeights, UNIFOMR_SCHEME_NAME, UnifOmrClient, build_omr_clue_from_pk, closed_range_count,
    clue_keypair_for_address, deserialize_public_key, find_directory_entry, plan_sync,
    serialize_public_key, sign_clue_pk_ownership, validate_directory_snapshot,
    verify_clue_pk_ownership,
};
use darkfi_sdk::crypto::Keypair;

type Client = DarkFiLightWalletClient<tonic::transport::Channel>;

fn pass(name: &str) {
    println!("MATRIX_PASS:{name}");
}

fn fail(name: &str, detail: &str) {
    eprintln!("  detail: {detail}");
    println!("MATRIX_FAIL:{name}");
}

async fn connect(url: &str) -> Result<Client, String> {
    // A digest or range counts can pass tonic's default of 4 MiB.
    const MAX_MSG: usize = 32 * 1024 * 1024;
    let mut endpoint = tonic::transport::Endpoint::from_shared(url.to_string())
        .map_err(|e| format!("endpoint: {e}"))?
        .timeout(std::time::Duration::from_secs(1800))
        .tcp_nodelay(true);
    // tonic does not auto-enable TLS from an https:// URL on Endpoint::connect;
    // install system roots for remote public LWD.
    if url.starts_with("https://") {
        let host = url
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("");
        let tls = tonic::transport::ClientTlsConfig::new()
            .domain_name(host)
            .with_enabled_roots();
        endpoint = endpoint
            .tls_config(tls)
            .map_err(|e| format!("tls_config: {e}"))?;
    }
    let channel = endpoint.connect().await.map_err(|e| {
        let mut msg = format!("connect {url}: {e}");
        let mut src = std::error::Error::source(&e);
        while let Some(s) = src {
            msg.push_str(&format!(" | caused by: {s}"));
            src = s.source();
        }
        msg
    })?;
    Ok(DarkFiLightWalletClient::new(channel)
        .max_decoding_message_size(MAX_MSG)
        .max_encoding_message_size(MAX_MSG))
}

async fn register(
    client: &mut Client,
    pay_sk: &darkfi_sdk::crypto::SecretKey,
    network: u8,
    pay: &[u8; 32],
    clue_pk: &[u8],
) -> Result<(), String> {
    let ownership_proof = sign_clue_pk_ownership(pay_sk, network, CLUE_KEY_VERSION, pay, clue_pk);
    client
        .register_clue_public_key(CluePublicKeyRegistration {
            payment_pubkey: pay.to_vec(),
            clue_public_key: clue_pk.to_vec(),
            ownership_proof,
            key_version: CLUE_KEY_VERSION,
        })
        .await
        .map_err(|e| format!("RegisterCluePublicKey: {e}"))?;
    Ok(())
}

/// The whole directory, checked the way a wallet checks it.
async fn directory(client: &mut Client, network: u8) -> Result<Vec<DirectoryEntry>, String> {
    let info = client
        .get_clue_directory_info(Empty {})
        .await
        .map_err(|e| format!("GetClueDirectoryInfo: {e}"))?
        .into_inner();
    if info.mode != DirectoryMode::Snapshot.to_wire() {
        return Err(format!("unknown directory mode {}", info.mode));
    }
    let snapshot = client
        .get_clue_directory_snapshot(Empty {})
        .await
        .map_err(|e| format!("GetClueDirectorySnapshot: {e}"))?
        .into_inner();
    let entries = snapshot
        .entries
        .into_iter()
        .map(|e| {
            Ok(DirectoryEntry {
                payment_pubkey: hash32(&e.payment_pubkey)?,
                key_version: e.key_version,
                clue_public_key: e.clue_public_key,
                ownership_proof: e.ownership_proof,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    validate_directory_snapshot(network, &hash32(&snapshot.epoch_id)?, &entries)
        .map_err(|e| format!("snapshot: {e}"))?;
    Ok(entries)
}

fn hash32(bytes: &[u8]) -> Result<[u8; 32], String> {
    bytes
        .try_into()
        .map_err(|_| format!("expected 32 bytes, got {}", bytes.len()))
}

fn check_registered(
    entries: &[DirectoryEntry],
    pay: &[u8; 32],
    expected: &[u8],
    network: u8,
) -> Result<(), String> {
    let entry = find_directory_entry(entries, pay).ok_or("the key is not in the snapshot")?;
    if entry.clue_public_key != expected {
        return Err("the snapshot has a different clue key".into());
    }
    verify_clue_pk_ownership(
        network,
        entry.key_version,
        pay,
        &entry.clue_public_key,
        &entry.ownership_proof,
    )?;
    let pk = deserialize_public_key(&entry.clue_public_key)?;
    if build_omr_clue_from_pk(&pk).get(1) != Some(&SCHEME_UNIFOMR_V4) {
        return Err("the built clue has the wrong scheme".into());
    }
    Ok(())
}

/// The last UnifOMR window that the published counts give.
async fn last_window(client: &mut Client) -> Result<Option<Segment>, String> {
    let tip = client
        .get_light_info(Empty {})
        .await
        .map_err(|e| format!("GetLightInfo: {e}"))?
        .into_inner()
        .block_height;
    let closed = closed_range_count(tip);
    // Up to 16 groups, starting at a group boundary.
    let first = closed.saturating_sub(64).next_multiple_of(4);
    let mut counts: Vec<RangeCount> = Vec::new();
    while first + (counts.len() as u32) < closed {
        let page = client
            .get_omr_range_counts(OmrRangeCountsRequest {
                first_range: first + counts.len() as u32,
            })
            .await
            .map_err(|e| format!("GetOmrRangeCounts: {e}"))?
            .into_inner();
        if page.ranges.is_empty() {
            return Err("GetOmrRangeCounts returned no closed range".into());
        }
        counts.extend(page.ranges.into_iter().map(|r| RangeCount {
            total: r.total,
            blocks: (!r.blocks.is_empty()).then_some(r.blocks),
        }));
    }
    counts.truncate((closed - first.min(closed)) as usize);
    let plan = plan_sync(first * 1024, tip, &counts).map_err(|e| e.to_string())?;
    let window = plan
        .into_iter()
        .rfind(|s| s.retrieval == Retrieval::Unifomr);
    pass(&format!(
        "range counts ({} closed ranges, {} messages)",
        counts.len(),
        counts.iter().map(|c| u64::from(c.total)).sum::<u64>()
    ));
    Ok(window)
}

async fn session_and_rounds(
    client: &mut Client,
    wallet: &[u8; 32],
    network: u8,
) -> Result<(), String> {
    let detection = UnifOmrClient::from_wallet(wallet, network)?;
    let pir = CompactPirClient::from_wallet(wallet, network, &rand::random())
        .map_err(|e| e.to_string())?;
    let mut keys = detection.build_detection_key(network)?;
    keys.extend(pir.build_eval_key(network).map_err(|e| e.to_string())?);
    let chunks: Vec<OmrSessionKeyChunk> = keys
        .chunks(1024 * 1024)
        .map(|data| OmrSessionKeyChunk {
            data: data.to_vec(),
        })
        .collect();
    let handle = client
        .register_omr_session(futures::stream::iter(chunks))
        .await
        .map_err(|e| format!("RegisterOmrSession: {e}"))?
        .into_inner()
        .handle;
    pass(&format!("session registered ({} bytes)", keys.len()));

    let Some(window) = last_window(client).await? else {
        // Two blocks are never a window.
        let refused = client
            .get_omr_digest(OmrDigestRequest {
                handle,
                start_height: 0,
                end_height: 1,
            })
            .await;
        return match refused {
            Err(e) if e.code() == tonic::Code::FailedPrecondition => {
                pass("no published window on this chain: rounds skipped, other ranges refused");
                Ok(())
            }
            other => Err(format!("digest outside the windows: {other:?}")),
        };
    };
    let (start_height, end_height) = (window.start_height, window.end_height);
    let digest = client
        .get_omr_digest(OmrDigestRequest {
            handle: handle.clone(),
            start_height,
            end_height,
        })
        .await
        .map_err(|e| format!("GetOmrDigest: {e}"))?
        .into_inner();
    let heights = SlotHeights::from_bytes(&digest.slot_heights, start_height, end_height)
        .map_err(|e| e.to_string())?;
    if Some(heights.message_count() as u32) != window.messages {
        return Err("the digest and the published count disagree".into());
    }
    let matches = detection
        .decrypt_matching_slots(&digest.encrypted_digest, heights.message_count())
        .map_err(|e| format!("digest decrypt: {e}"))?;
    pass(&format!(
        "digest decrypts ({start_height}..={end_height}, msgs={}, matches={})",
        heights.message_count(),
        matches.len()
    ));

    let end_hash = hash32(&digest.window_end_hash)?;
    let layout =
        BucketLayout::new(heights.message_count(), &end_hash).map_err(|e| e.to_string())?;
    let mut shapes = Vec::new();
    for slots in [matches.as_slice(), &[]] {
        let schedule = Schedule::new(&layout, &heights, slots).map_err(|e| e.to_string())?;
        let request = pir
            .build_request(&layout, &schedule)
            .map_err(|e| e.to_string())?;
        let query_ciphertexts = request.ciphertexts().to_vec();
        let sent: Vec<usize> = query_ciphertexts.iter().map(Vec::len).collect();
        let answer = client
            .fetch_compact_pir(CompactPirRequest {
                handle: handle.clone(),
                start_height,
                end_height,
                expected_end_hash: end_hash.to_vec(),
                query_ciphertexts,
            })
            .await
            .map_err(|e| format!("FetchCompactPir: {e}"))?
            .into_inner()
            .bucket_ciphertexts;
        let received: Vec<usize> = answer.iter().map(Vec::len).collect();
        let messages = pir
            .decode_response(&layout, &heights, &request, &answer)
            .map_err(|e| format!("Round 2 decode: {e}"))?;
        if messages.len() != schedule.slots().len() {
            return Err("Round 2 returned another number of messages than asked for".into());
        }
        shapes.push((sent, received));
    }
    if shapes[0] != shapes[1] || shapes[0].1 != vec![PIR_RESPONSE_CIPHERTEXT_BYTES; PIR_BUCKETS] {
        return Err(format!("Round 2 shape: {shapes:?}"));
    }
    pass("Round 2 has a fixed shape (matches == none)");
    Ok(())
}

#[tokio::main]
async fn main() {
    let url = std::env::var("E2E_LWD_URL").unwrap_or_else(|_| "http://127.0.0.1:9067".into());
    let network: u8 = match std::env::var("E2E_NETWORK")
        .unwrap_or_else(|_| "testnet".into())
        .as_str()
    {
        "mainnet" => 0x00,
        _ => 0x01,
    };

    println!("=== UnifOMR matrix @ {url} (net={network:#04x}) ===");

    let mut client = match connect(&url).await {
        Ok(c) => c,
        Err(e) => {
            fail("connect", &e);
            std::process::exit(1);
        }
    };

    match client.get_omr_capabilities(Empty {}).await {
        Ok(resp) => {
            let caps = resp.into_inner();
            if caps.enabled && caps.scheme == UNIFOMR_SCHEME_NAME {
                pass(&format!("capabilities enabled scheme={}", caps.scheme));
            } else {
                fail(
                    "capabilities",
                    &format!("OMR disabled or scheme={}", caps.scheme),
                );
            }
        }
        Err(e) => fail("capabilities", &e.to_string()),
    }

    // Seeded keys keep matrix runs stable across machines.
    let bob_wallet = [0xB2u8; 32];
    let bob_pay_kp = Keypair::random(&mut Pcg32::new(0xB0B));
    let bob_pay = bob_pay_kp.public.to_bytes();
    let (_bob_sk, bob_clue_pk) = clue_keypair_for_address(&bob_wallet, network, &bob_pay).unwrap();
    let bob_clue_bytes = serialize_public_key(&bob_clue_pk);

    let registered = register(
        &mut client,
        &bob_pay_kp.secret,
        network,
        &bob_pay,
        &bob_clue_bytes,
    )
    .await;
    match registered {
        Err(e) => fail("register", &e),
        Ok(()) => match directory(&mut client, network).await {
            Err(e) => fail("directory", &e),
            Ok(entries) => {
                let label = "registered: listed with the recipient's signature";
                match check_registered(&entries, &bob_pay, &bob_clue_bytes, network) {
                    Ok(()) => pass(label),
                    Err(e) => fail(label, &e),
                }
                let other = Keypair::random(&mut Pcg32::new(0x4E17)).public.to_bytes();
                match find_directory_entry(&entries, &other) {
                    None => pass("unregistered: not listed"),
                    Some(_) => fail("unregistered", "an unregistered address is listed"),
                }
            }
        },
    }

    if let Err(e) = session_and_rounds(&mut client, &bob_wallet, network).await {
        fail("session and rounds", &e);
    }

    println!("=== matrix complete ===");
}
