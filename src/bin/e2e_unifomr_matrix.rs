//! Live UnifOMR registration matrix against a running lightwalletd.
//!
//! Cases (verification checklist):
//! - registered → its directory bucket holds the recipient-signed clue PK,
//!   which verifies against the payment key and builds a UnifOMR clue
//! - unregistered → absent from its bucket (the sender sends without a clue)
//! - pooled digest decrypts for the registered wallet's detection key
//! - Round-2 PIR has the same request/response shape for a match and for an
//!   empty selection
//!
//! Usage:
//!   E2E_LWD_URL=http://127.0.0.1:9067 cargo run --release --features unifomr --bin e2e_unifomr_matrix
//!
//! Prints `MATRIX_PASS:…` / `MATRIX_FAIL:…` lines for the wrapper script.

use darkfi::util::pcg::Pcg32;
use darkfi_lightwalletd::proto::dark_fi_light_wallet_client::DarkFiLightWalletClient;
use darkfi_lightwalletd::proto::{
    ClueKeyBucketRequest, ClueKeyEntry, CluePublicKeyRegistration, DetectionKeyChunk, Empty,
    PirMessagesRequest, PoolDigestRequest,
};
use darkfi_lightwalletd::unifomr::{
    BatchPirClient, CLUE_KEY_VERSION, PIR_MESSAGE_LIMBS, SCHEME_UNIFOMR, UnifOmrClient,
    build_omr_clue_from_pk, clue_key_bucket, clue_keypair_for_address, deserialize_public_key,
    serialize_public_key, sign_clue_pk_ownership, unpack_slot_heights, verify_clue_pk_ownership,
};
use darkfi_sdk::crypto::Keypair;
use futures::StreamExt;

type Client = DarkFiLightWalletClient<tonic::transport::Channel>;

fn pass(name: &str) {
    println!("MATRIX_PASS:{name}");
}

fn fail(name: &str, detail: &str) {
    eprintln!("  detail: {detail}");
    println!("MATRIX_FAIL:{name}");
}

async fn connect(url: &str) -> Result<Client, String> {
    // UnifOMR detection keys are ~30 MiB on the wire; raise tonic defaults (4 MiB).
    const MAX_MSG: usize = 160 * 1024 * 1024;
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

/// The recipient's entry from its directory bucket, if registered.
async fn lookup(client: &mut Client, pay: &[u8; 32]) -> Result<Option<ClueKeyEntry>, String> {
    let resp = client
        .get_clue_key_bucket(ClueKeyBucketRequest {
            bucket: clue_key_bucket(pay),
        })
        .await
        .map_err(|e| format!("GetClueKeyBucket: {e}"))?
        .into_inner();
    Ok(resp
        .entries
        .into_iter()
        .find(|e| e.payment_pubkey.as_slice() == pay.as_slice()))
}

fn expect_registered(entry: Option<ClueKeyEntry>, pay: &[u8; 32], expected: &[u8], network: u8) {
    let label = "registered: bucket entry signed by the recipient";
    let Some(entry) = entry else {
        fail(label, "registered key missing from its bucket");
        return;
    };
    if entry.clue_public_key != expected {
        fail(label, "bucket returned a different clue key");
        return;
    }
    if let Err(e) = verify_clue_pk_ownership(
        network,
        entry.key_version,
        pay,
        &entry.clue_public_key,
        &entry.ownership_proof,
    ) {
        fail(label, &format!("ownership proof: {e}"));
        return;
    }
    match deserialize_public_key(&entry.clue_public_key) {
        Ok(pk) if build_omr_clue_from_pk(&pk).get(1) == Some(&SCHEME_UNIFOMR) => pass(label),
        Ok(_) => fail(label, "built clue has the wrong scheme"),
        Err(e) => fail(label, &format!("deserialize clue pk: {e}")),
    }
}

async fn digest_and_pir(client: &mut Client, wallet: &[u8; 32], network: u8) {
    let crypto = match UnifOmrClient::from_wallet(wallet, network) {
        Ok(c) => c,
        Err(e) => return fail("UnifOmrClient", &e),
    };
    let det_key = match crypto.build_detection_key(network) {
        Ok(k) => k,
        Err(e) => return fail("build_detection_key", &e),
    };
    let chunks: Vec<DetectionKeyChunk> = det_key
        .chunks(1024 * 1024)
        .enumerate()
        .map(|(i, data)| DetectionKeyChunk {
            num_keys: if i == 0 { 1 } else { 0 },
            data: data.to_vec(),
            key_done: (i + 1) * 1024 * 1024 >= det_key.len(),
        })
        .collect();
    let handle = match client
        .register_detection_key(futures::stream::iter(chunks))
        .await
    {
        Ok(r) => r.into_inner().handle,
        Err(e) => return fail("RegisterDetectionKey", &e.to_string()),
    };
    let tip = client
        .get_light_info(Empty {})
        .await
        .map(|r| r.into_inner().block_height)
        .unwrap_or(0);
    let start = (tip / 1024) * 1024;
    let digest = match client
        .get_unif_omr_digest_from_pool(PoolDigestRequest {
            handle,
            start_height: start,
            end_height: tip,
        })
        .await
    {
        Ok(r) => r.into_inner(),
        Err(e) => return fail("GetUnifOmrDigestFromPool", &e.to_string()),
    };
    let slot_heights = match unpack_slot_heights(&digest.slot_heights) {
        Ok(h) => h,
        Err(e) => return fail("digest slot_heights", &e),
    };
    let selected = match crypto.decrypt_matching_slots(&digest.encrypted_digest, slot_heights.len())
    {
        Ok(s) => s,
        Err(e) => return fail("digest decrypt", &e.to_string()),
    };
    pass(&format!(
        "pooled digest decrypts ({start}..={tip}, msgs={}, matches={})",
        slot_heights.len(),
        selected.len()
    ));
    if slot_heights.is_empty() {
        pass("PIR skipped: window has no clue-carrying outputs");
        return;
    }
    if digest.window_end_hash.len() != 32 {
        return fail(
            "digest window_end_hash",
            &format!("{} bytes, expected 32", digest.window_end_hash.len()),
        );
    }
    let pir = match BatchPirClient::from_wallet(wallet, network) {
        Ok(p) => p,
        Err(e) => return fail("BatchPirClient", &e),
    };
    let mut shapes = Vec::new();
    for selection in [selected, Vec::new()] {
        let queries = match pir.message_queries(&selection, slot_heights.len()) {
            Ok(q) => q,
            Err(e) => return fail("PIR queries", &e.to_string()),
        };
        let query_shape: Vec<usize> = queries.iter().map(Vec::len).collect();
        let mut stream = match client
            .fetch_pir_messages(PirMessagesRequest {
                start_height: start,
                end_height: tip,
                query_ciphertexts: queries,
                expected_end_hash: digest.window_end_hash.clone(),
            })
            .await
        {
            Ok(s) => s.into_inner(),
            Err(e) => return fail("FetchPirMessages", &e.to_string()),
        };
        let mut limbs = 0usize;
        while let Some(chunk) = stream.next().await {
            if let Err(e) = chunk {
                return fail("FetchPirMessages stream", &e.to_string());
            }
            limbs += 1;
        }
        shapes.push((query_shape, limbs));
    }
    if shapes[0] == shapes[1] && shapes[0].1 == PIR_MESSAGE_LIMBS {
        pass(&format!(
            "PIR fixed shape ({PIR_MESSAGE_LIMBS} limbs, match == no match)"
        ));
    } else {
        fail("PIR fixed shape", &format!("{shapes:?}"));
    }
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

    println!("=== UnifOMR registration matrix @ {url} (net={network:#04x}) ===");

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
            if caps.enabled && caps.scheme == darkfi_lightwalletd::unifomr::UNIFOMR_SCHEME_NAME {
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

    match register(
        &mut client,
        &bob_pay_kp.secret,
        network,
        &bob_pay,
        &bob_clue_bytes,
    )
    .await
    {
        Err(e) => fail("register", &e),
        Ok(()) => match lookup(&mut client, &bob_pay).await {
            Ok(entry) => expect_registered(entry, &bob_pay, &bob_clue_bytes, network),
            Err(e) => fail("registered:lookup", &e),
        },
    }

    let neither_pay = Keypair::random(&mut Pcg32::new(0x4E17)).public.to_bytes();
    match lookup(&mut client, &neither_pay).await {
        Ok(None) => pass("unregistered: absent from its bucket"),
        Ok(Some(_)) => fail("unregistered", "an unregistered key appeared in its bucket"),
        Err(e) => fail("unregistered:lookup", &e),
    }

    digest_and_pir(&mut client, &bob_wallet, network).await;

    println!("=== matrix complete ===");
}
