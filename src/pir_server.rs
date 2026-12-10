/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * Batch PIR over BFV for UnifOMR Round 2 (ePrint 2026/910): fixed-shape
 * retrieval of the digest window's messages (see blackhawk-unifomr pir_message).
 * Re-exports shared primitives from `blackhawk-unifomr::batch_pir` and adds
 * O(1)-per-height `payload_limb` extraction for server PIR windows.
 */

#![cfg(feature = "unifomr")]

pub use blackhawk_unifomr::batch_pir::{
    BatchPirClient, BatchPirServer, MAX_PIR_LIMBS, MAX_PIR_PAYLOAD_BYTES, PIR_LIMB_BYTES,
    UNIFOMR_PIR_DOMAIN, assemble_payloads, bytes_to_limbs, decode_length_prefixed_limbs,
    derive_pir_seed, limbs_to_bytes, pir_payload_limb_count, sealpir_stripe_count,
};

fn chunk_to_limb(chunk: &[u8]) -> u64 {
    let mut buf = [0u8; PIR_LIMB_BYTES];
    buf[..chunk.len()].copy_from_slice(chunk);
    u16::from_le_bytes(buf) as u64
}

/// Limb `limb_index` of `bytes_to_limbs(data)` without materializing all limbs.
///
/// Oversized payloads report a length of `MAX_PIR_PAYLOAD_BYTES + 1` so limb 0
/// stays below `t` (clients reject any length above the cap identically).
pub fn payload_limb(data: &[u8], limb_index: usize) -> u64 {
    if limb_index == 0 {
        return data.len().min(MAX_PIR_PAYLOAD_BYTES + 1) as u64;
    }
    let off = (limb_index - 1).saturating_mul(PIR_LIMB_BYTES);
    match data.get(off..) {
        Some(rest) if !rest.is_empty() => chunk_to_limb(&rest[..rest.len().min(PIR_LIMB_BYTES)]),
        _ => 0,
    }
}

/// Build one PIR db column: limb `limb_index` of each height's payload (0 if missing/short).
pub fn limb_column(payloads: &[Vec<u8>], limb_index: usize) -> Vec<u64> {
    payloads
        .iter()
        .map(|p| payload_limb(p, limb_index))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_caps_match_blackhawk() {
        assert_eq!(
            crate::server::MAX_PIR_STRIPES,
            blackhawk_unifomr::MAX_PIR_STRIPES
        );
        // Every stored metadata row must fit a Round-2 PIR entry.
        assert_eq!(
            crate::server::MAX_OMR_METADATA_ENC_BYTES,
            blackhawk_unifomr::MAX_PIR_METADATA_BYTES
        );
        assert_eq!(
            crate::cache::MAX_OMR_METADATA_ENC_BYTES,
            blackhawk_unifomr::MAX_PIR_METADATA_BYTES
        );
        assert_eq!(blackhawk_unifomr::PIR_MESSAGE_LIMBS, 568);
    }
    use fhe::bfv::Ciphertext;
    use fhe_traits::{DeserializeParametrized, Serialize};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn test_batch_pir_single_select() {
        let client = BatchPirClient::from_seed([9u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let mut db = vec![0u64; 100];
        for (i, slot) in db.iter_mut().enumerate() {
            *slot = 1000 + i as u64;
        }
        let qs = client.generate_sealpir_queries(&[42], 100).unwrap();
        assert_eq!(qs.len(), 1);
        let resp = server.evaluate_sealpir_stripes(&qs, &db, 100).unwrap();
        let slots = client.decrypt_sealpir_stripes(&resp, 100).unwrap();
        assert_eq!(slots[42], 1042);
        assert_eq!(slots[0], 0);
    }

    #[test]
    fn test_sealpir_cross_stripe() {
        let client = BatchPirClient::from_seed([3u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let degree = client.params.degree();
        let window = degree + 50;
        let mut db = vec![0u64; window];
        for (i, slot) in db.iter_mut().enumerate() {
            *slot = 7_000 + i as u64;
        }
        let target = degree + 17;
        let qs = client.generate_sealpir_queries(&[target], window).unwrap();
        assert_eq!(qs.len(), 2);
        let resp = server.evaluate_sealpir_stripes(&qs, &db, window).unwrap();
        let slots = client.decrypt_sealpir_stripes(&resp, window).unwrap();
        assert_eq!(slots[target], 7_000 + target as u64);
        assert_eq!(slots[0], 0);
    }

    #[test]
    fn test_limb_roundtrip() {
        let data = b"hello compact block payload";
        let limbs = bytes_to_limbs(data);
        assert_eq!(limbs[0], data.len() as u64);
        let back = decode_length_prefixed_limbs(&limbs);
        assert_eq!(back, data);
    }

    #[test]
    fn test_limb_roundtrip_trailing_zeros() {
        let mut data = b"compact".to_vec();
        data.extend_from_slice(&[0u8; 5]);
        let limbs = bytes_to_limbs(&data);
        let cols: Vec<Vec<u64>> = (0..limbs.len()).map(|i| vec![limbs[i]]).collect();
        let got = assemble_payloads(&[0], &cols);
        assert_eq!(got[0], data);
    }

    #[test]
    fn test_limb_format_constants() {
        assert_eq!(MAX_PIR_LIMBS, blackhawk_unifomr::PIR_MESSAGE_LIMBS);
        assert_eq!(pir_payload_limb_count(0), None);
        assert_eq!(pir_payload_limb_count(1), Some(2));
        assert_eq!(pir_payload_limb_count(3), Some(3));
        assert_eq!(
            pir_payload_limb_count(MAX_PIR_PAYLOAD_BYTES as u64),
            Some(MAX_PIR_LIMBS)
        );
        assert_eq!(
            pir_payload_limb_count(MAX_PIR_PAYLOAD_BYTES as u64 + 1),
            None
        );
        assert_eq!(bytes_to_limbs(&[0x34, 0x12, 0xFF]), vec![3, 0x1234, 0x00FF]);
    }

    #[test]
    fn test_limbs_below_plaintext_modulus() {
        use rand::RngCore;
        let t = crate::unifomr::pir_bfv_params().unwrap().plaintext();
        let mut data = vec![0u8; MAX_PIR_PAYLOAD_BYTES + 128];
        StdRng::seed_from_u64(0x8C1B).fill_bytes(&mut data);
        data[..64].fill(0xFF);
        let limbs = bytes_to_limbs(&data);
        assert_eq!(limbs.len(), 1 + data.len().div_ceil(PIR_LIMB_BYTES));
        for (i, &limb) in limbs.iter().enumerate() {
            assert!(limb < t, "limb {i} = {limb} >= t = {t}");
        }
        assert_eq!(payload_limb(&data, 0), MAX_PIR_PAYLOAD_BYTES as u64 + 1);
        assert_eq!(payload_limb(&data, 1), limbs[1]);

        let payloads = vec![
            data[..MAX_PIR_PAYLOAD_BYTES].to_vec(),
            data[..1001].to_vec(),
            Vec::new(),
        ];
        let expected: Vec<Vec<u64>> = payloads.iter().map(|p| bytes_to_limbs(p)).collect();
        for i in [0usize, 1, 500, 1024, MAX_PIR_LIMBS - 1, MAX_PIR_LIMBS] {
            let col = limb_column(&payloads, i);
            for (p, exp) in expected.iter().enumerate() {
                assert_eq!(
                    col[p],
                    exp.get(i).copied().unwrap_or(0),
                    "payload {p} limb {i}"
                );
            }
            assert!(col.iter().all(|&v| v < t));
        }
        let big = vec![0xFFu8; 2 * 1_032_193];
        assert_eq!(payload_limb(&big, 0), MAX_PIR_PAYLOAD_BYTES as u64 + 1);
    }

    /// Server-side columns (`limb_column`) carry PIR entries that the
    /// shared client decodes, for any selection, in the fixed limb count.
    #[test]
    fn test_pir_message_window_roundtrip() {
        use blackhawk_unifomr::PirMessage;
        let entry = |i: u32| PirMessage {
            height: 100 + i / 2,
            block_hash: [i as u8; 32],
            prev_hash: [0xFF; 32],
            tx_hash: [0xEE; 32],
            output_index: i % 2,
            func_code: 3,
            coin: [0x11; 32],
            encrypted_note: vec![0xFF; 505],
            omr_metadata_enc: vec![0xFF; 64],
        };
        let window: Vec<PirMessage> = (0..6).map(entry).collect();
        let payloads: Vec<Vec<u8>> = window.iter().map(|m| m.encode().unwrap()).collect();
        let client = BatchPirClient::from_seed([0x5Cu8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let selected = [1usize, 4];
        let queries = client.message_queries(&selected, window.len()).unwrap();
        let parsed = server.parse_queries(&queries).unwrap();
        let columns: Vec<Vec<u64>> = (0..MAX_PIR_LIMBS)
            .map(|limb| limb_column(&payloads, limb))
            .collect();
        let responses = server
            .evaluate_messages(&parsed, &columns, window.len())
            .unwrap();
        let got = client
            .decode_messages(&responses, &selected, window.len())
            .unwrap();
        assert_eq!(got, vec![window[1].clone(), window[4].clone()]);
    }

    #[test]
    fn test_pir_rejects_non_fresh_query() {
        let client = BatchPirClient::from_seed([0x71u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let q = client.generate_sealpir_queries(&[0], 4).unwrap();
        assert!(server.parse_queries(&q).is_ok());

        let mut ct = Ciphertext::from_bytes(&q[0], &client.params).unwrap();
        let squared = &ct * &ct;
        assert_eq!(squared.len(), 3);
        assert!(server.parse_queries(&[squared.to_bytes()]).is_err());

        ct.switch_to_level(1).unwrap();
        let err = server.parse_queries(&[ct.to_bytes()]).unwrap_err();
        assert!(err.contains("level"), "{err}");
    }
}
