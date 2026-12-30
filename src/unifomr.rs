/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

//! UnifOMR v4 for the server, its tools and tests: everything in
//! `blackhawk-unifomr`, and the ownership proofs that need DarkFi's curve.

pub use blackhawk_unifomr::*;

pub use crate::clue_ownership::{sign_clue_pk_ownership, verify_clue_pk_ownership};

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::hint::black_box;
    use std::sync::Arc;
    use std::time::Instant;

    /// Server limits that repeat a core constant, because they also exist in
    /// builds without the feature.
    #[test]
    fn server_limits_match_the_core() {
        assert_eq!(crate::server::MAX_OMR_CLUE_BYTES, UNIFOMR_MAX_CLUE_SIZE);
        assert_eq!(crate::server::MIN_PADDED_RANGE_SPAN, RANGE_BLOCKS);
        // Every stored metadata row must fit a Round-2 message.
        for stored in [
            crate::server::MAX_OMR_METADATA_ENC_BYTES,
            crate::cache::MAX_OMR_METADATA_ENC_BYTES,
        ] {
            assert_eq!(stored, MAX_PIR_METADATA_BYTES);
        }
        assert_eq!(crate::cache::PRUNE_ALIGNMENT, MAX_WINDOW_BLOCKS);
    }

    /// Timings and sizes for hosting (docs/readme-extended.md).
    #[test]
    #[ignore = "measurement run for docs/readme-extended.md"]
    fn measure_hosting_timings() {
        fn ms<T>(name: &str, runs: u32, mut f: impl FnMut() -> T) -> T {
            let mut out = f();
            let started = Instant::now();
            for _ in 0..runs {
                out = black_box(f());
            }
            let each = started.elapsed().as_secs_f64() * 1e3 / f64::from(runs);
            println!("MEASURE_{name}_MS={each:.2}");
            out
        }
        let wallet = [0x42u8; 32];
        let client = UnifOmrClient::from_wallet(&wallet, 1).unwrap();
        let pir = CompactPirClient::from_wallet(&wallet, 1, &[1; 32]).unwrap();
        let det_key = ms("BUILD_DETECTION_KEY", 3, || {
            client.build_detection_key(1).unwrap()
        });
        let eval_key = ms("BUILD_EVAL_KEY", 5, || pir.build_eval_key(1).unwrap());
        let detector = UnifOmrDetector::new(1).unwrap();
        let (_, parsed) = ms("PARSE_DETECTION_KEY", 5, || {
            parse_detection_key(&det_key, &detector.params).unwrap()
        });
        let eval = ms("PARSE_EVAL_KEY", 5, || {
            CompactPirEvalKey::from_bytes(&eval_key).unwrap()
        });
        println!(
            "MEASURE_SESSION_WIRE_BYTES={}\nMEASURE_SESSION_RAM_BYTES={}",
            det_key.len() + eval_key.len(),
            parsed.approx_bytes() + eval.approx_bytes()
        );

        let (_, pk) = clue_keypair_from_wallet(&wallet, 1).unwrap();
        let clue = pk.encrypt_zeros(&mut StdRng::seed_from_u64(0x1234));
        for n in [4096usize, MAX_OMR_MESSAGES] {
            let clues = vec![clue.clone(); n];
            let prepared = ms(&format!("PREPARE_{n}"), 1, || {
                detector.prepare_window(&clues).unwrap()
            });
            println!("MEASURE_PREPARED_{n}_BYTES={}", prepared.approx_bytes());
            let digest = ms(&format!("DIGEST_{n}"), 5, || {
                detector.evaluate_prepared(&parsed, &prepared).unwrap()
            });
            println!("MEASURE_DIGEST_{n}_BYTES={}", digest.len());

            let messages: Vec<Vec<u8>> = (0..n as u32)
                .map(|i| {
                    let mut coin = [0; 32];
                    coin[..4].copy_from_slice(&i.to_le_bytes());
                    PirMessage {
                        height: 1,
                        block_hash: [9; 32],
                        prev_hash: [8; 32],
                        tx_hash: [7; 32],
                        output_index: 0,
                        func_code: 3,
                        coin,
                        encrypted_note: vec![0xFF; 505],
                        omr_metadata_enc: vec![0xFF; 64],
                    }
                    .encode()
                    .unwrap()
                })
                .collect();
            let db = CompactPirDatabase::new(Arc::new(messages), &[9; 32]).unwrap();
            println!("MEASURE_DATABASE_{n}_BYTES={}", db.approx_bytes());
            let heights = SlotHeights::from_slots(1, 1, &vec![1; n]).unwrap();
            let schedule = Schedule::new(db.layout(), &heights, &[]).unwrap();
            let request = pir.build_request(db.layout(), &schedule).unwrap();
            let query = CompactPirQuery::parse(request.ciphertexts()).unwrap();
            let answer = ms(&format!("ANSWER_{n}"), 5, || {
                db.answer(&eval, &query).unwrap()
            });
            println!(
                "MEASURE_REQUEST_{n}_BYTES={}\nMEASURE_RESPONSE_{n}_BYTES={}",
                request.ciphertexts().iter().map(Vec::len).sum::<usize>(),
                answer.iter().map(Vec::len).sum::<usize>()
            );
        }
    }
}
