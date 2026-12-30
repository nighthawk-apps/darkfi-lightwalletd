/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

//! Entry points of the fuzz targets in `fuzz/`. Only in builds with
//! `--cfg fuzzing`. Each one panics when a property does not hold.

use blackhawk_unifomr::{DirectoryEntry, RangeCount};
use prost::Message;

use crate::bounded_codec::decode_bounded;
use crate::cache::Cache;
use crate::proto;
use crate::server;

/// An accepted request encodes to no more than the wire that carried it plus
/// what default values can hide, and passes the same check again.
fn decode<U: Message + Default + PartialEq + 'static>(wire: &[u8]) -> Option<U> {
    let message = decode_bounded::<U>(wire).ok()?;
    let again = decode_bounded::<U>(&message.encode_to_vec()).expect("accepted before");
    assert!(again == message);
    Some(message)
}

/// First byte: request type. Rest: its bytes on the wire.
pub fn request(data: &[u8]) {
    let Some((kind, wire)) = data.split_first() else {
        return;
    };
    match kind % 10 {
        0 => drop(decode::<proto::BlockRange>(wire)),
        1 => {
            if let Some(m) = decode::<proto::HeightList>(wire) {
                assert!(m.heights.len() <= server::MAX_SPARSE_HEIGHTS);
            }
        }
        2 => {
            if let Some(m) = decode::<proto::RawTransaction>(wire) {
                assert!(m.omr_clue.len() <= server::MAX_OMR_CLUE_BYTES);
                assert!(m.omr_metadata_enc.len() <= server::MAX_OMR_METADATA_ENC_BYTES);
                assert!(m.extra_omr_clues.len() <= server::MAX_EXTRA_OMR_CLUES);
            }
        }
        3 => {
            if let Some(m) = decode::<proto::CompactPirRequest>(wire) {
                assert!(m.query_ciphertexts.len() <= server::MAX_OMR_QUERY_CIPHERTEXTS);
                assert!(m.handle.len() <= 32 && m.expected_end_hash.len() <= 32);
            }
        }
        4 => drop(decode::<proto::OmrDigestRequest>(wire)),
        5 => drop(decode::<proto::OmrRangeCountsRequest>(wire)),
        6 => drop(decode::<proto::OmrSessionKeyChunk>(wire)),
        7 => drop(decode::<proto::CluePublicKeyRegistration>(wire)),
        8 => drop(decode::<proto::ContractId>(wire)),
        _ => drop(decode::<proto::TxHash>(wire)),
    }
}

fn split<const N: usize>(data: &mut &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let n = data.len().min(N);
    out[..n].copy_from_slice(&data[..n]);
    *data = &data[n..];
    out
}

/// A registration as it comes from a wallet, and a row as it lies on disk.
pub fn clue_directory(cache: &Cache, mut data: &[u8]) {
    let [network, version] = split(&mut data);
    let payment_pubkey = split::<32>(&mut data);
    let (proof, key) = data.split_at(data.len().min(64));
    let verified = crate::clue_ownership::verify_clue_pk_ownership(
        network,
        version.into(),
        &payment_pubkey,
        key,
        proof,
    );
    assert!(verified.is_err(), "nobody signed this");

    cache.check_stored_rows(&payment_pubkey, data);
    let _ = cache.store_clue_key(
        &DirectoryEntry {
            payment_pubkey,
            key_version: version.into(),
            clue_public_key: key.to_vec(),
            ownership_proof: proof.to_vec(),
        },
        || true,
    );
}

/// Chunks of a session upload: each starts with its length (u16 LE).
pub fn session_upload(mut data: &[u8]) {
    let mut chunks = Vec::new();
    while !data.is_empty() {
        let len = usize::from(u16::from_le_bytes(split(&mut data))).min(data.len());
        let (chunk, rest) = data.split_at(len);
        chunks.push(chunk.to_vec());
        data = rest;
    }
    server::omr::fuzz_session_upload(chunks);
}

/// Published counts of one group of ranges, and heights that a wallet asks for.
pub fn window(mut data: &[u8]) {
    let start = u32::from_le_bytes(split(&mut data));
    let end = u32::from_le_bytes(split(&mut data));
    let counts: Vec<RangeCount> = (0..4)
        .map(|_| {
            let total = u32::from(u16::from_le_bytes(split(&mut data)));
            let [first] = split::<1>(&mut data);
            let mut blocks = vec![total / 1024; 1024];
            blocks[usize::from(first)] += total % 1024;
            RangeCount {
                total,
                blocks: blackhawk_unifomr::needs_block_counts(total).then_some(blocks),
            }
        })
        .collect();
    server::omr::fuzz_window(&counts, start, end);
}

/// Block ranges and proxy headers.
pub fn range_and_forwarded(mut data: &[u8]) {
    let [start, end, tip] = [(); 3].map(|()| u32::from_le_bytes(split(&mut data)));
    server::fuzz_padded_range(start, end, tip);
    let text = String::from_utf8_lossy(data);
    let (trusted, headers) = text.split_once('\n').unwrap_or(("127.0.0.1", &text));
    server::fuzz_forwarded(headers, trusted);
}
