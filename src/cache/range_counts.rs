/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

//! Stored message counts of closed 1,024-block ranges (see `server::omr`).
//!
//! A row names the hash of the range's last block. After a reorg the hash no
//! longer matches and the range is counted again.

use blackhawk_unifomr::{MAX_OMR_MESSAGES, RANGE_BLOCKS, RangeCount};

use super::*;

/// `range u32 BE` → [`encode`].
pub(super) const RANGE_COUNTS_TREE: &str = "lightwalletd_unifomr_v4_range_counts";

/// `end_hash || total u32 LE`, then a `u32 LE` per block when the range must
/// be split.
fn encode(end_hash: &[u8; 32], count: &RangeCount) -> Vec<u8> {
    let mut row = end_hash.to_vec();
    row.extend_from_slice(&count.total.to_le_bytes());
    for n in count.blocks.iter().flatten() {
        row.extend_from_slice(&n.to_le_bytes());
    }
    row
}

fn decode(row: &[u8], end_hash: &[u8; 32]) -> Option<RangeCount> {
    let row = row.strip_prefix(end_hash.as_slice())?;
    let (total, blocks) = row.split_first_chunk::<4>()?;
    let total = u32::from_le_bytes(*total);
    let (blocks, rest) = blocks.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let blocks: Vec<u32> = blocks.iter().map(|c| u32::from_le_bytes(*c)).collect();
    let expected = if total as usize > MAX_OMR_MESSAGES {
        RANGE_BLOCKS as usize
    } else {
        0
    };
    (blocks.len() == expected).then(|| RangeCount {
        total,
        blocks: (expected > 0).then_some(blocks),
    })
}

impl Cache {
    /// The stored count of a range whose last block has `end_hash`.
    pub(crate) fn omr_range_count(
        &self,
        range: u32,
        end_hash: &[u8; 32],
    ) -> Result<Option<RangeCount>> {
        Ok(self
            .omr_range_counts
            .get(range.to_be_bytes())?
            .and_then(|row| decode(&row, end_hash)))
    }

    pub(crate) fn store_omr_range_count(
        &self,
        range: u32,
        end_hash: &[u8; 32],
        count: &RangeCount,
    ) -> Result<()> {
        self.omr_range_counts
            .insert(range.to_be_bytes(), encode(end_hash, count))?;
        Ok(())
    }

    /// Drop the count of the range that contains `height`.
    pub(super) fn forget_omr_range_count(&self, height: u32) -> Result<()> {
        self.omr_range_counts
            .remove((height / RANGE_BLOCKS).to_be_bytes())?;
        Ok(())
    }
}

#[cfg(fuzzing)]
impl Cache {
    /// A row that decodes is one that this code writes.
    pub(crate) fn check_stored_rows(&self, key: &[u8; 32], row: &[u8]) {
        let _ = super::directory::decode_row(key, row);
        if let Some(count) = decode(row, key) {
            assert_eq!(encode(key, &count), row);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_belong_to_one_chain() {
        let hash = [7; 32];
        let plain = RangeCount::from(12);
        let split = RangeCount {
            total: 40 * RANGE_BLOCKS,
            blocks: Some(vec![40; RANGE_BLOCKS as usize]),
        };
        for count in [plain, split] {
            let row = encode(&hash, &count);
            assert_eq!(decode(&row, &hash), Some(count));
            assert_eq!(decode(&row, &[8; 32]), None);
            assert_eq!(decode(&row[..row.len() - 4], &hash), None);
            assert_eq!(decode(&[&row[..], &[0]].concat(), &hash), None);
        }
    }
}
