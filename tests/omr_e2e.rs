/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! UnifOMR clue validation. Both rounds are tested in `server::omr`.
//!
//! Full gRPC matrix lives in `e2e_unifomr_matrix`.

#![cfg(feature = "unifomr")]

use darkfi_lightwalletd::unifomr::{
    clue_keypair_from_wallet, serialize_clue, validate_unifomr_clue,
};
use rand::rng;

#[test]
fn validate_unifomr_clue_rejects_empty_and_old_versions() {
    assert!(validate_unifomr_clue(&[]).is_err());
    let (_, pk) = clue_keypair_from_wallet(&[0x11; 32], 0x01).expect("keypair");
    let mut clue = serialize_clue(&pk.encrypt_zeros(&mut rng()));
    validate_unifomr_clue(&clue).expect("valid UnifOMR clue must pass");
    // Version and scheme bytes of UnifOMR v2.
    clue[..2].copy_from_slice(&[0x03, 0x05]);
    assert!(validate_unifomr_clue(&clue).is_err());
}
