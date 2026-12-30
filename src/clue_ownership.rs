/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

//! Ownership proofs of the clue-key directory.
//!
//! The recipient signs its clue public key with its payment key. The server
//! checks the proof at registration and hands it out with the key; a sender
//! checks it again on the entry it uses. The signed bytes are defined by
//! `blackhawk_unifomr::clue_pk_ownership_message`.

use blackhawk_unifomr::clue_pk_ownership_message;
use darkfi_sdk::crypto::{
    PublicKey, SecretKey,
    schnorr::{SchnorrPublic, SchnorrSecret, Signature},
};

/// Sign a clue public key for `RegisterCluePublicKey`.
pub fn sign_clue_pk_ownership(
    payment_sk: &SecretKey,
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8; 32],
    clue_public_key: &[u8],
) -> Vec<u8> {
    let msg = clue_pk_ownership_message(network, key_version, payment_pubkey, clue_public_key);
    darkfi_serial::serialize(&payment_sk.sign(&msg))
}

/// Verify an ownership proof against a 32-byte payment public key.
pub fn verify_clue_pk_ownership(
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8; 32],
    clue_public_key: &[u8],
    ownership_proof: &[u8],
) -> Result<(), String> {
    if key_version == 0 {
        return Err("clue key_version 0 is rejected".into());
    }
    let pk = PublicKey::from_bytes(*payment_pubkey)
        .map_err(|e| format!("invalid payment pubkey: {e}"))?;
    let sig: Signature = darkfi_serial::deserialize(ownership_proof)
        .map_err(|e| format!("invalid ownership proof encoding: {e}"))?;
    let msg = clue_pk_ownership_message(network, key_version, payment_pubkey, clue_public_key);
    if !pk.verify(&msg, &sig) {
        return Err("clue public key ownership proof verification failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackhawk_unifomr::OWNERSHIP_PROOF_LEN;
    use darkfi::util::pcg::Pcg32;
    use darkfi_sdk::crypto::Keypair;

    #[test]
    fn ownership_proof_binds_key_network_and_version() {
        let kp = Keypair::random(&mut Pcg32::new(0xC1));
        let pay = PublicKey::from_secret(kp.secret).to_bytes();
        let clue = vec![0x22u8; 64];
        let proof = sign_clue_pk_ownership(&kp.secret, 0x01, 1, &pay, &clue);
        assert_eq!(proof.len(), OWNERSHIP_PROOF_LEN);
        verify_clue_pk_ownership(0x01, 1, &pay, &clue, &proof).expect("valid proof");
        // A substituted key, another network or version, or another payment key fail.
        assert!(verify_clue_pk_ownership(0x01, 1, &pay, &[0x23u8; 64], &proof).is_err());
        assert!(verify_clue_pk_ownership(0x00, 1, &pay, &clue, &proof).is_err());
        assert!(verify_clue_pk_ownership(0x01, 2, &pay, &clue, &proof).is_err());
        assert!(verify_clue_pk_ownership(0x01, 0, &pay, &clue, &proof).is_err());
        let other = Keypair::random(&mut Pcg32::new(0xC2));
        let other_pay = PublicKey::from_secret(other.secret).to_bytes();
        assert!(verify_clue_pk_ownership(0x01, 1, &other_pay, &clue, &proof).is_err());
    }
}
