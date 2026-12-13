/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * Clue-PK ownership proofs for RegisterCluePublicKey (Schnorr over payment SK).
 *
 * The signed message binds the network byte and a client-chosen monotonic
 * `key_version`, so proofs cannot be replayed across networks and a
 * lower version cannot overwrite a newer registration. Wallets send 1.
 *
 * The same proof is returned by GetClueKeyBucket, and senders verify it
 * against the recipient's payment key: the server stores the binding but
 * cannot forge or substitute it.
 */

/// Domain-separated message prefix for clue-PK ownership proofs.
pub const CLUE_PK_OWNERSHIP_DOMAIN: &[u8] = b"DarkFi-UnifOMR-CluePK";

/// Directory bucket width; matches `blackhawk_unifomr::CLUE_BUCKET_BITS`.
pub const CLUE_BUCKET_BITS: u32 = 8;

/// Number of directory buckets.
pub const CLUE_BUCKET_COUNT: u32 = 1 << CLUE_BUCKET_BITS;

/// Most registrations one bucket holds. Payment keys are free to generate,
/// so this bounds how large any one GetClueKeyBucket response can be made.
pub const MAX_CLUE_BUCKET_ENTRIES: usize = 1024;

/// Directory bucket of a payment public key; matches
/// `blackhawk_unifomr::clue_key_bucket` (kept here because the clue cache and
/// `GetClueKeyBucket` also build without the `unifomr` feature).
pub fn clue_key_bucket(payment_pubkey: &[u8; 32]) -> u32 {
    let mut h = blake3::Hasher::new();
    h.update(b"DarkFi-UnifOMR-ClueBucket-v1");
    h.update(payment_pubkey);
    let digest = h.finalize();
    u32::from_be_bytes(digest.as_bytes()[..4].try_into().expect("4 bytes"))
        >> (32 - CLUE_BUCKET_BITS)
}

/// Build the signed message for RegisterCluePublicKey ownership proofs.
///
/// `domain || network || key_version (u64 LE) || payment_pubkey || clue_public_key`
pub fn clue_pk_ownership_message(
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8],
    clue_public_key: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        CLUE_PK_OWNERSHIP_DOMAIN.len() + 9 + payment_pubkey.len() + clue_public_key.len(),
    );
    msg.extend_from_slice(CLUE_PK_OWNERSHIP_DOMAIN);
    msg.push(network);
    msg.extend_from_slice(&key_version.to_le_bytes());
    msg.extend_from_slice(payment_pubkey);
    msg.extend_from_slice(clue_public_key);
    msg
}

/// Sign `RegisterCluePublicKey` with the payment [`darkfi_sdk::crypto::SecretKey`].
pub fn sign_clue_pk_ownership(
    payment_sk: &darkfi_sdk::crypto::SecretKey,
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8; 32],
    clue_public_key: &[u8],
) -> Vec<u8> {
    use darkfi_sdk::crypto::schnorr::SchnorrSecret;
    use darkfi_serial::serialize;
    let msg = clue_pk_ownership_message(network, key_version, payment_pubkey, clue_public_key);
    let sig = payment_sk.sign(&msg);
    serialize(&sig)
}

/// Verify a clue-PK ownership proof against a 32-byte payment public key.
///
/// The server runs this at registration; a sender runs it on every
/// GetClueKeyBucket entry it uses.
pub fn verify_clue_pk_ownership(
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8; 32],
    clue_public_key: &[u8],
    ownership_proof: &[u8],
) -> Result<(), String> {
    use darkfi_sdk::crypto::PublicKey;
    use darkfi_sdk::crypto::schnorr::SchnorrPublic;
    use darkfi_serial::deserialize;
    if key_version == 0 {
        return Err("clue key_version 0 is rejected".into());
    }
    let pk = PublicKey::from_bytes(*payment_pubkey)
        .map_err(|e| format!("invalid payment pubkey: {e}"))?;
    let sig: darkfi_sdk::crypto::schnorr::Signature = deserialize(ownership_proof)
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
    use darkfi::util::pcg::Pcg32;
    use darkfi_sdk::crypto::{Keypair, PublicKey};

    #[test]
    fn ownership_proof_binds_key_network_and_version() {
        let kp = Keypair::random(&mut Pcg32::new(0xC1));
        let pay = PublicKey::from_secret(kp.secret).to_bytes();
        let clue = vec![0x22u8; 64];
        let proof = sign_clue_pk_ownership(&kp.secret, 0x01, 1, &pay, &clue);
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

    #[cfg(feature = "unifomr")]
    #[test]
    fn bucket_matches_blackhawk_unifomr() {
        assert_eq!(CLUE_BUCKET_BITS, blackhawk_unifomr::CLUE_BUCKET_BITS);
        for i in 0..64u8 {
            let pk = [i; 32];
            assert_eq!(
                clue_key_bucket(&pk),
                blackhawk_unifomr::clue_key_bucket(&pk)
            );
        }
    }
}
