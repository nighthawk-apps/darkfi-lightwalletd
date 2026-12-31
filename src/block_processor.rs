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

//! Block processor: converts full `BlockInfo` from darkfid into `CompactBlock`.
//!
//! This is the core transformation logic. For each transaction in a block, we:
//! 1. Identify Money contract calls (by contract ID)
//! 2. Parse the call data to determine the MoneyFunction variant
//! 3. Extract outputs (coin + encrypted note) and nullifiers
//! 4. Build a CompactTx with only the wallet-relevant data
//!
//! The processor understands all MoneyFunction variants:
//! - FeeV1: 1 input (nullifier) + 1 output
//! - TransferV1: N inputs (nullifiers) + M outputs
//! - GenesisMintV1: M outputs (no nullifiers)
//! - PoWRewardV1: 1 output (no nullifiers)
//! - TokenMintV1: 1 output (no nullifiers)
//! - BurnV1: N inputs (nullifiers, no outputs)
//! - AuthTokenMintV1, AuthTokenFreezeV1: no wallet-relevant data

use darkfi::blockchain::block_store::BlockInfo;
use darkfi_dao_contract::{
    DaoFunction,
    model::{
        DaoAuthMoneyTransferParams, DaoExecParams, DaoMintParams, DaoProposeParams, DaoVoteParams,
    },
};
use darkfi_money_contract::{
    MoneyFunction,
    model::{
        MoneyAuthTokenFreezeParamsV1, MoneyAuthTokenMintParamsV1, MoneyBurnParamsV1,
        MoneyFeeParamsV1, MoneyGenesisMintParamsV1, MoneyPoWRewardParamsV1, MoneyTokenMintParamsV1,
        MoneyTransferParamsV1,
    },
};
use darkfi_sdk::crypto::pasta_prelude::PrimeField;
use darkfi_sdk::crypto::{DAO_CONTRACT_ID, MONEY_CONTRACT_ID};
use darkfi_sdk::pasta::{group::Group, pallas};
use darkfi_serial::{
    deserialize, deserialize_async, deserialize_async_partial, deserialize_partial, serialize,
};
use tracing::{debug, trace, warn};

use crate::{
    compact_block::{
        CompactBlock, CompactDaoCallRecord, CompactFuncEvent, CompactOutput, CompactTx,
    },
    error::{LightWalletError, Result},
};

/// Reject chain-supplied counts before they become allocations.
const MAX_TXS_PER_BLOCK: usize = 100_000;
const MAX_CALLS_PER_TX: usize = 10_000;

/// Process a full `BlockInfo` from darkfid into a `CompactBlock`.
///
/// This strips:
/// - ZK proofs from each ContractCall
/// - Schnorr signatures from the block and transactions
/// - PoW data from the block header
/// - Non-Money contract call details (for v1)
///
/// And extracts:
/// - Per-output: coin commitment, AeadEncryptedNote, value/token commitments
/// - Per-input: nullifier
/// - Block metadata: height, hash, prev_hash, timestamp
pub async fn process_block(block: &BlockInfo) -> Result<CompactBlock> {
    let header = &block.header;
    let block_hash = header.hash();
    let height = header.height;

    debug!(
        target: "lightwalletd::block_processor",
        "Processing block at height {height}, hash {}",
        block_hash.as_string()
    );

    if block.txs.len() > MAX_TXS_PER_BLOCK {
        return Err(LightWalletError::ProcessingError(format!(
            "block {height} has {} transactions (cap {MAX_TXS_PER_BLOCK})",
            block.txs.len()
        )));
    }
    let mut compact_txs = Vec::with_capacity(block.txs.len());
    let mut dao_calls = Vec::new();
    let mut func_events = Vec::new();

    for tx in &block.txs {
        if tx.calls.len() > MAX_CALLS_PER_TX {
            return Err(LightWalletError::ProcessingError(format!(
                "block {height} transaction has {} calls (cap {MAX_CALLS_PER_TX})",
                tx.calls.len()
            )));
        }
        let tx_hash = tx.hash();
        let mut outputs = Vec::new();
        let mut nullifiers = Vec::new();
        let mut fee: u64 = 0;

        // Iterate through the transaction's contract calls
        for call_leaf in &tx.calls {
            let call = &call_leaf.data;
            let contract_id = call.contract_id;
            let data = &call.data;

            if contract_id == *DAO_CONTRACT_ID {
                // Fail closed: a DAO call that cannot be indexed must not leave
                // a compact block that the poller would cache as complete.
                dao_calls.push(compact_dao_call(tx_hash.inner(), data)?);
                continue;
            }

            // Money outputs, nullifiers, and auth-token history.
            if contract_id != *MONEY_CONTRACT_ID {
                trace!(
                    target: "lightwalletd::block_processor",
                    "Skipping non-Money contract call (contract: {contract_id})"
                );
                continue;
            }

            if data.is_empty() {
                warn!(
                    target: "lightwalletd::block_processor",
                    "Empty call data for Money contract in tx {}",
                    tx_hash
                );
                continue;
            }

            // The first byte is the MoneyFunction discriminant
            let func = match MoneyFunction::try_from(data[0]) {
                Ok(f) => f,
                Err(_) => {
                    warn!(
                        target: "lightwalletd::block_processor",
                        "Unknown MoneyFunction discriminant 0x{:02x} in tx {}",
                        data[0], tx_hash
                    );
                    continue;
                }
            };

            match func {
                MoneyFunction::FeeV1 => {
                    // FeeV1 layout: data[0] discriminant, data[1..9] fee (u64 LE),
                    // data[9..] serialized MoneyFeeParamsV1.
                    if data.len() < 9 {
                        return Err(LightWalletError::ProcessingError(format!(
                            "FeeV1 call data too short: {} bytes (need at least 9)",
                            data.len()
                        )));
                    }
                    let call_fee = u64::from_le_bytes(data[1..9].try_into().unwrap());
                    fee = fee.saturating_add(call_fee);
                    let params: MoneyFeeParamsV1 =
                        deserialize_async(&data[9..]).await.map_err(|e| {
                            LightWalletError::ProcessingError(format!(
                                "Failed to deserialize FeeV1 params: {e}"
                            ))
                        })?;

                    nullifiers.push(params.input.nullifier.inner().to_repr());

                    if !params.output.tx_local {
                        outputs.push(output_to_compact(&params.output, data[0])?);
                    }
                }

                MoneyFunction::TransferV1 => {
                    let params: MoneyTransferParamsV1 =
                        deserialize_async(&data[1..]).await.map_err(|e| {
                            LightWalletError::ProcessingError(format!(
                                "Failed to deserialize TransferV1 params: {e}"
                            ))
                        })?;

                    for input in &params.inputs {
                        nullifiers.push(input.nullifier.inner().to_repr());
                    }

                    for output in &params.outputs {
                        if !output.tx_local {
                            outputs.push(output_to_compact(output, data[0])?);
                        }
                    }
                }

                MoneyFunction::GenesisMintV1 => {
                    let params: MoneyGenesisMintParamsV1 =
                        deserialize_async(&data[1..]).await.map_err(|e| {
                            LightWalletError::ProcessingError(format!(
                                "Failed to deserialize GenesisMintV1 params: {e}"
                            ))
                        })?;

                    for output in &params.outputs {
                        if !output.tx_local {
                            outputs.push(output_to_compact(output, data[0])?);
                        }
                    }
                }

                MoneyFunction::PoWRewardV1 => {
                    let (params, _): (MoneyPoWRewardParamsV1, _) =
                        deserialize_async_partial(&data[1..]).await.map_err(|e| {
                            LightWalletError::ProcessingError(format!(
                                "Failed to deserialize PoWRewardV1 params: {e}"
                            ))
                        })?;

                    if !params.output.tx_local {
                        outputs.push(output_to_compact(&params.output, data[0])?);
                    }
                }

                MoneyFunction::TokenMintV1 => {
                    let params: MoneyTokenMintParamsV1 =
                        deserialize_async(&data[1..]).await.map_err(|e| {
                            LightWalletError::ProcessingError(format!(
                                "Failed to deserialize TokenMintV1 params: {e}"
                            ))
                        })?;

                    outputs.push(CompactOutput {
                        coin: params.coin.to_bytes(),
                        encrypted_note: serialize(&params.enc_note),
                        value_commit: Vec::new(), // TokenMint doesn't have value_commit
                        token_commit: [0u8; 32],  // TokenMint doesn't have token_commit
                        omr_clue: vec![],         // TokenMint doesn't have OMR clue
                        omr_metadata_enc: vec![],
                        func_code: data[0],
                    });
                }

                MoneyFunction::BurnV1 => {
                    let params: MoneyBurnParamsV1 =
                        deserialize_async(&data[1..]).await.map_err(|e| {
                            LightWalletError::ProcessingError(format!(
                                "Failed to deserialize BurnV1 params: {e}"
                            ))
                        })?;

                    for input in &params.inputs {
                        nullifiers.push(input.nullifier.inner().to_repr());
                    }
                    // BurnV1 has no outputs
                }

                MoneyFunction::AuthTokenMintV1 => {
                    let _: MoneyAuthTokenMintParamsV1 =
                        deserialize_async(&data[1..]).await.map_err(|e| {
                            LightWalletError::ProcessingError(format!(
                                "Failed to deserialize AuthTokenMintV1 params: {e}"
                            ))
                        })?;
                    func_events.push(CompactFuncEvent {
                        tx_hash: *tx_hash.inner(),
                        func_code: data[0],
                    });
                }
                MoneyFunction::AuthTokenFreezeV1 => {
                    let _: MoneyAuthTokenFreezeParamsV1 =
                        deserialize_async(&data[1..]).await.map_err(|e| {
                            LightWalletError::ProcessingError(format!(
                                "Failed to deserialize AuthTokenFreezeV1 params: {e}"
                            ))
                        })?;
                    func_events.push(CompactFuncEvent {
                        tx_hash: *tx_hash.inner(),
                        func_code: data[0],
                    });
                }
            }
        }

        // Only include transactions that have wallet-relevant data
        if !outputs.is_empty() || !nullifiers.is_empty() {
            compact_txs.push(CompactTx {
                tx_hash: *tx_hash.inner(),
                outputs,
                nullifiers,
                fee,
            });
        }
    }

    let compact_block = CompactBlock {
        height,
        hash: *block_hash.inner(),
        prev_hash: *header.previous.inner(),
        timestamp: header.timestamp.inner(),
        txs: compact_txs,
        dao_calls,
        func_events,
    };

    debug!(
        target: "lightwalletd::block_processor",
        "Processed block {height}: {} compact txs ({} outputs, {} nullifiers)",
        compact_block.txs.len(),
        compact_block.txs.iter().map(|t| t.outputs.len()).sum::<usize>(),
        compact_block.txs.iter().map(|t| t.nullifiers.len()).sum::<usize>(),
    );

    Ok(compact_block)
}

/// Count compact Money outputs a light wallet indexes for `tx`.
///
/// Matches [`process_block`]: skip `tx_local` outputs, ignore non-Money calls,
/// and fail if a Money call cannot be decoded. `SendTransaction` uses this so
/// a clue `output_index` cannot point past the compact output list.
pub fn compact_output_count(tx: &darkfi::tx::Transaction) -> Result<usize> {
    if tx.calls.len() > MAX_CALLS_PER_TX {
        return Err(LightWalletError::ProcessingError(format!(
            "transaction has {} calls (cap {MAX_CALLS_PER_TX})",
            tx.calls.len()
        )));
    }

    let mut count = 0usize;
    for call_leaf in &tx.calls {
        let call = &call_leaf.data;
        if call.contract_id != *MONEY_CONTRACT_ID {
            continue;
        }
        let data = &call.data;
        if data.is_empty() {
            continue;
        }
        let Ok(func) = MoneyFunction::try_from(data[0]) else {
            continue;
        };
        match func {
            MoneyFunction::FeeV1 => {
                if data.len() < 9 {
                    return Err(LightWalletError::ProcessingError(format!(
                        "FeeV1 call data too short: {} bytes (need at least 9)",
                        data.len()
                    )));
                }
                let params: MoneyFeeParamsV1 = deserialize(&data[9..]).map_err(|e| {
                    LightWalletError::ProcessingError(format!(
                        "Failed to deserialize FeeV1 params: {e}"
                    ))
                })?;
                if !params.output.tx_local {
                    count += 1;
                }
            }
            MoneyFunction::TransferV1 => {
                let params: MoneyTransferParamsV1 = deserialize(&data[1..]).map_err(|e| {
                    LightWalletError::ProcessingError(format!(
                        "Failed to deserialize TransferV1 params: {e}"
                    ))
                })?;
                count += params.outputs.iter().filter(|o| !o.tx_local).count();
            }
            MoneyFunction::GenesisMintV1 => {
                let params: MoneyGenesisMintParamsV1 = deserialize(&data[1..]).map_err(|e| {
                    LightWalletError::ProcessingError(format!(
                        "Failed to deserialize GenesisMintV1 params: {e}"
                    ))
                })?;
                count += params.outputs.iter().filter(|o| !o.tx_local).count();
            }
            MoneyFunction::PoWRewardV1 => {
                let (params, _): (MoneyPoWRewardParamsV1, _) = deserialize_partial(&data[1..])
                    .map_err(|e| {
                        LightWalletError::ProcessingError(format!(
                            "Failed to deserialize PoWRewardV1 params: {e}"
                        ))
                    })?;
                if !params.output.tx_local {
                    count += 1;
                }
            }
            MoneyFunction::TokenMintV1 => {
                let _: MoneyTokenMintParamsV1 = deserialize(&data[1..]).map_err(|e| {
                    LightWalletError::ProcessingError(format!(
                        "Failed to deserialize TokenMintV1 params: {e}"
                    ))
                })?;
                count += 1;
            }
            MoneyFunction::BurnV1 => {
                let _: MoneyBurnParamsV1 = deserialize(&data[1..]).map_err(|e| {
                    LightWalletError::ProcessingError(format!(
                        "Failed to deserialize BurnV1 params: {e}"
                    ))
                })?;
            }
            MoneyFunction::AuthTokenMintV1 => {
                let _: MoneyAuthTokenMintParamsV1 = deserialize(&data[1..]).map_err(|e| {
                    LightWalletError::ProcessingError(format!(
                        "Failed to deserialize AuthTokenMintV1 params: {e}"
                    ))
                })?;
            }
            MoneyFunction::AuthTokenFreezeV1 => {
                let _: MoneyAuthTokenFreezeParamsV1 = deserialize(&data[1..]).map_err(|e| {
                    LightWalletError::ProcessingError(format!(
                        "Failed to deserialize AuthTokenFreezeV1 params: {e}"
                    ))
                })?;
            }
        }
    }
    Ok(count)
}

/// Convert a Money contract `Output` to a `CompactOutput`.
///
/// The `omr_clue` field is left empty — the OMR detector derives detection
/// data server-side from the ephemeral public key embedded in the encrypted
/// note. This keeps all OMR/OMD logic within `darkfi-lightwalletd` without
/// requiring modifications to the upstream Money contract.
fn output_to_compact(
    output: &darkfi_money_contract::model::Output,
    func_code: u8,
) -> Result<CompactOutput> {
    use darkfi_sdk::crypto::pasta_prelude::PrimeField;

    Ok(CompactOutput {
        coin: output.coin.to_bytes(),
        encrypted_note: serialize(&output.note),
        value_commit: serialize(&output.value_commit),
        token_commit: output.token_commit.to_repr(),
        // OMR clue is derived server-side from encrypted_note's ephemeral key.
        // No upstream contract modification needed.
        omr_clue: vec![],
        omr_metadata_enc: vec![],
        func_code,
    })
}

/// Keep the DAO fields a light client can decrypt. Proofs stay on the transaction.
///
/// Empty data, an unknown discriminant, or params that fail to deserialize are
/// processing errors so the block is not cached with a partial DAO index.
fn compact_dao_call(tx_hash: &[u8; 32], data: &[u8]) -> Result<CompactDaoCallRecord> {
    if data.is_empty() {
        return Err(LightWalletError::ProcessingError(
            "DAO call data is empty".into(),
        ));
    }
    let func = DaoFunction::try_from(data[0]).map_err(|_| {
        LightWalletError::ProcessingError(format!(
            "Unknown DAO function discriminant 0x{:02x}",
            data[0]
        ))
    })?;
    let (bulla, payload) = match func {
        DaoFunction::Mint => {
            let params: DaoMintParams = deserialize(&data[1..])
                .map_err(|e| LightWalletError::ProcessingError(format!("DAO mint params: {e}")))?;
            (
                params.dao_bulla.to_bytes().to_vec(),
                serialize(&params.dao_pubkey),
            )
        }
        DaoFunction::Propose => {
            let params: DaoProposeParams = deserialize(&data[1..]).map_err(|e| {
                LightWalletError::ProcessingError(format!("DAO propose params: {e}"))
            })?;
            (
                params.proposal_bulla.to_bytes().to_vec(),
                serialize(&(params.token_commit, params.note)),
            )
        }
        DaoFunction::Vote => {
            let params: DaoVoteParams = deserialize(&data[1..])
                .map_err(|e| LightWalletError::ProcessingError(format!("DAO vote params: {e}")))?;
            let nullifiers: Vec<_> = params
                .inputs
                .iter()
                .map(|input| input.vote_nullifier)
                .collect();
            // The contract checks the note against the sum of the inputs too.
            let all_vote_commit = params
                .inputs
                .iter()
                .fold(pallas::Point::identity(), |sum, input| {
                    sum + input.vote_commit
                });
            (
                params.proposal_bulla.to_bytes().to_vec(),
                serialize(&(
                    params.note,
                    nullifiers,
                    params.yes_vote_commit,
                    all_vote_commit,
                )),
            )
        }
        DaoFunction::Exec => {
            let params: DaoExecParams = deserialize(&data[1..])
                .map_err(|e| LightWalletError::ProcessingError(format!("DAO exec params: {e}")))?;
            (
                params.proposal_bulla.to_bytes().to_vec(),
                serialize(&(params.early_exec as u8)),
            )
        }
        DaoFunction::AuthMoneyTransfer => {
            let params: DaoAuthMoneyTransferParams = deserialize(&data[1..]).map_err(|e| {
                LightWalletError::ProcessingError(format!("DAO auth transfer params: {e}"))
            })?;
            (
                Vec::new(),
                serialize(&(params.enc_attrs, params.dao_change_attrs)),
            )
        }
    };
    Ok(CompactDaoCallRecord {
        tx_hash: *tx_hash,
        kind: func as u32,
        bulla,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi::blockchain::{BlockInfo, Header, HeaderHash};
    use darkfi::tx::Transaction;
    use darkfi::util::time::Timestamp;
    use darkfi_sdk::crypto::ContractId;
    use darkfi_sdk::crypto::schnorr::Signature;
    use darkfi_sdk::dark_tree::DarkLeaf;
    use darkfi_sdk::tx::ContractCall;

    // Helper to generate a block header with a specific height/timestamp.
    fn make_header(height: u32) -> Header {
        Header::new(
            HeaderHash::new([0u8; 32]),
            height,
            0,
            Timestamp::from_u64(1000 + height as u64),
        )
    }

    fn make_empty_block(height: u32) -> BlockInfo {
        BlockInfo {
            header: make_header(height),
            txs: vec![],
            signature: Signature::dummy(),
        }
    }

    /// Wrap a single `ContractCall` into a `Transaction` with no proofs/sigs.
    fn tx_with_call(contract_id: ContractId, data: Vec<u8>) -> Transaction {
        Transaction {
            calls: vec![DarkLeaf {
                data: ContractCall { contract_id, data },
                parent_index: None,
                children_indexes: vec![],
            }],
            proofs: vec![],
            signatures: vec![],
        }
    }

    /// A contract id that is guaranteed not to be the Money contract.
    fn non_money_contract_id() -> ContractId {
        ContractId::from_bytes([0u8; 32]).unwrap()
    }

    // ── Block metadata ───────────────────────────────────────────────────

    #[tokio::test]
    async fn test_process_empty_block() {
        let block = make_empty_block(42);
        let compact = process_block(&block).await.unwrap();

        assert_eq!(compact.height, 42);
        assert_eq!(compact.timestamp, 1042);
        assert!(compact.txs.is_empty());
    }

    #[tokio::test]
    async fn test_block_metadata_matches_header() {
        let block = make_empty_block(12_345);
        let compact = process_block(&block).await.unwrap();

        assert_eq!(compact.height, 12_345);
        assert_eq!(compact.timestamp, 1000 + 12_345);
        // Hash / prev_hash are copied straight from the header.
        assert_eq!(compact.hash, *block.header.hash().inner());
        assert_eq!(compact.prev_hash, *block.header.previous.inner());
    }

    #[tokio::test]
    async fn test_distinct_heights_produce_distinct_hashes() {
        let a = process_block(&make_empty_block(1)).await.unwrap();
        let b = process_block(&make_empty_block(2)).await.unwrap();
        assert_ne!(a.hash, b.hash, "different heights must hash differently");
        assert_eq!(a.height, 1);
        assert_eq!(b.height, 2);
    }

    #[tokio::test]
    async fn test_multiple_blocks_processed_independently() {
        for h in [0u32, 7, 100, 999_999] {
            let compact = process_block(&make_empty_block(h)).await.unwrap();
            assert_eq!(compact.height, h);
            assert!(compact.txs.is_empty());
        }
    }

    // ── Contract-call filtering ──────────────────────────────────────────

    #[tokio::test]
    async fn test_non_money_call_is_skipped() {
        // A tx whose only call targets a non-Money contract yields no
        // wallet-relevant data, so it is dropped from the compact block.
        let tx = tx_with_call(non_money_contract_id(), vec![0x00, 0x01, 0x02]);
        let mut block = make_empty_block(5);
        block.txs.push(tx);

        let compact = process_block(&block).await.unwrap();
        assert!(
            compact.txs.is_empty(),
            "non-Money tx should be filtered out"
        );
    }

    #[tokio::test]
    async fn test_money_call_with_empty_data_is_skipped() {
        // Money contract call but empty payload — must be handled gracefully
        // (logged + skipped) without erroring.
        let tx = tx_with_call(*MONEY_CONTRACT_ID, vec![]);
        let mut block = make_empty_block(6);
        block.txs.push(tx);

        let compact = process_block(&block).await.unwrap();
        assert!(compact.txs.is_empty());
    }

    #[tokio::test]
    async fn test_unknown_money_function_is_skipped() {
        // 0xFF is not a valid MoneyFunction discriminant → skipped, no panic.
        let tx = tx_with_call(*MONEY_CONTRACT_ID, vec![0xFF, 0xAA, 0xBB]);
        let mut block = make_empty_block(7);
        block.txs.push(tx);

        let compact = process_block(&block).await.unwrap();
        assert!(compact.txs.is_empty());
    }

    #[tokio::test]
    async fn test_mixed_block_only_keeps_relevant_txs() {
        // One non-Money tx + one unknown-money-func tx → both filtered.
        let mut block = make_empty_block(8);
        block
            .txs
            .push(tx_with_call(non_money_contract_id(), vec![0x01]));
        block.txs.push(tx_with_call(*MONEY_CONTRACT_ID, vec![0xFE]));

        let compact = process_block(&block).await.unwrap();
        assert!(compact.txs.is_empty());
        assert!(compact.dao_calls.is_empty());
    }

    fn dummy_note() -> darkfi_sdk::crypto::note::AeadEncryptedNote {
        use darkfi_sdk::crypto::{PublicKey, SecretKey};
        use darkfi_sdk::pasta::pallas;
        darkfi_sdk::crypto::note::AeadEncryptedNote {
            ciphertext: vec![0x11, 0x22, 0x33, 0x44],
            ephem_public: PublicKey::from_secret(SecretKey::from(pallas::Base::from(4u64))),
        }
    }

    #[tokio::test]
    async fn test_token_mint_keeps_func_code_and_note() {
        use darkfi_money_contract::model::{Coin, MoneyTokenMintParamsV1};
        use darkfi_sdk::pasta::pallas;

        let coin = Coin::from(pallas::Base::from(3u64));
        let enc_note = dummy_note();
        let params = MoneyTokenMintParamsV1 {
            coin,
            enc_note: enc_note.clone(),
        };
        let mut data = vec![MoneyFunction::TokenMintV1 as u8];
        data.extend(serialize(&params));
        let mut block = make_empty_block(9);
        block.txs.push(tx_with_call(*MONEY_CONTRACT_ID, data));

        let compact = process_block(&block).await.unwrap();
        assert_eq!(compact.txs.len(), 1);
        let output = &compact.txs[0].outputs[0];
        assert_eq!(output.func_code, MoneyFunction::TokenMintV1 as u8);
        assert_eq!(output.coin, coin.to_bytes());
        assert_eq!(output.encrypted_note, serialize(&enc_note));
        assert!(output.value_commit.is_empty());
        assert!(compact.txs[0].nullifiers.is_empty());
    }

    #[tokio::test]
    async fn test_auth_token_mint_is_history_without_a_coin() {
        use darkfi_money_contract::model::MoneyAuthTokenMintParamsV1;
        use darkfi_money_contract::model::TokenId;
        use darkfi_sdk::crypto::{PublicKey, SecretKey};
        use darkfi_sdk::pasta::pallas;

        let params = MoneyAuthTokenMintParamsV1 {
            token_id: TokenId::from(pallas::Base::from(8u64)),
            mint_pubkey: PublicKey::from_secret(SecretKey::from(pallas::Base::from(5u64))),
        };
        let mut data = vec![MoneyFunction::AuthTokenMintV1 as u8];
        data.extend(serialize(&params));
        let mut block = make_empty_block(10);
        block.txs.push(tx_with_call(*MONEY_CONTRACT_ID, data));

        let compact = process_block(&block).await.unwrap();
        assert!(compact.txs.is_empty(), "auth mint has no coin to append");
        assert_eq!(compact.func_events.len(), 1);
        assert_eq!(
            compact.func_events[0].func_code,
            MoneyFunction::AuthTokenMintV1 as u8
        );
    }

    #[tokio::test]
    async fn test_dao_propose_survives_without_proofs_or_inputs() {
        use darkfi_dao_contract::DaoFunction;
        use darkfi_dao_contract::model::{DaoProposeParams, DaoProposeParamsInput};
        use darkfi_money_contract::model::Nullifier;
        use darkfi_sdk::crypto::{MerkleNode, PublicKey, SecretKey};
        use darkfi_sdk::pasta::group::Group;
        use darkfi_sdk::pasta::pallas;
        use darkfi_serial::deserialize;

        let note = dummy_note();
        let dropped = Nullifier::from(pallas::Base::from(0xABCDu64));
        let params = DaoProposeParams {
            dao_merkle_root: MerkleNode::from(pallas::Base::from(1u64)),
            merkle_coin_root: MerkleNode::from(pallas::Base::from(2u64)),
            smt_null_root: pallas::Base::from(3u64),
            token_commit: pallas::Base::from(7u64),
            proposal_bulla: darkfi_dao_contract::model::DaoProposalBulla::from(pallas::Base::from(
                9u64,
            )),
            note: note.clone(),
            inputs: vec![DaoProposeParamsInput {
                value_commit: pallas::Point::generator(),
                input_nullifier: dropped,
                signature_public: PublicKey::from_secret(SecretKey::from(pallas::Base::from(6u64))),
            }],
        };
        let mut data = vec![DaoFunction::Propose as u8];
        data.extend(serialize(&params));
        let tx = tx_with_call(*DAO_CONTRACT_ID, data);
        let mut block = make_empty_block(11);
        block.txs.push(tx);

        let compact = process_block(&block).await.unwrap();
        assert!(compact.txs.is_empty());
        assert_eq!(compact.dao_calls.len(), 1);
        let call = &compact.dao_calls[0];
        assert_eq!(call.kind, u32::from(DaoFunction::Propose as u8));
        assert_eq!(call.bulla, params.proposal_bulla.to_bytes());
        let (token_commit, kept_note): (pallas::Base, darkfi_sdk::crypto::note::AeadEncryptedNote) =
            deserialize(&call.payload).unwrap();
        assert_eq!(token_commit, params.token_commit);
        assert_eq!(kept_note, note);
        let raw = serialize(&dropped);
        assert!(
            !call
                .payload
                .windows(raw.len())
                .any(|window| window == raw.as_slice()),
            "proposal inputs are stripped"
        );
    }

    /// The wallet can check a vote only against the commitments, so both have to
    /// arrive.
    #[tokio::test]
    async fn a_vote_carries_its_commitments() {
        use darkfi_dao_contract::model::{DaoProposalBulla, DaoVoteParamsInput};
        use darkfi_money_contract::model::Nullifier;
        use darkfi_sdk::crypto::note::ElGamalEncryptedNote;
        use darkfi_sdk::crypto::{PublicKey, SecretKey};

        let point = |n: u64| pallas::Point::generator() * pallas::Scalar::from(n);
        let public = PublicKey::from_secret(SecretKey::from(pallas::Base::from(6u64)));
        let input = |n: u64| DaoVoteParamsInput {
            vote_commit: point(n),
            vote_nullifier: Nullifier::from(pallas::Base::from(n)),
            signature_public: public,
        };
        let params = DaoVoteParams {
            token_commit: pallas::Base::from(7u64),
            proposal_bulla: DaoProposalBulla::from(pallas::Base::from(9u64)),
            yes_vote_commit: point(5),
            note: ElGamalEncryptedNote {
                encrypted_values: [1u64, 2, 3, 4].map(pallas::Base::from),
                ephem_public: public,
            },
            inputs: vec![input(20), input(22)],
        };
        let mut data = vec![DaoFunction::Vote as u8];
        data.extend(serialize(&params));
        let mut block = make_empty_block(11);
        block.txs.push(tx_with_call(*DAO_CONTRACT_ID, data));

        let compact = process_block(&block).await.unwrap();
        let call = &compact.dao_calls[0];
        assert_eq!(call.bulla, params.proposal_bulla.to_bytes());
        let (note, nullifiers, yes, all): (
            ElGamalEncryptedNote<4>,
            Vec<Nullifier>,
            pallas::Point,
            pallas::Point,
        ) = deserialize(&call.payload).unwrap();
        assert_eq!(note.encrypted_values, params.note.encrypted_values);
        assert_eq!(
            nullifiers,
            [20u64, 22].map(|n| Nullifier::from(pallas::Base::from(n)))
        );
        assert_eq!((yes, all), (point(5), point(42)));
    }

    #[tokio::test]
    async fn test_fee_v1_short_data_returns_error_without_panic() {
        // Discriminant FeeV1 (0x00) with fewer than 9 bytes must return ProcessingError, not panic.
        for len in [1usize, 2, 8] {
            let mut data = vec![0u8; len];
            data[0] = MoneyFunction::FeeV1 as u8;
            let mut block = make_empty_block(12);
            block.txs.push(tx_with_call(*MONEY_CONTRACT_ID, data));

            let err = process_block(&block).await.unwrap_err();
            assert!(
                matches!(err, LightWalletError::ProcessingError(_)),
                "expected ProcessingError for len={len}, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_fee_v1_decodes_and_accumulates_fee() {
        use darkfi_money_contract::model::{Coin, Input, MoneyFeeParamsV1, Nullifier, Output};
        use darkfi_sdk::crypto::{MerkleNode, PublicKey, SecretKey};
        use darkfi_sdk::pasta::group::Group;
        use darkfi_sdk::pasta::pallas;

        let make_fee_call = |fee_amount: u64, seed: u64| -> Vec<u8> {
            use darkfi_sdk::crypto::Blind;
            let params = MoneyFeeParamsV1 {
                input: Input {
                    merkle_root: MerkleNode::from(pallas::Base::from(seed)),
                    nullifier: Nullifier::from(pallas::Base::from(seed + 100)),
                    value_commit: pallas::Point::generator(),
                    token_commit: pallas::Base::from(1u64),
                    user_data_enc: pallas::Base::from(0u64),
                    signature_public: PublicKey::from_secret(SecretKey::from(pallas::Base::from(
                        seed + 1,
                    ))),
                    tx_local: false,
                },
                output: Output {
                    coin: Coin::from(pallas::Base::from(seed + 200)),
                    value_commit: pallas::Point::generator(),
                    token_commit: pallas::Base::from(1u64),
                    note: dummy_note(),
                    tx_local: false,
                },
                fee_value_blind: Blind(pallas::Scalar::from(3u64)),
                token_blind: Blind(pallas::Base::from(2u64)),
            };
            let mut data = Vec::new();
            data.push(MoneyFunction::FeeV1 as u8);
            data.extend_from_slice(&fee_amount.to_le_bytes());
            data.extend(serialize(&params));
            data
        };

        // Single FeeV1 call
        let mut block = make_empty_block(13);
        block
            .txs
            .push(tx_with_call(*MONEY_CONTRACT_ID, make_fee_call(42_500, 1)));
        let compact = process_block(&block).await.unwrap();
        assert_eq!(compact.txs.len(), 1);
        assert_eq!(compact.txs[0].fee, 42_500);
        assert_eq!(compact.txs[0].nullifiers.len(), 1);
        assert_eq!(compact.txs[0].outputs.len(), 1);

        // Multiple FeeV1 calls saturate cleanly
        let multi_tx = Transaction {
            calls: vec![
                DarkLeaf {
                    data: ContractCall {
                        contract_id: *MONEY_CONTRACT_ID,
                        data: make_fee_call(u64::MAX - 5, 10),
                    },
                    parent_index: None,
                    children_indexes: vec![],
                },
                DarkLeaf {
                    data: ContractCall {
                        contract_id: *MONEY_CONTRACT_ID,
                        data: make_fee_call(100, 20),
                    },
                    parent_index: None,
                    children_indexes: vec![],
                },
            ],
            proofs: vec![],
            signatures: vec![],
        };
        let mut block2 = make_empty_block(14);
        block2.txs.push(multi_tx);
        let compact2 = process_block(&block2).await.unwrap();
        assert_eq!(compact2.txs[0].fee, u64::MAX);
    }

    /// Compact output count matches the indexer and skips `tx_local` outputs.
    #[tokio::test]
    async fn compact_output_count_matches_process_block() {
        use darkfi_money_contract::model::{Coin, MoneyTokenMintParamsV1};
        use darkfi_sdk::pasta::pallas;

        let empty = Transaction {
            calls: vec![],
            proofs: vec![],
            signatures: vec![],
        };
        assert_eq!(compact_output_count(&empty).unwrap(), 0);

        let mint = |seed: u64| {
            let params = MoneyTokenMintParamsV1 {
                coin: Coin::from(pallas::Base::from(seed)),
                enc_note: dummy_note(),
            };
            let mut data = vec![MoneyFunction::TokenMintV1 as u8];
            data.extend(serialize(&params));
            tx_with_call(*MONEY_CONTRACT_ID, data)
        };
        let tx = Transaction {
            calls: vec![
                mint(1).calls.into_iter().next().unwrap(),
                mint(2).calls.into_iter().next().unwrap(),
            ],
            proofs: vec![],
            signatures: vec![],
        };
        assert_eq!(compact_output_count(&tx).unwrap(), 2);

        let mut block = make_empty_block(21);
        block.txs.push(tx.clone());
        let compact = process_block(&block).await.unwrap();
        assert_eq!(
            compact.txs[0].outputs.len(),
            compact_output_count(&tx).unwrap()
        );
    }

    /// Truncated DAO params must fail the block so a partial DAO index is never cached.
    #[tokio::test]
    async fn undecodable_dao_call_fails_the_block() {
        let mut data = vec![DaoFunction::Propose as u8];
        data.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        let mut block = make_empty_block(15);
        block.txs.push(tx_with_call(*DAO_CONTRACT_ID, data));

        let err = process_block(&block).await.unwrap_err();
        assert!(
            matches!(err, LightWalletError::ProcessingError(_)),
            "expected ProcessingError for truncated DAO params, got {err:?}"
        );
    }

    /// Empty DAO call data is undecodable and must not be skipped.
    #[tokio::test]
    async fn empty_dao_call_fails_the_block() {
        let mut block = make_empty_block(16);
        block.txs.push(tx_with_call(*DAO_CONTRACT_ID, vec![]));

        let err = process_block(&block).await.unwrap_err();
        assert!(
            matches!(err, LightWalletError::ProcessingError(_)),
            "expected ProcessingError for empty DAO data, got {err:?}"
        );
    }

    /// An unknown DAO discriminant is not indexed, so the block must fail closed.
    #[tokio::test]
    async fn unknown_dao_function_fails_the_block() {
        let mut block = make_empty_block(17);
        block
            .txs
            .push(tx_with_call(*DAO_CONTRACT_ID, vec![0xFF, 0x01]));

        let err = process_block(&block).await.unwrap_err();
        assert!(
            matches!(err, LightWalletError::ProcessingError(_)),
            "expected ProcessingError for unknown DAO function, got {err:?}"
        );
    }

    /// A valid Money call next to a truncated DAO call must not yield a compact block.
    #[tokio::test]
    async fn money_call_does_not_hide_an_undecodable_dao_call() {
        use darkfi_money_contract::model::{Coin, MoneyTokenMintParamsV1};
        use darkfi_sdk::pasta::pallas;

        let coin = Coin::from(pallas::Base::from(3u64));
        let params = MoneyTokenMintParamsV1 {
            coin,
            enc_note: dummy_note(),
        };
        let mut money = vec![MoneyFunction::TokenMintV1 as u8];
        money.extend(serialize(&params));
        let mut dao = vec![DaoFunction::Vote as u8];
        dao.extend_from_slice(&[0x00]);

        let mut block = make_empty_block(18);
        block.txs.push(tx_with_call(*MONEY_CONTRACT_ID, money));
        block.txs.push(tx_with_call(*DAO_CONTRACT_ID, dao));

        let err = process_block(&block).await.unwrap_err();
        assert!(
            matches!(err, LightWalletError::ProcessingError(_)),
            "expected ProcessingError when a DAO call cannot be decoded, got {err:?}"
        );
    }

    /// Valid non-DAO, non-Money calls stay skipped after DAO decode failures fail closed.
    #[tokio::test]
    async fn valid_non_dao_calls_are_still_skipped() {
        let mut block = make_empty_block(19);
        block.txs.push(tx_with_call(
            non_money_contract_id(),
            vec![0x00, 0x01, 0x02],
        ));
        block.txs.push(tx_with_call(*MONEY_CONTRACT_ID, vec![0xFF]));

        let compact = process_block(&block).await.unwrap();
        assert!(compact.txs.is_empty());
        assert!(compact.dao_calls.is_empty());
    }
}
