//! Bounded protobuf codec that enforces per-message wire byte limits and
//! repeated-field element caps *before* `prost::Message::decode` allocates.
//!
//! Defends unary, server-streaming, and client-streaming handlers against
//! wire-small amplification bombs (for example, 4M packed zero heights in
//! `HeightList.heights` or millions of 2-byte empty `OutputOmrClue` entries in
//! `RawTransaction.extra_omr_clues`) without changing `proto/lightwallet.proto`.

use std::any::TypeId;

use prost::Message;
use prost::bytes::Buf;
use tonic::Status;
use tonic::codec::{Codec, DecodeBuf, Decoder};
use tonic_prost::{ProstCodec, ProstDecoder};

use crate::omr_envelope::MAX_FHE_CLUE_BYTES;
use crate::proto;
use crate::server::{
    MAX_CLUE_PUBLIC_KEY_BYTES, MAX_EXTRA_OMR_CLUES, MAX_OMR_METADATA_ENC_BYTES,
    MAX_OWNERSHIP_PROOF_BYTES, MAX_PIR_QUERY_CT_BYTES, MAX_PIR_STRIPES, MAX_SPARSE_HEIGHTS,
};

/// Max wire size for tiny scalar/empty requests (`Empty`, `BlockHeight`,
/// `BlockRange`, `FuncBlockRange`, `CheckpointRequest`).
pub const MAX_SCALAR_REQUEST_WIRE_BYTES: usize = 64;
/// Max wire size for 32-byte key/hash lookup requests (`TxHash`,
/// `PoolDigestRequest`).
pub const MAX_HASH_REQUEST_WIRE_BYTES: usize = 128;
/// Max wire size for `ContractId` (`LookupZkas`).
pub const MAX_CONTRACT_ID_WIRE_BYTES: usize = 512;
/// Max wire size for `HeightList` (`GetCompactBlocksAtHeights`, max 512 uint32s).
pub const MAX_HEIGHT_LIST_WIRE_BYTES: usize = 8 * 1024;
/// Max wire size for `PirMessagesRequest` (up to `MAX_PIR_STRIPES` query CTs).
pub const MAX_BATCH_PIR_WIRE_BYTES: usize = MAX_PIR_STRIPES * (MAX_PIR_QUERY_CT_BYTES + 16) + 512;
/// Max wire size for `OmrClueRegistration`.
pub const MAX_OMR_CLUE_REG_WIRE_BYTES: usize = 128 * 1024;
/// Max wire size for `CluePublicKeyRegistration`.
pub const MAX_CLUE_PK_REG_WIRE_BYTES: usize = 32 * 1024;
/// Max wire size for each streamed `DetectionKeyChunk`.
pub const MAX_DETECTION_KEY_CHUNK_WIRE_BYTES: usize = 4 * 1024 * 1024 + 4096;

#[derive(Clone, Copy)]
struct RepeatedCap {
    field_number: u32,
    kind: RepeatedKind,
    max_count: usize,
    max_elem_bytes: usize,
}

#[derive(Clone, Copy)]
enum RepeatedKind {
    PackedOrUnpackedVarint,
    LenDelimited,
}

#[derive(Clone, Copy)]
struct FieldByteCap {
    field_number: u32,
    max_bytes: usize,
}

#[derive(Clone, Copy)]
struct WirePolicy {
    name: &'static str,
    max_wire_bytes: usize,
    repeated_caps: &'static [RepeatedCap],
    field_caps: &'static [FieldByteCap],
}

const HEIGHT_LIST_RULES: &[RepeatedCap] = &[RepeatedCap {
    field_number: 1,
    kind: RepeatedKind::PackedOrUnpackedVarint,
    max_count: MAX_SPARSE_HEIGHTS,
    max_elem_bytes: 0,
}];

const RAW_TX_REPEATED: &[RepeatedCap] = &[RepeatedCap {
    field_number: 5,
    kind: RepeatedKind::LenDelimited,
    max_count: MAX_EXTRA_OMR_CLUES,
    max_elem_bytes: MAX_FHE_CLUE_BYTES + 32,
}];

const RAW_TX_FIELDS: &[FieldByteCap] = &[
    FieldByteCap {
        field_number: 2,
        max_bytes: MAX_FHE_CLUE_BYTES,
    },
    FieldByteCap {
        field_number: 4,
        max_bytes: MAX_OMR_METADATA_ENC_BYTES,
    },
];

/// `PirMessagesRequest.query_ciphertexts` (field 3).
const BATCH_PIR_REPEATED: &[RepeatedCap] = &[RepeatedCap {
    field_number: 3,
    kind: RepeatedKind::LenDelimited,
    max_count: MAX_PIR_STRIPES,
    max_elem_bytes: MAX_PIR_QUERY_CT_BYTES,
}];

/// `PirMessagesRequest.expected_end_hash` (field 4): empty or one block hash.
const PIR_MESSAGES_FIELDS: &[FieldByteCap] = &[FieldByteCap {
    field_number: 4,
    max_bytes: 32,
}];

const OMR_CLUE_REG_FIELDS: &[FieldByteCap] = &[
    FieldByteCap {
        field_number: 1,
        max_bytes: 128,
    },
    FieldByteCap {
        field_number: 2,
        max_bytes: MAX_FHE_CLUE_BYTES,
    },
    FieldByteCap {
        field_number: 4,
        max_bytes: MAX_OMR_METADATA_ENC_BYTES,
    },
];

const CLUE_PK_REG_FIELDS: &[FieldByteCap] = &[
    FieldByteCap {
        field_number: 1,
        max_bytes: 128,
    },
    FieldByteCap {
        field_number: 2,
        max_bytes: MAX_CLUE_PUBLIC_KEY_BYTES,
    },
    FieldByteCap {
        field_number: 3,
        max_bytes: MAX_OWNERSHIP_PROOF_BYTES,
    },
];

fn policy_for<U: 'static>() -> Option<WirePolicy> {
    let tid = TypeId::of::<U>();
    if tid == TypeId::of::<proto::Empty>() {
        Some(WirePolicy {
            name: "Empty",
            max_wire_bytes: MAX_SCALAR_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::BlockHeight>() {
        Some(WirePolicy {
            name: "BlockHeight",
            max_wire_bytes: MAX_SCALAR_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::BlockRange>() {
        Some(WirePolicy {
            name: "BlockRange",
            max_wire_bytes: MAX_SCALAR_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::FuncBlockRange>() {
        Some(WirePolicy {
            name: "FuncBlockRange",
            max_wire_bytes: MAX_SCALAR_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::CheckpointRequest>() {
        Some(WirePolicy {
            name: "CheckpointRequest",
            max_wire_bytes: MAX_SCALAR_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::TxHash>() {
        Some(WirePolicy {
            name: "TxHash",
            max_wire_bytes: MAX_HASH_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::ClueKeyBucketRequest>() {
        Some(WirePolicy {
            name: "ClueKeyBucketRequest",
            max_wire_bytes: MAX_HASH_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::PoolDigestRequest>() {
        Some(WirePolicy {
            name: "PoolDigestRequest",
            max_wire_bytes: MAX_HASH_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::ContractId>() {
        Some(WirePolicy {
            name: "ContractId",
            max_wire_bytes: MAX_CONTRACT_ID_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::HeightList>() {
        Some(WirePolicy {
            name: "HeightList",
            max_wire_bytes: MAX_HEIGHT_LIST_WIRE_BYTES,
            repeated_caps: HEIGHT_LIST_RULES,
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::PirMessagesRequest>() {
        Some(WirePolicy {
            name: "PirMessagesRequest",
            max_wire_bytes: MAX_BATCH_PIR_WIRE_BYTES,
            repeated_caps: BATCH_PIR_REPEATED,
            field_caps: PIR_MESSAGES_FIELDS,
        })
    } else if tid == TypeId::of::<proto::RawTransaction>() {
        // Total wire cap for `RawTransaction` stays governed by server-level
        // `max_decoding_message_size` so operator `max_tx_bytes` overrides work,
        // while clue fields & `extra_omr_clues` count are strictly bounded.
        Some(WirePolicy {
            name: "RawTransaction",
            max_wire_bytes: usize::MAX,
            repeated_caps: RAW_TX_REPEATED,
            field_caps: RAW_TX_FIELDS,
        })
    } else if tid == TypeId::of::<proto::OmrClueRegistration>() {
        Some(WirePolicy {
            name: "OmrClueRegistration",
            max_wire_bytes: MAX_OMR_CLUE_REG_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: OMR_CLUE_REG_FIELDS,
        })
    } else if tid == TypeId::of::<proto::CluePublicKeyRegistration>() {
        Some(WirePolicy {
            name: "CluePublicKeyRegistration",
            max_wire_bytes: MAX_CLUE_PK_REG_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: CLUE_PK_REG_FIELDS,
        })
    } else if tid == TypeId::of::<proto::DetectionKeyChunk>() {
        Some(WirePolicy {
            name: "DetectionKeyChunk",
            max_wire_bytes: MAX_DETECTION_KEY_CHUNK_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else {
        None
    }
}

/// Tonic [`Codec`] wrapping `tonic_prost::ProstCodec` with pre-decode wire bounds.
#[derive(Debug, Clone)]
pub struct BoundedProstCodec<T, U> {
    inner: ProstCodec<T, U>,
}

impl<T, U> Default for BoundedProstCodec<T, U> {
    fn default() -> Self {
        Self {
            inner: ProstCodec::default(),
        }
    }
}

impl<T, U> Codec for BoundedProstCodec<T, U>
where
    T: Message + Send + 'static,
    U: Message + Default + Send + 'static,
{
    type Encode = T;
    type Decode = U;
    type Encoder = <ProstCodec<T, U> as Codec>::Encoder;
    type Decoder = BoundedProstDecoder<U>;

    fn encoder(&mut self) -> Self::Encoder {
        self.inner.encoder()
    }

    fn decoder(&mut self) -> Self::Decoder {
        BoundedProstDecoder {
            inner: self.inner.decoder(),
        }
    }
}

/// Tonic [`Decoder`] enforcing pre-decode [`WirePolicy`] checks before `prost`.
#[derive(Debug, Clone)]
pub struct BoundedProstDecoder<U> {
    inner: ProstDecoder<U>,
}

impl<U: Message + Default + 'static> Decoder for BoundedProstDecoder<U> {
    type Item = U;
    type Error = Status;

    fn decode(&mut self, buf: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        let Some(policy) = policy_for::<U>() else {
            return self.inner.decode(buf);
        };

        let total = buf.remaining();
        if total > policy.max_wire_bytes {
            buf.advance(total);
            return Err(Status::invalid_argument(format!(
                "{} request wire size {total} exceeds limit {}",
                policy.name, policy.max_wire_bytes
            )));
        }

        if policy.repeated_caps.is_empty() && policy.field_caps.is_empty() {
            return self.inner.decode(buf);
        }

        if buf.chunk().len() >= total {
            scan_proto_wire(&buf.chunk()[..total], policy)?;
            self.inner.decode(buf)
        } else {
            let mut linear = vec![0u8; total];
            buf.copy_to_slice(&mut linear);
            scan_proto_wire(&linear, policy)?;
            U::decode(linear.as_slice())
                .map(Some)
                .map_err(|e| Status::internal(e.to_string()))
        }
    }

    fn buffer_settings(&self) -> tonic::codec::BufferSettings {
        self.inner.buffer_settings()
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *data.get(*pos)?;
        *pos += 1;
        if shift == 63 && byte > 0x01 {
            return None;
        }
        val |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some(val);
        }
    }
    None
}

fn count_packed_varints(slice: &[u8], max_count: usize, msg_name: &str) -> Result<usize, Status> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < slice.len() {
        if read_varint(slice, &mut pos).is_none() {
            // Defer syntax failure to prost decoder so corrupt varint errors keep
            // standard gRPC semantics rather than masking truncation.
            return Ok(count);
        }
        count += 1;
        if count > max_count {
            return Err(Status::invalid_argument(format!(
                "{msg_name} repeated element count exceeds limit {max_count}"
            )));
        }
    }
    Ok(count)
}

#[allow(clippy::result_large_err)]
fn scan_proto_wire(data: &[u8], policy: WirePolicy) -> Result<(), Status> {
    debug_assert!(policy.repeated_caps.len() <= 4);
    let mut counts = [0usize; 4];
    let mut pos = 0usize;

    while pos < data.len() {
        let Some(key) = read_varint(data, &mut pos) else {
            return Ok(());
        };
        let wire_type = (key & 0x07) as u8;
        let Ok(field_number) = u32::try_from(key >> 3) else {
            return Err(Status::invalid_argument(format!(
                "{} contains invalid protobuf field number",
                policy.name
            )));
        };
        if field_number == 0 {
            return Err(Status::invalid_argument(format!(
                "{} contains zero protobuf field number",
                policy.name
            )));
        }

        match wire_type {
            0 => {
                if read_varint(data, &mut pos).is_none() {
                    return Ok(());
                }
                for (idx, rule) in policy.repeated_caps.iter().enumerate() {
                    if rule.field_number == field_number
                        && matches!(rule.kind, RepeatedKind::PackedOrUnpackedVarint)
                    {
                        counts[idx] += 1;
                        if counts[idx] > rule.max_count {
                            return Err(Status::invalid_argument(format!(
                                "{} repeated element count exceeds limit {}",
                                policy.name, rule.max_count
                            )));
                        }
                    }
                }
            }
            1 => {
                let Some(next) = pos.checked_add(8).filter(|&n| n <= data.len()) else {
                    return Ok(());
                };
                pos = next;
            }
            5 => {
                let Some(next) = pos.checked_add(4).filter(|&n| n <= data.len()) else {
                    return Ok(());
                };
                pos = next;
            }
            2 => {
                let Some(raw_len) = read_varint(data, &mut pos) else {
                    return Ok(());
                };
                let Ok(len) = usize::try_from(raw_len) else {
                    return Err(Status::invalid_argument(format!(
                        "{} length-delimited field length overflows usize",
                        policy.name
                    )));
                };
                for cap in policy.field_caps {
                    if cap.field_number == field_number && len > cap.max_bytes {
                        return Err(Status::invalid_argument(format!(
                            "{} field {field_number} length {len} exceeds limit {}",
                            policy.name, cap.max_bytes
                        )));
                    }
                }
                for (idx, rule) in policy.repeated_caps.iter().enumerate() {
                    if rule.field_number != field_number {
                        continue;
                    }
                    match rule.kind {
                        RepeatedKind::LenDelimited => {
                            if rule.max_elem_bytes > 0 && len > rule.max_elem_bytes {
                                return Err(Status::invalid_argument(format!(
                                    "{} field {field_number} item length {len} exceeds limit {}",
                                    policy.name, rule.max_elem_bytes
                                )));
                            }
                            counts[idx] += 1;
                            if counts[idx] > rule.max_count {
                                return Err(Status::invalid_argument(format!(
                                    "{} repeated element count exceeds limit {}",
                                    policy.name, rule.max_count
                                )));
                            }
                        }
                        RepeatedKind::PackedOrUnpackedVarint => {
                            let Some(end) = pos.checked_add(len).filter(|&n| n <= data.len())
                            else {
                                return Ok(());
                            };
                            let added = count_packed_varints(
                                &data[pos..end],
                                rule.max_count.saturating_sub(counts[idx]),
                                policy.name,
                            )?;
                            counts[idx] += added;
                            if counts[idx] > rule.max_count {
                                return Err(Status::invalid_argument(format!(
                                    "{} repeated element count exceeds limit {}",
                                    policy.name, rule.max_count
                                )));
                            }
                        }
                    }
                }
                let Some(next) = pos.checked_add(len).filter(|&n| n <= data.len()) else {
                    return Ok(());
                };
                pos = next;
            }
            _ => {
                // Reject legacy protobuf group wire types (3/4) and invalid wire types (6/7)
                // upfront rather than walking arbitrary skipped group nesting.
                return Err(Status::invalid_argument(format!(
                    "{} contains unsupported protobuf wire type {wire_type}",
                    policy.name
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate_bytes<U: 'static>(wire: &[u8]) -> Result<(), Status> {
        let policy = policy_for::<U>().expect("message policy registered");
        if wire.len() > policy.max_wire_bytes {
            return Err(Status::invalid_argument(format!(
                "{} request wire size {} exceeds limit {}",
                policy.name,
                wire.len(),
                policy.max_wire_bytes
            )));
        }
        scan_proto_wire(wire, policy)
    }

    #[test]
    fn wire_scan_rejects_packed_height_list_amplification() {
        // Construct packed field 1 containing 513 zero uint32s (~517 wire bytes)
        // — well below 8 KiB wire cap, yet above MAX_SPARSE_HEIGHTS.
        let mut wire = Vec::with_capacity(600);
        wire.push((1 << 3) | 2); // field 1, length-delimited (packed)
        // Encode length varint 513 = 0x81 0x04
        wire.push(0x81);
        wire.push(0x04);
        wire.resize(wire.len() + 513, 0x00);

        let policy = policy_for::<proto::HeightList>().unwrap();
        let err = scan_proto_wire(&wire, policy).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn wire_scan_rejects_unpacked_height_list_amplification() {
        let mut wire = Vec::with_capacity(1100);
        for _ in 0..=MAX_SPARSE_HEIGHTS {
            wire.push(1 << 3); // field 1, wire type 0 (varint)
            wire.push(0x00);
        }
        let policy = policy_for::<proto::HeightList>().unwrap();
        let err = scan_proto_wire(&wire, policy).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn wire_scan_rejects_raw_transaction_extra_clue_amplification() {
        // 65 empty OutputOmrClue submessages = 130 bytes on wire.
        let mut wire = Vec::new();
        wire.push((1 << 3) | 2);
        wire.push(2);
        wire.extend_from_slice(&[1, 2]);
        for _ in 0..=MAX_EXTRA_OMR_CLUES {
            wire.push((5 << 3) | 2);
            wire.push(0);
        }
        let policy = policy_for::<proto::RawTransaction>().unwrap();
        let err = scan_proto_wire(&wire, policy).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // 64 is accepted.
        let valid = proto::RawTransaction {
            data: vec![1, 2, 3],
            omr_clue: vec![0xAA; 128],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![0xBB; 64],
            extra_omr_clues: (0..MAX_EXTRA_OMR_CLUES as u32)
                .map(|i| proto::OutputOmrClue {
                    output_index: i + 1,
                    omr_clue: vec![0xCC; 32],
                })
                .collect(),
        };
        let encoded = valid.encode_to_vec();
        assert!(scan_proto_wire(&encoded, policy).is_ok());
    }

    #[test]
    fn wire_scan_rejects_raw_transaction_oversized_clue_before_alloc() {
        let msg = proto::RawTransaction {
            data: vec![1, 2, 3],
            omr_clue: vec![0u8; MAX_FHE_CLUE_BYTES + 1],
            omr_clue_output_index: 0,
            omr_metadata_enc: vec![],
            extra_omr_clues: vec![],
        };
        let encoded = msg.encode_to_vec();
        let policy = policy_for::<proto::RawTransaction>().unwrap();
        let err = scan_proto_wire(&encoded, policy).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn wire_scan_rejects_batch_pir_query_amplification() {
        let mut wire = Vec::new();
        for _ in 0..=MAX_PIR_STRIPES {
            wire.push((3 << 3) | 2);
            wire.push(0);
        }
        let policy = policy_for::<proto::PirMessagesRequest>().unwrap();
        let err = scan_proto_wire(&wire, policy).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn wire_scan_rejects_group_wire_type() {
        let wire = [((1 << 3) | 3) as u8];
        let policy = policy_for::<proto::RawTransaction>().unwrap();
        let err = scan_proto_wire(&wire, policy).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn scalar_and_hash_requests_enforce_wire_byte_caps() {
        let oversized_scalar = vec![0x08u8; MAX_SCALAR_REQUEST_WIRE_BYTES + 1];
        assert_eq!(
            validate_bytes::<proto::Empty>(&oversized_scalar)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            validate_bytes::<proto::BlockRange>(&oversized_scalar)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            validate_bytes::<proto::TxHash>(&[0x0au8; MAX_HASH_REQUEST_WIRE_BYTES + 1])
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        // Response-only types are unrestricted by request wire policy.
        assert!(policy_for::<proto::CompactBlock>().is_none());
        assert!(
            validate_bytes::<proto::DetectionKeyChunk>(&vec![
                0u8;
                MAX_DETECTION_KEY_CHUNK_WIRE_BYTES + 1
            ])
            .is_err()
        );
    }
}
