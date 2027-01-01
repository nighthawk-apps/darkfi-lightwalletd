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

use crate::proto;
use crate::server::{
    MAX_CLUE_PUBLIC_KEY_BYTES, MAX_EXTRA_OMR_CLUES, MAX_OMR_CLUE_BYTES, MAX_OMR_METADATA_ENC_BYTES,
    MAX_OMR_QUERY_CIPHERTEXTS, MAX_OWNERSHIP_PROOF_BYTES, MAX_SPARSE_HEIGHTS,
    OMR_QUERY_CIPHERTEXT_BYTES,
};

/// Max wire size for tiny scalar/empty requests (`Empty`, `BlockHeight`,
/// `BlockRange`, `FuncBlockRange`, `CheckpointRequest`).
pub const MAX_SCALAR_REQUEST_WIRE_BYTES: usize = 64;
/// Max wire size for 32-byte key/hash lookup requests (`TxHash`,
/// `OmrDigestRequest`).
pub const MAX_HASH_REQUEST_WIRE_BYTES: usize = 128;
/// Max wire size for `ContractId` (`LookupZkas`).
pub const MAX_CONTRACT_ID_WIRE_BYTES: usize = 512;
/// Max wire size for `HeightList` (`GetCompactBlocksAtHeights`, max 512 uint32s).
pub const MAX_HEIGHT_LIST_WIRE_BYTES: usize = 8 * 1024;
/// Max wire size for `CompactPirRequest`.
pub const MAX_COMPACT_PIR_WIRE_BYTES: usize =
    MAX_OMR_QUERY_CIPHERTEXTS * (OMR_QUERY_CIPHERTEXT_BYTES + 8) + 128;
/// Max wire size for `CluePublicKeyRegistration`.
pub const MAX_CLUE_PK_REG_WIRE_BYTES: usize = 4 * 1024;
/// Max wire size for each streamed `OmrSessionKeyChunk`.
pub const MAX_SESSION_KEY_CHUNK_WIRE_BYTES: usize = 4 * 1024 * 1024 + 4096;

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
    max_elem_bytes: MAX_OMR_CLUE_BYTES + 32,
}];

const RAW_TX_FIELDS: &[FieldByteCap] = &[
    FieldByteCap {
        field_number: 2,
        max_bytes: MAX_OMR_CLUE_BYTES,
    },
    FieldByteCap {
        field_number: 4,
        max_bytes: MAX_OMR_METADATA_ENC_BYTES,
    },
];

/// `CompactPirRequest.query_ciphertexts`.
const COMPACT_PIR_REPEATED: &[RepeatedCap] = &[RepeatedCap {
    field_number: 5,
    kind: RepeatedKind::LenDelimited,
    max_count: MAX_OMR_QUERY_CIPHERTEXTS,
    max_elem_bytes: OMR_QUERY_CIPHERTEXT_BYTES,
}];

/// `CompactPirRequest.handle` and `expected_end_hash`.
const COMPACT_PIR_FIELDS: &[FieldByteCap] = &[
    FieldByteCap {
        field_number: 1,
        max_bytes: 32,
    },
    FieldByteCap {
        field_number: 4,
        max_bytes: 32,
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
    } else if tid == TypeId::of::<proto::OmrRangeCountsRequest>() {
        Some(WirePolicy {
            name: "OmrRangeCountsRequest",
            max_wire_bytes: MAX_SCALAR_REQUEST_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: &[],
        })
    } else if tid == TypeId::of::<proto::OmrDigestRequest>() {
        Some(WirePolicy {
            name: "OmrDigestRequest",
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
    } else if tid == TypeId::of::<proto::CompactPirRequest>() {
        Some(WirePolicy {
            name: "CompactPirRequest",
            max_wire_bytes: MAX_COMPACT_PIR_WIRE_BYTES,
            repeated_caps: COMPACT_PIR_REPEATED,
            field_caps: COMPACT_PIR_FIELDS,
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
    } else if tid == TypeId::of::<proto::CluePublicKeyRegistration>() {
        Some(WirePolicy {
            name: "CluePublicKeyRegistration",
            max_wire_bytes: MAX_CLUE_PK_REG_WIRE_BYTES,
            repeated_caps: &[],
            field_caps: CLUE_PK_REG_FIELDS,
        })
    } else if tid == TypeId::of::<proto::OmrSessionKeyChunk>() {
        Some(WirePolicy {
            name: "OmrSessionKeyChunk",
            max_wire_bytes: MAX_SESSION_KEY_CHUNK_WIRE_BYTES,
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

impl<U: Message + Default + 'static> BoundedProstDecoder<U> {
    /// Decode one request from `buf`, applying [`WirePolicy`] then `prost`.
    ///
    /// Every path maps prost parse failures to a generic `INVALID_ARGUMENT`
    /// status. Scan-policy statuses from [`scan_proto_wire`] pass through.
    #[allow(clippy::result_large_err)]
    fn decode_wire<B: Buf>(&mut self, buf: &mut B) -> Result<Option<U>, Status> {
        let Some(policy) = policy_for::<U>() else {
            return decode_prost_message::<U>(buf, std::any::type_name::<U>()).map(Some);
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
            return decode_prost_message::<U>(buf, policy.name).map(Some);
        }

        if buf.chunk().len() >= total {
            scan_proto_wire(&buf.chunk()[..total], policy)?;
            decode_prost_message::<U>(buf, policy.name).map(Some)
        } else {
            let mut linear = vec![0u8; total];
            buf.copy_to_slice(&mut linear);
            decode_linear_message::<U>(&linear, policy).map(Some)
        }
    }
}

impl<U: Message + Default + 'static> Decoder for BoundedProstDecoder<U> {
    type Item = U;
    type Error = Status;

    fn decode(&mut self, buf: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        self.decode_wire(buf)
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

/// Decode `buf` with `prost` and hide parse detail from the client.
///
/// `tonic_prost::ProstDecoder` maps the same failures to `INTERNAL` and
/// includes the raw prost text. The parse error is logged on the server.
#[allow(clippy::result_large_err)]
fn decode_prost_message<U: Message + Default>(buf: impl Buf, type_name: &str) -> Result<U, Status> {
    U::decode(buf).map_err(|e| {
        tracing::debug!(
            target: "lightwalletd::bounded_codec",
            "{type_name} protobuf decode failed: {e}"
        );
        Status::invalid_argument("invalid protobuf message")
    })
}

/// Decode a copied request after the wire scan.
///
/// Prost parse detail is logged on the server. The client sees a generic
/// `INVALID_ARGUMENT` status.
#[allow(clippy::result_large_err)]
fn decode_linear_message<U: Message + Default>(
    linear: &[u8],
    policy: WirePolicy,
) -> Result<U, Status> {
    scan_proto_wire(linear, policy)?;
    decode_prost_message::<U>(linear, policy.name)
}

/// The checks of [`BoundedProstDecoder`], then `prost`, for tests and fuzzing.
#[cfg(any(test, fuzzing))]
#[allow(clippy::result_large_err)]
pub(crate) fn decode_bounded<U: Message + Default + 'static>(wire: &[u8]) -> Result<U, Status> {
    let policy = policy_for::<U>().expect("request type has a policy");
    if wire.len() > policy.max_wire_bytes {
        return Err(Status::invalid_argument("request is too large"));
    }
    decode_linear_message(wire, policy)
}

#[cfg(test)]
mod tests {
    use super::*;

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
            omr_clue: vec![0u8; MAX_OMR_CLUE_BYTES + 1],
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
    fn wire_scan_rejects_compact_pir_query_amplification() {
        let mut wire = Vec::new();
        for _ in 0..=MAX_OMR_QUERY_CIPHERTEXTS {
            wire.push((5 << 3) | 2);
            wire.push(0);
        }
        let policy = policy_for::<proto::CompactPirRequest>().unwrap();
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
            decode_bounded::<proto::Empty>(&oversized_scalar)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            decode_bounded::<proto::BlockRange>(&oversized_scalar)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            decode_bounded::<proto::TxHash>(&[0x0au8; MAX_HASH_REQUEST_WIRE_BYTES + 1])
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        // Response-only types are unrestricted by request wire policy.
        assert!(policy_for::<proto::CompactBlock>().is_none());
        assert!(
            decode_bounded::<proto::OmrSessionKeyChunk>(&vec![
                0u8;
                MAX_SESSION_KEY_CHUNK_WIRE_BYTES + 1
            ])
            .is_err()
        );
    }

    /// Build a decoder the same way [`BoundedProstCodec`] does.
    fn decoder_for<U: Message + Default + Send + 'static>() -> BoundedProstDecoder<U> {
        BoundedProstCodec::<U, U>::default().decoder()
    }

    /// Client status for a truncated protobuf frame must hide prost parse text.
    fn assert_sanitized_protobuf_error(err: &Status) {
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(err.message(), "invalid protobuf message");
        assert!(!err.message().contains("failed to decode"));
        assert!(!err.message().contains("buffer"));
        assert!(!err.message().to_ascii_lowercase().contains("prost"));
        assert!(
            !err.message()
                .to_ascii_lowercase()
                .contains("protobuf message:")
        );
    }

    /// Raw protobuf bytes used to feed truncated frames through tonic.
    #[derive(Clone, Default, Debug)]
    struct RawBytes(Vec<u8>);

    impl Message for RawBytes {
        fn encode_raw(&self, buf: &mut impl prost::bytes::BufMut)
        where
            Self: Sized,
        {
            buf.put_slice(&self.0);
        }

        fn merge_field(
            &mut self,
            tag: u32,
            wire_type: prost::encoding::WireType,
            buf: &mut impl Buf,
            ctx: prost::encoding::DecodeContext,
        ) -> Result<(), prost::DecodeError>
        where
            Self: Sized,
        {
            prost::encoding::skip_field(wire_type, tag, buf, ctx)
        }

        fn encoded_len(&self) -> usize {
            self.0.len()
        }

        fn clear(&mut self) {
            self.0.clear();
        }
    }

    /// Drive [`BoundedProstDecoder::decode`] through tonic framing.
    ///
    /// `DecodeBuf` is crate-private in tonic, so tests cannot construct it.
    /// [`tonic::Streaming`] builds a real decode buffer and calls `decode`.
    async fn decode_through_tonic<U>(payload: &[u8]) -> Result<U, Status>
    where
        U: Message + Default + Send + 'static,
    {
        let mut codec = BoundedProstCodec::<RawBytes, U>::default();
        let encoder = codec.encoder();
        let decoder = codec.decoder();
        let source =
            tokio_stream::iter(std::iter::once(Ok::<_, Status>(RawBytes(payload.to_vec()))));
        let body = tonic::codec::EncodeBody::new_client(encoder, source, None, None);
        let mut stream = tonic::Streaming::new_request(decoder, body, None, None);
        match stream.message().await {
            Ok(Some(msg)) => Ok(msg),
            Ok(None) => Err(Status::internal("decoder returned no message")),
            Err(err) => Err(err),
        }
    }

    #[tokio::test]
    async fn decoder_empty_policy_truncated_protobuf_is_invalid_argument() {
        // Empty has a wire-size policy and no repeated/field caps, so decode
        // takes the empty-policy branch and must still sanitize prost errors.
        let policy = policy_for::<proto::Empty>().unwrap();
        assert!(policy.repeated_caps.is_empty() && policy.field_caps.is_empty());

        let err = decode_through_tonic::<proto::Empty>(&[0x0a])
            .await
            .unwrap_err();
        assert_sanitized_protobuf_error(&err);
        assert!(decode_through_tonic::<proto::Empty>(&[]).await.is_ok());
    }

    #[tokio::test]
    async fn decoder_contiguous_truncated_protobuf_is_invalid_argument() {
        // HeightList has repeated-field caps, so a contiguous truncated frame
        // takes the scan-then-decode branch.
        let policy = policy_for::<proto::HeightList>().unwrap();
        assert!(!policy.repeated_caps.is_empty() || !policy.field_caps.is_empty());

        let err = decode_through_tonic::<proto::HeightList>(&[0x0a, 0x05, 0x01])
            .await
            .unwrap_err();
        assert_sanitized_protobuf_error(&err);
    }

    #[test]
    fn decoder_noncontiguous_truncated_protobuf_is_invalid_argument() {
        // Split the truncated HeightList frame so `chunk()` is shorter than
        // `remaining()`, matching the copied decode branch.
        let first = [0x0au8];
        let rest = [0x05, 0x01];
        let mut chained = first.as_slice().chain(rest.as_slice());
        assert!(chained.chunk().len() < chained.remaining());

        let mut decoder = decoder_for::<proto::HeightList>();
        let err = decoder.decode_wire(&mut chained).unwrap_err();
        assert_sanitized_protobuf_error(&err);
    }

    #[test]
    fn decoder_preserves_scan_proto_wire_status() {
        // Amplification rejected by the wire scan must keep the scan status,
        // not be rewritten as a generic prost parse failure.
        let mut wire = Vec::with_capacity(600);
        wire.push((1 << 3) | 2);
        wire.push(0x81);
        wire.push(0x04);
        wire.resize(wire.len() + 513, 0x00);

        let mut decoder = decoder_for::<proto::HeightList>();
        let err = decoder.decode_wire(&mut wire.as_slice()).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(
            err.message()
                .contains("repeated element count exceeds limit"),
            "scan status was rewritten: {}",
            err.message()
        );
        assert_ne!(err.message(), "invalid protobuf message");
    }

    #[test]
    fn noncontiguous_truncated_protobuf_is_invalid_argument() {
        // HeightList takes the scan-then-decode path. Split the truncated
        // frame so `chunk()` is shorter than `remaining()`, matching the
        // copied decode branch in `BoundedProstDecoder`.
        let first = [0x0au8];
        let rest = [0x05, 0x01];
        let mut chained = first.as_slice().chain(rest.as_slice());
        assert!(chained.chunk().len() < chained.remaining());

        let mut linear = vec![0u8; chained.remaining()];
        chained.copy_to_slice(&mut linear);
        let policy = policy_for::<proto::HeightList>().unwrap();
        let err = decode_linear_message::<proto::HeightList>(&linear, policy).unwrap_err();
        assert_sanitized_protobuf_error(&err);
    }
}
