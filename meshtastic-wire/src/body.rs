//! The `Data` body: the protobuf that becomes a frame's payload.
//!
//! A frame's payload is an encrypted `Data` message — `{portnum, payload, …}` — so
//! sending is: build a [`Data`], encode it here, encrypt the encoded bytes in place
//! with `meshtastic-crypto`, and hand header + ciphertext to
//! [`Frame`](crate::Frame). Receiving runs backwards. Both schemes are
//! length-preserving, so the encoded length computed here *is* the payload length
//! that ends up on the air.
//!
//! # The size gate is the point of this module
//!
//! A `Data` that fits its own field capacities can still be too big to transmit, and
//! upstream checks the **encoded** size rather than the field length. Both gates run
//! on `numbytes` from `pb_encode_to_bytes`:
//!
//! ```text
//! if (numbytes + MESHTASTIC_HEADER_LENGTH > MAX_LORA_PAYLOAD_LEN)                       // :825
//!     return meshtastic_Routing_Error_TOO_LARGE;                                        //  channel
//!
//! if (numbytes + MESHTASTIC_HEADER_LENGTH + MESHTASTIC_PKC_OVERHEAD > MAX_LORA_PAYLOAD_LEN)
//!     return meshtastic_Routing_Error_TOO_LARGE;                                        // :869 direct
//! ```
//!
//! (`src/mesh/Router.cpp`, in `perhapsEncode`.) So the bound depends on which scheme
//! will wrap the body — 239 bytes for a channel message, 227 for a direct one — which
//! is why [`encode`] takes a [`Scheme`] and will not guess.
//!
//! Do not confuse either with `signedDataFits` (`Router.cpp:749`), which asks a
//! different question: would this body *still* fit with a 64-byte XEdDSA signature
//! attached, deciding whether to sign a broadcast. It is not the transmit gate.
//!
//! `Data.payload`'s own 233-byte capacity is a third quantity again, and neither
//! implies nor is implied by the budget — see `meshtastic_crypto::budget`. Worked
//! example: `PortNum::PrivateApp` (256, a two-byte varint) with a full 233-byte
//! payload encodes to exactly 239 bytes, the entire channel budget, so setting one
//! more field on it makes it untransmittable while every field capacity is still
//! satisfied.

use meshtastic_crypto::budget::{MAX_CHANNEL_PLAINTEXT, MAX_PKC_PLAINTEXT};
use meshtastic_proto::heapless;
use meshtastic_proto::meshtastic_::{Data, PortNum};
use meshtastic_proto::micropb::{MessageDecode, MessageEncode, PbDecoder, PbEncoder};

#[cfg(feature = "debug")]
use core::fmt;

/// Which encryption scheme will wrap a body, and therefore how many bytes it may
/// encode to.
///
/// Named for the two cipher paths in `meshtastic-crypto`, and the same split
/// `specs/send.allium` makes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Scheme {
    /// A channel (group) message: AES-CTR, no overhead, so the body may use the whole
    /// frame budget.
    Channel,
    /// A direct message: X25519 + AES-256-CCM, which appends a tag and an
    /// extra-nonce, so the body must leave room for them.
    Direct,
}

impl Scheme {
    /// The largest encoded body this scheme can put on the air: 239 bytes for
    /// [`Scheme::Channel`], 227 for [`Scheme::Direct`].
    ///
    /// Both come from `meshtastic_crypto::budget`, which derives them from two
    /// firmware `#define`s. Nothing is subtracted here.
    #[must_use]
    pub const fn max_body_len(self) -> usize {
        match self {
            Self::Channel => MAX_CHANNEL_PLAINTEXT,
            Self::Direct => MAX_PKC_PLAINTEXT,
        }
    }
}

/// Builds a body carrying `payload` on `portnum`, leaving every other field at its
/// protobuf default.
///
/// A convenience for the common case; a caller needing `want_response`, `request_id`
/// or the other fields should construct [`Data`] directly and hand it to [`encode`],
/// which applies the same checks.
///
/// # Errors
/// * [`EncodeError::UnknownPortnum`] for `PortNum::UnknownApp` — see [`encode`];
/// * [`EncodeError::PayloadTooLong`] above `Data.payload`'s 233-byte capacity.
///   Note that clearing this is *not* enough to be transmittable: the encoded whole
///   still has to fit the scheme's budget, which [`encode`] is what checks.
pub fn new(portnum: PortNum, payload: &[u8]) -> Result<Data, EncodeError> {
    if portnum == PortNum::UnknownApp {
        return Err(EncodeError::UnknownPortnum);
    }

    let len = payload.len();
    let payload = heapless::Vec::from_slice(payload)
        .map_err(|_capacity| EncodeError::PayloadTooLong { len })?;

    Ok(Data {
        portnum,
        payload,
        ..Default::default()
    })
}

/// Encodes `body` into `out`, returning the number of bytes written — the length of
/// the payload that will go on the air.
///
/// # Errors
/// * [`EncodeError::UnknownPortnum`] if the portnum is `UnknownApp` (0). This is a
///   send-side guard against a guaranteed-useless transmission: 0 is the proto3
///   default, so it is *omitted* from the wire, and every receiver reads it back as
///   `UnknownApp` and rejects the frame (`Router.cpp:626` on the direct path, and
///   condition 3 of the channel loop's acceptance predicate). Better an error at the
///   call site than a frame nobody accepts.
/// * [`EncodeError::TooLarge`] if the encoded body exceeds
///   [`Scheme::max_body_len`] — upstream's `Routing_Error_TOO_LARGE`.
/// * [`EncodeError::BufferTooSmall`] if `out` cannot hold the encoded body.
pub fn encode(body: &Data, scheme: Scheme, out: &mut [u8]) -> Result<usize, EncodeError> {
    if body.portnum == PortNum::UnknownApp {
        return Err(EncodeError::UnknownPortnum);
    }

    // Sized with the real encoder, exactly as upstream does it — `compute_size` is
    // micropb's `pb_get_encoded_size`. Sizing against `payload.len()` instead would
    // miss the framing, and against the 233-byte capacity would reject bodies that
    // fit.
    let encoded = body.compute_size();
    let budget = scheme.max_body_len();
    if encoded > budget {
        return Err(EncodeError::TooLarge { encoded, budget });
    }

    let got = out.len();
    if got < encoded {
        return Err(EncodeError::BufferTooSmall {
            needed: encoded,
            got,
        });
    }

    // `PbWrite for &mut [u8]` consumes the slice as it writes, so what remains in the
    // writer afterwards is what was *left over*. The error arm is unreachable given
    // the check above, and is mapped rather than asserted for the reason CLAUDE.md
    // *Panics* gives: a wrong bound should cost an error value, not a device reset.
    let mut encoder = PbEncoder::new(out);
    body.encode(&mut encoder)
        .map_err(|()| EncodeError::BufferTooSmall {
            needed: encoded,
            got,
        })?;

    Ok(got - encoder.as_writer().len())
}

/// Decodes a body from `bytes` into `body`.
///
/// `body` is **reset first**, which is load-bearing rather than tidy: protobuf decode
/// has merge semantics, so decoding into a `Data` that already holds fields would
/// combine two messages. A receive path that reuses one buffer across a
/// trial-decryption loop — which is exactly what the channel loop does — would
/// otherwise carry fields from a failed candidate into the accepted one.
///
/// # Errors
/// * [`DecodeError::Malformed`] if the bytes are not a `Data` (truncated, bad tag, a
///   field over its capacity).
/// * [`DecodeError::UnknownPortnum`] if it decodes to portnum 0. Upstream treats this
///   identically to a parse failure — condition 3 of the channel-loop acceptance
///   predicate, and `Router.cpp:626` on the direct path — so it is reported
///   separately here only because "we refused a well-formed message" and "these bytes
///   were not a message" read differently in a log.
pub fn decode(body: &mut Data, bytes: &[u8]) -> Result<(), DecodeError> {
    *body = Data::default();

    let mut decoder = PbDecoder::new(bytes);
    body.decode(&mut decoder, bytes.len())
        .map_err(|_| DecodeError::Malformed)?;

    if body.portnum == PortNum::UnknownApp {
        return Err(DecodeError::UnknownPortnum);
    }

    Ok(())
}

/// A body could not be encoded for transmission.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum EncodeError {
    /// The portnum was `UnknownApp` (0), which no receiver accepts.
    UnknownPortnum,
    /// The payload exceeded `Data.payload`'s 233-byte capacity.
    PayloadTooLong {
        /// Payload length offered.
        len: usize,
    },
    /// The encoded body does not fit the scheme's share of a LoRa frame.
    TooLarge {
        /// Encoded size of the body.
        encoded: usize,
        /// The scheme's budget — see [`Scheme::max_body_len`].
        budget: usize,
    },
    /// The output buffer was smaller than the encoded body.
    BufferTooSmall {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        got: usize,
    },
}

#[cfg(feature = "debug")]
impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPortnum => {
                f.write_str("portnum is UNKNOWN_APP (0), which no receiver accepts")
            }
            Self::PayloadTooLong { len } => {
                write!(f, "payload of {len} bytes exceeds the 233-byte capacity")
            }
            Self::TooLarge { encoded, budget } => {
                write!(f, "encoded body is {encoded} bytes, budget is {budget}")
            }
            Self::BufferTooSmall { needed, got } => {
                write!(f, "buffer too small: need {needed} bytes, got {got}")
            }
        }
    }
}

#[cfg(feature = "debug")]
impl core::error::Error for EncodeError {}

/// A decrypted payload could not be read as a body.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum DecodeError {
    /// The bytes are not a well-formed `Data`.
    ///
    /// micropb's own error is deliberately not carried. It distinguishes truncation
    /// from a bad tag from a field over capacity, and no caller can act on the
    /// difference: on the channel path every one of them means "wrong key, try the
    /// next channel", and on the direct path every one of them is terminal.
    Malformed,
    /// It decoded, but to portnum 0 — see [`decode`].
    UnknownPortnum,
}

#[cfg(feature = "debug")]
impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("not a well-formed Data message"),
            Self::UnknownPortnum => f.write_str("decoded to portnum UNKNOWN_APP (0)"),
        }
    }
}

#[cfg(feature = "debug")]
impl core::error::Error for DecodeError {}

/// `Data.payload`'s capacity, from upstream's `mesh.options:24`. Named so the
/// relations below can be asserted rather than described.
const DATA_PAYLOAD_CAPACITY: usize = 233;

// The two schemes really do differ, and by the PKC overhead exactly — if these ever
// collapse to one number, `encode` no longer needs a `Scheme` and this module's whole
// shape is wrong.
const _: () = assert!(Scheme::Channel.max_body_len() == 239);
const _: () = assert!(Scheme::Direct.max_body_len() == 227);
const _: () = assert!(Scheme::Channel.max_body_len() > Scheme::Direct.max_body_len());

// A full payload cannot use the whole channel budget: six bytes are left for `Data`'s
// own framing, which is enough for a two-byte portnum varint and a two-byte length
// prefix and *nothing else*. This is the arithmetic behind the worked example in the
// module docs, and the reason the gate is on the encoded size.
const _: () = assert!(DATA_PAYLOAD_CAPACITY < Scheme::Channel.max_body_len());
const _: () = assert!(Scheme::Channel.max_body_len() - DATA_PAYLOAD_CAPACITY == 6);

// A full payload does not fit a direct message at all, whatever the framing.
const _: () = assert!(DATA_PAYLOAD_CAPACITY > Scheme::Direct.max_body_len());

#[cfg(test)]
mod tests {
    use super::*;

    /// `PortNum::PrivateApp` is 256 — a two-byte varint, which is what makes the
    /// exact-budget cases below land where they do.
    const PRIVATE: PortNum = PortNum::PrivateApp;
    const TEXT: PortNum = PortNum::TextMessageApp;

    #[test]
    fn round_trips() {
        let body = new(TEXT, b"the mesh is the message").unwrap();

        let mut out = [0u8; 255];
        let len = encode(&body, Scheme::Channel, &mut out).unwrap();

        let mut decoded = Data::default();
        decode(&mut decoded, &out[..len]).unwrap();
        assert_eq!(decoded.portnum, TEXT);
        assert_eq!(decoded.payload.as_slice(), b"the mesh is the message");
    }

    #[test]
    fn the_written_length_is_the_computed_size() {
        // The gate is applied to `compute_size()` before anything is written, so if
        // the two ever disagreed the check would be guarding the wrong number.
        for len in [0, 1, 127, 128, 200, DATA_PAYLOAD_CAPACITY] {
            let payload = [0xA5u8; DATA_PAYLOAD_CAPACITY];
            let body = new(TEXT, &payload[..len]).unwrap();

            let mut out = [0u8; 255];
            assert_eq!(
                encode(&body, Scheme::Channel, &mut out).unwrap(),
                body.compute_size(),
                "payload length {len}"
            );
        }
    }

    #[test]
    fn a_full_payload_on_a_two_byte_portnum_is_exactly_the_channel_budget() {
        // 3 bytes of portnum (tag + 2-byte varint) + 3 of payload framing (tag +
        // 2-byte length) + 233 = 239, the whole budget, with nothing to spare.
        let body = new(PRIVATE, &[0x5Au8; DATA_PAYLOAD_CAPACITY]).unwrap();
        assert_eq!(body.compute_size(), Scheme::Channel.max_body_len());

        let mut out = [0u8; 255];
        assert_eq!(encode(&body, Scheme::Channel, &mut out), Ok(239));
    }

    #[test]
    fn one_more_field_makes_that_body_untransmittable() {
        // Every field capacity is still satisfied; only the encoded total moved. This
        // is the failure a `payload.len()`-based check cannot see.
        let mut body = new(PRIVATE, &[0x5Au8; DATA_PAYLOAD_CAPACITY]).unwrap();
        body.want_response = true;

        let mut out = [0u8; 255];
        assert_eq!(
            encode(&body, Scheme::Channel, &mut out),
            Err(EncodeError::TooLarge {
                encoded: 241,
                budget: 239
            })
        );
    }

    #[test]
    fn the_scheme_changes_the_answer() {
        // A body in the 228..=239 window is transmittable as a channel message and
        // not as a direct one. Nothing about the body differs — only the scheme.
        let body = new(TEXT, &[0u8; 230]).unwrap();
        let encoded = body.compute_size();
        assert_eq!(encoded, 235); // 2 portnum + 3 payload framing + 230

        let mut out = [0u8; 255];
        assert_eq!(encode(&body, Scheme::Channel, &mut out), Ok(encoded));
        assert_eq!(
            encode(&body, Scheme::Direct, &mut out),
            Err(EncodeError::TooLarge {
                encoded,
                budget: 227
            })
        );
    }

    #[test]
    fn the_largest_direct_body_fits_exactly() {
        // 227 - 2 (portnum) - 3 (payload framing) = 222.
        let body = new(TEXT, &[0u8; 222]).unwrap();
        assert_eq!(body.compute_size(), Scheme::Direct.max_body_len());

        let mut out = [0u8; 255];
        assert_eq!(encode(&body, Scheme::Direct, &mut out), Ok(227));

        let one_more = new(TEXT, &[0u8; 223]).unwrap();
        assert!(matches!(
            encode(&one_more, Scheme::Direct, &mut out),
            Err(EncodeError::TooLarge { .. })
        ));
    }

    #[test]
    fn a_payload_over_capacity_is_rejected_before_anything_else() {
        assert_eq!(
            new(TEXT, &[0u8; DATA_PAYLOAD_CAPACITY + 1]),
            Err(EncodeError::PayloadTooLong {
                len: DATA_PAYLOAD_CAPACITY + 1
            })
        );
    }

    #[test]
    fn portnum_zero_is_refused_on_both_sides() {
        assert_eq!(
            new(PortNum::UnknownApp, b"x"),
            Err(EncodeError::UnknownPortnum)
        );

        let mut body = new(TEXT, b"x").unwrap();
        body.portnum = PortNum::UnknownApp;
        let mut out = [0u8; 64];
        assert_eq!(
            encode(&body, Scheme::Channel, &mut out),
            Err(EncodeError::UnknownPortnum)
        );

        // And the reason it is refused: 0 is the proto3 default, so it does not
        // appear on the wire at all and comes back as UnknownApp. Encoded here
        // through micropb directly, bypassing this module's guard.
        let len = {
            let mut encoder = PbEncoder::new(out.as_mut_slice());
            body.encode(&mut encoder).unwrap();
            64 - encoder.as_writer().len()
        };
        let mut decoded = Data::default();
        assert_eq!(
            decode(&mut decoded, &out[..len]),
            Err(DecodeError::UnknownPortnum)
        );
    }

    #[test]
    fn an_empty_body_decodes_to_unknown_portnum() {
        // Not `Malformed`: zero bytes is a valid encoding of an all-defaults `Data`.
        let mut decoded = Data::default();
        assert_eq!(decode(&mut decoded, &[]), Err(DecodeError::UnknownPortnum));
    }

    #[test]
    fn garbage_is_malformed() {
        let mut decoded = Data::default();
        // Field 2 (payload) claiming 200 bytes with none following.
        assert_eq!(
            decode(&mut decoded, &[18, 200, 1]),
            Err(DecodeError::Malformed)
        );
        // Field number 0 is illegal in protobuf.
        assert_eq!(decode(&mut decoded, &[0]), Err(DecodeError::Malformed));
    }

    #[test]
    fn a_payload_over_capacity_on_the_wire_is_malformed() {
        // 234 bytes in the payload field: legal protobuf, over `Data.payload`'s
        // capacity, so micropb refuses it rather than truncating.
        let mut bytes = [0u8; 240];
        bytes[0] = 18; // field 2, length-delimited
        bytes[1] = 0xEA; // 234 as a two-byte varint
        bytes[2] = 0x01;

        let mut decoded = Data::default();
        assert_eq!(decode(&mut decoded, &bytes), Err(DecodeError::Malformed));
    }

    #[test]
    fn decode_clears_the_target_first() {
        // The merge-semantics trap: a receive path reusing one `Data` across a
        // trial-decryption loop must not inherit fields from a failed candidate.
        let mut body = new(PRIVATE, b"stale").unwrap();
        body.want_response = true;
        body.dest = 0xDEAD_BEEF;

        let fresh = new(TEXT, b"fresh").unwrap();
        let mut out = [0u8; 64];
        let len = encode(&fresh, Scheme::Channel, &mut out).unwrap();

        decode(&mut body, &out[..len]).unwrap();
        assert_eq!(body.portnum, TEXT);
        assert_eq!(body.payload.as_slice(), b"fresh");
        assert!(!body.want_response, "stale field survived the decode");
        assert_eq!(body.dest, 0, "stale field survived the decode");
    }

    #[test]
    fn a_buffer_one_byte_short_is_rejected() {
        let body = new(TEXT, b"0123456789").unwrap();
        let encoded = body.compute_size();

        let mut out = [0u8; 64];
        assert_eq!(
            encode(&body, Scheme::Channel, &mut out[..encoded - 1]),
            Err(EncodeError::BufferTooSmall {
                needed: encoded,
                got: encoded - 1
            })
        );
        assert_eq!(
            encode(&body, Scheme::Channel, &mut out[..encoded]),
            Ok(encoded)
        );
    }
}
