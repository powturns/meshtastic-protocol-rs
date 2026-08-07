//! The `Data` body: the protobuf that becomes a frame's payload.
//!
//! A frame's payload is an encrypted `Data` message — `{portnum, payload, …}` — so
//! sending is: build a [`Data`], encode it here, encrypt the encoded bytes in place
//! with `meshtastic-crypto`, and hand header + ciphertext to
//! [`Frame`](crate::Frame). Receiving runs backwards.
//!
//! [`encode`] returns the length of the **body**, which is the length of the frame's
//! payload only for [`Scheme::Channel`] — AES-CTR is a keystream XOR, so it preserves
//! length. [`Scheme::Direct`] does not: AES-CCM's tag and the extra-nonce add
//! [`PKC_OVERHEAD`](meshtastic_crypto::budget::PKC_OVERHEAD) bytes *after* this
//! module has run, which is exactly why the two schemes have different budgets.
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
//! implies nor is implied by the budget — see `meshtastic_crypto::budget`. The
//! sharpest illustration is that **a full-capacity payload can never be sent at
//! all**: the cheapest possible framing around 233 bytes is 7 bytes (2 portnum,
//! 3 payload tag + two-byte length, 2 origin bitfield), and 233 + 7 = 240 > 239. A
//! `Data` can satisfy every field capacity it has and still have no legal encoding.
//!
//! # The origin bitfield, which is not optional
//!
//! [`encode`] stamps `Data.bitfield` before sizing, mirroring `perhapsEncode`'s
//! `isFromUs` branch (`src/mesh/Router.cpp:763-770`):
//!
//! ```text
//! p->decoded.has_bitfield = true;
//! p->decoded.bitfield |= (config.lora.config_ok_to_mqtt << BITFIELD_OK_TO_MQTT_SHIFT);
//! p->decoded.bitfield |= (p->decoded.want_response << BITFIELD_WANT_RESPONSE_SHIFT);
//! p->decoded.xeddsa_signature.size = 0;
//! ```
//!
//! Omitting it is not a cosmetic difference. Current firmware uses the bitfield's
//! *presence* to tell a modern zero-hop packet from a pre-2.3.0 sender that never
//! populated `hop_start` — `classifyHopStart` (`src/mesh/NodeDB.cpp:3065`) returns
//! `VALID` for `hop_start == 0` **only** if the decoded packet has one — and
//! `Router::handleReceived` drops anything not `VALID` after decryption, before
//! modules, phone delivery, MQTT and rebroadcast (`Router.cpp:967-977`, under
//! `MESHTASTIC_PREHOP_DROP`, which defaults to 1 at `src/configuration.h:88`). So a
//! zero-hop-limit frame without a bitfield decrypts correctly at every receiver and
//! is then silently discarded. A frame with `hop_start > 0` is `VALID` regardless,
//! which is why this is invisible until someone sends with [`HopLimit::ZERO`].
//!
//! Two lesser consequences apply to *every* packet, not just zero-hop ones: no MQTT
//! gateway uplinks a packet with no bitfield (`src/mqtt/MQTT.cpp:701` treats absence
//! as "do not uplink"), and receivers OR the want-response bit back into the field
//! (`Router.cpp:680-681`), so the two must agree.
//!
//! It costs 2 bytes on the wire — field 9, a one-byte varint plus its tag, emitted on
//! *presence* rather than on being non-zero. That is why it has to be stamped before
//! the size gate rather than after: sizing without it would measure two bytes less
//! than the sender it is imitating.
//!
//! [`HopLimit::ZERO`]: crate::HopLimit::ZERO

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

/// Whether the originator consents to this packet being uplinked to MQTT.
///
/// Becomes bit 0 of the origin bitfield. Upstream takes it from
/// `config.lora.config_ok_to_mqtt` (`src/mesh/Router.cpp:765`), which is node
/// configuration this crate holds none of — hence a parameter rather than a default.
///
/// An enum rather than a `bool` because the call site should say which way round it
/// is: `OkToMqtt::Denied` is unambiguous where `false` is not.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum OkToMqtt {
    /// The packet may be uplinked to MQTT by a gateway that hears it.
    Allowed,
    /// It may not. Note this is a *request*, honoured by well-behaved gateways —
    /// anyone holding the channel key can still read and republish the packet.
    Denied,
}

/// `BITFIELD_OK_TO_MQTT_SHIFT` is 0 (`src/mesh/Router.h:202-205`).
const BITFIELD_OK_TO_MQTT_MASK: u8 = 1 << 0;
/// `BITFIELD_WANT_RESPONSE_SHIFT` is 1 (`src/mesh/Router.h:202-205`).
const BITFIELD_WANT_RESPONSE_MASK: u8 = 1 << 1;

/// Stamps the fields upstream sets on a packet it originates, before sizing it.
///
/// See the module docs for why the bitfield is mandatory and why this has to happen
/// on the near side of the size gate.
fn stamp_origin(body: &mut Data, ok_to_mqtt: OkToMqtt) {
    let mut bitfield = 0u8;
    if matches!(ok_to_mqtt, OkToMqtt::Allowed) {
        bitfield |= BITFIELD_OK_TO_MQTT_MASK;
    }
    if body.want_response {
        bitfield |= BITFIELD_WANT_RESPONSE_MASK;
    }
    body.set_bitfield(bitfield);

    // Upstream clears this on every originated packet — "We own signing for packets
    // we originate; discard any signature a client preset" (`Router.cpp:767-770`).
    // The reason is in its comment: a stale or garbage signature "would hard-fail
    // verification at every XEdDSA-enabled receiver that knows our key". This crate
    // never signs, so the field is always cleared rather than sometimes filled.
    body.xeddsa_signature.clear();
}

/// Builds a body carrying `payload` on `portnum`, leaving every other field at its
/// protobuf default.
///
/// A convenience for the common case; a caller needing `want_response`, `request_id`
/// or the other fields should construct [`Data`] directly and hand it to [`encode`],
/// which applies the same checks.
///
/// The result is **not yet stamped** with the origin bitfield — [`encode`] does that,
/// because the bit values depend on node configuration this crate does not hold. So
/// `compute_size()` on the returned body reads two bytes short of what will go on the
/// air; ask [`encode`] for the real length rather than pre-computing it.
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

/// Stamps the origin bitfield on `body`, then encodes it into `out`, returning the
/// number of bytes written — the length of the plaintext handed to the cipher.
///
/// Takes `&mut Data` because upstream mutates the message before encoding it and the
/// mutation changes its size: `perhapsEncode` sets the bitfield and clears any
/// preset signature *before* `pb_encode_to_bytes`, so the bytes it then gates are
/// the stamped ones. Doing it here rather than leaving it to the caller is the point
/// — an unstamped body is silently dropped by current firmware when `hop_start` is
/// zero, and nothing in a round-trip test can see that. Stamping is idempotent, so
/// re-encoding the same body is safe.
///
/// Note the return is the length of the *body*, not of the frame. For
/// [`Scheme::Direct`] the cipher then appends
/// [`PKC_OVERHEAD`](meshtastic_crypto::budget::PKC_OVERHEAD) more bytes, so the frame
/// is 12 bytes longer than `HEADER_LEN + this`.
///
/// # Errors
/// * [`EncodeError::UnknownPortnum`] if the portnum is `UnknownApp` (0). This is a
///   send-side guard against a guaranteed-useless transmission: 0 is the proto3
///   default, so it is *omitted* from the wire, and every receiver reads it back as
///   `UnknownApp` and rejects the frame (`Router.cpp:606-626` on the direct path, and
///   the `portnum != UNKNOWN_APP` condition of the channel loop's acceptance
///   predicate). Better an error at the call site than a frame nobody accepts.
/// * [`EncodeError::TooLarge`] if the encoded body exceeds
///   [`Scheme::max_body_len`] — upstream's `Routing_Error_TOO_LARGE`.
/// * [`EncodeError::BufferTooSmall`] if `out` cannot hold the encoded body.
pub fn encode(
    body: &mut Data,
    scheme: Scheme,
    ok_to_mqtt: OkToMqtt,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    if body.portnum == PortNum::UnknownApp {
        return Err(EncodeError::UnknownPortnum);
    }

    stamp_origin(body, ok_to_mqtt);

    // Sized with the real encoder, exactly as upstream does it — `compute_size` is
    // micropb's `pb_get_encoded_size`. Sizing against `payload.len()` instead would
    // miss the framing, and against the 233-byte capacity would reject bodies that
    // fit. It must run after `stamp_origin`, which adds two bytes.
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

/// `Data.payload`'s capacity, from upstream's `mesh.options:24`.
///
/// A restatement, not a definition: `meshtastic-proto` owns this number, and the
/// generated field really is a `heapless::Vec<u8, 233>`. It is written out here so
/// the relations below can be *asserted* rather than only described — and
/// `the_payload_capacity_constant_matches_the_generated_type` reads the real capacity
/// off `Data` so this copy cannot drift silently, which a `const` assertion between
/// two hand-written literals could not catch.
const DATA_PAYLOAD_CAPACITY: usize = 233;

/// The smallest framing any sendable body can have: 2 bytes of portnum (tag + a
/// one-byte varint), 3 for the payload field at any length ≥ 128 (tag + a two-byte
/// length), and 2 for the origin bitfield. Portnum 0 is refused and the bitfield is
/// mandatory, so nothing legal is cheaper than this.
const MIN_FRAMING: usize = 2 + 3 + 2;

// The two schemes really do differ, and by the PKC overhead exactly — if these ever
// collapse to one number, `encode` no longer needs a `Scheme` and this module's whole
// shape is wrong.
const _: () = assert!(Scheme::Channel.max_body_len() == 239);
const _: () = assert!(Scheme::Direct.max_body_len() == 227);
const _: () = assert!(Scheme::Channel.max_body_len() > Scheme::Direct.max_body_len());

// **A full-capacity payload has no legal encoding at all.** Six bytes are left over
// the channel budget, and the cheapest framing needs seven. That is the sharpest form
// of this module's whole point: `Data.payload`'s capacity and the frame budget are
// different quantities, and satisfying the first says nothing about the second. If
// this ever stops holding, the worked example in the module docs is wrong.
const _: () = assert!(DATA_PAYLOAD_CAPACITY < Scheme::Channel.max_body_len());
const _: () = assert!(DATA_PAYLOAD_CAPACITY + MIN_FRAMING > Scheme::Channel.max_body_len());

// A full payload does not fit a direct message even before framing.
const _: () = assert!(DATA_PAYLOAD_CAPACITY > Scheme::Direct.max_body_len());

#[cfg(test)]
mod tests {
    use super::*;

    /// `PortNum::PrivateApp` is 256 — a two-byte varint, which is what makes the
    /// exact-budget cases below land where they do.
    const PRIVATE: PortNum = PortNum::PrivateApp;
    const TEXT: PortNum = PortNum::TextMessageApp;

    #[test]
    fn the_payload_capacity_constant_matches_the_generated_type() {
        // `DATA_PAYLOAD_CAPACITY` is a restatement of a number `meshtastic-proto`
        // owns, and every size claim in this module is built on it. Read it off the
        // real field so an upstream `mesh.options` change fails here rather than
        // silently invalidating the budget arithmetic — a `const` assertion between
        // two hand-written 233s could not catch that.
        assert_eq!(Data::default().payload.capacity(), DATA_PAYLOAD_CAPACITY);
    }

    #[test]
    fn round_trips() {
        let mut body = new(TEXT, b"the mesh is the message").unwrap();

        let mut out = [0u8; 255];
        let len = encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out).unwrap();

        let mut decoded = Data::default();
        decode(&mut decoded, &out[..len]).unwrap();
        assert_eq!(decoded.portnum, TEXT);
        assert_eq!(decoded.payload.as_slice(), b"the mesh is the message");
    }

    #[test]
    fn the_origin_bitfield_survives_to_the_receiver() {
        // The whole point of stamping: a receiver must be able to *see* the bitfield,
        // because its presence is what `classifyHopStart` tests. Encoded on presence,
        // so it is on the wire even when every bit in it is zero.
        for (consent, want_response, expected) in [
            (OkToMqtt::Denied, false, 0b00),
            (OkToMqtt::Allowed, false, 0b01),
            (OkToMqtt::Denied, true, 0b10),
            (OkToMqtt::Allowed, true, 0b11),
        ] {
            let mut body = new(TEXT, b"x").unwrap();
            body.want_response = want_response;

            let mut out = [0u8; 64];
            let len = encode(&mut body, Scheme::Channel, consent, &mut out).unwrap();

            let mut decoded = Data::default();
            decode(&mut decoded, &out[..len]).unwrap();
            assert_eq!(
                decoded.bitfield().copied(),
                Some(expected),
                "consent {consent:?}, want_response {want_response}"
            );
        }
    }

    #[test]
    fn stamping_costs_two_bytes_and_is_counted_before_the_gate() {
        // If the bitfield were stamped *after* sizing, the gate would pass a body two
        // bytes larger than it measured — and every body in the top two bytes of the
        // budget would go out over-long.
        let mut body = new(TEXT, b"x").unwrap();
        let unstamped = body.compute_size();

        let mut out = [0u8; 64];
        let written = encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out).unwrap();

        assert_eq!(written, unstamped + 2);
        assert_eq!(
            written,
            body.compute_size(),
            "the gate measured what it wrote"
        );
    }

    #[test]
    fn stamping_clears_a_preset_signature() {
        // Upstream discards a client-preset signature on every originated packet: a
        // stale one hard-fails verification at receivers that know our key.
        let mut body = new(TEXT, b"x").unwrap();
        body.xeddsa_signature = heapless::Vec::from_slice(&[0xAA; 64]).unwrap();

        let mut out = [0u8; 128];
        encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out).unwrap();
        assert!(body.xeddsa_signature.is_empty());
    }

    #[test]
    fn the_written_length_is_the_computed_size() {
        // The gate is applied to `compute_size()` before anything is written, so if
        // the two ever disagreed the check would be guarding the wrong number.
        for len in [0, 1, 127, 128, 200, 232] {
            let payload = [0xA5u8; DATA_PAYLOAD_CAPACITY];
            let mut body = new(TEXT, &payload[..len]).unwrap();

            let mut out = [0u8; 255];
            assert_eq!(
                encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out).unwrap(),
                body.compute_size(),
                "payload length {len}"
            );
        }
    }

    #[test]
    fn a_full_capacity_payload_has_no_legal_encoding() {
        // The sharpest statement of this module's point. 233 satisfies the field
        // capacity exactly and cannot be sent at all: the cheapest framing is 7 bytes
        // (2 portnum + 3 payload + 2 bitfield) and only 6 are left over the budget.
        let mut body = new(TEXT, &[0x5Au8; DATA_PAYLOAD_CAPACITY]).unwrap();

        let mut out = [0u8; 255];
        assert_eq!(
            encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out),
            Err(EncodeError::TooLarge {
                encoded: DATA_PAYLOAD_CAPACITY + MIN_FRAMING,
                budget: 239
            })
        );
    }

    #[test]
    fn the_largest_channel_body_fits_exactly() {
        // 239 - 7 = 232 on a one-byte portnum.
        let mut body = new(TEXT, &[0x5Au8; 232]).unwrap();

        let mut out = [0u8; 255];
        assert_eq!(
            encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out),
            Ok(239)
        );

        // A two-byte portnum costs one more, so the same payload no longer fits.
        let mut wider = new(PRIVATE, &[0x5Au8; 232]).unwrap();
        assert_eq!(
            encode(&mut wider, Scheme::Channel, OkToMqtt::Denied, &mut out),
            Err(EncodeError::TooLarge {
                encoded: 240,
                budget: 239
            })
        );
    }

    #[test]
    fn one_more_field_makes_a_fitting_body_untransmittable() {
        // Every field capacity is still satisfied; only the encoded total moved. This
        // is the failure a `payload.len()`-based check cannot see.
        let mut body = new(TEXT, &[0x5Au8; 232]).unwrap();
        body.want_response = true;
        body.dest = 0xDEAD_BEEF;

        let mut out = [0u8; 255];
        assert_eq!(
            encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out),
            Err(EncodeError::TooLarge {
                // + 2 for `want_response` and + 5 for the fixed32 `dest`. Note
                // `want_response` costs its own two bytes *as well as* setting a
                // bitfield bit — upstream writes both and ORs them back together on
                // receive, so the bit is redundancy, not a saving.
                encoded: 246,
                budget: 239
            })
        );
    }

    #[test]
    fn the_scheme_changes_the_answer() {
        // A body in the 228..=239 window is transmittable as a channel message and
        // not as a direct one. Nothing about the body differs — only the scheme.
        let mut body = new(TEXT, &[0u8; 230]).unwrap();

        let mut out = [0u8; 255];
        let encoded = encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out).unwrap();
        assert_eq!(encoded, 237); // 2 portnum + 3 payload framing + 230 + 2 bitfield

        assert_eq!(
            encode(&mut body, Scheme::Direct, OkToMqtt::Denied, &mut out),
            Err(EncodeError::TooLarge {
                encoded,
                budget: 227
            })
        );
    }

    #[test]
    fn the_largest_direct_body_fits_exactly() {
        // 227 - 7 = 220.
        let mut body = new(TEXT, &[0u8; 220]).unwrap();

        let mut out = [0u8; 255];
        assert_eq!(
            encode(&mut body, Scheme::Direct, OkToMqtt::Denied, &mut out),
            Ok(227)
        );

        let mut one_more = new(TEXT, &[0u8; 221]).unwrap();
        assert!(matches!(
            encode(&mut one_more, Scheme::Direct, OkToMqtt::Denied, &mut out),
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
            encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut out),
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

        let mut fresh = new(TEXT, b"fresh").unwrap();
        let mut out = [0u8; 64];
        let len = encode(&mut fresh, Scheme::Channel, OkToMqtt::Denied, &mut out).unwrap();

        decode(&mut body, &out[..len]).unwrap();
        assert_eq!(body.portnum, TEXT);
        assert_eq!(body.payload.as_slice(), b"fresh");
        assert!(!body.want_response, "stale field survived the decode");
        assert_eq!(body.dest, 0, "stale field survived the decode");
    }

    #[test]
    fn a_buffer_one_byte_short_is_rejected() {
        let mut body = new(TEXT, b"0123456789").unwrap();
        // Post-stamp size: `new` has not stamped yet, so ask by encoding once.
        let mut probe = [0u8; 64];
        let encoded = encode(&mut body, Scheme::Channel, OkToMqtt::Denied, &mut probe).unwrap();

        let mut out = [0u8; 64];
        assert_eq!(
            encode(
                &mut body,
                Scheme::Channel,
                OkToMqtt::Denied,
                &mut out[..encoded - 1]
            ),
            Err(EncodeError::BufferTooSmall {
                needed: encoded,
                got: encoded - 1
            })
        );
        assert_eq!(
            encode(
                &mut body,
                Scheme::Channel,
                OkToMqtt::Denied,
                &mut out[..encoded]
            ),
            Ok(encoded)
        );
    }
}
