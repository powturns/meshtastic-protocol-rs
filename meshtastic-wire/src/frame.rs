//! A whole on-air frame: the header plus the payload that follows it.

use meshtastic_crypto::budget::{HEADER_LEN, LORA_MAX_PAYLOAD, MAX_ENCRYPTED_PAYLOAD};

use crate::error::{DecodeError, EncodeError};
use crate::header::FrameHeader;

/// A frame as it appears on the air: a [`FrameHeader`] followed immediately by its
/// payload, borrowed rather than copied.
///
/// The payload is opaque here. It is the *encrypted* body on a real frame — a
/// serialized `Data` protobuf that `meshtastic-crypto` has encrypted in place — and
/// this crate neither encrypts nor parses it. There is no length prefix on the wire:
/// the payload is however many bytes follow the header, which is why decoding needs
/// the frame length and why a truncated frame is indistinguishable from a short one.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Frame<'a> {
    header: FrameHeader,
    payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Pairs a header with a payload.
    ///
    /// Deliberately unvalidated: the length and sender checks live in
    /// [`Frame::encode`], where the buffer check has to happen anyway, so there is
    /// one place to look rather than two that can disagree.
    #[must_use]
    pub const fn new(header: FrameHeader, payload: &'a [u8]) -> Self {
        Self { header, payload }
    }

    /// Splits a received frame into header and payload.
    ///
    /// # Errors
    /// * [`DecodeError::TooShort`] below 16 bytes;
    /// * [`DecodeError::TooLong`] above the 255-byte LoRa maximum;
    /// * [`DecodeError::MissingSender`] if `from` is zero.
    ///
    /// Note what is *not* an error: an empty payload (a 16-byte frame decodes
    /// cleanly, and rejecting it is the next layer's call), a zero packet id, and an
    /// unknown channel hash. This layer reports what the bytes say.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let len = bytes.len();
        if len > LORA_MAX_PAYLOAD {
            return Err(DecodeError::TooLong { len });
        }

        // Handles the short case and yields the fixed-size array in one step, so
        // there is no infallible-but-fallible-looking `try_into` to unwrap.
        let Some((header, payload)) = bytes.split_first_chunk::<HEADER_LEN>() else {
            return Err(DecodeError::TooShort { len });
        };

        let header = FrameHeader::decode(header);
        if header.from().0 == 0 {
            return Err(DecodeError::MissingSender);
        }

        Ok(Self { header, payload })
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> &FrameHeader {
        &self.header
    }

    /// The payload following the header — still encrypted on a real frame.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Bytes this frame occupies on the air: header + payload.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    /// Writes the frame into `out`, returning the number of bytes written.
    ///
    /// Serializing into a caller-provided buffer rather than returning an owned one
    /// is the no-alloc API shape this workspace uses throughout; a caller with a
    /// radio driver already has the transmit buffer.
    ///
    /// # Errors
    /// * [`EncodeError::MissingSender`] if `from` is zero — upstream asserts this;
    /// * [`EncodeError::PayloadTooLong`] above 239 bytes, the frame budget;
    /// * [`EncodeError::BufferTooSmall`] if `out` is shorter than
    ///   [`Frame::encoded_len`].
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        if self.header.from().0 == 0 {
            return Err(EncodeError::MissingSender);
        }

        let len = self.payload.len();
        if len > MAX_ENCRYPTED_PAYLOAD {
            return Err(EncodeError::PayloadTooLong { len });
        }

        // The two `ok_or_else`es below ARE the buffer check — there is no separate
        // `out.len() < needed` guard above, and both arms are reachable and tested
        // (`a_buffer_with_no_room_for_the_header_is_rejected` hits the first,
        // `a_buffer_one_byte_short_is_rejected` the second). Do not "simplify" either
        // into an `expect`: on target that is a device reset for any caller who
        // passes a short buffer. Written this way so the bounds check and the error
        // are the same operation, rather than a check that a later `expect` trusts.
        let needed = self.encoded_len();
        let got = out.len();
        let too_small = || EncodeError::BufferTooSmall { needed, got };

        let (header, rest) = out
            .split_first_chunk_mut::<HEADER_LEN>()
            .ok_or_else(too_small)?;
        let body = rest.get_mut(..len).ok_or_else(too_small)?;

        *header = self.header.encode();
        body.copy_from_slice(self.payload);

        Ok(needed)
    }
}

// What makes `DecodeError::TooLong` sufficient: a frame within the physical maximum
// cannot carry an over-budget payload, so `decode` needs no second length check and
// `Frame::payload` is bounded by construction.
//
// Stated against a literal on purpose. The obvious spelling —
// `LORA_MAX_PAYLOAD - HEADER_LEN == MAX_ENCRYPTED_PAYLOAD` — is a tautology, because
// that subtraction is precisely how `budget` *defines* `MAX_ENCRYPTED_PAYLOAD`; it
// would hold whatever either root became, and so could never fire. This form checks
// the thing the code below actually relies on.
const _: () = assert!(LORA_MAX_PAYLOAD - HEADER_LEN == 239);
const _: () = assert!(MAX_ENCRYPTED_PAYLOAD == 239);

#[cfg(test)]
mod tests {
    use meshtastic_crypto::{ChannelHash, NodeNum, PacketId};

    use super::*;
    use crate::flags::{Flags, HopLimit};

    fn header() -> FrameHeader {
        FrameHeader::new(
            NodeNum(u32::MAX),
            NodeNum(0x1234_5678),
            PacketId(7),
            Flags::originating(HopLimit::RELIABLE),
            ChannelHash(0x08),
        )
    }

    #[test]
    fn round_trips_a_frame() {
        let payload = [0xAAu8; 32];
        let frame = Frame::new(header(), &payload);

        let mut out = [0u8; LORA_MAX_PAYLOAD];
        let written = frame.encode(&mut out).unwrap();
        assert_eq!(written, HEADER_LEN + payload.len());

        let decoded = Frame::decode(&out[..written]).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.payload(), &payload);
    }

    #[test]
    fn an_empty_payload_is_a_legal_frame() {
        let frame = Frame::new(header(), &[]);
        let mut out = [0u8; HEADER_LEN];
        assert_eq!(frame.encode(&mut out), Ok(HEADER_LEN));

        let decoded = Frame::decode(&out).unwrap();
        assert_eq!(decoded.payload(), &[] as &[u8]);
        assert_eq!(decoded.encoded_len(), HEADER_LEN);
    }

    #[test]
    fn the_maximum_payload_fills_a_frame_exactly() {
        let payload = [0x5Au8; MAX_ENCRYPTED_PAYLOAD];
        let frame = Frame::new(header(), &payload);

        let mut out = [0u8; LORA_MAX_PAYLOAD];
        assert_eq!(frame.encode(&mut out), Ok(LORA_MAX_PAYLOAD));
        assert_eq!(Frame::decode(&out).unwrap().payload().len(), payload.len());
    }

    #[test]
    fn one_byte_over_budget_is_rejected() {
        let payload = [0u8; MAX_ENCRYPTED_PAYLOAD + 1];
        let mut out = [0u8; LORA_MAX_PAYLOAD + 1];
        assert_eq!(
            Frame::new(header(), &payload).encode(&mut out),
            Err(EncodeError::PayloadTooLong {
                len: MAX_ENCRYPTED_PAYLOAD + 1
            })
        );
    }

    #[test]
    fn a_buffer_one_byte_short_is_rejected() {
        let payload = [0u8; 8];
        let mut out = [0u8; HEADER_LEN + 7];
        assert_eq!(
            Frame::new(header(), &payload).encode(&mut out),
            Err(EncodeError::BufferTooSmall {
                needed: HEADER_LEN + 8,
                got: HEADER_LEN + 7
            })
        );
    }

    #[test]
    fn a_buffer_with_no_room_for_the_header_is_rejected() {
        let mut out = [0u8; HEADER_LEN - 1];
        assert_eq!(
            Frame::new(header(), &[]).encode(&mut out),
            Err(EncodeError::BufferTooSmall {
                needed: HEADER_LEN,
                got: HEADER_LEN - 1
            })
        );
    }

    #[test]
    fn encoding_a_frame_without_a_sender_is_rejected() {
        let header = FrameHeader::new(
            NodeNum(u32::MAX),
            NodeNum(0),
            PacketId(7),
            Flags::originating(HopLimit::ZERO),
            ChannelHash(0),
        );
        let mut out = [0u8; LORA_MAX_PAYLOAD];
        assert_eq!(
            Frame::new(header, &[]).encode(&mut out),
            Err(EncodeError::MissingSender)
        );
    }

    #[test]
    fn truncated_and_empty_input_are_rejected() {
        assert_eq!(Frame::decode(&[]), Err(DecodeError::TooShort { len: 0 }));

        let full = [0xFFu8; HEADER_LEN];
        for len in 0..HEADER_LEN {
            assert_eq!(
                Frame::decode(&full[..len]),
                Err(DecodeError::TooShort { len }),
                "length {len}"
            );
        }
    }

    #[test]
    fn a_frame_longer_than_the_radio_can_send_is_rejected() {
        let bytes = [0xFFu8; LORA_MAX_PAYLOAD + 1];
        assert_eq!(
            Frame::decode(&bytes),
            Err(DecodeError::TooLong {
                len: LORA_MAX_PAYLOAD + 1
            })
        );
    }

    #[test]
    fn a_frame_without_a_sender_is_dropped() {
        // Everything else about this frame is well-formed; only `from` is zero.
        let mut bytes = [0u8; HEADER_LEN + 4];
        bytes[..4].copy_from_slice(&u32::MAX.to_le_bytes()); // to = broadcast
        assert_eq!(Frame::decode(&bytes), Err(DecodeError::MissingSender));

        bytes[4] = 1; // give it a sender
        assert!(Frame::decode(&bytes).is_ok());
    }
}
