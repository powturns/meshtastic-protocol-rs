//! Error types.
//!
//! One per seam, so no variant is ever unreachable — the convention
//! `meshtastic-crypto`'s `error` module sets out, and the reason there are three
//! small types here rather than one `WireError`:
//!
//! * [`DecodeError`] — turning received bytes into a [`Frame`](crate::Frame).
//! * [`EncodeError`] — writing a frame back out into a caller's buffer.
//! * [`HopLimitTooHigh`] — building a [`HopLimit`](crate::HopLimit), which is
//!   neither of the above and can happen with no frame in sight.
//!
//! `Debug`, `Display` and `core::error::Error` all sit behind the additive `debug`
//! feature, and `defmt::Format` behind `defmt`, so the default firmware build
//! carries no format strings for text nothing on target would render.

// Both gated: the only readers are the `Display` impls, so the default build must
// not import them either — `-D warnings` treats an unused import as a failure.
#[cfg(feature = "debug")]
use core::fmt;

#[cfg(feature = "debug")]
use meshtastic_crypto::budget::{LORA_MAX_PAYLOAD, MAX_ENCRYPTED_PAYLOAD};

/// A received byte string could not be read as a frame.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum DecodeError {
    /// Fewer bytes than the 16-byte header.
    ///
    /// Upstream's equivalent is the `payloadLen < 0` check in
    /// `src/mesh/RadioLibInterface.cpp:650` ("Ignore received packet too short").
    TooShort {
        /// Bytes received.
        len: usize,
    },
    /// More bytes than a LoRa frame can carry.
    ///
    /// A radio cannot hand us one of these — the physical maximum is 255 bytes
    /// (`MAX_LORA_PAYLOAD_LEN`) — so this catches a caller feeding the codec
    /// something that did not come off the air. It also means a decoded frame's
    /// payload never needs its own length check: 255 − 16 is exactly the payload
    /// bound.
    TooLong {
        /// Bytes offered.
        len: usize,
    },
    /// The header's `from` field was zero, which is not a node address.
    ///
    /// Upstream drops these at the radio interface, and the comment says why
    /// (`src/mesh/RadioLibInterface.cpp:656-659`): "altered packet with `from == 0`
    /// can do Remote Node Administration without permission". It is a security
    /// check, not a tidiness one, so it lives in the codec where no caller can
    /// skip it.
    MissingSender,
}

#[cfg(feature = "debug")]
impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => {
                write!(f, "frame of {len} bytes is shorter than the 16-byte header")
            }
            Self::TooLong { len } => {
                write!(
                    f,
                    "frame of {len} bytes exceeds the {LORA_MAX_PAYLOAD}-byte lora maximum"
                )
            }
            Self::MissingSender => f.write_str("header `from` is zero: no sender"),
        }
    }
}

#[cfg(feature = "debug")]
impl core::error::Error for DecodeError {}

/// A frame could not be written out.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum EncodeError {
    /// The header's `from` field was zero, so the frame has no sender.
    ///
    /// Upstream asserts this rather than handling it — `assert(radioBuffer.header.from)`,
    /// "if the sender nodenum is zero, that means uninitialized"
    /// (`src/mesh/RadioInterface.cpp:1484-1485`). An assert is a device reset here,
    /// so it is an error value instead.
    MissingSender,
    /// The payload does not leave room for the header inside one LoRa frame.
    PayloadTooLong {
        /// Payload length offered.
        len: usize,
    },
    /// The output buffer was too small for header + payload.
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
            Self::MissingSender => f.write_str("header `from` is zero: no sender"),
            Self::PayloadTooLong { len } => write!(
                f,
                "payload of {len} bytes exceeds the {MAX_ENCRYPTED_PAYLOAD}-byte frame budget"
            ),
            Self::BufferTooSmall { needed, got } => {
                write!(f, "buffer too small: need {needed} bytes, got {got}")
            }
        }
    }
}

#[cfg(feature = "debug")]
impl core::error::Error for EncodeError {}

/// A hop count did not fit the flags byte's 3-bit field (0..=7).
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct HopLimitTooHigh {
    /// The rejected hop count.
    pub hops: u8,
}

#[cfg(feature = "debug")]
impl fmt::Display for HopLimitTooHigh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hop limit {} exceeds the maximum of 7", self.hops)
    }
}

#[cfg(feature = "debug")]
impl core::error::Error for HopLimitTooHigh {}
