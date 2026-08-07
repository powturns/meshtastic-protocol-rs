//! Meshtastic on-air frame codec.
//!
//! A frame is a 16-byte [`FrameHeader`] followed immediately by its payload, with no
//! length prefix and no trailer. The payload is an encrypted `Data` protobuf, so a
//! whole send is three steps in two crates:
//!
//! ```text
//! body::encode  ->  crypto encrypts in place  ->  Frame::encode
//! body::decode  <-  crypto decrypts in place  <-  Frame::decode
//! ```
//!
//! This crate owns the two ends of that — every byte layout in a frame — and nothing
//! else. It does not encrypt (`meshtastic-crypto`), and it holds no state and makes no
//! decisions: which channel, which key, whether a frame is for us, whether we have
//! seen it before, and when to transmit all belong to the node layer above.
//!
//! ```
//! use meshtastic_wire::{
//!     BROADCAST, ChannelHash, Flags, Frame, FrameHeader, HopLimit, NodeNum, PacketId,
//! };
//!
//! // `want_ack` is deliberately not set: upstream clears it on every broadcast
//! // before transmitting (`Router.cpp:330-332`), so asking for one here would put a
//! // frame on the air that no firmware node produces. See `Flags::with_want_ack`.
//! let header = FrameHeader::new(
//!     BROADCAST,                           // to
//!     NodeNum(0x1234_5678),                // from
//!     PacketId(0xC0FF_EE01),               // id
//!     Flags::originating(HopLimit::RELIABLE),
//!     ChannelHash(0x08),                   // the default channel's hash
//! );
//!
//! let mut out = [0u8; 255];
//! let n = Frame::new(header, b"already-encrypted body").encode(&mut out)?;
//!
//! let received = Frame::decode(&out[..n])?;
//! assert_eq!(received.header().id(), PacketId(0xC0FF_EE01));
//! assert_eq!(received.payload(), b"already-encrypted body");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! This crate is **sans-io**: it performs no I/O, reads no clock, and holds no
//! state. Every type here is a value; there is nothing to keep between frames.
//!
//! # Where the layout comes from
//!
//! Upstream declares the header as a C struct `memcpy`d into the radio buffer
//! (`src/mesh/RadioInterface.h:34-54`), so this crate's job is to reproduce that
//! struct's bytes on a little-endian target and to reproduce the *rules* the
//! firmware applies around it. Four of those rules are not visible in the layout and
//! are easy to miss:
//!
//! * a `hop_start` of zero invalidates `next_hop` and `relay_node`, because the
//!   sender predates firmware 2.3 — see [`FrameHeader::decode`];
//! * a node's own suffix is never zero: `0x00` becomes `0xFF` — see [`NodeSuffix`];
//! * a frame whose `from` is zero is dropped, as a privilege-escalation guard — see
//!   [`DecodeError::MissingSender`];
//! * the payload's size limit is checked against the *encoded* `Data`, and the limit
//!   itself depends on which cipher will wrap it — see [`body::Scheme`].
//!
//! Each is cited to the pinned firmware commit `5cf3463` at its definition, the
//! same commit `docs/firmware-behaviour.md` is pinned to.
//!
//! # Features
//!
//! All additive, all off by default. `debug` adds `Debug`/`Display`/`Error`, `std`
//! implies it, and `defmt` adds `defmt::Format`. Each turns the matching feature on in
//! `meshtastic-crypto` and `meshtastic-proto`, whose types these contain.
#![no_std]
#![deny(unsafe_code)]
// No `#![warn(missing_docs)]`: `[workspace.lints.rust]` sets it to `deny`, and a
// crate-root attribute *overrides* the level Cargo passes on the command line — so
// restating it as `warn` silently downgrades the workspace policy for this target.
// Say nothing here and the `deny` applies. See the same note in meshtastic-crypto.
//
// CLAUDE.md *Panics*, mechanised: a panic on a microcontroller is a device reset. At
// the crate root rather than in `[workspace.lints]` so it governs the library and its
// inline `#[cfg(test)]` modules without reaching `tests/`, which CLAUDE.md exempts.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable
)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]

pub mod body;
mod error;
mod flags;
mod frame;
mod header;
mod suffix;

pub use error::{DecodeError, EncodeError, HopLimitTooHigh};
pub use flags::{Flags, HopLimit};
pub use frame::Frame;
pub use header::{BROADCAST, BROADCAST_NO_LORA, FrameHeader};
pub use suffix::NodeSuffix;

/// Re-export of the crypto crate this crate's public API is built against.
///
/// [`FrameHeader`] names `NodeNum`, `PacketId` and `ChannelHash`, so
/// `meshtastic-crypto`'s major version is part of this crate's semver. Depend on
/// `meshtastic_wire::meshtastic_crypto` rather than declaring it separately if you
/// only need the value types — two copies in the graph would not be the same types,
/// and the resulting error is opaque.
pub use meshtastic_crypto;

/// Re-export of the protobuf crate this crate's public API is built against.
///
/// [`body::encode`] and [`body::decode`] name the generated `Data` type, so
/// `meshtastic-proto`'s version — and with it `micropb`'s and `heapless`'s — is part
/// of this crate's semver. Reach all three through here.
pub use meshtastic_proto;

/// The value types shared with the crypto layer, re-exported for convenience.
///
/// These deliberately are *not* redefined here. `NodeNum` and `PacketId` are mixed
/// into the AES nonce one layer down, so a separate wire-level copy would have to be
/// converted at every call and could drift.
pub use meshtastic_crypto::{ChannelHash, NodeNum, PacketId};

/// The frame budget, re-exported from where it is derived.
///
/// `meshtastic-crypto`'s `budget` module owns the derivation chain (two firmware
/// `#define`s, everything else computed) and documents each bound. These three are
/// the ones a wire caller sizing a buffer needs; the rest, including the PKC
/// overhead, stay one import away in [`meshtastic_crypto::budget`].
///
/// The chain lives there rather than here despite being a *wire* concern, because
/// `meshtastic-crypto` uses it — its direct-message path is written against
/// `PKC_OVERHEAD` — and crypto is the lower layer, so it cannot depend on this
/// crate to learn its own overhead.
pub use meshtastic_crypto::budget::{HEADER_LEN, LORA_MAX_PAYLOAD, MAX_ENCRYPTED_PAYLOAD};
