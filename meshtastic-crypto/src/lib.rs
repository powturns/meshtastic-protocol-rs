//! Meshtastic packet cryptography.
//!
//! Two schemes, each behind its own per-operation backend trait so a hardware
//! crypto peripheral can be plugged in:
//!
//! * **Channel (group) messages** — AES-CTR (128 or 256), unauthenticated and
//!   length-preserving, keyed by the channel pre-shared key. See
//!   [`ChannelCipher`], [`expand_psk`], [`channel_hash`]. A cleartext channel key
//!   is legal, so both operations report an [`EncryptOutcome`] rather than
//!   passing the payload through in silence.
//! * **Direct messages (PKC)** — X25519 ECDH → SHA-256 → AES-256-CCM (an AEAD),
//!   adding [`PKC_OVERHEAD`] bytes. See [`DirectCipher`].
//!
//! This crate is **sans-io**: it performs no I/O, reads no clock, and uses no
//! global RNG. Time-varying inputs (`packet_id`, `extra_nonce`) are supplied by
//! the caller — see the nonce-reuse contract on [`DirectCipher::encrypt`].
//!
//! The default build is `no_std` + no-alloc and pulls in **no** cryptography
//! crates: it contains only the trait definitions and value types. Enable the
//! `software` feature for a ready-made [`SoftwareCrypto`] backend built on vetted
//! RustCrypto crates, covering both paths. The narrower `pkc` feature exports the
//! same type with only its X25519 and SHA-256 halves implemented, for a node that
//! supplies its own AES.
//!
//! `Debug`, `Display` and `core::error::Error` on the error types all follow the
//! additive `debug` feature (implied by `std`), so the default firmware build
//! carries none of them — on target, diagnostics go through `defmt` instead.
#![no_std]
#![deny(unsafe_code)]
// NOTE: no `#![warn(missing_docs)]` here. `[workspace.lints.rust]` sets it to `deny`,
// and a crate-root attribute *overrides* the level Cargo passes on the command line —
// so re-stating it as `warn` silently downgraded the workspace policy for this
// library target, leaving a plain `cargo build` merely warning about an undocumented
// public item. Only the clippy gate (`-D warnings`) still caught it. Say nothing here
// and the workspace `deny` applies as intended.
// CLAUDE.md *Panics*, mechanised. A panic on a microcontroller is a device reset, so
// these are denied rather than discouraged. Deliberately here at the crate root and
// not in `[workspace.lints]`: Cargo applies workspace lints to every target in the
// package, whereas a crate-root attribute governs the library and its inline
// `#[cfg(test)]` modules only — it does not reach `tests/`, `examples/` or
// `build.rs`, which CLAUDE.md exempts. `cfg_attr(test, ...)` re-opens them for the
// unit tests below.
//
// The sanctioned exception (`.expect("<invariant the type system can't express>")`)
// needs a scoped `#[allow(clippy::expect_used, reason = "...")]` at the use site.
// That is the intent: the exception should cost a visible line, not be free.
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

mod adapter;
mod channel;
mod direct;
mod error;
mod keys;
mod nonce;
pub mod pkc;
#[cfg(feature = "pkc")]
mod software;
mod traits;

pub use adapter::BlockCtr;
pub use channel::{ChannelCipher, EncryptOutcome, channel_hash, expand_psk};
#[cfg(feature = "software")]
pub use direct::SoftwareDirectCipher;
pub use direct::{DirectCipher, DirectResult};
pub use error::{
    AeadError, ChannelError, DirectError, DirectErrorKind, KeyError, PayloadTooLong, PkcError,
};
pub use keys::{
    AesKey, ChannelHash, ChannelKey, Cleartext, ExtraNonce, NodeNum, PacketId, PrivateKey,
    PublicKey,
};
pub use pkc::{ComposedPkc, PkcCrypto};
pub use traits::{AeadBackend, BlockCipherEnc, ChannelCipherBackend, KeyAgreement, Sha256Backend};

#[cfg(feature = "pkc")]
pub use software::SoftwareCrypto;

/// Re-export of the `rand_core` version this crate's public API is built against.
///
/// [`ExtraNonce::random`] takes a `rand_core::CryptoRng`, so its major version is
/// part of this crate's semver. Depend on `meshtastic_crypto::rand_core` rather
/// than declaring `rand_core` separately: a second copy in the graph would not
/// satisfy the bound, and the resulting error is opaque.
#[cfg(feature = "rng")]
pub use rand_core;

/// Maximum channel-message plaintext that fits a single LoRa frame.
///
/// Derivation: LoRa max payload (255) − 16-byte packet header = 239. Channel
/// (AES-CTR) encryption is length-preserving, so the plaintext bound equals the
/// ciphertext bound. The frame-budget itself is enforced by the wire layer; this
/// constant is exported as a documentation aid.
pub const MAX_CHANNEL_PLAINTEXT: usize = 239;

/// Maximum direct-message (PKC) plaintext that fits a single LoRa frame.
///
/// Derivation: 239 usable payload bytes − [`PKC_OVERHEAD`] (12) = 227.
pub const MAX_PKC_PLAINTEXT: usize = 227;

/// Byte overhead added by PKC (direct-message) encryption.
///
/// An 8-byte AES-CCM authentication tag plus a 4-byte little-endian extra-nonce,
/// appended after the ciphertext.
pub const PKC_OVERHEAD: usize = 12;
