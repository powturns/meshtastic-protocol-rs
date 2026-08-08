//! Error types.
//!
//! One error per seam, so no variant is ever unreachable:
//!
//! * [`KeyError`] — building key material from raw bytes. Belongs to key
//!   *construction*; it can never surface from a cipher call.
//! * [`ChannelError`] — the channel (AES-CTR) cipher path.
//! * [`AeadError`] — an AEAD decrypt, which has genuinely two outcomes:
//!   tag-verification failure versus a backend fault.
//! * [`PkcError`] — which of a [`ComposedPkc`](crate::ComposedPkc)'s three
//!   fine-grained backends faulted.
//! * [`DirectError`] — the composed direct-message (PKC) path, over a *single*
//!   backend error parameter, plus [`DirectErrorKind`] for callers that would
//!   rather not name it at all.
//!
//! Following the workspace convention, `defmt::Format` is gated behind `defmt`,
//! and `Debug`, `Display` and `core::error::Error` all sit behind the additive
//! `debug` feature (implied by `std`). Gating `Display` too keeps the format
//! strings and the `core::fmt` machinery out of the default firmware build, where
//! nothing can render them anyway — on target, diagnostics go through `defmt`.
//! Matching gates also mean `core::error::Error` (which needs both `Debug` and
//! `Display`) is available exactly when its supertraits are.
//!
//! `thiserror` is deliberately not used: its generated `Error` impl requires an
//! unconditional `Debug`, which collides with the feature-gated-`Debug`
//! convention, and hand-writing five `Display` impls is cheaper than carrying the
//! dependency into a firmware dependency graph.

#[cfg(any(feature = "debug", test))]
use core::fmt;

/// Failure building key material from raw bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum KeyError {
    /// A pre-shared key longer than 32 bytes was supplied.
    InvalidPskLength,
    /// A key slice was not exactly 32 bytes.
    InvalidKeyLength,
    /// A public key was non-contributory (all zeros) and cannot produce a shared
    /// secret. See [`crate::PublicKey`] for what this does and does not catch.
    WeakPublicKey,
}

#[cfg(any(feature = "debug", test))]
impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPskLength => f.write_str("pre-shared key longer than 32 bytes"),
            Self::InvalidKeyLength => f.write_str("key must be exactly 32 bytes"),
            Self::WeakPublicKey => f.write_str("public key is all zeros (non-contributory)"),
        }
    }
}

#[cfg(any(feature = "debug", test))]
impl core::error::Error for KeyError {}

/// Error from the channel (AES-CTR) cipher path, parameterised by the backend's
/// own error type.
///
/// AES-CTR is a keystream XOR over a caller-supplied buffer: it cannot fail on
/// the data, so a backend fault is the only failure mode. The enum is
/// `#[non_exhaustive]` to leave room for future ones.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum ChannelError<E> {
    /// The cipher backend (or its peripheral) reported a fault.
    Backend(E),
}

#[cfg(any(feature = "debug", test))]
impl<E: fmt::Display> fmt::Display for ChannelError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(e) => write!(f, "channel cipher backend error: {e}"),
        }
    }
}

#[cfg(any(feature = "debug", test))]
impl<E: core::error::Error + 'static> core::error::Error for ChannelError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Backend(e) => Some(e),
        }
    }
}

/// The software AEAD backend's only failure mode: a payload longer than AES-CCM's
/// length field allows.
///
/// With the 13-byte Meshtastic nonce, CCM's length field is 2 bytes, capping the
/// payload at 65535 bytes. A LoRa frame is at most 255 bytes, so this is
/// unreachable in protocol use — it exists so the backend never has to silently
/// emit an unauthenticated (all-zero) tag.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PayloadTooLong;

#[cfg(any(feature = "debug", test))]
impl fmt::Display for PayloadTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("payload longer than aes-ccm allows for a 13-byte nonce")
    }
}

#[cfg(any(feature = "debug", test))]
impl core::error::Error for PayloadTooLong {}

/// Outcome of an AEAD decrypt: tag-verification failure versus a backend fault.
///
/// Authentication failure is modelled here rather than in the backend's own error
/// type so that a pure-software backend can keep `Error = Infallible`.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum AeadError<E> {
    /// The authentication tag did not verify.
    AuthFailed,
    /// The AEAD backend (or its peripheral) reported a fault.
    Backend(E),
}

#[cfg(any(feature = "debug", test))]
impl<E: fmt::Display> fmt::Display for AeadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthFailed => f.write_str("authentication tag verification failed"),
            Self::Backend(e) => write!(f, "aead backend error: {e}"),
        }
    }
}

#[cfg(any(feature = "debug", test))]
impl<E: core::error::Error + 'static> core::error::Error for AeadError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::AuthFailed => None,
            Self::Backend(e) => Some(e),
        }
    }
}

/// Error from a [`ComposedPkc`](crate::ComposedPkc): which of the three
/// fine-grained backends faulted.
///
/// This is the `Error` of a [`PkcCrypto`](crate::PkcCrypto) assembled from
/// separate backends. Collapsing the direct path to a single error parameter does
/// not discard the distinction — it moves it here, one level down, where it costs
/// upper layers nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum PkcError<Ae, Ke, He> {
    /// The AEAD (AES-256-CCM) backend reported a fault.
    Aead(Ae),
    /// The key-agreement (X25519) backend reported a fault.
    KeyAgreement(Ke),
    /// The hash (SHA-256) backend reported a fault.
    Hash(He),
}

#[cfg(any(feature = "debug", test))]
impl<Ae, Ke, He> fmt::Display for PkcError<Ae, Ke, He>
where
    Ae: fmt::Display,
    Ke: fmt::Display,
    He: fmt::Display,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aead(e) => write!(f, "aead backend error: {e}"),
            Self::KeyAgreement(e) => write!(f, "key-agreement backend error: {e}"),
            Self::Hash(e) => write!(f, "hash backend error: {e}"),
        }
    }
}

#[cfg(any(feature = "debug", test))]
impl<Ae, Ke, He> core::error::Error for PkcError<Ae, Ke, He>
where
    Ae: core::error::Error + 'static,
    Ke: core::error::Error + 'static,
    He: core::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Aead(e) => Some(e),
            Self::KeyAgreement(e) => Some(e),
            Self::Hash(e) => Some(e),
        }
    }
}

/// Failure deriving a [`PublicKey`](crate::PublicKey) from a
/// [`PrivateKey`](crate::PrivateKey).
///
/// `BlankPrivateKey` is modelled here rather than in the backend's error type, for
/// the same reason [`AeadError::AuthFailed`] is: it is a property of the input, not
/// a fault, so a software backend keeps `Error = Infallible`. It mirrors the
/// firmware's own guard — `CryptoEngine::regeneratePublicKey` refuses an all-zero
/// private key (`src/mesh/CryptoEngine.cpp:70`) — and matters because "all zeros" is
/// exactly how stored config represents *no keypair yet*.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum DeriveError<E> {
    /// The private key was all zeros — an absent keypair, not a usable secret.
    BlankPrivateKey,
    /// The key-agreement backend (or its peripheral) reported a fault.
    Backend(E),
}

#[cfg(any(feature = "debug", test))]
impl<E: fmt::Display> fmt::Display for DeriveError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlankPrivateKey => f.write_str("private key is all zeros (no keypair)"),
            Self::Backend(e) => write!(f, "key-agreement backend error: {e}"),
        }
    }
}

#[cfg(any(feature = "debug", test))]
impl<E: core::error::Error + 'static> core::error::Error for DeriveError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::BlankPrivateKey => None,
            Self::Backend(e) => Some(e),
        }
    }
}

/// Error from the direct-message (PKC) path, parameterised by the single
/// [`PkcCrypto::Error`](crate::PkcCrypto::Error).
///
/// One backend parameter, not three: see [`crate::pkc`] for why. Use
/// [`DirectError::kind`] to inspect the outcome without naming `E` at all.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum DirectError<E> {
    /// The crypto backend reported a fault.
    Backend(E),
    /// The output buffer was too small for `ciphertext + PKC overhead`.
    BufferTooSmall {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        got: usize,
    },
    /// The ciphertext was shorter than the 12-byte PKC overhead.
    CiphertextTooShort,
    /// The authentication tag failed to verify; the plaintext is discarded.
    AuthFailed,
    /// The peer's X25519 public key was low-order / non-contributory.
    WeakPublicKey,
}

/// A backend-agnostic view of a [`DirectError`].
///
/// Exists so a caller can record or match on *what happened* without carrying the
/// backend error parameter. That matters here specifically: [`Self::AuthFailed`]
/// ("someone sent us a frame that does not authenticate") and
/// [`Self::WeakPublicKey`] ("this peer's key is unusable") are security-relevant
/// outcomes an operator needs distinguished, and the cheapest way for an upper
/// layer to keep them is a non-generic type it can store in its own error enum.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum DirectErrorKind {
    /// The crypto backend reported a fault (details dropped).
    Backend,
    /// The output buffer was too small.
    BufferTooSmall,
    /// The ciphertext was shorter than the PKC overhead.
    CiphertextTooShort,
    /// The authentication tag failed to verify.
    AuthFailed,
    /// The peer's X25519 public key was low-order / non-contributory.
    WeakPublicKey,
}

impl<E> DirectError<E> {
    /// Returns the backend-agnostic [`DirectErrorKind`] of this error.
    #[must_use]
    pub const fn kind(&self) -> DirectErrorKind {
        match self {
            Self::Backend(_) => DirectErrorKind::Backend,
            Self::BufferTooSmall { .. } => DirectErrorKind::BufferTooSmall,
            Self::CiphertextTooShort => DirectErrorKind::CiphertextTooShort,
            Self::AuthFailed => DirectErrorKind::AuthFailed,
            Self::WeakPublicKey => DirectErrorKind::WeakPublicKey,
        }
    }
}

#[cfg(any(feature = "debug", test))]
impl fmt::Display for DirectErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Backend => "crypto backend error",
            Self::BufferTooSmall => "buffer too small",
            Self::CiphertextTooShort => "ciphertext shorter than the pkc overhead",
            Self::AuthFailed => "authentication tag verification failed",
            Self::WeakPublicKey => "peer public key is low-order / non-contributory",
        })
    }
}

#[cfg(any(feature = "debug", test))]
impl core::error::Error for DirectErrorKind {}

#[cfg(any(feature = "debug", test))]
impl<E: fmt::Display> fmt::Display for DirectError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(e) => write!(f, "crypto backend error: {e}"),
            Self::BufferTooSmall { needed, got } => {
                write!(f, "buffer too small: need {needed} bytes, got {got}")
            }
            Self::CiphertextTooShort => f.write_str("ciphertext shorter than the pkc overhead"),
            Self::AuthFailed => f.write_str("authentication tag verification failed"),
            Self::WeakPublicKey => f.write_str("peer public key is low-order / non-contributory"),
        }
    }
}

#[cfg(any(feature = "debug", test))]
impl<E: core::error::Error + 'static> core::error::Error for DirectError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Backend(e) => Some(e),
            Self::BufferTooSmall { .. }
            | Self::CiphertextTooShort
            | Self::AuthFailed
            | Self::WeakPublicKey => None,
        }
    }
}
