//! Per-operation crypto backend traits — the hardware seam.
//!
//! Each accelerable operation is its own trait so a backend can accelerate a
//! disjoint subset (e.g. an AES peripheral for the channel path while X25519 and
//! SHA-256 stay in software). Every trait carries its own bare `type Error`
//! associated type — no shared supertrait, no bound, no dependency on
//! `embedded-hal`/`embedded-io`, so the API stays ergonomic for host callers too.
//!
//! Every method returns the backend's bare `Error`, with one deliberate
//! exception: [`AeadBackend::ccm_decrypt`] returns [`AeadError`], because
//! tag-verification failure is a protocol outcome rather than a backend fault.
//! Modelling it there (and low-order-key rejection in [`crate::DirectCipher`])
//! is what lets a pure-software backend set every `Error` to
//! [`core::convert::Infallible`].
//!
//! These traits are the **hardware plug-in surface**. They are not what upper
//! layers should be generic over: three independent `Error`s become three type
//! parameters in every signature that composes them. For the direct-message path,
//! compose them once into a [`PkcCrypto`](crate::PkcCrypto) — see [`crate::pkc`].
//! The channel path needs only [`ChannelCipherBackend`], which is already a single
//! parameter, so it has no such wrapper.

use crate::error::AeadError;
use crate::keys::{AesKey, PrivateKey, PublicKey};

/// Channel (group) path: AES-CTR keystream applied in place.
///
/// CTR is symmetric (encrypt == decrypt) and length-preserving.
pub trait ChannelCipherBackend {
    /// Backend-specific error type.
    type Error;

    /// Applies the AES-CTR keystream over `buf` in place, using `key` and the
    /// 16-byte initial counter block `iv` (the trailing 4 bytes are a big-endian
    /// block counter, i.e. `Ctr32BE` layout).
    ///
    /// # Errors
    /// Returns [`Self::Error`] if the underlying cipher/peripheral fails.
    fn apply_ctr(&self, key: &AesKey, iv: &[u8; 16], buf: &mut [u8]) -> Result<(), Self::Error>;
}

/// Direct-message AEAD: AES-256-CCM with a 13-byte nonce, 8-byte detached tag,
/// and no associated data.
pub trait AeadBackend {
    /// Backend-specific error type.
    type Error;

    /// Encrypts `buf` in place and writes the 8-byte authentication tag to `tag`.
    ///
    /// # Errors
    /// Returns [`Self::Error`] on backend/peripheral failure. Both the key and the
    /// nonce are fixed-size, so there is no length failure to report.
    fn ccm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &mut [u8; 8],
    ) -> Result<(), Self::Error>;

    /// Decrypts `buf` in place, verifying `tag` in constant time.
    ///
    /// # Errors
    /// [`AeadError::AuthFailed`] on tag mismatch, or [`AeadError::Backend`] on a
    /// backend/peripheral fault. On any error the caller must treat `buf` as
    /// unverified and not use its contents.
    fn ccm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), AeadError<Self::Error>>;
}

/// X25519 key agreement.
///
/// Returns the raw shared secret. Rejection of a low-order / non-contributory
/// peer key (which yields an all-zero secret) is enforced by [`crate::DirectCipher`]
/// via an all-zero check, so a backend need not fail for that case — its `Error`
/// is reserved for genuine backend/peripheral faults (and may be
/// [`core::convert::Infallible`] in software).
pub trait KeyAgreement {
    /// Backend-specific error type.
    type Error;

    /// Computes the raw 32-byte X25519 shared secret.
    ///
    /// # Errors
    /// Returns [`Self::Error`] on backend failure.
    fn diffie_hellman(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
    ) -> Result<[u8; 32], Self::Error>;
}

/// SHA-256 digest, used to derive the AES-256 key from the ECDH shared secret.
///
/// Deliberately SHA-256-specific (not a generic digest) so an incompatible hash
/// cannot be substituted.
pub trait Sha256Backend {
    /// Backend-specific error type.
    type Error;

    /// Returns the SHA-256 digest of `input`.
    ///
    /// # Errors
    /// Returns [`Self::Error`] on backend/peripheral failure.
    fn sha256(&self, input: &[u8]) -> Result<[u8; 32], Self::Error>;
}

/// Optional seam for AES-only peripherals: a single 16-byte block encrypt.
///
/// Wrap a `BlockCipherEnc` in [`crate::BlockCtr`] to obtain a
/// [`ChannelCipherBackend`] — the common MCU case where hardware exposes only
/// single-block AES. Not used by the software backend's channel path.
pub trait BlockCipherEnc {
    /// Backend-specific error type.
    type Error;

    /// Encrypts one 16-byte block in place under `key`.
    ///
    /// # Errors
    /// Returns [`Self::Error`] on backend/peripheral failure.
    fn encrypt_block(&self, key: &AesKey, block: &mut [u8; 16]) -> Result<(), Self::Error>;
}
