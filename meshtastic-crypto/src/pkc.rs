//! The unified PKC seam: one trait, one error, for the whole direct-message path.
//!
//! [`crate::AeadBackend`], [`crate::KeyAgreement`] and [`crate::Sha256Backend`]
//! each carry their own independent `Error`, which is right for the *hardware*
//! seam — an MCU may accelerate AES-CCM while X25519 and SHA-256 stay in
//! software. It is wrong for the *composition* seam: a caller generic over all
//! three ends up with three type parameters and a three-parameter error, and every
//! layer above it inherits them. A wire codec becomes `Codec<Ae, Ka, Ha>` with
//! `WireError<AeE, KaE, HaE>`, a router inherits all six, and the app sees them
//! too.
//!
//! [`PkcCrypto`] is that composition seam: the same three operations behind a
//! single `type Error`. Upper layers name **one** parameter (`W<C: PkcCrypto>`)
//! and **one** error (`C::Error`).
//!
//! Note the deliberate asymmetry with the channel path: [`crate::ChannelCipher`]
//! is generic over [`crate::ChannelCipherBackend`] alone and already has a single
//! parameter, so it is left as it is. Folding the channel path into this trait
//! would force a channel-only node to supply AES-CCM and X25519 implementations it
//! never calls — and linking those costs roughly three times the channel path's
//! code size, which is much of the reason this crate is separate from the wire
//! layer in the first place.
//!
//! Two ways to obtain a `PkcCrypto`:
//!
//! * [`SoftwareCrypto`](crate::SoftwareCrypto) implements it directly (feature
//!   `pkc`), so the common all-software case needs no adapter.
//! * [`ComposedPkc`] builds one from three independent fine-grained backends, for
//!   mixing hardware and software per operation. Its `Error` is [`PkcError`],
//!   which preserves *which* backend failed — collapsing to one parameter loses
//!   no information, it just stops the parameter count from multiplying.

use crate::error::{AeadError, DeriveError, PkcError};
use crate::keys::{PrivateKey, PublicKey};
use crate::traits::{AeadBackend, KeyAgreement, Sha256Backend};

/// The three direct-message (PKC) operations behind a single error type.
///
/// Implement this directly for a backend that performs all three, or use
/// [`ComposedPkc`] to build it from three separate backends.
pub trait PkcCrypto {
    /// The single error type for every operation on this backend.
    type Error;

    /// Encrypts `buf` in place with AES-256-CCM, writing the 8-byte tag to `tag`.
    ///
    /// # Errors
    /// Returns [`Self::Error`] on backend/peripheral failure.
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
    /// backend fault. On either, `buf` holds unverified data and must not be used.
    fn ccm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), AeadError<Self::Error>>;

    /// Computes the raw 32-byte X25519 shared secret.
    ///
    /// # Errors
    /// Returns [`Self::Error`] on backend failure. A low-order peer key need not
    /// be rejected here — [`crate::DirectCipher`] checks the shared secret.
    fn diffie_hellman(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
    ) -> Result<[u8; 32], Self::Error>;

    /// Returns the SHA-256 digest of `input`.
    ///
    /// # Errors
    /// Returns [`Self::Error`] on backend failure.
    fn sha256(&self, input: &[u8]) -> Result<[u8; 32], Self::Error>;

    /// Derives the public key belonging to `secret`.
    ///
    /// Mirrors [`KeyAgreement::public_from_private`], including its clamping
    /// obligation. Present on the composition seam because a node's *identity* is
    /// derived here — a 2.8 node's address is a digest of its public key — so the
    /// layer that owns identity would otherwise have to name a second backend
    /// parameter for this one call.
    ///
    /// # Errors
    /// [`DeriveError::BlankPrivateKey`] if `secret` is all zeros;
    /// [`DeriveError::Backend`] on a backend fault.
    fn public_from_private(
        &self,
        secret: &PrivateKey,
    ) -> Result<PublicKey, DeriveError<Self::Error>>;
}

/// Builds a [`PkcCrypto`] from three independent fine-grained backends, so each
/// operation can be hardware-accelerated separately.
///
/// # Examples
/// ```
/// # #[cfg(feature = "software")] {
/// use meshtastic_crypto::{ComposedPkc, DirectCipher, SoftwareCrypto};
///
/// // All-software here, but each argument is an independent backend: swap any one
/// // for a hardware implementation without touching the layers above.
/// let pkc = ComposedPkc::new(
///     SoftwareCrypto::new(),
///     SoftwareCrypto::new(),
///     SoftwareCrypto::new(),
/// );
/// let cipher = DirectCipher::new(pkc);
/// # let _ = cipher;
/// # }
/// ```
pub struct ComposedPkc<Ae, Ka, Ha> {
    aead: Ae,
    key_agreement: Ka,
    hash: Ha,
}

/// Hand-written rather than derived, and unbounded in the three backends — see the
/// note on [`crate::ChannelCipher`]'s impl. The reason is stronger here: a derive
/// would require `Debug` from all three at once.
#[cfg(any(feature = "debug", test))]
impl<Ae, Ka, Ha> core::fmt::Debug for ComposedPkc<Ae, Ka, Ha> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ComposedPkc").finish_non_exhaustive()
    }
}

#[cfg(feature = "defmt")]
impl<Ae, Ka, Ha> defmt::Format for ComposedPkc<Ae, Ka, Ha> {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "ComposedPkc(..)");
    }
}

impl<Ae, Ka, Ha> ComposedPkc<Ae, Ka, Ha> {
    /// Composes the three backends.
    #[must_use]
    pub const fn new(aead: Ae, key_agreement: Ka, hash: Ha) -> Self {
        Self {
            aead,
            key_agreement,
            hash,
        }
    }
}

impl<Ae, Ka, Ha> PkcCrypto for ComposedPkc<Ae, Ka, Ha>
where
    Ae: AeadBackend,
    Ka: KeyAgreement,
    Ha: Sha256Backend,
{
    type Error = PkcError<Ae::Error, Ka::Error, Ha::Error>;

    fn ccm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &mut [u8; 8],
    ) -> Result<(), Self::Error> {
        self.aead
            .ccm_encrypt(key, nonce, buf, tag)
            .map_err(PkcError::Aead)
    }

    fn ccm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), AeadError<Self::Error>> {
        // `AuthFailed` must stay `AuthFailed` — it is a protocol outcome, not a
        // backend fault, and collapsing it would hide an attack as a malfunction.
        self.aead
            .ccm_decrypt(key, nonce, buf, tag)
            .map_err(|e| match e {
                AeadError::AuthFailed => AeadError::AuthFailed,
                AeadError::Backend(e) => AeadError::Backend(PkcError::Aead(e)),
            })
    }

    fn diffie_hellman(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
    ) -> Result<[u8; 32], Self::Error> {
        self.key_agreement
            .diffie_hellman(our_private, their_public)
            .map_err(PkcError::KeyAgreement)
    }

    fn sha256(&self, input: &[u8]) -> Result<[u8; 32], Self::Error> {
        self.hash.sha256(input).map_err(PkcError::Hash)
    }

    fn public_from_private(
        &self,
        secret: &PrivateKey,
    ) -> Result<PublicKey, DeriveError<Self::Error>> {
        self.key_agreement
            .public_from_private(secret)
            .map_err(|e| match e {
                DeriveError::BlankPrivateKey => DeriveError::BlankPrivateKey,
                DeriveError::Backend(e) => DeriveError::Backend(PkcError::KeyAgreement(e)),
            })
    }
}
