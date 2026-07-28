//! Software crypto backend built on vetted RustCrypto crates.
//!
//! Key and nonce sizes are fixed by the type system, so the fixed-size
//! `KeyInit`/`KeyIvInit` constructors are used rather than their fallible
//! `*_from_slice` counterparts, and tag mismatch is reported through
//! [`AeadError::AuthFailed`] rather than a backend error. Every `type Error` is
//! therefore [`Infallible`] except [`AeadBackend::ccm_encrypt`], whose one real
//! (protocol-unreachable) failure is [`PayloadTooLong`].

use core::convert::Infallible;

use crate::keys::{PrivateKey, PublicKey};
use crate::traits::{KeyAgreement, Sha256Backend};

#[cfg(feature = "software")]
use crate::error::{AeadError, PayloadTooLong};
#[cfg(feature = "software")]
use crate::keys::AesKey;
#[cfg(feature = "software")]
use crate::traits::{AeadBackend, BlockCipherEnc, ChannelCipherBackend};

/// Software crypto backend.
#[derive(Clone, Copy, Default)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SoftwareCrypto;

impl SoftwareCrypto {
    /// Creates a software backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

// --- Channel path: AES-CTR (Ctr32BE) -------------------------------------------

#[cfg(feature = "software")]
impl ChannelCipherBackend for SoftwareCrypto {
    type Error = Infallible;

    fn apply_ctr(&self, key: &AesKey, iv: &[u8; 16], buf: &mut [u8]) -> Result<(), Self::Error> {
        use aes::cipher::{KeyIvInit, StreamCipher};

        match key {
            AesKey::Aes128(k) => {
                let mut cipher = ctr::Ctr32BE::<aes::Aes128>::new(k.into(), iv.into());
                cipher.apply_keystream(buf);
            }
            AesKey::Aes256(k) => {
                let mut cipher = ctr::Ctr32BE::<aes::Aes256>::new(k.into(), iv.into());
                cipher.apply_keystream(buf);
            }
        }
        Ok(())
    }
}

// --- Direct path: AES-256-CCM (8-byte tag, 13-byte nonce, detached) ------------

#[cfg(feature = "software")]
type Aes256Ccm = ccm::Ccm<aes::Aes256, aead::consts::U8, aead::consts::U13>;

#[cfg(feature = "software")]
impl AeadBackend for SoftwareCrypto {
    type Error = PayloadTooLong;

    fn ccm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &mut [u8; 8],
    ) -> Result<(), Self::Error> {
        use aead::{AeadInOut, KeyInit, inout::InOutBuf};

        let cipher = Aes256Ccm::new(key.into());
        // `aead::Error` is opaque, but for a fixed key/nonce size the only way
        // encryption can fail is an over-long payload. Surface that rather than
        // leaving `tag` zeroed, which would look like a valid frame.
        let produced = cipher
            .encrypt_inout_detached(nonce.into(), &[], InOutBuf::from(&mut *buf))
            .map_err(|_| PayloadTooLong)?;
        tag.copy_from_slice(&produced);
        Ok(())
    }

    fn ccm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), AeadError<PayloadTooLong>> {
        use aead::{AeadInOut, KeyInit, inout::InOutBuf};

        let cipher = Aes256Ccm::new(key.into());
        cipher
            .decrypt_inout_detached(nonce.into(), &[], InOutBuf::from(&mut *buf), tag.into())
            .map_err(|_| AeadError::AuthFailed)
    }
}

// --- Raw AES block (for the BlockCtr adapter) ----------------------------------

#[cfg(feature = "software")]
impl BlockCipherEnc for SoftwareCrypto {
    type Error = Infallible;

    fn encrypt_block(&self, key: &AesKey, block: &mut [u8; 16]) -> Result<(), Self::Error> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};

        match key {
            AesKey::Aes128(k) => aes::Aes128::new(k.into()).encrypt_block(block.into()),
            AesKey::Aes256(k) => aes::Aes256::new(k.into()).encrypt_block(block.into()),
        }
        Ok(())
    }
}

// --- PKC key agreement: X25519 -------------------------------------------------

impl KeyAgreement for SoftwareCrypto {
    type Error = Infallible;

    fn diffie_hellman(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
    ) -> Result<[u8; 32], Self::Error> {
        let secret = x25519_dalek::StaticSecret::from(*our_private.as_bytes());
        let public = x25519_dalek::PublicKey::from(*their_public.as_bytes());
        Ok(secret.diffie_hellman(&public).to_bytes())
    }
}

// --- PKC hash: SHA-256 ---------------------------------------------------------

impl Sha256Backend for SoftwareCrypto {
    type Error = Infallible;

    fn sha256(&self, input: &[u8]) -> Result<[u8; 32], Self::Error> {
        use sha2::{Digest, Sha256};

        Ok(Sha256::digest(input).into())
    }
}

// --- Unified PKC seam ----------------------------------------------------------

/// `SoftwareCrypto` implements [`PkcCrypto`](crate::pkc::PkcCrypto) directly, so the
/// all-software case needs no [`ComposedPkc`](crate::ComposedPkc) adapter.
///
/// The single `Error` is [`PayloadTooLong`], not `Infallible`: three of the four
/// operations genuinely cannot fail, but `ccm_encrypt` can report an over-long
/// payload (unreachable within a 255-byte LoRa frame, yet real, and reporting it
/// beats emitting an all-zero tag). The three infallible arms are collapsed with
/// `match e {}` — `Infallible` has no variants, so that match is exhaustive and
/// introduces no panicking path.
#[cfg(feature = "software")]
impl crate::pkc::PkcCrypto for SoftwareCrypto {
    type Error = PayloadTooLong;

    fn ccm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &mut [u8; 8],
    ) -> Result<(), Self::Error> {
        AeadBackend::ccm_encrypt(self, key, nonce, buf, tag)
    }

    fn ccm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), AeadError<Self::Error>> {
        AeadBackend::ccm_decrypt(self, key, nonce, buf, tag)
    }

    fn diffie_hellman(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
    ) -> Result<[u8; 32], Self::Error> {
        KeyAgreement::diffie_hellman(self, our_private, their_public).map_err(|e| match e {})
    }

    fn sha256(&self, input: &[u8]) -> Result<[u8; 32], Self::Error> {
        Sha256Backend::sha256(self, input).map_err(|e| match e {})
    }
}
