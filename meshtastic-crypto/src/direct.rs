//! Direct-message (PKC) cipher: X25519 ECDH → SHA-256 → AES-256-CCM.
//!
//! Composes three per-operation backends. The derived key and shared secret are
//! held in [`zeroize::Zeroizing`] so they are wiped on drop.

use zeroize::Zeroizing;

use crate::PKC_OVERHEAD;
use crate::error::{AeadError, DirectError};
use crate::keys::{ExtraNonce, NodeNum, PacketId, PrivateKey, PublicKey};
use crate::nonce::pkc_nonce;
use crate::traits::{AeadBackend, KeyAgreement, Sha256Backend};

/// Result of a direct-message operation, parameterised by the three backend
/// error types. A bound-free alias (keeps the public signatures readable and
/// avoids `type_alias_bounds`).
pub type DirectResult<T, Ae, Ke, He> = Result<T, DirectError<Ae, Ke, He>>;

/// PKC direct-message cipher, generic over the AEAD, key-agreement, and hash
/// backends so each can be hardware-accelerated independently.
///
/// # Examples
/// ```
/// # #[cfg(feature = "software")] {
/// use meshtastic_crypto::{
///     ExtraNonce, NodeNum, PacketId, PrivateKey, PublicKey, SoftwareDirectCipher,
/// };
/// # // RFC 7748 §6.1 keypairs.
/// # const ALICE_PRIV: [u8; 32] = [
/// #     0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
/// #     0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
/// #     0x1d, 0xb9, 0x2c, 0x2a,
/// # ];
/// # const ALICE_PUB: [u8; 32] = [
/// #     0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
/// #     0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
/// #     0xaa, 0x9b, 0x4e, 0x6a,
/// # ];
/// # const BOB_PRIV: [u8; 32] = [
/// #     0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80,
/// #     0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27,
/// #     0xff, 0x88, 0xe0, 0xeb,
/// # ];
/// # const BOB_PUB: [u8; 32] = [
/// #     0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
/// #     0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
/// #     0x6f, 0x88, 0x2b, 0x4f,
/// # ];
///
/// let cipher = SoftwareDirectCipher::software();
/// let (alice_priv, alice_pub) = (PrivateKey::from(ALICE_PRIV), PublicKey::from(ALICE_PUB));
/// let (bob_priv, bob_pub) = (PrivateKey::from(BOB_PRIV), PublicKey::from(BOB_PUB));
/// let (id, sender) = (PacketId(0x1234), NodeNum(0xAABB_CCDD));
///
/// // Encrypt in place, leaving room for the 12-byte overhead.
/// let msg = b"secret";
/// let mut buf = [0u8; 32];
/// buf[..msg.len()].copy_from_slice(msg);
/// let n = cipher.encrypt(&alice_priv, &bob_pub, id, sender, ExtraNonce(7), &mut buf, msg.len())?;
/// assert_eq!(n, msg.len() + 12);
///
/// // Bob recovers it with his private key and Alice's public key.
/// let m = cipher.decrypt(&bob_priv, &alice_pub, id, sender, &mut buf, n)?;
/// assert_eq!(&buf[..m], msg);
/// # }
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
pub struct DirectCipher<A: AeadBackend, K: KeyAgreement, H: Sha256Backend> {
    aead: A,
    key_agreement: K,
    hash: H,
}

impl<A: AeadBackend, K: KeyAgreement, H: Sha256Backend> DirectCipher<A, K, H> {
    /// Composes a direct-message cipher from its three backends.
    pub const fn new(aead: A, key_agreement: K, hash: H) -> Self {
        Self {
            aead,
            key_agreement,
            hash,
        }
    }

    /// Encrypts a direct message in place.
    ///
    /// On entry `buf[..plaintext_len]` holds the plaintext and `buf.len()` must be
    /// at least `plaintext_len + 12`. On success `buf[..plaintext_len + 12]` holds
    /// `ciphertext || 8-byte tag || 4-byte little-endian extra_nonce`, and the
    /// written length (`plaintext_len + 12`) is returned.
    ///
    /// # Nonce reuse — caller contract
    /// AES-CCM fails catastrophically on `(key, nonce)` reuse. `extra_nonce` MUST
    /// be a fresh CSPRNG value per message (never `0`, never a counter), and
    /// `packet_id` MUST be unique per recipient. With the `rng` feature, use
    /// `ExtraNonce::random` rather than supplying the value by hand.
    ///
    /// # Errors
    /// - [`DirectError::BufferTooSmall`] if `buf` cannot hold the 12-byte overhead
    ///   (checked before any mutation);
    /// - [`DirectError::WeakPublicKey`] if the peer key is low-order;
    /// - [`DirectError::KeyAgreement`] / [`DirectError::Hash`] / [`DirectError::Aead`]
    ///   on a backend fault.
    // Each parameter is a distinct, security-relevant input to the operation;
    // bundling them into a struct would obscure the contract rather than clarify it.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
        packet_id: PacketId,
        sender: NodeNum,
        extra_nonce: ExtraNonce,
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> DirectResult<usize, A::Error, K::Error, H::Error> {
        // `checked_add`: an absurd `plaintext_len` must not wrap past the bounds
        // check and then panic on the slice index below.
        let needed =
            plaintext_len
                .checked_add(PKC_OVERHEAD)
                .ok_or(DirectError::BufferTooSmall {
                    needed: usize::MAX,
                    got: buf.len(),
                })?;
        if buf.len() < needed {
            return Err(DirectError::BufferTooSmall {
                needed,
                got: buf.len(),
            });
        }

        let key = self.derive_key(our_private, their_public)?;
        let nonce = pkc_nonce(packet_id.0, sender.0, extra_nonce.0);

        let mut tag = [0u8; 8];
        self.aead
            .ccm_encrypt(&key, &nonce, &mut buf[..plaintext_len], &mut tag)
            .map_err(DirectError::Aead)?;

        buf[plaintext_len..plaintext_len + 8].copy_from_slice(&tag);
        buf[plaintext_len + 8..needed].copy_from_slice(&extra_nonce.0.to_le_bytes());
        Ok(needed)
    }

    /// Decrypts a direct message in place.
    ///
    /// On entry `buf[..ciphertext_len]` holds `ciphertext || tag || extra_nonce`
    /// (the extra-nonce is read from the tail, so it is not a parameter). On
    /// success `buf[..ciphertext_len - 12]` holds the plaintext and its length is
    /// returned.
    ///
    /// # Errors
    /// - [`DirectError::CiphertextTooShort`] if `ciphertext_len < 12`;
    /// - [`DirectError::BufferTooSmall`] if `buf` is shorter than `ciphertext_len`;
    /// - [`DirectError::WeakPublicKey`] on a low-order peer key;
    /// - [`DirectError::AuthFailed`] if the tag does not verify — the buffer is
    ///   zeroed and its contents MUST NOT be used;
    /// - [`DirectError::KeyAgreement`] / [`DirectError::Hash`] / [`DirectError::Aead`]
    ///   on a backend fault.
    pub fn decrypt(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
        packet_id: PacketId,
        sender: NodeNum,
        buf: &mut [u8],
        ciphertext_len: usize,
    ) -> DirectResult<usize, A::Error, K::Error, H::Error> {
        if ciphertext_len < PKC_OVERHEAD {
            return Err(DirectError::CiphertextTooShort);
        }
        if buf.len() < ciphertext_len {
            return Err(DirectError::BufferTooSmall {
                needed: ciphertext_len,
                got: buf.len(),
            });
        }
        let body_len = ciphertext_len - PKC_OVERHEAD;

        // Copy out the tag and extra-nonce before decrypting in place.
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&buf[body_len..body_len + 8]);
        let mut en = [0u8; 4];
        en.copy_from_slice(&buf[ciphertext_len - 4..ciphertext_len]);
        let extra_nonce = u32::from_le_bytes(en);

        let key = self.derive_key(our_private, their_public)?;
        let nonce = pkc_nonce(packet_id.0, sender.0, extra_nonce);

        match self
            .aead
            .ccm_decrypt(&key, &nonce, &mut buf[..body_len], &tag)
        {
            Ok(()) => Ok(body_len),
            Err(e) => {
                // Unverified plaintext must never reach the caller.
                buf[..body_len].fill(0);
                Err(match e {
                    AeadError::AuthFailed => DirectError::AuthFailed,
                    AeadError::Backend(e) => DirectError::Aead(e),
                })
            }
        }
    }

    /// Derives the AES-256 key: X25519 shared secret → reject if all-zero
    /// (low-order key) → SHA-256.
    fn derive_key(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
    ) -> DirectResult<Zeroizing<[u8; 32]>, A::Error, K::Error, H::Error> {
        let shared = Zeroizing::new(
            self.key_agreement
                .diffie_hellman(our_private, their_public)
                .map_err(DirectError::KeyAgreement)?,
        );
        if is_all_zero(&shared) {
            return Err(DirectError::WeakPublicKey);
        }
        let key = self
            .hash
            .sha256(shared.as_slice())
            .map_err(DirectError::Hash)?;
        Ok(Zeroizing::new(key))
    }
}

/// Non-short-circuiting all-zero test (fold with OR).
fn is_all_zero(bytes: &[u8; 32]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc | b) == 0
}

/// A [`DirectCipher`] whose three backends are all [`crate::SoftwareCrypto`].
#[cfg(feature = "software")]
pub type SoftwareDirectCipher =
    DirectCipher<crate::SoftwareCrypto, crate::SoftwareCrypto, crate::SoftwareCrypto>;

#[cfg(feature = "software")]
impl SoftwareDirectCipher {
    /// Constructs a PKC direct-message cipher backed entirely by software
    /// (RustCrypto X25519 + SHA-256 + AES-256-CCM).
    #[must_use]
    pub const fn software() -> Self {
        Self::new(
            crate::SoftwareCrypto::new(),
            crate::SoftwareCrypto::new(),
            crate::SoftwareCrypto::new(),
        )
    }
}
