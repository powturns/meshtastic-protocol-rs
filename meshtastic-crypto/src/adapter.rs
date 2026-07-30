//! `BlockCtr` — the single, isolated composition of AES-CTR over a raw block
//! cipher, for AES-only hardware peripherals.
//!
//! This is the one place a cipher *mode* is built in-crate rather than delegated
//! to a vetted crate. CTR is a keystream XOR (no MAC, no padding), so it is
//! simple and safe to compose; CCM is never hand-rolled. The counter matches
//! `Ctr32BE`: the trailing 4 bytes of the 16-byte block are a big-endian `u32`
//! that increments per block. Validated against NIST SP 800-38A vectors, and
//! differentially against the software backend for every length up to 4 blocks
//! (which covers the partial final block).

use crate::keys::AesKey;
use crate::traits::{BlockCipherEnc, ChannelCipherBackend};

/// Adapts a single-block AES [`BlockCipherEnc`] into a [`ChannelCipherBackend`]
/// by running AES-CTR (`Ctr32BE` layout) over it.
///
/// # Examples
/// ```
/// # #[cfg(feature = "software")] {
/// use meshtastic_crypto::{BlockCtr, ChannelCipher, SoftwareCrypto};
///
/// // Stand in a single-block AES implementation for the full CTR backend.
/// let cipher = ChannelCipher::new(BlockCtr::new(SoftwareCrypto::new()));
/// # let _ = cipher;
/// # }
/// ```
pub struct BlockCtr<B> {
    block: B,
}

/// Hand-written rather than derived, and with no `B: Debug` bound — see the note on
/// [`crate::ChannelCipher`]'s impl. This adapter exists for AES peripherals
/// specifically, so its `B` is the case least likely to be `Debug`.
#[cfg(any(feature = "debug", test))]
impl<B> core::fmt::Debug for BlockCtr<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockCtr").finish_non_exhaustive()
    }
}

#[cfg(feature = "defmt")]
impl<B> defmt::Format for BlockCtr<B> {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "BlockCtr(..)");
    }
}

impl<B> BlockCtr<B> {
    /// Wraps a single-block AES implementation.
    #[must_use]
    pub const fn new(block: B) -> Self {
        Self { block }
    }
}

impl<B: BlockCipherEnc> ChannelCipherBackend for BlockCtr<B> {
    type Error = B::Error;

    fn apply_ctr(&self, key: &AesKey, iv: &[u8; 16], buf: &mut [u8]) -> Result<(), Self::Error> {
        let mut counter = *iv;
        for chunk in buf.chunks_mut(16) {
            let mut keystream = counter;
            self.block.encrypt_block(key, &mut keystream)?;
            for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
                *b ^= *k;
            }
            increment_ctr32be(&mut counter);
        }
        Ok(())
    }
}

/// Increments the trailing big-endian 32-bit counter of a 16-byte CTR block.
fn increment_ctr32be(block: &mut [u8; 16]) {
    let next = u32::from_be_bytes([block[12], block[13], block[14], block[15]]).wrapping_add(1);
    block[12..16].copy_from_slice(&next.to_be_bytes());
}
