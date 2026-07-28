//! Channel (group) messaging: PSK expansion, channel-hash derivation, and the
//! AES-CTR [`ChannelCipher`].

use crate::error::{ChannelError, KeyError};
use crate::keys::{AesKey, ChannelHash, ChannelKey, NodeNum, PacketId};
use crate::nonce::channel_iv;
use crate::traits::ChannelCipherBackend;

/// The 16-byte AES-128 key that the single-byte default PSK (`"AQ=="`, i.e.
/// `0x01`) expands to. From the Meshtastic firmware (`Channels.h` `defaultpsk`).
const DEFAULT_PSK: [u8; 16] = [
    0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59, 0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01,
];

/// Expands a configured pre-shared key into a usable [`ChannelKey`].
///
/// Mirrors the firmware `Channels::getKey`:
/// - empty **or** `[0x00]` → [`ChannelKey::Cleartext`] (encryption disabled);
/// - `[0x01]` → the fixed default key unchanged;
/// - single byte `N` (`N >= 2`) → the default key with `(N - 1)` added to its
///   last byte;
/// - 2–16 bytes → AES-128, zero-padded to 16;
/// - 17–32 bytes → AES-256, zero-padded to 32.
///
/// # Firmware agreement
/// This matches the firmware's `Channels::getKey` on every input, including the
/// out-of-spec lengths. That function zero-fills its key buffer up front
/// (`memset(k.bytes, 0, ...)`, commented "in case the user provided a short key")
/// and then rounds the length up: `< 16` becomes 16, and `< 32 && != 16` becomes 32
/// — the same 2–16 → 16 and 17–32 → 32 mapping used here.
///
/// An earlier version of this doc asserted a *deviation*, claiming the firmware kept
/// `k.length = psk.size`. That was wrong. It is noted here because the mistake is
/// instructive: it came from a second-hand summary rather than the source. See
/// `oracle/` for the harness that now executes firmware code directly instead.
///
/// # Errors
/// [`KeyError::InvalidPskLength`] if `psk` is longer than 32 bytes.
///
/// # Examples
/// ```
/// use meshtastic_crypto::{ChannelKey, expand_psk};
///
/// // A single `0x01` selects the well-known default channel key.
/// let key = expand_psk(&[0x01])?;
/// assert!(matches!(key, ChannelKey::Aes128(_)));
///
/// // An empty PSK means the channel is not encrypted at all.
/// assert!(matches!(expand_psk(&[])?, ChannelKey::Cleartext));
/// # Ok::<(), meshtastic_crypto::KeyError>(())
/// ```
pub fn expand_psk(psk: &[u8]) -> Result<ChannelKey, KeyError> {
    match psk.len() {
        0 => Ok(ChannelKey::Cleartext),
        1 => match psk[0] {
            0 => Ok(ChannelKey::Cleartext),
            index => {
                let mut key = DEFAULT_PSK;
                // index 1 leaves the default key unchanged; N adds (N-1).
                key[15] = key[15].wrapping_add(index - 1);
                Ok(ChannelKey::Aes128(key))
            }
        },
        2..=16 => {
            let mut key = [0u8; 16];
            key[..psk.len()].copy_from_slice(psk);
            Ok(ChannelKey::Aes128(key))
        }
        17..=32 => {
            let mut key = [0u8; 32];
            key[..psk.len()].copy_from_slice(psk);
            Ok(ChannelKey::Aes256(key))
        }
        _ => Err(KeyError::InvalidPskLength),
    }
}

/// Computes a channel's one-byte hash from its name and **expanded** key.
///
/// `XOR-fold(name) ^ XOR-fold(expanded key bytes)`, matching the firmware
/// `Channels::generateHash` (which folds `getKey()`, the expanded key — not the
/// raw configured PSK). Passing the expanded [`ChannelKey`] here (rather than the
/// raw PSK) is required for interop: the default channel must hash to `0x08`.
///
/// The caller must pass the resolved channel *name* (an empty stored name is
/// resolved to its modem-preset display name, e.g. `"LongFast"`, before hashing).
///
/// # Examples
/// ```
/// use meshtastic_crypto::{channel_hash, expand_psk};
///
/// // The default channel must hash to 0x08 to interoperate.
/// let key = expand_psk(&[0x01])?;
/// assert_eq!(channel_hash(b"LongFast", &key).0, 0x08);
/// # Ok::<(), meshtastic_crypto::KeyError>(())
/// ```
#[must_use]
pub fn channel_hash(name: &[u8], key: &ChannelKey) -> ChannelHash {
    let key_bytes: &[u8] = match key {
        ChannelKey::Cleartext => &[],
        ChannelKey::Aes128(k) => k,
        ChannelKey::Aes256(k) => k,
    };
    ChannelHash(xor_fold(name) ^ xor_fold(key_bytes))
}

fn xor_fold(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc ^ b)
}

/// AES-CTR cipher for channel (group) messages, generic over a
/// [`ChannelCipherBackend`].
///
/// Encryption is in place and length-preserving; encrypt and decrypt are the
/// same operation. A [`ChannelKey::Cleartext`] key is a **no-op passthrough** —
/// the buffer is transmitted in the clear. This is intentional but easy to
/// misuse: a mis-built `Cleartext` key silently sends plaintext.
///
/// # Examples
/// ```
/// # #[cfg(feature = "software")] {
/// use meshtastic_crypto::{ChannelCipher, NodeNum, PacketId, expand_psk};
///
/// let cipher = ChannelCipher::software();
/// let key = expand_psk(&[0x01])?;
/// let (id, sender) = (PacketId(42), NodeNum(0x1122_3344));
///
/// let mut buf = *b"hello mesh";
/// cipher.encrypt(&key, id, sender, &mut buf)?;
/// assert_ne!(&buf, b"hello mesh");
///
/// // CTR is symmetric, so decrypt is the same operation.
/// cipher.decrypt(&key, id, sender, &mut buf)?;
/// assert_eq!(&buf, b"hello mesh");
/// # }
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
pub struct ChannelCipher<B: ChannelCipherBackend> {
    backend: B,
}

impl<B: ChannelCipherBackend> ChannelCipher<B> {
    /// Wraps a channel-cipher backend.
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Encrypts `buf` in place under `key`. Length-preserving; `Cleartext` is a
    /// no-op.
    ///
    /// # Nonce reuse — caller contract
    /// AES-CTR is a keystream XOR, so reusing a `(key, packet_id, sender)` triple
    /// for two different payloads leaks their XOR. `packet_id` MUST be unique per
    /// `(channel key, sender)` and MUST NOT restart from zero after a reboot.
    ///
    /// # Errors
    /// [`ChannelError::Backend`] if the cipher backend fails.
    pub fn encrypt(
        &self,
        key: &ChannelKey,
        packet_id: PacketId,
        sender: NodeNum,
        buf: &mut [u8],
    ) -> Result<(), ChannelError<B::Error>> {
        match AesKey::try_from(key) {
            Err(_cleartext) => Ok(()),
            Ok(aes_key) => {
                let iv = channel_iv(packet_id.0, sender.0);
                self.backend
                    .apply_ctr(&aes_key, &iv, buf)
                    .map_err(ChannelError::Backend)
            }
        }
    }

    /// Decrypts `buf` in place under `key`. Identical to [`Self::encrypt`] (CTR is
    /// symmetric).
    ///
    /// # Errors
    /// [`ChannelError::Backend`] if the cipher backend fails.
    pub fn decrypt(
        &self,
        key: &ChannelKey,
        packet_id: PacketId,
        sender: NodeNum,
        buf: &mut [u8],
    ) -> Result<(), ChannelError<B::Error>> {
        self.encrypt(key, packet_id, sender, buf)
    }
}

#[cfg(feature = "software")]
impl ChannelCipher<crate::SoftwareCrypto> {
    /// Constructs a channel cipher backed by the software (RustCrypto) AES-CTR.
    #[must_use]
    pub const fn software() -> Self {
        Self::new(crate::SoftwareCrypto::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_psk_index_one_is_unchanged_default() {
        match expand_psk(&[0x01]).unwrap() {
            ChannelKey::Aes128(k) => assert_eq!(k, DEFAULT_PSK),
            _ => panic!("expected Aes128"),
        }
    }

    #[test]
    fn psk_index_two_bumps_last_byte() {
        match expand_psk(&[0x02]).unwrap() {
            ChannelKey::Aes128(k) => {
                let mut expected = DEFAULT_PSK;
                expected[15] = expected[15].wrapping_add(1);
                assert_eq!(k, expected);
            }
            _ => panic!("expected Aes128"),
        }
    }

    #[test]
    fn empty_and_zero_byte_psk_are_cleartext() {
        assert!(matches!(expand_psk(&[]).unwrap(), ChannelKey::Cleartext));
        assert!(matches!(
            expand_psk(&[0x00]).unwrap(),
            ChannelKey::Cleartext
        ));
    }

    #[test]
    fn short_and_long_psks_pad_to_16_or_32() {
        assert!(matches!(
            expand_psk(&[1, 2, 3, 4, 5]).unwrap(),
            ChannelKey::Aes128(_)
        ));
        assert!(matches!(
            expand_psk(&[7u8; 16]).unwrap(),
            ChannelKey::Aes128(_)
        ));
        assert!(matches!(
            expand_psk(&[7u8; 20]).unwrap(),
            ChannelKey::Aes256(_)
        ));
        assert!(matches!(
            expand_psk(&[7u8; 32]).unwrap(),
            ChannelKey::Aes256(_)
        ));
    }

    #[test]
    fn oversize_psk_rejected() {
        // `ChannelKey` has no `PartialEq` (it is secret), so match rather than assert_eq.
        assert!(matches!(
            expand_psk(&[0u8; 33]),
            Err(KeyError::InvalidPskLength)
        ));
    }

    #[test]
    fn default_channel_hash_is_0x08_and_folds_expanded_key() {
        let key = expand_psk(&[0x01]).unwrap();
        assert_eq!(channel_hash(b"LongFast", &key).0, 0x08);
        // Folding the raw index byte (the footgun) would give a different value.
        let raw = xor_fold(b"LongFast") ^ xor_fold(&[0x01]);
        assert_ne!(raw, 0x08);
        assert_eq!(raw, 0x0B);
    }
}
