//! Value types for the crypto API: node/packet identifiers and key material.
//!
//! Secret-bearing types (`PrivateKey`, `ChannelKey`, `AesKey`) are deliberately
//! **not** `Copy`, have **no** derived `PartialEq`, zeroize on drop, and print
//! redacted — so key bytes are neither scattered across the stack nor leaked
//! through logs.

use crc::{CRC_32_ISO_HDLC, Crc, NoTable};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::KeyError;

/// The CRC-32 a node's own address is derived with — see [`PublicKey::node_num`].
///
/// `NoTable` (bitwise) rather than the crate's default `Table<1>`, for two reasons.
/// The table is a `[u32; 256]` held *in the value*, so it would cost 1 KiB of flash to
/// save roughly 200 loop iterations on a computation that happens once per identity,
/// at first boot. And a table selected per-target would mean the host test suite
/// exercised a different implementation than the firmware ships, which is exactly what
/// the parity fixture exists to rule out.
const NODE_NUM_CRC: Crc<u32, NoTable> = Crc::<u32, NoTable>::new(&CRC_32_ISO_HDLC);

/// A Meshtastic node address (`NodeNum` on the wire).
///
/// This is the *originating* sender for crypto purposes; it is mixed into the
/// AES nonce so ciphertext is bound to its origin.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NodeNum(pub u32);

impl From<u32> for NodeNum {
    fn from(v: u32) -> Self {
        Self(v)
    }
}

/// A per-packet identifier. Mixed into the AES nonce; MUST be unique per
/// `(channel key, sender)` — see the nonce-reuse contract on the cipher types.
///
/// Deliberately **not** `Default`: a defaulted packet id is zero, and a zero (or
/// reboot-restarting) id is exactly the nonce-reuse failure the cipher docs warn
/// about. `From<u32>` is kept because the receive path legitimately reconstructs
/// this from the parsed frame header.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PacketId(pub u32);

impl From<u32> for PacketId {
    fn from(v: u32) -> Self {
        Self(v)
    }
}

/// The random 32-bit extra-nonce appended to a PKC direct message.
///
/// MUST be a fresh CSPRNG draw per message — never `0`, never a counter, and never
/// restarted after a reboot. The PKC key is derived from *static* X25519 keys, so
/// it is constant for the lifetime of both devices: a repeated
/// `(packet_id, extra_nonce)` pair under that key is a total, silent loss of
/// confidentiality and integrity for the affected messages.
///
/// The API is shaped to make that hard to get wrong:
///
/// * no `Default` — there is no such thing as a sensible default nonce;
/// * no `From<u32>` — a nonce must never materialise from an `into()` on some
///   integer that happened to be in scope;
/// * [`ExtraNonce::random`] (feature `rng`) is the intended constructor, and its
///   bound is [`rand_core::CryptoRng`], so a non-cryptographic generator does not
///   type-check;
/// * [`ExtraNonce::from_csprng_u32`] exists for callers whose entropy comes from
///   elsewhere (a HAL TRNG that predates this `rand_core`, a test vector), and is
///   named so the obligation is visible at the call site.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ExtraNonce(u32);

impl ExtraNonce {
    /// Wraps a `u32` the caller has **already** drawn from a cryptographically
    /// secure source.
    ///
    /// Prefer [`ExtraNonce::random`]. Use this only when the entropy genuinely
    /// comes from somewhere else — a hardware TRNG whose `rand_core` version does
    /// not match this crate's, or a fixed value in a test vector.
    ///
    /// The caller assumes the whole nonce-uniqueness obligation described on this
    /// type. Passing a counter, a timestamp, or `0` is a security bug, not a style
    /// choice.
    #[must_use]
    pub const fn from_csprng_u32(value: u32) -> Self {
        Self(value)
    }

    /// Returns the raw nonce value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[cfg(feature = "rng")]
impl ExtraNonce {
    /// Draws a fresh extra-nonce from a caller-provided cryptographic RNG.
    ///
    /// The core is otherwise RNG-free (it reads no global entropy source); this is
    /// the blessed way to satisfy the freshness obligation on this type.
    ///
    /// The bound is [`rand_core::CryptoRng`] rather than `RngCore`, so a fast
    /// non-cryptographic generator is rejected at compile time. On target, pass the
    /// HAL's TRNG.
    pub fn random<R: rand_core::CryptoRng>(rng: &mut R) -> Self {
        Self(rng.next_u32())
    }
}

/// The one-byte channel hash carried in the packet header.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ChannelHash(pub u8);

/// An X25519 public key (32 bytes). Public data — safe to log and copy.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// Returns the raw 32 public-key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The [`NodeNum`] a Meshtastic 2.8+ node derives from this public key.
    ///
    /// Firmware 2.8 stopped deriving a node's address from its MAC and derives it
    /// from its identity instead: `NodeDB::createNewIdentity()` sets
    /// `my_node_num = crc32Buffer(config.security.public_key.bytes, size)`
    /// (`src/mesh/NodeDB.cpp:3934`; the `MESHTASTIC_EXCLUDE_PKI_KEYGEN` build does the
    /// same inline at `:451`). The CRC is `CRC_32_ISO_HDLC`, which is not inferred —
    /// `tests/oracle_parity.rs` checks these values against the pinned ErriezCRC32 the
    /// firmware links.
    ///
    /// This is the *derivation* only, and it is total: a `PublicKey` is always 32
    /// validated, non-zero bytes, so the length the firmware passes alongside the
    /// buffer has nothing to vary. A node with no keypair at all — where the firmware
    /// would hash a zero-length buffer and land on the uninitialized address `0` —
    /// cannot be represented here.
    ///
    /// What this deliberately does *not* do is manage identity. Minting a keypair,
    /// noticing the derived address changed, evicting the stale self-entry, and the
    /// rule that a degraded boot freezes the old address rather than re-deriving one
    /// (`NodeDB.cpp:441`) are all stateful policy, and belong to the node layer.
    #[must_use]
    pub fn node_num(&self) -> NodeNum {
        NodeNum(NODE_NUM_CRC.checksum(&self.0))
    }

    /// Wraps bytes that are a valid curve point *by construction*.
    ///
    /// Crate-internal on purpose. The only caller is a backend's base-point
    /// multiplication, where a clamped scalar guarantees a non-identity result, so
    /// the check `TryFrom` performs would be dead. Every path that takes bytes from
    /// outside — a peer key off the mesh, a config blob, a key store — still goes
    /// through `TryFrom`.
    ///
    /// Gated with the software backend because that backend is its only caller; a
    /// build with `rng` but no curve arithmetic has nothing that can derive a point.
    #[cfg(feature = "pkc")]
    pub(crate) const fn from_derived(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<[u8; 32]> for PublicKey {
    type Error = KeyError;

    /// Validates a peer public key.
    ///
    /// There is deliberately no infallible `From<[u8; 32]>`: a peer key normally
    /// arrives from outside — over the mesh, from a config blob, from a key store —
    /// and every construction path should be forced through this check so an
    /// unusable key is rejected where it enters rather than deep inside a cipher.
    ///
    /// # Errors
    /// [`KeyError::WeakPublicKey`] if the key is all zeros. An all-zero `u`
    /// coordinate has order 1, so X25519 against it yields an all-zero shared
    /// secret for *any* private key — it carries no peer contribution at all and is
    /// the canonical non-contributory value.
    ///
    /// # What this does not check
    /// This is an early filter, not the complete small-order test. The other
    /// low-order points are not enumerated here, on purpose: the table is easy to
    /// mistype, and a wrong entry would reject a legitimate key and break interop —
    /// a worse failure than the one being prevented. Checking them properly needs
    /// curve arithmetic, which the default build deliberately has no dependency for.
    ///
    /// The complete check lives where it can be done without a table:
    /// [`crate::DirectCipher`] rejects an all-zero *shared secret*, which catches
    /// every small-order peer key including the order-8 ones, because the clamped
    /// X25519 scalar is always a multiple of the cofactor. So a low-order key that
    /// slips past here still cannot produce a session key — it fails as
    /// [`crate::DirectError::WeakPublicKey`] at first use.
    fn try_from(bytes: [u8; 32]) -> Result<Self, KeyError> {
        // Non-short-circuiting, to keep the check independent of the byte values.
        if bytes.iter().fold(0u8, |acc, &b| acc | b) == 0 {
            return Err(KeyError::WeakPublicKey);
        }
        Ok(Self(bytes))
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = KeyError;

    /// # Errors
    /// [`KeyError::InvalidKeyLength`] unless the slice is exactly 32 bytes, or
    /// [`KeyError::WeakPublicKey`] if those bytes are all zero — see
    /// [`PublicKey::try_from`](TryFrom<[u8; 32]>::try_from).
    fn try_from(s: &[u8]) -> Result<Self, KeyError> {
        let arr: [u8; 32] = s.try_into().map_err(|_| KeyError::InvalidKeyLength)?;
        Self::try_from(arr)
    }
}

/// An X25519 private (static) key (32 bytes). Secret: not `Copy`, zeroized on
/// drop, redacted in `Debug`/`defmt`.
#[derive(Clone)]
pub struct PrivateKey([u8; 32]);

impl PrivateKey {
    /// Returns the raw 32 private-key bytes (for handing to the key-agreement
    /// backend). Treat the result as secret.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PrivateKey {
    /// Whether this is the all-zero placeholder rather than a real secret.
    ///
    /// Stored config represents "no keypair yet" as 32 zero bytes, so this is a
    /// distinguishable state rather than an unlikely key. The firmware guards on it
    /// before deriving (`CryptoEngine.cpp:70`); so does
    /// [`KeyAgreement::public_from_private`](crate::KeyAgreement::public_from_private).
    #[must_use]
    pub fn is_blank(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

#[cfg(feature = "rng")]
impl PrivateKey {
    /// Draws a fresh X25519 secret from a caller-provided cryptographic RNG,
    /// **clamped** — the low three bits cleared, bit 255 cleared, bit 254 set.
    ///
    /// The clamping is not cosmetic and not merely RFC 7748 hygiene. `Curve25519::dh1`
    /// clamps before it derives and stores the clamped value, so every secret a real
    /// device has ever written to config is clamped; but `regeneratePublicKey` reads
    /// one back through `eval`, which does *not* clamp. A key generated unclamped here
    /// would therefore derive one public key under this crate and a different one
    /// under the firmware — and since a node's address is a digest of its public key,
    /// the same device would change identity on being moved between the two stacks.
    ///
    /// The bound is [`rand_core::CryptoRng`], so a non-cryptographic generator does not
    /// type-check. On target, pass the HAL's TRNG.
    ///
    /// `dh1`'s retry-on-weak-result loop is deliberately not reproduced: a clamped
    /// scalar cannot produce a weak point, so the loop never takes its second
    /// iteration. See the argument on the software backend's `public_from_private`.
    pub fn random<R: rand_core::CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        bytes[0] &= 0xF8;
        bytes[31] = (bytes[31] & 0x7F) | 0x40;
        Self(bytes)
    }
}

impl From<[u8; 32]> for PrivateKey {
    fn from(b: [u8; 32]) -> Self {
        Self(b)
    }
}

impl TryFrom<&[u8]> for PrivateKey {
    type Error = KeyError;

    /// # Errors
    /// [`KeyError::InvalidKeyLength`] unless the slice is exactly 32 bytes.
    fn try_from(s: &[u8]) -> Result<Self, KeyError> {
        let arr: [u8; 32] = s.try_into().map_err(|_| KeyError::InvalidKeyLength)?;
        Ok(Self(arr))
    }
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Asserts the [`Drop`] above to generic code. `zeroize`'s own bounds are written
/// against this marker, so a caller can require "wipes itself" in a `where` clause
/// instead of trusting the documentation.
impl ZeroizeOnDrop for PrivateKey {}

#[cfg(any(feature = "debug", test))]
impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for PrivateKey {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "PrivateKey(<redacted>)");
    }
}

/// A live AES key handed to the channel cipher backend. Secret.
///
/// Distinct from [`ChannelKey`]: this is always a concrete 128- or 256-bit key
/// (never cleartext), obtained via `TryFrom<&ChannelKey>`.
#[derive(Clone)]
pub enum AesKey {
    /// AES-128 key.
    Aes128([u8; 16]),
    /// AES-256 key.
    Aes256([u8; 32]),
}

impl Zeroize for AesKey {
    fn zeroize(&mut self) {
        match self {
            Self::Aes128(k) => k.zeroize(),
            Self::Aes256(k) => k.zeroize(),
        }
    }
}

impl Drop for AesKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AesKey {}

#[cfg(any(feature = "debug", test))]
impl core::fmt::Debug for AesKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Aes128(_) => f.write_str("AesKey::Aes128(<redacted>)"),
            Self::Aes256(_) => f.write_str("AesKey::Aes256(<redacted>)"),
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for AesKey {
    fn format(&self, f: defmt::Formatter<'_>) {
        match self {
            Self::Aes128(_) => defmt::write!(f, "AesKey::Aes128(<redacted>)"),
            Self::Aes256(_) => defmt::write!(f, "AesKey::Aes256(<redacted>)"),
        }
    }
}

/// A configured channel key, encoding the only valid states: cleartext (no
/// encryption), AES-128, or AES-256. Secret.
///
/// Build one with [`crate::expand_psk`]. `Cleartext` means the channel sends
/// **plaintext** — a deliberately explicit state so it cannot happen by accident.
#[derive(Clone)]
pub enum ChannelKey {
    /// No encryption: payloads are transmitted in the clear.
    Cleartext,
    /// AES-128 channel key.
    Aes128([u8; 16]),
    /// AES-256 channel key.
    Aes256([u8; 32]),
}

impl Zeroize for ChannelKey {
    fn zeroize(&mut self) {
        match self {
            Self::Cleartext => {}
            Self::Aes128(k) => k.zeroize(),
            Self::Aes256(k) => k.zeroize(),
        }
    }
}

impl Drop for ChannelKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ChannelKey {}

#[cfg(any(feature = "debug", test))]
impl core::fmt::Debug for ChannelKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cleartext => f.write_str("ChannelKey::Cleartext"),
            Self::Aes128(_) => f.write_str("ChannelKey::Aes128(<redacted>)"),
            Self::Aes256(_) => f.write_str("ChannelKey::Aes256(<redacted>)"),
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for ChannelKey {
    fn format(&self, f: defmt::Formatter<'_>) {
        match self {
            Self::Cleartext => defmt::write!(f, "ChannelKey::Cleartext"),
            Self::Aes128(_) => defmt::write!(f, "ChannelKey::Aes128(<redacted>)"),
            Self::Aes256(_) => defmt::write!(f, "ChannelKey::Aes256(<redacted>)"),
        }
    }
}

impl TryFrom<&ChannelKey> for AesKey {
    type Error = Cleartext;

    /// Extracts the live AES key, or reports that the channel is cleartext.
    ///
    /// # Errors
    /// Returns [`Cleartext`] when the channel key disables encryption — the
    /// caller should then skip encryption entirely rather than treat it as a key.
    fn try_from(key: &ChannelKey) -> Result<Self, Cleartext> {
        match key {
            ChannelKey::Cleartext => Err(Cleartext),
            ChannelKey::Aes128(k) => Ok(Self::Aes128(*k)),
            ChannelKey::Aes256(k) => Ok(Self::Aes256(*k)),
        }
    }
}

/// Marker returned by `AesKey::try_from(&ChannelKey)` when the channel is
/// configured for cleartext (no encryption).
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Cleartext;

// Size tripwires (`mem-assert-type-size`). These types are held per channel — the
// node layer keeps 8 slots — so growth here is multiplied, and every one of them is
// a byte array plus at most a discriminant. `repr(Rust)` layout is unspecified, so
// these are deliberately `<=` rather than `==`: they catch a regression (a field
// added, a variant widened, an alignment bump turning 33 into 40) without breaking
// the build if a future rustc packs them *better*. Current values on a 32/64-bit
// host: both key enums 33, both raw keys 32.
//
// If one of these ever fires, the fix is to shrink the type, not to raise the bound.
const _: () = assert!(size_of::<ChannelKey>() <= 33);
const _: () = assert!(size_of::<AesKey>() <= 33);
const _: () = assert!(size_of::<PrivateKey>() <= 32);
const _: () = assert!(size_of::<PublicKey>() <= 32);
const _: () = assert!(size_of::<ExtraNonce>() <= 4);
