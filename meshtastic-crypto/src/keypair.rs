//! Minting an X25519 keypair — the `CryptoEngine::generateKeyPair` half of a node's
//! identity.
//!
//! Sans-io, so the RNG is injected rather than reached for: this crate reads no global
//! entropy source, exactly as it reads no clock. The firmware stirs several entropy
//! sources into its own generator first (`CryptoEngine.cpp:37-51`); which sources a
//! port has is a device-layer question, so what arrives here is already-good entropy
//! and the [`rand_core::CryptoRng`] bound is what says so.
//!
//! What this deliberately does *not* do is decide *whether* to mint. The firmware's
//! `NodeDB::generateCryptoKeyPair` picks between a supplied secret, the stored one,
//! and a fresh pair, and refuses outright for a licensed operator or an unset region —
//! all of it stateful policy over config this crate does not model. That belongs to
//! the node layer.

use rand_core::CryptoRng;

use crate::error::DeriveError;
use crate::keys::{PrivateKey, PublicKey};
use crate::traits::KeyAgreement;

/// Mints a fresh X25519 keypair.
///
/// Equivalent to `Curve25519::dh1`: draw a secret, clamp it, and derive the matching
/// public key. The secret is clamped by [`PrivateKey::random`] — see there for why
/// that is load-bearing for interop and not just RFC 7748 hygiene.
///
/// `dh1` loops until the derived point is non-weak; that loop is not reproduced,
/// because with a clamped scalar its condition is never true. The reasoning is in the
/// software backend's [`KeyAgreement::public_from_private`], and upstream's own comment
/// agrees it is a "highly unlikely" case checked "just in case" (`Curve25519.cpp:262`).
/// Reproducing it would mean an unbounded loop in library code for an outcome that
/// cannot occur, which is a worse trade on a device that cannot survive a hang.
///
/// The node's address follows from the public half via
/// [`PublicKey::node_num`] — minting a keypair *is* minting an identity.
///
/// # Errors
/// [`DeriveError::Backend`] if the key-agreement backend faults.
/// [`DeriveError::BlankPrivateKey`] is unreachable here (a clamped draw always sets
/// bit 254) but is part of the shared return type.
pub fn generate_keypair<K, R>(
    agreement: &K,
    rng: &mut R,
) -> Result<(PrivateKey, PublicKey), DeriveError<K::Error>>
where
    K: KeyAgreement,
    R: CryptoRng,
{
    let secret = PrivateKey::random(rng);
    let public = agreement.public_from_private(&secret)?;
    Ok((secret, public))
}
