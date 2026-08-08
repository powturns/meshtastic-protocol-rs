//! The boot-time identity decision, branch by branch.
//!
//! The blocklist's *contents* are checked against upstream in the library's own unit
//! tests (`src/identity/low_entropy.rs`), because the table is `pub(crate)`. What is
//! checked here is the decision built on top of it: which secret wins, whether the
//! address moved, and which states decline rather than fail.

#![cfg(feature = "rng")]

use meshtastic_crypto::rand_core::{CryptoRng, TryCryptoRng, TryRng};
use meshtastic_crypto::{
    AeadError, DeriveError, NodeNum, PkcCrypto, PrivateKey, PublicKey, SoftwareCrypto,
};
use meshtastic_node::identity::{AddressChange, Boot, Declined, KeySource, Outcome};

/// A deterministic stand-in for a HAL TRNG.
struct Trng(u32);

impl TryRng for Trng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        Ok(self.0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok((u64::from(self.try_next_u32()?) << 32) | u64::from(self.try_next_u32()?))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(4) {
            let v = self.try_next_u32()?.to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
        Ok(())
    }
}

impl TryCryptoRng for Trng {}

fn rng() -> impl CryptoRng {
    Trng(1)
}

/// RFC 7748's alice secret, clamped — the form a real device stores.
const STORED_SECRET: [u8; 32] = [
    0x70, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x6a,
];
/// RFC 7748's bob secret, clamped.
const OTHER_SECRET: [u8; 32] = [
    0x58, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0x6b,
];

fn established(outcome: Outcome) -> meshtastic_node::identity::Established {
    match outcome {
        Outcome::Established(e) => e,
        Outcome::Declined(d) => panic!("expected an identity, got Declined({d:?})"),
    }
}

fn declined(outcome: Outcome) -> Declined {
    match outcome {
        Outcome::Declined(d) => d,
        Outcome::Established(_) => panic!("expected a decline, got an identity"),
    }
}

/// A ready-to-mint boot: region set, nothing stored.
fn mintable<'a>() -> Boot<'a> {
    Boot::first().region_configured(true)
}

// --- The refusals ---------------------------------------------------------------

#[test]
fn an_unset_region_declines() {
    let outcome = Boot::first()
        .establish(&SoftwareCrypto::new(), &mut rng())
        .expect("declining is not an error");
    assert_eq!(declined(outcome), Declined::RegionUnset);
}

#[test]
fn a_licensed_operator_declines() {
    let outcome = mintable()
        .licensed(true)
        .establish(&SoftwareCrypto::new(), &mut rng())
        .expect("declining is not an error");
    assert_eq!(declined(outcome), Declined::Licensed);
}

/// A degraded boot must freeze identity even when everything else says "mint".
///
/// This is the rule most easily lost in a port: config failed to decode, so the
/// keypair is not in RAM, and minting one would change the address and orphan the node
/// over what may be a transient read failure.
#[test]
fn a_degraded_boot_freezes_identity() {
    let previous = NodeNum(0xDEAD_BEEF);
    let outcome = Boot::resuming(previous)
        .region_configured(true)
        .config_decode_failed(true)
        .establish(&SoftwareCrypto::new(), &mut rng())
        .expect("declining is not an error");

    assert_eq!(declined(outcome), Declined::ConfigDecodeFailed);
}

/// And it outranks the other refusals, matching upstream's placement of the check
/// outside `generateCryptoKeyPair` rather than inside it.
#[test]
fn the_degraded_boot_check_comes_first() {
    let outcome = Boot::first()
        .licensed(true)
        .config_decode_failed(true)
        .establish(&SoftwareCrypto::new(), &mut rng())
        .expect("declining is not an error");
    assert_eq!(declined(outcome), Declined::ConfigDecodeFailed);
}

// --- Choosing a secret ----------------------------------------------------------

#[test]
fn a_first_boot_mints() {
    let out = established(
        mintable()
            .establish(&SoftwareCrypto::new(), &mut rng())
            .expect("minting succeeds"),
    );

    assert_eq!(out.source(), KeySource::Minted);
    assert_eq!(out.change(), AddressChange::FirstBoot);
    assert!(!out.replaced_compromised_key());
    assert!(!out.change().needs_eviction());
    // The address is the digest of the key that was just minted, not something else.
    assert_eq!(
        out.identity().address(),
        out.identity().public_key().node_num()
    );
}

#[test]
fn a_stored_secret_is_recovered_rather_than_replaced() {
    let stored = PrivateKey::from(STORED_SECRET);
    let out = established(
        mintable()
            .with_stored_secret(&stored)
            .establish(&SoftwareCrypto::new(), &mut rng())
            .expect("recovery succeeds"),
    );

    assert_eq!(out.source(), KeySource::Stored);
    // RFC 7748 says this secret's public key is 8520f009…; the address follows.
    assert_eq!(
        out.identity().public_key().as_bytes()[0..4],
        [0x85, 0x20, 0xf0, 0x09]
    );
}

#[test]
fn a_supplied_secret_outranks_a_stored_one() {
    let stored = PrivateKey::from(STORED_SECRET);
    let supplied = PrivateKey::from(OTHER_SECRET);

    let out = established(
        mintable()
            .with_stored_secret(&stored)
            .with_supplied_secret(&supplied)
            .establish(&SoftwareCrypto::new(), &mut rng())
            .expect("derivation succeeds"),
    );

    assert_eq!(out.source(), KeySource::Supplied);
    assert_eq!(
        out.identity().public_key().as_bytes()[0..4],
        [0xde, 0x9e, 0xdb, 0x7d],
        "the public key must be bob's, from the supplied secret"
    );
}

/// Upstream tests `private_key.size == 32`, not blankness, so an all-zero stored
/// secret is a failure to derive rather than a reason to mint. Reproduced: a caller
/// that means "no keypair" must pass no stored secret at all.
#[test]
fn an_all_zero_stored_secret_fails_rather_than_minting() {
    let blank = PrivateKey::from([0u8; 32]);
    let err = mintable()
        .with_stored_secret(&blank)
        .establish(&SoftwareCrypto::new(), &mut rng())
        .expect_err("a blank secret cannot derive");

    assert_eq!(err, DeriveError::BlankPrivateKey);
}

#[test]
fn without_an_rng_a_boot_that_would_mint_declines() {
    let outcome = mintable()
        .establish_without_minting(&SoftwareCrypto::new())
        .expect("declining is not an error");
    assert_eq!(declined(outcome), Declined::MintUnavailable);
}

#[test]
fn without_an_rng_a_stored_secret_still_works() {
    let stored = PrivateKey::from(STORED_SECRET);
    let out = established(
        mintable()
            .with_stored_secret(&stored)
            .establish_without_minting(&SoftwareCrypto::new())
            .expect("recovery needs no entropy"),
    );
    assert_eq!(out.source(), KeySource::Stored);
}

// --- Did the address move? ------------------------------------------------------

#[test]
fn recovering_the_same_keypair_leaves_the_address_unchanged() {
    let stored = PrivateKey::from(STORED_SECRET);
    let crypto = SoftwareCrypto::new();

    // What this node's address would be.
    let address = established(
        mintable()
            .with_stored_secret(&stored)
            .establish(&crypto, &mut rng())
            .expect("recovery succeeds"),
    )
    .identity()
    .address();

    let out = established(
        Boot::resuming(address)
            .region_configured(true)
            .with_stored_secret(&stored)
            .establish(&crypto, &mut rng())
            .expect("recovery succeeds"),
    );

    assert_eq!(out.change(), AddressChange::Unchanged);
    assert!(!out.change().needs_eviction());
}

#[test]
fn a_new_keypair_moves_the_address_and_asks_for_eviction() {
    let previous = NodeNum(0x0BAD_F00D);
    let stored = PrivateKey::from(STORED_SECRET);

    let out = established(
        Boot::resuming(previous)
            .region_configured(true)
            .with_stored_secret(&stored)
            .establish(&SoftwareCrypto::new(), &mut rng())
            .expect("recovery succeeds"),
    );

    assert_eq!(out.change(), AddressChange::Moved { previous });
    assert!(
        out.change().needs_eviction(),
        "a moved address leaves a stale self-entry the caller must drop"
    );
    assert_ne!(out.identity().address(), previous);
}

// --- The compromised-key blocklist ----------------------------------------------

/// A backend that reports a chosen SHA-256 digest, delegating everything else.
///
/// SHA-256 cannot be inverted, so there is no real public key that lands on a
/// blocklist entry — but the *branch* can still be exercised by controlling what the
/// hash reports. Everything else stays the genuine software backend, so the derivation
/// under test is real.
struct RiggedHash {
    inner: SoftwareCrypto,
    digest: [u8; 32],
}

impl PkcCrypto for RiggedHash {
    type Error = <SoftwareCrypto as PkcCrypto>::Error;

    fn ccm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &mut [u8; 8],
    ) -> Result<(), Self::Error> {
        self.inner.ccm_encrypt(key, nonce, buf, tag)
    }

    fn ccm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), AeadError<Self::Error>> {
        self.inner.ccm_decrypt(key, nonce, buf, tag)
    }

    fn diffie_hellman(
        &self,
        our_private: &PrivateKey,
        their_public: &PublicKey,
    ) -> Result<[u8; 32], Self::Error> {
        self.inner.diffie_hellman(our_private, their_public)
    }

    fn sha256(&self, _input: &[u8]) -> Result<[u8; 32], Self::Error> {
        Ok(self.digest)
    }

    fn public_from_private(
        &self,
        secret: &PrivateKey,
    ) -> Result<PublicKey, DeriveError<Self::Error>> {
        self.inner.public_from_private(secret)
    }
}

/// The first blocklist entry, read from the fixture rather than retyped.
fn a_blocklisted_digest() -> [u8; 32] {
    const FIXTURE: &str = include_str!("fixtures/oracle_identity.txt");
    let hex = FIXTURE
        .lines()
        .find(|l| l.starts_with("lowentropy\t0\t"))
        .expect("fixture has a first blocklist entry")
        .split('\t')
        .nth(2)
        .expect("digest field");

    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex");
    }
    out
}

/// A compromised stored key is discarded and a fresh pair minted — the point of the
/// blocklist. The stored *secret* is perfectly usable; it is rejected anyway, because
/// its private half is recoverable by anyone.
#[test]
fn a_compromised_stored_key_is_replaced() {
    let stored = PrivateKey::from(STORED_SECRET);
    let stored_public = PublicKey::try_from([0x42u8; 32]).expect("non-zero");
    let crypto = RiggedHash {
        inner: SoftwareCrypto::new(),
        digest: a_blocklisted_digest(),
    };

    let out = established(
        mintable()
            .with_stored_secret(&stored)
            .with_stored_public(&stored_public)
            .establish(&crypto, &mut rng())
            .expect("minting succeeds"),
    );

    assert_eq!(
        out.source(),
        KeySource::Minted,
        "a blocklisted key must not be recovered"
    );
    assert!(out.replaced_compromised_key());
    assert_ne!(
        out.identity().public_key().as_bytes()[0..4],
        [0x85, 0x20, 0xf0, 0x09],
        "the discarded stored secret must not have been used"
    );
}

/// The flag survives a supplied key taking priority. Upstream keeps it set so the user
/// still gets the "compromised keys were detected" warning, whichever branch ran.
#[test]
fn the_compromised_flag_is_reported_even_when_another_key_wins() {
    let supplied = PrivateKey::from(OTHER_SECRET);
    let stored_public = PublicKey::try_from([0x42u8; 32]).expect("non-zero");
    let crypto = RiggedHash {
        inner: SoftwareCrypto::new(),
        digest: a_blocklisted_digest(),
    };

    let out = established(
        mintable()
            .with_stored_public(&stored_public)
            .with_supplied_secret(&supplied)
            .establish(&crypto, &mut rng())
            .expect("derivation succeeds"),
    );

    assert_eq!(out.source(), KeySource::Supplied);
    assert!(
        out.replaced_compromised_key(),
        "the warning must still fire when a supplied key happened to win"
    );
}

/// An ordinary key is not flagged — the negative direction, with the real SHA-256.
#[test]
fn an_ordinary_stored_key_is_not_flagged() {
    let stored = PrivateKey::from(STORED_SECRET);
    let stored_public = PublicKey::try_from([0x42u8; 32]).expect("non-zero");

    let out = established(
        mintable()
            .with_stored_secret(&stored)
            .with_stored_public(&stored_public)
            .establish(&SoftwareCrypto::new(), &mut rng())
            .expect("recovery succeeds"),
    );

    assert!(!out.replaced_compromised_key());
    assert_eq!(out.source(), KeySource::Stored);
}
