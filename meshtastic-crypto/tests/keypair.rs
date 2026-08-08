//! Minting a keypair, and the clamping obligation that comes with it.
//!
//! Byte-level agreement with the firmware's derivation is settled in
//! `oracle_parity.rs`, against values dumped from `CryptoEngine::regeneratePublicKey`.
//! What is left for here is the half the oracle cannot reach: a generated secret is
//! not a fixed value, so what must be checked about it is a *property*.
//!
//! That property is load-bearing rather than cosmetic. `Curve25519::dh1` clamps before
//! it derives, so every secret a real device has stored is clamped, while
//! `regeneratePublicKey` reads one back through an `eval` that does not clamp. A secret
//! minted unclamped would therefore derive one public key here and a different one on
//! a real device — and since a node's address is a digest of its public key, the same
//! device would change identity on being moved between the two stacks.

#![cfg(all(feature = "software", feature = "rng"))]

use meshtastic_crypto::rand_core::{CryptoRng, TryCryptoRng, TryRng};
use meshtastic_crypto::{DeriveError, KeyAgreement, PrivateKey, SoftwareCrypto, generate_keypair};

/// A deterministic stand-in for a HAL TRNG. Quality is the implementor's problem; the
/// point here is the `CryptoRng` bound and reproducible draws.
struct FakeTrng(u32);

impl TryRng for FakeTrng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        Ok(self.0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let hi = u64::from(self.try_next_u32()?);
        let lo = u64::from(self.try_next_u32()?);
        Ok((hi << 32) | lo)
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

impl TryCryptoRng for FakeTrng {}

/// Every drawn secret carries RFC 7748's clamping, whatever the generator produced.
#[test]
fn a_drawn_secret_is_always_clamped() {
    let mut rng = FakeTrng(1);

    for i in 0..64 {
        let secret = PrivateKey::random(&mut rng);
        let b = secret.as_bytes();
        assert_eq!(b[0] & 0x07, 0, "draw {i}: low three bits must be clear");
        assert_eq!(b[31] & 0x80, 0, "draw {i}: bit 255 must be clear");
        assert_eq!(b[31] & 0x40, 0x40, "draw {i}: bit 254 must be set");
    }
}

/// Clamping sets bit 254, so a drawn secret is never the all-zero "no keypair" value —
/// which is what makes `DeriveError::BlankPrivateKey` unreachable from
/// `generate_keypair`.
#[test]
fn a_drawn_secret_is_never_blank() {
    let mut rng = FakeTrng(7);
    for _ in 0..64 {
        assert!(!PrivateKey::random(&mut rng).is_blank());
    }
}

/// The pair is coherent: the public half is what the private half derives.
#[test]
fn generated_pairs_are_self_consistent() {
    let backend = SoftwareCrypto::new();
    let mut rng = FakeTrng(42);

    for _ in 0..16 {
        let (secret, public) =
            generate_keypair(&backend, &mut rng).expect("software is infallible");
        let rederived = backend
            .public_from_private(&secret)
            .expect("a drawn secret is never blank");
        assert_eq!(
            public.as_bytes(),
            rederived.as_bytes(),
            "the returned public key must be the one the secret derives"
        );
        // The identity a node would boot with, derived the same way both times.
        assert_eq!(public.node_num(), rederived.node_num());
    }
}

/// Successive draws differ — a generator stuck at one value would otherwise pass every
/// property above while minting one identity for every device.
#[test]
fn successive_pairs_differ() {
    let backend = SoftwareCrypto::new();
    let mut rng = FakeTrng(99);

    let (_, first) = generate_keypair(&backend, &mut rng).expect("infallible");
    let (_, second) = generate_keypair(&backend, &mut rng).expect("infallible");
    assert_ne!(first.as_bytes(), second.as_bytes());
    assert_ne!(
        first.node_num(),
        second.node_num(),
        "two freshly minted nodes must not share an address"
    );
}

/// The all-zero secret is how stored config says "no keypair yet". Deriving from it
/// would mint a plausible-looking identity out of an absent key, so it is refused —
/// as upstream refuses it (`CryptoEngine.cpp:70`).
#[test]
fn a_blank_secret_is_refused_rather_than_derived_from() {
    let backend = SoftwareCrypto::new();
    let blank = PrivateKey::from([0u8; 32]);

    assert!(blank.is_blank());
    assert_eq!(
        backend.public_from_private(&blank).err(),
        Some(DeriveError::BlankPrivateKey)
    );
}

/// `generate_keypair` must accept any `CryptoRng`, not one concrete generator.
#[test]
fn generate_keypair_is_generic_over_the_rng() {
    fn mint<R: CryptoRng>(rng: &mut R) -> meshtastic_crypto::PublicKey {
        generate_keypair(&SoftwareCrypto::new(), rng)
            .expect("infallible")
            .1
    }

    let mut rng = FakeTrng(3);
    assert!(!mint(&mut rng).as_bytes().iter().all(|&b| b == 0));
}
