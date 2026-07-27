//! Known-answer tests for the PKC primitives: X25519 (RFC 7748 §6.1) and
//! SHA-256 (a standard vector), exercised through the software backend traits.
#![cfg(all(feature = "pkc", feature = "debug"))]

use hex_literal::hex;
use meshtastic_crypto::{KeyAgreement, PrivateKey, PublicKey, Sha256Backend, SoftwareCrypto};

// RFC 7748 §6.1 test vectors.
const ALICE_PRIV: [u8; 32] =
    hex!("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const ALICE_PUB: [u8; 32] =
    hex!("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
const BOB_PRIV: [u8; 32] = hex!("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
const BOB_PUB: [u8; 32] = hex!("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
const SHARED: [u8; 32] = hex!("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

#[test]
fn x25519_rfc7748_both_directions_agree() {
    let sw = SoftwareCrypto::new();
    let alice = sw
        .diffie_hellman(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
        )
        .unwrap();
    let bob = sw
        .diffie_hellman(
            &PrivateKey::from(BOB_PRIV),
            &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
        )
        .unwrap();
    assert_eq!(alice, SHARED);
    assert_eq!(bob, SHARED);
}

#[test]
fn sha256_standard_vector() {
    // SHA-256("abc"), the canonical FIPS 180-4 example.
    let expected = hex!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let got = SoftwareCrypto::new().sha256(b"abc").unwrap();
    assert_eq!(got, expected);
}
