//! Wire-format vectors — the tests that pin the byte layout of a frame.
//!
//! The symmetric round-trips and the NIST/RFC KATs cannot catch a *systematic*
//! nonce/field-order bug: encrypt and decrypt share the same nonce builder, so a
//! swapped field round-trips cleanly yet fails against real firmware.
//!
//! Two tiers of vector close that gap:
//!
//! 1. **Frozen self-generated vectors** (`frozen_*`, active). Produced by this
//!    implementation and hard-coded here, so any change to the nonce layout, field
//!    order, endianness, key expansion, or overhead placement fails a test instead
//!    of silently altering the wire format. These prove *stability*, not
//!    correctness — they would happily preserve a bug that was present when they
//!    were generated.
//! 2. **Real-firmware captures** (`*_matches_firmware`, `#[ignore]`d). Only a
//!    ciphertext produced by the C++ firmware, with a known
//!    key/packet-id/sender/extra-nonce, proves byte-level *interop*. TODO: populate
//!    `CHANNEL_VECTOR` / `PKC_VECTOR` from a firmware capture and remove
//!    `#[ignore]`. Each must (a) decrypt to the expected plaintext and (b)
//!    re-encrypt to the byte-identical capture.
#![cfg(all(feature = "software", feature = "debug"))]

use hex_literal::hex;
use meshtastic_crypto::{
    ChannelCipher, ExtraNonce, NodeNum, PacketId, PrivateKey, PublicKey, SoftwareDirectCipher,
    expand_psk,
};

/// RFC 7748 §6.1 keypairs, so the PKC vector depends only on published constants.
const ALICE_PRIV: [u8; 32] =
    hex!("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const ALICE_PUB: [u8; 32] =
    hex!("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
const BOB_PRIV: [u8; 32] = hex!("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
const BOB_PUB: [u8; 32] = hex!("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

const PLAINTEXT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

const PACKET_ID: PacketId = PacketId(0x1234_5678);
const SENDER: NodeNum = NodeNum(0x9ABC_DEF0);

// --- Tier 1: frozen self-generated vectors -------------------------------------

/// `PLAINTEXT` under the default (`psk = [0x01]`) AES-128 channel key,
/// `packet_id = 0x12345678`, `sender = 0x9ABCDEF0`.
const FROZEN_CHANNEL_AES128: [u8; 44] = hex!(
    "e151c4c79f4a8d927a5b637edb098457"
    "5f691b736873562f8a52ef6a61df9023"
    "ff66f489574bcc57f2b667c1"
);

/// `PLAINTEXT` under an AES-256 channel key of 32 × `0x2A`, `packet_id = 1`,
/// `sender = 2`.
const FROZEN_CHANNEL_AES256: [u8; 44] = hex!(
    "088b038c50ff3ee6fd1c1c23d1426839"
    "598c232046ecca9c7434cc96b3777ebe"
    "298299b96568f97172a3994a"
);

/// `PLAINTEXT` from Alice to Bob, `packet_id = 0x12345678`,
/// `sender = 0x9ABCDEF0`, `extra_nonce = 0x11223344`.
///
/// Layout: 44 ciphertext bytes, then the 8-byte CCM tag, then the extra-nonce as
/// a little-endian `u32` (`44332211`) — 56 bytes total.
const FROZEN_PKC: [u8; 56] = hex!(
    "e759fb21a19e9cd0f37e1b717531f850"
    "5246f0ff51c17b6d445b54c187516422"
    "3b33514d1e067e303d42d2da"
    "eada0fd6ca09a9f7"
    "44332211"
);

#[test]
fn frozen_channel_aes128_vector_is_stable() {
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[0x01]).unwrap();

    // Encrypt must reproduce the frozen bytes exactly.
    let mut buf = [0u8; 44];
    buf.copy_from_slice(PLAINTEXT);
    cipher.encrypt(&key, PACKET_ID, SENDER, &mut buf).unwrap();
    assert_eq!(buf, FROZEN_CHANNEL_AES128, "channel wire format changed");

    // And decrypt must recover the plaintext from them.
    let mut buf = FROZEN_CHANNEL_AES128;
    cipher.decrypt(&key, PACKET_ID, SENDER, &mut buf).unwrap();
    assert_eq!(&buf[..], PLAINTEXT);
}

#[test]
fn frozen_channel_aes256_vector_is_stable() {
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[0x2A; 32]).unwrap();

    let mut buf = [0u8; 44];
    buf.copy_from_slice(PLAINTEXT);
    cipher
        .encrypt(&key, PacketId(1), NodeNum(2), &mut buf)
        .unwrap();
    assert_eq!(buf, FROZEN_CHANNEL_AES256, "channel wire format changed");

    let mut buf = FROZEN_CHANNEL_AES256;
    cipher
        .decrypt(&key, PacketId(1), NodeNum(2), &mut buf)
        .unwrap();
    assert_eq!(&buf[..], PLAINTEXT);
}

#[test]
fn frozen_pkc_vector_is_stable() {
    let dc = SoftwareDirectCipher::software();

    // Alice → Bob must reproduce the frozen frame exactly.
    let mut buf = [0u8; 56];
    buf[..PLAINTEXT.len()].copy_from_slice(PLAINTEXT);
    let n = dc
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            PACKET_ID,
            SENDER,
            ExtraNonce::from_csprng_u32(0x1122_3344),
            &mut buf,
            PLAINTEXT.len(),
        )
        .unwrap();
    assert_eq!(n, FROZEN_PKC.len());
    assert_eq!(buf, FROZEN_PKC, "pkc wire format changed");

    // Bob decrypts the frozen frame, reading the extra-nonce from its tail.
    let mut buf = FROZEN_PKC;
    let m = dc
        .decrypt(
            &PrivateKey::from(BOB_PRIV),
            &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
            PACKET_ID,
            SENDER,
            &mut buf,
            FROZEN_PKC.len(),
        )
        .unwrap();
    assert_eq!(&buf[..m], PLAINTEXT);
}

#[test]
fn frozen_pkc_tail_holds_the_little_endian_extra_nonce() {
    // Pinned separately: a byte-order slip in the extra-nonce would otherwise be
    // invisible, because decrypt reads it back with the same (wrong) order.
    assert_eq!(&FROZEN_PKC[52..56], &0x1122_3344u32.to_le_bytes());
}

// --- Tier 2: real-firmware captures --------------------------------------------

#[test]
#[ignore = "pending a real Meshtastic firmware capture (see module docs)"]
fn channel_frame_matches_firmware() {
    // let key = expand_psk(&[0x01]).unwrap();
    // let sender = NodeNum(..); let pid = PacketId(..);
    // decrypt CHANNEL_VECTOR.ciphertext -> CHANNEL_VECTOR.plaintext, and re-encrypt back.
    panic!("populate CHANNEL_VECTOR from firmware");
}

#[test]
#[ignore = "pending a real Meshtastic firmware capture (see module docs)"]
fn pkc_frame_matches_firmware() {
    // decrypt PKC_VECTOR (ct||tag||extra_nonce) with known keypair -> plaintext,
    // and re-encrypt with the same extra_nonce to the identical bytes.
    panic!("populate PKC_VECTOR from firmware");
}
