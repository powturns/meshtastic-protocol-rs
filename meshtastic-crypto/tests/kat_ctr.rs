//! AES-CTR known-answer tests from NIST SP 800-38A, Appendix F.5, run through
//! both `SoftwareCrypto` and the `BlockCtr` adapter (which must agree).
//!
//! These vectors supply the IV directly, so they validate AES + the `Ctr32BE`
//! keystream — not the Meshtastic nonce layout (that is covered separately). For
//! the ≤4-block vectors the low 32-bit counter never overflows, so `Ctr32BE`
//! matches NIST's full-block counter.
#![cfg(all(feature = "software", feature = "debug"))]

use hex_literal::hex;
use meshtastic_crypto::{AesKey, BlockCtr, ChannelCipherBackend, SoftwareCrypto};

const IV: [u8; 16] = hex!("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

// SP 800-38A F.5.1/F.5.5 share this plaintext (4 blocks).
const PLAINTEXT: [u8; 64] = hex!(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
);

#[test]
fn nist_ctr_aes128_f_5_1() {
    let key = AesKey::Aes128(hex!("2b7e151628aed2a6abf7158809cf4f3c"));
    let expected = hex!(
        "874d6191b620e3261bef6864990db6ce"
        "9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab"
        "1e031dda2fbe03d1792170a0f3009cee"
    );
    assert_ctr_matches(&key, &expected);
}

#[test]
fn nist_ctr_aes256_f_5_5() {
    let key = AesKey::Aes256(hex!(
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4"
    ));
    let expected = hex!(
        "601ec313775789a5b7a7f504bbf3d228"
        "f443e3ca4d62b59aca84e990cacaf5c5"
        "2b0930daa23de94ce87017ba2d84988d"
        "dfc9c58db67aada613c2dd08457941a6"
    );
    assert_ctr_matches(&key, &expected);
}

/// The `BlockCtr` adapter is the one cipher *mode* composed in-crate, and its
/// partial-final-block handling (`chunks_mut(16)` + `zip`) is not covered by the
/// NIST vectors, which are exact block multiples. Check it against the software
/// backend for every length up to four blocks, including zero.
#[test]
fn block_ctr_matches_software_backend_at_every_length() {
    let keys = [
        AesKey::Aes128(hex!("2b7e151628aed2a6abf7158809cf4f3c")),
        AesKey::Aes256(hex!(
            "603deb1015ca71be2b73aef0857d7781"
            "1f352c073b6108d72d9810a30914dff4"
        )),
    ];

    for key in &keys {
        for len in 0..=PLAINTEXT.len() {
            let mut via_stream = PLAINTEXT;
            SoftwareCrypto::new()
                .apply_ctr(key, &IV, &mut via_stream[..len])
                .unwrap();

            let mut via_blocks = PLAINTEXT;
            BlockCtr::new(SoftwareCrypto::new())
                .apply_ctr(key, &IV, &mut via_blocks[..len])
                .unwrap();

            assert_eq!(
                via_stream[..len],
                via_blocks[..len],
                "BlockCtr/stream disagree at len {len}"
            );
            // Neither may write past the requested length.
            assert_eq!(
                via_blocks[len..],
                PLAINTEXT[len..],
                "BlockCtr wrote past len {len}"
            );
        }
    }
}

/// A counter that starts near the 32-bit wrap must roll over in the low 32 bits
/// only, leaving the rest of the block untouched (`Ctr32BE` semantics).
#[test]
fn block_ctr_wraps_the_low_32_bits_only() {
    let key = AesKey::Aes128(hex!("2b7e151628aed2a6abf7158809cf4f3c"));
    // Trailing counter = 0xFFFFFFFF, so block 2 wraps it to 0.
    let iv = hex!("000102030405060708090a0bffffffff");

    let mut via_stream = PLAINTEXT;
    SoftwareCrypto::new()
        .apply_ctr(&key, &iv, &mut via_stream)
        .unwrap();

    let mut via_blocks = PLAINTEXT;
    BlockCtr::new(SoftwareCrypto::new())
        .apply_ctr(&key, &iv, &mut via_blocks)
        .unwrap();

    assert_eq!(via_stream, via_blocks, "counter wrap semantics disagree");
}

fn assert_ctr_matches(key: &AesKey, expected: &[u8; 64]) {
    // Software backend.
    let mut buf = PLAINTEXT;
    SoftwareCrypto::new().apply_ctr(key, &IV, &mut buf).unwrap();
    assert_eq!(&buf, expected, "SoftwareCrypto CTR mismatch");

    // BlockCtr adapter over the software AES block cipher.
    let mut buf = PLAINTEXT;
    BlockCtr::new(SoftwareCrypto::new())
        .apply_ctr(key, &IV, &mut buf)
        .unwrap();
    assert_eq!(&buf, expected, "BlockCtr CTR mismatch");

    // CTR is symmetric: decrypting the ciphertext restores the plaintext.
    let mut buf = *expected;
    SoftwareCrypto::new().apply_ctr(key, &IV, &mut buf).unwrap();
    assert_eq!(buf, PLAINTEXT);
}
