//! The unified PKC seam: proves a `ComposedPkc` built from three *independent*
//! backends produces byte-identical output to `SoftwareCrypto` used directly, and
//! that collapsing to a single error parameter kept the outcomes distinguishable.
//!
//! Together these pin the two properties the seam exists for: swapping one
//! operation for a different implementation must not change the wire format, and
//! an upper layer must be able to tell an attack (`AuthFailed`) from a
//! misconfiguration (`WeakPublicKey`) without naming the backend error type.

#![cfg(feature = "software")]

use meshtastic_crypto::{
    AeadBackend, AeadError, ComposedPkc, DirectCipher, DirectError, DirectErrorKind, ExtraNonce,
    KeyAgreement, NodeNum, PacketId, PkcError, PrivateKey, PublicKey, SoftwareCrypto,
    SoftwareDirectCipher,
};

// RFC 7748 §6.1 test keypairs.
const ALICE_PRIV: [u8; 32] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];
const ALICE_PUB: [u8; 32] = [
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
];
const BOB_PRIV: [u8; 32] = [
    0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
];
const BOB_PUB: [u8; 32] = [
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
    0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
];

const ID: PacketId = PacketId(0x1234_5678);
const SENDER: NodeNum = NodeNum(0xAABB_CCDD);

/// A distinct AEAD backend that delegates to the software one but has its **own**
/// error type. If the seam only worked when all three errors coincided, wiring this
/// in would not compile — which is precisely the regression to guard against.
struct SeparateAead;

#[derive(Debug, PartialEq, Eq)]
struct SeparateAeadError;

impl core::fmt::Display for SeparateAeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("separate aead backend error")
    }
}

impl core::error::Error for SeparateAeadError {}

impl AeadBackend for SeparateAead {
    type Error = SeparateAeadError;

    fn ccm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &mut [u8; 8],
    ) -> Result<(), Self::Error> {
        SoftwareCrypto::new()
            .ccm_encrypt(key, nonce, buf, tag)
            .map_err(|_| SeparateAeadError)
    }

    fn ccm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 13],
        buf: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), AeadError<Self::Error>> {
        AeadBackend::ccm_decrypt(&SoftwareCrypto::new(), key, nonce, buf, tag).map_err(
            |e| match e {
                AeadError::AuthFailed => AeadError::AuthFailed,
                // `AeadError` is `#[non_exhaustive]`, so a wildcard is required from
                // outside the crate. Anything that is not an auth failure is a fault.
                _ => AeadError::Backend(SeparateAeadError),
            },
        )
    }
}

/// A hand-composed backend whose three halves have three different error types.
fn composed() -> ComposedPkc<SeparateAead, SoftwareCrypto, SoftwareCrypto> {
    ComposedPkc::new(SeparateAead, SoftwareCrypto::new(), SoftwareCrypto::new())
}

fn encrypt_with<C: meshtastic_crypto::PkcCrypto>(
    cipher: &DirectCipher<C>,
    msg: &[u8],
) -> ([u8; 64], usize)
where
    C::Error: core::fmt::Debug,
{
    let mut buf = [0u8; 64];
    buf[..msg.len()].copy_from_slice(msg);
    let n = cipher
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            ID,
            SENDER,
            ExtraNonce::from_csprng_u32(0x0BAD_F00D),
            &mut buf,
            msg.len(),
        )
        .expect("encrypt succeeds for an in-budget payload");
    (buf, n)
}

/// The whole point of the seam: substituting one of the three operations for an
/// implementation with a different error type must not alter the wire bytes.
#[test]
fn composed_backend_matches_direct_software_byte_for_byte() {
    let msg = b"unified seam must not change the wire format";

    let (direct_buf, direct_len) = encrypt_with(&SoftwareDirectCipher::software(), msg);
    let (composed_buf, composed_len) = encrypt_with(&DirectCipher::new(composed()), msg);

    assert_eq!(direct_len, composed_len, "written length must agree");
    assert_eq!(
        direct_buf[..direct_len],
        composed_buf[..composed_len],
        "a composed backend must produce identical ciphertext, tag and extra-nonce"
    );
}

/// And it must round-trip through the composed backend on the receiving side too.
#[test]
fn composed_backend_round_trips() {
    let msg = b"round trip via ComposedPkc";
    let cipher = DirectCipher::new(composed());
    let (mut buf, n) = encrypt_with(&cipher, msg);

    let m = cipher
        .decrypt(
            &PrivateKey::from(BOB_PRIV),
            &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
            ID,
            SENDER,
            &mut buf,
            n,
        )
        .expect("decrypt succeeds with the matching keypair");

    assert_eq!(&buf[..m], msg);
}

/// A tampered tag must still surface as `AuthFailed` — not as an opaque backend
/// error — after the collapse to one error parameter. This is the distinction an
/// operator needs: someone is forging frames, versus the radio is broken.
#[test]
fn auth_failure_survives_the_single_error_parameter() {
    let cipher = DirectCipher::new(composed());
    let (mut buf, n) = encrypt_with(&cipher, b"tamper me");

    buf[0] ^= 0xFF; // flip a ciphertext byte

    let err = cipher
        .decrypt(
            &PrivateKey::from(BOB_PRIV),
            &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
            ID,
            SENDER,
            &mut buf,
            n,
        )
        .expect_err("a tampered frame must not authenticate");

    assert!(matches!(err, DirectError::AuthFailed));
    assert_eq!(err.kind(), DirectErrorKind::AuthFailed);
    assert!(
        buf[..n - 12].iter().all(|&b| b == 0),
        "unverified plaintext must be zeroed"
    );
}

/// `DirectErrorKind` lets a caller record the outcome without naming the backend
/// error type at all — the property that stops upper layers from collapsing
/// everything to a single opaque `Decrypt` variant.
#[test]
fn error_kind_is_backend_agnostic() {
    let cipher = DirectCipher::new(composed());
    let mut buf = [0u8; 64];

    // The kind is a plain enum: storable, comparable, and free of `E`.
    fn record<E>(e: &DirectError<E>) -> DirectErrorKind {
        e.kind()
    }

    let short = cipher
        .decrypt(
            &PrivateKey::from(BOB_PRIV),
            &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
            ID,
            SENDER,
            &mut buf,
            4,
        )
        .expect_err("a frame shorter than the PKC overhead is invalid");
    assert_eq!(short.kind(), DirectErrorKind::CiphertextTooShort);
    assert_eq!(record(&short), DirectErrorKind::CiphertextTooShort);
}

/// The complete small-order rejection: an all-zero **shared secret** must abort the
/// derivation, whatever produced it.
///
/// `PublicKey` rejects the all-zero key at construction, but that is only an early
/// filter — the other low-order points are not enumerated there (no curve
/// arithmetic in the default build, and a mistyped table would break interop). The
/// real guarantee is this one, and it holds for *every* small-order peer key because
/// the clamped X25519 scalar is a multiple of the cofactor. Driving it through a
/// backend that returns a zero secret tests the check itself without needing a
/// hardcoded low-order constant.
#[test]
fn zero_shared_secret_is_rejected_however_it_arises() {
    struct ZeroDh;

    impl KeyAgreement for ZeroDh {
        type Error = core::convert::Infallible;

        fn diffie_hellman(
            &self,
            _our_private: &PrivateKey,
            _their_public: &PublicKey,
        ) -> Result<[u8; 32], Self::Error> {
            Ok([0u8; 32])
        }

        /// Not exercised here — this double exists to force a zero *shared secret*,
        /// and the composed cipher never derives its own public key.
        fn public_from_private(
            &self,
            secret: &PrivateKey,
        ) -> Result<PublicKey, meshtastic_crypto::DeriveError<Self::Error>> {
            SoftwareCrypto::new().public_from_private(secret)
        }
    }

    let cipher = DirectCipher::new(ComposedPkc::new(
        SoftwareCrypto::new(),
        ZeroDh,
        SoftwareCrypto::new(),
    ));
    let mut buf = [0u8; 64];

    let err = cipher
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            // A perfectly well-formed key; the backend is what yields a zero secret.
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            ID,
            SENDER,
            ExtraNonce::from_csprng_u32(1),
            &mut buf,
            8,
        )
        .expect_err("an all-zero shared secret must abort key derivation");

    assert!(matches!(err, DirectError::WeakPublicKey));
    assert_eq!(err.kind(), DirectErrorKind::WeakPublicKey);
    assert!(
        buf.iter().all(|&b| b == 0),
        "nothing may be written when derivation fails"
    );
}

/// `PkcError` keeps *which* backend faulted, so collapsing `DirectError` to one
/// parameter moved that information down a level rather than discarding it.
#[test]
fn composed_error_still_names_the_failing_backend() {
    let e: PkcError<SeparateAeadError, core::convert::Infallible, core::convert::Infallible> =
        PkcError::Aead(SeparateAeadError);
    assert!(matches!(e, PkcError::Aead(SeparateAeadError)));
}

/// The `rng` helper must accept a `CryptoRng`. A deliberately trivial one stands in
/// for a HAL TRNG; the point is the bound, not the quality of this generator.
#[cfg(feature = "rng")]
#[test]
fn extra_nonce_random_accepts_a_cryptorng() {
    use meshtastic_crypto::rand_core::{CryptoRng, TryCryptoRng, TryRng};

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

    // Asserting cryptographic quality is the implementor's job; this only claims
    // the marker, which is what `ExtraNonce::random` requires.
    impl TryCryptoRng for FakeTrng {}

    fn takes_cryptorng<R: CryptoRng>(rng: &mut R) -> ExtraNonce {
        ExtraNonce::random(rng)
    }

    let mut rng = FakeTrng(1);
    let a = takes_cryptorng(&mut rng);
    let b = takes_cryptorng(&mut rng);
    assert_ne!(a.get(), b.get(), "successive draws must differ");
}
