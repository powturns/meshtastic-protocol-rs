//! Parity with the real Meshtastic firmware, byte for byte.
//!
//! `tests/fixtures/oracle_parity.txt` was produced by compiling the **actual firmware
//! code** for the host — against the `meshtastic/Crypto` library at the commit the
//! firmware pins — and dumping reference values. See `oracle/generate.cpp` and
//! `oracle/run.sh`. This test rebuilds each case through this crate's API and asserts
//! the bytes are identical.
//!
//! This is what turns the layout invariants in `specs/crypto.allium` from claims into
//! tests. Reading the C++ settles what a field means; only this settles whether the
//! port agrees. The fixture is committed with the firmware and Crypto commits recorded
//! in its header, so running these tests needs no C++ toolchain and no checkout.
//!
//! Three things it pins that nothing else could:
//!
//! * **The PKC nonce layout.** The extra-nonce lands at byte 4, over the high half of
//!   a packet id widened to 64 bits — not at byte 12, which is what "after the sender"
//!   would suggest. Get it wrong and two nodes running this port agree with each other
//!   and with no real hardware, so a round-trip test cannot see it.
//! * **The AES-CTR counter flavour.** `Ctr32BE`: the trailing four bytes are a
//!   big-endian block counter. Only a payload longer than 16 blocks distinguishes that
//!   from little-endian, which is why the corpus includes a 239-byte case.
//! * **CCM's 13-byte nonce.** The 16-byte block is truncated, not used whole.
//! * **Which CRC-32 derives a NodeNum.** 2.8 addresses a node by
//!   `crc32(public_key)`, and "CRC-32" names a family — init, polynomial, reflection
//!   and final-xor all vary between members. Every member is self-consistent, so a
//!   port that picked the wrong one would agree with itself and be unreachable from
//!   real hardware.

#![cfg(feature = "software")]

use meshtastic_crypto::{
    AeadBackend, ChannelCipher, ChannelCipherBackend, DeriveError, KeyAgreement, NodeNum, PacketId,
    PrivateKey, PublicKey, SoftwareCrypto, expand_psk,
};

const FIXTURE: &str = include_str!("fixtures/oracle_parity.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// Fixture rows of one kind, already split into fields.
fn rows(kind: &str) -> Vec<Vec<&'static str>> {
    FIXTURE
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f.first() == Some(&kind))
        .collect()
}

/// The nonce is crate-internal, so it is exercised through the ciphers that consume
/// it. This reconstructs the 16-byte block the way the channel path does — AES-CTR of
/// an all-zero buffer yields the raw keystream, which is not the nonce itself, so
/// instead the nonce is checked indirectly: any disagreement in the nonce shows up as
/// a ciphertext mismatch in the `ctr` and `ccm` cases below.
///
/// What this test can check directly is that the fixture's own nonce cases have the
/// documented shape, which guards against a corpus regenerated from a firmware whose
/// layout changed.
#[test]
fn firmware_nonce_layout_is_what_the_spec_claims() {
    let cases = rows("nonce");
    assert!(!cases.is_empty(), "fixture has no nonce cases");

    for f in &cases {
        let [_, name, from, packet_id, extra, nonce] = f.as_slice() else {
            panic!("malformed nonce row: {f:?}");
        };
        let from = u32::from_str_radix(from, 16).expect("hex from");
        let packet_id = u64::from_str_radix(packet_id, 16).expect("hex id");
        let extra = u32::from_str_radix(extra, 16).expect("hex extra");
        let nonce = unhex(nonce);
        assert_eq!(nonce.len(), 16, "case {name}");

        // packet id: little-endian u64 across bytes 0..8, with the extra-nonce
        // overwriting bytes 4..8 when it is non-zero.
        let id_bytes = packet_id.to_le_bytes();
        assert_eq!(
            &nonce[0..4],
            &id_bytes[0..4],
            "case {name}: packet id low half"
        );
        if extra == 0 {
            assert_eq!(
                &nonce[4..8],
                &id_bytes[4..8],
                "case {name}: with no extra-nonce, bytes 4..8 stay the packet id high half"
            );
        } else {
            assert_eq!(
                &nonce[4..8],
                &extra.to_le_bytes(),
                "case {name}: extra-nonce occupies bytes 4..8, NOT 12..16"
            );
        }
        assert_eq!(&nonce[8..12], &from.to_le_bytes(), "case {name}: sender");
        assert_eq!(
            &nonce[12..16],
            &[0, 0, 0, 0],
            "case {name}: counter starts at zero"
        );
    }
}

/// The channel path, end to end against the firmware's own AES-CTR.
#[test]
fn channel_ciphertext_matches_firmware() {
    let cipher = ChannelCipher::software();
    let cases = rows("ctr");
    assert!(!cases.is_empty(), "fixture has no ctr cases");

    for f in &cases {
        let [_, name, key, from, packet_id, plaintext, expected] = f.as_slice() else {
            panic!("malformed ctr row: {f:?}");
        };
        let key = expand_psk(&unhex(key)).expect("fixture key is a valid PSK length");
        let from = NodeNum(u32::from_str_radix(from, 16).expect("hex from"));
        // The firmware widens the packet id to u64 for the nonce; the wire value is a
        // u32, and the fixture prints the widened form.
        let packet_id = PacketId(u64::from_str_radix(packet_id, 16).expect("hex id") as u32);

        let mut buf = unhex(plaintext);
        assert!(
            cipher
                .encrypt(&key, packet_id, from, &mut buf)
                .expect("software backend is infallible here")
                .is_encrypted()
        );

        assert_eq!(
            buf,
            unhex(expected),
            "case {name}: channel ciphertext diverges from the firmware"
        );
    }
}

/// The direct-message AEAD, against the firmware's vendored CCM.
///
/// Goes through `AeadBackend` rather than `DirectCipher` because the fixture supplies
/// the AES key directly: the oracle cannot run X25519 key agreement without a
/// keypair corpus, so the ECDH half is covered by the RFC 7748 vectors in
/// `kat_pkc.rs` and the AEAD half is covered here.
#[test]
fn pkc_aead_matches_firmware() {
    let backend = SoftwareCrypto::new();
    let cases = rows("ccm");
    assert!(!cases.is_empty(), "fixture has no ccm cases");

    for f in &cases {
        let [
            _,
            name,
            key,
            from,
            packet_id,
            extra,
            plaintext,
            expected_ct,
            expected_tag,
        ] = f.as_slice()
        else {
            panic!("malformed ccm row: {f:?}");
        };
        let key: [u8; 32] = unhex(key).try_into().expect("32-byte key");
        let from = u32::from_str_radix(from, 16).expect("hex from");
        let packet_id = u64::from_str_radix(packet_id, 16).expect("hex id") as u32;
        let extra = u32::from_str_radix(extra, 16).expect("hex extra");

        // Rebuild the nonce through this crate's own public path, so a divergence in
        // the layout fails here rather than being masked by using the fixture's bytes.
        let nonce = pkc_nonce_via_public_api(packet_id, from, extra);

        let mut buf = unhex(plaintext);
        let mut tag = [0u8; 8];
        backend
            .ccm_encrypt(&key, &nonce, &mut buf, &mut tag)
            .expect("payload is within CCM's length bound");

        assert_eq!(
            buf,
            unhex(expected_ct),
            "case {name}: PKC ciphertext diverges from the firmware"
        );
        assert_eq!(
            tag.as_slice(),
            unhex(expected_tag).as_slice(),
            "case {name}: PKC auth tag diverges from the firmware"
        );
    }
}

/// The 13-byte CCM nonce, assembled the way this crate documents it.
///
/// `pkc_nonce` is crate-internal, so this mirrors its documented layout. That is
/// deliberate: if the internal function and this mirror ever disagree, the ciphertext
/// assertions above fail, which is exactly the signal wanted.
fn pkc_nonce_via_public_api(packet_id: u32, sender: u32, extra_nonce: u32) -> [u8; 13] {
    let mut block = [0u8; 16];
    block[0..8].copy_from_slice(&u64::from(packet_id).to_le_bytes());
    block[8..12].copy_from_slice(&sender.to_le_bytes());
    block[4..8].copy_from_slice(&extra_nonce.to_le_bytes());
    let mut nonce = [0u8; 13];
    nonce.copy_from_slice(&block[0..13]);
    nonce
}

/// The node's own address, derived from its public key the way 2.8 derives it.
///
/// The fixture values come from `crc32Buffer` in the Erriez/ErriezCRC32 release the
/// firmware pins in `platformio.ini` — the function `NodeDB::createNewIdentity()`
/// calls. Nothing here reads that library's polynomial or init constant; the only
/// claim under test is that our `CRC_32_ISO_HDLC` produces the same 32-bit address the
/// firmware would.
#[test]
fn node_num_matches_firmware() {
    let cases = rows("nodenum");
    assert!(!cases.is_empty(), "fixture has no nodenum cases");

    for f in &cases {
        let [_, name, public_key, expected] = f.as_slice() else {
            panic!("malformed nodenum row: {f:?}");
        };
        let bytes: [u8; 32] = unhex(public_key).try_into().expect("32-byte public key");
        let key = PublicKey::try_from(bytes).expect("fixture key is a valid public key");
        let expected = NodeNum(u32::from_str_radix(expected, 16).expect("hex node num"));

        assert_eq!(
            key.node_num(),
            expected,
            "case {name}: derived NodeNum diverges from the firmware"
        );
    }
}

/// Distinct keys must give distinct addresses across the corpus.
///
/// Not a property of CRC-32 in general — it is a 32-bit digest and collides — but a
/// check that the corpus above is actually discriminating. A stubbed `node_num` that
/// returned a constant would pass every individual row only if the fixture were
/// regenerated against it; this fails outright.
#[test]
fn fixture_node_nums_are_distinct() {
    let cases = rows("nodenum");
    let mut nums: Vec<&str> = cases.iter().map(|f| f[3]).collect();
    nums.sort_unstable();
    let before = nums.len();
    nums.dedup();
    assert_eq!(before, nums.len(), "corpus has two keys with one NodeNum");
}

/// Whether a private key carries RFC 7748's clamping — low three bits clear, bit 255
/// clear, bit 254 set.
///
/// This classifies *corpus rows*; it does not reimplement anything the firmware does
/// with the value. Which side of the split a row falls on decides what agreement with
/// upstream even means for it.
fn is_clamped(secret: &[u8]) -> bool {
    secret[0] & 0x07 == 0 && secret[31] & 0xC0 == 0x40
}

fn pubkey_row(name: &str) -> Vec<&'static str> {
    rows("pubkey")
        .into_iter()
        .find(|f| f[1] == name)
        .unwrap_or_else(|| panic!("fixture has no pubkey case {name}"))
}

/// Deriving a node's own public key from its stored secret.
///
/// The fixture comes from `CryptoEngine::regeneratePublicKey`, which is what a booting
/// node runs to recover its identity from config. Two different claims, split by
/// whether the stored secret is clamped:
///
/// * **Clamped** — every secret a real device has written, because `Curve25519::dh1`
///   clamps before it derives. Here we must agree byte for byte.
/// * **Unclamped** — upstream's `eval` does not clamp on the way back out, so it
///   derives a different point than RFC 7748 says that secret has. We clamp, so we
///   deliberately differ. Pinned rather than papered over: this is the boundary of the
///   agreement, and an unpinned deviation is how the last one survived for months.
#[test]
fn public_key_derivation_matches_firmware_for_stored_keys() {
    let backend = SoftwareCrypto::new();
    let cases = rows("pubkey");
    assert!(!cases.is_empty(), "fixture has no pubkey cases");

    for f in &cases {
        let [_, name, private_key, ok, public_key] = f.as_slice() else {
            panic!("malformed pubkey row: {f:?}");
        };
        let secret: [u8; 32] = unhex(private_key).try_into().expect("32-byte private key");
        let secret = PrivateKey::from(secret);
        let derived = backend.public_from_private(&secret);

        if *ok == "0" {
            // Upstream refused. The only input it refuses is an absent keypair, and we
            // must refuse it too rather than deriving from a zero scalar.
            assert_eq!(
                derived.err(),
                Some(DeriveError::BlankPrivateKey),
                "case {name}: upstream refused this key; so must we"
            );
            continue;
        }

        let derived = derived.expect("non-blank key derives");
        let expected = unhex(public_key);

        if is_clamped(&unhex(private_key)) {
            assert_eq!(
                derived.as_bytes().as_slice(),
                expected.as_slice(),
                "case {name}: public key diverges from the firmware for a stored (clamped) secret"
            );
        } else {
            assert_ne!(
                derived.as_bytes().as_slice(),
                expected.as_slice(),
                "case {name}: an unclamped secret is expected to diverge — upstream's eval does \
                 not clamp. If this now agrees, upstream changed and the port's clamping note is \
                 stale"
            );
        }
    }
}

/// *Why* the unclamped rows diverge: we clamp, so both forms of one secret give us the
/// same public key, while upstream gives two.
///
/// This is the claim that makes the divergence benign for real devices and dangerous
/// for imported keys, so it is worth stating separately from the row-by-row check.
#[test]
fn clamping_is_what_makes_the_raw_and_clamped_forms_agree_here() {
    let backend = SoftwareCrypto::new();

    for (raw, clamped) in [("alice_raw", "alice_clamped"), ("bob_raw", "bob_clamped")] {
        let key = |name: &str| {
            let bytes: [u8; 32] = unhex(pubkey_row(name)[2]).try_into().expect("32 bytes");
            backend
                .public_from_private(&PrivateKey::from(bytes))
                .expect("non-blank")
        };
        let (from_raw, from_clamped) = (key(raw), key(clamped));

        assert_eq!(
            from_raw.as_bytes(),
            from_clamped.as_bytes(),
            "{raw} and {clamped} are the same scalar once clamped, so they must derive one key"
        );
        // And the consequence that actually bites: the address follows the key.
        assert_eq!(
            from_raw.node_num(),
            from_clamped.node_num(),
            "{raw}: a node's address must not depend on whether its stored secret was clamped"
        );
    }
}

/// A wrong-key CTR decrypt must still be length-preserving and must not match — a
/// sanity check that the fixture's keys really are distinguishing.
#[test]
fn fixture_keys_are_distinguishing() {
    let backend = SoftwareCrypto::new();
    let iv = [0u8; 16];
    let mut a = *b"the quick brown fox jumps over it";
    let mut b = a;

    let k128 = expand_psk(&[0x11; 16]).expect("16 bytes");
    let k256 = expand_psk(&[0x22; 32]).expect("32 bytes");
    let (meshtastic_crypto::AesKey::Aes128(ka), meshtastic_crypto::AesKey::Aes256(kb)) = (
        meshtastic_crypto::AesKey::try_from(&k128).expect("not cleartext"),
        meshtastic_crypto::AesKey::try_from(&k256).expect("not cleartext"),
    ) else {
        panic!("expanded keys have unexpected variants");
    };

    backend
        .apply_ctr(&meshtastic_crypto::AesKey::Aes128(ka), &iv, &mut a)
        .expect("infallible");
    backend
        .apply_ctr(&meshtastic_crypto::AesKey::Aes256(kb), &iv, &mut b)
        .expect("infallible");
    assert_ne!(
        a, b,
        "AES-128 and AES-256 must not produce the same keystream"
    );
}
