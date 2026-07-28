//! Behavioural round-trip and error tests for both cipher paths.
#![cfg(all(feature = "software", feature = "debug"))]

use hex_literal::hex;
use meshtastic_crypto::{
    ChannelCipher, ChannelKey, DirectError, EncryptOutcome, ExtraNonce, MAX_CHANNEL_PLAINTEXT,
    MAX_PKC_PLAINTEXT, NodeNum, PacketId, PrivateKey, PublicKey, SoftwareDirectCipher,
    channel_hash, expand_psk,
};

// RFC 7748 keypairs, reused so both DM endpoints have known keys.
const ALICE_PRIV: [u8; 32] =
    hex!("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const ALICE_PUB: [u8; 32] =
    hex!("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
const BOB_PRIV: [u8; 32] = hex!("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
const BOB_PUB: [u8; 32] = hex!("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

#[test]
fn channel_roundtrip_aes128() {
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[0x01]).unwrap(); // default AES-128 channel
    let plain = *b"hello, meshtastic mesh network!!";
    let mut buf = plain;
    assert!(
        cipher
            .encrypt(&key, PacketId(42), NodeNum(0x1122_3344), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_ne!(buf, plain, "ciphertext should differ from plaintext");
    assert!(
        cipher
            .decrypt(&key, PacketId(42), NodeNum(0x1122_3344), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_eq!(buf, plain);
}

#[test]
fn channel_roundtrip_aes256() {
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[0x09; 32]).unwrap();
    let plain = *b"another payload for AES-256 chan";
    let mut buf = plain;
    assert!(
        cipher
            .encrypt(&key, PacketId(7), NodeNum(9), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_ne!(buf, plain);
    assert!(
        cipher
            .decrypt(&key, PacketId(7), NodeNum(9), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_eq!(buf, plain);
}

#[test]
fn channel_cleartext_is_a_noop_and_says_so() {
    // The no-op itself is not the hazard — a cleartext channel is legal Meshtastic
    // configuration. The hazard is a caller that cannot tell it happened, so the
    // outcome is asserted alongside the buffer.
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[]).unwrap(); // Cleartext
    let plain = *b"in the clear";
    let mut buf = plain;
    assert_eq!(
        cipher
            .encrypt(&key, PacketId(1), NodeNum(1), &mut buf)
            .unwrap(),
        EncryptOutcome::SentInClear,
    );
    assert_eq!(buf, plain, "cleartext channel must not alter the buffer");

    // And on the receive side: nothing was applied, so the frame arrived
    // unprotected rather than merely unauthenticated.
    assert_eq!(
        cipher
            .decrypt(&key, PacketId(1), NodeNum(1), &mut buf)
            .unwrap(),
        EncryptOutcome::SentInClear,
    );
    assert_eq!(buf, plain);
}

#[test]
fn channel_encrypt_outcome_reports_the_key_path_exactly() {
    // crypto.allium's EncryptOutcomeReported: `sent_in_clear` exactly when the key
    // is cleartext, `encrypted` otherwise — for both key sizes, and for the empty
    // buffer, where no keystream byte is consumed and the two cases are otherwise
    // indistinguishable.
    let cipher = ChannelCipher::software();
    let (id, sender) = (PacketId(3), NodeNum(4));

    for key in [
        expand_psk(&[0x01]).unwrap(),     // AES-128
        expand_psk(&[0x09; 32]).unwrap(), // AES-256
    ] {
        let mut buf = *b"payload";
        assert_eq!(
            cipher.encrypt(&key, id, sender, &mut buf).unwrap(),
            EncryptOutcome::Encrypted,
        );
        assert_eq!(
            cipher.encrypt(&key, id, sender, &mut []).unwrap(),
            EncryptOutcome::Encrypted,
            "an empty buffer must not be mistaken for a cleartext channel",
        );
    }

    let clear = expand_psk(&[0x00]).unwrap();
    assert_eq!(
        cipher.encrypt(&clear, id, sender, &mut []).unwrap(),
        EncryptOutcome::SentInClear,
    );
    assert!(
        cipher
            .encrypt(&clear, id, sender, &mut [])
            .unwrap()
            .is_in_clear()
    );
}

#[test]
fn channel_encrypt_applied_twice_transmits_plaintext() {
    // The involution hazard from crypto.allium, pinned so it stays a documented
    // property rather than a surprise: a retry path that re-encrypts an
    // already-encrypted buffer puts the payload on the air in the clear, and the
    // outcome still reads `Encrypted` because it reports the key path, not the
    // buffer's state. Nothing at this layer can detect it — hence the doc warning
    // on `ChannelCipher` and this test as its evidence.
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[0x01]).unwrap();
    let plain = *b"double-encrypted is plaintext";
    let mut buf = plain;

    assert!(
        cipher
            .encrypt(&key, PacketId(5), NodeNum(6), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_ne!(buf, plain);
    assert_eq!(
        cipher
            .encrypt(&key, PacketId(5), NodeNum(6), &mut buf)
            .unwrap(),
        EncryptOutcome::Encrypted,
        "the outcome cannot see the buffer's state — that is the hazard",
    );
    assert_eq!(
        buf, plain,
        "encrypting twice restores the plaintext: CTR is an involution",
    );

    // The property the receive-side trial-decrypt loop relies on, stated in its own
    // terms: a wrong candidate key can be undone by re-applying it, so the loop
    // needs no scratch copy of the frame.
    let wrong = expand_psk(&[0x02]).unwrap();
    assert!(
        cipher
            .decrypt(&wrong, PacketId(5), NodeNum(6), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_ne!(buf, plain);
    assert!(
        cipher
            .decrypt(&wrong, PacketId(5), NodeNum(6), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_eq!(
        buf, plain,
        "re-applying the same key must restore the buffer"
    );
}

#[test]
fn pkc_cross_node_roundtrip() {
    let dc = SoftwareDirectCipher::software();
    let msg = b"secret direct message";
    let sender = NodeNum(0xAABB_CCDD);
    let pid = PacketId(0x1234);

    let mut buf = [0u8; 64];
    buf[..msg.len()].copy_from_slice(msg);
    // Alice → Bob.
    let n = dc
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            pid,
            sender,
            ExtraNonce::from_csprng_u32(0xDEAD_BEEF),
            &mut buf,
            msg.len(),
        )
        .unwrap();
    assert_eq!(n, msg.len() + 12);

    // Bob decrypts with his private key + Alice's public key.
    let m = dc
        .decrypt(
            &PrivateKey::from(BOB_PRIV),
            &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
            pid,
            sender,
            &mut buf,
            n,
        )
        .unwrap();
    assert_eq!(m, msg.len());
    assert_eq!(&buf[..m], msg);
}

#[test]
fn pkc_tampered_tag_fails_auth() {
    let dc = SoftwareDirectCipher::software();
    let msg = b"authentic";
    let sender = NodeNum(5);
    let pid = PacketId(5);
    let mut buf = [0u8; 32];
    buf[..msg.len()].copy_from_slice(msg);
    let n = dc
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            pid,
            sender,
            ExtraNonce::from_csprng_u32(1),
            &mut buf,
            msg.len(),
        )
        .unwrap();
    buf[0] ^= 0x01; // flip a ciphertext byte
    let r = dc.decrypt(
        &PrivateKey::from(BOB_PRIV),
        &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
        pid,
        sender,
        &mut buf,
        n,
    );
    assert!(matches!(r, Err(DirectError::AuthFailed)));
}

/// An all-zero public key is now rejected at *construction*, so it can never reach
/// a cipher. This is the early filter; the complete small-order rejection is the
/// all-zero-shared-secret check exercised in `tests/facade.rs`.
#[test]
fn all_zero_public_key_rejected_at_construction() {
    assert_eq!(
        PublicKey::try_from([0u8; 32]),
        Err(meshtastic_crypto::KeyError::WeakPublicKey)
    );
    // Same check on the slice path, which the wire layer will use.
    assert_eq!(
        PublicKey::try_from([0u8; 32].as_slice()),
        Err(meshtastic_crypto::KeyError::WeakPublicKey)
    );
    // A real key still round-trips through validation unchanged.
    let key = PublicKey::try_from(BOB_PUB).expect("RFC 7748 key is contributory");
    assert_eq!(key.as_bytes(), &BOB_PUB);
}

#[test]
fn pkc_buffer_too_small_rejected_before_mutation() {
    let dc = SoftwareDirectCipher::software();
    let mut buf = [0xAAu8; 10]; // need 4 + 12 = 16
    let snapshot = buf;
    let r = dc.encrypt(
        &PrivateKey::from(ALICE_PRIV),
        &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
        PacketId(1),
        NodeNum(1),
        ExtraNonce::from_csprng_u32(1),
        &mut buf,
        4,
    );
    assert!(matches!(r, Err(DirectError::BufferTooSmall { .. })));
    assert_eq!(buf, snapshot, "buffer must be untouched on BufferTooSmall");
}

// --- Boundary lengths ----------------------------------------------------------

#[test]
fn channel_roundtrip_at_max_frame_plaintext() {
    // 239 bytes: the whole usable LoRa payload, and not a block multiple (239 = 14
    // blocks + 15 bytes), so the partial final block is exercised.
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[0x01]).unwrap();
    let plain: [u8; MAX_CHANNEL_PLAINTEXT] = core::array::from_fn(|i| (i % 251) as u8);

    let mut buf = plain;
    assert!(
        cipher
            .encrypt(&key, PacketId(0xFFFF_FFFF), NodeNum(0xFFFF_FFFF), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_ne!(buf, plain);
    assert!(
        cipher
            .decrypt(&key, PacketId(0xFFFF_FFFF), NodeNum(0xFFFF_FFFF), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_eq!(buf, plain);
}

#[test]
fn channel_empty_buffer_is_a_noop_not_an_error() {
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[0x01]).unwrap();
    assert!(
        cipher
            .encrypt(&key, PacketId(1), NodeNum(1), &mut [])
            .unwrap()
            .is_encrypted()
    );
}

#[test]
fn pkc_roundtrip_at_max_frame_plaintext() {
    // 227 plaintext + 12 overhead == 239, exactly filling the frame budget.
    let dc = SoftwareDirectCipher::software();
    let plain: [u8; MAX_PKC_PLAINTEXT] = core::array::from_fn(|i| (i % 241) as u8);

    let mut buf = [0u8; MAX_CHANNEL_PLAINTEXT];
    buf[..plain.len()].copy_from_slice(&plain);
    let n = dc
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            PacketId(1),
            NodeNum(1),
            ExtraNonce::from_csprng_u32(0xABCD_1234),
            &mut buf,
            plain.len(),
        )
        .unwrap();
    assert_eq!(
        n, MAX_CHANNEL_PLAINTEXT,
        "must exactly fill the frame budget"
    );

    let m = dc
        .decrypt(
            &PrivateKey::from(BOB_PRIV),
            &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
            PacketId(1),
            NodeNum(1),
            &mut buf,
            n,
        )
        .unwrap();
    assert_eq!(&buf[..m], &plain[..]);
}

#[test]
fn pkc_empty_plaintext_roundtrips_to_bare_overhead() {
    let dc = SoftwareDirectCipher::software();
    let mut buf = [0u8; 12];
    let n = dc
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            PacketId(1),
            NodeNum(1),
            ExtraNonce::from_csprng_u32(9),
            &mut buf,
            0,
        )
        .unwrap();
    assert_eq!(n, 12, "an empty payload is just tag + extra-nonce");

    let m = dc
        .decrypt(
            &PrivateKey::from(BOB_PRIV),
            &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
            PacketId(1),
            NodeNum(1),
            &mut buf,
            n,
        )
        .unwrap();
    assert_eq!(m, 0);
}

#[test]
fn pkc_absurd_plaintext_len_errors_rather_than_overflowing() {
    // `plaintext_len + PKC_OVERHEAD` must not wrap past the bounds check and then
    // panic on the slice index.
    let dc = SoftwareDirectCipher::software();
    let mut buf = [0u8; 32];
    let r = dc.encrypt(
        &PrivateKey::from(ALICE_PRIV),
        &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
        PacketId(1),
        NodeNum(1),
        ExtraNonce::from_csprng_u32(1),
        &mut buf,
        usize::MAX - 4,
    );
    assert!(matches!(r, Err(DirectError::BufferTooSmall { .. })));
}

// --- Negative / semantic cases -------------------------------------------------

#[test]
fn channel_wrong_key_yields_garbage_not_an_error() {
    // The channel path is unauthenticated by design: there is no tag, so a wrong
    // key cannot be detected here. Authentication is the caller's problem.
    let cipher = ChannelCipher::software();
    let plain = *b"authentic channel payload";

    let mut buf = plain;
    assert!(
        cipher
            .encrypt(
                &expand_psk(&[0x01]).unwrap(),
                PacketId(1),
                NodeNum(1),
                &mut buf,
            )
            .unwrap()
            .is_encrypted()
    );
    assert!(
        cipher
            .decrypt(
                &expand_psk(&[0x02]).unwrap(),
                PacketId(1),
                NodeNum(1),
                &mut buf,
            )
            .unwrap()
            .is_encrypted()
    );

    assert_ne!(buf, plain, "wrong key must not recover the plaintext");
}

#[test]
fn channel_wrong_packet_id_yields_garbage() {
    let cipher = ChannelCipher::software();
    let key = expand_psk(&[0x01]).unwrap();
    let plain = *b"nonce-bound payload";

    let mut buf = plain;
    assert!(
        cipher
            .encrypt(&key, PacketId(1), NodeNum(1), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert!(
        cipher
            .decrypt(&key, PacketId(2), NodeNum(1), &mut buf)
            .unwrap()
            .is_encrypted()
    );
    assert_ne!(buf, plain, "ciphertext must be bound to the packet id");
}

#[test]
fn pkc_wrong_sender_in_nonce_fails_auth() {
    // Unlike the channel path, PKC is authenticated, so a nonce mismatch is caught.
    let dc = SoftwareDirectCipher::software();
    let msg = b"bound to origin";
    let mut buf = [0u8; 32];
    buf[..msg.len()].copy_from_slice(msg);
    let n = dc
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            PacketId(1),
            NodeNum(1),
            ExtraNonce::from_csprng_u32(1),
            &mut buf,
            msg.len(),
        )
        .unwrap();

    let r = dc.decrypt(
        &PrivateKey::from(BOB_PRIV),
        &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
        PacketId(1),
        NodeNum(2), // wrong sender
        &mut buf,
        n,
    );
    assert_eq!(r, Err(DirectError::AuthFailed));
}

#[test]
fn pkc_auth_failure_zeroes_the_buffer() {
    let dc = SoftwareDirectCipher::software();
    let msg = b"must not leak";
    let mut buf = [0u8; 32];
    buf[..msg.len()].copy_from_slice(msg);
    let n = dc
        .encrypt(
            &PrivateKey::from(ALICE_PRIV),
            &PublicKey::try_from(BOB_PUB).expect("test vector is a valid public key"),
            PacketId(1),
            NodeNum(1),
            ExtraNonce::from_csprng_u32(1),
            &mut buf,
            msg.len(),
        )
        .unwrap();
    buf[0] ^= 0xFF;

    let r = dc.decrypt(
        &PrivateKey::from(BOB_PRIV),
        &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
        PacketId(1),
        NodeNum(1),
        &mut buf,
        n,
    );
    assert_eq!(r, Err(DirectError::AuthFailed));
    assert!(
        buf[..msg.len()].iter().all(|&b| b == 0),
        "unverified plaintext must be wiped, got {:?}",
        &buf[..msg.len()]
    );
}

#[test]
fn channel_hash_folds_name_and_key_independently() {
    // An empty name folds to zero, leaving only the key contribution.
    let key = expand_psk(&[0x01]).unwrap();
    let with_name = channel_hash(b"LongFast", &key).0;
    let no_name = channel_hash(b"", &key).0;
    assert_eq!(with_name ^ no_name, xor_fold(b"LongFast"));

    // A 32-byte AES-256 key folds all 32 bytes.
    let key256 = expand_psk(&[0x2A; 32]).unwrap();
    assert_eq!(channel_hash(b"", &key256).0, 0x00, "32 x 0x2A xors to zero");

    // Cleartext contributes no key bytes at all.
    assert_eq!(
        channel_hash(b"LongFast", &ChannelKey::Cleartext).0,
        xor_fold(b"LongFast")
    );
}

fn xor_fold(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc ^ b)
}

#[test]
fn expand_psk_length_boundaries() {
    assert!(matches!(expand_psk(&[7; 16]), Ok(ChannelKey::Aes128(_))));
    assert!(matches!(expand_psk(&[7; 17]), Ok(ChannelKey::Aes256(_))));
    assert!(matches!(expand_psk(&[7; 32]), Ok(ChannelKey::Aes256(_))));
    assert!(expand_psk(&[7; 33]).is_err(), "33 bytes must be rejected");
}

#[test]
fn pkc_ciphertext_too_short_rejected() {
    let dc = SoftwareDirectCipher::software();
    let mut buf = [0u8; 8];
    let r = dc.decrypt(
        &PrivateKey::from(BOB_PRIV),
        &PublicKey::try_from(ALICE_PUB).expect("test vector is a valid public key"),
        PacketId(1),
        NodeNum(1),
        &mut buf,
        8,
    );
    assert!(matches!(r, Err(DirectError::CiphertextTooShort)));
}
