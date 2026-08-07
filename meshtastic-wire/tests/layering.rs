//! The wire codec against the layer below it.
//!
//! The unit tests in `src/` prove the codec round-trips its own output. This file
//! proves the thing that actually matters for interop: that a payload encrypted by
//! `meshtastic-crypto` can be framed, decoded, and decrypted using **only** what the
//! header carries. The nonce is built from `(packet_id, sender)`, both of which the
//! receiver has to recover from the parsed header — so if the codec got the field
//! order or the endianness wrong, decryption produces garbage rather than a
//! comparison failure on a byte array.

use meshtastic_crypto::budget::PKC_OVERHEAD;
use meshtastic_crypto::{
    ChannelCipher, ChannelHash, EncryptOutcome, ExtraNonce, PrivateKey, PublicKey,
    SoftwareDirectCipher, channel_hash, expand_psk,
};
use meshtastic_proto::meshtastic_::{Data, PortNum};
use meshtastic_wire::body::OkToMqtt;
use meshtastic_wire::{
    BROADCAST, Flags, Frame, FrameHeader, HEADER_LEN, HopLimit, LORA_MAX_PAYLOAD,
    MAX_ENCRYPTED_PAYLOAD, NodeNum, NodeSuffix, PacketId, body,
};

/// The sender for these tests. Its low byte is `0x00` deliberately — that is the
/// 1-in-256 node number whose suffix must be reported as `0xFF`.
const SENDER: NodeNum = NodeNum(0x1234_5600);
const PACKET_ID: PacketId = PacketId(0xC0FF_EE01);

#[test]
fn a_channel_message_survives_the_whole_path() {
    // Sender: expand the default channel's PSK, hash it into the header byte.
    let key = expand_psk(&[1]).unwrap();
    let hash = channel_hash(b"LongFast", &key);
    let cipher = ChannelCipher::software();

    let plaintext = b"the mesh is the message";
    let mut body = *plaintext;
    assert_eq!(
        cipher.encrypt(&key, PACKET_ID, SENDER, &mut body).unwrap(),
        EncryptOutcome::Encrypted
    );
    assert_ne!(&body, plaintext, "the payload should be ciphertext by now");

    let header = FrameHeader::new(
        BROADCAST,
        SENDER,
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        hash,
    )
    .with_relay_node(NodeSuffix::of(SENDER));

    let mut air = [0u8; LORA_MAX_PAYLOAD];
    let len = Frame::new(header, &body).encode(&mut air).unwrap();
    assert_eq!(
        len,
        HEADER_LEN + plaintext.len(),
        "ctr is length-preserving"
    );

    // Receiver: everything below comes from the parsed frame, nothing from above.
    let frame = Frame::decode(&air[..len]).unwrap();
    assert_eq!(frame.header().channel_hash(), hash);
    assert!(frame.header().is_broadcast());
    assert_eq!(
        frame.header().relay_node().map(NodeSuffix::get),
        Some(0xFF),
        "a node number ending in 0x00 advertises 0xFF, not 0x00"
    );

    let mut recovered = [0u8; 32];
    let recovered = &mut recovered[..frame.payload().len()];
    recovered.copy_from_slice(frame.payload());
    assert_eq!(
        cipher
            .decrypt(&key, frame.header().id(), frame.header().from(), recovered)
            .unwrap(),
        EncryptOutcome::Encrypted
    );
    assert_eq!(recovered, plaintext);
}

#[test]
fn the_wrong_sender_recovers_nothing() {
    // The point of asserting this: a codec that read `from` off the wrong offset
    // would still round-trip its own bytes, and would still decrypt correctly in a
    // test that passed the sender in out of band. This is the failure such a codec
    // would actually produce.
    let key = expand_psk(&[1]).unwrap();
    let cipher = ChannelCipher::software();

    let mut body = *b"neighbour";
    assert_eq!(
        cipher.encrypt(&key, PACKET_ID, SENDER, &mut body).unwrap(),
        EncryptOutcome::Encrypted
    );

    let mut wrong = body;
    assert_eq!(
        cipher
            .decrypt(&key, PACKET_ID, NodeNum(SENDER.0 + 1), &mut wrong)
            .unwrap(),
        EncryptOutcome::Encrypted,
        "a keystream was applied; it was just the wrong one"
    );
    assert_ne!(wrong, *b"neighbour");
}

#[test]
fn the_frame_budget_lines_up_with_the_channel_plaintext_bound() {
    // `MAX_CHANNEL_PLAINTEXT` and `MAX_ENCRYPTED_PAYLOAD` are the same 239 because
    // AES-CTR is length-preserving. This is that equality made operational: the
    // largest legal channel plaintext encrypts to a body that exactly fills a frame.
    let key = expand_psk(&[1]).unwrap();
    let cipher = ChannelCipher::software();

    let mut body = [0x5Au8; meshtastic_crypto::MAX_CHANNEL_PLAINTEXT];
    assert_eq!(
        cipher.encrypt(&key, PACKET_ID, SENDER, &mut body).unwrap(),
        EncryptOutcome::Encrypted
    );
    assert_eq!(body.len(), MAX_ENCRYPTED_PAYLOAD);

    let header = FrameHeader::new(
        BROADCAST,
        SENDER,
        PACKET_ID,
        Flags::originating(HopLimit::MAX),
        channel_hash(b"LongFast", &key),
    );

    let mut air = [0u8; LORA_MAX_PAYLOAD];
    assert_eq!(
        Frame::new(header, &body).encode(&mut air),
        Ok(LORA_MAX_PAYLOAD),
        "239 bytes of plaintext should fill a 255-byte frame exactly"
    );
    assert_eq!(Frame::decode(&air).unwrap().payload().len(), body.len());
}

#[test]
fn a_cleartext_channel_frames_the_plaintext_unchanged() {
    // Legal, and worth pinning at this layer: the codec must not care. The
    // *outcome* is what tells a caller the payload went out unprotected — see
    // `EncryptOutcome` — and it is the node layer's job to act on that.
    let key = expand_psk(&[]).unwrap();
    let cipher = ChannelCipher::software();

    let mut body = *b"in the clear";
    assert_eq!(
        cipher.encrypt(&key, PACKET_ID, SENDER, &mut body).unwrap(),
        EncryptOutcome::SentInClear
    );
    assert_eq!(&body, b"in the clear");

    let header = FrameHeader::new(
        BROADCAST,
        SENDER,
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        channel_hash(b"LongFast", &key),
    );

    let mut air = [0u8; LORA_MAX_PAYLOAD];
    let len = Frame::new(header, &body).encode(&mut air).unwrap();
    assert_eq!(
        Frame::decode(&air[..len]).unwrap().payload(),
        b"in the clear"
    );
}

// ---------------------------------------------------------------------------
// The whole path: a Data body through both encryption schemes and back.
//
// This is what `meshtastic-node`'s send and receive flows will do, minus the state.
// Worth having as one test each rather than only as unit tests, because every layer
// hands the next one a *length* — encoded size, then ciphertext size, then frame size
// — and an off-by-one in any of them survives all three modules' own tests.
// ---------------------------------------------------------------------------

/// RFC 7748 §6.1 test keypairs, as used by the crypto crate's own examples.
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

#[test]
fn a_text_message_goes_out_on_a_channel_and_comes_back() {
    let key = expand_psk(&[1]).unwrap();
    let cipher = ChannelCipher::software();

    // --- send: body -> encode -> encrypt in place -> frame
    let mut out = body::new(PortNum::TextMessageApp, b"hello mesh").unwrap();
    let mut buf = [0u8; MAX_ENCRYPTED_PAYLOAD];
    let n = body::encode(&mut out, body::Scheme::Channel, OkToMqtt::Denied, &mut buf).unwrap();
    assert_eq!(
        cipher
            .encrypt(&key, PACKET_ID, SENDER, &mut buf[..n])
            .unwrap(),
        EncryptOutcome::Encrypted
    );

    let header = FrameHeader::new(
        BROADCAST,
        SENDER,
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        channel_hash(b"LongFast", &key),
    );
    let mut air = [0u8; LORA_MAX_PAYLOAD];
    let len = Frame::new(header, &buf[..n]).encode(&mut air).unwrap();
    assert_eq!(len, HEADER_LEN + n);

    // --- receive: frame -> decrypt in place -> decode
    let frame = Frame::decode(&air[..len]).unwrap();
    let mut work = [0u8; MAX_ENCRYPTED_PAYLOAD];
    let work = &mut work[..frame.payload().len()];
    work.copy_from_slice(frame.payload());
    assert_eq!(
        cipher
            .decrypt(&key, frame.header().id(), frame.header().from(), work)
            .unwrap(),
        EncryptOutcome::Encrypted,
        "an encrypted channel, so the receiver must report the payload as protected"
    );

    let mut received = Data::default();
    body::decode(&mut received, work).unwrap();
    assert_eq!(received.portnum, PortNum::TextMessageApp);
    assert_eq!(received.payload.as_slice(), b"hello mesh");
}

#[test]
fn a_direct_message_goes_out_under_pkc_and_comes_back() {
    let cipher = SoftwareDirectCipher::software();
    let alice_priv = PrivateKey::from(ALICE_PRIV);
    let alice_pub = PublicKey::try_from(ALICE_PUB).unwrap();
    let bob_priv = PrivateKey::from(BOB_PRIV);
    let bob_pub = PublicKey::try_from(BOB_PUB).unwrap();

    let recipient = NodeNum(0x0BAD_F00D);

    // --- send. Note the budget: `Scheme::Direct`, because the 12-byte overhead the
    // cipher is about to append has to fit the same frame.
    let mut out = body::new(PortNum::TextMessageApp, b"for your eyes only").unwrap();
    let mut buf = [0u8; MAX_ENCRYPTED_PAYLOAD];
    let plain_len =
        body::encode(&mut out, body::Scheme::Direct, OkToMqtt::Denied, &mut buf).unwrap();
    let n = cipher
        .encrypt(
            &alice_priv,
            &bob_pub,
            PACKET_ID,
            SENDER,
            ExtraNonce::from_csprng_u32(0x5EED_1234),
            &mut buf,
            plain_len,
        )
        .unwrap();
    assert_eq!(n, plain_len + PKC_OVERHEAD, "tag plus extra-nonce");

    // Channel hash 0 is the *only* marking a PKC frame carries — `pki_encrypted` and
    // `public_key` are phone-API fields of the protobuf `MeshPacket`, not header bytes.
    let header = FrameHeader::new(
        recipient,
        SENDER,
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        ChannelHash(0),
    );
    let mut air = [0u8; LORA_MAX_PAYLOAD];
    let len = Frame::new(header, &buf[..n]).encode(&mut air).unwrap();

    // --- receive
    let frame = Frame::decode(&air[..len]).unwrap();
    assert_eq!(frame.header().channel_hash(), ChannelHash(0));
    assert!(!frame.header().is_broadcast(), "a DM is never broadcast");

    let mut work = [0u8; MAX_ENCRYPTED_PAYLOAD];
    let work = &mut work[..frame.payload().len()];
    work.copy_from_slice(frame.payload());
    let recovered = cipher
        .decrypt(
            &bob_priv,
            &alice_pub,
            frame.header().id(),
            frame.header().from(),
            work,
            work.len(),
        )
        .unwrap();
    assert_eq!(recovered, plain_len);

    let mut received = Data::default();
    body::decode(&mut received, &work[..recovered]).unwrap();
    assert_eq!(received.payload.as_slice(), b"for your eyes only");
}

#[test]
fn the_direct_budget_is_what_stops_an_over_large_dm() {
    // 230 bytes of payload is a legal channel message and an illegal direct one, and
    // the gate has to catch it *before* the cipher appends 12 more bytes — otherwise
    // the frame is only found to be over-long once it is built.
    let mut out = body::new(PortNum::TextMessageApp, &[0u8; 230]).unwrap();
    let mut buf = [0u8; MAX_ENCRYPTED_PAYLOAD];

    let n = body::encode(&mut out, body::Scheme::Channel, OkToMqtt::Denied, &mut buf).unwrap();
    assert_eq!(n, 237, "2 portnum + 3 payload framing + 230 + 2 bitfield");
    assert!(
        HEADER_LEN + n <= LORA_MAX_PAYLOAD,
        "fits as a channel frame"
    );

    assert!(matches!(
        body::encode(&mut out, body::Scheme::Direct, OkToMqtt::Denied, &mut buf),
        Err(body::EncodeError::TooLarge { .. })
    ));
    // Had it not been caught, the frame would have been 16 + 237 + 12 = 265 bytes.
    assert!(HEADER_LEN + n + PKC_OVERHEAD > LORA_MAX_PAYLOAD);
}
