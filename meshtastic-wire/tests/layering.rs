//! The wire codec against the layer below it.
//!
//! The unit tests in `src/` prove the codec round-trips its own output. This file
//! proves the thing that actually matters for interop: that a payload encrypted by
//! `meshtastic-crypto` can be framed, decoded, and decrypted using **only** what the
//! header carries. The nonce is built from `(packet_id, sender)`, both of which the
//! receiver has to recover from the parsed header — so if the codec got the field
//! order or the endianness wrong, decryption produces garbage rather than a
//! comparison failure on a byte array.

use meshtastic_crypto::{ChannelCipher, EncryptOutcome, channel_hash, expand_psk};
use meshtastic_wire::{
    BROADCAST, Flags, Frame, FrameHeader, HEADER_LEN, HopLimit, LORA_MAX_PAYLOAD,
    MAX_ENCRYPTED_PAYLOAD, NodeNum, NodeSuffix, PacketId,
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
