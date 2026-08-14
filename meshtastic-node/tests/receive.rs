//! The trial-decrypt loop, driven end to end through the real ciphers.
//!
//! Every case here builds a frame the way a sender would — encode a `Data`, encrypt it
//! with the software backend, hand over the ciphertext — and then asks the receiver
//! what it makes of it. Nothing is hand-assembled, so a change to the nonce layout or
//! the body encoding shows up here as a decode failure rather than being papered over
//! by a fixture written from the same reading as the code.

#![cfg(feature = "rng")]

use meshtastic_crypto::{
    ChannelCipher, DirectCipher, ExtraNonce, NodeNum, PacketId, PrivateKey, PublicKey,
    SoftwareCrypto,
};
use meshtastic_proto::meshtastic_::{Data, PortNum};
use meshtastic_wire::{BROADCAST, ChannelHash, Flags, FrameHeader, HopLimit, body};

use meshtastic_node::channels::{Channel, ChannelRole, ChannelTable};
use meshtastic_node::identity::LocalIdentity;
use meshtastic_node::receive::{Accepted, Discarded, NoPeerKeys, PeerKeys, Receiver, Reception};

const PRESET: &str = "LongFast";
const PACKET_ID: PacketId = PacketId(0xC0FF_EE01);

/// RFC 7748 alice/bob, clamped — the form a device stores.
const US_SECRET: [u8; 32] = [
    0x70, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x6a,
];
const THEM_SECRET: [u8; 32] = [
    0x58, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0x6b,
];
const STRANGER_SECRET: [u8; 32] = [
    0x48, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x4f,
];

fn keypair(secret: [u8; 32]) -> (PrivateKey, PublicKey) {
    use meshtastic_crypto::KeyAgreement;
    let secret = PrivateKey::from(secret);
    let public = SoftwareCrypto::new()
        .public_from_private(&secret)
        .expect("non-blank");
    (secret, public)
}

fn us() -> LocalIdentity {
    let (s, p) = keypair(US_SECRET);
    LocalIdentity::from_keypair(s, p)
}

fn table_with_default() -> ChannelTable {
    let mut t = ChannelTable::new(PRESET).expect("fits");
    t.set(
        0,
        Channel::new(ChannelRole::Primary, "", &[0x01]).expect("valid"),
    )
    .expect("in range");
    t.fixup();
    t
}

fn encoded(portnum: PortNum, payload: &[u8]) -> ([u8; 239], usize) {
    let mut data = body::new(portnum, payload).expect("fits");
    let mut buf = [0u8; 239];
    let n = body::encode(
        &mut data,
        body::Scheme::Channel,
        body::OkToMqtt::Denied,
        &mut buf,
    )
    .expect("fits");
    (buf, n)
}

/// A channel frame: encode, AES-CTR encrypt, return the ciphertext and its header.
fn channel_frame(
    table: &ChannelTable,
    slot: usize,
    from: NodeNum,
    to: NodeNum,
    portnum: PortNum,
    payload: &[u8],
) -> (FrameHeader, [u8; 239], usize) {
    let (mut buf, n) = encoded(portnum, payload);
    let key = table.key(slot).expect("expands").expect("enabled");
    let outcome = ChannelCipher::software()
        .encrypt(&key, PACKET_ID, from, &mut buf[..n])
        .expect("infallible");
    assert!(
        outcome.is_encrypted(),
        "the default channel must actually encrypt, or these tests prove nothing"
    );

    let hash = table.hash(slot).expect("expands").expect("enabled");
    let header = FrameHeader::new(
        to,
        from,
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        hash,
    );
    (header, buf, n)
}

/// A PKC direct message from `their_secret` to `us`.
fn direct_frame(
    their_secret: &PrivateKey,
    our_public: &PublicKey,
    from: NodeNum,
    to: NodeNum,
    portnum: PortNum,
    payload: &[u8],
) -> (FrameHeader, [u8; 239], usize) {
    let (mut buf, n) = encoded(portnum, payload);
    let written = DirectCipher::software()
        .encrypt(
            their_secret,
            our_public,
            PACKET_ID,
            from,
            ExtraNonce::from_csprng_u32(0x0BAD_F00D),
            &mut buf,
            n,
        )
        .expect("fits");

    // A direct message rides channel hash 0.
    let header = FrameHeader::new(
        to,
        from,
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        ChannelHash(0),
    );
    (header, buf, written)
}

// --- The channel path -----------------------------------------------------------

#[test]
fn a_broadcast_on_our_channel_is_accepted() {
    let identity = us();
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &table, &cipher);

    let (header, buf, n) = channel_frame(
        &table,
        0,
        NodeNum(0x1234_5678),
        BROADCAST,
        PortNum::TextMessageApp,
        b"hello mesh",
    );

    let mut body = Data::default();
    assert_eq!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Accepted(Accepted::Channel {
            index: 0,
            cleartext: false
        })
    );
    assert_eq!(body.portnum, PortNum::TextMessageApp);
    assert_eq!(&body.payload[..], b"hello mesh");
}

/// The ciphertext the caller handed in must come back untouched, whatever happened.
/// Upstream decrypts into a scratch buffer for this reason; a port that worked in place
/// would corrupt a frame the caller may still want to relay or log.
#[test]
fn the_callers_ciphertext_is_never_modified() {
    let identity = us();
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &table, &cipher);

    let (header, buf, n) = channel_frame(
        &table,
        0,
        NodeNum(0x1234_5678),
        BROADCAST,
        PortNum::PositionApp,
        b"xyz",
    );
    let original = buf;

    let mut body = Data::default();
    let _ = rx.receive(&header, &buf[..n], &mut body);
    assert_eq!(buf, original, "an accepted frame must be left alone");

    // And on the failure path, where several candidates ran.
    let mut wrong = ChannelTable::new(PRESET).expect("fits");
    wrong
        .set(
            0,
            Channel::new(ChannelRole::Primary, "", &[0x09]).expect("valid"),
        )
        .expect("in range");
    wrong.fixup();
    let rx = Receiver::channel_only(&identity, &wrong, &cipher);
    let _ = rx.receive(&header, &buf[..n], &mut body);
    assert_eq!(buf, original, "a rejected frame must be left alone too");
}

#[test]
fn a_frame_on_a_channel_we_do_not_hold_is_not_addressed_to_us() {
    let identity = us();
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &table, &cipher);

    let (_, buf, n) = channel_frame(
        &table,
        0,
        NodeNum(0x1234_5678),
        BROADCAST,
        PortNum::PositionApp,
        b"xyz",
    );
    // Same bytes, a hash we hold no channel for.
    let header = FrameHeader::new(
        BROADCAST,
        NodeNum(0x1234_5678),
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        ChannelHash(0x77),
    );

    let mut body = Data::default();
    assert_eq!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Discarded(Discarded::NotAddressed)
    );
}

/// A hash-matching channel whose key is wrong yields garbage that does not parse. That
/// is `NoChannelDecoded` — emphatically *not* an authentication failure, because CTR
/// has no tag to fail.
#[test]
fn a_hash_collision_with_the_wrong_key_is_no_channel_decoded() {
    let identity = us();
    let sender = NodeNum(0x1234_5678);

    // Build under one key…
    let real = table_with_default();
    let (header, buf, n) = channel_frame(
        &real,
        0,
        sender,
        BROADCAST,
        PortNum::PositionApp,
        b"some position payload",
    );

    // …and receive with a table whose slot 0 shares the hash but not the key. Names
    // chosen so the folds collide: the hash is name-fold XOR key-fold.
    let mut colliding = ChannelTable::new(PRESET).expect("fits");
    let mut found = None;
    for probe in 0u8..=255 {
        let candidate = Channel::new(ChannelRole::Primary, "x", &[probe]).expect("valid");
        let mut t = ChannelTable::new(PRESET).expect("fits");
        t.set(0, candidate.clone()).expect("in range");
        t.fixup();
        if t.hash(0).expect("expands") == Some(header.channel_hash()) {
            found = Some(candidate);
            break;
        }
    }
    let candidate = found.expect("some single-byte PSK collides with the default hash");
    colliding.set(0, candidate).expect("in range");
    colliding.fixup();

    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &colliding, &cipher);
    let mut body = Data::default();
    assert_eq!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Discarded(Discarded::NoChannelDecoded)
    );
}

/// A text message addressed to us on a channel is refused: text DMs must be PKC.
#[test]
fn a_legacy_text_dm_on_a_channel_is_refused() {
    let identity = us();
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &table, &cipher);

    let (header, buf, n) = channel_frame(
        &table,
        0,
        NodeNum(0x1234_5678),
        identity.address(), // to *us*
        PortNum::TextMessageApp,
        b"legacy",
    );

    let mut body = Data::default();
    assert_eq!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Discarded(Discarded::LegacyDirectMessage)
    );
    assert_eq!(
        body.portnum,
        PortNum::UnknownApp,
        "a refused body must not be left readable"
    );
}

/// The same message *broadcast* is fine — the rule is about direct addressing.
#[test]
fn a_broadcast_text_message_is_not_a_legacy_dm() {
    let identity = us();
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &table, &cipher);

    let (header, buf, n) = channel_frame(
        &table,
        0,
        NodeNum(0x1234_5678),
        BROADCAST,
        PortNum::TextMessageApp,
        b"to everyone",
    );

    let mut body = Data::default();
    assert!(matches!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Accepted(Accepted::Channel { .. })
    ));
}

/// And a non-text portnum addressed to us on a channel is fine too — only text is
/// covered. Getting this wrong would silently break telemetry and admin traffic.
#[test]
fn a_non_text_message_addressed_to_us_on_a_channel_is_accepted() {
    let identity = us();
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &table, &cipher);

    let (header, buf, n) = channel_frame(
        &table,
        0,
        NodeNum(0x1234_5678),
        identity.address(),
        PortNum::TelemetryApp,
        b"telemetry",
    );

    let mut body = Data::default();
    assert!(matches!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Accepted(Accepted::Channel { .. })
    ));
}

// --- The PKC path ---------------------------------------------------------------

#[test]
fn a_direct_message_from_a_known_peer_is_accepted() {
    let identity = us();
    let (their_secret, their_public) = keypair(THEM_SECRET);
    let sender = NodeNum(0x1234_5678);

    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let direct = DirectCipher::software();
    let keys = move |n: NodeNum| (n == sender).then_some(their_public);
    let rx = Receiver::new(&identity, &table, &cipher, &direct, &keys);

    let (header, buf, n) = direct_frame(
        &their_secret,
        identity.public_key(),
        sender,
        identity.address(),
        PortNum::TextMessageApp,
        b"a real DM",
    );

    let mut body = Data::default();
    assert_eq!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Accepted(Accepted::Direct {
            sender_key: their_public,
            via_admin_key: false
        })
    );
    assert_eq!(&body.payload[..], b"a real DM");
}

/// Without the sender's key nothing can authenticate it, and no channel decodes it
/// either — so the node reports the actionable thing: it is missing a key.
#[test]
fn a_direct_message_from_an_unknown_peer_reports_the_missing_key() {
    let identity = us();
    let (their_secret, _) = keypair(THEM_SECRET);
    let sender = NodeNum(0x1234_5678);

    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let direct = DirectCipher::software();
    let rx = Receiver::new(&identity, &table, &cipher, &direct, &NoPeerKeys);

    let (header, buf, n) = direct_frame(
        &their_secret,
        identity.public_key(),
        sender,
        identity.address(),
        PortNum::TextMessageApp,
        b"who is this",
    );

    let mut body = Data::default();
    assert_eq!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Discarded(Discarded::UnknownSenderKey)
    );
}

/// The wrong recorded key fails the AEAD tag, and the frame falls through to the
/// channel loop rather than being accepted.
#[test]
fn a_direct_message_under_the_wrong_recorded_key_is_rejected() {
    let identity = us();
    let (their_secret, _) = keypair(THEM_SECRET);
    let (_, stranger_public) = keypair(STRANGER_SECRET);
    let sender = NodeNum(0x1234_5678);

    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let direct = DirectCipher::software();
    let keys = move |_: NodeNum| Some(stranger_public);
    let rx = Receiver::new(&identity, &table, &cipher, &direct, &keys);

    let (header, buf, n) = direct_frame(
        &their_secret,
        identity.public_key(),
        sender,
        identity.address(),
        PortNum::TextMessageApp,
        b"mismatched",
    );

    let mut body = Data::default();
    assert_eq!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Discarded(Discarded::UnknownSenderKey)
    );
}

/// An admin key authenticates a DM the sender's own key could not, and the outcome
/// says so — upstream persists the key on the strength of that distinction.
#[test]
fn an_admin_key_can_authenticate_a_direct_message() {
    let identity = us();
    let (admin_secret, admin_public) = keypair(THEM_SECRET);
    let sender = NodeNum(0x1234_5678);

    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let direct = DirectCipher::software();
    let admin_keys = [admin_public];
    let rx = Receiver::new(&identity, &table, &cipher, &direct, &NoPeerKeys)
        .with_admin_keys(&admin_keys);

    let (header, buf, n) = direct_frame(
        &admin_secret,
        identity.public_key(),
        sender,
        identity.address(),
        PortNum::AdminApp,
        b"admin message",
    );

    let mut body = Data::default();
    assert_eq!(
        rx.receive(&header, &buf[..n], &mut body),
        Reception::Accepted(Accepted::Direct {
            sender_key: admin_public,
            via_admin_key: true
        })
    );
}

/// A broadcast never takes the PKC path even with a zero channel hash, because a
/// broadcast has no single recipient to have encrypted to.
#[test]
fn a_broadcast_with_a_zero_hash_does_not_take_the_direct_path() {
    let identity = us();
    let (their_secret, their_public) = keypair(THEM_SECRET);
    let sender = NodeNum(0x1234_5678);

    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let direct = DirectCipher::software();
    let keys = move |_: NodeNum| Some(their_public);
    let rx = Receiver::new(&identity, &table, &cipher, &direct, &keys);

    // Same ciphertext, but addressed to everyone.
    let (_, buf, n) = direct_frame(
        &their_secret,
        identity.public_key(),
        sender,
        identity.address(),
        PortNum::TextMessageApp,
        b"not a broadcast really",
    );
    let header = FrameHeader::new(
        BROADCAST,
        sender,
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        ChannelHash(0),
    );

    let mut body = Data::default();
    let outcome = rx.receive(&header, &buf[..n], &mut body);
    assert!(
        !matches!(outcome, Reception::Accepted(Accepted::Direct { .. })),
        "a broadcast must not be decrypted as a direct message"
    );
}

/// The reserved address 0 means "unset". Treating it as a destination would let an
/// uninitialised sender's frame be decrypted as though it were addressed here.
#[test]
fn address_zero_does_not_take_the_direct_path() {
    let (_, our_public) = keypair(US_SECRET);
    let identity = LocalIdentity::from_keypair(PrivateKey::from(US_SECRET), our_public);
    // A node whose own address really were 0 must still not match the gate.
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let direct = DirectCipher::software();
    let rx = Receiver::new(&identity, &table, &cipher, &direct, &NoPeerKeys);

    let header = FrameHeader::new(
        NodeNum(0),
        NodeNum(0x1234_5678),
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        ChannelHash(0),
    );
    let mut body = Data::default();
    assert!(!matches!(
        rx.receive(&header, &[0u8; 40], &mut body),
        Reception::Accepted(Accepted::Direct { .. })
    ));
}

/// A ciphertext of exactly the overhead carries a zero-length body, which is not a
/// `Data`. The gate is `>`, not `>=`.
#[test]
fn a_ciphertext_of_exactly_the_overhead_is_not_a_direct_message() {
    let identity = us();
    let (_, their_public) = keypair(THEM_SECRET);
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let direct = DirectCipher::software();
    let keys = move |_: NodeNum| Some(their_public);
    let rx = Receiver::new(&identity, &table, &cipher, &direct, &keys);

    let header = FrameHeader::new(
        identity.address(),
        NodeNum(0x1234_5678),
        PACKET_ID,
        Flags::originating(HopLimit::RELIABLE),
        ChannelHash(0),
    );
    let mut body = Data::default();
    assert!(!matches!(
        rx.receive(&header, &[0u8; 12], &mut body),
        Reception::Accepted(Accepted::Direct { .. })
    ));
}

// --- Bounds ---------------------------------------------------------------------

#[test]
fn an_oversized_ciphertext_is_rejected_before_anything_is_tried() {
    let identity = us();
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &table, &cipher);

    let mut body = Data::default();
    assert_eq!(
        rx.receive(
            &FrameHeader::new(
                BROADCAST,
                NodeNum(1),
                PACKET_ID,
                Flags::originating(HopLimit::RELIABLE),
                ChannelHash(0x08),
            ),
            &[0u8; 240],
            &mut body
        ),
        Reception::Discarded(Discarded::Oversized)
    );
}

#[test]
fn an_empty_ciphertext_decodes_nothing() {
    let identity = us();
    let table = table_with_default();
    let cipher = ChannelCipher::software();
    let rx = Receiver::channel_only(&identity, &table, &cipher);

    let hash = table.hash(0).expect("expands").expect("enabled");
    let mut body = Data::default();
    assert_eq!(
        rx.receive(
            &FrameHeader::new(
                BROADCAST,
                NodeNum(1),
                PACKET_ID,
                Flags::originating(HopLimit::RELIABLE),
                hash,
            ),
            &[],
            &mut body
        ),
        Reception::Discarded(Discarded::NoChannelDecoded)
    );
}

/// A closure is a `PeerKeys`, so a caller with a lookup table needs no newtype.
#[test]
fn a_closure_is_a_peer_key_store() {
    let (_, public) = keypair(THEM_SECRET);
    let store = |n: NodeNum| (n == NodeNum(7)).then_some(public);
    assert_eq!(store.public_key(NodeNum(7)), Some(public));
    assert_eq!(store.public_key(NodeNum(8)), None);
}
