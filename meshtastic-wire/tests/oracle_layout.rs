//! The header layout, against the firmware's own struct.
//!
//! `tests/fixtures/oracle_layout.txt` was produced by compiling the **real firmware
//! headers** for the host and dumping `sizeof`, `offsetof`, the relevant `#define`s,
//! and whole headers laid out by upstream's `PacketHeader` struct. See
//! `oracle/layout.cpp` and `oracle/run.sh`. The fixture is committed with the firmware
//! commit in its header, so this needs no C++ toolchain and no checkout.
//!
//! # Why a fixture and not a hand-written vector
//!
//! `header.rs` also pins the layout with a byte array, but that array was written from
//! the same reading of `RadioInterface.h` that the code was written from — so it can
//! only catch a typo, never a misreading. A field-offset or endianness error is
//! **self-consistent**: two nodes running this port would interoperate with each other
//! and with no real hardware, and every round-trip test would still pass. CLAUDE.md is
//! explicit that parity fixtures stop being optional once a layout is involved, and
//! `docs/firmware-behaviour.md` says its claims should graduate here once they become
//! byte layouts. This is that graduation for claim 11 and the header itself.
//!
//! # What each kind of row proves
//!
//! * `size` / `offset` — the struct's shape, answered by the compiler from upstream's
//!   own declaration rather than by anyone's reading of it.
//! * `const` — upstream's `#define`s. Checked against this crate's *behaviour* rather
//!   than against private constants, so the assertion is that our decoder puts each
//!   upstream mask where upstream says, not that two copies of a literal match.
//! * `bytes` — whole headers the firmware's struct serialized. This is the strongest
//!   row: field order, widths, little-endianness and the absence of padding are all
//!   settled at once, by the same struct `RadioInterface::beginSending` `memcpy`s onto
//!   the air.

use meshtastic_wire::body::{OkToMqtt, Scheme};
use meshtastic_wire::meshtastic_proto::meshtastic_::{Data, PortNum};
use meshtastic_wire::{
    BROADCAST, BROADCAST_NO_LORA, ChannelHash, Flags, FrameHeader, HEADER_LEN, HopLimit,
    LORA_MAX_PAYLOAD, NodeNum, NodeSuffix, PacketId, body,
};

const FIXTURE: &str = include_str!("fixtures/oracle_layout.txt");

/// Fixture rows of one kind, already split into fields.
fn rows(kind: &str) -> Vec<Vec<&'static str>> {
    FIXTURE
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f.first() == Some(&kind))
        .collect()
}

/// The single `const` row with this upstream name, as a `u64`.
fn upstream(name: &str) -> u64 {
    let row = rows("const")
        .into_iter()
        .find(|f| f[1] == name)
        .unwrap_or_else(|| panic!("fixture has no const named {name}"));
    row[2].parse().expect("numeric const")
}

/// The single `size` row for this struct or typedef.
fn size_of_upstream(name: &str) -> usize {
    let row = rows("size")
        .into_iter()
        .find(|f| f[1] == name)
        .unwrap_or_else(|| panic!("fixture has no size for {name}"));
    row[2].parse().expect("numeric size")
}

fn offset_of(field: &str) -> usize {
    let row = rows("offset")
        .into_iter()
        .find(|f| f[1] == field)
        .unwrap_or_else(|| panic!("fixture has no offset for {field}"));
    row[2].parse().expect("numeric offset")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn u32_field(s: &str) -> u32 {
    u32::from_str_radix(s, 16).expect("valid u32 hex")
}

fn u8_field(s: &str) -> u8 {
    u8::from_str_radix(s, 16).expect("valid u8 hex")
}

/// Rebuilds a header from a `bytes` row's individual field columns.
///
/// Deliberately built from the *fields*, not parsed from the expected bytes — the
/// point is to make our encoder lay them out and then compare with what upstream's
/// struct produced.
fn header_from_row(f: &[&str]) -> FrameHeader {
    let header = FrameHeader::new(
        NodeNum(u32_field(f[2])),
        NodeNum(u32_field(f[3])),
        PacketId(u32_field(f[4])),
        Flags::from_bits(u8_field(f[5])),
        ChannelHash(u8_field(f[6])),
    );
    let header = match NodeSuffix::from_wire(u8_field(f[7])) {
        Some(next_hop) => header.with_next_hop(next_hop),
        None => header,
    };
    match NodeSuffix::from_wire(u8_field(f[8])) {
        Some(relay) => header.with_relay_node(relay),
        None => header,
    }
}

#[test]
fn the_fixture_is_not_empty() {
    // A parsing slip that silently yielded no rows would make every test below pass
    // vacuously — the failure mode that once left this workspace running zero
    // integration tests.
    assert!(rows("bytes").len() >= 5, "expected the `bytes` corpus");
    assert!(rows("const").len() >= 15, "expected the `const` corpus");
    assert_eq!(rows("offset").len(), 7, "one row per header field");
}

#[test]
fn the_header_is_the_size_upstream_says() {
    assert_eq!(size_of_upstream("PacketHeader"), HEADER_LEN);
    // If either of these ever widens, every offset below moves and the frame budget
    // changes with it.
    assert_eq!(size_of_upstream("NodeNum"), 4);
    assert_eq!(size_of_upstream("PacketId"), 4);
}

#[test]
fn every_field_lands_at_the_offset_upstream_puts_it() {
    // One field at a time, against an otherwise-zero header. A whole-header comparison
    // can be passed by two transposed fields that happen to cancel; this cannot.
    //
    // The probe value is deliberately asymmetric, so a byte-reversed u32 fails rather
    // than reading back the same.
    const PROBE: u32 = 0x0403_0201;
    const BYTE: u8 = 0xA5;

    let blank = FrameHeader::new(
        NodeNum(0),
        NodeNum(0),
        PacketId(0),
        Flags::from_bits(0),
        ChannelHash(0),
    );
    let one_u32 = |to, from, id| {
        FrameHeader::new(
            NodeNum(to),
            NodeNum(from),
            PacketId(id),
            Flags::from_bits(0),
            ChannelHash(0),
        )
    };

    let cases: [(&str, FrameHeader, &[u8]); 7] = [
        ("to", one_u32(PROBE, 0, 0), &PROBE.to_le_bytes()),
        ("from", one_u32(0, PROBE, 0), &PROBE.to_le_bytes()),
        ("id", one_u32(0, 0, PROBE), &PROBE.to_le_bytes()),
        (
            "flags",
            FrameHeader::new(
                NodeNum(0),
                NodeNum(0),
                PacketId(0),
                Flags::from_bits(BYTE),
                ChannelHash(0),
            ),
            &[BYTE],
        ),
        (
            "channel",
            FrameHeader::new(
                NodeNum(0),
                NodeNum(0),
                PacketId(0),
                Flags::from_bits(0),
                ChannelHash(BYTE),
            ),
            &[BYTE],
        ),
        (
            "next_hop",
            blank.with_next_hop(NodeSuffix::from_wire(BYTE).unwrap()),
            &[BYTE],
        ),
        (
            "relay_node",
            blank.with_relay_node(NodeSuffix::from_wire(BYTE).unwrap()),
            &[BYTE],
        ),
    ];

    for (field, header, probe_bytes) in cases {
        assert_eq!(
            header.encode(),
            zero_but(offset_of(field), probe_bytes),
            "field {field} is not at upstream's offset {}",
            offset_of(field)
        );
    }
}

/// A 16-byte header that is zero except for `bytes` written at `offset`.
fn zero_but(offset: usize, bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[offset..offset + bytes.len()].copy_from_slice(bytes);
    out
}

#[test]
fn whole_headers_match_the_firmware_struct_byte_for_byte() {
    let cases = rows("bytes");
    assert!(!cases.is_empty());

    for f in cases {
        let name = f[1];
        let expected = unhex(f[9]);
        let encoded = header_from_row(&f).encode();

        assert_eq!(
            encoded.as_slice(),
            expected.as_slice(),
            "case {name}: our layout differs from the firmware's PacketHeader"
        );

        // And the decode direction: parsing those bytes recovers the fields the
        // fixture says went in. `next_hop`/`relay_node` are exempt when `hop_start` is
        // zero, which is the legacy rule `FrameHeader::decode` applies.
        let decoded = FrameHeader::decode(&encoded);
        assert_eq!(decoded.to().0, u32_field(f[2]), "case {name}: to");
        assert_eq!(decoded.from().0, u32_field(f[3]), "case {name}: from");
        assert_eq!(decoded.id().0, u32_field(f[4]), "case {name}: id");
        assert_eq!(
            decoded.flags().to_bits(),
            u8_field(f[5]),
            "case {name}: flags"
        );
        assert_eq!(
            decoded.channel_hash().0,
            u8_field(f[6]),
            "case {name}: channel hash"
        );

        if decoded.flags().hop_start().get() != 0 {
            assert_eq!(
                decoded.next_hop().map_or(0, NodeSuffix::get),
                u8_field(f[7]),
                "case {name}: next_hop"
            );
            assert_eq!(
                decoded.relay_node().map_or(0, NodeSuffix::get),
                u8_field(f[8]),
                "case {name}: relay_node"
            );
        }
    }
}

#[test]
fn each_flags_mask_maps_to_exactly_our_accessor() {
    // Checked through behaviour rather than against private constants: the claim worth
    // testing is that upstream's mask decodes to *our* corresponding field and to
    // nothing else, which a literal-vs-literal comparison would not establish.
    let hop_limit = u8::try_from(upstream("PACKET_FLAGS_HOP_LIMIT_MASK")).unwrap();
    let want_ack = u8::try_from(upstream("PACKET_FLAGS_WANT_ACK_MASK")).unwrap();
    let via_mqtt = u8::try_from(upstream("PACKET_FLAGS_VIA_MQTT_MASK")).unwrap();
    let hop_start = u8::try_from(upstream("PACKET_FLAGS_HOP_START_MASK")).unwrap();
    let shift = u32::try_from(upstream("PACKET_FLAGS_HOP_START_SHIFT")).unwrap();

    let f = Flags::from_bits(hop_limit);
    assert_eq!(f.hop_limit().get(), hop_limit);
    assert_eq!(f.hop_start().get(), 0);
    assert!(!f.want_ack() && !f.via_mqtt());

    let f = Flags::from_bits(want_ack);
    assert!(f.want_ack());
    assert!(!f.via_mqtt());
    assert_eq!(f.hop_limit().get(), 0);
    assert_eq!(f.hop_start().get(), 0);

    let f = Flags::from_bits(via_mqtt);
    assert!(f.via_mqtt());
    assert!(!f.want_ack());
    assert_eq!(f.hop_limit().get(), 0);
    assert_eq!(f.hop_start().get(), 0);

    let f = Flags::from_bits(hop_start);
    assert_eq!(f.hop_start().get(), hop_start >> shift);
    assert_eq!(f.hop_limit().get(), 0);
    assert!(!f.want_ack() && !f.via_mqtt());

    // The masks partition the byte — the property `Flags::from_bits` relies on to be
    // total. Asserted here against upstream's numbers rather than against our own.
    assert_eq!(hop_limit | want_ack | via_mqtt | hop_start, 0xFF);
    assert_eq!(
        u16::from(hop_limit) + u16::from(want_ack) + u16::from(via_mqtt) + u16::from(hop_start),
        0xFF
    );
}

#[test]
fn the_frame_budget_roots_are_upstreams() {
    // This is `docs/firmware-behaviour.md` claim 11, graduated: the three roots the
    // whole budget derivation hangs on, read out of the firmware headers instead of
    // out of a note that says what they were.
    assert_eq!(upstream("MAX_LORA_PAYLOAD_LEN"), LORA_MAX_PAYLOAD as u64);
    assert_eq!(upstream("MESHTASTIC_HEADER_LENGTH"), HEADER_LEN as u64);
    assert_eq!(
        upstream("MESHTASTIC_PKC_OVERHEAD"),
        meshtastic_wire::meshtastic_crypto::budget::PKC_OVERHEAD as u64
    );

    // And the two derived bounds, recomputed here from upstream's roots rather than
    // read from ours — so a change to either root fails this test as well as the
    // `const` assertions in `budget`.
    let derived_channel = upstream("MAX_LORA_PAYLOAD_LEN") - upstream("MESHTASTIC_HEADER_LENGTH");
    assert_eq!(derived_channel, Scheme::Channel.max_body_len() as u64);
    assert_eq!(
        derived_channel - upstream("MESHTASTIC_PKC_OVERHEAD"),
        Scheme::Direct.max_body_len() as u64
    );
}

#[test]
fn the_reserved_values_our_types_encode_are_upstreams() {
    assert_eq!(upstream("HOP_MAX"), u64::from(HopLimit::MAX.get()));
    assert_eq!(
        upstream("HOP_RELIABLE"),
        u64::from(HopLimit::RELIABLE.get())
    );

    // `NodeSuffix` exists because 0 is reserved. Check the reservation itself, then
    // that no node number can produce it — the 1-in-256 bug this type prevents.
    assert_eq!(upstream("NO_RELAY_NODE"), 0);
    assert_eq!(upstream("NO_NEXT_HOP_PREFERENCE"), 0);
    assert_eq!(NodeSuffix::from_wire(0), None);
    for low in 0..=u8::MAX {
        let node = NodeNum(0x1234_5600 | u32::from(low));
        assert_ne!(
            u64::from(NodeSuffix::of(node).get()),
            upstream("NO_RELAY_NODE")
        );
    }

    assert_eq!(upstream("NODENUM_BROADCAST"), u64::from(BROADCAST.0));
    assert_eq!(
        upstream("NODENUM_BROADCAST_NO_LORA"),
        u64::from(BROADCAST_NO_LORA.0)
    );
}

#[test]
fn the_origin_bitfield_bits_are_upstreams() {
    // Through `body::encode`, so what is checked is the bitfield we actually stamp
    // rather than a pair of private constants.
    let ok_to_mqtt = u8::try_from(upstream("BITFIELD_OK_TO_MQTT_MASK")).unwrap();
    let want_response = u8::try_from(upstream("BITFIELD_WANT_RESPONSE_MASK")).unwrap();
    assert_eq!(ok_to_mqtt, 1 << upstream("BITFIELD_OK_TO_MQTT_SHIFT"));
    assert_eq!(want_response, 1 << upstream("BITFIELD_WANT_RESPONSE_SHIFT"));

    for (consent, response, expected) in [
        (OkToMqtt::Denied, false, 0),
        (OkToMqtt::Allowed, false, ok_to_mqtt),
        (OkToMqtt::Denied, true, want_response),
        (OkToMqtt::Allowed, true, ok_to_mqtt | want_response),
    ] {
        let mut b = body::new(PortNum::TextMessageApp, b"x").unwrap();
        b.want_response = response;

        let mut out = [0u8; 64];
        let len = body::encode(&mut b, Scheme::Channel, consent, &mut out).unwrap();

        let mut decoded = Data::default();
        body::decode(&mut decoded, &out[..len]).unwrap();
        assert_eq!(
            decoded.bitfield().copied(),
            Some(expected),
            "consent {consent:?}, want_response {response}"
        );
    }
}
