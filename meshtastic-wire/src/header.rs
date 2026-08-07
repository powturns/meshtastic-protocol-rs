//! The 16-byte on-air packet header.

use meshtastic_crypto::budget::HEADER_LEN;
use meshtastic_crypto::{ChannelHash, NodeNum, PacketId};

use crate::flags::Flags;
use crate::suffix::NodeSuffix;

/// The all-nodes destination — upstream's `NODENUM_BROADCAST`
/// (`src/mesh/MeshTypes.h:12`), which is `UINT32_MAX`.
pub const BROADCAST: NodeNum = NodeNum(u32::MAX);

/// A destination reserved for delivery over non-LoRa transports only (MQTT, BLE
/// mesh) — upstream's `NODENUM_BROADCAST_NO_LORA` (`src/mesh/MeshTypes.h:13`).
///
/// It is `1`, and it counts as a broadcast address: `isBroadcast(dest)` is
/// `dest == NODENUM_BROADCAST || dest == NODENUM_BROADCAST_NO_LORA`
/// (`src/mesh/NodeDB.cpp:661`). That matters on the *receive* side, because
/// upstream tests `!isBroadcast(p->to)` to decide whether a frame is a candidate for
/// direct-message decryption — so a frame addressed to `1` is not a DM to anyone,
/// and [`FrameHeader::is_broadcast`] reports it as broadcast for that reason.
///
/// A LoRa node has no business *originating* to this address: the whole point of the
/// value is "do not put this on the radio".
pub const BROADCAST_NO_LORA: NodeNum = NodeNum(1);

/// The 16-byte header that precedes the (encrypted) payload in every frame.
///
/// # Wire layout
///
/// Little-endian, no padding, no length prefix — the payload is simply whatever
/// follows the first 16 bytes. Upstream declares it as a C struct that is `memcpy`d
/// straight into the radio buffer (`src/mesh/RadioInterface.h:34-54`, "This structure
/// has to exactly match the wire layout when sent over the radio link"), so the wire
/// order is that struct's field order on a little-endian target — which every
/// Meshtastic target is.
///
/// ```text
/// offset  size  field
///      0     4  to            u32 LE
///      4     4  from          u32 LE
///      8     4  id            u32 LE
///     12     1  flags         see Flags
///     13     1  channel       channel hash (0 on a PKC direct message)
///     14     1  next_hop      last byte of a NodeNum, 0 = no preference
///     15     1  relay_node    last byte of a NodeNum, 0 = none
/// ```
///
/// # Not a bijection, including on headers this type can hold
///
/// `decode(encode(h)) == h` fails for a header that pairs a zero `hop_start` with a
/// `next_hop` or `relay_node`, and that header is **constructible through the public
/// API** — `Flags::originating(HopLimit::ZERO)` then [`FrameHeader::with_relay_node`].
/// `encode` writes both bytes and `decode` then discards them, because upstream says
/// to; see [`FrameHeader::decode`] for the rule and the firmware citation.
///
/// So this type admits a state that is not wire-representable. That is deliberate
/// rather than an oversight: current firmware emits exactly those bytes (it sets
/// `relay_node` on every send while `hop_start` only tracks a non-zero `hop_limit`),
/// so refusing to build one would put us out of step with the sender we are
/// imitating, and normalising on `encode` would mean our frames differed from
/// upstream's on the air. What follows for a caller is narrower: do not assume a
/// header survives a round trip unchanged, and compare *encoded bytes* rather than
/// `FrameHeader` values when checking a frame against what was sent.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct FrameHeader {
    to: NodeNum,
    from: NodeNum,
    id: PacketId,
    flags: Flags,
    channel_hash: ChannelHash,
    next_hop: Option<NodeSuffix>,
    relay_node: Option<NodeSuffix>,
}

impl FrameHeader {
    /// Builds a header with no `next_hop` preference and no `relay_node`.
    ///
    /// # You almost certainly want `with_relay_node`
    ///
    /// Upstream sets `relay_node` to itself on **every** send, at all three levels
    /// (`src/mesh/Router.cpp:338`, `FloodingRouter.cpp:22`, `NextHopRouter.cpp:26`),
    /// and it is the only field a client cannot supply — `MeshService.cpp:249` clears
    /// whatever the phone sent, so the firmware is its sole writer. A frame without
    /// it is legal but unusual.
    ///
    /// The cost of omitting it falls on **this node**, not on the relays, which is
    /// the opposite of what it looks like. A peer that receives our frame with
    /// `relay_node = 0` cannot resolve who relayed it — `NodeDB::resolveLastByte`
    /// returns early on zero — so it never learns a route back to us and never sets
    /// a `next_hop` on its replies. Our own inbound ACKs and direct messages then
    /// flood the mesh instead of taking a directed path, permanently, because that
    /// byte is the only place the route could have been learned from.
    ///
    /// So: `FrameHeader::new(..).with_relay_node(NodeSuffix::of(own_address))` is the
    /// normal call, and this constructor leaves it absent only because a header
    /// cannot know the address of the node building it.
    #[must_use]
    pub const fn new(
        to: NodeNum,
        from: NodeNum,
        id: PacketId,
        flags: Flags,
        channel_hash: ChannelHash,
    ) -> Self {
        Self {
            to,
            from,
            id,
            flags,
            channel_hash,
            next_hop: None,
            relay_node: None,
        }
    }

    /// Sets the next-hop preference.
    #[must_use]
    pub const fn with_next_hop(mut self, next_hop: NodeSuffix) -> Self {
        self.next_hop = Some(next_hop);
        self
    }

    /// Sets the relaying node.
    #[must_use]
    pub const fn with_relay_node(mut self, relay_node: NodeSuffix) -> Self {
        self.relay_node = Some(relay_node);
        self
    }

    /// Destination address.
    #[must_use]
    pub const fn to(&self) -> NodeNum {
        self.to
    }

    /// Originating address. This is the *sender*, not the relayer — the nonce binds
    /// the ciphertext to it, so it is not a field a relay may rewrite.
    #[must_use]
    pub const fn from(&self) -> NodeNum {
        self.from
    }

    /// Packet id.
    #[must_use]
    pub const fn id(&self) -> PacketId {
        self.id
    }

    /// The flags byte, unpacked.
    #[must_use]
    pub const fn flags(&self) -> Flags {
        self.flags
    }

    /// The channel hash, which is `0` for a PKC direct message.
    ///
    /// This is a *hash*, not a channel index — the on-air header has no room for the
    /// index, and confusing the two silently decrypts against the wrong key.
    #[must_use]
    pub const fn channel_hash(&self) -> ChannelHash {
        self.channel_hash
    }

    /// The next-hop preference, if the sender expressed one.
    #[must_use]
    pub const fn next_hop(&self) -> Option<NodeSuffix> {
        self.next_hop
    }

    /// The node that relayed this frame, if it said so.
    #[must_use]
    pub const fn relay_node(&self) -> Option<NodeSuffix> {
        self.relay_node
    }

    /// Whether the destination is a broadcast address.
    ///
    /// Both of them: [`BROADCAST`] and [`BROADCAST_NO_LORA`], matching
    /// `isBroadcast` (`src/mesh/NodeDB.cpp:661`). Treating only `0xFFFF_FFFF` as
    /// broadcast would make a frame addressed to `1` look like a direct message to
    /// node 1, and upstream uses exactly this predicate to rule a frame out as a
    /// candidate for direct-message decryption.
    #[must_use]
    pub const fn is_broadcast(&self) -> bool {
        self.to.0 == BROADCAST.0 || self.to.0 == BROADCAST_NO_LORA.0
    }

    /// Serializes the header.
    ///
    /// Total: every inhabitant of this type is a valid header, so there is nothing
    /// to fail on. The frame-level checks (a sender, a payload that fits) belong to
    /// [`Frame::encode`](crate::Frame::encode).
    #[must_use]
    pub const fn encode(&self) -> [u8; HEADER_LEN] {
        let [to0, to1, to2, to3] = self.to.0.to_le_bytes();
        let [fr0, fr1, fr2, fr3] = self.from.0.to_le_bytes();
        let [id0, id1, id2, id3] = self.id.0.to_le_bytes();

        [
            to0,
            to1,
            to2,
            to3,
            fr0,
            fr1,
            fr2,
            fr3,
            id0,
            id1,
            id2,
            id3,
            self.flags.to_bits(),
            self.channel_hash.0,
            NodeSuffix::to_wire(self.next_hop),
            NodeSuffix::to_wire(self.relay_node),
        ]
    }

    /// Parses a header. Total — there is no such thing as a malformed 16-byte
    /// header, since all eight flag bits are assigned and the two suffix bytes
    /// encode their own absence.
    ///
    /// # The legacy `hop_start == 0` rule
    ///
    /// A zero `hop_start` means the sender predates firmware 2.3 and its last two
    /// bytes mean nothing, so both are dropped (`src/mesh/RadioLibInterface.cpp:681-683`):
    ///
    /// ```text
    /// // If hop_start is not set, next_hop and relay_node are invalid (firmware <2.3)
    /// mp->next_hop = mp->hop_start == 0 ? NO_NEXT_HOP_PREFERENCE : radioBuffer.header.next_hop;
    /// mp->relay_node = mp->hop_start == 0 ? NO_RELAY_NODE : radioBuffer.header.relay_node;
    /// ```
    ///
    /// This is applied here, where it cannot be forgotten, rather than left to the
    /// layer above — and it is why `decode` is lossy on those two bytes. Current
    /// firmware emits such frames itself: `relay_node` is set on every send while
    /// `hop_start` only equals a *non-zero* `hop_limit`, so anything originated with
    /// `hop_limit == 0` goes out carrying a `relay_node` that every receiver
    /// discards. Re-encoding a decoded frame therefore does not always reproduce the
    /// bytes received, and that difference is upstream's semantics, not ours.
    #[must_use]
    pub const fn decode(bytes: &[u8; HEADER_LEN]) -> Self {
        let [
            to0,
            to1,
            to2,
            to3,
            fr0,
            fr1,
            fr2,
            fr3,
            id0,
            id1,
            id2,
            id3,
            flags,
            channel_hash,
            next_hop,
            relay_node,
        ] = *bytes;

        let flags = Flags::from_bits(flags);
        let (next_hop, relay_node) = if flags.hop_start().get() == 0 {
            (None, None)
        } else {
            (
                NodeSuffix::from_wire(next_hop),
                NodeSuffix::from_wire(relay_node),
            )
        };

        Self {
            to: NodeNum(u32::from_le_bytes([to0, to1, to2, to3])),
            from: NodeNum(u32::from_le_bytes([fr0, fr1, fr2, fr3])),
            id: PacketId(u32::from_le_bytes([id0, id1, id2, id3])),
            flags,
            channel_hash: ChannelHash(channel_hash),
            next_hop,
            relay_node,
        }
    }
}

// The slice patterns above are written for exactly this width; a change to the
// upstream constant would break them at compile time anyway, but fail here first with
// a message that says what happened.
const _: () = assert!(HEADER_LEN == 16);

// Size tripwire (`mem-assert-type-size`). Three `u32`s, a flags byte's worth of
// unpacked fields, and three single bytes. `<=` rather than `==` for the reason the
// crypto crate gives: `repr(Rust)` layout is unspecified, so this should catch growth
// without breaking if a future rustc packs it better. Current value is 20.
const _: () = assert!(size_of::<FrameHeader>() <= 20);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flags::HopLimit;

    fn header() -> FrameHeader {
        FrameHeader::new(
            BROADCAST,
            NodeNum(0x1234_5678),
            PacketId(0x9ABC_DEF0),
            Flags::originating(HopLimit::RELIABLE).with_want_ack(true),
            ChannelHash(0x08),
        )
        .with_relay_node(NodeSuffix::of(NodeNum(0x1234_5678)))
    }

    #[test]
    // Same reasoning as the flags tests: the bit groups in the flags byte below are
    // the protocol's fields, so clippy's even-nibble suggestion would hide what is
    // being asserted.
    #[expect(
        clippy::unusual_byte_groupings,
        reason = "bit groups are the flags byte's fields, not arbitrary nibbles"
    )]
    fn encodes_the_documented_byte_layout() {
        // Pinned by hand against the struct at RadioInterface.h:34-54, so a
        // field-order or endianness slip fails here rather than on the air.
        // Laid out one wire field per line, which is the only reason this test is
        // worth more than a round-trip: it is a claim about offsets and endianness
        // that a human can check against the C struct.
        #[rustfmt::skip]
        let expected = [
            0xFF, 0xFF, 0xFF, 0xFF, // to   = broadcast
            0x78, 0x56, 0x34, 0x12, // from = 0x1234_5678, little-endian
            0xF0, 0xDE, 0xBC, 0x9A, // id   = 0x9ABC_DEF0, little-endian
            0b011_0_1_011,          // flags: hop_start 3, want_ack, hop_limit 3
            0x08,                   // channel hash
            0x00,                   // next_hop: absent
            0x78,                   // relay_node: low byte of `from`
        ];

        assert_eq!(header().encode(), expected);
    }

    #[test]
    fn round_trips() {
        let h = header();
        assert_eq!(FrameHeader::decode(&h.encode()), h);
    }

    #[test]
    fn accessors_survive_the_round_trip() {
        let h = FrameHeader::decode(&header().encode());
        assert_eq!(h.to(), BROADCAST);
        assert_eq!(h.from(), NodeNum(0x1234_5678));
        assert_eq!(h.id(), PacketId(0x9ABC_DEF0));
        assert_eq!(h.channel_hash(), ChannelHash(0x08));
        assert!(h.flags().want_ack());
        assert_eq!(h.flags().hop_limit(), HopLimit::RELIABLE);
        assert_eq!(h.next_hop(), None);
        assert_eq!(h.relay_node().map(NodeSuffix::get), Some(0x78));
        assert!(h.is_broadcast());
    }

    #[test]
    fn a_zero_hop_start_discards_next_hop_and_relay_node() {
        // The legacy (<2.3) rule. Wire bytes 14 and 15 are populated, hop_start is
        // 0, and both must come back absent.
        let mut bytes = header().encode();
        bytes[12] = 0; // flags: hop_limit 0, hop_start 0
        bytes[14] = 0xAB;
        bytes[15] = 0xCD;

        let h = FrameHeader::decode(&bytes);
        assert_eq!(h.next_hop(), None);
        assert_eq!(h.relay_node(), None);

        // ...and therefore re-encoding does not reproduce the input. Pinned so the
        // lossiness stays a documented decision rather than becoming a surprise.
        assert_ne!(h.encode(), bytes);
        assert_eq!(h.encode()[14..], [0x00, 0x00]);
    }

    #[test]
    fn a_constructible_header_can_fail_to_round_trip() {
        // The asymmetry reached from the *builder* side rather than by mutating raw
        // bytes: this header is legal, is what current firmware emits, and does not
        // come back equal to itself. Pinned so the claim on `FrameHeader` stays true
        // — an earlier version of that doc said the round trip held for every header
        // the type can hold, and this is the counter-example.
        let h = FrameHeader::new(
            BROADCAST,
            NodeNum(0x1234_5678),
            PacketId(1),
            Flags::originating(HopLimit::ZERO),
            ChannelHash(8),
        )
        .with_relay_node(NodeSuffix::of(NodeNum(0x1234_5678)))
        .with_next_hop(NodeSuffix::of(NodeNum(0x1234_56AB)));

        let back = FrameHeader::decode(&h.encode());
        assert_ne!(back, h);
        assert_eq!(back.relay_node(), None);
        assert_eq!(back.next_hop(), None);

        // The bytes are still the ones the firmware would have put on the air — it
        // is the *interpretation* that drops them, not the encoding.
        assert_eq!(h.encode()[14], 0xAB);
        assert_eq!(h.encode()[15], 0x78);
    }

    #[test]
    fn a_nonzero_hop_start_keeps_them() {
        let mut bytes = header().encode();
        bytes[14] = 0xAB;
        bytes[15] = 0xCD;

        let h = FrameHeader::decode(&bytes);
        assert_eq!(h.next_hop().map(NodeSuffix::get), Some(0xAB));
        assert_eq!(h.relay_node().map(NodeSuffix::get), Some(0xCD));
        assert_eq!(h.encode(), bytes);
    }

    #[test]
    fn both_broadcast_addresses_are_broadcast() {
        let of = |to| {
            FrameHeader::new(
                to,
                NodeNum(7),
                PacketId(1),
                Flags::originating(HopLimit::ZERO),
                ChannelHash(0),
            )
        };
        assert!(of(BROADCAST).is_broadcast());
        assert!(of(BROADCAST_NO_LORA).is_broadcast());
        assert!(!of(NodeNum(2)).is_broadcast());
        assert!(!of(NodeNum(0)).is_broadcast());
    }
}
