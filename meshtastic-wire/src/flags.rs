//! The header's single flags byte, and the 3-bit hop counters packed into it.
//!
//! Layout, from upstream's masks (`src/mesh/RadioInterface.h:24-28`):
//!
//! ```text
//! bit   7   6   5   4   3   2   1   0
//!     [ hop_start ] [M] [A] [ hop_limit ]
//!
//! 0x07  hop_limit          PACKET_FLAGS_HOP_LIMIT_MASK
//! 0x08  want_ack       (A) PACKET_FLAGS_WANT_ACK_MASK
//! 0x10  via_mqtt       (M) PACKET_FLAGS_VIA_MQTT_MASK
//! 0xE0  hop_start >> 5     PACKET_FLAGS_HOP_START_MASK / _SHIFT
//! ```
//!
//! Those four masks partition all eight bits — asserted below — so there are no
//! reserved bits, and [`Flags::from_bits`] is total: every one of the 256 byte
//! values is a valid flags byte and round-trips through [`Flags::to_bits`].

use crate::error::HopLimitTooHigh;

/// `PACKET_FLAGS_HOP_LIMIT_MASK` (`src/mesh/RadioInterface.h:24`).
const HOP_LIMIT_MASK: u8 = 0x07;
/// `PACKET_FLAGS_WANT_ACK_MASK` (`:25`).
const WANT_ACK_MASK: u8 = 0x08;
/// `PACKET_FLAGS_VIA_MQTT_MASK` (`:26`).
const VIA_MQTT_MASK: u8 = 0x10;
/// `PACKET_FLAGS_HOP_START_MASK` (`:27`).
const HOP_START_MASK: u8 = 0xE0;
/// `PACKET_FLAGS_HOP_START_SHIFT` (`:28`).
const HOP_START_SHIFT: u32 = 5;

/// A hop counter, constrained to the 3 bits the flags byte gives it (0..=7).
///
/// The bound is upstream's `HOP_MAX` (`src/mesh/MeshTypes.h:38`), and the type is
/// what enforces it. That is load-bearing rather than tidy: the firmware packs the
/// flags byte as
///
/// ```text
/// flags = p->hop_limit | (want_ack ? 0x08 : 0) | (via_mqtt ? 0x10 : 0)   // :1481
/// ```
///
/// with **no mask on `hop_limit`**, so a `hop_limit` of 8 would set the `want_ack`
/// bit on a packet the sender never asked to be acknowledged. Upstream avoids that
/// with a range check one line earlier (`:1476`, clamping to `HOP_RELIABLE` and
/// logging); here the value cannot be out of range in the first place, so the
/// clamp has nothing to do and [`Flags::to_bits`] needs no defensive masking.
///
/// Deliberately no `Default`. A defaulted hop limit would be `0`, which is not a
/// neutral value — it means "do not relay this beyond the first hop" — and the
/// sane default is upstream's [`HopLimit::RELIABLE`], which a `Default` impl would
/// hide behind a name that does not say so.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct HopLimit(u8);

impl HopLimit {
    /// No further relaying: `0`.
    pub const ZERO: Self = Self(0);

    /// Upstream's `HOP_RELIABLE` (`src/mesh/MeshTypes.h:41`) — the default hop
    /// limit the firmware uses, and what it clamps an over-large one down to.
    pub const RELIABLE: Self = Self(3);

    /// Upstream's `HOP_MAX` (`src/mesh/MeshTypes.h:38`) — the largest value the
    /// 3-bit field can carry.
    pub const MAX: Self = Self(7);

    /// Builds a hop limit, returning `None` above [`HopLimit::MAX`].
    ///
    /// `const`, so callers can define their own named limits. [`TryFrom<u8>`]
    /// wraps this where an error value is wanted instead.
    #[must_use]
    pub const fn new(hops: u8) -> Option<Self> {
        if hops <= Self::MAX.0 {
            Some(Self(hops))
        } else {
            None
        }
    }

    /// Returns the hop count.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Extracts a hop counter from bits that are already masked to 3 bits.
    ///
    /// Private, and the mask is reapplied rather than assumed: this is the one
    /// path that builds the type without a range check, so it does its own
    /// narrowing instead of trusting the caller's shift.
    const fn from_bits(bits: u8) -> Self {
        Self(bits & HOP_LIMIT_MASK)
    }
}

impl TryFrom<u8> for HopLimit {
    type Error = HopLimitTooHigh;

    /// # Errors
    /// [`HopLimitTooHigh`] above [`HopLimit::MAX`] (7) — the flags byte has only
    /// three bits for it.
    fn try_from(hops: u8) -> Result<Self, HopLimitTooHigh> {
        Self::new(hops).ok_or(HopLimitTooHigh { hops })
    }
}

/// The header's flags byte, unpacked.
///
/// Build one for a packet this node originates with [`Flags::originating`], which
/// applies the `hop_start = hop_limit` rule; decode one from the wire with
/// [`Flags::from_bits`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Flags {
    hop_limit: HopLimit,
    hop_start: HopLimit,
    want_ack: bool,
    via_mqtt: bool,
}

impl Flags {
    /// Flags for a packet **this node originates**: `hop_start` is set equal to
    /// `hop_limit`, with `want_ack` and `via_mqtt` off.
    ///
    /// That equality is upstream's, and only for originated packets
    /// (`src/mesh/Router.cpp:364-365`):
    ///
    /// ```text
    /// // If we are the original transmitter, set the hop limit with which we start
    /// if (isFromUs(p))
    ///     p->hop_start = p->hop_limit;
    /// ```
    ///
    /// Relays leave `hop_start` alone, which is what makes
    /// [`hops_travelled`](Flags::hops_travelled) meaningful. Since this crate does
    /// not relay, there is no constructor that sets the two independently — decode
    /// is the only other way to obtain a `Flags`, and it preserves whatever the
    /// sender used.
    #[must_use]
    pub const fn originating(hop_limit: HopLimit) -> Self {
        Self {
            hop_limit,
            hop_start: hop_limit,
            want_ack: false,
            via_mqtt: false,
        }
    }

    /// Requests (or clears) an acknowledgement for this packet.
    ///
    /// # Never set this on a broadcast
    ///
    /// Upstream clears it unconditionally before transmitting
    /// (`src/mesh/Router.cpp:330-332`):
    ///
    /// ```text
    /// // Never set the want_ack flag on broadcast packets sent over the air.
    /// if (isBroadcast(p->to))
    ///     p->want_ack = false;
    /// ```
    ///
    /// so no firmware node emits such a frame, and one is not harmless. Every relay
    /// that hears it runs `fixPriority`, which promotes a `want_ack` packet to
    /// `Priority_RELIABLE` — so the broadcast jumps ahead of ordinary traffic in each
    /// relay's transmit queue, and can evict a lower-priority packet when that queue
    /// is full. A broadcast asking for acknowledgement from everyone who hears it is
    /// not a thing the protocol has.
    ///
    /// This is **not** enforced here. `Flags` does not know the destination — that
    /// lives in [`FrameHeader`](crate::FrameHeader) — and pairing the two is a policy
    /// decision belonging to the layer that decides what to send. `meshtastic-node`
    /// owes this check; the codec only records what it is told.
    #[must_use]
    pub const fn with_want_ack(mut self, want_ack: bool) -> Self {
        self.want_ack = want_ack;
        self
    }

    /// Sets (or clears) the via-MQTT marker.
    ///
    /// A LoRa node has no reason to set this — it marks a packet that reached the
    /// mesh through an MQTT gateway. It exists so a caller that is bridging can
    /// still produce an honest flags byte.
    #[must_use]
    pub const fn with_via_mqtt(mut self, via_mqtt: bool) -> Self {
        self.via_mqtt = via_mqtt;
        self
    }

    /// Unpacks a flags byte. Total: every `u8` is a valid flags byte.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self {
            hop_limit: HopLimit::from_bits(bits),
            hop_start: HopLimit::from_bits((bits & HOP_START_MASK) >> HOP_START_SHIFT),
            want_ack: bits & WANT_ACK_MASK != 0,
            via_mqtt: bits & VIA_MQTT_MASK != 0,
        }
    }

    /// Packs the flags byte.
    ///
    /// No masking of either hop counter, unlike upstream's `:1481-1482` — see
    /// [`HopLimit`] for why the type makes it unnecessary.
    #[must_use]
    pub const fn to_bits(self) -> u8 {
        let want_ack = if self.want_ack { WANT_ACK_MASK } else { 0 };
        let via_mqtt = if self.via_mqtt { VIA_MQTT_MASK } else { 0 };
        self.hop_limit.get() | want_ack | via_mqtt | (self.hop_start.get() << HOP_START_SHIFT)
    }

    /// Remaining hops this packet may travel.
    #[must_use]
    pub const fn hop_limit(self) -> HopLimit {
        self.hop_limit
    }

    /// The hop limit the *originator* started with.
    ///
    /// Zero has a second meaning on receive: it marks a sender predating firmware
    /// 2.3, whose `next_hop` and `relay_node` bytes are not to be trusted. See
    /// [`FrameHeader::decode`](crate::FrameHeader::decode).
    #[must_use]
    pub const fn hop_start(self) -> HopLimit {
        self.hop_start
    }

    /// Whether the sender asked for an acknowledgement.
    #[must_use]
    pub const fn want_ack(self) -> bool {
        self.want_ack
    }

    /// Whether the packet is marked as having arrived via MQTT.
    #[must_use]
    pub const fn via_mqtt(self) -> bool {
        self.via_mqtt
    }

    /// Hops the packet has travelled: `hop_start - hop_limit`.
    ///
    /// Saturating, because nothing stops a sender putting a `hop_start` below its
    /// `hop_limit` on the wire. Such a frame is malformed rather than hostile-only,
    /// and a wrapped hop count would be a worse answer than zero.
    #[must_use]
    pub const fn hops_travelled(self) -> u8 {
        self.hop_start.get().saturating_sub(self.hop_limit.get())
    }
}

// The four masks partition the byte: OR-ing them covers it, and their *sum* equals
// that OR only if no bit is claimed twice. Together those two lines are what makes
// `from_bits` total and `from_bits`/`to_bits` a bijection — if upstream ever spends a
// reserved bit, this fails rather than the new field being silently swallowed by
// whichever accessor already claimed it.
const _: () = assert!((HOP_LIMIT_MASK | WANT_ACK_MASK | VIA_MQTT_MASK | HOP_START_MASK) == 0xFF);
const _: () = assert!(
    HOP_LIMIT_MASK as u16 + WANT_ACK_MASK as u16 + VIA_MQTT_MASK as u16 + HOP_START_MASK as u16
        == 0xFF
);

// Upstream asserts the same relation at the point of use — `assert(HOP_MAX <=
// PACKET_FLAGS_HOP_LIMIT_MASK); // If hopmax changes, carefully check this code`
// (`src/mesh/RadioLibInterface.cpp:676`). Here it is an equality, not `<=`: the
// counter fills its field exactly, which is what lets `to_bits` skip the mask.
const _: () = assert!(HopLimit::MAX.get() == HOP_LIMIT_MASK);
const _: () = assert!(HOP_START_MASK >> HOP_START_SHIFT == HOP_LIMIT_MASK);

#[cfg(test)]
// The literals below are grouped by *field* — `0b101_1_1_010` is hop_start, via_mqtt,
// want_ack, hop_limit — which is the whole point of writing them in binary and is what
// makes a wrong bit visible. Clippy's suggestion (`0b1011_1010`) is a genuine
// false positive here: even nibbles hide exactly the boundaries under test. `expect`
// rather than `allow`, so if these are ever rewritten the stale attribute is reported.
#[expect(
    clippy::unusual_byte_groupings,
    reason = "bit groups are the flags byte's fields, not arbitrary nibbles"
)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_round_trips() {
        // Exhaustive, because it can be: the claim is that all 256 values are legal
        // flags bytes, so sampling would be a strictly weaker statement.
        for bits in 0..=u8::MAX {
            assert_eq!(Flags::from_bits(bits).to_bits(), bits, "bits {bits:#04x}");
        }
    }

    #[test]
    fn fields_land_in_the_documented_bits() {
        let f = Flags::from_bits(0b101_1_1_010);
        assert_eq!(f.hop_limit().get(), 0b010);
        assert!(f.want_ack());
        assert!(f.via_mqtt());
        assert_eq!(f.hop_start().get(), 0b101);
        assert_eq!(f.hops_travelled(), 3);
    }

    #[test]
    fn originating_sets_hop_start_to_hop_limit() {
        let f = Flags::originating(HopLimit::RELIABLE);
        assert_eq!(f.hop_start(), HopLimit::RELIABLE);
        assert_eq!(f.hops_travelled(), 0);
        assert!(!f.want_ack());
        assert!(!f.via_mqtt());
        assert_eq!(f.to_bits(), 0b011_0_0_011);
    }

    #[test]
    fn want_ack_is_bit_three() {
        assert_eq!(
            Flags::originating(HopLimit::ZERO)
                .with_want_ack(true)
                .to_bits(),
            0x08
        );
    }

    #[test]
    fn via_mqtt_is_bit_four() {
        // The builders are the only untested path into these bits otherwise:
        // `every_byte_round_trips` goes through `from_bits`, so a builder that wrote
        // the wrong field would be invisible to it.
        let f = Flags::originating(HopLimit::ZERO).with_via_mqtt(true);
        assert_eq!(f.to_bits(), 0x10);
        assert!(f.via_mqtt());
        assert!(!f.want_ack(), "the builders must not cross-write");

        assert_eq!(f.with_via_mqtt(false).to_bits(), 0x00);
    }

    #[test]
    fn hop_limit_rejects_values_the_field_cannot_hold() {
        assert_eq!(HopLimit::new(7).map(HopLimit::get), Some(7));
        assert_eq!(HopLimit::new(8), None);
        assert_eq!(HopLimit::try_from(8), Err(HopLimitTooHigh { hops: 8 }));
        assert_eq!(HopLimit::try_from(3), Ok(HopLimit::RELIABLE));
    }

    #[test]
    fn hops_travelled_saturates_on_a_malformed_frame() {
        // hop_start = 1, hop_limit = 6: impossible from a well-behaved sender.
        let f = Flags::from_bits(0b001_0_0_110);
        assert_eq!(f.hops_travelled(), 0);
    }
}
