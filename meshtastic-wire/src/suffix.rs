//! The one-byte node references the header carries in `next_hop` and `relay_node`.

use core::num::NonZeroU8;

use meshtastic_crypto::NodeNum;

/// The last byte of a [`NodeNum`], as carried in the header's `next_hop` and
/// `relay_node` fields.
///
/// # Why this is a type and not a `u8`
///
/// Zero is not a node reference: `NO_RELAY_NODE` and `NO_NEXT_HOP_PREFERENCE` are
/// both `0` (`src/mesh/MeshTypes.h:44,46`). Upstream keeps that reserved by never
/// producing a zero suffix (`src/mesh/NodeDB.h:305`):
///
/// ```text
/// // @return last byte of a NodeNum, 0xFF if it ended at 0x00
/// uint8_t getLastByteOfNodeNum(NodeNum num) { return (uint8_t)((num & 0xFF) ? (num & 0xFF) : 0xFF); }
/// ```
///
/// so a node numbered `0x1234_5600` advertises `0xFF`, **not** `0x00`. `NodeDB.cpp:3625`
/// states the invariant that depends on it: "getLastByteOfNodeNum() never yields 0, so
/// nothing can legitimately match".
///
/// Writing that fixup as a plain `(num & 0xFF) as u8` is a 1-in-256 interop bug —
/// every node whose number ends in `0x00` would claim "no relay preference" on every
/// packet it sent, and neighbours would never learn a route back to it. It is
/// invisible in testing unless such a node number is used, and two nodes that both
/// had it would agree with each other. Wrapping [`NonZeroU8`] moves the guarantee into
/// the type, which is also why `Option<NodeSuffix>` costs one byte and encodes the
/// absent case as the reserved `0` for free.
///
/// See `docs/firmware-behaviour.md` claim 5, where this was recorded as a *correction*
/// to a claim that had survived on a single reading.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NodeSuffix(NonZeroU8);

impl NodeSuffix {
    /// The suffix a node advertises for itself — upstream's `getLastByteOfNodeNum`.
    ///
    /// Total, and no `unwrap` in sight: the `0x00` case maps to
    /// [`NonZeroU8::MAX`] (`0xFF`), which *is* the firmware's fixup rather than a
    /// stand-in for it.
    #[must_use]
    pub const fn of(node: NodeNum) -> Self {
        match NonZeroU8::new(node.0.to_le_bytes()[0]) {
            Some(suffix) => Self(suffix),
            None => Self(NonZeroU8::MAX),
        }
    }

    /// Reads a suffix off the wire: `None` for the reserved `0`.
    #[must_use]
    pub const fn from_wire(byte: u8) -> Option<Self> {
        match NonZeroU8::new(byte) {
            Some(suffix) => Some(Self(suffix)),
            None => None,
        }
    }

    /// The byte value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0.get()
    }

    /// Encodes an optional suffix, `None` becoming the reserved `0`.
    pub(crate) const fn to_wire(this: Option<Self>) -> u8 {
        match this {
            Some(suffix) => suffix.0.get(),
            None => 0,
        }
    }
}

impl From<NodeNum> for NodeSuffix {
    fn from(node: NodeNum) -> Self {
        Self::of(node)
    }
}

// The niche is the point: an absent suffix must cost nothing, because the header holds
// two of them. If this ever fires, `NodeSuffix` has grown a field and the header got
// bigger for no protocol reason.
const _: () = assert!(size_of::<Option<NodeSuffix>>() == 1);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_low_byte() {
        assert_eq!(NodeSuffix::of(NodeNum(0x1234_5678)).get(), 0x78);
        assert_eq!(NodeSuffix::of(NodeNum(0x0000_00A5)).get(), 0xA5);
    }

    #[test]
    fn a_zero_low_byte_becomes_ff() {
        // The 1-in-256 case, and the whole reason this type exists. `& 0xFF` would
        // give 0 here, which means "no relay" on the wire.
        assert_eq!(NodeSuffix::of(NodeNum(0x1234_5600)).get(), 0xFF);
        assert_eq!(NodeSuffix::of(NodeNum(0)).get(), 0xFF);
    }

    #[test]
    fn never_yields_zero_for_any_node_number() {
        // Exhaustive over every distinct low byte, which is every case that can
        // differ — the upper 24 bits are not read.
        for low in 0..=u8::MAX {
            let node = NodeNum(0xDEAD_BE00 | u32::from(low));
            assert_ne!(NodeSuffix::of(node).get(), 0, "low byte {low:#04x}");
        }
    }

    #[test]
    fn zero_is_the_absent_suffix_on_the_wire() {
        assert_eq!(NodeSuffix::from_wire(0), None);
        assert_eq!(NodeSuffix::from_wire(0xFF).map(NodeSuffix::get), Some(0xFF));
        assert_eq!(NodeSuffix::to_wire(None), 0);
        assert_eq!(NodeSuffix::to_wire(NodeSuffix::from_wire(0x42)), 0x42);
    }

    #[test]
    fn wire_bytes_round_trip() {
        for byte in 0..=u8::MAX {
            assert_eq!(NodeSuffix::to_wire(NodeSuffix::from_wire(byte)), byte);
        }
    }
}
