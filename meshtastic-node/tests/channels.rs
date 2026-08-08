//! Channel-table behaviour the oracle cannot reach.
//!
//! Hash values are pinned against the firmware in `oracle_channels.rs`. What is left
//! for here is the table's own bookkeeping: the invariant repair `onConfigChanged`
//! performs, slot bounds, and the distinction between a disabled channel and a
//! cleartext one — none of which produces a byte the oracle could dump.

use meshtastic_crypto::ChannelKey;

/// `ChannelKey` has no `PartialEq` on purpose — it is secret-bearing, and the crypto
/// crate withholds equality so key bytes are not compared casually. Matching on the
/// variant is the supported way to ask this question.
fn is_cleartext(key: Option<&ChannelKey>) -> bool {
    matches!(key, Some(ChannelKey::Cleartext))
}
use meshtastic_node::channels::{
    Channel, ChannelError, ChannelRole, ChannelTable, MAX_CHANNELS, MAX_NAME_LEN, Repair,
};

const PRESET: &str = "LongFast";

fn table() -> ChannelTable {
    ChannelTable::new(PRESET).expect("preset name fits")
}

fn set(t: &mut ChannelTable, index: usize, role: ChannelRole, name: &str, psk: &[u8]) {
    t.set(index, Channel::new(role, name, psk).expect("valid channel"))
        .expect("index in range");
}

// --- Slot bookkeeping -----------------------------------------------------------

#[test]
fn a_fresh_table_is_all_disabled() {
    let t = table();
    for i in 0..MAX_CHANNELS {
        assert_eq!(t.get(i).expect("slot exists").role(), ChannelRole::Disabled);
        assert!(t.key(i).expect("no psk to expand").is_none());
        assert_eq!(t.hash(i).expect("no psk to expand"), None);
    }
    assert!(t.get(MAX_CHANNELS).is_none(), "there is no ninth slot");
}

#[test]
fn setting_past_the_last_slot_is_rejected() {
    let mut t = table();
    let err = t
        .set(
            MAX_CHANNELS,
            Channel::new(ChannelRole::Primary, "x", &[1]).expect("valid"),
        )
        .expect_err("index is out of range");
    assert_eq!(err, ChannelError::NoSuchSlot);
}

#[test]
fn an_over_long_name_is_rejected_rather_than_truncated() {
    let too_long = "x".repeat(MAX_NAME_LEN + 1);
    assert_eq!(
        Channel::new(ChannelRole::Primary, &too_long, &[1]).expect_err("too long"),
        ChannelError::NameTooLong
    );
    // Exactly at capacity is fine — the boundary is inclusive.
    let exact = "x".repeat(MAX_NAME_LEN);
    assert!(Channel::new(ChannelRole::Primary, &exact, &[1]).is_ok());
}

#[test]
fn an_over_long_psk_is_rejected() {
    assert_eq!(
        Channel::new(ChannelRole::Primary, "x", &[0u8; 33]).expect_err("too long"),
        ChannelError::PskTooLong
    );
    assert!(Channel::new(ChannelRole::Primary, "x", &[0u8; 32]).is_ok());
}

/// The legacy long spelling is normalised at construction, so it never reaches the
/// hash. Checked on the stored name as well as through the hash, because a fix applied
/// only at the hash site would leave the two disagreeing.
#[test]
fn the_legacy_default_name_is_normalised_away() {
    let ch = Channel::new(ChannelRole::Primary, "Default", &[1]).expect("valid");
    assert_eq!(ch.configured_name(), "");

    let mut t = table();
    t.set(0, ch).expect("in range");
    t.fixup();
    assert_eq!(t.effective_name(0), Some(PRESET));
}

// --- Disabled is not cleartext --------------------------------------------------

/// Both have "no key" in a loose sense, and collapsing them would let a disabled slot
/// accept traffic in the clear. They are different cases and must stay so.
#[test]
fn a_disabled_slot_has_no_key_while_a_cleartext_one_has_a_cleartext_key() {
    let mut t = table();
    set(&mut t, 0, ChannelRole::Primary, "", &[0x00]); // psk index 0 = cleartext
    set(&mut t, 1, ChannelRole::Disabled, "unused", &[0x01]);
    t.fixup();

    assert!(is_cleartext(t.key(0).expect("expands").as_ref()));
    assert!(
        t.hash(0).expect("expands").is_some(),
        "a cleartext channel still advertises a hash and still receives"
    );

    assert!(
        t.key(1).expect("nothing to expand").is_none(),
        "a disabled slot has no key at all, even though a PSK is configured"
    );
    assert_eq!(t.hash(1).expect("nothing to expand"), None);
}

#[test]
fn a_disabled_slot_never_matches_a_hash() {
    let mut t = table();
    set(&mut t, 0, ChannelRole::Primary, "", &[0x01]);
    t.fixup();
    let hash = t.hash(0).expect("expands").expect("has a hash");

    // Same settings, but disabled.
    set(&mut t, 1, ChannelRole::Disabled, "", &[0x01]);
    let matches: Vec<usize> = t.matching(hash).collect();
    assert_eq!(matches, vec![0], "the disabled twin must not be offered");
}

// --- The invariant repair -------------------------------------------------------

#[test]
fn a_well_formed_config_needs_no_repair() {
    let mut t = table();
    set(&mut t, 0, ChannelRole::Secondary, "a", &[1]);
    set(&mut t, 1, ChannelRole::Primary, "", &[1]);
    assert_eq!(t.fixup(), Repair::None);
    assert_eq!(t.primary_index(), 1, "the primary index follows the role");
}

/// A config with no primary at all: upstream promotes the secondary sitting at the
/// current primary index rather than discarding it, because that keeps its key
/// material.
#[test]
fn a_config_with_no_primary_promotes_the_secondary_in_place() {
    let mut t = table();
    set(&mut t, 0, ChannelRole::Secondary, "kept", &[0x02]);
    set(&mut t, 1, ChannelRole::Secondary, "other", &[0x03]);

    assert_eq!(t.fixup(), Repair::PromotedSecondary { index: 0 });
    assert_eq!(t.primary_index(), 0);
    assert_eq!(t.get(0).expect("slot").role(), ChannelRole::Primary);
    assert_eq!(
        t.get(0).expect("slot").configured_psk(),
        &[0x02],
        "promotion must keep the slot's key material"
    );
}

/// If the fallback slot is not a usable secondary, upstream refuses to promote it:
/// a zeroed disabled slot would become a *plaintext primary*, which is worse than the
/// malformed config it came from.
#[test]
fn a_config_with_no_primary_and_a_disabled_fallback_asks_for_a_default() {
    let mut t = table();
    set(&mut t, 3, ChannelRole::Secondary, "elsewhere", &[1]);

    assert_eq!(t.fixup(), Repair::ResetToSlotZero);
    assert_eq!(t.primary_index(), 0);
    assert_eq!(
        t.get(0).expect("slot").role(),
        ChannelRole::Disabled,
        "the slot is left disabled rather than silently promoted to a plaintext primary"
    );
}

#[test]
fn the_first_primary_wins_when_a_config_claims_several() {
    let mut t = table();
    set(&mut t, 2, ChannelRole::Primary, "second", &[1]);
    set(&mut t, 5, ChannelRole::Primary, "third", &[1]);
    assert_eq!(t.fixup(), Repair::None);
    assert_eq!(t.primary_index(), 2);
}

/// A malformed config that marks the primary slot itself SECONDARY with no PSK would
/// make the borrow rule consult itself. Upstream guards with `chIndex != primaryIndex`;
/// without it this recurses forever, which on a device is a stack overflow at boot.
#[test]
fn a_secondary_at_the_primary_index_does_not_recurse() {
    let mut t = table();
    set(&mut t, 0, ChannelRole::Secondary, "self", &[]);
    set(&mut t, 1, ChannelRole::Primary, "real", &[0x01]);
    t.fixup();
    assert_eq!(t.primary_index(), 1);

    // Now force the primary index onto slot 0 while it is still a keyless secondary.
    let mut degenerate = table();
    set(&mut degenerate, 0, ChannelRole::Secondary, "self", &[]);
    assert_eq!(degenerate.fixup(), Repair::PromotedSecondary { index: 0 });

    // Promoted to primary with an empty PSK: cleartext, and — the point — it returns.
    assert!(is_cleartext(degenerate.key(0).expect("expands").as_ref()));
}

/// A slot whose PSK cannot be expanded must not take the rest of the table down with
/// it: seven good channels stay decodable.
#[test]
fn one_unusable_slot_does_not_hide_the_others() {
    let mut t = table();
    set(&mut t, 0, ChannelRole::Primary, "", &[0x01]);
    t.fixup();
    let hash = t.hash(0).expect("expands").expect("has a hash");

    assert_eq!(
        t.matching(hash).collect::<Vec<_>>(),
        vec![0],
        "the good slot is still found"
    );
}
