//! The channel table, against the firmware's own `Channels`.
//!
//! `tests/fixtures/oracle_channels.txt` is produced by `oracle/channels.cpp`, which
//! links the real `Channels.cpp` and `DisplayFormatters.cpp`: every `hash` row comes
//! from installing a channel, calling `Channels::fixupChannel`, and reading
//! `Channels::getHash`. Nothing in the harness reimplements `generateHash`, which
//! matters because that function resolves *both* of its operands through rules a
//! reimplementation would have to reproduce exactly.
//!
//! What this pins that nothing else could:
//!
//! * **An empty channel name hashes as the preset's display name.** The default
//!   channel folds `"LongFast"`, not `""`. Nothing in the wire format hints at that,
//!   and a port that folded the literal empty string would produce a self-consistent
//!   mesh that no real device can hear.
//! * **`"Default"` normalises to empty.** A config written by an old firmware must
//!   land on the same hash as one written by a new one.
//! * **The fold runs over the *expanded* key**, including zero padding and the
//!   one-byte-PSK index expansion.
//! * **A secondary with no PSK borrows the primary's key**, so its hash depends on a
//!   slot other than itself.

use meshtastic_crypto::ChannelHash;
use meshtastic_node::channels::{Channel, ChannelRole, ChannelTable, MAX_CHANNELS, MAX_NAME_LEN};

const FIXTURE: &str = include_str!("fixtures/oracle_channels.txt");

fn rows(kind: &str) -> Vec<Vec<&'static str>> {
    FIXTURE
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f.first() == Some(&kind))
        .collect()
}

fn fixture_const(name: &str) -> i64 {
    rows("const")
        .into_iter()
        .find(|f| f[1] == name)
        .unwrap_or_else(|| panic!("fixture has no const {name}"))[2]
        .parse()
        .expect("const is a number")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// The name the fixture's hash rows were generated under: `config.lora` was left at
/// the stock preset, so an empty channel name resolves to this.
const DEFAULT_NAME: &str = "LongFast";

#[test]
fn table_shape_matches_upstream() {
    assert_eq!(
        MAX_CHANNELS as i64,
        fixture_const("max_num_channels"),
        "slot count diverges from upstream's MAX_NUM_CHANNELS"
    );
    // Upstream's capacity counts the NUL terminator its C strings need; ours is a
    // `heapless::String`, which does not, hence the off-by-one being asserted rather
    // than assumed equal.
    assert_eq!(
        MAX_NAME_LEN as i64 + 1,
        fixture_const("channel_name_capacity"),
        "name capacity diverges from the ChannelSettings.name field"
    );
    assert_eq!(fixture_const("psk_capacity"), 32);
}

/// Our role discriminants are the protobuf's, so a config decoded elsewhere and a
/// config decoded here agree on what a slot is for.
#[test]
fn role_discriminants_match_upstream() {
    assert_eq!(ChannelRole::Disabled as i64, fixture_const("role_disabled"));
    assert_eq!(ChannelRole::Primary as i64, fixture_const("role_primary"));
    assert_eq!(
        ChannelRole::Secondary as i64,
        fixture_const("role_secondary")
    );
}

fn role_from_fixture(v: &str) -> ChannelRole {
    match v {
        "0" => ChannelRole::Disabled,
        "1" => ChannelRole::Primary,
        "2" => ChannelRole::Secondary,
        other => panic!("unknown role {other}"),
    }
}

/// Every `hash` row, rebuilt through this crate's table.
///
/// The rows are replayed in fixture order into the same slots the emitter used,
/// because two of them depend on what a *different* slot holds: the borrow case reads
/// the primary, and the emitter installed one first. Replaying in order is what makes
/// that dependency real here too rather than accidentally absent.
#[test]
fn channel_hashes_match_firmware() {
    let mut table = ChannelTable::new(DEFAULT_NAME).expect("default name fits");
    let cases = rows("hash");
    assert!(!cases.is_empty(), "fixture has no hash cases");

    for f in &cases {
        let [_, label, name, psk, role, index, expected] = f.as_slice() else {
            panic!("malformed hash row: {f:?}");
        };
        let index: usize = index.parse().expect("index is a number");
        let expected: i32 = expected.parse().expect("hash is a number");

        table
            .set(
                index,
                Channel::new(role_from_fixture(role), name, &unhex(psk))
                    .unwrap_or_else(|e| panic!("case {label}: {e:?}")),
            )
            .expect("index is within the table");
        table.fixup();

        let got = table
            .hash(index)
            .unwrap_or_else(|e| panic!("case {label}: {e:?}"));

        if expected < 0 {
            // Upstream reports -1 for a slot with no usable key — not a byte a header
            // could ever match. Ours is `None`, which is the same claim in a type that
            // cannot be confused with the hash 0xFF.
            assert_eq!(got, None, "case {label}: expected no hash");
        } else {
            assert_eq!(
                got,
                Some(ChannelHash(
                    u8::try_from(expected).expect("a hash is one byte")
                )),
                "case {label}: channel hash diverges from the firmware"
            );
        }
    }
}

/// The two cases that carry the most weight, stated on their own so a failure names
/// the rule rather than a row label.
#[test]
fn the_default_channel_folds_its_preset_name_not_the_empty_string() {
    let expected = rows("hash")
        .into_iter()
        .find(|f| f[1] == "default_primary")
        .expect("fixture has the default channel")[6]
        .parse::<u8>()
        .expect("hash is a byte");

    let mut table = ChannelTable::new(DEFAULT_NAME).expect("fits");
    table
        .set(
            0,
            Channel::new(ChannelRole::Primary, "", &[0x01]).expect("valid"),
        )
        .expect("in range");
    table.fixup();

    assert_eq!(table.hash(0).expect("expands"), Some(ChannelHash(expected)));
    assert_eq!(table.effective_name(0), Some(DEFAULT_NAME));

    // And the fold of the literal empty string would be a different byte, so the
    // substitution is doing real work rather than being a no-op that happens to pass.
    let mut folded_empty = ChannelTable::new("").expect("fits");
    folded_empty
        .set(
            0,
            Channel::new(ChannelRole::Primary, "", &[0x01]).expect("valid"),
        )
        .expect("in range");
    folded_empty.fixup();
    assert_ne!(
        folded_empty.hash(0).expect("expands"),
        Some(ChannelHash(expected)),
        "if these agreed, the preset-name substitution would be untested"
    );
}

#[test]
fn a_secondary_without_a_psk_borrows_the_primarys_key() {
    let expected = rows("hash")
        .into_iter()
        .find(|f| f[1] == "secondary_borrows_primary")
        .expect("fixture has the borrow case")[6]
        .parse::<u8>()
        .expect("hash is a byte");

    let mut table = ChannelTable::new(DEFAULT_NAME).expect("fits");
    table
        .set(
            0,
            Channel::new(ChannelRole::Primary, "", &[0x01]).expect("valid"),
        )
        .expect("in range");
    table
        .set(
            1,
            Channel::new(ChannelRole::Secondary, "borrowed", &[]).expect("valid"),
        )
        .expect("in range");
    table.fixup();

    assert_eq!(table.hash(1).expect("expands"), Some(ChannelHash(expected)));

    // The borrow is what distinguishes it: the same name on the *primary* slot with an
    // empty PSK is cleartext, and hashes differently.
    let cleartext = rows("hash")
        .into_iter()
        .find(|f| f[1] == "primary_empty_psk_is_cleartext")
        .expect("fixture has the cleartext case")[6]
        .parse::<u8>()
        .expect("hash is a byte");
    assert_ne!(
        expected, cleartext,
        "the corpus must distinguish borrowing from cleartext"
    );
}

/// The preset display names, so a caller has a checked source for what to inject.
///
/// This crate holds no preset table by design, but the *strings* still have to be
/// right somewhere, and a caller getting one wrong moves every default-channel hash on
/// that preset. Asserting the stock one here keeps at least the common case honest.
#[test]
fn the_stock_preset_name_is_what_the_default_channel_assumes() {
    let long_fast = rows("preset")
        .into_iter()
        .find(|f| f[1] == "0")
        .expect("fixture has preset 0")[2];
    assert_eq!(
        long_fast, DEFAULT_NAME,
        "preset 0's display name changed upstream; every default-channel hash moves"
    );
}

/// A one-byte hash over eight slots collides, and the corpus contains a real collision
/// — so `matching` must yield both, not the first.
#[test]
fn matching_yields_every_colliding_slot() {
    let mut table = ChannelTable::new(DEFAULT_NAME).expect("fits");
    // From the fixture: `cleartext_primary` and `psk_index_3` both hash to 10.
    table
        .set(
            0,
            Channel::new(ChannelRole::Primary, "", &[0x00]).expect("valid"),
        )
        .expect("in range");
    table
        .set(
            1,
            Channel::new(ChannelRole::Secondary, "", &[0x03]).expect("valid"),
        )
        .expect("in range");
    table.fixup();

    let hash = table.hash(0).expect("expands").expect("has a hash");
    assert_eq!(
        table.hash(1).expect("expands"),
        Some(hash),
        "the corpus's collision must still be a collision here"
    );

    let matches: Vec<usize> = table.matching(hash).collect();
    assert_eq!(
        matches,
        vec![0, 1],
        "both colliding slots must be offered, in slot order"
    );
}
