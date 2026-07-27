//! The generated types' derive surface, and a `Data` round trip.
//!
//! `Debug` is deliberately feature-gated (see `build.rs`), which is easy to break
//! silently: micropb re-derives `Debug` unconditionally on hazzer structs and
//! proto-enum newtypes, so the gating has to be applied to messages and oneofs
//! only. These tests pin the outcome from the outside.
//!
//! These tests see `Debug` because a self dev-dependency enables the `debug`
//! feature for the dev graph. The `test` cfg in the gate does *not* help here: the
//! generated code is `include!`d into the library, which an integration test links
//! as an ordinary dependency compiled without `cfg(test)`.
//!
//! The complementary check — that the default build carries *no* `Debug` — cannot
//! be written from inside the crate; it is covered by building the feature matrix,
//! since a stray unconditional derive collides (E0119) with the gated one.

use meshtastic_proto::meshtastic_::{ChannelSettings_, Data, MeshPacket, MeshPacket_, PortNum};
use micropb::{MessageDecode, MessageEncode, PbDecoder, PbEncoder};

/// Every message, oneof, hazzer and enum newtype must format under the test cfg.
/// Exercising all four kinds is the point: they take three different code paths in
/// `build.rs`, and a regression in any one of them shows up here as a compile error.
#[test]
fn all_generated_type_kinds_implement_debug_under_test_cfg() {
    // Message.
    assert!(!format!("{:?}", MeshPacket::default()).is_empty());
    // Proto-enum newtype (micropb derives Debug unconditionally on these).
    assert!(!format!("{:?}", PortNum::default()).is_empty());
    // Hazzer presence bitfield. `ChannelSettings` has one because its
    // `module_settings` field is a singular message; `MeshPacket` does not, since
    // its only message fields sit inside a oneof.
    assert!(!format!("{:?}", ChannelSettings_::_Hazzer::default()).is_empty());
    // Oneof enum.
    let oneof = MeshPacket_::PayloadVariant::Decoded(Data::default());
    assert!(!format!("{oneof:?}").is_empty());
}

/// `Debug` output must be non-empty and actually mention field content — the
/// workspace convention requires a derived `Debug` never render as nothing.
#[test]
fn debug_output_is_informative() {
    let data = Data {
        portnum: PortNum(1),
        payload: heapless::Vec::from_slice(b"hi").expect("2 bytes fits 233"),
        ..Default::default()
    };

    let rendered = format!("{data:?}");
    assert!(
        rendered.contains("Data"),
        "should name the type: {rendered}"
    );
    assert!(
        rendered.contains("104"),
        "should show payload bytes: {rendered}"
    );
}

/// A round trip over the type the wire layer will actually use. Guards the
/// nanopb-derived capacities as well as the codec: if an `.options` mapping
/// regressed and `payload` shrank, a 233-byte payload would stop fitting.
#[test]
fn data_round_trips_at_full_payload_capacity() {
    let payload = [0xA5u8; 233];

    let original = Data {
        portnum: PortNum(1),
        payload: heapless::Vec::from_slice(&payload).expect("233 is the declared capacity"),
        want_response: true,
        ..Default::default()
    };

    const CAP: usize = 512;
    let mut buf = [0u8; CAP];
    // `PbWrite for &mut [u8]` consumes the slice as it writes, so the writer's
    // remaining length is what is *left*, not what was produced.
    let written = {
        let mut enc = PbEncoder::new(buf.as_mut_slice());
        original
            .encode(&mut enc)
            .expect("encode into a 512-byte buffer");
        CAP - enc.as_writer().len()
    };
    assert!(written > 233, "payload plus framing must exceed 233 bytes");

    let mut decoded = Data::default();
    let mut dec = PbDecoder::new(&buf[..written]);
    decoded
        .decode(&mut dec, written)
        .expect("decode what we just encoded");

    assert_eq!(decoded.r#portnum.0, 1);
    assert_eq!(decoded.r#payload.as_slice(), payload.as_slice());
    assert!(decoded.r#want_response);
}

/// The wire size of an empty `Data` is zero: proto3 omits default-valued fields.
/// Cheap regression guard on the encoder being wired up at all.
#[test]
fn empty_data_encodes_to_nothing() {
    const CAP: usize = 16;
    let mut buf = [0u8; CAP];
    let mut enc = PbEncoder::new(buf.as_mut_slice());
    Data::default().encode(&mut enc).expect("encode empty");
    assert_eq!(CAP - enc.as_writer().len(), 0);
}
