//! Generates the Meshtastic protobuf types from the upstream `.proto` set using
//! `micropb-gen`, targeting `no_std` + no-alloc (heapless) containers.
//!
//! Field capacities (string/bytes lengths, repeated counts, integer widths) are
//! driven from Meshtastic's upstream nanopb `.options` files rather than guessed:
//! those files are the authoritative source for every fixed capacity. This build
//! script parses them and translates each entry into a `micropb-gen` field
//! configuration. See [`options`] for the mapping rules.
//!
//! **No `protoc` is required.** The `.proto` set is parsed by [`protox`], a
//! pure-Rust protobuf compiler, and the resulting descriptor set is handed to
//! `micropb-gen` directly. `options` needs that same descriptor set to resolve
//! nanopb's name-only wildcards, so this also parses the proto set exactly once.

use micropb_gen::{Config, Generator};

mod options;

/// Proto package shared by every Meshtastic `.proto` file.
const PACKAGE: &str = "meshtastic";
/// Directory holding the `.proto` and `.options` files.
const PROTO_DIR: &str = "src/protobufs/meshtastic";
/// Include root — `import "meshtastic/…"` and `import "nanopb.proto"` resolve
/// against this.
const INCLUDE: &str = "src/protobufs";

/// Upstream Meshtastic proto files (all `package meshtastic;`, proto3).
const PROTOS: &[&str] = &[
    "src/protobufs/meshtastic/admin.proto",
    "src/protobufs/meshtastic/apponly.proto",
    "src/protobufs/meshtastic/atak.proto",
    "src/protobufs/meshtastic/cannedmessages.proto",
    "src/protobufs/meshtastic/channel.proto",
    "src/protobufs/meshtastic/clientonly.proto",
    "src/protobufs/meshtastic/config.proto",
    "src/protobufs/meshtastic/connection_status.proto",
    "src/protobufs/meshtastic/device_ui.proto",
    "src/protobufs/meshtastic/deviceonly.proto",
    "src/protobufs/meshtastic/interdevice.proto",
    "src/protobufs/meshtastic/localonly.proto",
    "src/protobufs/meshtastic/mesh.proto",
    "src/protobufs/meshtastic/module_config.proto",
    "src/protobufs/meshtastic/mqtt.proto",
    "src/protobufs/meshtastic/paxcount.proto",
    "src/protobufs/meshtastic/portnums.proto",
    "src/protobufs/meshtastic/powermon.proto",
    "src/protobufs/meshtastic/remote_hardware.proto",
    "src/protobufs/meshtastic/rtttl.proto",
    "src/protobufs/meshtastic/storeforward.proto",
    "src/protobufs/meshtastic/telemetry.proto",
    "src/protobufs/meshtastic/xmodem.proto",
];

fn main() {
    for proto in PROTOS {
        println!("cargo::rerun-if-changed={proto}");
    }
    println!("cargo::rerun-if-changed=src/protobufs/nanopb.proto");
    println!("cargo::rerun-if-changed={PROTO_DIR}");

    let mut generator = Generator::new();

    // Fixed-capacity storage for all string/bytes/repeated fields (rule 2: no-alloc).
    generator.use_container_heapless();

    // Safety-net default for any variable-length field NOT covered by an
    // `.options` entry (e.g. nanopb FT_POINTER fields, which carry no explicit
    // size). Every field the upstream authors sized is overridden below, so this
    // only applies where upstream itself left the size dynamic.
    generator.configure(".", Config::new().max_len(8).max_bytes(64));

    // Authoritative per-field capacities parsed from the nanopb `.options` files.
    // Hands back the descriptor set it resolved those against, so codegen reuses
    // the same parse instead of compiling the proto set again.
    let fdset = options::apply(&mut generator, PACKAGE, PROTO_DIR, INCLUDE, PROTOS);

    let out = std::env::var("OUT_DIR").expect("OUT_DIR set by cargo");

    // micropb-gen consumes a *serialized* descriptor set, so round-trip the
    // in-memory one through OUT_DIR rather than shelling out to protoc.
    let fdset_path = format!("{out}/meshtastic.fdset");
    std::fs::write(&fdset_path, prost::Message::encode_to_vec(&fdset))
        .expect("write descriptor set to OUT_DIR");

    generator
        .compile_fdset_file(&fdset_path, format!("{out}/meshtastic.rs"))
        .expect("micropb-gen: codegen from descriptor set failed");
}
