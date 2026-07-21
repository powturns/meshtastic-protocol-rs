//! Generates the Meshtastic protobuf types from the upstream `.proto` set using
//! `micropb-gen`, targeting `no_std` + no-alloc (heapless) containers.
//!
//! Field capacities (string/bytes lengths, repeated counts, integer widths) are
//! driven from Meshtastic's upstream nanopb `.options` files rather than guessed:
//! those files are the authoritative source for every fixed capacity. This build
//! script parses them and translates each entry into a `micropb-gen` field
//! configuration. See [`options`] for the mapping rules.
//!
//! Requires `protoc` on the build host.

use micropb_gen::{Config, Generator};

mod options;

/// Proto package shared by every Meshtastic `.proto` file.
const PACKAGE: &str = "meshtastic";
/// Directory holding the `.proto` and `.options` files.
const PROTO_DIR: &str = "src/protobufs/meshtastic";
/// protoc/protox include root — `import "meshtastic/…"` resolves against this.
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
    options::apply(&mut generator, PACKAGE, PROTO_DIR, INCLUDE, PROTOS);

    // `import "nanopb.proto"` must resolve; the whole tree lives under protobufs/.
    generator.add_protoc_arg(format!("-I{INCLUDE}"));

    let out = std::env::var("OUT_DIR").expect("OUT_DIR set by cargo");
    generator
        .compile_protos(PROTOS, format!("{out}/meshtastic.rs"))
        .expect("micropb-gen: protobuf compilation failed");
}
