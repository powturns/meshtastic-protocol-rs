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

/// Derives applied to **every** generated type.
///
/// `defmt::Format` only. `Debug` cannot go here: micropb emits an unconditional
/// `derive(Debug)` on hazzer structs and proto-enum newtypes whatever the config
/// says, and a second derive is a hard error (E0119).
const DEFMT_DERIVE: &str = r#"#[cfg_attr(feature = "defmt", derive(defmt::Format))]"#;

/// Derives applied to messages and oneof enums — the types whose unconditional
/// `Debug` `no_debug_impl` actually removes, so it must be put back behind the
/// feature.
///
/// `test` sits alongside `debug` so this crate's own tests can format the generated
/// types without enabling a feature, matching `meshtastic-crypto`'s convention.
const DEFMT_AND_DEBUG_DERIVES: &str = r#"#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]"#;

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

/// Forwards micropb's diagnostics to cargo, minus the "Disable Debug for …" chorus.
///
/// Turning off `Debug` on a message makes micropb reverse-propagate the change to
/// every message that references it, announcing each one — roughly 250 lines per
/// build, all of them confirming precisely what `no_debug_impl` was asked to do.
///
/// Everything else is forwarded verbatim, which specifically preserves micropb's
/// "unused configuration path" warning. That warning is the invariant proving every
/// configured path still matches a real generated element, so it must never be
/// swallowed: filter by exact prefix rather than muting the callback.
fn filter_warning(args: std::fmt::Arguments) {
    let message = args.to_string();
    if message.starts_with("Disable Debug for ") {
        return;
    }
    println!("cargo::warning={message}");
}

fn main() {
    for proto in PROTOS {
        println!("cargo::rerun-if-changed={proto}");
    }
    println!("cargo::rerun-if-changed=src/protobufs/nanopb.proto");
    println!("cargo::rerun-if-changed={PROTO_DIR}");

    let mut generator = Generator::with_warning_callback(filter_warning);

    // Fixed-capacity storage for all string/bytes/repeated fields (rule 2: no-alloc).
    generator.use_container_heapless();

    // Safety-net default for any variable-length field NOT covered by an
    // `.options` entry (e.g. nanopb FT_POINTER fields, which carry no explicit
    // size). Every field the upstream authors sized is overridden below, so this
    // only applies where upstream itself left the size dynamic.
    //
    // The same root config carries the workspace's derive convention (see the
    // *Derives* section of CLAUDE.md): micropb's own unconditional `Debug` is
    // switched off and replaced with feature-gated `Debug` + `defmt::Format`, so
    // the default firmware build carries neither. Without this the generated
    // module would be the one layer that cannot honour the convention — and, worse,
    // no protocol type would implement `defmt::Format`, closing the only
    // diagnostics path available on target.
    generator.configure(
        ".",
        Config::new()
            .max_len(8)
            .max_bytes(64)
            .no_debug_impl(true)
            .type_attributes(DEFMT_DERIVE),
    );

    // Authoritative per-field capacities parsed from the nanopb `.options` files.
    // Hands back the descriptor set it resolved those against, so codegen reuses
    // the same parse instead of compiling the proto set again.
    let fdset = options::apply(&mut generator, PACKAGE, PROTO_DIR, INCLUDE, PROTOS);

    // Put the feature-gated `Debug` back on precisely the types `no_debug_impl`
    // stripped it from. A more specific path *replaces* the root's
    // `type_attributes` rather than adding to it, so each string is self-contained.
    //
    // Order matters: a message's attributes propagate to the types nested within
    // it, so the hazzers and nested enums are reset afterwards.
    let derives = options::derive_paths(&fdset, PACKAGE);
    for path in &derives.debuggable {
        generator.configure(
            path.as_str(),
            Config::new().type_attributes(DEFMT_AND_DEBUG_DERIVES),
        );
    }
    for path in &derives.plain {
        generator.configure(path.as_str(), Config::new().type_attributes(DEFMT_DERIVE));
    }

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
