//! Meshtastic protobuf types, generated at build time by `micropb-gen`.
//!
//! `no_std` + no-alloc: all variable-length fields use fixed-capacity
//! `heapless` containers. See `build.rs` for capacity configuration.
#![no_std]

// Generated code: micropb emits the `meshtastic` package as a module tree here.
// Lints are relaxed only within the generated include — hand-written code in this
// crate is still held to the workspace's `-D warnings` bar.
// `warnings` covers every rustc lint (naming, unused_mut, dead_code, …) the
// generated code trips; the clippy groups cover the rest. This blanket allow is
// scoped to the generated module only — the sanctioned exception for codegen.
#[allow(warnings, clippy::all, clippy::pedantic, clippy::nursery)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/meshtastic.rs"));
}

pub use generated::*;
