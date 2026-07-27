//! Meshtastic protobuf types, generated at build time by `micropb-gen`.
//!
//! `no_std` + no-alloc: all variable-length fields use fixed-capacity
//! `heapless` containers. See `build.rs` for capacity configuration.
//!
//! # Features
//!
//! All additive; the default build enables none of them.
//!
//! * `debug` — derive [`core::fmt::Debug`] on messages and oneof enums. Off by
//!   default because it is a *use-site* cost rather than a link cost: an unused
//!   impl is dead-code-eliminated, but formatting one `MeshPacket` pulls in
//!   `core::fmt` plus every field's formatter. Measured on
//!   `thumbv7em-none-eabihf` (`opt-level = "z"`, fat LTO), a single `{:?}` moved a
//!   binary from 10,212 to 29,143 bytes — +177%. Keeping it opt-in means a
//!   firmware author chooses when to pay that.
//! * `defmt` — derive `defmt::Format` on the generated types, for logging on
//!   target where `core::fmt` is unaffordable.
//! * `std` — implies `debug`. Reserved for future host-only conveniences.
//!
//! Hazzer presence bitfields and proto-enum newtypes carry `Debug`
//! unconditionally: micropb hardcodes those derives, and their formatting cost is
//! trivial (a one-byte bitfield and an `i32`).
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
