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
//!
//! # Re-exports
//!
//! [`micropb`] and [`heapless`] are re-exported because they are unavoidably part of
//! this crate's public API: the generated messages implement micropb's encode/decode
//! traits and expose `heapless::Vec` / `heapless::String` fields directly. A caller
//! who depends on a semver-incompatible version of either ends up with types that
//! look identical and refuse to unify — the two-versions-of-one-crate error, and an
//! especially confusing instance of it because the field types are structurally the
//! same. Reach both through these re-exports and that cannot happen.
#![no_std]
#![deny(unsafe_code)]
// The no-panic policy (see meshtastic-crypto's crate root for why this lives at the
// crate root and not in `[workspace.lints]`) governs this crate's hand-written code.
// It does not extend into the generated module below, which carries a blanket allow:
// micropb makes no panic-free guarantee, so that code is checked by reading it.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub use heapless;
pub use micropb;

// Generated code: micropb emits the `meshtastic` package as a module tree here.
// Lints are relaxed only within the generated include — hand-written code in this
// crate is still held to the workspace's `-D warnings` bar.
// `warnings` covers every rustc lint (naming, unused_mut, dead_code, …) the
// generated code trips; the clippy groups cover the rest. This blanket allow is
// scoped to the generated module only — the sanctioned exception for codegen.
//
// `missing_docs` and `unreachable_pub` must be listed *by name* even though
// `warnings` looks like it should cover them. `[workspace.lints]` sets both to `deny`,
// and the `warnings` group only contains lints currently at warn level — so once a
// lint is denied, `allow(warnings)` no longer reaches it. Naming them keeps the
// exemption where it belongs (generated code, ~1,900 undocumented public items from
// upstream `.proto` comments we do not control) while hand-written code stays denied
// under a plain `cargo build`, not just under the clippy gate.
#[allow(
    warnings,
    missing_docs,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    clippy::nursery
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/meshtastic.rs"));
}

pub use generated::*;
