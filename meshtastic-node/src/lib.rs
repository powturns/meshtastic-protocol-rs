//! Meshtastic endpoint state — the node this code is running on.
//!
//! This is the *leaf* layer: packets that originate here and packets that terminate
//! here. Relaying other people's traffic (managed flooding, relayer history, next-hop,
//! rebroadcast) is a separate concern and a separate crate; mesh will depend on node,
//! not the other way round.
//!
//! What exists today:
//!
//! * [`identity`] — who this node is. A Meshtastic 2.8 node's address is a digest of
//!   its public key, so "who am I" and "what is my keypair" are one question, and
//!   answering it is the first thing a node does at boot.
//! * [`channels`] — the eight channel slots, and the 1-byte hash a receiver uses to
//!   narrow which keys are worth trying on an inbound frame.
//! * [`receive`] — the trial-decrypt loop: PKC first behind its gate, then each
//!   hash-matching channel, until something parses as a `Data`.
//!
//! ```
//! # #[cfg(feature = "rng")] {
//! use meshtastic_crypto::SoftwareCrypto;
//! use meshtastic_node::identity::{Boot, Outcome};
//! # use meshtastic_crypto::rand_core::{CryptoRng, TryCryptoRng, TryRng};
//! # struct Trng(u32);
//! # impl TryRng for Trng {
//! #     type Error = core::convert::Infallible;
//! #     fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
//! #         self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
//! #         Ok(self.0)
//! #     }
//! #     fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
//! #         Ok((u64::from(self.try_next_u32()?) << 32) | u64::from(self.try_next_u32()?))
//! #     }
//! #     fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
//! #         for c in dst.chunks_mut(4) {
//! #             let v = self.try_next_u32()?.to_le_bytes();
//! #             let n = c.len();
//! #             c.copy_from_slice(&v[..n]);
//! #         }
//! #         Ok(())
//! #     }
//! # }
//! # impl TryCryptoRng for Trng {}
//! # let mut rng = Trng(1);
//! // First boot of a device with its region set: no stored keys, so one is minted.
//! let outcome = Boot::first()
//!     .region_configured(true)
//!     .establish(&SoftwareCrypto::new(), &mut rng)?;
//!
//! let Outcome::Established(established) = outcome else {
//!     panic!("region is configured, so keygen is not declined");
//! };
//! // The address follows from the key that was just minted.
//! assert_eq!(
//!     established.identity().address(),
//!     established.identity().public_key().node_num()
//! );
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Sans-io
//!
//! Nothing here performs I/O, reads a clock, or reaches for entropy. Time and
//! randomness are injected; the crypto backend is a parameter; persistence is the
//! caller's. This crate decides *what* should happen and reports it — writing config,
//! evicting a stale node entry, and driving a radio all belong to the device layer.
//!
//! # Features
//!
//! All additive, all off by default. `debug` adds `Debug`/`Display`/`Error`, `std`
//! implies it, `defmt` adds `defmt::Format`, and `rng` enables minting a fresh keypair
//! (which needs an injected CSPRNG). Each turns the matching feature on in
//! `meshtastic-crypto`, whose types these contain.
#![no_std]
#![deny(unsafe_code)]
// No `#![warn(missing_docs)]`: `[workspace.lints.rust]` sets it to `deny`, and a
// crate-root attribute *overrides* the level Cargo passes on the command line — so
// restating it as `warn` silently downgrades the workspace policy for this target.
// Say nothing here and the `deny` applies. See the same note in meshtastic-crypto.
//
// CLAUDE.md *Panics*, mechanised: a panic on a microcontroller is a device reset. At
// the crate root rather than in `[workspace.lints]` so it governs the library and its
// inline `#[cfg(test)]` modules without reaching `tests/`, which CLAUDE.md exempts.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable
)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]

pub mod channels;
pub mod identity;
pub mod receive;

/// Re-export of the crypto crate this crate's public API is built against.
///
/// [`identity::Boot::establish`] takes a `meshtastic_crypto::PkcCrypto` and returns
/// types holding its `PrivateKey`/`PublicKey`/`NodeNum`, so crypto's major version is
/// part of this crate's semver. Depend on `meshtastic_node::meshtastic_crypto` rather
/// than declaring it separately: a second copy in the graph would not satisfy the
/// bounds, and the resulting error is opaque.
pub use meshtastic_crypto;
