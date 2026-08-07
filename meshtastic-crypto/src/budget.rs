//! The LoRa frame budget: one derivation chain, two roots, firmware-cited.
//!
//! Four different payload bounds appear across this workspace and its upstream
//! inputs, and they are *not* four opinions about one number — they are four
//! different quantities that were easy to confuse while each lived somewhere else.
//! This module owns the two that are genuinely ours to derive, and records what the
//! other two are so the confusion does not come back.
//!
//! # The chain
//!
//! Everything here follows from two upstream constants and nothing else:
//!
//! | Constant | Value | Upstream |
//! |---|---|---|
//! | [`LORA_MAX_PAYLOAD`] | 255 | `MAX_LORA_PAYLOAD_LEN`, `src/mesh/RadioInterface.h:20` |
//! | [`HEADER_LEN`] | 16 | `MESHTASTIC_HEADER_LENGTH`, `src/mesh/RadioInterface.h:21` |
//! | [`PKC_OVERHEAD`] | 12 | `MESHTASTIC_PKC_OVERHEAD`, `src/mesh/RadioInterface.h:22` |
//!
//! [`MAX_ENCRYPTED_PAYLOAD`] (239) and [`MAX_PKC_PLAINTEXT`] (227) are computed from
//! those by subtraction, never written as literals. Change a root and the derived
//! values follow; the `const` assertions at the bottom of this file are tripwires on
//! the results, not a second definition of them.
//!
//! Note that [`PKC_OVERHEAD`] is upstream's own constant, not our arithmetic over the
//! tag and nonce sizes. It happens to equal `8 + 4`, but citing the `#define` means a
//! firmware change to either component cannot silently disagree with us.
//!
//! # 239 is the live limit; the "251" comment is stale
//!
//! `MeshPacket.encrypted`'s entry in upstream's `mesh.options` carries the comment
//! *"the actual limit (because of header bytes) on the size of encrypted payloads is
//! 251 bytes, but I use 256 here"*. **251 is wrong.** The firmware's own transmit gate,
//! in `perhapsEncode`, is
//!
//! ```text
//! if (numbytes + MESHTASTIC_HEADER_LENGTH > MAX_LORA_PAYLOAD_LEN)   // Router.cpp:825
//!     return meshtastic_Routing_Error_TOO_LARGE;
//! ```
//!
//! which is `<= 239`, and `255 - 16` is 239 by inspection. The direct-message path has
//! its own, tighter gate twelve bytes further in — `numbytes + MESHTASTIC_HEADER_LENGTH
//! + MESHTASTIC_PKC_OVERHEAD > MAX_LORA_PAYLOAD_LEN` (`Router.cpp:869`) — which is
//! where [`MAX_PKC_PLAINTEXT`] is actually enforced. `numbytes` is the output of
//! `pb_encode_to_bytes`, so both apply to the whole encoded `Data`.
//!
//! Do not cite `signedDataFits` (`Router.cpp:749`) for either. It asks a different
//! question — would this body *still* fit with a 64-byte XEdDSA signature attached,
//! deciding whether to sign a broadcast — and reaches the same arithmetic for the
//! channel case by coincidence rather than by being the transmit check. An earlier
//! version of this module cited it as "the live gate"; the numbers were right and the
//! attribution was not.
//!
//! The comment is not
//! load-bearing — the 256 next to it is a *buffer capacity*, not a limit — so nothing
//! upstream is broken by it. It is recorded here because a reader reconciling these
//! numbers meets it and has to decide which to believe, and the answer is the code.
//!
//! # The two protobuf capacities are a different kind of thing
//!
//! `meshtastic-proto`'s generated types carry two more numbers, both fixed by
//! upstream's nanopb `.options` and therefore not ours to choose (see CLAUDE.md:
//! per-field capacities are driven from the `.options`, we do not invent bounds):
//!
//! * **`Data.payload max_size:233`** (`mesh.options:24`) — the innermost `bytes`
//!   field. Smaller than 239 because `Data`'s *own* protobuf framing (portnum,
//!   `want_response`, `dest`, `request_id`, the signature field…) has to fit in the
//!   same 239 bytes alongside it. Upstream's comment says exactly this: "ONLY the
//!   bytes that are sent inside of the Data protobuf (excluding protobuf overhead)".
//!   So 233 is a container capacity, and 239 is the frame budget the encoded whole
//!   must satisfy — which is why the firmware sizes the real encoder against 239
//!   (`Router.cpp:825`) rather than trusting 233. In practice a *full* 233-byte
//!   payload can never be sent: the cheapest legal framing around it is 7 bytes and
//!   only 6 are available. `meshtastic-wire`'s `body` module asserts that.
//! * **`MeshPacket.encrypted max_size:256`** (`mesh.options:44`) — an
//!   over-provisioned buffer, larger than 239 rather than smaller. Upstream's stated
//!   reason is padding "to encryption block size (16 bytes per block)", which no
//!   longer applies: AES-CTR is a keystream XOR and AES-CCM uses a detached tag, so
//!   both Meshtastic schemes are length-preserving and neither pads. The capacity is
//!   harmless and we honour it, but it is not a bound on anything.
//!
//! Neither number belongs in this chain. A payload that satisfies 233 can still
//! violate 239 once `Data` is encoded around it, and that is the check a sender owes.
//!
//! # Why this module stays here
//!
//! The frame budget is a *wire* concern: it is a function of the header size, and
//! [`MAX_ENCRYPTED_PAYLOAD`] is not a crypto quantity at all. This module used to say
//! it should move to `meshtastic-wire` once that crate landed. That crate now exists,
//! and the move is **not** the right call — the dependency runs the other way.
//!
//! `meshtastic-crypto` reads its own numbers: `direct.rs` is written against
//! [`PKC_OVERHEAD`] to size and bounds-check the PKC path. Crypto is the lower layer,
//! so it cannot import them from wire, and a crate cannot learn its own ciphertext
//! overhead from a crate above it. The alternatives are worse: duplicating the chain
//! recreates exactly the drift this module removed, and a third crate holding five
//! integers is the "invent a crate for a stateless table" trade CLAUDE.md warns off.
//!
//! So the chain stays where its lowest consumer is, and `meshtastic-wire` re-exports
//! [`HEADER_LEN`], [`LORA_MAX_PAYLOAD`] and [`MAX_ENCRYPTED_PAYLOAD`] at its own root
//! for callers sizing a buffer. Wire's header codec is written against `HEADER_LEN`
//! from here, so there is still exactly one definition.

/// LoRa physical-layer maximum payload, in bytes.
///
/// Upstream `MAX_LORA_PAYLOAD_LEN` (`src/mesh/RadioInterface.h:20`), whose comment
/// gives the provenance: "max length of 255 per Semtech's datasheets on SX12xx". A
/// root of the chain — not derived from anything here.
pub const LORA_MAX_PAYLOAD: usize = 255;

/// The Meshtastic wire header, in bytes.
///
/// Upstream `MESHTASTIC_HEADER_LENGTH` (`src/mesh/RadioInterface.h:21`). Accounts for
/// `to` (4), `from` (4), `id` (4), `flags`, `channel`, `next_hop`, `relay_node`. A
/// root of the chain.
pub const HEADER_LEN: usize = 16;

/// Byte overhead added by PKC (direct-message) encryption.
///
/// Upstream `MESHTASTIC_PKC_OVERHEAD` (`src/mesh/RadioInterface.h:22`). Equals an
/// 8-byte AES-CCM authentication tag plus a 4-byte little-endian extra-nonce,
/// appended after the ciphertext — but it is taken from the `#define` rather than
/// added up here, so a firmware change to either part cannot pass unnoticed.
pub const PKC_OVERHEAD: usize = 12;

/// Maximum encrypted payload that fits one LoRa frame, in bytes.
///
/// Derived: [`LORA_MAX_PAYLOAD`] − [`HEADER_LEN`] = 239. This is the bound the
/// firmware enforces on a channel message, against the output of the real protobuf
/// encoder rather than any field capacity
/// (`numbytes + MESHTASTIC_HEADER_LENGTH > MAX_LORA_PAYLOAD_LEN` ⇒ `TOO_LARGE`,
/// `src/mesh/Router.cpp:825`). `meshtastic-wire`'s `body::Scheme` is where that check
/// lives on this side.
pub const MAX_ENCRYPTED_PAYLOAD: usize = LORA_MAX_PAYLOAD - HEADER_LEN;

/// Maximum channel-message plaintext that fits one LoRa frame, in bytes.
///
/// Equal to [`MAX_ENCRYPTED_PAYLOAD`], because channel encryption is AES-CTR — a
/// keystream XOR, so it is length-preserving and the plaintext bound *is* the
/// ciphertext bound. Named separately because that equality is a property of the
/// cipher rather than a coincidence, and it would stop holding if a padded mode were
/// ever introduced.
pub const MAX_CHANNEL_PLAINTEXT: usize = MAX_ENCRYPTED_PAYLOAD;

/// Maximum direct-message (PKC) plaintext that fits one LoRa frame, in bytes.
///
/// Derived: [`MAX_ENCRYPTED_PAYLOAD`] − [`PKC_OVERHEAD`] = 227. Enforced upstream by
/// the direct path's own gate, which is separate from and tighter than the channel one
/// (`numbytes + MESHTASTIC_HEADER_LENGTH + MESHTASTIC_PKC_OVERHEAD >
/// MAX_LORA_PAYLOAD_LEN` ⇒ `TOO_LARGE`, `src/mesh/Router.cpp:869`).
pub const MAX_PKC_PLAINTEXT: usize = MAX_ENCRYPTED_PAYLOAD - PKC_OVERHEAD;

/// `Data.payload max_size` from upstream's `mesh.options:24`.
///
/// Private and not exported — `meshtastic-proto` owns this capacity, and re-exporting
/// it from here would recreate exactly the duplication this module removes. It is
/// named so the relation below can be asserted rather than only described in prose.
const DATA_PAYLOAD_MAX_SIZE: usize = 233;

/// `MeshPacket.encrypted max_size` from upstream's `mesh.options:44`. Private, for
/// the same reason as [`DATA_PAYLOAD_MAX_SIZE`].
const MESHPACKET_ENCRYPTED_MAX_SIZE: usize = 256;

// Everything this module claims is a relation between compile-time constants, so all
// of it is checked at compile time rather than in a test. That is deliberate: a
// `#[test]` would only run on the host, and these bounds matter most on the
// bare-metal builds, where a `const` assertion still fails the build.
//
// None of these is a second definition — every derived value above is computed. They
// exist so that editing a *root* cannot quietly move a number the protocol depends
// on. If one fires, re-read the cited firmware constant before touching the expected
// value.
const _: () = assert!(MAX_ENCRYPTED_PAYLOAD == 239);
const _: () = assert!(MAX_CHANNEL_PLAINTEXT == 239);
const _: () = assert!(MAX_PKC_PLAINTEXT == 227);

// The PKC overhead is taken from upstream's `#define`, so this pins it against the
// tag and nonce sizes it is documented to cover, and against leaving a usable
// payload.
const _: () = assert!(PKC_OVERHEAD == 8 + 4);
const _: () = assert!(MAX_PKC_PLAINTEXT + PKC_OVERHEAD == MAX_ENCRYPTED_PAYLOAD);

// The stale "251" in upstream's `mesh.options` comment is not what the chain derives.
// If someone ever "corrects" a root to make 251 come out, this fails rather than the
// protocol quietly changing.
const _: () = assert!(MAX_ENCRYPTED_PAYLOAD != 251);

// The two protobuf capacities sit on *opposite sides* of the frame budget, which is
// the confusion this module exists to end: 233 is smaller (it excludes `Data`'s own
// protobuf framing) and 256 is larger (an over-provisioned buffer). Getting either
// direction backwards is what made them look like rival answers to one question.
const _: () = assert!(DATA_PAYLOAD_MAX_SIZE < MAX_ENCRYPTED_PAYLOAD);
const _: () = assert!(MESHPACKET_ENCRYPTED_MAX_SIZE > MAX_ENCRYPTED_PAYLOAD);
const _: () = assert!(MAX_ENCRYPTED_PAYLOAD - DATA_PAYLOAD_MAX_SIZE == 6);
