# CLAUDE.md

Guidance for working in this repository — a **Rust library workspace**
(`meshtastic-proto`, edition 2024) targeting microcontrollers.

## Baseline: the `rust-skills` skill

General Rust idiom — ownership, error handling, API design, traits, naming,
pattern matching, documentation, testing, linting, anti-patterns — lives in the
**`rust-skills`** skill (265 rules, `own-` / `err-` / `api-` / … prefixes).
Invoke `/rust-skills` when writing or reviewing Rust here and treat it as the
default. This file records only what that skill does not cover or what this
project overrides; **where the two disagree, this file wins.**

`rust-skills` assumes a `std`, heap-allocating, tokio-flavoured host crate. This
workspace is embedded-first `no_std` + no-alloc, so a specific set of its rules
is narrowed or does not apply — see *Overrides* below.

## Project architecture: Meshtastic → pure Rust

This workspace ports parts of [Meshtastic](https://meshtastic.org) (a LoRa mesh
protocol, originally C++/nanopb) to pure Rust. It follows the
[lora-rs](https://github.com/lora-rs/lora-rs) model: small, layered crates that
each do one thing and compose a-la-carte.

**Guiding constraints**

1. **Embedded-first.** Primary targets are microcontrollers (ESP32 / nRF52 /
   RP2040 class). Design for those constraints first; host/desktop is secondary.
2. **`no_std` + no-alloc by default.** Every crate must build and function with
   no standard library and no allocator. A crate *may* offer an additive `std`
   (and/or `alloc`) feature that provides a more ergonomic API — but enabling it
   must never change protocol semantics, only add conveniences. `default = []`.
3. **Layered, a-la-carte crates.** Mirror lora-rs
   (`lorawan-encoding` → `mac`/`lorawan-device` → `lora-phy`). Lower layers never
   depend on higher ones; a user can take just the codec without the router, or
   the router without a specific transport.
4. **Sans-io where practicable; drivers via traits at the top.** Core crates
   (codec, framing, router, modules) are pure sans-io: they transform bytes and
   state, perform no I/O, and start no timers. Only the top-most device/transport
   crate does I/O, via `embedded-hal` / `embedded-io` traits (à la lora-phy's
   `RadioKind` / `InterfaceVariant`). It may reuse lora-rs for the radio itself.

**Layering**

| Layer | Crate | Posture |
|---|---|---|
| Protobuf types + codec | `meshtastic-proto` | sans-io |
| Packet cryptography (AES-CTR channel, X25519 + AES-256-CCM PKC) | `meshtastic-crypto` | sans-io |
| Wire framing (16-byte header codec, flags, channel hash) | `meshtastic-wire` | sans-io |
| **Endpoint state machine** (send/receive for packets that terminate here) | `meshtastic-node` | sans-io state machine |
| Mesh relaying (managed flooding, relayer history, next-hop, rebroadcast) | `meshtastic-mesh` | sans-io state machine |
| Device / transport (radio, PhoneAPI over serial/BLE) | `meshtastic-device` | driver via traits, async optional |

**`meshtastic-node` vs `meshtastic-mesh` (decided 2026-07-27).** These are layers, not
alternatives: **mesh depends on node.** Node is the *endpoint* — packets that terminate
here. It owns the state nothing else does: `LocalNode`, the channel table (8 slots), the
channel-hash resolution and trial-decrypt loop, the application-supplied `PeerKey` port,
a small delivery-dedup cache, and the send/receive state machines in `specs/send.allium`
and `specs/receive.allium`. Mesh is *relaying* — other people's packets — and is out of
MVP scope. Upstream splits the same way (`Router` holds `perhapsEncode`/`perhapsDecode`;
`FloodingRouter : Router` adds dedup-filtering and rebroadcast).

Two consequences that are easy to get wrong:

- **Dedup lives in both, as different structures.** A leaf needs it — managed flooding
  means it hears one broadcast from N relays, and without `(from, id)` suppression the
  application gets N copies. But node's record is `(from, id, rx_time)` ≈ 12 B × ~32
  ≈ 384 B, while the firmware's `PacketRecord` is 20 B × 240 ≈ 4.8 KB because it also
  carries `next_hop` and `relayed_by[3]` — relay bookkeeping a leaf never reads. Same
  predicate, different payload, 12× the RAM. Do not make the leaf pay for the router's.
- **Split crates on state ownership, not subject matter.** Stateless tables move later
  at near-zero cost; state-ownership boundaries do not. So `meshtastic-radio`
  (preset→(SF,BW,CR), slot time, airtime, channel utilisation) is **deferred**: node
  takes slot timing and contention-window parameters as *injected inputs* and holds no
  modem-preset tables. Extract that crate when a caller actually needs the tables.

`meshtastic-modules` is **deleted from the plan** — PortNum dispatch must never become a
union enum over payload types (`TAKPacketV2` alone is 5,856 bytes, and held across an
embassy `.await` that is permanent task-arena RAM).

**Sans-io discipline (consequences of rule 4)**

- **Inject time and randomness; never call them.** A sans-io core cannot read a
  clock or a global RNG. Pass `now` (an instant/tick) and `rng: &mut impl
  rand_core::RngCore` into methods that need them (managed-flooding backoff,
  dedup-cache TTL). The core emits *actions* ("transmit frame X at/after T"); the
  device layer executes them.
- **Keep async out of the core.** Core crates are synchronous and pure so they
  serve embassy, RTIC, blocking, and host callers equally. Async lives only in
  the device layer, and only as a thin adapter over the sync core.

**No-alloc collections**

- Variable-length protocol fields (repeated fields, strings, node lists, packet
  queues) use fixed-capacity `heapless::Vec<_, N>` / `heapless::String<N>`, with
  `N` derived from Meshtastic protocol maxima (e.g. the ≤256-byte LoRa frame).
  Choosing capacities is a design decision — document the source of each bound.

**Protobuf codegen: `micropb` (decided).** `meshtastic-proto` uses
[`micropb`](https://github.com/YuhanLiin/micropb) — the only pure-Rust codegen
that is `no_std` + no-alloc (rule 2) *and* fits a full node that both encodes and
decodes. `buffa` was rejected: it is `no_std` but **mandates `alloc`**
(`pub extern crate alloc;` is unconditional; generated code uses `alloc::Vec` /
`String` / `bytes`), violating rule 2. `femtopb` was rejected: proto3-only (the
proto set is mixed proto2/proto3) and its borrowed/lazy views make constructing
outbound packets awkward.

Consequences for this crate:

- Generated types use `heapless` / `arrayvec` containers, never `alloc`.
- **Per-field capacities are driven from Meshtastic's nanopb `.options` files**
  (`mesh.options`, `admin.options`, …), which are the authoritative source for
  each `N` — do not invent bounds. This is implemented: `build.rs` +
  `options.rs` parse the `.options` (and scan the `.proto` set to resolve
  nanopb's name-only wildcards and nested-message paths) and translate each entry
  into a `micropb-gen` config (`max_size`→`max_bytes`, `max_count`→`max_len`,
  `int_size`→`int_size`; repeated-field element options go on the `.elem` path).
  A clean build with **zero** micropb "unused configuration path" warnings is the
  invariant that proves every mapping still matches a real field — keep it at
  zero when the protos update. Only fields upstream left dynamic fall back to the
  conservative default in `build.rs`.
- Codegen runs via `micropb-gen` in `build.rs` and needs **no `protoc`** — and
  must stay that way. `protox` (already required to resolve nanopb's name-only
  wildcards) parses the `.proto` set in pure Rust, and the resulting
  `FileDescriptorSet` is re-encoded with `prost` and handed to
  `micropb-gen::Generator::compile_fdset_file`. Do not reintroduce
  `compile_protos`, which shells out to `protoc`. Note that `protox` returns every
  transitive import while `protoc -o` does not, so the descriptor set is filtered
  back to just the listed protos before codegen — without that, micropb generates
  types for `descriptor.proto` itself, which cannot compile (`DescriptorProto` is
  recursive and `heapless::Vec` cannot box it).
- The proto set uses `oneof` heavily and **no `map` fields** — no map-container
  configuration is needed. Every file is **proto3** (26 of them); there is no
  proto2 in the set, so explicit field presence always means the `optional`
  keyword (`proto3_optional`).
- **The generated types honour the *Derives* convention below**, which takes real
  work because micropb fights it. `no_debug_impl` strips `Debug` from messages and
  oneof enums only; it is hardcoded on hazzer bitfields and proto-enum newtypes, so
  those keep an unconditional `Debug` and must **not** receive a second derive —
  that is an E0119 error, not a warning. `build.rs` therefore applies
  `defmt::Format` at the root and adds gated `Debug` per message/oneof path,
  resetting hazzers and nested enums afterwards (a message's `type_attributes`
  propagate to the types nested inside it). Predicting which messages get a hazzer
  mirrors a decision internal to micropb; both failure directions are build
  failures, so the guess is checked rather than trusted — too eager gives an
  "unused configuration path" warning, too narrow gives E0119 under
  `--features debug`.
- **`build.rs` filters micropb's warnings** through `Generator::with_warning_callback`
  to drop the ~250-line "Disable Debug for …" reverse-propagation chorus. Filter by
  exact prefix and never mute the callback: the "unused configuration path" warning
  travels the same channel and is the invariant above.
- micropb makes no panic-free guarantee, so the *Panics* rules below apply with
  full force to any hand-written code around the generated module.

## Non-negotiables

Before considering any change done, it must pass:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
```

plus a bare-metal build per target family (`thumbv7em-none-eabihf`,
`thumbv6m-none-eabi`, `riscv32imc-unknown-none-elf`) on default *and* feature
builds. `.github/workflows/ci.yml` runs all of it, including an MSRV job; the
workflow and this list mirror each other on purpose, so change both together.
`allium check specs/` is **not** in CI (the CLI is unpublished) and remains
hand-run — a green CI run does not mean the specs were checked.

- **Never** silence a lint with a blanket `#[allow(...)]` to make the build
  pass. Fix the underlying issue. A narrowly-scoped `#[allow]` with a comment
  explaining *why* is acceptable only when the lint is a genuine false positive.
  The one standing exception is the generated-protobuf module in
  `meshtastic-proto/src/lib.rs`. Note its lints must be named individually:
  `[workspace.lints]` sets `missing_docs`/`unreachable_pub` to **deny**, and the
  `warnings` group only contains lints still at warn level, so `allow(warnings)`
  does not reach a denied lint.
- **Lint levels live in `[workspace.lints]`, never in `RUSTFLAGS`.** `RUSTFLAGS`
  reaches dependencies, so `-D warnings` there fails the build over warnings in
  crates we do not own. The no-panic policy is the deliberate exception: it sits in
  each crate root, because a crate-root attribute governs the library and its inline
  `#[cfg(test)]` modules without reaching `tests/`, `examples/` or `build.rs` —
  exactly the boundary *Panics* draws.
- **Never** leave `cargo fmt` output uncommitted — formatting is not optional.
- **The default build is `no_std` *and* no-alloc.** Library code uses `core::`
  only; it must not import `std::`, and must not require an allocator (no
  `alloc::`, `Vec`, `String`, `Box`, `bytes`, `hashbrown`) on the default path.
  Allocation and `std` conveniences live behind additive `alloc` / `std`
  features. Any new dependency must be verified `no_std` + no-alloc before it
  enters default deps.
- A green host `cargo test` does not prove the shipping path builds — the
  default-feature build is what goes on the device, so keep it compiling.

## Overrides of `rust-skills`

| `rust-skills` rules | This project |
|---|---|
| `mem-smallvec`, `mem-thinvec`, `mem-boxed-slice`, `mem-box-large-variant`, `mem-compact-string`, `mem-arena-allocator`, `mem-with-capacity`, `mem-zero-copy` (`Bytes`) | All assume a heap. Use `heapless::Vec`/`String` (or `arrayvec`) with a documented capacity — `mem-arrayvec` is the applicable rule. A large enum variant can't be boxed away: shrink it or hold it out of line. |
| `coll-map-choice`, `coll-seq-choice`, `coll-set-membership`, `coll-binaryheap`, `perf-ahash` | `std` collections are unavailable. Use the `heapless` equivalents (`IndexMap`/`FnvIndexMap`, `Deque`, `BinaryHeap`, `IndexSet`), sized at compile time. |
| `own-arc-shared`, `own-rc-single-thread`, `own-mutex-interior`, `own-rwlock-readers` | No `alloc`, no `std::sync` in core crates. Thread `&mut` state through the sans-io API; `Cell`/`RefCell` only where interior mutability is genuinely needed. |
| every `async-*` rule, `test-tokio-async`, `async-tokio-fs` | Tokio-specific. Core crates are synchronous (see *Sans-io discipline*). Async exists only in `meshtastic-device`, over `embedded-hal-async` / `embedded-io-async`, and stays executor-agnostic (embassy, RTIC). |
| `conc-rayon-par-iter`, `conc-scoped-threads`, `conc-thread-local` | No threads on target — N/A. `conc-atomic-ordering` still applies to any atomic used. |
| `obs-tracing-over-log`, `obs-instrument-spans`, `obs-levels-filter`, `obs-library-facade` | `tracing` is not no-alloc. Use `defmt` on target; a `log`/`tracing` bridge may exist behind the `std` feature. `obs-no-sensitive-data` (never emit channel PSKs or private keys) applies with full force. |
| `err-anyhow-app`, `err-context-chain` | `anyhow` never enters library code (binaries, examples, tests only). Library errors are `thiserror` enums with `#[from]` / `#[source]` (`err-thiserror-lib`, `err-source-chain`). |
| `err-no-unwrap-prod`, `err-expect-bugs-only`, `anti-unwrap-abuse`, `anti-panic-expected` | Tightened — see *Panics*. |
| `api-common-traits` | Extended and gated — see *Derives*. |
| `api-serde-optional`, every `serde-*` rule | No serde in this workspace; the wire format is micropb-generated protobuf. Applies only to host-only tooling that genuinely needs it. |
| `perf-io-buffering`, anything over `std::io::Read`/`Write` | Use the `embedded-io` traits instead; `std::io` adapters live behind the `std` feature. |
| `opt-target-cpu`, `opt-pgo-profile`, `opt-simd-portable`, the skill's recommended `[profile.release]` | Tuned for a native host binary. Firmware cross-compiles favour size (`opt-level = "z"`/`"s"`), and profile/`panic` settings belong to the downstream firmware binary, not to these libraries. |
| `unsafe-*`, `unsafe-miri-ci` | The crate root keeps `#![deny(unsafe_code)]`, so there is no `unsafe` to annotate or Miri-check, and none may be added to appease the borrow checker. If a genuine need ever arises (FFI), the `unsafe-*` rules apply in full. |
| `name-crate-no-rs` | The *repo* is `meshtastic-protocol-rs`; the crates are not (`meshtastic-proto`, `meshtastic-wire`, …). Keep new crate names un-suffixed. |

Everything else — `proj-feature-additive`, `proj-msrv-declare`, the `lint-*`,
`doc-*`, `test-*`, `name-*`, `type-*`, `pat-*`, `num-*` categories — applies as
written.

## Panics

Tightens `err-no-unwrap-prod` / `err-expect-bugs-only`: on a microcontroller a
panic is a device reset, so the bar is absolute rather than advisory.

- **No `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, or
  `unreachable!` in library/production code paths.** They are permitted in
  tests, examples, and `build.rs`.
- The one exception: `.expect("message")` documenting an invariant the type
  system genuinely cannot express. The message must state the invariant, not
  describe the error (e.g. `.expect("header length validated above")`).
- Reserve panics for programmer bugs (broken invariants), never for bad input
  or I/O.

## No-alloc API shape

Narrows the `api-*` and `own-slice-over-vec` rules for a no-alloc default:

- **Return without allocating.** The default output path serializes into a
  **caller-provided `&mut [u8]`** (returning the written length) or into a
  fixed-capacity `heapless::Vec` / `heapless::String`. Owned `String` /
  `Vec<u8>` returns are permitted **only** on the `alloc`/`std` feature path,
  never in the default API.
- Byte/stream I/O uses the `embedded-io` / `embedded-hal` traits (and their
  `-async` variants) in signatures.
- Keep struct fields private and expose behavior through methods — the
  micropb-generated types are the unavoidable exception (they emit public
  fields).

## Derives

Extends `api-common-traits` with feature gating the skill doesn't cover:

- Derive `Debug` on every public type, gated behind the `std` feature (its
  output must never be empty). Don't unconditionally derive `Debug` to keep binary
  size down on embedded targets.
- Also derive `defmt::Format` behind the `defmt` feature:
  `#[cfg_attr(feature = "defmt", derive(defmt::Format))]`.
- Otherwise derive `Clone`, `Copy`, `PartialEq`, `Eq`, `Hash`, `PartialOrd`,
  `Ord`, `Default` wherever the semantics hold.

## Prefer established crates over custom code

Before hand-rolling anything non-trivial — a parser, encoder/decoder, state
machine, data structure, checksum, or especially **cryptography** — check the
ecosystem first. A well-maintained crate is almost always more correct, better
tested, and better documented than a bespoke implementation, and it is less code
for us to own. Reimplementing a solved problem is the exception, not the default;
when you do it, say why in a comment or the PR.

**Vet a candidate before adding it.** A crate is only "high quality" for this
project if it clears these bars — verify, don't assume (as we did when `buffa`
turned out to mandate an allocator):

- **Satisfies the core constraints.** For anything linked into the library it
  must be `no_std` **and** work without an allocator on the default path (rule 2).
  A crate that needs `std`/`alloc` may still be used, but only behind the
  additive `std`/`alloc` features — never in the default build. Check this in the
  crate's `Cargo.toml`/source, not just its blurb.
- **Actively maintained**, with real adoption (downloads, reverse-deps) and a
  responsive issue tracker.
- **Permissively licensed** (MIT / Apache-2.0 / BSD-3-Clause). These crates ship
  under **GPL-3.0-only**, and that direction is what matters: a GPL work may link
  permissive code, not the reverse. So a copyleft dependency (GPL/AGPL/LGPL) needs a
  deliberate decision, not a default yes, and anything more restrictive than GPL-3.0
  cannot be linked at all.
- **Lean, quality dependency tree** — avoid pulling a large transitive graph
  (and duplicate versions) into a firmware binary. Prefer crates that are
  themselves `no_std`/no-alloc friendly.
- **Documented and tested**, with a stable-enough API.

**Build scripts and host-only tooling are exempt from the embedded constraints.**
Code that runs at build time or only under the `std` feature (codegen, test
utilities, host tools) may freely use `std` crates — e.g. `build.rs` uses
`protox` to parse `.proto` files into descriptors rather than hand-rolling a
proto parser. The `no_std`/no-alloc bar applies to what ships in the firmware,
not to what generates it.

Prefer the standard library (`core`/`alloc`) first, then a vetted crate, and
only then a custom implementation — kept minimal, isolated, and well-tested.

## The parity oracle — verify against upstream, don't infer

`oracle/` executes the **real Meshtastic firmware code** on the host and dumps
reference values; the Rust side reproduces each case through our API and asserts byte
equality. Two generators, two committed fixtures, two consumers:
`generate.cpp` → `meshtastic-crypto/tests/oracle_parity.rs` (cryptographic values), and
`layout.cpp` → `meshtastic-wire/tests/oracle_layout.rs` (the 16-byte header's shape and
the constants around it). Each fixture carries the firmware commit in its header, so
`cargo test` needs no C++ toolchain. Regenerate both with
`MESHTASTIC_FIRMWARE=... oracle/run.sh`; against an unchanged firmware that must
reproduce them byte-identically.

**Prefer this over reading the source, and never prefer a summary to either.** Two
concrete lessons already paid for:

- The `expand_psk` "deviation from the firmware" documented in this repo for months was
  **fabricated** — `Channels::getKey` zero-fills and rounds the length up exactly as we
  do. It came from a second-hand summary that nobody checked against `Channels.cpp`.
- The facts the oracle pins hardest (PKC nonce at byte 4; `Ctr32BE` counter; the
  header's field offsets and endianness) are ones where a wrong implementation is
  *self-consistent*: two nodes running the bug would interoperate with each other and
  with no real hardware. Round-trip tests are blind to that class of error by
  construction, and so is a hand-written byte vector — it is written from the same
  reading as the code, so it can catch a typo but never a misreading. That is why
  parity fixtures are not optional once a layout is involved.

Rules for extending it:

- Emit values by **calling firmware functions**, never by reimplementing their logic in
  the harness. A value the harness computed could agree with our port and disagree with
  the firmware — the exact failure the oracle exists to catch. Reach protected members
  with a subclass, not a copy.
- Read upstream constants **out of upstream** (`run.sh` extracts the pinned Crypto
  commit from `variants/*/*.ini`; `layout.cpp` emits `sizeof`/`offsetof`/`#define`
  values by including the firmware's headers), for the same reason. Where a value
  cannot be *called* for, having the compiler answer from upstream's own declaration is
  the next best thing — and is still not the same as transcribing it.
- Assert against **behaviour, not private constants**, on the Rust side. `oracle_layout.rs`
  checks that upstream's `PACKET_FLAGS_*` masks decode to our corresponding accessors
  and to nothing else; comparing two copies of a literal would pass whatever either
  meant.
- Scaffolding in `oracle/stubs` and `oracle/glue.cpp` may only stand in for the
  *environment*. Anything that could influence an emitted value must either be real or
  abort — `glue.cpp`'s RNG calls `abort()` rather than returning fake bytes.

**Behaviour the oracle cannot dump** — routing, dedup, backoff, channel resolution: rules
of layers we have not built, with no value to compare — is recorded in
[`docs/firmware-behaviour.md`](docs/firmware-behaviour.md), pinned to a firmware commit
with `file:line` citations. Same discipline, weaker evidence: cite the source, quote the
code, and re-read it rather than trusting the note. That pass corrected two claims that had
survived on a single reading, including `relay_node = own & 0xFF` — the firmware maps a zero
low byte to `0xFF`, because `0` means "no relay". A third was corrected later: the frame
budget was cited to `signedDataFits` (`Router.cpp:749`), which is the XEdDSA *signing*
gate, not either transmit gate (`:825` channel, `:869` direct) — a citation that lands on
matching arithmetic reads as correct, so re-check the function, not just the line.

Anything in that file that later becomes a byte layout should graduate into the oracle
rather than stay prose. Claim 11 (the frame-budget roots) has done so, taking the header
layout with it.

## Protocol testing

On top of the `test-*` rules: for a protocol library, favor **round-trip**
(encode → decode → assert-equal) tests, and cover the protocol edge cases —
empty input, malformed frames, truncated headers, and boundary lengths
(exactly-full `heapless` capacity, the ≤256-byte LoRa frame).
