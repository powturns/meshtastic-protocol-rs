# CLAUDE.md

Guidance for working in this repository. This is a **Rust library workspace**
(`meshtastic-proto`, edition 2024). The rules below exist to keep all generated
code idiomatic — Rust that reads like Rust, not C/C++/Java transliterated into
Rust syntax. Follow them unless a rule directly conflicts with a specific,
stated requirement.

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

**Proposed layering**

| Layer | Crate | Posture |
|---|---|---|
| Protobuf types + codec | `meshtastic-proto` | sans-io |
| Wire framing + crypto (raw header, AES-CTR / PKC) | `meshtastic-wire` | sans-io |
| Mesh router (managed flooding, dedup cache, next-hop, backoff) | `meshtastic-mesh` | sans-io state machine |
| App modules (PortNum dispatch: text, position, nodeinfo, telemetry) | `meshtastic-modules` | sans-io |
| Device / transport (radio, PhoneAPI over serial/BLE) | `meshtastic-device` | driver via traits, async optional |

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
- Codegen runs via `micropb-gen` in `build.rs` and **requires `protoc`** at build
  time (document this in the crate README / CI).
- The proto set uses `oneof` heavily and **no `map` fields** — no map-container
  configuration is needed.
- micropb makes no panic-free guarantee, so the *`no unwrap/expect/panic`* rules
  above apply with full force to any hand-written code around the generated
  module.

## Non-negotiables

Before considering any change done, it must pass:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- **Never** silence a lint with a blanket `#[allow(...)]` to make the build
  pass. Fix the underlying issue. A narrowly-scoped `#[allow]` with a comment
  explaining *why* is acceptable only when the lint is a genuine false positive.
- **Never** leave `cargo fmt` output uncommitted — formatting is not optional.
- **The default build is `no_std` *and* no-alloc** (see *Project architecture*).
  Library code uses `core::` only; it must not import `std::`, and must not
  require an allocator (no `alloc::`, `Vec`, `String`, `Box`, `bytes`, `hashbrown`)
  on the default path. Allocation and `std` conveniences live behind additive
  `alloc` / `std` features. Any new dependency must be verified `no_std` +
  no-alloc before it enters default deps.

## Error handling

- **Libraries return typed errors, not strings or `Box<dyn Error>`.** Use
  [`thiserror`] to define an `enum` error type per module/crate with
  `#[error("...")]` messages, `#[from]` conversions, and `#[source]` on wrapped
  causes. Do **not** pull `anyhow` into library code (it's fine in binaries,
  examples, and tests only).
- Propagate with the `?` operator. Do not hand-roll `match` chains that just
  re-return errors.
- **No `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, or
  `unreachable!` in library/production code paths.** They are permitted in
  tests, examples, and `build.rs`.
  - The one exception: `.expect("message")` documenting an invariant the type
    system genuinely cannot express. The message must state the invariant, not
    describe the error (e.g. `.expect("header length validated above")`).
- Return `Result<T, E>` for recoverable failures; reserve panics for
  programmer bugs (broken invariants), never for bad input or I/O.
- Document every `# Errors` and `# Panics` condition in the doc comment of any
  public `fn` that can produce them.

## API design (public surface)

- **Accept borrowed; return without allocating by default.** Take `&str` /
  `&[u8]` / `impl AsRef<_>` as parameters. Because the default build is
  **no-alloc** (see *Project architecture*), the default output path serializes
  into a **caller-provided `&mut [u8]`** (returning the written length) or into a
  fixed-capacity `heapless::Vec` / `heapless::String`. Owned `String` / `Vec<u8>`
  returns are permitted **only** on the `alloc`/`std` feature path, never in the
  default API. Keep explicit lifetimes out of public signatures unless the API is
  genuinely a borrow.
- Accept the most general type that works: `impl IntoIterator`, `impl AsRef<str>`.
  For byte/stream I/O use the `embedded-io` / `embedded-hal` traits (and their
  `-async` variants), **not** `std::io::Read` / `std::io::Write`. The `std`
  feature may add `std::io` adapters on top.
- **Keep struct fields private** and expose behavior through methods. Use the
  builder pattern for types with many optional fields; use *newtypes*
  (`struct NodeId(u32)`) instead of raw primitives to make illegal states
  unrepresentable.
- Prefer expressive types over booleans and bare `Option`s in signatures —
  a two-state enum documents intent better than a `bool` parameter.
- Follow standard conversion naming: `as_*` (cheap borrow), `to_*` (expensive
  clone), `into_*` (consuming). Implement `From`/`TryFrom` rather than custom
  `from_*` constructors where a conversion is what's meant; `Into`/`TryInto`
  come for free.
- Name iterators and their methods conventionally: `iter`, `iter_mut`,
  `into_iter`.

## Traits & derives

- **Eagerly derive** `Debug` on every public type, gated behind the std feature (its output must never be
  empty). Also derive `Clone`, `Copy`, `PartialEq`, `Eq`, `Hash`, `PartialOrd`,
  `Ord`, and `Default` wherever the semantics hold — downstream users expect them. Also derive defmt::Format gated
  beind the defmt feature (eg: `#[cfg_attr(feature = "defmt", derive(defmt::Format))]`)
- Implement `Display` for types that have a human-facing text form; do not
  reuse `Debug` for that purpose.
- Do not implement `Deref`/`DerefMut` except for genuine smart-pointer types.
- Prefer implementing standard traits (`FromIterator`, `Extend`, `Default`)
  over inventing bespoke equivalents.

## Idiomatic constructs

- **Iterators over index loops.** Use `for x in &collection` and
  iterator-adapter chains (`map`/`filter`/`collect`/`fold`) instead of
  C-style `for i in 0..len` indexing. Never write manual index arithmetic when
  an iterator method exists.
- Prefer `if let` / `let ... else` / `match` and combinators
  (`map`, `and_then`, `unwrap_or_default`, `ok_or`, `?`) over nested
  `if x.is_some() { x.unwrap() }` patterns.
- Immutability by default: only add `mut` when a value is actually mutated.
  Prefer shadowing over re-mutation where it clarifies intent.
- Use slices (`&[T]`, `&str`) in interfaces rather than `&Vec<T>` / `&String`.
- Let type inference work — don't annotate types that the compiler infers, but
  do annotate public items and turbofish only where required for clarity.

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
- **Permissively licensed** (MIT / Apache-2.0), consistent with our licensing.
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

## Unsafe code

- The library should keep `#![deny(unsafe_code)]` at the crate root. Do not
  introduce `unsafe` to work around the borrow checker.
- If `unsafe` is genuinely required (FFI, verified performance-critical paths),
  it must be justified: every `unsafe` block gets a `// SAFETY:` comment
  proving the invariants hold, and every `unsafe fn` gets a `# Safety` doc
  section stating the caller's obligations. Isolate it in the smallest possible
  scope behind a safe abstraction.

## Documentation

- Every public item (`fn`, `struct`, `enum`, `trait`, module) gets a doc comment
  (`///`) with a one-line summary sentence first.
- Include a runnable `# Examples` block using `?` (not `.unwrap()`) for the
  primary public entry points.
- Keep the crate-level doc (`//!` in `lib.rs`) current with a short overview and
  a usage example.

## Testing

- Unit tests live in `#[cfg(test)] mod tests` next to the code; integration
  tests go in `tests/`.
- Test behavior and edge cases (empty input, boundary lengths, malformed
  protocol frames), not just the happy path. For a protocol library, favor
  round-trip (encode → decode → assert-equal) tests.
- `.unwrap()` / `.expect()` are fine inside tests.

## Naming & style

- Follow RFC 430 casing: `snake_case` items/modules, `CamelCase` types/traits,
  `SCREAMING_SNAKE_CASE` consts/statics.
- Let `rustfmt` own formatting; do not hand-format.
- Keep word order and terminology consistent across the public API.

[`thiserror`]: https://docs.rs/thiserror
