# meshtastic-proto

Meshtastic protobuf types for `no_std`, no-alloc targets.

Generated at build time by [`micropb`](https://github.com/YuhanLiin/micropb) from the
[upstream `.proto` set](https://github.com/meshtastic/protobufs), which is vendored as a
git submodule. Every variable-length field uses a fixed-capacity `heapless` container,
so the crate needs no allocator.

```toml
[dependencies]
meshtastic-proto = "0.1"
```

Clone with submodules, or the build script has no protos to read:

```sh
git clone --recurse-submodules https://github.com/powturns/meshtastic-protocol-rs
```

## What's notable

- **No `protoc`.** `protox` parses the `.proto` files in pure Rust and the descriptor
  set is handed to `micropb-gen`, so the build needs no C++ toolchain and no external
  binary.
- **Capacities come from upstream, not from guesses.** Each field's bound is translated
  from Meshtastic's own nanopb `.options` files (`max_size` → `max_bytes`, `max_count`
  → `max_len`). A clean build with zero micropb "unused configuration path" warnings is
  the invariant proving every mapping still matches a real field.
- **`micropb` and `heapless` are re-exported.** They appear in the generated types'
  public API, so reach them through this crate rather than depending on them separately
  — otherwise a semver-incompatible version gives you types that look identical and
  refuse to unify.

## Features

All additive; the default build enables none.

| Feature | Effect |
|---|---|
| `debug` | Derive `Debug` on messages and oneof enums. Off by default: it is a use-site cost, and one `{:?}` on a `MeshPacket` measured +177% binary size on `thumbv7em-none-eabihf`. |
| `defmt` | Derive `defmt::Format`, for logging on target where `core::fmt` is unaffordable. |
| `std` | Implies `debug`. Reserved for host-only conveniences. |

## Size

Message sizes are a design constraint on a microcontroller, not trivia:

```sh
cargo run --example sizes
```
