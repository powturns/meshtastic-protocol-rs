# The parity oracle

Reference values produced by **executing the real Meshtastic firmware code** on the
host. The Rust side reproduces each case through its own API and asserts the bytes are
identical — see `meshtastic-crypto/tests/oracle_parity.rs`.

Reading the C++ settles what a field *means*. Only this settles whether the port
agrees. That distinction matters more here than it might appear: the two facts this
oracle pins hardest are both ones where a wrong implementation is **self-consistent**,
so two nodes running this port would interoperate perfectly with each other and not at
all with real hardware. No round-trip test can see that.

## What it pins

| Kind | Settles |
|---|---|
| `nonce` | The PKC nonce layout. The extra-nonce lands at byte **4**, over the high half of a packet id widened to 64 bits — not at byte 12, which is what "after the sender" suggests. The firmware reaches it via `nonce + sizeof(uint32_t)`, which reads like "past the packet id" but is not. |
| `ctr` | The AES-CTR counter flavour (`Ctr32BE`: trailing four bytes, big-endian). Only a payload longer than 16 blocks distinguishes that from little-endian, so the corpus includes a 239-byte case. |
| `ccm` | AES-256-CCM ciphertext and the 8-byte tag over the **13**-byte nonce — the 16-byte block is truncated, not used whole. |

## Running it

```sh
MESHTASTIC_FIRMWARE=/path/to/meshtastic/firmware oracle/run.sh
```

The fixture is **committed**, with the firmware and `meshtastic/Crypto` commit hashes
recorded in its header, so `cargo test` needs neither a C++ toolchain nor a firmware
checkout. Re-run this only when the corpus changes or the firmware is bumped.

`run.sh` fetches two dependencies into a cache directory (`ORACLE_CACHE`, default
under `$TMPDIR`):

- **`meshtastic/Crypto`** at the commit the firmware pins. The commit is *read out of
  the firmware's own `variants/*/*.ini`*, never hardcoded here — a version this script
  chose could agree with the port and disagree with the firmware, which is precisely
  the failure the oracle exists to catch. This supplies the genuine AES, CTR,
  Curve25519, SHA-256 and XEdDSA.
- **nanopb**, whose `pb.h` must satisfy the generated protobuf headers' own
  `PB_PROTO_HEADER_VERSION` check. `run.sh` verifies that and fails loudly otherwise.

## What is real and what is scaffolding

Everything the code under test actually calls is genuine: `CryptoEngine.cpp`,
`aes-ccm.cpp`, `meshUtils.cpp` and the concurrency primitives are compiled from the
firmware checkout unmodified, and the crypto primitives come from the pinned library.
`generate.cpp` reaches `initNonce` and `encryptAESCtr` through a subclass rather than
copying them, so the code under test stays the firmware's.

Only the *environment* is stubbed, in `stubs/` — seven headers standing in for
`Arduino.h`, `Print`/`Stream`, the ArduinoThread types, and two firmware headers that
PlatformIO would supply. `glue.cpp` defines globals from translation units this harness
does not build.

Two deliberate safety properties in that scaffolding:

- **Logging sinks.** `RedirectablePrint::log` is a no-op so a `LOG_DEBUG` inside the
  code under test cannot perturb the emitted corpus.
- **The RNG aborts.** `meshtastic/Crypto`'s `RNG.cpp` does not build off-target, so its
  methods are defined in `glue.cpp` — and `rand()` calls `abort()` rather than
  returning bytes. Every random input to the oracle comes from the corpus instead. An
  oracle that quietly substituted its own randomness would emit reference values no
  firmware ever produced, which is worse than not having one.

## Not covered yet

- **`Channels::getKey` / `getHash`** — PSK expansion and the channel-hash fold. Both
  have been read directly and agree with the port, but executing them needs `NodeDB`
  and protobuf state that this harness does not set up.
- **Header and flags packing** (`RadioInterface.cpp`) — awaiting the wire crate.
- **Modem preset → (SF, BW, CR), slot time, airtime** — awaiting the radio crate.
- **Router decisions** (dedup, PKC→channel fall-through, ACK obligations). These are
  stateful across several subsystems; a portduino build or an over-the-air capture is
  the honest route, not this harness.
