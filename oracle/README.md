# The parity oracle

Reference values produced by **executing the real Meshtastic firmware code** on the
host. The Rust side reproduces each case through its own API and asserts the bytes are
identical.

Two generators, two fixtures, two consumers:

| Generator | Fixture | Test |
|---|---|---|
| `generate.cpp` | `meshtastic-crypto/tests/fixtures/oracle_parity.txt` | `meshtastic-crypto/tests/oracle_parity.rs` |
| `layout.cpp` | `meshtastic-wire/tests/fixtures/oracle_layout.txt` | `meshtastic-wire/tests/oracle_layout.rs` |

They are separate because their consumers are: a test in `meshtastic-wire` has no
business reading `meshtastic-crypto`'s fixtures. `layout.cpp` also links nothing —
it only includes the firmware's headers — so the layout fixture can be regenerated
from a firmware checkout plus nanopb alone, without the `Crypto` clone.

Reading the C++ settles what a field *means*. Only this settles whether the port
agrees. That distinction matters more here than it might appear: the facts this oracle
pins hardest — the nonce layout, the counter flavour, the header's field offsets and
endianness — are all ones where a wrong implementation is **self-consistent**, so two
nodes running this port would interoperate perfectly with each other and not at all
with real hardware. No round-trip test can see that, and neither can a hand-written
byte vector, since that is written from the same reading as the code.

## What it pins

| Kind | Settles |
|---|---|
| `nonce` | The PKC nonce layout. The extra-nonce lands at byte **4**, over the high half of a packet id widened to 64 bits — not at byte 12, which is what "after the sender" suggests. The firmware reaches it via `nonce + sizeof(uint32_t)`, which reads like "past the packet id" but is not. |
| `ctr` | The AES-CTR counter flavour (`Ctr32BE`: trailing four bytes, big-endian). Only a payload longer than 16 blocks distinguishes that from little-endian, so the corpus includes a 239-byte case. |
| `ccm` | AES-256-CCM ciphertext and the 8-byte tag over the **13**-byte nonce — the 16-byte block is truncated, not used whole. |
| `size` / `offset` | The 16-byte header's shape, answered by the compiler from upstream's own `PacketHeader` declaration — not by anyone's reading of it. |
| `const` | Upstream's `#define`s: the four `PACKET_FLAGS_*` masks and shift, the three frame-budget roots, `HOP_MAX`/`HOP_RELIABLE`, the reserved `NO_RELAY_NODE`, both broadcast addresses, and the origin-bitfield bits. |
| `bytes` | Whole headers serialized **by the firmware's own struct** — the same one `RadioInterface::beginSending` `memcpy`s onto the air. Field order, widths, little-endianness and the absence of padding, all settled at once. |

## Running it

```sh
MESHTASTIC_FIRMWARE=/path/to/meshtastic/firmware oracle/run.sh
```

Both fixtures are **committed**, with the firmware (and, for the crypto one, the
`meshtastic/Crypto`) commit hash recorded in their headers, so `cargo test` needs
neither a C++ toolchain nor a firmware checkout. Re-run this only when a corpus changes
or the firmware is bumped. A regeneration against an unchanged firmware must produce
byte-identical fixtures; if it does not, something in the harness is non-deterministic
and that is a bug in the oracle, not a finding about the port.

`run.sh` fetches three dependencies into a cache directory (`ORACLE_CACHE`, default
under `$TMPDIR`):

- **`meshtastic/Crypto`** at the commit the firmware pins. The commit is *read out of
  the firmware's own `variants/*/*.ini`*, never hardcoded here — a version this script
  chose could agree with the port and disagree with the firmware, which is precisely
  the failure the oracle exists to catch. This supplies the genuine AES, CTR,
  Curve25519, SHA-256 and XEdDSA.
- **nanopb**, whose `pb.h` must satisfy the generated protobuf headers' own
  `PB_PROTO_HEADER_VERSION` check. `run.sh` verifies that and fails loudly otherwise.
- **`Erriez/ErriezCRC32`** at the tag the firmware pins in `platformio.ini` — again
  read out of upstream rather than chosen here. It supplies `crc32Buffer`, which is
  what `NodeDB::createNewIdentity()` derives a node's own `NodeNum` from. "CRC-32" is a
  family, not an algorithm: init value, polynomial, reflection and final-xor all vary
  between members, every member is internally consistent, and a port that picked the
  wrong one would interoperate with itself and with nothing else. Executing the
  library the firmware links is the only thing that settles which member it is.

## What is real and what is scaffolding

Everything the code under test actually calls is genuine: `CryptoEngine.cpp`,
`aes-ccm.cpp`, `meshUtils.cpp` and the concurrency primitives are compiled from the
firmware checkout unmodified, and the crypto primitives come from the pinned library.
`generate.cpp` reaches `initNonce` and `encryptAESCtr` through a subclass rather than
copying them, so the code under test stays the firmware's.

`layout.cpp` holds to the same rule in the form available to it: every number it emits
is a `sizeof`, an `offsetof`, or a `#define`, read by including the firmware's headers.
None is transcribed by hand and none is computed by the harness from a rule it knows —
transcribing them would produce a fixture that agrees with the port and could disagree
with the firmware. Its `bytes` cases go further and let upstream's struct do the
serializing; the harness only chooses the field values.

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
- **The flags *packing expression*** (`RadioInterface.cpp:1480-1482`) and its inverse
  (`RadioLibInterface.cpp:677-680`). The masks, the shift and the struct layout are now
  pinned by `layout.cpp`, which covers the part a misreading could get wrong; the
  packing statements themselves are three lines inside `beginSending`, which needs
  `radioBuffer`, the packet pool and global config to reach. Worth doing if that
  environment is ever stood up for another reason, but the marginal return is small.
- **Modem preset → (SF, BW, CR), slot time, airtime** — awaiting the radio crate.
- **Router decisions** (dedup, PKC→channel fall-through, ACK obligations). These are
  stateful across several subsystems; a portduino build or an over-the-air capture is
  the honest route, not this harness.
