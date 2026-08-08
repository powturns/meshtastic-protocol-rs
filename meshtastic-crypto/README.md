# meshtastic-crypto

The lowest layer of the [meshtastic-protocol-rs](../README.md) workspace: the two
Meshtastic packet-encryption schemes, sans-io and `no_std` + no-alloc.

- **Channel (group) messages** — AES-CTR (128 or 256), unauthenticated and
  length-preserving, keyed by the channel pre-shared key.
- **Direct messages (PKC)** — X25519 ECDH → SHA-256 → AES-256-CCM (an AEAD),
  adding 12 bytes of overhead (8-byte tag + 4-byte extra-nonce).

Each accelerable operation is its own backend trait (`ChannelCipherBackend`,
`AeadBackend`, `KeyAgreement`, `Sha256Backend`, plus the optional `BlockCipherEnc`
+ `BlockCtr` adapter for AES-only MCUs), so a hardware crypto peripheral can be
plugged in for any subset while the rest stays in software.

Those are the *hardware* seam. The **composition** seam is `PkcCrypto`: the same
three direct-message operations behind a single `type Error`, so `DirectCipher<C>`
— and every layer above it — names one type parameter and one error instead of
three. `SoftwareCrypto` implements `PkcCrypto` directly; `ComposedPkc` builds one
from three independent backends for a hardware/software mix, and its `PkcError`
still records *which* backend faulted. The channel path deliberately keeps its own
narrow seam (`ChannelCipher<B: ChannelCipherBackend>`, already a single
parameter): folding it in would force a channel-only node to supply AES-CCM and
X25519 implementations it never calls, and linking those costs roughly three times
the channel path's code size.

## Features

| Feature | Effect |
|---|---|
| *(default)* | Trait definitions and value types only — **no** cryptography dependencies. |
| `software` | `SoftwareCrypto` backend for both paths (implies `pkc`). |
| `pkc` | Software X25519 + SHA-256 only (for a hardware-AES + software-PKC mix). |
| `debug` | `Debug` on public types (secrets stay redacted), plus `Display` and `core::error::Error` on the error types. Adds impls, not dependencies. |
| `std` | Implies `debug`. Reserved for future `std`-only conveniences. |
| `defmt` | Derives `defmt::Format` on public types (secrets redacted). |
| `rng` | `ExtraNonce::random(&mut impl RngCore)` convenience. |

The default build links no crypto crates (only `zeroize`) and builds for bare-metal
targets (e.g. `thumbv7em-none-eabihf`). The `software` backend is also `no_std` +
no-alloc.

`Debug`, `Display` and `core::error::Error` on the error types all follow the
additive `debug` feature, so the default firmware build carries none of them — the
format strings and `core::fmt` machinery stay out of the binary, and on target
diagnostics go through `defmt` instead.

## Errors

One error type per seam, so no variant is ever unreachable:

| Type | Raised by |
|---|---|
| `KeyError` | building key material from raw bytes (`expand_psk`, `PublicKey::try_from`) |
| `ChannelError<E>` | the channel (AES-CTR) cipher path |
| `AeadError<E>` | an AEAD decrypt — `AuthFailed` versus `Backend` |
| `PkcError<Ae, Ke, He>` | which of a `ComposedPkc`'s three backends faulted |
| `DirectError<E>` | the direct-message (PKC) path, over one backend error |
| `DirectErrorKind` | a non-generic view of a `DirectError`, for callers that would rather not name `E` |

Backend traits return their own bare `Error`; only `AeadBackend::ccm_decrypt` wraps
it, because tag-verification failure is a protocol outcome rather than a backend
fault. That, plus low-order-key rejection in `DirectCipher`, is what lets
`SoftwareCrypto` keep `Infallible` on three of its four operations — the exception
being `PayloadTooLong` on `ccm_encrypt`, which a ≤255-byte LoRa frame cannot reach,
and which is therefore `SoftwareCrypto`'s single `PkcCrypto::Error`.

`DirectError` carries **one** backend parameter, not three. The three-way
distinction is not lost, it moved down into `PkcError`, where it costs upper layers
nothing. `DirectError::kind()` yields a `DirectErrorKind` an upper layer can store
in its own error enum without becoming generic — which is what keeps `AuthFailed`
("someone is forging frames") distinguishable from `WeakPublicKey` ("this peer's
key is unusable") instead of both collapsing into one opaque `Decrypt` variant.

## The channel path is unauthenticated

Worth stating plainly, because it shapes what a caller may conclude. AES-CTR has no
tag, so `ChannelCipher::decrypt` **cannot fail and cannot detect a wrong key** — it
always returns bytes. `channel_wrong_key_yields_garbage_not_an_error` in
`tests/roundtrip.rs` pins that behaviour: decrypting under the wrong key returns
`Ok`, just with different bytes.

So there is no way at this layer to decide whether a channel frame is genuine:

- The cipher is **malleable**. Flipping a ciphertext bit flips the same plaintext
  bit, so an attacker who knows the plaintext can rewrite it to chosen content. The
  default channel key is a published constant, so knowing the key is the ordinary
  case.
- A frame's claimed sender is **unverified** — just an integer in the header.
- Whatever a receiver uses to pick among hash-colliding channels is a heuristic. In
  Meshtastic that is "do the decrypted bytes parse as a `Data` message with a known
  portnum". Measured against the generated decoder, that filters wrong-key output by
  only ~8 bits at 16-byte payloads rising to ~16 bits at the 233-byte maximum
  (3.0e-3 down to 2.1e-5) — between 2^48 and 2^56 weaker than the PKC path's 64-bit
  CCM tag, and worth nothing at all against an attacker, since CTR malleability lets
  chosen plaintext be produced that parses perfectly.

Only `DirectCipher` (PKC) authenticates. Treat a decrypted channel payload as
confidential-to-PSK-holders and no more.

## Cleartext channels, and the involution

A `ChannelKey::Cleartext` key is legal Meshtastic configuration, and it makes both
cipher operations a no-op. That must never be silent: by the time anything downstream
could notice, the plaintext is already on the air. So both `encrypt` and `decrypt`
return an `EncryptOutcome` — `Encrypted` or `SentInClear` — and the type is
`#[must_use]`, so `cipher.encrypt(..)?;` as a bare statement is a warning. A receiver
needs the same signal in reverse, to report a cleartext frame as *unprotected* rather
than merely unauthenticated (see `Authenticity` in `specs/receive.allium`).

The outcome reports **which key path ran, not what state the buffer reached**, and
the difference matters because `encrypt` and `decrypt` are the same involution — CTR
is a keystream XOR:

- **Encrypting twice transmits plaintext.** A build → encrypt → transmit → retry path
  that re-encrypts before retrying puts the payload on the air in the clear, under a
  correct channel hash, and the returned `Encrypted` says nothing about it. Nothing at
  this layer can detect it; encrypt exactly once per buffer.
  `channel_encrypt_applied_twice_transmits_plaintext` in `tests/roundtrip.rs` pins the
  behaviour so it stays a known property.
- **The receive-side trial-decrypt loop depends on it.** A failed candidate key is
  undone by re-applying it, so the loop needs no scratch copy of the frame. A hardware
  backend whose `apply_ctr` is not an exact involution silently breaks that.

## Peer public keys

PKC needs the *peer's* X25519 public key in both directions — to encrypt to them,
and to authenticate a message from them. **The 16-byte on-air header does not carry
it**, so the receiver must already hold it. `DirectCipher` therefore takes
`their_public` as a parameter: this crate never stores, learns or looks up peer
keys, exactly as it never reads a clock or an RNG.

Where they come from is the caller's problem, and the specs model it as an
application-supplied port (`specs/domain.allium`, `PeerKey`). Be aware what that
means for the security claim: in real Meshtastic these keys arrive in
*unauthenticated* NodeInfo broadcasts, so PKC authenticates "whoever's key you
recorded", not the node — trust-on-first-use with no pinning. There is also no
replay protection here and no forward secrecy (the keys are static-static).

`PublicKey` has no infallible constructor: `TryFrom<[u8; 32]>` and
`TryFrom<&[u8]>` reject an all-zero key (`KeyError::WeakPublicKey`), so a key store
cannot be seeded with the canonical non-contributory value. That is an *early
filter*, not the complete small-order test — the remaining low-order points are
deliberately not enumerated, because a mistyped table would reject a legitimate key
and break interop, and checking them properly needs curve arithmetic the default
build has no dependency for. The complete guarantee is `DirectCipher`'s all-zero
*shared secret* check, which catches every small-order peer key (the clamped X25519
scalar is a multiple of the cofactor) and surfaces as `DirectError::WeakPublicKey`
at first use.

## Nonce discipline

AES-CTR and AES-CCM fail catastrophically on `(key, nonce)` reuse, and the PKC key
is derived from *static* X25519 keys — it is constant for the lifetime of both
devices. A repeated `(packet_id, extra_nonce)` pair is therefore a total, silent
loss of confidentiality and integrity for the messages involved.

Callers MUST supply a fresh CSPRNG `extra_nonce` per direct message and a
`packet_id` unique per recipient **and monotonic across reboots** (so it needs
non-volatile storage, which this sans-io crate cannot provide — see the layering
note below).

`ExtraNonce` is shaped to make misuse visible rather than convenient: it has no
`Default` (there is no sensible default nonce) and no `From<u32>` (a nonce must not
appear from an `into()`). `ExtraNonce::random` (feature `rng`) is the intended
constructor and its bound is `rand_core::CryptoRng`, so a non-cryptographic
generator does not compile; `ExtraNonce::from_csprng_u32` is the escape hatch for
entropy from elsewhere, named so the obligation shows at the call site. `PacketId`
likewise drops `Default` but keeps `From<u32>`, which the receive path needs to
rebuild it from a parsed header.

**Still unowned:** nothing in this crate can *enforce* packet-id uniqueness across
reboots — that requires persistence, and this crate is sans-io by design. Until a
layer above owns a reboot-safe id source, that obligation rests entirely on the
caller. Treat it as an open item, not a solved problem.

`rand_core` is re-exported as `meshtastic_crypto::rand_core` and pinned to the same
major as `x25519-dalek`'s. Depend on the re-export: a second copy of `rand_core` in
the graph would not satisfy the `CryptoRng` bound, and the resulting error is
opaque.

## A node's address comes from its key

Firmware 2.8 stopped addressing a node by its MAC: `NodeDB::createNewIdentity()`
sets `my_node_num = crc32Buffer(public_key)`, so a node's `NodeNum` *is* a digest of
its identity. `PublicKey::node_num()` is that derivation, and nothing more — it is a
pure function, so it lives beside the two types it maps between rather than in a
layer that owns state.

The two primitives underneath it are here too, because they are curve arithmetic:
`KeyAgreement::public_from_private` (base-point multiplication, upstream's
`regeneratePublicKey`) and `generate_keypair` (upstream's `dh1`, with the RNG
injected). Identity *management* is not: deciding **whether** to mint, noticing the
derived address changed, evicting the stale self-entry, and the rule that a degraded
boot freezes the old address rather than re-deriving one are all stateful policy over
config this crate does not model, and belong to the node layer.

### Clamping is load-bearing, and the port diverges on purpose

`PrivateKey::random` clamps (low three bits clear, bit 255 clear, bit 254 set), and
`public_from_private` clamps again on use. That is not just RFC 7748 hygiene. Upstream
is asymmetric: `Curve25519::dh1` clamps *before* deriving and stores the clamped value,
but `regeneratePublicKey` reads a stored secret back through an `eval` that does **not**
clamp (`CryptoEngine.cpp:71`). So:

- For any secret a real device generated — always clamped — we agree with the firmware
  byte for byte.
- For an unclamped secret, such as one injected through the admin "provide private key"
  path, upstream derives a *different* public key than RFC 7748 says that secret has,
  and therefore a different `NodeNum`. We derive the RFC one.

Both halves are pinned in `tests/oracle_parity.rs` rather than described: the corpus
carries the RFC 7748 secrets in raw and clamped form, and the clamped rows assert
equality while the raw rows assert the divergence. `dh1`'s retry-on-weak-point loop is
not reproduced — a clamped scalar cannot produce a weak point (`s ≡ 0 mod 8` and
`2^254 ≤ s < 2^255`, while the only multiples of the odd group order in that range are
`4L`…`7L`, none of which is a multiple of 8), so the loop never takes a second
iteration, and an unbounded retry in library code is a bad trade on a device that
cannot survive a hang.

"CRC-32" names a family whose members differ in init value, polynomial, reflection
and final-xor, so which one the firmware uses is pinned by the oracle rather than
read off a header: `tests/oracle_parity.rs` compares our `CRC_32_ISO_HDLC` against
values dumped from the `ErriezCRC32` release `platformio.ini` pins. The
implementation is the bitwise `NoTable` variant on host and target alike — the
256-entry table would cost 1 KiB of flash to speed up a computation that happens
once per identity, and a per-target choice would mean the test suite exercised code
the firmware never runs.

## Testing

```sh
cargo test --workspace
```

A self dev-dependency enables `software`/`debug`/`rng` for the dev graph only, so a
bare `cargo test` reaches every integration test without affecting what ships.

`tests/interop_vectors.rs` holds two tiers. The active `frozen_*` tests pin the wire
format against hard-coded ciphertexts generated by this implementation — they catch
any accidental change to the nonce layout, field order, endianness, or overhead
placement, but they only prove *stability*. The `#[ignore]`d `*_matches_firmware`
tests are the real interop proof and still need a capture from the C++ firmware.

## Third-party licenses

Most dependencies are MIT OR Apache-2.0. The exceptions, pulled in **only** under
the `pkc` / `software` features (the default build contains none of them):

- **`x25519-dalek`** and **`curve25519-dalek`** — **BSD-3-Clause**. Permissive and
  compatible, but binary distributions must reproduce their copyright notice.

There is no equally-vetted, actively-maintained `no_std` + no-alloc X25519
implementation under MIT/Apache; `x25519-dalek` is the ecosystem standard.

## Status

The `ccm` dependency is temporarily pinned to `=0.6.0-rc.3` — the only release
aligned with the stable `cipher 0.5` / `aead 0.6` generation. Bump to `ccm =
"0.6"` once it stabilizes.

No known deviation from the firmware. An earlier version of this README claimed one
— that `expand_psk` zero-pads out-of-spec PSK lengths while the firmware's `getKey`
kept `k.length = psk.size` — and that was simply wrong. `getKey` zero-fills its
buffer up front and rounds the length up (`< 16` → 16, `< 32 && != 16` → 32), which
is exactly what `expand_psk` does. The claim came from a second-hand summary; it is
recorded here because it is the kind of error the oracle now exists to prevent.

Deferred follow-ups, in rough priority order:

- `DirectCipher` re-runs X25519 + SHA-256 per packet. The firmware caches per-peer
  session keys; a `SessionKey` newtype plus `derive_session` would match it.
- `ChannelCipher::encrypt` copies the key into a fresh `AesKey` per packet; an
  `AesKeyRef<'a>` borrow would keep key bytes off the stack.

Resolved: the cleartext no-op is no longer silent — see *Cleartext channels, and the
involution* above. The four payload bounds (239 channel, 227 PKC, 233 `Data`, 256
frame) now derive from one place, `src/budget.rs`, which also records why the two
protobuf capacities are a different kind of quantity — and why the module stays in
this crate rather than moving to `meshtastic-wire`.
