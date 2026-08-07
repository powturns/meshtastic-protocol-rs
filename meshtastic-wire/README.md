# meshtastic-wire

The Meshtastic on-air frame codec: a 16-byte header, the flags byte packed into it,
and the payload that follows. `no_std`, no-alloc, sans-io, no state.

```rust
use meshtastic_wire::{BROADCAST, ChannelHash, Flags, Frame, FrameHeader, HopLimit, NodeNum, PacketId};

let header = FrameHeader::new(
    BROADCAST,
    NodeNum(0x1234_5678),
    PacketId(0xC0FF_EE01),
    Flags::originating(HopLimit::RELIABLE).with_want_ack(true),
    ChannelHash(0x08),
);

let mut out = [0u8; 255];
let n = Frame::new(header, b"already-encrypted body").encode(&mut out).unwrap();
let received = Frame::decode(&out[..n]).unwrap();
```

## What it is and is not

It owns every byte layout in a frame, and nothing else. A frame's payload is an
encrypted `Data` protobuf, so a whole send is three steps across two crates:

```text
body::encode  ->  crypto encrypts in place  ->  Frame::encode
body::decode  <-  crypto decrypts in place  <-  Frame::decode
```

This crate is the outer two. It does not encrypt, and it holds no state and makes no
decisions: which channel, which key, whether a frame is for us, whether we have seen it
before, and when to transmit all belong to the node layer above.

There is no length prefix on the wire, so the payload is however many bytes follow
the header. A truncated frame is therefore indistinguishable from a short one, which
is why `Frame::decode` takes the whole received slice rather than a reader.

## The `body` module, and why the size check is not obvious

`body::encode`/`body::decode` handle the `Data` protobuf that becomes the payload,
using `meshtastic-proto`'s generated type — so there is no second copy of the schema
here, and the size gate is applied to what the real encoder produces.

That gate is the substance of the module. A `Data` can satisfy every one of its field
capacities and still be untransmittable, because upstream checks the **encoded** size,
and the limit depends on which cipher will wrap it:

```cpp
if (numbytes + MESHTASTIC_HEADER_LENGTH > MAX_LORA_PAYLOAD_LEN)                        // :825
    return meshtastic_Routing_Error_TOO_LARGE;                                         //  channel: <= 239
if (numbytes + MESHTASTIC_HEADER_LENGTH + MESHTASTIC_PKC_OVERHEAD > MAX_LORA_PAYLOAD_LEN)
    return meshtastic_Routing_Error_TOO_LARGE;                                         // :869 direct: <= 227
```

Hence `body::Scheme`, which `encode` requires rather than guessing. Worked example:
`PortNum::PrivateApp` (256 — a two-byte varint) with a full 233-byte payload encodes to
exactly 239 bytes, the entire channel budget. Setting `want_response` on that body makes
it untransmittable while every field capacity is still satisfied, and makes it
untransmittable as a DM 12 bytes sooner. Both cases are pinned by tests.

Two smaller rules the module enforces:

- **Portnum 0 is refused on both sides.** It is the proto3 default, so it is *omitted*
  from the wire and comes back as `UnknownApp`, which every receiver rejects
  (`Router.cpp:626`, and condition 3 of the channel loop's acceptance predicate). An
  error at the call site beats a frame nobody accepts.
- **`decode` clears its target first.** Protobuf decode merges, so a receive path
  reusing one `Data` across a trial-decryption loop would otherwise inherit fields from
  a failed candidate.

Do not cite `signedDataFits` (`Router.cpp:749`) for the budget: that asks whether a body
would still fit *with a 64-byte XEdDSA signature*, deciding whether to sign a broadcast.
It reaches the same arithmetic as the channel gate by coincidence.

## Wire layout

Little-endian, no padding. Upstream declares this as a C struct that is `memcpy`d
straight into the radio buffer — "This structure has to exactly match the wire layout
when sent over the radio link" (`src/mesh/RadioInterface.h:34-54`) — so the wire order
is that struct's field order on a little-endian target, which every Meshtastic target
is.

| offset | size | field | type |
|---|---|---|---|
| 0 | 4 | `to` | u32 LE |
| 4 | 4 | `from` | u32 LE |
| 8 | 4 | `id` | u32 LE |
| 12 | 1 | `flags` | `Flags` |
| 13 | 1 | `channel` | channel *hash*, 0 on a PKC direct message |
| 14 | 1 | `next_hop` | node-num suffix, 0 = no preference |
| 15 | 1 | `relay_node` | node-num suffix, 0 = none |

The flags byte (`RadioInterface.h:24-28`):

```text
bit   7   6   5   4   3   2   1   0
    [ hop_start ] [M] [A] [ hop_limit ]
```

All eight bits are assigned, which the crate asserts at compile time. That is what
makes `Flags::from_bits` total and `from_bits`/`to_bits` a bijection — checked
exhaustively over all 256 values rather than by sampling.

## Four more rules that are not in the layout

The layout is the easy half. These are the firmware behaviours a codec has to
reproduce, each cited at its definition to firmware commit `5cf3463` — the commit
`docs/firmware-behaviour.md` is pinned to.

1. **A zero `hop_start` invalidates the last two bytes.** The sender predates firmware
   2.3, so `next_hop` and `relay_node` mean nothing and are dropped
   (`RadioLibInterface.cpp:681-683`). Applied in `FrameHeader::decode`, which is
   consequently *not* the inverse of `encode` on arbitrary bytes — current firmware
   emits such frames itself, since `relay_node` is set on every send while `hop_start`
   only equals a non-zero `hop_limit`.
2. **A node's own suffix is never zero.** `getLastByteOfNodeNum` maps a `0x00` low byte
   to `0xFF` (`NodeDB.h:305`), because `0` is `NO_RELAY_NODE`. Writing this as
   `(num & 0xFF) as u8` is a 1-in-256 interop bug that no round-trip test would catch;
   `NodeSuffix` wraps `NonZeroU8` so it cannot be written that way, and
   `Option<NodeSuffix>` costs one byte because of it.
3. **A frame whose `from` is zero is dropped.** Not tidiness — "altered packet with
   `from == 0` can do Remote Node Administration without permission"
   (`RadioLibInterface.cpp:656-659`). Enforced in the codec, on both sides, so no
   caller can skip it. Upstream `assert`s it when sending; a device reset is not an
   option here, so it is an error value.
4. **`hop_start = hop_limit` on originate, and only on originate**
   (`Router.cpp:364-365`). `Flags::originating` is the constructor that applies it;
   relays leave `hop_start` alone, which is what makes `hops_travelled` meaningful.

A fifth, smaller one: `is_broadcast` accepts **both** `0xFFFF_FFFF` and `1`, matching
`isBroadcast` (`NodeDB.cpp:661`) — `1` is `NODENUM_BROADCAST_NO_LORA`, reserved for
non-LoRa transports. Treating only `0xFFFF_FFFF` as broadcast would make a frame
addressed to `1` look like a direct message to node 1, and upstream uses this exact
predicate to rule a frame out as a candidate for PKC decryption.

## Types

`HopLimit` holds 0..=7 and that bound is load-bearing rather than tidy: upstream packs
the flags byte with **no mask on `hop_limit`** (`RadioInterface.cpp:1481`), so an
out-of-range value would set the `want_ack` bit on a packet nobody asked to have
acknowledged. Upstream avoids it with a range check and a log line; here the value
cannot exist, so `to_bits` needs no defensive masking.

`NodeNum`, `PacketId` and `ChannelHash` come from `meshtastic-crypto` rather than being
redefined — they are mixed into the AES nonce one layer down, so a second wire-level
copy would need converting at every call and could drift. They are re-exported here,
along with the frame budget (`HEADER_LEN`, `LORA_MAX_PAYLOAD`, `MAX_ENCRYPTED_PAYLOAD`).

The budget itself lives in `meshtastic-crypto::budget`, which looks backwards for a
wire quantity and is deliberate: crypto's direct-message path is written against
`PKC_OVERHEAD`, and the lower layer cannot import its own overhead from the higher one.
See that module for the derivation chain and the two firmware `#define`s it roots in.

## Features

All additive, all off by default (`default = []`). `debug` adds `Debug`, `Display` and
`core::error::Error`; `std` implies it; `defmt` adds `defmt::Format`. Each enables the
matching feature in `meshtastic-crypto` and `meshtastic-proto`, because these types
contain theirs — a derive here does not compile unless theirs is on too. Note that
proto's `debug` is a measured +177% binary size at the first use site, which is why none
of this is on by default.

## Status

Both ends are complete and tested: exhaustive flags round-trips, a hand-pinned byte
layout, boundary lengths (empty payload, a 239-byte payload filling a frame exactly, one
byte over), truncated and over-long input, the exact-budget body cases in both schemes,
and the merge-semantics trap on decode.

`tests/layering.rs` carries the tests worth having, because every layer hands the next
one a *length* and an off-by-one in any of them survives all three modules' own unit
tests: a full `Data` → encode → encrypt → frame → decode → decrypt → decode round trip
under **both** schemes (AES-CTR channel and X25519/AES-CCM direct), plus the case where
the direct budget is what stops an over-large DM. The channel one is also what would
catch a field-offset error in the header, since the receiver rebuilds the AES nonce from
the parsed `from`/`id` rather than being handed them.

Not here yet:

- **Oracle parity.** The layout is pinned by reading the firmware and by a hand-written
  byte vector, not by executing firmware code. Per the repo's own rule — "anything that
  later becomes a byte layout should graduate into the oracle" — `beginSending` is the
  natural case to dump. It is not free: that function reaches into `radioBuffer`, the
  packet pool and global config, so it needs more environment than the crypto cases do.
- **A borrowed encode path.** `body::encode` takes the generated `Data`, which holds its
  payload in an owned `heapless::Vec<u8, 233>` — so building one copies the payload, and
  the struct is a few hundred bytes of transient stack. Deliberate for now: the
  alternative is a hand-written encoder for a borrowed view, which would duplicate the
  schema's field numbers and wire types (`dest`, `source`, `request_id`, `reply_id` and
  `emoji` are `fixed32`, not varint — easy to get wrong). If a profile ever justifies it,
  write it as a differential test against the generated encoder, the way `BlockCtr` is
  checked against the software backend.
