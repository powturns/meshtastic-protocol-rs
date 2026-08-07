# Verified firmware behaviour

Every claim below was read out of the Meshtastic firmware at a **pinned commit** and is
cited to `file:line`. Before this pass these claims lived only in a review backlog, each
sourced from a single reading of a moving branch — the same provenance that produced the
fabricated `expand_psk` "deviation" recorded in `CLAUDE.md`. Two of them turned out to be
wrong as written; see *Corrections* below.

**Pinned at** `meshtastic/firmware` commit `5cf3463`
("fix: don't wipe admin keys when regenerating the keypair (#11088)").

**Line numbers drift.** They are exact for `5cf3463` and nothing else. When re-checking
against a newer commit, find the code by the quoted text, not the line number — the
`Router.cpp` numbers in the backlog were already ~100 lines stale by the time this pass ran,
because XEdDSA signing landed above them.

**Why this file and not the oracle.** `oracle/` executes firmware code and asserts byte
equality, which is the right tool for anything with a *layout* (nonces, key expansion,
counters). These are behavioural rules of layers we have not built yet — routing, dedup,
backoff, channel resolution. There is no value to dump and nothing to compare, so a cited
reading is the best available evidence. Anything here that later becomes a byte layout
should graduate into the oracle rather than stay in a document.

---

## 1. PKC failure falls through to the channel loop — TRUE, with one exception

`perhapsDecode` (`src/mesh/Router.cpp:554`) tries PKC first, then channel keys. The PKC
branch is gated (`Router.cpp:581`) on **all** of:

```cpp
p->channel == 0 && isToUs(p) && p->to > 0 && !isBroadcast(p->to) &&
    rawSize > MESHTASTIC_PKC_OVERHEAD &&
    (ourNode = nodeDB->getMeshNode(p->to)) != nullptr && ourNode->public_key.size > 0
```

`MESHTASTIC_PKC_OVERHEAD` is 12 (`src/mesh/RadioInterface.h:22`) — an 8-byte CCM tag plus a
4-byte extra-nonce word. Candidate keys are the sender's key (NodeDB or a pending
key-verification key), then up to three configured `config.security.admin_key[i]`.

If every candidate fails the AEAD, `decrypted` stays false and control reaches the channel
loop at `Router.cpp:635`. **The fall-through is real.**

**The exception:** if CCM *succeeds* but the plaintext fails `pb_decode` or decodes to
`portnum == UNKNOWN_APP`, the function returns `DECODE_FAILURE` immediately
(`Router.cpp:626`) and never tries channel keys. The firmware comment gives the reasoning:
the AEAD already authenticated the ciphertext, so no other key could have produced it.

> **For #6:** a PKC auth failure is not terminal — it must degrade to the channel path. A
> PKC *parse* failure is terminal. Our `DiscardReason` split has to keep those distinct;
> collapsing them into one "PKC failed" reason would make the second case retry channels,
> which the firmware deliberately does not do.

## 2. ROUTING/NODEINFO/TRACEROUTE/POSITION are excluded from PKC — TRUE

`perhapsEncode` (`src/mesh/Router.cpp:859`) refuses PKC for four portnums:

```cpp
p->decoded.portnum != meshtastic_PortNum_TRACEROUTE_APP &&
p->decoded.portnum != meshtastic_PortNum_NODEINFO_APP &&
p->decoded.portnum != meshtastic_PortNum_ROUTING_APP &&
p->decoded.portnum != meshtastic_PortNum_POSITION_APP
```

alongside: only packets we originate, never in ham mode (`owner.is_licensed`), never to a
broadcast address, only with a 32-byte private key configured, never on the `serial` or
`gpio` channels unless `pki_encrypted` was explicitly requested, and never for
`KEY_VERIFICATION_APP` before a destination key exists.

An ACK is a `ROUTING_APP` packet — `MeshModule::allocAckNak` sets
`p->decoded.portnum = meshtastic_PortNum_ROUTING_APP` (`src/mesh/MeshModule.cpp`). So
**ACKs are channel-encrypted even when acknowledging a PKC DM.** The corollary that the
backlog did not record, and that matters more:

**Which channel does that ACK go out on?** In `perhapsDecode`, `chIndex` is initialised to 0
and the channel loop never runs on the PKC path, yet the success block still executes
`p->channel = chIndex`. A successfully PKC-decrypted packet is therefore reported to modules
as **channel index 0**. `ReliableRouter::sniffReceived` passes that `p->channel` straight into
`sendAckNak` (`src/mesh/ReliableRouter.cpp:106-116`), so the ACK for a PKC DM is encrypted
with **channel 0's key** — not the primary index, and not PKC.

Two ACK paths deliberately override that and use `channels.getPrimaryIndex()`: the
`PKI_UNKNOWN_PUBKEY` reply and the `NO_CHANNEL` reply for an undecodable want-ack packet
(`ReliableRouter.cpp:118-126`).

> **Consequence for a DM-with-ACK flow:** the confidentiality of the exchange is not uniform.
> The message body gets X25519 + AES-256-CCM; the acknowledgement of it — which leaks that
> node A received something from node B, and when — goes out under a channel key that every
> node on the channel holds.

## 3. Dedup is on `(from, id)`, checked before delivery, with outbound self-inserted — TRUE

`PacketHistory::wasSeenRecently` (`src/mesh/PacketHistory.cpp:63`) keys a record on
`r.sender = getFrom(p)` and `r.id = p->id`, and looks it up with `find(r.sender, r.id)`.
`p->id == 0` returns false immediately — never a duplicate, "not a floodable message ID".

Outbound self-insertion is explicit, in both routers' `send()`:

```cpp
// Add any messages _we_ send to the seen message list (so we will ignore all retransmissions we see)
p->relay_node = nodeDB->getLastByteOfNodeNum(getNodeNum()); // First set the relayer to us
wasSeenRecently(p);                                         // FIXME, move this to a sniffSent method
```

(`src/mesh/FloodingRouter.cpp:22-23`, identically at `src/mesh/NextHopRouter.cpp:26-27`.)
Note the ordering: `relay_node` is set to us *before* the insert, so the record is stored
with us already recorded as a relayer.

The receive-side check is in `shouldFilterReceived` (`FloodingRouter.cpp:32`), which runs
ahead of delivery and of `sniffReceived`. Three refinements the backlog did not capture, all
of which mean "seen recently" is not a plain boolean:

- **hop-limit upgrade.** If a later copy arrives with *more* hops remaining than the stored
  one, `wasUpgraded` is set and the queued copy is replaced by the better one
  (`perhapsHandleUpgradedPacket`). A duplicate can still cause a transmit.
- **retransmission re-handling.** A duplicate whose `hop_start > 0 && hop_start == hop_limit`
  is treated as the originator retrying (its ACK was lost) and is reprocessed and possibly
  rebroadcast, rather than dropped (`FloodingRouter.cpp:49-57`).
- **text-message fallback.** When the history says not-seen, `textMessageModule->recentlySeen(p->id)`
  gets a second say (`FloodingRouter.cpp:38-40`) — an `id`-only check, no sender.

`ReliableRouter` deliberately does *not* consult the history before ACKing a want-ack packet;
the comment at `ReliableRouter.cpp:82` says so outright.

## 4. `hop_start = hop_limit` on originate — TRUE

`Router::send`, `src/mesh/Router.cpp:364-365`:

```cpp
// If we are the original transmitter, set the hop limit with which we start
if (isFromUs(p))
    p->hop_start = p->hop_limit;
```

Set on originate only, so relays leave it alone — which is what makes `hop_start - hop_limit`
a usable hop count, and what claim 3's retransmission test relies on.

## 5. `relay_node = own & 0xFF` — **FALSE as written**

The firmware never uses a bare mask. `src/mesh/NodeDB.h:305`:

```cpp
uint8_t getLastByteOfNodeNum(NodeNum num) { return (uint8_t)((num & 0xFF) ? (num & 0xFF) : 0xFF); }
```

A node number whose low byte is zero maps to **`0xFF`, not `0`**, because `0` is reserved:
`NO_RELAY_NODE` and `NO_NEXT_HOP_PREFERENCE` are both `0` (`src/mesh/MeshTypes.h:44,46`).
`NodeDB.cpp:3625` states the resulting invariant — "getLastByteOfNodeNum() never yields 0, so
nothing can legitimately match".

The rest of the claim holds: `relay_node` is set to us on every send
(`Router.cpp:338`, again in each router's `send()`), and `MeshService.cpp:249` clears it
(`p.relay_node = NO_RELAY_NODE`) for packets arriving from the phone, so clients cannot
assign it.

> **For #9:** implementing this as `(num & 0xFF) as u8` is a 1-in-256 bug — every node whose
> number ends in `0x00` would advertise "no relay preference" on every packet it sent, and
> neighbours would never learn a route back to it. The failure is invisible in testing unless
> a node number with a zero low byte is used, and self-consistent between two nodes that both
> have it. Port the zero-to-`0xFF` fixup, and test `0x1234_5600`.

## 6. The channel-path acceptance predicate, and the legacy-DM rejection — TRUE

The channel loop (`Router.cpp:635-670`) walks `chIndex` from 0 to `getNumChannels()`,
skipping any channel whose hash does not match the header byte, and accepts the first
candidate that satisfies:

1. `channels.decryptForHash(chIndex, p->channel)` — hash matches and a key exists;
2. `pb_decode_from_bytes(...)` into `meshtastic_Data` succeeds;
3. `decodedtmp.portnum != meshtastic_PortNum_UNKNOWN_APP`;
4. **not** a legacy DM.

Rule 4 verbatim (`Router.cpp:653-657`):

```cpp
} else if (!owner.is_licensed && isToUs(p) && decodedtmp.portnum == meshtastic_PortNum_TEXT_MESSAGE_APP) {
    LOG_WARN("Rejecting legacy DM");
    return DecodeState::DECODE_FAILURE;
```

Note it is a `return`, not a `continue`: rejecting a legacy DM **aborts the whole channel
loop**, so no later hash-colliding channel gets a turn. Ham-mode nodes (`owner.is_licensed`)
are exempt, since they cannot use PKC at all (claim 2). The effect is that an unencrypted-
sender text DM is dropped outright, forcing text DMs through PKC.

This confirms the rule recorded as pending in `specs/receive.allium`; that comment has been
updated to cite this file.

## 7. Backoff: `CWmin`/`CWmax` and the delay formulas — TRUE, values confirmed

`CWmin = 3`, `CWmax = 8` (`src/mesh/RadioInterface.h:107-108`), `pow_of_2(n)` is `1 << n`
(`src/meshUtils.h:79`), and `map()` is Arduino's integer map.

| Function | Formula | Line |
|---|---|---|
| `getTxDelayMsec` | `random(0, 2^CW) * slotTime`, `CW = map(chanUtil, 0,100, 3,8)` | `RadioInterface.cpp:780` |
| `getCWsize(snr)` | `map(snr, -20,10, 3,8)` | `:792` |
| `getTxDelayMsecWeighted` (router role) | `random(0, 2*CW) * slotTime` | `:823` |
| `getTxDelayMsecWeighted` (other roles) | `2*CWmax*slotTime + random(0, 2^CW) * slotTime` | `:823` |
| `getTxDelayMsecWeightedWorst` | `2*CWmax*slotTime + 2^CW * slotTime` | `:804` |
| `getRetransmissionMsec` | `2*airtime + (2^CW + 2*CWmax + 2^((CWmax+CWmin)/2)) * slotTime + 4500` | `:764` |

Two things worth carrying over exactly rather than "cleaning up":

- The router-role branch is `random(0, 2 * CWsize)` — **`2 × CW`, not `2^CW`**, unlike every
  other branch. Whether that is intentional or a long-standing typo, matching it is what
  interoperates.
- `PROCESSING_TIME_MSEC = 4500` (`RadioInterface.h:105`), described as empirically determined.
- Contention window widens with *channel utilisation* for our own transmissions but with
  *received SNR* for rebroadcasts — a strong signal means a longer wait, so distant nodes
  (which are the useful relays) get to speak first.

> **For #8/#15:** `random()` here is the injected-RNG point for a sans-io port; `slotTimeMsec`
> and `airTime->channelUtilizationPercent()` are injected state.

## 8. `computeSlotTimeMsec` — TRUE

`src/mesh/RadioInterface.cpp:1384`:

```cpp
float sumPropagationTurnaroundMACTime = 0.2 + 0.4 + 7; // in milliseconds
float symbolTime = pow_of_2(sf) / bw;                  // in milliseconds
if (myRegion->wideLora)
    return (NUM_SYM_CAD_24GHZ + (2 * sf + 3) / 32) * symbolTime + sumPropagationTurnaroundMACTime;
else
    return max(2.25, NUM_SYM_CAD + 0.5) * symbolTime + sumPropagationTurnaroundMACTime;
```

`NUM_SYM_CAD = 2`, `NUM_SYM_CAD_24GHZ = 4` (`RadioInterface.h:95-98`). The 7.6 ms constant is
30 km round-trip propagation (0.2) + Tx/Rx turnaround (0.4) + MAC processing (7). `bw` is in
kHz so `2^sf / bw` lands in milliseconds. The sub-GHz branch is `max(2.25, 2.5) = 2.5`
symbols today, but keep the `max` — it exists because SX127x CAD is 2.25 symbols while SX126x
is `NUM_SYM_CAD + 0.5`, and the return type is `uint32_t`, so the whole float expression
truncates.

## 9. `modemPresetToParams` — TRUE, table transcribed

`src/mesh/MeshRadio.h:203`. `wideLora` is the 2.4 GHz (SX1280) case.

| Preset | BW kHz | BW kHz (wideLora) | SF | CR |
|---|---|---|---|---|
| `SHORT_TURBO` | 500 | 1625 | 7 | 5 |
| `SHORT_FAST` | 250 | 812.5 | 7 | 5 |
| `SHORT_SLOW` | 250 | 812.5 | 8 | 5 |
| `MEDIUM_FAST` | 250 | 812.5 | 9 | 5 |
| `MEDIUM_SLOW` | 250 | 812.5 | 10 | 5 |
| `MEDIUM_TURBO` | 500 | 1625 | 9 | 5 |
| `LONG_TURBO` | 500 | 1625 | 11 | 8 |
| `LONG_MODERATE` | 125 | 406.25 | 11 | 8 |
| `LONG_SLOW` | 125 | 406.25 | 12 | 8 |
| `LONG_FAST` (and default) | 250 | 812.5 | 11 | 5 |
| `LITE_FAST` | 125 | 125 | 9 | 5 |
| `LITE_SLOW` | 125 | 125 | 10 | 5 |
| `NARROW_FAST` | 62.5 | 62.5 | 7 | 6 |
| `NARROW_SLOW` | 62.5 | 62.5 | 8 | 6 |
| `TINY_FAST` | 15.6 | 15.6 | 7 | 5 |
| `TINY_SLOW` | 15.6 | 15.6 | 8 | 6 |

`LITE_*`, `NARROW_*` and `TINY_*` ignore `wideLora`. An unrecognised preset falls through to
`LONG_FAST` silently.

## 10. `Channels::getName` preset resolution and secondary-PSK inheritance — TRUE

**Name resolution** (`src/mesh/Channels.cpp:399`). An empty `settings.name` resolves to a
name derived from *global LoRa config*, not from channel state:

```cpp
if (!*channelName) {
    if (config.lora.use_preset)
        channelName = DisplayFormatters::getModemPresetDisplayName(config.lora.modem_preset, false, config.lora.use_preset);
    else
        channelName = "Custom";
}
```

Long names, `useShortName == false`: `LongFast`, `LongSlow`, `LongMod`, `LongTurbo`,
`MediumFast`, `MediumSlow`, `MediumTurbo`, `ShortFast`, `ShortSlow`, `ShortTurbo`,
`LiteFast`, `LiteSlow`, `NarrowFast`, `NarrowSlow`, `TinyFast`, `TinySlow`; an unrecognised
preset yields `"Invalid"`, and `use_preset == false` yields `"Custom"` from an early return
(`src/DisplayFormatters.cpp`) — which is why both branches above agree.

**PSK inheritance** (`Channels.cpp:230`, `getKey`). A channel with `psk.size == 0` inherits
the primary's key only when it is a `SECONDARY`:

```cpp
if (ch.role == meshtastic_Channel_Role_SECONDARY && chIndex != primaryIndex) {
    k = getKey(primaryIndex);
} else {
    LOG_WARN("User disabled encryption");   // empty PSK on the primary means cleartext
}
```

The `chIndex != primaryIndex` guard is a recursion stop for a malformed config in which the
primary slot is itself marked `SECONDARY`. A `DISABLED` role or `!has_settings` yields
`k.length = -1`, invalid, and the channel is skipped entirely.

**Hash** (`Channels.cpp:39`, `generateHash`) — `getHash(i)` just returns the cached
`hashes[i]` (`Channels.h:113`):

```cpp
uint8_t h = xorHash((const uint8_t *)name, strlen(name));
h ^= xorHash(k.bytes, k.length);
```

with `xorHash` an XOR-fold over the bytes. Both inputs are the *resolved* ones — the
preset-derived name and the *expanded* key (short-index expansion, zero padding, or the
inherited primary key). Invalid key ⇒ hash `-1`.

> **For #14:** channel resolution cannot be a pure function of the channel table. It reads
> `config.lora.use_preset` and `config.lora.modem_preset`, and a secondary's key depends on
> `primaryIndex`. A sans-io port has to take those as explicit inputs. Note also that
> changing the modem preset silently renames every unnamed channel and therefore changes
> every one of their hashes.

## 11. The frame budget: 255 / 16 / 12, and the "251" comment is stale — TRUE

All three roots are `#define`s sitting together in `src/mesh/RadioInterface.h:20-22`:

```cpp
#define MAX_LORA_PAYLOAD_LEN 255 // max length of 255 per Semtech's datasheets on SX12xx
#define MESHTASTIC_HEADER_LENGTH 16
#define MESHTASTIC_PKC_OVERHEAD 12
```

So `239 = 255 - 16` and `227 = 239 - 12`, both confirmed. Note that **12 is upstream's
own constant**, not our arithmetic over the 8-byte tag and 4-byte extra-nonce — worth
citing that way round, because a firmware change to either component would otherwise
disagree with us silently.

The limit is enforced against the *real encoder*, not against a field capacity — and
**there are two gates, not one**, both in `perhapsEncode` and both applied to `numbytes`
from `pb_encode_to_bytes(bytes, sizeof(bytes), &meshtastic_Data_msg, &p->decoded)`
(`Router.cpp:788`):

```cpp
if (numbytes + MESHTASTIC_HEADER_LENGTH > MAX_LORA_PAYLOAD_LEN)                        // :825
    return meshtastic_Routing_Error_TOO_LARGE;                                         //  channel: <= 239

if (numbytes + MESHTASTIC_HEADER_LENGTH + MESHTASTIC_PKC_OVERHEAD > MAX_LORA_PAYLOAD_LEN)
    return meshtastic_Routing_Error_TOO_LARGE;                                         // :869 direct: <= 227
```

So the bound applies to the whole encoded `Data`, not to its `payload` field alone, and
**which** bound applies depends on the scheme. The direct gate is the enforcement of the
227 that claim 11's arithmetic derives; before this pass nothing in this repo cited it.

**Correction to an earlier reading of this claim.** This section previously cited
`signedDataFits` (`Router.cpp:749`) as "the live gate":

```cpp
return sized && encodedSize + MESHTASTIC_HEADER_LENGTH <= MAX_LORA_PAYLOAD_LEN;
```

That function asks a different question — would this body still fit *with a 64-byte
XEdDSA signature attached*, which decides whether to sign a broadcast (`:778`). It
reaches the same arithmetic as the channel gate, so the numbers were never wrong, but it
is not the check that rejects an over-large packet, and a reader following the citation
lands in the signing path. Both `perhapsEncode` gates above are the transmit checks.

**The `251` in upstream's own `.options` comment is wrong.** `mesh.options:42` says *"the
actual limit (because of header bytes) on the size of encrypted payloads is 251 bytes,
but I use 256 here"*. `255 - 16` is 239, and the live gate above uses 239. The comment is
not load-bearing — the `256` beside it is a buffer capacity, not a limit — so nothing
upstream is broken by it, but a reader reconciling these numbers meets it and has to pick
one, and the answer is the code.

> **For #20:** the two protobuf capacities are a different *kind* of quantity and sit on
> opposite sides of 239. `Data.payload max_size:233` (`mesh.options:24`) is smaller
> because `Data`'s own protobuf framing shares the same 239 bytes — upstream's comment
> says so explicitly ("ONLY the bytes that are sent inside of the Data protobuf,
> excluding protobuf overhead"). `MeshPacket.encrypted max_size:256` (`mesh.options:44`)
> is larger, an over-provisioned buffer whose stated justification — padding "to
> encryption block size" — no longer applies, since AES-CTR is a keystream XOR and
> AES-CCM uses a detached tag, so neither Meshtastic scheme pads. A payload that
> satisfies 233 can still violate 239 once `Data` is encoded around it, which is the
> check a sender owes and the reason the firmware sizes the encoder rather than trusting
> the field capacity.

**This claim has graduated into `oracle/`.** It was a set of constants rather than
behaviour, which made it the best candidate in this file, and
`meshtastic-wire/tests/oracle_layout.rs` now asserts all three roots against
`oracle/layout.cpp`'s dump of the real firmware headers — along with the derived 239 and
227, recomputed from upstream's roots rather than read from ours. Re-reading is no
longer how this claim is maintained; a firmware bump plus `oracle/run.sh` is.

The same pass took the header's own layout with it (`sizeof`, `offsetof`, the
`PACKET_FLAGS_*` masks and shift, `HOP_MAX`/`HOP_RELIABLE`, `NO_RELAY_NODE`, both
broadcast addresses, the origin-bitfield bits, and whole headers serialized by
upstream's `PacketHeader` struct). Claims 5 and 11 are therefore the two entries here
whose *byte-level* content is now machine-checked; the rest of this file remains prose
evidence, with the weaker guarantee that implies.

---

## Corrections to the previously recorded claims

1. **`relay_node = own & 0xFF` was wrong** — the zero low byte maps to `0xFF` (claim 5).
   This is the one that would have shipped as a real interop bug.
2. **"PKC failure falls through to the channel loop" was too broad** — an authenticated
   ciphertext that fails to parse is terminal (claim 1).
3. **The frame-budget gate was cited to `signedDataFits`** (`Router.cpp:749`), which is
   the XEdDSA *signing* gate, not the transmit check (claim 11). Found while implementing
   `meshtastic-wire`'s `body` module, which needed the gate the sender actually applies;
   the transmit checks are `:825` (channel) and `:869` (direct). The numbers were right
   and the attribution was not — and the direct gate, the one that enforces 227, had
   never been cited at all.

The first two were single-sourced summaries; neither would have been caught by a
round-trip test. The third stood because a citation that lands on matching arithmetic
looks correct — which is the failure mode to watch for when re-checking this file: read
the function, not just the line it points at.

## Claims that gained detail worth having

- ACKs for PKC DMs go out on **channel index 0**, not the primary index (claim 2).
- Dedup has three "seen but act anyway" escapes: hop-limit upgrade, originator
  retransmission, and the text-module `id`-only fallback (claim 3).
- The router-role backoff uses `2 × CW`, not `2^CW`, unlike every sibling formula (claim 7).
- The legacy-DM rejection `return`s rather than `continue`s, aborting the channel loop
  (claim 6).
