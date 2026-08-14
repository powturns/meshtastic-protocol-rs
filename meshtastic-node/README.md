# meshtastic-node

Meshtastic **endpoint** state: the node this code is running on. Packets that
originate here and packets that terminate here.

Relaying other people's traffic — managed flooding, relayer history, next-hop
selection, rebroadcast — is a different concern and will be a different crate. Mesh
will depend on node, not the other way round, which is how upstream splits it too
(`Router` holds the encode/decode; `FloodingRouter : Router` adds dedup-filtering and
rebroadcast).

Sans-io throughout: no I/O, no clock, no global entropy. Time and randomness are
injected, the crypto backend is a parameter, and persistence is the caller's. This
crate decides what should happen and reports it.

## What exists today

`identity` — who this node is. `channels` — the eight channel slots and the hash a
receiver narrows on. `receive` — the trial-decrypt loop that turns a frame into a
`Data`, or decides it was never for us.

### identity

A Meshtastic 2.8 node's address is `crc32(public_key)`, so "who am I" and "what is my
keypair" are the same question, and it has to be answered before the node can put its
own address in a header. `Boot::establish` is upstream's
`NodeDB::generateCryptoKeyPair` + `NodeDB::createNewIdentity`, with the state taken out:

```rust,ignore
let outcome = Boot::resuming(previous_address)
    .region_configured(true)
    .with_stored_secret(&secret_from_config)
    .with_stored_public(&public_from_config)
    .establish(&crypto, &mut trng)?;
```

The decision, in upstream's order:

1. **Refuse outright** on a degraded boot, a licensed operator, or an unset region.
2. **Check the stored public key** against the compromised-key blocklist.
3. **Pick a secret** — supplied out-of-band, else stored (unless compromised), else
   mint.
4. **Compare the derived address** with the one the node had.

### channels

Eight slots, each `Disabled`, `Primary` or `Secondary`, and the 1-byte hash a frame
header carries so a receiver knows which keys are worth trying.

The hash is `xorHash(name) ^ xorHash(key)` — but **both operands are resolved, not
literal**, and that is where a port goes wrong:

- **The name is the effective name.** An empty name does not fold as the empty string;
  upstream substitutes the modem preset's display name, so the default channel hashes
  as though it were called `"LongFast"`. The legacy literal `"Default"` normalises to
  empty first, so it lands on the same byte.
- **The key is the expanded key.** A one-byte PSK indexes the default key, a short PSK
  is zero-padded to 16 or 32 bytes, and a `Secondary` with no PSK borrows the
  primary's — so a channel's hash can depend on a slot other than itself.

Every one of those is pinned in `tests/oracle_channels.rs` against values produced by
calling the firmware's own `Channels::fixupChannel`, because a wrong hash is the
self-consistent kind of wrong: two nodes running the same wrong rule hear each other
fine and no real device.

`ChannelTable::new` takes the resolved default name as an **input**. Resolving it needs
the modem-preset table, and this crate holds no preset tables by design —
`meshtastic-radio` is deferred, and a partial copy here is how that decision would get
undone by accident. The strings to pass are in the fixture, straight from
`DisplayFormatters::getModemPresetDisplayName`.

`matching()` yields *every* slot whose hash matches, in slot order: one byte over eight
slots collides, and a neighbour's channel can collide with ours, so channel selection is
a filter the receive path tries in turn — not a lookup.

### receive

Upstream's `Router::perhapsDecode` (`Router.cpp:554-665`), sans-io. Two paths tried in
order: PKC behind a five-part gate, then the channel loop over every hash-matching slot.

```rust,ignore
let rx = Receiver::new(&identity, &channels, &channel_cipher, &direct, &peer_keys)
    .with_admin_keys(&admin_keys);

match rx.receive(&header, &ciphertext, &mut body) {
    Reception::Accepted(Accepted::Direct { sender_key, .. }) => { /* authenticated */ }
    Reception::Accepted(Accepted::Channel { index, .. }) => { /* parsed, not verified */ }
    Reception::Discarded(reason) => { /* not ours, or nothing decoded */ }
}
```

**Acceptance on the channel path is a heuristic, not a verification.** AES-CTR has no
tag: a candidate is accepted because its plaintext *parsed* as a `Data` with a known
portnum. Random bytes do that at a low but non-zero rate, and with `k` hash-colliding
channels the rate multiplies by `k`. `Accepted` keeps `Direct` and `Channel` apart so a
caller cannot read the weaker claim as the stronger one — and `Discarded::NoChannelDecoded`
is deliberately *not* named like an authentication failure, because there is no
authentication to fail.

A node that does no PKC uses `Receiver::channel_only`, which links no AES-CCM, no X25519
and no SHA-256. That is why this takes two backend parameters rather than one: the direct
path is roughly three times the code size of the path a channel-only node uses.

## Three rules that are easy to lose in a port

**A degraded boot freezes identity.** If config was present but would not decode, the
keypair is not in RAM. Minting one would change the node's address and orphan it on the
mesh over what may be a transient read failure, so upstream skips keygen entirely and
boots radio-silent (`NodeDB.cpp:441-443`). `Declined::ConfigDecodeFailed` says so
explicitly rather than leaving it to a caller to remember. Note this is *not* the same
as having no config at all: an absent config is a first boot, and mints normally.

**A moved address needs the old entry removed, not retired.** `createNewIdentity`
deletes the old node record. Upstream previously flagged it as ignored instead, and
learned that a keyless ghost of yourself survives cleanup, is still streamed to clients,
and makes every direct message aimed at it fail forever
(`NodeDB.cpp:3940-3948`). `AddressChange::Moved` carries the previous address so the
caller can do it; `needs_eviction()` is the predicate.

**"No stored keypair" and "a stored all-zero keypair" are different.** Upstream tests
`private_key.size == 32`, not blankness, so an all-zero secret of the right size is a
failure to derive rather than a reason to mint. Reproduced: pass no stored secret to
mean "none", and a blank one yields `DeriveError::BlankPrivateKey`.

**A disabled slot is not a cleartext slot.** Both have "no key" loosely, and collapsing
them would let a disabled channel accept traffic in the clear. `key()` returns `None`
for disabled and `Some(ChannelKey::Cleartext)` for cleartext.

**The no-primary repair is not arbitrary.** If no slot claims `Primary`, upstream
promotes the `Secondary` at the current primary index — keeping its key material — and
otherwise resets to slot 0 *without* promoting it, because promoting a zeroed disabled
slot would produce a plaintext primary. `fixup()` returns which happened.

**A PKC decrypt that authenticates but fails to parse aborts everything.** It does not
fall through to the channel loop: the AEAD already proved who produced those bytes, so no
other key could decode them and the payload is simply malformed (`Router.cpp:623-628`).
Falling through would let a channel key "decode" a message authenticated to someone else.

**A rejected legacy DM aborts the loop, not the iteration.** An unlicensed node that
finds a `TEXT_MESSAGE_APP` addressed to itself on a *channel* refuses it — text DMs must
be PKC — and upstream `return`s rather than `continue`s (`Router.cpp:653-656`). A port
using `continue` would let the next hash-colliding channel accept the very message the
rule exists to reject.

**Every attempt starts from a fresh copy of the ciphertext.** This matters more than it
looks: the PKC path *zeroes* its buffer on tag failure, so decrypting in place would hand
the channel loop 239 zero bytes after one failed direct-message attempt. The caller's
buffer is never written at all.

## The compromised-key blocklist

A firmware bug once produced keypairs with far too little entropy, and devices flashed
in that window are still out there. `checkLowEntropyPublicKey` SHA-256s the stored
public key and, if the digest is on a 24-entry list, forces a new keypair — and
therefore a new address.

`src/identity/low_entropy.rs` is **generated from the parity fixture, not hand-typed**.
The table is data rather than behaviour: SHA-256 cannot be inverted to produce a key
landing on a given entry, so there is nothing to compare by running it. What the oracle
does instead is have the compiler read upstream's own declaration
(`oracle/identity.cpp` walks `LOW_ENTROPY_HASHES` itself), and the library's unit tests
assert this module matches entry for entry, plus the count separately so a truncated
fixture cannot pass. Upstream has added entries repeatedly; when it does again, that
test fails until the module is regenerated.

The *branch* is still tested behaviourally, with a backend whose `sha256` reports a
blocklisted digest while everything else stays the real software implementation.

## Why `PkcCrypto`

`Boot::establish` binds `PkcCrypto` rather than the two fine-grained traits it uses
(`KeyAgreement` for the derivation, `Sha256Backend` for the blocklist). Those carry
independent error types, so naming both would put two type parameters and a
two-parameter error into every signature above this one — the parameter explosion
`meshtastic-crypto`'s `pkc` module exists to prevent.

The bound is honest besides: a 2.8 node cannot have an address without an X25519
keypair, so there is no identity-having node that lacks PKC.

## Features

All additive, all off by default.

| Feature | Effect |
|---|---|
| `debug` | `Debug`, `Display`, `core::error::Error` |
| `std` | implies `debug` |
| `defmt` | `defmt::Format` on the public types |
| `rng` | `Boot::establish`, which can mint a fresh keypair |

Without `rng`, `Boot::establish_without_minting` still recovers a stored or supplied
keypair; the branch that would have minted returns `Declined::MintUnavailable`.

## Status

Identity, the channel table, and the receive path's trial-decrypt loop. Still to come:
the delivery-dedup cache, the send path, and the surrounding state machines in
`specs/send.allium` and `specs/receive.allium`.
