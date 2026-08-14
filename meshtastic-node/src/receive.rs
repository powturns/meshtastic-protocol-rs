//! The trial-decrypt loop: turning a received frame into a `Data`, or deciding it was
//! never for us.
//!
//! This is upstream's `Router::perhapsDecode` (`Router.cpp:554-665`), sans-io. It reads
//! a frame header and its ciphertext, consults the identity and the channel table, and
//! reports one of [`Reception`]'s outcomes. It performs no I/O, mutates nothing the
//! caller owns, and decides nothing about what to do next.
//!
//! # Two paths, tried in order
//!
//! **PKC first**, but only behind a five-part gate: the header's channel hash is 0, the
//! frame is addressed to *us* specifically (not broadcast, and not the reserved address
//! 0), and the ciphertext is strictly longer than the 12-byte PKC overhead. Miss any
//! part and the frame is not a direct message, whatever it looks like. Candidate keys
//! are the sender's, then each configured admin key — AES-CCM's tag is what rejects the
//! wrong ones, so trying several is safe.
//!
//! **Then the channel loop**: every slot whose hash matches the header byte, in slot
//! order, AES-CTR-decrypted and parsed until one yields a `Data`.
//!
//! # Acceptance on the channel path is a heuristic, not a verification
//!
//! AES-CTR has no authentication tag. A channel candidate is accepted because its
//! plaintext *parsed* as a `Data` with a known portnum — nothing more. Random bytes
//! parse as a valid `Data` at a low but non-zero rate, and with `k` hash-colliding
//! channels that rate multiplies by `k`. So an accepted channel frame means "these
//! bytes parsed under a key we hold", which is a much weaker claim than the PKC path's
//! "AES-CCM authenticated this to a specific sender". [`Accepted`] keeps the two apart
//! so a caller cannot read one as the other.
//!
//! # Three rules a port loses
//!
//! * **A PKC decrypt that authenticates but fails to parse aborts the whole thing.**
//!   It does not fall through to the channel loop. The AEAD already proved these bytes
//!   were produced by the holder of that key, so no other candidate could decode them —
//!   the payload is simply malformed (`Router.cpp:623-628`). Falling through would let
//!   a channel key "decode" a message that was authenticated to someone else.
//! * **A rejected legacy direct message aborts the loop, not the iteration.** An
//!   unlicensed node that finds a `TEXT_MESSAGE_APP` addressed to itself on a *channel*
//!   refuses it — text DMs must be PKC by now — and upstream `return`s rather than
//!   `continue`s (`Router.cpp:653-656`). A port that used `continue` would let the next
//!   hash-colliding channel accept the very message the rule exists to reject.
//! * **Each attempt starts from a fresh copy of the ciphertext.** Upstream decrypts
//!   into a scratch buffer for exactly this reason. It matters more here than it looks:
//!   the PKC path *zeroes* its buffer on tag failure, so a port that decrypted in place
//!   would hand the channel loop 239 zero bytes after a single failed direct-message
//!   attempt.

use meshtastic_crypto::budget::{MAX_ENCRYPTED_PAYLOAD, PKC_OVERHEAD};
use meshtastic_crypto::{
    ChannelCipher, ChannelCipherBackend, DirectCipher, DirectError, NodeNum, PkcCrypto, PublicKey,
};
use meshtastic_proto::meshtastic_::{Data, PortNum};
use meshtastic_wire::{BROADCAST, BROADCAST_NO_LORA, FrameHeader, body};

use crate::channels::ChannelTable;
use crate::identity::LocalIdentity;

/// Admin public keys a direct message may be authenticated against, beyond the
/// sender's own — upstream's `config.security.admin_key[3]`.
pub const MAX_ADMIN_KEYS: usize = 3;

/// The application's store of peer public keys.
///
/// This crate never learns, stores or looks up peer keys — exactly as it never reads a
/// clock. Where they come from is the caller's problem, and worth being clear-eyed
/// about: in real Meshtastic they arrive in *unauthenticated* NodeInfo broadcasts, so
/// PKC authenticates "whoever's key you recorded", not the node.
pub trait PeerKeys {
    /// The public key recorded for `node`, if any.
    fn public_key(&self, node: NodeNum) -> Option<PublicKey>;
}

impl<F: Fn(NodeNum) -> Option<PublicKey>> PeerKeys for F {
    fn public_key(&self, node: NodeNum) -> Option<PublicKey> {
        self(node)
    }
}

/// A store with no keys in it — a node that does no PKC.
#[derive(Clone, Copy, Default)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NoPeerKeys;

impl PeerKeys for NoPeerKeys {
    fn public_key(&self, _node: NodeNum) -> Option<PublicKey> {
        None
    }
}

/// How an accepted frame was protected. The two carry very different guarantees; see
/// the module docs.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum Accepted {
    /// AES-256-CCM authenticated this to the holder of `sender_key`. Confidential and
    /// authenticated, but with no forward secrecy and no replay protection.
    Direct {
        /// The key the ciphertext authenticated against.
        sender_key: PublicKey,
        /// Whether it was an admin key rather than the sender's recorded key. Upstream
        /// persists the key for the sender when this happens, since `from` is bound
        /// into the AEAD nonce and a trusted admin therefore authenticated it.
        via_admin_key: bool,
    },
    /// A channel slot's key produced bytes that parsed. Confidential to holders of that
    /// PSK and nothing more — unauthenticated and malleable.
    Channel {
        /// The slot that decoded it. Note this is an *index*, not the header's hash;
        /// upstream overwrites the hash field with the index at this point too.
        index: usize,
        /// The channel was configured for cleartext, so the payload had no protection
        /// of any kind.
        cleartext: bool,
    },
}

/// Why a frame yielded nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum Discarded {
    /// Neither addressed to this node nor matching any channel we hold. Not an error —
    /// most of what a mesh node hears is other people's traffic.
    NotAddressed,
    /// The frame was a direct message to us, AES-CCM authenticated it, and the
    /// plaintext was still not a parseable `Data`. Genuinely malformed: no other key
    /// could have produced it.
    MalformedAfterAuth,
    /// A direct message to us that no key we hold could authenticate, and which no
    /// channel decoded either.
    UnknownSenderKey,
    /// Hash-matching channels existed but none produced a parseable `Data`. Usually
    /// mundane — a neighbour's channel whose hash byte collides with ours. This is
    /// **not** the channel-path equivalent of an authentication failure and must not be
    /// reported as one.
    NoChannelDecoded,
    /// A text message addressed to us arrived on a channel rather than by PKC. Refused
    /// outright, and the loop stops rather than trying the next colliding channel.
    LegacyDirectMessage,
    /// The ciphertext was longer than a LoRa frame can carry.
    Oversized,
}

/// What a received frame turned out to be.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Reception {
    /// The body was decoded; see [`Accepted`] for what that is worth.
    Accepted(Accepted),
    /// Nothing was decoded.
    Discarded(Discarded),
}

/// Everything the receive path reads, gathered once so the per-frame call is short.
///
/// Two backend parameters rather than one, deliberately. The channel path needs only
/// AES-CTR and the direct path needs AES-CCM + X25519 + SHA-256; folding them together
/// would force a channel-only node to supply and link cryptography it never calls,
/// which is roughly three times the code size of the path it does use. A node that does
/// no PKC uses [`Receiver::channel_only`].
pub struct Receiver<'a, B: ChannelCipherBackend, C: PkcCrypto, K> {
    identity: &'a LocalIdentity,
    channels: &'a ChannelTable,
    channel_cipher: &'a ChannelCipher<B>,
    direct: Option<&'a DirectCipher<C>>,
    peer_keys: &'a K,
    admin_keys: &'a [PublicKey],
}

impl<'a, B, C, K> Receiver<'a, B, C, K>
where
    B: ChannelCipherBackend,
    C: PkcCrypto,
    K: PeerKeys,
{
    /// A receiver that tries both paths.
    pub fn new(
        identity: &'a LocalIdentity,
        channels: &'a ChannelTable,
        channel_cipher: &'a ChannelCipher<B>,
        direct: &'a DirectCipher<C>,
        peer_keys: &'a K,
    ) -> Self {
        Self {
            identity,
            channels,
            channel_cipher,
            direct: Some(direct),
            peer_keys,
            admin_keys: &[],
        }
    }

    /// Admin keys a direct message may authenticate against, beyond the sender's own.
    ///
    /// Upstream allows three (`config.security.admin_key[3]`); more than
    /// [`MAX_ADMIN_KEYS`] are ignored rather than rejected, because a config carrying
    /// extras should not make the node deaf.
    #[must_use]
    pub fn with_admin_keys(mut self, keys: &'a [PublicKey]) -> Self {
        self.admin_keys = keys;
        self
    }

    /// Decodes one frame.
    ///
    /// `ciphertext` is **not** modified: every decrypt attempt runs against a fresh
    /// copy in an internal scratch buffer, so a caller may retry, log or forward the
    /// frame afterwards. On [`Reception::Accepted`], `body` holds the decoded message;
    /// otherwise `body` is left reset rather than half-filled.
    pub fn receive(&self, header: &FrameHeader, ciphertext: &[u8], body: &mut Data) -> Reception {
        *body = Data::default();

        if ciphertext.len() > MAX_ENCRYPTED_PAYLOAD {
            return Reception::Discarded(Discarded::Oversized);
        }

        // One scratch buffer for the whole call. Upstream's `bytes[256]` serves the
        // same purpose: a decrypt attempt must never consume its own previous output,
        // and the PKC path zeroes its buffer on tag failure.
        let mut scratch = [0u8; MAX_ENCRYPTED_PAYLOAD];

        let addressed_to_us = header.to() == self.identity.address();

        if let Some(outcome) = self.try_direct(header, ciphertext, &mut scratch, body) {
            return outcome;
        }

        match self.try_channels(header, ciphertext, &mut scratch, body, addressed_to_us) {
            Some(outcome) => outcome,
            None => {
                *body = Data::default();
                // Distinguish "a direct message we could not authenticate" from "not
                // ours". Both end here, but only the first is worth a user-visible
                // "you are missing this peer's key".
                if addressed_to_us && header.channel_hash() == meshtastic_crypto::ChannelHash(0) {
                    Reception::Discarded(Discarded::UnknownSenderKey)
                } else if self
                    .channels
                    .matching(header.channel_hash())
                    .next()
                    .is_some()
                {
                    Reception::Discarded(Discarded::NoChannelDecoded)
                } else {
                    Reception::Discarded(Discarded::NotAddressed)
                }
            }
        }
    }

    /// Whether this frame is even a candidate for the PKC path.
    ///
    /// Upstream's gate, unpacked (`Router.cpp:581-582`). The `to > 0` term is not
    /// redundant with the broadcast checks: address 0 is "unset", and treating it as a
    /// destination would let an uninitialised sender's frame be decrypted as though it
    /// were addressed here. `>` rather than `>=` on the overhead: a ciphertext of
    /// exactly 12 bytes carries a zero-length body, which is not a `Data`.
    fn direct_gate(&self, header: &FrameHeader, ciphertext: &[u8]) -> bool {
        header.channel_hash() == meshtastic_crypto::ChannelHash(0)
            && header.to() == self.identity.address()
            && header.to() != NodeNum(0)
            && header.to() != BROADCAST
            && header.to() != BROADCAST_NO_LORA
            && ciphertext.len() > PKC_OVERHEAD
    }

    /// The PKC path. `None` means "not decrypted, fall through to the channel loop";
    /// `Some` is a final answer either way.
    fn try_direct(
        &self,
        header: &FrameHeader,
        ciphertext: &[u8],
        scratch: &mut [u8; MAX_ENCRYPTED_PAYLOAD],
        body: &mut Data,
    ) -> Option<Reception> {
        let direct = self.direct?;
        if !self.direct_gate(header, ciphertext) {
            return None;
        }

        // Sender's recorded key first, then admin keys. The AEAD tag is what rejects a
        // wrong candidate, so trying several leaks nothing and forges nothing.
        let sender = self.peer_keys.public_key(header.from());
        let candidates = sender.iter().map(|k| (*k, false)).chain(
            self.admin_keys
                .iter()
                .take(MAX_ADMIN_KEYS)
                .map(|k| (*k, true)),
        );

        for (key, via_admin_key) in candidates {
            let len = ciphertext.len();
            scratch[..len].copy_from_slice(ciphertext);

            let plaintext_len = match direct.decrypt(
                self.identity.secret(),
                &key,
                header.id(),
                header.from(),
                &mut scratch[..len],
                len,
            ) {
                Ok(n) => n,
                // A wrong candidate, a weak key, or a backend fault: none of them is a
                // verdict on the frame, so keep trying and then fall through.
                Err(DirectError::AuthFailed | DirectError::WeakPublicKey) => continue,
                Err(_) => continue,
            };

            // Authenticated. From here the answer is final: no other key could have
            // produced these bytes, so a parse failure means the payload is malformed
            // rather than that we picked the wrong key.
            return Some(match body::decode(body, &scratch[..plaintext_len]) {
                Ok(()) => Reception::Accepted(Accepted::Direct {
                    sender_key: key,
                    via_admin_key,
                }),
                Err(_) => {
                    *body = Data::default();
                    Reception::Discarded(Discarded::MalformedAfterAuth)
                }
            });
        }

        None
    }

    /// The channel loop. `None` means nothing decoded; `Some` is a final answer.
    fn try_channels(
        &self,
        header: &FrameHeader,
        ciphertext: &[u8],
        scratch: &mut [u8; MAX_ENCRYPTED_PAYLOAD],
        body: &mut Data,
        addressed_to_us: bool,
    ) -> Option<Reception> {
        let len = ciphertext.len();

        for index in self.channels.matching(header.channel_hash()) {
            let Ok(Some(key)) = self.channels.key(index) else {
                // `matching` already filtered these out; belt and braces, and it keeps
                // one malformed slot from aborting the search.
                continue;
            };

            scratch[..len].copy_from_slice(ciphertext);
            let Ok(outcome) =
                self.channel_cipher
                    .decrypt(&key, header.id(), header.from(), &mut scratch[..len])
            else {
                continue;
            };

            if body::decode(body, &scratch[..len]).is_err() {
                continue;
            }

            // A text message to us must arrive by PKC. Upstream `return`s here rather
            // than `continue`ing: the message has been read, and letting the next
            // hash-colliding channel accept it would defeat the rule entirely.
            if addressed_to_us && body.portnum == PortNum::TextMessageApp {
                *body = Data::default();
                return Some(Reception::Discarded(Discarded::LegacyDirectMessage));
            }

            return Some(Reception::Accepted(Accepted::Channel {
                index,
                cleartext: outcome.is_in_clear(),
            }));
        }

        None
    }
}

impl<'a, B: ChannelCipherBackend> Receiver<'a, B, NoPkc, NoPeerKeys> {
    /// A receiver with no direct-message path at all.
    ///
    /// For a node that does only channel traffic: it links no AES-CCM, no X25519 and no
    /// SHA-256, and every frame takes the channel loop. Frames addressed to it with a
    /// zero channel hash are reported as [`Discarded::UnknownSenderKey`], which is
    /// accurate — it holds no key that could have read them.
    pub fn channel_only(
        identity: &'a LocalIdentity,
        channels: &'a ChannelTable,
        channel_cipher: &'a ChannelCipher<B>,
    ) -> Self {
        Self {
            identity,
            channels,
            channel_cipher,
            direct: None,
            peer_keys: &NoPeerKeys,
            admin_keys: &[],
        }
    }
}

/// Uninhabited stand-in for the PKC backend of a channel-only [`Receiver`].
///
/// Exists so `channel_only` has a concrete type to name without the caller supplying a
/// crypto implementation it will never call. Being uninhabited is the point: no value
/// of this type can exist, so the direct path is not merely unused but unreachable.
#[derive(Clone, Copy)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
pub enum NoPkc {}

impl PkcCrypto for NoPkc {
    type Error = core::convert::Infallible;

    fn ccm_encrypt(
        &self,
        _key: &[u8; 32],
        _nonce: &[u8; 13],
        _buf: &mut [u8],
        _tag: &mut [u8; 8],
    ) -> Result<(), Self::Error> {
        match *self {}
    }

    fn ccm_decrypt(
        &self,
        _key: &[u8; 32],
        _nonce: &[u8; 13],
        _buf: &mut [u8],
        _tag: &[u8; 8],
    ) -> Result<(), meshtastic_crypto::AeadError<Self::Error>> {
        match *self {}
    }

    fn diffie_hellman(
        &self,
        _our_private: &meshtastic_crypto::PrivateKey,
        _their_public: &PublicKey,
    ) -> Result<[u8; 32], Self::Error> {
        match *self {}
    }

    fn sha256(&self, _input: &[u8]) -> Result<[u8; 32], Self::Error> {
        match *self {}
    }

    fn public_from_private(
        &self,
        _secret: &meshtastic_crypto::PrivateKey,
    ) -> Result<PublicKey, meshtastic_crypto::DeriveError<Self::Error>> {
        match *self {}
    }
}
