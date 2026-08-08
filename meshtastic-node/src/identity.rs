//! Who this node is: its keypair, the address derived from it, and the boot-time
//! decision that settles both.
//!
//! # Why identity is a decision and not a field
//!
//! Before firmware 2.8 a node's address came from its MAC — a fixed property of the
//! hardware. In 2.8 it is `crc32(public_key)` ([`PublicKey::node_num`]), so it moves
//! whenever the keypair does, and the boot path has to decide *which* keypair is in
//! force before it knows the node's own address. Upstream does that in
//! `NodeDB::generateCryptoKeyPair` (`src/mesh/NodeDB.cpp:3861`) and
//! `NodeDB::createNewIdentity` (`:3931`); [`Boot::establish`] is those two, sans-io.
//!
//! # The decision, in upstream's order
//!
//! 1. **Refuse outright** if the config forbids minting — a licensed (ham) operator,
//!    or an unset LoRa region — or if this is a degraded boot. Each is a
//!    [`Declined`] reason, not an error: they are normal states.
//! 2. **Check the stored public key** against the compromised-key blocklist.
//! 3. **Pick a secret**, in priority order: one supplied out-of-band, else the stored
//!    one (unless it was found compromised), else a freshly minted pair.
//! 4. **Compare the derived address** with the one the node had, and report whether it
//!    moved — because if it did, the caller has a stale self-entry to evict.
//!
//! # What this deliberately does not do
//!
//! Persist anything, evict anything, or notify anyone. [`Established`] *reports* that
//! the address moved and that the old key was compromised; acting on either is the
//! device layer's. That split is what lets the whole decision be tested without a
//! filesystem.

mod low_entropy;

use meshtastic_crypto::{DeriveError, NodeNum, PkcCrypto, PrivateKey, PublicKey};

use low_entropy::LOW_ENTROPY_HASHES;

/// A node's own identity: the keypair, and the address that follows from it.
///
/// The address is stored rather than recomputed. It is read on essentially every
/// packet — as the `from` field, to recognise packets addressed here, and to suppress
/// duplicates — and the CRC is a bitwise loop over 32 bytes, so caching four bytes is
/// the right trade.
///
/// Not `Copy`: it holds a [`PrivateKey`], which zeroizes on drop.
#[derive(Clone)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct LocalIdentity {
    secret: PrivateKey,
    public: PublicKey,
    address: NodeNum,
}

impl LocalIdentity {
    /// Builds an identity from a keypair whose halves are already known to match.
    ///
    /// No derivation happens, so nothing checks that `public` really is `secret`'s
    /// public key. Use it when both came from the same trusted place — a config blob a
    /// previous boot wrote — and [`Boot::establish`] otherwise, which derives.
    #[must_use]
    pub fn from_keypair(secret: PrivateKey, public: PublicKey) -> Self {
        let address = public.node_num();
        Self {
            secret,
            public,
            address,
        }
    }

    /// Recovers an identity from a stored secret alone, deriving the public half.
    ///
    /// This is upstream's `regeneratePublicKey` path — what a node runs when config
    /// held a secret. Deriving rather than trusting a stored public key is also what
    /// makes the two halves consistent by construction.
    ///
    /// # Errors
    /// [`DeriveError::BlankPrivateKey`] if `secret` is the all-zero placeholder, which
    /// is how stored config represents *no keypair*; [`DeriveError::Backend`] on a
    /// backend fault.
    pub fn recover<C: PkcCrypto>(
        crypto: &C,
        secret: PrivateKey,
    ) -> Result<Self, DeriveError<C::Error>> {
        let public = crypto.public_from_private(&secret)?;
        Ok(Self::from_keypair(secret, public))
    }

    /// This node's address on the mesh.
    #[must_use]
    pub const fn address(&self) -> NodeNum {
        self.address
    }

    /// This node's public key — the thing peers need in order to send it a direct
    /// message, and the thing its address is derived from.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// This node's secret. Treat the result as secret: it is the private half of a
    /// static keypair with no forward secrecy, so a leak is retroactive.
    #[must_use]
    pub const fn secret(&self) -> &PrivateKey {
        &self.secret
    }
}

/// Where the keypair in force came from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum KeySource {
    /// A secret handed in out-of-band — provisioning, or an admin message carrying
    /// one. Takes priority over anything stored, and over minting.
    Supplied,
    /// The secret config already held, with its public half re-derived.
    Stored,
    /// Freshly minted, because nothing usable was stored.
    Minted,
}

/// Whether the derived address differs from the one the node had.
///
/// The caller cares because upstream does something on a move that it does not do
/// otherwise: `createNewIdentity` *removes* the old node entry rather than retiring it
/// in place, having learned that a flagged-but-present ghost of yourself survives
/// cleanup, is still streamed to clients, and makes every direct message aimed at it
/// fail forever (`NodeDB.cpp:3940-3948`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
// Deliberately *not* `#[non_exhaustive]`: these three exhaust the comparison between
// an `Option<NodeNum>` and a derived one, so there is no fourth to add, and forcing
// every caller's `match` to carry an unreachable wildcard would cost more than the
// flexibility is worth. `Declined` and `KeySource` keep it — those can genuinely grow.
pub enum AddressChange {
    /// The node had no address before. Nothing to evict.
    FirstBoot,
    /// The derived address is the one the node already had. Upstream returns early
    /// here and touches nothing.
    Unchanged,
    /// The address moved. The caller must drop the self-entry under `previous`.
    Moved {
        /// The address that is no longer this node's.
        previous: NodeNum,
    },
}

impl AddressChange {
    /// Whether the caller has a stale self-entry to evict.
    #[must_use]
    pub const fn needs_eviction(&self) -> bool {
        matches!(self, Self::Moved { .. })
    }
}

/// Why no keypair was established. Each is a normal state, not a fault.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum Declined {
    /// Config failed to decode this boot, so the stored keypair is not in RAM.
    ///
    /// Minting one here would change the node's address and orphan it on the mesh over
    /// what may be a transient read failure, so upstream skips keygen entirely and
    /// boots degraded and radio-silent (`NodeDB.cpp:441-443`, `:2357-2366`). The node
    /// keeps whatever address it had; a clean boot heals it.
    ConfigDecodeFailed,
    /// The operator is licensed (amateur radio), where encryption is not permitted, so
    /// upstream does not generate PKI keys at all.
    Licensed,
    /// The LoRa region is not configured yet, so the node is not yet a participant.
    RegionUnset,
    /// There was no usable stored secret and no way to mint one, because
    /// [`Boot::establish_without_minting`] was used (or the `rng` feature is off).
    ///
    /// Not an error: it is a property of how the caller built this crate, not a fault
    /// at runtime, and the recourse — enable `rng`, or supply a secret — is a build or
    /// provisioning decision rather than something to recover from here.
    MintUnavailable,
}

/// A keypair is in force, plus what the caller has to act on.
#[derive(Clone)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Established {
    identity: LocalIdentity,
    source: KeySource,
    change: AddressChange,
    replaced_compromised_key: bool,
}

impl Established {
    /// The identity now in force.
    #[must_use]
    pub const fn identity(&self) -> &LocalIdentity {
        &self.identity
    }

    /// Consumes this and returns the identity, for a caller that has already handled
    /// the rest.
    #[must_use]
    pub fn into_identity(self) -> LocalIdentity {
        self.identity
    }

    /// Where the keypair came from. A caller persists config on anything but
    /// [`KeySource::Stored`] — that one changed nothing on disk.
    #[must_use]
    pub const fn source(&self) -> KeySource {
        self.source
    }

    /// Whether the address moved, and from what.
    #[must_use]
    pub const fn change(&self) -> AddressChange {
        self.change
    }

    /// Whether the stored public key was on the compromised-key blocklist.
    ///
    /// Reported separately from [`KeySource`] on purpose: upstream keeps the flag set
    /// even after regenerating, so the user still gets the "compromised keys were
    /// detected and regenerated" warning (`NodeDB.cpp:3874-3877`). A caller that folded
    /// this into "did we mint" would lose exactly that.
    #[must_use]
    pub const fn replaced_compromised_key(&self) -> bool {
        self.replaced_compromised_key
    }
}

/// The result of the boot-time identity decision.
#[derive(Clone)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
// Not `#[non_exhaustive]`, for the reason on `AddressChange`: either a keypair is in
// force or it is not. Growth happens inside `Declined`, which is non-exhaustive.
pub enum Outcome {
    /// A keypair is in force.
    Established(Established),
    /// No keypair, for a reason that is not a failure. The node keeps whatever address
    /// it had, which may be none.
    Declined(Declined),
}

/// Everything the boot-time identity decision reads.
///
/// Built rather than constructed field-by-field so the defaults are the cautious ones:
/// a `Boot` that is not told the region is configured will decline to mint, which is
/// upstream's behaviour for an unset region and the safe direction to be wrong in.
///
/// Borrows its key material — the caller owns the config it loaded, and an identity
/// that is not established should not have consumed it.
#[derive(Clone, Copy)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Boot<'a> {
    previous_address: Option<NodeNum>,
    stored_secret: Option<&'a PrivateKey>,
    stored_public: Option<&'a PublicKey>,
    supplied_secret: Option<&'a PrivateKey>,
    licensed: bool,
    region_configured: bool,
    config_decode_failed: bool,
}

impl<'a> Boot<'a> {
    /// A node with no prior address — first boot, or a factory reset.
    #[must_use]
    pub const fn first() -> Self {
        Self {
            previous_address: None,
            stored_secret: None,
            stored_public: None,
            supplied_secret: None,
            licensed: false,
            region_configured: false,
            config_decode_failed: false,
        }
    }

    /// A node that already has an address, from a previous boot.
    #[must_use]
    pub const fn resuming(previous_address: NodeNum) -> Self {
        Self {
            previous_address: Some(previous_address),
            ..Self::first()
        }
    }

    /// The secret config held, if any.
    ///
    /// Pass `None` — or do not call this — when config had no keypair. Upstream tests
    /// `private_key.size == 32`, so "absent" and "present but unusable" are different
    /// states: a present-but-all-zero secret is a failure to derive, not a reason to
    /// mint. [`Boot::establish`] reproduces that.
    #[must_use]
    pub const fn with_stored_secret(mut self, secret: &'a PrivateKey) -> Self {
        self.stored_secret = Some(secret);
        self
    }

    /// The public key config held, if any.
    ///
    /// Used **only** for the compromised-key check — the public half in force is always
    /// re-derived from the secret, never taken from here. Upstream is the same: the
    /// low-entropy test reads `config.security.public_key`, while `regeneratePublicKey`
    /// overwrites it.
    #[must_use]
    pub const fn with_stored_public(mut self, public: &'a PublicKey) -> Self {
        self.stored_public = Some(public);
        self
    }

    /// A secret supplied out-of-band, which takes priority over anything stored.
    ///
    /// Upstream's `generateCryptoKeyPair(privateKey)` argument: provisioning, or an
    /// admin message carrying a key. Note that a supplied secret is used **as given**,
    /// so an unclamped one derives a different public key here than on real hardware —
    /// see the clamping note in `meshtastic-crypto`'s README.
    #[must_use]
    pub const fn with_supplied_secret(mut self, secret: &'a PrivateKey) -> Self {
        self.supplied_secret = Some(secret);
        self
    }

    /// Whether the operator is licensed (amateur radio). Licensed operation forbids
    /// encryption, so upstream generates no PKI keys.
    #[must_use]
    pub const fn licensed(mut self, licensed: bool) -> Self {
        self.licensed = licensed;
        self
    }

    /// Whether the LoRa region has been configured. Defaults to `false`, which
    /// declines — matching upstream's refusal for `RegionCode_UNSET`.
    #[must_use]
    pub const fn region_configured(mut self, configured: bool) -> Self {
        self.region_configured = configured;
        self
    }

    /// Marks this as a degraded boot: config was present but would not decode.
    ///
    /// Freezes identity. See [`Declined::ConfigDecodeFailed`] for why this is not the
    /// same as having no config.
    #[must_use]
    pub const fn config_decode_failed(mut self, failed: bool) -> Self {
        self.config_decode_failed = failed;
        self
    }

    /// Runs the boot-time identity decision.
    ///
    /// Bounded on [`PkcCrypto`] rather than on the two fine-grained traits it actually
    /// uses ([`KeyAgreement`](meshtastic_crypto::KeyAgreement) and
    /// [`Sha256Backend`](meshtastic_crypto::Sha256Backend)) because those carry
    /// independent error types, and naming both would put two type parameters and a
    /// two-parameter error into every signature above this one. The bound is honest
    /// besides: a 2.8 node cannot have an address without an X25519 keypair, so there
    /// is no identity-having node that lacks PKC.
    ///
    /// The RNG is consumed only if the decision actually reaches the minting branch —
    /// a node recovering a stored keypair draws no entropy and performs one scalar
    /// multiplication, not two.
    ///
    /// # Errors
    /// [`DeriveError::BlankPrivateKey`] if the secret selected for derivation is the
    /// all-zero placeholder; [`DeriveError::Backend`] on a backend fault, including
    /// from the SHA-256 the compromised-key check needs.
    #[cfg(feature = "rng")]
    pub fn establish<C, R>(&self, crypto: &C, rng: &mut R) -> Result<Outcome, DeriveError<C::Error>>
    where
        C: PkcCrypto,
        R: meshtastic_crypto::rand_core::CryptoRng,
    {
        let mut draw = || PrivateKey::random(rng);
        self.decide(crypto, Some(&mut draw))
    }

    /// The same decision, for a build that cannot mint.
    ///
    /// Identical to [`Boot::establish`] except that the branch which would have minted
    /// returns [`Declined::MintUnavailable`] instead. Useful for a provisioned device
    /// with no entropy source, where minting would be wrong rather than merely
    /// unavailable.
    ///
    /// # Errors
    /// As [`Boot::establish`].
    pub fn establish_without_minting<C: PkcCrypto>(
        &self,
        crypto: &C,
    ) -> Result<Outcome, DeriveError<C::Error>> {
        self.decide(crypto, None)
    }

    /// The shared decision tree.
    ///
    /// `mint_secret` is a `dyn FnMut` rather than a generic RNG so this one body serves
    /// both entry points: the RNG type appears only in [`Boot::establish`]'s signature,
    /// which is `rng`-gated, and nothing here needs to name `rand_core` at all.
    fn decide<C: PkcCrypto>(
        &self,
        crypto: &C,
        mint_secret: Option<&mut dyn FnMut() -> PrivateKey>,
    ) -> Result<Outcome, DeriveError<C::Error>> {
        // 1. The refusals, in upstream's order: the degraded-boot skip happens at the
        //    call site (`if (!configDecodeFailed)`), the other two inside.
        if self.config_decode_failed {
            return Ok(Outcome::Declined(Declined::ConfigDecodeFailed));
        }
        if self.licensed {
            return Ok(Outcome::Declined(Declined::Licensed));
        }
        if !self.region_configured {
            return Ok(Outcome::Declined(Declined::RegionUnset));
        }

        // 2. The compromised-key check, on the *stored public key*. Computed before the
        //    branch and reported regardless of which branch runs, because upstream
        //    keeps the flag for the user notification even after regenerating.
        let compromised = match self.stored_public {
            Some(public) => is_low_entropy(crypto, public)?,
            None => false,
        };

        // 3. Pick a secret. Supplied wins; then stored, unless it is compromised;
        //    then mint.
        let (identity, source) = match (self.supplied_secret, self.stored_secret, compromised) {
            (Some(supplied), _, _) => (
                LocalIdentity::recover(crypto, supplied.clone())?,
                KeySource::Supplied,
            ),
            (None, Some(stored), false) => (
                LocalIdentity::recover(crypto, stored.clone())?,
                KeySource::Stored,
            ),
            (None, _, _) => match mint_secret {
                Some(draw) => {
                    let secret = draw();
                    let public = crypto.public_from_private(&secret)?;
                    (
                        LocalIdentity::from_keypair(secret, public),
                        KeySource::Minted,
                    )
                }
                None => return Ok(Outcome::Declined(Declined::MintUnavailable)),
            },
        };

        // 4. Did the address move?
        let change = match self.previous_address {
            None => AddressChange::FirstBoot,
            Some(previous) if previous == identity.address() => AddressChange::Unchanged,
            Some(previous) => AddressChange::Moved { previous },
        };

        Ok(Outcome::Established(Established {
            identity,
            source,
            change,
            replaced_compromised_key: compromised,
        }))
    }
}

/// Whether a stored public key is on upstream's compromised-key blocklist.
///
/// `sha256(public_key) ∈ LOW_ENTROPY_HASHES`, exactly as
/// `NodeDB::checkLowEntropyPublicKey` computes it (`NodeDB.cpp:3845-3858`): the digest
/// is over the 32 key bytes, not over any framing.
fn is_low_entropy<C: PkcCrypto>(
    crypto: &C,
    public: &PublicKey,
) -> Result<bool, DeriveError<C::Error>> {
    let digest = crypto
        .sha256(public.as_bytes())
        .map_err(DeriveError::Backend)?;
    Ok(LOW_ENTROPY_HASHES.contains(&digest))
}
