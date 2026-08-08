//! The channel table: the eight slots a node can participate in, and the 1-byte hash
//! a receiver uses to narrow which of them a frame might have arrived on.
//!
//! # The hash, and why it is not the obvious thing
//!
//! `xorHash(name) ^ xorHash(key)` (`Channels.cpp:39-52`) — an XOR fold of the channel
//! name against an XOR fold of its key. Both operands are resolved rather than literal,
//! and that is where a port goes wrong:
//!
//! * **The name is the *effective* name.** An empty name does not fold as the empty
//!   string; upstream substitutes the modem preset's display name, so the default
//!   channel hashes as though it were called `"LongFast"` (`Channels.cpp:399-415`).
//!   The literal string `"Default"` is normalised to empty first, so it lands on the
//!   same hash.
//! * **The key is the *expanded* key.** A one-byte PSK is an index into the default
//!   key, a short PSK is zero-padded to 16 or 32 bytes, and a `SECONDARY` slot with no
//!   PSK at all borrows the primary's (`Channels.cpp:230-276`). The fold runs over
//!   whatever those rules produced, padding included.
//!
//! A wrong hash is a silent interoperability failure of exactly the kind this repo
//! keeps finding: two nodes running the same wrong rule agree with each other, and a
//! round-trip test never notices. `tests/oracle_channels.rs` pins every case above
//! against values produced by calling the firmware's own `Channels::fixupChannel`.
//!
//! # Preset names are injected, not held here
//!
//! Resolving an empty name needs the modem-preset table, and this crate deliberately
//! holds no preset tables — `meshtastic-radio` is deferred until a caller actually
//! needs them, and inventing a partial copy here is how that decision gets undone by
//! accident. So [`ChannelTable`] takes the resolved default name as an input
//! ([`ChannelTable::new`]). The strings to pass are in the fixture, straight from
//! `DisplayFormatters::getModemPresetDisplayName`.
//!
//! # Hash collisions are normal
//!
//! One byte over eight slots: several channels can share a hash, and a neighbour's
//! channel can collide with ours. [`ChannelTable::matching`] therefore yields *every*
//! match in slot order, and the receive path is expected to try each in turn — which is
//! what upstream does, and why a channel frame that decodes is an accepted heuristic
//! rather than an authentication result.

use meshtastic_crypto::{ChannelHash, ChannelKey, KeyError, expand_psk};

/// Slots in the table — upstream's `MAX_NUM_CHANNELS`, which is itself derived from the
/// `ChannelFile` protobuf's `channels` array rather than declared independently.
///
/// Pinned by `tests/oracle_channels.rs`.
pub const MAX_CHANNELS: usize = 8;

/// Bytes a channel name can hold, from the `ChannelSettings.name` protobuf field
/// (12 including the NUL upstream needs; 11 usable characters).
pub const MAX_NAME_LEN: usize = 11;

/// What a slot is for. Upstream's `Channel_Role`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ChannelRole {
    /// Not in use. Has no key and no hash, so no frame can arrive on it.
    #[default]
    Disabled = 0,
    /// The node's primary channel. Exactly one slot should hold this.
    Primary = 1,
    /// An additional channel. A secondary with no PSK of its own borrows the
    /// primary's key.
    Secondary = 2,
}

/// One configured channel.
///
/// Holds what config holds — a role, a name and a raw PSK — and resolves the rest on
/// demand, because both the effective name and the expanded key depend on state outside
/// the slot (the modem preset, and the primary's key).
#[derive(Clone)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Channel {
    role: ChannelRole,
    name: heapless::String<MAX_NAME_LEN>,
    psk: heapless::Vec<u8, 32>,
}

impl Channel {
    /// A disabled slot.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            role: ChannelRole::Disabled,
            name: heapless::String::new(),
            psk: heapless::Vec::new(),
        }
    }

    /// Builds a channel from what config held.
    ///
    /// `name` is normalised the way `fixupChannel` normalises it: the legacy literal
    /// `"Default"` becomes empty, so a config written by an old firmware hashes the
    /// same as one written by a new one (`Channels.cpp:71-73`).
    ///
    /// # Errors
    /// [`ChannelError::NameTooLong`] past [`MAX_NAME_LEN`], or
    /// [`ChannelError::PskTooLong`] past 32 bytes — both the protobuf's own capacities,
    /// so a config that fits upstream fits here.
    pub fn new(role: ChannelRole, name: &str, psk: &[u8]) -> Result<Self, ChannelError> {
        // `fixupChannel` rewrites the old long spelling to the short one *before*
        // hashing, so this has to happen here rather than at the hash site.
        let name = if name == "Default" { "" } else { name };

        Ok(Self {
            role,
            name: heapless::String::try_from(name).map_err(|_| ChannelError::NameTooLong)?,
            psk: heapless::Vec::from_slice(psk).map_err(|_| ChannelError::PskTooLong)?,
        })
    }

    /// This slot's role.
    #[must_use]
    pub const fn role(&self) -> ChannelRole {
        self.role
    }

    /// The name as configured, which is empty for a channel using its preset's name.
    /// Use [`ChannelTable::effective_name`] for the string that is actually hashed.
    #[must_use]
    pub fn configured_name(&self) -> &str {
        &self.name
    }

    /// The PSK as configured, before expansion.
    #[must_use]
    pub fn configured_psk(&self) -> &[u8] {
        &self.psk
    }
}

/// Failure building a channel or a table.
// No `Hash`: it would have to come from `KeyError`, which does not derive it, and an
// error type is not a map key.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum ChannelError {
    /// The channel name exceeds [`MAX_NAME_LEN`].
    NameTooLong,
    /// The PSK exceeds the protobuf's 32-byte capacity.
    PskTooLong,
    /// A slot index was past [`MAX_CHANNELS`].
    NoSuchSlot,
    /// The PSK could not be expanded into a key.
    Key(KeyError),
}

impl From<KeyError> for ChannelError {
    fn from(e: KeyError) -> Self {
        Self::Key(e)
    }
}

#[cfg(any(feature = "debug", test))]
impl core::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NameTooLong => write!(f, "channel name exceeds {MAX_NAME_LEN} bytes"),
            Self::PskTooLong => f.write_str("pre-shared key exceeds 32 bytes"),
            Self::NoSuchSlot => write!(f, "channel index past the {MAX_CHANNELS} slots"),
            Self::Key(e) => write!(f, "channel key: {e}"),
        }
    }
}

#[cfg(any(feature = "debug", test))]
impl core::error::Error for ChannelError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Key(e) => Some(e),
            _ => None,
        }
    }
}

/// The node's eight channel slots.
///
/// Fixed-capacity and always full: a slot is `Disabled` rather than absent, so indices
/// are stable — upstream's `ChannelIndex` is a position in this array and is quoted
/// back to the phone API, so compacting the table would renumber channels.
#[derive(Clone)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ChannelTable {
    slots: [Channel; MAX_CHANNELS],
    primary: usize,
    default_name: heapless::String<MAX_NAME_LEN>,
}

impl ChannelTable {
    /// Builds an empty table whose empty-named channels hash as `default_name`.
    ///
    /// `default_name` is the modem preset's display name — `"LongFast"` for the stock
    /// configuration, or `"Custom"` when the config sets an explicit bandwidth instead
    /// of a preset. It is an input because this crate holds no preset table; see the
    /// module docs.
    ///
    /// # Errors
    /// [`ChannelError::NameTooLong`] if `default_name` exceeds [`MAX_NAME_LEN`].
    pub fn new(default_name: &str) -> Result<Self, ChannelError> {
        Ok(Self {
            slots: core::array::from_fn(|_| Channel::disabled()),
            primary: 0,
            default_name: heapless::String::try_from(default_name)
                .map_err(|_| ChannelError::NameTooLong)?,
        })
    }

    /// Installs a channel into `index`.
    ///
    /// Does not repair the table's invariants — call [`ChannelTable::fixup`] once the
    /// whole config is loaded, which is where upstream does it (`onConfigChanged`).
    ///
    /// # Errors
    /// [`ChannelError::NoSuchSlot`] if `index` is past [`MAX_CHANNELS`].
    pub fn set(&mut self, index: usize, channel: Channel) -> Result<(), ChannelError> {
        *self.slots.get_mut(index).ok_or(ChannelError::NoSuchSlot)? = channel;
        Ok(())
    }

    /// The slot at `index`, if there is one.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Channel> {
        self.slots.get(index)
    }

    /// The index of the primary channel.
    #[must_use]
    pub const fn primary_index(&self) -> usize {
        self.primary
    }

    /// Re-establishes the table's invariants after a config load, and reports whether
    /// anything had to be repaired.
    ///
    /// Upstream's `onConfigChanged` (`Channels.cpp:313-338`): find the `PRIMARY` slot,
    /// and if the config has none, repair rather than carry on. The repair is not
    /// arbitrary — promoting a *disabled* slot would produce a plaintext primary out of
    /// a zeroed record, so a `SECONDARY` at the current primary index is promoted in
    /// place (keeping its key material) and anything else falls back to slot 0.
    ///
    /// Returns [`Repair::PromotedSecondary`] or [`Repair::ResetToSlotZero`] when it
    /// acted, so a caller can log it and persist the corrected config.
    pub fn fixup(&mut self) -> Repair {
        if let Some(index) = self
            .slots
            .iter()
            .position(|c| c.role == ChannelRole::Primary)
        {
            self.primary = index;
            return Repair::None;
        }

        // No primary at all. Upstream keeps the slot's key material if it can.
        match self.slots.get_mut(self.primary) {
            Some(stale) if stale.role == ChannelRole::Secondary => {
                stale.role = ChannelRole::Primary;
                Repair::PromotedSecondary {
                    index: self.primary,
                }
            }
            _ => {
                self.primary = 0;
                Repair::ResetToSlotZero
            }
        }
    }

    /// The name a slot actually hashes under: its own, or the injected default when it
    /// is empty (`Channels::getName`).
    #[must_use]
    pub fn effective_name(&self, index: usize) -> Option<&str> {
        let channel = self.slots.get(index)?;
        Some(if channel.name.is_empty() {
            &self.default_name
        } else {
            &channel.name
        })
    }

    /// The key a slot encrypts with, after expansion and the secondary-borrow rule.
    ///
    /// `None` for a disabled slot — upstream's `getKey` reports that as an invalid
    /// length rather than as a key, and a disabled channel can neither send nor
    /// receive. A *cleartext* channel is `Some(ChannelKey::Cleartext)`, which is a
    /// different thing and must not be collapsed into the same case.
    ///
    /// # Errors
    /// [`ChannelError::Key`] if the configured PSK cannot be expanded.
    pub fn key(&self, index: usize) -> Result<Option<ChannelKey>, ChannelError> {
        let Some(channel) = self.slots.get(index) else {
            return Ok(None);
        };
        if channel.role == ChannelRole::Disabled {
            return Ok(None);
        }

        // A secondary with no PSK of its own uses the primary's. The `index != primary`
        // guard is upstream's, and it is what stops the lookup recursing forever when a
        // malformed config marks the primary slot itself SECONDARY (`Channels.cpp:246`).
        if channel.psk.is_empty() && channel.role == ChannelRole::Secondary && index != self.primary
        {
            let Some(primary) = self.slots.get(self.primary) else {
                return Ok(None);
            };
            return Ok(Some(expand_psk(&primary.psk)?));
        }

        Ok(Some(expand_psk(&channel.psk)?))
    }

    /// The 1-byte hash a slot advertises, or `None` if it has no key to hash.
    ///
    /// # Errors
    /// [`ChannelError::Key`] if the configured PSK cannot be expanded.
    pub fn hash(&self, index: usize) -> Result<Option<ChannelHash>, ChannelError> {
        let (Some(key), Some(name)) = (self.key(index)?, self.effective_name(index)) else {
            return Ok(None);
        };
        Ok(Some(meshtastic_crypto::channel_hash(name.as_bytes(), &key)))
    }

    /// Every slot whose hash matches `hash`, in slot order.
    ///
    /// A one-byte hash collides, so this is a filter and not a lookup: the receive path
    /// must try each candidate and accept the first whose payload decodes. Slots whose
    /// PSK fails to expand are skipped rather than aborting the search — one malformed
    /// channel must not make the other seven undecodable.
    pub fn matching(&self, hash: ChannelHash) -> impl Iterator<Item = usize> + '_ {
        (0..MAX_CHANNELS).filter(move |&i| self.hash(i).ok().flatten() == Some(hash))
    }
}

/// What [`ChannelTable::fixup`] had to correct.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(any(feature = "debug", test), derive(Debug))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Repair {
    /// The config was well formed.
    None,
    /// No slot claimed `PRIMARY`, so a `SECONDARY` was promoted in place, keeping its
    /// key material.
    PromotedSecondary {
        /// The slot promoted.
        index: usize,
    },
    /// No slot claimed `PRIMARY` and the fallback slot was not a usable secondary, so
    /// the primary index was reset to 0. The caller must install a default channel
    /// there: promoting the zeroed slot as-is would advertise a plaintext primary.
    ResetToSlotZero,
}
