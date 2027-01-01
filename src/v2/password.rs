//! A master key encrypted with a passphrase.

use argon2::{Algorithm, Argon2, Params, Version};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use super::error::{Error, Result};
use super::keys::{KeyId, MasterKey, MasterKeys};
use super::primitives::{NONCE_SIZE, derive, key_from, open, random, seal};
use crate::key::{KEY_SIZE, Key};

const SLOT_SIZE: usize = 106;
const SALT_SIZE: usize = 16;
/// KDF, parameters and salt: what the encrypted key is bound to.
const START_SIZE: usize = 26;
const SEALED_AT: usize = START_SIZE + 32;

const ARGON2ID: u8 = 1;
/// What writers use: 64 MiB, 3 passes, 1 lane.
const COST: Cost = Cost {
    memory: 64 * 1024,
    passes: 3,
    lanes: 1,
};
const MAX_PASSPHRASE: usize = 1024;

/// Where a slot belongs: it opens nowhere else.
#[derive(Clone, Copy)]
pub(super) enum SlotUse<'a> {
    Backup,
    /// The keyring of the library with this id.
    Keyring(&'a str),
}

impl SlotUse<'_> {
    fn derive(self, secret: &Key, label: &str) -> Zeroizing<Key> {
        let (place, library) = match self {
            SlotUse::Backup => ("backup", ""),
            SlotUse::Keyring(library) => ("keyring/", library),
        };
        let info = [
            label.as_bytes(),
            b"\0",
            place.as_bytes(),
            library.as_bytes(),
        ];
        derive(secret, b"", &info)
    }
}

/// Parameters of Argon2id.
#[derive(Clone, Copy)]
pub(super) struct Cost {
    /// In KiB.
    pub(super) memory: u32,
    pub(super) passes: u32,
    pub(super) lanes: u8,
}

impl Cost {
    /// What a reader accepts: not so low that it protects nothing, nor so high that a
    /// changed file blocks the device.
    fn check(self) -> Result<Self> {
        let total = u64::from(self.memory) * u64::from(self.passes);
        let right = (19_456..=1_048_576).contains(&self.memory)
            && (1..=16).contains(&self.passes)
            && (1..=4).contains(&self.lanes)
            && (38_912..=4_194_304).contains(&total);
        right.then_some(self).ok_or(Error::KdfLimits)
    }
}

/// A master key encrypted with a passphrase, as a backup or a keyring holds it.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordSlot([u8; SLOT_SIZE]);

impl std::fmt::Debug for PasswordSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordSlot(..)")
    }
}

impl PasswordSlot {
    /// The slot [`Self::as_bytes`] gave.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| Error::InvalidFormat("password slot: 106 bytes"))
    }

    /// The bytes, to keep them beside the key of a backup ([`BackupKey::from_parts`]).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encrypts a key. Every slot has its own salt: nothing of an older one is kept.
    pub(super) fn create(passphrase: &str, slot_use: SlotUse, master: &MasterKey) -> Result<Self> {
        Self::create_with(passphrase, slot_use, master, COST, &random()?)
    }

    pub(super) fn create_with(
        passphrase: &str,
        slot_use: SlotUse,
        master: &MasterKey,
        cost: Cost,
        salt: &[u8; SALT_SIZE],
    ) -> Result<Self> {
        let mut slot = [0; SLOT_SIZE];
        slot[0] = ARGON2ID;
        slot[1..5].copy_from_slice(&cost.memory.to_be_bytes());
        slot[5..9].copy_from_slice(&cost.passes.to_be_bytes());
        slot[9] = cost.lanes;
        slot[10..START_SIZE].copy_from_slice(salt);
        let secret = stretch(passphrase, cost, salt)?;
        let commitment = slot_use.derive(&secret, "redseat/v2/password/commit");
        slot[START_SIZE..SEALED_AT].copy_from_slice(commitment.as_slice());
        let sealed = seal(
            &slot_use.derive(&secret, "redseat/v2/password/wrap"),
            // The key is used once, as the salt is new.
            &[0; NONCE_SIZE],
            &aad(&slot),
            master.as_bytes(),
        )?;
        slot[SEALED_AT..].copy_from_slice(&sealed);
        Ok(Self(slot))
    }

    /// The key, when the passphrase is right.
    pub(super) fn open(&self, passphrase: &str, slot_use: SlotUse) -> Result<MasterKey> {
        let slot = &self.0;
        if slot[0] != ARGON2ID {
            return Err(Error::Unsupported("way to derive a key from a password"));
        }
        let number =
            |at: usize| u32::from_be_bytes([slot[at], slot[at + 1], slot[at + 2], slot[at + 3]]);
        let cost = Cost {
            memory: number(1),
            passes: number(5),
            lanes: slot[9],
        };
        let secret = stretch(passphrase, cost.check()?, &slot[10..START_SIZE])?;
        let commitment = slot_use.derive(&secret, "redseat/v2/password/commit");
        if !bool::from(commitment.ct_eq(&slot[START_SIZE..SEALED_AT])) {
            return Err(Error::WrongPassphrase);
        }
        let wrap = slot_use.derive(&secret, "redseat/v2/password/wrap");
        let master = open(&wrap, &[0; NONCE_SIZE], &aad(slot), &slot[SEALED_AT..])?;
        Ok(MasterKey::from_bytes(&*key_from(&master)?))
    }
}

fn aad(slot: &[u8; SLOT_SIZE]) -> Vec<u8> {
    [b"redseat/v2/password\0", &slot[..START_SIZE]].concat()
}

/// Argon2id of the passphrase in its NFKC form, so that it opens from any keyboard.
fn stretch(passphrase: &str, cost: Cost, salt: &[u8]) -> Result<Zeroizing<Key>> {
    // The capacity is never passed: no copy is left behind.
    let mut normalized = Zeroizing::new(String::with_capacity(MAX_PASSPHRASE + 4));
    for c in passphrase.nfkc() {
        normalized.push(c);
        if normalized.len() > MAX_PASSPHRASE {
            return Err(Error::InvalidFormat("passphrase too long"));
        }
    }
    if normalized.is_empty() {
        return Err(Error::InvalidFormat("empty passphrase"));
    }
    let params = Params::new(cost.memory, cost.passes, cost.lanes.into(), Some(KEY_SIZE))
        .map_err(|_| Error::KdfLimits)?;
    let mut secret = Zeroizing::new([0; KEY_SIZE]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(normalized.as_bytes(), salt, secret.as_mut_slice())
        .map_err(|error| match error {
            argon2::Error::OutOfMemory => Error::OutOfMemory,
            _ => Error::KdfLimits,
        })?;
    Ok(secret)
}

/// The key of a backup that has a password. Made once, when the password is set, then the
/// same for all the files of the backup: each one carries the slot that opens it.
#[derive(Debug, Clone)]
pub struct BackupKey {
    master: MasterKey,
    slot: PasswordSlot,
}

impl BackupKey {
    /// A new random key behind this passphrase. Takes about 0.1 s and 64 MiB, as
    /// [`Self::open`]: not for an async thread.
    pub fn create(passphrase: &str) -> Result<Self> {
        let master = MasterKey::generate()?;
        let slot = PasswordSlot::create(passphrase, SlotUse::Backup, &master)?;
        Ok(Self { master, slot })
    }

    /// Opens the slot of a file of the backup ([`ObjectHeader::password`]). Keep the result
    /// for the other files with the same slot and the same passphrase.
    ///
    /// [`ObjectHeader::password`]: super::ObjectHeader::password
    pub fn open(passphrase: &str, slot: &PasswordSlot) -> Result<Self> {
        Ok(Self {
            master: slot.open(passphrase, SlotUse::Backup)?,
            slot: slot.clone(),
        })
    }

    /// A key and its slot, kept by the server to add files to the backup.
    pub fn from_parts(master: MasterKey, slot: PasswordSlot) -> Self {
        Self { master, slot }
    }

    /// The key.
    pub fn master(&self) -> &MasterKey {
        &self.master
    }

    /// The slot each file carries.
    pub fn slot(&self) -> &PasswordSlot {
        &self.slot
    }
}

impl MasterKeys for BackupKey {
    fn find(&self, id: &KeyId) -> Option<&MasterKey> {
        self.master.find(id)
    }
}
