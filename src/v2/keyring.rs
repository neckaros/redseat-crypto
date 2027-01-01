//! The keyring: the keys of a library behind its passphrase.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::error::{Error, Result};
use super::keys::{KeyId, LibraryKeys, MasterKey, MasterKeys, Use, V1Keys};
use super::password::{PasswordSlot, SlotUse};
use super::primitives::{
    GcmNonce, NONCE_SIZE, TAG_SIZE, hmac, key_from, open, parse_fields, push_field, random, seal,
    short_text,
};
use crate::key::KEY_SIZE;

const MAGIC: &[u8; 8] = b"\x89RSK2\r\n\x1a";
const VERSION: u8 = 2;
const SUITE: u8 = 1;
const START_SIZE: usize = 32;
const MAC_SIZE: usize = 32;
const MAX_SIZE: usize = 1024 * 1024;
const MAX_OLDER: usize = 256;

const LIBRARY: u16 = 0x0001;
const PASSWORD: u16 = 0x8001;
const OLDER: u16 = 0x8002;
const V1: u16 = 0x8003;
const CRITICAL: u16 = 0x8000;

/// Key id, nonce, encrypted key.
const OLDER_SIZE: usize = 8 + NONCE_SIZE + KEY_SIZE + TAG_SIZE;
/// Nonce, the two keys encrypted.
const V1_SIZE: usize = NONCE_SIZE + 2 * KEY_SIZE + TAG_SIZE;

/// A keyring as the server keeps it: its form is right, but nothing in it is proved before
/// it is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyring {
    bytes: Vec<u8>,
    key_id: KeyId,
    revision: u64,
    library: String,
    slot: PasswordSlot,
    /// Encrypted, as they are in the keyring.
    older: Vec<[u8; OLDER_SIZE]>,
    v1: Option<[u8; V1_SIZE]>,
    /// The entries this version doesn't know, and can do without.
    unknown: Vec<(u16, Vec<u8>)>,
}

impl Keyring {
    /// Reads a keyring and checks its form.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if !bytes.starts_with(MAGIC) {
            return Err(Error::NotEncryptedV2);
        }
        if !(START_SIZE + MAC_SIZE..=MAX_SIZE).contains(&bytes.len()) {
            return Err(Error::InvalidFormat("size of the keyring"));
        }
        let (start, rest) = bytes
            .split_first_chunk::<START_SIZE>()
            .ok_or(Error::InvalidFormat("size of the keyring"))?;
        if start[8] != VERSION {
            return Err(Error::Unsupported("version"));
        }
        if start[9] != SUITE {
            return Err(Error::Unsupported("cipher suite"));
        }
        let (mut length, mut key_id, mut revision) = ([0; 4], KeyId([0; 8]), [0; 8]);
        length.copy_from_slice(&start[12..16]);
        key_id.0.copy_from_slice(&start[16..24]);
        revision.copy_from_slice(&start[24..]);
        let revision = u64::from_be_bytes(revision);
        if start[10..12] != [0, 0]
            || u32::from_be_bytes(length) as usize != bytes.len()
            || revision == 0
        {
            return Err(Error::InvalidFormat("start of the keyring"));
        }

        let entries = parse_fields(&rest[..rest.len() - MAC_SIZE], true)?;
        let known = |t: u16| matches!(t, PASSWORD | OLDER | V1);
        if entries.iter().any(|(t, _)| *t >= CRITICAL && !known(*t)) {
            return Err(Error::Unsupported("entry of the keyring"));
        }
        let all = |kind| {
            let same = entries.iter().filter(move |(t, _)| *t == kind);
            same.map(|(_, value)| *value).collect::<Vec<&[u8]>>()
        };
        let ([library], [slot]) = (&all(LIBRARY)[..], &all(PASSWORD)[..]) else {
            return Err(Error::InvalidFormat("one library and one password"));
        };
        let older = all(OLDER)
            .into_iter()
            .map(|value| {
                <[u8; OLDER_SIZE]>::try_from(value)
                    .map_err(|_| Error::InvalidFormat("size of an older key"))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut ids: Vec<&[u8]> = older.iter().map(|key| &key[..8]).collect();
        ids.push(&key_id.0);
        ids.sort_unstable();
        ids.dedup();
        if older.len() > MAX_OLDER || ids.len() != older.len() + 1 {
            return Err(Error::InvalidFormat("older keys"));
        }
        let v1 = match all(V1)[..] {
            [] => None,
            [value] => Some(
                value
                    .try_into()
                    .map_err(|_| Error::InvalidFormat("size of the keys of the first version"))?,
            ),
            _ => return Err(Error::InvalidFormat("keys of the first version twice")),
        };
        Ok(Self {
            key_id,
            revision,
            library: short_text(library)?.to_owned(),
            slot: PasswordSlot::from_slice(slot)?,
            older,
            v1,
            unknown: entries
                .iter()
                .filter(|(t, _)| *t < CRITICAL && *t != LIBRARY)
                .map(|(t, value)| (*t, value.to_vec()))
                .collect(),
            bytes: bytes.to_vec(),
        })
    }

    /// The bytes to keep.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The id of the current master key.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// One more at each write.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The id of the library it was made for.
    pub fn library(&self) -> &str {
        &self.library
    }

    /// For the server: whether it can take the place of the keyring it has for this library,
    /// so that two devices don't undo what the other did. The first one has revision 1.
    pub fn can_replace(&self, library: &str, stored: Option<&Keyring>) -> bool {
        let revision = stored.map_or(0, Keyring::revision).checked_add(1);
        self.library == library && revision == Some(self.revision)
    }

    /// Opens it with the passphrase. Takes about 0.1 s and 64 MiB: not for an async thread.
    ///
    /// Then compare it with what the device remembers ([`OpenKeyring::check_known`]), and
    /// write only with [`OpenKeyring::writing_key`].
    pub fn open(&self, passphrase: &str) -> Result<OpenKeyring> {
        let master = self
            .slot
            .open(passphrase, SlotUse::Keyring(&self.library))?;
        self.open_as(&master, false)
    }

    /// Opens it with the recovery key. The person then chooses a new passphrase
    /// ([`OpenKeyring::with_passphrase`]).
    pub fn open_with_recovery_key(&self, recovery_key: &str) -> Result<OpenKeyring> {
        self.open_as(&MasterKey::from_recovery_key(recovery_key)?, true)
    }

    /// Opens it with the current master key, kept by the device.
    pub fn open_with_key(&self, master: &MasterKey) -> Result<OpenKeyring> {
        self.open_as(master, false)
    }

    fn open_as(&self, master: &MasterKey, without_passphrase: bool) -> Result<OpenKeyring> {
        if master.id() != self.key_id {
            return Err(Error::WrongKey);
        }
        let (signed, mac) = self.bytes.split_at(self.bytes.len() - MAC_SIZE);
        let expected = hmac(&master.subkey(Use::Keyring), &[signed]);
        if !bool::from(expected.ct_eq(mac)) {
            return Err(Error::Damaged);
        }
        let subkey = master.subkey(Use::OldKeys);
        let unwrap = |aad: &[u8], sealed: &[u8]| {
            let (nonce, sealed) = sealed
                .split_first_chunk::<NONCE_SIZE>()
                .ok_or(Error::Damaged)?;
            open(&subkey, nonce, aad, sealed)
        };
        let older = self
            .older
            .iter()
            .map(|entry| {
                let (id, sealed) = entry.split_at(8);
                let key = unwrap(&old_keys_aad(OLDER, id), sealed)?;
                let key = MasterKey::from_bytes(&*key_from(&key)?);
                if key.id().0 == id {
                    Ok(key)
                } else {
                    Err(Error::Damaged)
                }
            })
            .collect::<Result<_>>()?;
        let v1 = match &self.v1 {
            None => None,
            Some(entry) => {
                let keys = unwrap(&old_keys_aad(V1, b""), entry)?;
                let (file, text) = keys.split_at_checked(KEY_SIZE).ok_or(Error::Damaged)?;
                Some(V1Keys {
                    file: *key_from(file)?,
                    text: *key_from(text)?,
                })
            }
        };
        Ok(OpenKeyring {
            keyring: self.clone(),
            keys: LibraryKeys {
                current: master.clone(),
                older,
                v1,
            },
            without_passphrase,
        })
    }
}

/// What a device remembers of the keyring of a library, in its own storage, so that an
/// older one can't be given back to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownKeyring {
    /// The current master key it had.
    pub key_id: KeyId,
    /// Its revision.
    pub revision: u64,
    /// Whether it no longer had the keys of the first version.
    pub v1_dropped: bool,
}

/// A keyring that was opened: everything in it is proved. Each change gives a new one, to
/// send to the server with one more revision.
#[derive(Debug, Clone)]
pub struct OpenKeyring {
    keyring: Keyring,
    keys: LibraryKeys,
    /// Opened with the recovery key: the passphrase may be lost.
    without_passphrase: bool,
}

impl OpenKeyring {
    /// The first keyring of a library, with a new random master key. `v1` is the keys of
    /// its former password, for a library that has data in the first version.
    pub fn create(library: &str, passphrase: &str, v1: Option<V1Keys>) -> Result<Self> {
        let keys = LibraryKeys {
            current: MasterKey::generate()?,
            older: Vec::new(),
            v1,
        };
        let slot = new_slot(library, passphrase, &keys)?;
        Self::write(library, 1, slot, keys, Vec::new(), random)
    }

    /// The keyring as the server keeps it.
    pub fn keyring(&self) -> &Keyring {
        &self.keyring
    }

    /// The keys, to read. To write, see [`Self::writing_key`].
    pub fn keys(&self) -> &LibraryKeys {
        &self.keys
    }

    /// The key to write in this library with, refused ([`Error::WrongObject`]) when the
    /// keyring is the one of another library id: see [`Self::to_remember`].
    pub fn writing_key(&self, library: &str) -> Result<&MasterKey> {
        if self.keyring.library == library {
            Ok(&self.keys.current)
        } else {
            Err(Error::WrongObject)
        }
    }

    /// Checks that it isn't older than the one this device knows.
    pub fn check_known(&self, known: &KnownKeyring) -> Result<()> {
        // A higher revision alone proves nothing: whoever has a former master key can sign
        // any. So the key known must be the current one or a former one of this keyring.
        let follows =
            self.keyring.revision >= known.revision && self.keys.find(&known.key_id).is_some();
        if follows && !(known.v1_dropped && self.keys.v1.is_some()) {
            Ok(())
        } else {
            Err(Error::Rollback)
        }
    }

    /// What the device must remember, once [`Self::check_known`] passed. Nothing when the
    /// keyring is the one of another library id, as after a restoration: the device then
    /// reads but doesn't write, and changes nothing in what it remembers, until an admin
    /// confirms the library ([`Self::with_library`]).
    pub fn to_remember(&self, library: &str) -> Option<KnownKeyring> {
        (self.keyring.library == library).then(|| KnownKeyring {
            key_id: self.keyring.key_id,
            revision: self.keyring.revision,
            v1_dropped: self.keys.v1.is_none(),
        })
    }

    /// The same keys behind another passphrase.
    pub fn with_passphrase(&self, passphrase: &str) -> Result<Self> {
        let slot = new_slot(&self.keyring.library, passphrase, &self.keys)?;
        self.next(&self.keyring.library, slot, self.keys.clone())
    }

    /// A new master key for everything written from now on. The current one stays among
    /// the older keys. After a leak, the passphrase must be another one too.
    pub fn with_new_master_key(&self, passphrase: &str) -> Result<Self> {
        let mut keys = LibraryKeys {
            current: MasterKey::generate()?,
            ..self.keys.clone()
        };
        keys.older.push(self.keys.current.clone());
        let slot = new_slot(&self.keyring.library, passphrase, &keys)?;
        self.next(&self.keyring.library, slot, keys)
    }

    /// The same keys for the new id of a restored library. The passphrase must be the
    /// current one, unless the keyring was opened with the recovery key: it is then the
    /// new one.
    pub fn with_library(&self, library: &str, passphrase: &str) -> Result<Self> {
        if !self.without_passphrase {
            let current = SlotUse::Keyring(&self.keyring.library);
            self.keyring.slot.open(passphrase, current)?;
        }
        let slot = new_slot(library, passphrase, &self.keys)?;
        self.next(library, slot, self.keys.clone())
    }

    /// Without the keys of the first version, once nothing is left in it.
    pub fn without_v1_keys(&self) -> Result<Self> {
        let keys = LibraryKeys {
            v1: None,
            ..self.keys.clone()
        };
        let next = self.next(&self.keyring.library, self.keyring.slot.clone(), keys)?;
        Ok(Self {
            // The same slot, so a passphrase that was lost still is.
            without_passphrase: self.without_passphrase,
            ..next
        })
    }

    fn next(&self, library: &str, slot: PasswordSlot, keys: LibraryKeys) -> Result<Self> {
        let revision = self
            .keyring
            .revision
            .checked_add(1)
            .ok_or(Error::InvalidFormat("revision of the keyring"))?;
        let unknown = self.keyring.unknown.clone();
        Self::write(library, revision, slot, keys, unknown, random)
    }

    pub(super) fn write(
        library: &str,
        revision: u64,
        slot: PasswordSlot,
        keys: LibraryKeys,
        unknown: Vec<(u16, Vec<u8>)>,
        mut nonce: impl FnMut() -> Result<GcmNonce>,
    ) -> Result<Self> {
        let subkey = keys.current.subkey(Use::OldKeys);
        let mut entries = unknown;
        entries.push((LIBRARY, library.as_bytes().to_vec()));
        entries.push((PASSWORD, slot.as_bytes().to_vec()));
        for key in &keys.older {
            let (id, nonce) = (key.id().0, nonce()?);
            let sealed = seal(&subkey, &nonce, &old_keys_aad(OLDER, &id), key.as_bytes())?;
            entries.push((OLDER, [&id[..], &nonce, &sealed].concat()));
        }
        if let Some(v1) = &keys.v1 {
            let nonce = nonce()?;
            let both = Zeroizing::new([v1.file, v1.text].concat());
            let sealed = seal(&subkey, &nonce, &old_keys_aad(V1, b""), &both)?;
            entries.push((V1, [&nonce[..], &sealed].concat()));
        }
        // Stable: the entries of a type keep their order.
        entries.sort_by_key(|(kind, _)| *kind);

        let mut fields = Vec::new();
        for (kind, value) in &entries {
            push_field(&mut fields, *kind, value)?;
        }
        let length = u32::try_from(START_SIZE + fields.len() + MAC_SIZE)
            .map_err(|_| Error::InvalidFormat("size of the keyring"))?;
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&[VERSION, SUITE, 0, 0]);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&keys.current.id().0);
        bytes.extend_from_slice(&revision.to_be_bytes());
        bytes.extend_from_slice(&fields);
        let mac = hmac(&keys.current.subkey(Use::Keyring), &[&bytes]);
        bytes.extend_from_slice(&mac);
        Ok(Self {
            // The reader's checks are the writer's too, such as the number of older keys.
            keyring: Keyring::parse(&bytes)?,
            keys,
            without_passphrase: false,
        })
    }
}

/// What the reader would refuse is checked before the passphrase, which takes time.
fn new_slot(library: &str, passphrase: &str, keys: &LibraryKeys) -> Result<PasswordSlot> {
    short_text(library.as_bytes())?;
    if keys.older.len() > MAX_OLDER {
        return Err(Error::InvalidFormat("older keys"));
    }
    PasswordSlot::create(passphrase, SlotUse::Keyring(library), &keys.current)
}

fn old_keys_aad(kind: u16, id: &[u8]) -> Vec<u8> {
    [b"redseat/v2/old-keys\0", &kind.to_be_bytes()[..], id].concat()
}
