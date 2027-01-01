//! Master keys and the keys made from them.

use std::fmt;
use std::str::FromStr;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::error::{Error, Result};
use super::primitives::{derive, random, sha256};
use crate::key::{KEY_SIZE, Key};

/// Names a master key. Public: it says which key to use, and proves nothing.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub [u8; 8]);

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// Reads the 16 hexadecimal characters `Display` writes.
impl FromStr for KeyId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let bad = Error::InvalidFormat("key id: 16 hexadecimal characters");
        if text.len() != 16 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(bad);
        }
        u64::from_str_radix(text, 16)
            .map(|id| KeyId(id.to_be_bytes()))
            .map_err(|_| bad)
    }
}

/// What the keys made from a master key are for.
#[derive(Clone, Copy)]
pub(super) enum Use {
    Content,
    Text,
    Record,
    Dedup,
    Keyring,
    OldKeys,
}

impl Use {
    pub(super) fn label(self) -> &'static str {
        match self {
            Use::Content => "redseat/v2/content",
            Use::Text => "redseat/v2/text",
            Use::Record => "redseat/v2/record",
            Use::Dedup => "redseat/v2/dedup",
            Use::Keyring => "redseat/v2/keyring",
            Use::OldKeys => "redseat/v2/old-keys",
        }
    }
}

/// The random key everything of a library, or of a backup, is encrypted from. Cleared from
/// memory when dropped; its `Debug` shows the key id only.
#[derive(Clone)]
pub struct MasterKey {
    bytes: Zeroizing<Key>,
    id: KeyId,
}

impl MasterKey {
    /// A new random key.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_bytes(&Zeroizing::new(random()?)))
    }

    /// The key [`Self::as_bytes`] gave.
    pub fn from_bytes(bytes: &Key) -> Self {
        Self {
            id: KeyId(*derive(bytes, b"", &[b"redseat/v2/key-id"])),
            bytes: Zeroizing::new(*bytes),
        }
    }

    /// The key itself, to store it where it is safe.
    pub fn as_bytes(&self) -> &Key {
        &self.bytes
    }

    /// The name of this key.
    pub fn id(&self) -> KeyId {
        self.id
    }

    pub(super) fn subkey(&self, of: Use) -> Zeroizing<Key> {
        derive(&self.bytes, b"", &[of.label().as_bytes()])
    }

    /// The recovery key to write on paper: 56 letters and digits, in groups of 4. It opens
    /// everything this master key does, without the passphrase.
    pub fn recovery_key(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0; RECOVERY_SIZE]);
        bytes[0] = RECOVERY_VERSION;
        bytes[1..33].copy_from_slice(self.bytes.as_slice());
        let check = recovery_check(&bytes);
        bytes[33..].copy_from_slice(&check);

        let mut text = Zeroizing::new(String::with_capacity(RECOVERY_LENGTH / 4 * 5));
        for (group, five) in bytes.chunks(5).enumerate() {
            let mut bits = Zeroizing::new([0u8; 8]);
            bits[3..].copy_from_slice(five);
            let bits = Zeroizing::new(u64::from_be_bytes(*bits));
            for i in 0..8 {
                if i % 4 == 0 && group + i > 0 {
                    text.push('-');
                }
                text.push(ALPHABET[(*bits >> (35 - 5 * i) & 31) as usize].into());
            }
        }
        text
    }

    /// The master key of a recovery key, as a person types it: in any case, with or without
    /// spaces and dashes, `O` for `0`, `I` or `L` for `1`.
    pub fn from_recovery_key(text: &str) -> Result<Self> {
        let mut bytes = Zeroizing::new([0; RECOVERY_SIZE]);
        let mut count = 0;
        for c in text.chars() {
            let c = match c.to_ascii_uppercase() {
                ' ' | '\t' | '\r' | '\n' | '-' => continue,
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let value = ALPHABET
                .iter()
                .position(|letter| char::from(*letter) == c)
                .filter(|_| count < RECOVERY_LENGTH)
                .ok_or(Error::InvalidRecoveryKey)?;
            for bit in 0..5 {
                let at = count * 5 + bit;
                bytes[at / 8] |= ((value >> (4 - bit) & 1) as u8) << (7 - at % 8);
            }
            count += 1;
        }
        let right = count == RECOVERY_LENGTH
            && bytes[0] == RECOVERY_VERSION
            && bool::from(recovery_check(&bytes).ct_eq(&bytes[33..]));
        match <&Key>::try_from(&bytes[1..33]) {
            Ok(key) if right => Ok(Self::from_bytes(key)),
            _ => Err(Error::InvalidRecoveryKey),
        }
    }
}

impl PartialEq for MasterKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(other.bytes.as_slice()).into()
    }
}

impl Eq for MasterKey {}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MasterKey").field(&self.id).finish()
    }
}

const RECOVERY_VERSION: u8 = 2;
/// Version, key and check.
const RECOVERY_SIZE: usize = 1 + KEY_SIZE + 2;
/// Characters of 5 bits each.
const RECOVERY_LENGTH: usize = RECOVERY_SIZE * 8 / 5;
/// Crockford's base 32: no `I`, `L`, `O`, `U`.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The two bytes that catch a typing mistake.
fn recovery_check(bytes: &[u8; RECOVERY_SIZE]) -> [u8; 2] {
    let hash = sha256(&[b"redseat/v2/recovery\0", &bytes[..33]]);
    [hash[0], hash[1]]
}

/// The two keys of the first version, made from a library's former password. Cleared from
/// memory when dropped.
#[derive(Clone)]
pub struct V1Keys {
    /// Files ([`crate::derive_key`]).
    pub file: Key,
    /// Texts ([`crate::derive_text_key`]).
    pub text: Key,
}

impl V1Keys {
    /// The keys of a password of the first version.
    pub fn from_password(password: &str) -> Self {
        Self {
            file: crate::derive_key(password),
            text: crate::derive_text_key(password),
        }
    }
}

impl PartialEq for V1Keys {
    fn eq(&self, other: &Self) -> bool {
        (self.file.ct_eq(&other.file) & self.text.ct_eq(&other.text)).into()
    }
}

impl Eq for V1Keys {}

impl Drop for V1Keys {
    fn drop(&mut self) {
        self.file.zeroize();
        self.text.zeroize();
    }
}

impl fmt::Debug for V1Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("V1Keys(..)")
    }
}

/// The keys of a library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryKeys {
    /// The key everything new is written with.
    pub current: MasterKey,
    /// The former ones, to read what isn't encrypted again yet.
    pub older: Vec<MasterKey>,
    /// The keys of the first version, while the library still has data in it.
    pub v1: Option<V1Keys>,
}

/// Something that has master keys: one alone, a library's ([`LibraryKeys`]), a backup's
/// ([`BackupKey`](super::BackupKey)).
pub trait MasterKeys {
    /// The key with this id.
    fn find(&self, id: &KeyId) -> Option<&MasterKey>;
}

impl MasterKeys for MasterKey {
    fn find(&self, id: &KeyId) -> Option<&MasterKey> {
        (self.id == *id).then_some(self)
    }
}

impl MasterKeys for LibraryKeys {
    fn find(&self, id: &KeyId) -> Option<&MasterKey> {
        std::iter::once(&self.current)
            .chain(&self.older)
            .find(|key| key.id == *id)
    }
}
