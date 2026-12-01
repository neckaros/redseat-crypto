//! Key derivation and random IVs.
//!
//! Keys are PBKDF2-HMAC-SHA1, 1000 iterations, 32 bytes, over the UTF-8 bytes of
//! the password. Two fixed salts exist: [`FILE_SALT`] for file contents,
//! thumbnails, backups and library files, and [`TEXT_SALT`] for encrypted texts
//! (names, tags, folders) written by the clients.

use sha1::Sha1;

use crate::error::Result;

/// AES-256 key length.
pub const KEY_SIZE: usize = 32;
/// AES block, CBC IV and CTR nonce length.
pub const IV_SIZE: usize = 16;
/// PBKDF2 iterations.
pub const PBKDF2_ITERATIONS: u32 = 1000;

/// File salt: server `salt_file`, TS `FILE_SALT` (`e5709660b22ab0803630cb963f703b83` in base64url).
pub const FILE_SALT: [u8; 24] = [
    0x7b, 0x9e, 0xf4, 0xf7, 0xae, 0xb4, 0x6f, 0x6d, 0x9a, 0x6f, 0x4f, 0x34, 0xdf, 0xad, 0xf4, 0x71,
    0xbf, 0x7a, 0xdd, 0xfe, 0xf4, 0xdd, 0xbf, 0x37,
];
/// Text salt: server `salt_text`, TS `TEXT_SALT` (`a1209660b32cca003630cb963f730b54` in base64url).
pub const TEXT_SALT: [u8; 24] = [
    0x6b, 0x5d, 0xb4, 0xf7, 0xae, 0xb4, 0x6f, 0x7d, 0x9c, 0x71, 0xad, 0x34, 0xdf, 0xad, 0xf4, 0x71,
    0xbf, 0x7a, 0xdd, 0xfe, 0xf7, 0xd1, 0xbe, 0x78,
];

/// A 256-bit AES key.
pub type Key = [u8; KEY_SIZE];
/// A 128-bit CBC IV.
pub type Iv = [u8; IV_SIZE];

/// Which salt a key is derived with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// File contents, thumbnails, infos, backups, CTR library files.
    File,
    /// Encrypted texts (see [`crate::text`]).
    Text,
}

impl KeyKind {
    /// The salt of this kind.
    pub fn salt(self) -> &'static [u8; 24] {
        match self {
            KeyKind::File => &FILE_SALT,
            KeyKind::Text => &TEXT_SALT,
        }
    }
}

/// Derives the file key of a password (the server's `derive_key`).
pub fn derive_key(password: impl AsRef<str>) -> Key {
    derive_key_for(password.as_ref(), KeyKind::File)
}

/// Derives the text key of a password (TS `deriveKey(pass, 'text')`).
pub fn derive_text_key(password: impl AsRef<str>) -> Key {
    derive_key_for(password.as_ref(), KeyKind::Text)
}

/// Derives the key of a password with the salt of `kind`.
pub fn derive_key_for(password: &str, kind: KeyKind) -> Key {
    pbkdf2::pbkdf2_hmac_array::<Sha1, KEY_SIZE>(password.as_bytes(), kind.salt(), PBKDF2_ITERATIONS)
}

/// 16 random bytes from the operating system (or `crypto.getRandomValues` on wasm).
pub fn random_iv() -> Result<Iv> {
    let mut iv = [0u8; IV_SIZE];
    getrandom::fill(&mut iv)?;
    Ok(iv)
}

/// Copies a slice into a [`Key`], checking its length.
pub fn key_from_slice(key: &[u8]) -> Result<Key> {
    key.try_into()
        .map_err(|_| crate::Error::InvalidKeyLength(key.len()))
}

/// Copies a slice into an [`Iv`], checking its length.
pub fn iv_from_slice(iv: &[u8]) -> Result<Iv> {
    iv.try_into()
        .map_err(|_| crate::Error::InvalidIvLength(iv.len()))
}
