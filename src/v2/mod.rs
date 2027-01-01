//! The second version of the formats (feature `v2`), described byte by byte in
//! [`docs/FORMAT_V2.md`](https://github.com/neckaros/redseat-crypto/blob/main/docs/FORMAT_V2.md).
//!
//! - [`MasterKey`]: the random key of a library or a backup, which everything is encrypted
//!   from, and its recovery key to write on paper.
//! - [`Keyring`]: the keys of a library behind its passphrase (Argon2id).
//! - [`ObjectHeader`], [`ObjectEncryptor`], [`ObjectDecryptor`]: medias, images and files
//!   of backups, in AES-256-GCM chunks, whole or by ranges. Changed, cut, moved or given
//!   for another, they are refused.
//! - [`encrypt_text`], [`encrypt_record`], [`keyed_hash`]: names, everything about a media,
//!   and what stands for the hash of a file.
//!
//! [`ObjectReader`] and [`ObjectWriter`] are for `std::io`; the same for tokio are in
//! `async_io` (feature `tokio`).
//!
//! The first version stays as it is in the rest of this crate. Nothing of one can be taken
//! for the other: [`is_object`], [`is_encrypted_text`].
//!
//! ```
//! use redseat_crypto::v2::*;
//!
//! # fn main() -> Result<()> {
//! let keyring = OpenKeyring::create("library id", "a long passphrase", None)?;
//! let (keys, key) = (keyring.keys(), keyring.writing_key("library id")?);
//!
//! let subject = Subject::media("media id");
//! let stored = encrypt_object(&subject, key, b"the file")?;
//! assert_eq!(decrypt_object(&stored, &[subject], keys)?, b"the file");
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "tokio")]
pub mod async_io;
mod error;
mod io;
mod keyring;
mod keys;
mod object;
mod password;
mod primitives;
#[cfg(test)]
mod tests;
mod text;

pub use error::{Error, Result};
pub use io::{ObjectReader, ObjectWriter, backup_start, read_backup_infos};
pub use keyring::{Keyring, KnownKeyring, OpenKeyring};
pub use keys::{KeyId, LibraryKeys, MasterKey, MasterKeys, V1Keys};
pub use object::{
    Kind, Layout, OBJECT_MAGIC, OBJECT_START_SIZE, ObjectCipher, ObjectDecryptor, ObjectEncryptor,
    ObjectHeader, Subject, decrypt_object, encrypt_object, is_object,
};
pub use password::{BackupKey, PasswordSlot};
pub use text::{
    ItemType, decrypt_record, decrypt_text, encrypt_record, encrypt_text, is_encrypted_text,
    keyed_hash, keyed_hash_key_id, text_key_id,
};
