//! Redseat encryption formats, shared by the Redseat server and its clients.
//!
//! The byte formats are the ones of the Redseat server (`src/tools/encryption.rs`)
//! and of the TypeScript client (`@redseat/api` `encryption.ts`); the tests check
//! this crate against vectors produced by both.
//!
//! - [`key`]: PBKDF2-HMAC-SHA1 key derivation with the Redseat salts, random IVs.
//! - [`buffer`]: one-shot AES-256-CBC with PKCS#7 padding.
//! - [`text`]: `base64url(iv).base64url(ciphertext)` strings (names, tags, folders).
//! - [`header`]: the 312-byte header of encrypted media files.
//! - [`file`](mod@file): AES-256-CBC media files (backups, client-encrypted libraries), as
//!   push state machines and `std::io` adapters.
//! - [`ctr`]: AES-256-CTR files of password-protected libraries, with random
//!   access for range requests.
//! - [`sizes`]: encrypted size calculations.
//! - `device` (feature `device`): the key pair of a device (X-Wing: X25519 and
//!   ML-KEM-768 together).
//! - `v2` (feature `v2`): the second version of the formats, for everything new.
//! - `tokio` (feature `tokio`): the async adapters used by the server.
//!
//! The core is synchronous, free of any async runtime and builds for
//! `wasm32-unknown-unknown`.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod buffer;
pub mod ctr;
#[cfg(feature = "device")]
pub mod device;
mod error;
pub mod file;
pub mod header;
pub mod key;
pub mod sizes;
pub mod text;
#[cfg(feature = "tokio")]
pub mod tokio;
#[cfg(feature = "v2")]
pub mod v2;

pub use buffer::{decrypt_buffer, encrypt_buffer};
pub use ctr::{CTR_NONCE_SIZE, CtrCipher, CtrDecryptReader, CtrEncryptWriter, Nonce};
pub use error::{Error, Result};
pub use file::{
    DecryptReader, DecryptWriter, DecryptedFile, EncryptReader, EncryptWriter, FileDecryptor,
    FileEncryptor, decrypt_file_bytes, decrypt_thumb, encrypt_file_bytes,
};
pub use header::{FileHeader, HEADER_SIZE, string_to_fixed_bytes};
pub use key::{
    FILE_SALT, IV_SIZE, Iv, KEY_SIZE, Key, KeyKind, PBKDF2_ITERATIONS, TEXT_SALT, derive_key,
    derive_key_for, derive_text_key, random_iv,
};
pub use sizes::{
    cbc_encrypted_size, ceil_to_multiple_of_16, ctr_encrypted_size, ctr_plaintext_size,
    estimated_encrypted_size,
};
pub use text::{decrypt_text, decrypt_text_with_iv, encrypt_text, encrypt_text_with_iv};
