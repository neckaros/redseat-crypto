//! Encrypted texts: `base64url(iv) + "." + base64url(cbc(text))`, unpadded
//! base64url, as written by the TS `encryptText` with the text key
//! ([`crate::derive_text_key`]).
//!
//! Also the legacy filename format (TS `encryptFilename`): `base64url(cbc(name))`
//! with the file key and the IV of the file.

use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use crate::buffer::{decrypt_buffer, encrypt_buffer};
use crate::error::{Error, Result};
use crate::key::{Iv, Key, iv_from_slice, random_iv};

const ENCODER: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new().with_encode_padding(false),
);
const DECODER: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Unpadded base64url.
pub fn base64url_encode(data: &[u8]) -> String {
    ENCODER.encode(data)
}

/// Decodes base64url or standard base64, padded or not (like the TS client).
pub fn base64url_decode(data: &str) -> Result<Vec<u8>> {
    let normalized: String = data
        .trim()
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    Ok(DECODER.decode(normalized)?)
}

/// Encrypts `text` with a random IV.
pub fn encrypt_text(key: &Key, text: &str) -> Result<String> {
    Ok(encrypt_text_with_iv(key, &random_iv()?, text))
}

/// Encrypts `text` with the given IV. Never reuse an IV: use [`encrypt_text`].
pub fn encrypt_text_with_iv(key: &Key, iv: &Iv, text: &str) -> String {
    let encrypted = encrypt_buffer(key, iv, text.as_bytes());
    format!("{}.{}", base64url_encode(iv), base64url_encode(&encrypted))
}

/// Decrypts an `iv.data` string.
pub fn decrypt_text(key: &Key, encrypted: &str) -> Result<String> {
    let mut parts = encrypted.split('.');
    let (Some(iv), Some(data), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::InvalidTextFormat);
    };
    let iv = iv_from_slice(&base64url_decode(iv)?)?;
    decrypt_text_with_iv(key, &iv, data)
}

/// Decrypts the base64url `data` part of an encrypted text whose IV is known.
pub fn decrypt_text_with_iv(key: &Key, iv: &Iv, data: &str) -> Result<String> {
    let decrypted = decrypt_buffer(key, iv, &base64url_decode(data)?)?;
    String::from_utf8(decrypted).map_err(|_| Error::InvalidUtf8)
}

/// Legacy filename encryption (TS `encryptFilename`): `base64url(cbc(name))`.
pub fn encrypt_filename(key: &Key, iv: &Iv, filename: &str) -> String {
    base64url_encode(&encrypt_buffer(key, iv, filename.as_bytes()))
}

/// Decrypts a legacy filename (see [`encrypt_filename`]).
pub fn decrypt_filename(key: &Key, iv: &Iv, encrypted: &str) -> Result<String> {
    decrypt_text_with_iv(key, iv, encrypted)
}
