//! One-shot AES-256-CBC with PKCS#7 padding (TS `encryptBuffer`/`decryptBuffer`).

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};

use crate::error::{Error, Result};
use crate::key::{Iv, Key};

pub(crate) type Aes256CbcEnc = cbc::Encryptor<Aes256>;
pub(crate) type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// Encrypts `data` with AES-256-CBC and PKCS#7 padding. Empty data gives one
/// padding block (16 bytes), like WebCrypto.
pub fn encrypt_buffer(key: &Key, iv: &Iv, data: &[u8]) -> Vec<u8> {
    Aes256CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(data)
}

/// Decrypts AES-256-CBC data and removes its PKCS#7 padding.
pub fn decrypt_buffer(key: &Key, iv: &Iv, data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(Error::InvalidCiphertextLength(data.len()));
    }
    Aes256CbcDec::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(data)
        .map_err(|_| Error::InvalidPadding)
}
