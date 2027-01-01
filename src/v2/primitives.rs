//! The few cryptographic operations everything else is made of.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::error::{Error, Result};
use crate::key::{KEY_SIZE, Key};

pub(super) const NONCE_SIZE: usize = 12;
pub(super) const TAG_SIZE: usize = 16;

pub(super) type GcmNonce = [u8; NONCE_SIZE];

/// Random bytes of the operating system (or `crypto.getRandomValues` on wasm).
pub(super) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

/// `N` bytes of HKDF-SHA256, at most 32; `info` is the parts joined.
pub(super) fn derive<const N: usize>(key: &Key, salt: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; N]> {
    const { assert!(N <= 32) };
    let mut out = Zeroizing::new([0; N]);
    let derived = Hkdf::<Sha256>::new(Some(salt), key).expand_multi_info(info, out.as_mut_slice());
    if derived.is_err() {
        unreachable!("HKDF gives up to 8160 bytes");
    }
    out
}

/// HMAC-SHA256 of the parts joined.
pub(super) fn hmac(key: &Key, parts: &[&[u8]]) -> [u8; 32] {
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) else {
        unreachable!("HMAC takes keys of any length");
    };
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// SHA-256 of the parts joined.
pub(super) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// AES-256-GCM: the ciphertext, then the tag.
pub(super) fn seal(key: &Key, nonce: &GcmNonce, aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    Aes256Gcm::new(key.into())
        .encrypt(nonce.into(), Payload { msg: data, aad })
        .map_err(|_| Error::InvalidFormat("too much data"))
}

/// Opens what [`seal`] wrote.
pub(super) fn open(
    key: &Key,
    nonce: &GcmNonce,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    Aes256Gcm::new(key.into())
        .decrypt(nonce.into(), Payload { msg: sealed, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Damaged)
}

/// A key from decrypted bytes.
pub(super) fn key_from(bytes: &[u8]) -> Result<Zeroizing<Key>> {
    let key: &Key = bytes.try_into().map_err(|_| Error::Damaged)?;
    const { assert!(KEY_SIZE == 32) };
    Ok(Zeroizing::new(*key))
}

/// The `type u16, length u16, value` fields of a header or a keyring, which they must fill.
/// Types increase; with `repeat`, one may come several times.
pub(super) fn parse_fields(mut bytes: &[u8], repeat: bool) -> Result<Vec<(u16, &[u8])>> {
    let mut fields: Vec<(u16, &[u8])> = Vec::new();
    while !bytes.is_empty() {
        let [t0, t1, l0, l1, rest @ ..] = bytes else {
            return Err(Error::InvalidFormat("field cut"));
        };
        let kind = u16::from_be_bytes([*t0, *t1]);
        let (value, rest) = rest
            .split_at_checked(u16::from_be_bytes([*l0, *l1]).into())
            .ok_or(Error::InvalidFormat("field cut"))?;
        let ordered = fields
            .last()
            .is_none_or(|(last, _)| kind > *last || (kind == *last && repeat));
        if !ordered {
            return Err(Error::InvalidFormat("fields out of order"));
        }
        fields.push((kind, value));
        bytes = rest;
    }
    Ok(fields)
}

/// Adds a field.
pub(super) fn push_field(out: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<()> {
    let length = u16::try_from(value.len()).map_err(|_| Error::InvalidFormat("field too long"))?;
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// The text of a field that has 1 to 1024 bytes of UTF-8.
pub(super) fn short_text(value: &[u8]) -> Result<&str> {
    if value.is_empty() || value.len() > 1024 {
        return Err(Error::InvalidFormat("text of a field: 1 to 1024 bytes"));
    }
    std::str::from_utf8(value).map_err(|_| Error::InvalidFormat("text that isn't UTF-8"))
}
