//! Names and other texts, the metadata record of a media, and the keyed hash of a file.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::error::{Error, Result};
use super::keys::{KeyId, MasterKey, MasterKeys, Use};
use super::primitives::{GcmNonce, NONCE_SIZE, TAG_SIZE, hmac, open, random, seal};

const PREFIX: &str = "v2.";
const HASH_PREFIX: &str = "h2.";
const KEY_ID_SIZE: usize = 8;
/// Key id, nonce and tag.
const OVERHEAD: usize = KEY_ID_SIZE + NONCE_SIZE + TAG_SIZE;
const MAX_TEXT: usize = 1024 * 1024;

/// What a text belongs to. A text read as one of another type is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ItemType {
    Tag,
    Person,
    Serie,
    Episode,
    Movie,
    Book,
    Channel,
}

impl ItemType {
    fn as_str(self) -> &'static str {
        match self {
            ItemType::Tag => "tag",
            ItemType::Person => "person",
            ItemType::Serie => "serie",
            ItemType::Episode => "episode",
            ItemType::Movie => "movie",
            ItemType::Book => "book",
            ItemType::Channel => "channel",
        }
    }
}

/// Whether a text is in this version. A text of the first version never is.
pub fn is_encrypted_text(text: &str) -> bool {
    text.starts_with(PREFIX)
}

/// Encrypts a name or another text of an item. An empty text stays empty.
pub fn encrypt_text(key: &MasterKey, item: ItemType, text: &str) -> Result<String> {
    if text.is_empty() {
        return Ok(String::new());
    }
    seal_text(key, Use::Text, item.as_str(), text.as_bytes(), &random()?)
}

/// Decrypts what [`encrypt_text`] wrote.
pub fn decrypt_text(
    keys: &(impl MasterKeys + ?Sized),
    item: ItemType,
    text: &str,
) -> Result<String> {
    if text.is_empty() {
        return Ok(String::new());
    }
    let plain = open_text(keys, Use::Text, item.as_str(), text)?;
    std::str::from_utf8(&plain)
        .map(str::to_owned)
        .map_err(|_| Error::InvalidFormat("text that isn't UTF-8"))
}

/// Encrypts the record of a media: everything about it the server must not read, with the
/// names of the API's `Media`.
pub fn encrypt_record(
    key: &MasterKey,
    media_id: &str,
    record: &Map<String, Value>,
) -> Result<String> {
    let json = serde_json::to_vec(record)
        .map(Zeroizing::new)
        .map_err(|_| Error::InvalidFormat("record that isn't JSON"))?;
    seal_text(key, Use::Record, &record_of(media_id), &json, &random()?)
}

/// Decrypts what [`encrypt_record`] wrote for this media. The names the caller doesn't
/// know are to be written back as they are.
pub fn decrypt_record(
    keys: &(impl MasterKeys + ?Sized),
    media_id: &str,
    text: &str,
) -> Result<Map<String, Value>> {
    let json = open_text(keys, Use::Record, &record_of(media_id), text)?;
    serde_json::from_slice(&json).map_err(|_| Error::InvalidFormat("record that isn't JSON"))
}

/// The id of the key an encrypted text or record was written with, to know which ones are
/// left to encrypt again after a new master key.
pub fn text_key_id(text: &str) -> Result<KeyId> {
    let bytes = decode(text, PREFIX, MAX_TEXT + OVERHEAD)?;
    if bytes.len() < OVERHEAD {
        return Err(Error::InvalidFormat("encrypted text too short"));
    }
    Ok(split_id(&bytes)?.0)
}

/// What the server gets in place of the SHA-256 of a file: the same file gives the same
/// text in this library, and nobody else can compute it.
pub fn keyed_hash(key: &MasterKey, sha256: &[u8; 32]) -> String {
    let hash = hmac(&key.subkey(Use::Dedup), &[sha256]);
    let bytes = [&key.id().0[..], &hash].concat();
    format!("{HASH_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// The id of the key a [`keyed_hash`] was made with.
pub fn keyed_hash_key_id(hash: &str) -> Result<KeyId> {
    match split_id(&decode(hash, HASH_PREFIX, KEY_ID_SIZE + 32)?)? {
        (id, rest) if rest.len() == 32 => Ok(id),
        _ => Err(Error::InvalidFormat("keyed hash: 40 bytes")),
    }
}

fn record_of(media_id: &str) -> String {
    format!("media/{media_id}")
}

fn aad(of: Use, context: &str) -> Vec<u8> {
    [of.label().as_bytes(), b"\0", context.as_bytes()].concat()
}

pub(super) fn seal_text(
    key: &MasterKey,
    of: Use,
    context: &str,
    text: &[u8],
    nonce: &GcmNonce,
) -> Result<String> {
    if text.len() > MAX_TEXT {
        return Err(Error::InvalidFormat("text over 1 MiB"));
    }
    let sealed = seal(&key.subkey(of), nonce, &aad(of, context), text)?;
    let bytes = [&key.id().0[..], nonce, &sealed].concat();
    Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
}

fn open_text(
    keys: &(impl MasterKeys + ?Sized),
    of: Use,
    context: &str,
    text: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = decode(text, PREFIX, MAX_TEXT + OVERHEAD)?;
    let (id, rest) = split_id(&bytes)?;
    let (nonce, sealed) = rest
        .split_first_chunk::<NONCE_SIZE>()
        .filter(|(_, sealed)| sealed.len() >= TAG_SIZE)
        .ok_or(Error::InvalidFormat("encrypted text too short"))?;
    let key = keys.find(&id).ok_or(Error::WrongKey)?;
    open(&key.subkey(of), nonce, &aad(of, context), sealed)
}

/// The bytes after the prefix, at most `limit`.
fn decode(text: &str, prefix: &str, limit: usize) -> Result<Vec<u8>> {
    let text = text.strip_prefix(prefix).ok_or(Error::NotEncryptedV2)?;
    let too_long = Error::InvalidFormat("encrypted text too long");
    if text.len() > limit.div_ceil(3) * 4 {
        return Err(too_long);
    }
    match URL_SAFE_NO_PAD.decode(text) {
        Ok(bytes) if bytes.len() <= limit => Ok(bytes),
        Ok(_) => Err(too_long),
        Err(_) => Err(Error::InvalidFormat("text that isn't base64url")),
    }
}

fn split_id(bytes: &[u8]) -> Result<(KeyId, &[u8])> {
    bytes
        .split_first_chunk::<KEY_ID_SIZE>()
        .map(|(id, rest)| (KeyId(*id), rest))
        .ok_or(Error::InvalidFormat("encrypted text too short"))
}
