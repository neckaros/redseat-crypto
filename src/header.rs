//! Header of CBC media files.
//!
//! ```text
//! offset  size  content
//!      0    16  IV
//!     16     4  encrypted thumb size T, u32 big-endian (0 = no thumb)
//!     20     4  encrypted infos size I, u32 big-endian (0 = no infos)
//!     24    32  thumb mime type, UTF-8, padded
//!     56   256  file mime type, UTF-8, padded
//!    312     T  thumb, AES-256-CBC + PKCS#7 with the file key and the IV
//!  312+T     I  infos (UTF-8, usually JSON), same encryption
//! 312+T+I    …  file data, same encryption (nothing when the file is empty)
//! ```
//!
//! The thumb, the infos and the data are three separate CBC messages, each
//! starting from the IV.
//!
//! Mime types are written padded with spaces (server); the TS client pads with
//! NUL bytes. Both are trimmed when reading.

use std::ops::Range;

use crate::error::{Error, Result};
use crate::key::{IV_SIZE, Iv};

/// Thumb mime field length.
pub const THUMB_MIME_SIZE: usize = 32;
/// File mime field length.
pub const FILE_MIME_SIZE: usize = 256;
/// Header length, IV included.
pub const HEADER_SIZE: usize = IV_SIZE + 4 + 4 + THUMB_MIME_SIZE + FILE_MIME_SIZE;
/// Header length without the IV.
pub const HEADER_SIZE_WITHOUT_IV: usize = HEADER_SIZE - IV_SIZE;
/// Old TS clients wrote the thumb size little-endian. Like the TS reader, a
/// big-endian thumb size above this value is read little-endian instead.
pub const LEGACY_THUMB_SIZE_LIMIT: u32 = 999_999;

/// Decoded header of a CBC media file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    /// IV of the thumb, infos and data.
    pub iv: Iv,
    /// Encrypted thumb length (a multiple of 16, or 0).
    pub thumb_size: u32,
    /// Encrypted infos length (a multiple of 16, or 0).
    pub infos_size: u32,
    /// Thumb mime type, trimmed.
    pub thumb_mime: String,
    /// File mime type, trimmed.
    pub file_mime: String,
}

impl FileHeader {
    /// Encodes the 312 header bytes (mime types padded with spaces, cut at
    /// their field length).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_SIZE);
        out.extend_from_slice(&self.iv);
        out.extend_from_slice(&self.thumb_size.to_be_bytes());
        out.extend_from_slice(&self.infos_size.to_be_bytes());
        out.extend_from_slice(&string_to_fixed_bytes(&self.thumb_mime, THUMB_MIME_SIZE));
        out.extend_from_slice(&string_to_fixed_bytes(&self.file_mime, FILE_MIME_SIZE));
        out
    }

    /// Decodes the header at the start of `bytes` (at least [`HEADER_SIZE`] bytes).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE {
            return Err(Error::UnexpectedEof("file header"));
        }
        let (iv, rest) = bytes.split_at(IV_SIZE);
        let iv: Iv = iv
            .try_into()
            .map_err(|_| Error::InvalidIvLength(iv.len()))?;
        Self::decode_without_iv(iv, rest)
    }

    /// Decodes a header whose IV is known and not in `bytes` (at least
    /// [`HEADER_SIZE_WITHOUT_IV`] bytes).
    pub fn decode_without_iv(iv: Iv, bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE_WITHOUT_IV {
            return Err(Error::UnexpectedEof("file header"));
        }
        let thumb_be = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let infos_be = [bytes[4], bytes[5], bytes[6], bytes[7]];
        let mut thumb_size = u32::from_be_bytes(thumb_be);
        if thumb_size > LEGACY_THUMB_SIZE_LIMIT {
            thumb_size = u32::from_le_bytes(thumb_be);
        }
        let mimes = &bytes[8..HEADER_SIZE_WITHOUT_IV];
        let (thumb_mime, file_mime) = mimes.split_at(THUMB_MIME_SIZE);
        Ok(Self {
            iv,
            thumb_size,
            infos_size: u32::from_be_bytes(infos_be),
            thumb_mime: fixed_bytes_to_string(thumb_mime),
            file_mime: fixed_bytes_to_string(file_mime),
        })
    }

    /// Byte range of the encrypted thumb in the file.
    pub fn thumb_range(&self) -> Range<u64> {
        let start = HEADER_SIZE as u64;
        start..start + u64::from(self.thumb_size)
    }

    /// Byte range of the encrypted infos in the file.
    pub fn infos_range(&self) -> Range<u64> {
        let start = self.thumb_range().end;
        start..start + u64::from(self.infos_size)
    }

    /// Offset of the encrypted file data.
    pub fn data_offset(&self) -> u64 {
        self.infos_range().end
    }
}

/// Copies `input` into `size` bytes, cut or padded with spaces (server
/// `string_to_fixed_bytes`). Cutting can split a UTF-8 character.
pub fn string_to_fixed_bytes(input: &str, size: usize) -> Vec<u8> {
    let mut bytes = vec![b' '; size];
    let input = input.as_bytes();
    let len = input.len().min(size);
    bytes[..len].copy_from_slice(&input[..len]);
    bytes
}

/// Reads a padded mime field: lossy UTF-8, trailing spaces and NULs removed.
fn fixed_bytes_to_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_end_matches([' ', '\0'])
        .to_string()
}
