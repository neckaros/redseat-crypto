//! AES-256-CTR files of password-protected libraries.
//!
//! Layout: `[16-byte random nonce][CTR ciphertext]`, same length as the
//! plaintext. The nonce is the initial 128-bit big-endian counter block
//! (`ctr::Ctr128BE`), so plaintext byte `n` can be decrypted alone: seek the
//! keystream to `n` (range requests).

use std::io::{self, Read, Write};

use aes::Aes256;
use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};

use crate::error::{Error, Result};
use crate::key::{IV_SIZE, Key, random_iv};

pub use crate::sizes::CTR_NONCE_SIZE;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// A CTR nonce.
pub type Nonce = [u8; IV_SIZE];

/// AES-256-CTR keystream at a byte position.
#[derive(Clone)]
pub struct CtrCipher {
    cipher: Aes256Ctr,
}

impl CtrCipher {
    /// Keystream at position 0.
    pub fn new(key: &Key, nonce: &Nonce) -> Self {
        Self {
            cipher: Aes256Ctr::new(key.into(), nonce.into()),
        }
    }

    /// Keystream at plaintext byte `offset`.
    pub fn new_at_offset(key: &Key, nonce: &Nonce, offset: u64) -> Result<Self> {
        let mut cipher = Self::new(key, nonce);
        cipher.seek(offset)?;
        Ok(cipher)
    }

    /// Encrypts or decrypts `data` in place and moves forward.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        self.cipher.apply_keystream(data);
    }

    /// Moves to plaintext byte `offset`.
    pub fn seek(&mut self, offset: u64) -> Result<()> {
        self.cipher.try_seek(offset).map_err(|_| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CTR offset out of range",
            ))
        })
    }
}

/// Encrypts or decrypts `data` in place as the bytes at plaintext `offset`.
pub fn apply_keystream_at(key: &Key, nonce: &Nonce, offset: u64, data: &mut [u8]) -> Result<()> {
    CtrCipher::new_at_offset(key, nonce, offset)?.apply_keystream(data);
    Ok(())
}

/// Encrypts a whole CTR file in memory: nonce, then ciphertext.
pub fn ctr_encrypt_bytes(key: &Key, nonce: &Nonce, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + IV_SIZE);
    out.extend_from_slice(nonce);
    out.extend_from_slice(data);
    CtrCipher::new(key, nonce).apply_keystream(&mut out[IV_SIZE..]);
    out
}

/// Decrypts a whole CTR file in memory.
pub fn ctr_decrypt_bytes(key: &Key, encrypted: &[u8]) -> Result<Vec<u8>> {
    let (nonce, data) = split_nonce(encrypted)?;
    let mut out = data.to_vec();
    CtrCipher::new(key, &nonce).apply_keystream(&mut out);
    Ok(out)
}

/// Splits a CTR file into its nonce and ciphertext.
pub fn split_nonce(encrypted: &[u8]) -> Result<(Nonce, &[u8])> {
    if encrypted.len() < IV_SIZE {
        return Err(Error::UnexpectedEof("CTR nonce"));
    }
    let (nonce, data) = encrypted.split_at(IV_SIZE);
    let nonce = nonce
        .try_into()
        .map_err(|_| Error::InvalidIvLength(nonce.len()))?;
    Ok((nonce, data))
}

/// `Write` adapter that writes a CTR file: the nonce, then the encrypted data.
/// The nonce is written by the first write or flush.
pub struct CtrEncryptWriter<W: Write> {
    writer: W,
    cipher: CtrCipher,
    nonce: Nonce,
    nonce_written: usize,
    position: u64,
    scratch: Vec<u8>,
}

impl<W: Write> CtrEncryptWriter<W> {
    /// Wraps `writer` with a random nonce.
    pub fn new(writer: W, key: &Key) -> Result<Self> {
        Ok(Self::with_nonce(writer, key, &random_iv()?))
    }

    /// Wraps `writer` with the given nonce. Never reuse a nonce with a key.
    pub fn with_nonce(writer: W, key: &Key, nonce: &Nonce) -> Self {
        Self {
            writer,
            cipher: CtrCipher::new(key, nonce),
            nonce: *nonce,
            nonce_written: 0,
            position: 0,
            scratch: Vec::new(),
        }
    }

    /// The nonce of this file.
    pub fn nonce(&self) -> &Nonce {
        &self.nonce
    }

    /// Writes the nonce if needed, flushes and returns the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        self.flush()?;
        Ok(self.writer)
    }

    fn write_nonce(&mut self) -> io::Result<()> {
        while self.nonce_written < IV_SIZE {
            match self.writer.write(&self.nonce[self.nonce_written..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write the CTR nonce",
                    ));
                }
                Ok(n) => self.nonce_written += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl<W: Write> Write for CtrEncryptWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_nonce()?;
        if buf.is_empty() {
            return Ok(0);
        }
        self.scratch.clear();
        self.scratch.extend_from_slice(buf);
        self.cipher.apply_keystream(&mut self.scratch);
        match self.writer.write(&self.scratch) {
            Ok(n) => {
                self.position += n as u64;
                if n < self.scratch.len() {
                    // Keep the keystream in line with what was written.
                    self.cipher.seek(self.position)?;
                }
                Ok(n)
            }
            Err(e) => {
                self.cipher.seek(self.position)?;
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.write_nonce()?;
        self.writer.flush()
    }
}

/// `Read` adapter that decrypts a CTR file.
pub struct CtrDecryptReader<R: Read> {
    reader: R,
    key: Key,
    cipher: Option<CtrCipher>,
    nonce: Nonce,
    nonce_len: usize,
}

impl<R: Read> CtrDecryptReader<R> {
    /// Wraps a reader at the start of the file; the nonce is read first.
    pub fn new(reader: R, key: &Key) -> Self {
        Self {
            reader,
            key: *key,
            cipher: None,
            nonce: [0; IV_SIZE],
            nonce_len: 0,
        }
    }

    /// Wraps a reader already positioned at file offset `16 + offset` (range
    /// request), the nonce being known: yields plaintext from byte `offset`.
    pub fn new_at_offset(reader: R, key: &Key, nonce: &Nonce, offset: u64) -> Result<Self> {
        Ok(Self {
            reader,
            key: *key,
            cipher: Some(CtrCipher::new_at_offset(key, nonce, offset)?),
            nonce: *nonce,
            nonce_len: IV_SIZE,
        })
    }

    /// The nonce, once read.
    pub fn nonce(&self) -> Option<&Nonce> {
        (self.nonce_len == IV_SIZE).then_some(&self.nonce)
    }

    /// The inner reader.
    pub fn into_inner(self) -> R {
        self.reader
    }
}

impl<R: Read> Read for CtrDecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.nonce_len < IV_SIZE {
            match self.reader.read(&mut self.nonce[self.nonce_len..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "encrypted file too short: missing nonce",
                    ));
                }
                Ok(n) => self.nonce_len += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let cipher = self
            .cipher
            .get_or_insert_with(|| CtrCipher::new(&self.key, &self.nonce));
        let n = self.reader.read(buf)?;
        cipher.apply_keystream(&mut buf[..n]);
        Ok(n)
    }
}
