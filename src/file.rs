//! AES-256-CBC media files (see [`crate::header`] for the layout).
//!
//! [`FileEncryptor`] and [`FileDecryptor`] are push state machines without any
//! I/O: feed them chunks of any size, write what they return. The `std::io`
//! adapters ([`EncryptWriter`], [`DecryptWriter`], [`EncryptReader`],
//! [`DecryptReader`]) and the async ones of the `tokio` feature are built on them.

use std::io::{self, Read, Write};

use aes::Block;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};

use crate::buffer::{Aes256CbcDec, Aes256CbcEnc, decrypt_buffer, encrypt_buffer};
use crate::error::{Error, Result};
use crate::header::{FileHeader, HEADER_SIZE, HEADER_SIZE_WITHOUT_IV, LEGACY_THUMB_SIZE_LIMIT};
use crate::key::{IV_SIZE, Iv, Key};

const BLOCK: usize = 16;
const READ_CHUNK: usize = 64 * 1024;

// ===================================================================== encrypt

/// Encrypts a media file chunk by chunk.
///
/// Output: the header, the encrypted thumb and infos, then the file data. The
/// header comes out with the first [`update`](Self::update), or with
/// [`finalize`](Self::finalize) when no data was given. An empty file has no
/// data section (same as the server); an empty thumb or empty infos are left
/// out (size 0).
pub struct FileEncryptor {
    cipher: Aes256CbcEnc,
    prelude: Option<Vec<u8>>,
    pending: Vec<u8>,
    data_len: u64,
}

impl FileEncryptor {
    /// Creates an encryptor. `thumb` is `(bytes, mime)`, `infos` usually JSON.
    ///
    /// Fails with [`Error::InvalidHeader`] when the encrypted thumb is over
    /// [`LEGACY_THUMB_SIZE_LIMIT`] bytes (a thumb of 999,984 bytes or more),
    /// because readers could not decode its size.
    pub fn new(
        key: &Key,
        iv: &Iv,
        file_mime: Option<&str>,
        thumb: Option<(&[u8], &str)>,
        infos: Option<&str>,
    ) -> Result<Self> {
        let (thumb, thumb_mime) = thumb.unwrap_or((&[], ""));
        let encrypted_thumb = if thumb.is_empty() {
            Vec::new()
        } else {
            encrypt_buffer(key, iv, thumb)
        };
        let encrypted_infos = match infos {
            Some(infos) if !infos.is_empty() => encrypt_buffer(key, iv, infos.as_bytes()),
            _ => Vec::new(),
        };
        // Readers take a thumb size above the limit for a legacy little-endian
        // one (see `LEGACY_THUMB_SIZE_LIMIT`), so a bigger thumb would make a
        // file that cannot be read back.
        let thumb_size = u32::try_from(encrypted_thumb.len())
            .ok()
            .filter(|size| *size <= LEGACY_THUMB_SIZE_LIMIT)
            .ok_or_else(|| {
                Error::InvalidHeader(format!(
                    "encrypted thumb of {} bytes is over the {LEGACY_THUMB_SIZE_LIMIT} bytes readers accept",
                    encrypted_thumb.len()
                ))
            })?;
        let header = FileHeader {
            iv: *iv,
            thumb_size,
            infos_size: u32::try_from(encrypted_infos.len())
                .map_err(|_| Error::InvalidHeader("infos larger than 4 GiB".into()))?,
            thumb_mime: thumb_mime.to_string(),
            file_mime: file_mime.unwrap_or_default().to_string(),
        };
        let mut prelude = header.encode();
        prelude.extend_from_slice(&encrypted_thumb);
        prelude.extend_from_slice(&encrypted_infos);
        Ok(Self {
            cipher: Aes256CbcEnc::new(key.into(), iv.into()),
            prelude: Some(prelude),
            pending: Vec::with_capacity(BLOCK),
            data_len: 0,
        })
    }

    /// Encrypts a chunk and returns the bytes to write.
    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + BLOCK);
        self.update_into(data, &mut out);
        out
    }

    /// Encrypts a chunk and appends the bytes to write to `out`.
    pub fn update_into(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        if let Some(prelude) = self.prelude.take() {
            out.extend_from_slice(&prelude);
        }
        self.data_len += data.len() as u64;
        if !self.pending.is_empty() {
            let take = (BLOCK - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() < BLOCK {
                return;
            }
            let start = out.len();
            out.extend_from_slice(&self.pending);
            self.pending.clear();
            self.encrypt_blocks(&mut out[start..]);
        }
        let full = data.len() / BLOCK * BLOCK;
        let start = out.len();
        out.extend_from_slice(&data[..full]);
        self.encrypt_blocks(&mut out[start..]);
        self.pending.extend_from_slice(&data[full..]);
    }

    /// Returns the last bytes to write: the header if nothing was written yet,
    /// then the padded last block when the file is not empty.
    pub fn finalize(mut self) -> Vec<u8> {
        let mut out = self.prelude.take().unwrap_or_default();
        if self.data_len > 0 {
            out.extend_from_slice(&self.cipher.encrypt_padded_vec_mut::<Pkcs7>(&self.pending));
        }
        out
    }

    fn encrypt_blocks(&mut self, data: &mut [u8]) {
        for block in data.chunks_exact_mut(BLOCK) {
            self.cipher.encrypt_block_mut(Block::from_mut_slice(block));
        }
    }
}

// ===================================================================== decrypt

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Iv,
    Header,
    Thumb,
    Infos,
    Data,
    Done,
}

/// Decrypts a media file chunk by chunk, and reads its header, thumb and infos
/// on the way.
///
/// Reads files of the server (no data section for an empty file) and of the TS
/// client (a padding block for an empty file or thumb, NUL-padded mimes).
/// Padding is checked: a wrong key gives [`Error::InvalidPadding`].
pub struct FileDecryptor {
    key: Key,
    iv: Option<Iv>,
    stage: Stage,
    buffer: Vec<u8>,
    header: Option<FileHeader>,
    thumb: Option<Vec<u8>>,
    infos: Option<String>,
    cipher: Option<Aes256CbcDec>,
}

impl FileDecryptor {
    /// Creates a decryptor for a whole file (the IV is its first 16 bytes).
    pub fn new(key: &Key) -> Self {
        Self::create(key, None, Stage::Iv)
    }

    /// Creates a decryptor for a file stream that starts after the IV.
    pub fn with_iv(key: &Key, iv: &Iv) -> Self {
        Self::create(key, Some(*iv), Stage::Header)
    }

    fn create(key: &Key, iv: Option<Iv>, stage: Stage) -> Self {
        Self {
            key: *key,
            iv,
            stage,
            buffer: Vec::new(),
            header: None,
            thumb: None,
            infos: None,
            cipher: None,
        }
    }

    /// The header, once read.
    pub fn header(&self) -> Option<&FileHeader> {
        self.header.as_ref()
    }

    /// The decrypted thumb, once read (`None` when the file has none).
    pub fn thumb(&self) -> Option<&[u8]> {
        self.thumb.as_deref()
    }

    /// The decrypted infos, once read (`None` when the file has none).
    pub fn infos(&self) -> Option<&str> {
        self.infos.as_deref()
    }

    /// True once the header, thumb and infos are read.
    pub fn metadata_ready(&self) -> bool {
        matches!(self.stage, Stage::Data | Stage::Done)
    }

    /// Decrypts a chunk and returns the plaintext available so far.
    pub fn update(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(data.len());
        self.update_into(data, &mut out)?;
        Ok(out)
    }

    /// Decrypts a chunk and appends the plaintext available so far to `out`.
    /// The last block is held back until [`finalize`](Self::finalize).
    pub fn update_into(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.stage == Stage::Done {
            return Err(Error::Io(io::Error::other("decryptor already finalized")));
        }
        self.buffer.extend_from_slice(data);
        loop {
            match self.stage {
                Stage::Iv => {
                    let Some(iv) = self.buffer.get(..IV_SIZE) else {
                        return Ok(());
                    };
                    self.iv = Some(
                        iv.try_into()
                            .map_err(|_| Error::InvalidIvLength(iv.len()))?,
                    );
                    self.buffer.drain(..IV_SIZE);
                    self.stage = Stage::Header;
                }
                Stage::Header => {
                    if self.buffer.len() < HEADER_SIZE_WITHOUT_IV {
                        return Ok(());
                    }
                    let header = FileHeader::decode_without_iv(self.current_iv()?, &self.buffer)?;
                    self.buffer.drain(..HEADER_SIZE_WITHOUT_IV);
                    self.header = Some(header);
                    self.stage = Stage::Thumb;
                }
                Stage::Thumb => {
                    let size = self.header_ref()?.thumb_size as usize;
                    if size > 0 {
                        let Some(encrypted) = self.buffer.get(..size) else {
                            return Ok(());
                        };
                        self.thumb =
                            Some(decrypt_buffer(&self.key, &self.current_iv()?, encrypted)?);
                        self.buffer.drain(..size);
                    }
                    self.stage = Stage::Infos;
                }
                Stage::Infos => {
                    let size = self.header_ref()?.infos_size as usize;
                    if size > 0 {
                        let Some(encrypted) = self.buffer.get(..size) else {
                            return Ok(());
                        };
                        let infos = decrypt_buffer(&self.key, &self.current_iv()?, encrypted)?;
                        self.infos =
                            Some(String::from_utf8(infos).map_err(|_| Error::InvalidUtf8)?);
                        self.buffer.drain(..size);
                    }
                    let iv = self.current_iv()?;
                    self.cipher = Some(Aes256CbcDec::new((&self.key).into(), (&iv).into()));
                    self.stage = Stage::Data;
                }
                Stage::Data | Stage::Done => {
                    // Keep 1 to 16 bytes: the last block holds the padding.
                    let len = self.buffer.len();
                    if len <= BLOCK {
                        return Ok(());
                    }
                    let ready = (len - 1) / BLOCK * BLOCK;
                    let cipher = self
                        .cipher
                        .as_mut()
                        .ok_or(Error::UnexpectedEof("file data"))?;
                    for block in self.buffer[..ready].chunks_exact_mut(BLOCK) {
                        cipher.decrypt_block_mut(Block::from_mut_slice(block));
                    }
                    out.extend(self.buffer.drain(..ready));
                    return Ok(());
                }
            }
        }
    }

    /// Returns the last plaintext bytes, without the padding.
    pub fn finalize(mut self) -> Result<Vec<u8>> {
        self.finish()
    }

    /// [`finalize`](Self::finalize) without consuming the decryptor, so its
    /// header, thumb and infos stay readable.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let stage = std::mem::replace(&mut self.stage, Stage::Done);
        match stage {
            Stage::Iv | Stage::Header => Err(Error::UnexpectedEof("file header")),
            Stage::Thumb => Err(Error::UnexpectedEof("thumb")),
            Stage::Infos => Err(Error::UnexpectedEof("infos")),
            Stage::Done => Err(Error::Io(io::Error::other("decryptor already finalized"))),
            Stage::Data => {
                let mut last = std::mem::take(&mut self.buffer);
                if last.is_empty() {
                    return Ok(last);
                }
                if last.len() != BLOCK {
                    return Err(Error::InvalidCiphertextLength(last.len()));
                }
                let cipher = self
                    .cipher
                    .take()
                    .ok_or(Error::UnexpectedEof("file data"))?;
                let plain = cipher
                    .decrypt_padded_mut::<Pkcs7>(&mut last)
                    .map_err(|_| Error::InvalidPadding)?;
                Ok(plain.to_vec())
            }
        }
    }

    fn current_iv(&self) -> Result<Iv> {
        self.iv.ok_or(Error::UnexpectedEof("IV"))
    }

    fn header_ref(&self) -> Result<&FileHeader> {
        self.header
            .as_ref()
            .ok_or(Error::UnexpectedEof("file header"))
    }
}

// ===================================================================== one-shot

/// A decrypted media file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedFile {
    /// The header.
    pub header: FileHeader,
    /// The thumb, when present.
    pub thumb: Option<Vec<u8>>,
    /// The infos, when present.
    pub infos: Option<String>,
    /// The file data.
    pub data: Vec<u8>,
}

/// Encrypts a whole media file in memory.
pub fn encrypt_file_bytes(
    key: &Key,
    iv: &Iv,
    data: &[u8],
    file_mime: Option<&str>,
    thumb: Option<(&[u8], &str)>,
    infos: Option<&str>,
) -> Result<Vec<u8>> {
    let mut encryptor = FileEncryptor::new(key, iv, file_mime, thumb, infos)?;
    let mut out = encryptor.update(data);
    out.extend_from_slice(&encryptor.finalize());
    Ok(out)
}

/// Decrypts a whole media file in memory.
pub fn decrypt_file_bytes(key: &Key, encrypted: &[u8]) -> Result<DecryptedFile> {
    let mut decryptor = FileDecryptor::new(key);
    let mut data = decryptor.update(encrypted)?;
    data.extend_from_slice(&decryptor.finish()?);
    Ok(DecryptedFile {
        header: decryptor
            .header
            .take()
            .ok_or(Error::UnexpectedEof("file header"))?,
        thumb: decryptor.thumb.take(),
        infos: decryptor.infos.take(),
        data,
    })
}

/// Decrypts the thumb of a media file from its first bytes (at least the
/// header and the thumb). `None` when the file has no thumb.
///
/// When only the encrypted thumb is at hand (the server's thumb endpoint), use
/// [`crate::decrypt_buffer`] with the IV of the media.
pub fn decrypt_thumb(key: &Key, file_start: &[u8]) -> Result<Option<Vec<u8>>> {
    let header = FileHeader::decode(file_start)?;
    if header.thumb_size == 0 {
        return Ok(None);
    }
    let range = HEADER_SIZE..HEADER_SIZE + header.thumb_size as usize;
    let encrypted = file_start.get(range).ok_or(Error::UnexpectedEof("thumb"))?;
    Ok(Some(decrypt_buffer(key, &header.iv, encrypted)?))
}

// ===================================================================== std::io

/// `Write` adapter that encrypts into a media file. Call
/// [`finish`](Self::finish) at the end, or the last block is lost.
pub struct EncryptWriter<W: Write> {
    inner: W,
    encryptor: Option<FileEncryptor>,
    out: Vec<u8>,
}

impl<W: Write> EncryptWriter<W> {
    /// Wraps `inner`; see [`FileEncryptor::new`].
    pub fn new(
        inner: W,
        key: &Key,
        iv: &Iv,
        file_mime: Option<&str>,
        thumb: Option<(&[u8], &str)>,
        infos: Option<&str>,
    ) -> Result<Self> {
        Ok(Self {
            inner,
            encryptor: Some(FileEncryptor::new(key, iv, file_mime, thumb, infos)?),
            out: Vec::new(),
        })
    }

    /// Writes the last block, flushes and returns the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        if let Some(encryptor) = self.encryptor.take() {
            self.inner.write_all(&encryptor.finalize())?;
        }
        self.inner.flush()?;
        Ok(self.inner)
    }

    /// The inner writer.
    pub fn get_ref(&self) -> &W {
        &self.inner
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let encryptor = self
            .encryptor
            .as_mut()
            .ok_or_else(|| io::Error::other("writer finished"))?;
        self.out.clear();
        encryptor.update_into(buf, &mut self.out);
        self.inner.write_all(&self.out)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// `Write` adapter that decrypts a media file written into it. Call
/// [`finish`](Self::finish) at the end, or the last block is lost.
pub struct DecryptWriter<W: Write> {
    inner: W,
    decryptor: FileDecryptor,
    out: Vec<u8>,
}

impl<W: Write> DecryptWriter<W> {
    /// Wraps `inner`, for a whole file (IV first).
    pub fn new(inner: W, key: &Key) -> Self {
        Self {
            inner,
            decryptor: FileDecryptor::new(key),
            out: Vec::new(),
        }
    }

    /// Wraps `inner`, for a stream that starts after the IV.
    pub fn with_iv(inner: W, key: &Key, iv: &Iv) -> Self {
        Self {
            inner,
            decryptor: FileDecryptor::with_iv(key, iv),
            out: Vec::new(),
        }
    }

    /// The decryptor (header, thumb and infos).
    pub fn decryptor(&self) -> &FileDecryptor {
        &self.decryptor
    }

    /// Writes the last bytes, flushes and returns the inner writer.
    pub fn finish(mut self) -> Result<W> {
        let last = self.decryptor.finish()?;
        self.inner.write_all(&last)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for DecryptWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out.clear();
        self.decryptor.update_into(buf, &mut self.out)?;
        self.inner.write_all(&self.out)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// `Read` adapter that decrypts a media file read from `inner`.
pub struct DecryptReader<R: Read> {
    inner: R,
    decryptor: FileDecryptor,
    out: Vec<u8>,
    pos: usize,
    chunk: Vec<u8>,
    done: bool,
}

impl<R: Read> DecryptReader<R> {
    /// Wraps a reader positioned at the start of the file (IV first).
    pub fn new(inner: R, key: &Key) -> Self {
        Self::from_decryptor(inner, FileDecryptor::new(key))
    }

    /// Wraps a reader positioned just after the IV.
    pub fn with_iv(inner: R, key: &Key, iv: &Iv) -> Self {
        Self::from_decryptor(inner, FileDecryptor::with_iv(key, iv))
    }

    fn from_decryptor(inner: R, decryptor: FileDecryptor) -> Self {
        Self {
            inner,
            decryptor,
            out: Vec::new(),
            pos: 0,
            chunk: vec![0; READ_CHUNK],
            done: false,
        }
    }

    /// Reads until the header, thumb and infos are known, and returns the
    /// decryptor holding them. File data read on the way stays buffered.
    pub fn read_metadata(&mut self) -> Result<&FileDecryptor> {
        while !self.decryptor.metadata_ready() {
            let n = read_retry(&mut self.inner, &mut self.chunk)?;
            if n == 0 {
                // Fails with the missing part.
                self.done = true;
                self.decryptor.finish()?;
            }
            self.decryptor
                .update_into(&self.chunk[..n], &mut self.out)?;
        }
        Ok(&self.decryptor)
    }

    /// The decryptor (header, thumb and infos once read).
    pub fn decryptor(&self) -> &FileDecryptor {
        &self.decryptor
    }

    /// The inner reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.out.clear();
            self.pos = 0;
            let n = read_retry(&mut self.inner, &mut self.chunk)?;
            if n == 0 {
                self.done = true;
                self.out = self.decryptor.finish()?;
            } else {
                self.decryptor
                    .update_into(&self.chunk[..n], &mut self.out)?;
            }
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// `Read` adapter that reads plaintext from `inner` and yields an encrypted
/// media file (for uploads).
pub struct EncryptReader<R: Read> {
    inner: R,
    encryptor: Option<FileEncryptor>,
    out: Vec<u8>,
    pos: usize,
    chunk: Vec<u8>,
}

impl<R: Read> EncryptReader<R> {
    /// Wraps `inner`; see [`FileEncryptor::new`].
    pub fn new(
        inner: R,
        key: &Key,
        iv: &Iv,
        file_mime: Option<&str>,
        thumb: Option<(&[u8], &str)>,
        infos: Option<&str>,
    ) -> Result<Self> {
        Ok(Self {
            inner,
            encryptor: Some(FileEncryptor::new(key, iv, file_mime, thumb, infos)?),
            out: Vec::new(),
            pos: 0,
            chunk: vec![0; READ_CHUNK],
        })
    }

    /// The inner reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for EncryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.out.len() {
            let Some(encryptor) = self.encryptor.as_mut() else {
                return Ok(0);
            };
            self.out.clear();
            self.pos = 0;
            let n = read_retry(&mut self.inner, &mut self.chunk)?;
            if n == 0 {
                if let Some(encryptor) = self.encryptor.take() {
                    self.out = encryptor.finalize();
                }
            } else {
                encryptor.update_into(&self.chunk[..n], &mut self.out);
            }
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn read_retry<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}
