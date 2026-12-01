//! Async adapters for tokio (feature `tokio`), with the names and signatures of
//! the Redseat server's `src/tools/encryption.rs`.

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ::tokio::fs::{File, OpenOptions};
use ::tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter, ReadBuf,
};

use crate::ctr::{CtrCipher, Nonce};
use crate::error::Result;
use crate::file::{FileDecryptor, FileEncryptor};
use crate::header::FileHeader;
use crate::key::{IV_SIZE, Iv, Key, random_iv};

const CHUNK: usize = 64 * 1024;

/// Encrypts a CBC media file into an `AsyncWrite`.
pub struct AesTokioEncryptStream<W: AsyncWrite + Unpin> {
    writer: W,
    encryptor: FileEncryptor,
    out: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> AesTokioEncryptStream<W> {
    /// Wraps `writer`. `thumb` is `(bytes, mime)`, `infos` usually JSON.
    pub fn new(
        writer: W,
        key: &Key,
        iv: &Iv,
        file_mime: Option<String>,
        thumb: Option<(&[u8], String)>,
        infos: Option<String>,
    ) -> Result<Self> {
        let thumb = thumb.as_ref().map(|(data, mime)| (*data, mime.as_str()));
        Ok(Self {
            writer,
            encryptor: FileEncryptor::new(key, iv, file_mime.as_deref(), thumb, infos.as_deref())?,
            out: Vec::new(),
        })
    }

    /// Encrypts and writes a chunk. Returns `data.len()`.
    pub async fn write_encrypted(&mut self, data: &[u8]) -> Result<usize> {
        self.out.clear();
        self.encryptor.update_into(data, &mut self.out);
        self.writer.write_all(&self.out).await?;
        Ok(data.len())
    }

    /// Writes the last block and flushes.
    pub async fn finalize(self) -> Result<()> {
        self.finish().await.map(|_| ())
    }

    /// Writes the last block, flushes and returns the writer.
    pub async fn finish(mut self) -> Result<W> {
        self.writer.write_all(&self.encryptor.finalize()).await?;
        self.writer.flush().await?;
        Ok(self.writer)
    }
}

/// Decrypts a CBC media file written into it, into an `AsyncWrite`.
pub struct AesTokioDecryptStream<W: AsyncWrite + Unpin> {
    writer: W,
    decryptor: FileDecryptor,
    out: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> AesTokioDecryptStream<W> {
    /// Wraps `writer`. With `iv`, the stream must start after the IV.
    pub fn new(writer: W, key: &Key, iv: Option<&Iv>) -> Result<Self> {
        let decryptor = match iv {
            Some(iv) => FileDecryptor::with_iv(key, iv),
            None => FileDecryptor::new(key),
        };
        Ok(Self {
            writer,
            decryptor,
            out: Vec::new(),
        })
    }

    /// Decrypts a chunk and writes the plaintext available. Returns `data.len()`.
    pub async fn write_decrypted(&mut self, data: &[u8]) -> Result<usize> {
        self.out.clear();
        self.decryptor.update_into(data, &mut self.out)?;
        self.writer.write_all(&self.out).await?;
        Ok(data.len())
    }

    /// The header, once read.
    pub fn header(&self) -> Option<&FileHeader> {
        self.decryptor.header()
    }

    /// The thumb, once read.
    pub fn thumb(&self) -> Option<&[u8]> {
        self.decryptor.thumb()
    }

    /// The infos, once read.
    pub fn infos(&self) -> Option<&str> {
        self.decryptor.infos()
    }

    /// Writes the last bytes (checking the padding) and flushes.
    pub async fn finalize(self) -> Result<()> {
        self.finish().await.map(|_| ())
    }

    /// Writes the last bytes, flushes and returns the writer.
    pub async fn finish(mut self) -> Result<W> {
        let last = self.decryptor.finish()?;
        self.writer.write_all(&last).await?;
        self.writer.flush().await?;
        Ok(self.writer)
    }
}

/// Encrypts the file at `input_path` into a CBC media file at `output_path`
/// (no mime, thumb or infos).
pub async fn encrypt_file(
    input_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    key: &Key,
    iv: &Iv,
) -> Result<()> {
    let mut reader = BufReader::new(File::open(input_path).await?);
    let output = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(output_path)
        .await?;
    let mut stream = AesTokioEncryptStream::new(BufWriter::new(output), key, iv, None, None, None)?;
    let mut buffer = vec![0; CHUNK];
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
        stream.write_encrypted(&buffer[..n]).await?;
    }
    stream.finalize().await
}

/// Decrypts the CBC media file at `input_path` into `output_path`. With `iv`,
/// the file must start after the IV.
pub async fn decrypt_file(
    input_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    key: &Key,
    iv: Option<&Iv>,
) -> Result<()> {
    let mut reader = BufReader::new(File::open(input_path).await?);
    let output = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(output_path)
        .await?;
    let mut stream = AesTokioDecryptStream::new(BufWriter::new(output), key, iv)?;
    let mut buffer = vec![0; CHUNK];
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
        stream.write_decrypted(&buffer[..n]).await?;
    }
    stream.finalize().await
}

/// `AsyncWrite` adapter that writes a CTR file: the nonce, then the encrypted
/// data. The nonce is written by the first write, flush or shutdown.
pub struct CtrEncryptWriter<W: AsyncWrite + Unpin> {
    writer: W,
    cipher: CtrCipher,
    nonce: Nonce,
    nonce_written: usize,
    position: u64,
    scratch: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> CtrEncryptWriter<W> {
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

    /// The inner writer.
    pub fn into_inner(self) -> W {
        self.writer
    }

    fn poll_write_nonce(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.nonce_written < IV_SIZE {
            let n = ready!(
                Pin::new(&mut self.writer).poll_write(cx, &self.nonce[self.nonce_written..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write the CTR nonce",
                )));
            }
            self.nonce_written += n;
        }
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CtrEncryptWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_write_nonce(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.scratch.clear();
        this.scratch.extend_from_slice(buf);
        this.cipher.apply_keystream(&mut this.scratch);
        match Pin::new(&mut this.writer).poll_write(cx, &this.scratch) {
            Poll::Ready(Ok(n)) => {
                this.position += n as u64;
                if n < this.scratch.len() {
                    // Keep the keystream in line with what was written.
                    this.cipher.seek(this.position)?;
                }
                Poll::Ready(Ok(n))
            }
            other => {
                // Nothing written: rewind the keystream.
                this.cipher.seek(this.position)?;
                other
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_write_nonce(cx))?;
        Pin::new(&mut this.writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_write_nonce(cx))?;
        Pin::new(&mut this.writer).poll_shutdown(cx)
    }
}

/// `AsyncRead` adapter that decrypts a CTR file.
pub struct CtrDecryptReader<R: AsyncRead + Unpin> {
    reader: R,
    key: Key,
    cipher: Option<CtrCipher>,
    nonce: Nonce,
    nonce_len: usize,
}

impl<R: AsyncRead + Unpin> CtrDecryptReader<R> {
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

impl<R: AsyncRead + Unpin> AsyncRead for CtrDecryptReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.nonce_len < IV_SIZE {
            let mut nonce_buf = ReadBuf::new(&mut this.nonce[this.nonce_len..]);
            ready!(Pin::new(&mut this.reader).poll_read(cx, &mut nonce_buf))?;
            let filled = nonce_buf.filled().len();
            if filled == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "encrypted file too short: missing nonce",
                )));
            }
            this.nonce_len += filled;
        }
        let cipher = this
            .cipher
            .get_or_insert_with(|| CtrCipher::new(&this.key, &this.nonce));
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.reader).poll_read(cx, buf))?;
        cipher.apply_keystream(&mut buf.filled_mut()[before..]);
        Poll::Ready(Ok(()))
    }
}
