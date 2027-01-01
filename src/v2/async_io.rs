//! Async adapters for tokio (feature `tokio`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::error::Result;
use super::io::{READ_SIZE, ReadState, infos_size, infos_text};
use super::object::{OBJECT_START_SIZE, ObjectDecryptor, ObjectEncryptor, ObjectHeader};

/// Reads the header at the start of an object, and nothing after it.
pub async fn read_header(reader: &mut (impl AsyncRead + Unpin)) -> Result<ObjectHeader> {
    let mut bytes = Vec::with_capacity(OBJECT_START_SIZE);
    let mut start = (&mut *reader).take(OBJECT_START_SIZE as u64);
    start.read_to_end(&mut bytes).await?;
    let length = ObjectHeader::length(&bytes)?;
    let mut fields = (&mut *reader).take((length - OBJECT_START_SIZE) as u64);
    fields.read_to_end(&mut bytes).await?;
    ObjectHeader::parse(&bytes)
}

/// [`super::read_backup_infos`] from an async reader.
pub async fn read_backup_infos(reader: &mut (impl AsyncRead + Unpin)) -> Result<String> {
    let mut start = Vec::with_capacity(4);
    (&mut *reader).take(4).read_to_end(&mut start).await?;
    let size = infos_size(&start)?;
    let mut infos = Vec::new();
    let mut rest = (&mut *reader).take(size as u64);
    rest.read_to_end(&mut infos).await?;
    infos_text(infos, size)
}

/// `AsyncWrite` adapter that writes an object. Shutting it down writes the last chunk: to
/// give up a file, take the inner writer ([`Self::into_inner`]) instead, and what was
/// written is refused by readers.
#[derive(Debug)]
pub struct ObjectWriter<W: AsyncWrite + Unpin> {
    inner: W,
    encryptor: ObjectEncryptor,
    out: Vec<u8>,
    /// Bytes of `out` already written.
    written: usize,
}

impl<W: AsyncWrite + Unpin> ObjectWriter<W> {
    /// Wraps `inner`.
    pub fn new(inner: W, encryptor: ObjectEncryptor) -> Self {
        Self {
            inner,
            encryptor,
            out: Vec::new(),
            written: 0,
        }
    }

    /// The inner writer. The object isn't complete unless the writer was shut down.
    pub fn into_inner(self) -> W {
        self.inner
    }

    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.out.len() {
            let rest = &self.out[self.written..];
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, rest))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        self.out.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ObjectWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        let now = &buf[..buf.len().min(READ_SIZE)];
        this.encryptor.update_into(now, &mut this.out)?;
        Poll::Ready(Ok(now.len()))
    }

    /// Flushes what is encrypted. The chunk being filled isn't written before it is full.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.encryptor.is_finished() {
            ready!(this.poll_out(cx))?;
            this.encryptor.finish_into(&mut this.out)?;
        }
        ready!(this.poll_out(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// `AsyncRead` adapter that decrypts an object, or a range of it, as
/// [`super::ObjectReader`] does.
#[derive(Debug)]
pub struct ObjectReader<R: AsyncRead + Unpin> {
    inner: R,
    state: ReadState,
}

impl<R: AsyncRead + Unpin> ObjectReader<R> {
    /// Wraps a reader placed after the header, or at the start of the stored range.
    pub fn new(inner: R, decryptor: ObjectDecryptor) -> Self {
        Self {
            inner,
            state: ReadState::new(decryptor),
        }
    }

    /// The inner reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ObjectReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        this.state.check()?;
        loop {
            if let Some(ready) = this.state.take(buf.remaining()) {
                buf.put_slice(ready);
                return Poll::Ready(Ok(()));
            }
            let wanted = this.state.wanted();
            let mut input = std::mem::take(&mut this.state.input);
            input.resize(READ_SIZE, 0);
            let mut read = ReadBuf::new(&mut input[..wanted]);
            // Nothing is asked once a range is complete: the inner reader may have more.
            let polled = match wanted {
                0 => Poll::Ready(Ok(())),
                _ => Pin::new(&mut this.inner).poll_read(cx, &mut read),
            };
            let taken =
                polled.map(|result| result.and_then(|()| Ok(this.state.give(read.filled())?)));
            this.state.input = input;
            ready!(taken)?;
        }
    }
}
