//! `std::io` adapters, and what a file of a backup starts with.

use std::io::{self, Read, Write};

use super::error::{Error, Result};
use super::object::{OBJECT_START_SIZE, ObjectDecryptor, ObjectEncryptor, ObjectHeader};

pub(super) const READ_SIZE: usize = 64 * 1024;
/// The infos of a media in a backup.
const MAX_INFOS: usize = 16 * 1024 * 1024;

impl ObjectHeader {
    /// Reads the header at the start of an object, and nothing after it.
    pub fn read(reader: &mut impl Read) -> Result<Self> {
        let mut bytes = Vec::with_capacity(OBJECT_START_SIZE);
        reader
            .by_ref()
            .take(OBJECT_START_SIZE as u64)
            .read_to_end(&mut bytes)?;
        let length = Self::length(&bytes)?;
        reader
            .by_ref()
            .take((length - OBJECT_START_SIZE) as u64)
            .read_to_end(&mut bytes)?;
        Self::parse(&bytes)
    }
}

/// `Write` adapter that writes an object. [`Self::finish`] must be called: without it, the
/// object is refused by readers.
///
/// A write that failed can be tried again: what is encrypted and not written yet is kept.
#[derive(Debug)]
pub struct ObjectWriter<W: Write> {
    inner: W,
    encryptor: ObjectEncryptor,
    out: Vec<u8>,
    /// Bytes of `out` already written.
    written: usize,
}

impl<W: Write> ObjectWriter<W> {
    /// Wraps `inner`.
    pub fn new(inner: W, encryptor: ObjectEncryptor) -> Self {
        Self {
            inner,
            encryptor,
            out: Vec::new(),
            written: 0,
        }
    }

    /// Writes the last chunk, flushes and returns the inner writer. After an error, the
    /// object isn't complete.
    pub fn finish(mut self) -> Result<W> {
        self.write_out()?;
        self.encryptor.finish_into(&mut self.out)?;
        self.flush()?;
        Ok(self.inner)
    }

    fn write_out(&mut self) -> io::Result<()> {
        while self.written < self.out.len() {
            match self.inner.write(&self.out[self.written..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.written += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        self.out.clear();
        self.written = 0;
        Ok(())
    }
}

impl<W: Write> Write for ObjectWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Before anything new is encrypted, so that an error here has taken nothing of `buf`.
        self.write_out()?;
        let now = &buf[..buf.len().min(READ_SIZE)];
        self.encryptor.update_into(now, &mut self.out)?;
        Ok(now.len())
    }

    /// Flushes what is encrypted. The chunk being filled isn't written before it is full.
    fn flush(&mut self) -> io::Result<()> {
        self.write_out()?;
        self.inner.flush()
    }
}

/// `Read` adapter that decrypts an object, or a range of it. An end of file without error
/// means that everything was there; the errors of this module are inside the
/// [`io::Error`], and [`Error::from`] gives them back.
#[derive(Debug)]
pub struct ObjectReader<R: Read> {
    inner: R,
    state: ReadState,
}

impl<R: Read> ObjectReader<R> {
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

impl<R: Read> Read for ObjectReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.state.check()?;
        loop {
            if let Some(ready) = self.state.take(buf.len()) {
                buf[..ready.len()].copy_from_slice(ready);
                return Ok(ready.len());
            }
            let wanted = self.state.wanted();
            let mut input = std::mem::take(&mut self.state.input);
            input.resize(READ_SIZE, 0);
            // Nothing is asked once a range is complete: the inner reader may have more.
            let read = match wanted {
                0 => Ok(0),
                wanted => self.inner.read(&mut input[..wanted]),
            };
            let taken = read.and_then(|n| Ok(self.state.give(&input[..n])?));
            self.state.input = input;
            taken?;
        }
    }
}

/// What the synchronous and asynchronous readers share.
#[derive(Debug)]
pub(super) struct ReadState {
    decryptor: ObjectDecryptor,
    pub(super) input: Vec<u8>,
    plain: Vec<u8>,
    /// Plain bytes already given.
    given: usize,
    /// Everything was read, and passed.
    ended: bool,
    /// The data isn't right: nothing more is read or given.
    failed: bool,
}

impl ReadState {
    pub(super) fn new(decryptor: ObjectDecryptor) -> Self {
        Self {
            decryptor,
            input: Vec::new(),
            plain: Vec::new(),
            given: 0,
            ended: false,
            failed: false,
        }
    }

    /// To call before each read: an error that was given isn't followed by data.
    pub(super) fn check(&self) -> Result<()> {
        if self.failed {
            Err(Error::Damaged)
        } else {
            Ok(())
        }
    }

    /// At most `max` plain bytes that are ready; they are then given. None at all is the end.
    pub(super) fn take(&mut self, max: usize) -> Option<&[u8]> {
        let start = self.given;
        self.given += max.min(self.plain.len() - start);
        (self.given > start || self.ended).then(|| &self.plain[start..self.given])
    }

    /// How many stored bytes to read next, at most.
    pub(super) fn wanted(&self) -> usize {
        self.decryptor
            .missing()
            .map_or(READ_SIZE, |missing| missing.min(READ_SIZE as u64) as usize)
    }

    /// Takes the stored bytes just read; none is the end. To call when nothing is ready.
    pub(super) fn give(&mut self, stored: &[u8]) -> Result<()> {
        self.plain.clear();
        self.given = 0;
        let result = if stored.is_empty() {
            self.decryptor.finish_into(&mut self.plain)
        } else {
            self.decryptor.update_into(stored, &mut self.plain)
        };
        self.failed = result.is_err();
        self.ended = stored.is_empty() && !self.failed;
        result
    }
}

/// What a file of a backup starts with, before the file itself: the infos of the media,
/// in JSON, or nothing.
pub fn backup_start(infos: &str) -> Result<Vec<u8>> {
    match u32::try_from(infos.len()) {
        Ok(length) if infos.len() <= MAX_INFOS => {
            Ok([&length.to_be_bytes()[..], infos.as_bytes()].concat())
        }
        _ => Err(Error::InvalidFormat("infos over 16 MiB")),
    }
}

/// The size of the infos, from the first 4 bytes of a decrypted file of a backup.
pub(super) fn infos_size(start: &[u8]) -> Result<usize> {
    let start = start
        .first_chunk()
        .ok_or(Error::InvalidFormat("backup without its start"))?;
    usize::try_from(u32::from_be_bytes(*start))
        .ok()
        .filter(|size| *size <= MAX_INFOS)
        .ok_or(Error::InvalidFormat("infos over 16 MiB"))
}

pub(super) fn infos_text(infos: Vec<u8>, size: usize) -> Result<String> {
    if infos.len() != size {
        return Err(Error::InvalidFormat("infos longer than the backup"));
    }
    String::from_utf8(infos).map_err(|_| Error::InvalidFormat("infos that aren't UTF-8"))
}

/// Reads the infos a decrypted file of a backup starts with; what follows is the file.
pub fn read_backup_infos(reader: &mut impl Read) -> Result<String> {
    let mut start = Vec::with_capacity(4);
    reader.by_ref().take(4).read_to_end(&mut start)?;
    let size = infos_size(&start)?;
    let mut infos = Vec::new();
    reader.by_ref().take(size as u64).read_to_end(&mut infos)?;
    infos_text(infos, size)
}
