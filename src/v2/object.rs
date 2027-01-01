//! Encrypted files: medias, images and the files of backups.

use std::ops::Range;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Tag};
use zeroize::Zeroize;

use super::error::{Error, Result};
use super::keys::{KeyId, MasterKey, MasterKeys, Use};
use super::password::{BackupKey, PasswordSlot};
use super::primitives::{
    GcmNonce, TAG_SIZE, derive, parse_fields, push_field, random, sha256, short_text,
};

/// The first bytes of an object.
pub const OBJECT_MAGIC: &[u8; 8] = b"\x89RSE2\r\n\x1a";
/// The part of the header that always has the same size: enough to know the size of the
/// whole header ([`ObjectHeader::length`]).
pub const OBJECT_START_SIZE: usize = 56;

const VERSION: u8 = 2;
const SUITE: u8 = 1;
/// Chunks of 64 KiB in what this crate writes.
pub(super) const CHUNK_LOG2: u8 = 16;
const MAX_HEADER: usize = 65_536;
const MAX_CHUNKS: u64 = 1 << 32;
const SALT_SIZE: usize = 32;
const SUBJECT: u16 = 0x8001;
const PASSWORD: u16 = 0x8002;
const CRITICAL: u16 = 0x8000;

/// Whether a file is in this version, from its first 8 bytes or more.
pub fn is_object(start: &[u8]) -> bool {
    start.starts_with(OBJECT_MAGIC)
}

/// What an object is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// The file of a media.
    Media = 1,
    /// A stored image.
    Image = 2,
    /// A file of a backup.
    Backup = 3,
}

impl Kind {
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Kind::Media),
            2 => Ok(Kind::Image),
            3 => Ok(Kind::Backup),
            _ => Err(Error::Unsupported("kind of object")),
        }
    }
}

/// What an object is and whose: a reader says which one it expects, so that one can't be
/// given for another.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    kind: Kind,
    name: String,
}

impl Subject {
    /// The file of a media.
    pub fn media(id: &str) -> Self {
        Self {
            kind: Kind::Media,
            name: format!("media/{id}"),
        }
    }

    /// A stored image, from its slot: the folder (`thumbs`, `series`; the dot it may start
    /// with is left out), the id the server names it after, and its type when it has one
    /// (`poster`, `clearlogo`), in any case. All its sizes have the same subject.
    pub fn image(folder: &str, id: &str, image_type: Option<&str>) -> Self {
        let folder = folder.strip_prefix('.').unwrap_or(folder);
        let mut name = format!("{folder}/{id}");
        if let Some(image_type) = image_type {
            name.push('.');
            name.push_str(&image_type.to_ascii_lowercase());
        }
        Self {
            kind: Kind::Image,
            name,
        }
    }

    /// A file of a backup.
    pub fn backup(file_id: &str) -> Self {
        Self {
            kind: Kind::Backup,
            name: format!("backup/{file_id}"),
        }
    }

    /// What it is.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// As the header has it: `media/<id>`, `series/<id>.poster`, `backup/<id>`.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// The header of an object, in clear. Nothing in it is proved before a chunk is decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectHeader {
    bytes: Vec<u8>,
    subject: Subject,
    key_id: KeyId,
    chunk_log2: u8,
    password: Option<PasswordSlot>,
}

impl ObjectHeader {
    /// The size of the whole header, from the first [`OBJECT_START_SIZE`] bytes of the
    /// object, which are checked.
    pub fn length(start: &[u8]) -> Result<usize> {
        if !is_object(start) {
            return Err(Error::NotEncryptedV2);
        }
        let Some(start) = start.first_chunk::<OBJECT_START_SIZE>() else {
            return Err(Error::Truncated);
        };
        if start[8] != VERSION {
            return Err(Error::Unsupported("version"));
        }
        if start[9] != SUITE {
            return Err(Error::Unsupported("cipher suite"));
        }
        Kind::from_byte(start[11])?;
        if !(12..=20).contains(&start[10]) {
            return Err(Error::InvalidFormat("chunk size"));
        }
        let length = u32::from_be_bytes([start[12], start[13], start[14], start[15]]);
        usize::try_from(length)
            .ok()
            .filter(|length| (OBJECT_START_SIZE..=MAX_HEADER).contains(length))
            .ok_or(Error::InvalidFormat("header length"))
    }

    /// Reads the header an object starts with; what follows it is ignored.
    pub fn parse(object: &[u8]) -> Result<Self> {
        let length = Self::length(object)?;
        let bytes = object.get(..length).ok_or(Error::Truncated)?;
        let (start, fields) = bytes
            .split_first_chunk::<OBJECT_START_SIZE>()
            .ok_or(Error::Truncated)?;
        let fields = parse_fields(fields, false)?;
        let known = |kind: u16| matches!(kind, SUBJECT | PASSWORD);
        if fields.iter().any(|(t, _)| *t >= CRITICAL && !known(*t)) {
            return Err(Error::Unsupported("field of the header"));
        }
        let field = |kind| fields.iter().find(|(t, _)| *t == kind).map(|(_, v)| *v);
        let kind = Kind::from_byte(start[11])?;
        let name = short_text(field(SUBJECT).ok_or(Error::InvalidFormat("no subject"))?)?;
        let password = field(PASSWORD).map(PasswordSlot::from_slice).transpose()?;
        if password.is_some() != (kind == Kind::Backup) {
            return Err(Error::InvalidFormat(
                "a backup, and nothing else, has a password",
            ));
        }
        let mut key_id = KeyId([0; 8]);
        key_id.0.copy_from_slice(&start[16..24]);
        Ok(Self {
            bytes: bytes.to_vec(),
            subject: Subject {
                kind,
                name: name.to_owned(),
            },
            key_id,
            chunk_log2: start[10],
            password,
        })
    }

    fn create(
        subject: &Subject,
        key: &MasterKey,
        password: Option<&PasswordSlot>,
        salt: &[u8; SALT_SIZE],
        chunk_log2: u8,
    ) -> Result<Self> {
        let mut fields = Vec::new();
        push_field(&mut fields, SUBJECT, subject.name.as_bytes())?;
        if let Some(slot) = password {
            push_field(&mut fields, PASSWORD, slot.as_bytes())?;
        }
        let length = u32::try_from(OBJECT_START_SIZE + fields.len())
            .map_err(|_| Error::InvalidFormat("header length"))?;
        let mut bytes = OBJECT_MAGIC.to_vec();
        bytes.extend_from_slice(&[VERSION, SUITE, chunk_log2, subject.kind as u8]);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&key.id().0);
        bytes.extend_from_slice(salt);
        bytes.extend_from_slice(&fields);
        // The reader's checks are the writer's too, such as the length of the subject.
        Self::parse(&bytes)
    }

    /// The bytes of the header.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// What the object says it is. Only a recovery tool, that has nothing to compare it
    /// with, believes it; the others give what they expect ([`Self::expect`]).
    pub fn subject(&self) -> &Subject {
        &self.subject
    }

    /// The key it is encrypted with.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The slot that opens a file of a backup ([`BackupKey::open`]).
    pub fn password(&self) -> Option<&PasswordSlot> {
        self.password.as_ref()
    }

    /// Checks that the object is one of those. To do before opening the password of a
    /// backup, which takes time; [`Self::cipher`] does it too.
    pub fn expect(&self, expected: &[Subject]) -> Result<()> {
        if expected.contains(&self.subject) {
            Ok(())
        } else {
            Err(Error::WrongObject)
        }
    }

    /// What decrypts the object, when it is one of those expected and its key is there.
    pub fn cipher(
        &self,
        expected: &[Subject],
        keys: &(impl MasterKeys + ?Sized),
    ) -> Result<ObjectCipher> {
        self.expect(expected)?;
        Ok(self.cipher_with(keys.find(&self.key_id).ok_or(Error::WrongKey)?))
    }

    fn cipher_with(&self, key: &MasterKey) -> ObjectCipher {
        let salt = &self.bytes[OBJECT_START_SIZE - SALT_SIZE..OBJECT_START_SIZE];
        let info: [&[u8]; 2] = [b"redseat/v2/object\0", &sha256(&[&self.bytes])];
        let key = derive(&key.subkey(Use::Content), salt, &info);
        ObjectCipher {
            gcm: Aes256Gcm::new((&*key).into()),
            chunk: 1 << self.chunk_log2,
        }
    }

    /// Where everything is, from the size of the stored object, header included.
    pub fn layout(&self, stored_size: u64) -> Result<Layout> {
        let header = self.bytes.len() as u64;
        let body = stored_size.checked_sub(header).ok_or(Error::Truncated)?;
        Layout::new(header, self.chunk_log2, body)
    }

    /// The size of the stored object for this many plain bytes.
    pub fn stored_size(&self, plain_size: u64) -> Result<u64> {
        let chunks = plain_size.div_ceil(1 << self.chunk_log2).max(1);
        if chunks > MAX_CHUNKS {
            return Err(Error::InvalidFormat("object too large"));
        }
        Ok(self.bytes.len() as u64 + plain_size + chunks * TAG_SIZE as u64)
    }

    /// What a server that has no key checks of a media or an image sent to it: the one
    /// expected, with the current key of the library, and a size that is possible.
    pub fn check_upload(
        &self,
        expected: &Subject,
        current_key: &KeyId,
        stored_size: u64,
    ) -> Result<()> {
        self.expect(std::slice::from_ref(expected))?;
        if self.password.is_some() {
            return Err(Error::InvalidFormat("a file of a backup"));
        }
        if self.key_id != *current_key {
            return Err(Error::WrongKey);
        }
        self.layout(stored_size).map(|_| ())
    }
}

/// Where the chunks of a stored object are. Made from a size the server gives, which
/// nothing proves until the last chunk is checked ([`ObjectCipher::check_size`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    header: u64,
    /// Plain bytes in a chunk.
    chunk: u64,
    chunks: u64,
    plain: u64,
}

impl Layout {
    pub(super) fn new(header: u64, chunk_log2: u8, body: u64) -> Result<Self> {
        let tag = TAG_SIZE as u64;
        let chunk = 1u64 << chunk_log2;
        let chunks = body.div_ceil(chunk + tag);
        if chunks > MAX_CHUNKS {
            return Err(Error::InvalidFormat("object too large"));
        }
        // An empty chunk is only possible alone.
        if body < tag || (chunks > 1 && body - (chunks - 1) * (chunk + tag) <= tag) {
            return Err(Error::Truncated);
        }
        Ok(Self {
            header,
            chunk,
            chunks,
            plain: body - chunks * tag,
        })
    }

    /// The size of the plain file, if the size of the stored one is right.
    pub fn unchecked_plain_size(&self) -> u64 {
        self.plain
    }

    /// Where the last chunk is in the stored object, for [`ObjectCipher::check_size`].
    pub fn last_chunk(&self) -> Range<u64> {
        self.stored(self.chunks - 1..self.chunks)
    }

    /// The bytes of the stored object to read for a range of the plain file: whole chunks.
    pub fn stored_range(&self, plain: Range<u64>) -> Result<Range<u64>> {
        Ok(self.stored(self.chunks_of(&plain)?))
    }

    /// The chunks that hold a range of the plain file.
    fn chunks_of(&self, plain: &Range<u64>) -> Result<Range<u64>> {
        if plain.start > plain.end || plain.end > self.plain {
            return Err(Error::InvalidFormat("range out of the file"));
        }
        let first = plain.start / self.chunk;
        if plain.is_empty() {
            return Ok(first..first);
        }
        Ok(first..plain.end.div_ceil(self.chunk))
    }

    fn stored(&self, chunks: Range<u64>) -> Range<u64> {
        let at = |index: u64| {
            self.header + (index * self.chunk).min(self.plain) + index * TAG_SIZE as u64
        };
        at(chunks.start)..at(chunks.end)
    }

    /// The stored size of a chunk, its tag included.
    fn stored_chunk(&self, index: u64) -> usize {
        let range = self.stored(index..index + 1);
        (range.end - range.start) as usize
    }
}

/// The key of one object.
pub struct ObjectCipher {
    gcm: Aes256Gcm,
    chunk: usize,
}

impl std::fmt::Debug for ObjectCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ObjectCipher(..)")
    }
}

impl ObjectCipher {
    fn seal_into(&self, index: u64, last: bool, plain: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if index >= MAX_CHUNKS {
            return Err(Error::InvalidFormat("object too large"));
        }
        let start = out.len();
        out.extend_from_slice(plain);
        let sealed = self.gcm.encrypt_inout_detached(
            (&chunk_nonce(index, last)).into(),
            b"",
            (&mut out[start..]).into(),
        );
        let Ok(tag) = sealed else {
            out[start..].zeroize();
            out.truncate(start);
            return Err(Error::InvalidFormat("chunk too large"));
        };
        out.extend_from_slice(&tag);
        Ok(())
    }

    /// Nothing is added to `out` when the chunk isn't right.
    fn open_into(&self, index: u64, last: bool, stored: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if index >= MAX_CHUNKS {
            return Err(Error::InvalidFormat("object too large"));
        }
        let (data, tag) = stored
            .split_last_chunk::<TAG_SIZE>()
            .ok_or(Error::Truncated)?;
        let start = out.len();
        out.extend_from_slice(data);
        let opened = self.gcm.decrypt_inout_detached(
            (&chunk_nonce(index, last)).into(),
            b"",
            (&mut out[start..]).into(),
            &Tag::from(*tag),
        );
        opened.map_err(|_| {
            out.truncate(start);
            Error::Damaged
        })
    }

    fn check_layout(&self, layout: &Layout) -> Result<()> {
        if layout.chunk == self.chunk as u64 {
            Ok(())
        } else {
            Err(Error::InvalidFormat("layout of another object"))
        }
    }

    /// The size of the plain file, proved by its last chunk ([`Layout::last_chunk`]). To
    /// call before a reader by ranges gives the size, or says that the file ends.
    pub fn check_size(&self, layout: &Layout, last_chunk: &[u8]) -> Result<u64> {
        self.check_layout(layout)?;
        let index = layout.chunks - 1;
        if last_chunk.len() != layout.stored_chunk(index) {
            return Err(Error::Truncated);
        }
        self.open_into(index, true, last_chunk, &mut Vec::new())?;
        Ok(layout.plain)
    }
}

/// Each chunk has its place in its nonce, and the last one says so: none can be moved,
/// removed or added.
fn chunk_nonce(index: u64, last: bool) -> GcmNonce {
    let mut nonce = [0; 12];
    nonce[3..11].copy_from_slice(&index.to_be_bytes());
    nonce[11] = last.into();
    nonce
}

/// Encrypts a file given by pieces of any size. The header comes out first. There is no
/// way to choose the salt: each object has its own, a file sent again too.
#[derive(Debug)]
pub struct ObjectEncryptor {
    header: ObjectHeader,
    cipher: ObjectCipher,
    header_written: bool,
    finished: bool,
    index: u64,
    buffer: Vec<u8>,
}

impl ObjectEncryptor {
    /// A media or an image, with the current key of its library.
    pub fn new(subject: &Subject, key: &MasterKey) -> Result<Self> {
        if subject.kind == Kind::Backup {
            return Err(Error::InvalidFormat("a backup needs its password"));
        }
        Self::create(subject, key, None, &random()?, CHUNK_LOG2)
    }

    /// A file of a backup. What goes in starts with [`backup_start`](super::backup_start).
    pub fn for_backup(file_id: &str, key: &BackupKey) -> Result<Self> {
        Self::create(
            &Subject::backup(file_id),
            key.master(),
            Some(key.slot()),
            &random()?,
            CHUNK_LOG2,
        )
    }

    pub(super) fn create(
        subject: &Subject,
        key: &MasterKey,
        password: Option<&PasswordSlot>,
        salt: &[u8; SALT_SIZE],
        chunk_log2: u8,
    ) -> Result<Self> {
        let header = ObjectHeader::create(subject, key, password, salt, chunk_log2)?;
        Ok(Self {
            cipher: header.cipher_with(key),
            header,
            header_written: false,
            finished: false,
            index: 0,
            buffer: Vec::new(),
        })
    }

    /// The header of the object.
    pub fn header(&self) -> &ObjectHeader {
        &self.header
    }

    /// Encrypts a piece; adds the bytes to store to `out`, which may be none yet.
    pub fn update_into(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.start(out)?;
        while !data.is_empty() {
            // A full chunk waits for more data: the last one is written differently.
            if self.buffer.len() == self.cipher.chunk {
                self.write_chunk(false, out)?;
            }
            let room = self.cipher.chunk - self.buffer.len();
            let (now, later) = data.split_at(room.min(data.len()));
            self.buffer.extend_from_slice(now);
            data = later;
        }
        Ok(())
    }

    /// Writes the last chunk. An object without it is refused by readers.
    pub fn finish_into(&mut self, out: &mut Vec<u8>) -> Result<()> {
        self.start(out)?;
        self.write_chunk(true, out)?;
        self.finished = true;
        Ok(())
    }

    /// Whether the last chunk is written.
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    fn start(&mut self, out: &mut Vec<u8>) -> Result<()> {
        if self.finished {
            return Err(Error::InvalidFormat("object already ended"));
        }
        if !self.header_written {
            out.extend_from_slice(self.header.as_bytes());
            self.header_written = true;
        }
        Ok(())
    }

    fn write_chunk(&mut self, last: bool, out: &mut Vec<u8>) -> Result<()> {
        self.cipher.seal_into(self.index, last, &self.buffer, out)?;
        self.index += 1;
        self.buffer.clear();
        Ok(())
    }
}

/// Decrypts the chunks of an object, given by pieces of any size, from after the header.
/// Only checked bytes come out. The file is whole only once [`Self::finish_into`] passed.
#[derive(Debug)]
pub struct ObjectDecryptor {
    cipher: ObjectCipher,
    index: u64,
    buffer: Vec<u8>,
    range: Option<RangeState>,
    /// The last chunk of the object, or of the range, has passed.
    done: bool,
    /// The first failure is the last thing it does.
    failed: bool,
}

#[derive(Debug)]
struct RangeState {
    layout: Layout,
    /// The chunk after the last one to read.
    end: u64,
    /// Plain bytes to leave out of the first chunk.
    skip: usize,
    /// Plain bytes still to give.
    left: u64,
}

impl ObjectDecryptor {
    /// Decrypts the whole object: everything after the header.
    pub fn new(cipher: ObjectCipher) -> Self {
        Self {
            cipher,
            index: 0,
            buffer: Vec::new(),
            range: None,
            done: false,
            failed: false,
        }
    }

    /// Decrypts a range of the plain file, from the bytes at [`Layout::stored_range`].
    pub fn range(cipher: ObjectCipher, layout: &Layout, plain: Range<u64>) -> Result<Self> {
        cipher.check_layout(layout)?;
        let chunks = layout.chunks_of(&plain)?;
        Ok(Self {
            index: chunks.start,
            done: chunks.is_empty(),
            range: Some(RangeState {
                layout: *layout,
                end: chunks.end,
                // Less than a chunk.
                skip: (plain.start % layout.chunk) as usize,
                left: plain.end - plain.start,
            }),
            ..Self::new(cipher)
        })
    }

    /// For a range, the stored bytes it still needs.
    pub fn missing(&self) -> Option<u64> {
        self.range.as_ref().map(|range| {
            let left = range.layout.stored(self.index..range.end);
            left.end - left.start - self.buffer.len() as u64
        })
    }

    /// Decrypts a piece; adds the plain bytes ready to `out`.
    pub fn update_into(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.once(|this| this.update(data, out))
    }

    /// Ends the file. An error means that what came out isn't the whole file, or range.
    pub fn finish_into(&mut self, out: &mut Vec<u8>) -> Result<()> {
        self.once(|this| this.finish(out))
    }

    fn once(&mut self, step: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        if self.failed {
            return Err(Error::Damaged);
        }
        let result = step(self);
        self.failed = result.is_err();
        result
    }

    fn update(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        while !data.is_empty() {
            if self.done {
                // Bytes after the end.
                return Err(Error::Damaged);
            }
            let size = match &self.range {
                Some(range) => range.layout.stored_chunk(self.index),
                None => self.cipher.chunk + TAG_SIZE,
            };
            // Without the size of the object, a full chunk waits for more data: nothing
            // says yet that it isn't the last one.
            if self.buffer.len() == size {
                self.open_chunk(false, out)?;
            }
            let (now, later) = data.split_at((size - self.buffer.len()).min(data.len()));
            self.buffer.extend_from_slice(now);
            data = later;
            if let Some(range) = &self.range {
                if self.buffer.len() == size {
                    self.open_chunk(self.index + 1 == range.layout.chunks, out)?;
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self, out: &mut Vec<u8>) -> Result<()> {
        if self.done {
            return Ok(());
        }
        // An empty chunk is only possible alone.
        if self.range.is_some() || (self.index > 0 && self.buffer.len() <= TAG_SIZE) {
            return Err(Error::Truncated);
        }
        self.open_chunk(true, out)?;
        self.done = true;
        Ok(())
    }

    fn open_chunk(&mut self, last: bool, out: &mut Vec<u8>) -> Result<()> {
        let start = out.len();
        self.cipher.open_into(self.index, last, &self.buffer, out)?;
        self.index += 1;
        self.buffer.clear();
        if let Some(range) = &mut self.range {
            out.drain(start..start + range.skip);
            range.skip = 0;
            let given = ((out.len() - start) as u64).min(range.left);
            out.truncate(start + given as usize);
            range.left -= given;
            self.done = self.index == range.end;
        }
        Ok(())
    }
}

/// Encrypts a small file whole, such as an image.
pub fn encrypt_object(subject: &Subject, key: &MasterKey, plain: &[u8]) -> Result<Vec<u8>> {
    let mut encryptor = ObjectEncryptor::new(subject, key)?;
    let mut out = Vec::new();
    encryptor.update_into(plain, &mut out)?;
    encryptor.finish_into(&mut out)?;
    Ok(out)
}

/// Decrypts a small file whole, such as an image, when it is one of those expected.
pub fn decrypt_object(
    object: &[u8],
    expected: &[Subject],
    keys: &(impl MasterKeys + ?Sized),
) -> Result<Vec<u8>> {
    let header = ObjectHeader::parse(object)?;
    let mut decryptor = ObjectDecryptor::new(header.cipher(expected, keys)?);
    let mut out = Vec::new();
    decryptor.update_into(&object[header.as_bytes().len()..], &mut out)?;
    decryptor.finish_into(&mut out)?;
    Ok(out)
}
