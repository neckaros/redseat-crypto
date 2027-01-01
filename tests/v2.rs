//! The second version of the formats through its public functions. The examples of
//! `vectors/v2.json` are checked in `src/v2/tests.rs`.
#![cfg(feature = "v2")]

mod common;

use std::io::{Cursor, Read, Write};

use common::{SmallReads, pattern};
use redseat_crypto::v2::*;
use serde_json::{Value, json};

/// What this version writes chunks of.
const CHUNK: usize = 64 * 1024;

fn media() -> [Subject; 1] {
    [Subject::media("m")]
}
fn encrypted(key: &MasterKey, plain: &[u8]) -> Vec<u8> {
    encrypt_object(&media()[0], key, plain).unwrap()
}
fn part(stored: &[u8], range: std::ops::Range<u64>) -> &[u8] {
    &stored[range.start as usize..range.end as usize]
}

#[test]
fn a_file_of_any_size_comes_back_through_the_writer_and_the_reader() {
    let key = MasterKey::generate().unwrap();
    for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17] {
        let plain = pattern(size, 1);
        let encryptor = ObjectEncryptor::new(&media()[0], &key).unwrap();
        let mut writer = ObjectWriter::new(Vec::new(), encryptor);
        for piece in plain.chunks(7919) {
            writer.write_all(piece).unwrap();
        }
        let stored = writer.finish().unwrap();
        for step in [997, 1 << 20] {
            let mut input = SmallReads(Cursor::new(&stored), step);
            let header = ObjectHeader::read(&mut input).unwrap();
            let stored_size = header.stored_size(size as u64).unwrap();
            assert_eq!(stored_size, stored.len() as u64);
            let cipher = header.cipher(&media(), &key).unwrap();
            let mut reader = ObjectReader::new(input, ObjectDecryptor::new(cipher));
            let mut read = Vec::new();
            reader.read_to_end(&mut read).unwrap();
            assert!(read == plain, "{size} bytes read by {step}");
            // The end stays the end.
            assert_eq!(reader.read(&mut [0; 10]).unwrap(), 0);
        }
    }
}

#[test]
fn every_range_of_a_file_can_be_read_alone() {
    let key = MasterKey::generate().unwrap();
    for size in [0, 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 100] {
        let plain = pattern(size, 2);
        let stored = encrypted(&key, &plain);
        let header = ObjectHeader::parse(&stored).unwrap();
        let layout = header.layout(stored.len() as u64).unwrap();
        let cipher = header.cipher(&media(), &key).unwrap();
        let last = part(&stored, layout.last_chunk());
        assert_eq!(cipher.check_size(&layout, last).unwrap(), size as u64);

        let places = [
            0,
            1,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            2 * CHUNK,
            3 * CHUNK,
            3 * CHUNK + 99,
        ];
        for start in places {
            for end in places.into_iter().filter(|end| *end >= start) {
                let range = start as u64..end as u64;
                if end > size {
                    layout.stored_range(range).unwrap_err();
                    continue;
                }
                let at = layout.stored_range(range.clone()).unwrap();
                let decryptor = || {
                    let cipher = header.cipher(&media(), &key).unwrap();
                    ObjectDecryptor::range(cipher, &layout, range.clone()).unwrap()
                };
                assert_eq!(decryptor().missing(), Some(at.end - at.start));
                let mut input = Cursor::new(&stored[at.start as usize..]);
                let mut reader = ObjectReader::new(SmallReads(&mut input, 10_001), decryptor());
                let mut read = Vec::new();
                reader.read_to_end(&mut read).unwrap();
                assert!(read == plain[start..end], "{start}..{end} of {size}");
                // What follows the range isn't read.
                assert_eq!(input.position(), at.end - at.start);

                // Cut, it is an error and not a shorter file.
                if !at.is_empty() {
                    let cut = part(&stored, at.start..at.end - 1);
                    let result = ObjectReader::new(cut, decryptor()).read_to_end(&mut Vec::new());
                    assert_eq!(Error::from(result.unwrap_err()).name(), "Truncated");
                }
            }
        }
    }
}

#[test]
fn a_size_that_isnt_the_one_of_the_object_is_refused() {
    let key = MasterKey::generate().unwrap();
    let stored = encrypted(&key, &pattern(3 * CHUNK, 3));
    let header = ObjectHeader::parse(&stored).unwrap();
    let cipher = header.cipher(&media(), &key).unwrap();
    // Without its last chunk: the one before says that it isn't the last.
    let shorter = (stored.len() - CHUNK - 16) as u64;
    let layout = header.layout(shorter).unwrap();
    let last = part(&stored, layout.last_chunk());
    let error = cipher.check_size(&layout, last).unwrap_err();
    assert_eq!(error.name(), "Damaged");
}

#[test]
fn no_cut_nor_changed_object_is_read_as_a_file() {
    let key = MasterKey::generate().unwrap();
    let plain = pattern(2 * CHUNK + 10, 4);
    let stored = encrypted(&key, &plain);
    let header = ObjectHeader::parse(&stored).unwrap().as_bytes().len();
    // Every byte of the header, and some everywhere else.
    let places = (0..header + 20).chain((header..stored.len()).step_by(1999));
    for at in places.chain([stored.len() - 1]) {
        decrypt_object(&stored[..at], &media(), &key).unwrap_err();
        let mut changed = stored.clone();
        changed[at] ^= 1;
        decrypt_object(&changed, &media(), &key).unwrap_err();
    }
    assert!(decrypt_object(&stored, &media(), &key).unwrap() == plain);
}

#[test]
fn nothing_comes_out_after_a_failure() {
    let key = MasterKey::generate().unwrap();
    let plain = pattern(3 * CHUNK, 5);
    let mut stored = encrypted(&key, &plain);
    let header = ObjectHeader::parse(&stored).unwrap();
    let body = header.as_bytes().len();
    stored[body + CHUNK + 16] ^= 1;
    let cipher = header.cipher(&media(), &key).unwrap();
    let mut decryptor = ObjectDecryptor::new(cipher);
    let mut out = Vec::new();
    decryptor
        .update_into(&stored[body..], &mut out)
        .unwrap_err();
    decryptor
        .update_into(&stored[body..], &mut out)
        .unwrap_err();
    decryptor.finish_into(&mut out).unwrap_err();
    // Only the chunk before the one changed.
    assert!(out == plain[..CHUNK]);
}

#[test]
fn two_writes_of_a_file_have_nothing_in_common() {
    let key = MasterKey::generate().unwrap();
    let (one, two) = (encrypted(&key, b"same"), encrypted(&key, b"same"));
    assert_ne!(one[24..56], two[24..56]);
    assert_ne!(one[one.len() - 20..], two[two.len() - 20..]);
}

#[test]
fn an_object_can_be_one_of_several_expected() {
    let key = MasterKey::generate().unwrap();
    let serie = Subject::image(".series", "s1", Some("Still"));
    assert_eq!(serie.name(), "series/s1.still");
    assert_eq!(Subject::image(".thumbs", "m", None).name(), "thumbs/m");
    let episode = Subject::image("series", "s1/1.2", Some("still"));
    let stored = encrypt_object(&serie, &key, b"image").unwrap();
    decrypt_object(&stored, &[episode.clone(), serie], &key).unwrap();
    let error = decrypt_object(&stored, &[episode], &key).unwrap_err();
    assert_eq!(error.name(), "WrongObject");
}

#[test]
fn a_server_checks_an_upload_without_the_key() {
    let (key, other) = (
        MasterKey::generate().unwrap(),
        MasterKey::generate().unwrap(),
    );
    let stored = encrypted(&key, b"file");
    let header = ObjectHeader::parse(&stored).unwrap();
    let size = stored.len() as u64;
    let check = |subject: &Subject, key: &MasterKey, size| {
        let result = header.check_upload(subject, &key.id(), size);
        result.err().map(|error| error.name())
    };
    assert_eq!(check(&media()[0], &key, size), None);
    assert_eq!(check(&Subject::media("n"), &key, size), Some("WrongObject"));
    assert_eq!(check(&media()[0], &other, size), Some("WrongKey"));
    assert_eq!(check(&media()[0], &key, size - 5), Some("Truncated"));
}

#[test]
fn an_ended_object_takes_nothing_more() {
    let key = MasterKey::generate().unwrap();
    let mut encryptor = ObjectEncryptor::new(&media()[0], &key).unwrap();
    let mut out = Vec::new();
    encryptor.finish_into(&mut out).unwrap();
    let size = out.len();
    encryptor.update_into(b"more", &mut out).unwrap_err();
    encryptor.finish_into(&mut out).unwrap_err();
    assert_eq!(out.len(), size);
    for subject in [Subject::backup("b"), Subject::media(&"m".repeat(1100))] {
        ObjectEncryptor::new(&subject, &key).unwrap_err();
    }
}

#[test]
fn the_files_of_a_backup_open_with_one_passphrase() {
    let backup = BackupKey::create("passphrase").unwrap();
    // As the server keeps it, to add files later.
    let kept = BackupKey::from_parts(
        MasterKey::from_bytes(backup.master().as_bytes()),
        PasswordSlot::from_slice(backup.slot().as_bytes()).unwrap(),
    );
    let mut files = Vec::new();
    for (id, key, infos) in [("1", &backup, r#"{"name":"a"}"#), ("2", &kept, "")] {
        let encryptor = ObjectEncryptor::for_backup(id, key).unwrap();
        let mut writer = ObjectWriter::new(Vec::new(), encryptor);
        writer.write_all(&backup_start(infos).unwrap()).unwrap();
        writer.write_all(b"file").unwrap();
        files.push((Subject::backup(id), infos, writer.finish().unwrap()));
    }
    let slot = |file: &[u8]| {
        let header = ObjectHeader::parse(file).unwrap();
        header.password().cloned().unwrap()
    };
    assert_eq!(slot(&files[0].2), slot(&files[1].2));
    let error = BackupKey::open("Passphrase", &slot(&files[0].2)).unwrap_err();
    assert_eq!(error.name(), "WrongPassphrase");
    let opened = BackupKey::open("passphrase", &slot(&files[0].2)).unwrap();
    for (subject, infos, file) in files {
        let plain = decrypt_object(&file, &[subject], &opened).unwrap();
        let mut plain = &plain[..];
        assert_eq!(read_backup_infos(&mut plain).unwrap(), infos);
        assert_eq!(plain, b"file");
    }
}

#[test]
fn a_keyring_through_the_life_of_a_library() {
    let v1 = V1Keys::from_password("former password");
    let first = OpenKeyring::create("lib", "one", Some(v1.clone())).unwrap();
    assert!(first.keyring().can_replace("lib", None));
    assert!(!first.keyring().can_replace("other", None));
    assert!(!first.keyring().can_replace("lib", Some(first.keyring())));
    let known = first.to_remember("lib").unwrap();
    assert!(!known.v1_dropped);

    // Another passphrase: the former one no longer opens it.
    let second = first.with_passphrase("two").unwrap();
    assert!(second.keyring().can_replace("lib", Some(first.keyring())));
    assert!(!second.keyring().can_replace("lib", None));
    let error = second.keyring().open("one").unwrap_err();
    assert_eq!(error.name(), "WrongPassphrase");
    assert_eq!(second.keyring().open("two").unwrap().keys(), first.keys());

    // Another master key: everything written before is still read.
    let third = second.with_new_master_key("three").unwrap();
    let stored = Keyring::parse(third.keyring().as_bytes()).unwrap();
    let opened = stored.open("three").unwrap();
    opened.check_known(&known).unwrap();
    assert_eq!(opened.keys().older, [first.keys().current.clone()]);
    assert_ne!(opened.keys().current, first.keys().current);
    assert_eq!(opened.keys().v1, Some(v1));
    let name = encrypt_text(&first.keys().current, ItemType::Tag, "name").unwrap();
    let read = decrypt_text(opened.keys(), ItemType::Tag, &name).unwrap();
    assert_eq!(read, "name");

    // The end of the migration.
    let fourth = opened.without_v1_keys().unwrap();
    let known = fourth.to_remember("lib").unwrap();
    assert!(known.v1_dropped && known.revision == 4);
    let again = fourth.keyring().open("three").unwrap();
    assert!(again.keys().v1.is_none());
    let error = opened.check_known(&known).unwrap_err();
    assert_eq!(error.name(), "Rollback");

    // Restored under another id: nothing is remembered before an admin confirms it, with
    // the right passphrase.
    assert!(fourth.to_remember("restored").is_none());
    let error = fourth.writing_key("restored").unwrap_err();
    assert_eq!(error.name(), "WrongObject");
    let error = fourth.with_library("restored", "tree").unwrap_err();
    assert_eq!(error.name(), "WrongPassphrase");
    let restored = fourth.with_library("restored", "three").unwrap();
    assert_eq!(restored.to_remember("restored").unwrap().revision, 5);
    let again = restored.keyring().open("three").unwrap();
    assert_eq!(again.keys(), fourth.keys());

    // The passphrase is lost: the recovery key opens it, and another one is chosen.
    let recovery_key = restored.keys().current.recovery_key();
    let lost = restored.keyring().open_with_recovery_key(&recovery_key);
    let lost = lost.unwrap().without_v1_keys().unwrap();
    let chosen = lost.with_library("again", "four").unwrap();
    let again = chosen.keyring().open("four").unwrap();
    assert_eq!(again.keys(), fourth.keys());
}

/// A writer that is refused or cut now and then, as a nonblocking socket, until it is told
/// not to.
struct Busy<'a>(Vec<u8>, usize, &'a std::cell::Cell<bool>);
impl Write for Busy<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.1 += 1;
        match self.1 % 3 {
            0 => Err(std::io::ErrorKind::Interrupted.into()),
            1 if self.2.get() => Err(std::io::ErrorKind::WouldBlock.into()),
            _ => {
                let size = buf.len().min(30_000);
                self.0.extend_from_slice(&buf[..size]);
                Ok(size)
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_write_that_failed_can_be_tried_again() {
    let key = MasterKey::generate().unwrap();
    let plain = pattern(3 * CHUNK + 5, 9);
    let encryptor = ObjectEncryptor::new(&media()[0], &key).unwrap();
    let busy = std::cell::Cell::new(true);
    let mut writer = ObjectWriter::new(Busy(Vec::new(), 0, &busy), encryptor);
    let (mut left, mut failures) = (&plain[..], 0);
    while !left.is_empty() {
        match writer.write(left) {
            Ok(n) => left = &left[n..],
            Err(_) => failures += 1,
        }
    }
    while writer.flush().is_err() {
        failures += 1;
    }
    assert!(failures > 3);
    busy.set(false);
    let stored = writer.finish().unwrap().0;
    assert!(decrypt_object(&stored, &media(), &key).unwrap() == plain);
}

#[test]
fn a_reader_gives_nothing_after_an_error() {
    let key = MasterKey::generate().unwrap();
    let plain = pattern(CHUNK + 5, 10);
    let mut stored = encrypted(&key, &plain);
    *stored.last_mut().unwrap() ^= 1;
    let header = ObjectHeader::parse(&stored).unwrap();
    let layout = header.layout(stored.len() as u64).unwrap();
    // One read takes the end of a good chunk and the bad one.
    let range = CHUNK as u64 - 5..CHUNK as u64 + 5;
    let at = layout.stored_range(range.clone()).unwrap();
    let cipher = header.cipher(&media(), &key).unwrap();
    let decryptor = ObjectDecryptor::range(cipher, &layout, range).unwrap();
    let mut reader = ObjectReader::new(part(&stored, at), decryptor);
    let mut given = Vec::new();
    let error = reader.read_to_end(&mut given).unwrap_err();
    assert_eq!(Error::from(error).name(), "Damaged");
    for _ in 0..3 {
        reader.read(&mut [0; 10]).unwrap_err();
    }
}

#[test]
fn the_end_and_empty_ranges_take_nothing_more() {
    let key = MasterKey::generate().unwrap();
    for size in [0, 5, CHUNK] {
        let stored = encrypted(&key, &pattern(size, 11));
        let header = ObjectHeader::parse(&stored).unwrap();
        let body = &stored[header.as_bytes().len()..];
        let cipher = || header.cipher(&media(), &key).unwrap();
        let mut out = Vec::new();

        let mut whole = ObjectDecryptor::new(cipher());
        whole.update_into(body, &mut out).unwrap();
        whole.finish_into(&mut out).unwrap();
        whole.finish_into(&mut out).unwrap();
        assert_eq!(out.len(), size);
        whole.update_into(b"x", &mut out).unwrap_err();

        let layout = header.layout(stored.len() as u64).unwrap();
        let end = size as u64;
        let mut empty = ObjectDecryptor::range(cipher(), &layout, end..end).unwrap();
        assert_eq!(empty.missing(), Some(0));
        empty.finish_into(&mut out).unwrap();
        empty.update_into(b"x", &mut out).unwrap_err();
        assert_eq!(out.len(), size);

        // The server says that the file is longer, or gives another part than the last.
        let last = part(&stored, layout.last_chunk());
        let longer = header.layout(stored.len() as u64 + 1);
        if let Ok(longer) = longer {
            cipher().check_size(&longer, last).unwrap_err();
        }
        cipher().check_size(&layout, &last[1..]).unwrap_err();
    }
}

#[test]
fn a_header_is_read_to_its_end_and_not_further() {
    let key = MasterKey::generate().unwrap();
    let stored = encrypted(&key, b"file");
    let header = ObjectHeader::parse(&stored).unwrap().as_bytes().len();
    let mut input = Cursor::new(&stored);
    ObjectHeader::read(&mut input).unwrap();
    assert_eq!(input.position(), header as u64);
    for (size, name) in [
        (0, "NotEncryptedV2"),
        (7, "NotEncryptedV2"),
        (8, "Truncated"),
        (55, "Truncated"),
        (56, "Truncated"),
        (header - 1, "Truncated"),
    ] {
        let error = ObjectHeader::read(&mut &stored[..size]).unwrap_err();
        assert_eq!(error.name(), name, "{size}");
    }
}

#[test]
fn a_cut_backup_is_truncated_and_not_malformed() {
    let backup = BackupKey::create("passphrase").unwrap();
    let encryptor = ObjectEncryptor::for_backup("b", &backup).unwrap();
    let mut writer = ObjectWriter::new(Vec::new(), encryptor);
    let infos = "a".repeat(3 * CHUNK);
    writer.write_all(&backup_start(&infos).unwrap()).unwrap();
    let stored = writer.finish().unwrap();
    let mut input = &stored[..2 * CHUNK];
    let header = ObjectHeader::read(&mut input).unwrap();
    let cipher = header.cipher(&[Subject::backup("b")], &backup).unwrap();
    let mut reader = ObjectReader::new(input, ObjectDecryptor::new(cipher));
    let error = read_backup_infos(&mut reader).unwrap_err();
    assert!(["Truncated", "Damaged"].contains(&error.name()));
    let too_long = backup_start(&"a".repeat(16 * 1024 * 1024 + 1)).unwrap_err();
    assert_eq!(too_long.name(), "InvalidFormat");
}

#[test]
fn the_key_id_of_something_malformed_is_refused() {
    let name = |result: Result<KeyId>| result.unwrap_err().name();
    assert_eq!(name(text_key_id("v2.AAAAAAAAAAA")), "InvalidFormat");
    assert_eq!(name(text_key_id("name")), "NotEncryptedV2");
    let hash = keyed_hash(&MasterKey::generate().unwrap(), &[7; 32]);
    assert_eq!(
        name(keyed_hash_key_id(&hash[..hash.len() - 4])),
        "InvalidFormat"
    );
    assert_eq!(
        name(keyed_hash_key_id(&format!("{hash}AAAA"))),
        "InvalidFormat"
    );
    assert_eq!(name(keyed_hash_key_id("v2.AAAA")), "NotEncryptedV2");
}

#[test]
fn texts_and_records_come_back() {
    let (key, other) = (
        MasterKey::generate().unwrap(),
        MasterKey::generate().unwrap(),
    );
    for plain in ["", "a", "\u{e9}t\u{e9} \u{1f3ac}"] {
        let stored = encrypt_text(&key, ItemType::Movie, plain).unwrap();
        let read = decrypt_text(&key, ItemType::Movie, &stored).unwrap();
        assert_eq!(read, plain);
        assert_eq!(stored.is_empty(), plain.is_empty());
    }
    let stored = encrypt_text(&key, ItemType::Movie, "a").unwrap();
    let error = decrypt_text(&other, ItemType::Movie, &stored).unwrap_err();
    assert_eq!(error.name(), "WrongKey");

    let most = "a".repeat(1024 * 1024);
    let stored = encrypt_text(&key, ItemType::Book, &most).unwrap();
    assert!(decrypt_text(&key, ItemType::Book, &stored).unwrap() == most);
    encrypt_text(&key, ItemType::Book, &(most + "a")).unwrap_err();
    let too_long = format!("v2.{}", "A".repeat(2 * 1024 * 1024));
    let error = decrypt_text(&key, ItemType::Book, &too_long).unwrap_err();
    assert_eq!(error.name(), "InvalidFormat");

    let record = json!({"name": "a", "size": u64::MAX, "later": {"x": [1.5, null]}});
    let Value::Object(record) = record else {
        unreachable!()
    };
    let stored = encrypt_record(&key, "m", &record).unwrap();
    assert_eq!(decrypt_record(&key, "m", &stored).unwrap(), record);
    let error = decrypt_record(&key, "n", &stored).unwrap_err();
    assert_eq!(error.name(), "Damaged");
}

#[test]
fn keys_dont_show_in_logs() {
    let key = MasterKey::generate().unwrap();
    let shown = format!("{key:?} {:?}", V1Keys::from_password("p"));
    let expected = format!("MasterKey(KeyId({})) V1Keys(..)", key.id());
    assert_eq!(shown, expected);
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use redseat_crypto::v2::async_io::{
        ObjectReader, ObjectWriter, read_backup_infos, read_header,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    /// Through a pipe of 1000 bytes, so that every read and write is cut.
    #[tokio::test]
    async fn a_file_comes_back_through_a_narrow_pipe() {
        let key = MasterKey::generate().unwrap();
        for size in [0, 1, CHUNK, 200_000] {
            let plain = pattern(size, 6);
            let (input, mut output) = duplex(1000);
            let write = async {
                let encryptor = ObjectEncryptor::new(&media()[0], &key).unwrap();
                let mut writer = ObjectWriter::new(input, encryptor);
                writer.write_all(&plain).await.unwrap();
                writer.flush().await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let read = async {
                let header = read_header(&mut output).await.unwrap();
                let cipher = header.cipher(&media(), &key).unwrap();
                let mut reader = ObjectReader::new(output, ObjectDecryptor::new(cipher));
                let mut read = Vec::new();
                reader.read_to_end(&mut read).await.unwrap();
                read
            };
            let ((), read) = tokio::join!(write, read);
            assert!(read == plain, "{size}");
        }
    }

    #[tokio::test]
    async fn a_writer_given_up_leaves_an_object_that_is_refused() {
        let key = MasterKey::generate().unwrap();
        for size in [0, 10, 200_000] {
            let encryptor = ObjectEncryptor::new(&media()[0], &key).unwrap();
            let mut writer = ObjectWriter::new(Vec::new(), encryptor);
            writer.write_all(&pattern(size, 7)).await.unwrap();
            writer.flush().await.unwrap();
            decrypt_object(&writer.into_inner(), &media(), &key).unwrap_err();
        }
    }

    #[tokio::test]
    async fn a_range_is_read_and_nothing_after_it() {
        let key = MasterKey::generate().unwrap();
        let plain = pattern(3 * CHUNK + 5, 8);
        let stored = encrypted(&key, &plain);
        let header = read_header(&mut &stored[..]).await.unwrap();
        let layout = header.layout(stored.len() as u64).unwrap();
        let end = plain.len() as u64;
        for range in [0..10, 65_000..140_000, end - 5..end, 7..7] {
            let at = layout.stored_range(range.clone()).unwrap();
            let cipher = header.cipher(&media(), &key).unwrap();
            let decryptor = ObjectDecryptor::range(cipher, &layout, range.clone()).unwrap();
            let input = Cursor::new(&stored[at.start as usize..]);
            let mut reader = ObjectReader::new(input, decryptor);
            let mut read = Vec::new();
            reader.read_to_end(&mut read).await.unwrap();
            assert!(read == part(&plain, range));
            assert_eq!(reader.into_inner().position(), at.end - at.start);
        }
    }

    #[tokio::test]
    async fn the_infos_of_a_backup_come_first() {
        let mut plain = backup_start("{}").unwrap();
        plain.extend(b"file");
        let mut reader = &plain[..];
        assert_eq!(read_backup_infos(&mut reader).await.unwrap(), "{}");
        assert_eq!(reader, b"file");
        let error = read_backup_infos(&mut &plain[..5]).await.unwrap_err();
        assert_eq!(error.name(), "InvalidFormat");
    }
}
