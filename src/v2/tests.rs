//! The examples of `tests/vectors/v2.json`, made by another implementation. Here and not in
//! `tests/`: writing the same bytes needs fixed salts and nonces, which the public functions
//! don't take. What only needs those functions is in `tests/v2.rs`.

use std::io::{Cursor, Read};

use serde_json::Value;

use super::keys::Use;
use super::object::Layout;
use super::password::{Cost, SlotUse};
use super::primitives::{derive, sha256};
use super::text::seal_text;
use super::*;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/v2.json")).unwrap()
}
fn list<'a>(from: &'a Value, name: &str) -> &'a [Value] {
    let list = from[name].as_array().unwrap();
    assert!(!list.is_empty());
    list
}
fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}
fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).unwrap()
}
fn master(value: &Value) -> MasterKey {
    MasterKey::from_bytes(&bytes(value).try_into().unwrap())
}
fn named<'a>(list: &'a [Value], name: &Value) -> &'a Value {
    list.iter().find(|item| item["name"] == *name).unwrap()
}
fn find(bytes: &[u8], part: &[u8]) -> usize {
    bytes.windows(part.len()).position(|w| w == part).unwrap()
}

/// Every key of the examples.
struct AllKeys(Vec<MasterKey>);
impl MasterKeys for AllKeys {
    fn find(&self, id: &KeyId) -> Option<&MasterKey> {
        self.0.iter().find(|key| key.id() == *id)
    }
}
fn all_keys(vectors: &Value) -> AllKeys {
    let keys = list(vectors, "keys").iter();
    AllKeys(keys.map(|k| master(&k["master"])).collect())
}

#[track_caller]
fn refused<T: std::fmt::Debug>(result: Result<T>, example: &Value) {
    let error = result.expect_err(&example["name"].to_string()).name();
    let allowed = text(&example["error"]);
    assert!(
        allowed.split(" or ").any(|name| name == error),
        "{}: {error}, expected {allowed}",
        example["name"]
    );
}

fn subject(example: &Value) -> Subject {
    let (folder, id) = text(&example["subject"]).split_once('/').unwrap();
    match example["kind"].as_u64() {
        Some(1) => Subject::media(id),
        Some(2) => {
            // As the server names its folders and files.
            let (id, image_type) = id.rsplit_once('.').unwrap();
            let image_type = image_type[..1].to_uppercase() + &image_type[1..];
            Subject::image(&format!(".{folder}"), id, Some(&image_type))
        }
        _ => Subject::backup(id),
    }
}

/// An example with the changes of a refused one.
fn changed(original: &[u8], example: &Value, header: usize) -> Vec<u8> {
    let mut out = original.to_vec();
    for set in example["set"].as_array().into_iter().flatten() {
        let (at, new) = (set[0].as_u64().unwrap() as usize, bytes(&set[1]));
        out[at..at + new.len()].copy_from_slice(&new);
    }
    if let Some(size) = example["cut"].as_u64() {
        out.truncate(size as usize);
    }
    if let Some(add) = example["add"].as_str() {
        out.extend(hex::decode(add).unwrap());
    }
    if !example["swapChunks"].is_null() {
        out[header..].rotate_left(4096 + 16);
    }
    out
}

/// The infos, for a backup, and the file.
fn read_object(object: &[u8], example: &Value, keys: &AllKeys) -> Result<(String, Vec<u8>)> {
    let subject = [subject(example)];
    let mut input = Cursor::new(object);
    let header = ObjectHeader::read(&mut input)?;
    header.expect(&subject)?;
    let cipher = match header.password() {
        Some(slot) => {
            let key = BackupKey::open(text(&example["passphrase"]), slot)?;
            header.cipher(&subject, &key)?
        }
        None => header.cipher(&subject, keys)?,
    };
    let mut reader = ObjectReader::new(input, ObjectDecryptor::new(cipher));
    let infos = match header.subject().kind() {
        Kind::Backup => read_backup_infos(&mut reader)?,
        _ => String::new(),
    };
    let mut plain = Vec::new();
    reader.read_to_end(&mut plain)?;
    Ok((infos, plain))
}

#[test]
fn keys() {
    for example in list(&vectors(), "keys") {
        let key = master(&example["master"]);
        assert_eq!(key.id().to_string(), text(&example["keyId"]));
        assert_eq!(text(&example["keyId"]).parse::<KeyId>().unwrap(), key.id());
        let uses = [
            ("content", Use::Content),
            ("text", Use::Text),
            ("record", Use::Record),
            ("dedup", Use::Dedup),
            ("keyring", Use::Keyring),
            ("old-keys", Use::OldKeys),
        ];
        for (name, of) in uses {
            assert_eq!(key.subkey(of).to_vec(), bytes(&example[name]), "{name}");
        }
        // Reserved: nothing uses it yet.
        let search = derive::<32>(key.as_bytes(), b"", &[b"redseat/v2/search"]);
        assert_eq!(search.to_vec(), bytes(&example["search"]));
    }
}

#[test]
fn password_slots() {
    for example in list(&vectors(), "passwordSlots") {
        let slot_use = match text(&example["use"]) {
            "backup" => SlotUse::Backup,
            other => SlotUse::Keyring(other.strip_prefix("keyring/").unwrap()),
        };
        let (passphrase, key) = (text(&example["passphrase"]), master(&example["master"]));
        let stored = bytes(&example["slot"]);
        let slot = PasswordSlot::from_slice(&stored).unwrap();
        assert_eq!(slot.open(passphrase, slot_use).unwrap(), key);

        let number = |at: usize| u32::from_be_bytes(stored[at..at + 4].try_into().unwrap());
        let cost = Cost {
            memory: number(1),
            passes: number(5),
            lanes: stored[9],
        };
        let salt = stored[10..26].try_into().unwrap();
        let written = PasswordSlot::create_with(passphrase, slot_use, &key, cost, &salt);
        assert_eq!(written.unwrap(), slot);
    }
}

#[test]
fn objects() {
    let v = vectors();
    let keys = all_keys(&v);
    for example in list(&v, "objects") {
        let name = text(&example["name"]);
        let size = example["plainSize"].as_u64().unwrap();
        let plain: Vec<u8> = match example["plain"].as_str() {
            Some(plain) => hex::decode(plain).unwrap(),
            None => (0..size).map(|i| (i * 31 + (i >> 8) + 7) as u8).collect(),
        };
        // The large ones are in the examples by their header and their hash only.
        let stored = example["stored"].as_str().map(|s| hex::decode(s).unwrap());
        let start = match &stored {
            Some(stored) => stored.clone(),
            None => bytes(&example["storedHeader"]),
        };
        let header = ObjectHeader::parse(&start).unwrap();
        assert_eq!(*header.subject(), subject(example), "{name}");
        assert_eq!(header.as_bytes().len() as u64, example["headerLength"]);
        let stored_size = example["storedSize"].as_u64().unwrap();
        assert_eq!(header.stored_size(size).unwrap(), stored_size, "{name}");
        let layout = header.layout(stored_size).unwrap();
        assert_eq!(layout.unchecked_plain_size(), size, "{name}");

        let mut encryptor = ObjectEncryptor::create(
            header.subject(),
            &master(&example["master"]),
            header.password(),
            header.as_bytes()[24..56].try_into().unwrap(),
            example["chunkLog2"].as_u64().unwrap() as u8,
        )
        .unwrap();
        let mut written = Vec::new();
        for piece in plain.chunks(10_007) {
            encryptor.update_into(piece, &mut written).unwrap();
        }
        encryptor.finish_into(&mut written).unwrap();
        let stored = stored.unwrap_or_else(|| written.clone());
        let hash = sha256(&[&stored]).to_vec();
        assert_eq!(hash, bytes(&example["storedSha256"]), "{name}");
        // This crate doesn't write the field that one has.
        if !name.starts_with("unknown field") {
            assert!(written == stored, "{name}");
        }

        let (infos, file) = read_object(&stored, example, &keys).unwrap();
        if header.subject().kind() == Kind::Backup {
            assert_eq!(infos, text(&example["infos"]), "{name}");
            assert_eq!(file, bytes(&example["file"]), "{name}");
            assert_eq!([backup_start(&infos).unwrap(), file].concat(), plain);
        } else {
            assert!(file == plain, "{name}");
        }
    }
}

#[test]
fn refused_objects() {
    let v = vectors();
    let keys = all_keys(&v);
    for example in list(&v, "refusedObjects") {
        let on = named(list(&v, "objects"), &example["on"]);
        let header = on["headerLength"].as_u64().unwrap() as usize;
        let object = changed(&bytes(&on["stored"]), example, header);
        refused(read_object(&object, on, &keys), example);
        refused(decrypt_object(&object, &[subject(on)], &keys), example);
    }
    for example in list(&v, "refusedMadeObjects") {
        let object = bytes(&example["stored"]);
        refused(read_object(&object, example, &keys), example);
    }
}

#[test]
fn sizes() {
    for example in list(&vectors(), "sizes") {
        let (header, stored) = (100, example["stored"].as_u64().unwrap());
        let log2 = example["chunkLog2"].as_u64().unwrap() as u8;
        let layout = Layout::new(header, log2, stored);
        let Some(plain) = example["plain"].as_u64() else {
            refused(layout, example);
            continue;
        };
        let layout = layout.unwrap();
        assert_eq!(layout.unchecked_plain_size(), plain);
        assert_eq!(layout.last_chunk().end, header + stored);
        if plain > 0 {
            let all = layout.stored_range(0..plain).unwrap();
            assert_eq!(all, header..header + stored);
        }
    }
}

#[test]
fn keyrings() {
    for example in list(&vectors(), "keyrings") {
        let name = text(&example["name"]);
        let stored = bytes(&example["keyring"]);
        let keyring = Keyring::parse(&stored).unwrap();
        assert_eq!(keyring.library(), text(&example["library"]));
        assert_eq!(keyring.revision(), example["revision"]);

        let opened = keyring.open(text(&example["passphrase"])).unwrap();
        let keys = opened.keys();
        assert_eq!(keys.current, master(&example["master"]), "{name}");
        let older = example["older"].as_array().unwrap();
        let older: Vec<MasterKey> = older.iter().map(master).collect();
        assert_eq!(keys.older, older, "{name}");
        let v1 = example["v1File"].as_str().map(|_| V1Keys {
            file: bytes(&example["v1File"]).try_into().unwrap(),
            text: bytes(&example["v1Text"]).try_into().unwrap(),
        });
        assert_eq!(keys.v1, v1, "{name}");

        // Written again, with the nonces it has.
        let nonce = |at: usize| <[u8; 12]>::try_from(&stored[at..at + 12]).unwrap();
        let mut nonces = older
            .iter()
            .map(|key| nonce(find(&stored, &key.id().0) + 8))
            .chain(v1.iter().map(|_| nonce(stored.len() - 32 - 92)))
            .collect::<Vec<_>>()
            .into_iter();
        let slot = find(&stored, &[0x80, 1, 0, 106]) + 4;
        let unknown = name.contains("unknown").then(|| (9, b"kept".to_vec()));
        let written = OpenKeyring::write(
            keyring.library(),
            keyring.revision(),
            PasswordSlot::from_slice(&stored[slot..slot + 106]).unwrap(),
            keys.clone(),
            unknown.into_iter().collect(),
            || Ok(nonces.next().unwrap()),
        )
        .unwrap();
        assert_eq!(written.keyring(), &keyring, "{name}");

        // An entry this version doesn't know goes through a change.
        let next = opened.without_v1_keys().unwrap();
        let kept = b"\x00\x09\x00\x04kept";
        let has = |bytes: &[u8]| bytes.windows(kept.len()).any(|w| w == kept);
        assert_eq!(has(next.keyring().as_bytes()), has(&stored), "{name}");
        assert_eq!(has(&stored), name.contains("unknown"), "{name}");
    }
}

#[test]
fn refused_keyrings() {
    let v = vectors();
    for example in list(&v, "refusedKeyrings") {
        let on = named(list(&v, "keyrings"), &example["on"]);
        let stored = changed(&bytes(&on["keyring"]), example, 0);
        let passphrase = match example["passphrase"].as_str() {
            Some(passphrase) => passphrase,
            None => text(&on["passphrase"]),
        };
        let opened = Keyring::parse(&stored).and_then(|k| match example["recovery"].as_str() {
            Some(key) => k.open_with_recovery_key(key),
            None => k.open(passphrase),
        });
        refused(opened, example);
    }
    for example in list(&v, "refusedSignedKeyrings") {
        let keyring = || Keyring::parse(&bytes(&example["keyring"]));
        let passphrase = text(&example["passphrase"]);
        refused(keyring().and_then(|k| k.open(passphrase)), example);
        if let Some(key) = example["recovery"].as_str() {
            let opened = keyring().and_then(|k| k.open_with_recovery_key(key));
            refused(opened, example);
        }
    }
}

/// The recovery key doesn't need the slot, even one this version can't use.
#[test]
fn a_recovery_key_opens_a_keyring_whose_slot_it_cant_use() {
    let v = vectors();
    let example = &list(&v, "keyrings")[0];
    let keys = LibraryKeys {
        current: master(&example["master"]),
        older: Vec::new(),
        v1: None,
    };
    for (at, value) in [(0, 2), (1, 0xff)] {
        let mut slot = [1; 106];
        slot[at] = value;
        let slot = PasswordSlot::from_slice(&slot).unwrap();
        let written =
            OpenKeyring::write("lib", 1, slot, keys.clone(), Vec::new(), || Ok([0; 12])).unwrap();
        written.keyring().open("passphrase").unwrap_err();
        let recovery_key = keys.current.recovery_key();
        let opened = written.keyring().open_with_recovery_key(&recovery_key);
        assert_eq!(*opened.unwrap().keys(), keys);
    }
}

#[test]
fn a_keyring_takes_256_older_keys_and_keeps_what_it_doesnt_know() {
    let keys = LibraryKeys {
        current: MasterKey::generate().unwrap(),
        older: (0..255).map(|_| MasterKey::generate().unwrap()).collect(),
        v1: None,
    };
    let slot = PasswordSlot::create("one", SlotUse::Keyring("lib"), &keys.current).unwrap();
    let unknown = vec![
        (0, b"before".to_vec()),
        (2, b"a".to_vec()),
        (2, b"b".to_vec()),
    ];
    let random = super::primitives::random;
    let first = OpenKeyring::write("lib", 1, slot, keys, unknown, random).unwrap();
    let full = first.with_new_master_key("two").unwrap();
    assert_eq!(full.keys().older.len(), 256);
    let error = full.with_new_master_key("three").unwrap_err();
    assert_eq!(error.name(), "InvalidFormat");
    let last = full.with_passphrase("three").unwrap();
    let last = last.with_library("restored", "three").unwrap();
    let opened = last.keyring().open("three").unwrap();
    assert_eq!(opened.keys(), full.keys());
    let bytes = last.keyring().as_bytes();
    assert_eq!(find(bytes, b"\x00\x00\x00\x06before"), 32);
    find(bytes, b"\x00\x02\x00\x01a\x00\x02\x00\x01b");
}

#[test]
fn rollbacks() {
    let v = vectors();
    for example in list(&v, "rollbacks") {
        let on = named(list(&v, "keyrings"), &example["keyring"]);
        let opened = Keyring::parse(&bytes(&on["keyring"]))
            .and_then(|k| k.open_with_key(&master(&on["master"])))
            .unwrap();
        let known = &example["remembers"];
        let result = opened.check_known(&KnownKeyring {
            key_id: text(&known["keyId"]).parse().unwrap(),
            revision: known["revision"].as_u64().unwrap(),
            v1_dropped: known["v1Dropped"].as_bool().unwrap(),
        });
        let accepted = example["accepted"].as_bool().unwrap();
        let expected = if accepted { None } else { Some("Rollback") };
        let error = result.err().map(|error| error.name());
        assert_eq!(error, expected, "{}", example["name"]);
    }
}

fn item(name: &Value) -> ItemType {
    match text(name) {
        "tag" => ItemType::Tag,
        "person" => ItemType::Person,
        "serie" => ItemType::Serie,
        "episode" => ItemType::Episode,
        other => unreachable!("{other}"),
    }
}

/// Writes a text of the examples again, with the nonce it has.
fn sealed_again(example: &Value, of: Use, context: &str, plain: &str) {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let stored = text(&example["encrypted"]);
    let nonce = URL_SAFE_NO_PAD.decode(&stored[3..]).unwrap()[8..20]
        .try_into()
        .unwrap();
    let key = master(&example["master"]);
    let written = seal_text(&key, of, context, plain.as_bytes(), &nonce).unwrap();
    assert_eq!(written, stored);
    assert_eq!(text_key_id(stored).unwrap(), key.id());
    assert!(is_encrypted_text(stored));
}

#[test]
fn texts() {
    let v = vectors();
    let keys = all_keys(&v);
    for example in list(&v, "texts") {
        let plain = text(&example["text"]);
        let read = decrypt_text(&keys, item(&example["type"]), text(&example["encrypted"]));
        assert_eq!(read.unwrap(), plain);
        sealed_again(example, Use::Text, text(&example["type"]), plain);
    }
    for example in list(&v, "refusedTexts") {
        let read = decrypt_text(&keys, item(&example["type"]), text(&example["encrypted"]));
        refused(read, example);
    }
}

#[test]
fn records() {
    let v = vectors();
    let keys = all_keys(&v);
    for example in list(&v, "records") {
        let (media, json) = (text(&example["media"]), text(&example["json"]));
        let record = decrypt_record(&keys, media, text(&example["encrypted"])).unwrap();
        let expected: Value = serde_json::from_str(json).unwrap();
        assert_eq!(Value::Object(record), expected);
        sealed_again(example, Use::Record, &format!("media/{media}"), json);
    }
    for example in list(&v, "refusedRecords") {
        let stored = text(&example["encrypted"]);
        let read = decrypt_record(&keys, text(&example["media"]), stored);
        refused(read, example);
    }
}

#[test]
fn keyed_hashes() {
    for example in list(&vectors(), "keyedHashes") {
        let key = master(&example["master"]);
        let hash = keyed_hash(&key, &bytes(&example["sha256"]).try_into().unwrap());
        assert_eq!(hash, text(&example["hash"]));
        assert_eq!(keyed_hash_key_id(&hash).unwrap(), key.id());
    }
}

#[test]
fn recovery_keys() {
    let v = vectors();
    for example in list(&v, "recoveryKeys") {
        let (key, written) = (master(&example["master"]), text(&example["written"]));
        assert_eq!(MasterKey::from_recovery_key(written).unwrap(), key);
        // The others are as a person may type them.
        if written.split('-').count() == 14 {
            assert_eq!(*key.recovery_key(), written);
        }
    }
    for written in list(&v, "refusedRecoveryKeys") {
        let error = MasterKey::from_recovery_key(text(written)).unwrap_err();
        assert_eq!(error.name(), "InvalidRecoveryKey");
    }
}
