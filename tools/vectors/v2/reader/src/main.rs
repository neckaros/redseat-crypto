//! A reader of docs/FORMAT_V2.md, written from the document alone, run on tests/vectors/v2.json.
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

type R<T> = Result<T, &'static str>;
type Key = [u8; 32];
const MAGIC: &[u8] = b"\x89RSE2\r\n\x1a";
const RING: &[u8] = b"\x89RSK2\r\n\x1a";

fn hkdf<const N: usize>(key: &[u8], salt: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    Hkdf::<Sha256>::new(Some(salt), key).expand(info, &mut out).unwrap();
    out
}
fn sub(master: &Key, name: &str) -> Key {
    hkdf(master, b"", format!("redseat/v2/{name}").as_bytes())
}
fn key_id(master: &Key) -> [u8; 8] {
    hkdf(master, b"", b"redseat/v2/key-id")
}
fn open(key: &Key, nonce: &[u8], aad: &[u8], msg: &[u8]) -> R<Vec<u8>> {
    Aes256Gcm::new(key.into()).decrypt(nonce.into(), Payload { msg, aad }).map_err(|_| "Damaged")
}
fn be(b: &[u8]) -> usize {
    b.iter().fold(0, |n, b| n << 8 | *b as usize)
}
fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn fields(mut b: &[u8], repeat: bool) -> R<Vec<(usize, &[u8])>> {
    let mut out: Vec<(usize, &[u8])> = vec![];
    while !b.is_empty() {
        if b.len() < 4 {
            return Err("InvalidFormat");
        }
        let (t, n) = (be(&b[..2]), be(&b[2..4]));
        if b.len() < 4 + n {
            return Err("InvalidFormat");
        }
        if let Some((last, _)) = out.last() {
            if t < *last || (t == *last && !repeat) {
                return Err("InvalidFormat");
            }
        }
        out.push((t, &b[4..4 + n]));
        b = &b[4 + n..];
    }
    Ok(out)
}

fn open_slot(slot: &[u8], pass: &str, slot_use: &str) -> R<Key> {
    if slot.len() != 106 {
        return Err("InvalidFormat");
    }
    if slot[0] != 1 {
        return Err("Unsupported");
    }
    let (m, t, p) = (be(&slot[1..5]), be(&slot[5..9]), slot[9] as usize);
    if !(19456..=1048576).contains(&m) || !(1..=16).contains(&t) || !(1..=4).contains(&p)
        || !(38912..=4194304).contains(&(m * t))
    {
        return Err("KdfLimits");
    }
    let pass: String = pass.nfkc().collect();
    if pass.is_empty() || pass.len() > 1024 {
        return Err("InvalidFormat");
    }
    let params = argon2::Params::new(m as u32, t as u32, p as u32, Some(32)).unwrap();
    let mut secret = [0; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), &slot[10..26], &mut secret)
        .unwrap();
    if hkdf::<32>(&secret, b"", format!("redseat/v2/password/commit\0{slot_use}").as_bytes()) != slot[26..58] {
        return Err("WrongPassphrase");
    }
    let wrap = hkdf::<32>(&secret, b"", format!("redseat/v2/password/wrap\0{slot_use}").as_bytes());
    let master = open(&wrap, &[0; 12], &[b"redseat/v2/password\0", &slot[..26]].concat(), &slot[58..])?;
    Ok(master.try_into().unwrap())
}

/// Gives the plaintext, the object key and the header length.
fn open_object(b: &[u8], keys: &[Key], pass: Option<&str>, kind: u8, subject: &str) -> R<(Vec<u8>, Key, usize)> {
    if b.len() < 8 || &b[..8] != MAGIC {
        return Err("NotEncryptedV2");
    }
    if b.len() < 56 {
        return Err("Truncated");
    }
    if b[8] != 2 || b[9] != 1 || !(1..=3).contains(&b[11]) {
        return Err("Unsupported");
    }
    let h = be(&b[12..16]);
    if !(12..=20).contains(&b[10]) || !(56..=65536).contains(&h) {
        return Err("InvalidFormat");
    }
    if b.len() < h {
        return Err("Truncated");
    }
    let (mut found, mut slot) = (None, None);
    for (t, v) in fields(&b[56..h], false)? {
        match t {
            0x8001 => found = Some(std::str::from_utf8(v).map_err(|_| "InvalidFormat")?),
            0x8002 => slot = Some(v),
            0x8000.. => return Err("Unsupported"),
            _ => {}
        }
    }
    let found = found.filter(|f| !f.is_empty() && f.len() <= 1024).ok_or("InvalidFormat")?;
    if slot.is_some() != (b[11] == 3) || slot.is_some_and(|s| s.len() != 106) {
        return Err("InvalidFormat");
    }
    if b[11] != kind || found != subject {
        return Err("WrongObject");
    }
    let master = match (slot, pass) {
        (Some(slot), pass) => open_slot(slot, pass.unwrap(), "backup")?,
        _ => *keys.iter().find(|k| key_id(k) == b[16..24]).ok_or("WrongKey")?,
    };
    if key_id(&master) != b[16..24] {
        return Err("WrongKey");
    }
    let info = [&b"redseat/v2/object\0"[..], &sha(&b[..h])].concat();
    let key: Key = hkdf(&sub(&master, "content"), &b[24..56], &info);
    let (c, body) = ((1usize << b[10]) + 16, &b[h..]);
    let n = body.len().div_ceil(c);
    if body.len() < 16 || (n > 1 && body.len() - (n - 1) * c < 17) {
        return Err("Truncated");
    }
    let mut plain = vec![];
    for (i, chunk) in body.chunks(c).enumerate() {
        let mut nonce = [0; 12];
        nonce[3..11].copy_from_slice(&(i as u64).to_be_bytes());
        nonce[11] = (i == n - 1).into();
        plain.extend(open(&key, &nonce, b"", chunk)?);
    }
    assert_eq!(plain.len(), body.len() - 16 * n);
    if kind == 3 {
        split_backup(&plain)?;
    }
    Ok((plain, key, h))
}

fn split_backup(plain: &[u8]) -> R<(&[u8], &[u8])> {
    let (n, rest) = plain.split_first_chunk::<4>().ok_or("InvalidFormat")?;
    let n = be(n);
    if n > 16 << 20 || n > rest.len() {
        return Err("InvalidFormat");
    }
    Ok(rest.split_at(n))
}

fn plain_size(stored: u64, log2: u64) -> R<u64> {
    let c = (1 << log2) + 16;
    let n = stored.div_ceil(c);
    if n > 1 << 32 {
        return Err("InvalidFormat");
    }
    if stored < 16 || (n > 1 && stored - (n - 1) * c < 17) {
        return Err("Truncated");
    }
    Ok(stored - 16 * n)
}

struct Ring {
    master: Key,
    library: String,
    revision: u64,
    older: Vec<Key>,
    v1: Option<Vec<u8>>,
}
fn open_ring(b: &[u8], pass: &str, recovery: Option<&str>) -> R<Ring> {
    if b.len() < 8 || &b[..8] != RING {
        return Err("NotEncryptedV2");
    }
    if b.len() < 64 || b.len() > 1 << 20 {
        return Err("InvalidFormat");
    }
    if b[8] != 2 || b[9] != 1 {
        return Err("Unsupported");
    }
    if b[10..12] != [0, 0] || be(&b[12..16]) != b.len() || be(&b[24..32]) == 0 {
        return Err("InvalidFormat");
    }
    let (start, mac) = b.split_at(b.len() - 32);
    let entries = fields(&start[32..], true)?;
    if entries.iter().any(|(t, _)| *t >= 0x8000 && !(0x8001..=0x8003).contains(t)) {
        return Err("Unsupported");
    }
    let all = |t: usize| entries.iter().filter(move |e| e.0 == t).map(|e| e.1).collect::<Vec<_>>();
    let ([library], [slot], older, v1) = (&all(1)[..], &all(0x8001)[..], all(0x8002), all(0x8003)) else {
        return Err("InvalidFormat");
    };
    let library = std::str::from_utf8(library).map_err(|_| "InvalidFormat")?;
    let mut ids: Vec<&[u8]> = older.iter().filter(|v| v.len() == 68).map(|v| &v[..8]).collect();
    if ids.len() != older.len() || ids.contains(&&b[16..24]) {
        return Err("InvalidFormat");
    }
    ids.sort();
    ids.dedup();
    if ids.len() != older.len() || older.len() > 256 || v1.len() > 1 || v1.iter().any(|v| v.len() != 92)
        || slot.len() != 106 || !(1..=1024).contains(&library.len())
    {
        return Err("InvalidFormat");
    }
    let master = match recovery {
        Some(key) => read_recovery(key)?,
        None => open_slot(slot, pass, &format!("keyring/{library}"))?,
    };
    if key_id(&master) != b[16..24] {
        return Err("WrongKey");
    }
    let mut check = <Hmac<Sha256> as Mac>::new_from_slice(&sub(&master, "keyring")).unwrap();
    check.update(start);
    check.verify_slice(mac).map_err(|_| "Damaged")?;
    let old = sub(&master, "old-keys");
    let older = older.iter().map(|v| {
        let aad = [&b"redseat/v2/old-keys\0\x80\x02"[..], &v[..8]].concat();
        let key: Key = open(&old, &v[8..20], &aad, &v[20..])?.try_into().unwrap();
        if key_id(&key) == v[..8] { Ok(key) } else { Err("Damaged") }
    });
    let v1 = match v1.first() {
        Some(v) => Some(open(&old, &v[..12], b"redseat/v2/old-keys\0\x80\x03", &v[12..])?),
        None => None,
    };
    Ok(Ring {
        older: older.collect::<R<_>>()?,
        library: library.into(),
        revision: be(&b[24..32]) as u64,
        master,
        v1,
    })
}

struct Memory {
    key_id: [u8; 8],
    revision: u64,
    v1_dropped: bool,
}
fn follows(ring: &Ring, known: &Memory) -> R<()> {
    let same = key_id(&ring.master) == known.key_id || ring.older.iter().any(|k| key_id(k) == known.key_id);
    if ring.revision < known.revision || !same || (known.v1_dropped && ring.v1.is_some()) {
        return Err("Rollback");
    }
    Ok(())
}

fn open_text(keys: &[Key], name: &str, context: &str, text: &str) -> R<String> {
    let b = URL_SAFE_NO_PAD.decode(text.strip_prefix("v2.").ok_or("NotEncryptedV2")?).map_err(|_| "InvalidFormat")?;
    if b.len() < 36 {
        return Err("InvalidFormat");
    }
    let master = keys.iter().find(|k| key_id(k) == b[..8]).ok_or("WrongKey")?;
    let aad = format!("redseat/v2/{name}\0{context}");
    String::from_utf8(open(&sub(master, name), &b[8..20], aad.as_bytes(), &b[20..])?).map_err(|_| "InvalidFormat")
}

fn read_recovery(text: &str) -> R<Key> {
    let bad = "InvalidRecoveryKey";
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    let mut count = 0;
    for c in text.chars().filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n' | '-')) {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".find(c).ok_or(bad)? as u32;
        (acc, bits, count) = ((acc << 5 | v) & 0xffff, bits + 5, count + 1);
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if count != 56 || out[0] != 2 || sha(&[b"redseat/v2/recovery\0", &out[..33]].concat())[..2] != out[33..] {
        return Err(bad);
    }
    Ok(out[1..33].try_into().unwrap())
}

fn edit(b: &[u8], v: &Value, h: usize) -> Vec<u8> {
    let mut b = b.to_vec();
    for s in v["set"].as_array().into_iter().flatten() {
        let (at, new) = (s[0].as_u64().unwrap() as usize, hex::decode(s[1].as_str().unwrap()).unwrap());
        b[at..at + new.len()].copy_from_slice(&new);
    }
    if let Some(n) = v["cut"].as_u64() {
        b.truncate(n as usize);
    }
    if let Some(s) = v["add"].as_str() {
        b.extend(hex::decode(s).unwrap());
    }
    if v["swapChunks"].is_array() {
        let (x, y) = b[h..].split_at_mut(4112);
        x.swap_with_slice(y);
    }
    b
}

pub fn main() {
    let v: Value = serde_json::from_slice(&std::fs::read(std::env::args().nth(1).unwrap()).unwrap()).unwrap();
    let s = |v: &Value| v.as_str().unwrap().to_owned();
    let hx = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
    let key = |v: &Value| -> Key { hx(v).try_into().unwrap() };
    let list = |n: &str| v[n].as_array().unwrap().clone();
    let keys: Vec<Key> = list("keys").iter().map(|k| key(&k["master"])).collect();
    let mut n = 0;
    for k in list("keys") {
        let m = key(&k["master"]);
        assert_eq!(hex::encode(key_id(&m)), k["keyId"]);
        for name in ["content", "text", "record", "dedup", "search", "keyring", "old-keys"] {
            assert_eq!(hex::encode(sub(&m, name)), k[name]);
            n += 1;
        }
    }
    for p in list("passwordSlots") {
        assert_eq!(open_slot(&hx(&p["slot"]), &s(&p["passphrase"]), &s(&p["use"])), Ok(key(&p["master"])));
        if p["nfkc"].is_string() {
            assert_eq!(s(&p["passphrase"]).nfkc().collect::<String>().as_bytes(), hx(&p["nfkc"]));
        }
        n += 1;
    }
    let objects = list("objects");
    for o in &objects {
        let size = o["plainSize"].as_u64().unwrap() as usize;
        let plain = match o["plain"].as_str() {
            Some(p) => hex::decode(p).unwrap(),
            None => (0..size).map(|i| (i * 31 + (i >> 8) + 7) as u8).collect(),
        };
        assert_eq!(hex::encode(sha(&plain)), o["plainSha256"]);
        let (kind, subject) = (o["kind"].as_u64().unwrap() as u8, s(&o["subject"]));
        if let Some(stored) = o["stored"].as_str() {
            let b = hex::decode(stored).unwrap();
            let (got, k, h) = open_object(&b, &keys, o["passphrase"].as_str(), kind, &subject).unwrap();
            assert!(got == plain && hex::encode(k) == o["objectKey"] && h as u64 == o["headerLength"], "{}", o["name"]);
            assert_eq!(hex::encode(sha(&b)), o["storedSha256"]);
            if kind == 3 {
                let (infos, file) = split_backup(&got).unwrap();
                assert!(infos == s(&o["infos"]).as_bytes() && file == hx(&o["file"]));
            }
        } else {
            // Written again, as only the header is kept.
            let mut b = hx(&o["storedHeader"]);
            let info = [&b"redseat/v2/object\0"[..], &sha(&b)].concat();
            let k: Key = hkdf(&sub(&key(&o["master"]), "content"), &b[24..56], &info);
            let count = plain.chunks(65536).count();
            for (i, chunk) in plain.chunks(65536).enumerate() {
                let mut nonce = [0; 12];
                nonce[3..11].copy_from_slice(&(i as u64).to_be_bytes());
                nonce[11] = (i + 1 == count).into();
                b.extend(Aes256Gcm::new(&k.into()).encrypt(&nonce.into(), chunk).unwrap());
            }
            assert_eq!(hex::encode(sha(&b)), o["storedSha256"], "{}", o["name"]);
            assert_eq!(b.len() as u64, o["storedSize"].as_u64().unwrap());
            assert!(open_object(&b, &keys, None, kind, &subject).unwrap().0 == plain);
        }
        n += 1;
    }
    for r in list("keyrings") {
        let bytes = hx(&r["keyring"]);
        let recovery = s(&list("recoveryKeys")[0]["written"]);
        assert!(open_ring(&bytes, "", Some(&recovery)).unwrap().master == key(&r["master"]));
        let ring = open_ring(&bytes, &s(&r["passphrase"]), None).unwrap();
        assert!(ring.master == key(&r["master"]) && r["library"] == ring.library && r["revision"] == ring.revision);
        assert_eq!(ring.older, r["older"].as_array().unwrap().iter().map(key).collect::<Vec<_>>());
        let v1 = r["v1File"].as_str().map(|f| hex::decode(f.to_owned() + r["v1Text"].as_str().unwrap()).unwrap());
        assert_eq!(ring.v1, v1);
        n += 1;
    }
    for t in list("texts") {
        assert_eq!(open_text(&keys, "text", &s(&t["type"]), &s(&t["encrypted"])), Ok(s(&t["text"])));
        n += 1;
    }
    for t in list("records") {
        let context = format!("media/{}", s(&t["media"]));
        assert_eq!(open_text(&keys, "record", &context, &s(&t["encrypted"])), Ok(s(&t["json"])));
        n += 1;
    }
    for h in list("keyedHashes") {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&sub(&key(&h["master"]), "dedup")).unwrap();
        mac.update(&hx(&h["sha256"]));
        let all = [&key_id(&key(&h["master"]))[..], &mac.finalize().into_bytes()].concat();
        assert_eq!(format!("h2.{}", URL_SAFE_NO_PAD.encode(all)), h["hash"]);
        n += 1;
    }
    for r in list("recoveryKeys") {
        assert_eq!(read_recovery(&s(&r["written"])), Ok(key(&r["master"])));
        assert_eq!(read_recovery(&s(&r["written"]).to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l").replace('\n', "")), Ok(key(&r["master"])));
        n += 1;
    }
    println!("{n} read as written");
    let (mut refused, mut wrong) = (0, 0);
    let mut expect = |name: String, got: Result<(), &'static str>, want: String| {
        refused += 1;
        if !got.is_err_and(|e| want.split(" or ").any(|w| w == e)) {
            wrong += 1;
            println!("MISMATCH {name}: {got:?}, expected {want}");
        }
    };
    for r in list("refusedObjects") {
        let o = objects.iter().find(|o| o["name"] == r["on"]).unwrap();
        let b = edit(&hx(&o["stored"]), &r, o["headerLength"].as_u64().unwrap() as usize);
        let got = open_object(&b, &keys, None, o["kind"].as_u64().unwrap() as u8, &s(&o["subject"])).map(|_| ());
        expect(s(&r["name"]), got, s(&r["error"]));
    }
    for r in list("refusedKeyrings") {
        let all = list("keyrings");
        let o = all.iter().find(|o| o["name"] == r["on"]).unwrap();
        let pass = r["passphrase"].as_str().unwrap_or(o["passphrase"].as_str().unwrap());
        expect(s(&r["name"]), open_ring(&edit(&hx(&o["keyring"]), &r, 0), pass, r["recovery"].as_str()).map(|_| ()), s(&r["error"]));
    }
    for r in list("sizes") {
        let got = plain_size(r["stored"].as_u64().unwrap(), r["chunkLog2"].as_u64().unwrap());
        match r["plain"].as_u64() {
            Some(plain) => assert_eq!(got, Ok(plain)),
            None => expect(format!("size {}", r["stored"]), got.map(|_| ()), s(&r["error"])),
        }
    }
    for r in list("refusedSignedKeyrings") {
        let bytes = hx(&r["keyring"]);
        expect(s(&r["name"]), open_ring(&bytes, &s(&r["passphrase"]), None).map(|_| ()), s(&r["error"]));
        if let Some(key) = r["recovery"].as_str() {
            expect(s(&r["name"]) + " (recovery)", open_ring(&bytes, "", Some(key)).map(|_| ()), s(&r["error"]));
        }
    }
    for r in list("refusedMadeObjects") {
        let got = open_object(&hx(&r["stored"]), &keys, r["passphrase"].as_str(), r["kind"].as_u64().unwrap() as u8, &s(&r["subject"]));
        expect(s(&r["name"]), got.map(|_| ()), s(&r["error"]));
    }
    for r in list("refusedRecords") {
        let got = open_text(&keys, "record", &format!("media/{}", s(&r["media"])), &s(&r["encrypted"]));
        let got = got.and_then(|t| serde_json::from_str::<serde_json::Map<String, Value>>(&t).map_err(|_| "InvalidFormat"));
        expect(s(&r["name"]), got.map(|_| ()), s(&r["error"]));
    }
    let rings = list("keyrings");
    for r in list("rollbacks") {
        let ring = rings.iter().find(|k| k["name"] == r["keyring"]).unwrap();
        let ring = open_ring(&hx(&ring["keyring"]), &s(&ring["passphrase"]), None).unwrap();
        let m = &r["remembers"];
        let known = Memory { key_id: hx(&m["keyId"]).try_into().unwrap(), revision: m["revision"].as_u64().unwrap(), v1_dropped: m["v1Dropped"] == true };
        let got = follows(&ring, &known);
        if r["accepted"] == true {
            assert_eq!(got, Ok(()), "{}", r["name"]);
        } else {
            expect(s(&r["name"]), got, "Rollback".into());
        }
    }
    for r in list("refusedTexts") {
        expect(s(&r["name"]), open_text(&keys, "text", &s(&r["type"]), &s(&r["encrypted"])).map(|_| ()), s(&r["error"]));
    }
    for r in list("refusedRecoveryKeys") {
        expect(s(&r), read_recovery(&s(&r)).map(|_| ()), "InvalidRecoveryKey".into());
    }
    println!("{refused} refused, {wrong} with another error than written");
}
