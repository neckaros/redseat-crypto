//! Known-answer tests against vectors produced by the real implementations:
//! `vectors/server.json` from a verbatim copy of the server's
//! `src/tools/encryption.rs`, `vectors/ts.json` from the unmodified TS client
//! (`@redseat/api` `encryption.ts`). See `tools/vectors/README.md`.

mod common;

use std::io::{Read, Write};

use common::*;
use redseat_crypto::ctr::{apply_keystream_at, ctr_decrypt_bytes, ctr_encrypt_bytes};
use redseat_crypto::text::{base64url_decode, decrypt_filename, encrypt_filename};
use redseat_crypto::*;

// ============================================================ server vectors

#[test]
fn server_derive_key() {
    let v = server();
    for case in list(&v["derive_key"]) {
        let password = case["password"].as_str().unwrap();
        assert_eq!(
            derive_key(password).to_vec(),
            unhex(&case["key"]),
            "password {password:?}"
        );
        let owned: String = password.into(); // the server passes a String
        assert_eq!(derive_key(owned), derive_key_for(password, KeyKind::File));
    }
}

#[test]
fn server_sizes() {
    let v = server();
    for case in list(&v["ceil_to_multiple_of_16"]) {
        let input = case["input"].as_u64().unwrap();
        let output = case["output"].as_u64().unwrap();
        assert_eq!(
            ceil_to_multiple_of_16(input as usize) as u64,
            output,
            "ceil {input}"
        );
        assert_eq!(cbc_encrypted_size(input), output, "cbc size {input}");
    }
    for case in list(&v["estimated_encrypted_size"]) {
        let (file, thumb, infos) = (
            case["file"].as_u64().unwrap(),
            case["thumb"].as_u64().unwrap(),
            case["infos"].as_u64().unwrap(),
        );
        assert_eq!(
            estimated_encrypted_size(file, thumb, infos),
            case["output"].as_u64().unwrap()
        );
    }
    for case in list(&v["ctr_encrypted_size"]) {
        let input = case["input"].as_u64().unwrap();
        assert_eq!(ctr_encrypted_size(input), case["output"].as_u64().unwrap());
        assert_eq!(ctr_plaintext_size(ctr_encrypted_size(input)), input);
    }
    for case in list(&v["string_to_fixed_bytes"]) {
        let out = string_to_fixed_bytes(
            case["input"].as_str().unwrap(),
            case["size"].as_u64().unwrap() as usize,
        );
        assert_eq!(out, unhex(&case["output"]));
    }
}

struct CbcCase {
    name: String,
    key: Key,
    iv: Iv,
    plain: Vec<u8>,
    chunk: usize,
    file_mime: Option<String>,
    thumb: Option<(Vec<u8>, String)>,
    infos: Option<String>,
    ciphertext: Vec<u8>,
}

fn server_cbc_cases() -> Vec<CbcCase> {
    let v = server();
    list(&v["cbc_file"])
        .iter()
        .map(|c| CbcCase {
            name: c["name"].as_str().unwrap().to_string(),
            key: derive_key(c["password"].as_str().unwrap()),
            iv: arr(&c["iv"]),
            plain: pattern(
                c["plaintext_len"].as_u64().unwrap() as usize,
                c["plaintext_seed"].as_u64().unwrap(),
            ),
            chunk: c["write_chunk"].as_u64().unwrap() as usize,
            file_mime: c["file_mime"].as_str().map(String::from),
            thumb: c["thumb"]
                .as_object()
                .map(|t| (unhex(&t["data"]), t["mime"].as_str().unwrap().to_string())),
            infos: c["infos"].as_str().map(String::from),
            ciphertext: unhex(&c["ciphertext"]),
        })
        .collect()
}

impl CbcCase {
    fn thumb(&self) -> Option<(&[u8], &str)> {
        self.thumb.as_ref().map(|(d, m)| (d.as_slice(), m.as_str()))
    }
}

#[test]
fn server_cbc_file_encrypt() {
    for c in server_cbc_cases() {
        let one_shot = encrypt_file_bytes(
            &c.key,
            &c.iv,
            &c.plain,
            c.file_mime.as_deref(),
            c.thumb(),
            c.infos.as_deref(),
        )
        .unwrap();
        assert_eq!(
            hex::encode(&one_shot),
            hex::encode(&c.ciphertext),
            "{}",
            c.name
        );

        // Same chunking as the server run.
        let mut enc = FileEncryptor::new(
            &c.key,
            &c.iv,
            c.file_mime.as_deref(),
            c.thumb(),
            c.infos.as_deref(),
        )
        .unwrap();
        let mut out = Vec::new();
        for chunk in c.plain.chunks(c.chunk) {
            enc.update_into(chunk, &mut out);
        }
        out.extend(enc.finalize());
        assert_eq!(out, c.ciphertext, "{} chunked", c.name);

        let mut writer = EncryptWriter::new(
            SmallWrites(Vec::new(), 5),
            &c.key,
            &c.iv,
            c.file_mime.as_deref(),
            c.thumb(),
            c.infos.as_deref(),
        )
        .unwrap();
        for chunk in c.plain.chunks(13) {
            writer.write_all(chunk).unwrap();
        }
        assert_eq!(
            writer.finish().unwrap().0,
            c.ciphertext,
            "{} writer",
            c.name
        );

        let mut reader = EncryptReader::new(
            SmallReads(c.plain.as_slice(), 3),
            &c.key,
            &c.iv,
            c.file_mime.as_deref(),
            c.thumb(),
            c.infos.as_deref(),
        )
        .unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, c.ciphertext, "{} reader", c.name);

        let thumb_len = c.thumb.as_ref().map(|t| t.0.len() as u64).unwrap_or(0);
        let infos_len = c.infos.as_ref().map(|i| i.len() as u64).unwrap_or(0);
        assert_eq!(
            estimated_encrypted_size(c.plain.len() as u64, thumb_len, infos_len),
            c.ciphertext.len() as u64,
            "{} size",
            c.name
        );
    }
}

#[test]
fn server_cbc_file_decrypt() {
    for c in server_cbc_cases() {
        let file = decrypt_file_bytes(&c.key, &c.ciphertext).unwrap();
        assert_eq!(file.data, c.plain, "{}", c.name);
        assert_eq!(file.header.iv, c.iv);
        assert_eq!(
            file.header.file_mime,
            c.file_mime.clone().unwrap_or_default()
        );
        let expected_thumb = c
            .thumb
            .as_ref()
            .map(|t| t.0.clone())
            .filter(|t| !t.is_empty());
        assert_eq!(file.thumb, expected_thumb, "{} thumb", c.name);
        assert_eq!(
            file.header.thumb_mime,
            c.thumb.as_ref().map(|t| t.1.clone()).unwrap_or_default()
        );
        assert_eq!(
            file.infos,
            c.infos.clone().filter(|i| !i.is_empty()),
            "{} infos",
            c.name
        );
        assert_eq!(
            decrypt_thumb(&c.key, &c.ciphertext).unwrap(),
            expected_thumb
        );

        for chunk in [1, 7, 16, 17, 1024] {
            let mut dec = FileDecryptor::new(&c.key);
            let mut out = Vec::new();
            for part in c.ciphertext.chunks(chunk) {
                dec.update_into(part, &mut out).unwrap();
            }
            out.extend(dec.finalize().unwrap());
            assert_eq!(out, c.plain, "{} chunk {chunk}", c.name);
        }

        let mut writer = DecryptWriter::new(Vec::new(), &c.key);
        for part in c.ciphertext.chunks(1024) {
            writer.write_all(part).unwrap();
        }
        assert_eq!(writer.finish().unwrap(), c.plain);

        let mut reader = DecryptReader::new(SmallReads(c.ciphertext.as_slice(), 9), &c.key);
        assert_eq!(reader.read_metadata().unwrap().header().unwrap().iv, c.iv);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, c.plain, "{} reader", c.name);

        // Server's `iv: Some(..)` mode: the stream starts after the IV.
        let mut reader = DecryptReader::with_iv(&c.ciphertext[16..], &c.key, &c.iv);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, c.plain);
    }
}

#[test]
fn server_ctr() {
    let v = server();
    for case in list(&v["ctr"]) {
        let key = derive_key(case["password"].as_str().unwrap());
        let len = case["plaintext_len"].as_u64().unwrap() as usize;
        let plain = pattern(len, case["plaintext_seed"].as_u64().unwrap());
        let encrypted = unhex(&case["ciphertext"]);
        let nonce: Nonce = encrypted[..16].try_into().unwrap();
        assert_eq!(encrypted.len() as u64, ctr_encrypted_size(len as u64));

        // Full read.
        assert_eq!(ctr_decrypt_bytes(&key, &encrypted).unwrap(), plain);
        let mut reader = CtrDecryptReader::new(SmallReads(encrypted.as_slice(), 5), &key);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, plain);
        assert_eq!(reader.nonce(), Some(&nonce));

        // Same nonce gives the same bytes.
        assert_eq!(ctr_encrypt_bytes(&key, &nonce, &plain), encrypted);
        let mut writer = CtrEncryptWriter::with_nonce(SmallWrites(Vec::new(), 7), &key, &nonce);
        for chunk in plain.chunks(11) {
            writer.write_all(chunk).unwrap();
        }
        assert_eq!(writer.finish().unwrap().0, encrypted);

        // Reads at an offset, as range requests do.
        for o in list(&case["offsets"]) {
            let offset = o["offset"].as_u64().unwrap();
            let expected = unhex(&o["plaintext_prefix"]);
            let mut reader = CtrDecryptReader::new_at_offset(
                &encrypted[16 + offset as usize..],
                &key,
                &nonce,
                offset,
            )
            .unwrap();
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            assert_eq!(
                &out[..expected.len()],
                expected.as_slice(),
                "offset {offset}"
            );
            assert_eq!(out, &plain[offset as usize..]);

            let mut part = encrypted[16 + offset as usize..].to_vec();
            apply_keystream_at(&key, &nonce, offset, &mut part).unwrap();
            assert_eq!(part, &plain[offset as usize..]);
        }
    }
}

// ============================================================ TS vectors

#[test]
fn ts_derive_key_and_buffers() {
    let v = ts();
    for case in list(&v["keys"]) {
        let password = case["password"].as_str().unwrap();
        let kind = match case["type"].as_str().unwrap() {
            "file" => KeyKind::File,
            _ => KeyKind::Text,
        };
        let key = derive_key_for(password, kind);
        if kind == KeyKind::Text {
            assert_eq!(key, derive_text_key(password));
        }
        let iv: Iv = arr(&case["iv"]);
        for b in list(&case["buffers"]) {
            let plain = unhex(&b["plaintext"]);
            let encrypted = unhex(&b["ciphertext"]);
            assert_eq!(
                encrypt_buffer(&key, &iv, &plain),
                encrypted,
                "{password:?} {kind:?}"
            );
            assert_eq!(decrypt_buffer(&key, &iv, &encrypted).unwrap(), plain);
        }
    }
}

#[test]
fn ts_text() {
    let v = ts();
    for case in list(&v["texts"]) {
        let key = derive_text_key(case["password"].as_str().unwrap());
        let text = case["text"].as_str().unwrap();
        let encrypted = case["encrypted"].as_str().unwrap();
        assert_eq!(decrypt_text(&key, encrypted).unwrap(), text);

        let (iv, data) = encrypted.split_once('.').unwrap();
        let iv: Iv = base64url_decode(iv).unwrap().try_into().unwrap();
        assert_eq!(encrypt_text_with_iv(&key, &iv, text), encrypted);
        assert_eq!(decrypt_text_with_iv(&key, &iv, data).unwrap(), text);
    }
    for case in list(&v["filenames"]) {
        let key = derive_key(case["password"].as_str().unwrap());
        let iv: Iv = arr(&case["iv"]);
        let filename = case["filename"].as_str().unwrap();
        let encrypted = case["encrypted"].as_str().unwrap();
        assert_eq!(encrypt_filename(&key, &iv, filename), encrypted);
        assert_eq!(decrypt_filename(&key, &iv, encrypted).unwrap(), filename);
    }
}

#[test]
fn ts_files() {
    let v = ts();
    for case in list(&v["files"]) {
        let name = case["name"].as_str().unwrap();
        let key = derive_key(case["password"].as_str().unwrap());
        let blob = unhex(&case["blob"]);
        let plain = pattern(
            case["plaintext_len"].as_u64().unwrap() as usize,
            case["plaintext_seed"].as_u64().unwrap(),
        );
        let thumb = unhex(&case["thumb"]);

        let file = decrypt_file_bytes(&key, &blob).unwrap();
        assert_eq!(file.data, plain, "{name}");
        // The TS client always encrypts the thumb, an empty one gives 16 bytes.
        assert_eq!(file.thumb.as_deref(), Some(thumb.as_slice()), "{name}");
        assert_eq!(file.infos, None);
        assert_eq!(file.header.thumb_mime, case["thumb_mime"].as_str().unwrap());
        assert_eq!(file.header.file_mime, case["mime"].as_str().unwrap());
        assert_eq!(
            file.header.thumb_size as u64,
            case["result_thumbsize"].as_u64().unwrap()
        );
        assert_eq!(
            file.header.iv.to_vec(),
            base64url_decode(case["result_ivb64"].as_str().unwrap()).unwrap()
        );
        assert_eq!(
            decrypt_thumb(&key, &blob).unwrap().as_deref(),
            Some(thumb.as_slice())
        );

        // TS filename and file data are plain CBC with the same IV.
        let iv = file.header.iv;
        assert_eq!(
            encrypt_filename(&key, &iv, case["filename"].as_str().unwrap()),
            case["result_filename"].as_str().unwrap()
        );
        let data_offset = file.header.data_offset() as usize;
        assert_eq!(
            &blob[data_offset..],
            encrypt_buffer(&key, &iv, &plain).as_slice(),
            "{name} data"
        );

        for chunk in [1, 16, 100] {
            let mut reader = DecryptReader::new(SmallReads(blob.as_slice(), chunk), &key);
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            assert_eq!(out, plain, "{name} chunk {chunk}");
        }
    }
    // The TS reader decrypted every server vector when the vectors were made.
    for case in list(&v["ts_reads_server"]) {
        assert!(case["file_ok"].as_bool().unwrap() && case["thumb_ok"].as_bool().unwrap());
    }
}
