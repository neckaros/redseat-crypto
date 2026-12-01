#![allow(dead_code, unused_imports, unused_variables, unused_mut, non_upper_case_globals)]
//! Generates known-answer vectors from a verbatim copy of the server's
//! src/tools/encryption.rs (only the extism/x509 imports and the test module removed).

mod encryption;
mod error;

use encryption::*;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| ((i * 7 + seed as usize * 13 + 3) % 256) as u8).collect()
}

async fn cbc_encrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    data: &[u8],
    chunk: usize,
    file_mime: Option<String>,
    thumb: Option<(Vec<u8>, String)>,
    infos: Option<String>,
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    {
        let cursor = std::io::Cursor::new(&mut out);
        let mut stream = AesTokioEncryptStream::new(
            cursor,
            key,
            iv,
            file_mime,
            thumb.as_ref().map(|(t, m)| (t.as_slice(), m.clone())),
            infos,
        )
        .unwrap();
        for c in data.chunks(chunk) {
            stream.write_encrypted(c).await.unwrap();
        }
        stream.finalize().await.unwrap();
    }
    out
}

/// Runs the server decrypt stream; None when it errors or panics.
async fn cbc_decrypt(key: [u8; 32], data: Vec<u8>, chunk: usize) -> Option<Vec<u8>> {
    tokio::spawn(async move {
        let mut out: Vec<u8> = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut out);
            let mut stream = AesTokioDecryptStream::new(cursor, &key, None).ok()?;
            for c in data.chunks(chunk) {
                stream.write_decrypted(c).await.ok()?;
            }
            stream.finalize().await.ok()?;
        }
        Some(out)
    })
    .await
    .ok()
    .flatten()
}

#[tokio::main]
async fn main() {
    // ---- key derivation (file salt, server derive_key)
    let passwords = [
        "",
        "test",
        "password",
        "test-password-123",
        "redseat-vectors",
        "unicode é世界🌍",
        "a much longer passphrase that goes past the sixty-four byte HMAC block size of SHA-1!!",
    ];
    let keys: Vec<Value> = passwords
        .iter()
        .map(|p| json!({"password": p, "key": hex::encode(derive_key(p.to_string()))}))
        .collect();

    // ---- sizes
    let ceil_inputs = [0usize, 1, 15, 16, 17, 31, 32, 33, 1000, 1024, 65535];
    let ceil: Vec<Value> = ceil_inputs
        .iter()
        .map(|v| json!({"input": v, "output": ceil_to_multiple_of_16(*v)}))
        .collect();
    let est_inputs: [(u64, u64, u64); 9] = [
        (0, 0, 0),
        (1, 0, 0),
        (16, 0, 0),
        (17, 12, 0),
        (1000, 0, 250),
        (1000, 4096, 255),
        (5_000_000_000, 30_000, 1),
        (15, 15, 15),
        (0, 16, 16),
    ];
    let estimated: Vec<Value> = est_inputs
        .iter()
        .map(|(f, t, i)| {
            json!({"file": f, "thumb": t, "infos": i, "output": estimated_encrypted_size(*f, *t, *i)})
        })
        .collect();
    let ctr_sizes: Vec<Value> = [0u64, 1, 16, 1_000_000]
        .iter()
        .map(|s| json!({"input": s, "output": ctr_encrypted_size(*s)}))
        .collect();
    let fixed: Vec<Value> = [("", 32usize), ("image/jpeg", 32), ("video/x-matroska", 256), ("0123456789012345678901234567890123456789", 32)]
        .iter()
        .map(|(s, n)| json!({"input": s, "size": n, "output": hex::encode(string_to_fixed_bytes(s, *n))}))
        .collect();

    // ---- CBC file stream (AesTokioEncryptStream)
    let key = derive_key("redseat-vectors".to_string());
    let iv: [u8; 16] = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap().try_into().unwrap();
    let iv2: [u8; 16] = hex::decode("f0e1d2c3b4a5968778695a4b3c2d1e0f").unwrap().try_into().unwrap();
    struct Case {
        name: &'static str,
        len: usize,
        chunk: usize,
        iv: [u8; 16],
        file_mime: Option<&'static str>,
        thumb: Option<(usize, &'static str)>,
        infos: Option<&'static str>,
    }
    let cases = [
        Case { name: "1 byte, no metadata", len: 1, chunk: 1024, iv, file_mime: None, thumb: None, infos: None },
        Case { name: "15 bytes", len: 15, chunk: 1024, iv, file_mime: Some("text/plain"), thumb: None, infos: None },
        Case { name: "16 bytes (full padding block)", len: 16, chunk: 1024, iv, file_mime: Some("application/octet-stream"), thumb: None, infos: None },
        Case { name: "17 bytes, 1-byte chunks", len: 17, chunk: 1, iv, file_mime: Some("image/png"), thumb: None, infos: None },
        Case { name: "100 bytes with thumb", len: 100, chunk: 7, iv, file_mime: Some("image/jpeg"), thumb: Some((12, "image/jpeg")), infos: None },
        Case { name: "1000 bytes with thumb and infos", len: 1000, chunk: 1024, iv: iv2, file_mime: Some("video/mp4"), thumb: Some((300, "image/webp")), infos: Some("{\"name\":\"film.mp4\",\"size\":1000}") },
        Case { name: "4097 bytes, infos only, 16-byte chunks", len: 4097, chunk: 16, iv: iv2, file_mime: Some("video/x-matroska"), thumb: None, infos: Some("{\"k\":\"0123456789abcdef\"}") },
        Case { name: "4096 bytes, thumb 32 bytes, 1000-byte chunks", len: 4096, chunk: 1000, iv, file_mime: Some("image/heic"), thumb: Some((32, "image/avif")), infos: Some("") },
    ];
    let mut cbc = Vec::new();
    for c in &cases {
        let plain = pattern(c.len, 1);
        let thumb = c.thumb.map(|(n, m)| (pattern(n, 2), m.to_string()));
        let out = cbc_encrypt(
            &key,
            &c.iv,
            &plain,
            c.chunk,
            c.file_mime.map(String::from),
            thumb.clone(),
            c.infos.map(String::from),
        )
        .await;
        // Server decrypt stream, as backups.rs drives it (1024-byte reads).
        let back = cbc_decrypt(key, out.clone(), 1024).await;
        let server_decrypt_1024 = match back {
            Some(b) => { assert_eq!(b, plain, "server roundtrip {}", c.name); "ok" }
            None => "error or panic",
        };
        cbc.push(json!({
            "name": c.name,
            "password": "redseat-vectors",
            "iv": hex::encode(c.iv),
            "plaintext_len": c.len,
            "plaintext_seed": 1,
            "write_chunk": c.chunk,
            "file_mime": c.file_mime,
            "thumb": thumb.as_ref().map(|(t, m)| json!({"data": hex::encode(t), "mime": m})),
            "infos": c.infos,
            "ciphertext": hex::encode(&out),
            "server_decrypt_1024_chunks": server_decrypt_1024,
            "server_estimated_size": estimated_encrypted_size(c.len as u64, thumb.as_ref().map(|t| t.0.len() as u64).unwrap_or(0), c.infos.map(|i| i.len() as u64).unwrap_or(0)),
        }));
    }

    // ---- CTR (CtrEncryptWriter writes a random nonce, the vector keeps it)
    let ctr_key = derive_key("test-ctr-password".to_string());
    let mut ctr = Vec::new();
    for (len, chunk) in [(1usize, 1usize), (55, 55), (1024, 100), (5000, 4096)] {
        let plain = pattern(len, 3);
        let mut out: Vec<u8> = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut out);
            let mut w = CtrEncryptWriter::new(cursor, &ctr_key).unwrap();
            for c in plain.chunks(chunk) {
                w.write_all(c).await.unwrap();
            }
            w.shutdown().await.unwrap();
        }
        // full read
        let mut r = CtrDecryptReader::new(std::io::Cursor::new(out.clone()), &ctr_key);
        let mut back = Vec::new();
        r.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, plain);
        // offset reads
        let nonce: [u8; 16] = out[..16].try_into().unwrap();
        let mut offsets = Vec::new();
        for off in [0u64, 1, 15, 16, 17, 100, 1000, 4095, 4999] {
            if off as usize >= len {
                continue;
            }
            let slice = out[16 + off as usize..].to_vec();
            let mut r = CtrDecryptReader::new_at_offset(std::io::Cursor::new(slice), &ctr_key, &nonce, off);
            let mut part = Vec::new();
            r.read_to_end(&mut part).await.unwrap();
            assert_eq!(part, &plain[off as usize..]);
            let take = part.len().min(64);
            offsets.push(json!({"offset": off, "plaintext_prefix": hex::encode(&part[..take])}));
        }
        ctr.push(json!({
            "password": "test-ctr-password",
            "plaintext_len": len,
            "plaintext_seed": 3,
            "ciphertext": hex::encode(&out),
            "offsets": offsets,
        }));
    }

    let doc = json!({
        "source": "verbatim copy of redseat_rust/src/tools/encryption.rs (master a2e630d), run through scratch crate server-vectors",
        "pattern": "byte i = (i * 7 + seed * 13 + 3) % 256",
        "derive_key": keys,
        "ceil_to_multiple_of_16": ceil,
        "estimated_encrypted_size": estimated,
        "ctr_encrypted_size": ctr_sizes,
        "string_to_fixed_bytes": fixed,
        "cbc_file": cbc,
        "ctr": ctr,
    });
    std::fs::write("server_vectors.json", serde_json::to_string_pretty(&doc).unwrap()).unwrap();
}
