#![cfg(feature = "tokio")]

mod common;

use common::*;
use redseat_crypto::tokio::{
    AesTokioDecryptStream, AesTokioEncryptStream, CtrDecryptReader, CtrEncryptWriter, decrypt_file,
    encrypt_file,
};
use redseat_crypto::{Iv, Nonce, decrypt_file_bytes, derive_key};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn server_cbc_vectors_async() {
    let v = server();
    for c in list(&v["cbc_file"]) {
        let name = c["name"].as_str().unwrap();
        let key = derive_key(c["password"].as_str().unwrap());
        let iv: Iv = arr(&c["iv"]);
        let plain = pattern(
            c["plaintext_len"].as_u64().unwrap() as usize,
            c["plaintext_seed"].as_u64().unwrap(),
        );
        let chunk = c["write_chunk"].as_u64().unwrap() as usize;
        let thumb = c["thumb"]
            .as_object()
            .map(|t| (unhex(&t["data"]), t["mime"].as_str().unwrap().to_string()));
        let expected = unhex(&c["ciphertext"]);

        let mut stream = AesTokioEncryptStream::new(
            Vec::new(),
            &key,
            &iv,
            c["file_mime"].as_str().map(String::from),
            thumb.as_ref().map(|(d, m)| (d.as_slice(), m.clone())),
            c["infos"].as_str().map(String::from),
        )
        .unwrap();
        for part in plain.chunks(chunk) {
            assert_eq!(stream.write_encrypted(part).await.unwrap(), part.len());
        }
        assert_eq!(stream.finish().await.unwrap(), expected, "{name}");

        // 1024-byte chunks, as the server's backups drive it (the server's own
        // stream fails on files under about 1 KiB that way).
        for chunk in [1, 1024] {
            let mut stream = AesTokioDecryptStream::new(Vec::new(), &key, None).unwrap();
            for part in expected.chunks(chunk) {
                stream.write_decrypted(part).await.unwrap();
            }
            assert_eq!(stream.header().unwrap().iv, iv);
            assert_eq!(
                stream.finish().await.unwrap(),
                plain,
                "{name} chunk {chunk}"
            );
        }

        let mut stream = AesTokioDecryptStream::new(Vec::new(), &key, Some(&iv)).unwrap();
        stream.write_decrypted(&expected[16..]).await.unwrap();
        assert_eq!(stream.finish().await.unwrap(), plain);
    }
}

#[tokio::test]
async fn encrypt_and_decrypt_files() {
    let dir = std::env::temp_dir().join(format!("redseat-crypto-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("input.bin");
    let encrypted = dir.join("input.enc");
    let output = dir.join("output.bin");
    let plain = Lcg(3).bytes(300_001);
    std::fs::write(&input, &plain).unwrap();

    let key = derive_key("test");
    let iv: Iv = [1; 16];
    encrypt_file(&input, &encrypted, &key, &iv).await.unwrap();
    let bytes = std::fs::read(&encrypted).unwrap();
    assert_eq!(decrypt_file_bytes(&key, &bytes).unwrap().data, plain);
    decrypt_file(&encrypted, &output, &key, None).await.unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), plain);

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn server_ctr_vectors_async() {
    let v = server();
    for case in list(&v["ctr"]) {
        let key = derive_key(case["password"].as_str().unwrap());
        let plain = pattern(
            case["plaintext_len"].as_u64().unwrap() as usize,
            case["plaintext_seed"].as_u64().unwrap(),
        );
        let encrypted = unhex(&case["ciphertext"]);
        let nonce: Nonce = encrypted[..16].try_into().unwrap();

        let mut reader = CtrDecryptReader::new(encrypted.as_slice(), &key);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, plain);

        let mut writer = CtrEncryptWriter::with_nonce(Vec::new(), &key, &nonce);
        writer.write_all(&plain).await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(writer.into_inner(), encrypted);

        for o in list(&case["offsets"]) {
            let offset = o["offset"].as_u64().unwrap();
            let mut reader = CtrDecryptReader::new_at_offset(
                &encrypted[16 + offset as usize..],
                &key,
                &nonce,
                offset,
            )
            .unwrap();
            let mut out = Vec::new();
            reader.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, &plain[offset as usize..], "offset {offset}");
        }
    }
}

#[tokio::test]
async fn ctr_async_through_small_pipe() {
    // A 7-byte duplex makes every write partial or pending.
    let key = derive_key("pipe");
    let plain = Lcg(11).bytes(50_000);
    let (client, server) = tokio::io::duplex(7);
    let mut writer = CtrEncryptWriter::new(client, &key).unwrap();
    let nonce = *writer.nonce();
    let to_write = plain.clone();
    let write = tokio::spawn(async move {
        for part in to_write.chunks(333) {
            writer.write_all(part).await.unwrap();
        }
        writer.shutdown().await.unwrap();
    });
    let mut reader = CtrDecryptReader::new(server, &key);
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await.unwrap();
    write.await.unwrap();
    assert_eq!(reader.nonce(), Some(&nonce));
    assert_eq!(out, plain);
}
