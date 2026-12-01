mod common;

use std::io::{Read, Write};

use common::*;
use redseat_crypto::ctr::{CtrCipher, ctr_decrypt_bytes, ctr_encrypt_bytes};
use redseat_crypto::header::{HEADER_SIZE_WITHOUT_IV, LEGACY_THUMB_SIZE_LIMIT};
use redseat_crypto::*;

const KEY: Key = [7; 32];
const IV: Iv = [9; 16];

#[test]
fn cbc_file_roundtrip_all_adapters() {
    let mut rng = Lcg(42);
    let sizes = [
        0usize, 1, 15, 16, 17, 31, 32, 33, 100, 4095, 4096, 4097, 70_000, 200_001,
    ];
    for (i, &len) in sizes.iter().enumerate() {
        let plain = rng.bytes(len);
        let thumb = rng.bytes(i * 37);
        let infos = format!("{{\"n\":{i}}}");
        let thumb_arg = (!thumb.is_empty()).then_some((thumb.as_slice(), "image/jpeg"));
        let infos_arg = (i % 3 != 0).then_some(infos.as_str());
        let mime = "video/mp4";

        let encrypted =
            encrypt_file_bytes(&KEY, &IV, &plain, Some(mime), thumb_arg, infos_arg).unwrap();
        let thumb_len = thumb_arg.map(|t| t.0.len() as u64).unwrap_or(0);
        let infos_len = infos_arg.map(|s| s.len() as u64).unwrap_or(0);
        assert_eq!(
            encrypted.len() as u64,
            estimated_encrypted_size(len as u64, thumb_len, infos_len),
            "len {len}"
        );

        // Writer with random write sizes, reader with random read sizes.
        let mut writer =
            EncryptWriter::new(Vec::new(), &KEY, &IV, Some(mime), thumb_arg, infos_arg).unwrap();
        let mut rest = plain.as_slice();
        while !rest.is_empty() {
            let n = (rng.below(5000) as usize + 1).min(rest.len());
            writer.write_all(&rest[..n]).unwrap();
            rest = &rest[n..];
        }
        assert_eq!(writer.finish().unwrap(), encrypted);

        let max_read = rng.below(3000) as usize + 1;
        let mut reader = DecryptReader::new(SmallReads(encrypted.as_slice(), max_read), &KEY);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, plain, "len {len}");
        let dec = reader.decryptor();
        assert_eq!(dec.thumb(), thumb_arg.map(|t| t.0));
        assert_eq!(dec.infos(), infos_arg);
        assert_eq!(dec.header().unwrap().file_mime, mime);

        let mut reader = EncryptReader::new(
            SmallReads(plain.as_slice(), max_read),
            &KEY,
            &IV,
            Some(mime),
            thumb_arg,
            infos_arg,
        )
        .unwrap();
        let mut writer = DecryptWriter::new(Vec::new(), &KEY);
        std::io::copy(&mut reader, &mut writer).unwrap();
        assert_eq!(writer.finish().unwrap(), plain);
    }
}

#[test]
fn empty_file_is_header_only() {
    let encrypted = encrypt_file_bytes(&KEY, &IV, &[], Some("text/plain"), None, None).unwrap();
    assert_eq!(encrypted.len(), HEADER_SIZE);
    assert_eq!(encrypted.len() as u64, estimated_encrypted_size(0, 0, 0));
    let file = decrypt_file_bytes(&KEY, &encrypted).unwrap();
    assert!(file.data.is_empty());
    assert_eq!(file.header.file_mime, "text/plain");

    // EncryptWriter with no write still writes the header.
    let writer = EncryptWriter::new(Vec::new(), &KEY, &IV, None, None, None).unwrap();
    assert_eq!(writer.finish().unwrap().len(), HEADER_SIZE);
}

#[test]
fn cbc_file_errors() {
    let plain = b"some file content that spans more than one block";
    let encrypted = encrypt_file_bytes(
        &KEY,
        &IV,
        plain,
        None,
        Some((b"thumb", "image/png")),
        Some("{}"),
    )
    .unwrap();

    // Wrong key: the thumb padding check fails first.
    let wrong = derive_key("wrong");
    assert!(matches!(
        decrypt_file_bytes(&wrong, &encrypted),
        Err(Error::InvalidPadding)
    ));
    // Wrong key on a file without thumb or infos: the data padding check fails.
    let bare = encrypt_file_bytes(&KEY, &IV, plain, None, None, None).unwrap();
    assert!(matches!(
        decrypt_file_bytes(&wrong, &bare),
        Err(Error::InvalidPadding)
    ));

    // Truncations.
    assert!(matches!(
        decrypt_file_bytes(&KEY, &encrypted[..100]),
        Err(Error::UnexpectedEof(_))
    ));
    assert!(matches!(
        decrypt_file_bytes(&KEY, &encrypted[..HEADER_SIZE + 4]),
        Err(Error::UnexpectedEof(_))
    ));
    assert!(matches!(
        decrypt_file_bytes(&KEY, &encrypted[..encrypted.len() - 3]),
        Err(Error::InvalidCiphertextLength(_))
    ));
    let mut reader = DecryptReader::new(&encrypted[..encrypted.len() - 3], &KEY);
    assert!(reader.read_to_end(&mut Vec::new()).is_err());

    assert!(matches!(
        decrypt_buffer(&KEY, &IV, &[0; 15]),
        Err(Error::InvalidCiphertextLength(15))
    ));
    assert!(matches!(
        decrypt_buffer(&KEY, &IV, &[]),
        Err(Error::InvalidCiphertextLength(0))
    ));
}

#[test]
fn header_encode_decode() {
    let header = FileHeader {
        iv: IV,
        thumb_size: 304,
        infos_size: 48,
        thumb_mime: "image/jpeg".into(),
        file_mime: "video/x-matroska".into(),
    };
    let bytes = header.encode();
    assert_eq!(bytes.len(), HEADER_SIZE);
    assert_eq!(&bytes[16..20], &304u32.to_be_bytes());
    assert_eq!(FileHeader::decode(&bytes).unwrap(), header);
    assert_eq!(
        FileHeader::decode_without_iv(IV, &bytes[16..]).unwrap(),
        header
    );
    assert_eq!(header.thumb_range(), 312..616);
    assert_eq!(header.infos_range(), 616..664);
    assert_eq!(header.data_offset(), 664);
    assert!(matches!(
        FileHeader::decode(&bytes[..HEADER_SIZE - 1]),
        Err(Error::UnexpectedEof(_))
    ));
    assert_eq!(HEADER_SIZE_WITHOUT_IV, 296);

    // TS pads mimes with NULs; old TS clients wrote the thumb size little-endian.
    let mut ts = bytes.clone();
    ts[16..20].copy_from_slice(&304u32.to_le_bytes());
    ts[24..56].fill(0);
    ts[24..34].copy_from_slice(b"image/jpeg");
    let decoded = FileHeader::decode(&ts).unwrap();
    assert_eq!(decoded.thumb_size, 304);
    assert_eq!(decoded.thumb_mime, "image/jpeg");
    assert!(u32::from_be_bytes(304u32.to_le_bytes()) > LEGACY_THUMB_SIZE_LIMIT);
}

#[test]
fn text_roundtrip_and_errors() {
    let key = derive_text_key("pw");
    for text in ["", "x", "exactly sixteen!", "Ünïcødé 🌍 / folder"] {
        let encrypted = encrypt_text(&key, text).unwrap();
        assert!(
            encrypted
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        );
        assert_eq!(decrypt_text(&key, &encrypted).unwrap(), text);
    }
    assert_ne!(
        encrypt_text(&key, "same").unwrap(),
        encrypt_text(&key, "same").unwrap()
    );
    assert!(matches!(
        decrypt_text(&key, "nodot"),
        Err(Error::InvalidTextFormat)
    ));
    assert!(matches!(
        decrypt_text(&key, "a.b.c"),
        Err(Error::InvalidTextFormat)
    ));
    assert!(matches!(
        decrypt_text(&key, "AAAA.AAAA"),
        Err(Error::InvalidIvLength(3))
    ));
    assert!(matches!(
        decrypt_text(&key, "!!.AAAA"),
        Err(Error::Base64(_))
    ));
}

#[test]
fn thumb_too_big_for_readers_is_refused() {
    // The largest thumb whose encrypted size stays within the limit reads back.
    let largest = vec![1u8; LEGACY_THUMB_SIZE_LIMIT as usize - 16];
    let encrypted = encrypt_file_bytes(
        &KEY,
        &IV,
        b"data",
        None,
        Some((&largest, "image/jpeg")),
        None,
    )
    .unwrap();
    let decrypted = decrypt_file_bytes(&KEY, &encrypted).unwrap();
    assert_eq!(decrypted.thumb, Some(largest));
    assert_eq!(decrypted.data, b"data");

    // A 1,000,000-byte thumb encrypts to 1,000,016 bytes, which readers would
    // take for a legacy little-endian size: refused instead of unreadable.
    let too_big = vec![1u8; 1_000_000];
    assert!(matches!(
        encrypt_file_bytes(
            &KEY,
            &IV,
            b"data",
            None,
            Some((&too_big, "image/jpeg")),
            None
        ),
        Err(Error::InvalidHeader(_))
    ));
}

#[test]
fn random_iv_is_random() {
    assert_ne!(random_iv().unwrap(), random_iv().unwrap());
}

#[test]
fn ctr_roundtrip_and_offsets() {
    let mut rng = Lcg(7);
    let plain = rng.bytes(10_000);
    let nonce: Nonce = rng.bytes(16).try_into().unwrap();
    let encrypted = ctr_encrypt_bytes(&KEY, &nonce, &plain);
    assert_eq!(ctr_decrypt_bytes(&KEY, &encrypted).unwrap(), plain);

    // Writer with partial writes.
    let mut writer = CtrEncryptWriter::with_nonce(SmallWrites(Vec::new(), 3), &KEY, &nonce);
    let mut rest = plain.as_slice();
    while !rest.is_empty() {
        let n = (rng.below(700) as usize + 1).min(rest.len());
        writer.write_all(&rest[..n]).unwrap();
        rest = &rest[n..];
    }
    assert_eq!(writer.finish().unwrap().0, encrypted);

    for _ in 0..50 {
        let offset = rng.below(plain.len() as u64);
        let mut reader = CtrDecryptReader::new_at_offset(
            &encrypted[16 + offset as usize..],
            &KEY,
            &nonce,
            offset,
        )
        .unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, &plain[offset as usize..], "offset {offset}");
    }

    // Seeking back and forth.
    let mut cipher = CtrCipher::new(&KEY, &nonce);
    let mut part = encrypted[16 + 5000..16 + 5100].to_vec();
    cipher.seek(5000).unwrap();
    cipher.apply_keystream(&mut part);
    assert_eq!(part, &plain[5000..5100]);
}

#[test]
fn ctr_empty_and_short() {
    // No write: the nonce still comes out on finish.
    let writer = CtrEncryptWriter::new(Vec::new(), &KEY).unwrap();
    let nonce = *writer.nonce();
    let out = writer.finish().unwrap();
    assert_eq!(out, nonce);
    let mut reader = CtrDecryptReader::new(out.as_slice(), &KEY);
    assert_eq!(reader.read_to_end(&mut Vec::new()).unwrap(), 0);

    let mut reader = CtrDecryptReader::new(&out[..10], &KEY);
    let err = reader.read_to_end(&mut Vec::new()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(matches!(
        ctr_decrypt_bytes(&KEY, &out[..10]),
        Err(Error::UnexpectedEof(_))
    ));
}
