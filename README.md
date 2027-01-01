# redseat-crypto

The encryption formats of [Redseat](https://github.com/neckaros/redseat-rust), in
one crate for the server and the Rust clients. Byte-compatible with the server
(`src/tools/encryption.rs`) and the TypeScript client (`@redseat/api`
`encryption.ts`): the tests run against vectors produced by both.

- Synchronous core, no async runtime, builds for `wasm32-unknown-unknown`.
- Feature `v2`: the second version of the formats, for everything new ([below](#second-version-feature-v2)).
- Feature `tokio`: the `AsyncRead`/`AsyncWrite` adapters used by the server.
- Maintained RustCrypto crates (`aes`, `cbc`, `ctr`, `pbkdf2`, `sha1`).

```toml
[dependencies]
redseat-crypto = { git = "https://github.com/neckaros/redseat-crypto", features = ["tokio"] }
```

Version 0.2 is a rewrite; nothing of the 0.1 API (`AesWriter`, `AesReader`,
`CryptoInfo`, `rust-crypto`) remains.

## Formats

### Keys

PBKDF2-HMAC-SHA1, 1000 iterations, 32 bytes, over the UTF-8 password, with one
of two fixed 24-byte salts:

| Kind | Salt (hex) | Used for |
|------|------------|----------|
| `KeyKind::File` | `7b9ef4f7aeb46f6d9a6f4f34dfadf471bf7addfef4ddbf37` | file data, thumbs, infos, backups, CTR library files |
| `KeyKind::Text` | `6b5db4f7aeb46f7d9c71ad34dfadf471bf7addfef7d1be78` | encrypted texts written by clients |

(The TS client stores the same salts as base64url: `e5709660b22ab0803630cb963f703b83`
and `a1209660b32cca003630cb963f730b54`.)

```rust
let file_key = redseat_crypto::derive_key("password");      // server derive_key
let text_key = redseat_crypto::derive_text_key("password");
```

### CBC media files

Backups and client-encrypted media. AES-256-CBC with PKCS#7 padding:

```text
offset   size  content
     0     16  IV
    16      4  encrypted thumb size T, u32 big-endian (0 = none)
    20      4  encrypted infos size I, u32 big-endian (0 = none)
    24     32  thumb mime, UTF-8, padded
    56    256  file mime, UTF-8, padded
   312      T  thumb     = CBC(file key, IV, thumb)
 312+T      I  infos     = CBC(file key, IV, infos)   (usually JSON)
312+T+I     …  file data = CBC(file key, IV, data)
```

Thumb, infos and data are three CBC messages, each starting from the IV.

```rust
use redseat_crypto::*;

let key = derive_key("password");
let iv = random_iv()?;
let encrypted = encrypt_file_bytes(&key, &iv, b"data", Some("image/jpeg"),
    Some((&thumb, "image/webp")), Some(r#"{"name":"a.jpg"}"#))?;
let file = decrypt_file_bytes(&key, &encrypted)?; // header, thumb, infos, data

// Streaming
let mut writer = EncryptWriter::new(output, &key, &iv, Some("video/mp4"), None, None)?;
std::io::copy(&mut input, &mut writer)?;
writer.finish()?;                                  // writes the padded last block

let mut reader = DecryptReader::new(input, &key);
let thumb = reader.read_metadata()?.thumb().map(<[u8]>::to_vec); // before the data
std::io::copy(&mut reader, &mut output)?;
```

`FileEncryptor` and `FileDecryptor` are the same as push state machines without
I/O (for FFI, wasm or any runtime). `EncryptReader` and `DecryptWriter` cover the
other directions. Differences between writers, all read by `FileDecryptor`:

| | Server and this crate | TS client |
|---|---|---|
| mime padding | spaces | NUL bytes |
| empty or no thumb | size 0, no bytes | 16-byte padding block |
| empty file | no data section | 16-byte padding block |
| thumb size | big-endian | big-endian (old clients: little-endian; read like the TS reader does, see `LEGACY_THUMB_SIZE_LIMIT`) |

Because a stored thumb size above `LEGACY_THUMB_SIZE_LIMIT` (999,999) is read as
a legacy little-endian one, the encryptor refuses a thumb whose encrypted size
would be over it (a thumb of 999,984 bytes or more) with `Error::InvalidHeader`,
instead of writing a file no reader can open. The server writes no thumbs.

### Encrypted texts

`base64url(iv) + "." + base64url(CBC(text key, iv, utf8))`, unpadded base64url:
`encrypt_text`, `decrypt_text`. Legacy filenames are `base64url(CBC(file key,
media IV, name))`: `text::encrypt_filename`, `text::decrypt_filename`.

### CTR library files

Files of password-protected libraries, encrypted by the server: a 16-byte random
nonce, then AES-256-CTR (128-bit big-endian counter starting at the nonce). Same
size as the plaintext plus 16, and any byte range can be decrypted alone:

```rust
let mut writer = CtrEncryptWriter::new(output, &key)?;           // random nonce
let mut reader = CtrDecryptReader::new(input, &key);             // reads the nonce
let mut range = CtrDecryptReader::new_at_offset(input_at_16_plus_offset, &key, &nonce, offset)?;
```

`ctr::CtrCipher`, `ctr::apply_keystream_at`, `ctr::ctr_encrypt_bytes` and
`ctr::ctr_decrypt_bytes` work on buffers.

### Sizes

`ceil_to_multiple_of_16` / `cbc_encrypted_size` (padded CBC length),
`estimated_encrypted_size(file, thumb, infos)` (whole CBC media file, exact),
`ctr_encrypted_size`, `ctr_plaintext_size`.

## Second version (feature `v2`)

`redseat_crypto::v2`. A random key per library, AES-256-GCM everywhere, so that what was
changed, cut, moved or given for something else is refused, and Argon2id for the passphrases.
[docs/FORMAT_V2.md](https://github.com/neckaros/redseat-crypto/blob/main/docs/FORMAT_V2.md)
says exactly which bytes are written. The first version above is unchanged, and nothing of one
can be taken for the other (`is_object`, `is_encrypted_text`).

```rust
use redseat_crypto::v2::*;

// The keys of a library, behind its passphrase. The server keeps the keyring, not the keys.
let keyring = OpenKeyring::create("library id", "passphrase", None)?;
let paper = keyring.keys().current.recovery_key();          // 56 characters to write down
let opened = Keyring::parse(keyring.keyring().as_bytes())?.open("passphrase")?;
opened.check_known(&what_this_device_remembers)?;           // not an older one
let to_keep = opened.to_remember("library id");             // none for the keyring of another library
let keys = opened.keys();                                   // to read
let key = opened.writing_key("library id")?;                // to write

// Files. The reader says what it expects.
let mut writer = ObjectWriter::new(output, ObjectEncryptor::new(&Subject::media("id"), key)?);
std::io::copy(&mut input, &mut writer)?;
writer.finish()?;                                           // without it, the file is refused

let header = ObjectHeader::read(&mut stored)?;
let cipher = header.cipher(&[Subject::media("id")], keys)?;
std::io::copy(&mut ObjectReader::new(stored, ObjectDecryptor::new(cipher)), &mut output)?;

// A range: read the bytes at `layout.stored_range(range)` of the stored file.
let layout = header.layout(stored_size)?;
let cipher = header.cipher(&[Subject::media("id")], keys)?;
let decryptor = ObjectDecryptor::range(cipher, &layout, 1_000_000..2_000_000)?;

// Names, the record of a media, and what stands for the hash of its file.
let name = encrypt_text(key, ItemType::Tag, "Holidays")?;
let record = encrypt_record(key, "id", &json_object)?;
let hash = keyed_hash(key, &sha256);
```

| | |
|---|---|
| `OpenKeyring` | `with_passphrase`, `with_new_master_key`, `with_library` (restored under another id), `without_v1_keys`: each gives the next keyring to send to the server |
| `Keyring::open_with_recovery_key` | opens it without the passphrase |
| `BackupKey` | the key and passphrase of a backup, the same for all its files; `ObjectEncryptor::for_backup` |
| `ObjectHeader::check_upload`, `Keyring::can_replace` | what a server checks without any key |
| `ObjectCipher::check_size` | proves the size the server gives, before telling it to a player |
| `v2::async_io` (with `tokio`) | `read_header`, `ObjectWriter`, `ObjectReader`, `read_backup_infos` |
| `Error::name` | the name of an error in the format, the same in every implementation |

Opening a passphrase takes about 0.1 s and 64 MiB of memory: keep it away from async threads.

## Feature `device`

`device::DeviceKey`, the key pair of a device, for what a user's devices will send each
other encrypted. It is an [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
key: X25519 and ML-KEM-768 together, so reading what is sent to the device takes breaking
both. X25519 alone would not do: a quantum computer could later read what was recorded.

Both keys are written as unpadded base64url: `secret_text` (a 32-byte seed, 43 characters)
for the device's own secure storage, `public_text` (1216 bytes, 1622 characters) for the
others. The draft's vectors are in its tests.

```rust
use redseat_crypto::device::DeviceKey;

let key = DeviceKey::generate()?;
let same = DeviceKey::from_secret_text(&key.secret_text())?;
```

## Feature `tokio`

`redseat_crypto::tokio` keeps the names of the server's `encryption.rs`:

| Server | Here |
|--------|------|
| `AesTokioEncryptStream::new(w, key, iv, mime, thumb, infos)`, `write_encrypted`, `finalize` | same; plus `finish` returning the writer |
| `AesTokioDecryptStream::new(w, key, iv)`, `write_decrypted`, `finalize` | same; plus `header`, `thumb`, `infos`, `finish` |
| `encrypt_file(in, out, key, iv)`, `decrypt_file(in, out, key, iv)` | same (paths are `impl AsRef<Path>`) |
| `CtrEncryptWriter::new(w, key)` | same; plus `with_nonce`, `nonce`, `into_inner` |
| `CtrDecryptReader::new(r, key)`, `new_at_offset(r, key, nonce, offset)` | same; `new_at_offset` returns `Result` |
| `derive_key`, `random_iv`, `ceil_to_multiple_of_16`, `estimated_encrypted_size`, `string_to_fixed_bytes`, `ctr_encrypted_size`, `CTR_NONCE_SIZE` | crate root; `random_iv` returns `Result` |

Behaviour changes from the server code:

- Decryption checks the PKCS#7 padding and returns `Error::InvalidPadding` on a
  wrong key, where the server wrote garbage (or panicked on a pad byte above 16).
- The decrypt stream accepts any chunk size. The server's stream errors or
  panics when a chunk leaves less than one block after the header, which happens
  with 1024-byte reads of files under about 1 KiB.
- An empty input still gets its header (CBC) or nonce (CTR, on flush or
  shutdown); the server wrote an empty file that could not be decrypted.
- `encrypt_file` writes no thumbnail; the server's added a fixed 12-byte test
  thumbnail.
- No `Stream` implementation on the CBC streams (the server's returned nothing)
  and no debug `println!`.
- Errors are `redseat_crypto::Error`, convertible to `std::io::Error`.

## wasm

The core has no runtime dependency; random numbers come from `getrandom`. With
the default feature `wasm_js`, it uses `crypto.getRandomValues` (through
`wasm-bindgen`) on `wasm32-unknown-unknown`; the feature does nothing on other
targets.

Without it (`default-features = false`), nothing brings `wasm-bindgen`, and the
host must supply a getrandom backend: build with
`--cfg getrandom_backend="custom"` and define the custom backend (see the
[getrandom docs](https://docs.rs/getrandom/0.3/#custom-backend)).

```sh
cargo check --target wasm32-unknown-unknown
RUSTFLAGS='--cfg getrandom_backend="custom"'   cargo check --target wasm32-unknown-unknown --no-default-features
```

## Tests

```sh
cargo test
cargo test --features tokio
cargo test --features device
cargo test --features v2
```

`tests/vectors/server.json` and `ts.json` were produced by the server code and the TS
client; see `tools/vectors/README.md` to regenerate them. `xwing.json` holds the vectors of
the X-Wing draft, `v2.json` what must be read and what must be refused in the second version.

## License

MIT OR Apache-2.0
