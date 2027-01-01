# Test vector generators

`tests/vectors/server.json` and `tests/vectors/ts.json` come from the real
implementations, not from this crate.

## Server (`server.json`)

`server/` is a scratch crate around a copy of the server's
`src/tools/encryption.rs`. The copy is not committed; take it from the server:

```sh
cp ../redseat_rust/src/tools/encryption.rs tools/vectors/server/src/encryption.rs
```

Then, in that copy only, remove the `use extism::ToBytes;` and
`use x509_parser::nom::bytes::complete;` lines (unused imports of server crates)
and turn `#[cfg(test)]` into `#[cfg(any())]` (its tests read server files).
Nothing else changes. `src/error.rs` stands in for the server's `RsError`.

```sh
cd tools/vectors/server
cargo run --release      # writes server_vectors.json
cp server_vectors.json ../../../tests/vectors/server.json
```

It records: `derive_key` for several passwords, `ceil_to_multiple_of_16`,
`estimated_encrypted_size`, `ctr_encrypted_size`, `string_to_fixed_bytes`, the
output of `AesTokioEncryptStream` for fixed keys and IVs (several sizes, chunk
sizes, with and without thumb and infos) and the output of `CtrEncryptWriter`
(random nonce, kept in the output) with reads at offsets through
`CtrDecryptReader::new_at_offset`. Each CBC vector also notes whether the
server's own `AesTokioDecryptStream` reads it back when fed 1024-byte chunks.

## TS client (`ts.json`)

`ts/gen.ts` runs the unmodified `packages/api/src/encryption.ts` and `crypto.ts`
of `redseat-svelte`:

```sh
mkdir /tmp/ts-vectors && cd /tmp/ts-vectors
git -C ../redseat-svelte show HEAD:packages/api/src/encryption.ts > encryption.ts
git -C ../redseat-svelte show HEAD:packages/api/src/crypto.ts > crypto.ts
cp <this repo>/tools/vectors/ts/gen.ts .
bun run gen.ts <this repo>/tests/vectors/server.json > <this repo>/tests/vectors/ts.json
```

TS keys are not extractable, so each derived key (file and text salt) is pinned
by `encryptBuffer` outputs under a fixed IV. It also records `encryptText`,
`encryptFilename` and `encryptFile` outputs, and checks that the TS
`decryptFile`/`decryptFileThumb` read every server CBC vector.

Plaintexts are `byte i = (i * 7 + seed * 13 + 3) % 256` in both generators.

## Version 2 (`v2.json`)

`v2/gen.mjs` follows `docs/FORMAT_V2.md` with Node's crypto and hash-wasm's Argon2id, without this crate:
what must be read, and what must be refused with which error. Its "random" bytes are fixed, so it writes
the same file every time.

```sh
cd tools/vectors/v2
npm install --no-save hash-wasm
node gen.mjs ../../../tests/vectors/v2.json
```

`v2/reader` reads and refuses the same examples, written from the document alone and without this crate
either:

```sh
cd tools/vectors/v2/reader
cargo run -- ../../../../tests/vectors/v2.json
```
