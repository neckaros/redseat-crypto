# Encryption v2: byte format

This file says exactly which bytes are written, and what a reader refuses. The code is `src/v2` (feature
`v2`). The examples are in `tests/vectors/v2.json`, written by `tools/vectors/v2/gen.mjs`.

"Must" is a rule of the format: an implementation that doesn't follow it is wrong.

## 1. Conventions

- Integers are unsigned and **big-endian**: `u8`, `u16`, `u32`, `u64`.
- `‖` joins bytes. `"abc"` is the ASCII bytes of the text, without an end byte. `00` is one zero byte.
- Texts are UTF-8. `base64url` has no padding; a reader must refuse padding, other characters and
  unused bits that aren't zero.
- "Lower case" is for ASCII letters only.
- `HKDF(key, salt, info, n)` is RFC 5869 with SHA-256, extract then expand, `n` bytes. An empty salt is
  the RFC's default salt (32 zero bytes).
- `GCM(key, nonce, aad, data)` is AES-256-GCM: the ciphertext, then the 16-byte tag.
- Random bytes come from the system's cryptographic generator.
- Comparisons of secrets, tags and commitments take constant time.
- Nothing decrypted is given to the caller before its tag is checked.

Suite `1` is the only one: AES-256-GCM, HKDF-SHA256, HMAC-SHA256, SHA-256. A new suite is a new number,
with new labels (§2).

## 2. Keys

The **master key** is 32 random bytes. Apart from the recovery key (§9), it is only ever used as the key of
`HKDF`, with an empty salt and these labels:

| Subkey | `info` | Size | Use |
|---|---|---|---|
| content | `"redseat/v2/content"` | 32 | the key of each object (§3.3) |
| text | `"redseat/v2/text"` | 32 | names and other texts (§6) |
| record | `"redseat/v2/record"` | 32 | the metadata record of a media (§7) |
| dedup | `"redseat/v2/dedup"` | 32 | the keyed hash of a file (§8) |
| search | `"redseat/v2/search"` | 32 | reserved: search tokens |
| keyring | `"redseat/v2/keyring"` | 32 | authenticates the keyring (§5) |
| old keys | `"redseat/v2/old-keys"` | 32 | encrypts older keys in the keyring (§5.3) |
| key id | `"redseat/v2/key-id"` | 8 | names the master key; public |

A label is never used for anything else. The key id says which key to use, and proves nothing.

A library has one **current** master key and any number of older ones, found by their key id. Writers use
the current one. Three places hold master keys:

- a `crypt` library: its keyring (§5), opened by the passphrase;
- a server-managed library: the server;
- a backup with a password: each of its files (§3.2, `password`).

## 3. Objects (`RSE2`)

One container for every encrypted file: medias, images, backups.

```
offset  size  field
     0     8  magic          89 52 53 45 32 0D 0A 1A   ("\x89RSE2\r\n\x1A")
     8     1  version        2
     9     1  suite          1
    10     1  chunk size     log2: 12 (4 KiB) to 20 (1 MiB); writers use 16 (64 KiB)
    11     1  kind           §3.1
    12     4  header length  u32, of the whole header H: 56 to 65536
    16     8  key id
    24    32  salt           random, new at every write
    56   H-56 fields         §3.2
     H     …  chunks         §3.4
```

### 3.1 Kind and subject

The subject names what the object is. It is in clear: the server knows it, and a file opened with the
recovery key alone must say what it is.

| Kind | Object | Subject |
|---|---|---|
| 1 | file of a media | `media/<media id>` |
| 2 | stored image | its slot: `<folder>/<id>`, then `.<image type>` when it has one (below) |
| 3 | file of a backup | `backup/<backup file id>` |

For an image, `<folder>` is the slot's folder without the dot it may start with, `<id>` is what the server
names the slot after, and the image type is in lower case (the files on the disk have capitals):
`thumbs/<media id>`, `portraits/<person id>`, `series/<serie id>.poster`, `series/<serie id>.clearlogo`,
`series/<serie id>/<season>.<episode>.still`. The size isn't in it: all the sizes of an image have the same
subject.

A reader gives the kind and the subject it **expects**, and must refuse an object that has another one
(`WrongObject`). When it lets the server answer with another image (the serie's for an episode without
one), it gives the few subjects it accepts. Only a recovery tool, with no database to compare with, takes
them from the header.

A slot copied to another item can't be read there: the image must be encrypted again. A server can't do
it for a `crypt` library.

### 3.2 Fields

Each field is `type u16 ‖ length u16 ‖ value`. Types strictly increase, so a field appears once. Fields
fill the header exactly. A type of `0x8000` or more is **critical**: a reader that doesn't know it must
refuse the object. An unknown type under `0x8000` is ignored.

| Type | Field | Value |
|---|---|---|
| `0x8001` | subject | required, 1 to 1024 bytes of UTF-8 |
| `0x8002` | password | a password slot (§4), 106 bytes, used for `backup` |

Kind 3 always has the `password` field, and kinds 1 and 2 never do (`InvalidFormat`). The master key of a
backup comes from it and not from a library. A backup has **one** master key and one slot, made when its
password is set and copied in each of its files: a reader keeps the key it found for this passphrase and
these 106 bytes, all of them, and runs Argon2id once for the whole backup.

### 3.3 Object key

```
object key = HKDF(content subkey, salt, "redseat/v2/object" ‖ 00 ‖ SHA-256(header), 32)
```

`header` is its `H` bytes, so a change of any of them gives another key and the first chunk fails.

A writer must take a **new random salt for every write**: a retry, a replaced image, the same file sent
again. Two different contents must never be written with the same salt. Only bytes already encrypted may
be sent again as they are, to resume an upload.

### 3.4 Chunks

With `C` the chunk size, the plaintext is cut in chunks of `C` bytes, and the last one has what is left.
An empty file is one empty chunk. The last chunk is empty only in that case: a file of exactly `C` bytes is
one full chunk.

```
chunk i = GCM(object key, nonce(i, last), no aad, plaintext chunk i)
nonce   = i as 11 bytes ‖ 01 for the last chunk, 00 for the others
```

Each stored chunk is `C + 16` bytes, except the last. Chunk `i` starts at `H + i × (C + 16)`.

An object has at most 2^32 chunks (256 TiB with chunks of 64 KiB).

### 3.5 Sizes

For a plaintext of `P` bytes: `n = max(1, ceil(P / C))` chunks, and `H + P + 16 × n` bytes stored.

From a stored size `S`: `B = S - H`, `n = ceil(B / (C + 16))`, `P = B - 16 × n`. The last chunk has
`r = B - (n - 1) × (C + 16)` bytes stored. `B < 16`, or `r < 17` when `n > 1`, is `Truncated`; `n > 2^32` is
`InvalidFormat`, also for data read without knowing its size.

### 3.6 Reading

In this order, stopping at the first failure:

1. fewer than 8 bytes or another magic: `NotEncryptedV2`;
2. fewer than 56 bytes: `Truncated`;
3. version, suite, kind: `Unsupported`; chunk size and `H` in their limits: `InvalidFormat`;
4. fewer than `H` bytes: `Truncated`;
5. the fields: they fill the header in order (`InvalidFormat`); then unknown critical ones (`Unsupported`);
   then the required and forbidden ones, the lengths of the values, UTF-8 (`InvalidFormat`);
6. the kind and the subject: `WrongObject`;
7. the master key: the library's with this key id, or the one of the `password` field, whose key id must be
   the header's: `WrongKey`;
8. the chunks.

- **From start to end**: the reader must see the last chunk pass with its flag `01`, and nothing after it.
  The end of the data before that is `Truncated`, and the caller must not take the part read as the file. So
  is an empty chunk other than the first.
- **By ranges**: the size given by the server isn't authenticated. The reader computes `n` from it, and
  must check the last chunk before it gives the size to its caller, or says that the file ends. It may
  give chunks already checked before that, as a player needs.
- **One object at a time**: the parts of one file all come from the same object. When the header read again,
  or the version the server announces (`ETag`), has changed, the reader starts again with the new header.
- **Header first**: read 56 bytes, check them, then read up to `H`. Every limit is checked before memory
  is taken.

### 3.7 What is inside

- Kind 1: the file, nothing else. Its type and everything known about it are in the record (§7), or in the
  server's database for a server-managed library.
- Kind 2: the image file. Its type is read from its first bytes.
- Kind 3: `u32 length ‖ infos ‖ file`. `infos` is the JSON that says what the file is (at most 16 MiB), or
  empty with length 0: a media, a library, the database or the configuration of a server (`BackupFileInfos`
  of `rs-plugin-common-interfaces`, which this crate doesn't read). A library backup (`.rslibrary`) is
  `file`, with its own prefix unchanged. Fewer than 4 bytes, or a length over the limit or over what follows,
  is `InvalidFormat`.

### 3.8 What the server checks

For a `crypt` upload, the server has no key but must check what it can: magic, version, suite, kind,
subject, limits, no `password` or unknown critical field, the key id of the library's current key, and a
stored size possible for §3.5. It gives the header back unchanged.

### 3.9 v1 or v2

A file that starts with the magic is v2. Anything else is v1, read only when the library still has v1 keys,
and refused otherwise (`NotEncryptedV2`). v1 files start with a random IV, so they can't have the magic
but by a chance of 1 in 2^64.

## 4. Password slot

A master key encrypted with a passphrase, 106 bytes:

```
offset  size  field
     0     1  KDF         1 = Argon2id, version 0x13
     1     4  memory m    u32, KiB
     5     4  passes t    u32
     9     1  lanes p     u8
    10    16  salt        random, new at every write
    26    32  commitment
    58    48  GCM(wrap key, 12 zero bytes, "redseat/v2/password" ‖ 00 ‖ slot[0..26], master key)
```

```
secret     = Argon2id(NFKC(passphrase), salt, m, t, p, 32 bytes, no secret, no associated data)
wrap key   = HKDF(secret, "", "redseat/v2/password/wrap" ‖ 00 ‖ use, 32)
commitment = HKDF(secret, "", "redseat/v2/password/commit" ‖ 00 ‖ use, 32)
use        = "backup"                          in a file of a backup (§3.2)
             "keyring/" ‖ library id           in a keyring, with the id of its library entry (§5.1)
```

With `use`, a slot doesn't open anywhere else. Without it, someone who knows the key of a backup or of
another library could put its slot in the keyring of a library that has the same passphrase, and read what
is written there next.

The nonce is zero because the wrap key is used once: **a new salt each time a slot is written**, whatever
changed, and no result of Argon2id kept to write one. A salt used for two master keys would reveal them.

- **Passphrase**: Unicode NFKC, then UTF-8. Nothing else changes: no trimming, no change of case. 1 to
  1024 bytes after that; otherwise it is refused before the KDF (`InvalidFormat`).
- **Writers** use `m = 65536` (64 MiB), `t = 3`, `p = 1` (0.1 s on a computer, 0.5 s on a television). They never reuse parameters
  they read.
- **Readers** must refuse, before running the KDF: `m` outside 19456 to 1048576, `t` outside 1 to 16, `p`
  outside 1 to 4, and `m × t` outside 38912 to 4194304 (`KdfLimits`).
- **Opening**: compute the commitment, compare; if it differs, the passphrase is wrong
  (`WrongPassphrase`). Then decrypt; a failure there is `Damaged`, not a wrong passphrase.

## 5. Keyring

The keys of a `crypt` library, kept by the server, in its backups, in a file beside the library's files
and on each client. At most 1 MiB.

```
offset  size  field
     0     8  magic       89 52 53 4B 32 0D 0A 1A   ("\x89RSK2\r\n\x1A")
     8     1  version     2
     9     1  suite       1
    10     2  zero        refused when not zero
    12     4  length      u32, of the whole keyring L
    16     8  key id      of the current master key
    24     8  revision    u64, from 1, one more at each write
    32  L-64  entries     type u16 ‖ length u16 ‖ value
  L-32    32  mac         HMAC-SHA256(keyring subkey, keyring[0 .. L-32])
```

### 5.1 Entries

Types never decrease; an entry that can repeat keeps its order. Critical types work as in §3.2.

| Type | Entry | How many | Value |
|---|---|---|---|
| `0x0001` | library | 1 | the library's id, 1 to 1024 bytes of UTF-8 |
| `0x0002` | X-Wing | – | reserved: the library given to a device |
| `0x8001` | password | 1 | a password slot (§4) holding the current master key |
| `0x8002` | older master key | 0 to 256 | §5.3 |
| `0x8003` | v1 keys | 0 or 1 | §5.3 |

A writer keeps the non-critical entries it doesn't know, as they are. A client that doesn't know a critical
one can't open the library, and says that the app must be updated: a new way to open the library is never
critical, as the others still work.

### 5.2 Opening

In this order, stopping at the first failure:

1. fewer than 8 bytes or another magic: `NotEncryptedV2`; then fewer than 64 bytes or more than 1 MiB:
   `InvalidFormat`; then version, suite: `Unsupported`; then `L` equal to the size, the zero bytes, a
   revision of 0, entries that fill the keyring in order: `InvalidFormat`; then an unknown critical
   entry: `Unsupported`; then the number of each entry, the lengths of the values, UTF-8, the ids of the
   older keys (§5.3): `InvalidFormat`;
2. the password slot (§4). With the recovery key (§9) this step is skipped whole, so that a slot this reader
   can't use doesn't matter;
3. the key id computed from the master key is the keyring's, or `WrongKey`;
4. the mac, or `Damaged`. **Nothing of the keyring is trusted before**;
5. the older keys and the v1 keys are decrypted, and each older master key gives the key id written beside it,
   or `Damaged`;
6. what the device remembers of this library (its key id, revision, and whether the v1 keys were dropped), or
   `Rollback`:
   - the revision isn't lower;
   - the key id is the same, or the one remembered is among the **older keys**, now decrypted. A higher revision
     alone proves nothing: whoever has a former master key can sign any revision with it;
   - no v1 keys if they had been dropped.

**The library id**: a restored library has a new id, and a hostile server could show the keyring of one
library for another when both have the same passphrase. When the id differs, a client reads but must not
write, until an admin of the library confirms it on a device; that writes a new revision with the new id.
Until the ids match, the device must not change what it remembers of the library, nor keep the key as this
library's: the real keyring would then look like a rollback.

### 5.3 Older keys

```
older master key (68 bytes) = old key id (8) ‖ nonce (12) ‖ GCM(old keys subkey, nonce, aad, old master key)
v1 keys (92 bytes)          = nonce (12) ‖ GCM(old keys subkey, nonce, aad, v1 file key ‖ v1 text key)
aad = "redseat/v2/old-keys" ‖ 00 ‖ type u16 ‖ old key id (nothing for the v1 keys)
```

The old key ids are all different, and none is the current one. Nonces are random. The subkey is the
**current** master key's. The reader checks that an old master key
gives its key id. The v1 keys are the two 32-byte keys made from the v1 passphrase, never the passphrase.

### 5.4 Writing

The client sends the keyring with the revision it read. The server accepts it only if its library id is the
one of this library, if that revision is still the one
it has, and if the new revision is exactly one more; the first keyring has revision 1 and is accepted only
if the library has none. The server reads the revision in clear and can't forge it.

- **New passphrase**: a new slot, everything else kept.
- **New master key**: the former one becomes an older key; every older key and the v1 keys are encrypted
  again with the new subkey and new nonces; a new slot, with a new salt, holds the new key. After a leak, the
  passphrase changes too, or a device that never saw this library can still be shown the former keyring.
- **Restored library** (§5.2): the new id, and a new slot for the same passphrase, which the admin types.
- **End of the migration**: the same keyring without the v1 keys.

An older master key is never removed: it is how a device knows that the new key follows the one it knew.

## 6. Texts

Names of tags, people, series, movies and books, and the other texts clients encrypt today.

```
"v2." ‖ base64url(key id (8) ‖ nonce (12) ‖ GCM(text subkey, nonce, aad, text))
aad = "redseat/v2/text" ‖ 00 ‖ item type
```

- The nonce is random. The text has at most 1 MiB.
- Item types: `tag`, `person`, `serie`, `episode`, `movie`, `book`, `channel`. All the texts of an item use
  its type (names, other names, links, overview). The path of a tag is `/` then a name, for each level, each
  name encrypted: base64url has no `/`.
- An empty text stays empty: it isn't encrypted, and a reader takes it as it is.
- v1 texts start with a 22-character IV then a dot, so they never start with `v2.`.
- In a v2 library, a text without `v2.` is read as v1 when the keyring has the v1 keys. A text that is
  neither must not be shown as if it were a name of the library: the app shows that it can't be read.

## 7. Metadata record

Everything about a media that the server must not read, in one text:

```
"v2." ‖ base64url(key id (8) ‖ nonce (12) ‖ GCM(record subkey, nonce, aad, json))
aad = "redseat/v2/record" ‖ 00 ‖ "media/<media id>"
```

- `json` is one JSON object (RFC 8259), UTF-8, at most 1 MiB; anything else is `InvalidFormat`. A writer puts
  no name twice. Its names are the ones of the API's `Media` (`name`, `description`, `mimetype`, `origin`,
  `lat`, `long`, `model`, `phash`…), and `sha256` (64 lower case hexadecimal characters) for the hash of the plain file, which the API calls `md5`.
  `originalHash` is the plain hash of the file it was made from, `size` the plain size, `modified` the
  file's own date.
- **In clear beside it**, and nothing else from the client: `id`, `type`, `created`, `width`, `height`,
  `duration`, the stored size, the image versions, the ids of tags, people and titles. What the server
  makes by itself (`added`, `modified`, ratings, progress, backups) stays its own.
- The name sent to the server in clear, where one is required, is `<media id>.bin`.
- A reader keeps the names it doesn't know, and writes them back.
- The server has a revision number beside the record and refuses a write based on another one. The
  client then reads the new record and applies its own changes again, name by name at the first level. That
  number is for devices working together.

## 8. Keyed hash

```
"h2." ‖ base64url(key id (8) ‖ HMAC-SHA256(dedup subkey, SHA-256(plain file) as 32 bytes))
```

It takes the place of the plain SHA-256 sent to the server, in `md5` and in `originalHash`. After a new master
key, it is computed again from the plain hashes in the record, without reading the file; the key id says
which ones are left.

When the server answers that it already has the file, the client checks it in that media's record before
it gives up sending it.

## 9. Recovery key

```
bytes    = 02 ‖ master key (32) ‖ SHA-256("redseat/v2/recovery" ‖ 00 ‖ 02 ‖ master key)[0..2]
written  = base32 of the 35 bytes: 56 characters, in 14 groups of 4 separated by "-"
alphabet = 0123456789ABCDEFGHJKMNPQRSTVWXYZ   (Crockford)
```

The first bit is the first character's. A reader ignores ASCII spaces, tabs, line ends and `-`, takes lower
case, reads `O` as `0` and `I` or `L` as `1`, and refuses anything else, another length, another first byte
or a wrong check (`InvalidRecoveryKey`).

It opens the objects, texts and records of its own master key with nothing else. With the keyring, it
opens everything, and lets the user choose a new passphrase. After a new master key the former recovery
key no longer opens new data: the app gives a new one.

## 10. Errors

Implementations report the same kinds, and the test vectors name them.

| Error | When |
|---|---|
| `NotEncryptedV2` | no magic or `v2.`/`h2.` prefix |
| `Unsupported` | another version, suite, KDF, kind, or an unknown critical field or entry |
| `InvalidFormat` | a length, an order, a limit, UTF-8 or base64url that breaks the rules |
| `KdfLimits` | Argon2id parameters outside the limits |
| `WrongPassphrase` | the commitment differs |
| `WrongKey` | no key with this key id |
| `WrongObject` | another kind or subject than expected |
| `Damaged` | a tag or mac fails |
| `Truncated` | the data stops before the last chunk |
| `Rollback` | a keyring older than what the device remembers |
| `InvalidRecoveryKey` | §9 |

An object cut, or with bytes after its end, gives `Truncated` when its size is impossible (§3.5) and
`Damaged` when a chunk fails: which one depends on where it was cut, and they mean the same to the user.
