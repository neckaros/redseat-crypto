// Writes tests/vectors/v2.json from docs/FORMAT_V2.md, with Node's crypto and hash-wasm's
// Argon2id: none of this crate's code. Random bytes are fixed here so the file never changes.
//
//   npm install --no-save hash-wasm && node gen.mjs ../../../tests/vectors/v2.json
import { createCipheriv, createHash, createHmac, hkdfSync } from "node:crypto";
import { writeFileSync } from "node:fs";
import { argon2id } from "hash-wasm";

const cat = (...parts) => Buffer.concat(parts.map((p) => (typeof p === "string" ? Buffer.from(p) : Buffer.from(p))));
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const sha256 = (b) => createHash("sha256").update(b).digest();
const hmac = (k, b) => createHmac("sha256", k).update(b).digest();
const hkdf = (key, salt, info, n) => Buffer.from(hkdfSync("sha256", key, salt, info, n));
const gcm = (key, nonce, aad, data) => {
  const c = createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(aad);
  return cat(c.update(data), c.final(), c.getAuthTag());
};
/** Fixed bytes in place of random ones: the SHA-256 of a name, cut. */
const fixed = (name, n) => sha256(Buffer.from(name)).subarray(0, n);
const pattern = (n) => Buffer.from(Uint8Array.from({ length: n }, (_, i) => (i * 31 + (i >> 8) + 7) & 255));
const tlv = (type, value) => cat(u16(type), u16(value.length), value);
const hex = (b) => b.toString("hex");

const NONE = Buffer.alloc(0);
const sub = (master, name, n = 32) => hkdf(master, NONE, `redseat/v2/${name}`, n);
const keyId = (master) => sub(master, "key-id", 8);

async function slot(passphrase, master, salt, { m = 65536, t = 3, p = 1, use = "keyring/lib_1" } = {}) {
  const secret = await argon2id({
    password: Buffer.from(passphrase.normalize("NFKC")), salt, memorySize: m, iterations: t, parallelism: p,
    hashLength: 32, outputType: "binary",
  });
  const start = cat([1], u32(m), u32(t), [p], salt);
  const wrap = hkdf(secret, NONE, cat("redseat/v2/password/wrap", [0], use), 32);
  const commit = hkdf(secret, NONE, cat("redseat/v2/password/commit", [0], use), 32);
  return cat(start, commit, gcm(wrap, Buffer.alloc(12), cat("redseat/v2/password", [0], start), master));
}

function header({ master, kind, subject, salt, log2 = 16, fields = [] }) {
  const body = cat(tlv(0x8001, Buffer.from(subject)), ...fields);
  return cat([0x89], "RSE2\r\n", [0x1a], [2, 1, log2, kind], u32(56 + body.length), keyId(master), salt, body);
}
function object(options, plain, head = header(options)) {
  const key = hkdf(sub(options.master, "content"), options.salt, cat("redseat/v2/object", [0], sha256(head)), 32);
  const size = 2 ** (options.log2 ?? 16);
  const count = options.count ?? Math.max(1, Math.ceil(plain.length / size));
  const chunks = Array.from({ length: count }, (_, i) => {
    const nonce = cat(Buffer.alloc(3), u64(i), [i === count - 1 ? 1 : 0]);
    return gcm(key, nonce, NONE, plain.subarray(i * size, (i + 1) * size));
  });
  return { key, bytes: cat(head, ...chunks), headerLength: head.length, chunks: count };
}

/** A keyring with these entries, whatever they are, and a right mac. */
function signed(master, revision, entries) {
  const body = cat(...entries);
  const start = cat([0x89], "RSK2\r\n", [0x1a], [2, 1, 0, 0], u32(64 + body.length), keyId(master), u64(revision), body);
  return cat(start, hmac(sub(master, "keyring"), start));
}
function keyring({ master, revision, library, password, older = [], v1, extra = [] }) {
  const old = sub(master, "old-keys");
  const aad = (type, id) => cat("redseat/v2/old-keys", [0], u16(type), id);
  const entries = [tlv(0x0001, Buffer.from(library)), ...extra, tlv(0x8001, password)];
  for (const [key, nonce] of older)
    entries.push(tlv(0x8002, cat(keyId(key), nonce, gcm(old, nonce, aad(0x8002, keyId(key)), key))));
  if (v1) entries.push(tlv(0x8003, cat(v1.nonce, gcm(old, v1.nonce, aad(0x8003, NONE), cat(v1.file, v1.text)))));
  return signed(master, revision, entries);
}

const sealed = (master, name, context, nonce, data) =>
  "v2." + cat(keyId(master), nonce, gcm(sub(master, name), nonce, cat(`redseat/v2/${name}`, [0], context), data)).toString("base64url");

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function recovery(master) {
  const check = sha256(cat("redseat/v2/recovery", [0, 2], master)).subarray(0, 2);
  let bits = BigInt("0x" + hex(cat([2], master, check))), text = "";
  for (let i = 0; i < 56; i++) { text = ALPHABET[Number(bits & 31n)] + text; bits >>= 5n; }
  return text.match(/.{4}/g).join("-");
}

// ---------------------------------------------------------------------------------------------
const master = fixed("master", 32), former = fixed("former master", 32);
const PASS = "correct horse battery staple";
const out = { about: "Made by tools/vectors/v2/gen.mjs from docs/FORMAT_V2.md. Bytes are in hexadecimal." };

out.keys = [master, former].map((m) => ({
  master: hex(m), keyId: hex(keyId(m)),
  ...Object.fromEntries(["content", "text", "record", "dedup", "search", "keyring", "old-keys"].map((n) => [n, hex(sub(m, n))])),
}));

const mainSlot = await slot(PASS, master, fixed("slot salt", 16));
const backupMaster = fixed("backup master", 32);
const backupSlot = await slot(PASS, backupMaster, fixed("backup salt", 16), { use: "backup" });
out.passwordSlots = [
  { passphrase: PASS, master: hex(master), slot: hex(mainSlot) },
  // A ligature, a full-width letter and an accent in two characters: NFKC gives "file A é".
  { passphrase: "\uFB01le \uFF21 e\u0301", nfkc: hex(Buffer.from("file A \u00E9")), master: hex(master),
    slot: hex(await slot("\uFB01le \uFF21 e\u0301", master, fixed("slot salt 2", 16))) },
  { passphrase: "  spaces kept  ", master: hex(master), slot: hex(await slot("  spaces kept  ", master, fixed("slot salt 3", 16))) },
  // The lowest cost a reader takes, and several lanes.
  { passphrase: PASS, master: hex(master), slot: hex(await slot(PASS, master, fixed("slot salt 4", 16), { m: 19456, t: 2 })) },
  { passphrase: PASS, master: hex(master), slot: hex(await slot(PASS, master, fixed("slot salt 5", 16), { m: 19456, t: 2, p: 4 })) },
  { passphrase: PASS, master: hex(backupMaster), use: "backup", slot: hex(backupSlot) },
];
for (const s of out.passwordSlots) s.use ??= "keyring/lib_1";

const describe = (options, plain, full = true) => {
  const o = object(options, plain);
  return {
    kind: options.kind, subject: options.subject, master: hex(options.master), chunkLog2: options.log2 ?? 16,
    plainSize: plain.length, plainSha256: hex(sha256(plain)), headerLength: o.headerLength, chunks: o.chunks,
    objectKey: hex(o.key), storedSize: o.bytes.length, storedSha256: hex(sha256(o.bytes)),
    ...(full ? { stored: hex(o.bytes) } : { storedHeader: hex(o.bytes.subarray(0, o.headerLength)) }),
  };
};
const media = (salt, extra = {}) => ({ master, kind: 1, subject: "media/V1StGXR8_Z5jdHi6B-myT", salt: fixed(salt, 32), ...extra });
const infos = Buffer.from('{"name":"a.jpg"}');
out.pattern = "plain byte i = (i * 31 + (i >> 8) + 7) & 255, for the objects that don't say otherwise";
out.objects = [
  { name: "empty", ...describe(media("o0"), pattern(0)) },
  { name: "one byte", ...describe(media("o1"), pattern(1)) },
  { name: "small chunks, one byte short of one", ...describe(media("o2", { log2: 12 }), pattern(4095)) },
  { name: "small chunks, exactly one", ...describe(media("o3", { log2: 12 }), pattern(4096)) },
  { name: "small chunks, one byte over", ...describe(media("o4", { log2: 12 }), pattern(4097)) },
  { name: "small chunks, exactly two", ...describe(media("o5", { log2: 12 }), pattern(8192)) },
  { name: "64 KiB chunks, exactly three", ...describe(media("o6"), pattern(196608), false) },
  { name: "64 KiB chunks, 300 chunks and a bit", ...describe(media("o7"), pattern(300 * 65536 + 5), false) },
  { name: "image", ...describe({ master, kind: 2, subject: "series/s1.clearlogo", salt: fixed("o8", 32) }, pattern(100)) },
  { name: "image of an episode, older master key", ...describe({ master: former, kind: 2, subject: "series/s1/2.5.still", salt: fixed("o9", 32) }, pattern(100)) },
  { name: "unknown field that isn't critical", ...describe(media("o10", { fields: [] }), pattern(3)) },
  { name: "backup with a password", passphrase: PASS, plain: hex(cat(u32(infos.length), infos, "file")),
    infos: infos.toString(), file: hex(Buffer.from("file")),
    ...describe({ master: backupMaster, kind: 3, subject: "backup/b1", salt: fixed("o11", 32), fields: [tlv(0x8002, backupSlot)] }, cat(u32(infos.length), infos, "file")) },
  { name: "backup without infos", passphrase: PASS, plain: hex(cat(u32(0), "db")), infos: "", file: hex(Buffer.from("db")),
    ...describe({ master: backupMaster, kind: 3, subject: "backup/b2", salt: fixed("o12", 32), fields: [tlv(0x8002, backupSlot)] }, cat(u32(0), "db")) },
];
// Fields go by type: one under 0x8000 comes before the subject.
{
  const plain = pattern(3), salt = fixed("o10", 32);
  const body = cat(tlv(0x0007, Buffer.from("later")), tlv(0x8001, Buffer.from("media/V1StGXR8_Z5jdHi6B-myT")));
  const head = cat([0x89], "RSE2\r\n", [0x1a], [2, 1, 16, 1], u32(56 + body.length), keyId(master), salt, body);
  const key = hkdf(sub(master, "content"), salt, cat("redseat/v2/object", [0], sha256(head)), 32);
  const bytes = cat(head, gcm(key, cat(Buffer.alloc(11), [1]), NONE, plain));
  Object.assign(out.objects.find((o) => o.name.startsWith("unknown")), {
    headerLength: head.length, objectKey: hex(key), storedSize: bytes.length, storedSha256: hex(sha256(bytes)), stored: hex(bytes),
  });
}

const v1 = { nonce: fixed("v1 nonce", 12), file: fixed("v1 file key", 32), text: fixed("v1 text key", 32) };
const base = { master, library: "lib_1", password: mainSlot };
const rings = {
  new: keyring({ ...base, revision: 1 }),
  migrating: keyring({ ...base, revision: 2, v1 }),
  rotated: keyring({ ...base, revision: 7, older: [[former, fixed("old nonce", 12)]], v1, extra: [tlv(0x0009, Buffer.from("kept"))] }),
};
out.keyrings = [
  { name: "new library", passphrase: PASS, library: "lib_1", revision: 1, master: hex(master), older: [], keyring: hex(rings.new) },
  { name: "during the migration", passphrase: PASS, library: "lib_1", revision: 2, master: hex(master), older: [],
    v1File: hex(v1.file), v1Text: hex(v1.text), keyring: hex(rings.migrating) },
  { name: "after a new master key, with an unknown entry", passphrase: PASS, library: "lib_1", revision: 7, master: hex(master),
    older: [hex(former)], v1File: hex(v1.file), v1Text: hex(v1.text), keyring: hex(rings.rotated) },
];

const text = (m, type, t, n) => ({ type, text: t, master: hex(m), encrypted: sealed(m, "text", type, fixed(n, 12), Buffer.from(t)) });
out.texts = [text(master, "tag", "Été", "t1"), text(master, "episode", "Pilot", "t2"), text(former, "serie", "映画 🎬", "t3")];
const json = '{"name":"IMG_0001.HEIC","mimetype":"image/heic","lat":48.85,"long":2.35,"sha256":"' + hex(sha256(pattern(1))) + '","later":[1,null]}';
out.records = [{ media: "V1StGXR8_Z5jdHi6B-myT", json, master: hex(master),
  encrypted: sealed(master, "record", "media/V1StGXR8_Z5jdHi6B-myT", fixed("r1", 12), Buffer.from(json)) }];
out.keyedHashes = [pattern(0), pattern(1)].map((p) => ({ master: hex(master), sha256: hex(sha256(p)),
  hash: "h2." + cat(keyId(master), hmac(sub(master, "dedup"), sha256(p))).toString("base64url") }));
out.recoveryKeys = [
  { master: hex(master), written: recovery(master) },
  { master: hex(master), written: " " + recovery(master).toLowerCase().replaceAll("-", "\t").replaceAll("0", "o").replaceAll("1", "l") + "\r\n" },
  { master: hex(master), written: recovery(master).replaceAll("-", "").replaceAll("1", "I") },
  { master: hex(Buffer.alloc(32)), written: recovery(Buffer.alloc(32)) },
  { master: hex(Buffer.alloc(32, 255)), written: recovery(Buffer.alloc(32, 255)) },
];

// Sizes: stored without the header, and plain. An error in place of `plain` when it's impossible.
const max = 2 ** 32;
out.sizes = [
  ...[0, 1, 65535, 65536, 65537, 131072, 5e9, max * 65536].map((plain) => ({ chunkLog2: 16, plain, stored: plain + 16 * Math.max(1, Math.ceil(plain / 65536)) })),
  { chunkLog2: 20, plain: max * 2 ** 20, stored: max * (2 ** 20 + 16) },
  ...[[0, "Truncated"], [15, "Truncated"], [65553, "Truncated"], [65552 + 16, "Truncated"], [max * 65552 + 17, "InvalidFormat"]]
    .map(([stored, error]) => ({ chunkLog2: 16, stored, error })),
];
// What must be refused. `set` puts bytes at an offset, `cut` keeps the first bytes, `add` appends.
const of = (name) => out.objects.find((o) => o.name === name);
const two = of("small chunks, exactly two"), H = two.headerLength, one = of("one byte");
const bad = (on, name, error, edit) => ({ on, name, error, ...edit });
const set = (at, bytes) => ({ set: [[at, hex(Buffer.from(bytes))]] });
out.refusedObjects = [
  bad(one.name, "no magic", "NotEncryptedV2", set(0, [0])),
  bad(one.name, "version 3", "Unsupported", set(8, [3])),
  bad(one.name, "suite 2", "Unsupported", set(9, [2])),
  bad(one.name, "chunks of 2 KiB", "InvalidFormat", set(10, [11])),
  bad(one.name, "chunks of 2 MiB", "InvalidFormat", set(10, [21])),
  bad(one.name, "chunk size changed", "Damaged", set(10, [17])),
  bad(one.name, "kind changed", "WrongObject", set(11, [2])),
  bad(one.name, "unknown kind", "Unsupported", set(11, [9])),
  bad(one.name, "header too short", "InvalidFormat", set(12, u32(55))),
  bad(one.name, "header too long", "InvalidFormat", set(12, u32(65537))),
  bad(one.name, "field past the header", "InvalidFormat", set(58, u16(500))),
  bad(one.name, "unknown key", "WrongKey", set(16, [0])),
  bad(one.name, "salt changed", "Damaged", set(24, [0])),
  bad(one.name, "unknown critical field", "Unsupported", set(56, u16(0x8fff))),
  bad(one.name, "subject changed", "WrongObject", set(66, Buffer.from("X"))),
  bad(one.name, "data changed", "Damaged", set(one.headerLength, [0])),
  bad(one.name, "data cut", "Truncated", { cut: one.storedSize - 2 }),
  bad(one.name, "header cut", "Truncated", { cut: 40 }),
  bad(two.name, "last chunk missing", "Truncated or Damaged", { cut: H + 4112 }),
  bad(two.name, "last chunk cut", "Truncated or Damaged", { cut: H + 4112 + 10 }),
  bad(two.name, "chunks exchanged", "Damaged", { swapChunks: [0, 1] }),
  bad(two.name, "bytes after the end", "Truncated or Damaged", { add: "00" }),
];
out.refusedKeyrings = [
  bad("new library", "wrong passphrase", "WrongPassphrase", { passphrase: "correct horse battery stapl" }),
  bad("new library", "revision changed", "Damaged", set(31, [9])),
  bad("new library", "key id changed", "WrongKey", set(16, [0])),
  bad("new library", "reserved bytes used", "InvalidFormat", set(10, [1])),
  bad("new library", "another magic", "NotEncryptedV2", set(4, [0x45])),
  bad("new library", "version 3", "Unsupported", set(8, [3])),
  bad("new library", "version 3, too short", "InvalidFormat", { ...set(8, [3]), cut: 63 }),
  bad("new library", "cut", "InvalidFormat", { cut: rings.new.length - 1 }),
  bad("new library", "4 GiB of memory asked", "KdfLimits", set(32 + 9 + 4 + 1, u32(4194304))),
  bad("new library", "8 MiB of memory asked", "KdfLimits", set(32 + 9 + 4 + 1, u32(8192))),
  bad("new library", "one pass of 19 MiB asked", "KdfLimits", { set: [[46, hex(u32(19456))], [50, hex(u32(1))]] }),
  bad("new library", "5 passes of 1 GiB asked", "KdfLimits", { set: [[46, hex(u32(1048576))], [50, hex(u32(5))]] }),
  bad("new library", "wrapped key changed", "Damaged", set(45 + 60, [0])),
  bad("new library", "empty passphrase", "InvalidFormat", { passphrase: "" }),
  bad("new library", "passphrase of 1026 bytes", "InvalidFormat", { passphrase: "é".repeat(513) }),
  bad("new library", "another recovery key", "WrongKey", { recovery: recovery(former) }),
  bad("new library", "unknown KDF", "Unsupported", set(32 + 9 + 4, [2])),
  bad("new library", "salt changed", "WrongPassphrase", set(32 + 9 + 4 + 10, [0])),
];
// Keyrings with a right mac that must be refused all the same. They are opened with the recovery key too.
const lib = tlv(0x0001, Buffer.from("lib_1")), pw = tlv(0x8001, mainSlot), old = sub(master, "old-keys");
const olderEntry = (key, id = keyId(key), aad = 0x8002) => tlv(0x8002, cat(id, fixed("old nonce", 12),
  gcm(old, fixed("old nonce", 12), cat("redseat/v2/old-keys", [0], u16(aad), id), key)));
out.refusedSignedKeyrings = [
  ["revision 0", "InvalidFormat", 0, [lib, pw]],
  ["entries out of order", "InvalidFormat", 1, [pw, lib]],
  ["no library", "InvalidFormat", 1, [pw]],
  ["an empty library id", "InvalidFormat", 1, [tlv(1, NONE), pw]],
  ["no password slot", "InvalidFormat", 1, [lib]],
  ["two password slots", "InvalidFormat", 1, [lib, pw, pw]],
  ["a short password slot", "InvalidFormat", 1, [lib, tlv(0x8001, mainSlot.subarray(1))]],
  ["an unknown critical entry", "Unsupported", 1, [lib, pw, tlv(0x8fff, NONE)]],
  ["an unknown critical entry in place of the password slot", "Unsupported", 1, [lib, tlv(0x8fff, NONE)]],
  ["the same older key twice", "InvalidFormat", 1, [lib, pw, olderEntry(former), olderEntry(former)]],
  ["the current key among the older ones", "InvalidFormat", 1, [lib, pw, olderEntry(master)]],
  ["257 older keys", "InvalidFormat", 1, [lib, pw, ...Array.from({ length: 257 }, (_, i) => olderEntry(fixed(`older ${i}`, 32)))]],
  ["an older key under another id", "Damaged", 1, [lib, pw, olderEntry(former, fixed("id", 8))]],
  ["an older key that doesn't decrypt", "Damaged", 1, [lib, pw, olderEntry(former, undefined, 0x8003)]],
].map(([name, error, revision, entries]) => ({ name, error, recovery: recovery(master), passphrase: PASS, keyring: hex(signed(master, revision, entries)) }));
// The slot of a backup, and the one of another library, put in the keyring of this one.
const other = await slot(PASS, former, fixed("other salt", 16), { use: "keyring/lib_2" });
out.refusedSignedKeyrings.push(
  { name: "the slot of a backup", error: "WrongPassphrase", passphrase: PASS, keyring: hex(signed(backupMaster, 9, [lib, tlv(0x8001, backupSlot)])) },
  { name: "the slot of another library", error: "WrongPassphrase", passphrase: PASS, keyring: hex(signed(former, 9, [lib, tlv(0x8001, other)])) },
);
// What a device remembers, and the keyring it is then shown.
const remembers = (master, revision, v1Dropped) => ({ keyId: hex(keyId(master)), revision, v1Dropped });
out.rollbacks = [
  { name: "the same keyring again", remembers: remembers(master, 2, false), keyring: "during the migration", accepted: true },
  { name: "an older revision", remembers: remembers(master, 3, false), keyring: "during the migration", accepted: false },
  { name: "v1 keys back", remembers: remembers(master, 1, true), keyring: "during the migration", accepted: false },
  { name: "a new key that follows the one known", remembers: remembers(former, 6, false), keyring: "after a new master key, with an unknown entry", accepted: true },
  { name: "a higher revision under a former key", remembers: remembers(former, 1, false), keyring: "during the migration", accepted: false },
];
// Objects made whole, as their header is part of the key.
const subj = tlv(0x8001, Buffer.from("media/m"));
const made = (name, error, fields, { kind = 1, key = master, plain = pattern(3), ...more } = {}) => {
  const body = cat(...fields), salt = fixed(name, 32);
  const head = cat([0x89], "RSE2\r\n", [0x1a], [2, 1, 12, kind], u32(56 + body.length), keyId(key), salt, body);
  return { name, error, kind, subject: kind === 3 ? "backup/b" : "media/m", passphrase: PASS,
    stored: hex(object({ master: key, salt, log2: 12, ...more }, plain, head).bytes) };
};
const bsubj = tlv(0x8001, Buffer.from("backup/b")), bslot = tlv(0x8002, backupSlot), b3 = { kind: 3, key: backupMaster };
out.refusedMadeObjects = [
  made("no field", "InvalidFormat", []),
  made("fields out of order", "InvalidFormat", [subj, tlv(7, NONE)]),
  made("a field twice", "InvalidFormat", [subj, subj]),
  made("an empty subject", "InvalidFormat", [tlv(0x8001, NONE)]),
  made("a subject that isn't UTF-8", "InvalidFormat", [tlv(0x8001, [0xff])]),
  made("bytes after the fields", "InvalidFormat", [subj, Buffer.alloc(3)]),
  made("a media with a password", "InvalidFormat", [subj, tlv(0x8002, mainSlot)]),
  made("an empty second chunk", "Truncated", [subj], { plain: pattern(4096), count: 2 }),
  made("a backup without password", "InvalidFormat", [bsubj], b3),
  made("a backup under another key", "WrongKey", [bsubj, bslot], { kind: 3 }),
  made("a backup of 3 bytes", "InvalidFormat", [bsubj, bslot], b3),
  made("infos longer than the backup", "InvalidFormat", [bsubj, bslot], { ...b3, plain: cat(u32(5), "abcd") }),
  made("infos over 16 MiB", "InvalidFormat", [bsubj, bslot], { ...b3, plain: cat(u32(16777217), "abcd") }),
];
const sealedRecord = (json, media = "m") => sealed(master, "record", `media/${media}`, fixed("bad record", 12), Buffer.from(json));
out.refusedRecords = [
  { name: "of another media", media: "m", encrypted: sealedRecord("{}", "n"), error: "Damaged" },
  { name: "not an object", media: "m", encrypted: sealedRecord("[1]"), error: "InvalidFormat" },
  { name: "not JSON", media: "m", encrypted: sealedRecord("{"), error: "InvalidFormat" },
  { name: "not UTF-8", media: "m", encrypted: sealedRecord([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]), error: "InvalidFormat" },
];
out.refusedTexts = [
  { type: "tag", encrypted: out.texts[0].encrypted.replace(/.$/, "+"), error: "InvalidFormat", name: "a character of base64" },
  { type: "tag", encrypted: out.texts[0].encrypted + "AAA".slice(out.texts[0].encrypted.length % 4 ? 0 : 2), error: "InvalidFormat or Damaged", name: "characters added" },
  { type: "tag", encrypted: unused(out.texts), error: "InvalidFormat", name: "unused bits that aren't zero" },
  { type: "person", encrypted: out.texts[0].encrypted, error: "Damaged", name: "another item type" },
  { type: "tag", encrypted: out.texts[0].encrypted + "=", error: "InvalidFormat", name: "padding" },
  { type: "tag", encrypted: "v2.AAAA", error: "InvalidFormat", name: "too short" },
  { type: "tag", encrypted: "Holidays", error: "NotEncryptedV2", name: "not encrypted" },
  { type: "tag", encrypted: "v2." + Buffer.alloc(40).toString("base64url"), error: "WrongKey", name: "unknown key" },
];
function unused(texts) {
  const t = texts.find((x) => x.type === "tag").encrypted, letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  if ((t.length - 3) % 4 === 0) throw new Error("this text has no unused bits");
  return t.slice(0, -1) + letters[letters.indexOf(t.at(-1)) + 1];
}
const good = recovery(master);
out.refusedRecoveryKeys = [good.slice(0, -1), good.replace(/^./, "Z"), good.slice(0, -1) + (good.endsWith("0") ? "1" : "0"), good.replace(/^./, "U"), ""];

writeFileSync(process.argv[2] ?? "v2.json", JSON.stringify(out, null, 1) + "\n");
console.log("master", hex(master), "recovery", good);
