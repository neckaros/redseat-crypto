// Generates known-answer vectors from the unmodified TS client code
// (packages/api/src/encryption.ts + crypto.ts at redseat-svelte HEAD).
import {
    deriveKey, encryptBuffer, decryptBuffer, encryptText, decryptText,
    encryptFile, decryptFile, decryptFileThumb, encryptFilename,
} from './encryption.ts';
import { readFileSync } from 'node:fs';

const hex = (b: ArrayBuffer | Uint8Array) => Buffer.from(b instanceof Uint8Array ? b : new Uint8Array(b)).toString('hex');
const unhex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'));
const pattern = (len: number, seed: number) => {
    const a = new Uint8Array(len);
    for (let i = 0; i < len; i++) a[i] = (i * 7 + seed * 13 + 3) % 256;
    return a;
};

const iv = unhex('000102030405060708090a0b0c0d0e0f');
const passwords = ['', 'test', 'test-password-123', 'redseat-vectors', 'unicode �世界🌍'];

// Key derivation: TS keys are not extractable, so each key is pinned by a
// ciphertext under a fixed IV (the Rust test derives, encrypts, compares).
const keys: any[] = [];
for (const password of passwords) {
    for (const type of ['file', 'text'] as const) {
        const key = await deriveKey(password, type);
        const buffers = [];
        for (const len of [0, 1, 16, 33]) {
            buffers.push({ plaintext: hex(pattern(len, 4)), ciphertext: hex(await encryptBuffer(key, iv, pattern(len, 4))) });
        }
        keys.push({ password, type, iv: hex(iv), buffers });
    }
}

const textKey = await deriveKey('redseat-vectors', 'text');
const fileKey = await deriveKey('redseat-vectors', 'file');
const texts: any[] = [];
for (const text of ['', 'a', 'Hello, World! This is a test message.', 'Hello 世界! 🌍 �mojis', 'folder/sub folder/photo 2024.jpg']) {
    const encrypted = await encryptText(textKey, text);
    if ((await decryptText(textKey, encrypted)) !== text) throw new Error('ts text roundtrip');
    texts.push({ password: 'redseat-vectors', text, encrypted });
}

const filenames: any[] = [];
for (const filename of ['photo.jpg', 'Vid�o de vacances 2024.mp4']) {
    filenames.push({ password: 'redseat-vectors', filename, iv: hex(iv), encrypted: await encryptFilename(fileKey, filename, iv) });
}

const files: any[] = [];
const fileCases = [
    { name: 'ts file with thumb', len: 1000, thumbLen: 300, thumbMime: 'image/jpeg', mime: 'image/png', filename: 'img.png' },
    { name: 'ts file with empty thumb', len: 17, thumbLen: 0, thumbMime: '', mime: 'application/pdf', filename: 'doc.pdf' },
    { name: 'ts empty file', len: 0, thumbLen: 20, thumbMime: 'image/webp', mime: 'text/plain', filename: 'empty.txt' },
];
for (const c of fileCases) {
    const buffer = pattern(c.len, 1);
    const thumb = pattern(c.thumbLen, 2);
    const enc = await encryptFile(fileKey, { filename: c.filename, buffer, thumb, thumbMime: c.thumbMime, mime: c.mime });
    files.push({
        name: c.name, password: 'redseat-vectors', plaintext_len: c.len, plaintext_seed: 1,
        thumb: hex(thumb), thumb_mime: c.thumbMime, mime: c.mime, filename: c.filename,
        result_filename: enc.filename, result_ivb64: enc.ivb64, result_thumbsize: enc.thumbsize,
        blob: hex(enc.blob),
    });
}

// Cross-check: the TS reader on every server-written CBC vector.
const server = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const tsReadsServer: any[] = [];
for (const v of server.cbc_file) {
    const key = await deriveKey(v.password, 'file');
    const blob = unhex(v.ciphertext);
    const plain = new Uint8Array(await decryptFile(key, blob.slice().buffer));
    const thumb = new Uint8Array(await decryptFileThumb(key, blob.slice().buffer));
    const okFile = hex(plain) === hex(pattern(v.plaintext_len, v.plaintext_seed));
    const okThumb = hex(thumb) === (v.thumb ? v.thumb.data : '');
    if (!okFile || !okThumb) throw new Error('TS cannot read server vector ' + v.name);
    tsReadsServer.push({ name: v.name, file_ok: okFile, thumb_ok: okThumb });
}

console.log(JSON.stringify({
    source: 'unmodified redseat-svelte packages/api/src/encryption.ts + crypto.ts (HEAD), run with bun',
    pattern: 'byte i = (i * 7 + seed * 13 + 3) % 256',
    keys, texts, filenames, files, ts_reads_server: tsReadsServer,
}, null, 2));
