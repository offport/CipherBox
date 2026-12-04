/* Core round-trip, tamper and cross-check tests.  Run:  node tests/roundtrip.js
   Encrypts with the same core.js the page uses, decrypts with core.js and with decrypt.py. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const core = require("../src/core.js");
const { argon2id } = require("../src/vendor/argon2.umd.min.js");

const CHUNK = core.CHUNK;
const rnd = (n) => { const b = Buffer.alloc(n); for (let o = 0; o < n; o += 65536) crypto.getRandomValues(b.subarray(o, Math.min(n, o + 65536))); return b; };
const memSink = () => { const parts = []; return { write: async (u) => { parts.push(Buffer.from(u)); }, blob: () => new Blob(parts) }; };
const memOut = () => {
  const files = {}, dirs = [];
  return { files, dirs, dir: async (p) => dirs.push(p),
    file: async (p, size, mtime) => { const parts = []; return { write: async (u) => parts.push(Buffer.from(u)), close: async () => { files[p] = { data: Buffer.concat(parts), size, mtime }; } }; } };
};
const entry = (p, data, mtime = 1700000000000) => ({ path: p, type: "file", blob: new Blob([data]), mtime });
const rejects = (fn, code) => assert.rejects(fn, (e) => { assert.equal(e.code, code, `expected ${code}, got ${e.code}: ${e.message}`); return true; });

(async () => {
  const pw = "correct horse café ✓";
  const data = {
    "empty.bin": Buffer.alloc(0),
    "small.txt": Buffer.from("hello CipherBox"),
    "folder/exact-one-chunk.bin": rnd(CHUNK),
    "folder/sub/three-and-a-bit.bin": rnd(3 * CHUNK + 12345),
    "ünï/名前.txt": Buffer.from("unicode path"),
  };
  const entries = Object.entries(data).map(([p, d]) => entry(p, d));
  entries.push({ path: "folder/empty-dir", type: "dir", mtime: 0 });

  for (const mode of ["argon2id", "pbkdf2"]) {
    const sink = memSink();
    const info = await core.encrypt(entries, pw, sink, { argon2id, forcePbkdf2: mode === "pbkdf2" });
    assert.equal(info.kdf, mode);
    const blob = sink.blob();
    const out = memOut();
    const res = await core.decrypt(blob, pw, out, { argon2id });
    assert.equal(res.files, 5);
    for (const [p, d] of Object.entries(data)) {
      assert.ok(out.files[p], "missing " + p);
      assert.ok(out.files[p].data.equals(d), "content differs: " + p);
      assert.equal(out.files[p].mtime, 1700000000000);
    }
    assert.deepEqual(out.dirs, ["folder/empty-dir"]);
    console.log(`ok  round trip (${mode}), ${blob.size} bytes`);

    await rejects(() => core.decrypt(blob, pw + "x", memOut(), { argon2id }), "wrong-password");
    const buf = Buffer.from(await blob.arrayBuffer());
    const flip = (i) => { const b = Buffer.from(buf); b[i] ^= 1; return new Blob([b]); };
    await rejects(() => core.decrypt(flip(12), pw, memOut(), { argon2id }), mode === "argon2id" ? "wrong-password" : "wrong-password");
    await rejects(() => core.decrypt(flip(200), pw, memOut(), { argon2id }), "damaged");
    await rejects(() => core.decrypt(flip(buf.length - 1), pw, memOut(), { argon2id }), "damaged");
    // truncation: drop the last chunk, and drop half of it
    const ct = CHUNK + core.TAG_LEN, head = core.HEADER_LEN + core.MAC_LEN;
    await rejects(() => core.decrypt(new Blob([buf.subarray(0, head + 2 * ct)]), pw, memOut(), { argon2id }), "damaged");
    await rejects(() => core.decrypt(new Blob([buf.subarray(0, buf.length - 100)]), pw, memOut(), { argon2id }), "damaged");
    // reordering: swap chunk 0 and chunk 1
    const sw = Buffer.from(buf); buf.copy(sw, head, head + ct, head + 2 * ct); buf.copy(sw, head + ct, head, head + ct);
    await rejects(() => core.decrypt(new Blob([sw]), pw, memOut(), { argon2id }), "damaged");
    // appended junk
    await rejects(() => core.decrypt(new Blob([buf, Buffer.alloc(40)]), pw, memOut(), { argon2id }), "damaged");
    console.log(`ok  wrong password, bit flips, truncation, reordering, appended data (${mode})`);

    // cross-check with the independent Python decryptor
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cbox-"));
    const f = path.join(tmp, "t.cbox"), outDir = path.join(tmp, "out");
    fs.writeFileSync(f, buf);
    try {
      execFileSync("python", [path.join(__dirname, "..", "decrypt.py"), f, outDir], { env: { ...process.env, CIPHERBOX_PASSWORD: pw, PYTHONUTF8: "1" }, stdio: "pipe" });
      for (const [p, d] of Object.entries(data)) assert.ok(fs.readFileSync(path.join(outDir, ...p.split("/"))).equals(d), "python content differs: " + p);
      assert.ok(fs.statSync(path.join(outDir, "folder", "empty-dir")).isDirectory());
      let bad = false;
      try { execFileSync("python", [path.join(__dirname, "..", "decrypt.py"), f, outDir + "2"], { env: { ...process.env, CIPHERBOX_PASSWORD: "nope" }, stdio: "pipe" }); } catch (e) { bad = true; }
      assert.ok(bad && !fs.existsSync(outDir + "2"), "python must reject a wrong password and leave nothing behind");
      console.log(`ok  decrypt.py opens it and rejects a wrong password (${mode})`);
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  }

  // single one-byte file and an exactly-chunk-sized payload boundary
  for (const n of [1, CHUNK - 20 - 1 - "a".length - 0, CHUNK * 2]) {
    const d = rnd(Math.max(0, n)), sink = memSink(), out = memOut();
    await core.encrypt([entry("a", d)], "pw-12345678", sink, { argon2id, forcePbkdf2: true });
    await core.decrypt(sink.blob(), "pw-12345678", out, {});
    assert.ok(out.files.a.data.equals(d));
  }
  console.log("ok  chunk boundary sizes");
  await rejects(() => core.decrypt(new Blob([Buffer.from("just some text file, long enough to pass the size check ".repeat(4))]), "x", memOut(), {}), "not-cipherbox");
  console.log("ok  rejects a file that is not CipherBox\nALL PASSED");
})().catch((e) => { console.error("FAILED:", e); process.exit(1); });
