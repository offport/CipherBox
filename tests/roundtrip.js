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
  console.log("ok  rejects a file that is not CipherBox");

  const root = path.join(__dirname, "..");
  execFileSync("python", [path.join(root, "build.py"), "--check"], { stdio: "pipe" });
  assert.equal(fs.readFileSync(path.join(root, "cipherbox.html.sha256"), "utf8").split(" ")[0],
    require("node:crypto").createHash("sha256").update(fs.readFileSync(path.join(root, "cipherbox.html"))).digest("hex"), "stale fingerprint");
  console.log("ok  built page and fingerprint are current");

  // names: nothing is stored that a reader cannot open, and no two entries share an output path
  for (const bad of ["a\\b", "c\u0001", "..", "x//y"])
    await rejects(() => core.encrypt([entry(bad, "z")], "pw-12345678", memSink(), { forcePbkdf2: true }), "bad-path");
  const nm = core.namer();
  assert.deepEqual(["a?.txt", "a*.txt", "A_.TXT", "x", "x/y.txt", "X/z", "d\\e"].map((p) => nm.place(p).join("/")),
    ["a_.txt", "a_ (2).txt", "A_ (3).TXT", "x", "x (2)/y.txt", "X (3)/z", "d_e"]);
  assert.throws(() => core.namer().place("../up"));
  console.log("ok  unstorable names refused; clashing names are kept apart");

  // files made by the previous version (backslash, control character, clashing names) still open, both ways
  const want = ["backslash", "question", "star", "upper", "control", "file x", "inside x"];
  for (const kind of ["argon2id", "pbkdf2"]) {
    const file = path.join(__dirname, `legacy-v1-${kind}.cbox`), names = core.namer(), out = memOut();
    await core.decrypt(new Blob([fs.readFileSync(file)]), "legacy-password-1",
      { dir: out.dir, file: (p, s, m) => out.file(names.place(p).join("/"), s, m) }, { argon2id });
    assert.deepEqual(Object.values(out.files).map((f) => f.data.toString()).sort(), [...want].sort());
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cbox-old-")), dir = path.join(tmp, "out");
    try {
      execFileSync("python", [path.join(root, "decrypt.py"), file, dir], { env: { ...process.env, CIPHERBOX_PASSWORD: "legacy-password-1" }, stdio: "pipe" });
      for (const [p, f] of Object.entries(out.files)) assert.equal(fs.readFileSync(path.join(dir, ...p.split("/")), "utf8"), f.data.toString(), p);
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  }
  console.log("ok  older .cbox files open in core.js and decrypt.py with every file kept");

  // decrypt.py removes only the folder it made itself, also on Ctrl+C
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cbox-py-"));
  try {
    const script = `
import os, sys
sys.path.insert(0, sys.argv[1])
import decrypt
box, out = sys.argv[2], sys.argv[3]
def appear(prompt):
    os.makedirs(out)
    open(os.path.join(out, "keep.txt"), "w").write("mine")
    return "legacy-password-1"
decrypt.getpass.getpass = appear
sys.argv = ["decrypt.py", box, out]
try:
    decrypt.main()
except SystemExit:
    pass
assert os.path.exists(os.path.join(out, "keep.txt")), "deleted a folder it did not create"
def stop(*a):
    raise KeyboardInterrupt
decrypt.extract = stop
try:
    decrypt.decrypt(box, "legacy-password-1", out + "2")
except KeyboardInterrupt:
    pass
assert not os.path.exists(out + "2"), "left a folder behind after Ctrl+C"
`;
    const env = { ...process.env, PYTHONDONTWRITEBYTECODE: "1" }; delete env.CIPHERBOX_PASSWORD;
    execFileSync("python", ["-c", script, root, path.join(__dirname, "legacy-v1-pbkdf2.cbox"), path.join(tmp, "out")], { env, stdio: "pipe" });
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  console.log("ok  decrypt.py only removes its own folder, also when interrupted");

  const z = core.zipBuilder();
  for (let i = 0; i < 70000; i++) z.add("f" + i, [], 0, 0, 1700000000000);
  const zdir = fs.mkdtempSync(path.join(os.tmpdir(), "cbox-zip-"));
  try {
    fs.writeFileSync(path.join(zdir, "big.zip"), Buffer.from(await z.finish().arrayBuffer()));
    assert.equal(execFileSync("python", ["-c", "import sys,zipfile;print(len(zipfile.ZipFile(sys.argv[1]).namelist()))", path.join(zdir, "big.zip")]).toString().trim(), "70000");
  } finally { fs.rmSync(zdir, { recursive: true, force: true }); }
  console.log("ok  a ZIP with 70,000 entries keeps them all\nALL PASSED");
})().catch((e) => { console.error("FAILED:", e); process.exit(1); });
