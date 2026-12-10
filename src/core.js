/* Cipher Box core: the file format. No DOM in here, so the same code runs in
   the page and in the Node tests. See FORMAT.md for the byte layout. */
const CipherBoxCore = (() => {
  "use strict";
  const MAGIC = new TextEncoder().encode("CIPHRBOX");
  const VERSION = 1;
  const KDF_PBKDF2 = 1, KDF_ARGON2ID = 2;
  const HEADER_LEN = 55, MAC_LEN = 32, TAG_LEN = 16;
  const CHUNK_LOG2 = 20;                       // 1 MiB of plaintext per chunk
  const ARGON = { m: 65536, t: 3, p: 1 };      // 64 MiB, 3 passes
  const PBKDF2_ITER = 600000;
  const LIMITS = { m: 1048576, t: 16, p: 8, iter: 10000000 }; // refuse absurd headers
  const REC_END = 0, REC_FILE = 1, REC_DIR = 2;
  const enc = new TextEncoder(), dec = new TextDecoder("utf-8", { fatal: true });
  const subtle = globalThis.crypto.subtle;

  class CipherBoxError extends Error {
    constructor(code, message) { super(message); this.code = code; }
  }
  const fail = (code, msg) => { throw new CipherBoxError(code, msg); };

  const u32 = (dv, off, v) => dv.setUint32(off, v, false);
  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }
  const passwordBytes = (pw) => enc.encode(pw.normalize("NFC"));

  /* password + salt -> 32-byte master key */
  async function deriveMaster(password, kdfId, p1, p2, p3, salt, argon2id) {
    const pw = passwordBytes(password);
    if (kdfId === KDF_ARGON2ID) {
      if (!argon2id) fail("no-argon2", "This file needs Argon2id, which is not available in this browser.");
      if (p1 < 8 || p1 > LIMITS.m || p2 < 1 || p2 > LIMITS.t || p3 < 1 || p3 > LIMITS.p)
        fail("bad-header", "The file asks for unreasonable key settings. It may be damaged or hostile.");
      return await argon2id({ password: pw, salt, memorySize: p1, iterations: p2, parallelism: p3,
                              hashLength: 32, outputType: "binary" });
    }
    if (kdfId === KDF_PBKDF2) {
      if (p1 < 1000 || p1 > LIMITS.iter) fail("bad-header", "The file asks for unreasonable key settings. It may be damaged or hostile.");
      const k = await subtle.importKey("raw", pw, "PBKDF2", false, ["deriveBits"]);
      return new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: p1 }, k, 256));
    }
    fail("bad-header", "Unknown key method in the file header.");
  }

  /* master -> header MAC key and payload key, both bound to this file's nonce */
  async function subKeys(master, fileNonce) {
    const ikm = await subtle.importKey("raw", master, "HKDF", false, ["deriveBits"]);
    const bits = async (info) => new Uint8Array(await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: fileNonce, info: enc.encode(info) }, ikm, 256));
    const macKey = await subtle.importKey("raw", await bits("CipherBox v1 header"),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
    const payKey = await subtle.importKey("raw", await bits("CipherBox v1 payload"),
      { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    return { macKey, payKey };
  }

  /* 12-byte nonce: 11-byte big-endian chunk counter, then 1 on the last chunk */
  function nonce(counter, final) {
    const n = new Uint8Array(12), dv = new DataView(n.buffer);
    dv.setUint32(3, Math.floor(counter / 4294967296), false);
    dv.setUint32(7, counter >>> 0, false);
    n[11] = final ? 1 : 0;
    return n;
  }

  /* ── names ──────────────────────────────────────────────────────── */
  const BAD_CHARS = /[\\\u0000-\u001f]/g;             // never stored: backslash and control characters
  const RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

  /* one stored path segment -> a name every system can create. Never a separator, never "." or "..". */
  function safeSegment(seg) {
    if (seg === "" || seg === "." || seg === "..") fail("damaged", "Unsafe path inside the file.");
    seg = seg.replace(BAD_CHARS, "_").replace(/[<>:"|?*]/g, "_").replace(/[ .]+$/, "") || "_";
    return RESERVED.test(seg) ? "_" + seg : seg;
  }

  /* Hands out output paths so that two different stored entries never share one, also on
     systems that ignore letter case. Clashes become "name (2).ext". A folder keeps one name. */
  function namer() {
    const node = () => ({ kids: new Map(), used: new Set() });
    const root = node();
    let renamed = 0;
    return {
      get renamed() { return renamed; },
      place(path, isDir) {
        const segs = path.split("/"), out = [];
        let at = root;
        segs.forEach((seg, i) => {
          const dir = isDir || i < segs.length - 1, key = (dir ? "d:" : "f:") + seg;
          let kid = dir ? at.kids.get(key) : null;        // a file always gets its own name
          if (!kid) {
            const want = safeSegment(seg), dot = want.lastIndexOf(".");
            const stem = !dir && dot > 0 ? want.slice(0, dot) : want, ext = !dir && dot > 0 ? want.slice(dot) : "";
            let name = want;
            for (let n = 2; at.used.has(name.normalize("NFC").toLowerCase()); n++) name = stem + " (" + n + ")" + ext;
            if (name !== seg) renamed++;
            at.used.add(name.normalize("NFC").toLowerCase());
            kid = Object.assign(node(), { name });
            at.kids.set(key, kid);
          }
          out.push(kid.name); at = kid;
        });
        return out;
      },
    };
  }

  /* ── zip without compression, for browsers that cannot write a folder ─ */
  const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
  const crc32 = (crc, u) => { for (let i = 0; i < u.length; i++) crc = CRC[(crc ^ u[i]) & 255] ^ (crc >>> 8); return crc; };
  function zipBuilder() {
    const parts = [], central = []; let offset = 0;
    const dos = (ms) => { const d = ms > 0 ? new Date(ms) : new Date(); const y = Math.max(1980, d.getFullYear());
      return [(d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1), ((y - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()]; };
    function add(name, chunks, size, crc, mtime) {
      const nm = enc.encode(name), [tm, dt] = dos(mtime);
      if (nm.length > 65535 || size >= 0xffffffff || offset >= 0xffffffff) fail("zip-limit", "This is too large for a ZIP file. Save the files one at a time.");
      const lh = new DataView(new ArrayBuffer(30));
      lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true); lh.setUint16(8, 0, true);
      lh.setUint16(10, tm, true); lh.setUint16(12, dt, true); lh.setUint32(14, crc, true); lh.setUint32(18, size, true); lh.setUint32(22, size, true);
      lh.setUint16(26, nm.length, true); lh.setUint16(28, 0, true);
      const ch = new DataView(new ArrayBuffer(46));
      ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true); ch.setUint16(10, 0, true);
      ch.setUint16(12, tm, true); ch.setUint16(14, dt, true); ch.setUint32(16, crc, true); ch.setUint32(20, size, true); ch.setUint32(24, size, true);
      ch.setUint16(28, nm.length, true); ch.setUint32(38, name.endsWith("/") ? 0x10 : 0, true); ch.setUint32(42, offset, true);
      central.push(new Uint8Array(ch.buffer), nm);
      parts.push(new Uint8Array(lh.buffer), nm, ...chunks); offset += 30 + nm.length + size;
    }
    function finish() {
      const count = central.length / 2, cdSize = central.reduce((n, p) => n + p.length, 0);
      const tail = [];
      if (count >= 0xffff || offset >= 0xffffffff) {      // ZIP64 end records: more than 65,534 entries
        const z = new DataView(new ArrayBuffer(56));
        z.setUint32(0, 0x06064b50, true); z.setBigUint64(4, 44n, true); z.setUint16(12, 45, true); z.setUint16(14, 45, true);
        z.setBigUint64(24, BigInt(count), true); z.setBigUint64(32, BigInt(count), true);
        z.setBigUint64(40, BigInt(cdSize), true); z.setBigUint64(48, BigInt(offset), true);
        const l = new DataView(new ArrayBuffer(20));
        l.setUint32(0, 0x07064b50, true); l.setBigUint64(8, BigInt(offset + cdSize), true); l.setUint32(16, 1, true);
        tail.push(new Uint8Array(z.buffer), new Uint8Array(l.buffer));
      }
      const e = new DataView(new ArrayBuffer(22));
      e.setUint32(0, 0x06054b50, true); e.setUint16(8, Math.min(count, 0xffff), true); e.setUint16(10, Math.min(count, 0xffff), true);
      e.setUint32(12, cdSize, true); e.setUint32(16, Math.min(offset, 0xffffffff), true);
      return new Blob([...parts, ...central, ...tail, new Uint8Array(e.buffer)], { type: "application/zip" });
    }
    return { add, finish };
  }

  function recordHeader(type, path, size, mtime) {
    if (path.split("/").some((s) => s === "" || s === "." || s === ".." || s.search(BAD_CHARS) >= 0))
      fail("bad-path", "A file name cannot be stored: " + path);
    const p = enc.encode(path);
    if (p.length === 0 || p.length > 65535) fail("bad-path", "A file path is empty or too long: " + path);
    const h = new Uint8Array(3 + p.length + 16), dv = new DataView(h.buffer);
    h[0] = type; dv.setUint16(1, p.length, false); h.set(p, 3);
    dv.setBigUint64(3 + p.length, BigInt(size), false);
    dv.setBigInt64(11 + p.length, BigInt(Math.round(mtime || 0)), false);
    return h;
  }

  /**
   * entries: [{ path, type: "file"|"dir", blob, mtime }]   (blob needs .size and .slice().arrayBuffer())
   * sink:    { write(Uint8Array): Promise }
   * opts:    { argon2id, onProgress(doneBytes, totalBytes), signal: { aborted } }
   */
  async function encrypt(entries, password, sink, opts = {}) {
    const CHUNK = 1 << CHUNK_LOG2;
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const fileNonce = crypto.getRandomValues(new Uint8Array(16));
    let kdfId = KDF_ARGON2ID, p1 = ARGON.m, p2 = ARGON.t, p3 = ARGON.p, master;
    try {
      if (!opts.argon2id || opts.forcePbkdf2) throw new Error("no argon2");
      master = await deriveMaster(password, kdfId, p1, p2, p3, salt, opts.argon2id);
    } catch (e) {            // WebAssembly blocked or out of memory: fall back to the built-in method
      kdfId = KDF_PBKDF2; p1 = PBKDF2_ITER; p2 = 0; p3 = 0;
      master = await deriveMaster(password, kdfId, p1, p2, p3, salt, null);
    }
    const header = new Uint8Array(HEADER_LEN), dv = new DataView(header.buffer);
    header.set(MAGIC, 0); header[8] = VERSION; header[9] = kdfId;
    u32(dv, 10, p1); u32(dv, 14, p2); u32(dv, 18, p3);
    header.set(salt, 22); header[38] = CHUNK_LOG2; header.set(fileNonce, 39);
    const { macKey, payKey } = await subKeys(master, fileNonce);
    const mac = new Uint8Array(await subtle.sign("HMAC", macKey, header));
    await sink.write(concat(header, mac));

    const total = entries.reduce((n, e) => n + (e.type === "file" ? e.blob.size : 0), 0);
    let done = 0, counter = 0, fill = 0;
    const buf = new Uint8Array(CHUNK);
    const flush = async (final) => {
      const ct = await subtle.encrypt({ name: "AES-GCM", iv: nonce(counter++, final) }, payKey, buf.subarray(0, fill));
      await sink.write(new Uint8Array(ct));
      fill = 0;
    };
    const push = async (bytes) => {
      let off = 0;
      while (off < bytes.length) {
        if (fill === CHUNK) await flush(false);   // only flush a full chunk when more data follows
        const n = Math.min(CHUNK - fill, bytes.length - off);
        buf.set(bytes.subarray(off, off + n), fill); fill += n; off += n;
      }
    };
    for (const e of entries) {
      if (opts.signal && opts.signal.aborted) fail("cancelled", "Cancelled.");
      if (e.type === "dir") { await push(recordHeader(REC_DIR, e.path, 0, e.mtime)); continue; }
      const size = e.blob.size;
      await push(recordHeader(REC_FILE, e.path, size, e.mtime));
      for (let off = 0; off < size; off += CHUNK) {
        if (opts.signal && opts.signal.aborted) fail("cancelled", "Cancelled.");
        const part = new Uint8Array(await e.blob.slice(off, Math.min(size, off + CHUNK)).arrayBuffer());
        if (part.length !== Math.min(CHUNK, size - off))
          fail("changed", "A file changed while it was being read: " + e.path);
        await push(part);
        done += part.length;
        if (opts.onProgress) opts.onProgress(done, total, e.path);
      }
    }
    await push(new Uint8Array([REC_END]));
    await flush(true);
    return { kdf: kdfId === KDF_ARGON2ID ? "argon2id" : "pbkdf2", chunks: counter };
  }

  /* Reads and checks the header. Returns keys, or throws "wrong-password". */
  async function open(blob, password, opts = {}) {
    if (blob.size < HEADER_LEN + MAC_LEN + TAG_LEN) fail("not-cipherbox", "This is not a Cipher Box file.");
    const head = new Uint8Array(await blob.slice(0, HEADER_LEN + MAC_LEN).arrayBuffer());
    for (let i = 0; i < 8; i++) if (head[i] !== MAGIC[i]) fail("not-cipherbox", "This is not a Cipher Box file.");
    if (head[8] !== VERSION) fail("version", "This file was made by a newer Cipher Box. Get the latest version to open it.");
    const dv = new DataView(head.buffer);
    const chunkLog2 = head[38];
    if (chunkLog2 < 16 || chunkLog2 > 24) fail("bad-header", "The file header is damaged.");
    const master = await deriveMaster(password, head[9], dv.getUint32(10), dv.getUint32(14), dv.getUint32(18),
      head.slice(22, 38), opts.argon2id);
    const keys = await subKeys(master, head.slice(39, 55));
    const ok = await subtle.verify("HMAC", keys.macKey, head.slice(HEADER_LEN), head.slice(0, HEADER_LEN));
    if (!ok) fail("wrong-password", "Wrong password, or the file is damaged.");
    return { payKey: keys.payKey, chunk: 1 << chunkLog2 };
  }

  /**
   * out: { file(path, size, mtime) -> { write(Uint8Array), close() },  dir(path) }
   * Plaintext reaches `out` before the whole file is verified, so on any error
   * the caller must throw away everything that was written.
   */
  async function decrypt(blob, password, out, opts = {}) {
    const { payKey, chunk } = await open(blob, password, opts);
    const ctChunk = chunk + TAG_LEN, start = HEADER_LEN + MAC_LEN, total = blob.size;
    let pos = start, counter = 0, sawFinal = false;
    const nextPlain = async () => {              // next decrypted chunk, or null after the last one
      if (sawFinal) return null;
      if (opts.signal && opts.signal.aborted) fail("cancelled", "Cancelled.");
      const remaining = total - pos;
      if (remaining < TAG_LEN) fail("truncated", "The file is cut short or damaged.");
      const final = remaining <= ctChunk;
      const ct = await blob.slice(pos, pos + Math.min(remaining, ctChunk)).arrayBuffer();
      pos += ct.byteLength;
      let pt;
      try { pt = await subtle.decrypt({ name: "AES-GCM", iv: nonce(counter++, final) }, payKey, ct); }
      catch (e) { fail("damaged", "The file is damaged or was changed after it was encrypted."); }
      sawFinal = final;
      if (opts.onProgress) opts.onProgress(pos - start, total - start);
      return new Uint8Array(pt);
    };
    let cur = new Uint8Array(0), off = 0;
    const take = async (n) => {                  // exactly n bytes, across chunk borders
      const res = new Uint8Array(n); let got = 0;
      while (got < n) {
        if (off === cur.length) { cur = await nextPlain(); off = 0; if (!cur) fail("damaged", "The file ends unexpectedly."); }
        const k = Math.min(n - got, cur.length - off);
        res.set(cur.subarray(off, off + k), got); got += k; off += k;
      }
      return res;
    };
    let files = 0, dirs = 0, bytes = 0;
    for (;;) {
      const type = (await take(1))[0];
      if (type === REC_END) break;
      if (type !== REC_FILE && type !== REC_DIR) fail("damaged", "The file contents are damaged.");
      const plen = new DataView((await take(2)).buffer).getUint16(0, false);
      let path;
      try { path = dec.decode(await take(plen)); } catch (e) { fail("damaged", "The file contents are damaged."); }
      const meta = new DataView((await take(16)).buffer);
      const size = Number(meta.getBigUint64(0, false)), mtime = Number(meta.getBigInt64(8, false));
      if (type === REC_DIR) { await out.dir(path); dirs++; continue; }
      const w = await out.file(path, size, mtime);
      let left = size;
      while (left > 0) {
        if (off === cur.length) { cur = await nextPlain(); off = 0; if (!cur) fail("damaged", "The file ends unexpectedly."); }
        const k = Math.min(left, cur.length - off);
        if (k > 0) await w.write(cur.subarray(off, off + k));
        off += k; left -= k;
      }
      await w.close(); files++; bytes += size;
    }
    if (off !== cur.length || !sawFinal || pos !== total) fail("damaged", "The file has extra data after its end.");
    return { files, dirs, bytes };
  }

  return { encrypt, decrypt, open, namer, safeSegment, crc32, zipBuilder, CipherBoxError, HEADER_LEN, MAC_LEN, TAG_LEN, CHUNK: 1 << CHUNK_LOG2 };
})();
if (typeof module !== "undefined" && module.exports) module.exports = CipherBoxCore;
