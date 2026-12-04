/* CipherBox page logic: picking files, the password box, saving results. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const MEM_LIMIT = 1024 * 1024 * 1024;           // limited mode keeps the result in memory
  const WORD_BITS = Math.log2(WORDS.length);
  const argon2id = (globalThis.hashwasm && globalThis.hashwasm.argon2id) || null;
  const canStream = typeof window.showSaveFilePicker === "function" && typeof window.showDirectoryPicker === "function";
  let forceMemory = false;                        // set if the save dialogs refuse to work here
  let busy = false, signal = { aborted: false };
  const items = [];                               // [{ path, type, blob, mtime }]
  let boxFile = null, generated = "";

  /* ── small helpers ─────────────────────────────────────────────── */
  const fmt = (n) => {
    const u = ["bytes", "KB", "MB", "GB", "TB"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n : n.toFixed(n < 10 ? 2 : 1)) + " " + u[i];
  };
  const plural = (n, w) => n + " " + w + (n === 1 ? "" : "s");
  function say(el, kind, text) { el.className = "note " + kind; el.textContent = text; el.hidden = !text; }
  function download(blob, name) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 120000);
  }
  const RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
  function safeParts(path) {                      // names that cannot escape the output folder
    const parts = path.split("/").map((seg) => {
      if (seg === "" || seg === "." || seg === ".." || seg.includes("\\") || /[\u0000-\u001f]/.test(seg))
        throw new CipherBoxCore.CipherBoxError("damaged", "Unsafe path inside the file: " + path);
      seg = seg.replace(/[<>:"|?*]/g, "_").replace(/[ .]+$/, "") || "_";
      return RESERVED.test(seg) ? "_" + seg : seg;
    });
    if (!parts.length) throw new CipherBoxCore.CipherBoxError("damaged", "Empty path inside the file.");
    return parts;
  }

  /* ── theme switch and tabs ─────────────────────────────────────── */
  try { if (localStorage.getItem("cipherbox-mode") === "light") document.documentElement.dataset.mode = "light"; } catch (e) {}
  $("mode").addEventListener("click", () => {
    const light = document.documentElement.dataset.mode !== "light";
    if (light) document.documentElement.dataset.mode = "light"; else delete document.documentElement.dataset.mode;
    try { localStorage.setItem("cipherbox-mode", light ? "light" : "dark"); } catch (e) {}
  });
  function showTab(which) {
    if (busy) return;
    for (const t of ["enc", "dec"]) {
      $("tab-" + t).setAttribute("aria-selected", String(t === which));
      $("pane-" + t).hidden = t !== which;
    }
  }
  $("tab-enc").addEventListener("click", () => showTab("enc"));
  $("tab-dec").addEventListener("click", () => showTab("dec"));

  /* ── what this browser can do ──────────────────────────────────── */
  function describeBrowser() {
    const full = canStream && !forceMemory;
    $("cap").className = "pill " + (full ? "ok" : "warn");
    $("cap").textContent = full ? "Full mode" : "Limited mode";
    $("cap-text").textContent = full
      ? "This browser can write straight to disk, so files of any size work."
      : "This browser cannot write straight to disk, so the result is held in memory. The limit is " + fmt(MEM_LIMIT) + " in total. Use Chrome or Edge on a computer for bigger files.";
    $("argon-text").hidden = !!argon2id;
  }
  if (!(window.isSecureContext && globalThis.crypto && crypto.subtle)) {
    say($("fatal"), "err", "This browser does not allow encryption on this page. Open the file in a current version of Chrome, Edge or Firefox.");
    $("enc-go").disabled = $("dec-go").disabled = true;
  }
  describeBrowser();

  /* ── encrypt: collecting files and folders ─────────────────────── */
  function addItem(path, type, blob, mtime) {
    path = path.replace(/^\/+/, "");
    const i = items.findIndex((x) => x.path === path);
    const it = { path, type, blob, mtime };
    if (i >= 0) items[i] = it; else items.push(it);
  }
  function addFiles(fileList) {
    for (const f of fileList) addItem(f.webkitRelativePath || f.name, "file", f, f.lastModified);
    renderItems();
  }
  const readAll = (reader) => new Promise((res, rej) => {       // readEntries returns in batches
    const all = []; const step = () => reader.readEntries((b) => { if (!b.length) res(all); else { all.push(...b); step(); } }, rej); step();
  });
  async function walk(entry, prefix) {
    if (entry.isFile) {
      const f = await new Promise((res, rej) => entry.file(res, rej));
      addItem(prefix + entry.name, "file", f, f.lastModified);
    } else if (entry.isDirectory) {
      const kids = await readAll(entry.createReader());
      if (!kids.length) addItem(prefix + entry.name, "dir", null, 0);
      for (const k of kids) await walk(k, prefix + entry.name + "/");
    }
  }
  function renderItems() {
    const total = items.reduce((n, x) => n + (x.blob ? x.blob.size : 0), 0);
    const files = items.filter((x) => x.type === "file").length;
    $("enc-count").textContent = items.length ? plural(files, "file") + " · " + fmt(total) : "nothing chosen yet";
    $("enc-list").hidden = !items.length; $("enc-clear").hidden = !items.length;
    const frag = document.createDocumentFragment(), SHOW = 300;
    items.slice(0, SHOW).forEach((x, i) => {
      const row = document.createElement("div"); row.className = "item";
      const nm = document.createElement("span"); nm.className = "nm"; nm.textContent = x.path + (x.type === "dir" ? "/" : "");
      const sz = document.createElement("span"); sz.className = "sz"; sz.textContent = x.type === "dir" ? "empty folder" : fmt(x.blob.size);
      const rm = document.createElement("button"); rm.className = "x"; rm.type = "button"; rm.textContent = "×";
      rm.setAttribute("aria-label", "Remove " + x.path);
      rm.addEventListener("click", () => { if (!busy) { items.splice(i, 1); renderItems(); } });
      row.append(nm, sz, rm); frag.append(row);
    });
    if (items.length > SHOW) { const more = document.createElement("div"); more.className = "item dim"; more.textContent = "… and " + (items.length - SHOW) + " more"; frag.append(more); }
    $("enc-list").replaceChildren(frag);
    const over = (!canStream || forceMemory) && total > MEM_LIMIT;
    say($("enc-limit"), "warn", over ? "These files are " + fmt(total) + " in total. This browser is limited to " + fmt(MEM_LIMIT) + ". Remove some files, or open CipherBox in Chrome or Edge." : "");
    updateButtons();
  }
  $("enc-files").addEventListener("change", (e) => { addFiles(e.target.files); e.target.value = ""; });
  $("enc-folder").addEventListener("change", (e) => { addFiles(e.target.files); e.target.value = ""; });
  $("pick-files").addEventListener("click", () => $("enc-files").click());
  $("pick-folder").addEventListener("click", () => $("enc-folder").click());
  $("enc-clear").addEventListener("click", () => { if (!busy) { items.length = 0; renderItems(); } });

  function wireDrop(zone, onDrop) {
    for (const ev of ["dragenter", "dragover"]) zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.add("over"); });
    for (const ev of ["dragleave", "drop"]) zone.addEventListener(ev, () => zone.classList.remove("over"));
    zone.addEventListener("drop", (e) => { e.preventDefault(); if (!busy) onDrop(e.dataTransfer); });
  }
  for (const ev of ["dragover", "drop"]) window.addEventListener(ev, (e) => e.preventDefault());   // never navigate away on a stray drop
  wireDrop($("enc-drop"), async (dt) => {
    const entries = [...(dt.items || [])].map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null)).filter(Boolean);
    if (!entries.length) return addFiles(dt.files);
    $("enc-count").textContent = "reading folder…";
    try { for (const en of entries) await walk(en, ""); }
    catch (e) { say($("enc-msg"), "err", "Could not read a dropped folder: " + (e.message || e.name)); }
    renderItems();
  });

  /* ── password box ──────────────────────────────────────────────── */
  const COMMON = /pass(word)?|qwert|asdf|letmein|welcome|admin|iloveyou|abc123|111111|12345|monkey|dragon/i;
  function strength(pw) {
    if (pw && pw === generated) return pw.split("-").length * WORD_BITS;
    if (!pw) return 0;
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26; if (/[A-Z]/.test(pw)) pool += 26; if (/\d/.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9\u0080-￿]/.test(pw)) pool += 33; if (/[\u0080-￿]/.test(pw)) pool += 100;
    const uniq = new Set(pw).size, eff = uniq + 0.3 * (pw.length - uniq);
    let bits = eff * Math.log2(pool || 1);
    if (COMMON.test(pw)) bits = Math.min(bits, 28);
    return bits;
  }
  function updatePw() {
    const pw = $("enc-pw").value, bits = strength(pw);
    const bar = $("enc-bar"); bar.className = "bar" + (bits >= 70 ? " good" : bits >= 50 ? " mid" : "");
    bar.firstElementChild.style.width = Math.min(100, bits / 90 * 100) + "%";
    $("enc-strength").textContent = !pw ? "Use a long password. Six random words is strong and easy to write down."
      : pw.length < 8 ? "Too short. Use at least 8 characters."
      : bits >= 70 ? "Strong." : bits >= 50 ? "Fair. Longer is better." : "Weak. This could be guessed. Make it longer.";
    const pw2 = $("enc-pw2").value;
    $("enc-match").textContent = pw2 && pw2 !== pw ? "The two passwords do not match." : "";
    updateButtons();
  }
  function updateButtons() {
    const pw = $("enc-pw").value, total = items.reduce((n, x) => n + (x.blob ? x.blob.size : 0), 0);
    const over = (!canStream || forceMemory) && total > MEM_LIMIT;
    $("enc-go").disabled = busy || !items.length || pw.length < 8 || pw !== $("enc-pw2").value || over || !crypto.subtle;
    $("dec-go").disabled = busy || !boxFile || !$("dec-pw").value || !crypto.subtle;
  }
  $("enc-pw").addEventListener("input", updatePw);
  $("enc-pw2").addEventListener("input", updatePw);
  $("dec-pw").addEventListener("input", updateButtons);
  $("gen").addEventListener("click", () => {
    const idx = new Uint32Array(6), out = [];
    for (let i = 0; i < 6; i++) {                 // rejection sampling: no modulo bias
      do crypto.getRandomValues(idx.subarray(i, i + 1)); while (idx[i] >= 4294967296 - (4294967296 % WORDS.length));
      out.push(WORDS[idx[i] % WORDS.length]);
    }
    generated = out.join("-");
    $("enc-pw").value = $("enc-pw2").value = generated;
    setShown("enc", true);
    say($("enc-msg"), "warn", "Write this password down or save it in a password manager now. Without it the files cannot be opened, by anyone.");
    updatePw();
  });
  function setShown(which, on) {
    for (const id of which === "enc" ? ["enc-pw", "enc-pw2"] : ["dec-pw"]) $(id).type = on ? "text" : "password";
    $(which + "-show").textContent = on ? "Hide" : "Show";
    $(which + "-show").setAttribute("aria-pressed", String(on));
  }
  $("enc-show").addEventListener("click", () => setShown("enc", $("enc-pw").type === "password"));
  $("dec-show").addEventListener("click", () => setShown("dec", $("dec-pw").type === "password"));

  /* ── progress ──────────────────────────────────────────────────── */
  function setBusy(on, which) {
    busy = on; signal = { aborted: false };
    $(which + "-progress").hidden = !on; $(which + "-cancel").hidden = !on;
    $(which + "-fill").style.width = "0%";
    for (const el of document.querySelectorAll("input,.tab,#gen,#pick-files,#pick-folder,#enc-clear,#dec-pick")) el.disabled = on;
    updateButtons();
  }
  let lastPaint = 0;
  function progress(which, done, total, label) {
    const now = performance.now(); if (now - lastPaint < 80 && done < total) return; lastPaint = now;
    $(which + "-fill").style.width = (total ? done / total * 100 : 100) + "%";
    $(which + "-status").textContent = fmt(done) + " of " + fmt(total) + (label ? " · " + label : "");
  }
  $("enc-cancel").addEventListener("click", () => { signal.aborted = true; });
  $("dec-cancel").addEventListener("click", () => { signal.aborted = true; });
  const nextFrame = () => new Promise((r) => setTimeout(r, 30));

  /* ── encrypt ───────────────────────────────────────────────────── */
  function outputName() {
    const tops = new Set(items.map((x) => x.path.split("/")[0]));
    if (items.length === 1 && items[0].type === "file") return items[0].path.split("/").pop() + ".cbox";
    if (tops.size === 1) return [...tops][0] + ".cbox";
    return items[0].path.split("/")[0] + " and " + (tops.size - 1) + " more.cbox";
  }
  $("enc-go").addEventListener("click", async () => {
    if (busy) return;
    const pw = $("enc-pw").value, name = outputName(), msg = $("enc-msg");
    say(msg, "", "");
    let writable = null, parts = null;
    if (canStream && !forceMemory) {
      try {                                        // must be asked for while the click is still fresh
        const h = await window.showSaveFilePicker({ suggestedName: name, types: [{ description: "CipherBox file", accept: { "application/octet-stream": [".cbox"] } }] });
        writable = await h.createWritable();
      } catch (e) {
        if (e.name === "AbortError") return;       // the user closed the dialog
        forceMemory = true; describeBrowser(); renderItems();
        if ($("enc-go").disabled) return;
      }
    }
    if (!writable) parts = [];
    const sink = { write: (u) => (writable ? writable.write(u) : (parts.push(u), Promise.resolve())) };
    setBusy(true, "enc");
    $("enc-status").textContent = "Preparing the key…";
    await nextFrame();
    try {
      const info = await CipherBoxCore.encrypt(items, pw, sink, { argon2id, signal, onProgress: (d, t, p) => progress("enc", d, t, p) });
      if (writable) await writable.close(); else download(new Blob(parts, { type: "application/octet-stream" }), name);
      const n = items.filter((x) => x.type === "file").length;
      say(msg, "ok", "Done. " + plural(n, "file") + " encrypted into " + name + ". Your original files are untouched; delete them yourself if you no longer want them."
        + (info.kdf === "pbkdf2" ? " Note: this browser could not run the stronger key method, so the standard one was used." : ""));
      items.length = 0; $("enc-pw").value = $("enc-pw2").value = ""; generated = ""; setShown("enc", false);
    } catch (e) {
      if (writable) { try { await writable.abort(); } catch (e2) {} }
      say(msg, e.code === "cancelled" ? "warn" : "err", e.code === "cancelled" ? "Cancelled. Nothing was saved."
        : "Encryption failed: " + (e.code ? e.message : (e.name === "NotReadableError" ? "a file could not be read. It may have been moved or changed." : e.message || e.name)));
    }
    setBusy(false, "enc"); renderItems(); updatePw();
  });

  /* ── decrypt ───────────────────────────────────────────────────── */
  function setBox(f) {
    boxFile = f || null;
    $("dec-name").textContent = f ? f.name + " · " + fmt(f.size) : "no file chosen yet";
    say($("dec-msg"), "", ""); updateButtons();
  }
  $("dec-file").addEventListener("change", (e) => { setBox(e.target.files[0]); e.target.value = ""; });
  $("dec-pick").addEventListener("click", () => $("dec-file").click());
  wireDrop($("dec-drop"), (dt) => setBox(dt.files[0]));

  /* zip without compression, for browsers that cannot write a folder */
  const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
  const crc32 = (crc, u) => { for (let i = 0; i < u.length; i++) crc = CRC[(crc ^ u[i]) & 255] ^ (crc >>> 8); return crc; };
  function zipBuilder() {
    const parts = [], central = []; let offset = 0;
    const te = new TextEncoder();
    const dos = (ms) => { const d = ms > 0 ? new Date(ms) : new Date(); const y = Math.max(1980, d.getFullYear());
      return [(d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1), ((y - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()]; };
    function add(name, chunks, size, crc, mtime) {
      const nm = te.encode(name), [tm, dt] = dos(mtime);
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
      const e = new DataView(new ArrayBuffer(22));
      e.setUint32(0, 0x06054b50, true); e.setUint16(8, count, true); e.setUint16(10, count, true); e.setUint32(12, cdSize, true); e.setUint32(16, offset, true);
      return new Blob([...parts, ...central, new Uint8Array(e.buffer)], { type: "application/zip" });
    }
    return { add, finish };
  }

  async function uniqueDir(parent, base) {
    for (let i = 0; i < 1000; i++) {
      const name = i ? base + " " + (i + 1) : base;
      try { await parent.getDirectoryHandle(name); }           // exists: try the next name
      catch (e) { if (e.name === "NotFoundError") return { name, handle: await parent.getDirectoryHandle(name, { create: true }) }; throw e; }
    }
    throw new Error("Too many folders with that name.");
  }

  $("dec-go").addEventListener("click", async () => {
    if (busy || !boxFile) return;
    const pw = $("dec-pw").value, msg = $("dec-msg"), file = boxFile;
    const base = file.name.replace(/\.cbox$/i, "") || "decrypted";
    say(msg, "", "");
    let parent = null, target = null;
    if (canStream && !forceMemory) {
      try { parent = await window.showDirectoryPicker({ mode: "readwrite" }); }
      catch (e) { if (e.name === "AbortError") return; forceMemory = true; describeBrowser(); }
    }
    if (!parent && file.size > MEM_LIMIT) {
      return say(msg, "err", "This file is " + fmt(file.size) + ". This browser is limited to " + fmt(MEM_LIMIT) + ". Open CipherBox in Chrome or Edge on a computer to decrypt it.");
    }
    setBusy(true, "dec");
    $("dec-status").textContent = "Checking the password…";
    await nextFrame();
    const mem = [];                                  // limited mode: [{ name, chunks, size, crc, mtime }]
    let out;
    try {
      // check the password before creating anything on disk
      await CipherBoxCore.open(file, pw, { argon2id });
      if (parent) {
        target = await uniqueDir(parent, base + " (decrypted)");
        const dirFor = async (parts) => { let d = target.handle; for (const p of parts) d = await d.getDirectoryHandle(p, { create: true }); return d; };
        out = {
          dir: async (path) => { await dirFor(safeParts(path)); },
          file: async (path) => {
            const parts = safeParts(path), d = await dirFor(parts.slice(0, -1));
            const w = await (await d.getFileHandle(parts[parts.length - 1], { create: true })).createWritable();
            return { write: (u) => w.write(u.slice()), close: () => w.close() };
          },
        };
      } else {
        out = {
          dir: async (path) => { mem.push({ name: safeParts(path).join("/") + "/", chunks: [], size: 0, crc: 0, mtime: 0 }); },
          file: async (path, size, mtime) => {
            const it = { name: safeParts(path).join("/"), chunks: [], size: 0, crc: 0xffffffff, mtime };
            return { write: async (u) => { const c = u.slice(); it.chunks.push(c); it.size += c.length; it.crc = crc32(it.crc, c); },
                     close: async () => { it.crc = (it.crc ^ 0xffffffff) >>> 0; mem.push(it); } };
          },
        };
      }
      const res = await CipherBoxCore.decrypt(file, pw, out, { argon2id, signal, onProgress: (d, t) => progress("dec", d, t, "") });
      let where;
      if (parent) where = "the new folder “" + target.name + "”";
      else if (mem.length === 1 && !mem[0].name.endsWith("/")) { const n = mem[0].name.split("/").pop(); download(new Blob(mem[0].chunks), n); where = n + " in your downloads"; }
      else { const z = zipBuilder(); for (const it of mem) z.add(it.name, it.chunks, it.size, it.crc, it.mtime); download(z.finish(), base + ".zip"); where = base + ".zip in your downloads"; }
      say(msg, "ok", "Done. " + plural(res.files, "file") + " (" + fmt(res.bytes) + ") decrypted into " + where + ".");
      $("dec-pw").value = ""; setShown("dec", false);
    } catch (e) {
      if (target) { try { await parent.removeEntry(target.name, { recursive: true }); } catch (e2) {} }   // never leave half-checked files
      say(msg, e.code === "cancelled" ? "warn" : "err", e.code === "cancelled" ? "Cancelled. Nothing was saved."
        : e.code ? e.message : "Decryption failed: " + (e.message || e.name));
    }
    setBusy(false, "dec");
  });

  renderItems(); updatePw();
})();
