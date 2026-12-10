/* End-to-end test of cipherbox.html opened from disk (file://) in Chrome.
   Needs playwright-core and an installed Chrome:
       npm install --no-save playwright-core
       node tests/browser.js
   Covers limited mode (downloads) for real, and full mode with stand-in save dialogs,
   because the real system dialogs cannot be driven by a script. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright-core");

const ROOT = path.join(__dirname, "..");
const PAGE = pathToFileURL(path.join(ROOT, "cipherbox.html")).href;
const PW = "orbit-café-lantern-42";
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cbox-e2e-"));
const src = path.join(tmp, "src");
fs.mkdirSync(path.join(src, "Trip", "day 1"), { recursive: true });
const files = {
  "Trip/notes.txt": Buffer.from("meet at the harbour, 09:30\n"),
  "Trip/day 1/photo.bin": require("node:crypto").randomBytes(2 * 1024 * 1024 + 777),
  "Trip/day 1/empty.txt": Buffer.alloc(0),
};
for (const [p, d] of Object.entries(files)) fs.writeFileSync(path.join(src, ...p.split("/")), d);
const single = path.join(src, "letter.txt");
fs.writeFileSync(single, "one file only");

const STUB_DIALOGS = () => {          // in-memory stand-ins for the two save dialogs
  window.__saved = {}; window.__removed = []; window.__open = 0;
  const fileHandle = (store, name) => ({ kind: "file", name, createWritable: async () => { const parts = []; window.__open++; return {
    write: async (u) => { parts.push(new Uint8Array(u)); }, abort: async () => { window.__open--; },
    close: async () => { window.__open--; store[name] = Array.from(new Uint8Array(await new Blob(parts).arrayBuffer())); } }; } });
  const dirHandle = (store, name) => ({ kind: "directory", name,
    getDirectoryHandle: async (n, o) => { if (!store[n]) { if (!(o && o.create)) throw new DOMException("nf", "NotFoundError"); store[n] = {}; } return dirHandle(store[n], n); },
    getFileHandle: async (n) => fileHandle(store, n),
    removeEntry: async (n) => { if (window.__open) throw new DOMException("locked", "NoModificationAllowedError"); delete store[n]; window.__removed.push(n); } });
  window.showSaveFilePicker = async (o) => fileHandle(window.__saved, o.suggestedName);
  window.showDirectoryPicker = async () => dirHandle(window.__saved, "root");
};

(async () => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  const problems = [];
  const open = async (init) => {
    const ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1100, height: 1500 } });
    if (init) await ctx.addInitScript(init);
    const page = await ctx.newPage();
    page.on("console", (m) => { if (m.type() === "error") problems.push(m.text()); });
    page.on("pageerror", (e) => problems.push(String(e)));
    page.on("request", (r) => { if (!r.url().startsWith("file:") && !r.url().startsWith("data:") && !r.url().startsWith("blob:")) problems.push("network request: " + r.url()); });
    await page.goto(PAGE);
    return page;
  };
  const save = async (page, click) => { const [d] = await Promise.all([page.waitForEvent("download"), click()]); const p = path.join(fs.mkdtempSync(path.join(tmp, "dl-")), d.suggestedFilename()); await d.saveAs(p); return { p, name: d.suggestedFilename() }; };
  const python = (box, out, pw = PW) => execFileSync("python", [path.join(ROOT, "decrypt.py"), box, out], { env: { ...process.env, CIPHERBOX_PASSWORD: pw, PYTHONUTF8: "1" }, stdio: "pipe" });

  /* 0. what real Chrome offers on a page opened from disk */
  let page = await open();
  const env = await page.evaluate(() => ({ secure: isSecureContext, subtle: !!crypto.subtle, argon: !!(window.hashwasm && hashwasm.argon2id),
    save: typeof showSaveFilePicker, dir: typeof showDirectoryPicker, cap: document.getElementById("cap").textContent }));
  assert.deepEqual(env, { secure: true, subtle: true, argon: true, save: "function", dir: "function", cap: "Full mode" });
  console.log("ok  file:// page: secure context, WebCrypto, Argon2id and both save dialogs are present");
  if (process.env.SHOT) { await page.screenshot({ path: process.env.SHOT, fullPage: true }); }

  /* 1. limited mode: folder in, .cbox download out, checked by decrypt.py */
  page = await open(() => { delete window.showSaveFilePicker; delete window.showDirectoryPicker; });
  assert.equal(await page.textContent("#cap"), "Limited mode");
  await page.setInputFiles("#enc-folder", path.join(src, "Trip"));
  assert.match(await page.textContent("#enc-count"), /^3 files/);
  assert.equal(await page.isDisabled("#enc-go"), true);
  await page.fill("#enc-pw", PW); await page.fill("#enc-pw2", PW + "x");
  assert.equal(await page.isDisabled("#enc-go"), true, "mismatched passwords must block Encrypt");
  await page.fill("#enc-pw2", PW);
  const noAuto = []; page.on("download", (d) => noAuto.push(d.suggestedFilename()));
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  await page.waitForTimeout(400);
  assert.deepEqual(noAuto, [], "nothing may download before Save is pressed");
  assert.equal(await page.isVisible("#enc-save"), true);
  const box = await save(page, () => page.click("#enc-save"));
  assert.equal(box.name, "Trip.cbox");
  assert.ok(!(await page.textContent("#enc-msg")).includes("standard one"), "Argon2id should have been used");
  assert.equal(fs.readFileSync(box.p).subarray(0, 10).toString("latin1"), "CIPHRBOX\x01\x02");
  python(box.p, path.join(tmp, "py1"));
  for (const [p, d] of Object.entries(files)) assert.ok(fs.readFileSync(path.join(tmp, "py1", ...p.split("/"))).equals(d), p);
  console.log("ok  limited mode: folder encrypted in the page, opened by decrypt.py, contents identical");

  /* 2. limited mode: decrypt in the page -> zip download */
  await page.click("#tab-dec");
  await page.setInputFiles("#dec-file", box.p);
  await page.fill("#dec-pw", "wrong password");
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.err");
  assert.match(await page.textContent("#dec-msg"), /Wrong password/);
  await page.fill("#dec-pw", PW);
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.ok");
  await page.waitForTimeout(400);
  assert.deepEqual(noAuto, ["Trip.cbox"], "nothing may download before Save is pressed");
  assert.equal(await page.textContent("#dec-save"), "Save as .zip");
  assert.equal(await page.isHidden("#dec-save-folder"), true, "limited mode cannot save to a folder");
  const zip = await save(page, () => page.click("#dec-save"));
  assert.equal(zip.name, "Trip.zip");
  assert.equal(await page.locator("#dec-files .item").count(), 3, "one row per decrypted file");
  const one = await save(page, () => page.click('#dec-files button[aria-label="Save Trip/notes.txt"]'));
  assert.equal(one.name, "notes.txt");
  assert.ok(fs.readFileSync(one.p).equals(files["Trip/notes.txt"]));
  const two = await save(page, () => page.click('#dec-files button[aria-label="Save Trip/day 1/photo.bin"]'));
  assert.ok(fs.readFileSync(two.p).equals(files["Trip/day 1/photo.bin"]));
  const unz = path.join(tmp, "unz");
  execFileSync("python", ["-c", "import sys,zipfile;z=zipfile.ZipFile(sys.argv[1]);assert z.testzip() is None;z.extractall(sys.argv[2])", zip.p, unz]);
  for (const [p, d] of Object.entries(files)) assert.ok(fs.readFileSync(path.join(unz, ...p.split("/"))).equals(d), p);
  console.log("ok  limited mode: wrong password refused; right password gives a valid zip with identical contents, and single files save one at a time");

  /* 3. limited mode: one file in, one file back */
  await page.click("#tab-enc");
  await page.setInputFiles("#enc-files", single);
  await page.click("#gen");
  const gen = await page.inputValue("#enc-pw");
  assert.ok(gen.split("-").length >= 6);   // a few words contain a hyphen
  assert.equal(await page.inputValue("#enc-pw2"), gen);
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  const box1 = await save(page, () => page.click("#enc-save"));
  assert.equal(box1.name, "letter.txt.cbox");
  await page.click("#tab-dec");
  await page.setInputFiles("#dec-file", box1.p);
  await page.fill("#dec-pw", gen);
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.ok");
  assert.equal(await page.textContent("#dec-save"), "Save file");
  assert.equal(await page.isHidden("#dec-files"), true, "a single file needs no list");
  const back = await save(page, () => page.click("#dec-save"));
  assert.equal(back.name, "letter.txt");
  assert.equal(fs.readFileSync(back.p, "utf8"), "one file only");
  console.log("ok  limited mode: generated six-word password, single file round trip");

  /* 3b. a weak password blocks Encrypt until the risk is acknowledged; changing it clears the tick */
  await page.click("#tab-enc");
  await page.setInputFiles("#enc-files", single);
  assert.equal(await page.isHidden("#enc-ack-row"), true, "no tick box before a password is typed");
  for (const weak of ["abc", "password1"]) {
    await page.fill("#enc-pw", weak); await page.fill("#enc-pw2", weak);
    assert.equal(await page.isVisible("#enc-ack-row"), true);
    assert.equal(await page.isChecked("#enc-ack"), false, "a changed password must clear the tick");
    assert.equal(await page.isDisabled("#enc-go"), true, "a weak password must block Encrypt until acknowledged");
    await page.check("#enc-ack");
    assert.equal(await page.isDisabled("#enc-go"), false);
  }
  await page.fill("#enc-pw", PW); await page.fill("#enc-pw2", PW);
  assert.equal(await page.isHidden("#enc-ack-row"), true, "a strong password needs no tick");
  assert.equal(await page.isDisabled("#enc-go"), false);
  await page.fill("#enc-pw", "abc"); await page.fill("#enc-pw2", "abc");
  await page.check("#enc-ack");
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  const boxW = await save(page, () => page.click("#enc-save"));
  python(boxW.p, path.join(tmp, "pyw"), "abc");
  assert.equal(fs.readFileSync(path.join(tmp, "pyw", "letter.txt"), "utf8"), "one file only");
  assert.equal(await page.isHidden("#enc-ack-row"), true);
  assert.equal(await page.isChecked("#enc-ack"), false, "the tick must not carry over to the next encryption");
  console.log("ok  weak password: blocked until acknowledged, tick resets, acknowledged file opens with decrypt.py");

  /* 3c. a separate locked file for each file: per-file Save buttons and one zip of them all */
  await page.click("#tab-enc");
  assert.equal(await page.isHidden("#enc-each-row"), true, "no choice to offer with nothing chosen");
  await page.setInputFiles("#enc-folder", path.join(src, "Trip"));
  assert.equal(await page.isChecked("#enc-one"), true, "one file is the default");
  await page.check("#enc-each");
  assert.equal(await page.isChecked("#enc-one"), false);
  await page.fill("#enc-pw", PW); await page.fill("#enc-pw2", PW);
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  assert.equal(await page.textContent("#enc-save"), "Save all as .zip");
  assert.equal(await page.locator("#enc-out .item").count(), 3, "one row per locked file");
  const eachOne = await save(page, () => page.click('#enc-out button[aria-label="Save Trip/notes.txt.cbox"]'));
  assert.equal(eachOne.name, "notes.txt.cbox");
  python(eachOne.p, path.join(tmp, "pye1"));
  assert.ok(fs.readFileSync(path.join(tmp, "pye1", "notes.txt")).equals(files["Trip/notes.txt"]));
  const eachZip = await save(page, () => page.click("#enc-save"));
  assert.equal(eachZip.name, "locked files.zip");
  const unzE = path.join(tmp, "unzE");
  execFileSync("python", ["-c", "import sys,zipfile;z=zipfile.ZipFile(sys.argv[1]);assert z.testzip() is None;z.extractall(sys.argv[2])", eachZip.p, unzE]);
  for (const [p, d] of Object.entries(files)) {
    const out = path.join(tmp, "pye-" + p.replace(/\W/g, "_"));
    python(path.join(unzE, ...p.split("/")) + ".cbox", out);
    assert.ok(fs.readFileSync(path.join(out, p.split("/").pop())).equals(d), p);
  }
  console.log("ok  separate locked files: each saves on its own and opens with decrypt.py; the zip holds all of them");

  /* 4. full mode with stand-in dialogs, big-result path (hold limit set to 0): streamed save, folder restore, clean-up on a damaged file */
  page = await open(`window.__cbHoldLimit = 0; (${STUB_DIALOGS})();`);
  assert.equal(await page.textContent("#cap"), "Full mode");
  await page.setInputFiles("#enc-folder", path.join(src, "Trip"));
  await page.fill("#enc-pw", PW); await page.fill("#enc-pw2", PW);
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  const streamed = Buffer.from(await page.evaluate(() => window.__saved["Trip.cbox"]));
  const sp = path.join(tmp, "streamed.cbox"); fs.writeFileSync(sp, streamed);
  python(sp, path.join(tmp, "py2"));
  for (const [p, d] of Object.entries(files)) assert.ok(fs.readFileSync(path.join(tmp, "py2", ...p.split("/"))).equals(d), p);
  await page.click("#tab-dec");
  await page.setInputFiles("#dec-file", sp);
  await page.fill("#dec-pw", PW);
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.ok");
  const tree = await page.evaluate(() => window.__saved["streamed (decrypted)"]);
  assert.ok(Buffer.from(tree.Trip["notes.txt"]).equals(files["Trip/notes.txt"]));
  assert.ok(Buffer.from(tree.Trip["day 1"]["photo.bin"]).equals(files["Trip/day 1/photo.bin"]));
  assert.equal(tree.Trip["day 1"]["empty.txt"].length, 0);
  const bad = Buffer.from(streamed); bad[bad.length - 5] ^= 1;
  const bp = path.join(tmp, "bad.cbox"); fs.writeFileSync(bp, bad);
  await page.setInputFiles("#dec-file", bp);
  await page.fill("#dec-pw", PW);
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.err");
  assert.deepEqual(await page.evaluate(() => [window.__removed, Object.keys(window.__saved).includes("bad (decrypted)")]), [["bad (decrypted)"], false]);
  console.log("ok  full mode (stand-in dialogs): streamed encrypt, folder restore, damaged file leaves nothing behind");

  /* 4b. same big-result path, separate locked files: written into a new folder, nothing held */
  await page.click("#tab-enc");
  await page.setInputFiles("#enc-folder", path.join(src, "Trip"));
  await page.check("#enc-each");
  await page.fill("#enc-pw", PW); await page.fill("#enc-pw2", PW);
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  assert.equal(await page.isHidden("#enc-result"), true);
  const lockedTree = await page.evaluate(() => window.__saved["Cipher Box locked files"]);
  assert.deepEqual(Object.keys(lockedTree.Trip).sort(), ["day 1", "notes.txt.cbox"]);
  const lp = path.join(tmp, "photo.bin.cbox"); fs.writeFileSync(lp, Buffer.from(lockedTree.Trip["day 1"]["photo.bin.cbox"]));
  python(lp, path.join(tmp, "py4b"));
  assert.ok(fs.readFileSync(path.join(tmp, "py4b", "photo.bin")).equals(files["Trip/day 1/photo.bin"]));
  console.log("ok  full mode (stand-in dialogs): separate locked files written into a new folder");

  /* 5. full mode, normal-size result: held until Save; a folder can be saved as a folder or as a zip */
  page = await open(STUB_DIALOGS);
  await page.setInputFiles("#enc-folder", path.join(src, "Trip"));
  await page.fill("#enc-pw", PW); await page.fill("#enc-pw2", PW);
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  assert.deepEqual(await page.evaluate(() => Object.keys(window.__saved)), [], "no save dialog before Save is pressed");
  const box5 = await save(page, () => page.click("#enc-save"));
  assert.equal(box5.name, "Trip.cbox");
  await page.click("#tab-dec");
  await page.setInputFiles("#dec-file", box5.p);
  await page.fill("#dec-pw", PW);
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.ok");
  assert.deepEqual(await page.evaluate(() => Object.keys(window.__saved)), [], "nothing written before a Save button is pressed");
  await page.click("#dec-save-folder");
  await page.waitForFunction(() => /Saved into the new folder/.test(document.getElementById("dec-msg").textContent));
  const tree5 = await page.evaluate(() => window.__saved["Trip (decrypted)"]);
  assert.ok(Buffer.from(tree5.Trip["notes.txt"]).equals(files["Trip/notes.txt"]));
  assert.ok(Buffer.from(tree5.Trip["day 1"]["photo.bin"]).equals(files["Trip/day 1/photo.bin"]));
  assert.equal(tree5.Trip["day 1"]["empty.txt"].length, 0);
  const zip5 = await save(page, () => page.click("#dec-save"));
  assert.equal(zip5.name, "Trip.zip");
  console.log("ok  full mode, normal size: nothing saved until Save; folder restore and zip both work from the held result");

  /* 6. damage inside a file's contents: the open writer is aborted and the folder really goes */
  page = await open(`window.__cbHoldLimit = 0; (${STUB_DIALOGS})();`);
  const mid = Buffer.from(streamed); mid[1500000] ^= 1;                 // second chunk: inside photo.bin
  const mp = path.join(tmp, "mid.cbox"); fs.writeFileSync(mp, mid);
  await page.click("#tab-dec");
  await page.setInputFiles("#dec-file", mp);
  await page.fill("#dec-pw", PW);
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.err");
  assert.deepEqual(await page.evaluate(() => [window.__open, Object.keys(window.__saved)]), [0, []]);
  assert.match(await page.textContent("#dec-msg"), /Nothing was saved/);
  console.log("ok  damaged contents: writer aborted, nothing left behind");

  /* 7. no file replaces another: same name twice, unstorable names, names that clash once cleaned */
  page = await open(() => { delete window.showSaveFilePicker; delete window.showDirectoryPicker; });
  const buf = (name, text) => ({ name, mimeType: "text/plain", buffer: Buffer.from(text) });
  await page.setInputFiles("#enc-files", buf("report.txt", "first"));
  await page.setInputFiles("#enc-files", buf("report.txt", "second"));
  await page.setInputFiles("#enc-files", [buf("a?.txt", "q"), buf("a*.txt", "s")]);
  assert.match(await page.textContent("#enc-count"), /^4 files/);
  assert.match(await page.textContent("#enc-renamed"), /Nothing was replaced/);
  await page.fill("#enc-pw", PW); await page.fill("#enc-pw2", PW);
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  const boxN = await save(page, () => page.click("#enc-save"));
  python(boxN.p, path.join(tmp, "pyn"));
  assert.deepEqual(fs.readdirSync(path.join(tmp, "pyn")).map((f) => fs.readFileSync(path.join(tmp, "pyn", f), "utf8")).sort(), ["first", "q", "s", "second"]);
  await page.click("#tab-dec");
  await page.setInputFiles("#dec-file", boxN.p);
  await page.fill("#dec-pw", PW);
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.ok");
  assert.match(await page.textContent("#dec-msg"), /had to change/);
  const zipN = await save(page, () => page.click("#dec-save"));
  assert.equal(execFileSync("python", ["-c", "import sys,zipfile;n=zipfile.ZipFile(sys.argv[1]).namelist();print(len({x.lower() for x in n}))", zipN.p]).toString().trim(), "4");
  console.log("ok  duplicate and clashing names: every file survives encrypt and decrypt");

  /* 8. what fits in memory on the way in can be opened again */
  page = await open(() => { delete window.showSaveFilePicker; delete window.showDirectoryPicker; window.__cbMemLimit = 100000; });
  await page.setInputFiles("#enc-files", buf("full.bin", "x".repeat(100000)));
  await page.fill("#enc-pw", PW); await page.fill("#enc-pw2", PW);
  await page.click("#enc-go");
  await page.waitForSelector("#enc-msg.ok");
  const boxF = await save(page, () => page.click("#enc-save"));
  await page.click("#tab-dec");
  await page.setInputFiles("#dec-file", boxF.p);
  await page.fill("#dec-pw", PW);
  await page.click("#dec-go");
  await page.waitForSelector("#dec-msg.ok");
  console.log("ok  a file at the size limit encrypts and decrypts in limited mode");

  /* 9. the strength meter counts words drawn, not hyphens */
  page = await open();
  await page.evaluate(() => { const i = WORDS.indexOf("yo-yo"); crypto.getRandomValues = (a) => { a.fill(i); return a; }; });
  await page.click("#gen");
  assert.equal(await page.evaluate(() => Math.round(parseFloat(document.querySelector("#enc-bar i").style.width))), Math.round(6 * Math.log2(7776) / 90 * 100));
  console.log("ok  hyphenated words do not inflate the strength estimate");

  /* 10. refuses to run inside another page; index.html forwards; no hosted warning from disk */
  assert.equal(await page.isHidden("#hosted"), true);
  const wrap = path.join(tmp, "wrap.html");
  fs.writeFileSync(wrap, `<iframe src="${PAGE}" width="900" height="600"></iframe>`);
  await page.goto(pathToFileURL(wrap).href);
  const inner = page.frameLocator("iframe");
  await inner.locator("text=does not run inside another page").waitFor();
  assert.equal(await inner.locator("#enc-pw").count(), 0);
  await page.goto(pathToFileURL(path.join(ROOT, "index.html")).href);
  await page.waitForURL(PAGE);
  console.log("ok  not usable inside a frame; index.html opens the page");

  assert.deepEqual(problems, [], "console errors, policy violations or network requests");
  console.log("ok  no console errors, no blocked scripts, no network requests\nALL PASSED");
  await browser.close();
  fs.rmSync(tmp, { recursive: true, force: true });
})().catch((e) => { console.error("FAILED:", e); process.exit(1); });
