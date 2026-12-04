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
  window.__saved = {}; window.__removed = [];
  const fileHandle = (store, name) => ({ kind: "file", name, createWritable: async () => { const parts = []; return {
    write: async (u) => { parts.push(new Uint8Array(u)); }, abort: async () => {},
    close: async () => { store[name] = Array.from(new Uint8Array(await new Blob(parts).arrayBuffer())); } }; } });
  const dirHandle = (store, name) => ({ kind: "directory", name,
    getDirectoryHandle: async (n, o) => { if (!store[n]) { if (!(o && o.create)) throw new DOMException("nf", "NotFoundError"); store[n] = {}; } return dirHandle(store[n], n); },
    getFileHandle: async (n) => fileHandle(store, n),
    removeEntry: async (n) => { delete store[n]; window.__removed.push(n); } });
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
  const box = await save(page, () => page.click("#enc-go"));
  assert.equal(box.name, "Trip.cbox");
  await page.waitForSelector("#enc-msg.ok");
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
  const zip = await save(page, () => page.click("#dec-go"));
  assert.equal(zip.name, "Trip.zip");
  const unz = path.join(tmp, "unz");
  execFileSync("python", ["-c", "import sys,zipfile;z=zipfile.ZipFile(sys.argv[1]);assert z.testzip() is None;z.extractall(sys.argv[2])", zip.p, unz]);
  for (const [p, d] of Object.entries(files)) assert.ok(fs.readFileSync(path.join(unz, ...p.split("/"))).equals(d), p);
  console.log("ok  limited mode: wrong password refused; right password gives a valid zip with identical contents");

  /* 3. limited mode: one file in, one file back */
  await page.click("#tab-enc");
  await page.setInputFiles("#enc-files", single);
  await page.click("#gen");
  const gen = await page.inputValue("#enc-pw");
  assert.equal(gen.split("-").length, 6);
  assert.equal(await page.inputValue("#enc-pw2"), gen);
  const box1 = await save(page, () => page.click("#enc-go"));
  assert.equal(box1.name, "letter.txt.cbox");
  await page.waitForSelector("#enc-msg.ok");
  await page.click("#tab-dec");
  await page.setInputFiles("#dec-file", box1.p);
  await page.fill("#dec-pw", gen);
  const back = await save(page, () => page.click("#dec-go"));
  assert.equal(back.name, "letter.txt");
  assert.equal(fs.readFileSync(back.p, "utf8"), "one file only");
  console.log("ok  limited mode: generated six-word password, single file round trip");

  /* 4. full mode with stand-in dialogs: streamed save, folder restore, clean-up on a damaged file */
  page = await open(STUB_DIALOGS);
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

  assert.deepEqual(problems, [], "console errors, policy violations or network requests");
  console.log("ok  no console errors, no blocked scripts, no network requests\nALL PASSED");
  await browser.close();
  fs.rmSync(tmp, { recursive: true, force: true });
})().catch((e) => { console.error("FAILED:", e); process.exit(1); });
