<img src="docs/logo.svg" width="96" alt="Cipher Box logo">

# Cipher Box

Lock files and folders with a password, in your browser, offline.

![Your files and a password go in, one locked file comes out, and nothing leaves this computer](docs/overview.svg)

Cipher Box is **one file**: `cipherbox.html`. There is nothing to install. Its security policy blocks the page from fetching or sending data, and your files and password are processed only inside your browser.

**For anything sensitive, download `cipherbox.html` and open it from your computer.** A copy served from a website (such as GitHub Pages) is fetched again on each visit, you cannot check its fingerprint while it runs, and it shares its web address with other pages published there, which could reach it. Use a hosted copy to try the tool.

![Cipher Box in dark mode with three files chosen and a generated password, ready to encrypt](docs/encrypt-dark.png)

## How to use it

1. Download `cipherbox.html` (or download this whole project as a ZIP and unpack it).
2. Double-click `cipherbox.html`. It opens in your browser.
3. **To lock:** drop files or a folder on the page, choose a password, press **Encrypt**, then **Save file**. You get one file ending in `.cbox`. With several files you can choose **Separate files** to get a separate `.cbox` for each file instead, and save those one at a time or all together as a ZIP.
4. **To unlock:** open the **Decrypt** tab, choose the `.cbox` file, type the password, press **Decrypt**, then **Save**. If there are several files, you can save them all as one ZIP or save single files from the list.

A password the page rates as weak is allowed only after you tick a box saying you accept the risk. **Make one for me** gives you six random words instead.

Nothing is saved until you press a Save button. The one exception is a result bigger than 256 MB in Chrome or Edge: it cannot wait in memory, so the page asks where to save it before it starts.

Your original files are never changed or deleted.

No file ever replaces another. If two files have the same name, or names that would collide on some computer (`a?.txt` and `a*.txt`, or `A.txt` and `a.txt`), one is saved as `name (2)` and the page says so.

## Read this before you rely on it

- **A lost password cannot be recovered.** There is no reset. Keep the password in a password manager or on paper.
- **Keep a copy of `cipherbox.html` next to your locked files**, so you can always open them again.
- Browser extensions can read any page you open. For sensitive files, use a private window with extensions switched off.
- This is version 0.1. It has automated tests but has not had an independent security review.

## Which browser?

| Browser | Works | Size limit |
|---|---|---|
| Chrome, Edge (computer) | Full mode: writes straight to disk, restores folders | None |
| Firefox, Safari, phones | Limited mode: result is held in memory; folders come back as a ZIP | 1 GB in total |

The page tells you which mode you are in.

What has been tested: Chrome on Windows, opened by double-click, by an automated test (`tests/browser.js`). The Windows save dialogs themselves cannot be driven by a test, so that step was exercised with stand-ins. Firefox and Safari have not been tested yet.

## What it uses

- **AES-256-GCM** for the contents, in 1 MB chunks, so large files never need to fit in memory.
- **Argon2id** (64 MB, 3 passes) to turn the password into a key, which makes guessing slow. If the browser cannot run it, the page falls back to PBKDF2 with 600,000 rounds and tells you.
- File names, folder structure and dates are hidden inside the locked file.

The exact layout is in [FORMAT.md](FORMAT.md).

## A second way to open your files

`decrypt.py` is a small, separate program that opens `.cbox` files without the web page. It exists so you are never dependent on one tool.

```
pip install "cryptography>=44"
python decrypt.py holiday.cbox
```

## Check that your copy is genuine

`cipherbox.html.sha256` holds the fingerprint of the official page. To check your copy on Windows:

```
certutil -hashfile cipherbox.html SHA256
```

On macOS or Linux: `shasum -a 256 cipherbox.html`. The result must match the fingerprint file.

## For developers

The page is assembled from the files in `src/`:

```
python build.py                       # writes cipherbox.html and its fingerprint
python build.py --check               # fails if the page or fingerprint is stale
node tests/roundtrip.js               # format tests, cross-checked against decrypt.py
npm install --no-save playwright-core
node tests/browser.js                 # the page itself, opened from disk in Chrome
```

## About

The page has an **About Cipher Box** section at the bottom. Open it for the technical details: what the tool is, why it is useful, when to use it and when not to, how it works, and its limits.

## Credits

- [hash-wasm](https://github.com/Daninet/hash-wasm) by Dani Biró, MIT licence, for Argon2id. Its licence is in `src/vendor/` and at the top of `cipherbox.html`.
- The password generator uses the [EFF large word list](https://www.eff.org/dice), CC BY 3.0 US.

## Licence

MIT. See [LICENSE](LICENSE).
