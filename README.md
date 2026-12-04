<img src="docs/logo.svg" width="96" alt="CipherBox logo">

# CipherBox

Lock files and folders with a password, in your browser, offline.

CipherBox is **one file**: `cipherbox.html`. There is nothing to install. The page cannot connect to the internet, so your files and your password never leave your computer.

![CipherBox, dark mode](docs/encrypt-dark.png)

![CipherBox, light mode](docs/encrypt-light.png)

## How to use it

1. Download `cipherbox.html` (or download this whole project as a ZIP and unpack it).
2. Double-click `cipherbox.html`. It opens in your browser.
3. **To lock:** drop files or a folder on the page, choose a password, press **Encrypt**. You get one file ending in `.cbox`.
4. **To unlock:** open the **Decrypt** tab, choose the `.cbox` file, type the password, press **Decrypt**.

Your original files are never changed or deleted.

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
node tests/roundtrip.js               # format tests, cross-checked against decrypt.py
npm install --no-save playwright-core
node tests/browser.js                 # the page itself, opened from disk in Chrome
```

## Credits

- [hash-wasm](https://github.com/Daninet/hash-wasm) by Dani Biró, MIT licence, for Argon2id. Its licence is in `src/vendor/`.
- The password generator uses the [EFF large word list](https://www.eff.org/dice), CC BY 3.0 US.
