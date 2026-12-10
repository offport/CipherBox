# CipherBox file format, version 1

A `.cbox` file is a fixed 87-byte header followed by encrypted chunks. All integers are big-endian.

## Header

| Offset | Size | Field | Notes |
|---:|---:|---|---|
| 0 | 8 | magic | ASCII `CIPHRBOX` |
| 8 | 1 | version | `1` |
| 9 | 1 | kdf_id | `1` = PBKDF2-HMAC-SHA256, `2` = Argon2id |
| 10 | 4 | p1 | Argon2id: memory in KiB. PBKDF2: iterations |
| 14 | 4 | p2 | Argon2id: passes. PBKDF2: `0` |
| 18 | 4 | p3 | Argon2id: parallelism. PBKDF2: `0` |
| 22 | 16 | salt | random |
| 38 | 1 | chunk_log2 | plaintext chunk size is `2^chunk_log2` bytes; writers use `20` (1 MiB) |
| 39 | 16 | file_nonce | random |
| 55 | 32 | header_mac | HMAC-SHA256 over bytes 0–54 |

Defaults written by CipherBox: Argon2id with 65536 KiB (64 MiB), 3 passes, parallelism 1. If WebAssembly is unavailable, PBKDF2 with 600,000 iterations.

Readers refuse headers outside these limits, so a hostile file cannot demand huge resources: Argon2id memory 8–1,048,576 KiB, passes 1–16, parallelism 1–8; PBKDF2 iterations 1,000–10,000,000; chunk_log2 16–24.

## Keys

1. `password_bytes` = the password, Unicode-normalised to NFC, encoded as UTF-8.
2. `master` = 32 bytes from the KDF named in the header, with `salt`.
3. `mac_key` = HKDF-SHA256(ikm = `master`, salt = `file_nonce`, info = `CipherBox v1 header`), 32 bytes.
4. `payload_key` = HKDF-SHA256(ikm = `master`, salt = `file_nonce`, info = `CipherBox v1 payload`), 32 bytes.

`header_mac` is checked first. A mismatch means a wrong password or a damaged header, and nothing else is read.

## Payload

The plaintext is split into chunks of `2^chunk_log2` bytes. Each chunk is encrypted with AES-256-GCM under `payload_key`, with no associated data, and stored as ciphertext followed by its 16-byte tag.

The 12-byte nonce of chunk *i* (counting from 0) is the 11-byte big-endian value of *i*, followed by one byte: `1` for the last chunk, `0` otherwise.

- Every chunk except the last holds exactly `2^chunk_log2` plaintext bytes.
- The last chunk holds 1 to `2^chunk_log2` bytes.
- The counter in the nonce stops chunks being reordered; the last-chunk byte stops the file being cut short; the per-file key stops chunks being moved between files.

A reader decides that a chunk is the last one when the bytes remaining in the file are no more than one full encrypted chunk.

## Plaintext: a list of records

| Size | Field |
|---:|---|
| 1 | type: `1` = file, `2` = empty folder, `0` = end |
| 2 | path length in bytes (not present for type `0`) |
| n | path, UTF-8, `/` between folders, no leading `/` |
| 8 | size in bytes (`0` for folders) |
| 8 | modified time, signed milliseconds since 1970-01-01 UTC, `0` if unknown |
| size | file contents |

The list ends with a single `0` byte, which must be the final byte of the last chunk.

Writers must not store path parts that are empty, `.` or `..`, or that contain `\` or control characters. Readers must reject parts that are empty, `.` or `..`. Early writers could store `\` and control characters (legal in file names on macOS and Linux), so readers replace each with `_` and never treat it as a separator. Readers must never write outside the folder chosen for output, and must never let one entry replace another: names that clash after cleaning, or differ only in letter case, get ` (2)`, ` (3)` and so on.

## Streaming caveat

A reader that writes files as it goes has released some plaintext before the final chunk is verified. If any later chunk fails, it must delete everything it wrote. Both CipherBox and `decrypt.py` do this.

## What is not hidden

The total size of the contents, to within a few hundred bytes per file, and the key-method settings in the header. File names, folder structure, individual sizes and dates are all inside the encrypted part.
