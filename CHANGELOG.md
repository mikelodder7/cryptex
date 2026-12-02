# Changelog

## 3.0.0 (unreleased)

### Breaking

- The encrypted VFS and Turso encrypted IO keyrings use a new file format. Each file starts with a
  header holding a random salt, a file id, the key derivation function, the cipher and its costs,
  so a keyring reopens with only its password. Pages carry a 24-byte nonce slot, and the cipher
  choice is XChaCha20-Poly1305 (default) or AES-256-GCM. 2.x files cannot be opened directly; use
  `cryptex::migrate::migrate_v2` or `cryptex -k evfs migrate`.
- `cipher=chacha20poly1305` becomes `cipher=xchacha20poly1305` for those two backends. The
  `salt=` value is no longer used by them.
- Windows secrets are stored directly in Credential Manager, without the extra DPAPI layer, and
  with `CRED_PERSIST_LOCAL_MACHINE` instead of `CRED_PERSIST_ENTERPRISE`. Secrets written by 2.x
  are still read, and are rewritten in the new form on first read.
- Linux items are tagged `application=cryptex` instead of `lox`. Old items are still read,
  deleted and replaced.
- A file keyring with no home directory to live in is now an error, instead of falling back to
  the directory the crate was built in.
- `secret-service` 6, `windows` 0.101 and Turso `0.9.0-pre.8`.

### Added

- The `fips` feature limits every keyring to FIPS-approved algorithms: AES-256-GCM, and
  PBKDF2-HMAC-SHA256 (`iterations=`, at least 600000, salts of at least 16 bytes) in place of
  Argon2id. The implementations are RustCrypto, not a CMVP-validated module.
- `cryptex::migrate` reads 2.x encrypted VFS and Turso encrypted IO files.
- The CLI drives file keyrings: `--keyring sqlcipher|evfs|turso|turso-io`, plus `migrate`.
- The `nitrokey` feature: a keyring keyed by a Nitrokey 3, or any FIDO2 key, through
  `hmac-secret`, with `cryptex -k nitrokey setup|get|set|delete|list`. Adds `ctap-hid-fido2`.
- `keys()` on every file keyring.
- The `file_keyring` and `nitrokey` examples.
- Crate-level documentation, docs on every public item, and `missing_docs` enforced.

### Security

- Each page is bound to the keyring header's digest, its file's role and its position, so
  editing the header, swapping pages or copying a page between the database, its journal or WAL
  and another keyring fails authentication.
- New page keyrings refuse Argon2 costs below Argon2's defaults; stored costs are capped before
  any derivation.
- The encrypted VFS wipes its key when the keyring is dropped; decrypted pages and
  connection-string values are zeroized; parse errors no longer echo input characters.
- Only `~/.cryptex`, or a folder cryptex creates, is restricted to 0700. SQLCipher and Turso
  files are created 0600 before the database library opens them.
- Rekey flushes the directory after its rename and refuses to run over a leftover journal.
- Hardware connection-string errors no longer echo the input, which can hold a password or PIN.
- macOS `set` and `delete` make one keychain call each, and `list_secrets` no longer panics on an
  empty keychain.

### Fixed

- Turso's own crates are pinned with it, so a newer Turso pre-release can no longer break the
  build.
- `turso-encrypted-io` builds on its own.
