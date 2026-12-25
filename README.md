# okRemote

A desktop connection manager for SSH, RDP, VNC, web and external-tool sessions. Hosts live in a vault file, organised in folders that pass down credentials and settings. Credentials are encrypted; host names, notes, options, folder names, trusted host keys and the audit log are stored in plain text, so treat the file as sensitive. Runs on macOS, Windows and Linux. No telemetry.

## Features

- **Vault file**: one `.okvault` file; credentials are encrypted with Argon2id + XChaCha20-Poly1305; backups and an audit log
- **SSH terminal** with key, agent, password and keyboard-interactive login
- **Built-in RDP client**; VNC, web and custom tools open through your installed clients
- **Jump chains and port forwards** (local, SOCKS5, remote)
- **Tabs, split panes**, command palette and quick connect
- **Import** from OpenSSH config, PuTTY, RDCMan, CSV and JSON

## Build

Requires [Rust](https://rustup.rs) 1.85+ and Node.js 20+. On Linux, install `libwebkit2gtk-4.1-dev libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev libdbus-1-dev`.

```sh
cd app
npm install
npx tauri dev      # run
npx tauri build    # installers
```

## Updates

Choose **Check for updates** in the app menu. okRemote asks GitHub for the list of releases and, if there is a newer one, offers it. **Update** downloads it, installs it and restarts okRemote. Nothing is downloaded until you press it, and only files signed with the project's update key are accepted. okRemote does not check by itself unless you turn on the check at startup in Settings.

The portable Windows version does not replace itself; it opens the release page instead.

## Command line

The same program also runs two commands without opening a window:

```sh
okremote export-csv my.okvault -o connections.csv            # passwords left out
okremote export-csv my.okvault -o connections.csv --passwords # PLAINTEXT passwords included
okremote verify my.okvault                                    # integrity check, exit code 0 = intact
```

The passphrase is asked for on the terminal without echo. For scripts, use `--passphrase-file FILE` (first line of the file) or the `OKREMOTE_PASSPHRASE` environment variable. It cannot be passed as an argument, because arguments are visible to every user on the machine. Exit codes: 0 success, 1 failure or problems found, 2 bad command line. `-o` refuses to replace an existing file unless you add `--force`, and creates the file readable by you only. On Windows the release build is a window-less program; output appears when started from a terminal (not tested on Windows).

## Exporting to CSV

Use **Export to CSV…** in the workspace menu, the app menu or the command palette, or `okremote export-csv`. Columns, in this order, are the ones the CSV importer reads, so an export can be imported again:

`name, host, port, protocol, username, password, domain, folder, tags, notes`

- `folder` is the full path (`Prod/Web`), `tags` are separated by `;`, `port` is always the effective port.
- A flat file cannot express inheritance, so credentials set on a folder are written on every connection inside it.
- Private keys and key passphrases are **never** exported.
- Passwords are included only when you ask for them (the checkbox in the app, `--passwords` on the command line).
- Every export is recorded in the audit log (how many connections, whether passwords were included, never any values).

> **Warning: an export with passwords is a plaintext file.** It is not encrypted and anyone who can read it has your passwords. Save it somewhere private, never email, sync or commit it, and delete it as soon as you are done. Files are created readable by you only on macOS and Linux. Spreadsheet programs treat cells that start with `=`, `+`, `-` or `@` as formulas; values are written exactly as stored, so open the file as plain text or import it as text rather than double-clicking it.

## Vault file format

A vault is one file, `*.okvault`, which is a standard [SQLite](https://sqlite.org) database. Any SQLite tool can open it; you will see the structure but not the secrets.

| Property | Value |
| --- | --- |
| Application id (`PRAGMA application_id`) | `0x4F4B524D` (`OKRM`) |
| Schema version (`PRAGMA user_version`) | `1`. A file with a higher number opens read-only; a lower one is upgraded after a copy is saved next to it as `<name>.pre-migration-<time>.okvault` |
| Journal | WAL, `synchronous=FULL`, `secure_delete=ON` |
| Tables | `workspace` (id, name, kdf_params, wrapped_key), `folders`, `connections`, `tunnels`, `terminal_profiles`, `host_keys`, `audit_log`, `settings` (holds the `canary`) |

While the vault is open SQLite also keeps `<name>.okvault-wal` and `-shm` beside it. Do not copy the vault with a file manager while it is open (the newest changes live in the `-wal` file). Use the app's **Back up now**, or close the vault first.

### What is encrypted, and what is not

| Encrypted | Stored in plain text |
| --- | --- |
| Per folder and per connection: username, password, domain, private key, key passphrase (one sealed value in the `secret_blob` column) | Folder and connection names, host names, ports, protocols, options, tags, notes, tunnel and terminal profiles, trusted host keys, the audit log (including before/after copies of edited items), workspace name, timestamps |

Treat the vault file as sensitive even though passwords are sealed: it lists every machine you connect to.

### How the encryption works

There are two layers, so changing the passphrase never re-encrypts your data:

```
passphrase ──Argon2id(salt, m, t, p)──▶ KEK (32 bytes)
                                         │ unwraps
                                         ▼
                             vault key (32 random bytes)  ◀── stored only as `workspace.wrapped_key`
                                         │ seals
                                         ▼
                 every secret_blob, and the canary in `settings`
```

- **Key derivation:** Argon2id version 0x13, output 32 bytes, from the passphrase's UTF-8 bytes (no Unicode normalisation) and a random 16-byte salt. New vaults use 64 MiB memory, 4 lanes and a time cost calibrated to about 300 ms on the creating machine (3 to 12 passes). Parameters are stored in `workspace.kdf_params` as JSON: `{"alg":"argon2id","m_cost":65536,"t_cost":3,"p_cost":4,"salt":"<base64>"}`. When reading a file the app refuses weaker parameters (under 19 MiB, under 2 passes, no lanes, salt under 16 bytes) and absurdly large ones that would exhaust memory.
- **Sealing:** XChaCha20-Poly1305. A *sealed value* is the text `xc20p:v1:` followed by standard base64 (with padding) of `nonce (24 bytes) ‖ ciphertext ‖ Poly1305 tag (16 bytes)`. Each seal uses a fresh random 24-byte nonce, which is large enough that reuse is not a practical concern.
- **Binding (associated data):** the AAD is `owner_id ‖ 0x00 ‖ field`. For the wrapped key it is `<workspace id> 0x00 wrapped_key`, for the canary `<workspace id> 0x00 canary`, for a secret `<connection or folder id> 0x00 secret`. A sealed value copied into another row, or into another vault, fails to authenticate.
- **Secret contents:** the plaintext of a `secret_blob` is a JSON object with any of `username`, `password`, `domain`, `private_key`, `key_passphrase`.
- **Canary:** `settings.canary` holds the sealed text `okremote-vault`. After unwrapping the vault key the app decrypts it to be certain the key is right before showing anything.
- **Passphrases:** at least 8 characters. Anyone with a copy of the file can guess offline, so the passphrase is the limit of the protection: use a long one.

### Decrypting a vault by hand

You do not need okRemote to read your own data. [`docs/decrypt_okvault.py`](docs/decrypt_okvault.py) is a short reference implementation (Python with `argon2-cffi` and `pynacl`):

```sh
pip install argon2-cffi pynacl
python3 docs/decrypt_okvault.py my.okvault          # asks for the passphrase, prints JSON
```

The steps it follows:

1. Read `id`, `kdf_params` and `wrapped_key` from the `workspace` table.
2. Derive the KEK with Argon2id from the passphrase and the stored salt and costs, 32 bytes out.
3. Strip `xc20p:v1:` from `wrapped_key`, base64-decode, split into nonce (first 24 bytes) and the rest, and decrypt with XChaCha20-Poly1305 using the KEK and AAD `id ‖ 0x00 ‖ "wrapped_key"`. The result is the 32-byte vault key. An authentication failure here means a wrong passphrase.
4. For each row of `folders` and `connections` with a `secret_blob`, open it the same way with the vault key and AAD `row id ‖ 0x00 ‖ "secret"`, and parse the JSON.

### Protection against damage

A file can never be made *impossible* to damage (a failing disk can corrupt anything), so the design makes damage unlikely, prevents it from spreading, and makes it detectable and recoverable:

- **Atomic saves.** Every change runs in one SQLite transaction: it is written completely or not at all. With WAL and `synchronous=FULL` a save that was reported as done survives a crash or power cut, and a crash in the middle leaves the previous state.
- **Edit conflicts.** Every record carries a version number; a save based on a stale copy is refused instead of overwriting newer data.
- **Checked on every open.** The file must carry the SQLite header and okRemote's application id (otherwise it is "not a vault"), and passes SQLite's `quick_check` (otherwise it is reported as damaged and left untouched rather than written to).
- **Tamper evidence.** Every sealed value is authenticated: a single changed bit makes it fail with an error instead of returning wrong data. A wrong passphrase and a damaged key are told apart from a damaged file.
- **Changing the passphrase is verified** before it is committed. The new passphrase is derived again from what was stored and must unwrap the vault key, or the change is rolled back.
- **Backups are verified.** The app keeps rotating backups (setting *Backup retention*), and every backup, including **Back up now**, is reopened and put through SQLite's full `integrity_check` before it counts. Upgrades save a copy first.
- **Private files.** Vaults and backups are created readable by you only on macOS and Linux.
- **`okremote verify`** runs the full check on demand: SQLite integrity plus decrypting and authenticating every sealed secret.

What this does not do: an attacker (or a sync tool) who can *write* to the file can still change the plain-text columns above, such as pointing a connection's host at another machine, because only secrets are authenticated. Keep vault files out of locations other people can write to, and verify after restoring from anywhere you do not control.

## Layout

| Path | Contents |
| --- | --- |
| `crates/` | Core libraries: model, crypto, vault store, importers |
| `app/src-tauri/` | Desktop shell, SSH, RDP and tunnels |
| `app/src/` | React + TypeScript interface |
