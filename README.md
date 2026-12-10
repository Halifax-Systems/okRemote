# okRemote

A desktop connection manager for SSH, RDP, VNC, web and external-tool sessions. Hosts live in an encrypted vault file, organised in folders that pass credentials and settings down to everything inside them. Runs on Windows, macOS and Linux. No telemetry.

## Features

- Encrypted vault: one `.okvault` file (Argon2id key derivation, XChaCha20-Poly1305 for credentials), with automatic backups and an audit log
- SSH terminal with private key, agent, password and keyboard-interactive sign-in, host-key pinning, session logging and search
- Built-in RDP client; an external client such as FreeRDP or mstsc can be set per connection
- VNC through an installed viewer (TigerVNC, or Screen Sharing on macOS); web sessions in an app window or the system browser; any other tool through a command line with `%HOST%`-style variables
- Jump chains and port forwards (local, SOCKS5 and remote), shared between sessions and reconnected automatically
- Tabs, split panes, a command palette and quick connect (`user@host:port`, `rdp://host`, `https://host`)
- Import from OpenSSH config, PuTTY, Remote Desktop Connection Manager (.rdg), CSV and okRemote JSON; export to JSON without credentials

## Build

Requires [Rust](https://rustup.rs) 1.94 or later and Node.js 20 or later.

On Linux, install the WebKit and system libraries first (Debian and Ubuntu package names):

```sh
sudo apt install libwebkit2gtk-4.1-dev libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev libdbus-1-dev pkg-config
```

Run in development mode:

```sh
cd app
npm ci
npx tauri dev
```

Build installers with the script for your platform. Output goes to `target/release/bundle/`.

| Platform | Command | Output |
| --- | --- | --- |
| Linux | `scripts/build-linux.sh` | .deb, .rpm, AppImage |
| macOS | `scripts/build-macos.sh` (add `--native` for the current architecture only) | .app, .dmg (universal by default) |
| Windows | `scripts\build-windows.ps1` | .msi, NSIS setup, portable zip in `dist\<version>\windows` |

Installers are not code-signed. macOS builds use an ad-hoc signature.

Run the tests:

```sh
cargo test --workspace
```

## Where data is kept

| What | Location |
| --- | --- |
| Vault files | Wherever you create them; the default is `Documents/OkRemote/personal.okvault` |
| Settings, device host keys, logs | The OS config folder: `%APPDATA%\OkRemote`, `~/Library/Application Support/OkRemote` or `~/.config/OkRemote` |
| Automatic backups | `backups/<workspace id>/` inside the config folder |
| Remembered passphrases | The OS keychain (Windows Credential Manager, macOS Keychain, Secret Service on Linux) |

Portable mode: put an empty file named `portable` next to the executable, and settings, backups and logs are kept in a `data` folder beside it.

## Layout

| Path | Contents |
| --- | --- |
| `crates/ok-model` | Shared records, option inheritance, quick-connect parser |
| `crates/ok-crypto` | Key derivation and sealed values |
| `crates/ok-store` | The SQLite vault: schema, versioned saves, host keys, audit log, backups |
| `crates/ok-import` | Importers |
| `app/src-tauri/` | Desktop shell: commands, SSH, RDP and tunnels |
| `app/src/` | React and TypeScript interface |
| `scripts/` | Release build scripts |

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
