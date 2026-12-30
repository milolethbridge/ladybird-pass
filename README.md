# Ladybird Pass

A Chrome-style local password manager for [Ladybird Browser](https://ladybird.org/) on Windows, backed by **Windows DPAPI** encryption via WebExtensions Native Messaging.

No cloud account, no extra runtime, and no separate master password: your vault is encrypted directly to your Windows user login, just like Chrome's built-in password manager.

## Screenshots

### Vault Manager (Dark Mode)

![Ladybird Pass Vault — Dark Mode](docs/screenshots/vault-dark.png)

### Vault Manager (Light Mode)

![Ladybird Pass Vault — Light Mode](docs/screenshots/vault-light.png)

### Toolbar Popup

<p align="center">
  <img src="docs/screenshots/popup-dark.png" alt="Ladybird Pass Toolbar Popup" width="372" />
</p>

## Features

- **Chrome-like autofill**: automatically fills login forms when there is a single exact-origin match (toggleable in Settings), plus an inline field dropdown for multiple accounts.
- **Save, update & never-save prompts**: offers a slide-in prompt when you submit a new or changed password, and respects your never-save list.
- **Strong password generator**: generates 20-character random passwords using `crypto.getRandomValues()` on sign-up / new-password fields, in the popup, and in the vault modal.
- **Master-detail Vault UI**:
  - Groups multiple logins under each site cleanly.
  - Dedicated views for **All Passwords**, **Websites**, **Local / LAN** hosts, **Reused** passwords, and **Never Saved** origins.
  - Instant search (`/` shortcut), keyboard navigation (`↑` / `↓`), sorting (A–Z, recently used, recently added), strength & reuse badges, one-click username/password copy, and inline delete confirmation.
  - Adapts automatically to light and dark system themes.
- **Chrome migration**: drag-and-drop import for standard `Chrome Passwords.csv` exports (plus CLI import with secure zero-overwrite shredding).

## Security & Encryption Architecture

Ladybird Pass splits the browser UI from credential storage using WebExtensions Native Messaging:

```
Ladybird WebExtension (content.js / popup / vault)
        │  runtime.connectNative("com.ladybirdpass.host")
        ▼  4-byte length-prefixed JSON over stdio
LadybirdPassHost.exe (Windows C# native host)
        │  Windows DPAPI (CurrentUser) + AES-256-CBC + HMAC-SHA256
        ▼
%LOCALAPPDATA%\LadybirdPass\vault.dat
```

- **Envelope encryption**: the vault generates a random 64-byte master key (32-byte AES-256 encryption key + 32-byte HMAC-SHA256 authentication key), protects that key with **Windows DPAPI** (`ProtectedData.Protect(..., DataProtectionScope.CurrentUser)`), and encrypts the JSON payload with AES-256-CBC + Encrypt-then-MAC (HMAC-SHA256) using a fresh random IV on every write.
- **Local-only**: credentials never leave your machine and are never stored in browser `storage.local` or plaintext files.
- **Atomic writes & locking**: writes go through a named mutex, temporary file, backup copy (`vault.dat.bak`), and atomic replace.

## Installation (Windows)

Ladybird Pass compiles using the `.NET Framework 4` C# compiler (`csc.exe`) already built into Windows — no Visual Studio or .NET SDK install is required.

1. Clone this repository:
   ```powershell
   git clone https://github.com/milolethbridge/ladybird-pass.git
   cd ladybird-pass
   ```

2. Build the native host, register the Native Messaging manifest, run the crypto self-test, and package the `.xpi`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1
   ```
   This installs `LadybirdPassHost.exe` into `%LOCALAPPDATA%\LadybirdPass\`, registers `%APPDATA%\Ladybird\NativeMessagingHosts\com.ladybirdpass.host.json`, and builds `%LOCALAPPDATA%\LadybirdPass\LadybirdPass-1.1.0.xpi`.

3. Enable unsigned extensions in Ladybird (`extensions.allow_unsigned` = `true` in Ladybird's `Settings.json` or Advanced Settings).

4. In Ladybird, open `about:extensions`, click **Install from file**, and select `%LOCALAPPDATA%\LadybirdPass\LadybirdPass-1.1.0.xpi`.

## Migrating Passwords from Chrome

Chrome encrypts saved passwords on Windows with App-Bound Encryption (`v20`), so external tools cannot read them directly without your Windows Hello / PIN approval.

1. In Chrome, open `chrome://password-manager/settings`.
2. Next to **Export passwords**, click **Download file** and approve the Windows Hello / PIN prompt.
3. Either:
   - Open the **Ladybird Pass** vault → **Import / Export** and drag-and-drop `Chrome Passwords.csv` (then delete the CSV), **or**
   - Import and securely zero-shred the CSV in one command:
     ```powershell
     & "$env:LOCALAPPDATA\LadybirdPass\LadybirdPassHost.exe" --import-chrome-csv "$env:USERPROFILE\Downloads\Chrome Passwords.csv" --shred
     ```

## Project Structure

```
├── extension/              # WebExtension (MV2 for Ladybird)
│   ├── manifest.json
│   ├── background.js       # Native messaging bridge & domain matching
│   ├── content.js          # Form detection, autofill dropdown & save prompt
│   ├── popup.html / .js    # Toolbar popup
│   ├── vault.html / .js    # Master-detail Vault Manager UI
│   └── icons/
├── host/
│   └── LadybirdPassHost.cs # Windows DPAPI + AES-256-CBC + HMAC-SHA256 native host
├── scripts/
│   ├── install-windows.ps1 # Build, register & package on Windows
│   └── package-xpi.py      # Cross-platform .xpi packager
└── docs/screenshots/       # Demo-data UI screenshots
```

## License

[MIT](LICENSE)
