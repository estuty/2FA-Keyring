# 2FA Keyring desktop app

The same vault as <https://2fa-keyring.com/app/>, as a portable app for Windows, macOS and Linux. Nothing to install: download, open, use.

| System | Download | How to open |
| --- | --- | --- |
| Windows 10 and 11 (x64) | `2FA-Keyring-<version>-windows-x64-portable.exe` | Double-click. The `-windows-x64.zip` is the same app as a folder, and starts faster. |
| macOS 12 or later, Apple silicon | `2FA-Keyring-<version>-macos-arm64.dmg` (or `.zip`) | Drag the app anywhere and open it. |
| macOS 12 or later, Intel | `2FA-Keyring-<version>-macos-x64.dmg` (or `.zip`) | Same as above. |
| Linux (x86_64) | `2FA-Keyring-<version>-linux-x86_64.AppImage` | `chmod +x` the file, then run it. |

## How it relates to the website

- **Same code, bundled.** The app shows the vault page from this repository (`app/` and the files it loads from `assets/`), copied into the app when it's built. It never loads code from the website, so a change to the website can't change an app you already have.
- **Same vault format.** Backups made on the website open in the app and the other way round. Each keeps its own vault: use *Backup → Download backup file* in one and *Restore from an encrypted backup* in the other to move your keys.
- **Same protections:** AES-256-GCM vault encryption, auto-lock, codes hidden until clicked, clipboard clearing after 30 seconds, and a Content Security Policy that blocks all network access.
- **Website pages open in your browser.** Guides, Security, Privacy, Terms and the source link open in your default browser. The app window only ever shows the vault.
- **No automatic updates.** Download a new version when one is released. Your vault stays where it is.

## Where the vault is stored

By default, in your user profile:

- Windows: `%APPDATA%\2FA Keyring`
- macOS: `~/Library/Application Support/2FA Keyring`
- Linux: `~/.config/2FA Keyring`

**Carry it with you (portable mode):** create an empty folder named `2FA-Keyring-Data` next to the app (next to the `.exe`, the `.AppImage` or the `.app`). The app then keeps its vault in that folder, for example on a USB drive. On macOS this only works once the app has been moved out of the Downloads quarantine (macOS runs quarantined apps from a temporary location).

The vault is encrypted with your passphrase wherever it's stored. Keep a backup somewhere else as well.

## Unsigned builds: what you'll see

These builds are **not signed with a paid code-signing certificate**, so each system warns the first time you open one. That's expected; check the SHA-256 hash (below) before you go past the warning.

- **Windows:** SmartScreen says "Windows protected your PC". Choose *More info*, then *Run anyway*.
- **macOS:** the app has only an ad-hoc signature (needed to run on Apple silicon), not a Developer ID signature, and isn't notarized. macOS says it can't check the app for malicious software. Open *System Settings → Privacy & Security*, scroll down and choose *Open Anyway* next to 2FA Keyring.
- **Linux:** no warning. On Ubuntu 24.04 and later, AppArmor stops the Chromium sandbox that Electron apps use, and the AppImage exits with a "chrome-sandbox" or "SUID sandbox" error. Allow it once with an AppArmor profile for the file's location (replace the path, needs sudo):

  ```
  sudo tee /etc/apparmor.d/2fa-keyring <<'EOF'
  abi <abi/4.0>,
  include <tunables/global>
  profile 2fa-keyring /home/*/Applications/2FA-Keyring-*.AppImage flags=(unconfined) {
    userns,
    include if exists <local/2fa-keyring>
  }
  EOF
  sudo apparmor_parser -r /etc/apparmor.d/2fa-keyring
  ```

  Don't use `--no-sandbox` instead: it turns off a protection between the page and your computer.

Signing removes these warnings and lets you prove a download came from this project. It needs an Apple Developer Program membership (for a Developer ID certificate and notarization) and a Windows code-signing certificate. Neither is set up.

## Checking a download

Every build run publishes `SHA256SUMS.txt` with the downloads. Compare the hash of your file with the one listed:

- Windows (PowerShell): `Get-FileHash .\2FA-Keyring-*-portable.exe -Algorithm SHA256`
- macOS: `shasum -a 256 2FA-Keyring-*.dmg`
- Linux: `sha256sum 2FA-Keyring-*.AppImage`, or `sha256sum -c SHA256SUMS.txt --ignore-missing` in the download folder

## Security design

- The window loads only `app://keyring/app/`, a private address served from the files inside the app. Every other request (http, https, file, websockets) is cancelled, on top of the page's `connect-src 'none'` policy.
- The page runs in Chromium's sandbox with context isolation, no Node.js access and no preload script. It gets no browser permissions except the clipboard; camera, microphone, location, notifications and USB/serial/HID devices are refused.
- Spellcheck is off, so typed text is never sent to a dictionary service.
- Developer tools are off in the downloads, and the app quits if it's started with a remote-debugging switch.
- Electron fuses are set in the binary: it can't be run as plain Node.js, `NODE_OPTIONS` and `--inspect` are ignored, only the bundled `app.asar` can run, and on macOS and Windows its contents are checked against the hash recorded at build time.
- Only one copy runs per vault, so two windows can't overwrite each other's changes.

The policy is in `lib/policy.js` and tested by `tests/run.js`. Each build is started once in CI (`scripts/smoke.js`) to check it opens the bundled demo vault, that encryption and storage work, that network requests fail, and that website links leave the app.

## Building it yourself

Needs Node.js 22.

```
cd desktop
npm ci                 # installs the pinned Electron and electron-builder
npm start              # copies the vault page in and opens the app
npm test               # unit tests, no Electron needed
npm run dist           # builds for the system you're on, into dist/
```

`scripts/stage.js` copies the vault page into `web/` before each run or build. `.github/workflows/desktop.yml` builds all three systems on their own GitHub runners, smoke-tests each build and keeps the downloads with their SHA-256 hashes as workflow artifacts for 14 days. Releases come from `.github/workflows/desktop-release.yml`. To publish one, open the repository's **Actions** tab, choose **Desktop release**, then **Run workflow** on `main`, and type the version in `VERSION` (for example `1.2.0`). Pushing a tag like `v1.2.0` does the same. Either way it checks the version matches `VERSION`, is on `main` and has no release yet, rebuilds all three systems, checks every hash, and publishes a GitHub release with the downloads and `SHA256SUMS.txt`, tagged on the commit it built.
