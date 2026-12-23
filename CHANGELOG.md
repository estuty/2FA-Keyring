# Changelog

All notable changes to 2FA Keyring. Versions follow [semantic versioning](https://semver.org/). The site footer shows the exact version and commit that is deployed.

## 1.2.0 (2026-12-23)

### Added
- **Desktop app:** a portable 2FA Keyring for Windows (single `.exe` or `.zip`), macOS (`.dmg` or `.zip`, Apple silicon and Intel) and Linux (`.AppImage`). It runs the vault page bundled inside the app instead of loading it from the website, keeps the same vault and backup format, and adds a sandboxed window that can't leave the vault page, no permissions beyond the clipboard, and Electron fuses that block running it as Node.js or with debugging switches. An optional `2FA-Keyring-Data` folder next to the app keeps the vault with it, for example on a USB drive. Builds aren't code-signed yet. See `desktop/README.md`.
- **Desktop builds in CI:** `.github/workflows/desktop.yml` builds each system on its own runner, starts every build once to check it works, and keeps the downloads with their SHA-256 hashes. Releases are started from the Actions tab (Desktop release → Run workflow) or by pushing a version tag. `.github/workflows/desktop-release.yml` then builds that version the same way and publishes a GitHub release with the downloads and `SHA256SUMS.txt`.

### Security
- **Passphrase strength:** new passphrases are rated by the zxcvbn-ts estimator, which knows common passwords, words, names, dates and keyboard patterns, in place of the old character-type estimate. A passphrase needs zxcvbn's top score, so predictable choices like `Summer2024!!`, which the old meter rated "Good", are refused. The checker loads only when you create a vault or change the passphrase. Existing passphrases keep working.
- **Suggest a passphrase:** creating a vault and changing the passphrase offer five random words from the EFF large word list (about 64 bits), picked with the browser's secure random generator.
- **Codes hidden until clicked:** clicking a code shows it until the end of its period and copies it. Turn this off in Settings.
- **Clipboard clearing:** a copied code is cleared from the clipboard after 30 seconds while the page is in front. If you switched away in between, it's only cleared when the browser lets the page confirm the clipboard still holds the code. Turn this off in Settings.
- **Faster auto-lock by default:** 2 minutes without activity (new option), and lock when you switch tabs. These defaults apply in browsers without saved settings; saved settings are kept.
- **Websites next to codes:** each key can store its website (Edit key → Website). It's shown under the name and in the copy message, so you can check you're on the real site.
- **Pinned deploy tool:** Wrangler is installed from `package-lock.json` with `npm ci`, so every package is checked against a recorded hash, instead of being resolved fresh by `npx` on each deploy. Pull requests run a dry-run deploy to check it.

### Changed
- Add keys: pasting a Microsoft Authenticator activation link, or a picture of its QR code, now explains that only Microsoft's own app can use it and how to get a normal QR code or secret key from Microsoft instead of saying "That isn't an otpauth:// link." Other links in the same paste are still added.
- Security page: recommends a separate browser profile without other extensions for the vault, and describes the new defaults and clipboard behavior.
- README: deploy token instructions use a custom token limited to Workers Scripts: Edit on one account, with an expiry date.

### Compatibility
- Existing vaults and backups open unchanged. The new optional `site` field is ignored by older versions.

## 1.1.1 (2026-10-16)

### Changed
- Service setup guide checked against Google, GitHub, Microsoft, AWS and Discord's official documentation, with exact menu names and a source link for each. AWS's two consecutive codes, GitHub's 28-day check-up and Google's 2-Step Verification requirement are now stated. Microsoft's page doesn't describe adding a third-party app, and the guide now says so.
- Google Authenticator export steps use Google's current menu names (Transfer codes → Export codes). Added a warning that deleting a synced code removes it from every device.
- Home page no longer lists Microsoft among confirmed services until that can be verified.

## 1.1.0 (2026-10-16)

### Added
- **Demo mode** (`/app/#demo`): a sample vault of clearly labelled public test keys, kept in memory only. It never reads or writes a saved vault.
- **Google Authenticator import:** decodes `otpauth-migration://` export QR codes and links on the device, including exports split across several codes. Shows a review list with duplicates and unsupported entries (HOTP, MD5) before anything is saved, and reminds you to verify codes before removing the originals.
- **Backup confidence:** counts changes since the last backup and reminds you after adding, editing or deleting keys or changing the passphrase. A new "Check a backup" step opens a backup in memory and compares it with the vault without changing anything. Backups now record when the vault was saved.
- **Favorites and groups** stored inside the encrypted vault, with filter chips. Press `/` to search.
- **Guides:** getting started, Google Authenticator migration, backup and restore, setting up popular services, self-hosting.
- Sitemap, robots.txt, canonical URLs, social preview image and structured data. A 404 page.
- Unit tests (`node tests/run.js`) for the TOTP core and the import decoder, run on every pull request.

### Changed
- New home page: clearer value, "Create your vault" and "Try a demo" actions, an interactive sample vault, migration and backup sections, verifiable trust information and project status.
- Pages moved to folder URLs (`/security/`, `/privacy/`, `/terms/`). Old `.html` addresses redirect permanently.
- Accuracy: describes the bundled jsQR library as a locally hosted dependency, explains the risk of a compromised deployment, states the real auto-lock defaults, separates "codes work offline once open" from reopening offline, and describes the Content Security Policy as a defense layer.

### Compatibility
- Existing vaults and backups open unchanged. The envelope format is the same; new optional fields (`group`, `fav`, `savedAt`) are ignored by older versions.

## 1.0.0 (2026-10-16)

First public release at 2fa-keyring.com: encrypted local vault, TOTP codes, several keys at once, QR images, encrypted backups, auto-lock, strict security headers.
