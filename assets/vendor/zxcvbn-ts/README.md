# zxcvbn-ts (vendored)

Password strength estimation, served from this site so the app's Content Security Policy stays `script-src 'self'`.
The app loads these files only on screens where you choose a new passphrase.

| File | Package | Version |
| --- | --- | --- |
| `core.js` | `@zxcvbn-ts/core` | 4.3.0 |
| `language-common.js` | `@zxcvbn-ts/language-common` | 4.2.0 |
| `language-en.js` | `@zxcvbn-ts/language-en` | 4.1.2 |

Each file is the package's `dist/zxcvbn-ts.js` browser build, copied unchanged except that the trailing
`//# sourceMappingURL=` line was removed (the source maps aren't shipped). To update, run
`npm pack @zxcvbn-ts/core@<version>` (and the two language packages), extract `package/dist/zxcvbn-ts.js`,
remove that line, and update this table.

Licenses: `LICENSE-zxcvbn-ts.txt` (MIT) for the code. The word lists carry their own notices in
`NOTICE-*.md` and `THIRD_PARTY_LICENSES-*.md`, copied from the packages. The passphrase generator uses
the EFF large word list included in `language-common.js`.
