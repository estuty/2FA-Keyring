/*
 * Writes SHA256SUMS.txt for the downloadable builds in a folder, in the same format as
 * `sha256sum` (so `sha256sum -c SHA256SUMS.txt` or `shasum -a 256 -c SHA256SUMS.txt` checks them).
 *
 * Usage: node scripts/hashes.js <folder> [--check]
 *   --check  verifies the files against an existing SHA256SUMS.txt instead of writing it.
 */
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const RELEASE_FILE = /^2FA-Keyring-.+\.(?:exe|zip|dmg|AppImage)$/;

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}
function releaseFiles(dir) {
  return fs.readdirSync(dir).filter(n => RELEASE_FILE.test(n) && fs.statSync(path.join(dir, n)).isFile()).sort();
}
function write(dir) {
  const files = releaseFiles(dir);
  if (!files.length) throw new Error("No build files found in " + dir);
  const text = files.map(n => `${sha256(path.join(dir, n))}  ${n}`).join("\n") + "\n";
  fs.writeFileSync(path.join(dir, "SHA256SUMS.txt"), text);
  return text;
}
function check(dir, log = console.log) {
  const lines = fs.readFileSync(path.join(dir, "SHA256SUMS.txt"), "utf8").trim().split("\n");
  let bad = 0;
  for (const line of lines) {
    const m = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (!m || !RELEASE_FILE.test(m[2])) { log("BAD LINE: " + line); bad++; continue; }
    const actual = sha256(path.join(dir, m[2]));
    log((actual === m[1] ? "OK   " : "FAIL ") + m[2]);
    if (actual !== m[1]) bad++;
  }
  return bad === 0 && lines.length === releaseFiles(dir).length;
}

module.exports = { sha256, releaseFiles, write, check, RELEASE_FILE };
if (require.main === module) {
  const [dir, flag] = process.argv.slice(2);
  if (!dir) { console.error("usage: node scripts/hashes.js <folder> [--check]"); process.exit(2); }
  if (flag === "--check") process.exit(check(dir) ? 0 : 1);
  process.stdout.write(write(dir));
}
