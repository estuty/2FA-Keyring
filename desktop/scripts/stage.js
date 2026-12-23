/*
 * Copies the vault page and the files it loads from the website's source into desktop/web/,
 * which is what the desktop app bundles and serves. Only these files go into the app; the website's
 * other pages open in the person's browser instead.
 *
 * Also stamps the version and commit into the page footer, like the website's deploy does.
 * Usage: node scripts/stage.js
 */
"use strict";
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const DESKTOP = path.join(__dirname, "..");
const REPO = path.join(DESKTOP, "..");
const OUT = path.join(DESKTOP, "web");

/* Files and folders copied from the repository, relative to its root. */
const FILES = [
  "app/index.html", "app/app.css", "app/app.js",
  "assets/fonts.css", "assets/chrome.css", "assets/icon.svg",
  "assets/totp.js", "assets/checks.js", "assets/migration.js",
  "assets/fonts", "assets/vendor"
];

function copy(rel) {
  const from = path.join(REPO, rel), to = path.join(OUT, rel);
  const st = fs.statSync(from); // throws if a file the app needs has gone missing
  if (st.isDirectory()) {
    for (const name of fs.readdirSync(from)) copy(path.join(rel, name));
  } else {
    fs.mkdirSync(path.dirname(to), { recursive: true });
    fs.copyFileSync(from, to);
  }
}

function commit() {
  // On a pull request, GITHUB_SHA is a temporary merge commit, so the workflow passes the branch commit.
  if (process.env.BUILD_COMMIT) return process.env.BUILD_COMMIT;
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA;
  try { return execFileSync("git", ["rev-parse", "HEAD"], { cwd: REPO, encoding: "utf8" }).trim(); } catch (e) { return ""; }
}

function stage() {
  fs.rmSync(OUT, { recursive: true, force: true });
  FILES.forEach(copy);
  fs.copyFileSync(path.join(DESKTOP, "resources", "icon.png"), path.join(OUT, "assets", "app-icon.png"));

  const version = fs.readFileSync(path.join(REPO, "VERSION"), "utf8").trim();
  const pkg = JSON.parse(fs.readFileSync(path.join(DESKTOP, "package.json"), "utf8"));
  if (pkg.version !== version) throw new Error(`desktop/package.json version ${pkg.version} doesn't match VERSION ${version}`);

  const sha = commit();
  const repo = process.env.GITHUB_REPOSITORY || "estuty/2FA-Keyring";
  const stamp = /^[0-9a-f]{40}$/.test(sha)
    ? `${version} · desktop app · <a href="https://github.com/${repo}/commit/${sha}">commit ${sha.slice(0, 7)}</a>`
    : `${version} · desktop app · local build`;
  const page = path.join(OUT, "app", "index.html");
  const html = fs.readFileSync(page, "utf8");
  const stamped = html.replace(/<!--BUILD-->[\s\S]*?<!--\/BUILD-->/g, `<!--BUILD-->${stamp}<!--/BUILD-->`);
  if (stamped === html) throw new Error("No <!--BUILD--> marker found in app/index.html");
  fs.writeFileSync(page, stamped);
  return { out: OUT, version, commit: sha };
}

module.exports = { stage, FILES, OUT };
if (require.main === module) {
  const r = stage();
  console.log(`Staged ${path.relative(REPO, r.out)} for version ${r.version}${r.commit ? " at " + r.commit.slice(0, 7) : ""}`);
}
