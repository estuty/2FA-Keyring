/*
 * Desktop app tests. Plain Node, no Electron needed: run with `node desktop/tests/run.js`.
 * Covers the security policy (which files are served, where the window may go, permissions,
 * portable data folder), the staging script, and settings that must not drift.
 * The packaged app itself is checked on each system by the smoke test in .github/workflows/desktop.yml.
 */
"use strict";
const fs = require("fs"), path = require("path"), os = require("os");
const P = require("../lib/policy");
const DESKTOP = path.join(__dirname, ".."), REPO = path.join(DESKTOP, "..");

let pass = 0, fail = 0;
function ok(c, msg) { if (c) pass++; else { fail++; console.log("FAIL:", msg); } }

/* --- which files are served --- */
const root = path.join(os.tmpdir(), "keyring-root");
const r = u => P.resolveAsset(u, root);
ok(r("app://keyring/app/") && r("app://keyring/app/").file === path.join(root, "app", "index.html"), "start page maps to app/index.html");
ok(r("app://keyring/app/").type.startsWith("text/html"), "start page is HTML");
ok(r("app://keyring/assets/vendor/zxcvbn-ts/core.js").file === path.join(root, "assets", "vendor", "zxcvbn-ts", "core.js"), "nested asset");
ok(r("app://keyring/assets/fonts/jetbrains-mono.woff2").type === "font/woff2", "font type");
ok(r("app://keyring/app/?x=1#demo") !== null, "query and hash ignored");
for (const bad of [
  "app://keyring/../package.json", "app://keyring/app/..%2f..%2fpackage.json",
  "app://keyring/app/%252e%252e/x.js", "app://keyring/app\\..\\..\\main.js", "app://keyring/assets/%5c..%5cmain.js",
  "app://keyring/.git/config.js", "app://keyring/assets/.hidden.js", "app://keyring//etc/passwd.js",
  "app://keyring/package.json", "app://keyring/main", "app://keyring/assets/x.exe", "app://keyring/a%00.js",
  "app://other/app/", "app://keyring:8080/app/", "app://user:pw@keyring/app/", "https://2fa-keyring.com/app/",
  "file:///etc/passwd", "not a url", "app://keyring/assets/%E0%A4%A.js"
]) ok(r(bad) === null, "refused: " + bad);

/* URL parsing folds ".." (also written %2e%2e) into the path before it reaches the app, so it can't climb out of the root. */
const folded = r("app://keyring/%2e%2e/%2e%2e/main.js");
ok(folded && folded.file === path.join(root, "main.js"), "dot segments stay inside the bundled files");

/* --- headers --- */
const h = P.responseHeaders("text/html; charset=utf-8");
ok(h["Content-Security-Policy"] === P.CSP && h["X-Content-Type-Options"] === "nosniff" && h["Referrer-Policy"] === "no-referrer", "security headers");
const headersFile = fs.readFileSync(path.join(REPO, "_headers"), "utf8");
const siteCsp = /Content-Security-Policy:\s*(.+)/.exec(headersFile)[1].trim();
ok(siteCsp === P.CSP, "desktop CSP matches the website's _headers");
const pageCsp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(fs.readFileSync(path.join(REPO, "app", "index.html"), "utf8"))[1];
ok(P.CSP.startsWith(pageCsp), "desktop CSP includes the vault page's own policy");

/* --- where the window may go --- */
const nav = u => P.navigationAction(u);
ok(nav("app://keyring/app/").action === "allow", "vault page allowed");
ok(nav("app://keyring/app/#demo").action === "allow", "demo hash allowed");
ok(nav("app://keyring/app/index.html").action === "allow", "index.html allowed");
ok(nav("app://keyring/guides/").url === "https://2fa-keyring.com/guides/", "guides open on the website");
ok(nav("app://keyring/guides/backup-and-restore/").url === "https://2fa-keyring.com/guides/backup-and-restore/", "nested guide opens on the website");
ok(nav("app://keyring/#faq").url === "https://2fa-keyring.com/#faq", "home FAQ opens on the website");
ok(nav("app://keyring/security/#report").url === "https://2fa-keyring.com/security/#report", "security report link");
ok(nav("https://github.com/estuty/2FA-Keyring").action === "external", "https link opens in browser");
for (const bad of ["http://example.com/", "file:///etc/passwd", "javascript:alert(1)", "data:text/html,hi", "app://keyring/assets/app.js",
  "app://evil/app/", "https://user:pw@example.com/", "smb://host/share", "ms-settings:", "vbscript:x", "app://keyring/app/../main.js"]) {
  const a = nav(bad);
  ok(a.action === "deny" || (a.action === "external" && a.url.startsWith("https://2fa-keyring.com/")), "not opened: " + bad);
}
ok(nav("app://keyring/app/../main.js").action === "deny", "path tricks denied");

/* --- requests and permissions --- */
ok(P.requestAllowed("app://keyring/assets/totp.js"), "own files load");
ok(P.requestAllowed("blob:app://keyring/0b6f5a2e-1111-4222-8333-944455556666"), "own blob images load");
for (const bad of ["https://2fa-keyring.com/app/", "http://localhost/", "ws://x/", "file:///etc/passwd", "blob:https://evil.example/x", "app://other/x.js", "data:,x"])
  ok(!P.requestAllowed(bad), "request refused: " + bad);
ok(P.permissionAllowed("clipboard-sanitized-write", "app://keyring/app/"), "clipboard write allowed");
ok(P.permissionAllowed("clipboard-read", "app://keyring"), "clipboard read allowed for own origin");
for (const perm of ["media", "geolocation", "notifications", "openExternal", "hid", "serial", "usb", "fullscreen", "pointerLock", "fileSystem", "display-capture", "window-management"])
  ok(!P.permissionAllowed(perm, "app://keyring/app/"), "permission refused: " + perm);
ok(!P.permissionAllowed("clipboard-read", "https://evil.example/"), "clipboard refused for other origins");
ok(!P.permissionAllowed("clipboard-read", ""), "clipboard refused without origin");

/* --- portable data folder --- */
const yes = () => true, no = () => false;
ok(P.portableDataDir({ platform: "win32", env: { PORTABLE_EXECUTABLE_DIR: "E:\\Apps" }, execPath: "C:\\Temp\\x\\2FA Keyring.exe", isDirectory: yes }) === "E:\\Apps\\2FA-Keyring-Data", "Windows portable exe uses the folder next to the .exe");
ok(P.portableDataDir({ platform: "win32", env: {}, execPath: "E:\\2FA Keyring\\2FA Keyring.exe", isDirectory: yes }) === "E:\\2FA Keyring\\2FA-Keyring-Data", "Windows zip uses the folder next to the .exe");
ok(P.portableDataDir({ platform: "linux", env: { APPIMAGE: "/media/usb/2FA-Keyring.AppImage" }, execPath: "/tmp/.mount_x/2fa-keyring", isDirectory: yes }) === "/media/usb/2FA-Keyring-Data", "AppImage uses the folder next to the AppImage");
ok(P.portableDataDir({ platform: "darwin", env: {}, execPath: "/Volumes/USB/2FA Keyring.app/Contents/MacOS/2FA Keyring", isDirectory: yes }) === "/Volumes/USB/2FA-Keyring-Data", "macOS uses the folder next to the .app");
ok(P.portableDataDir({ platform: "linux", env: { APPIMAGE: "/media/usb/x.AppImage" }, execPath: "/x", isDirectory: no }) === null, "no folder, normal profile");
ok(P.portableDataDir({ platform: "freebsd", env: {}, execPath: "/x", isDirectory: yes }) === null, "unknown system, normal profile");

/* --- debugging switches --- */
for (const a of ["--remote-debugging-port=9222", "--remote-debugging-pipe", "--inspect", "--inspect-brk=0", "--js-flags=--allow-natives-syntax"])
  ok(P.hasDebugSwitch(["app", a]), "debug switch caught: " + a);
ok(!P.hasDebugSwitch(["app", "--smoke-test=/tmp/x.json", "--no-sandbox-not-really"]), "ordinary switches pass");

/* --- staging --- */
const { stage, OUT } = require("../scripts/stage");
const st = stage();
const staged = fs.readFileSync(path.join(OUT, "app", "index.html"), "utf8");
ok(/<!--BUILD-->1\.\d+\.\d+ · desktop app · /.test(staged), "version stamped");
const refs = [...staged.matchAll(/(?:src|href)="(\/(?:assets|app)\/[^"#?]+)"/g)].map(m => m[1]);
ok(refs.length >= 8, "page references found (" + refs.length + ")");
for (const ref of refs) {
  const hit = P.resolveAsset("app://keyring" + ref, OUT);
  ok(hit && fs.existsSync(hit.file), "bundled and served: " + ref);
}
for (const n of ["core", "language-common", "language-en"]) ok(fs.existsSync(path.join(OUT, "assets", "vendor", "zxcvbn-ts", n + ".js")), "zxcvbn " + n + " bundled");
ok(fs.existsSync(path.join(OUT, "assets", "fonts", "jetbrains-mono.woff2")) && fs.existsSync(path.join(OUT, "assets", "fonts", "bricolage-grotesque.woff2")), "fonts bundled");
ok(!fs.existsSync(path.join(OUT, "index.html")) && !fs.existsSync(path.join(OUT, "guides")), "website pages not bundled");
const vendorLicenses = ["assets/vendor/LICENSE-jsQR.txt", "assets/vendor/zxcvbn-ts/LICENSE-zxcvbn-ts.txt", "assets/fonts/LICENSE-JetBrains-Mono.txt"];
for (const f of vendorLicenses) ok(fs.existsSync(path.join(OUT, f)), "license shipped: " + f);
ok(st.version === fs.readFileSync(path.join(REPO, "VERSION"), "utf8").trim(), "version from VERSION");

/* --- published hashes --- */
const H = require("../scripts/hashes");
const hd = fs.mkdtempSync(path.join(os.tmpdir(), "keyring-hashes-"));
fs.writeFileSync(path.join(hd, "2FA-Keyring-1.2.0-linux-x86_64.AppImage"), "abc");
fs.writeFileSync(path.join(hd, "2FA-Keyring-1.2.0-windows-x64-portable.exe"), "");
fs.writeFileSync(path.join(hd, "builder-debug.yml"), "not a release file");
const sums = H.write(hd);
ok(sums.includes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  2FA-Keyring-1.2.0-linux-x86_64.AppImage"), "SHA-256 of a known value");
ok(sums.includes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  2FA-Keyring-1.2.0-windows-x64-portable.exe"), "SHA-256 of an empty file");
ok(!sums.includes("builder-debug"), "only release files are listed");
ok(H.check(hd, () => {}), "hashes verify");
fs.writeFileSync(path.join(hd, "2FA-Keyring-1.2.0-linux-x86_64.AppImage"), "abd");
ok(!H.check(hd, () => {}), "a changed file fails the check");
fs.rmSync(hd, { recursive: true, force: true });

/* --- settings that must not drift --- */
const pkg = JSON.parse(fs.readFileSync(path.join(DESKTOP, "package.json"), "utf8"));
for (const [n, v] of Object.entries(pkg.devDependencies)) ok(/^\d+\.\d+\.\d+$/.test(v), "exact version pinned: " + n);
ok(!pkg.dependencies || Object.keys(pkg.dependencies).length === 0, "no runtime npm dependencies in the app");
const lock = JSON.parse(fs.readFileSync(path.join(DESKTOP, "package-lock.json"), "utf8"));
ok(lock.packages["node_modules/electron"].version === pkg.devDependencies.electron, "lockfile matches Electron version");
const main = fs.readFileSync(path.join(DESKTOP, "main.js"), "utf8");
for (const s of ["sandbox: true", "contextIsolation: true", "nodeIntegration: false", "webSecurity: true", "spellcheck: false", "devTools: !app.isPackaged", "app.enableSandbox()", "requestSingleInstanceLock"])
  ok(main.includes(s), "main.js keeps " + s);
ok(!/preload\s*:/.test(main), "no preload script");
ok(!/allowRunningInsecureContent:\s*true|webSecurity:\s*false|nodeIntegration:\s*true/.test(main), "no unsafe window options");
const yml = fs.readFileSync(path.join(DESKTOP, "electron-builder.yml"), "utf8");
for (const [k, v] of [["runAsNode", "false"], ["enableNodeOptionsEnvironmentVariable", "false"], ["enableNodeCliInspectArguments", "false"],
  ["enableEmbeddedAsarIntegrityValidation", "true"], ["onlyLoadAppFromAsar", "true"], ["grantFileProtocolExtraPrivileges", "false"]])
  ok(new RegExp("^\\s+" + k + ":\\s*" + v + "\\b", "m").test(yml), "fuse " + k + " = " + v);
ok(/^asar: true$/m.test(yml), "app packed in asar");
ok(/^publish: null$/m.test(yml), "builds never publish by themselves");

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
