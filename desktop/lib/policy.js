/*
 * Security policy for the 2FA Keyring desktop app. Pure functions with no Electron imports,
 * so they can be unit tested with plain Node (see tests/run.js).
 *
 * The app's pages are served from the files bundled inside the app, under the private origin
 * app://keyring. Nothing is loaded from the website or any other address.
 */
"use strict";
const path = require("path");

const SCHEME = "app";
const HOST = "keyring";
const ORIGIN = SCHEME + "://" + HOST;
const START_URL = ORIGIN + "/app/";
const SITE = "https://2fa-keyring.com";

/* Same policy as the website's _headers file (tests/run.js checks they match). */
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' blob:; " +
  "connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; manifest-src 'none'; worker-src 'none'; frame-ancestors 'none'";

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".png": "image/png"
};

function parse(url) {
  try { return new URL(url); } catch (e) { return null; }
}
function isAppOrigin(u) {
  return !!u && u.protocol === SCHEME + ":" && u.host === HOST && !u.username && !u.password && !u.port;
}

/*
 * Maps an app://keyring/... URL to a file under root. Returns { file, type } or null.
 * Only files with a known type are served, and nothing outside root: dot segments, encoded slashes,
 * backslashes and hidden names are refused rather than cleaned up.
 */
function resolveAsset(url, root) {
  const u = parse(url);
  if (!isAppOrigin(u)) return null;
  let p;
  try { p = decodeURIComponent(u.pathname); } catch (e) { return null; }
  if (!p.startsWith("/") || /[\\\0]/.test(p) || /%/.test(p)) return null;
  if (p.endsWith("/")) p += "index.html";
  const parts = p.split("/").slice(1);
  if (parts.some(s => s === "" || s.startsWith("."))) return null;
  const type = TYPES[path.extname(p).toLowerCase()];
  if (!type) return null;
  const base = path.resolve(root);
  const file = path.resolve(base, ...parts);
  const rel = path.relative(base, file);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return { file, type };
}

/* Headers for every response the app serves. */
function responseHeaders(type) {
  return {
    "Content-Type": type,
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store"
  };
}

/*
 * What to do when the page tries to go somewhere:
 *   { action: "allow" }                  stay: the vault page itself
 *   { action: "external", url }          open in the person's own browser (website pages, https links)
 *   { action: "deny" }                   anything else
 * The vault window never shows anything but the bundled vault page.
 */
function navigationAction(url) {
  const u = parse(url);
  if (!u) return { action: "deny" };
  if (isAppOrigin(u)) {
    if (u.pathname === "/app/" || u.pathname === "/app/index.html") return { action: "allow" };
    // Links to the website's other pages (home, guides, security, privacy, terms) open on the website.
    if (/^\/(?:[a-z0-9-]+\/)*$/.test(u.pathname)) return { action: "external", url: SITE + u.pathname + u.search + u.hash };
    return { action: "deny" };
  }
  if (u.protocol === "https:" && !u.username && !u.password) return { action: "external", url: u.href };
  return { action: "deny" };
}

/* Network requests the app may make: only its own bundled files, and blob: images made from QR pictures. */
function requestAllowed(url) {
  const u = parse(url);
  if (!u) return false;
  if (isAppOrigin(u)) return true;
  return u.protocol === "blob:" && u.href.startsWith("blob:" + ORIGIN + "/");
}

/* Browser permissions: only writing to and reading the clipboard, and only for the app's own pages. */
const CLIPBOARD = new Set(["clipboard-sanitized-write", "clipboard-read"]);
function permissionAllowed(permission, requestingUrl) {
  const u = parse(requestingUrl || "");
  return CLIPBOARD.has(permission) && isAppOrigin(u);
}

/*
 * Portable data: if a folder named 2FA-Keyring-Data sits next to the app (the .exe, the .AppImage or
 * the .app bundle), the vault is kept there instead of in the user's profile, so the app and its
 * vault can travel together on a USB drive. Returns that folder's path, or null.
 */
const PORTABLE_DIR = "2FA-Keyring-Data";
function appLocation({ platform, env, execPath }) {
  if (platform === "win32") return env.PORTABLE_EXECUTABLE_DIR || path.win32.dirname(execPath);
  if (platform === "linux") return env.APPIMAGE ? path.posix.dirname(env.APPIMAGE) : path.posix.dirname(execPath);
  if (platform === "darwin") {
    const m = /^(.*?\.app)\/Contents\/MacOS\/[^/]+$/.exec(execPath);
    return m ? path.posix.dirname(m[1]) : path.posix.dirname(execPath);
  }
  return null;
}
function portableDataDir(opts) {
  const where = appLocation(opts);
  if (!where) return null;
  const join = opts.platform === "win32" ? path.win32.join : path.posix.join;
  const dir = join(where, PORTABLE_DIR);
  return opts.isDirectory(dir) ? dir : null;
}

/* Chromium switches that would let another program look inside the running app. */
const DEBUG_SWITCHES = /^--(?:remote-debugging-port|remote-debugging-pipe|remote-debugging-address|inspect|inspect-brk|inspect-port|debug|js-flags)(?:=|$)/;
function hasDebugSwitch(argv) {
  return argv.some(a => DEBUG_SWITCHES.test(String(a)));
}

module.exports = {
  SCHEME, HOST, ORIGIN, START_URL, SITE, CSP, PORTABLE_DIR,
  resolveAsset, responseHeaders, navigationAction, requestAllowed, permissionAllowed,
  appLocation, portableDataDir, hasDebugSwitch
};
