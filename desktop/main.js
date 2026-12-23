/*
 * 2FA Keyring desktop app (Electron main process).
 *
 * The window shows the same vault page as https://2fa-keyring.com/app/, loaded from the copy
 * bundled inside the app (app://keyring/app/), never from the website. The vault format is the same,
 * so encrypted backups move freely between the website and the desktop app.
 *
 * Hardening, on top of the page's own protections (strict CSP, auto-lock, clipboard clearing):
 *   - renderer sandboxed, context isolation on, no Node.js and no preload script in the page
 *   - only bundled files can load; every other request is cancelled
 *   - the window never leaves the vault page: website pages and https links open in the default browser
 *   - no browser permissions except the clipboard, no spellcheck (it can send words to a server)
 *   - developer tools off and debugging switches refused in packaged builds
 *   - one running copy per vault, so two windows can't overwrite each other's changes
 * The packaged builds also flip Electron's fuses (see electron-builder.yml): no running as plain Node.js,
 * no NODE_OPTIONS or --inspect, and the app code is checked against its recorded hash where supported.
 */
"use strict";
const { app, BrowserWindow, Menu, protocol, session, shell } = require("electron");
const fs = require("fs");
const os = require("os");
const path = require("path");
const P = require("./lib/policy");

const WEB_ROOT = path.join(__dirname, "web");
const smokeArg = process.argv.find(a => a.startsWith("--smoke-test="));
const SMOKE_OUT = smokeArg ? smokeArg.slice("--smoke-test=".length) : null;

if (app.isPackaged && P.hasDebugSwitch(process.argv)) {
  // Someone started the app with a debugging switch. Refuse rather than expose an unlocked vault.
  process.exit(1);
}

/* Where the vault lives: a fresh throwaway profile for the smoke test, a portable folder if present. */
if (SMOKE_OUT) {
  app.setPath("userData", fs.mkdtempSync(path.join(os.tmpdir(), "2fa-keyring-smoke-")));
} else {
  const portable = P.portableDataDir({
    platform: process.platform, env: process.env, execPath: process.execPath,
    isDirectory: d => { try { return fs.statSync(d).isDirectory(); } catch (e) { return false; } }
  });
  if (portable) {
    app.setPath("userData", portable);
    app.setPath("sessionData", portable);
  }
}

app.enableSandbox();
protocol.registerSchemesAsPrivileged([{ scheme: P.SCHEME, privileges: { standard: true, secure: true } }]);

const opened = []; // links the smoke test asked to open, instead of opening them
function openExternal(url) {
  if (SMOKE_OUT) { opened.push(url); return; }
  shell.openExternal(url).catch(() => {});
}

async function serve(request) {
  const hit = request.method === "GET" ? P.resolveAsset(request.url, WEB_ROOT) : null;
  if (hit) {
    try {
      const body = await fs.promises.readFile(hit.file);
      return new Response(body, { status: 200, headers: P.responseHeaders(hit.type) });
    } catch (e) { /* fall through to 404 */ }
  }
  return new Response("Not found", { status: 404, headers: P.responseHeaders("text/plain; charset=utf-8") });
}

function lockDownSession(ses) {
  ses.setPermissionRequestHandler((wc, permission, callback, details) =>
    callback(P.permissionAllowed(permission, (details && details.requestingUrl) || wc.getURL())));
  ses.setPermissionCheckHandler((wc, permission, requestingOrigin) => P.permissionAllowed(permission, requestingOrigin));
  ses.setDevicePermissionHandler(() => false);
  ses.on("select-hid-device", (e, d, cb) => { e.preventDefault(); cb(""); });
  ses.on("select-serial-port", (e, d, cb) => { e.preventDefault(); cb(""); });
  ses.on("select-usb-device", (e, d, cb) => { e.preventDefault(); cb(""); });
  ses.setSpellCheckerEnabled(false);
  ses.webRequest.onBeforeRequest((details, callback) => callback({ cancel: !P.requestAllowed(details.url) }));
}

/* Every page or frame: no new windows, no webviews, no leaving the vault page. */
app.on("web-contents-created", (e, contents) => {
  const guard = (ev, url) => {
    const a = P.navigationAction(url);
    if (a.action === "allow") return;
    ev.preventDefault();
    if (a.action === "external") openExternal(a.url);
  };
  contents.on("will-navigate", guard);
  contents.on("will-redirect", guard);
  contents.on("will-attach-webview", ev => ev.preventDefault());
  contents.setWindowOpenHandler(({ url }) => {
    const a = P.navigationAction(url);
    if (a.action !== "deny") openExternal(a.action === "external" ? a.url : P.SITE + "/app/");
    return { action: "deny" };
  });
});

function buildMenu() {
  const isMac = process.platform === "darwin";
  const link = (label, p) => ({ label, click: () => openExternal(P.SITE + p) });
  const view = [{ role: "resetZoom" }, { role: "zoomIn" }, { role: "zoomOut" }, { type: "separator" }, { role: "togglefullscreen" }];
  if (!app.isPackaged) view.push({ type: "separator" }, { role: "toggleDevTools" });
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    ...(isMac ? [{ role: "appMenu" }] : []),
    { role: "fileMenu" },
    { role: "editMenu" },
    { label: "View", submenu: view },
    { role: "windowMenu" },
    { role: "help", submenu: [
      link("Guides", "/guides/"),
      link("Backup and restore", "/guides/backup-and-restore/"),
      link("Security model", "/security/"),
      { label: "Source code", click: () => openExternal("https://github.com/estuty/2FA-Keyring") }
    ] }
  ]));
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1100, height: 820, minWidth: 380, minHeight: 520,
    show: false,
    title: "2FA Keyring",
    autoHideMenuBar: true,
    icon: process.platform === "linux" ? path.join(WEB_ROOT, "assets", "app-icon.png") : undefined,
    webPreferences: {
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInSubFrames: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
      navigateOnDragDrop: false,
      safeDialogs: true,
      devTools: !app.isPackaged
    }
  });
  win.once("ready-to-show", () => { if (!SMOKE_OUT) win.show(); });
  win.loadURL(P.START_URL + (SMOKE_OUT ? "#demo" : ""));
  return win;
}

/* Packaged-build check run by CI on each system: loads the bundled demo vault and reports what it sees. */
async function smokeTest(win) {
  const done = (result) => {
    try { fs.writeFileSync(SMOKE_OUT, JSON.stringify(result, null, 2)); } catch (e) {}
    app.exit(result.ok ? 0 : 1);
  };
  setTimeout(() => done({ ok: false, error: "timed out" }), 60000).unref();
  try {
    await new Promise(r => win.webContents.once("did-finish-load", r));
    await new Promise(r => setTimeout(r, 1500));
    let screenshot = "saved";
    try { // a picture for people reviewing the build; some CI machines can't capture a hidden window
      const shot = await win.webContents.capturePage();
      if (shot.isEmpty()) screenshot = "empty";
      else fs.writeFileSync(SMOKE_OUT.replace(/\.json$/, "") + ".png", shot.toPNG());
    } catch (e) { screenshot = "unavailable: " + e.message; }
    const page = await win.webContents.executeJavaScript(`(async () => {
      const $ = s => document.querySelector(s);
      let storage = false;
      try { localStorage.setItem("smoke", "1"); storage = localStorage.getItem("smoke") === "1"; localStorage.removeItem("smoke"); } catch (e) {}
      let networkBlocked = false;
      try { await fetch("https://example.com/"); } catch (e) { networkBlocked = true; }
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode("round trip"));
      const pt = new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
      const guide = document.querySelector('a[href="/guides/"]');
      if (guide) guide.click();
      await new Promise(r => setTimeout(r, 500));
      return {
        origin: location.origin, path: location.pathname, title: document.title,
        secureContext: isSecureContext, storage, networkBlocked, aesRoundTrip: pt === "round trip",
        blockedMessageShown: !$("#blocked").hidden,
        demoVaultShown: !$("#appView").hidden, demoKeys: document.querySelectorAll("#list > li").length,
        build: ($(".build") || {}).textContent, hasNode: typeof require !== "undefined" || typeof process !== "undefined"
      };
    })()`);
    const result = Object.assign({ opened, screenshot, platform: process.platform, arch: process.arch, electron: process.versions.electron }, page);
    result.ok = page.origin === P.ORIGIN && page.path === "/app/" && page.secureContext && page.storage && page.networkBlocked &&
      page.aesRoundTrip && !page.blockedMessageShown && page.demoVaultShown && page.demoKeys >= 6 && !page.hasNode &&
      opened.includes(P.SITE + "/guides/");
    done(result);
  } catch (e) {
    done({ ok: false, error: String(e && e.stack || e) });
  }
}

if (!SMOKE_OUT && !app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => {
    const w = BrowserWindow.getAllWindows()[0];
    if (w) { if (w.isMinimized()) w.restore(); w.show(); w.focus(); }
  });
  app.whenReady().then(() => {
    lockDownSession(session.defaultSession);
    protocol.handle(P.SCHEME, serve);
    buildMenu();
    const win = createWindow();
    if (SMOKE_OUT) smokeTest(win);
    app.on("activate", () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
  });
  app.on("window-all-closed", () => app.quit());
}
