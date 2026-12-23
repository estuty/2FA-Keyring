/*
 * Starts a packaged build in smoke-test mode and checks what it reports.
 * The app opens the bundled demo vault with a throwaway profile, checks encryption, storage,
 * blocked network access and link handling, saves a screenshot, writes a JSON report and quits.
 *
 * Usage: node scripts/smoke.js <path to the app's executable> <report.json> [extra args...]
 * On Linux CI it runs under xvfb-run.
 */
"use strict";
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const [exe, report, ...extra] = process.argv.slice(2);
if (!exe || !report) { console.error("usage: node scripts/smoke.js <executable> <report.json> [args...]"); process.exit(2); }
const out = path.resolve(report);
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.rmSync(out, { force: true });

const env = Object.assign({}, process.env);
delete env.ELECTRON_RUN_AS_NODE;
const child = spawn(exe, [...extra, "--smoke-test=" + out], { env, stdio: "inherit" });
const timer = setTimeout(() => { console.error("Smoke test timed out"); child.kill(); }, 120000);
child.on("error", e => { console.error(e); process.exit(1); });
child.on("exit", code => {
  clearTimeout(timer);
  let r = null;
  // The Windows portable .exe hands over to the app and can return before the report is written.
  const deadline = Date.now() + 60000;
  (function wait() {
    try { r = JSON.parse(fs.readFileSync(out, "utf8")); } catch (e) { r = null; }
    if (!r && Date.now() < deadline) return setTimeout(wait, 1000);
    if (!r) { console.error(`No smoke report (exit code ${code})`); process.exit(1); }
    console.log(JSON.stringify(r, null, 2));
    if (!r.ok) { console.error("Smoke test failed"); process.exit(1); }
    console.log("Smoke test passed: " + exe);
  })();
});
