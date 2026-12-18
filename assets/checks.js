/*
 * 2FA Keyring: passphrase strength, passphrase generator and account website parsing.
 * Pure functions. The strength check and the generator need zxcvbn-ts, which the app loads from
 * /assets/vendor/zxcvbn-ts/ only when you choose a new passphrase (see app.js).
 */
"use strict";
const PASS_MIN = 12;
const PASS_WORDS = 5;
/* Words that make a passphrase easy to guess for this app in particular. */
const PASS_CONTEXT = ["2fa", "keyring", "2fa-keyring", "2fakeyring", "authenticator", "vault", "passphrase", "password"];

let zxcvbnFactory = null;
function zxcvbnReady() {
  const z = globalThis.zxcvbnts;
  return !!(z && z.core && z["language-common"] && z["language-en"]);
}
function zxcvbnInstance() {
  if (zxcvbnFactory) return zxcvbnFactory;
  if (!zxcvbnReady()) throw new Error("zxcvbn-ts isn't loaded");
  const z = globalThis.zxcvbnts, common = z["language-common"], en = z["language-en"];
  zxcvbnFactory = new z.core.ZxcvbnFactory({
    translations: en.translations,
    graphs: common.adjacencyGraphs,
    dictionary: Object.assign({}, common.dictionary, en.dictionary)
  });
  return zxcvbnFactory;
}

/*
 * Rates a new passphrase. Returns {level, ok, warning, guessesLog10}.
 * level: 0 empty, 1 too weak, 2 almost, 3 good, 4 strong. Only levels 3 and 4 are accepted (ok).
 * Accepting needs zxcvbn's top score (at least 10^10 estimated guesses), because the vault can be
 * attacked offline: zxcvbn rates "Summer2024!!" a 3, at about 10^8 guesses.
 */
function passphraseStrength(p, extraInputs) {
  p = String(p || "");
  if (!p) return { level: 0, ok: false, warning: "", guessesLog10: 0 };
  const r = zxcvbnInstance().check(p, PASS_CONTEXT.concat(extraInputs || []));
  const g = r.guessesLog10;
  const level = r.score <= 2 ? 1 : r.score === 3 ? 2 : g < 14 ? 3 : 4;
  return { level: level, ok: p.length >= PASS_MIN && level >= 3, warning: (r.feedback && r.feedback.warning) || "", guessesLog10: g };
}

/* The EFF large word list (7,776 words), bundled inside zxcvbn-ts's common language pack. */
function passphraseWords() {
  const z = globalThis.zxcvbnts;
  const list = z && z["language-common"] && z["language-common"].dictionary["diceware-common"];
  if (!Array.isArray(list) || list.length !== 7776) throw new Error("word list missing");
  return list;
}

/* A uniformly random integer in [0, n), using rejection sampling so no word is more likely than another. */
function randomBelow(n, rand32) {
  const limit = Math.floor(0x100000000 / n) * n;
  for (;;) {
    const x = rand32();
    if (x < limit) return x % n;
  }
}
function cryptoRand32() {
  return crypto.getRandomValues(new Uint32Array(1))[0];
}

/* Five random words from the EFF list, joined by hyphens: about 64 bits of randomness. */
function generatePassphrase(words, rand32) {
  const list = passphraseWords(), n = words || PASS_WORDS, out = [];
  for (let i = 0; i < n; i++) out.push(list[randomBelow(list.length, rand32 || cryptoRand32)]);
  return out.join("-");
}

/*
 * Turns what someone typed as an account's website into a bare host name, or "" when empty.
 * Accepts "github.com", "https://github.com/login" or "GitHub.com". Throws a user error otherwise.
 */
function normSite(input) {
  let s = String(input || "").trim();
  if (!s) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = "https://" + s;
  let u;
  try { u = new URL(s); } catch (e) { throw uerr("Enter the website as a domain, for example github.com."); }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw uerr("Enter the website as a domain, for example github.com.");
  let host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (host.indexOf("www.") === 0) host = host.slice(4);
  if (u.username || u.password || u.port || host.length > 253 || !/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(host)) {
    throw uerr("Enter the website as a domain, for example github.com.");
  }
  return host;
}
