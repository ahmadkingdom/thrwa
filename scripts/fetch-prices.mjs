// Fetches Saudi stock prices from the GuruFocus API and writes an ENCRYPTED prices.json.
// Secrets (GitHub → Settings → Secrets and variables → Actions):
//   GURUFOCUS_API_KEY  – your GuruFocus API token
//   SAU_SYMBOLS        – comma-separated Tadawul codes, e.g. 1020,1150,2010
//   PRICES_KEY         – a passphrase; enter the same one in the app (الإعدادات ← تحديث الأسعار)
// Nothing readable about your holdings is written to the public repository.
import { writeFileSync } from "node:fs";
const { subtle } = globalThis.crypto;

const TOKEN = (process.env.GURUFOCUS_API_KEY || "").trim();
const PASS = (process.env.PRICES_KEY || "").trim();
const SYMS = (process.env.SAU_SYMBOLS || "").split(/[\s,;]+/).map(s => s.replace(/^SAU:/i, "").trim()).filter(Boolean);
if (!TOKEN || !PASS || !SYMS.length) { console.error("Missing secret(s): GURUFOCUS_API_KEY, PRICES_KEY or SAU_SYMBOLS"); process.exit(1); }

const BASE = `https://api.gurufocus.com/public/user/${TOKEN}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function getJSON(url) {
  for (let i = 0; i < 3; i++) {
    try { const r = await fetch(url, { headers: { "User-Agent": "thrwa-price-bot" } });
      if (r.status === 429) { await sleep(3000 * (i + 1)); continue; }
      if (!r.ok) return { _status: r.status };
      return await r.json(); } catch (e) { await sleep(1500); }
  }
  return { _status: "network" };
}
// find a numeric "price" field anywhere in the response
function findPrice(o, depth = 0) {
  if (o == null || depth > 4) return null;
  if (Array.isArray(o)) { for (const x of o) { const p = findPrice(x, depth + 1); if (p) return p; } return null; }
  if (typeof o !== "object") return null;
  for (const k of ["price", "Price", "current_price", "close", "Close", "last"]) {
    const v = parseFloat(o[k]); if (isFinite(v) && v > 0) return v;
  }
  for (const k of ["general", "quote", "summary", "price"]) if (o[k] && typeof o[k] === "object") { const p = findPrice(o[k], depth + 1); if (p) return p; }
  return null;
}
const prices = {}; const stats = { ok: 0, failed: 0, endpoints: {} , statuses: {} };
for (const code of SYMS) {
  const sym = encodeURIComponent(`SAU:${code}`);
  let price = null, used = null;
  for (const [name, url] of [["quote", `${BASE}/stock/${sym}/quote`], ["summary", `${BASE}/stock/${sym}/summary`]]) {
    const j = await getJSON(url);
    if (j && j._status) { stats.statuses[`${name}:${j._status}`] = (stats.statuses[`${name}:${j._status}`] || 0) + 1; continue; }
    price = findPrice(j); if (price) { used = name; break; }
    stats.statuses[`${name}:noprice`] = (stats.statuses[`${name}:noprice`] || 0) + 1;
  }
  if (price) { prices[code] = price; stats.ok++; stats.endpoints[used] = (stats.endpoints[used] || 0) + 1; } else stats.failed++;
  await sleep(400);
}
console.log("prices fetched:", stats);   // counts only — no symbols or token in the log

// encrypt with PBKDF2(passphrase) → AES-GCM (same scheme the app uses)
const enc = new TextEncoder();
const b64 = u => Buffer.from(u).toString("base64");
const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
const base = await subtle.importKey("raw", enc.encode(PASS), "PBKDF2", false, ["deriveKey"]);
const key = await subtle.deriveKey({ name: "PBKDF2", salt, iterations: 250000, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const updatedAt = new Date().toISOString();
const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify({ updatedAt, prices })));
writeFileSync("prices.json", JSON.stringify({ v: 1, updatedAt, ok: stats.ok, failed: stats.failed, statuses: stats.statuses, salt: b64(salt), iv: b64(iv), ct: b64(ct) }, null, 1));
if (!stats.ok) { console.error("No prices fetched"); process.exit(2); }
