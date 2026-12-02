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

const sleep = ms => new Promise(r => setTimeout(r, ms));
const mask = t => String(t).split(TOKEN).join("***").replace(/\s+/g, " ").slice(0, 160);
// Candidate ways to call GuruFocus (the classic "public" API and the newer Data API).
const PUB = `https://api.gurufocus.com/public/user/${TOKEN}`;
const CANDIDATES = [
  // works (verified 2026-12-02): GuruFocus Data API with Bearer token
  { name: "data-api bearer", url: c => `https://api.gurufocus.com/data/stocks/${encodeURIComponent("SAU:" + c)}/profile`, headers: { Authorization: `Bearer ${TOKEN}` } },
];
// fallbacks, only tried if the method above stops working
for (const fmt of [c => `SAU:${c}`, c => `XSAU:${c}`, c => `${c}.SR`]) {
  CANDIDATES.push({ name: `public-quote ${fmt("X")}`, url: c => `${PUB}/stock/${encodeURIComponent(fmt(c))}/quote` });
  CANDIDATES.push({ name: `public-summary ${fmt("X")}`, url: c => `${PUB}/stock/${encodeURIComponent(fmt(c))}/summary` });
}
for (const base of ["https://api.gurufocus.com/data", "https://api.gurufocus.com/v1", "https://api.gurufocus.com/api", "https://api.gurufocus.com"]) {
  CANDIDATES.push({ name: `${base} bearer`, url: c => `${base}/stocks/${encodeURIComponent("SAU:" + c)}/profile`, headers: { Authorization: `Bearer ${TOKEN}` } });
  CANDIDATES.push({ name: `${base} header`, url: c => `${base}/stocks/${encodeURIComponent("SAU:" + c)}/profile`, headers: { Authorization: TOKEN } });
  CANDIDATES.push({ name: `${base} query`, url: c => `${base}/stocks/${encodeURIComponent("SAU:" + c)}/profile?api_key=${TOKEN}` });
}
async function call(cand, code) {
  for (let i = 0; i < 3; i++) {
    try {
      const r = await fetch(cand.url(code), { headers: { "User-Agent": "thrwa-price-bot", Accept: "application/json", ...(cand.headers || {}) } });
      if (r.status === 429) { await sleep(3000 * (i + 1)); continue; }
      const text = await r.text();
      if (!r.ok) return { status: r.status, body: text };
      try { return { status: r.status, json: JSON.parse(text) }; } catch { return { status: "notjson", body: text }; }
    } catch (e) { await sleep(1500); }
  }
  return { status: "network" };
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
// 1) probe with the first symbol to find a working method (logs status only, token masked)
let method = null;
for (const cand of CANDIDATES) {
  const r = await call(cand, SYMS[0]);
  const p = r.json ? findPrice(r.json) : null;
  console.log(`probe: ${cand.name} -> ${r.status}${p ? " price OK" : ""}${r.body ? " | " + mask(r.body) : ""}`);
  if (p) { method = cand; break; }
  await sleep(300);
}
const prices = {}; const stats = { method: method ? method.name : null, ok: 0, failed: 0, statuses: {} };
if (method) for (const code of SYMS) {
  const r = await call(method, code); const p = r.json ? findPrice(r.json) : null;
  if (p) { prices[code] = p; stats.ok++; } else { stats.failed++; stats.statuses[r.status] = (stats.statuses[r.status] || 0) + 1; }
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
writeFileSync("prices.json", JSON.stringify({ v: 1, updatedAt, method: stats.method, ok: stats.ok, failed: stats.failed, statuses: stats.statuses, salt: b64(salt), iv: b64(iv), ct: b64(ct) }, null, 1));
if (!stats.ok) { console.error("No prices fetched"); process.exit(2); }
