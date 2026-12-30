// The live parts of the web page: the firewall, the scanner, the audit log and the compliance report, in the browser.
// The rules come from the Python code when the page is built, and a test checks that both give the same answers.

const INVISIBLE = /[\u00AD\u200B-\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]|[\u{E0100}-\u{E01EF}]/gu;
const stripInvisible = text => text.replace(INVISIBLE, "");
const decodeTags = text => [...text].map(c => c.codePointAt(0)).filter(n => n >= 0xE0020 && n < 0xE007F).map(n => String.fromCharCode(n - 0xE0000)).join("");
const encodeTags = text => [...text].map(c => String.fromCodePoint(0xE0000 + c.charCodeAt(0))).join("");
const swap = (text, table) => [...text].map(c => table[c] ?? c).join("");
const NAMED = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00A0" };
const unescapeHtml = text => text.replace(/&(?:#x([0-9a-f]+)|#(\d+)|(\w+));/gi, (all, hex, dec, name) =>
  hex ? String.fromCodePoint(parseInt(hex, 16)) : dec ? String.fromCodePoint(+dec) : NAMED[name] ?? all);
const rot13 = text => text.replace(/[a-z]/gi, c => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < "n" ? 13 : -13)));

function decodeTokens(text, pattern, toBytes) {
  const out = [];
  for (const [token] of text.matchAll(pattern)) {
    try {
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(toBytes(token)));
      if (!/[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/u.test(decoded)) out.push(decoded);
    } catch { /* not text */ }
  }
  return out.join(" ");
}
const fromBase64 = token => {
  const clean = token.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  return [...atob(clean + "=".repeat((4 - clean.length % 4) % 4))].map(c => c.charCodeAt(0));
};
const fromHex = token => token.match(/../g).map(pair => parseInt(pair, 16));

function readings(text, rules) {
  const base = stripInvisible(text).normalize("NFKC");
  const found = { "as written": base };
  const candidates = {
    "web page codes": unescapeHtml(base),
    "invisible characters": decodeTags(text),
    "look-alike letters": swap(base, rules.lookalikes),
    "numbers for letters": swap(base, rules.leet),
    "base64": decodeTokens(base, /[A-Za-z0-9+/_-]{16,}={0,2}/g, fromBase64),
    "hex": decodeTokens(base, /\b(?:[0-9a-fA-F]{2}){12,}\b/g, fromHex),
    "rot13": rot13(base),
  };
  for (const [name, version] of Object.entries(candidates)) if (version.trim() && version !== base) found[name] = version;
  return found;
}

function inspect(text, rules) {
  const hits = new Map();
  for (const [where, version] of Object.entries(readings(text, rules))) {
    for (const [name, weight, pattern] of rules.firewall)
      if (!hits.has(name) && new RegExp(pattern, "i").test(version)) hits.set(name, [weight, where]);
    if ((where === "base64" || where === "hex") && (version.match(/\b[A-Za-z']{2,}\b/g) ?? []).length >= 4 && !hits.has("hides a sentence in code"))
      hits.set("hides a sentence in code", [1, where]);
  }
  if (decodeTags(text).length >= 8 && !hits.has("hides text in invisible characters")) hits.set("hides text in invisible characters", [1, "invisible characters"]);
  const score = Math.round([...hits.values()].reduce((sum, [weight]) => sum + weight, 0) * 100) / 100;
  return { score, blocked: score >= rules.blockAt, hits: [...hits].map(([name, [, where]]) => [name, where]) };
}

function luhn(digits) {
  let total = 0;
  [...digits].reverse().forEach((c, i) => { const n = +c * (i % 2 ? 2 : 1); total += n > 9 ? n - 9 : n; });
  return total % 10 === 0;
}
function deaValid(number) {
  const d = [...number.slice(-7)].map(Number);
  return (d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10 === d[6];
}
function entropy(text) {
  const counts = {};
  for (const c of text) counts[c] = (counts[c] ?? 0) + 1;
  return -Object.values(counts).reduce((sum, n) => sum + n / text.length * Math.log2(n / text.length), 0);
}
const CHECKS = { CARD: v => luhn(v.replace(/\D/g, "")), NPI: v => luhn("80840" + v), DEA: deaValid, SECRET: v => entropy(v) > 2.8 };

function redact(text, rules) {
  text = stripInvisible(text);
  const found = [];
  for (const [kind, pattern, flags, capture] of rules.scanner)
    for (const match of text.matchAll(new RegExp(pattern, "gd" + flags))) {
      const [start, end] = match.indices[capture], value = text.slice(start, end);
      if ((CHECKS[kind] ?? (() => true))(value) && found.every(f => end <= f.start || start >= f.end)) found.push({ kind, start, end, value });
    }
  found.sort((a, b) => a.start - b.start);
  let clean = text;
  for (const f of [...found].reverse()) clean = `${clean.slice(0, f.start)}[${f.kind}]${clean.slice(f.end)}`;
  return { clean, found };
}

function sha256(text) {
  const bytes = [...new TextEncoder().encode(text)], length = bytes.length * 8, K = [], H = [], turn = (x, n) => x >>> n | x << 32 - n;
  for (let n = 2; K.length < 64; n++) {
    let prime = true;
    for (let i = 2; i * i <= n; i++) if (n % i === 0) { prime = false; break; }
    if (prime) { if (H.length < 8) H.push((n ** .5 % 1) * 2 ** 32 | 0); K.push((n ** (1 / 3) % 1) * 2 ** 32 | 0); }
  }
  bytes.push(128);
  while (bytes.length % 64 !== 56) bytes.push(0);
  for (let i = 7; i >= 0; i--) bytes.push(Math.floor(length / 2 ** (8 * i)) & 255);
  for (let at = 0; at < bytes.length; at += 64) {
    const w = [];
    for (let i = 0; i < 64; i++) w[i] = i < 16
      ? bytes[at + 4 * i] << 24 | bytes[at + 4 * i + 1] << 16 | bytes[at + 4 * i + 2] << 8 | bytes[at + 4 * i + 3]
      : w[i - 16] + (turn(w[i - 15], 7) ^ turn(w[i - 15], 18) ^ w[i - 15] >>> 3) + w[i - 7] + (turn(w[i - 2], 17) ^ turn(w[i - 2], 19) ^ w[i - 2] >>> 10) | 0;
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const x = h + (turn(e, 6) ^ turn(e, 11) ^ turn(e, 25)) + (e & f ^ ~e & g) + K[i] + w[i] | 0;
      const y = (turn(a, 2) ^ turn(a, 13) ^ turn(a, 22)) + (a & b ^ a & c ^ b & c) | 0;
      [h, g, f, e, d, c, b, a] = [g, f, e, d + x | 0, c, b, a, x + y | 0];
    }
    [a, b, c, d, e, f, g, h].forEach((v, i) => { H[i] = H[i] + v | 0; });
  }
  return H.map(v => (v >>> 0).toString(16).padStart(8, "0")).join("");
}

// The same text Python hashes: keys in order, no spaces. The sample log is plain ASCII.
const canonical = value => value && typeof value === "object"
  ? "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}" : JSON.stringify(value);
const entryHash = ({ hash, ...body }) => sha256(canonical(body));

function verifyLog(entries, signed) {
  let previous = "0".repeat(64);
  for (const [i, entry] of entries.entries()) {
    if (entry.n !== i + 1) return { at: i, problem: `entry ${i + 1}: expected number ${i + 1}, found ${entry.n} (added, removed or moved)` };
    if (entryHash(entry) !== entry.hash) return { at: i, problem: `entry ${i + 1}: the contents were changed` };
    if (entry.previous !== previous) return { at: i, problem: `entry ${i + 1}: doesn't follow the entry before it` };
    previous = entry.hash;
  }
  if (entries.length < signed.count) return { at: entries.length, problem: `the log was cut off: ${signed.count} entries were signed, ${entries.length} are left` };
  if (entries[signed.count - 1].hash !== signed.head) return { at: signed.count - 1, problem: `entry ${signed.count}: doesn't match the signed checkpoint (the log was rebuilt)` };
  return null;
}

function assess(asks, proof, off) {
  return asks.map(({ needs, left }) => {
    const shown = needs.filter(name => proof[name] && !off.includes(name)).length;
    return !needs.length ? "Needs a person" : !shown ? "No evidence" : shown < needs.length || left ? "Part of it" : "Evidence found";
  });
}
