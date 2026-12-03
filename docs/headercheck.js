// Mirrors headercheck/core.py exactly; tests/ checks they agree.

export const RECOMMENDED = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
  "X-Frame-Options": "SAMEORIGIN",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cross-Origin-Opener-Policy": "same-origin",
};
const GOOD_REFERRER = new Set(["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"]);
const OK_REFERRER = new Set(["origin", "origin-when-cross-origin", "no-referrer-when-downgrade"]);
const LEAKY = ["X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"];

const C = (id, header, status, points, max, title, detail, fix = null) => ({ id, header, status, points, max, title, detail, fix });

export function parseRaw(text) {
  const out = [];
  for (let line of text.replace(/\r/g, "").split("\n")) {
    line = line.trim();
    if (!line || line.toUpperCase().startsWith("HTTP/")) continue;
    const m = line.match(/^([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:\s*(.*)$/);
    if (m) out.push([m[1], m[2].trim()]);
  }
  return out;
}

class Headers {
  constructor(pairs) { this.pairs = pairs.map(([n, v]) => [n.trim(), v.trim()]); }
  all(name) { const n = name.toLowerCase(); return this.pairs.filter(([k]) => k.toLowerCase() === n).map(([, v]) => v); }
  get(name) { const v = this.all(name); return v.length ? v.join(", ") : null; }
}

export function parseCsp(value) {
  const d = {};
  for (const part of value.split(";")) {
    const toks = part.trim().split(/\s+/).filter(Boolean);
    if (toks.length && !(toks[0].toLowerCase() in d)) d[toks[0].toLowerCase()] = toks.slice(1).map((t) => t.toLowerCase());
  }
  return d;
}

function hsts(h, https) {
  const v = h.get("Strict-Transport-Security"), H = "Strict-Transport-Security";
  if (!https) return C("hsts", H, "fail", 0, 25, "Not served over HTTPS",
    "Without HTTPS, anyone on the network can read and change the page. Get a free certificate (e.g. Let's Encrypt), redirect HTTP to HTTPS, then add HSTS.", RECOMMENDED[H]);
  if (!v) return C("hsts", H, "fail", 0, 25, "HSTS missing",
    "Browsers may still try plain HTTP first, which allows SSL-stripping attacks.", RECOMMENDED[H]);
  const m = v.match(/max-age\s*=\s*"?(\d+)/i);
  const age = m ? parseInt(m[1], 10) : 0;
  const subs = v.toLowerCase().includes("includesubdomains");
  let pts, status, title;
  if (age >= 31536000) [pts, status, title] = [25, "pass", "HSTS set for a year or more"];
  else if (age >= 15552000) [pts, status, title] = [20, "pass", "HSTS set for 6+ months"];
  else if (age > 0) [pts, status, title] = [10, "warn", `HSTS max-age is short (${age} s)`];
  else [pts, status, title] = [0, "fail", "HSTS max-age is 0 or missing (disables HSTS)"];
  let detail = pts >= 20 ? "Browsers will only use HTTPS for this site." : "Use max-age of at least 31536000 (1 year).";
  if (pts >= 20 && !subs) detail += " Consider includeSubDomains so subdomains are covered too.";
  return C("hsts", H, status, pts, 25, title, detail, pts === 25 && subs ? null : RECOMMENDED[H]);
}

function csp(h) {
  const v = h.get("Content-Security-Policy"), H = "Content-Security-Policy";
  if (!v) {
    if (h.get("Content-Security-Policy-Report-Only")) return C("csp", H, "warn", 5, 25, "CSP is report-only",
      "The policy is only reported, not enforced, so it doesn't stop injected scripts yet. Once the reports look clean, switch to Content-Security-Policy.", RECOMMENDED[H]);
    return C("csp", H, "fail", 0, 25, "CSP missing",
      "A Content-Security-Policy is the main defence against XSS: it limits where scripts can load from.", RECOMMENDED[H]);
  }
  const d = parseCsp(v);
  const script = "script-src" in d ? d["script-src"] : ("default-src" in d ? d["default-src"] : null);
  const issues = []; let pts = 25;
  if (script === null) { pts -= 10; issues.push("no script-src or default-src, so scripts aren't restricted"); }
  else {
    const safeInline = script.some((s) => ["'nonce-", "'sha256-", "'sha384-", "'sha512-"].some((p) => s.startsWith(p)) || s === "'strict-dynamic'");
    if (script.includes("'unsafe-inline'") && !safeInline) { pts -= 10; issues.push("'unsafe-inline' allows injected inline scripts"); }
    if (script.includes("'unsafe-eval'")) { pts -= 5; issues.push("'unsafe-eval' allows eval()"); }
    if (script.some((s) => ["*", "http:", "https:", "data:"].includes(s))) { pts -= 5; issues.push("a wildcard source (*, http:, https: or data:) allows scripts from almost anywhere"); }
  }
  const obj = "object-src" in d ? d["object-src"] : ("default-src" in d ? d["default-src"] : null);
  if (!(obj && obj.length === 1 && obj[0] === "'none'")) { pts -= 3; issues.push("object-src isn't 'none' (plugins/Flash-style embeds)"); }
  if (!("base-uri" in d)) { pts -= 2; issues.push("no base-uri, so an injected <base> tag can redirect relative URLs"); }
  pts = Math.max(pts, 5);
  if (!issues.length) return C("csp", H, "pass", 25, 25, "Strong CSP", "Scripts are restricted and the common bypasses are closed.");
  return C("csp", H, "warn", pts, 25, "CSP present but weak", "Issues: " + issues.join("; ") + ".", RECOMMENDED[H]);
}

function frames(h) {
  const H = "X-Frame-Options", cspv = h.get("Content-Security-Policy");
  if (cspv && "frame-ancestors" in parseCsp(cspv)) return C("frames", H, "pass", 10, 10, "Clickjacking protection (CSP frame-ancestors)",
    "Other sites can't embed this page in a frame to trick clicks.");
  const xfo = (h.get(H) || "").trim().toLowerCase();
  if (xfo === "deny" || xfo === "sameorigin") return C("frames", H, "pass", 10, 10, `Clickjacking protection (${xfo.toUpperCase()})`,
    "Other sites can't embed this page in a frame to trick clicks.");
  if (xfo.startsWith("allow-from")) return C("frames", H, "warn", 3, 10, "X-Frame-Options ALLOW-FROM is obsolete",
    "Modern browsers ignore ALLOW-FROM. Use CSP frame-ancestors instead.", RECOMMENDED[H]);
  return C("frames", H, "fail", 0, 10, "No clickjacking protection",
    "Any site can load this page in an invisible frame and trick users into clicking things.", RECOMMENDED[H]);
}

function nosniff(h) {
  const H = "X-Content-Type-Options";
  if ((h.get(H) || "").trim().toLowerCase() === "nosniff") return C("nosniff", H, "pass", 10, 10, "MIME sniffing disabled",
    "Browsers won't guess file types, so an uploaded file can't be run as a script.");
  return C("nosniff", H, "fail", 0, 10, "MIME sniffing allowed",
    "Browsers may treat a file as a different type than intended (e.g. an upload as JavaScript).", RECOMMENDED[H]);
}

function referrer(h) {
  const H = "Referrer-Policy", v = h.get(H);
  if (!v) return C("referrer", H, "warn", 5, 10, "Referrer-Policy not set",
    "Browsers now default to a safe policy, but set one explicitly so full URLs (which can contain tokens) never leak to other sites.", RECOMMENDED[H]);
  const known = v.split(",").map((t) => t.trim().toLowerCase()).filter((t) => GOOD_REFERRER.has(t) || OK_REFERRER.has(t) || t === "unsafe-url");
  const pol = known.length ? known[known.length - 1] : "";
  if (GOOD_REFERRER.has(pol)) return C("referrer", H, "pass", 10, 10, `Referrer-Policy: ${pol}`, "Full URLs don't leak to other sites.");
  if (pol === "unsafe-url") return C("referrer", H, "fail", 0, 10, "Referrer-Policy: unsafe-url",
    "Full URLs, including any tokens in them, are sent to every site, even over HTTP.", RECOMMENDED[H]);
  return C("referrer", H, "warn", 5, 10, `Referrer-Policy: ${pol || "unrecognised"}`, "Allowed, but it can still leak more than needed.", RECOMMENDED[H]);
}

function permissions(h) {
  const H = "Permissions-Policy";
  if (h.get(H)) return C("permissions", H, "pass", 5, 5, "Permissions-Policy set", "Powerful browser features (camera, mic, location) are limited.");
  if (h.get("Feature-Policy")) return C("permissions", H, "warn", 2, 5, "Only the old Feature-Policy is set",
    "Feature-Policy was renamed. Use Permissions-Policy.", RECOMMENDED[H]);
  return C("permissions", H, "fail", 0, 5, "Permissions-Policy missing",
    "Any script on the page (including third-party ones) can ask for camera, mic or location.", RECOMMENDED[H]);
}

function coop(h) {
  const H = "Cross-Origin-Opener-Policy", v = (h.get(H) || "").trim().toLowerCase();
  if (v === "same-origin") return C("coop", H, "pass", 5, 5, "Window isolated (COOP same-origin)", "Pages you open in popups can't reach back into this window.");
  if (v === "same-origin-allow-popups") return C("coop", H, "pass", 4, 5, "COOP same-origin-allow-popups",
    "Mostly isolated; popups you open keep a link back (fine for OAuth/payments).");
  return C("coop", H, "warn", 0, 5, "No COOP", "Cross-origin popups can keep a reference to this window (used in some leak attacks).", RECOMMENDED[H]);
}

function cookieScore(c) {
  const parts = c.split(";").map((p) => p.trim().toLowerCase());
  const attrs = {};
  for (const p of parts.slice(1)) { const i = p.indexOf("="); attrs[(i < 0 ? p : p.slice(0, i)).trim()] = i < 0 ? "" : p.slice(i + 1).trim(); }
  const secure = "secure" in attrs; let s = 0; const probs = [];
  if (secure) s += 4; else probs.push("no Secure");
  if ("httponly" in attrs) s += 3; else probs.push("no HttpOnly");
  const same = "samesite" in attrs ? attrs.samesite : null;
  if (same === "strict" || same === "lax" || (same === "none" && secure)) s += 3;
  else probs.push(same === null ? "no SameSite" : `SameSite=${same} without Secure`);
  return [s, probs];
}

function cookies(h) {
  const H = "Set-Cookie", list = h.all(H);
  if (!list.length) return C("cookies", H, "pass", 10, 10, "No cookies set on this response", "Nothing to check.");
  let total = 0; const notes = [];
  for (const c of list) {
    const [s, probs] = cookieScore(c);
    total += s;
    if (probs.length) notes.push(`${c.split("=")[0].trim() || "(unnamed)"}: ${probs.join(", ")}`);
  }
  const pts = Math.floor((total * 10 + 5 * list.length) / (10 * list.length));
  if (!notes.length) return C("cookies", H, "pass", 10, 10, `${list.length} cookie(s), all well-flagged`, "Secure, HttpOnly and SameSite are set.");
  return C("cookies", H, pts >= 5 ? "warn" : "fail", pts, 10, `${notes.length} of ${list.length} cookie(s) missing flags`,
    notes.join("; ") + ". Session cookies should be Secure; HttpOnly; SameSite=Lax.", "name=value; Path=/; Secure; HttpOnly; SameSite=Lax");
}

function leaks(h) {
  const out = []; let penalty = 0;
  const server = h.get("Server");
  if (server && /\d/.test(server)) {
    penalty += 5;
    out.push(C("leak-server", "Server", "warn", 0, 0, `Server reveals its version (${server})`,
      "Version numbers tell attackers exactly which known bugs to try. Hide it (nginx: server_tokens off; Apache: ServerTokens Prod).", null));
  }
  for (const name of LEAKY) {
    const v = h.get(name);
    if (v) { penalty += 5; out.push(C("leak-" + name.toLowerCase(), name, "warn", 0, 0, `${name} reveals the stack (${v})`,
      "Remove this header; it only helps attackers fingerprint the site.", null)); }
  }
  const xss = (h.get("X-XSS-Protection") || "").trim();
  if (xss && !xss.startsWith("0")) out.push(C("xxss", "X-XSS-Protection", "info", 0, 0, "X-XSS-Protection is deprecated",
    "Modern browsers removed this filter and it could cause leaks in old ones. Set it to 0 or remove it, and rely on CSP.", "0"));
  return [out, Math.min(penalty, 10)];
}

export function analyze(pairs, https = true) {
  const h = new Headers(pairs);
  const checks = [hsts(h, https), csp(h), frames(h), nosniff(h), referrer(h), permissions(h), coop(h), cookies(h)];
  const [lk, penalty] = leaks(h);
  const score = Math.max(0, checks.reduce((a, c) => a + c.points, 0) - penalty);
  checks.push(...lk);
  const by = Object.fromEntries(checks.map((c) => [c.id, c]));
  let grade;
  if (score >= 95 && by.csp.status === "pass" && by.hsts.status === "pass") grade = "A+";
  else if (score >= 90) grade = "A";
  else if (score >= 75) grade = "B";
  else if (score >= 60) grade = "C";
  else if (score >= 40) grade = "D";
  else grade = "F";
  return { score, grade, https, checks };
}

// Server config snippets for the headers that need changing.
export function snippets(report) {
  // every header with a suggested value; cookies are set by app code, not server config
  const lines = report.checks.filter((c) => c.fix && c.id !== "cookies").map((c) => [c.header, c.fix]);
  const q = (s) => s.replace(/"/g, '\\"');
  return {
    nginx: lines.map(([h, v]) => `add_header ${h} "${q(v)}" always;`).join("\n"),
    apache: lines.map(([h, v]) => `Header always set ${h} "${q(v)}"`).join("\n"),
    express: lines.length ? "app.use((req, res, next) => {\n" + lines.map(([h, v]) => `  res.setHeader("${h}", "${q(v)}");`).join("\n") + "\n  next();\n});" : "",
    raw: lines.map(([h, v]) => `${h}: ${v}`).join("\n"),
  };
}
