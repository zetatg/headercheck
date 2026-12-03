import { parseRaw, analyze, snippets } from "./headercheck.js";

const $ = (id) => document.getElementById(id);
let tab = "nginx", snip = null;

const PRESETS = {
  bare: `HTTP/1.1 200 OK
Server: nginx/1.18.0 (Ubuntu)
Content-Type: text/html
Connection: keep-alive`,
  php: `HTTP/1.1 200 OK
Server: Apache/2.4.41 (Ubuntu)
X-Powered-By: PHP/7.4.3
Set-Cookie: PHPSESSID=8f3a1c; path=/
X-Frame-Options: SAMEORIGIN
X-XSS-Protection: 1; mode=block
Content-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval'
Content-Type: text/html; charset=UTF-8`,
  good: `HTTP/2 200
strict-transport-security: max-age=63072000; includeSubDomains; preload
content-security-policy: default-src 'self'; script-src 'self' 'nonce-r4nd0m'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=(), microphone=(), geolocation=()
cross-origin-opener-policy: same-origin
set-cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax
content-type: text/html; charset=utf-8`,
};

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function render() {
  const pairs = parseRaw($("raw").value);
  if (!pairs.length) { $("result").hidden = true; return; }
  const rep = analyze(pairs, $("https").checked);
  $("grade").textContent = rep.grade;
  $("grade").className = "grade g-" + rep.grade[0].toLowerCase();
  $("score").textContent = `${rep.score} / 100`;
  const bad = rep.checks.filter((c) => c.status === "fail").length, warn = rep.checks.filter((c) => c.status === "warn").length;
  $("summary").textContent = `${pairs.length} headers read · ${bad} failing · ${warn} warnings`;
  const box = $("checks");
  box.innerHTML = "";
  for (const c of rep.checks) {
    const d = el("div", "check " + c.status);
    const top = el("div", "top");
    const left = el("div");
    left.append(el("div", "t", c.title), el("div", "h", c.header));
    top.append(left, el("div", "pts", c.max ? `${c.points}/${c.max}` : c.status === "info" ? "info" : "−5"));
    d.append(top);
    if (c.status !== "pass") d.append(el("div", "d", c.detail));
    if (c.fix && c.status !== "pass") d.append(el("div", "fix", `${c.header}: ${c.fix}`));
    box.append(d);
  }
  snip = snippets(rep);
  showTab();
  $("result").hidden = false;
}

function showTab() {
  for (const b of $("tabs").children) b.classList.toggle("on", b.dataset.t === tab);
  $("code").textContent = (snip && snip[tab]) || "Nothing to change. Nice.";
}

$("raw").addEventListener("input", render);
$("https").addEventListener("change", render);
for (const b of document.querySelectorAll("[data-p]")) b.addEventListener("click", () => {
  $("raw").value = PRESETS[b.dataset.p];
  $("https").checked = true;
  render();
});
$("tabs").addEventListener("click", (e) => { if (e.target.dataset.t) { tab = e.target.dataset.t; showTab(); } });
$("copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("code").textContent); $("copy").textContent = "Copied"; }
  catch { $("copy").textContent = "Copy failed"; }
  setTimeout(() => ($("copy").textContent = "Copy"), 1200);
});
