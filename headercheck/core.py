"""Grade a site's HTTP security headers (0-100, A+ to F) and explain how to fix each one.

Works on any list of (name, value) pairs, so the same rules grade a live response (CLI) or
headers pasted from DevTools / `curl -I` (web page). docs/headercheck.js mirrors this file.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

RECOMMENDED = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    "X-Frame-Options": "SAMEORIGIN",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
GOOD_REFERRER = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
OK_REFERRER = {"origin", "origin-when-cross-origin", "no-referrer-when-downgrade"}
LEAKY = ["X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"]


@dataclass
class Check:
    id: str
    header: str
    status: str          # pass | warn | fail | info
    points: int
    max: int
    title: str
    detail: str
    fix: str | None = None   # recommended header value, if there's something to change


@dataclass
class Report:
    score: int
    grade: str
    https: bool
    checks: list = field(default_factory=list)


def parse_raw(text: str):
    """Parse 'Name: value' lines (from curl -I or DevTools). Ignores status lines and junk."""
    out = []
    for line in text.replace("\r", "").split("\n"):
        line = line.strip()
        if not line or line.upper().startswith("HTTP/"):
            continue
        m = re.match(r"^([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:\s*(.*)$", line)
        if m:
            out.append((m.group(1), m.group(2).strip()))
    return out


class Headers:
    def __init__(self, pairs):
        self.pairs = [(n.strip(), v.strip()) for n, v in pairs]

    def all(self, name):
        n = name.lower()
        return [v for k, v in self.pairs if k.lower() == n]

    def get(self, name):
        vals = self.all(name)
        return ", ".join(vals) if vals else None


def parse_csp(value):
    """{'script-src': ["'self'", ...], ...}; first occurrence of a directive wins (as in browsers)."""
    d = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks and toks[0].lower() not in d:
            d[toks[0].lower()] = [t.lower() for t in toks[1:]]
    return d


def _hsts(h, https):
    v = h.get("Strict-Transport-Security")
    if not https:
        return Check("hsts", "Strict-Transport-Security", "fail", 0, 25, "Not served over HTTPS",
                     "Without HTTPS, anyone on the network can read and change the page. Get a free certificate "
                     "(e.g. Let's Encrypt), redirect HTTP to HTTPS, then add HSTS.", RECOMMENDED["Strict-Transport-Security"])
    if not v:
        return Check("hsts", "Strict-Transport-Security", "fail", 0, 25, "HSTS missing",
                     "Browsers may still try plain HTTP first, which allows SSL-stripping attacks.",
                     RECOMMENDED["Strict-Transport-Security"])
    m = re.search(r"max-age\s*=\s*\"?(\d+)", v, re.I)
    age = int(m.group(1)) if m else 0
    subs = "includesubdomains" in v.lower()
    if age >= 31536000:
        pts, status, title = 25, "pass", "HSTS set for a year or more"
    elif age >= 15552000:
        pts, status, title = 20, "pass", "HSTS set for 6+ months"
    elif age > 0:
        pts, status, title = 10, "warn", f"HSTS max-age is short ({age} s)"
    else:
        pts, status, title = 0, "fail", "HSTS max-age is 0 or missing (disables HSTS)"
    detail = "Browsers will only use HTTPS for this site." if pts >= 20 else "Use max-age of at least 31536000 (1 year)."
    if pts >= 20 and not subs:
        detail += " Consider includeSubDomains so subdomains are covered too."
    return Check("hsts", "Strict-Transport-Security", status, pts, 25, title, detail,
                 None if (pts == 25 and subs) else RECOMMENDED["Strict-Transport-Security"])


def _csp(h):
    v = h.get("Content-Security-Policy")
    if not v:
        if h.get("Content-Security-Policy-Report-Only"):
            return Check("csp", "Content-Security-Policy", "warn", 5, 25, "CSP is report-only",
                         "The policy is only reported, not enforced, so it doesn't stop injected scripts yet. "
                         "Once the reports look clean, switch to Content-Security-Policy.", RECOMMENDED["Content-Security-Policy"])
        return Check("csp", "Content-Security-Policy", "fail", 0, 25, "CSP missing",
                     "A Content-Security-Policy is the main defence against XSS: it limits where scripts can load from.",
                     RECOMMENDED["Content-Security-Policy"])
    d = parse_csp(v)
    script = d.get("script-src", d.get("default-src"))
    issues, pts = [], 25
    if script is None:
        pts -= 10; issues.append("no script-src or default-src, so scripts aren't restricted")
    else:
        safe_inline = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'" for s in script)
        if "'unsafe-inline'" in script and not safe_inline:
            pts -= 10; issues.append("'unsafe-inline' allows injected inline scripts")
        if "'unsafe-eval'" in script:
            pts -= 5; issues.append("'unsafe-eval' allows eval()")
        if any(s in ("*", "http:", "https:", "data:") for s in script):
            pts -= 5; issues.append("a wildcard source (*, http:, https: or data:) allows scripts from almost anywhere")
    obj = d.get("object-src", d.get("default-src"))
    if obj != ["'none'"]:
        pts -= 3; issues.append("object-src isn't 'none' (plugins/Flash-style embeds)")
    if "base-uri" not in d:
        pts -= 2; issues.append("no base-uri, so an injected <base> tag can redirect relative URLs")
    pts = max(pts, 5)
    if not issues:
        return Check("csp", "Content-Security-Policy", "pass", 25, 25, "Strong CSP",
                     "Scripts are restricted and the common bypasses are closed.")
    return Check("csp", "Content-Security-Policy", "warn", pts, 25, "CSP present but weak",
                 "Issues: " + "; ".join(issues) + ".", RECOMMENDED["Content-Security-Policy"])


def _frames(h):
    csp = h.get("Content-Security-Policy")
    if csp and "frame-ancestors" in parse_csp(csp):
        return Check("frames", "X-Frame-Options", "pass", 10, 10, "Clickjacking protection (CSP frame-ancestors)",
                     "Other sites can't embed this page in a frame to trick clicks.")
    xfo = (h.get("X-Frame-Options") or "").strip().lower()
    if xfo in ("deny", "sameorigin"):
        return Check("frames", "X-Frame-Options", "pass", 10, 10, f"Clickjacking protection ({xfo.upper()})",
                     "Other sites can't embed this page in a frame to trick clicks.")
    if xfo.startswith("allow-from"):
        return Check("frames", "X-Frame-Options", "warn", 3, 10, "X-Frame-Options ALLOW-FROM is obsolete",
                     "Modern browsers ignore ALLOW-FROM. Use CSP frame-ancestors instead.", RECOMMENDED["X-Frame-Options"])
    return Check("frames", "X-Frame-Options", "fail", 0, 10, "No clickjacking protection",
                 "Any site can load this page in an invisible frame and trick users into clicking things.",
                 RECOMMENDED["X-Frame-Options"])


def _nosniff(h):
    if (h.get("X-Content-Type-Options") or "").strip().lower() == "nosniff":
        return Check("nosniff", "X-Content-Type-Options", "pass", 10, 10, "MIME sniffing disabled",
                     "Browsers won't guess file types, so an uploaded file can't be run as a script.")
    return Check("nosniff", "X-Content-Type-Options", "fail", 0, 10, "MIME sniffing allowed",
                 "Browsers may treat a file as a different type than intended (e.g. an upload as JavaScript).",
                 RECOMMENDED["X-Content-Type-Options"])


def _referrer(h):
    v = h.get("Referrer-Policy")
    if not v:
        return Check("referrer", "Referrer-Policy", "warn", 5, 10, "Referrer-Policy not set",
                     "Browsers now default to a safe policy, but set one explicitly so full URLs "
                     "(which can contain tokens) never leak to other sites.", RECOMMENDED["Referrer-Policy"])
    known = [t.strip().lower() for t in v.split(",") if t.strip().lower() in GOOD_REFERRER | OK_REFERRER | {"unsafe-url"}]
    pol = known[-1] if known else ""
    if pol in GOOD_REFERRER:
        return Check("referrer", "Referrer-Policy", "pass", 10, 10, f"Referrer-Policy: {pol}",
                     "Full URLs don't leak to other sites.")
    if pol == "unsafe-url":
        return Check("referrer", "Referrer-Policy", "fail", 0, 10, "Referrer-Policy: unsafe-url",
                     "Full URLs, including any tokens in them, are sent to every site, even over HTTP.",
                     RECOMMENDED["Referrer-Policy"])
    return Check("referrer", "Referrer-Policy", "warn", 5, 10, f"Referrer-Policy: {pol or 'unrecognised'}",
                 "Allowed, but it can still leak more than needed.", RECOMMENDED["Referrer-Policy"])


def _permissions(h):
    if h.get("Permissions-Policy"):
        return Check("permissions", "Permissions-Policy", "pass", 5, 5, "Permissions-Policy set",
                     "Powerful browser features (camera, mic, location) are limited.")
    if h.get("Feature-Policy"):
        return Check("permissions", "Permissions-Policy", "warn", 2, 5, "Only the old Feature-Policy is set",
                     "Feature-Policy was renamed. Use Permissions-Policy.", RECOMMENDED["Permissions-Policy"])
    return Check("permissions", "Permissions-Policy", "fail", 0, 5, "Permissions-Policy missing",
                 "Any script on the page (including third-party ones) can ask for camera, mic or location.",
                 RECOMMENDED["Permissions-Policy"])


def _coop(h):
    v = (h.get("Cross-Origin-Opener-Policy") or "").strip().lower()
    if v == "same-origin":
        return Check("coop", "Cross-Origin-Opener-Policy", "pass", 5, 5, "Window isolated (COOP same-origin)",
                     "Pages you open in popups can't reach back into this window.")
    if v == "same-origin-allow-popups":
        return Check("coop", "Cross-Origin-Opener-Policy", "pass", 4, 5, "COOP same-origin-allow-popups",
                     "Mostly isolated; popups you open keep a link back (fine for OAuth/payments).")
    return Check("coop", "Cross-Origin-Opener-Policy", "warn", 0, 5, "No COOP",
                 "Cross-origin popups can keep a reference to this window (used in some leak attacks).",
                 RECOMMENDED["Cross-Origin-Opener-Policy"])


def _cookie_score(c, https):
    parts = [p.strip().lower() for p in c.split(";")]
    attrs = {p.split("=")[0].strip(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
    secure = "secure" in attrs
    s = 0
    probs = []
    if secure:
        s += 4
    else:
        probs.append("no Secure")
    if "httponly" in attrs:
        s += 3
    else:
        probs.append("no HttpOnly")
    same = attrs.get("samesite")
    if same in ("strict", "lax") or (same == "none" and secure):
        s += 3
    else:
        probs.append("no SameSite" if same is None else f"SameSite={same} without Secure")
    return s, probs


def _cookies(h, https):
    cookies = h.all("Set-Cookie")
    if not cookies:
        return Check("cookies", "Set-Cookie", "pass", 10, 10, "No cookies set on this response", "Nothing to check.")
    total, notes = 0, []
    for c in cookies:
        s, probs = _cookie_score(c, https)
        total += s
        if probs:
            name = c.split("=", 1)[0].strip() or "(unnamed)"
            notes.append(f"{name}: " + ", ".join(probs))
    pts = (total * 10 + 5 * len(cookies)) // (10 * len(cookies))  # average, rounded half up
    if not notes:
        return Check("cookies", "Set-Cookie", "pass", 10, 10, f"{len(cookies)} cookie(s), all well-flagged",
                     "Secure, HttpOnly and SameSite are set.")
    return Check("cookies", "Set-Cookie", "warn" if pts >= 5 else "fail", pts, 10,
                 f"{len(notes)} of {len(cookies)} cookie(s) missing flags",
                 "; ".join(notes) + ". Session cookies should be Secure; HttpOnly; SameSite=Lax.",
                 "name=value; Path=/; Secure; HttpOnly; SameSite=Lax")


def _leaks(h):
    out, penalty = [], 0
    server = h.get("Server")
    if server and re.search(r"\d", server):
        penalty += 5
        out.append(Check("leak-server", "Server", "warn", 0, 0, f"Server reveals its version ({server})",
                         "Version numbers tell attackers exactly which known bugs to try. Hide it "
                         "(nginx: server_tokens off; Apache: ServerTokens Prod).", None))
    for name in LEAKY:
        v = h.get(name)
        if v:
            penalty += 5
            out.append(Check("leak-" + name.lower(), name, "warn", 0, 0, f"{name} reveals the stack ({v})",
                             "Remove this header; it only helps attackers fingerprint the site.", None))
    xss = (h.get("X-XSS-Protection") or "").strip()
    if xss and not xss.startswith("0"):
        out.append(Check("xxss", "X-XSS-Protection", "info", 0, 0, "X-XSS-Protection is deprecated",
                         "Modern browsers removed this filter and it could cause leaks in old ones. "
                         "Set it to 0 or remove it, and rely on CSP.", "0"))
    return out, min(penalty, 10)


def analyze(pairs, https: bool = True) -> Report:
    h = Headers(pairs)
    checks = [_hsts(h, https), _csp(h), _frames(h), _nosniff(h), _referrer(h), _permissions(h), _coop(h),
              _cookies(h, https)]
    leaks, penalty = _leaks(h)
    score = max(0, sum(c.points for c in checks) - penalty)
    checks += leaks
    by = {c.id: c for c in checks}
    if score >= 95 and by["csp"].status == "pass" and by["hsts"].status == "pass":
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return Report(score, grade, https, checks)
