"""headercheck — grade a site's HTTP security headers and get the exact fixes.

  headercheck example.com                 fetch live and grade (tries https:// first)
  headercheck https://example.com --json
  headercheck example.com --min-grade B   exit 1 if worse than B (for CI)
  curl -sI https://example.com | headercheck -    grade pasted/piped headers
  headercheck --file headers.txt --http   grade a saved response served over plain HTTP
"""
import argparse
import json
import sys
import urllib.error
import urllib.request
from dataclasses import asdict

from . import __version__, core

GRADES = ["A+", "A", "B", "C", "D", "F"]
UA = "headercheck/" + __version__ + " (+https://github.com/zetatg/headercheck)"


def c(text, code):
    return text if not sys.stdout.isatty() else f"\033[{code}m{text}\033[0m"


class _Recorder(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append((code, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, timeout=15, follow=True):
    """GET the URL; return (final_url, status, [(name, value)], redirect_chain)."""
    rec = _Recorder()
    handlers = [rec] if follow else [_NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    try:
        r = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:   # 4xx/5xx still carry headers worth grading
        r = e
    pairs = list(r.headers.items())
    final = r.geturl() if hasattr(r, "geturl") else url
    status = getattr(r, "status", None) or r.code
    r.close()
    return final, status, pairs, rec.chain


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def print_report(rep, out, title):
    colour = {"pass": 32, "warn": 33, "fail": 31, "info": 36}
    gcol = 32 if rep.grade in ("A+", "A") else 33 if rep.grade in ("B", "C") else 31
    out.write(f"\n{title}\n  Grade {c(rep.grade, '1;' + str(gcol))}  ({rep.score}/100)\n\n")
    for ch in rep.checks:
        pts = f"{ch.points:>2}/{ch.max:<2}" if ch.max else "  -  "
        out.write(f"  {c(ch.status.upper().ljust(4), colour[ch.status])}  {pts}  {ch.title}\n")
        if ch.status != "pass":
            out.write(f"              {ch.detail}\n")
            if ch.fix:
                out.write(f"              fix: {ch.header}: {ch.fix}\n")
    out.write("\n")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="headercheck", description="Grade a site's HTTP security headers.")
    ap.add_argument("target", nargs="?", help="URL or domain; '-' reads raw headers from stdin")
    ap.add_argument("--file", help="grade raw headers saved in a file")
    ap.add_argument("--http", action="store_true", help="with --file/stdin: the site is served over plain HTTP")
    ap.add_argument("--no-follow", action="store_true", help="don't follow redirects")
    ap.add_argument("--timeout", type=float, default=15)
    ap.add_argument("--min-grade", choices=GRADES, help="exit 1 if the grade is worse than this (for CI)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    extra = {}
    if a.file or a.target == "-":
        raw = open(a.file, encoding="utf-8").read() if a.file else sys.stdin.read()
        pairs = core.parse_raw(raw)
        if not pairs:
            print("headercheck: no headers found in the input", file=sys.stderr)
            return 2
        https, title = not a.http, "Pasted headers"
    elif a.target:
        url = a.target if "://" in a.target else "https://" + a.target
        try:
            final, status, pairs, chain = fetch(url, a.timeout, not a.no_follow)
        except Exception as e:
            if "://" in a.target:
                print(f"headercheck: couldn't fetch {url}: {getattr(e, 'reason', e)}", file=sys.stderr)
                return 2
            try:  # no scheme given and HTTPS failed: the site may be HTTP-only
                url = "http://" + a.target
                final, status, pairs, chain = fetch(url, a.timeout, not a.no_follow)
            except Exception as e2:
                print(f"headercheck: couldn't fetch {a.target} over HTTPS ({getattr(e, 'reason', e)}) "
                      f"or HTTP ({getattr(e2, 'reason', e2)})", file=sys.stderr)
                return 2
        https = final.lower().startswith("https://")
        title = f"{final}  (HTTP {status})"
        extra = {"url": final, "status": status, "redirects": [{"code": c_, "to": u} for c_, u in chain]}
        if chain and not a.json:
            title += "\n  redirects: " + " -> ".join(f"{code} {u}" for code, u in chain)
    else:
        ap.print_help()
        return 0

    rep = core.analyze(pairs, https=https)
    if a.json:
        print(json.dumps({**extra, **asdict(rep)}, indent=2))
    else:
        print_report(rep, sys.stdout, title)
    if a.min_grade and GRADES.index(rep.grade) > GRADES.index(a.min_grade):
        if not a.json:
            print(f"headercheck: grade {rep.grade} is below the required {a.min_grade}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
