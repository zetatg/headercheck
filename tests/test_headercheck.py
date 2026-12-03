import io
import json
import sys
import threading
import unittest
from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from headercheck import core  # noqa: E402
from headercheck.__main__ import main  # noqa: E402
from samples import SAMPLES  # noqa: E402


def rep(name):
    raw, https = SAMPLES[name]
    return core.analyze(core.parse_raw(raw), https)


def by(r):
    return {c.id: c for c in r.checks}


class Parse(unittest.TestCase):
    def test_raw(self):
        self.assertEqual(core.parse_raw("HTTP/2 200\r\nA: 1\n\nnot a header\nB-c:  x: y \n"), [("A", "1"), ("B-c", "x: y")])

    def test_csp_first_directive_wins(self):
        self.assertEqual(core.parse_csp("script-src 'self'; script-src *")["script-src"], ["'self'"])


class Grades(unittest.TestCase):
    def test_hardened_is_a_plus(self):
        r = rep("hardened")
        self.assertEqual((r.score, r.grade), (100, "A+"))
        self.assertTrue(all(c.status == "pass" for c in r.checks))

    def test_bare_is_f(self):
        self.assertEqual(rep("bare_nginx").grade, "F")
        self.assertIn("leak-server", by(rep("bare_nginx")))

    def test_plain_http_fails_hsts(self):
        c = by(rep("plain_http"))["hsts"]
        self.assertEqual((c.status, c.title), ("fail", "Not served over HTTPS"))

    def test_weak_csp(self):
        c = by(rep("old_php"))["csp"]
        self.assertEqual(c.status, "warn")
        self.assertEqual(c.points, 5)  # 25 -10 inline -5 eval -5 wildcard -3 object -2 base-uri = 0 -> floor of 5
        self.assertIn("'unsafe-inline'", c.detail)

    def test_hash_makes_inline_ok(self):
        c = by(rep("six_months"))["csp"]
        self.assertNotIn("unsafe-inline", c.detail)

    def test_hsts_levels(self):
        self.assertEqual(by(rep("short_hsts"))["hsts"].points, 10)
        self.assertEqual(by(rep("hsts_zero"))["hsts"].status, "fail")
        self.assertEqual(by(rep("six_months"))["hsts"].points, 20)

    def test_misc_rules(self):
        r = by(rep("short_hsts"))
        self.assertEqual(r["frames"].points, 3)            # ALLOW-FROM
        self.assertEqual(r["referrer"].status, "fail")     # last value wins: unsafe-url
        self.assertEqual(r["permissions"].points, 2)       # Feature-Policy only
        self.assertEqual(r["coop"].points, 4)
        self.assertEqual(by(rep("hsts_zero"))["csp"].points, 5)  # report-only
        self.assertEqual(by(rep("csp_no_script"))["frames"].status, "pass")  # frame-ancestors

    def test_cookies(self):
        c = by(rep("cookies_mixed"))["cookies"]
        self.assertEqual(c.points, 4)  # (10 + 0 + 7 + 0) / 4 = 4.25 -> 4
        self.assertIn("b: no Secure", c.detail)

    def test_leak_penalty_capped(self):
        r = rep("old_php")
        leaks = [c for c in r.checks if c.id.startswith("leak-")]
        self.assertEqual(len(leaks), 3)
        base = sum(c.points for c in r.checks)
        self.assertEqual(r.score, max(0, base - 10))

    def test_deprecated_xss_header(self):
        self.assertIn("xxss", by(rep("old_php")))
        self.assertNotIn("xxss", by(rep("server_noversion")))  # "0" is fine
        self.assertNotIn("leak-server", by(rep("server_noversion")))  # no version number


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/old":
            self.send_response(301); self.send_header("Location", "/new"); self.end_headers(); return
        self.send_response(404 if self.path == "/missing" else 200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Set-Cookie", "a=1; HttpOnly")
        self.send_header("Set-Cookie", "b=2; Secure; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


class Cli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def run_cli(self, *argv, stdin=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch("sys.stdin", io.StringIO(stdin or "")):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_live_fetch_follows_redirects(self):
        code, out, _ = self.run_cli(self.base + "/old", "--json")
        d = json.loads(out)
        self.assertEqual(d["status"], 200)
        self.assertEqual(d["redirects"][0]["code"], 301)
        self.assertTrue(d["url"].endswith("/new"))
        self.assertFalse(d["https"])
        self.assertEqual(len([c for c in d["checks"] if c["id"] == "cookies"]), 1)

    def test_error_pages_still_graded(self):
        code, out, _ = self.run_cli(self.base + "/missing", "--json")
        self.assertEqual(json.loads(out)["status"], 404)

    def test_stdin_and_min_grade(self):
        code, out, err = self.run_cli("-", "--min-grade", "B", stdin=SAMPLES["bare_nginx"][0])
        self.assertEqual(code, 1)
        self.assertIn("below the required B", err)
        code, *_ = self.run_cli("-", "--min-grade", "A+", stdin=SAMPLES["hardened"][0])
        self.assertEqual(code, 0)

    def test_text_output_has_fixes(self):
        _, out, _ = self.run_cli("-", stdin=SAMPLES["bare_nginx"][0])
        self.assertIn("fix: X-Content-Type-Options: nosniff", out)

    def test_empty_input(self):
        code, _, err = self.run_cli("-", stdin="nothing here")
        self.assertEqual(code, 2)

    def test_unreachable(self):
        code, _, err = self.run_cli("http://127.0.0.1:1/", "--timeout", "2")
        self.assertEqual(code, 2)
        self.assertIn("couldn't fetch", err)


if __name__ == "__main__":
    unittest.main()
