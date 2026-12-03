# headercheck

Grade a website's HTTP security headers from **A+ to F**, see what each missing header
exposes you to, and copy the exact config that fixes it for nginx, Apache or Express.

**Live page:** https://zetatg.github.io/headercheck/ (paste headers; runs in your browser)

![headercheck grading an old PHP app F, with explanations and an nginx fix snippet](docs/screenshot.png)

## Use it

**Web page:** paste the response headers (from `curl -sI https://yoursite.com`, or DevTools →
Network → Response Headers → *Raw*). A browser page can't fetch another site's headers
itself because of CORS, so the CLI does live checks.

**CLI:** fetches the site live, follows redirects and grades the final response. It can also
grade headers you pipe in:

```
$ curl -sI https://yoursite.com | headercheck -
Pasted headers
  Grade D  (45/100)

  PASS  25/25  HSTS set for a year or more
  FAIL   0/25  CSP missing
              A Content-Security-Policy is the main defence against XSS: it limits where scripts can load from.
              fix: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'
  PASS  10/10  Clickjacking protection (DENY)
  ...
```

```
pip install .                                  # or: python -m headercheck ...
headercheck yoursite.com                       # live fetch (tries https:// first)
headercheck https://yoursite.com --json
headercheck --file headers.txt --http          # saved response from a plain-HTTP site
headercheck yoursite.com --min-grade B          # exit 1 if worse than B (use in CI)
```

## What it checks

| Check | Points | Full marks when |
|---|---|---|
| HTTPS + `Strict-Transport-Security` | 25 | served over HTTPS, `max-age` ≥ 1 year (6 months gets 20) |
| `Content-Security-Policy` | 25 | scripts restricted with no `'unsafe-inline'` (unless nonces/hashes), no `'unsafe-eval'`, no wildcards, `object-src 'none'`, `base-uri` set |
| Clickjacking | 10 | CSP `frame-ancestors`, or `X-Frame-Options: DENY/SAMEORIGIN` |
| `X-Content-Type-Options` | 10 | `nosniff` |
| `Referrer-Policy` | 10 | `no-referrer`, `same-origin`, `strict-origin` or `strict-origin-when-cross-origin` |
| `Permissions-Policy` | 5 | present (the old `Feature-Policy` gets 2) |
| `Cross-Origin-Opener-Policy` | 5 | `same-origin` |
| Cookies | 10 | every `Set-Cookie` has `Secure`, `HttpOnly` and `SameSite` |

**Deductions:** −5 each, up to −10, when headers reveal the stack: a `Server` header with a
version number, `X-Powered-By`, `X-AspNet-Version` or `X-Generator`. A deprecated
`X-XSS-Protection: 1` is flagged as info.

**Grades:** A+ needs 95 or more plus a strong CSP and HSTS. Then A ≥ 90, B ≥ 75, C ≥ 60,
D ≥ 40, and F below that.

## Code

```
headercheck/core.py       the rules: parse headers, score each check, grade
headercheck/__main__.py   the CLI: live fetch with redirect tracking, stdin/file input, --min-grade
docs/                     the web page; headercheck.js mirrors core.py and generates config snippets
tests/                    Python + Node tests, incl. a full Python↔JS parity check and a live local-server fetch
```

```
python -m unittest discover -s tests -v
node --test "tests/*.test.mjs"
```

## License

MIT
