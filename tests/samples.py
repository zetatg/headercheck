"""Header samples shared by the Python tests and the parity fixture."""
SAMPLES = {
    "empty": ("", True),
    "bare_nginx": ("HTTP/1.1 200 OK\nServer: nginx/1.18.0 (Ubuntu)\nContent-Type: text/html", True),
    "plain_http": ("HTTP/1.1 200 OK\nServer: Apache\nX-Content-Type-Options: nosniff", False),
    "old_php": ("Server: Apache/2.4.41\nX-Powered-By: PHP/7.4.3\nX-AspNet-Version: 4.0\nSet-Cookie: PHPSESSID=8f; path=/\n"
                "X-Frame-Options: SAMEORIGIN\nX-XSS-Protection: 1; mode=block\n"
                "Content-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval'", True),
    "hardened": ("strict-transport-security: max-age=63072000; includeSubDomains; preload\n"
                 "content-security-policy: default-src 'self'; script-src 'self' 'nonce-r4nd0m'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\n"
                 "x-content-type-options: nosniff\nreferrer-policy: strict-origin-when-cross-origin\n"
                 "permissions-policy: camera=()\ncross-origin-opener-policy: same-origin\n"
                 "set-cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax", True),
    "short_hsts": ("Strict-Transport-Security: max-age=300\nX-Frame-Options: ALLOW-FROM https://x.com\n"
                   "Referrer-Policy: no-referrer, unsafe-url\nFeature-Policy: camera 'none'\n"
                   "Cross-Origin-Opener-Policy: same-origin-allow-popups", True),
    "hsts_zero": ("Strict-Transport-Security: max-age=0\nReferrer-Policy: origin\n"
                  "Content-Security-Policy-Report-Only: default-src 'self'", True),
    "six_months": ("Strict-Transport-Security: max-age=15552000\nReferrer-Policy: unsafe-url\n"
                   "Content-Security-Policy: script-src 'self' 'unsafe-inline' 'sha256-abc'; object-src 'none'", True),
    "csp_no_script": ("Content-Security-Policy: img-src 'self'; frame-ancestors 'self'", True),
    "cookies_mixed": ("Set-Cookie: a=1; Secure; HttpOnly; SameSite=Strict\nSet-Cookie: b=2; SameSite=None\n"
                      "Set-Cookie: c=3; Secure; SameSite=None\nSet-Cookie: =4", True),
    "csp_dup": ("Content-Security-Policy: script-src 'self'; script-src *; object-src 'none'; base-uri 'none'", True),
    "server_noversion": ("Server: cloudflare\nX-XSS-Protection: 0\nX-Generator: Drupal 9", True),
}
