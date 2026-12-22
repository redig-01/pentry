# Benchmarks

Pentry is benchmarked against [`examples/vulnerable-app`](../examples/vulnerable-app), a
small Node app with 57 planted issues across 26 checks, plus decoy routes that look
suspicious but are safe. The same app runs in a `--hardened` mode with every issue
fixed. The benchmark answers three questions:

1. Does Pentry find every planted issue?
2. Does it flag anything that isn't a real issue (decoys, or the hardened app)?
3. How long does a scan take, and how many requests does it send?

## Results

Pentry 1.3.0 · Node v22.20.0 · Windows 11 · Intel i7-11700K.
10 runs per configuration (3 with added latency), 24 listed routes plus 4 GraphQL
operations, median reported.

| Metric                                           | Result                |
| ------------------------------------------------ | --------------------- |
| Planted issues detected                          | 57 / 57               |
| False positives, vulnerable mode (decoys)        | 0                     |
| False positives, hardened mode                   | 0                     |
| Requests per scan                                | 736                   |
| Scan time, instant responses, concurrency 6 / 1  | 287 ms / 208 ms       |
| Scan time, 25 ms per response, concurrency 6 / 1 | 4,911 ms / 23,326 ms  |
| Peak concurrent requests at concurrency 6        | 6                     |
| Runtime dependencies                             | 0                     |
| npm tarball / unpacked                           | 339.2 kB / 1,247.7 kB |

Notes on the timing rows:

- With a local handler that answers instantly, running checks in parallel buys
  nothing and the overhead shows; both numbers are noise-level.
- Real apps take time to respond. With a fixed 25 ms delay per response, the
  default concurrency of 6 finishes about 5x faster than running serially, and
  never has more than 6 requests in flight (enforced by a shared HTTP semaphore
  across checks and routes).

### What's planted

| Check                   | Planted issue                                                                                                                                                                                                                        |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `security-headers`      | No CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, or COOP; weak CSP on `/dashboard`                                                                                                              |
| `cookies`               | Session cookie without HttpOnly/SameSite; `__Host-` cookie without Secure; weak cookie on `/login`                                                                                                                                   |
| `cache-control`         | `/api/me` returns user JSON with no Cache-Control                                                                                                                                                                                    |
| `info-disclosure`       | `Server: Apache/2.4.29`, `X-Powered-By: Express`                                                                                                                                                                                     |
| `subresource-integrity` | Third-party script with no `integrity`                                                                                                                                                                                               |
| `cors`                  | `/api/me` and the preflight for `POST /api/feedback` reflect any Origin with credentials; `/api/orders` accepts look-alike origins                                                                                                   |
| `http-methods`          | TRACE echoes the request                                                                                                                                                                                                             |
| `access-control`        | `/api/admin` serves data without auth; `/api/invoices/1` lets `bob` read `alice`'s invoice (BOLA/IDOR) and `/api/invoices` lists it; `/api/admin/users` lets any user in; `POST /api/reports` skips auth; GraphQL `users` skips auth |
| `mass-assignment`       | `PATCH /api/profile` accepts `role` and `verified`                                                                                                                                                                                   |
| `graphql-injection`     | GraphQL `product(name)` returns a SQLite error for a quote                                                                                                                                                                           |
| `user-enumeration`      | Login and password reset answer differently for unknown emails                                                                                                                                                                       |
| `session`               | Login keeps the pre-login session ID; logout and password change leave sessions alive                                                                                                                                                |
| `reflected-input`       | `/search` echoes `q` unencoded; `/greet` echoes `name`                                                                                                                                                                               |
| `error-disclosure`      | `/api/items/<unknown>` and malformed JSON to `POST /api/feedback` return a stack trace                                                                                                                                               |
| `exposed-resources`     | `/.env`, `/.git/config`, `/.git/HEAD`, `/.npmrc`, and `/backup.sql` served directly                                                                                                                                                  |
| `template-injection`    | `/card` evaluates `{{a*b}}` in `title`                                                                                                                                                                                               |
| `sql-injection`         | `/api/products` returns a SQLite error for a quote in `id`                                                                                                                                                                           |
| `nosql-injection`       | `POST /api/auth/login` allows login bypass via `{"$ne": ...}` JSON objects                                                                                                                                                           |
| `open-redirect`         | `/go` redirects to any `next` URL                                                                                                                                                                                                    |
| `host-header`           | `/reset` builds its link from `X-Forwarded-Host` and `Host`                                                                                                                                                                          |
| `jsonp`                 | `/api/me` wraps user data in any `callback`                                                                                                                                                                                          |
| `csrf`                  | `/login` POST form without a token, cookies without SameSite                                                                                                                                                                         |
| `jwt`                   | `/api/token` returns an unsigned JWT with no expiry and a `password` claim                                                                                                                                                           |
| `secrets`               | `/app.js` contains a Stripe live key                                                                                                                                                                                                 |
| `source-maps`           | `/app.js.map` is public with full source                                                                                                                                                                                             |
| `graphql-introspection` | `/graphql` answers introspection queries                                                                                                                                                                                             |

The decoys: `/profile` reflects input HTML-encoded, `/api/public` uses
`Access-Control-Allow-Origin: *` without credentials, `/api/account` is
protected and returns 401, a same-origin script has no SRI, and every unknown
path (including `/.env` in hardened mode) returns a 200 SPA fallback page.

The exact expected output is in
[`expected-findings.json`](../examples/vulnerable-app/expected-findings.json).
`test/vulnerable-app.test.ts` asserts it on every CI run, so a check that
regresses or starts over-reporting fails the build.

## Limitations

Read these numbers for what they are:

- **We wrote the test app.** Planted issues were chosen to match what Pentry
  checks for, so 57/57 shows the checks work end to end; it says nothing about
  issue classes Pentry doesn't test (blind SQL injection, SSRF, business logic). It
  isn't a comparison against ZAP, Burp, or other scanners.
- **HTTPS-only findings aren't covered.** HSTS, the cookie `Secure` flag, mixed
  content, and the HTTP to HTTPS redirect only apply to HTTPS or non-local
  targets, and the benchmark runs over plain HTTP on localhost.
  `transport-security` is the one check with no planted issue.
- **Timings are from one machine.** Expect different absolute numbers on yours;
  the ratios are what matter.

## Reproduce

```bash
npm ci
npm run bench                 # builds, then runs 10 iterations
node bench/run.mjs --runs 15 --latency 25 --json results.json
```

The script exits non-zero if any planted issue is missed or any false positive
appears.
