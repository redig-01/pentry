# Benchmarks

Pentry is benchmarked against [`examples/vulnerable-app`](../examples/vulnerable-app), a
small Node app with 26 planted issues across 12 checks, plus decoy routes that look
suspicious but are safe. The same app runs in a `--hardened` mode with every issue
fixed. The benchmark answers three questions:

1. Does Pentry find every planted issue?
2. Does it flag anything that isn't a real issue (decoys, or the hardened app)?
3. How long does a scan take, and how many requests does it send?

## Results

Pentry 1.1.2 · Node v22.20.0 · Windows 11 · Intel i7-11700K.
15 runs per configuration, 11 routes, median reported.

| Metric                                           | Result              |
| ------------------------------------------------ | ------------------- |
| Planted issues detected                          | 26 / 26             |
| False positives, vulnerable mode (decoys)        | 0                   |
| False positives, hardened mode                   | 0                   |
| Requests per scan                                | 73                  |
| Scan time, instant responses, concurrency 6 / 1  | 107 ms / 98 ms      |
| Scan time, 25 ms per response, concurrency 6 / 1 | 1,192 ms / 2,368 ms |
| Peak concurrent requests at concurrency 6        | 6                   |
| Runtime dependencies                             | 0                   |
| npm tarball / unpacked                           | 91.8 kB / 331.0 kB  |

Notes on the timing rows:

- With a local handler that answers instantly, running checks in parallel buys
  nothing and the overhead shows; both numbers are noise-level.
- Real apps take time to respond. With a fixed 25 ms delay per response, the
  default concurrency of 6 finishes about 2x faster than running serially, and
  never has more than 6 requests in flight. Checks run in parallel, but each
  check still works through its routes one request at a time, so the slowest
  check sets the floor.

### What's planted

| Check                   | Planted issue                                                                                      |
| ----------------------- | -------------------------------------------------------------------------------------------------- |
| `security-headers`      | No CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, or COOP      |
| `cookies`               | Session cookie without HttpOnly/SameSite; `__Host-` cookie without Secure; weak cookie on `/login` |
| `cache-control`         | `/api/me` returns user JSON with no Cache-Control                                                  |
| `info-disclosure`       | `Server: Apache/2.4.29`, `X-Powered-By: Express`                                                   |
| `subresource-integrity` | Third-party script with no `integrity`                                                             |
| `cors`                  | `/api/me` and the preflight for `POST /api/feedback` reflect any Origin with credentials           |
| `http-methods`          | TRACE echoes the request                                                                           |
| `access-control`        | `/api/admin` serves data without auth                                                              |
| `reflected-input`       | `/search` echoes `q` unencoded; `/greet` echoes `name`                                             |
| `error-disclosure`      | `/api/items/<unknown>` and malformed JSON to `POST /api/feedback` return a stack trace             |
| `exposed-resources`     | `/.env` and `/.git/config` served from the web root                                                |
| `graphql-introspection` | `/graphql` answers introspection queries                                                           |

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
  checks for, so 26/26 shows the checks work end to end; it says nothing about
  issue classes Pentry doesn't test (SQL injection, SSRF, business logic). It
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
