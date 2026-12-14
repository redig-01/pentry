# Vulnerable demo app

A small Node server with planted security issues, for trying Pentry and for the
[benchmark](../../docs/benchmarks.md). No dependencies. **Don't deploy it.**

```bash
node server.mjs               # vulnerable, on :4000
node server.mjs --hardened    # every issue fixed (or HARDENED=1)
PORT=4001 node server.mjs     # pick a port
```

Scan it from the repo root:

```bash
npm run build
node dist/cli.js scan --config examples/vulnerable-app/pentry.config.json
```

In vulnerable mode you should see 21 findings (1 critical, 4 high, 7 medium,
8 low, 1 info). In hardened mode, none.

## What's in it

| Route                   | Issue                                                          | Check                                 |
| ----------------------- | -------------------------------------------------------------- | ------------------------------------- |
| `/` (all responses)     | No hardening headers; `Server` and `X-Powered-By` banners      | `security-headers`, `info-disclosure` |
| `/`                     | Session cookie without HttpOnly/SameSite; bad `__Host-` cookie | `cookies`                             |
| `/`                     | Third-party script with no `integrity`                         | `subresource-integrity`               |
| `/` (TRACE)             | Echoes the request back                                        | `http-methods`                        |
| `/search?q=`            | Reflects `q` unencoded                                         | `reflected-input`                     |
| `/api/me`               | Reflects any Origin with credentials; cacheable user JSON      | `cors`, `cache-control`               |
| `/api/admin`            | No auth check                                                  | `access-control`                      |
| `/api/items/<unknown>`  | Returns a Node stack trace                                     | `error-disclosure`                    |
| `/.env`, `/.git/config` | Served from the web root                                       | `exposed-resources`                   |
| `/graphql`              | Introspection enabled                                          | `graphql-introspection`               |

Decoys that should **not** be flagged:

| Route            | Why it looks suspicious          | Why it's fine               |
| ---------------- | -------------------------------- | --------------------------- |
| `/profile?q=`    | Reflects the query               | HTML-encoded                |
| `/api/public`    | `Access-Control-Allow-Origin: *` | No credentials, public data |
| `/api/account`   | Protected route                  | Returns 401 without a token |
| `/app.js`        | Script without `integrity`       | Same origin                 |
| Any unknown path | Returns 200 (SPA fallback)       | No secrets in the body      |

`expected-findings.json` is the exact expected output. `test/vulnerable-app.test.ts`
checks it, so changes to the app or the checks that alter findings fail CI.

`transport-security` has no planted issue: it only applies to HTTPS or non-local
targets.
