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

In vulnerable mode you should see 45 findings (4 critical, 13 high, 17 medium,
10 low, 1 info). In hardened mode, none.

## What's in it

| Route                  | Issue                                                                                | Check                                 |
| ---------------------- | ------------------------------------------------------------------------------------ | ------------------------------------- |
| `/` (all responses)    | No hardening headers; `Server` and `X-Powered-By` banners                            | `security-headers`, `info-disclosure` |
| `/`                    | Session cookie without HttpOnly/SameSite; bad `__Host-` cookie                       | `cookies`                             |
| `/`                    | Third-party script with no `integrity`                                               | `subresource-integrity`               |
| `/` (TRACE)            | Echoes the request back                                                              | `http-methods`                        |
| `/search?q=`           | Reflects `q` unencoded                                                               | `reflected-input`                     |
| `/greet?name=`         | Reflects `name` unencoded                                                            | `reflected-input`                     |
| `/login`               | Cookie without HttpOnly/SameSite; POST form without a CSRF token                     | `cookies`, `csrf`                     |
| `/go?next=`            | Redirects wherever `next` points                                                     | `open-redirect`                       |
| `/reset`               | Builds the reset link from `X-Forwarded-Host` / `Host`                               | `host-header`                         |
| `/card?title=`         | Evaluates `{{a*b}}` in `title`                                                       | `template-injection`                  |
| `/dashboard`           | CSP allows `'unsafe-inline'`, `'unsafe-eval'` and `https:`                           | `security-headers`                    |
| `/api/products?id=`    | A quote in `id` returns a SQLite error                                               | `sql-injection`                       |
| `POST /api/auth/login` | Accepts Mongo-style `{"$ne": ...}` objects instead of validating strings             | `nosql-injection`                     |
| `/api/orders`          | CORS allowlist only checks the origin prefix                                         | `cors`                                |
| `/api/token`           | Unsigned JWT with no expiry and a `password` claim                                   | `jwt`                                 |
| `/app.js`              | Contains a Stripe live key; its source map is public                                 | `secrets`, `source-maps`              |
| `POST /api/feedback`   | Preflight reflects any Origin with credentials; malformed JSON returns a stack trace | `cors`, `error-disclosure`            |
| `/api/me`              | Reflects any Origin with credentials; cacheable user JSON; JSONP `callback`          | `cors`, `cache-control`, `jsonp`      |
| `/api/admin`           | No auth check                                                                        | `access-control`                      |
| `/api/invoices/1`      | `bob` can read `alice`'s invoice (BOLA/IDOR)                                         | `access-control`                      |
| `/api/items/<unknown>` | Returns a Node stack trace                                                           | `error-disclosure`                    |
| `/.env`, `/.git/*`     | Served from the web root, along with `/.npmrc` and `/backup.sql`                     | `exposed-resources`                   |
| `/graphql`             | Introspection enabled                                                                | `graphql-introspection`               |

Decoys that should **not** be flagged:

| Route                    | Why it looks suspicious          | Why it's fine                  |
| ------------------------ | -------------------------------- | ------------------------------ |
| `/profile?q=`            | Reflects the query               | HTML-encoded                   |
| `/api/public`            | `Access-Control-Allow-Origin: *` | No credentials, public data    |
| `/api/account`           | Protected route                  | Returns 401 without a token    |
| `/app.js`                | Script without `integrity`       | Same origin                    |
| `/app.js.map` (hardened) | Guessed source map path          | SPA fallback, not a source map |
| `/go` (hardened)         | Takes a `next` parameter         | Only follows relative paths    |
| Any unknown path         | Returns 200 (SPA fallback)       | No secrets in the body         |

`expected-findings.json` is the exact expected output. `test/vulnerable-app.test.ts`
checks it, so changes to the app or the checks that alter findings fail CI.

`transport-security` has no planted issue: it only applies to HTTPS or non-local
targets.
