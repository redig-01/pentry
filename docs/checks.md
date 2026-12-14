# Checks reference

Each built-in check is listed below with what it detects, its default severity,
whether it's passive or active, and how to fix the findings it raises.

> **Passive** checks only read normal responses. **Active** checks send crafted
> (but non-destructive) requests. Both are safe to run against your own app.

---

## `security-headers`: Security headers

**Passive.** Checks the response of every configured route. `/` is held to all
rules. Other routes count only when they return 2xx, and the document headers
(CSP, clickjacking protection, Referrer-Policy, Permissions-Policy, COOP) are
only required on HTML responses, so a JSON API isn't flagged for a missing CSP.
A header missing on several routes is one finding that lists them.

| Finding                                                              | Severity |
| -------------------------------------------------------------------- | -------- |
| Missing Content-Security-Policy                                      | medium   |
| Missing HSTS (HTTPS only)                                            | medium   |
| Missing/invalid X-Content-Type-Options                               | low      |
| No clickjacking protection (X-Frame-Options / CSP `frame-ancestors`) | medium   |
| Missing Referrer-Policy                                              | low      |
| Missing Permissions-Policy                                           | low      |
| Missing Cross-Origin-Opener-Policy                                   | low      |

**Fix:** Set the headers at your app or reverse proxy. In Express, libraries like
`helmet` set reasonable defaults. HSTS findings only appear over HTTPS.

---

## `cookies`: Cookie security flags

**Passive.** Inspects every `Set-Cookie` on every configured route for the
protective flags and for correct use of cookie name prefixes. Each cookie's
problems are reported once, however many routes set it.

| Finding                                             | Severity |
| --------------------------------------------------- | -------- |
| Cookie missing `HttpOnly`                           | medium   |
| Cookie missing `Secure` (HTTPS only)                | medium   |
| Cookie missing `SameSite`                           | low      |
| `__Host-` / `__Secure-` prefix requirements not met | medium   |

**Fix:** Set `HttpOnly; Secure; SameSite=Lax` on session/auth cookies. `__Host-`
cookies also need `Secure`, `Path=/`, and no `Domain`; `__Secure-` cookies need
`Secure`.

---

## `info-disclosure`: Information disclosure

**Passive.** Flags response headers, on any configured route, that reveal your
stack and version.

| Finding                                         | Severity |
| ----------------------------------------------- | -------- |
| `Server` header leaks version                   | low      |
| `X-Powered-By` / `X-AspNet-Version` fingerprint | info     |

**Fix:** Strip or genericize these headers. In Express: `app.disable('x-powered-by')`.

---

## `cors`: CORS misconfiguration

**Active.** Sends a crafted `Origin` header to each route and inspects how the
server reflects it. Non-GET routes are tested with a preflight (`OPTIONS` plus
`Access-Control-Request-Method`), which never reaches the route's handler.

| Finding                                        | Severity |
| ---------------------------------------------- | -------- |
| Reflects arbitrary origin **with credentials** | critical |
| Reflects arbitrary origin (no credentials)     | medium   |
| Wildcard `*` combined with credentials         | low      |

**Fix:** Never reflect the `Origin` header. Validate it against a strict
allowlist and only echo known-good origins.

---

## `http-methods`: Dangerous HTTP methods

**Active.** Sends `TRACE`/`TRACK` requests to `/`.

| Finding                                      | Severity |
| -------------------------------------------- | -------- |
| `TRACE`/`TRACK` enabled (Cross-Site Tracing) | medium   |

**Fix:** Disable these methods at your web server or reverse proxy.

---

## `access-control`: Broken access control

**Active.** For each route you mark `protected: true`, sends an **unauthenticated**
request and flags any success response (i.e. not `401`/`403`/redirect).

| Finding                                | Severity |
| -------------------------------------- | -------- |
| Protected route reachable without auth | high     |

This check only runs on routes you declare as protected, so it doesn't guess:
you state "this needs auth" and Pentry verifies it.

**Fix:** Enforce authentication/authorization server-side before returning data.

---

## `reflected-input`: Reflected input (potential XSS)

**Active.** Injects unique, benign markers containing HTML metacharacters and
checks whether any is reflected **unencoded** into an HTML response. Each route
gets two requests: one with its declared parameters (`params` on the route,
filled in by OpenAPI discovery; `q` when there are none), then one with a list
of common names (`search`, `name`, `id`, `message`, `redirect`, ...). The
finding names the parameter that was reflected.

GET routes are probed through the query string, and POST/PUT/PATCH routes
through a form-encoded body. DELETE routes are skipped.

| Finding                                 | Severity |
| --------------------------------------- | -------- |
| Reflected input without output encoding | high     |

The marker never executes script. It only detects whether dangerous characters
survive intact, which is the precondition for reflected XSS.

**Fix:** Context-aware output encoding for all user input rendered into HTML.
Prefer auto-escaping templates plus a strict CSP as defense in depth.

---

## `cache-control`: Sensitive response caching

**Passive.** Flags responses that look sensitive (JSON, or anything that sets a
cookie) but are cacheable (no `no-store`/`private`, or an explicit `public`/`max-age`).

| Finding                      | Severity |
| ---------------------------- | -------- |
| Sensitive response cacheable | low      |

**Fix:** Set `Cache-Control: no-store` (or `private, no-cache`) on sensitive data.

---

## `subresource-integrity`: Subresource Integrity

**Passive.** Flags cross-origin `<script>`/`<link rel=stylesheet>` loaded without
an `integrity` hash on any configured HTML route. Same-origin resources are
ignored, and each resource URL is reported once.

| Finding                                        | Severity |
| ---------------------------------------------- | -------- |
| Cross-origin resource loaded without integrity | low      |

**Fix:** Add `integrity`/`crossorigin` attributes, or self-host the resource.

---

## `transport-security`: Transport security

**Active.** Detects mixed content (an HTTPS page loading `http://` resources, on
any configured route) and
missing HTTP→HTTPS redirects (the redirect check is skipped for localhost).

| Finding                                  | Severity |
| ---------------------------------------- | -------- |
| Mixed content on an HTTPS page           | medium   |
| No HTTP→HTTPS redirect (non-local hosts) | medium   |

**Fix:** Serve all subresources over HTTPS; redirect HTTP→HTTPS and send HSTS.

---

## `error-disclosure`: Verbose error disclosure

**Active.** Sends each route input that commonly triggers errors (a missing
sub-path, a malformed query value, and for POST/PUT/PATCH routes a truncated
JSON body) and looks for stack-trace markers (Node, Python, Java, PHP, Ruby,
.NET). Truncated JSON fails in the body parser, before a handler can act on it.

| Finding                             | Severity |
| ----------------------------------- | -------- |
| Stack trace disclosed in a response | medium   |

**Fix:** Return generic error pages in production; log details server-side.

---

## `exposed-resources`: Exposed resources

**Active.** Detects directory listing (auto-index) on any configured route, and a small, content-verified
set of sensitive files served directly (`/.env`, `/.git/config`).

| Finding                   | Severity |
| ------------------------- | -------- |
| Sensitive file exposed    | high     |
| Directory listing enabled | medium   |

**Fix:** Block dotfiles/VCS dirs at the web server; disable auto-indexing.

---

## `graphql-introspection`: GraphQL introspection

**Active.** Sends a minimal introspection query to common GraphQL endpoints and
flags any that return their schema.

| Finding                       | Severity |
| ----------------------------- | -------- |
| GraphQL introspection enabled | medium   |

**Fix:** Disable introspection in production or gate it behind authentication.

---

## What gets requested

Each configured route is requested once with its declared method, no body and
no credentials, and that response is shared by all the passive checks. Active
checks add their own probes on top: GET requests for most, a preflight for CORS,
and body probes for POST/PUT/PATCH routes as described above. Pentry never sends
a crafted body or parameters to a DELETE route, but it does send the plain
DELETE once (and `access-control` sends it again without credentials if the
route is marked `protected`). If a route would do damage when called without
credentials, fix that first or leave it out of `routes`.

## Selecting checks

```bash
# run only two checks
npx pentry scan http://localhost:3000 --only security-headers,cors

# run everything except one
npx pentry scan http://localhost:3000 --exclude info-disclosure
```

## Adding your own

See [writing-checks.md](./writing-checks.md). Custom checks run alongside (or
instead of) the built-ins and produce findings in the same format.
