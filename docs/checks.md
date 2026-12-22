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
| CSP set but doesn't stop script injection (see below)                | medium   |

A CSP counts as weak when `script-src` (or `default-src` when there is no
`script-src`) allows `'unsafe-inline'` without a nonce or hash, allows `*`,
`http:`, `https:` or `data:` without `'strict-dynamic'`, or when neither
directive exists. `'unsafe-eval'` on its own is reported as low.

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
| Cookie sets `SameSite=None` without `Secure`        | medium   |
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
server reflects it. When an arbitrary origin isn't reflected, it also tries
`Origin: null` and two look-alike origins built from your own host
(`http://localhost:3000.pentry-cors-probe.example` and
`http://pentrylocalhost:3000`), which catch allowlists that use `startsWith`,
`endsWith` or unanchored regexes. Non-GET routes are tested with a preflight (`OPTIONS` plus
`Access-Control-Request-Method`), which never reaches the route's handler.

| Finding                                                      | Severity |
| ------------------------------------------------------------ | -------- |
| Reflects arbitrary origin **with credentials**               | critical |
| Reflects arbitrary origin (no credentials)                   | medium   |
| Wildcard `*` combined with credentials                       | low      |
| Trusts `null` or a look-alike origin, with credentials       | high     |
| Trusts `null` or a look-alike origin, no credentials         | low      |
| Dynamic `Access-Control-Allow-Origin` missing `Vary: Origin` | low      |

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

**Active.** Verifies authentication and authorization policies on every route
that sets `protected: true`, `allow`, or `deny`.

- Denied identities (including `'anonymous'` for `protected` or non-anonymous
  `allow` routes, and any configured identity omitted from a non-anonymous
  `allow` list) are tested **first** so `DELETE` routes still exist during the
  unauthorized probes. Only `2xx` responses are flagged (404/400/405 are not
  treated as auth bypasses). On `401`/`403`, Pentry also tests `HEAD` bypasses on
  `GET` routes and `X-HTTP-Method-Override` bypasses (with a plain `POST` control)
  on `DELETE`/`PUT`/`PATCH` routes.
- Allowed identities are tested **second** and flagged if they receive `401`,
  `403`, `404`, `5xx`, or a login redirect.
- **Policies** apply the same rules to every matching route, including discovered
  routes and GraphQL fields, so each identity is tried against every route it
  shouldn't reach (vertical privilege escalation). For GraphQL, a `200` only counts
  when the field comes back with data.
- **Method confusion:** when `GET /path` refuses anonymous requests, other
  methods on the same path that Pentry knows about are sent anonymously. A `2xx`
  is flagged. Of the routes Pentry discovered itself, only `POST` is sent.
- **List leaks:** for a guarded route ending in an ID (`/invoices/1`), each
  identity that may not open it requests the parent list (`/invoices`). If the
  list has an item with that `id`, `_id` or `uuid`, it's flagged. Nested objects
  that happen to share the ID don't count.

| Finding                                         | Severity |
| ----------------------------------------------- | -------- |
| Protected route reachable without auth          | high     |
| Broken authorization (`deny`/policy/BOLA/BFLA)  | high     |
| HEAD / `X-HTTP-Method-Override` bypass          | high     |
| Write method open on a protected path           | high     |
| List endpoint shows objects the user can't open | high     |
| Allowed identity could not access route         | medium   |

**Fix:** Enforce authentication, role checks, and object ownership server-side
before returning data or performing actions.

---

## `mass-assignment`: Mass assignment

**Active.** Runs on `POST`, `PUT` and `PATCH` routes you list with a `body`, and
nowhere else. It sends that body once as is, then three more times with extra
fields added: role fields (`role: "admin"`, `isAdmin`, `roles`, `permissions` …),
ownership fields (`ownerId`, `userId`, `tenantId` …) and status fields
(`verified`, `emailVerified`, `approved`). It then reads the object back (`GET`
on the same path, or on `path/<id>` after a `POST`). A field counts only if it
changed to the value Pentry sent. Without a read-back, only fields the object
already had count, so a server that just echoes input isn't flagged. On `PUT`
and `PATCH`, fields the object already had are set back afterwards. On `POST`,
the records Pentry created stay in place.

| Finding                                    | Severity |
| ------------------------------------------ | -------- |
| Role or ownership field accepted from body | high     |
| Only status fields accepted                | medium   |

**Fix:** Copy only the fields a client may change into the model (an allowlist or
a DTO). Set role, owner and status fields from server-side state.

---

## `reflected-input`: Reflected input (potential XSS)

**Active.** Injects unique, benign markers containing HTML metacharacters and
checks whether any is reflected **unencoded** into an HTML response. Each route
gets two requests: one with its declared parameters (`params` on the route,
filled in by OpenAPI discovery; `q` when there are none), then one with a list
of common names (`search`, `name`, `id`, `message`, `redirect`, ...). The
finding names the parameter that was reflected.

GET routes are probed through the query string, and POST/PUT/PATCH routes
through `application/json` and `application/x-www-form-urlencoded` bodies (or just
one when `contentType` is set on the route). Configured `auth` or the route's
allowed identity is attached. If a batched request returns `400`/`422`, Pentry
retries single-parameter probes so strict validators don't hide issues. DELETE
routes are skipped.

| Finding                                 | Severity |
| --------------------------------------- | -------- |
| Reflected input without output encoding | high     |

Pentry detects unencoded `<svg` reflection (even if the same parameter is also
escaped elsewhere on the page) and double-quoted HTML attribute breakout. The
marker never executes script. It only detects whether dangerous characters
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

| Finding                                     | Severity |
| ------------------------------------------- | -------- |
| Mixed content on an HTTPS page              | medium   |
| No HTTP→HTTPS redirect (non-local hosts)    | medium   |
| HTTPS page with a form posting to `http://` | medium   |

**Fix:** Serve all subresources over HTTPS; redirect HTTP→HTTPS and send HSTS.

---

## `template-injection`: Server-side template injection

**Active.** Sends template arithmetic for the common engine syntaxes
(`{{1337*1337}}`, `${1337*1338}`, `<%= 1337*1339 %>`, `#{1337*1340}`) in the
same parameters and body formats `reflected-input` uses (plus trailing numeric
or UUID path segments on GET routes), and flags a route when the computed
result comes back. Results already present on the normal page are ignored.

| Finding                        | Severity |
| ------------------------------ | -------- |
| Server-side template injection | high     |

**Fix:** Never build templates from user input; pass input to templates as data.

---

## `sql-injection`: SQL injection (error-based)

**Active.** Sends a quote character in each route's parameters (query, JSON, or
form bodies, with single-parameter fallback on `400`/`422` and trailing numeric
or UUID path segments on GET routes) and looks for database syntax error
messages (MySQL, PostgreSQL, SQLite, SQL Server, Oracle, and SQL syntax errors
from Sequelize/TypeORM) that the normal response doesn't contain. Parameterized
Prisma validation errors (`PrismaClientKnownRequestError`) are not flagged. It
only finds the loud cases. Blind and time-based injection are out of scope.

| Finding                          | Severity |
| -------------------------------- | -------- |
| Database error caused by a quote | high     |

**Fix:** Use parameterized queries for every value and return generic errors.

---

## `graphql-injection`: SQL injection through GraphQL arguments

**Active.** For every discovered GraphQL **query** with a string or ID argument,
sends the query once with normal values and once per argument with a quote
character, and flags SQL errors that only the quote causes. Mutations are never
probed.

| Finding                        | Severity |
| ------------------------------ | -------- |
| Database error from a resolver | high     |

**Fix:** Use parameterized queries in resolvers and mask resolver errors before
they reach clients.

---

## `nosql-injection`: NoSQL injection

**Active.** Sends MongoDB-style `$ne` operator probes in JSON bodies
(`{ field: { "$ne": sentinel } }`) and GET query strings (`field[$ne]=sentinel`),
comparing responses against both the normal response and a plain sentinel string.
Strict operator errors (`MongoServerError`, `BSONError`, unknown operator) are
reported as `high`; `401`/`403`/`404` -> `200` differential bypasses are
reported as `critical`. Plain Mongoose `CastError` validation errors are ignored.

| Finding                          | Severity |
| -------------------------------- | -------- |
| NoSQL operator bypass (`$ne`)    | critical |
| NoSQL operator error in response | high     |

**Fix:** Validate request fields strictly as primitive strings/numbers (e.g.
with Zod) before querying the database, and reject `$`-prefixed operator keys.

---

## `open-redirect`: Open redirect

**Active.** Sends `https://pentry-redirect.example/<param>` in redirect-style
parameters (`next`, `url`, `redirect`, `returnTo`, `continue`, … plus declared
params), then a protocol-relative `//pentry-redirect.example/` variant across
both declared and common parameters. A route is flagged when a 3xx `Location`,
a meta refresh or a `location =` script points at that host.

| Finding       | Severity |
| ------------- | -------- |
| Open redirect | medium   |

**Fix:** Redirect only to relative paths or an allowlist of hosts. Reject values
starting with `//` or a scheme.

---

## `host-header`: Host header injection

**Active.** Requests each GET route with `X-Forwarded-Host: pentry-host.example`,
then with `Host: pentry-host.example`, and flags responses that put that host
in a `Location` header or an absolute link. This is how password-reset links
get pointed at an attacker's server.

| Finding                                         | Severity |
| ----------------------------------------------- | -------- |
| `X-Forwarded-Host` or `Host` used to build URLs | medium   |

**Fix:** Build absolute URLs from a configured base URL.

---

## `jsonp`: JSONP endpoints

**Active.** Requests each GET route with `callback`, `cb`, `jsonp` and similar
parameters set, and flags responses wrapped in that callback.

| Finding                 | Severity |
| ----------------------- | -------- |
| JSONP callback accepted | medium   |

**Fix:** Remove JSONP and use CORS with an origin allowlist.

---

## `csrf`: Cross-site request forgery

**Passive.** Flags same-origin POST forms with no anti-CSRF token field (`csrf`,
`xsrf`, `_token`, `authenticity_token`, `__RequestVerificationToken`, …). It
runs when the app sets at least one cookie without `SameSite=Lax` or `Strict`,
or when cookie-based `auth`/`identities` are configured and no `Set-Cookie`
header established `SameSite=Lax`/`Strict`. Forms posting to another origin are
skipped.

| Finding                      | Severity |
| ---------------------------- | -------- |
| POST form without CSRF token | medium   |

**Fix:** Add a per-session token to state-changing forms and set `SameSite=Lax`
on session cookies.

---

## `jwt`: JSON Web Token weaknesses

**Active.** Decodes JWTs found in `Set-Cookie` headers, response bodies, and the
configured `auth` and `identities` credentials. Response `bodySnippet` is omitted
from JWT finding evidence so tokens do not leak into reports. On `protected` /
`allow` routes where a JWT credential is configured and unauthenticated requests
return `401`/`403` while valid auth returns `2xx`, Pentry also replays forged
`alg: none` and tampered-signature tokens to verify signature enforcement.

| Finding                                                  | Severity |
| -------------------------------------------------------- | -------- |
| Server accepts `alg: none` or tampered-signature JWT     | critical |
| Unsigned token (`alg: none`)                             | high     |
| Payload contains sensitive claims (`password`, `ssn`, …) | medium   |
| No `exp` claim                                           | low      |

**Fix:** Sign every token and pin the algorithm in the verifier, set short
expiries, and keep payloads to identifiers and scopes.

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

**Active.** Detects directory listing (auto-index) on any configured route, and
files and debug endpoints that should never be public. A path only counts when
its content matches what that file normally contains, so apps that return 200
for every path aren't flagged.

| Path                                                            | Severity |
| --------------------------------------------------------------- | -------- |
| `/.aws/credentials`                                             | critical |
| `/.env`, `/.env.local`, `/.env.production`, `/.env.development` | high     |
| `/.git/config`, `/.git/HEAD`, `/.npmrc`, `/.htpasswd`           | high     |
| `/.vscode/sftp.json`                                            | high     |
| `/backup.sql`, `/dump.sql`, `/database.sql`                     | high     |
| `/.DS_Store`                                                    | low      |
| Directory listing enabled                                       | medium   |

**Fix:** Remove the file from the web root, block dotfiles, backups and debug
endpoints at the web server, disable auto-indexing, and rotate any credentials
the file contained.

---

## `secrets`: Secrets in responses

**Passive.** Scans route responses and same-origin scripts for private keys,
AWS access keys, Stripe live keys, GitHub, Slack, npm, SendGrid, OpenAI and
Anthropic tokens, Slack webhooks and Google API keys. Reports show a masked
prefix only, and the response body is left out of the evidence.

| Finding                                              | Severity |
| ---------------------------------------------------- | -------- |
| Private key, Stripe live key                         | critical |
| AWS, GitHub, Slack, npm, SendGrid, OpenAI, Anthropic | high     |
| Slack webhook URL                                    | medium   |
| Google API key (often public by design)              | low      |

**Fix:** Revoke and rotate the credential, then move it server-side.

---

## `source-maps`: Public source maps

**Active.** For each same-origin script, follows its `sourceMappingURL` comment
(or tries `<script>.map`) and flags responses that are real version 3 source
maps.

| Finding                                        | Severity |
| ---------------------------------------------- | -------- |
| Source map with full source (`sourcesContent`) | medium   |
| Source map with file names only                | low      |

**Fix:** Don't deploy `.map` files publicly; upload them to your error tracker.

---

## `graphql-introspection`: GraphQL introspection

**Active.** Sends a minimal introspection query to common GraphQL endpoints and
flags any that return their schema.

| Finding                       | Severity |
| ----------------------------- | -------- |
| GraphQL introspection enabled | medium   |

**Fix:** Disable introspection in production or gate it behind authentication.

---

## `user-enumeration`: User enumeration

**Active.** For identities with a [login recipe](./configuration.md#login-recipes),
sends a wrong password for the real account and for a made-up one, twice each, and
compares the answers. Different status codes are flagged. Different bodies are
flagged only when each pair matches itself, after removing the email, numbers
and IDs, so timestamps and CSRF tokens don't count. With `passwordReset` set, the
reset endpoint is compared the same way.

| Finding                                  | Severity |
| ---------------------------------------- | -------- |
| Login or reset reveals existing accounts | medium   |

**Fix:** Answer the same way whether or not the account exists.

---

## `session`: Session handling

**Active.** For identities with a login recipe, using fresh sessions so the scan's
own session isn't touched. It runs after every other check.

- **Fixation:** takes the cookies the app hands out before login, logs in with
  them, and flags it if a cookie wasn't replaced and the old value now opens the
  user's `check` route.
- **Logout:** logs in, logs out at `logout`, and flags it if the same cookie or
  token still works.
- **Password change:** opens two sessions, changes the password with one
  (`changePassword.body`), flags it if the other still works, then puts the
  password back (`changePassword.revert`).

| Finding                                | Severity |
| -------------------------------------- | -------- |
| Pre-login session ID works after login | high     |
| Session still valid after logout       | medium   |
| Sessions survive a password change     | medium   |

**Fix:** Issue a new session ID on login, destroy sessions on the server at
logout, and invalidate other sessions when the password changes.

---

## What gets requested

Each configured route (except `DELETE`) is requested once with its declared
method, no body, and the route's default auth (its first non-anonymous `allow`
identity, else `config.auth`, else anonymous). That response is shared by all
the passive checks. Sensitive request headers and `Set-Cookie` response values
are redacted as `[redacted]` in finding evidence. Active checks skip static
asset extensions (`.css`, `.js`, images, fonts, etc.) and run routes bounded by
a shared HTTP concurrency semaphore capped at `config.concurrency`. `DELETE`
routes are never sent by passive checks or injection probes; only
`access-control` tests them, running denied identities before allowed identities.

Every finding carries the request that proves it: the matching part of the
response (`evidence.response.excerpt`) and a `curl` command that sends the same
request (`reproduce`). Credentials appear as `<redacted>` in the command.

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
