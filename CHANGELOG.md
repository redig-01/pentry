# Changelog

All notable changes to Pentry are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-21

### Added

- **Zero-config scans.** `pentry scan` with no target looks for an app on common
  local ports. With no routes listed, Pentry finds them: Express, Hono and Fastify
  route tables (with `app`), Next.js `app/` and `pages/` directories, OpenAPI and
  Swagger JSON at common paths, GraphQL through introspection, `robots.txt`,
  `sitemap.xml`, links and forms on your pages, and the API calls in your scripts.
  Configure it with `discover`,
  `--openapi`, `--graphql` and `--no-discover`.
- **GraphQL operations as targets.** Every query and mutation from introspection
  or a schema file (`.graphql` SDL or introspection `.json`) becomes a route that
  policies and checks can use. Mutations are only sent when a policy names them.
- **Policies** (`policies`) apply `protected`, `allow` and `deny` to every route
  matching a path glob (`/api/admin/**`) or GraphQL field (`query.users`),
  including discovered ones. This is how `access-control` now tests vertical
  privilege escalation across a whole app.
- **Login recipes.** Identities can be `{ bearer }` or `{ login: { path, body } }`;
  Pentry signs in at the start of the scan and uses the cookie or token it gets
  back. `logout`, `check`, `changePassword` and `passwordReset` turn on the
  session checks.
- **Four new checks**, all on by default:
  - `mass-assignment`: role, ownership and status fields accepted from the request
    body on routes you list with a `body`, confirmed by reading the object back.
    On `PUT` and `PATCH` the original values are put back.
  - `session`: session fixation, sessions that survive logout, and sessions that
    survive a password change. Runs after every other check, with fresh sessions.
  - `user-enumeration`: login and password-reset endpoints that answer differently
    for real and unknown accounts.
  - `graphql-injection`: SQL errors from a quote in GraphQL query arguments.
- **`access-control`** also finds write methods left open on a protected path
  (method confusion) and list endpoints that return objects the caller can't open
  directly.
- **Proof on every finding.** Findings carry `evidence.response.excerpt` (the part
  of the response that proves it) and `reproduce` (a `curl` command for the same
  request). The console, HTML, JSON, JUnit and SARIF reports show both. Secrets
  stay masked in the excerpt.
- **SARIF for GitHub code scanning**: `security-severity` scores, rule help text,
  tags, `semanticVersion` and `automationDetails`.
- **Vitest and Jest matchers**: `toPass()` and `toHaveNoFindings(checkId?)`, loaded
  with their types from `@red_official/pentry/vitest` or `/jest`. `scan()` also
  takes an app or a URL directly.
- **Recorded traffic** (`discover.har`, `--har`): HAR files from Playwright, Cypress
  or a browser become routes, with the session they were recorded in.
  `recordTraffic` records a Playwright context or a Cypress run.
- **Playwright logins**: `{ storageState: 'user.json' }` works for `auth` and
  identities.
- **Scans of what changed** (`changedSince`, `--changed <ref>`): only the routes whose
  code changed since a git ref. When a change can't be tied to specific routes,
  every route is scanned.
- **Framework fixes**: remediation text names the call to make in Express, Fastify,
  Next.js, Hono or Koa when Pentry can tell which one you use.
- **Accept rules** (`accept`) with a required `reason` and `until`. The finding stays
  visible as accepted and blocks again after that date.
- **CI templates** for GitLab and any CI that runs a shell script, and `changed`,
  `har` and `proof` inputs on the GitHub Action. `proof` (`--proof`) adds `curl`
  commands to the job summary and PR comment. It is off by default.

### Changed

- Discovery and crawling are on by default when no routes are listed. Listing
  routes keeps the 1.2 behavior.
- Routes Pentry discovers are never sent `PUT`, `PATCH` or `DELETE` unless a
  policy names that method, and passive checks only send them `GET`.
- The same `csrf`, `cache-control` or `error-disclosure` problem on many discovered
  routes reads as one entry in the console, Markdown and test output. Each route is
  still its own finding, so accepting one doesn't hide the others.
- A discovery source you configure (`openapi`, `graphql`, `nextjs`, `har`) now has to
  work. A bad path stops the scan with exit code 2.
- `pentry init` is optional now that a bare `pentry scan` works.
- The demo app has 57 planted issues (up from 45), covering every new check.

### Fixed

- `secrets` and `source-maps` only read the first 64 KB of a script, so they missed
  keys further in and could not parse larger source maps. The limit for scripts and
  maps is now 4 MB.
- A response that never ends, like an event stream, could hang a scan. The timeout now
  covers the body, and the part that arrived is still checked.
- One dropped connection made a whole check fail. `GET` and `HEAD` are retried once.
- `discoverRoutes` threw on Express 4 apps, and mount paths with parameters were lost.
- A link such as `//name/path` on your own site was requested from the host `name`, with
  your test credentials. Paths now always stay on the target, and credentials are only
  sent to its origin.
- Apps on ports that `fetch` refuses, like 6000 or 10080, could not be scanned. With
  `app`, Windows sometimes picked one of them at random.
- `exposed-resources` recognizes directory listings from Express's `serve-index`.

## [1.2.0] - 2026-12-19

### Added

- **Ten new checks**, all on by default:
  - `template-injection`: template arithmetic (`{{1337*1337}}` and the EJS, ERB,
    Pug and `${}` forms) that comes back evaluated.
  - `sql-injection`: database errors caused by a quote character (MySQL,
    PostgreSQL, SQLite, SQL Server, Oracle, SQL syntax errors from common ORMs).
    Error-based only.
  - `nosql-injection`: MongoDB-style `$ne` operator errors and `401`/`403`/`404`
    -> `200` differential bypasses in JSON bodies and GET query strings.
  - `open-redirect`: redirect parameters that send the browser to an external
    host, including protocol-relative `//host` bypasses and meta refresh.
  - `host-header`: `Host` or `X-Forwarded-Host` used to build links or redirects.
  - `jsonp`: endpoints that wrap responses in a caller-chosen callback.
  - `csrf`: same-origin POST forms with no anti-CSRF token when cookies lack
    SameSite (or when cookie-based auth is configured without SameSite observed).
  - `jwt`: unsigned (`alg: none`) tokens, tokens with no expiry, and sensitive
    claims, in cookies, responses, and configured `auth` / `identities`, plus
    active `alg: none` and tampered-signature forgery verification on protected
    and allow-listed routes.
  - `secrets`: private keys and AWS, Stripe, GitHub, Slack, npm, SendGrid,
    OpenAI, Anthropic and Google keys in pages and same-origin scripts. Values
    are masked in reports.
  - `source-maps`: public `.map` files for same-origin scripts.
- **In-process app scanning (`app`)**: pass a Node request listener, Express,
  Koa, or Fastify app, `http.Server`, or WinterCG/Hono `{ fetch }` handler
  directly to `scan({ app })`. Ephemeral servers bind on `127.0.0.1:0` and
  report a stable `http://app.localhost` target for repeatable baselines.
- **Dynamic auth factories**: `auth` and `identities` entries accept async
  functions `(baseUrl) => AuthConfig | Promise<AuthConfig>` for minting fresh
  credentials after an in-process app starts.
- **Opt-in HTML crawler (`crawl`)**: follow same-origin `<a href>` and `<form>`
  elements from GET routes (default cap: 25 pages), skipping logout and static
  asset paths.
- **Multi-role authorization (`identities`, `allow`, `deny`)**: test RBAC, BFLA,
  and BOLA/IDOR rules across named identities and `'anonymous'`, plus verify
  allowed identities succeed (including flagging `5xx`). Denied identities run
  before allowed identities so `DELETE` routes stay intact during unauthorized
  probes, and `401`/`403` denials also probe `HEAD` and
  `X-HTTP-Method-Override` bypasses (with a plain `POST` control).
- **Authenticated scanning & credential redaction**: `observe()` and active
  probes now attach the route's first non-anonymous `allow` identity or
  `config.auth`. Sensitive request headers and `Set-Cookie` response values are
  masked as `[redacted]` in finding evidence, and JWT findings omit response
  `bodySnippet`.
- **JSON API probing & strict-validator fallback**: `POST`/`PUT`/`PATCH` probes
  send both `application/json` and `application/x-www-form-urlencoded` (or the
  route's `contentType`), fall back to single-parameter probes on `400`/`422`,
  and probe trailing numeric/UUID path segments for `sql-injection` and
  `template-injection`.
- **`discoverHonoRoutes` and `pathParams`**: auto-detected by `discoverRoutes`,
  OpenAPI `security` maps to `protected: true`, and all discovery adapters
  accept `{ pathParams }` to seed concrete IDs (e.g. UUIDs).
- **CLI & GitHub Action parity**: added `--header`, `--cookie`,
  `PENTRY_AUTH_HEADER` / `PENTRY_AUTH_COOKIE`, `--passive`, `--list-checks`,
  `--crawl`, `--max-pages`, config `app` support (overridden when a CLI target
  is passed), and Action inputs `allow-external`, `only`, `exclude`, and
  `passive`.
- `cookies` flags `SameSite=None` without `Secure`.
- `cors` also tries `Origin: null`, look-alike origins (catching allowlists
  matched with `startsWith`/`endsWith`), and missing `Vary: Origin` on dynamic
  CORS responses.
- `security-headers` flags a CSP that allows `'unsafe-inline'`, `'unsafe-eval'`
  or any-host script sources.
- `exposed-resources` checks 12 more universal/Node-relevant paths (`.git/HEAD`,
  `.env.*`, `.npmrc`, `.htpasswd`, `.aws/credentials`, `.vscode/sftp.json`, SQL
  dumps, and `.DS_Store`), each matched on its content.
- `transport-security` flags HTTPS pages with forms that post to `http://`.

### Fixed

- `discoverRoutes` now accepts callable Express 4/5 apps, extracts Express 5
  mounted router prefixes from `rawPath`, and detects Hono apps before Express
  when both expose a `router` property.
- Passive checks (`observeRoutes`) skip `DELETE` routes so they cannot race
  with `access-control` and mutate state concurrently.
- `scan({ app: listeningServer, baseline })` resolves the listening server URL
  up front so baseline target validation stays consistent.
- Ephemeral `app` targets rewrite `evidence.request.url` alongside
  `finding.target`, preventing dead random ports in JSON reports and duplicate
  `Target` rows in HTML reports.
- `access-control` now flags only `2xx` responses for denied identities instead
  of treating `404`/`400`/`405` as auth bypasses.
- `reflected-input` detects unencoded reflection even when the same parameter is
  also escaped elsewhere on the page, and detects double-quoted attribute
  breakout.
- `sql-injection` no longer false-positives on parameterized
  `PrismaClientKnownRequestError` validation errors.
- `open-redirect` also sends protocol-relative `//host` probes on declared
  custom parameters.
- `csrf` skips forms whose `action` points to another origin.

### Changed

- Active checks run routes concurrently through a shared HTTP semaphore capped at
  `config.concurrency` and skip static asset extensions.
- Removed `vulnerable-libraries` and non-Node `exposed-resources` probes
  (`wp-config.php.bak`, `actuator/*`, `server-status`, `phpinfo.php`,
  `debug/pprof/`, `elmah.axd`) to keep built-in checks focused and high-signal.
- A full scan sends 555 requests against the demo app's 20 routes (including
  JSON/form body probes, multi-role access-control, HEAD bypass, and NoSQL
  injection checks). Use `--only`, `--passive`, or `exclude` to trim it.
- Requests that set a `Host` header go through `node:http`, because `fetch`
  drops it.

### CI and reports

- `report.review()` gives CI a single decision with the threshold, completed checks,
  blockers, below-threshold findings, and accepted findings.
- Version 2 baselines count missing fingerprints when a complete run covers
  the same scope. Older snapshots still accept matching findings.
- PR comments show the first three blockers, group the remaining findings,
  and link to the workflow run. Fork PRs keep the job summary.
- A check that throws or an empty selection makes the run incomplete. The CLI
  exits with `2` and both test matchers fail. Blocking findings still exit with `1`
  on completed runs.
- JUnit separates execution errors from policy failures. JSON schema version 2
  includes the review and each finding's disposition. SARIF keeps original
  severity and reports whether execution completed.
- The Action uses the configured threshold, falling back to `medium`. Set
  `fail-on: high` to keep the previous default.
- Generated tests read the project config. Missing or invalid explicit baselines,
  invalid thresholds and unknown check selections now stop the run.

## [1.1.2] - 2026-12-14

### Added

- **Passive checks cover every configured route.** `security-headers`,
  `cookies`, `info-disclosure` and `subresource-integrity` (plus the mixed-content
  and directory-listing checks) only looked at `/`. They now read every route, so
  a weak cookie set on `/login` or a page missing headers is found. A problem on
  several routes is one finding that lists them, and document-only headers such
  as CSP are only required on HTML responses.
- **`reflected-input` tries more than `q`.** It injects into each route's
  declared parameters, then a list of common names, and reports which parameter
  was reflected. POST/PUT/PATCH routes are probed through a form body.
- **OpenAPI discovery reads parameter names** (query, form and request-body
  fields, following local `$ref`s) into the new `RouteSpec.params`.
- **Non-GET routes are tested properly.** `cors` sends a preflight for them
  instead of a GET, and `error-disclosure` sends a truncated JSON body to
  POST/PUT/PATCH routes.
- **GitHub Action: job summary and PR comment.** The report is added to the job
  summary by default; `comment: true` posts it on the pull request and updates
  it in place on later runs.
- `--summary <file>` appends a Markdown report to a file alongside the main
  report.
- `ctx.observe(route)` for custom checks: the route's normal response, fetched
  once per scan and shared by every check.

### Changed

- Each route is requested once for all passive checks instead of once per check.
- Duplicate findings (the same path listed under two methods) are reported once.
- A check now errors, instead of reporting nothing, when no route responds.

### Fixed

- `pentry --version` printed `1.1.0` in 1.1.1. The version is now read from
  `package.json` at build time.

## [1.1.1] - 2026-12-14

### Fixed

- **Safety gate:** hostnames starting with `fc`, `fd` or `fe80` (for example
  `fdic.gov`) were treated as private IPv6 addresses and could be scanned without
  `allowExternal`. The IPv6 ranges now only match IPv6 literals.
- **`http-methods` never reported anything.** Node's `fetch` refuses to send
  TRACE/TRACK, and the error was swallowed. Those methods now go through
  `node:http`, and a finding requires the response to echo a marker header, so
  catch-all handlers that answer 200 to any method aren't flagged.
- Non-numeric `concurrency` or `timeout` (e.g. `--concurrency abc`) produced NaN,
  which made the scan silently run zero checks. Invalid values now fall back to
  the defaults.
- OpenAPI discovery replaced colons inside a path segment (`/items:batchGet`
  became `/items1`). Only `:param` at the start of a segment is replaced now.

### Added

- `examples/vulnerable-app`: a deliberately vulnerable demo app with 21 planted
  issues, safe decoy routes, and a `--hardened` mode. Its expected findings are
  asserted in the test suite.
- `npm run bench` and [docs/benchmarks.md](./docs/benchmarks.md): detection and
  timing results against the demo app.

## [1.1.0] - 2026-06-12: Knows your app

Finishes the "Sharper signal" console work and adds route discovery, so routes
no longer have to be listed by hand.

### Added

- **Route discovery adapters** that read routes from your app:
  - `discoverExpressRoutes(app)`: top-level + mounted Express routes
  - `discoverOpenApiRoutes(spec)`: any OpenAPI/Swagger document (framework-agnostic)
  - `discoverRoutes(input)`: auto-detects which adapter to use
- **Concurrency**: checks now run in parallel (default 6, `concurrency` /
  `--concurrency`), with deterministic output order.
- **Watch mode**: `pentry scan --watch [--interval <ms>]` re-scans on an interval.
- **Grouped console output**: findings are grouped under severity headers.

## [1.0.0] - 2026-06-12: First public release

The first published release of Pentry. It bundles everything built across the
v1.0–v1.2 milestones (see the entries below) into one stable package, plus an
official GitHub Action and a locked-down release pipeline.

**Highlights**

- **13 security checks** covering the common, automatable OWASP Top 10 classes:
  broken access control, reflected XSS, CORS, security headers, cookies, mixed
  content, SRI, error/stack-trace disclosure, exposed `.env`/`.git`, GraphQL
  introspection, and more. Every finding ships with reproducible evidence and a fix.
- **Runs in your test suite and CI**: `scan()` + `report.assert()`, a CLI, and
  matchers for Vitest/Jest.
- **Six report formats**: console, JSON, SARIF, JUnit, Markdown, HTML.
- **Baseline workflow, config files, `pentry init`, per-check overrides, and
  expiring ignores** to make adoption on existing apps easier.
- **Official GitHub Action** (`uses: redig-01/pentry@v1`) with injection-safe args.
- **Safe by default** (localhost-only), **zero runtime dependencies**, and a
  **provenance-signed, environment-gated** publish pipeline. `npm audit`: 0.

## [0.3.0] - 2026-06-12

The **v1.2 "Sharper signal"** milestone: more high-confidence checks, and report
formats suited to PRs.

### Added

- New checks:
  - `cache-control`: sensitive (JSON / cookie-setting) responses that are cacheable
  - `subresource-integrity`: cross-origin scripts/styles loaded without an integrity hash
  - `transport-security`: mixed content on HTTPS pages, and missing HTTP→HTTPS redirects
  - `error-disclosure`: stack traces / framework internals leaked in error responses
  - `exposed-resources`: directory listing and sensitive files (`.env`, `.git/config`)
  - `graphql-introspection`: GraphQL endpoints exposing their schema
- More `security-headers` rules: Permissions-Policy and Cross-Origin-Opener-Policy.
- Cookie **prefix validation** (`__Host-` / `__Secure-`) in the `cookies` check.
- **HTML reporter** (`--format html`): a self-contained, shareable report.

## [0.2.0] - 2026-06-12

The **v1.1 "Adoptable"** milestone: make Pentry easier to add to an existing app
and existing tooling.

### Added

- **Baseline workflow**: `pentry baseline <target>` records current findings to
  `pentry-baseline.json`; subsequent scans with `--baseline` (or `baseline` in
  config) report those findings but only fail on _new_ ones.
- **Config file auto-discovery**: `pentry.config.{js,mjs,cjs,json}` are loaded
  automatically; `.ts` works under a TS-aware runtime.
- **`pentry init`**: scaffolds a config and a starter security test, detecting
  Vitest/Jest/node:test.
- **Per-check overrides** (`overrides`): remap a check's severity or disable it.
- **Rich ignore rules**: `ignore` now accepts objects with `reason` and an
  `expires` date, after which the suppression lapses and the finding resurfaces.
- **Test-runner matchers** at `@red_official/pentry/matchers`: `toBeSecure()` and
  `toHaveNoFindingsAbove(severity)` for Vitest and Jest.
- **Markdown reporter** (`--format markdown`) for PR comments and job summaries.

### Changed

- `ScanReport` is now baseline-aware: `ok`/`blockingCount()` consider only new
  findings; added `newFindings()`, `baselinedFindings()`, `isBaselined()`, and
  `failureSummary()`.

## [0.1.0] - 2026-06-11

Initial development release (pre-1.0, not published to npm).

### Added

- Core scan engine with a localhost-only-by-default safety gate.
- Built-in checks:
  - `security-headers`: CSP, HSTS, X-Content-Type-Options, clickjacking, Referrer-Policy
  - `cookies`: HttpOnly / Secure / SameSite flags
  - `info-disclosure`: Server / X-Powered-By version banners
  - `cors`: arbitrary-origin reflection and credentialed wildcards
  - `http-methods`: TRACE/TRACK (Cross-Site Tracing)
  - `access-control`: broken access control on `protected` routes
  - `reflected-input`: unencoded reflection (potential XSS)
- Library API (`scan`, `ScanReport`) and a CLI (`pentry scan`).
- Reporters: console, JSON, SARIF (GitHub code scanning), JUnit (CI).
- Custom check support via the `Check` interface.
- Zero runtime dependencies.

[1.3.0]: https://github.com/redig-01/pentry/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/redig-01/pentry/compare/v1.1.2...v1.2.0
[1.1.2]: https://github.com/redig-01/pentry/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/redig-01/pentry/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/redig-01/pentry/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/redig-01/pentry/releases/tag/v1.0.0
[0.3.0]: https://github.com/redig-01/pentry/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/redig-01/pentry/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/redig-01/pentry/releases/tag/v0.1.0
