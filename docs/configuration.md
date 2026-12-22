# Configuration

The CLI reads the project config and applies any explicit flags on top.
The GitHub Action follows the same rule for its inputs. In library code,
`scan(config)` uses the object you pass. Use
[`loadConfigFile`](./api.md#findconfigfilecwd--loadconfigfilefile) to share the
project settings with your tests.

## Options

All options live on the `PentryConfig` object.

| Option           | Type                               | Default    | Description                                                                       |
| ---------------- | ---------------------------------- | ---------- | --------------------------------------------------------------------------------- |
| `target`         | `string`                           | —          | Base URL of the app under test (required unless `app` is provided).               |
| `app`            | `AppTarget`                        | —          | In-process Node listener, Express/Koa/Fastify app, `http.Server`, or Fetch app.   |
| `routes`         | `Array<string \| RouteSpec>`       | `['/']`    | Paths to probe. The base path `/` is always included.                             |
| `discover`       | `boolean \| DiscoverConfig`        | see below  | Find routes automatically. On when no routes are listed.                          |
| `policies`       | `Policy[]`                         | `[]`       | Access rules applied to every matching route, listed or discovered.               |
| `changedSince`   | `string`                           | none       | A git ref. Only scan routes whose code changed since then.                        |
| `crawl`          | `boolean \| { maxPages?: number }` | see below  | Follow same-origin links and forms from GET routes (default cap: 25 pages).       |
| `passiveOnly`    | `boolean`                          | `false`    | Run only passive checks (no active probes).                                       |
| `checks`         | `string[]`                         | all        | Allowlist of check IDs to run.                                                    |
| `exclude`        | `string[]`                         | `[]`       | Check IDs to skip (applied after `checks`).                                       |
| `ignore`         | `Array<string \| IgnoreRule>`      | `[]`       | Findings to suppress (strings or rich rules, see below).                          |
| `accept`         | `AcceptRule[]`                     | `[]`       | Findings accepted until a date, with a reason.                                    |
| `overrides`      | `Record<string, CheckOverride>`    | `{}`       | Per-check severity remap / enable-disable.                                        |
| `baseline`       | `string`                           | none       | Path to a baseline file; only _new_ findings fail.                                |
| `failOn`         | `Severity`                         | `'medium'` | Lowest severity that fails an assertion / exits non-zero.                         |
| `allowExternal`  | `boolean`                          | `false`    | Permit non-local targets. You must be authorized.                                 |
| `timeout`        | `number`                           | `10000`    | Per-request timeout in milliseconds.                                              |
| `concurrency`    | `number`                           | `6`        | Max checks to run in parallel.                                                    |
| `auth`           | `AuthProvider`                     | none       | Default credentials: static, a login recipe, or a `(baseUrl) => AuthConfig` hook. |
| `identities`     | `Record<string, AuthProvider>`     | `{}`       | Named test users for `allow`/`deny`, policies and session checks.                 |
| `maxBodyCapture` | `number`                           | `65536`    | Max bytes of a response body to read/keep as evidence.                            |

Pass either `target` or `app`, not both. When `app` is not already listening,
Pentry starts it on `127.0.0.1` port `0`, scans it, closes it, and reports a
stable logical target (`http://app.localhost`) so baselines match across runs.

## Route discovery

If you don't list any routes, Pentry finds them. It reads, in order:

- **Your app**, when you pass `app`: Express and Hono route tables, and Fastify's
  route tree.
- **Next.js**, when the working directory has a `next.config.*`: the `app/` and
  `pages/` directories (and `src/app`, `src/pages`). Files are read, never run.
- **OpenAPI/Swagger JSON** at common paths (`/openapi.json`, `/swagger.json`,
  `/v3/api-docs`, `/api-docs` and a few more), including the `servers` base path, or
  the document inside a `swagger-ui-express` page.
- **GraphQL** at `/graphql` and `/api/graphql`, through introspection. Every query
  and mutation becomes a target.
- **robots.txt and sitemap.xml** paths on the same origin.
- **Links and forms** on your pages (`crawl` is on by default in this mode).
- **API calls in your scripts**, like `fetch('/api/orders')`, so single-page apps work
  too. Only `GET` calls are used, paths named after an action (`/logout`,
  `/api/reset`) are skipped, and anything that answers 404 or a web page is dropped.

Path parameters become `1` (or `a` for catch-alls). Discovered routes get gentler
treatment than ones you list: injection probes skip their `PUT`, `PATCH` and
`DELETE`, policies cover only their `GET` unless you name more methods, and
GraphQL mutations are only sent when a policy names them.

Listing routes turns discovery off. To have both, or to point Pentry at a spec:

```json
{
  "routes": ["/", "/admin"],
  "discover": {
    "openapi": "./openapi.json",
    "graphql": { "endpoint": "/graphql", "schema": "./schema.graphql" },
    "nextjs": "./web",
    "sitemap": false
  }
}
```

`openapi` takes a local JSON file, a path on the target, or the document itself.
`graphql` takes an endpoint path, a schema file (`.graphql` SDL or an introspection
`.json`), or both; a schema file is the way to test an API with introspection
turned off. In a config file, file paths are relative to that file. A source you
name has to work: a missing file or an endpoint that doesn't answer stops the scan
with exit code 2. Set `discover: false` to scan only `/`.

### Recorded traffic

`discover.har` (or `--har`) takes a HAR file, a list of them, or a directory. Every
request to your app becomes a route with its real path, parameters and JSON body.
Requests to other hosts, assets, logouts and 404s are left out, and recorded `PUT`,
`PATCH` and `DELETE` requests are not replayed. If you don't set `auth`, the last
session in the recording is used, and an expired token stops the scan with exit code 2.
Traffic to other local ports only counts when nothing went to the target itself.

Playwright: record in a fixture.

```ts
import { test as base } from '@playwright/test';
import { recordTraffic } from '@red_official/pentry';

export const test = base.extend({
  context: async ({ context }, use) => {
    const save = recordTraffic(context);
    await use(context);
    await save();
  },
});
```

Cypress: one line in the support file, one in the config.

```js
// cypress/support/e2e.js
import { recordTraffic } from '@red_official/pentry/cypress';
recordTraffic();

// cypress.config.js
const { cypressTasks } = require('@red_official/pentry');
// inside setupNodeEvents(on):
on('task', cypressTasks());
```

Then run your tests and scan:

```bash
npx playwright test
npx pentry scan http://localhost:3000 --har pentry-traffic
```

Recordings contain live session cookies. The `pentry-traffic` folder ignores itself in
git; do the same for HAR files you make another way. If your tests end by logging out,
the recorded session is dead by the time Pentry uses it, so set `auth` instead.

## Policies

`allow` and `deny` on a single route don't scale once Pentry finds routes for you.
A policy applies the same rule to every route it matches:

```json
{
  "identities": {
    "admin": { "bearer": "admin-token" },
    "member": { "bearer": "member-token" }
  },
  "policies": [
    { "match": "/api/admin/**", "allow": ["admin"] },
    { "match": "/api/**", "protected": true },
    { "match": "/api/projects/*", "methods": ["GET", "DELETE"], "allow": ["admin"] },
    { "match": "query.users", "allow": ["admin"] },
    { "match": "mutation.*", "protected": true }
  ]
}
```

`*` matches one path segment and `**` any number. Patterns that start with
`query.` or `mutation.` match GraphQL fields. The first matching policy wins, and a
route with its own `protected`, `allow` or `deny` keeps them. With the policies above,
`access-control` calls every admin route as `member` and as anonymous, which is how
it finds vertical privilege escalation.

### `RouteSpec`

```ts
interface RouteSpec {
  path: string; // '/api/users'
  method?: string; // defaults to 'GET'
  protected?: boolean; // expected to require auth; verified by the access-control check
  params?: string[]; // query/body parameter names to inject into; OpenAPI discovery fills this in
  allow?: string[]; // identities permitted on this route (may include 'anonymous')
  deny?: string[]; // identities that must be denied (e.g. 'anonymous', 'bob')
  contentType?: 'json' | 'form'; // optional body encoding override for POST/PUT/PATCH probes
  body?: Record<string, unknown> | string; // payload for POST/PUT/PATCH; also opts the route into mass-assignment
}
```

### `AuthConfig`

```ts
interface AuthConfig {
  headers?: Record<string, string>; // e.g. { Authorization: 'Bearer …' }
  cookie?: string; // a Cookie header value
}
```

### Login recipes

Instead of pasting tokens, describe how a test user signs in. Pentry logs in at the
start of the scan and uses the session cookie, or the token from the JSON response
(`token`, `access_token`, `accessToken`, `jwt`, also under `data`). A login that fails
stops the scan with exit code 2.

```json
{
  "identities": {
    "bob": {
      "login": {
        "path": "/api/session",
        "body": { "email": "bob@example.test", "password": "bob-pw" },
        "contentType": "json"
      },
      "logout": "/api/logout",
      "check": "/api/account",
      "changePassword": {
        "path": "/api/password",
        "body": { "current": "bob-pw", "next": "bob-pw-2" },
        "revert": { "current": "bob-pw-2", "next": "bob-pw" }
      },
      "passwordReset": { "path": "/api/password/forgot" }
    },
    "ci": { "bearer": "ci-token" }
  }
}
```

Only `login` is required. The other fields turn on the `session` and
`user-enumeration` checks for that user: `check` is a route that needs the user
(defaults to the first route that allows them), `logout` is a path or
`{ path, method }`, `changePassword` changes the password and puts it back with
`revert`, and `passwordReset` is compared for a real and a made-up account. Use a
test account: these checks sign in and out and send a reset request.

If your Playwright tests already save a login with `context.storageState({ path })`,
use that file. It supplies the cookies for your app and a JWT from `localStorage`:

```json
{ "identities": { "bob": { "storageState": "./playwright/.auth/bob.json" } } }
```

An expired session, or one for another site, stops the scan with exit code 2.

For anything else, pass a function. It runs once per scan, after an in-process
`app` has started:

```ts
identities: {
  alice: async (baseUrl) => ({ headers: { authorization: `Bearer ${await mintToken(baseUrl, 'alice')}` } }),
}
```

Route observation and active probes attach the route's first non-anonymous
`allow` identity, falling back to `config.auth`. Credential headers and cookies
added from `auth`/`identities` are masked as `[redacted]` in finding evidence.
`access-control` tests denied identities explicitly (including `'anonymous'`
for `protected` or non-anonymous `allow` routes) before testing `allow`.
The identity name `'anonymous'` is reserved.

## Severity levels

From lowest to highest: `info`, `low`, `medium`, `high`, `critical`.

`failOn` is a threshold: a value of `high` means `high` and `critical` findings
fail the run, while `medium` and below are reported but don't.

## Config file

`pentry.config.json`:

```json
{
  "target": "http://localhost:3000",
  "routes": ["/", "/login", { "path": "/api/admin", "protected": true }],
  "failOn": "high",
  "exclude": ["info-disclosure"]
}
```

`pentry.config.js` (or `.mjs`) with type-checking via `defineConfig`:

```js
import { defineConfig } from '@red_official/pentry';

export default defineConfig({
  target: 'http://localhost:3000',
  routes: ['/', { path: '/api/admin', protected: true }],
  failOn: 'high',
});
```

The CLI looks for `pentry.config.{js,mjs,cjs,json,ts}` in that order in the
working directory. Use `--config <path>` for an explicit file. TypeScript configs
require a runtime that can load them.

`pentry init` keeps an existing config and generates a test that reads it at
runtime. With no config, it creates one with an explicit `high` threshold.
Projects without a `failOn` setting use `medium`.

Invalid severity names, unknown check IDs in `checks`, `exclude` or `overrides`,
and malformed ignore rules are configuration errors. The CLI exits with code
`2` in these cases. Use a valid calendar date in `YYYY-MM-DD` format for `expires`.

## Per-check overrides

Tune an individual check without forking it. Keyed by check ID:

```json
{
  "overrides": {
    "info-disclosure": { "severity": "info" },
    "http-methods": { "enabled": false }
  }
}
```

```ts
interface CheckOverride {
  severity?: Severity; // force this check's findings to a severity
  enabled?: boolean; // false disables the check (like adding to `exclude`)
}
```

## Suppressing a finding

Every finding has a stable `fingerprint`. The simple form accepts a fingerprint
or a whole check ID:

```json
{
  "ignore": [
    "info-disclosure",
    "cookies:http://localhost:3000:Cookie missing SameSite attribute (sid)"
  ]
}
```

The rich form records _why_ and can expire. After `expires`, the suppression
lapses and the finding comes back, so dismissals aren't permanent:

```json
{
  "ignore": [
    {
      "check": "info-disclosure",
      "reason": "Server banner removed at the LB (ticket SEC-42)",
      "expires": "2026-09-01"
    }
  ]
}
```

Print fingerprints with `--format json` to copy the exact value.

## Accepting a finding

`ignore` hides a finding. `accept` keeps it in the report without letting it block,
and always ends:

```json
{
  "accept": [
    {
      "check": "cors",
      "path": "/api/partner/**",
      "reason": "Partner widget needs it until they move to the new API (SEC-42)",
      "until": "2027-03-31"
    }
  ]
}
```

`reason` and `until` are required, along with a `check` or a `fingerprint`. `path` is
optional, and every condition you give has to match. The rule covers the whole of its
last day (UTC). After that the finding blocks again and the report says which rule
ran out. `pentry baseline` leaves accepted findings out of the snapshot, so a rule
can't become permanent by accident.

## Scanning only what changed

`changedSince` (or `--changed origin/main`) compares your working tree with the point
where your branch left that ref, and scans the routes behind the files that changed.

Pentry follows imports from each changed file to the route files that use it, using
Next.js file paths, or the path a router is mounted on. A changed router selects every
route under its mount. The home page is always included.

It scans every route when it can't be sure: the file that creates the app changed,
shared middleware or a Next.js layout changed, or a file such as `package.json` or a migration can't be
tied to a route. Changes to only docs, styles or tests scan the home page.

This reads code as text, so an unusual setup can hide a link between a file and a
route. Use it to keep pull requests quick, and run a full scan on your main branch.

## Baselines

For an app that already has findings, snapshot them so only _new_ issues fail:

```bash
pentry baseline http://localhost:3000        # writes pentry-baseline.json
pentry scan http://localhost:3000 --baseline pentry-baseline.json
```

Review the snapshot before committing it. Fingerprints and the target can
contain project details. A matching fingerprint stays visible as **accepted**
and does not count toward `failOn`. Remove entries when you retire exceptions.
Regenerating the whole file accepts every current finding.

Pentry requires the configured baseline to exist, parse correctly and match
the target URL if the file specifies one. The `baseline` command can create a
first snapshot even when the config already points to it. An incomplete run
leaves the previous snapshot alone.

Version 2 records a digest of the selected check IDs, normalized routes
(including `allow`, `deny`, and `contentType`), ignore rules, whether `auth`
was configured, and the names (not values) of `identities`. Changing the
threshold alone leaves the comparison valid. Version 1 files still accept
matching fingerprints.

**Resolved** counts baseline fingerprints absent from a complete run with the
same scope. An older file or a change of scope leaves this count unknown. The
digest excludes credentials, application state and check implementations, so
verify a fix before removing an exception.

## Non-local targets

Pentry refuses any target that isn't loopback, private, or a `.localhost` /
`.local` / `.test` name. To scan your own staging or production host, opt in:

```bash
npx pentry scan https://staging.myapp.com --allow-external
```

```ts
await scan({ target: 'https://staging.myapp.com', allowExternal: true });
```

## CLI flags

| Flag                                                   | Maps to                                 |
| ------------------------------------------------------ | --------------------------------------- |
| `--routes a,b,c`                                       | `routes`                                |
| `--fail-on <sev>`                                      | `failOn`                                |
| `--only a,b`                                           | `checks`                                |
| `--exclude a,b`                                        | `exclude`                               |
| `--passive`                                            | `passiveOnly: true`                     |
| `--list-checks`                                        | list built-in checks and exit           |
| `--header "Name: Value"`                               | merge into `auth.headers` (repeatable)  |
| `--cookie "sid=..."`                                   | set `auth.cookie`                       |
| `--crawl` / `--max-pages <n>`                          | `crawl` (`true` / `{ maxPages }`)       |
| `--openapi <file\|path>`                               | `discover.openapi`                      |
| `--graphql <path\|file>`                               | `discover.graphql`                      |
| `--har <file\|dir>`                                    | `discover.har`                          |
| `--changed <ref>`                                      | `changedSince`                          |
| `--no-discover`                                        | `discover: false`                       |
| `--ignore a,b`                                         | `ignore`                                |
| `--baseline <file>`                                    | `baseline`                              |
| `--concurrency <n>`                                    | `concurrency`                           |
| `--watch` / `--interval <ms>`                          | re-scan on an interval                  |
| `--timeout <ms>`                                       | `timeout`                               |
| `--allow-external`                                     | `allowExternal: true`                   |
| `--format console\|json\|sarif\|junit\|markdown\|html` | output format                           |
| `--output <file>`                                      | write report to a file                  |
| `--summary <file>`                                     | also append a Markdown report to a file |
| `--proof`                                              | add `curl` commands to Markdown reports |
| `--config <file>`                                      | load a config file                      |
| `--brief`                                              | one line per blocking finding           |
| `--quiet` / `--verbose`                                | logging verbosity                       |

With no target and no config file, `pentry scan` looks for an app on
`localhost` ports 3000, 5173, 8080, 8000, 4000, 5000, 4200, 3001 and 8787.
