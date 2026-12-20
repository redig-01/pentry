# Configuration

The CLI reads the project config and applies any explicit flags on top.
The GitHub Action follows the same rule for its inputs. In library code,
`scan(config)` uses the object you pass. Use
[`loadConfigFile`](./api.md#findconfigfilecwd--loadconfigfilefile) to share the
project settings with your tests.

## Options

All options live on the `PentryConfig` object.

| Option           | Type                               | Default    | Description                                                                     |
| ---------------- | ---------------------------------- | ---------- | ------------------------------------------------------------------------------- |
| `target`         | `string`                           | —          | Base URL of the app under test (required unless `app` is provided).             |
| `app`            | `AppTarget`                        | —          | In-process Node listener, Express/Koa/Fastify app, `http.Server`, or Fetch app. |
| `routes`         | `Array<string \| RouteSpec>`       | `['/']`    | Paths to probe. The base path `/` is always included.                           |
| `crawl`          | `boolean \| { maxPages?: number }` | `false`    | Follow same-origin links and forms from GET routes (default cap: 25 pages).     |
| `passiveOnly`    | `boolean`                          | `false`    | Run only passive checks (no active probes).                                     |
| `checks`         | `string[]`                         | all        | Allowlist of check IDs to run.                                                  |
| `exclude`        | `string[]`                         | `[]`       | Check IDs to skip (applied after `checks`).                                     |
| `ignore`         | `Array<string \| IgnoreRule>`      | `[]`       | Findings to suppress (strings or rich rules, see below).                        |
| `overrides`      | `Record<string, CheckOverride>`    | `{}`       | Per-check severity remap / enable-disable.                                      |
| `baseline`       | `string`                           | none       | Path to a baseline file; only _new_ findings fail.                              |
| `failOn`         | `Severity`                         | `'medium'` | Lowest severity that fails an assertion / exits non-zero.                       |
| `allowExternal`  | `boolean`                          | `false`    | Permit non-local targets. You must be authorized.                               |
| `timeout`        | `number`                           | `10000`    | Per-request timeout in milliseconds.                                            |
| `concurrency`    | `number`                           | `6`        | Max checks to run in parallel.                                                  |
| `auth`           | `AuthProvider`                     | none       | Default credentials (or async `(baseUrl) => AuthConfig` factory).               |
| `identities`     | `Record<string, AuthProvider>`     | `{}`       | Named test identities (or async factories) for `allow`/`deny` checks.           |
| `maxBodyCapture` | `number`                           | `65536`    | Max bytes of a response body to read/keep as evidence.                          |

Pass either `target` or `app`, not both. When `app` is not already listening,
Pentry starts it on `127.0.0.1` port `0`, scans it, closes it, and reports a
stable logical target (`http://app.localhost`) so baselines match across runs.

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
  body?: Record<string, unknown> | string; // optional payload sent on POST/PUT/PATCH access-control requests
}
```

### `AuthConfig`

```ts
interface AuthConfig {
  headers?: Record<string, string>; // e.g. { Authorization: 'Bearer …' }
  cookie?: string; // a Cookie header value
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
| `--ignore a,b`                                         | `ignore`                                |
| `--baseline <file>`                                    | `baseline`                              |
| `--concurrency <n>`                                    | `concurrency`                           |
| `--watch` / `--interval <ms>`                          | re-scan on an interval                  |
| `--timeout <ms>`                                       | `timeout`                               |
| `--allow-external`                                     | `allowExternal: true`                   |
| `--format console\|json\|sarif\|junit\|markdown\|html` | output format                           |
| `--output <file>`                                      | write report to a file                  |
| `--summary <file>`                                     | also append a Markdown report to a file |
| `--config <file>`                                      | load a config file                      |
| `--quiet` / `--verbose`                                | logging verbosity                       |
