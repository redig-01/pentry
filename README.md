<div align="center">

<img src="https://raw.githubusercontent.com/redig-01/pentry/main/docs/pentry-mark.svg" width="88" alt="Pentry">

# Pentry

**Security tests for your web app that run with the rest of your tests.**

[![CI](https://github.com/redig-01/pentry/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/redig-01/pentry/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@red_official/pentry?color=7952f5)](https://www.npmjs.com/package/@red_official/pentry)
[![Node.js 18+](https://img.shields.io/badge/node-%3E%3D18-43853d)](./package.json)
[![Zero runtime dependencies](https://img.shields.io/badge/dependencies-0-7952f5)](./package.json)
[![MIT license](https://img.shields.io/badge/license-MIT-5376d8)](./LICENSE)

[Quick start](#quick-start) · [What it catches](#what-it-catches) · [How it decides](#how-it-decides-what-to-report) · [Checks](./docs/checks.md) · [API](./docs/api.md) · [CI](./docs/ci-integration.md)

<br>

<a href="./docs/demo.gif"><img src="https://raw.githubusercontent.com/redig-01/pentry/main/docs/demo.gif" width="820" alt="Pentry scans the demo app and lists 17 blocking findings, then scans the fixed version and reports no issues."></a>

</div>

<br>

Pentry sends real requests to your app, as a local server or in-process, and
fails the build when something exploitable shows up: an admin route anyone can
open, a cookie without `HttpOnly`, a CORS policy that trusts any origin, a key
in your bundle. Every finding comes with the request that proved it and how to
fix it.

## Quick start

```bash
npx @red_official/pentry scan http://localhost:3000
```

Or make it a test, so a security regression fails the same way a broken feature
does:

```ts
import { test } from 'vitest';
import { scan } from '@red_official/pentry';

test('no security regressions', async () => {
  const report = await scan({ target: 'http://localhost:3000' });
  report.assert();
});
```

`assert()` throws on new findings rated medium or higher, and on runs that didn't
finish. It works the same in Jest and `node:test`.

## What it catches

23 built-in checks, each with a severity and a fix. [Full reference →](./docs/checks.md)

|                   |                                                                                                                 |
| ----------------- | --------------------------------------------------------------------------------------------------------------- |
| **Access**        | Routes reachable without auth, one user reading another's data, exposed `.env`, `.git`, backups and debug pages |
| **Injection**     | Reflected XSS, template injection, SQL errors, NoSQL `$ne` bypasses, open redirects, Host header poisoning      |
| **Browser**       | Missing or weak headers and CSP, unsafe cookies, CORS, CSRF, JSONP, mixed content, missing SRI                  |
| **Secrets**       | API keys and private keys in pages and scripts, unsigned or forgeable JWTs, public source maps                  |
| **Configuration** | Version banners, stack traces, TRACE, GraphQL introspection                                                     |

## How it decides what to report

A security tool that cries wolf gets turned off, so every check follows these
rules:

- **A finding needs proof in the response.** A status code isn't enough. A
  reflected marker has to come back unencoded, `{{1337*1337}}` has to come back
  as `1787569`, and `/.env` has to actually look like an env file. An app that
  answers 200 to every path doesn't trigger anything.
- **Checks are tested against decoys.** The [demo app](./examples/vulnerable-app)
  has 45 planted issues next to routes that only look vulnerable. CI requires all 45,
  nothing on the decoys, and nothing on the hardened build, so a check that
  starts over-reporting fails the build.
- **A dead target is a failure, not a pass.** If nothing responds or a check
  can't finish, the run is marked incomplete and exits 2. A clean result only
  counts when every check actually ran.
- **Safe by default.** Pentry only scans localhost and private networks unless
  you pass `allowExternal`. Probes are harmless payloads, with no blind or
  time-based injection, no brute forcing, and no payloads sent to DELETE routes.
- **Only new problems block.** Record a [baseline](./docs/configuration.md#baselines)
  and existing findings become accepted, so you can adopt Pentry on an old app
  and fix things at your own pace.

## Test authorization, not just authentication

Pass your app straight in (plain Node, Express, Koa, Fastify or Hono) and say
who should see what. Pentry tries each route as each identity.

```ts
const report = await scan({
  app,
  identities: {
    alice: { headers: { Authorization: 'Bearer alice-token' } },
    bob: { headers: { Authorization: 'Bearer bob-token' } },
  },
  routes: [
    '/',
    { path: '/api/admin', deny: ['anonymous', 'alice', 'bob'] },
    { path: '/api/invoices/1', allow: ['alice'] },
  ],
});
```

If `bob` can read Alice's invoice, that's a high-severity finding. Routes can
also come from [Express, Hono or an OpenAPI document](./docs/api.md), or from
`crawl: true`.

## In CI

```yaml
- uses: redig-01/pentry@v1
  with:
    target: http://localhost:3000
    fail-on: high
    comment: true # posts the report on the PR and keeps it updated
```

The report goes in the job summary with new blockers first. Exit codes are `0`
for a pass, `1` for blocking findings and `2` for an incomplete run. Reports come
as console, JSON, SARIF (for GitHub code scanning), JUnit, Markdown or HTML.
[CI guide →](./docs/ci-integration.md)

## Benchmark

Measured against the demo app, which runs vulnerable or hardened from the same
code. [Methodology and limits →](./docs/benchmarks.md)

| Planted issues found | False positives | Runtime dependencies |
| :------------------: | :-------------: | :------------------: |
|     **45 / 45**      |      **0**      |        **0**         |

```bash
npm ci && npm run bench   # reproduce it
```

## What it isn't

Pentry catches the common, provable mistakes that slip back in between
releases. It isn't a pentest. It won't find business-logic flaws, blind
injection, SSRF, or anything that needs a person to understand what your app is
for. Run it on every commit, and still get a real review before anything
important ships.

Only scan systems you own or have permission to test.

<div align="center">
<br>

[Security policy](./SECURITY.md) · [Contributing](./CONTRIBUTING.md) · [Changelog](./CHANGELOG.md) · [MIT License](./LICENSE)

</div>
