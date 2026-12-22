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

<a href="./docs/demo.gif"><img src="https://raw.githubusercontent.com/redig-01/pentry/main/docs/demo.gif" width="820" alt="Pentry scans the demo app and lists 25 blocking findings, then scans the fixed version and reports no issues."></a>

</div>

<br>

Pentry sends real requests to your app, as a local server or in-process, and
fails the build when something exploitable shows up: an admin route anyone can
open, a cookie without `HttpOnly`, a CORS policy that trusts any origin, a key
in your bundle. Every finding comes with the part of the response that proves
it, a `curl` command to see it yourself, and how to fix it.

## Quick start

With your app running locally:

```bash
npx @red_official/pentry scan
```

No config needed. Pentry finds the app on a common port, then finds its routes
from your OpenAPI or GraphQL schema, your Next.js `app/` and `pages/`, your
sitemap, the links on your pages, and the API calls in your scripts.

Or make it a test, so a security regression fails the same way a broken feature
does:

```ts
import { expect, test } from 'vitest';
import { scan } from '@red_official/pentry';
import '@red_official/pentry/vitest';
import { app } from '../src/app.js';

test('no security regressions', async () => {
  const report = await scan(app);
  expect(report).toPass();
  expect(report).toHaveNoFindings('access-control');
});
```

`toPass()` fails on new findings rated medium or higher, and on runs that didn't
finish. The failure shows the `curl` command and the fix for your framework. Jest
gets the same matchers from `@red_official/pentry/jest`, and `report.assert()`
works anywhere.

## What it catches

27 built-in checks, each with a severity and a fix. [Full reference →](./docs/checks.md)

|                   |                                                                                                                                                                  |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Access**        | Routes reachable without auth, users reaching admin routes, one user reading another's data directly or through a list, write methods left open, mass assignment |
| **Sessions**      | Session IDs kept across login, sessions that survive logout or a password change, login and reset forms that reveal which accounts exist                         |
| **Injection**     | Reflected XSS, template injection, SQL errors (including GraphQL arguments), NoSQL `$ne` bypasses, open redirects, Host header poisoning                         |
| **Browser**       | Missing or weak headers and CSP, unsafe cookies, CORS, CSRF, JSONP, mixed content, missing SRI                                                                   |
| **Secrets**       | API keys and private keys in pages and scripts, unsigned or forgeable JWTs, public source maps                                                                   |
| **Configuration** | Version banners, stack traces, exposed `.env`, `.git`, backups and debug pages, TRACE, GraphQL introspection                                                     |

## How it decides what to report

A security tool that cries wolf gets turned off, so every check follows these
rules:

- **A finding needs proof in the response.** A status code isn't enough. A
  reflected marker has to come back unencoded, `{{1337*1337}}` has to come back
  as `1787569`, and `/.env` has to actually look like an env file. An app that
  answers 200 to every path doesn't trigger anything. The report shows you that
  proof and a `curl` command that reproduces it.
- **Checks are tested against decoys.** The [demo app](./examples/vulnerable-app)
  has 57 planted issues next to routes that only look vulnerable. CI requires all 57,
  nothing on the decoys, and nothing on the hardened build, so a check that
  starts over-reporting fails the build.
- **A dead target is a failure, not a pass.** If nothing responds or a check
  can't finish, the run is marked incomplete and exits 2. A clean result only
  counts when every check actually ran.
- **Safe by default.** Pentry only scans localhost and private networks unless
  you pass `allowExternal`. Probes are harmless payloads, with no blind or
  time-based injection, no brute forcing, and no payloads sent to DELETE routes.
  Routes Pentry finds on its own are never sent PUT or DELETE unless a policy
  names the method, and
  mass assignment only runs on routes you list.
- **Only new problems block.** Record a [baseline](./docs/configuration.md#baselines)
  and existing findings become accepted, so you can adopt Pentry on an old app
  and fix things at your own pace. To accept one on purpose, give a reason and an
  end date. After that date it [blocks again](./docs/configuration.md#accepting-a-finding).

## Test authorization, not just authentication

Pass your app straight in (plain Node, Express, Koa, Fastify or Hono), give it
a few test users, and say who should see what. Pentry signs them in and tries
every route as every user.

```ts
const report = await scan({
  app,
  identities: {
    admin: { bearer: process.env.ADMIN_TOKEN! },
    bob: { login: { path: '/api/session', body: { email: 'bob@test', password: 'pw' } } },
  },
  policies: [
    { match: '/api/admin/**', allow: ['admin'] },
    { match: '/api/**', protected: true },
  ],
});
```

If `bob` can open an admin route, read someone else's invoice, see it in a list,
or make himself an admin with `role: "admin"` in a request body, that's a
high-severity finding. Policies cover routes Pentry discovers too, and GraphQL
fields (`query.users`). [Configuration →](./docs/configuration.md#policies)

## Use the tests you already have

Your browser tests already log in and click through the app, so let them find the
routes. Record a Playwright or Cypress run, then scan what it touched, still
signed in:

```bash
npx pentry scan http://localhost:3000 --har pentry-traffic
```

Playwright's saved logins work as test users too:
`identities: { bob: { storageState: 'playwright/.auth/bob.json' } }`.
[Recording traffic →](./docs/configuration.md#recorded-traffic)

## In CI

```yaml
- uses: redig-01/pentry@v1
  with:
    target: http://localhost:3000
    fail-on: high
    changed: origin/main # PRs only scan the routes they changed (needs fetch-depth: 0)
    comment: true # posts the report on the PR and keeps it updated
```

The report goes in the job summary with new blockers first. Exit codes are `0`
for a pass, `1` for blocking findings and `2` for an incomplete run. Reports come
as console, JSON, SARIF (for GitHub code scanning), JUnit, Markdown or HTML.
There are templates for [GitLab](./templates/gitlab-ci.yml) and
[any other CI](./templates/ci.sh).
[CI guide →](./docs/ci-integration.md)

## Benchmark

Measured against the demo app, which runs vulnerable or hardened from the same
code. [Methodology and limits →](./docs/benchmarks.md)

| Planted issues found | False positives | Runtime dependencies |
| :------------------: | :-------------: | :------------------: |
|     **57 / 57**      |      **0**      |        **0**         |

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
