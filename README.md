<div align="center">

<img src="https://raw.githubusercontent.com/redig-01/pentry/main/docs/pentry-mark.svg" width="96" alt="Pentry">

# Pentry

**Catch web security regressions in your Node.js tests and CI.**

[![CI](https://github.com/redig-01/pentry/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/redig-01/pentry/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@red_official/pentry?color=7952f5)](https://www.npmjs.com/package/@red_official/pentry)
[![Node.js 18+](https://img.shields.io/badge/node-%3E%3D18-43853d)](./package.json)
[![Zero runtime dependencies](https://img.shields.io/badge/dependencies-0-7952f5)](./package.json)
[![MIT license](https://img.shields.io/badge/license-MIT-5376d8)](./LICENSE)

[Quick start](#quick-start) &middot; [Demo](#demo) &middot; [Checks](./docs/checks.md) &middot; [API](./docs/api.md) &middot; [CI](./docs/ci-integration.md)

<img src="https://raw.githubusercontent.com/redig-01/pentry/main/docs/demo.svg" width="860" alt="Abbreviated CLI output. Pentry flags a missing HttpOnly cookie attribute on port 4000 and finds no cookie issues on the hardened app on port 4001.">

</div>

Pentry sends HTTP requests to your running app and reports what went wrong, which
request triggered it, and how to fix it. Use it to catch a missing cookie flag,
a public admin route, or a security header that disappeared during a deploy.

## Quick start

Start your app locally, then run the CLI with its URL.

```bash
npx @red_official/pentry scan http://localhost:3000
```

To check every build, install Pentry as a development dependency.

```bash
npm install --save-dev @red_official/pentry
```

### Add a test

```ts
import { test } from 'vitest';
import { scan } from '@red_official/pentry';

test('no security regressions', async () => {
  const report = await scan({ target: 'http://localhost:3000' });
  report.assert();
});
```

By default, `report.assert()` throws on new findings rated medium or higher.
It also throws if no checks ran or a check failed to finish. The same pattern
works with Jest and `node:test`.

### Test your app in-process (no server startup)

Pass a Node request listener, Express, Koa, Fastify, or Hono app directly with
`app`, and verify multi-role RBAC/BOLA rules with `identities`, `allow`, and `deny`.

```ts
import { test } from 'vitest';
import { scan } from '@red_official/pentry';
import { app } from '../src/app.js';

test('no security or authorization regressions', async () => {
  const report = await scan({
    app,
    identities: {
      alice: { headers: { Authorization: 'Bearer alice-test-token' } },
      bob: { headers: { Authorization: 'Bearer bob-test-token' } },
      admin: { headers: { Authorization: 'Bearer admin-test-token' } },
    },
    routes: [
      '/',
      { path: '/api/admin', allow: ['admin'] },
      { path: '/api/invoices/1', allow: ['alice', 'admin'] },
    ],
    failOn: 'high',
  });

  report.assert();
});
```

Or point Pentry at a running server:

```ts
const report = await scan({
  target: 'http://localhost:3000',
  routes: ['/', { path: '/api/admin', protected: true }],
  failOn: 'high',
});

report.assert();
```

`identities` and `auth` also accept async factories `(baseUrl) => Promise<AuthConfig>`
for minting fresh tokens/cookies after an in-process app starts. For larger apps,
[discover routes](./docs/api.md) from Express, Hono, or an OpenAPI document, or
enable `crawl: true` to follow same-origin links and forms.

## Demo

Watch Pentry scan the same local app twice. The first run finds 45 issues.
The second runs against the hardened version on port 4001 and finds none.

[![Terminal recording of Pentry scanning the demo app before and after fixes](https://raw.githubusercontent.com/redig-01/pentry/main/docs/demo.gif)](./docs/demo.gif)

[Open the full-size recording](./docs/demo.gif) &middot; [View the demo app](./examples/vulnerable-app) &middot; [Read the benchmark](./docs/benchmarks.md)

### Try it locally

To reproduce the comparison, run the benchmark from a local checkout.

```bash
npm ci
npm run bench
```

See the [demo app](./examples/vulnerable-app) to try each version separately.
Keep the vulnerable server local.

## What Pentry checks

| Area                 | Examples                                                                                    |
| -------------------- | ------------------------------------------------------------------------------------------- |
| Access and data      | Unprotected routes, exposed config files and backups, cacheable private responses           |
| Injection            | Reflected XSS, template injection, SQL errors, NoSQL `$ne`, open redirects, Host header     |
| Browser security     | Missing or weak headers and CSP, unsafe cookies, CORS, CSRF, JSONP, mixed content           |
| Secrets and code     | Keys and tokens in pages and bundles, weak JWTs, public source maps                         |
| Server configuration | Version banners, stack traces, HTTP method handling, debug endpoints, GraphQL introspection |

The [23 built-in checks](./docs/checks.md) include severity levels and suggested
fixes. You can also [write a check](./docs/writing-checks.md) for your own app.

## CI and reports

With a [reviewed baseline](./docs/configuration.md#baselines), the PR summary
puts new blockers first. Here's an example of a failed run.

> **1 new blocker** · 23 of 23 checks completed · Threshold: medium
>
> 1 blocking · 0 below threshold · 20 accepted · 3 resolved vs baseline

The CLI exits with `0` for a pass, `1` for a blocking finding, and `2` for an
incomplete run or invalid input. JUnit records incomplete runs as errors.
The [CI guide](./docs/ci-integration.md) explains the counts and PR comments.

For GitHub code scanning, add these steps after starting your app. The upload
still runs when a finding fails the build.

```yaml
- name: Run Pentry
  id: pentry
  run: npx @red_official/pentry scan http://localhost:3000 --format sarif --output pentry.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always() && hashFiles('pentry.sarif') != ''
  with:
    sarif_file: pentry.sarif
```

The CLI also writes console, JSON, JUnit, Markdown, and standalone HTML reports.

## Responsible use

Pentry defaults to local targets. Only enable `allowExternal` for systems you
own or have permission to test. Automated checks cover common regressions and
leave application-specific risks for manual review.

[Security policy](./SECURITY.md) &middot; [Contributing](./CONTRIBUTING.md) &middot; [License](./LICENSE)
