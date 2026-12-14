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

By default, `report.assert()` throws on medium or higher findings. The same
pattern works with Jest and `node:test`. The CLI exits with code 1 when new
findings reach the configured [failure threshold](./docs/configuration.md).

### Check a private route

Tell Pentry which routes require authentication. It checks whether a visitor
without credentials can still access them.

```ts
const report = await scan({
  target: 'http://localhost:3000',
  routes: ['/', { path: '/api/admin', protected: true }],
  failOn: 'high',
});

report.assert();
```

For larger apps, [discover routes](./docs/api.md) from Express or an OpenAPI document.

## Demo

Watch Pentry scan the same local app twice. The first run finds 26 issues.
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

| Area                 | Examples                                                                       |
| -------------------- | ------------------------------------------------------------------------------ |
| Access and data      | Unprotected routes, exposed files, cacheable private responses                 |
| Browser security     | Missing headers, unsafe cookies, CORS, mixed content, missing integrity hashes |
| Input and errors     | Unescaped reflected input, stack traces                                        |
| Server configuration | Version banners, HTTP method handling, GraphQL introspection                   |

The [13 built-in checks](./docs/checks.md) include severity levels and suggested
fixes. You can also [write a check](./docs/writing-checks.md) for your own app.

## CI and reports

The CLI prints a readable report by default. Choose JSON, SARIF, JUnit, Markdown,
or HTML for other tools. To upload results to GitHub code scanning even when a
finding fails the build, add these steps after starting your app.

```yaml
- name: Run Pentry
  id: pentry
  run: npx @red_official/pentry scan http://localhost:3000 --format sarif --output pentry.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always() && hashFiles('pentry.sarif') != ''
  with:
    sarif_file: pentry.sarif
```

See the [CI guide](./docs/ci-integration.md) for workflow permissions, the
Pentry GitHub Action, GitLab, and JUnit.

## Responsible use

Pentry defaults to local targets. Only enable `allowExternal` for systems you
own or have permission to test. Automated checks cover common regressions and
leave application-specific risks for manual review.

[Security policy](./SECURITY.md) &middot; [Contributing](./CONTRIBUTING.md) &middot; [License](./LICENSE)
