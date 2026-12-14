# CI integration

Pentry runs in CI as a gate: start your app, scan it, and fail the build if
security findings reach your threshold. It exits non-zero when findings
meet `--fail-on`, and can emit SARIF, JUnit, or Markdown for CI reporting.

## GitHub Actions

### Using the Pentry action (simplest)

```yaml
name: security
on: [push, pull_request]

jobs:
  pentry:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: actions/setup-node@v6
        with:
          node-version: 22
      - run: npm ci && npm run build --if-present
      - run: npm start &
      - run: npx wait-on http://localhost:3000
      - name: Pentry scan
        uses: redig-01/pentry@v1
        with:
          target: http://localhost:3000
          fail-on: high
          routes: /,/api/users
```

Action inputs: `target` (required), `fail-on`, `routes`, `format`, `output`,
`config`, `baseline`, `summary`, `comment`, `github-token`, `version`.

### Job summary and PR comment

The action adds the Markdown report to the job summary by default (`summary:
false` turns it off). To also get it as a pull request comment, set `comment:
true` and give the job permission to write it:

```yaml
jobs:
  pentry:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      # ...start your app...
      - uses: redig-01/pentry@v1
        with:
          target: http://localhost:3000
          comment: true
```

The comment is updated in place on later runs instead of piling up, one comment
per target. It's skipped on non-PR events. Pull requests from forks get a
read-only token, so there the comment fails with a warning and the scan result
still stands. Both features need `@red_official/pentry` 1.1.2 or later.

Outside the action, `--summary <file>` appends the same Markdown report to any
file while the main report still goes to stdout or `--output`:

```yaml
- run: npx @red_official/pentry scan http://localhost:3000 --summary "$GITHUB_STEP_SUMMARY"
```

### Or call the CLI directly

```yaml
- name: Pentry scan
  run: npx @red_official/pentry scan http://localhost:3000 --fail-on high
```

### Surface findings in the Security tab (SARIF)

Upload SARIF so findings appear in GitHub's **Security → Code scanning** view and
as inline PR annotations:

```yaml
- name: Pentry scan (SARIF)
  run: npx pentry scan http://localhost:3000 --format sarif --output pentry.sarif
  continue-on-error: true # let the upload run even if findings fail the gate
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pentry.sarif
```

> Use `continue-on-error: true` on the scan step if you want the SARIF uploaded
> even when the scan fails the build, then enforce the gate via a separate step
> or branch protection.

## GitLab CI

JUnit reports render in GitLab's merge-request widget:

```yaml
pentry:
  image: node:20
  script:
    - npm ci
    - npm start &
    - npx wait-on http://localhost:3000
    - npx pentry scan http://localhost:3000 --format junit --output pentry-junit.xml
  artifacts:
    when: always
    reports:
      junit: pentry-junit.xml
```

## CircleCI / Jenkins / others

Any system that understands JUnit XML can consume Pentry's output:

```bash
npx pentry scan http://localhost:3000 --format junit --output pentry-junit.xml
```

Point your platform's test-report collector at `pentry-junit.xml`.

## Running it as part of your test suite

If you already run integration tests in CI, you don't need a separate job.
Start the app in the test and scan it:

```ts
import { afterAll, beforeAll, test } from 'vitest';
import { scan } from '@red_official/pentry';
import { createServer } from '../src/server.js';

let server;
let url;

beforeAll(async () => {
  server = createServer();
  await new Promise((r) => server.listen(0, r));
  url = `http://localhost:${server.address().port}`;
});

afterAll(() => server.close());

test('security', async () => {
  const report = await scan({ target: url });
  report.assert();
});
```

## Tips

- **Wait for the app.** Use `wait-on`, `wait-for-it`, or a health-check loop
  before scanning so you don't race the server's startup.
- **Choose `failOn` deliberately.** Start at `high` to gate only serious issues,
  then lower it to `medium`/`low` as you clean up the backlog. A
  [baseline](./configuration.md) lets you fail only on new findings.
- **Scan a realistic build.** Run against the production build of your app, not
  the dev server, so headers and error handling match what you deploy.
- **Keep secrets out.** If a route needs auth, pass a dedicated test token via
  `auth`, not a real user credential.
