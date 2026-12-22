# CI integration

Use the exit code for the build decision. The report explains what happened.

| Exit | Status                    | Meaning                                                                          |
| ---- | ------------------------- | -------------------------------------------------------------------------------- |
| `0`  | `passed`                  | All selected checks finished and no new finding reached the threshold.           |
| `1`  | `failed`                  | All selected checks finished and at least one new finding reached the threshold. |
| `2`  | `incomplete` or CLI error | No checks were selected, a check threw, or the CLI could not finish.             |

An incomplete run takes precedence over blockers. The report still lists any
findings collected before the failure. Invalid configuration can stop the CLI
before it produces a report.

## Read the summary

> **1 new blocker** · 23 of 23 checks completed · Threshold: medium
>
> 1 blocking · 0 below threshold · 20 accepted · 3 resolved vs baseline

In this example, the job fails on one finding. The 20 accepted findings remain
visible under **Previously accepted**. Three fingerprints from the reviewed
baseline were absent this time. The counts compare against the
[baseline file](./configuration.md#baselines), so they can include changes
from earlier commits.

Only a complete run with a matching version 2 baseline can report a resolution
count. With a different scope, older snapshot, or incomplete run, the JSON field
`review.resolved` is `null`. A zero means a comparison ran and nothing disappeared.

The completion count tracks checks that returned successfully. It says
nothing about individual requests or which routes a check could evaluate.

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

The Action requires `target`. Optional inputs are `fail-on`, `routes`, `format`,
`output`, `config`, `baseline`, `allow-external`, `only`, `exclude`, `passive`,
`changed`, `har`, `proof`, `summary`, `comment`, `github-token`, and `version`.

**Upgrading from 1.1.2** — A supplied `fail-on` wins. Without it, the Action
uses the project's `failOn`, falling back to `medium`. Set `fail-on: high`
explicitly to keep the previous Action default.

### Job summary and PR comment

The Action adds the Markdown report to the job summary by default. Set
`summary: false` to turn that off. For a pull request comment, set
`comment: true` and give the job permission to write it.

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

On same-repository pull requests the Action updates one bot comment per target.
Forks and other events still get the job summary. If posting fails, the Action
warns and preserves the CLI exit code. A startup failure replaces the previous
comment with an incomplete result when the token permits it.

Markdown shows up to three blockers first. Expand the remaining groups to see
the rest. Long comments link to the run for details. Markdown omits the target,
fingerprints, raw exceptions, and request evidence unless you set `proof`. Check titles, IDs, and
remediation text are visible, so keep private data out of those fields.

Outside the action, `--summary <file>` appends the same Markdown report to any
file while the main report still goes to stdout or `--output`:

```yaml
- run: npx @red_official/pentry scan http://localhost:3000 --summary "$GITHUB_STEP_SUMMARY"
```

### Scan only what the pull request changed

```yaml
steps:
  - uses: actions/checkout@v6
    with:
      fetch-depth: 0 # Pentry compares with the base branch
  # ...start your app...
  - uses: redig-01/pentry@v1
    with:
      target: http://localhost:3000
      changed: origin/main
      comment: true
      proof: true
```

A pull request scans the [routes it changed](./configuration.md#scanning-only-what-changed)
and any other event scans everything. The report says when a scan was partial. Resolved counts are unavailable for a
partial scan, because the scope differs from the baseline.

`proof: true` puts each finding's `curl` command in the summary and the comment.
Credentials that came from your config are masked, but paths, parameters and request
bodies are visible to anyone who can see the pull request, so think twice on a public
repository.

### Or call the CLI directly

```yaml
- name: Pentry scan
  run: npx @red_official/pentry scan http://localhost:3000 --fail-on high
```

### Surface findings in the Security tab (SARIF)

Each rule carries a `security-severity` score, so GitHub sorts results into
critical, high, medium and low, and each result includes the proof excerpt and a
`curl` command to reproduce it. Locations are URLs on the scanned app rather than
files in the repo. SARIF retains the severity of every finding. Use `runs[0].properties.review`
for the policy result and `invocations[0].executionSuccessful` for completion.
Upload the file when it exists, keeping the original exit code on the scan step.

```yaml
- name: Pentry scan (SARIF)
  run: npx pentry scan http://localhost:3000 --format sarif --output pentry.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always() && hashFiles('pentry.sarif') != ''
  with:
    sarif_file: pentry.sarif
```

## GitLab CI

JUnit uses a failure for each blocker and an error for each check that threw.
An empty selection produces one configuration error. Accepted and below-threshold
findings appear in `system-out`. The test count includes one case per finding
and a case for each check with no findings.

Copy the job from [`templates/gitlab-ci.yml`](../templates/gitlab-ci.yml) and set the
variables for your app. Merge requests scan the routes they changed, the default
branch scans everything, and findings appear in the merge request's test report with
their `curl` commands.

## CircleCI / Jenkins / others

[`templates/ci.sh`](../templates/ci.sh) starts your app, waits for it, scans it, stops
it, and exits with Pentry's code. It needs only `sh` and Node:

```bash
PENTRY_START="npm start" PENTRY_TARGET=http://localhost:3000 sh ci.sh --fail-on high
```

Set `PENTRY_CHANGED` to a git ref to scan only what changed. Point your platform's
test-report collector at `pentry-junit.xml`.

## Running it as part of your test suite

If you already run integration tests in CI, pass your app straight to `scan({ app })`
without starting a server manually:

```ts
import { expect, test } from 'vitest';
import { scan } from '@red_official/pentry';
import '@red_official/pentry/vitest';
import { app } from '../src/app.js';

test('security', async () => {
  const report = await scan({ app, routes: ['/', { path: '/api/admin', protected: true }] });
  expect(report).toPass();
});
```

Works with Node request listeners, Express, Koa, Fastify, Hono/Fetch handlers,
and `http.Server` instances (already-listening servers are left open).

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
