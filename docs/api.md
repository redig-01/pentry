# API reference

Everything Pentry exports from its package entry point. TypeScript types ship
with the package.

## `scan(input, options?)`

```ts
function scan(input: PentryConfig | AppTarget | string, options?: ScanOptions): Promise<ScanReport>;
```

Runs a scan and resolves to a [`ScanReport`](#scanreport). This is the main
entry point. `scan(app)` is short for `scan({ app })`, and `scan('http://…')` for
`scan({ target })`.

```ts
import { scan } from '@red_official/pentry';

const report = await scan(
  { target: 'http://localhost:3000', failOn: 'high' },
  {
    /* options */
  },
);
```

### `ScanOptions`

| Field           | Type       | Description                                                                       |
| --------------- | ---------- | --------------------------------------------------------------------------------- |
| `checks`        | `Check[]`  | Extra custom checks to run.                                                       |
| `replaceChecks` | `boolean`  | Run only `checks`, skipping the built-ins.                                        |
| `logger`        | `Logger`   | Custom logger. Pass `silentLogger` to silence output.                             |
| `baseline`      | `Baseline` | A `BaselineFile` or a `Set<string>` of fingerprints. Overrides `config.baseline`. |

## `ScanReport`

The object returned by `scan`.

| Member                   | Type                | Description                                                                     |
| ------------------------ | ------------------- | ------------------------------------------------------------------------------- |
| `findings`               | `Finding[]`         | All findings (after `ignore` filtering, baselined included).                    |
| `baseline`               | `Set<string>`       | Fingerprints accepted via the baseline.                                         |
| `ok`                     | `boolean`           | True for a completed run with no blocking findings.                             |
| `status`                 | `ReportStatus`      | `passed`, `failed`, or `incomplete`.                                            |
| `exitCode`               | `0 \| 1 \| 2`       | The CLI result for this report, in the same order as `status`.                  |
| `complete`               | `boolean`           | At least one check was selected and every selected check returned.              |
| `execution`              | `Execution`         | Counts of selected and completed checks, plus failed check IDs.                 |
| `checkIds`               | `readonly string[]` | Selected check IDs in registration order.                                       |
| `scope`                  | `string`            | Digest of the settings used for baseline comparison.                            |
| `comparison`             | `ComparisonStatus`  | `none`, `matched`, `legacy`, `scope-changed`, or `incomplete`.                  |
| `review()`               | `Review`            | Status, threshold, execution, comparison and finding counts.                    |
| `disposition(f)`         | `Disposition`       | `blocking`, `advisory`, or `accepted`.                                          |
| `orderedFindings()`      | `Finding[]`         | A copy sorted by disposition, then highest severity first.                      |
| `resolvedFingerprints()` | `string[] \| null`  | Missing baseline fingerprints when comparable, otherwise `null`.                |
| `summary()`              | `SeveritySummary`   | Counts by severity (baselined included).                                        |
| `blockingCount()`        | `number`            | New findings at/above `failOn`.                                                 |
| `newFindings()`          | `Finding[]`         | Findings not in the baseline. Only these can fail a run.                        |
| `baselinedFindings()`    | `Finding[]`         | Findings accepted by the baseline.                                              |
| `isBaselined(f)`         | `boolean`           | Whether a finding is in the baseline.                                           |
| `acceptedBy(f)`          | `AcceptRule`        | The live `accept` rule covering a finding, or `undefined`.                      |
| `bySeverity(sev)`        | `Finding[]`         | Findings of a given severity.                                                   |
| `failureSummary()`       | `string`            | Human-readable reason the run failed, or `''` if it passed.                     |
| `assert()`               | `void`              | Throws an error with `failureSummary()` if `!ok`.                               |
| `format(fmt?, opts?)`    | `string`            | Render as `console` (default), `json`, `sarif`, `junit`, `markdown`, or `html`. |
| `toJSON()`               | `JsonReport`        | A separate copy of the JSON report, including evidence.                         |

`format('markdown', { proof: true })` adds each finding's `curl` command. Without it,
Markdown leaves out targets and requests.

### JSON reports

In schema version 2, `summary` still counts all findings by severity. Read
`review` for the build decision. Every entry in `findings` has a `disposition`.
The output puts blockers first and leaves the order of `report.findings` intact.

For example, `report.review()` can return the following object.

```json
{
  "status": "failed",
  "threshold": "medium",
  "execution": { "selected": 13, "completed": 13, "failed": [] },
  "comparison": "matched",
  "blocking": 1,
  "advisory": 0,
  "accepted": 20,
  "resolved": 3
}
```

`blocking + advisory + accepted` equals `total`. Resolved fingerprints belong
to the baseline only. See [how to interpret the counts](./ci-integration.md#read-the-summary).

## `Scanner`

A thin class wrapper over `scan`, for when an object form is preferable:

```ts
const report = await new Scanner({ target: '…' }, options).run();
```

## Configuration helpers

### `defineConfig(config)`

Identity function for type-checked config files.

```ts
import { defineConfig } from '@red_official/pentry';
export default defineConfig({ target: 'http://localhost:3000' });
```

### `resolveConfig(config)`

Applies defaults and validation, returning a `ResolvedConfig`. Throws
`UnauthorizedTargetError` for non-local targets without `allowExternal`.

### `isLocalHost(hostname)`

Returns `true` if a hostname is loopback/private. Used by the safety gate.

### `UnauthorizedTargetError`

Error thrown when a scan would hit a non-authorized host.

### `findConfigFile(cwd?)` / `loadConfigFile(file)`

`findConfigFile` returns the path of the first `pentry.config.*` file in `cwd`
(see `CONFIG_FILENAMES` for the order), or `undefined`. `loadConfigFile` loads
one: JSON is parsed, JS files must `export default` a config. `.ts` configs only
load under a TypeScript-aware runtime such as `tsx` or Vitest.

## Baselines

```ts
loadBaseline(path: string): Set<string>;
readBaseline(path: string): BaselineFile;
createBaseline(report: ScanReport, createdAt: string): BaselineFile;
writeBaseline(path: string, baseline: BaselineFile): void;
```

`readBaseline` requires a valid file. Pass the returned object as
`options.baseline` to keep its target and scope information. The older
`loadBaseline` helper returns fingerprints only and an empty set for a missing
file. A set can accept findings but gives no resolution count.

`createBaseline` requires a complete report and writes version 2 data.
`DEFAULT_BASELINE_PATH` is `pentry-baseline.json`.

## Route discovery

```ts
discoverRoutes(input: unknown, options?: DiscoverOptions): RouteSpec[];
discoverExpressRoutes(app, options?: DiscoverOptions): RouteSpec[];
discoverHonoRoutes(app, options?: DiscoverOptions): RouteSpec[];
discoverOpenApiRoutes(spec, options?: DiscoverOptions): RouteSpec[];
discoverFastifyRoutes(app, options?: DiscoverOptions): RouteSpec[];
discoverNextRoutes(dir?: string, options?: DiscoverOptions): RouteSpec[];
graphqlRoutes(schema: GraphqlSchema, endpoint: string): RouteSpec[];
parseSdl(sdl: string): GraphqlSchema;
parseIntrospection(json: unknown): GraphqlSchema | undefined;
toCurl(evidence: Evidence): string;
```

`scan` calls these itself when no routes are listed (see
[Route discovery](./configuration.md#route-discovery)). Use them directly to
inspect or edit the routes first. `discoverFastifyRoutes` reads
`app.printRoutes()`, so call it after your routes are registered.
`discoverNextRoutes` reads `app/` and `pages/` from disk without running them.
`graphqlRoutes` turns each query and mutation into a `POST` route with an
`operation` (`"query users"`) and a ready-to-send body.

Pass `{ pathParams: { id: '<real-id>' } }` to seed concrete IDs (such as UUIDs)
instead of the default `1`. `discoverOpenApiRoutes` sets each route's `params`
from the spec's query, form, and request-body fields, and sets `protected: true`
when top-level or operation `security` is non-empty (unless overridden with
`security: []`).

Turn an Express app, Hono app, or OpenAPI/Swagger document into `routes` for
`scan`. `discoverRoutes` detects which one it was given and throws otherwise.
Express mount-prefix recovery is best-effort.

```ts
const routes = discoverExpressRoutes(app);
const report = await scan({ target: 'http://localhost:3000', routes });
```

## Scaffolding

### `scaffoldInit(cwd?, target?)`

Creates a starter config if none exists and a `pentry.security.test.mjs` for
Vitest, Jest, or `node:test`. The test loads the config next to it on each run.
Existing files are preserved. Returns `{ created, skipped, runner }`.

## Test matchers

Load them once, from a setup file or the test itself. The types come along (Vitest
3.2 or later, or `@types/jest`).

```ts
// vitest.config.ts
export default defineConfig({ test: { setupFiles: ['@red_official/pentry/vitest'] } });
```

```js
// jest.config.js
module.exports = { setupFilesAfterEnv: ['@red_official/pentry/jest'] };
```

```ts
expect(report).toPass(); // nothing new at or above failOn; the failure shows proof, curl and fix
expect(report).toHaveNoFindings(); // nothing new at any severity
expect(report).toHaveNoFindings('access-control'); // the same, for one check
expect(report).toHaveNoFindingsAbove('high'); // nothing new at or above 'high'
expect(report).toBeSecure(); // like toPass, with a shorter message
```

Baselined and accepted findings don't count. The matchers fail on an incomplete
report, even if the findings list is empty. `toHaveNoFindings` throws if you name a
check that wasn't part of the scan, so a typo can't pass.

To register them yourself, `pentryMatchers` is exported from the main entry and from
`@red_official/pentry/matchers`.

## Recording traffic

```ts
recordTraffic(context: PlaywrightContext, dir?: string): () => Promise<string | undefined>;
cypressTasks(dir?: string): Record<string, Function>;
```

`recordTraffic` listens to a Playwright browser context. The function it returns
writes a HAR file into `dir` (`pentry-traffic` by default) and resolves to its path.
For Cypress, `recordTraffic()` from `@red_official/pentry/cypress` runs in the browser
and `cypressTasks` writes the file. See
[Recorded traffic](./configuration.md#recorded-traffic).

## Checks

### `builtInChecks`

`Check[]`: the default check set, in run order.

### `getCheck(id)`

Look up a built-in check by ID. Returns `Check | undefined`.

Individual checks are also exported by name: `securityHeadersCheck`,
`cookiesCheck`, `cacheControlCheck`, `infoDisclosureCheck`,
`subresourceIntegrityCheck`, `corsCheck`, `transportSecurityCheck`,
`httpMethodsCheck`, `accessControlCheck`, `reflectedInputCheck`,
`errorDisclosureCheck`, `exposedResourcesCheck`, `graphqlIntrospectionCheck`,
`templateInjectionCheck`, `sqlInjectionCheck`, `nosqlInjectionCheck`,
`openRedirectCheck`, `hostHeaderCheck`, `jsonpCheck`, `csrfCheck`, `jwtCheck`,
`secretsCheck`, `sourceMapsCheck`, `massAssignmentCheck`, `graphqlInjectionCheck`,
`userEnumerationCheck`, `sessionCheck`.

## Logging

### `createLogger(options?)`

Creates the default stderr logger. Options: `{ quiet?, verbose? }`.

### `silentLogger`

A `Logger` that discards all output. Useful in libraries and tests.

## Constants

- `SEVERITIES`: `Severity[]`, ordered `info` → `critical`.
- `SEVERITY_ORDER`: `Record<Severity, number>` for comparisons.
- `CONFIG_FILENAMES`: config filenames `findConfigFile` looks for, in order.
- `DEFAULT_BASELINE_PATH`: `'pentry-baseline.json'`.

## Types

The package exports all public types, including: `PentryConfig`, `AppTarget`,
`FastifyLikeApp`, `NodeRequestListener`, `FetchHandler`, `AuthProvider`,
`CrawlConfig`, `CrawlOptions`, `DiscoverOptions`,
`ResolvedConfig`, `RouteSpec`, `ResolvedRoute`, `AuthConfig`, `CheckOverride`, `IgnoreRule`,
`AcceptRule`, `StorageStateRecipe`, `ScanInput`, `FormatOptions`, `PentryAssertions`,
`PlaywrightContext`, `RecordedRequest`,
`Check`, `CheckContext`, `Finding`, `FindingInput`, `Evidence`,
`RequestEvidence`, `ResponseEvidence`, `Severity`, `SeveritySummary`,
`HttpClient`, `HttpRequestOptions`, `HttpResponse`, `Logger`, `ScanOptions`,
`ScanReportOptions`, `ReportFormat`, `ReportStatus`, `Execution`, `Review`,
`Disposition`, `JsonReport`, `Baseline`, `BaselineFile`, `ComparisonStatus`, `InitResult`.

See the [type definitions](../src/types.ts) for full detail.
