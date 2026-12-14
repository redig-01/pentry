# API reference

Everything Pentry exports from its package entry point. TypeScript types ship
with the package.

## `scan(config, options?)`

```ts
function scan(config: PentryConfig, options?: ScanOptions): Promise<ScanReport>;
```

Runs a scan and resolves to a [`ScanReport`](#scanreport). This is the main
entry point.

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

| Field           | Type          | Description                                                       |
| --------------- | ------------- | ----------------------------------------------------------------- |
| `checks`        | `Check[]`     | Extra custom checks to run.                                       |
| `replaceChecks` | `boolean`     | Run only `checks`, skipping the built-ins.                        |
| `logger`        | `Logger`      | Custom logger. Pass `silentLogger` to silence output.             |
| `baseline`      | `Set<string>` | Baselined fingerprints. Overrides loading from `config.baseline`. |

## `ScanReport`

The object returned by `scan`.

| Member                | Type              | Description                                                                     |
| --------------------- | ----------------- | ------------------------------------------------------------------------------- |
| `findings`            | `Finding[]`       | All findings (after `ignore` filtering, baselined included).                    |
| `baseline`            | `Set<string>`     | Fingerprints accepted via the baseline.                                         |
| `ok`                  | `boolean`         | `true` if no new (non-baselined) finding is at/above `failOn`.                  |
| `summary()`           | `SeveritySummary` | Counts by severity (baselined included).                                        |
| `blockingCount()`     | `number`          | New findings at/above `failOn`.                                                 |
| `newFindings()`       | `Finding[]`       | Findings not in the baseline. Only these can fail a run.                        |
| `baselinedFindings()` | `Finding[]`       | Findings accepted by the baseline.                                              |
| `isBaselined(f)`      | `boolean`         | Whether a finding is in the baseline.                                           |
| `bySeverity(sev)`     | `Finding[]`       | Findings of a given severity.                                                   |
| `failureSummary()`    | `string`          | Human-readable reason the run failed, or `''` if it passed.                     |
| `assert()`            | `void`            | Throws an error with `failureSummary()` if `!ok`.                               |
| `format(fmt?)`        | `string`          | Render as `console` (default), `json`, `sarif`, `junit`, `markdown`, or `html`. |
| `toJSON()`            | `unknown`         | The JSON report as an object.                                                   |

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
createBaseline(report: ScanReport, createdAt: string): BaselineFile;
writeBaseline(path: string, baseline: BaselineFile): void;
```

`loadBaseline` returns an empty set if the file doesn't exist.
`DEFAULT_BASELINE_PATH` is `pentry-baseline.json`.

## Route discovery

```ts
discoverRoutes(input: unknown): RouteSpec[];
discoverExpressRoutes(app): RouteSpec[];
discoverOpenApiRoutes(spec): RouteSpec[];
```

`discoverOpenApiRoutes` also sets each route's `params` from the spec's query,
form and request-body fields, which `reflected-input` uses as injection points.

Turn an Express app or an OpenAPI/Swagger document into `routes` for `scan`.
`discoverRoutes` detects which one it was given and throws otherwise. Express
mount-prefix recovery is best-effort.

```ts
const routes = discoverExpressRoutes(app);
const report = await scan({ target: 'http://localhost:3000', routes });
```

## Scaffolding

### `scaffoldInit(cwd?, target?)`

Writes `pentry.config.json` and `pentry.security.test.mjs` for the detected test
runner (Vitest, Jest, or `node:test`). Never overwrites existing files. Returns
`{ created, skipped, runner }`. This is what `pentry init` calls.

## Test matchers

`pentryMatchers` is exported from the main entry and from
`@red_official/pentry/matchers`. It works with both Vitest and Jest:

```ts
import { expect } from 'vitest';
import { pentryMatchers } from '@red_official/pentry/matchers';

expect.extend(pentryMatchers);

expect(report).toBeSecure(); // no new findings at/above failOn
expect(report).toHaveNoFindingsAbove('high'); // no new findings at/above 'high'
```

## Checks

### `builtInChecks`

`Check[]`: the default check set, in run order.

### `getCheck(id)`

Look up a built-in check by ID. Returns `Check | undefined`.

Individual checks are also exported by name: `securityHeadersCheck`,
`cookiesCheck`, `cacheControlCheck`, `infoDisclosureCheck`,
`subresourceIntegrityCheck`, `corsCheck`, `transportSecurityCheck`,
`httpMethodsCheck`, `accessControlCheck`, `reflectedInputCheck`,
`errorDisclosureCheck`, `exposedResourcesCheck`, `graphqlIntrospectionCheck`.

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

The package exports all public types, including: `PentryConfig`,
`ResolvedConfig`, `RouteSpec`, `ResolvedRoute`, `AuthConfig`, `CheckOverride`, `IgnoreRule`,
`Check`, `CheckContext`, `Finding`, `FindingInput`, `Evidence`,
`RequestEvidence`, `ResponseEvidence`, `Severity`, `SeveritySummary`,
`HttpClient`, `HttpRequestOptions`, `HttpResponse`, `Logger`, `ScanOptions`,
`ScanReportOptions`, `ReportFormat`, `BaselineFile`, `InitResult`.

See the [type definitions](../src/types.ts) for full detail.
