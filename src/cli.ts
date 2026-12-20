#!/usr/bin/env node
import { appendFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { builtInChecks } from './checks/index.js';
import { scan } from './scanner.js';
import { UnauthorizedTargetError } from './config.js';
import { findConfigFile, loadConfigFile } from './config-file.js';
import { createBaseline, writeBaseline, DEFAULT_BASELINE_PATH } from './baseline.js';
import { scaffoldInit } from './init.js';
import { createLogger, silentLogger } from './logger.js';
import { colors } from './util/colors.js';
import { REPORT_FORMATS, type ReportFormat } from './report.js';
import type { AuthConfig, PentryConfig, Severity } from './types.js';

// Set by tsup from package.json.
declare const __PENTRY_VERSION__: string | undefined;
const VERSION = typeof __PENTRY_VERSION__ === 'string' ? __PENTRY_VERSION__ : 'dev';

const HELP = `
${colors.bold('Pentry')}: security tests for your web app.

${colors.bold('Usage')}
  pentry scan <target> [options]
  pentry <target> [options]
  pentry init
  pentry baseline <target> [--output <file>]

${colors.bold('Commands')}
  scan        Scan a target and report findings (default)
  init        Scaffold a pentry config + a starter security test
  baseline    Record current findings so only NEW issues fail later runs

${colors.bold('Examples')}
  pentry scan http://localhost:3000
  pentry scan http://localhost:3000 --routes /api/users,/api/admin --fail-on high
  pentry scan http://localhost:3000 --format markdown --output report.md
  pentry scan http://localhost:3000 --baseline pentry-baseline.json
  pentry init
  pentry baseline http://localhost:3000

${colors.bold('Options')}
  --routes <list>       Comma-separated paths to test (e.g. /api/a,/api/b)
  --fail-on <severity>  Min severity that exits non-zero: info|low|medium|high|critical (default: medium)
  --format <fmt>        Output format: console|json|sarif|junit|markdown|html (default: console)
  --output <file>       Write the report to a file instead of stdout
  --summary <file>      Also append a Markdown report to this file (e.g. $GITHUB_STEP_SUMMARY)
  --only <ids>          Run only these check IDs (comma-separated)
  --exclude <ids>       Skip these check IDs (comma-separated)
  --passive             Run only passive checks (no active probes)
  --list-checks         List all built-in checks and exit
  --header <Name: Val>  Auth header sent on authenticated requests (repeatable)
  --cookie <value>      Auth Cookie header sent on authenticated requests
  --crawl               Follow same-origin links and forms from configured routes
  --max-pages <n>       Max pages to visit when --crawl is enabled (default: 25)
  --ignore <list>       Suppress finding fingerprints or check IDs (comma-separated)
  --baseline <file>     Compare with an existing, reviewed Pentry baseline
  --concurrency <n>     Max checks to run in parallel (default: 6)
  --watch               Re-scan on an interval until stopped
  --interval <ms>       Watch interval in milliseconds (default: 5000)
  --timeout <ms>        Per-request timeout in milliseconds (default: 10000)
  --allow-external      Permit scanning non-local targets (you must be authorized)
  --config <file>       Load options from a JS/JSON config file
  --quiet               Only print the report, no progress logs
  --verbose             Print debug logs
  -h, --help            Show this help
  -v, --version         Show version

Exit codes: 0 passed, 1 policy failed, 2 incomplete run or invalid input.

${colors.dim('Pentry only scans loopback/private targets unless --allow-external is set.')}
`;

interface CliArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
  headers: string[];
}

function parseHeader(raw: string): [string, string] {
  const idx = raw.indexOf(':');
  if (idx === -1) throw new Error(`Invalid header "${raw}". Expected "Name: Value".`);
  const name = raw.slice(0, idx).trim();
  const value = raw.slice(idx + 1).trim();
  if (!name) throw new Error(`Invalid header "${raw}". Header name cannot be empty.`);
  return [name, value];
}

function parseArgs(argv: string[]): CliArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = Object.create(null);
  const headers: string[] = [];
  const switches = new Set([
    'help',
    'version',
    'watch',
    'allow-external',
    'quiet',
    'verbose',
    'passive',
    'list-checks',
    'crawl',
  ]);
  const valued = new Set([
    'routes',
    'fail-on',
    'format',
    'output',
    'summary',
    'only',
    'exclude',
    'ignore',
    'baseline',
    'concurrency',
    'interval',
    'timeout',
    'config',
    'header',
    'cookie',
    'max-pages',
  ]);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      if (switches.has(key)) {
        flags[key] = true;
        continue;
      }
      if (!valued.has(key)) throw new Error(`Unknown option --${key}.`);
      const next = argv[++i];
      if (!next?.trim() || next.startsWith('-')) throw new Error(`--${key} needs a value.`);
      if (key === 'header') {
        parseHeader(next);
        headers.push(next);
        continue;
      }
      if (['only', 'exclude', 'routes', 'ignore'].includes(key) && !list(next)?.length)
        throw new Error(`--${key} needs a nonempty list.`);
      if (
        ['concurrency', 'interval', 'timeout', 'max-pages'].includes(key) &&
        (!Number.isSafeInteger(Number(next)) || Number(next) <= 0)
      )
        throw new Error(`--${key} needs a positive integer.`);
      flags[key] = next;
    } else if (arg.startsWith('-') && arg.length > 1) {
      if (arg !== '-h' && arg !== '-v') throw new Error(`Unknown option ${arg}.`);
      flags[arg.slice(1)] = true;
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags, headers };
}

function list(value: string | boolean | undefined): string[] | undefined {
  if (typeof value !== 'string') return undefined;
  return value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

async function resolveFileConfig(configFlag: unknown): Promise<Partial<PentryConfig>> {
  if (typeof configFlag === 'string') return loadConfigFile(configFlag);
  const discovered = findConfigFile();
  return discovered ? loadConfigFile(discovered) : {};
}

function buildAuth(
  fileAuth: PentryConfig['auth'],
  cliHeaders: string[],
  cliCookie: string | undefined,
): PentryConfig['auth'] {
  const envHeader = process.env.PENTRY_AUTH_HEADER?.trim();
  const envCookie = process.env.PENTRY_AUTH_COOKIE?.trim();
  const hasOverride = Boolean(envHeader || envCookie || cliHeaders.length > 0 || cliCookie);
  if (!hasOverride) return fileAuth;
  if (typeof fileAuth === 'function') return fileAuth;

  const base: AuthConfig = fileAuth ? { ...fileAuth } : {};
  const mergedHeaders: Record<string, string> = { ...(base.headers ?? {}) };
  if (envHeader) {
    const [k, v] = parseHeader(envHeader);
    mergedHeaders[k] = v;
  }
  for (const raw of cliHeaders) {
    const [k, v] = parseHeader(raw);
    mergedHeaders[k] = v;
  }
  const cookie = cliCookie ?? envCookie ?? base.cookie;
  const out: AuthConfig = {};
  if (Object.keys(mergedHeaders).length > 0) out.headers = mergedHeaders;
  if (cookie !== undefined) out.cookie = cookie;
  return out;
}

function buildConfig(
  explicitTarget: string | undefined,
  fileConfig: Partial<PentryConfig>,
  flags: Record<string, string | boolean>,
  cliHeaders: string[],
): PentryConfig {
  const target = explicitTarget ?? fileConfig.target;
  const app = explicitTarget !== undefined ? undefined : fileConfig.app;
  const crawl =
    flags.crawl === true
      ? flags['max-pages']
        ? { maxPages: Number(flags['max-pages']) }
        : true
      : flags['max-pages']
        ? { maxPages: Number(flags['max-pages']) }
        : fileConfig.crawl;
  const auth = buildAuth(
    fileConfig.auth,
    cliHeaders,
    typeof flags.cookie === 'string' ? flags.cookie : undefined,
  );
  return {
    ...fileConfig,
    ...(target !== undefined ? { target } : { target: undefined }),
    ...(app !== undefined ? { app } : { app: undefined }),
    routes: list(flags.routes) ?? fileConfig.routes,
    checks: list(flags.only) ?? fileConfig.checks,
    exclude: list(flags.exclude) ?? fileConfig.exclude,
    ignore: list(flags.ignore) ?? fileConfig.ignore,
    baseline: typeof flags.baseline === 'string' ? flags.baseline : fileConfig.baseline,
    failOn: (flags['fail-on'] as Severity) ?? fileConfig.failOn,
    allowExternal: flags['allow-external'] === true || fileConfig.allowExternal,
    passiveOnly: flags.passive === true || fileConfig.passiveOnly,
    crawl,
    auth,
    timeout: flags.timeout ? Number(flags.timeout) : fileConfig.timeout,
    concurrency: flags.concurrency ? Number(flags.concurrency) : fileConfig.concurrency,
  };
}

function printCheckList(): number {
  const idWidth = Math.max(...builtInChecks.map((c) => c.id.length));
  for (const check of builtInChecks) {
    const mode = check.passive ? 'passive' : 'active ';
    process.stdout.write(
      `${check.id.padEnd(idWidth)}  ${check.severity.padEnd(8)}  ${mode}  ${check.description}\n`,
    );
  }
  return 0;
}

async function runInit(): Promise<number> {
  const result = scaffoldInit();
  for (const file of result.created) process.stdout.write(`${colors.green('+')} created ${file}\n`);
  for (const file of result.skipped)
    process.stdout.write(`${colors.gray('•')} skipped ${file} (already exists)\n`);
  process.stdout.write(
    `\nDetected runner: ${colors.bold(result.runner)}. ` +
      `Start your app, then run your tests (or \`pentry scan\`).\n`,
  );
  return 0;
}

async function runBaseline(
  explicitTarget: string | undefined,
  fileConfig: Partial<PentryConfig>,
  flags: Record<string, string | boolean>,
  cliHeaders: string[],
): Promise<number> {
  const config = buildConfig(explicitTarget, fileConfig, flags, cliHeaders);
  // Generating a snapshot must not depend on a previous snapshot being present.
  const report = await scan({ ...config, baseline: undefined }, { logger: silentLogger });
  if (!report.complete) {
    process.stderr.write(`${report.failureSummary()}\nBaseline was not written.\n`);
    return 2;
  }
  const outPath = typeof flags.output === 'string' ? flags.output : DEFAULT_BASELINE_PATH;
  writeBaseline(outPath, createBaseline(report, new Date().toISOString()));
  process.stdout.write(
    `${colors.green('✓')} Wrote baseline with ${report.findings.length} finding(s) to ${outPath}.\n` +
      `Future scans with --baseline ${outPath} will only fail on NEW findings.\n`,
  );
  return 0;
}

async function runWatch(
  config: PentryConfig,
  flags: Record<string, string | boolean>,
): Promise<number> {
  const intervalMs = flags.interval ? Math.max(1000, Number(flags.interval)) : 5000;
  const logger = createLogger({ quiet: true });
  for (;;) {
    process.stdout.write('\x1Bc');
    try {
      const report = await scan(config, { logger });
      process.stdout.write(`${report.format('console')}\n`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      process.stdout.write(`${colors.red('✗ scan failed:')} ${message}\n`);
    }
    process.stdout.write(
      colors.dim(`\nWatching: re-scanning every ${intervalMs}ms. Press Ctrl+C to stop.\n`),
    );
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}

async function main(argv: string[]): Promise<number> {
  const { positional, flags, headers } = parseArgs(argv);

  if (flags.help || flags.h) {
    process.stdout.write(`${HELP}\n`);
    return 0;
  }
  if (flags.version || flags.v) {
    process.stdout.write(`pentry ${VERSION}\n`);
    return 0;
  }
  if (flags['list-checks']) {
    return printCheckList();
  }

  const command = positional[0];
  if (
    typeof flags.output === 'string' &&
    typeof flags.summary === 'string' &&
    resolve(flags.output) === resolve(flags.summary)
  )
    throw new Error('Choose different files for --summary and --output.');
  if (flags.format !== undefined && !REPORT_FORMATS.includes(flags.format as ReportFormat)) {
    throw new Error(`Unknown format. Choose ${REPORT_FORMATS.join(', ')}.`);
  }
  if (positional.length > (command === 'scan' || command === 'baseline' ? 2 : 1)) {
    throw new Error('Unexpected arguments. See pentry --help.');
  }
  if (command === 'init') return runInit();

  const fileConfig = await resolveFileConfig(flags.config);

  if (command === 'baseline') {
    const explicitTarget = positional[1];
    if (!explicitTarget && !fileConfig.target && !fileConfig.app) return missingTarget();
    return runBaseline(explicitTarget, fileConfig, flags, headers);
  }

  const args = command === 'scan' ? positional.slice(1) : positional;
  const explicitTarget = args[0];
  if (!explicitTarget && !fileConfig.target && !fileConfig.app) return missingTarget();

  const config = buildConfig(explicitTarget, fileConfig, flags, headers);
  const format = ((flags.format as ReportFormat) ?? 'console') as ReportFormat;
  const logger = createLogger({
    quiet: flags.quiet === true || format !== 'console',
    verbose: flags.verbose === true,
  });

  if (flags.watch === true) {
    return runWatch(config, flags);
  }

  const report = await scan(config, { logger });
  const output = report.format(format);

  // A failed report write must not leave a passing summary for CI to publish.
  if (typeof flags.output === 'string') {
    writeFileSync(flags.output, output, 'utf8');
    logger.info(`Report written to ${flags.output}`);
  }

  if (typeof flags.summary === 'string') {
    appendFileSync(flags.summary, `${report.format('markdown')}\n`, 'utf8');
  }

  if (typeof flags.output !== 'string') {
    process.stdout.write(`${output}\n`);
  }

  return report.exitCode;
}

function missingTarget(): number {
  process.stderr.write(colors.red('Error: no target specified.\n\n'));
  process.stdout.write(`${HELP}\n`);
  return 2;
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    if (error instanceof UnauthorizedTargetError) {
      process.stderr.write(`${colors.red('✗')} ${error.message}\n`);
      process.exitCode = 2;
      return;
    }
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`${colors.red('✗ Pentry failed:')} ${message}\n`);
    process.exitCode = 2;
  });
