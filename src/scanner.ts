import { loadBaseline } from './baseline.js';
import { builtInChecks } from './checks/index.js';
import { resolveConfig } from './config.js';
import { FetchHttpClient } from './http/client.js';
import { createLogger, silentLogger } from './logger.js';
import { ScanReport } from './report.js';
import type {
  Check,
  CheckContext,
  Finding,
  FindingInput,
  HttpResponse,
  IgnoreRule,
  Logger,
  PentryConfig,
  ResolvedConfig,
  ResolvedRoute,
} from './types.js';

export interface ScanOptions {
  checks?: Check[];
  replaceChecks?: boolean;
  logger?: Logger;
  baseline?: Set<string>;
}

export async function scan(config: PentryConfig, options: ScanOptions = {}): Promise<ScanReport> {
  const resolved = resolveConfig(config);
  const logger = options.logger ?? createLogger();
  const http = new FetchHttpClient(resolved);

  const checks = selectChecks(resolved, options);
  logger.info(
    `Scanning ${resolved.target} with ${checks.length} check(s) ` +
      `(concurrency ${resolved.concurrency})…`,
  );

  // Results stay in check order no matter which check finishes first.
  const observed = new Map<string, Promise<HttpResponse>>();
  const observe = (route: ResolvedRoute): Promise<HttpResponse> => {
    const key = `${route.method} ${route.path}`;
    let pending = observed.get(key);
    if (!pending) {
      pending = http.request({ method: route.method, path: route.path });
      observed.set(key, pending);
    }
    return pending;
  };

  const perCheck: Finding[][] = new Array(checks.length).fill(null).map(() => []);
  await runWithConcurrency(checks, resolved.concurrency, async (check, index) => {
    logger.debug(`running check: ${check.id}`);
    const ctx = createContext(check, resolved, http, logger, observe);
    try {
      perCheck[index] = await check.run(ctx);
    } catch (error) {
      logger.warn(`check "${check.id}" errored and was skipped: ${describeError(error)}`);
    }
  });
  const fingerprints = new Set<string>();
  const allFindings = perCheck.flat().filter((f) => {
    if (fingerprints.has(f.fingerprint)) return false;
    fingerprints.add(f.fingerprint);
    return true;
  });

  const overridden = applyOverrides(allFindings, resolved);
  const filtered = applyIgnores(overridden, resolved.ignore, new Date(), logger);
  const baseline =
    options.baseline ?? (resolved.baseline ? loadBaseline(resolved.baseline) : new Set<string>());
  return new ScanReport(filtered, resolved, checks, { baseline });
}

export class Scanner {
  constructor(
    private readonly config: PentryConfig,
    private readonly options: ScanOptions = {},
  ) {}

  run(): Promise<ScanReport> {
    return scan(this.config, this.options);
  }
}

function selectChecks(config: ResolvedConfig, options: ScanOptions): Check[] {
  const base = options.replaceChecks ? [] : builtInChecks;
  let checks = [...base, ...(options.checks ?? [])];

  if (config.checks.length > 0) {
    const allow = new Set(config.checks);
    checks = checks.filter((c) => allow.has(c.id));
  }
  if (config.exclude.length > 0) {
    const deny = new Set(config.exclude);
    checks = checks.filter((c) => !deny.has(c.id));
  }
  checks = checks.filter((c) => config.overrides[c.id]?.enabled !== false);
  return checks;
}

function applyOverrides(findings: Finding[], config: ResolvedConfig): Finding[] {
  return findings.map((f) => {
    const severity = config.overrides[f.checkId]?.severity;
    return severity ? { ...f, severity } : f;
  });
}

function createContext(
  check: Check,
  config: ResolvedConfig,
  http: FetchHttpClient,
  logger: Logger,
  observe: CheckContext['observe'],
): CheckContext {
  return {
    http,
    observe,
    config,
    baseUrl: config.baseUrl,
    routes: config.routes,
    log: logger,
    finding(input: FindingInput): Finding {
      const { key, ...rest } = input;
      const target = rest.target || config.target;
      return {
        ...rest,
        checkId: check.id,
        fingerprint: `${check.id}:${target}:${key ?? rest.title}`,
      };
    },
  };
}

function applyIgnores(
  findings: Finding[],
  ignore: IgnoreRule[],
  now: Date,
  logger: Logger,
): Finding[] {
  if (ignore.length === 0) return findings;

  const active = ignore.filter((rule) => {
    if (!rule.expires) return true;
    const ts = Date.parse(rule.expires);
    if (Number.isNaN(ts)) {
      logger.warn(`ignore rule has invalid expires date "${rule.expires}"; treating as active`);
      return true;
    }
    const live = ts >= now.getTime();
    if (!live) logger.debug(`ignore rule expired (${rule.expires}); finding will resurface`);
    return live;
  });

  return findings.filter((f) => !active.some((rule) => matchesIgnore(f, rule)));
}

function matchesIgnore(finding: Finding, rule: IgnoreRule): boolean {
  if (rule.fingerprint && finding.fingerprint === rule.fingerprint) return true;
  if (rule.check && finding.checkId === rule.check) return true;
  return false;
}

async function runWithConcurrency<T>(
  items: T[],
  limit: number,
  worker: (item: T, index: number) => Promise<void>,
): Promise<void> {
  let next = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      await worker(items[index]!, index);
    }
  });
  await Promise.all(runners);
}

function describeError(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

export { silentLogger };
