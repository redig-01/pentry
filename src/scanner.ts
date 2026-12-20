import { readBaseline, validateBaselineTarget, type Baseline } from './baseline.js';
import { builtInChecks } from './checks/index.js';
import { defaultAuthForRoute } from './checks/shared.js';
import { resolveConfig, validateAuthConfig } from './config.js';
import { crawlRoutes } from './discovery/crawl.js';
import { FetchHttpClient } from './http/client.js';
import { startAppTarget } from './http/target.js';
import { createLogger, silentLogger } from './logger.js';
import { ScanReport } from './report.js';
import type {
  AuthConfig,
  AuthProvider,
  Check,
  CheckContext,
  Evidence,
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
  baseline?: Baseline;
}

export async function scan(config: PentryConfig, options: ScanOptions = {}): Promise<ScanReport> {
  const resolved = resolveConfig(config);
  const baseline =
    options.baseline ?? (resolved.baseline ? readBaseline(resolved.baseline) : undefined);
  if (baseline) validateBaselineTarget(baseline, resolved.target);
  const logger = options.logger ?? createLogger();

  const checks = selectChecks(resolved, options);
  const started = config.app ? await startAppTarget(config.app) : undefined;
  try {
    const runtimeBaseUrl = started ? new URL(started.url) : resolved.baseUrl;
    const auth = await resolveAuthProvider(config.auth, runtimeBaseUrl.origin, 'auth');
    const identities = await resolveIdentityProviders(config.identities, runtimeBaseUrl.origin);

    let reportConfig: ResolvedConfig = started
      ? {
          ...resolved,
          target: started.logicalTarget,
          baseUrl: new URL(started.logicalTarget),
          auth,
          identities,
        }
      : {
          ...resolved,
          auth,
          identities,
        };
    const rewriteTarget =
      started && started.url !== started.logicalTarget
        ? (value: string) =>
            value.startsWith(started.url)
              ? `${started.logicalTarget}${value.slice(started.url.length)}`
              : value
        : undefined;

    const http = new FetchHttpClient(reportConfig, runtimeBaseUrl);

    if (reportConfig.crawl.enabled) {
      const routes = await crawlRoutes(
        http,
        runtimeBaseUrl,
        reportConfig,
        reportConfig.crawl.maxPages,
      );
      reportConfig = { ...reportConfig, routes };
    }

    logger.info(
      `Scanning ${reportConfig.target} with ${checks.length} check(s) ` +
        `(concurrency ${reportConfig.concurrency})…`,
    );

    // Results stay in check order no matter which check finishes first.
    const observed = new Map<string, Promise<HttpResponse>>();
    const observe = (route: ResolvedRoute): Promise<HttpResponse> => {
      const auth = defaultAuthForRoute(reportConfig, route);
      const authKey = auth.identity ?? (auth.includeAuth ? '__auth__' : '__anon__');
      const key = `${route.method} ${route.path} ${authKey}`;
      let pending = observed.get(key);
      if (!pending) {
        pending = http.request({ method: route.method, path: route.path, ...auth });
        observed.set(key, pending);
      }
      return pending;
    };

    const perCheck: Finding[][] = new Array(checks.length).fill(null).map(() => []);
    const failures = new Set<string>();
    await runWithConcurrency(checks, reportConfig.concurrency, async (check, index) => {
      logger.debug(`running check: ${check.id}`);
      const ctx = createContext(
        check,
        reportConfig,
        runtimeBaseUrl,
        http,
        logger,
        observe,
        rewriteTarget,
      );
      try {
        perCheck[index] = await check.run(ctx);
      } catch (error) {
        failures.add(check.id);
        logger.warn(`check "${check.id}" errored and was skipped: ${describeError(error)}`);
      }
    });
    const fingerprints = new Set<string>();
    const allFindings = perCheck.flat().filter((f) => {
      if (fingerprints.has(f.fingerprint)) return false;
      fingerprints.add(f.fingerprint);
      return true;
    });

    const overridden = applyOverrides(allFindings, reportConfig);
    const filtered = applyIgnores(overridden, reportConfig.ignore, new Date(), logger);
    const failedChecks = checks.map((c) => c.id).filter((id) => failures.has(id));
    return new ScanReport(filtered, reportConfig, checks, { baseline, failedChecks });
  } finally {
    await started?.close();
  }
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
  const known = new Set(checks.map((c) => c.id));
  if (known.size !== checks.length) throw new Error('Check IDs must be unique.');
  for (const id of [...config.checks, ...config.exclude, ...Object.keys(config.overrides)]) {
    if (!known.has(id)) throw new Error(`Unknown check ID: ${id}`);
  }

  if (config.checks.length > 0) {
    const allow = new Set(config.checks);
    checks = checks.filter((c) => allow.has(c.id));
  }
  if (config.exclude.length > 0) {
    const deny = new Set(config.exclude);
    checks = checks.filter((c) => !deny.has(c.id));
  }
  checks = checks.filter((c) => config.overrides[c.id]?.enabled !== false);
  if (config.passiveOnly) {
    checks = checks.filter((c) => c.passive);
  }
  return checks;
}

async function resolveAuthProvider(
  provider: AuthProvider | undefined,
  baseUrl: string,
  label: string,
): Promise<AuthConfig | undefined> {
  if (provider === undefined) return undefined;
  const resolved = typeof provider === 'function' ? await provider(baseUrl) : provider;
  validateAuthConfig(resolved, label);
  return resolved;
}

async function resolveIdentityProviders(
  providers: Record<string, AuthProvider> | undefined,
  baseUrl: string,
): Promise<Record<string, AuthConfig>> {
  const out: Record<string, AuthConfig> = {};
  if (!providers) return out;
  for (const [name, provider] of Object.entries(providers)) {
    const resolved = typeof provider === 'function' ? await provider(baseUrl) : provider;
    validateAuthConfig(resolved, `identities.${name}`);
    out[name] = resolved;
  }
  return out;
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
  baseUrl: URL,
  http: FetchHttpClient,
  logger: Logger,
  observe: CheckContext['observe'],
  rewriteTarget?: (value: string) => string,
): CheckContext {
  return {
    http,
    observe,
    config,
    baseUrl,
    routes: config.routes,
    log: logger,
    finding(input: FindingInput): Finding {
      const { key, ...rest } = input;
      const rawTarget = rest.target || config.target;
      const target = rewriteTarget ? rewriteTarget(rawTarget) : rawTarget;
      let evidence: Evidence | undefined = rest.evidence;
      if (rewriteTarget && evidence) {
        evidence = {
          ...evidence,
          request: {
            ...evidence.request,
            url: rewriteTarget(evidence.request.url),
          },
        };
      }
      return {
        ...rest,
        target,
        evidence,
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
