import { readBaseline, validateBaselineTarget, type Baseline } from './baseline.js';
import { builtInChecks } from './checks/index.js';
import {
  ASSET_BODY_LIMIT,
  defaultAuthForRoute,
  isStaticAssetPath,
  LOGOUT_PATH,
} from './checks/shared.js';
import { login } from './auth.js';
import { isRecipe, normalizeRoutes, resolveConfig, validateAuthConfig } from './config.js';
import { discover } from './discovery/auto.js';
import { crawlRoutes } from './discovery/crawl.js';
import { isLoopback, loadRecordings } from './discovery/har.js';
import { readStorageState } from './discovery/storage-state.js';
import { affectedRoutes, changedFiles } from './changed.js';
import { frameworkFromHeader, frameworkOf, frameworkOfProject, hintFor } from './hints.js';
import { applyPolicies } from './policies.js';
import { toCurl, withProof } from './proof.js';
import { FetchHttpClient } from './http/client.js';
import { startAppTarget } from './http/target.js';
import { createLogger, silentLogger } from './logger.js';
import { ScanReport } from './report.js';
import type {
  AppTarget,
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
  HttpClient,
  PentryConfig,
  ResolvedConfig,
  ResolvedRoute,
  RouteSpec,
} from './types.js';

export interface ScanOptions {
  checks?: Check[];
  replaceChecks?: boolean;
  logger?: Logger;
  baseline?: Baseline;
}

export type ScanInput = PentryConfig | AppTarget | string;

function isApp(input: PentryConfig | AppTarget): input is AppTarget {
  if (typeof input === 'function') return true;
  const obj = input as unknown as Record<string, unknown>;
  return ['fetch', 'callback', 'listen', 'ready'].some((key) => typeof obj?.[key] === 'function');
}

function toConfig(input: ScanInput): PentryConfig {
  if (typeof input === 'string') return { target: input };
  return isApp(input) ? { app: input } : input;
}

/** Takes a config, or just the app or URL when the defaults are fine. */
export async function scan(input: ScanInput, options: ScanOptions = {}): Promise<ScanReport> {
  const config = toConfig(input);
  const resolved = resolveConfig(config);
  const baseline =
    options.baseline ?? (resolved.baseline ? readBaseline(resolved.baseline) : undefined);
  if (baseline) validateBaselineTarget(baseline, resolved.target);
  const logger = options.logger ?? createLogger();

  const checks = selectChecks(resolved, options);
  const started = config.app ? await startAppTarget(config.app) : undefined;
  try {
    const runtimeBaseUrl = started ? new URL(started.url) : resolved.baseUrl;
    const bootstrap = new FetchHttpClient(
      { ...resolved, auth: undefined, identities: {} },
      runtimeBaseUrl,
    );
    const recorded = harOf(resolved)
      ? loadRecordings(harOf(resolved)!, runtimeBaseUrl, process.cwd())
      : undefined;
    if (recorded?.dropped) {
      logger.warn(
        `The recording has too many routes, so ${recorded.dropped} were left out. Split it into smaller scans.`,
      );
    }
    if (recorded?.expired && !config.auth) {
      throw new Error('The recorded session has expired. Record it again, or set `auth`.');
    }
    const auth =
      (await resolveAuthProvider(config.auth, runtimeBaseUrl.origin, 'auth', bootstrap)) ??
      recorded?.auth;
    const identities = await resolveIdentityProviders(
      config.identities,
      runtimeBaseUrl.origin,
      bootstrap,
    );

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

    if (reportConfig.discover) {
      const found = await discover({
        http,
        baseUrl: runtimeBaseUrl,
        discover: reportConfig.discover,
        app: config.app,
        recorded: recorded?.routes,
        log: logger,
      });
      const routes = mergeDiscovered(reportConfig.routes, found.routes, identities);
      reportConfig = { ...reportConfig, routes };
      const sources = Object.entries(found.sources).map(([name, n]) => `${name} ${n}`);
      if (sources.length) logger.info(`Discovered routes from ${sources.join(', ')}.`);
    }

    if (reportConfig.crawl.enabled) {
      const routes = await crawlRoutes(
        http,
        runtimeBaseUrl,
        reportConfig,
        reportConfig.crawl.maxPages,
        logger,
      );
      reportConfig = { ...reportConfig, routes };
    }
    reportConfig = {
      ...reportConfig,
      routes: applyPolicies(reportConfig.routes, reportConfig.policies),
    };

    if (reportConfig.changedSince) {
      const { root, files } = changedFiles(reportConfig.changedSince, process.cwd());
      const total = reportConfig.routes.length;
      const { routes, full, reason } = affectedRoutes(reportConfig.routes, files, root);
      const since = reportConfig.changedSince;
      reportConfig = {
        ...reportConfig,
        routes,
        ...(full ? {} : { partial: { since, scanned: routes.length, total } }),
      };
      logger.info(
        full
          ? `Scanning every route: ${reason}.`
          : `Scanning ${routes.length} of ${total} routes changed since ${since} (${reason}).`,
      );
    }

    logger.info(
      `Scanning ${reportConfig.target}: ${reportConfig.routes.length} route(s), ` +
        `${checks.length} check(s) (concurrency ${reportConfig.concurrency})…`,
    );

    // Results stay in check order no matter which check finishes first.
    const observed = new Map<string, Promise<HttpResponse>>();
    const observe = (route: ResolvedRoute): Promise<HttpResponse> => {
      const auth = defaultAuthForRoute(reportConfig, route);
      const authKey = auth.identity ?? (auth.includeAuth ? '__auth__' : '__anon__');
      const key = `${route.method} ${route.path} ${authKey}`;
      let pending = observed.get(key);
      if (!pending) {
        pending = http.request({
          method: route.method,
          path: route.path,
          ...auth,
          ...(isStaticAssetPath(route.path) ? { maxBody: ASSET_BODY_LIMIT } : {}),
        });
        observed.set(key, pending);
      }
      return pending;
    };

    const perCheck: Finding[][] = new Array(checks.length).fill(null).map(() => []);
    const failures = new Set<string>();
    const indexed = checks.map((check, index) => ({ check, index }));
    const runCheck = async ({ check, index }: { check: Check; index: number }) => {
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
    };
    await runWithConcurrency(
      indexed.filter(({ check }) => !check.serial),
      reportConfig.concurrency,
      runCheck,
    );
    for (const item of indexed.filter(({ check }) => check.serial)) await runCheck(item);
    const fingerprints = new Set<string>();
    const allFindings = perCheck.flat().filter((f) => {
      if (fingerprints.has(f.fingerprint)) return false;
      fingerprints.add(f.fingerprint);
      return true;
    });

    const homePage = async (): Promise<HttpResponse | undefined> => {
      const root = reportConfig.routes.find((r) => r.path === '/' && r.method === 'GET');
      return root && observe(root).catch(() => undefined);
    };
    const framework =
      frameworkOf(config.app) ??
      frameworkFromHeader((await homePage())?.headers['x-powered-by']) ??
      (config.app || !isLoopback(runtimeBaseUrl.hostname)
        ? undefined
        : frameworkOfProject(process.cwd()));

    const hinted = allFindings.map((f) => {
      const hint = hintFor(f.checkId, framework);
      return hint ? { ...f, remediation: `${f.remediation} ${hint}` } : f;
    });
    const overridden = applyOverrides(hinted, reportConfig);
    const filtered = applyIgnores(overridden, reportConfig.ignore, new Date(), logger);
    const failedChecks = checks.map((c) => c.id).filter((id) => failures.has(id));
    return new ScanReport(filtered, reportConfig, checks, { baseline, failedChecks });
  } finally {
    await started?.close();
  }
}

export class Scanner {
  constructor(
    private readonly config: ScanInput,
    private readonly options: ScanOptions = {},
  ) {}

  run(): Promise<ScanReport> {
    return scan(this.config, this.options);
  }
}

const harOf = (config: ResolvedConfig) => (config.discover ? config.discover.har : undefined);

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

const OVERWRITES = new Set(['PUT', 'PATCH', 'DELETE']);

function mergeDiscovered(
  routes: ResolvedRoute[],
  found: RouteSpec[],
  identities: Record<string, AuthConfig>,
): ResolvedRoute[] {
  const key = (r: { method?: string; path: string; operation?: string }) =>
    `${(r.method ?? 'GET').toUpperCase()} ${r.path} ${r.operation ?? ''}`;
  const known = new Set(routes.map(key));
  const added = normalizeRoutes(
    found.filter((r) => !known.has(key(r)) && !LOGOUT_PATH.test(r.path)),
    identities,
  )
    .filter((r) => !known.has(key(r)))
    .map((r) => ({
      ...r,
      source: 'discovered' as const,
      // A spec marking DELETE as authenticated isn't permission to try it. A policy is.
      protected: r.protected && !OVERWRITES.has(r.method),
    }));
  return [...routes, ...added];
}

async function resolveAuthProvider(
  provider: AuthProvider | undefined,
  baseUrl: string,
  label: string,
  http: HttpClient,
): Promise<AuthConfig | undefined> {
  if (provider === undefined) return undefined;
  let resolved: AuthConfig;
  if (typeof provider === 'function') resolved = await provider(baseUrl);
  else if (isRecipe(provider)) {
    if ('bearer' in provider) return { headers: { authorization: `Bearer ${provider.bearer}` } };
    if ('storageState' in provider) {
      try {
        return readStorageState(provider.storageState, new URL(baseUrl));
      } catch (error) {
        throw new Error(`${label}: ${describeError(error)}`, { cause: error });
      }
    }
    try {
      resolved = (await login(http, provider.login)).auth;
    } catch (error) {
      throw new Error(`${label}: ${describeError(error)}`, { cause: error });
    }
  } else resolved = provider;
  validateAuthConfig(resolved, label);
  return resolved;
}

async function resolveIdentityProviders(
  providers: Record<string, AuthProvider> | undefined,
  baseUrl: string,
  http: HttpClient,
): Promise<Record<string, AuthConfig>> {
  const out: Record<string, AuthConfig> = {};
  if (!providers) return out;
  for (const [name, provider] of Object.entries(providers)) {
    out[name] = (await resolveAuthProvider(provider, baseUrl, `identities.${name}`, http))!;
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
      const { key, proof, ...rest } = input;
      const rawTarget = rest.target || config.target;
      const target = rewriteTarget ? rewriteTarget(rawTarget) : rawTarget;
      let evidence: Evidence | undefined = rest.evidence && withProof(rest.evidence, proof);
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
        ...(evidence ? { reproduce: toCurl(evidence) } : {}),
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
