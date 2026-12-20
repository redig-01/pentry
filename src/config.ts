import { resolveAppLogicalTarget } from './http/target.js';
import { SEVERITIES } from './types.js';
import type {
  AuthConfig,
  AuthProvider,
  CrawlConfig,
  IgnoreRule,
  PentryConfig,
  ResolvedConfig,
  ResolvedRoute,
  RouteSpec,
  Severity,
} from './types.js';

export const EPHEMERAL_APP_TARGET = 'http://app.localhost';

const DEFAULT_CRAWL_MAX_PAGES = 25;

export function defineConfig(config: PentryConfig): PentryConfig {
  return config;
}

const DEFAULTS = {
  failOn: 'medium' as Severity,
  allowExternal: false,
  timeout: 10_000,
  concurrency: 6,
  maxBodyCapture: 64 * 1024,
};

export class UnauthorizedTargetError extends Error {
  constructor(host: string) {
    super(
      `Refusing to scan non-local target "${host}". Pentry only scans loopback/private ` +
        `addresses by default. If you own this target and are authorized to test it, ` +
        `set { allowExternal: true } (or pass --allow-external).`,
    );
    this.name = 'UnauthorizedTargetError';
  }
}

export function resolveConfig(config: PentryConfig): ResolvedConfig {
  const hasTarget = config.target !== undefined;
  const hasApp = config.app !== undefined;
  if (hasTarget && hasApp) {
    throw new Error('Pentry: provide either `target` or `app`, not both.');
  }
  if (!hasTarget && !hasApp) {
    throw new Error(
      'Pentry: `target` or `app` is required (e.g. "http://localhost:3000" or an Express/Node/Fetch app).',
    );
  }

  let target: string;
  if (hasApp) {
    target = resolveAppLogicalTarget(config.app!);
  } else {
    if (typeof config.target !== 'string' || !config.target.trim()) {
      throw new Error(
        'Pentry: `target` or `app` is required (e.g. "http://localhost:3000" or an Express/Node/Fetch app).',
      );
    }
    target = config.target;
  }

  let baseUrl: URL;
  try {
    baseUrl = new URL(target);
  } catch {
    throw new Error(`Pentry: invalid target URL "${target}".`);
  }

  if (baseUrl.protocol !== 'http:' && baseUrl.protocol !== 'https:') {
    throw new Error(`Pentry: target must be http(s), got "${baseUrl.protocol}".`);
  }

  validatePolicy(config);
  const allowExternal = config.allowExternal ?? DEFAULTS.allowExternal;
  if (!allowExternal && !isLocalHost(baseUrl.hostname)) {
    throw new UnauthorizedTargetError(baseUrl.hostname);
  }

  const auth = resolveSyncAuth(config.auth);
  const identities = resolveSyncIdentities(config.identities);
  const routes = normalizeRoutes(config.routes, identities);
  const crawl = normalizeCrawl(config.crawl);

  return {
    target,
    baseUrl,
    routes,
    checks: config.checks ?? [],
    exclude: config.exclude ?? [],
    ignore: normalizeIgnore(config.ignore),
    overrides: config.overrides ?? {},
    baseline: config.baseline,
    failOn: config.failOn ?? DEFAULTS.failOn,
    allowExternal,
    timeout: positiveInt(config.timeout, DEFAULTS.timeout),
    concurrency: positiveInt(config.concurrency, DEFAULTS.concurrency),
    auth,
    identities,
    passiveOnly: config.passiveOnly ?? false,
    crawl,
    maxBodyCapture: config.maxBodyCapture ?? DEFAULTS.maxBodyCapture,
  };
}

function resolveSyncAuth(provider: AuthProvider | undefined): AuthConfig | undefined {
  if (provider === undefined) return undefined;
  return typeof provider === 'function' ? {} : provider;
}

function resolveSyncIdentities(
  raw: Record<string, AuthProvider> | undefined,
): Record<string, AuthConfig> {
  if (!raw) return {};
  const out: Record<string, AuthConfig> = {};
  for (const [name, provider] of Object.entries(raw)) {
    out[name] = typeof provider === 'function' ? {} : provider;
  }
  return out;
}

function normalizeCrawl(crawl: CrawlConfig | undefined): { enabled: boolean; maxPages: number } {
  if (crawl === undefined || crawl === false) {
    return { enabled: false, maxPages: DEFAULT_CRAWL_MAX_PAGES };
  }
  if (crawl === true) {
    return { enabled: true, maxPages: DEFAULT_CRAWL_MAX_PAGES };
  }
  return {
    enabled: true,
    maxPages: positiveInt(crawl.maxPages, DEFAULT_CRAWL_MAX_PAGES),
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function validateAuthConfig(auth: unknown, label: string): asserts auth is AuthConfig {
  if (!isPlainObject(auth)) {
    throw new Error(`${label} must be an object.`);
  }
  if (auth.cookie !== undefined && typeof auth.cookie !== 'string') {
    throw new Error(`${label}.cookie must be a string.`);
  }
  if (auth.headers !== undefined) {
    if (!isPlainObject(auth.headers)) {
      throw new Error(`${label}.headers must be an object mapping header names to strings.`);
    }
    for (const [k, v] of Object.entries(auth.headers)) {
      if (!k.trim() || typeof v !== 'string') {
        throw new Error(`${label}.headers values must be strings.`);
      }
    }
  }
}

function validateAuthProvider(provider: unknown, label: string): void {
  if (typeof provider === 'function') return;
  validateAuthConfig(provider, label);
}

function validatePolicy(config: PentryConfig): void {
  if (config.allowExternal !== undefined && typeof config.allowExternal !== 'boolean') {
    throw new Error('allowExternal must be a boolean.');
  }
  if (config.failOn !== undefined && !SEVERITIES.includes(config.failOn)) {
    throw new Error(`Invalid failOn severity. Choose ${SEVERITIES.join(', ')}.`);
  }
  if (
    config.baseline !== undefined &&
    (typeof config.baseline !== 'string' || !config.baseline.trim())
  ) {
    throw new Error('Expected a nonempty baseline path.');
  }
  for (const key of ['checks', 'exclude'] as const) {
    const ids = config[key];
    if (
      ids !== undefined &&
      (!Array.isArray(ids) || ids.some((id) => typeof id !== 'string' || !id.trim()))
    ) {
      throw new Error(`${key} must be a list of check IDs.`);
    }
  }
  if (
    config.overrides !== undefined &&
    (!config.overrides || typeof config.overrides !== 'object' || Array.isArray(config.overrides))
  ) {
    throw new Error('overrides must be an object keyed by check ID.');
  }
  for (const [id, override] of Object.entries(config.overrides ?? {})) {
    if (
      !override ||
      typeof override !== 'object' ||
      Array.isArray(override) ||
      (override.severity !== undefined && !SEVERITIES.includes(override.severity)) ||
      (override.enabled !== undefined && typeof override.enabled !== 'boolean')
    ) {
      throw new Error(`Invalid override for ${id}.`);
    }
  }
  if (config.auth !== undefined) {
    validateAuthProvider(config.auth, 'auth');
  }
  if (config.identities !== undefined) {
    if (!isPlainObject(config.identities)) {
      throw new Error('identities must be an object keyed by identity name.');
    }
    for (const [name, auth] of Object.entries(config.identities)) {
      if (!name.trim()) {
        throw new Error('Identity names must be non-empty strings.');
      }
      if (name === 'anonymous') {
        throw new Error('Identity name "anonymous" is reserved.');
      }
      validateAuthProvider(auth, `identities.${name}`);
    }
  }
  if (config.passiveOnly !== undefined && typeof config.passiveOnly !== 'boolean') {
    throw new Error('passiveOnly must be a boolean.');
  }
  if (config.crawl !== undefined && typeof config.crawl !== 'boolean') {
    if (!isPlainObject(config.crawl)) {
      throw new Error('crawl must be a boolean or an object with maxPages.');
    }
    if (
      config.crawl.maxPages !== undefined &&
      (typeof config.crawl.maxPages !== 'number' ||
        !Number.isSafeInteger(config.crawl.maxPages) ||
        config.crawl.maxPages <= 0)
    ) {
      throw new Error('crawl.maxPages must be a positive integer.');
    }
  }
}

// NaN here used to make the scanner run zero checks and report a clean scan.
function positiveInt(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.max(1, Math.floor(value));
}

function normalizeIgnore(ignore: Array<string | IgnoreRule> = []): IgnoreRule[] {
  if (!Array.isArray(ignore)) throw new Error('ignore must be a list.');
  return ignore.map((entry) => {
    const rule = typeof entry === 'string' ? { fingerprint: entry, check: entry } : entry;
    const keys = [rule?.fingerprint, rule?.check].filter((value) => value !== undefined);
    if (!keys.length || keys.some((value) => typeof value !== 'string' || !value.trim())) {
      throw new Error('Ignore rules need a fingerprint or check ID.');
    }
    if (rule.expires !== undefined) {
      const value = rule.expires;
      if (
        typeof value !== 'string' ||
        !/^\d{4}-\d{2}-\d{2}$/.test(value) ||
        !Number.isFinite(Date.parse(value)) ||
        new Date(value).toISOString().slice(0, 10) !== value
      ) {
        throw new Error('Invalid ignore expiry date. Use YYYY-MM-DD.');
      }
    }
    return rule;
  });
}

function normalizeIdentityList(
  value: unknown,
  field: 'allow' | 'deny',
  routeLabel: string,
  identities: Record<string, AuthConfig>,
): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    throw new Error(`${routeLabel}: "${field}" must be an array of identity names.`);
  }
  const out: string[] = [];
  for (const entry of value) {
    if (typeof entry !== 'string' || !entry.trim()) {
      throw new Error(`${routeLabel}: "${field}" entries must be non-empty strings.`);
    }
    if (entry !== 'anonymous' && !(entry in identities)) {
      throw new Error(`${routeLabel}: unknown identity "${entry}" in "${field}".`);
    }
    if (!out.includes(entry)) out.push(entry);
  }
  return out;
}

function normalizeRoutes(
  routes: Array<string | RouteSpec> = [],
  identities: Record<string, AuthConfig> = {},
): ResolvedRoute[] {
  const specs = routes.map((route) => (typeof route === 'string' ? { path: route } : route));
  const isRootGet = (r: RouteSpec) => r.path === '/' && (r.method ?? 'GET').toUpperCase() === 'GET';
  if (!specs.some(isRootGet)) specs.unshift({ path: '/' });

  const seen = new Set<string>();
  const out: ResolvedRoute[] = [];
  for (const spec of specs) {
    const method = (spec.method ?? 'GET').toUpperCase();
    const path = spec.path.startsWith('/') ? spec.path : `/${spec.path}`;
    const key = `${method} ${path}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const allow = normalizeIdentityList(spec.allow, 'allow', key, identities);
    const deny = normalizeIdentityList(spec.deny, 'deny', key, identities);
    for (const id of allow) {
      if (deny.includes(id)) {
        throw new Error(`${key}: identity "${id}" cannot appear in both "allow" and "deny".`);
      }
    }
    if (spec.protected && allow.includes('anonymous')) {
      throw new Error(`${key}: route cannot be both "protected: true" and allow "anonymous".`);
    }
    if (
      spec.contentType !== undefined &&
      spec.contentType !== 'json' &&
      spec.contentType !== 'form'
    ) {
      throw new Error(`${key}: contentType must be "json" or "form".`);
    }
    if (spec.body !== undefined && typeof spec.body !== 'string' && !isPlainObject(spec.body)) {
      throw new Error(`${key}: body must be a string or plain object.`);
    }

    out.push({
      path,
      method,
      protected: spec.protected ?? false,
      params: spec.params ?? [],
      allow,
      deny,
      ...(spec.contentType !== undefined ? { contentType: spec.contentType } : {}),
      ...(spec.body !== undefined ? { body: spec.body } : {}),
    });
  }
  return out;
}

export function isLocalHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (host.endsWith('.local') || host.endsWith('.test')) return true;
  if (host === '::1' || host === '0.0.0.0') return true;

  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 127) return true;
    if (a === 10) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 169 && b === 254) return true;
  }

  // IPv6 literals only, so hostnames like fdic.gov don't count as local.
  if (host.includes(':') && /^(f[cd][0-9a-f]{0,2}|fe[89ab][0-9a-f]?):/.test(host)) return true;

  return false;
}
