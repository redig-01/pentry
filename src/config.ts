import { resolveAppLogicalTarget } from './http/target.js';
import { SEVERITIES } from './types.js';
import type {
  AcceptRule,
  AuthConfig,
  AuthProvider,
  AuthRecipe,
  CrawlConfig,
  DiscoverConfig,
  IgnoreRule,
  LoginRecipe,
  PentryConfig,
  ResolvedConfig,
  Policy,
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
  const policies = normalizePolicies(config.policies, identities);
  const discover = normalizeDiscover(config.discover, config.routes);
  const zeroConfig = discover !== false && config.discover === undefined;
  const crawl = normalizeCrawl(config.crawl ?? (zeroConfig ? true : undefined));

  return {
    target,
    baseUrl,
    routes,
    checks: config.checks ?? [],
    exclude: config.exclude ?? [],
    ignore: normalizeIgnore(config.ignore),
    accept: normalizeAccept(config.accept),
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
    discover,
    policies,
    recipes: loginRecipes(config.identities),
    changedSince: config.changedSince,
  };
}

export const isRecipe = (provider: unknown): provider is AuthRecipe =>
  isPlainObject(provider) && ['login', 'bearer', 'storageState'].some((key) => key in provider);

function staticAuth(provider: AuthProvider): AuthConfig {
  if (typeof provider === 'function') return {};
  if (isRecipe(provider)) {
    return 'bearer' in provider ? { headers: { authorization: `Bearer ${provider.bearer}` } } : {};
  }
  return provider;
}

function resolveSyncAuth(provider: AuthProvider | undefined): AuthConfig | undefined {
  if (provider === undefined) return undefined;
  return staticAuth(provider);
}

function resolveSyncIdentities(
  raw: Record<string, AuthProvider> | undefined,
): Record<string, AuthConfig> {
  if (!raw) return {};
  const out: Record<string, AuthConfig> = {};
  for (const [name, provider] of Object.entries(raw)) out[name] = staticAuth(provider);
  return out;
}

function loginRecipes(raw: Record<string, AuthProvider> | undefined): Record<string, LoginRecipe> {
  const out: Record<string, LoginRecipe> = {};
  for (const [name, provider] of Object.entries(raw ?? {})) {
    if (isRecipe(provider) && 'login' in provider) out[name] = provider;
  }
  return out;
}

// Listing routes yourself turns discovery off unless you ask for both.
function normalizeDiscover(
  discover: PentryConfig['discover'],
  routes: PentryConfig['routes'],
): false | DiscoverConfig {
  if (discover === false) return false;
  if (discover === undefined) {
    const listed = (routes ?? []).some((r) => (typeof r === 'string' ? r : r.path) !== '/');
    return listed ? false : {};
  }
  return discover === true ? {} : discover;
}

function normalizePolicies(
  policies: Policy[] | undefined,
  identities: Record<string, AuthConfig>,
): Policy[] {
  if (policies === undefined) return [];
  if (!Array.isArray(policies)) throw new Error('policies must be a list.');
  return policies.map((policy, i) => {
    const label = `policies[${i}]`;
    if (!isPlainObject(policy) || typeof policy.match !== 'string' || !policy.match.trim()) {
      throw new Error(`${label} needs a "match" pattern.`);
    }
    if (!/^\/|^(?:query|mutation)\./.test(policy.match)) {
      throw new Error(`${label}.match must start with "/", "query." or "mutation.".`);
    }
    if (
      policy.methods !== undefined &&
      (!Array.isArray(policy.methods) || policy.methods.some((m) => typeof m !== 'string'))
    ) {
      throw new Error(`${label}.methods must be a list of HTTP methods.`);
    }
    const allow = normalizeIdentityList(policy.allow, 'allow', label, identities);
    const deny = normalizeIdentityList(policy.deny, 'deny', label, identities);
    if (!policy.protected && !allow.length && !deny.length) {
      throw new Error(`${label} needs "protected", "allow" or "deny".`);
    }
    return {
      match: policy.match,
      ...(policy.methods ? { methods: policy.methods.map((m) => m.toUpperCase()) } : {}),
      protected: policy.protected ?? false,
      allow,
      deny,
    };
  });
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
  if (isRecipe(provider)) return validateRecipe(provider, label);
  validateAuthConfig(provider, label);
}

function validateRecipe(recipe: AuthRecipe, label: string): void {
  if ('bearer' in recipe) {
    if (typeof recipe.bearer !== 'string' || !recipe.bearer.trim()) {
      throw new Error(`${label}.bearer must be a nonempty string.`);
    }
    return;
  }
  if ('storageState' in recipe) {
    if (typeof recipe.storageState !== 'string' || !recipe.storageState.trim()) {
      throw new Error(`${label}.storageState must be a file path.`);
    }
    return;
  }
  const { login } = recipe;
  if (!isPlainObject(login) || typeof login.path !== 'string' || !isPlainObject(login.body)) {
    throw new Error(`${label}.login needs a "path" and a "body" object.`);
  }
  if (
    login.contentType !== undefined &&
    login.contentType !== 'json' &&
    login.contentType !== 'form'
  ) {
    throw new Error(`${label}.login.contentType must be "json" or "form".`);
  }
  const { logout, changePassword, passwordReset } = recipe;
  if (logout !== undefined && typeof logout !== 'string' && !isPlainObject(logout)) {
    throw new Error(`${label}.logout must be a path or { path, method }.`);
  }
  if (
    changePassword !== undefined &&
    (!isPlainObject(changePassword) ||
      typeof changePassword.path !== 'string' ||
      !isPlainObject(changePassword.body) ||
      !isPlainObject(changePassword.revert))
  ) {
    throw new Error(`${label}.changePassword needs "path", "body" and "revert".`);
  }
  if (
    passwordReset !== undefined &&
    (!isPlainObject(passwordReset) || typeof passwordReset.path !== 'string')
  ) {
    throw new Error(`${label}.passwordReset needs a "path".`);
  }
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
  if (
    config.discover !== undefined &&
    typeof config.discover !== 'boolean' &&
    !isPlainObject(config.discover)
  ) {
    throw new Error('discover must be a boolean or an object.');
  }
  if (
    config.changedSince !== undefined &&
    (typeof config.changedSince !== 'string' || !config.changedSince.trim())
  ) {
    throw new Error('changedSince must be a git ref.');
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
    if (rule.expires !== undefined && !isCalendarDate(rule.expires)) {
      throw new Error('Invalid ignore expiry date. Use YYYY-MM-DD.');
    }
    return rule;
  });
}

const isCalendarDate = (value: unknown): value is string =>
  typeof value === 'string' &&
  /^\d{4}-\d{2}-\d{2}$/.test(value) &&
  Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString().slice(0, 10) === value;

function normalizeAccept(accept: AcceptRule[] = []): AcceptRule[] {
  if (!Array.isArray(accept)) throw new Error('accept must be a list.');
  return accept.map((rule, i) => {
    const label = `accept[${i}]`;
    if (!isPlainObject(rule)) throw new Error(`${label} must be an object.`);
    for (const key of ['fingerprint', 'check', 'path'] as const) {
      const value: unknown = rule[key];
      if (value !== undefined && (typeof value !== 'string' || !value.trim())) {
        throw new Error(`${label}.${key} must be a nonempty string.`);
      }
    }
    if (!rule.fingerprint && !rule.check) {
      throw new Error(`${label} needs a "fingerprint" or a "check".`);
    }
    if (rule.path && !rule.path.startsWith('/')) {
      throw new Error(`${label}.path must start with "/".`);
    }
    if (typeof rule.reason !== 'string' || !rule.reason.trim()) {
      throw new Error(`${label} needs a "reason".`);
    }
    if (!isCalendarDate(rule.until)) throw new Error(`${label} needs "until" as YYYY-MM-DD.`);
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

export function normalizeRoutes(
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
    const key = `${method} ${path}${spec.operation ? ` ${spec.operation}` : ''}`;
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
      ...(spec.operation !== undefined ? { operation: spec.operation } : {}),
      ...(spec.graphql !== undefined ? { graphql: spec.graphql } : {}),
      ...(spec.file !== undefined ? { file: spec.file } : {}),
      source: 'config',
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
