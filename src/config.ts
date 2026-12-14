import type {
  IgnoreRule,
  PentryConfig,
  ResolvedConfig,
  ResolvedRoute,
  RouteSpec,
  Severity,
} from './types.js';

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
  if (!config.target) {
    throw new Error('Pentry: `target` is required (e.g. "http://localhost:3000").');
  }

  let baseUrl: URL;
  try {
    baseUrl = new URL(config.target);
  } catch {
    throw new Error(`Pentry: invalid target URL "${config.target}".`);
  }

  if (baseUrl.protocol !== 'http:' && baseUrl.protocol !== 'https:') {
    throw new Error(`Pentry: target must be http(s), got "${baseUrl.protocol}".`);
  }

  const allowExternal = config.allowExternal ?? DEFAULTS.allowExternal;
  if (!allowExternal && !isLocalHost(baseUrl.hostname)) {
    throw new UnauthorizedTargetError(baseUrl.hostname);
  }

  const routes = normalizeRoutes(config.routes);

  return {
    target: config.target,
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
    auth: config.auth,
    maxBodyCapture: config.maxBodyCapture ?? DEFAULTS.maxBodyCapture,
  };
}

// NaN here used to make the scanner run zero checks and report a clean scan.
function positiveInt(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.max(1, Math.floor(value));
}

function normalizeIgnore(ignore: Array<string | IgnoreRule> = []): IgnoreRule[] {
  return ignore.map((entry) =>
    typeof entry === 'string' ? { fingerprint: entry, check: entry } : entry,
  );
}

function normalizeRoutes(routes: Array<string | RouteSpec> = []): ResolvedRoute[] {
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
    out.push({ path, method, protected: spec.protected ?? false, params: spec.params ?? [] });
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
