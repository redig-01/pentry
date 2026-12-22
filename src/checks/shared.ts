import type { CheckContext, HttpResponse, ResolvedConfig, ResolvedRoute } from '../types.js';

export type BodyFormat = 'query' | 'json' | 'form';

export interface Observation {
  route: ResolvedRoute;
  res: HttpResponse;
}

export const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

export const isRoot = (route: ResolvedRoute): boolean =>
  route.path === '/' && route.method === 'GET';

export const isHtml = (res: HttpResponse): boolean =>
  (res.headers['content-type'] ?? '').includes('html');

export const isSuccess = (res: HttpResponse): boolean => res.status >= 200 && res.status < 300;

const STATIC_ASSET_EXT =
  /\.(?:css|js|mjs|cjs|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|pdf|zip|map)(?:$|\?)/i;

// Calling one would end the scan's own session.
export const LOGOUT_PATH = /\/(?:log|sign)[-_]?(?:out|off)(?:\/|$)/i;

// Bundles and source maps are far larger than a page.
export const ASSET_BODY_LIMIT = 4 * 1024 * 1024;

export const isStaticAssetPath = (path: string): boolean => STATIC_ASSET_EXT.test(path);

// Routes Pentry found itself are never sent payloads that would overwrite records.
export const isInjectableRoute = (route: ResolvedRoute): boolean =>
  route.method !== 'DELETE' &&
  route.method !== 'HEAD' &&
  route.method !== 'OPTIONS' &&
  !route.graphql &&
  !(route.source !== 'config' && (route.method === 'PUT' || route.method === 'PATCH')) &&
  !isStaticAssetPath(route.path);

export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  if (items.length === 0) return results;
  let next = 0;
  const workerCount = Math.min(Math.max(1, limit), items.length);
  const runners = Array.from({ length: workerCount }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index]!, index);
    }
  });
  await Promise.all(runners);
  return results;
}

const isReadOrListed = (r: ResolvedRoute): boolean =>
  r.source === 'config' || r.method === 'GET' || r.method === 'HEAD';

// Throws when nothing responds, so a dead target can't look clean.
// Skips DELETE routes so passive checks never mutate/delete state concurrently with access-control.
export async function observeRoutes(ctx: CheckContext): Promise<Observation[]> {
  const routes = ctx.routes
    .filter((r) => r.method !== 'DELETE' && !r.operation && isReadOrListed(r))
    .sort((a, b) => Number(isRoot(b)) - Number(isRoot(a)));
  const out: Observation[] = [];
  let lastError: unknown;
  for (const route of routes) {
    try {
      out.push({ route, res: await ctx.observe(route) });
    } catch (error) {
      lastError = error;
      ctx.log.debug(`${route.method} ${route.path} failed: ${String(error)}`);
    }
  }
  if (out.length === 0 && routes.length > 0) throw lastError;
  return out;
}

export function alsoAffects(others: Observation[]): string {
  if (others.length === 0) return '';
  const labels = others.map(({ route }) =>
    route.method === 'GET' ? route.path : `${route.method} ${route.path}`,
  );
  const shown = labels.slice(0, 5).join(', ');
  const rest = labels.length > 5 ? ` and ${labels.length - 5} more` : '';
  return ` Also affects: ${shown}${rest}.`;
}

export const routeLabel = (route: ResolvedRoute): string =>
  route.operation
    ? `${route.operation} (${route.path})`
    : route.method === 'GET'
      ? route.path
      : `${route.method} ${route.path}`;

export const routeKey = (route: ResolvedRoute): string =>
  `${route.method} ${route.path}${route.operation ? ` ${route.operation}` : ''}`;

export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

// GraphQL answers 200 even when it refuses, so look at the data instead.
export function graphqlData(route: ResolvedRoute, res: HttpResponse): unknown {
  if (!route.graphql || !isSuccess(res)) return undefined;
  const json = parseJson(res.body) as { data?: Record<string, unknown> | null } | undefined;
  return json?.data?.[route.graphql.field] ?? undefined;
}

// A null field with no errors is an empty answer, not a refusal.
export function refused(route: ResolvedRoute, res: HttpResponse): boolean {
  if (!isSuccess(res)) return true;
  if (!route.graphql) return false;
  const json = parseJson(res.body) as { errors?: unknown[] } | undefined;
  return (
    graphqlData(route, res) === undefined && Array.isArray(json?.errors) && json.errors.length > 0
  );
}

export function granted(route: ResolvedRoute, res: HttpResponse): boolean {
  if (!route.graphql) return isSuccess(res);
  const data = graphqlData(route, res);
  return data !== undefined && !(Array.isArray(data) && data.length === 0);
}

export const COMMON_PARAMS = [
  'q',
  'query',
  'search',
  's',
  'term',
  'keyword',
  'name',
  'id',
  'user',
  'username',
  'email',
  'message',
  'msg',
  'text',
  'title',
  'comment',
  'error',
  'redirect',
  'url',
  'next',
  'return',
  'page',
  'lang',
];

export function paramSets(route: ResolvedRoute, extra: string[] = COMMON_PARAMS): string[][] {
  const declared = route.params.length > 0 ? route.params : ['q'];
  const rest = extra.filter((p) => !declared.includes(p));
  return rest.length > 0 ? [declared, rest] : [declared];
}

export function defaultAuthForRoute(
  config: ResolvedConfig,
  route: ResolvedRoute,
): { includeAuth?: boolean; identity?: string } {
  if (route.allow.length > 0) {
    const named = route.allow.find((id) => id !== 'anonymous');
    return { identity: named ?? 'anonymous' };
  }
  if (config.auth) return { includeAuth: true };
  return {};
}

export function probeFormats(route: ResolvedRoute): BodyFormat[] {
  if (!BODY_METHODS.has(route.method)) return ['query'];
  if (route.contentType) return [route.contentType];
  return ['json', 'form'];
}

export const FALLBACK_SINGLE_PARAMS = ['id', 'search', 'name', 'query', 'url', 'next'];

export function sendParams(
  ctx: CheckContext,
  route: ResolvedRoute,
  entries: Array<[string, string]>,
  format: BodyFormat = BODY_METHODS.has(route.method) ? 'form' : 'query',
): Promise<HttpResponse> {
  const auth = defaultAuthForRoute(ctx.config, route);
  if (format === 'json') {
    return ctx.http.request({
      method: route.method,
      path: route.path,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(Object.fromEntries(entries)),
      ...auth,
    });
  }
  if (format === 'form') {
    return ctx.http.request({
      method: route.method,
      path: route.path,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(entries).toString(),
      ...auth,
    });
  }
  const url = new URL(ctx.http.resolve(route.path));
  for (const [name, value] of entries) url.searchParams.set(name, value);
  return ctx.http.request({ method: 'GET', path: url.toString(), ...auth });
}

export async function probeWithFallback<T>(
  ctx: CheckContext,
  route: ResolvedRoute,
  paramList: string[],
  format: BodyFormat,
  buildEntries: (params: string[]) => Array<[string, string]>,
  match: (res: HttpResponse, params: string[]) => T | undefined,
): Promise<{ res: HttpResponse; hit: T } | undefined> {
  const batchRes = await sendParams(ctx, route, buildEntries(paramList), format);
  const batchHit = match(batchRes, paramList);
  if (batchHit !== undefined) return { res: batchRes, hit: batchHit };

  if (paramList.length <= 1 || (batchRes.status !== 400 && batchRes.status !== 422)) {
    return undefined;
  }

  let singles: string[];
  if (route.params.length > 0 && paramList === route.params) {
    singles = route.params.slice(0, 10);
  } else if (format === 'query' || format === 'json') {
    singles = FALLBACK_SINGLE_PARAMS.filter((p) => paramList.includes(p));
  } else {
    return undefined;
  }

  for (const param of singles) {
    const res = await sendParams(ctx, route, buildEntries([param]), format);
    const hit = match(res, [param]);
    if (hit !== undefined) return { res, hit };
  }
  return undefined;
}

const UUID_SEGMENT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DIGIT_SEGMENT = /^\d+$/;

export function trailingIdPath(path: string, payload: string): string | undefined {
  const qIndex = path.indexOf('?');
  const pathname = qIndex === -1 ? path : path.slice(0, qIndex);
  const search = qIndex === -1 ? '' : path.slice(qIndex);
  const parts = pathname.split('/');
  const last = parts[parts.length - 1];
  if (!last || (!DIGIT_SEGMENT.test(last) && !UUID_SEGMENT.test(last))) return undefined;
  parts[parts.length - 1] = encodeURIComponent(payload);
  return `${parts.join('/')}${search}`;
}

export const scriptRoute = (path: string, allow: string[] = []): ResolvedRoute => ({
  path,
  method: 'GET',
  protected: false,
  params: [],
  allow,
  deny: [],
});

export interface Script {
  url: string;
  page: Observation;
  res?: HttpResponse;
}

const SCRIPT_SRC = /<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)/gi;

export async function collectScripts(ctx: CheckContext, pages: Observation[]): Promise<Script[]> {
  const seen = new Map<string, Script>();
  for (const page of pages) {
    if (!isHtml(page.res)) continue;
    for (const match of page.res.body.matchAll(SCRIPT_SRC)) {
      let url: URL;
      try {
        url = new URL(match[1]!, page.res.evidence.request.url);
      } catch {
        continue;
      }
      if (!/^https?:$/.test(url.protocol) || seen.has(url.href)) continue;
      seen.set(url.href, { url: url.href, page });
    }
  }
  const scripts = [...seen.values()].slice(0, 20);
  for (const script of scripts) {
    const url = new URL(script.url);
    if (url.origin !== ctx.baseUrl.origin) continue;
    try {
      const res = await ctx.observe(
        scriptRoute(url.pathname + url.search, script.page.route.allow),
      );
      if (isSuccess(res)) script.res = res;
    } catch (error) {
      ctx.log.debug(`${script.url} failed: ${String(error)}`);
    }
  }
  return scripts;
}
