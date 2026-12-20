import type { DiscoverOptions, RouteSpec } from '../types.js';

interface HonoRoute {
  method?: string;
  path?: string;
}

interface HonoApp {
  routes?: HonoRoute[];
}

export function discoverHonoRoutes(app: HonoApp, options: DiscoverOptions = {}): RouteSpec[] {
  const routes = app?.routes;
  if (!Array.isArray(routes)) {
    throw new Error('discoverHonoRoutes: could not find Hono `routes` array. Pass your Hono app.');
  }

  const out: RouteSpec[] = [];
  const seen = new Set<string>();
  for (const entry of routes) {
    if (!entry || typeof entry.method !== 'string' || typeof entry.path !== 'string') continue;
    const method = entry.method.toUpperCase();
    if (method === 'ALL' || entry.path.includes('*')) continue;

    const path = concretize(entry.path, options.pathParams);
    const key = `${method} ${path}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ path, method });
  }
  return out;
}

function concretize(path: string, pathParams?: Record<string, string>): string {
  const replaced = path.replace(
    /(^|\/):([^/]+)/g,
    (_, slash: string, name: string) => `${slash}${pathParams?.[name] ?? '1'}`,
  );
  return replaced.startsWith('/') ? replaced : `/${replaced}`;
}
