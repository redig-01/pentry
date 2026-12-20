import { defaultAuthForRoute, isHtml, isStaticAssetPath } from '../checks/shared.js';
import type { HttpClient, ResolvedConfig, ResolvedRoute } from '../types.js';

const LOGOUT_PATH = /\/(?:logout|signout|sign-out|log-out)(?:\/|$)/i;
const ANCHOR_HREF = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
const FORM_BLOCK = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
const FIELD_NAME =
  /<(?:input|select|textarea)\b[^>]*\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;

const attr = (attrs: string, name: string): string | undefined => {
  const match = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(
    attrs,
  );
  return match?.[1] ?? match?.[2] ?? match?.[3];
};

function mergeRoute(
  map: Map<string, ResolvedRoute>,
  route: ResolvedRoute,
  explicit: boolean,
): void {
  const key = `${route.method} ${route.path}`;
  const existing = map.get(key);
  if (!existing) {
    map.set(key, {
      ...route,
      params: [...route.params],
      allow: [...route.allow],
      deny: [...route.deny],
    });
    return;
  }
  if (!explicit && route.params.length > 0) {
    const merged = new Set([...existing.params, ...route.params]);
    existing.params = [...merged];
  }
}

export async function crawlRoutes(
  http: HttpClient,
  baseUrl: URL,
  config: ResolvedConfig,
  maxPages: number,
): Promise<ResolvedRoute[]> {
  const routesByKey = new Map<string, ResolvedRoute>();
  for (const route of config.routes) {
    mergeRoute(routesByKey, route, true);
  }

  const queue: ResolvedRoute[] = config.routes.filter(
    (r) => r.method === 'GET' && !isStaticAssetPath(r.path) && !LOGOUT_PATH.test(r.path),
  );
  const visited = new Set<string>();

  while (queue.length > 0 && visited.size < maxPages) {
    const current = queue.shift()!;
    const visitKey = current.path;
    if (visited.has(visitKey)) continue;
    visited.add(visitKey);

    let res;
    try {
      res = await http.request({
        method: 'GET',
        path: current.path,
        ...defaultAuthForRoute(config, current),
      });
    } catch {
      continue;
    }
    if (res.status < 200 || res.status >= 300 || !isHtml(res)) continue;

    const currentUrl = new URL(res.evidence.request.url);

    for (const match of res.body.matchAll(ANCHOR_HREF)) {
      const raw = (match[1] ?? match[2] ?? match[3] ?? '').trim();
      if (!raw || raw.startsWith('#') || /^(?:mailto|javascript|tel|data):/i.test(raw)) continue;

      let target: URL;
      try {
        target = new URL(raw, currentUrl);
      } catch {
        continue;
      }
      if (target.origin !== baseUrl.origin) continue;
      if (!/^https?:$/.test(target.protocol)) continue;
      if (isStaticAssetPath(target.pathname) || LOGOUT_PATH.test(target.pathname)) continue;

      const params = [...new Set(target.searchParams.keys())];
      const discovered: ResolvedRoute = {
        path: target.pathname,
        method: 'GET',
        protected: false,
        params,
        allow: [],
        deny: [],
      };
      mergeRoute(routesByKey, discovered, false);
      if (!visited.has(target.pathname) && visited.size + queue.length < maxPages) {
        queue.push(discovered);
      }
    }

    for (const [, attrs = '', inner = ''] of res.body.matchAll(FORM_BLOCK)) {
      const rawAction = (attr(attrs, 'action') ?? '').trim();
      const methodRaw = (attr(attrs, 'method') ?? 'GET').toUpperCase();
      const method = methodRaw === 'POST' ? 'POST' : 'GET';

      let target: URL;
      try {
        target = rawAction ? new URL(rawAction, currentUrl) : currentUrl;
      } catch {
        continue;
      }
      if (target.origin !== baseUrl.origin) continue;
      if (LOGOUT_PATH.test(target.pathname)) continue;

      const params = new Set<string>(target.searchParams.keys());
      for (const f of inner.matchAll(FIELD_NAME)) {
        const name = (f[1] ?? f[2] ?? f[3] ?? '').trim();
        if (name) params.add(name);
      }

      mergeRoute(
        routesByKey,
        {
          path: target.pathname,
          method,
          protected: false,
          params: [...params],
          allow: [],
          deny: [],
        },
        false,
      );
    }
  }

  return [...routesByKey.values()];
}
