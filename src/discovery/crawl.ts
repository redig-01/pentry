import {
  ASSET_BODY_LIMIT,
  defaultAuthForRoute,
  isHtml,
  isStaticAssetPath,
  isSuccess,
  LOGOUT_PATH,
  mapWithConcurrency,
} from '../checks/shared.js';
import { scriptEndpoints } from './scripts.js';
import type { HttpClient, Logger, ResolvedConfig, ResolvedRoute } from '../types.js';

const ANCHOR_HREF = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
const SCRIPT = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
const MAX_SCRIPTS = 20;
const MAX_ENDPOINTS = 100;
const FORM_BLOCK = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
const FIELD_NAME =
  /<(?:input|select|textarea)\b[^>]*\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;

const tryUrl = (raw: string, base: URL): URL | undefined => {
  try {
    return new URL(raw, base);
  } catch {
    return undefined;
  }
};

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
  mergeSlash = false,
): void {
  const keyFor = (path: string) => `${route.method} ${path} ${route.operation ?? ''}`;
  const key = keyFor(route.path);
  const twin = route.path.endsWith('/') ? route.path.slice(0, -1) : `${route.path}/`;
  const existing = map.get(key) ?? (mergeSlash ? map.get(keyFor(twin)) : undefined);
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
  log?: Logger,
): Promise<ResolvedRoute[]> {
  const routesByKey = new Map<string, ResolvedRoute>();
  for (const route of config.routes) {
    mergeRoute(routesByKey, route, true);
  }

  const queue: ResolvedRoute[] = config.routes.filter(
    (r) => r.method === 'GET' && !isStaticAssetPath(r.path) && !LOGOUT_PATH.test(r.path),
  );
  const visited = new Set<string>();
  const scripts = new Map<string, ResolvedRoute>();
  const inline: string[] = [];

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

    if (config.discover) {
      for (const [, attrs = '', code = ''] of res.body.matchAll(SCRIPT)) {
        const src = attr(attrs, 'src');
        if (!src) inline.push(code);
        else {
          const url = tryUrl(src, currentUrl);
          if (url?.origin === baseUrl.origin) scripts.set(url.pathname + url.search, current);
        }
      }
    }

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
      mergeRoute(routesByKey, discovered, false, Boolean(config.discover));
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

  for (const route of await endpointsFrom(http, config, scripts, inline, log)) {
    mergeRoute(routesByKey, route, false, true);
  }
  return [...routesByKey.values()];
}

// Single-page apps call their API from the bundle, so there are no links to follow.
async function endpointsFrom(
  http: HttpClient,
  config: ResolvedConfig,
  scripts: Map<string, ResolvedRoute>,
  inline: string[],
  log?: Logger,
): Promise<ResolvedRoute[]> {
  if (scripts.size > MAX_SCRIPTS) {
    log?.warn(
      `Read ${MAX_SCRIPTS} of ${scripts.size} scripts for API calls. List missing routes yourself.`,
    );
  }
  const sources = await mapWithConcurrency(
    [...scripts].slice(0, MAX_SCRIPTS),
    config.concurrency,
    async ([path, page]) => {
      const res = await http
        .request({
          method: 'GET',
          path,
          maxBody: ASSET_BODY_LIMIT,
          ...defaultAuthForRoute(config, page),
        })
        .catch(() => undefined);
      return res && isSuccess(res) && !isHtml(res) ? res.body : '';
    },
  );
  const all = scriptEndpoints([...inline, ...sources].join('\n'));
  if (all.length > MAX_ENDPOINTS) {
    log?.warn(
      `Using ${MAX_ENDPOINTS} of ${all.length} API calls found in scripts. List the rest yourself.`,
    );
  }
  const candidates = all.slice(0, MAX_ENDPOINTS);
  const checked = await mapWithConcurrency(candidates, config.concurrency, async (spec) => {
    const route: ResolvedRoute = {
      path: spec.path,
      method: 'GET',
      protected: false,
      params: spec.params ?? [],
      allow: [],
      deny: [],
    };
    const res = await http
      .request({ method: 'GET', path: route.path, ...defaultAuthForRoute(config, route) })
      .catch(() => undefined);
    // A page here is the app's fallback, not an endpoint.
    if (!res || res.status === 404 || res.status === 405 || isHtml(res)) return undefined;
    return route;
  });
  return checked.filter((route): route is ResolvedRoute => route !== undefined);
}
