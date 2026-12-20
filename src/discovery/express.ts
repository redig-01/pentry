import type { DiscoverOptions, RouteSpec } from '../types.js';

interface Layer {
  route?: { path?: string | string[]; methods?: Record<string, boolean> };
  name?: string;
  rawPath?: string;
  slash?: boolean;
  handle?: { stack?: Layer[] };
  regexp?: { source?: string; fast_slash?: boolean };
}

interface ExpressApp {
  _router?: { stack?: Layer[] };
  router?: { stack?: Layer[] };
  stack?: Layer[];
}

export function discoverExpressRoutes(app: ExpressApp, options: DiscoverOptions = {}): RouteSpec[] {
  const stack = app?._router?.stack ?? app?.router?.stack ?? app?.stack;
  if (!Array.isArray(stack)) {
    throw new Error(
      'discoverExpressRoutes: could not find the Express router stack. Pass your Express `app`.',
    );
  }
  const out: RouteSpec[] = [];
  walk(stack, '', out, options.pathParams);

  const seen = new Set<string>();
  return out.filter((r) => {
    const key = `${r.method} ${r.path}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function walk(
  stack: Layer[],
  prefix: string,
  out: RouteSpec[],
  pathParams?: Record<string, string>,
): void {
  for (const layer of stack) {
    if (layer.route) {
      const paths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path ?? ''];
      const methods = Object.keys(layer.route.methods ?? {}).filter((m) => m !== '_all');
      for (const p of paths) {
        const full = applyPathParams(normalize(prefix + p), pathParams);
        for (const method of methods.length ? methods : ['get']) {
          out.push({ path: full, method: method.toUpperCase() });
        }
      }
    } else if (layer.name === 'router' && layer.handle?.stack) {
      walk(layer.handle.stack, prefix + extractMount(layer), out, pathParams);
    }
  }
}

function applyPathParams(path: string, pathParams?: Record<string, string>): string {
  if (!pathParams) return path;
  return path.replace(/(^|\/):([^/]+)/g, (match, slash: string, name: string) =>
    name in pathParams ? `${slash}${pathParams[name]!}` : match,
  );
}

function extractMount(layer: Layer): string {
  // Express 5 stores the mount path directly on `rawPath` (no `regexp`).
  if (typeof layer.rawPath === 'string') {
    if (layer.slash || layer.rawPath === '/') return '';
    return layer.rawPath.startsWith('/') ? layer.rawPath : `/${layer.rawPath}`;
  }
  const re = layer.regexp;
  if (!re || re.fast_slash || !re.source) return '';
  // Express 4: "^\\/api\\/?(?=\\/|$)" -> "/api"
  const m = re.source.match(/^\^\\\/(.+?)\\\/\?\(\?=/);
  if (!m || !m[1]) return '';
  return `/${m[1].replace(/\\(.)/g, '$1')}`;
}

function normalize(path: string): string {
  const collapsed = path.replace(/\/{2,}/g, '/');
  return collapsed.startsWith('/') ? collapsed : `/${collapsed}`;
}
