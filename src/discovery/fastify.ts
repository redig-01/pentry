import type { DiscoverOptions, RouteSpec } from '../types.js';

interface FastifyApp {
  printRoutes: (options?: Record<string, unknown>) => string;
}

const TREE = /^([\s│├└─]*)(.*)$/;
const METHODS = /\s+\(([A-Z, -]+)\)\s*$/;

export const isFastifyApp = (app: unknown): app is FastifyApp =>
  Boolean(app) &&
  typeof app === 'object' &&
  typeof (app as FastifyApp).printRoutes === 'function' &&
  typeof (app as { ready?: unknown }).ready === 'function';

// Fastify only lists routes as a printed tree, so read the tree back.
export function discoverFastifyRoutes(app: FastifyApp, options: DiscoverOptions = {}): RouteSpec[] {
  const tree = app.printRoutes({ commonPrefix: false });
  const stack: Array<{ depth: number; path: string }> = [];
  const out: RouteSpec[] = [];
  const seen = new Set<string>();

  for (const line of tree.split('\n')) {
    const [, lead = '', rest = ''] = TREE.exec(line) ?? [];
    if (!rest.trim()) continue;
    const depth = lead.length;
    const methodMatch = METHODS.exec(rest);
    const segment = (methodMatch ? rest.slice(0, methodMatch.index) : rest).trim();

    while (stack.length && stack[stack.length - 1]!.depth >= depth) stack.pop();
    const path = `${stack[stack.length - 1]?.path ?? ''}${segment}`.replace(/\/{2,}/g, '/');
    stack.push({ depth, path });

    if (!methodMatch || path.includes('*')) continue;
    const full = concretize(path.startsWith('/') ? path : `/${path}`, options.pathParams);
    for (const method of methodMatch[1]!.split(',').map((m) => m.trim())) {
      if (!method || method === '-' || method === 'HEAD') continue;
      const key = `${method} ${full}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ path: full, method });
    }
  }
  return out;
}

function concretize(path: string, pathParams?: Record<string, string>): string {
  return path.replace(
    /(^|\/):([^/]+)/g,
    (_, slash: string, name: string) => `${slash}${pathParams?.[name] ?? '1'}`,
  );
}
