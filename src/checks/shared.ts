import type { CheckContext, HttpResponse, ResolvedRoute } from '../types.js';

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

// Throws when nothing responds, so a dead target can't look clean.
export async function observeRoutes(ctx: CheckContext): Promise<Observation[]> {
  const routes = [...ctx.routes].sort((a, b) => Number(isRoot(b)) - Number(isRoot(a)));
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
