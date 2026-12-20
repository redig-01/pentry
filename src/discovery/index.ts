import type { DiscoverOptions, RouteSpec } from '../types.js';
import { discoverExpressRoutes } from './express.js';
import { discoverHonoRoutes } from './hono.js';
import { discoverOpenApiRoutes } from './openapi.js';

export { discoverExpressRoutes } from './express.js';
export { discoverHonoRoutes } from './hono.js';
export { discoverOpenApiRoutes } from './openapi.js';

function isHonoApp(obj: Record<string, unknown>): boolean {
  return (
    Array.isArray(obj.routes) &&
    obj.routes.every(
      (entry) =>
        Boolean(entry) &&
        typeof entry === 'object' &&
        typeof (entry as Record<string, unknown>).method === 'string' &&
        typeof (entry as Record<string, unknown>).path === 'string',
    )
  );
}

function isExpressApp(obj: Record<string, unknown>): boolean {
  const _router = obj._router as { stack?: unknown } | undefined;
  const router = obj.router as { stack?: unknown } | undefined;
  return Array.isArray(_router?.stack) || Array.isArray(router?.stack) || Array.isArray(obj.stack);
}

export function discoverRoutes(input: unknown, options?: DiscoverOptions): RouteSpec[] {
  if (input && (typeof input === 'object' || typeof input === 'function')) {
    const obj = input as Record<string, unknown>;
    if ('paths' in obj && ('openapi' in obj || 'swagger' in obj)) {
      return discoverOpenApiRoutes(obj, options);
    }
    if (isHonoApp(obj)) {
      return discoverHonoRoutes(
        obj as { routes: Array<{ method: string; path: string }> },
        options,
      );
    }
    if (isExpressApp(obj)) {
      return discoverExpressRoutes(obj, options);
    }
  }
  throw new Error(
    'discoverRoutes: unrecognized input. Pass an Express app, Hono app, or OpenAPI document, ' +
      'or call discoverExpressRoutes / discoverHonoRoutes / discoverOpenApiRoutes directly.',
  );
}
