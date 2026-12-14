import type { RouteSpec } from '../types.js';

interface OpenApiDoc {
  openapi?: string;
  swagger?: string;
  paths?: Record<string, Record<string, unknown> | undefined>;
}

const METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];

export function discoverOpenApiRoutes(spec: OpenApiDoc): RouteSpec[] {
  const paths = spec?.paths ?? {};
  const out: RouteSpec[] = [];

  for (const [rawPath, item] of Object.entries(paths)) {
    if (!item || typeof item !== 'object') continue;
    const path = concretize(rawPath);
    for (const method of METHODS) {
      if (method in item) out.push({ path, method: method.toUpperCase() });
    }
  }
  return out;
}

function concretize(path: string): string {
  const replaced = path
    .replace(/\{[^}]+\}/g, '1')
    // Only a leading colon marks a param, so /items:batchGet is kept as is.
    .replace(/(^|\/):[^/]+/g, (_, slash: string) => `${slash}1`);
  return replaced.startsWith('/') ? replaced : `/${replaced}`;
}
