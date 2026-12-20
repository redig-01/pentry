import type { DiscoverOptions, RouteSpec } from '../types.js';

type Json = Record<string, unknown>;

interface OpenApiDoc {
  openapi?: string;
  swagger?: string;
  security?: unknown[];
  paths?: Record<string, Record<string, unknown> | undefined>;
}

const METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];

export function discoverOpenApiRoutes(
  spec: OpenApiDoc,
  options: DiscoverOptions = {},
): RouteSpec[] {
  const paths = spec?.paths ?? {};
  const topSecurity = Array.isArray(spec?.security) ? spec.security : undefined;
  const out: RouteSpec[] = [];

  for (const [rawPath, item] of Object.entries(paths)) {
    if (!item || typeof item !== 'object') continue;
    const path = concretize(rawPath, options.pathParams);
    for (const method of METHODS) {
      if (!(method in item)) continue;
      const op = item[method];
      const route: RouteSpec = { path, method: method.toUpperCase() };
      const params = paramNames(spec, item, op);
      if (params.length > 0) route.params = params;
      if (isProtected(op, topSecurity)) route.protected = true;
      out.push(route);
    }
  }
  return out;
}

function isProtected(operation: unknown, topSecurity: unknown[] | undefined): boolean {
  const op = isObject(operation) ? operation : {};
  const security = Array.isArray(op.security) ? op.security : topSecurity;
  return Boolean(security && security.length > 0);
}

function paramNames(spec: OpenApiDoc, pathItem: Json, operation: unknown): string[] {
  const op = isObject(operation) ? operation : {};
  const names = new Set<string>();

  for (const raw of [...list(pathItem.parameters), ...list(op.parameters)]) {
    const param = resolve(spec, raw);
    if (!param || typeof param.name !== 'string') continue;
    if (param.in === 'query' || param.in === 'formData') names.add(param.name);
    if (param.in === 'body') addProperties(spec, param.schema, names);
  }

  const content = resolve(spec, op.requestBody)?.content;
  if (isObject(content)) {
    for (const media of Object.values(content)) {
      if (isObject(media)) addProperties(spec, media.schema, names);
    }
  }
  return [...names];
}

function addProperties(spec: OpenApiDoc, schema: unknown, names: Set<string>): void {
  const properties = resolve(spec, schema)?.properties;
  if (isObject(properties)) for (const name of Object.keys(properties)) names.add(name);
}

function resolve(spec: OpenApiDoc, value: unknown, depth = 0): Json | undefined {
  if (!isObject(value)) return undefined;
  const ref = value.$ref;
  if (typeof ref !== 'string') return value;
  if (!ref.startsWith('#/') || depth > 8) return undefined;

  let node: unknown = spec;
  for (const part of ref.slice(2).split('/')) {
    if (!isObject(node)) return undefined;
    node = node[part.replace(/~1/g, '/').replace(/~0/g, '~')];
  }
  return resolve(spec, node, depth + 1);
}

const isObject = (value: unknown): value is Json =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

function concretize(path: string, pathParams?: Record<string, string>): string {
  const replaced = path
    .replace(/\{([^}]+)\}/g, (_, name: string) => pathParams?.[name] ?? '1')
    // Only a leading colon marks a param, so /items:batchGet is kept as is.
    .replace(
      /(^|\/):([^/]+)/g,
      (_, slash: string, name: string) => `${slash}${pathParams?.[name] ?? '1'}`,
    );
  return replaced.startsWith('/') ? replaced : `/${replaced}`;
}
