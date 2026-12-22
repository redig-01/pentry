import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { DiscoverConfig, HttpClient, Logger, RouteSpec } from '../types.js';
import { discoverRoutes } from './index.js';
import { discoverFastifyRoutes, isFastifyApp } from './fastify.js';
import { discoverNextRoutes, isNextProject } from './nextjs.js';
import { discoverOpenApiRoutes } from './openapi.js';
import {
  graphqlRoutes,
  INTROSPECTION_QUERY,
  parseIntrospection,
  parseSdl,
  type GraphqlSchema,
} from './graphql.js';

const OPENAPI_PATHS = [
  '/openapi.json',
  '/swagger.json',
  '/v3/api-docs',
  '/api-docs',
  '/api-docs.json',
  '/api/openapi.json',
  '/api/swagger.json',
  '/swagger/v1/swagger.json',
  '/docs/openapi.json',
];
const SWAGGER_UI_PATHS = ['/api-docs', '/docs', '/api/docs', '/swagger'];
const GRAPHQL_PATHS = ['/graphql', '/api/graphql'];
const MAX_SITEMAP_PATHS = 50;

export interface DiscoveryInput {
  http: HttpClient;
  baseUrl: URL;
  discover: DiscoverConfig;
  app?: unknown;
  recorded?: RouteSpec[];
  cwd?: string;
  log: Logger;
}

export interface Discovered {
  routes: RouteSpec[];
  sources: Record<string, number>;
}

type Json = Record<string, unknown>;

const isObject = (value: unknown): value is Json =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return undefined;
  }
}

const isOpenApi = (doc: unknown): doc is Json =>
  isObject(doc) && isObject(doc.paths) && ('openapi' in doc || 'swagger' in doc);

export async function discover(input: DiscoveryInput): Promise<Discovered> {
  const { discover: options, log } = input;
  const cwd = input.cwd ?? process.cwd();
  const sources: Record<string, number> = {};
  const routes: RouteSpec[] = [];
  const add = (source: string, found: RouteSpec[]) => {
    if (!found.length) return;
    sources[source] = (sources[source] ?? 0) + found.length;
    routes.push(...found);
  };
  // A source you named has to work. One Pentry only guessed at can fail quietly.
  const attempt = async (
    source: string,
    run: () => RouteSpec[] | Promise<RouteSpec[]>,
    named = false,
  ) => {
    try {
      add(source, await run());
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (named) throw new Error(`discover.${source}: ${message}`, { cause: error });
      log.debug(`discovery (${source}) skipped: ${message}`);
    }
  };

  if (input.recorded) add('recording', input.recorded);

  if (input.app !== undefined) {
    const app = input.app;
    if (isFastifyApp(app)) {
      await attempt('fastify', async () => {
        await (app as unknown as { ready: () => Promise<unknown> }).ready();
        return discoverFastifyRoutes(app);
      });
    } else {
      await attempt('app', () =>
        discoverRoutes(app).map((r) => ({ ...r, path: fillParams(r.path) })),
      );
    }
  }

  const next = options.nextjs;
  if (next !== false && (next !== undefined || isNextProject(cwd))) {
    const dir = typeof next === 'string' ? resolve(cwd, next) : cwd;
    await attempt(
      'nextjs',
      () => {
        const found = discoverNextRoutes(dir);
        if (next !== undefined && !found.length) throw new Error(`no routes found in ${dir}`);
        return found;
      },
      next !== undefined,
    );
  }

  await attempt('openapi', () => openApiRoutes(input, cwd), options.openapi !== undefined);
  await attempt('graphql', () => graphqlFromConfig(input, cwd), options.graphql !== undefined);
  if (options.sitemap !== false) await attempt('sitemap', () => sitemapRoutes(input));

  return { routes, sources };
}

// `/users/:id(\\d+)`, `{/:optional}` and `*splat` in Express route syntax.
export function fillParams(path: string): string {
  const filled = path
    .replace(/\{[^{}]*\}/g, '')
    .replace(/:\w+(?:\([^()]*\))?[?+*]?/g, '1')
    .replace(/\*\w*/g, 'a')
    .replace(/[()?]/g, '')
    .replace(/\/{2,}/g, '/');
  return filled || '/';
}

async function fetchJson(http: HttpClient, path: string): Promise<unknown> {
  const res = await http.request({ method: 'GET', path });
  if (res.status !== 200) return undefined;
  return parseJson(res.body);
}

function readLocal(cwd: string, file: string): string | undefined {
  const path = resolve(cwd, file);
  return existsSync(path) ? readFileSync(path, 'utf8') : undefined;
}

async function openApiRoutes(input: DiscoveryInput, cwd: string): Promise<RouteSpec[]> {
  const configured = input.discover.openapi;
  let doc: unknown;
  if (isObject(configured)) doc = configured;
  else if (typeof configured === 'string') {
    const local = /^https?:/i.test(configured) ? undefined : readLocal(cwd, configured);
    doc = local !== undefined ? parseJson(local) : await fetchJson(input.http, configured);
    if (!isOpenApi(doc)) throw new Error(`${configured} is not an OpenAPI JSON document`);
  } else {
    for (const path of OPENAPI_PATHS) {
      const candidate = await fetchJson(input.http, path).catch(() => undefined);
      if (isOpenApi(candidate)) {
        doc = candidate;
        break;
      }
    }
    doc ??= await swaggerUiDoc(input.http);
  }
  if (!isOpenApi(doc)) return [];
  const prefix = basePath(doc, input.baseUrl);
  return discoverOpenApiRoutes(doc).map((r) => ({
    ...r,
    path: `${prefix}${r.path}`.replace(/\/{2,}/g, '/') || '/',
  }));
}

// swagger-ui-express serves no JSON file. The document is inside its init script.
async function swaggerUiDoc(http: HttpClient): Promise<Json | undefined> {
  for (const path of SWAGGER_UI_PATHS) {
    const res = await http
      .request({ method: 'GET', path: `${path}/swagger-ui-init.js`, maxBody: 4 * 1024 * 1024 })
      .catch(() => undefined);
    const at = res?.status === 200 ? res.body.indexOf('"swaggerDoc":') : -1;
    if (at === -1) continue;
    const doc = parseJson(balancedObject(res!.body, res!.body.indexOf('{', at)));
    if (isOpenApi(doc)) return doc;
  }
  return undefined;
}

function balancedObject(text: string, start: number): string {
  let depth = 0;
  let quoted = false;
  for (let i = start; i < text.length; i++) {
    const char = text[i];
    if (quoted) {
      if (char === '\\') i++;
      else if (char === '"') quoted = false;
    } else if (char === '"') quoted = true;
    else if (char === '{') depth++;
    else if (char === '}' && --depth === 0) return text.slice(start, i + 1);
  }
  return '';
}

function basePath(doc: Json, baseUrl: URL): string {
  if (typeof doc.basePath === 'string') return doc.basePath.replace(/\/$/, '');
  const server = Array.isArray(doc.servers) ? doc.servers[0] : undefined;
  const url = isObject(server) && typeof server.url === 'string' ? server.url : '';
  if (!url || url.includes('{')) return '';
  try {
    return new URL(url, baseUrl).pathname.replace(/\/$/, '');
  } catch {
    return '';
  }
}

async function introspect(http: HttpClient, endpoint: string): Promise<GraphqlSchema | undefined> {
  const res = await http.request({
    method: 'POST',
    path: endpoint,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: INTROSPECTION_QUERY }),
  });
  if (res.status !== 200) return undefined;
  return parseIntrospection(parseJson(res.body));
}

async function graphqlFromConfig(input: DiscoveryInput, cwd: string): Promise<RouteSpec[]> {
  const configured = input.discover.graphql;
  const spec = typeof configured === 'string' ? classify(configured) : (configured ?? {});
  if (spec.schema) {
    const text = readLocal(cwd, spec.schema);
    if (text === undefined) throw new Error(`schema file ${spec.schema} not found`);
    const schema = /\.json$/i.test(spec.schema)
      ? parseIntrospection(parseJson(text))
      : parseSdl(text);
    if (!schema) throw new Error(`could not read a schema from ${spec.schema}`);
    return graphqlRoutes(schema, spec.endpoint ?? '/graphql');
  }
  const endpoints = spec.endpoint ? [spec.endpoint] : GRAPHQL_PATHS;
  for (const endpoint of endpoints) {
    const schema = await introspect(input.http, endpoint).catch(() => undefined);
    if (schema) return graphqlRoutes(schema, endpoint);
  }
  if (spec.endpoint) {
    throw new Error(
      `${spec.endpoint} didn't answer introspection. Pass a schema file with "schema".`,
    );
  }
  return [];
}

function classify(value: string): { endpoint?: string; schema?: string } {
  return /\.(?:graphql|gql|json)$/i.test(value) ? { schema: value } : { endpoint: value };
}

function sameOrigin(raw: string, base: URL): boolean {
  try {
    return new URL(raw, base).origin === base.origin;
  } catch {
    return false;
  }
}

async function sitemapRoutes(input: DiscoveryInput): Promise<RouteSpec[]> {
  const paths = new Set<string>();
  const keep = (raw: string) => {
    let url: URL;
    try {
      url = new URL(raw, input.baseUrl);
    } catch {
      return;
    }
    if (url.origin !== input.baseUrl.origin || paths.size >= MAX_SITEMAP_PATHS) return;
    paths.add(url.pathname);
  };

  const robots = await input.http.request({ method: 'GET', path: '/robots.txt' });
  const sitemaps: string[] = [];
  if (robots.status === 200 && !/<html/i.test(robots.body)) {
    for (const line of robots.body.split(/\r?\n/)) {
      const match = /^\s*(allow|disallow|sitemap)\s*:\s*(\S+)/i.exec(line);
      if (!match) continue;
      const [, field, value] = match;
      if (field!.toLowerCase() === 'sitemap') {
        if (sameOrigin(value!, input.baseUrl)) sitemaps.push(value!);
      } else if (value!.startsWith('/') && !/[*$]/.test(value!) && value !== '/') keep(value!);
    }
  }

  for (const location of sitemaps.length ? sitemaps.slice(0, 3) : ['/sitemap.xml']) {
    const res = await input.http.request({ method: 'GET', path: location }).catch(() => undefined);
    if (!res || res.status !== 200 || !/<urlset|<sitemapindex/i.test(res.body)) continue;
    for (const [, loc] of res.body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
      if (!/\.xml(?:$|\?)/i.test(loc!)) keep(loc!);
    }
  }
  return [...paths].map((path) => ({ path, method: 'GET' }));
}
