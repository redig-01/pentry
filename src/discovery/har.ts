import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { isStaticAssetPath, LOGOUT_PATH } from '../checks/shared.js';
import type { AuthConfig, RouteSpec } from '../types.js';

type Pair = { name?: string; value?: string };

interface HarEntry {
  request?: {
    method?: string;
    url?: string;
    headers?: Pair[];
    cookies?: Pair[];
    postData?: { mimeType?: string; text?: string; params?: Pair[] };
  };
  response?: { status?: number };
}

export interface Recording {
  routes: RouteSpec[];
  auth?: AuthConfig;
  // The recorded token is past its `exp`.
  expired?: boolean;
  // Routes over the limit.
  dropped?: number;
}

const MAX_ROUTES = 1000;
const ID = /^(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{24})$/i;
const SENSITIVE = /pass|pwd|secret|token|card|cvv|ssn|otp|pin$/i;
const AUTH_HEADERS = ['authorization', 'x-api-key'];

export const isLoopback = (host: string): boolean =>
  host === 'localhost' || host.endsWith('.localhost') || host === '[::1]' || /^127\./.test(host);

const shapeOf = (method: string, path: string): string =>
  `${method} ${path
    .split('/')
    .map((part) => (ID.test(part) ? ':id' : part))
    .join('/')}`;

const defaultPort = (url: URL): string => url.port || (url.protocol === 'https:' ? '443' : '80');

// localhost and 127.0.0.1 on the same port are the same app.
export function sameApp(url: URL, base: URL): boolean {
  if (url.origin === base.origin) return true;
  return bothLoopback(url, base) && defaultPort(url) === defaultPort(base);
}

export const bothLoopback = (a: URL, b: URL): boolean =>
  isLoopback(a.hostname) && isLoopback(b.hostname);

export function isExpiredJwt(token: string, now = Date.now()): boolean {
  const payload = /^(?:Bearer\s+)?eyJ[\w-]+\.([\w-]+)\./i.exec(token)?.[1];
  if (!payload) return false;
  try {
    const { exp } = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      exp?: unknown;
    };
    return typeof exp === 'number' && exp * 1000 <= now;
  } catch {
    return false;
  }
}

interface AppRequest {
  url: URL;
  request: NonNullable<HarEntry['request']>;
  status?: number;
}

// Another local port only counts when nothing went to the target itself, which is the
// case when an in-process app or a dev proxy was recorded.
function requestsTo(entries: HarEntry[], base: URL): AppRequest[] {
  const local: AppRequest[] = [];
  for (const { request, response } of entries) {
    try {
      const url = new URL(request?.url ?? '');
      if (sameApp(url, base) || bothLoopback(url, base)) {
        local.push({ url, request: request!, status: response?.status });
      }
    } catch {
      continue;
    }
  }
  const exact = local.filter(({ url }) => sameApp(url, base));
  return exact.length ? exact : local;
}

// Cookies add up across requests, so one sent without the session can't replace it.
function sessionFrom(requests: AppRequest[]): { auth?: AuthConfig; expired: boolean } {
  const signedIn = requests
    .filter(({ status }) => status !== 401)
    .map(({ url, request }) => ({ origin: url.origin, auth: sessionOf(request) }))
    .filter(({ auth }) => auth !== undefined);
  const count = new Map<string, number>();
  for (const { origin } of signedIn) count.set(origin, (count.get(origin) ?? 0) + 1);
  const [main] = [...count].sort((a, b) => b[1] - a[1])[0] ?? [];

  const cookies = new Map<string, string>();
  let headers: Record<string, string> = {};
  for (const { origin, auth } of signedIn) {
    if (origin !== main) continue;
    headers = { ...headers, ...auth!.headers };
    for (const pair of auth!.cookie?.split(/;\s*/) ?? []) cookies.set(pair.split('=')[0]!, pair);
  }
  const expired = isExpiredJwt(headers.authorization ?? '');
  if (expired) delete headers.authorization;
  if (!cookies.size && !Object.keys(headers).length) return { expired };
  return {
    expired,
    auth: {
      ...(Object.keys(headers).length ? { headers } : {}),
      ...(cookies.size ? { cookie: [...cookies.values()].join('; ') } : {}),
    },
  };
}

function bodyFields(post: NonNullable<NonNullable<HarEntry['request']>['postData']>) {
  const mime = post.mimeType ?? '';
  if (/json/i.test(mime)) {
    try {
      const data = JSON.parse(post.text ?? '') as unknown;
      if (data && typeof data === 'object' && !Array.isArray(data)) {
        return { contentType: 'json' as const, fields: data as Record<string, unknown> };
      }
    } catch {
      return undefined;
    }
  }
  if (/x-www-form-urlencoded/i.test(mime)) {
    const pairs = post.params?.length
      ? post.params.map((p) => [p.name ?? '', p.value ?? ''])
      : [...new URLSearchParams(post.text ?? '')];
    return {
      contentType: 'form' as const,
      fields: Object.fromEntries(pairs) as Record<string, unknown>,
    };
  }
  return undefined;
}

export function readHar(har: unknown, base: URL): Recording {
  const entries = (har as { log?: { entries?: HarEntry[] } } | undefined)?.log?.entries;
  if (!Array.isArray(entries)) throw new Error('not a HAR file (no log.entries)');

  const routes = new Map<string, RouteSpec>();
  const requests = requestsTo(entries, base);
  let dropped = 0;
  for (const { url, request, status } of requests) {
    if (LOGOUT_PATH.test(url.pathname)) continue;

    const method = (request.method ?? 'GET').toUpperCase();
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) continue;
    if (isStaticAssetPath(url.pathname) || /^\/(?:_next|@vite|node_modules)\//.test(url.pathname)) {
      continue;
    }
    // A recorded 404 or 405 isn't a route.
    if (status === 404 || status === 405) continue;

    const key = shapeOf(method, url.pathname);
    const params = new Set(url.searchParams.keys());
    const sent = request.postData && bodyFields(request.postData);
    for (const name of Object.keys(sent?.fields ?? {})) params.add(name);

    const known = routes.get(key);
    if (known) {
      known.params = [...new Set([...(known.params ?? []), ...params])];
      continue;
    }
    if (routes.size >= MAX_ROUTES) {
      dropped++;
      continue;
    }
    const keepBody = sent?.contentType === 'json' && !hasSensitiveField(sent.fields);
    routes.set(key, {
      path: url.pathname,
      method,
      params: [...params],
      ...(sent ? { contentType: sent.contentType } : {}),
      ...(keepBody ? { body: sent.fields } : {}),
    });
  }
  const { auth, expired } = sessionFrom(requests);
  return {
    routes: [...routes.values()],
    ...(auth ? { auth } : {}),
    ...(expired ? { expired } : {}),
    ...(dropped ? { dropped } : {}),
  };
}

function hasSensitiveField(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  return Object.entries(value).some(([key, v]) => SENSITIVE.test(key) || hasSensitiveField(v));
}

function sessionOf(request: NonNullable<HarEntry['request']>): AuthConfig | undefined {
  const headers: Record<string, string> = {};
  let cookie = (request.cookies ?? []).map((c) => `${c.name}=${c.value}`).join('; ');
  for (const { name = '', value = '' } of request.headers ?? []) {
    const key = name.toLowerCase();
    if (AUTH_HEADERS.includes(key) && value) headers[key] = value;
    if (key === 'cookie' && value) cookie = value;
  }
  if (!cookie && !Object.keys(headers).length) return undefined;
  return {
    ...(Object.keys(headers).length ? { headers } : {}),
    ...(cookie ? { cookie } : {}),
  };
}

function harFiles(path: string): string[] {
  if (!existsSync(path)) throw new Error(`${path} not found`);
  if (!statSync(path).isDirectory()) return [path];
  const files = readdirSync(path)
    .filter((name) => name.endsWith('.har'))
    .sort()
    .map((name) => join(path, name));
  if (!files.length) throw new Error(`no .har files in ${path}`);
  return files;
}

export function loadRecordings(source: string | string[], base: URL, cwd: string): Recording {
  const entries: unknown[] = [];
  for (const file of [source].flat().flatMap((path) => harFiles(resolve(cwd, path)))) {
    let har: { log?: { entries?: unknown[] } };
    try {
      har = JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, '')) as typeof har;
    } catch (error) {
      throw new Error(`${file}: invalid JSON`, { cause: error });
    }
    if (!Array.isArray(har?.log?.entries)) {
      throw new Error(`${file}: not a HAR file (no log.entries)`);
    }
    for (const entry of har.log.entries) entries.push(entry);
  }
  const recording = readHar({ log: { entries } }, base);
  if (!recording.routes.length) throw new Error(`no requests to ${base.origin} in the recording`);
  return recording;
}
