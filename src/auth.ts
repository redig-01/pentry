import type { AuthConfig, HttpClient, HttpResponse, LoginRequest } from './types.js';

const TOKEN_KEYS = ['token', 'access_token', 'accessToken', 'jwt', 'id_token', 'idToken'];

export interface LoginResult {
  auth: AuthConfig;
  res: HttpResponse;
}

export function encodeBody(
  body: Record<string, unknown>,
  contentType: 'json' | 'form' = 'json',
): { headers: Record<string, string>; body: string } {
  if (contentType === 'form') {
    const entries = Object.entries(body).map(([k, v]) => [k, String(v)]);
    return {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(entries).toString(),
    };
  }
  return { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
}

export function cookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0]!.trim())
    .filter((pair) => pair.includes('=') && !/=\s*$/.test(pair))
    .join('; ');
}

function lookup(data: unknown, path: string): unknown {
  let node = data;
  for (const part of path.split('.')) {
    if (!node || typeof node !== 'object') return undefined;
    node = (node as Record<string, unknown>)[part];
  }
  return node;
}

function findToken(body: string, path?: string): string | undefined {
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    return undefined;
  }
  const candidates = path
    ? [path]
    : TOKEN_KEYS.flatMap((key) => [key, `data.${key}`, `result.${key}`]);
  for (const candidate of candidates) {
    const value = lookup(data, candidate);
    if (typeof value === 'string' && value.trim()) return value;
  }
  return undefined;
}

export async function login(
  http: HttpClient,
  request: LoginRequest,
  extraHeaders: Record<string, string> = {},
): Promise<LoginResult> {
  const encoded = encodeBody(request.body, request.contentType);
  const res = await http.request({
    method: (request.method ?? 'POST').toUpperCase(),
    path: request.path,
    headers: { ...encoded.headers, ...extraHeaders },
    body: encoded.body,
  });
  if (res.status >= 400) {
    throw new Error(`login at ${request.path} returned ${res.status}`);
  }
  const token = findToken(res.body, request.token);
  if (request.token && !token) {
    throw new Error(`login at ${request.path} had no "${request.token}" field`);
  }
  // Some apps return a CSRF token next to the session cookie, so keep both.
  const cookie = cookieHeader(res.setCookies);
  const auth: AuthConfig = {};
  if (token) auth.headers = { authorization: `Bearer ${token}` };
  if (cookie) auth.cookie = cookie;
  if (!token && !cookie) {
    throw new Error(`login at ${request.path} set no cookie and returned no token`);
  }
  return { auth, res };
}
