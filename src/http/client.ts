import type {
  AuthConfig,
  Evidence,
  HttpClient,
  HttpRequestOptions,
  HttpResponse,
  ResolvedConfig,
} from '../types.js';
import { FETCH_FORBIDDEN_METHODS, rawRequest } from './raw.js';

const bodies = new WeakMap<object, string>();

export const bodyOf = (evidence: Evidence): string | undefined => bodies.get(evidence.request);

const SENSITIVE_REQUEST_HEADERS = new Set([
  'authorization',
  'cookie',
  'proxy-authorization',
  'x-api-key',
]);

export class FetchHttpClient implements HttpClient {
  private readonly runtimeBaseUrl: URL;
  private readonly maxConcurrent: number;
  private active = 0;
  private readonly waiters: Array<() => void> = [];

  constructor(
    private readonly config: ResolvedConfig,
    runtimeBaseUrl?: URL,
  ) {
    this.runtimeBaseUrl = runtimeBaseUrl ?? config.baseUrl;
    this.maxConcurrent = Math.max(1, config.concurrency);
  }

  private acquire(): Promise<void> {
    if (this.active < this.maxConcurrent) {
      this.active++;
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      this.waiters.push(() => {
        this.active++;
        resolve();
      });
    });
  }

  private release(): void {
    this.active--;
    const next = this.waiters.shift();
    if (next) next();
  }

  resolve(path: string): string {
    if (/^https?:\/\//i.test(path)) return path;
    // `//name/x` is a path here. new URL(path, base) would read it as another host.
    if (path.startsWith('/')) return new URL(this.runtimeBaseUrl.origin + path).toString();
    return new URL(path, this.runtimeBaseUrl).toString();
  }

  get(
    path: string,
    options: Omit<HttpRequestOptions, 'path' | 'method'> = {},
  ): Promise<HttpResponse> {
    return this.request({ ...options, path, method: 'GET' });
  }

  async request(options: HttpRequestOptions): Promise<HttpResponse> {
    const method = (options.method ?? 'GET').toUpperCase();
    const url = this.resolve(options.path);

    const sameOrigin = new URL(url).origin === this.runtimeBaseUrl.origin;
    const auth = sameOrigin ? this.resolveAuth(options) : undefined;
    const authHeaders: Record<string, string> = {};
    const redactedKeys = new Set<string>();
    if (auth) {
      if (auth.headers) {
        for (const [k, v] of Object.entries(lowerKeys(auth.headers))) {
          authHeaders[k] = v;
          redactedKeys.add(k);
        }
      }
      if (auth.cookie !== undefined) {
        authHeaders['cookie'] = auth.cookie;
        redactedKeys.add('cookie');
      }
    }

    const explicitHeaders = lowerKeys(options.headers ?? {});
    const headers: Record<string, string> = {
      'user-agent': 'Pentry/security-scanner',
      ...authHeaders,
      ...explicitHeaders,
    };

    // fetch throws on TRACE/TRACK/CONNECT and silently drops a custom Host.
    const raw = FETCH_FORBIDDEN_METHODS.has(method) || 'host' in headers;
    await this.acquire();
    const limit = Math.max(this.config.maxBodyCapture, options.maxBody ?? 0);
    const send = () =>
      raw
        ? this.sendRaw(url, method, headers, options.body, limit)
        : this.sendFetch(url, method, headers, options.body, limit).catch((error: unknown) => {
            // fetch refuses a list of ports, like 6000 and 10080, that an app can still use.
            if ((error as { cause?: Error }).cause?.message !== 'bad port') throw error;
            return this.sendRaw(url, method, headers, options.body, limit);
          });
    let sent: SentResponse;
    try {
      sent = await send().catch((error: unknown) => {
        if ((method === 'GET' || method === 'HEAD') && isDropped(error)) return send();
        throw error;
      });
    } finally {
      this.release();
    }
    const { status, responseHeaders, setCookies, body } = sent;

    const evidenceHeaders: Record<string, string> = { ...headers };
    for (const key of Object.keys(evidenceHeaders)) {
      if (
        SENSITIVE_REQUEST_HEADERS.has(key) ||
        (redactedKeys.has(key) && !(key in explicitHeaders))
      ) {
        evidenceHeaders[key] = '[redacted]';
      }
    }

    const evidenceResponseHeaders: Record<string, string> = { ...responseHeaders };
    if (setCookies.length > 0) {
      evidenceResponseHeaders['set-cookie'] = setCookies.map(redactSetCookie).join(', ');
    } else if ('set-cookie' in evidenceResponseHeaders) {
      evidenceResponseHeaders['set-cookie'] = redactSetCookie(
        evidenceResponseHeaders['set-cookie']!,
      );
    }

    const evidence: Evidence = {
      request: {
        method,
        url,
        headers: evidenceHeaders,
        body: options.body,
      },
      response: {
        status,
        headers: evidenceResponseHeaders,
        bodySnippet: body ? body.slice(0, Math.min(body.length, 512)) : undefined,
      },
    };

    bodies.set(evidence.request, body);
    return { status, headers: responseHeaders, setCookies, body, evidence };
  }

  private resolveAuth(options: HttpRequestOptions): AuthConfig | undefined {
    if (options.auth) return options.auth;
    if (options.identity === 'anonymous') return undefined;
    if (options.identity !== undefined) {
      const auth = this.config.identities[options.identity];
      if (!auth) {
        throw new Error(`Unknown identity: "${options.identity}".`);
      }
      return auth;
    }
    if (options.includeAuth && this.config.auth) return this.config.auth;
    return undefined;
  }

  private async sendFetch(
    url: string,
    method: string,
    headers: Record<string, string>,
    body: string | undefined,
    limit: number,
  ): Promise<SentResponse> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeout);
    try {
      const response = await fetch(url, {
        method,
        headers,
        body,
        redirect: 'manual',
        signal: controller.signal,
      });
      return {
        status: response.status,
        responseHeaders: headersToObject(response.headers),
        setCookies: extractSetCookies(response.headers),
        body: await readBody(response, limit),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  private async sendRaw(
    url: string,
    method: string,
    headers: Record<string, string>,
    body: string | undefined,
    limit: number,
  ): Promise<SentResponse> {
    const res = await rawRequest(url, method, headers, body, this.config.timeout, limit);
    return {
      status: res.status,
      responseHeaders: res.headers,
      setCookies: res.setCookies,
      body: res.body,
    };
  }
}

interface SentResponse {
  status: number;
  responseHeaders: Record<string, string>;
  setCookies: string[];
  body: string;
}

// The connection broke mid-request. A refused connection or a timeout isn't retried.
function isDropped(error: unknown): boolean {
  const { message, code, cause } = error as {
    message?: string;
    code?: string;
    cause?: { code?: string };
  };
  if ([code, cause?.code].some((c) => c === 'ECONNRESET' || c === 'UND_ERR_SOCKET')) return true;
  return message === 'aborted' || message === 'socket hang up';
}

function lowerKeys(input: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(input)) out[key.toLowerCase()] = value;
  return out;
}

function headersToObject(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

// headers.get('set-cookie') joins multiple cookies with commas, which is ambiguous.
function extractSetCookies(headers: Headers): string[] {
  const anyHeaders = headers as Headers & { getSetCookie?: () => string[] };
  if (typeof anyHeaders.getSetCookie === 'function') {
    return anyHeaders.getSetCookie();
  }
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

// Keeps what arrived when a stream never ends or the server cuts it short.
async function readBody(response: Response, limit: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const decoder = new TextDecoder();
  let text = '';
  try {
    while (text.length < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
    }
    if (text.length >= limit) void reader.cancel().catch(() => undefined);
  } catch {
    // The headers and the partial body are still worth checking.
  }
  return (text + decoder.decode()).slice(0, limit);
}

function redactSetCookie(cookie: string): string {
  const semi = cookie.indexOf(';');
  const pair = semi === -1 ? cookie : cookie.slice(0, semi);
  const rest = semi === -1 ? '' : cookie.slice(semi);
  const eq = pair.indexOf('=');
  if (eq === -1) return cookie;
  return `${pair.slice(0, eq + 1)}[redacted]${rest}`;
}
