import type {
  AuthConfig,
  Evidence,
  HttpClient,
  HttpRequestOptions,
  HttpResponse,
  ResolvedConfig,
} from '../types.js';
import { FETCH_FORBIDDEN_METHODS, rawRequest } from './raw.js';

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

    const auth = this.resolveAuth(options);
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
    let sent: SentResponse;
    try {
      sent = raw
        ? await this.sendRaw(url, method, headers, options.body)
        : await this.sendFetch(url, method, headers, options.body);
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

    return { status, headers: responseHeaders, setCookies, body, evidence };
  }

  private resolveAuth(options: HttpRequestOptions): AuthConfig | undefined {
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
  ): Promise<SentResponse> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeout);
    let response: Response;
    try {
      response = await fetch(url, {
        method,
        headers,
        body,
        redirect: 'manual',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    const rawBody = await safeReadBody(response);
    return {
      status: response.status,
      responseHeaders: headersToObject(response.headers),
      setCookies: extractSetCookies(response.headers),
      body: rawBody.slice(0, this.config.maxBodyCapture),
    };
  }

  private async sendRaw(
    url: string,
    method: string,
    headers: Record<string, string>,
    body: string | undefined,
  ): Promise<SentResponse> {
    const res = await rawRequest(
      url,
      method,
      headers,
      body,
      this.config.timeout,
      this.config.maxBodyCapture,
    );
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

async function safeReadBody(response: Response): Promise<string> {
  try {
    return await response.text();
  } catch {
    return '';
  }
}

function redactSetCookie(cookie: string): string {
  const semi = cookie.indexOf(';');
  const pair = semi === -1 ? cookie : cookie.slice(0, semi);
  const rest = semi === -1 ? '' : cookie.slice(semi);
  const eq = pair.indexOf('=');
  if (eq === -1) return cookie;
  return `${pair.slice(0, eq + 1)}[redacted]${rest}`;
}
