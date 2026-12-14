import type {
  Evidence,
  HttpClient,
  HttpRequestOptions,
  HttpResponse,
  ResolvedConfig,
} from '../types.js';
import { FETCH_FORBIDDEN_METHODS, rawRequest } from './raw.js';

export class FetchHttpClient implements HttpClient {
  constructor(private readonly config: ResolvedConfig) {}

  resolve(path: string): string {
    if (/^https?:\/\//i.test(path)) return path;
    return new URL(path, this.config.baseUrl).toString();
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

    const headers: Record<string, string> = {
      'user-agent': 'Pentry/security-scanner',
      ...lowerKeys(options.headers ?? {}),
    };

    if (options.includeAuth && this.config.auth) {
      if (this.config.auth.headers) Object.assign(headers, lowerKeys(this.config.auth.headers));
      if (this.config.auth.cookie) headers['cookie'] = this.config.auth.cookie;
    }

    // fetch throws on TRACE/TRACK/CONNECT.
    const { status, responseHeaders, setCookies, body } = FETCH_FORBIDDEN_METHODS.has(method)
      ? await this.sendRaw(url, method, headers, options.body)
      : await this.sendFetch(url, method, headers, options.body);

    const evidence: Evidence = {
      request: {
        method,
        url,
        headers,
        body: options.body,
      },
      response: {
        status,
        headers: responseHeaders,
        bodySnippet: body ? body.slice(0, Math.min(body.length, 512)) : undefined,
      },
    };

    return { status, headers: responseHeaders, setCookies, body, evidence };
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
