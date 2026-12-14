import type { IncomingMessage, ServerResponse } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { discoverOpenApiRoutes } from '../src/discovery/openapi.js';
import { silentLogger } from '../src/logger.js';
import { scan } from '../src/scanner.js';
import type { PentryConfig } from '../src/types.js';
import { startFixture, type Fixture } from './fixture-server.js';

let fixture: Fixture | undefined;

afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
});

const SAFE_HEADERS = {
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'geolocation=()',
  'cross-origin-opener-policy': 'same-origin',
  'cache-control': 'no-store',
};

type Routes = Record<string, (req: IncomingMessage, res: ServerResponse, url: URL) => void>;

async function serve(routes: Routes) {
  const hits: string[] = [];
  fixture = await startFixture((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    hits.push(`${req.method} ${url.pathname}`);
    const handler = routes[`${req.method} ${url.pathname}`] ?? routes[url.pathname];
    if (handler) return handler(req, res, url);
    res.writeHead(404, { ...SAFE_HEADERS, 'content-type': 'text/plain' });
    res.end('not found');
  });
  return hits;
}

const page = (
  res: ServerResponse,
  body = 'ok',
  headers: Record<string, string | string[]> = {},
) => {
  res.writeHead(200, { ...SAFE_HEADERS, 'content-type': 'text/html', ...headers });
  res.end(`<html><body>${body}</body></html>`);
};

const run = (config: Omit<PentryConfig, 'target'>) =>
  scan({ target: fixture!.url, ...config }, { logger: silentLogger });

const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => resolve(body));
  });

describe('passive checks cover every route', () => {
  it('finds a weak cookie set on a non-root route, once', async () => {
    await serve({
      '/': (_req, res) => page(res),
      '/login': (_req, res) => page(res, 'login', { 'set-cookie': 'sid=abc; Path=/' }),
      '/account': (_req, res) => page(res, 'account', { 'set-cookie': 'sid=abc; Path=/' }),
    });
    const report = await run({ routes: ['/login', '/account'], checks: ['cookies'] });
    expect(report.findings.map((f) => f.title)).toEqual([
      'Cookie missing HttpOnly flag (sid)',
      'Cookie missing SameSite attribute (sid)',
    ]);
    expect(new URL(report.findings[0]!.target).pathname).toBe('/login');
  });

  it('reports a header missing on several pages as one finding listing them', async () => {
    const bare = (_req: IncomingMessage, res: ServerResponse) => {
      res.writeHead(200, { ...SAFE_HEADERS, 'content-type': 'text/html', 'referrer-policy': '' });
      res.end('<html></html>');
    };
    await serve({ '/': (_req, res) => page(res), '/a': bare, '/b': bare });
    const report = await run({ routes: ['/a', '/b'], checks: ['security-headers'] });
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.title).toBe('Missing Referrer-Policy header');
    expect(new URL(report.findings[0]!.target).pathname).toBe('/a');
    expect(report.findings[0]!.description).toContain('Also affects: /b.');
  });

  it('does not require document headers on JSON or failed responses', async () => {
    await serve({
      '/': (_req, res) => page(res),
      '/api/data': (_req, res) => {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-content-type-options': 'nosniff',
          'cache-control': 'no-store',
        });
        res.end('{}');
      },
      '/gone': (_req, res) => {
        res.writeHead(404, { 'content-type': 'text/html' });
        res.end('<html>nope</html>');
      },
    });
    const report = await run({ routes: ['/api/data', '/gone'], checks: ['security-headers'] });
    expect(report.findings).toEqual([]);
  });

  it('still requires nosniff on JSON responses', async () => {
    await serve({
      '/': (_req, res) => page(res),
      '/api/data': (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
      },
    });
    const report = await run({ routes: ['/api/data'], checks: ['security-headers'] });
    expect(report.findings.map((f) => f.title)).toEqual([
      'Missing or invalid X-Content-Type-Options header',
    ]);
  });

  it('finds banners and third-party scripts on non-root routes', async () => {
    await serve({
      '/': (_req, res) => page(res),
      '/docs': (_req, res) =>
        page(res, '<script src="https://cdn.example.com/x.js"></script>', {
          server: 'nginx/1.18.0',
        }),
    });
    const report = await run({
      routes: ['/docs'],
      checks: ['info-disclosure', 'subresource-integrity'],
    });
    expect(report.findings.map((f) => f.checkId)).toEqual([
      'info-disclosure',
      'subresource-integrity',
    ]);
  });

  it('requests each route once no matter how many checks read it', async () => {
    const hits = await serve({ '/': (_req, res) => page(res), '/a': (_req, res) => page(res) });
    await run({
      routes: ['/a'],
      checks: [
        'security-headers',
        'cookies',
        'cache-control',
        'info-disclosure',
        'subresource-integrity',
      ],
    });
    expect(hits.sort()).toEqual(['GET /', 'GET /a']);
  });

  it('errors instead of reporting clean when the target is down', async () => {
    await serve({});
    const url = fixture!.url;
    await fixture!.close();
    fixture = undefined;
    const warnings: string[] = [];
    const report = await scan(
      { target: url, checks: ['security-headers'] },
      { logger: { ...silentLogger, warn: (m) => warnings.push(m) } },
    );
    expect(report.findings).toEqual([]);
    expect(warnings.join('\n')).toContain('check "security-headers" errored');
  });
});

describe('reflected-input parameters', () => {
  const reflect = (param: string) => (_req: IncomingMessage, res: ServerResponse, url: URL) =>
    page(res, `Hello ${url.searchParams.get(param) ?? ''}`);

  it('finds reflection through a common parameter name other than q', async () => {
    await serve({ '/': (_req, res) => page(res), '/greet': reflect('name') });
    const report = await run({ routes: ['/greet'], checks: ['reflected-input'] });
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('"name" parameter,');
  });

  it('finds reflection through a declared parameter', async () => {
    await serve({ '/': (_req, res) => page(res), '/lookup': reflect('partNumber') });
    const routes = discoverOpenApiRoutes({
      openapi: '3.0.0',
      paths: {
        '/lookup': { get: { parameters: [{ name: 'partNumber', in: 'query' }] } },
      },
    });
    const report = await run({ routes, checks: ['reflected-input'] });
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('"partNumber"');
  });

  it('keeps the old fingerprint when q is the reflected parameter', async () => {
    await serve({ '/': (_req, res) => page(res), '/search': reflect('q') });
    const report = await run({ routes: ['/search'], checks: ['reflected-input'] });
    expect(report.findings[0]!.fingerprint).toBe(
      `reflected-input:${fixture!.url}/search?q=pentryXSS9z3%3Csvg%2Fonload%3E%22:/search`,
    );
  });

  it('ignores encoded reflection and non-HTML responses', async () => {
    const encode = (s: string) => s.replace(/</g, '&lt;').replace(/>/g, '&gt;');
    await serve({
      '/': (_req, res) => page(res),
      '/safe': (_req, res, url) => page(res, encode(url.searchParams.get('name') ?? '')),
      '/api': (_req, res, url) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ name: url.searchParams.get('name') }));
      },
    });
    const report = await run({ routes: ['/safe', '/api'], checks: ['reflected-input'] });
    expect(report.findings).toEqual([]);
  });

  it('probes POST routes through a form body', async () => {
    await serve({
      '/': (_req, res) => page(res),
      'POST /comment': async (req, res) => {
        const form = new URLSearchParams(await readBody(req));
        page(res, `You said: ${form.get('comment') ?? ''}`);
      },
    });
    const report = await run({
      routes: [{ path: '/comment', method: 'POST' }],
      checks: ['reflected-input'],
    });
    expect(report.findings.map((f) => f.title)).toEqual([
      'Reflected input without output encoding: POST /comment',
    ]);
    expect(report.findings[0]!.evidence?.request.method).toBe('POST');
  });

  it('never sends probes to DELETE routes', async () => {
    const hits = await serve({ '/': (_req, res) => page(res) });
    await run({ routes: [{ path: '/items/1', method: 'DELETE' }], checks: ['reflected-input'] });
    expect(hits.filter((h) => h.includes('/items/1'))).toEqual([]);
  });
});

describe('non-GET routes', () => {
  it('tests CORS on a POST route with a preflight, not a POST', async () => {
    const hits = await serve({
      '/': (_req, res) => page(res),
      'OPTIONS /api/orders': (req, res) => {
        res.writeHead(204, {
          'access-control-allow-origin': String(req.headers.origin),
          'access-control-allow-credentials': 'true',
          'access-control-allow-methods': 'POST',
        });
        res.end();
      },
    });
    const report = await run({
      routes: [{ path: '/api/orders', method: 'POST' }],
      checks: ['cors'],
    });
    expect(report.findings.map((f) => f.title)).toEqual([
      'CORS reflects arbitrary origin with credentials',
    ]);
    expect(hits).not.toContain('POST /api/orders');
  });

  it('finds a stack trace returned for a malformed JSON body', async () => {
    await serve({
      '/': (_req, res) => page(res),
      'POST /api/orders': async (req, res) => {
        try {
          JSON.parse(await readBody(req));
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end('{}');
        } catch (error) {
          res.writeHead(400, { 'content-type': 'text/plain' });
          res.end(String((error as Error).stack));
        }
      },
    });
    const report = await run({
      routes: [{ path: '/api/orders', method: 'POST' }],
      checks: ['error-disclosure'],
    });
    expect(report.findings.map((f) => f.title)).toEqual([
      'Stack trace disclosed in error response (POST /api/orders)',
    ]);
  });

  it('reports one finding when a path is listed under two methods', async () => {
    await serve({
      '/': (_req, res) => page(res),
      '/api/x': (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
      },
    });
    const report = await run({
      routes: ['/api/x', { path: '/api/x', method: 'POST' }],
      checks: ['cache-control'],
    });
    expect(report.findings).toHaveLength(1);
  });
});

describe('discoverOpenApiRoutes parameters', () => {
  it('collects query, form and body field names, following local refs', () => {
    const routes = discoverOpenApiRoutes({
      openapi: '3.0.0',
      components: {
        parameters: { Page: { name: 'page', in: 'query' } },
        schemas: { Comment: { type: 'object', properties: { author: {}, text: {} } } },
      },
      paths: {
        '/posts/{id}/comments': {
          parameters: [{ name: 'id', in: 'path' }, { $ref: '#/components/parameters/Page' }],
          get: { parameters: [{ name: 'sort', in: 'query' }] },
          post: {
            requestBody: {
              content: {
                'application/json': { schema: { $ref: '#/components/schemas/Comment' } },
              },
            },
          },
        },
        '/health': { get: {} },
      },
    } as Parameters<typeof discoverOpenApiRoutes>[0]);

    expect(routes).toEqual([
      { path: '/posts/1/comments', method: 'GET', params: ['page', 'sort'] },
      { path: '/posts/1/comments', method: 'POST', params: ['page', 'author', 'text'] },
      { path: '/health', method: 'GET' },
    ]);
  });

  it('reads Swagger 2 formData and body parameters', () => {
    const routes = discoverOpenApiRoutes({
      swagger: '2.0',
      paths: {
        '/login': {
          post: {
            parameters: [
              { name: 'username', in: 'formData' },
              { name: 'body', in: 'body', schema: { properties: { token: {} } } },
            ],
          },
        },
      },
    });
    expect(routes).toEqual([{ path: '/login', method: 'POST', params: ['username', 'token'] }]);
  });
});
