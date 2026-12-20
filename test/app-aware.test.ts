import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { createBaseline } from '../src/baseline.js';
import { EPHEMERAL_APP_TARGET, resolveConfig } from '../src/config.js';
import {
  discoverHonoRoutes,
  discoverOpenApiRoutes,
  discoverRoutes,
} from '../src/discovery/index.js';
import { silentLogger } from '../src/logger.js';
import { scan } from '../src/scanner.js';
import type { PentryConfig } from '../src/types.js';
import { startFixture, type Fixture } from './fixture-server.js';

let fixture: Fixture | undefined;

afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
});

const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => resolve(body));
  });

const SAFE_HEADERS = {
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'geolocation=()',
  'cross-origin-opener-policy': 'same-origin',
  'cache-control': 'no-store',
};

const html = (
  res: ServerResponse,
  body: string,
  headers: Record<string, string | string[]> = {},
) => {
  res.writeHead(200, { ...SAFE_HEADERS, 'content-type': 'text/html', ...headers });
  res.end(`<html><body>${body}</body></html>`);
};

const json = (
  res: ServerResponse,
  status: number,
  data: unknown,
  headers: Record<string, string> = {},
) => {
  res.writeHead(status, { ...SAFE_HEADERS, 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(data));
};

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');

describe('authenticated scanning & credential redaction', () => {
  it('sends config.auth on passive and active checks and redacts evidence headers', async () => {
    const token = 'Bearer super-secret-token-123';
    const cookie = 'sid=super-secret-cookie';
    const seenAuth: string[] = [];

    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      seenAuth.push(
        `${req.method} ${url.pathname} ${req.headers.authorization ?? 'none'} ${req.headers.cookie ?? 'none'}`,
      );

      if (url.pathname === '/api/private') {
        if (req.headers.authorization !== token || req.headers.cookie !== cookie) {
          return json(res, 401, { error: 'unauthorized' });
        }
        const q = url.searchParams.get('q') ?? '';
        return html(res, `<div>${q}</div>`, { 'x-powered-by': 'Express' });
      }
      if (url.pathname === '/app.js') {
        if (req.headers.authorization !== token) return json(res, 401, { error: 'unauthorized' });
        res.writeHead(200, { 'content-type': 'text/javascript' });
        res.end('//# sourceMappingURL=app.js.map\nconsole.log(1);');
        return;
      }
      if (url.pathname === '/app.js.map') {
        if (req.headers.authorization !== token) return json(res, 401, { error: 'unauthorized' });
        return json(res, 200, { version: 3, sources: ['src/app.ts'], mappings: 'AAAA' });
      }
      return html(res, '<script src="/app.js"></script>');
    });

    const report = await scan(
      {
        target: fixture.url,
        routes: ['/api/private'],
        auth: { headers: { Authorization: token }, cookie },
        checks: ['reflected-input', 'info-disclosure', 'source-maps'],
      },
      { logger: silentLogger },
    );

    expect(report.findings.map((f) => f.checkId).sort()).toEqual([
      'info-disclosure',
      'reflected-input',
      'source-maps',
    ]);
    for (const finding of report.findings) {
      const headers = finding.evidence?.request.headers;
      expect(headers?.authorization).toBe('[redacted]');
      if (headers?.cookie) expect(headers.cookie).toBe('[redacted]');
    }
    expect(JSON.stringify(report.toJSON())).not.toContain('super-secret-token-123');
    expect(JSON.stringify(report.toJSON())).not.toContain('super-secret-cookie');
    expect(seenAuth.some((line) => line.includes('/api/private') && line.includes(token))).toBe(
      true,
    );
  });

  it('uses route.allow identity for cors, host-header, jsonp, and error-disclosure', async () => {
    const seen: Record<string, string | undefined> = {};
    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const auth = req.headers.authorization;
      if (url.pathname === '/api/user') {
        if (auth !== 'Bearer alice-tok') return json(res, 401, { error: 'nope' });
        if (req.headers.origin) {
          seen.cors = auth;
          return json(
            res,
            200,
            { ok: true },
            {
              'access-control-allow-origin': String(req.headers.origin),
              'access-control-allow-credentials': 'true',
            },
          );
        }
        if (req.headers['x-forwarded-host']) {
          seen.host = auth;
          return html(res, `<a href="https://${req.headers['x-forwarded-host']}/next">x</a>`);
        }
        if (url.searchParams.get('callback')) {
          seen.jsonp = auth;
          res.writeHead(200, { 'content-type': 'application/javascript' });
          res.end(`${url.searchParams.get('callback')}({"ok":true})`);
          return;
        }
        return json(res, 200, { ok: true });
      }
      if (url.pathname.startsWith('/api/user/')) {
        if (auth !== 'Bearer alice-tok') return json(res, 401, { error: 'nope' });
        seen.err = auth;
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.end('Error: boom\n    at handler (/app/server.js:12:3)');
        return;
      }
      return html(res, 'ok');
    });

    const report = await scan(
      {
        target: fixture.url,
        routes: [{ path: '/api/user', allow: ['alice'] }],
        identities: { alice: { headers: { Authorization: 'Bearer alice-tok' } } },
        checks: ['cors', 'host-header', 'jsonp', 'error-disclosure'],
      },
      { logger: silentLogger },
    );

    expect(seen).toEqual({
      cors: 'Bearer alice-tok',
      host: 'Bearer alice-tok',
      jsonp: 'Bearer alice-tok',
      err: 'Bearer alice-tok',
    });
    expect(report.findings.map((f) => f.checkId).sort()).toEqual([
      'cors',
      'error-disclosure',
      'host-header',
      'jsonp',
    ]);
    expect(JSON.stringify(report.toJSON())).not.toContain('alice-tok');
  });

  it('keeps OPTIONS preflight unauthenticated in cors check', async () => {
    let optionsAuth: string | undefined;
    fixture = await startFixture((req, res) => {
      if (req.method === 'OPTIONS') {
        optionsAuth = req.headers.authorization;
        res.writeHead(204, {
          'access-control-allow-origin': String(req.headers.origin ?? '*'),
          'access-control-allow-credentials': 'true',
          'access-control-allow-methods': 'POST',
        });
        res.end();
        return;
      }
      return json(res, 200, { ok: true });
    });

    const report = await scan(
      {
        target: fixture.url,
        routes: [{ path: '/api/mutate', method: 'POST' }],
        auth: { headers: { Authorization: 'Bearer tok' } },
        checks: ['cors'],
      },
      { logger: silentLogger },
    );
    expect(optionsAuth).toBeUndefined();
    expect(report.findings).toHaveLength(1);
  });
});

describe('multi-role RBAC/BOLA access-control', () => {
  it('flags unauthorized access, verifies allowed access, and checks DELETE denies before allows', async () => {
    const order: string[] = [];
    let deleted = false;

    fixture = await startFixture(async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const auth = req.headers.authorization;
      if (url.pathname === '/api/missing-route') return json(res, 404, { error: 'not found' });
      if (url.pathname === '/api/invoices/1') {
        if (!auth) return json(res, 401, { error: 'unauth' });
        if (auth === 'Bearer bob-tok') return json(res, 200, { id: 1, leaked: true });
        return json(res, 200, { id: 1 });
      }
      if (url.pathname === '/api/secret-admin') {
        if (auth === 'Bearer admin-tok') return json(res, 403, { error: 'misconfigured' });
        return json(res, 401, { error: 'unauth' });
      }
      if (url.pathname === '/api/items/42' && req.method === 'DELETE') {
        order.push(auth ?? 'anon');
        if (deleted) return json(res, 404, { error: 'gone' });
        if (auth === 'Bearer admin-tok') {
          deleted = true;
          return json(res, 200, { deleted: true });
        }
        return json(res, 403, { error: 'forbidden' });
      }
      if (url.pathname === '/api/orders' && req.method === 'POST') {
        const body = await readBody(req);
        if (auth === 'Bearer alice-tok' && body === '{"item":"book"}') {
          return json(res, 201, { created: true });
        }
        return json(res, 403, { error: 'forbidden' });
      }
      return html(res, 'ok');
    });

    const report = await scan(
      {
        target: fixture.url,
        identities: {
          alice: { headers: { Authorization: 'Bearer alice-tok' } },
          bob: { headers: { Authorization: 'Bearer bob-tok' } },
          admin: { headers: { Authorization: 'Bearer admin-tok' } },
        },
        routes: [
          { path: '/api/missing-route', protected: true },
          { path: '/api/invoices/1', allow: ['alice', 'admin'] },
          { path: '/api/secret-admin', allow: ['admin'] },
          { path: '/api/items/42', method: 'DELETE', allow: ['admin'] },
          {
            path: '/api/orders',
            method: 'POST',
            allow: ['alice'],
            deny: ['bob'],
            body: { item: 'book' },
          },
        ],
        checks: ['access-control'],
      },
      { logger: silentLogger },
    );

    expect(order).toEqual(['anon', 'Bearer alice-tok', 'Bearer bob-tok', 'Bearer admin-tok']);
    expect(report.findings.map((f) => ({ severity: f.severity, title: f.title }))).toEqual([
      { severity: 'high', title: 'Broken authorization: "bob" can access /api/invoices/1' },
      {
        severity: 'medium',
        title: 'Allowed identity "admin" could not access /api/secret-admin (403)',
      },
    ]);
  });

  it('validates identities and route allow/deny rules', () => {
    const base: PentryConfig = {
      target: 'http://localhost:3000',
      identities: { alice: { cookie: 'a=1' } },
    };
    expect(() =>
      resolveConfig({ target: 'http://localhost:3000', identities: { anonymous: {} } }),
    ).toThrow(/reserved/i);
    expect(() => resolveConfig({ ...base, routes: [{ path: '/x', allow: ['ghost'] }] })).toThrow(
      /unknown identity "ghost"/i,
    );
    expect(() =>
      resolveConfig({ ...base, routes: [{ path: '/x', allow: ['alice'], deny: ['alice'] }] }),
    ).toThrow(/both "allow" and "deny"/i);
    expect(() =>
      resolveConfig({ ...base, routes: [{ path: '/x', protected: true, allow: ['anonymous'] }] }),
    ).toThrow(/protected: true.*anonymous/i);
    expect(() => resolveConfig({ target: 'http://localhost:3000', app: () => {} })).toThrow(
      /either `target` or `app`/i,
    );
    expect(() => resolveConfig({})).toThrow(/`target` or `app` is required/i);
  });
});

describe('in-process app scanning', () => {
  it('scans Node RequestListener, Koa callback, Hono fetch, and listening http.Server', async () => {
    const listener = (req: IncomingMessage, res: ServerResponse) => {
      if (req.url === '/ok') return json(res, 200, { ok: true });
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><h1>node</h1></body></html>');
    };
    const r1 = await scan(
      { app: listener, routes: ['/ok'], checks: ['security-headers'] },
      { logger: silentLogger },
    );
    expect(r1.config.target).toBe(EPHEMERAL_APP_TARGET);
    expect(r1.findings.length).toBeGreaterThan(0);
    expect(r1.findings.every((f) => f.target.startsWith(EPHEMERAL_APP_TARGET))).toBe(true);

    // Baseline stays comparable across repeated ephemeral scans.
    const baseline = createBaseline(r1, '2026-12-19T00:00:00Z');
    const r1b = await scan(
      { app: listener, routes: ['/ok'], checks: ['security-headers'] },
      { logger: silentLogger, baseline },
    );
    expect(r1b.comparison).toBe('matched');
    expect(r1b.blockingCount()).toBe(0);
    expect(r1b.resolvedFingerprints()).toEqual([]);

    // Koa-shaped app ({ callback })
    const koaApp = { callback: () => listener };
    const rKoa = await scan(
      { app: koaApp, checks: ['security-headers'] },
      { logger: silentLogger },
    );
    expect(rKoa.findings.length).toBeGreaterThan(0);

    // Hono/WinterCG-shaped app ({ fetch }) with TRACE returning 405 & multiple Set-Cookie headers
    const fetchApp = {
      async fetch(request: Request) {
        const headers = new Headers(SAFE_HEADERS);
        headers.set('content-type', 'text/html');
        headers.append('set-cookie', 'a=1; Path=/');
        headers.append('set-cookie', 'b=2; Path=/');
        if (request.method === 'POST') {
          const text = await request.text();
          return new Response(`<html>${text}</html>`, { status: 200, headers });
        }
        return new Response('<html>hono</html>', { status: 200, headers });
      },
    };
    const rFetch = await scan(
      {
        app: fetchApp,
        routes: [{ path: '/echo', method: 'POST', contentType: 'json', params: ['msg'] }],
        checks: ['cookies', 'http-methods', 'reflected-input'],
      },
      { logger: silentLogger },
    );
    expect(rFetch.findings.filter((f) => f.checkId === 'cookies').map((f) => f.title)).toEqual([
      'Cookie missing HttpOnly flag (a)',
      'Cookie missing SameSite attribute (a)',
      'Cookie missing HttpOnly flag (b)',
      'Cookie missing SameSite attribute (b)',
    ]);
    expect(rFetch.findings.filter((f) => f.checkId === 'http-methods')).toEqual([]);
    expect(rFetch.findings.filter((f) => f.checkId === 'reflected-input')).toHaveLength(1);

    // Already-listening http.Server must NOT be closed by scan()
    const server = createServer(listener);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const rServer = await scan(
        { app: server, checks: ['security-headers'] },
        { logger: silentLogger },
      );
      expect(rServer.config.target).toBe(`http://127.0.0.1:${port}`);
      expect(server.listening).toBe(true);
    } finally {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('JSON body probes, strict fallback, path IDs, and check bugfixes', () => {
  it('probes JSON POST routes for sql-injection, template-injection, and reflected-input', async () => {
    fixture = await startFixture(async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (req.method === 'POST' && req.headers['content-type'] === 'application/json') {
        const data = JSON.parse(await readBody(req)) as Record<string, string>;
        if (url.pathname === '/api/sql') {
          if (data.name?.includes("'")) {
            return json(res, 500, { error: 'SQLITE_ERROR: syntax error' });
          }
          return json(res, 200, { ok: true });
        }
        if (url.pathname === '/api/ssti') {
          const out = (data.title ?? '').replace(/\{\{(\d+)\*(\d+)\}\}/g, (_, a, b) =>
            String(Number(a) * Number(b)),
          );
          return json(res, 200, { out });
        }
        if (url.pathname === '/api/xss') {
          return html(res, `<div>${data.comment ?? ''}</div>`);
        }
      }
      return html(res, 'ok');
    });

    const report = await scan(
      {
        target: fixture.url,
        routes: [
          { path: '/api/sql', method: 'POST', contentType: 'json', params: ['name'] },
          { path: '/api/ssti', method: 'POST', contentType: 'json', params: ['title'] },
          { path: '/api/xss', method: 'POST', contentType: 'json', params: ['comment'] },
        ],
        checks: ['sql-injection', 'template-injection', 'reflected-input'],
      },
      { logger: silentLogger },
    );

    expect(report.findings.map((f) => f.checkId).sort()).toEqual([
      'reflected-input',
      'sql-injection',
      'template-injection',
    ]);
  });

  it('falls back to single-parameter probes on strict 400/422 validation', async () => {
    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname === '/strict') {
        const keys = [...url.searchParams.keys()];
        if (keys.length > 1) return json(res, 400, { error: 'unknown query parameter' });
        const q = url.searchParams.get('search') ?? '';
        return html(res, `<h1>${q}</h1>`);
      }
      return html(res, 'ok');
    });

    const report = await scan(
      { target: fixture.url, routes: ['/strict'], checks: ['reflected-input'] },
      { logger: silentLogger },
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('"search"');
  });

  it('probes trailing numeric/UUID path segments for SQLi and ignores PrismaClientKnownRequestError', async () => {
    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname.startsWith('/api/items/')) {
        const seg = decodeURIComponent(url.pathname.split('/')[3] ?? '');
        if (seg.includes("'")) {
          return json(res, 500, { error: 'SQLITE_ERROR: unrecognized token' });
        }
        return json(res, 200, { id: seg });
      }
      if (url.pathname === '/api/prisma') {
        if (url.searchParams.get('id')?.includes("'")) {
          return json(res, 400, { error: 'PrismaClientKnownRequestError: invalid uuid' });
        }
        return json(res, 200, { ok: true });
      }
      return html(res, 'ok');
    });

    const report = await scan(
      {
        target: fixture.url,
        routes: ['/api/items/42', '/api/prisma'],
        checks: ['sql-injection'],
      },
      { logger: silentLogger },
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.title).toContain('/api/items/42');
  });

  it('detects reflected-input when encoded and unencoded appear together, and attribute breakout', async () => {
    const enc = (s: string) => s.replace(/</g, '&lt;').replace(/>/g, '&gt;');
    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const q = url.searchParams.get('q') ?? '';
      if (url.pathname === '/both') {
        return html(res, `<title>${enc(q)}</title><p>${q}</p>`);
      }
      if (url.pathname === '/attr') {
        return html(res, `<input value="${enc(q)}">`);
      }
      return html(res, 'ok');
    });

    const report = await scan(
      { target: fixture.url, routes: ['/both', '/attr'], checks: ['reflected-input'] },
      { logger: silentLogger },
    );
    expect(report.findings.map((f) => new URL(f.target).pathname).sort()).toEqual([
      '/attr',
      '/both',
    ]);
  });

  it('runs csrf with configured cookie auth and skips cross-origin form actions', async () => {
    fixture = await startFixture((req, res) => {
      if (req.url === '/settings') {
        return html(
          res,
          '<form method="post" action="/save"><input name="email"></form>' +
            '<form method="post" action="https://other.example/pay"><input name="x"></form>',
        );
      }
      return html(res, 'ok');
    });

    const report = await scan(
      {
        target: fixture.url,
        routes: ['/settings'],
        auth: { cookie: 'sid=abc' },
        checks: ['csrf'],
      },
      { logger: silentLogger },
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('/save');
  });

  it('catches protocol-relative open redirects on declared custom params', async () => {
    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname === '/bounce') {
        const dest = url.searchParams.get('afterLogin') ?? '/';
        res.writeHead(302, { location: /^https?:/.test(dest) ? '/' : dest });
        res.end();
        return;
      }
      return html(res, 'ok');
    });

    const report = await scan(
      {
        target: fixture.url,
        routes: [{ path: '/bounce', params: ['afterLogin'] }],
        checks: ['open-redirect'],
      },
      { logger: silentLogger },
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('"afterLogin"');
  });

  it('checks JWTs inside configured identities', async () => {
    const unsigned = `${b64({ alg: 'none' })}.${b64({ sub: '1' })}.`;
    fixture = await startFixture((_req, res) => html(res, 'ok'));

    const report = await scan(
      {
        target: fixture.url,
        identities: { alice: { headers: { Authorization: `Bearer ${unsigned}` } } },
        checks: ['jwt'],
      },
      { logger: silentLogger },
    );
    expect(report.findings.map((f) => f.title).sort()).toEqual([
      'JWT has no expiry',
      'JWT is unsigned (alg: none)',
    ]);
  });
});

describe('Hono & OpenAPI security discovery', () => {
  it('discovers Hono routes and skips middleware/wildcards', () => {
    const app = {
      routes: [
        { method: 'ALL', path: '/*' },
        { method: 'GET', path: '/api/users/:id' },
        { method: 'POST', path: '/api/users' },
        { method: 'GET', path: '/files/*' },
        { method: 'GET', path: '/api/users/:id' },
      ],
    };
    expect(discoverHonoRoutes(app)).toEqual([
      { path: '/api/users/1', method: 'GET' },
      { path: '/api/users', method: 'POST' },
    ]);
    expect(discoverRoutes(app)).toEqual([
      { path: '/api/users/1', method: 'GET' },
      { path: '/api/users', method: 'POST' },
    ]);
  });

  it('marks OpenAPI routes protected from top-level and operation security', () => {
    const routes = discoverOpenApiRoutes({
      openapi: '3.0.0',
      security: [{ bearerAuth: [] }],
      paths: {
        '/private': { get: {} },
        '/public': { get: { security: [] } },
        '/scoped': { post: { security: [{ oauth2: ['write'] }] } },
      },
    });
    expect(routes).toEqual([
      { path: '/private', method: 'GET', protected: true },
      { path: '/public', method: 'GET' },
      { path: '/scoped', method: 'POST', protected: true },
    ]);
  });
});
