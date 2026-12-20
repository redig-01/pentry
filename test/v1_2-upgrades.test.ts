import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createBaseline } from '../src/baseline.js';
import { runCli as invokeCli } from '../src/cli-run.js';
import { EPHEMERAL_APP_TARGET } from '../src/config.js';
import {
  discoverExpressRoutes,
  discoverHonoRoutes,
  discoverOpenApiRoutes,
  discoverRoutes,
} from '../src/discovery/index.js';
import { silentLogger } from '../src/logger.js';
import { scan } from '../src/scanner.js';
import { startFixture, type Fixture } from './fixture-server.js';

let fixture: Fixture | undefined;
const dirs: string[] = [];

afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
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

const json = (
  res: ServerResponse,
  status: number,
  data: unknown,
  headers: Record<string, string | string[]> = {},
) => {
  res.writeHead(status, { ...SAFE_HEADERS, 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(data));
};

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');

describe('Section 1 bugfixes', () => {
  it('never fires DELETE from passive checks concurrently with access-control', async () => {
    const hits: string[] = [];
    let deleted = false;
    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname === '/api/items/42' && req.method === 'DELETE') {
        hits.push(req.headers.authorization ?? 'anon');
        if (deleted) return json(res, 404, { error: 'gone' });
        if (req.headers.authorization === 'Bearer admin-tok') {
          deleted = true;
          return json(res, 200, { deleted: true });
        }
        return json(res, 403, { error: 'forbidden' });
      }
      res.writeHead(200, { ...SAFE_HEADERS, 'content-type': 'text/html' });
      res.end('<html>ok</html>');
    });

    const report = await scan(
      {
        target: fixture.url,
        identities: {
          bob: { headers: { Authorization: 'Bearer bob-tok' } },
          admin: { headers: { Authorization: 'Bearer admin-tok' } },
        },
        routes: [{ path: '/api/items/42', method: 'DELETE', allow: ['admin'] }],
      },
      { logger: silentLogger },
    );

    expect(hits).toEqual(['anon', 'Bearer bob-tok', 'Bearer admin-tok']);
    expect(report.findings.filter((f) => f.checkId === 'access-control')).toEqual([]);
  });

  it('matches baselines on already-listening http.Server targets', async () => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html>hi</html>');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const first = await scan(
        { app: server, checks: ['security-headers'] },
        { logger: silentLogger },
      );
      expect(first.config.target).toBe(`http://127.0.0.1:${port}`);
      const baseline = createBaseline(first, '2026-12-19T00:00:00Z');
      const second = await scan(
        { app: server, checks: ['security-headers'] },
        { logger: silentLogger, baseline },
      );
      expect(second.comparison).toBe('matched');
      expect(second.blockingCount()).toBe(0);
    } finally {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('rewrites evidence.request.url for ephemeral apps so HTML has no duplicate Target row', async () => {
    const report = await scan(
      {
        app: (_req, res) => {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end('<html>hi</html>');
        },
        checks: ['security-headers'],
      },
      { logger: silentLogger },
    );
    expect(report.findings.length).toBeGreaterThan(0);
    for (const f of report.findings) {
      expect(f.target.startsWith(EPHEMERAL_APP_TARGET)).toBe(true);
      expect(f.evidence?.request.url.startsWith(EPHEMERAL_APP_TARGET)).toBe(true);
    }
    expect(report.format('html')).not.toContain('<dt>Target</dt>');
  });

  it('redacts Set-Cookie response values and strips JWT bodySnippets', async () => {
    const token = `${b64({ alg: 'none' })}.${b64({ sub: '1' })}.`;
    fixture = await startFixture((_req, res) => {
      json(
        res,
        200,
        { token },
        {
          'set-cookie': ['session=super-secret-sid; Path=/', 'prefs=dark; SameSite=None'],
        },
      );
    });

    const report = await scan(
      { target: fixture.url, checks: ['cookies', 'jwt'] },
      { logger: silentLogger },
    );
    const cookieTitles = report.findings.filter((f) => f.checkId === 'cookies').map((f) => f.title);
    expect(cookieTitles).toContain('Cookie sets SameSite=None without Secure (prefs)');

    const serialized = JSON.stringify(report.toJSON());
    expect(serialized).not.toContain('super-secret-sid');
    expect(serialized).toContain('session=[redacted]; Path=/');
    for (const f of report.findings.filter((x) => x.checkId === 'jwt')) {
      expect(f.evidence?.response.bodySnippet).toBeUndefined();
    }
  });
});

describe('access-control enhancements', () => {
  it('flags allow 5xx, HEAD bypass, and X-HTTP-Method-Override bypass with plain POST control', async () => {
    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const auth = req.headers.authorization;
      if (url.pathname === '/api/crash') {
        if (auth === 'Bearer alice-tok') return json(res, 500, { error: 'boom' });
        return json(res, 401, { error: 'unauth' });
      }
      if (url.pathname === '/api/head-bypass') {
        if (req.method === 'HEAD') return res.writeHead(200).end();
        return json(res, 403, { error: 'forbidden' });
      }
      if (url.pathname === '/api/override') {
        const override = req.headers['x-http-method-override'];
        if (req.method === 'POST' && override === 'DELETE') return json(res, 200, { ok: true });
        return json(res, 403, { error: 'forbidden' });
      }
      if (url.pathname === '/api/override-safe') {
        if (req.method === 'POST') return json(res, 200, { ok: true });
        return json(res, 403, { error: 'forbidden' });
      }
      return json(res, 200, { ok: true });
    });

    const report = await scan(
      {
        target: fixture.url,
        identities: {
          alice: { headers: { Authorization: 'Bearer alice-tok' } },
          bob: { headers: { Authorization: 'Bearer bob-tok' } },
        },
        routes: [
          { path: '/api/crash', allow: ['alice'] },
          { path: '/api/head-bypass', protected: true },
          { path: '/api/override', method: 'DELETE', deny: ['bob'] },
          { path: '/api/override-safe', method: 'DELETE', deny: ['bob'] },
        ],
        checks: ['access-control'],
      },
      { logger: silentLogger },
    );

    expect(report.findings.map((f) => ({ severity: f.severity, title: f.title }))).toEqual([
      { severity: 'medium', title: 'Allowed identity "alice" could not access /api/crash (500)' },
      {
        severity: 'high',
        title: 'Broken access control via HEAD override: "anonymous" on /api/head-bypass',
      },
      {
        severity: 'high',
        title: 'Broken access control via X-HTTP-Method-Override: "bob" on DELETE /api/override',
      },
    ]);
  });
});

describe('active JWT forgery verification', () => {
  const validToken = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: '1', exp: 9999999999 })}.c2lnbmF0dXJl`;

  it('flags servers accepting alg:none or tampered signatures as critical', async () => {
    fixture = await startFixture((req, res) => {
      const auth = req.headers.authorization ?? '';
      if (!auth.startsWith('Bearer ')) return json(res, 401, { error: 'missing' });
      const token = auth.slice('Bearer '.length);
      if (req.url === '/api/vuln-none') {
        const header = JSON.parse(
          Buffer.from(token.split('.')[0]!, 'base64url').toString('utf8'),
        ) as { alg: string };
        if (header.alg === 'none' || token === validToken) return json(res, 200, { ok: true });
        return json(res, 401, { error: 'bad sig' });
      }
      if (req.url === '/api/vuln-nosig') {
        return json(res, 200, { ok: true });
      }
      if (req.url === '/api/safe') {
        if (token === validToken) return json(res, 200, { ok: true });
        return json(res, 401, { error: 'invalid' });
      }
      return json(res, 200, { ok: true });
    });

    const report = await scan(
      {
        target: fixture.url,
        auth: { headers: { Authorization: `Bearer ${validToken}` } },
        routes: [
          { path: '/api/vuln-none', protected: true },
          { path: '/api/vuln-nosig', protected: true },
          { path: '/api/safe', protected: true },
        ],
        checks: ['jwt'],
      },
      { logger: silentLogger },
    );

    expect(report.findings.map((f) => ({ severity: f.severity, title: f.title }))).toEqual([
      { severity: 'critical', title: 'Server accepts unsigned JWT (alg: none): /api/vuln-none' },
      { severity: 'critical', title: 'Server accepts unsigned JWT (alg: none): /api/vuln-nosig' },
      {
        severity: 'critical',
        title: 'Server accepts JWT with invalid signature: /api/vuln-nosig',
      },
    ]);
  });
});

describe('nosql-injection check', () => {
  it('detects JSON $ne bypass, GET [$ne] bypass, and Mongo operator errors without CastError FPs', async () => {
    fixture = await startFixture(async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname === '/api/login' && req.method === 'POST') {
        const body = JSON.parse((await readBody(req)) || '{}') as Record<string, unknown>;
        const ok = (v: unknown) =>
          v === 'admin' || (typeof v === 'object' && v !== null && '$ne' in v);
        if (ok(body.username) && ok(body.password)) return json(res, 200, { token: 'jwt' });
        return json(res, 401, { error: 'invalid' });
      }
      if (url.pathname === '/api/search' && req.method === 'POST') {
        const body = JSON.parse((await readBody(req)) || '{}') as Record<string, unknown>;
        if (typeof body.q === 'object' && body.q !== null) {
          return json(res, 500, { error: 'MongoServerError: unknown operator: $ne' });
        }
        return json(res, 200, { items: [] });
      }
      if (url.pathname === '/api/user') {
        if (url.searchParams.has('id[$ne]')) return json(res, 200, { id: 1, name: 'alice' });
        return json(res, 404, { error: 'not found' });
      }
      if (url.pathname === '/api/cast-safe') {
        return json(res, 400, { error: 'CastError: Cast to ObjectId failed' });
      }
      if (url.pathname === '/api/static-get') {
        return json(res, 200, { ok: true });
      }
      return json(res, 200, { ok: true });
    });

    const report = await scan(
      {
        target: fixture.url,
        routes: [
          {
            path: '/api/login',
            method: 'POST',
            contentType: 'json',
            params: ['username', 'password'],
          },
          { path: '/api/search', method: 'POST', contentType: 'json', params: ['q'] },
          '/api/user',
          '/api/cast-safe',
          '/api/static-get',
        ],
        checks: ['nosql-injection'],
      },
      { logger: silentLogger },
    );

    expect(report.findings.map((f) => ({ severity: f.severity, title: f.title }))).toEqual([
      { severity: 'critical', title: 'NoSQL injection: operator bypass on POST /api/login' },
      { severity: 'high', title: 'NoSQL injection: database error from POST /api/search' },
      { severity: 'critical', title: 'NoSQL injection: operator bypass on /api/user' },
    ]);
  });
});

describe('Fastify adapter, dynamic auth factories, crawl, concurrency, and pathParams', () => {
  it('scans a Fastify-like app and resolves async auth/identity factories', async () => {
    let readyCalled = false;
    const server = createServer((req, res) => {
      if (req.url === '/api/token' && req.method === 'POST') {
        return json(res, 200, { token: 'minted-123' });
      }
      if (req.url === '/api/private') {
        if (req.headers.authorization === 'Bearer minted-123') return json(res, 200, { ok: true });
        return json(res, 401, { error: 'unauth' });
      }
      return json(res, 200, { ok: true });
    });
    const fastifyLike = {
      server,
      ready: async () => {
        readyCalled = true;
      },
    };

    const report = await scan(
      {
        app: fastifyLike,
        identities: {
          alice: async (baseUrl) => {
            const res = await fetch(`${baseUrl}/api/token`, { method: 'POST' });
            const data = (await res.json()) as { token: string };
            return { headers: { Authorization: `Bearer ${data.token}` } };
          },
        },
        routes: [{ path: '/api/private', allow: ['alice'] }],
        checks: ['access-control'],
      },
      { logger: silentLogger },
    );

    expect(readyCalled).toBe(true);
    expect(report.findings).toEqual([]);
  });

  it('bounds HTTP concurrency and crawls same-origin links/forms while skipping logout/static', async () => {
    let inFlight = 0;
    let peak = 0;
    const visited: string[] = [];

    fixture = await startFixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      visited.push(url.pathname);
      inFlight++;
      peak = Math.max(peak, inFlight);
      setTimeout(() => {
        inFlight--;
        if (url.pathname === '/') {
          res.writeHead(200, { ...SAFE_HEADERS, 'content-type': 'text/html' });
          res.end(
            '<a href="/search?term=hi">Search</a>' +
              '<a href="/logout">Logout</a>' +
              '<a href="/assets/app.css">CSS</a>' +
              '<a href="https://external.example/x">Ext</a>' +
              '<form method="post" action="/submit"><input name="note"></form>',
          );
          return;
        }
        if (url.pathname === '/search') {
          res.writeHead(200, { ...SAFE_HEADERS, 'content-type': 'text/html' });
          res.end(`<html>${url.searchParams.get('term') ?? ''}</html>`);
          return;
        }
        res.writeHead(200, { ...SAFE_HEADERS, 'content-type': 'text/html' });
        res.end('<html>ok</html>');
      }, 15);
    });

    const report = await scan(
      {
        target: fixture.url,
        concurrency: 2,
        crawl: { maxPages: 10 },
        checks: ['reflected-input', 'host-header'],
      },
      { logger: silentLogger },
    );

    expect(peak).toBeLessThanOrEqual(2);
    expect(visited).not.toContain('/logout');
    expect(visited).not.toContain('/assets/app.css');
    expect(
      report.findings.some((f) => f.checkId === 'reflected-input' && f.title.includes('/search')),
    ).toBe(true);
    expect(
      report.config.routes.some(
        (r) => r.method === 'POST' && r.path === '/submit' && r.params.includes('note'),
      ),
    ).toBe(true);
  });

  it('supports pathParams across OpenAPI, Hono, and Express discovery', () => {
    const opts = { pathParams: { id: '550e8400-e29b-41d4-a716-446655440000' } };
    expect(
      discoverOpenApiRoutes({ openapi: '3.0.0', paths: { '/users/{id}': { get: {} } } }, opts),
    ).toEqual([{ path: '/users/550e8400-e29b-41d4-a716-446655440000', method: 'GET' }]);
    expect(discoverHonoRoutes({ routes: [{ method: 'GET', path: '/users/:id' }] }, opts)).toEqual([
      { path: '/users/550e8400-e29b-41d4-a716-446655440000', method: 'GET' },
    ]);
    expect(
      discoverExpressRoutes(
        { _router: { stack: [{ route: { path: '/users/:id', methods: { get: true } } }] } },
        opts,
      ),
    ).toEqual([{ path: '/users/550e8400-e29b-41d4-a716-446655440000', method: 'GET' }]);
    expect(
      discoverRoutes({ openapi: '3.0.0', paths: { '/items/{id}': { get: {} } } }, opts),
    ).toEqual([{ path: '/items/550e8400-e29b-41d4-a716-446655440000', method: 'GET' }]);
  });
});

async function runCli(
  args: string[],
  envOverrides: Record<string, string | undefined> = {},
): Promise<{ status: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const prevEnv = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(envOverrides)) {
    prevEnv.set(k, process.env[k]);
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const outSpy = vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    stdout += String(chunk);
    return true;
  });
  const errSpy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
    stderr += String(chunk);
    return true;
  });
  try {
    const status = await invokeCli(args);
    return { status, stdout, stderr };
  } catch (error) {
    stderr += error instanceof Error ? error.message : String(error);
    return { status: 2, stdout, stderr };
  } finally {
    outSpy.mockRestore();
    errSpy.mockRestore();
    for (const [k, v] of prevEnv.entries()) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

describe('CLI upgrades', () => {
  it('lists checks, runs passive-only, reads auth env/flags, and supports app config files', async () => {
    const listRes = await runCli(['--list-checks']);
    expect(listRes.status).toBe(0);
    expect(listRes.stdout).toContain('nosql-injection');
    expect(listRes.stdout).toContain('security-headers');

    const dir = mkdtempSync(join(tmpdir(), 'pentry-cli-'));
    dirs.push(dir);
    const configPath = join(dir, 'pentry.config.mjs');
    writeFileSync(
      configPath,
      `export default {
        app: (req, res) => {
          if (req.url === '/secret' && (req.headers.authorization !== 'Bearer cli-tok' || req.headers.cookie !== 'c=1')) {
            res.writeHead(401, { 'content-type': 'application/json' });
            return res.end('{"error":"no"}');
          }
          res.writeHead(200, {
            'content-type': 'application/json',
            'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'no-referrer',
            'permissions-policy': 'geolocation=()',
            'cross-origin-opener-policy': 'same-origin',
            'cache-control': 'no-store',
          });
          res.end('{"ok":true}');
        },
        routes: ['/secret'],
      };\n`,
    );

    const appRun = await runCli(
      [
        'scan',
        '--config',
        configPath,
        '--passive',
        '--header',
        'Authorization: Bearer cli-tok',
        '--format',
        'json',
      ],
      { PENTRY_AUTH_COOKIE: 'c=1' },
    );
    expect(appRun.status).toBe(0);
    const parsed = JSON.parse(appRun.stdout) as { review: { execution: { selected: number } } };
    expect(parsed.review.execution.selected).toBe(7);

    // Explicit CLI target overrides config.app instead of failing mutual-exclusion validation.
    fixture = await startFixture((_req, res) => {
      json(res, 200, { ok: true });
    });
    const overrideRun = await runCli([
      'scan',
      fixture.url,
      '--config',
      configPath,
      '--only',
      'cache-control',
    ]);
    expect(overrideRun.status).toBe(0);
  });
});
