import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { graphqlRoutes, parseSdl } from '../src/discovery/graphql.js';
import { silentLogger } from '../src/logger.js';
import { policyMatches } from '../src/policies.js';
import { scan } from '../src/scanner.js';
import type { PentryConfig, ResolvedRoute } from '../src/types.js';
import { startFixture, type Fixture, type Handler } from './fixture-server.js';

let fixture: Fixture | undefined;
let dir: string | undefined;

afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = undefined;
});

async function run(handler: Handler, extra: Partial<PentryConfig>) {
  fixture = await startFixture(handler);
  return scan({ target: fixture.url, ...extra }, { logger: silentLogger });
}

const json = (res: ServerResponse, status: number, data: unknown, headers = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(data));
};
const pathOf = (req: IncomingMessage) => new URL(req.url ?? '/', 'http://x').pathname;
const body = (req: IncomingMessage): Promise<Record<string, unknown>> =>
  new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => resolve(JSON.parse(raw || '{}')));
  });

function schemaFile(sdl: string): string {
  dir = mkdtempSync(join(tmpdir(), 'pentry-edge-'));
  const file = join(dir, 'schema.graphql');
  writeFileSync(file, sdl);
  return file;
}

describe('discovered routes', () => {
  it('are not sent PUT, PATCH or POST by passive checks', async () => {
    const items: string[] = [];
    await run(
      (req, res) => {
        if (pathOf(req).startsWith('/items')) items.push(req.method!);
        if (pathOf(req) === '/openapi.json') {
          return json(res, 200, {
            openapi: '3.0.0',
            paths: { '/items': { post: {} }, '/items/{id}': { put: {}, patch: {}, get: {} } },
          });
        }
        json(res, 200, {});
      },
      { checks: ['security-headers', 'cookies', 'cache-control', 'info-disclosure'] },
    );
    expect(new Set(items)).toEqual(new Set(['GET']));
  });

  it('keep every GraphQL operation when crawling', async () => {
    const report = await run((_req, res) => json(res, 200, {}), {
      checks: ['info-disclosure'],
      crawl: true,
      discover: {
        graphql: { schema: schemaFile('type Query { a: String b(id: ID!): String c: String }') },
      },
    });
    expect(report.config.routes.map((r) => r.operation).filter(Boolean)).toEqual([
      'query a',
      'query b',
      'query c',
    ]);
  });
});

describe('GraphQL access', () => {
  it('treats a null field without errors as an answer, not a refusal', async () => {
    const report = await run((_req, res) => json(res, 200, { data: { b: null } }), {
      checks: ['access-control'],
      identities: { u: { headers: { authorization: 'Bearer u' } } },
      discover: { graphql: { schema: schemaFile('type Query { b(id: ID!): String }') } },
      policies: [{ match: 'query.*', allow: ['u'] }],
    });
    expect(report.findings).toEqual([]);
  });

  it('parses SDL arguments with object and list defaults', () => {
    const schema = parseSdl(
      'type Query { users(filter: F = {a: 1}, tags: [String] = ["x"]): [String] me: String }',
    );
    expect(graphqlRoutes(schema, '/g').map((r) => r.operation)).toEqual([
      'query users',
      'query me',
    ]);
  });
});

describe('session password change', () => {
  it('signs in with the new password to put the old one back', async () => {
    let password = 'old-pw';
    let generation = 0;
    const sessions = new Map<string, number>();
    let n = 0;
    await run(
      async (req, res) => {
        const sid = (req.headers.cookie ?? '').replace('sid=', '');
        if (pathOf(req) === '/login') {
          const data = await body(req);
          if (data.password !== password) return json(res, 401, {});
          const id = `s${++n}`;
          sessions.set(id, generation);
          return json(res, 200, {}, { 'set-cookie': `sid=${id}; HttpOnly; SameSite=Lax` });
        }
        const live = sessions.get(sid) === generation;
        if (pathOf(req) === '/password') {
          if (!live) return json(res, 401, {});
          const data = await body(req);
          if (data.current !== password) return json(res, 400, {});
          password = String(data.next);
          generation++;
          return json(res, 200, {});
        }
        json(res, live ? 200 : 401, {});
      },
      {
        checks: ['session'],
        discover: false,
        identities: {
          kim: {
            login: { path: '/login', body: { email: 'k@example.test', password: 'old-pw' } },
            check: '/me',
            changePassword: {
              path: '/password',
              body: { current: 'old-pw', next: 'new-pw' },
              revert: { current: 'new-pw', next: 'old-pw' },
            },
          },
        },
      },
    );
    expect(password).toBe('old-pw');
  });
});

describe('mass-assignment on POST', () => {
  it('says records were created and sends no revert', async () => {
    const records: Array<Record<string, unknown>> = [];
    const report = await run(
      async (req, res) => {
        const match = /^\/notes\/(\d+)$/.exec(pathOf(req));
        if (match) return json(res, 200, records[Number(match[1]) - 1] ?? {});
        if (req.method !== 'POST') return json(res, 404, {});
        const data = await body(req);
        const record = { id: records.length + 1, ownerId: 5, ...data };
        records.push(record);
        json(res, 201, record);
      },
      {
        checks: ['mass-assignment'],
        routes: [{ path: '/notes', method: 'POST', body: { text: 'hi' } }],
      },
    );
    expect(report.findings[0]!.description).toContain('did not delete them');
    expect(records).toHaveLength(4);
  });
});

describe('list leaks', () => {
  it('ignores nested objects that happen to share the ID', async () => {
    const report = await run(
      (req, res) => {
        const user = req.headers.authorization;
        if (!user) return json(res, 401, {});
        if (pathOf(req) === '/orders') {
          return json(res, 200, [{ id: 9, lines: [{ id: 1, sku: 'x' }] }]);
        }
        json(res, user === 'Bearer a' ? 200 : 403, {});
      },
      {
        checks: ['access-control'],
        routes: [{ path: '/orders/1', allow: ['a'] }],
        identities: {
          a: { headers: { authorization: 'Bearer a' } },
          b: { headers: { authorization: 'Bearer b' } },
        },
      },
    );
    expect(report.findings).toEqual([]);
  });
});

describe('user-enumeration', () => {
  it('handles a made-up name that contains the real one', async () => {
    const report = await run(
      async (req, res) => {
        const data = await body(req);
        if (data.password === 'pw') return json(res, 200, { token: 't' });
        json(res, 401, { error: `No luck, ${data.username}` });
      },
      {
        checks: ['user-enumeration'],
        discover: false,
        identities: {
          u: { login: { path: '/login', body: { username: 'user', password: 'pw' } } },
        },
      },
    );
    expect(report.findings).toEqual([]);
  });
});

describe('login recipes', () => {
  it('keeps the session cookie when the response also has a token', async () => {
    const report = await run(
      (_req, res) => json(res, 200, { token: 'csrf' }, { 'set-cookie': 'sid=1; HttpOnly' }),
      {
        checks: ['info-disclosure'],
        discover: false,
        identities: { v: { login: { path: '/login', body: {} } } },
      },
    );
    expect(report.config.identities.v).toEqual({
      headers: { authorization: 'Bearer csrf' },
      cookie: 'sid=1',
    });
  });
});

describe('policies and sitemaps', () => {
  it('lets * inside a segment match nothing', () => {
    const route = { path: '/api/users', method: 'GET', source: 'config' } as ResolvedRoute;
    expect(policyMatches({ match: '/api/users*', protected: true }, route)).toBe(true);
    expect(policyMatches({ match: '/api/*', protected: true }, route)).toBe(true);
    expect(policyMatches({ match: '/*', protected: true }, route)).toBe(false);
  });

  it('does not fetch a sitemap on another host', async () => {
    const asked: string[] = [];
    await run(
      (req, res) => {
        asked.push(pathOf(req));
        if (pathOf(req) === '/robots.txt') {
          res.writeHead(200, { 'content-type': 'text/plain' });
          // Same server, but localhost is a different origin from 127.0.0.1.
          const other = `http://localhost:${req.socket.localPort}/a.xml`;
          return res.end(`Sitemap: ${other}\nSitemap: /own.xml\n`);
        }
        json(res, 404, {});
      },
      { checks: ['info-disclosure'] },
    );
    expect(asked).toContain('/own.xml');
    expect(asked).not.toContain('/a.xml');
  });
});
