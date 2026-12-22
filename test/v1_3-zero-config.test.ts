import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { findLocalApp } from '../src/cli-run.js';
import { resolveConfig } from '../src/config.js';
import { discoverFastifyRoutes } from '../src/discovery/fastify.js';
import { graphqlRoutes, parseIntrospection, parseSdl } from '../src/discovery/graphql.js';
import { discoverNextRoutes } from '../src/discovery/nextjs.js';
import { silentLogger } from '../src/logger.js';
import { applyPolicies } from '../src/policies.js';
import { toCurl } from '../src/proof.js';
import { scan } from '../src/scanner.js';
import type { Evidence, PentryConfig, ResolvedRoute } from '../src/types.js';
import { startFixture, type Fixture, type Handler } from './fixture-server.js';

let fixture: Fixture | undefined;
let dir: string | undefined;

afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = undefined;
});

async function run(handler: Handler, extra: Partial<PentryConfig> = {}) {
  fixture = await startFixture(handler);
  return scan({ target: fixture.url, ...extra }, { logger: silentLogger });
}

const send = (res: ServerResponse, status: number, type: string, body: string) => {
  res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' });
  res.end(body);
};
const json = (res: ServerResponse, status: number, data: unknown) =>
  send(res, status, 'application/json', JSON.stringify(data));
const pathOf = (req: IncomingMessage) => new URL(req.url ?? '/', 'http://x').pathname;

const SPEC = {
  openapi: '3.0.0',
  servers: [{ url: '/api/v1' }],
  paths: {
    '/search': { get: { parameters: [{ name: 'term', in: 'query' }] } },
    '/users/{id}': { get: {}, delete: {} },
  },
};

describe('zero-config discovery', () => {
  it('finds an OpenAPI document on the target and prefixes its server path', async () => {
    const seen: string[] = [];
    const report = await run(
      (req, res) => {
        seen.push(`${req.method} ${req.url}`);
        if (pathOf(req) === '/openapi.json') return json(res, 200, SPEC);
        const term = new URL(req.url!, 'http://x').searchParams.get('term');
        if (pathOf(req) === '/api/v1/search' && term) {
          return send(res, 200, 'text/html', `<p>${term}</p>`);
        }
        send(res, 404, 'text/plain', 'nope');
      },
      { checks: ['reflected-input'] },
    );
    const titles = report.findings.map((f) => f.title);
    expect(titles).toEqual(['Reflected input without output encoding: /api/v1/search']);
    expect(report.config.routes.map((r) => `${r.method} ${r.path}`)).toEqual(
      expect.arrayContaining([
        'GET /api/v1/search',
        'GET /api/v1/users/1',
        'DELETE /api/v1/users/1',
      ]),
    );
    expect(seen.some((r) => r.startsWith('DELETE'))).toBe(false);
  });

  it('reads paths from robots.txt and sitemap.xml', async () => {
    const report = await run(
      (req, res) => {
        const path = pathOf(req);
        if (path === '/robots.txt') {
          return send(
            res,
            200,
            'text/plain',
            'User-agent: *\nDisallow: /admin\nDisallow: /*.pdf$\n',
          );
        }
        if (path === '/sitemap.xml') {
          return send(
            res,
            200,
            'application/xml',
            '<urlset><url><loc>http://elsewhere.test/x</loc></url><url><loc>/pricing</loc></url></urlset>',
          );
        }
        send(res, 200, 'text/html', '<p>hi</p>');
      },
      { checks: ['info-disclosure'] },
    );
    const paths = report.config.routes.map((r) => r.path);
    expect(paths).toEqual(expect.arrayContaining(['/admin', '/pricing']));
    expect(paths).not.toContain('/x');
  });

  it('stays off when routes are listed, and with discover: false', () => {
    expect(resolveConfig({ target: 'http://localhost', routes: ['/a'] }).discover).toBe(false);
    expect(resolveConfig({ target: 'http://localhost', discover: false }).discover).toBe(false);
    expect(resolveConfig({ target: 'http://localhost' }).discover).toEqual({});
    expect(resolveConfig({ target: 'http://localhost' }).crawl.enabled).toBe(true);
    const both = resolveConfig({ target: 'http://localhost', routes: ['/a'], discover: true });
    expect(both.discover).toEqual({});
    expect(both.crawl.enabled).toBe(false);
  });

  it('marks discovered routes so injection skips their PUT/PATCH/DELETE', async () => {
    const methods: string[] = [];
    await run(
      (req, res) => {
        methods.push(req.method!);
        if (pathOf(req) === '/openapi.json') {
          return json(res, 200, {
            openapi: '3.0.0',
            paths: { '/item': { put: {}, patch: {}, post: {} } },
          });
        }
        json(res, 200, {});
      },
      { checks: ['sql-injection', 'reflected-input'] },
    );
    expect(methods).toContain('POST');
    expect(methods).not.toContain('PUT');
    expect(methods).not.toContain('PATCH');
  });

  it('finds a running app on a local port', async () => {
    fixture = await startFixture((_req, res) => send(res, 200, 'text/plain', 'ok'));
    const port = Number(new URL(fixture.url).port);
    expect(await findLocalApp([1, port])).toBe(`http://localhost:${port}`);
  });
});

describe('framework discovery', () => {
  it('reads the Fastify route tree', () => {
    const tree = [
      '└── / (GET, HEAD)',
      '    ├── api/users (GET, HEAD, POST)',
      '    │   └── /:id (GET, HEAD, DELETE)',
      '    ├── health (GET)',
      '    └── files/* (GET)',
    ].join('\n');
    const app = { printRoutes: () => tree, ready: async () => undefined };
    expect(discoverFastifyRoutes(app)).toEqual([
      { path: '/', method: 'GET' },
      { path: '/api/users', method: 'GET' },
      { path: '/api/users', method: 'POST' },
      { path: '/api/users/1', method: 'GET' },
      { path: '/api/users/1', method: 'DELETE' },
      { path: '/health', method: 'GET' },
    ]);
  });

  it('reads Next.js app and pages routers from disk', () => {
    dir = mkdtempSync(join(tmpdir(), 'pentry-next-'));
    const file = (path: string, body = 'export default function P() {}') => {
      mkdirSync(join(dir!, path, '..'), { recursive: true });
      writeFileSync(join(dir!, path), body);
    };
    file('app/page.tsx');
    file('app/(marketing)/about/page.tsx');
    file('app/blog/[slug]/page.tsx');
    file('app/_components/page.tsx');
    file(
      'app/api/orders/route.ts',
      'export async function GET() {}\nexport const POST = () => {};',
    );
    file('src/pages/index.tsx');
    file('src/pages/_app.tsx');
    file('src/pages/docs/[...path].tsx');
    file('src/pages/api/health.ts');
    const routes = discoverNextRoutes(dir).map((r) => `${r.method} ${r.path}`);
    expect(routes.sort()).toEqual(
      [
        'GET /',
        'GET /about',
        'GET /blog/1',
        'GET /api/orders',
        'POST /api/orders',
        'GET /docs/a',
        'GET /api/health',
      ].sort(),
    );
  });
});

describe('GraphQL', () => {
  const SDL = `
    """Docs"""
    type Query {
      user(id: ID!): User
      search(term: String, limit: Int = 10): [User!]! @deprecated(reason: "x")
      version: String
    }
    type Mutation { setRole(input: RoleInput!): Boolean }
    input RoleInput { userId: ID! role: Role! note: String }
    enum Role { ADMIN USER }
    type User { id: ID! }
  `;

  it('turns SDL queries and mutations into routes', () => {
    const routes = graphqlRoutes(parseSdl(SDL), '/gql');
    expect(routes.map((r) => r.operation)).toEqual([
      'query user',
      'query search',
      'query version',
      'mutation setRole',
    ]);
    const user = routes[0]!.body as { query: string; variables: Record<string, unknown> };
    expect(user.query).toBe('query Pentry($id: ID!) { user(id: $id) { __typename } }');
    expect(user.variables).toEqual({ id: '1' });
    expect(routes[1]!.graphql!.probe!.strings).toEqual(['term']);
    expect((routes[3]!.body as { variables: unknown }).variables).toEqual({
      input: { userId: '1', role: 'ADMIN' },
    });
  });

  it('reads an introspection result', () => {
    const named = (name: string) => ({ kind: 'SCALAR', name });
    const schema = parseIntrospection({
      data: {
        __schema: {
          queryType: { name: 'Query' },
          mutationType: null,
          types: [
            {
              kind: 'OBJECT',
              name: 'Query',
              fields: [
                {
                  name: 'item',
                  args: [{ name: 'sku', type: { kind: 'NON_NULL', ofType: named('String') } }],
                  type: { kind: 'OBJECT', name: 'Item' },
                },
              ],
            },
            { kind: 'OBJECT', name: 'Item', fields: [] },
          ],
        },
      },
    });
    const [route] = graphqlRoutes(schema!, '/graphql');
    expect((route!.body as { query: string }).query).toBe(
      'query Pentry($sku: String!) { item(sku: $sku) { __typename } }',
    );
  });

  it('checks GraphQL fields against policies and finds injection', async () => {
    const report = await run(
      (req, res) => {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          const { query, variables } = JSON.parse(raw || '{}');
          if (/search/.test(query ?? '')) {
            const term = String(variables?.term ?? '');
            if (term.includes("'")) {
              return json(res, 200, { errors: [{ message: 'syntax error at or near "\'"' }] });
            }
            return json(res, 200, { data: { search: [] } });
          }
          if (/user\(/.test(query ?? '')) {
            return json(res, 200, { data: { user: { __typename: 'User' } } });
          }
          if (/version/.test(query ?? '')) {
            return json(res, 200, { data: null, errors: [{ message: 'Not authorized' }] });
          }
          json(res, 200, { data: null });
        });
      },
      {
        checks: ['access-control', 'graphql-injection'],
        discover: { graphql: { endpoint: '/gql', schema: writeSchema(SDL) } },
        policies: [{ match: 'query.*', protected: true }],
      },
    );
    expect(report.findings.map((f) => f.title)).toEqual([
      'Protected route reachable without authentication: query user (/gql)',
      'SQL injection in GraphQL: search(term)',
    ]);
  });
});

function writeSchema(sdl: string): string {
  dir = mkdtempSync(join(tmpdir(), 'pentry-gql-'));
  const file = join(dir, 'schema.graphql');
  writeFileSync(file, sdl);
  return file;
}

describe('policies', () => {
  const route = (path: string, method = 'GET', source: 'config' | 'discovered' = 'discovered') =>
    ({ path, method, protected: false, params: [], allow: [], deny: [], source }) as ResolvedRoute;

  it('matches globs, and only GET for discovered routes unless methods are listed', () => {
    const routes = applyPolicies(
      [
        route('/admin'),
        route('/admin/users/1'),
        route('/admin/users/1', 'DELETE'),
        route('/admin/users/1', 'DELETE', 'config'),
        route('/administrator'),
        route('/api/v2/orders'),
      ],
      [
        { match: '/admin/**', allow: ['root'] },
        { match: '/api/*/orders', protected: true },
      ],
    );
    expect(routes.map((r) => [r.method, r.path, r.allow, r.protected])).toEqual([
      ['GET', '/admin', ['root'], false],
      ['GET', '/admin/users/1', ['root'], false],
      ['DELETE', '/admin/users/1', [], false],
      ['DELETE', '/admin/users/1', ['root'], false],
      ['GET', '/administrator', [], false],
      ['GET', '/api/v2/orders', [], true],
    ]);
  });

  it('rejects malformed policies', () => {
    expect(() =>
      resolveConfig({
        target: 'http://localhost',
        policies: [{ match: 'admin', protected: true }],
      }),
    ).toThrow(/must start with/);
    expect(() =>
      resolveConfig({ target: 'http://localhost', policies: [{ match: '/a' }] }),
    ).toThrow(/needs "protected"/);
    expect(() =>
      resolveConfig({
        target: 'http://localhost',
        policies: [{ match: '/a', allow: ['ghost'] }],
      }),
    ).toThrow(/unknown identity/);
  });
});

describe('proof', () => {
  it('builds a curl command that reproduces the request', () => {
    const evidence: Evidence = {
      request: {
        method: 'POST',
        url: 'http://localhost:3000/search?q={x}',
        headers: {
          'user-agent': 'Pentry/security-scanner',
          'content-type': 'application/json',
          authorization: '[redacted]',
        },
        body: `{"q":"it's"}`,
      },
      response: { status: 200, headers: {} },
    };
    expect(toCurl(evidence)).toBe(
      `curl -i -g -X POST 'http://localhost:3000/search?q={x}' -H 'content-type: application/json' ` +
        `-H 'authorization: <redacted>' --data-raw '{"q":"it'\\''s"}'`,
    );
  });

  it('attaches the proving excerpt and a curl command to findings', async () => {
    const filler = 'x'.repeat(300);
    const report = await run(
      (req, res) => {
        const q = new URL(req.url!, 'http://x').searchParams.get('q') ?? '';
        send(res, 200, 'text/html', `<main>${filler}<h1>${q}</h1>${filler}</main>`);
      },
      { checks: ['reflected-input'], routes: ['/'] },
    );
    const [finding] = report.findings;
    expect(finding!.evidence!.response.excerpt).toMatch(/^….*<h1>pentryXSS9z3<svg\/onload>".*…$/);
    expect(finding!.reproduce).toMatch(/^curl -i 'http:\/\/127\.0\.0\.1:\d+\/\?q=pentryXSS9z3/);
    const sarif = JSON.parse(report.format('sarif'));
    expect(sarif.runs[0].tool.driver.rules[0].properties['security-severity']).toBe('8.0');
    expect(sarif.runs[0].results[0].properties.reproduce).toBe(finding!.reproduce);
    expect(report.format('console')).toContain('Proof:');
    expect(report.format('html')).toContain('Reproduce');
  });
});
