import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { fillParams } from '../src/discovery/auto.js';
import { discoverExpressRoutes } from '../src/discovery/express.js';
import { scriptEndpoints } from '../src/discovery/scripts.js';
import { silentLogger } from '../src/logger.js';
import { scan } from '../src/scanner.js';
import type { PentryConfig } from '../src/types.js';
import { startFixture, type Fixture, type Handler } from './fixture-server.js';

let fixture: Fixture | undefined;
afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
});

async function run(handler: Handler, extra: Partial<PentryConfig>) {
  fixture = await startFixture(handler);
  return scan({ target: fixture.url, ...extra }, { logger: silentLogger });
}

const send = (res: ServerResponse, status: number, type: string, body: string, headers = {}) => {
  res.writeHead(status, { 'content-type': type, ...headers });
  res.end(body);
};
const json = (res: ServerResponse, status: number, data: unknown) =>
  send(res, status, 'application/json', JSON.stringify(data));
const pathOf = (req: IncomingMessage) => new URL(req.url ?? '/', 'http://x').pathname;

describe('discovered writes', () => {
  const spec = {
    openapi: '3.0.0',
    security: [{ bearer: [] }],
    paths: { '/users/{id}': { get: {}, put: {}, patch: {}, delete: {} } },
  };
  const recorder = (seen: string[]) => (req: IncomingMessage, res: ServerResponse) => {
    seen.push(req.method!);
    if (pathOf(req) === '/openapi.json') return json(res, 200, spec);
    if (req.method === 'GET' && pathOf(req) === '/users/1') return json(res, 401, {});
    json(res, 200, {});
  };
  const identities = { bob: { bearer: 'bob' } };
  const writes = (seen: string[]) => seen.filter((m) => ['PUT', 'PATCH', 'DELETE'].includes(m));

  it('are never sent, even when the spec says they need auth', async () => {
    const seen: string[] = [];
    const report = await run(recorder(seen), { identities });
    expect(report.complete).toBe(true);
    expect(report.config.routes.map((r) => r.method)).toContain('DELETE');
    expect(writes(seen)).toEqual([]);
  });

  it('stay unsent for a protected path, and are sent once a policy names the method', async () => {
    const seen: string[] = [];
    const policies = [{ match: '/users/*', protected: true }];
    await run(recorder(seen), { identities, policies, checks: ['access-control'] });
    expect(writes(seen)).toEqual([]);
    await fixture!.close();

    const named = [{ match: '/users/*', methods: ['DELETE'], protected: true }];
    await run(recorder(seen), { identities, policies: named, checks: ['access-control'] });
    expect(new Set(writes(seen))).toEqual(new Set(['DELETE']));
  });
});

describe('Express 4 apps', () => {
  const layer = (path: string, methods = { get: true }) => ({ route: { path, methods } });
  const router = (source: string, keys: string[], stack: unknown[], fast_slash = false) => ({
    name: 'router',
    handle: { stack },
    regexp: { source, fast_slash },
    keys: keys.map((name) => ({ name })),
  });
  const app = Object.defineProperty(
    {
      _router: {
        stack: [
          router('^\\/api\\/?(?=\\/|$)', [], [layer('/users/:id')]),
          router('^\\/a(?:\\/([^/]+?))\\/b\\/?(?=\\/|$)', ['org'], [layer('/x')]),
          { route: { path: /^\/re/, methods: { get: true } } },
        ],
      },
    },
    'router',
    {
      get() {
        throw new Error("'app.router' is deprecated!");
      },
    },
  );

  it('are read without touching the deprecated router getter', () => {
    const paths = discoverExpressRoutes(app).map((r) => r.path);
    expect(paths).toEqual(['/api/users/:id', '/a/:org/b/x']);
  });
});

describe('path parameters', () => {
  it.each([
    ['/users/:id', '/users/1'],
    ['/users/:id(\\d+)/posts', '/users/1/posts'],
    ['/a/:from-:to', '/a/1-1'],
    ['/opt/:x?', '/opt/1'],
    ['/list{/:page}', '/list'],
    ['/files/*rest', '/files/a'],
    ['/', '/'],
  ])('%s becomes %s', (from, to) => expect(fillParams(from)).toBe(to));
});

describe('sources you name', () => {
  const handler: Handler = (_req, res) => json(res, 404, {});
  it.each([
    [{ openapi: './nope.json' }, /discover\.openapi: \.\/nope\.json is not an OpenAPI/],
    [{ graphql: '/graphql' }, /discover\.graphql: \/graphql didn't answer introspection/],
    [{ nextjs: './nope' }, /discover\.nextjs: no routes found/],
    [{ har: './nope.har' }, /nope\.har not found/],
  ])('fail the scan when they do not work: %o', async (discover, message) => {
    await expect(run(handler, { discover })).rejects.toThrow(message);
  });
});

describe('endpoints in scripts', () => {
  const paths = (source: string) => scriptEndpoints(source).map((r) => r.path);

  it('finds API paths and the parameters in them', () => {
    const source =
      'search(t){return this.http.get(`${this.host}/rest/products/search?q=${t}`)}' +
      'get(){return fetch("/api/users/"+id)} h=this.host+"/api/Cards";axios.get("/me")';
    expect(scriptEndpoints(source)).toEqual([
      { path: '/rest/products/search', method: 'GET', params: ['q'] },
      { path: '/api/users/1', method: 'GET', params: [] },
      { path: '/api/Cards', method: 'GET', params: [] },
      { path: '/me', method: 'GET', params: [] },
    ]);
  });

  it('skips writes, actions, assets and strings that are not requests', () => {
    expect(
      paths(
        'http.post("/api/orders",x);fetch("/api/pay",{method:"POST"});http.delete(`/api/u/${i}`);' +
          'fetch("/api/logout");fetch("/api/change-password?new=x");a="/about";b="/api/x.png";' +
          'c="//cdn.example/api/x";d="</div>"',
      ),
    ).toEqual([]);
  });

  it('scans what a single-page app calls, past the 64 KB body limit', async () => {
    const bundle = `${'/* padding */'.repeat(8000)};fetch("/api/find?term="+q);fetch("/api/gone")`;
    const report = await run(
      (req, res) => {
        const path = pathOf(req);
        if (path === '/') return send(res, 200, 'text/html', '<script src="/app.js"></script>');
        if (path === '/app.js') return send(res, 200, 'text/javascript', bundle);
        if (path === '/api/find') {
          const term = new URL(req.url!, 'http://x').searchParams.get('term') ?? '';
          return term.includes("'")
            ? json(res, 500, { error: 'SQLITE_ERROR: near "\'": syntax error' })
            : json(res, 200, []);
        }
        send(res, 404, 'text/html', 'no');
      },
      { checks: ['sql-injection'] },
    );
    expect(report.findings.map((f) => f.title)).toEqual([
      expect.stringContaining('/api/find') as string,
    ]);
    expect(report.config.routes.map((r) => r.path)).not.toContain('/api/gone');
  });

  it('finds a key deep inside a large bundle', async () => {
    const key = `AKIA${'ABCDEFGHIJKLMNOP'}`;
    const report = await run(
      (req, res) =>
        pathOf(req) === '/app.js'
          ? send(res, 200, 'text/javascript', `${'x;'.repeat(50_000)}k="${key}"`)
          : send(res, 200, 'text/html', '<script src="/app.js"></script>'),
      { checks: ['secrets'], routes: ['/'] },
    );
    expect(report.findings.map((f) => f.checkId)).toEqual(['secrets']);
  });
});

describe('swagger-ui-express', () => {
  it('reads the document out of the init script', async () => {
    const doc = { openapi: '3.0.0', info: { title: 'a "}" b' }, paths: { '/orders': { get: {} } } };
    const report = await run(
      (req, res) =>
        pathOf(req) === '/api-docs/swagger-ui-init.js'
          ? send(
              res,
              200,
              'text/javascript',
              `var o = {"swaggerDoc": ${JSON.stringify(doc)}, "x": 1}`,
            )
          : json(res, pathOf(req) === '/orders' ? 200 : 404, {}),
      { checks: ['cookies'] },
    );
    expect(report.config.routes.map((r) => r.path)).toContain('/orders');
  });
});

describe('awkward servers', () => {
  it('scans an app on a port fetch refuses to use', async () => {
    const server = createServer((_req, res) => res.setHeader('set-cookie', 'sid=1').end('hi'));
    const port = await [10080, 6697, 6669, 6000].reduce<Promise<number>>(
      async (found, candidate) =>
        (await found) ||
        new Promise((resolve) => {
          server.once('error', () => resolve(0));
          server.listen(candidate, '127.0.0.1', () => resolve(candidate));
        }),
      Promise.resolve(0),
    );
    expect(port).toBeGreaterThan(0);
    const target = `http://127.0.0.1:${port}`;
    const report = await scan({ target, checks: ['cookies'] }, { logger: silentLogger });
    server.close();
    expect(report.complete).toBe(true);
    expect(report.findings.length).toBeGreaterThan(0);
  });

  it('keeps a response that ends before its content-length', async () => {
    const report = await run(
      (req, res) => {
        const host = String(req.headers['x-forwarded-host'] ?? req.headers.host);
        res.writeHead(200, { 'content-type': 'text/html', 'content-length': '5000' });
        res.write(`<a href="http://${host}/reset">x</a>`);
        setTimeout(() => res.destroy(), 20);
      },
      { checks: ['host-header'], routes: ['/'] },
    );
    expect(report.complete).toBe(true);
    expect(report.findings.map((f) => f.checkId)).toContain('host-header');
  });

  it('does not wait forever for an event stream', async () => {
    const report = await run(
      (_req, res) => {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'x-powered-by': 'Express' });
        res.write('data: 1\n\n');
      },
      { checks: ['info-disclosure', 'host-header'], routes: ['/events'], timeout: 200 },
    );
    expect(report.complete).toBe(true);
    expect(report.findings.length).toBeGreaterThan(0);
  });

  it('retries a GET once when the connection drops, but never a POST', async () => {
    const hits: Record<string, number> = {};
    const flaky: Handler = (req, res) => {
      const n = (hits[req.method!] = (hits[req.method!] ?? 0) + 1);
      if (n === 1) return void req.socket.destroy();
      json(res, 200, {});
    };
    expect((await run(flaky, { checks: ['cookies'], discover: false })).complete).toBe(true);
    expect(hits.GET).toBe(2);
    await fixture!.close();
    const routes = [
      { path: '/', method: 'GET' },
      { path: '/w', method: 'POST' },
    ];
    await run(flaky, { checks: ['cookies'], routes });
    expect(hits.POST).toBe(1);
  });
});

describe('repeated findings', () => {
  const page = '<form method="post" action="/save"><input name="a"></form>';
  const handler: Handler = (req, res) =>
    send(res, 200, 'text/html', `${page}<a href="/one">1</a><a href="/two">2</a>${req.method}`, {
      'set-cookie': 'sid=1',
    });

  it('keep one CSRF finding per listed route, as in 1.2', async () => {
    const report = await run(handler, { checks: ['csrf'], routes: ['/', '/one', '/two'] });
    expect(report.findings.map((f) => f.title)).toEqual([
      'POST form without CSRF token: /',
      'POST form without CSRF token: /one',
      'POST form without CSRF token: /two',
    ]);
  });

  it('share a group on discovered routes and keep their 1.2 fingerprints', async () => {
    const report = await run(handler, { checks: ['csrf'], crawl: true, routes: ['/', '/one'] });
    expect(report.findings.map((f) => [f.fingerprint.split(':').slice(-2)[0], f.group])).toEqual([
      ['/', undefined],
      ['/one', undefined],
      ['/two', '/save'],
    ]);
  });
});

describe('the session', () => {
  const secret = { headers: { authorization: 'Bearer SECRET' } };

  it('never leaves the target, even for a path that looks like a host', async () => {
    const seen: string[] = [];
    const other = await startFixture((req, res) => {
      seen.push(req.url!);
      json(res, 200, {});
    });
    const host = new URL(other.url).host;
    const own: string[] = [];
    await run(
      (req, res) => {
        own.push(req.url!);
        if (req.url === '/robots.txt') return send(res, 200, 'text/plain', `Disallow: //${host}/r`);
        send(res, 200, 'text/html', `<a href="${fixture!.url}//${host}/steal">x</a>`);
      },
      { auth: secret, checks: ['cookies', 'host-header'] },
    );
    await other.close();
    expect(seen).toEqual([]);
    expect(own).toContain(`//${host}/steal`);
  });

  it('is not ended by a logout route that robots.txt or a spec lists', async () => {
    const seen: string[] = [];
    await run(
      (req, res) => {
        seen.push(pathOf(req));
        if (pathOf(req) === '/robots.txt') {
          return send(res, 200, 'text/plain', 'Disallow: /logout\nDisallow: /users/sign_out');
        }
        if (pathOf(req) === '/openapi.json') {
          const paths = { '/auth/logout': { get: {}, post: {} }, '/find': { get: {} } };
          return json(res, 200, { openapi: '3.0.0', paths });
        }
        json(res, 200, {});
      },
      { auth: secret },
    );
    expect(seen).toContain('/find');
    expect(seen.filter((path) => /logout|sign_out/.test(path))).toEqual([]);
  });
});
