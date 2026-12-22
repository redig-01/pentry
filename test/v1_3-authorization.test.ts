import type { IncomingMessage, ServerResponse } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { silentLogger } from '../src/logger.js';
import { scan } from '../src/scanner.js';
import type { PentryConfig } from '../src/types.js';
import { startFixture, type Fixture, type Handler } from './fixture-server.js';

let fixture: Fixture | undefined;

afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
});

async function run(handler: Handler, checks: string[], extra: Partial<PentryConfig> = {}) {
  fixture = await startFixture(handler);
  return scan({ target: fixture.url, checks, ...extra }, { logger: silentLogger });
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
    req.on('end', () => {
      try {
        resolve(JSON.parse(raw || '{}'));
      } catch {
        resolve(Object.fromEntries(new URLSearchParams(raw)));
      }
    });
  });
const userOf = (req: IncomingMessage) =>
  ({ 'Bearer a': 'alice', 'Bearer b': 'bob', 'Bearer root': 'root' })[
    req.headers.authorization ?? ''
  ];
const identities = {
  alice: { headers: { authorization: 'Bearer a' } },
  bob: { headers: { authorization: 'Bearer b' } },
  root: { headers: { authorization: 'Bearer root' } },
};

describe('method confusion', () => {
  const app =
    (postOpen: boolean): Handler =>
    (req, res) => {
      if (pathOf(req) !== '/notes') return json(res, 404, {});
      if (req.method === 'POST' && postOpen) return json(res, 201, { id: 1 });
      if (!userOf(req)) return json(res, 401, { error: 'unauthorized' });
      json(res, 200, []);
    };
  const routes = [
    { path: '/notes', protected: true },
    { path: '/notes', method: 'POST' },
  ];

  it('flags a write method left open on a protected path', async () => {
    const report = await run(app(true), ['access-control'], { routes });
    expect(report.findings.map((f) => f.title)).toEqual([
      'POST /notes works without authentication; GET requires it',
    ]);
  });

  it('passes when every method checks auth', async () => {
    const report = await run(app(false), ['access-control'], { routes });
    expect(report.findings).toEqual([]);
  });

  it('never sends a discovered DELETE', async () => {
    const methods: string[] = [];
    await run(
      (req, res) => {
        methods.push(req.method!);
        if (pathOf(req) === '/openapi.json') {
          return json(res, 200, { openapi: '3.0.0', paths: { '/notes': { get: {}, delete: {} } } });
        }
        if (!userOf(req)) return json(res, 401, {});
        json(res, 200, []);
      },
      ['access-control'],
      { policies: [{ match: '/notes', protected: true }] },
    );
    expect(methods).not.toContain('DELETE');
  });
});

describe('vertical privilege escalation', () => {
  it('checks every identity a policy leaves out', async () => {
    const report = await run(
      (req, res) => {
        if (!userOf(req)) return json(res, 401, {});
        if (pathOf(req) === '/admin/stats' && userOf(req) !== 'bob') return json(res, 200, {});
        json(res, 403, {});
      },
      ['access-control'],
      {
        routes: ['/admin/stats', '/admin/audit'],
        identities,
        policies: [{ match: '/admin/**', allow: ['root'] }],
      },
    );
    expect(report.findings.map((f) => f.title)).toEqual([
      'Broken authorization: "alice" can access /admin/stats',
      'Allowed identity "root" could not access /admin/audit (403)',
    ]);
  });
});

describe('list endpoint leaks', () => {
  const invoices = [
    { id: 1, owner: 'alice' },
    { id: 2, owner: 'bob' },
  ];
  const app =
    (filtered: boolean): Handler =>
    (req, res) => {
      const user = userOf(req);
      if (!user) return json(res, 401, {});
      if (pathOf(req) === '/invoices') {
        const rows = filtered ? invoices.filter((i) => i.owner === user) : invoices;
        return json(res, 200, { data: rows });
      }
      if (pathOf(req) === '/invoices/1') return json(res, user === 'alice' ? 200 : 403, {});
      json(res, 404, {});
    };
  const config = {
    routes: [{ path: '/invoices/1', allow: ['alice'] }],
    identities: { alice: identities.alice, bob: identities.bob },
  };

  it('flags an object a user cannot open but can see in the list', async () => {
    const report = await run(app(false), ['access-control'], config);
    expect(report.findings.map((f) => f.title)).toEqual([
      'List endpoint leaks objects: "bob" sees /invoices/1 in /invoices',
    ]);
    expect(report.findings[0]!.evidence!.response.excerpt).toContain('"owner":"alice"');
  });

  it('passes when lists are filtered by owner', async () => {
    const report = await run(app(true), ['access-control'], config);
    expect(report.findings).toEqual([]);
  });
});

describe('mass-assignment', () => {
  const route = { path: '/me', method: 'PATCH', allow: ['alice'], body: { name: 'x' } };

  it('flags fields that stick, puts them back, and reads them back', async () => {
    const profile: Record<string, unknown> = { id: 1, name: 'a', role: 'user', plan: 'free' };
    const writes: Array<Record<string, unknown>> = [];
    const report = await run(
      async (req, res) => {
        if (pathOf(req) !== '/me' || !userOf(req)) return json(res, 401, {});
        if (req.method === 'PATCH') {
          const data = await body(req);
          writes.push(data);
          for (const [k, v] of Object.entries(data)) if (k in profile) profile[k] = v;
        }
        json(res, 200, { user: profile });
      },
      ['mass-assignment'],
      { routes: [route], identities },
    );
    expect(report.findings.map((f) => [f.severity, f.title])).toEqual([
      ['high', 'Mass assignment on PATCH /me: role accepted'],
    ]);
    expect(report.findings[0]!.evidence!.response.excerpt).toContain('"role":"admin"');
    expect(profile.role).toBe('user');
  });

  it('ignores a server that echoes input without storing it', async () => {
    const report = await run(
      async (req, res) => {
        if (req.method === 'PATCH') return json(res, 200, { id: 1, ...(await body(req)) });
        json(res, 200, { id: 1, name: 'a', role: 'user' });
      },
      ['mass-assignment'],
      { routes: [route], identities },
    );
    expect(report.findings).toEqual([]);
  });

  it('only probes routes you list with a body', async () => {
    const methods: string[] = [];
    await run(
      (req, res) => {
        methods.push(req.method!);
        json(res, 200, {});
      },
      ['mass-assignment'],
      { routes: [{ path: '/me', method: 'PATCH' }] },
    );
    expect(methods).not.toContain('PATCH');
  });
});

describe('login recipes', () => {
  it('signs in with a form and uses the session cookie', async () => {
    const report = await run(
      async (req, res) => {
        if (pathOf(req) === '/login') {
          const data = await body(req);
          if (data.user === 'carol' && data.pass === 'pw') {
            return json(res, 200, {}, { 'set-cookie': 'sid=abc; HttpOnly; SameSite=Lax' });
          }
          return json(res, 401, {});
        }
        json(res, req.headers.cookie === 'sid=abc' ? 200 : 401, {});
      },
      ['access-control'],
      {
        routes: [{ path: '/private', allow: ['carol'] }],
        identities: {
          carol: {
            login: { path: '/login', body: { user: 'carol', pass: 'pw' }, contentType: 'form' },
          },
        },
      },
    );
    expect(report.findings).toEqual([]);
    expect(report.config.identities.carol).toEqual({ cookie: 'sid=abc' });
  });

  it('picks a token out of a JSON response', async () => {
    const report = await run(
      (req, res) => {
        if (pathOf(req) === '/auth') return json(res, 200, { data: { accessToken: 't0k' } });
        json(res, 200, {});
      },
      ['info-disclosure'],
      { identities: { dan: { login: { path: '/auth', body: { u: 'dan' } } } }, discover: false },
    );
    expect(report.config.identities.dan).toEqual({ headers: { authorization: 'Bearer t0k' } });
  });

  it('fails the scan when a login does not work', async () => {
    await expect(
      run((_req, res) => json(res, 401, {}), ['info-disclosure'], {
        identities: { dan: { login: { path: '/auth', body: {} } } },
      }),
    ).rejects.toThrow('identities.dan: login at /auth returned 401');
  });

  it('accepts a bearer shorthand', async () => {
    const report = await run((_req, res) => json(res, 200, {}), ['info-disclosure'], {
      identities: { eve: { bearer: 'xyz' } },
      discover: false,
    });
    expect(report.config.identities.eve).toEqual({ headers: { authorization: 'Bearer xyz' } });
  });
});

describe('session', () => {
  function tokenApp(revokes: boolean): Handler {
    const live = new Set<string>();
    let n = 0;
    return async (req, res) => {
      const token = (req.headers.authorization ?? '').replace('Bearer ', '');
      if (pathOf(req) === '/login') {
        const t = `tok${++n}`;
        live.add(t);
        return json(res, 200, { token: t });
      }
      if (pathOf(req) === '/logout') {
        if (revokes) live.delete(token);
        return json(res, 204, {});
      }
      json(res, live.has(token) ? 200 : 401, {});
    };
  }
  const config = {
    identities: {
      zoe: {
        login: { path: '/login', body: { email: 'z@example.test' } },
        logout: '/logout',
        check: '/me',
      },
    },
    discover: false as const,
  };

  it('flags a token that still works after logout', async () => {
    const report = await run(tokenApp(false), ['session'], config);
    expect(report.findings.map((f) => f.title)).toEqual([
      'Session still valid after logout ("zoe")',
    ]);
  });

  it('passes when logout revokes the token', async () => {
    const report = await run(tokenApp(true), ['session'], config);
    expect(report.findings).toEqual([]);
  });
});

describe('user-enumeration', () => {
  const identitiesFor = (path: string) => ({
    sam: { login: { path, body: { email: 'sam@example.test', password: 'pw' } } },
  });

  it('flags different answers for real and unknown accounts', async () => {
    const report = await run(
      async (req, res) => {
        const data = await body(req);
        if (data.password === 'pw') return json(res, 200, { token: 't' });
        if (data.email === 'sam@example.test') return json(res, 401, { error: 'Wrong password' });
        json(res, 401, { error: 'Unknown user' });
      },
      ['user-enumeration'],
      { identities: identitiesFor('/login'), discover: false },
    );
    expect(report.findings.map((f) => f.title)).toEqual([
      'User enumeration: login at /login reveals which accounts exist',
    ]);
    expect(report.findings[0]!.description).toContain('real: 401 {"error":"Wrong password"}');
  });

  it('ignores bodies that differ only by timestamps and the echoed email', async () => {
    let n = 0;
    const report = await run(
      async (req, res) => {
        const data = await body(req);
        if (data.password === 'pw') return json(res, 200, { token: 't' });
        json(res, 401, { error: `Invalid login for ${data.email}`, at: Date.now() + ++n });
      },
      ['user-enumeration'],
      { identities: identitiesFor('/login'), discover: false },
    );
    expect(report.findings).toEqual([]);
  });
});
