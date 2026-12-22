// Deliberately vulnerable demo app. Don't deploy it. See README.md.
// Planted issues are tagged with the check that should catch them; "decoy"
// routes look suspicious but are safe.

import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

const SESSION_USER = { id: 7, name: 'alice', email: 'alice@example.test' };
const ITEMS = { 1: { id: 1, name: 'Widget' }, 2: { id: 2, name: 'Gadget' } };
const INVOICES = [
  { id: 1, owner: 'alice', total: 249 },
  { id: 2, owner: 'bob', total: 80 },
];
const USERS = [
  { id: 7, email: 'alice@example.test' },
  { id: 8, email: 'bob@example.test' },
];

const FAKE_ENV = `DATABASE_URL=postgres://app:hunter2@db.internal:5432/app
STRIPE_SECRET_KEY=sk_test_not_a_real_key
SESSION_SECRET=keyboard-cat
`;

const FAKE_GIT_CONFIG = `[core]
\trepositoryformatversion = 0
\tbare = false
[remote "origin"]
\turl = git@github.com:example/vulnerable-app.git
`;

const FAKE_NPMRC = `//registry.npmjs.org/:_authToken=npm_demo_token_1234567890
`;

const GRAPHQL_SCHEMA = {
  data: { __schema: { queryType: { name: 'Query' }, mutationType: { name: 'Mutation' } } },
};

// Built at runtime so secret scanners don't flag the repo itself.
const FAKE_STRIPE_KEY = ['sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc'].join('_');

const b64url = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const jwt = (header, payload, signature = '') =>
  `${b64url(header)}.${b64url(payload)}.${signature}`;

const SOURCE_MAP = {
  version: 3,
  file: 'app.js',
  sources: ['src/app.ts', 'src/admin/routes.ts'],
  sourcesContent: ['// admin routes live at /internal/admin', 'export const routes = [];'],
  names: [],
  mappings: 'AAAA',
};

const HARDENING_HEADERS = {
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'geolocation=(), camera=(), microphone=()',
  'cross-origin-opener-policy': 'same-origin',
};

const escapeHtml = (s) =>
  s.replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );

function readBody(req, done) {
  let raw = '';
  req.on('data', (c) => (raw += c));
  req.on('end', () => {
    let data;
    try {
      data = JSON.parse(raw || '{}');
    } catch {
      data = Object.fromEntries(new URLSearchParams(raw));
    }
    done(data && typeof data === 'object' ? data : {});
  });
}

function parseCookies(header = '') {
  return Object.fromEntries(
    header
      .split(';')
      .map((c) => c.trim().split('='))
      .filter(([k]) => k),
  );
}

function page(title, body) {
  return `<!doctype html>
<html>
<head><meta charset="utf-8"><title>${title}</title></head>
<body>
<nav><a href="/">Home</a> · <a href="/search">Search</a> · <a href="/profile">Profile</a></nav>
${body}
</body>
</html>`;
}

export function createApp({ hardened = false } = {}) {
  const vulnerable = !hardened;
  // bob signs in with a password and gets a session cookie; the others use bearer tokens.
  const accounts = { 'bob@example.test': { user: 'bob', password: 'bob-pw' } };
  const sessions = new Map();
  let issued = 0;
  const newSid = (prefix) => `${prefix}-${++issued}-${Math.random().toString(36).slice(2, 10)}`;
  const sessionCookie = (sid) => `sid=${sid}; Path=/; HttpOnly; SameSite=Lax`;
  const profiles = {
    alice: { id: 7, name: 'alice', role: 'user', verified: false },
    bob: { id: 8, name: 'bob', role: 'user', verified: false },
    admin: { id: 1, name: 'admin', role: 'admin', verified: true },
  };

  return (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;
    const authHeader = req.headers.authorization;
    const cookies = parseCookies(req.headers.cookie);
    const bearer = {
      'Bearer alice-token': 'alice',
      'Bearer bob-token': 'bob',
      'Bearer admin-token': 'admin',
      'Bearer demo-token': 'admin',
    };
    const user = bearer[authHeader] ?? sessions.get(cookies.sid) ?? null;
    const authed = user !== null;
    const isAlice = user === 'alice';
    const isAdmin = user === 'admin';

    const send = (status, type, body, headers = {}) => {
      const base = hardened
        ? { ...HARDENING_HEADERS }
        : // info-disclosure
          { server: 'Apache/2.4.29 (Ubuntu)', 'x-powered-by': 'Express' };
      res.writeHead(status, { ...base, 'content-type': type, ...headers });
      res.end(body);
    };
    const html = (status, body, headers) =>
      send(status, 'text/html; charset=utf-8', body, { 'cache-control': 'no-store', ...headers });
    const json = (status, data, headers) =>
      send(status, 'application/json', JSON.stringify(data), {
        'cache-control': 'no-store',
        ...headers,
      });

    // http-methods: TRACE echoes the request.
    if (req.method === 'TRACE' || req.method === 'TRACK') {
      if (vulnerable) {
        const lines = Object.entries(req.headers).map(([k, v]) => `${k}: ${v}`);
        return send(
          200,
          'message/http',
          `${req.method} ${req.url} HTTP/1.1\r\n${lines.join('\r\n')}\r\n`,
        );
      }
      return send(405, 'text/plain', 'Method Not Allowed', { allow: 'GET, POST' });
    }

    if (path === '/') {
      // cookies: no HttpOnly/SameSite, and a __Host- cookie without Secure.
      // subresource-integrity: third-party script with no integrity hash.
      const cookies = vulnerable
        ? ['session=s3cr3t-session-id; Path=/', '__Host-prefs=dark; Path=/; HttpOnly; SameSite=Lax']
        : ['session=s3cr3t-session-id; Path=/; HttpOnly; SameSite=Lax'];
      const script = vulnerable
        ? '<script src="https://cdn.example.com/analytics.js"></script>'
        : '<script src="https://cdn.example.com/analytics.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" crossorigin="anonymous"></script>';
      // decoy: same-origin script needs no SRI.
      return html(
        200,
        page(
          'Acme Store',
          `<h1>Acme Store</h1><p>Welcome back.</p>${script}<script src="/app.js"></script>`,
        ),
        { 'set-cookie': cookies },
      );
    }

    // reflected-input: q is echoed unencoded.
    if (path === '/search') {
      const q = url.searchParams.get('q') ?? '';
      const shown = vulnerable ? q : escapeHtml(q);
      return html(200, page('Search', `<h1>Results for ${shown}</h1><p>No results.</p>`));
    }

    // reflected-input: name is echoed unencoded.
    if (path === '/greet') {
      const name = url.searchParams.get('name') ?? 'stranger';
      return html(200, page('Hello', `<h1>Hello, ${vulnerable ? name : escapeHtml(name)}</h1>`));
    }

    // cookies: no HttpOnly/SameSite.
    if (path === '/login') {
      const cookie = vulnerable
        ? 'remember_token=r3m3mb3r; Path=/'
        : 'remember_token=r3m3mb3r; Path=/; HttpOnly; SameSite=Lax';
      // csrf: the form has no token and the cookies have no SameSite.
      const token = vulnerable ? '' : '<input type="hidden" name="csrf_token" value="t0k3n">';
      return html(200, page('Sign in', `<h1>Sign in</h1><form method="post">${token}</form>`), {
        'set-cookie': cookie,
      });
    }

    // open-redirect: next is followed wherever it points.
    if (path === '/go') {
      const next = url.searchParams.get('next') ?? '/';
      const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/';
      res.writeHead(302, { location: vulnerable ? next : safe, 'cache-control': 'no-store' });
      return res.end();
    }

    // host-header: the reset link is built from X-Forwarded-Host / Host.
    if (path === '/reset') {
      const host = vulnerable
        ? (req.headers['x-forwarded-host'] ?? req.headers.host)
        : 'acme-store.example';
      return html(
        200,
        page(
          'Reset password',
          `<p>We sent <a href="http://${host}/reset/confirm?t=abc">a link</a>.</p>`,
        ),
      );
    }

    // template-injection: {{a*b}} in title is evaluated.
    if (path === '/card') {
      const title = escapeHtml(url.searchParams.get('title') ?? 'Gift card');
      const rendered = vulnerable
        ? title.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, (_, a, b) => String(a * b))
        : title;
      return html(200, page('Card', `<h1>${rendered}</h1>`));
    }

    // security-headers: CSP allows inline scripts, eval and any https: host.
    if (path === '/dashboard') {
      const csp = vulnerable
        ? "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:"
        : HARDENING_HEADERS['content-security-policy'];
      return html(200, page('Dashboard', '<h1>Dashboard</h1>'), {
        'content-security-policy': csp,
      });
    }

    // sql-injection: a quote in id breaks the query.
    if (path === '/api/products') {
      const id = url.searchParams.get('id');
      if (!id) return json(200, Object.values(ITEMS));
      if (/['"]/.test(id)) {
        if (vulnerable) {
          return json(500, { error: `SQLITE_ERROR: unrecognized token: "'${id}'"` });
        }
        return json(404, { error: 'not found' });
      }
      return ITEMS[id] ? json(200, ITEMS[id]) : json(404, { error: 'not found' });
    }

    // cors: the allowlist only checks the prefix, so http://host.evil.example passes.
    if (path === '/api/orders') {
      const origin = req.headers.origin ?? '';
      const own = `http://${req.headers.host}`;
      const allowed = vulnerable ? origin.startsWith(own) : origin === own;
      return json(200, [{ id: 1, total: 42 }], {
        vary: 'Origin',
        ...(allowed
          ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' }
          : {}),
      });
    }

    // jwt: unsigned, never expires, and carries the password hash.
    if (path === '/api/token') {
      const token = vulnerable
        ? jwt({ alg: 'none', typ: 'JWT' }, { sub: '7', role: 'user', password: 'bcrypt$2b$10$x' })
        : jwt(
            { alg: 'HS256', typ: 'JWT' },
            { sub: '7', role: 'user', exp: 1893456000 },
            'c2lnbmF0dXJlLW5vdC12ZXJpZmllZC1oZXJl',
          );
      return json(200, { token });
    }

    // cors: preflight reflects any Origin with credentials.
    // error-disclosure: bad JSON returns the stack trace.
    if (path === '/api/feedback' && (req.method === 'POST' || req.method === 'OPTIONS')) {
      if (req.method === 'OPTIONS') {
        const origin = req.headers.origin;
        if (vulnerable && origin) {
          return send(204, 'text/plain', undefined, {
            'access-control-allow-origin': origin,
            'access-control-allow-credentials': 'true',
            'access-control-allow-methods': 'POST',
          });
        }
        return send(204, 'text/plain', undefined, { allow: 'POST, OPTIONS' });
      }
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        try {
          JSON.parse(body);
          return json(202, { received: true });
        } catch (error) {
          if (vulnerable) return send(400, 'text/plain', String(error.stack));
          return json(400, { error: 'invalid JSON' });
        }
      });
      return;
    }

    // decoy: q is echoed HTML-encoded.
    if (path === '/profile') {
      const q = url.searchParams.get('q') ?? '';
      return html(200, page('Profile', `<h1>Profile</h1><p>Last search: ${escapeHtml(q)}</p>`));
    }

    // cache-control: user JSON with no Cache-Control.
    // cors: any Origin reflected with credentials.
    // jsonp: callback wraps the user's data.
    if (path === '/api/me') {
      const callback = url.searchParams.get('callback');
      if (vulnerable && callback) {
        return send(
          200,
          'application/javascript',
          `/**/${callback}(${JSON.stringify(SESSION_USER)})`,
        );
      }
      if (vulnerable) {
        const origin = req.headers.origin;
        return send(200, 'application/json', JSON.stringify(SESSION_USER), {
          ...(origin
            ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' }
            : {}),
        });
      }
      return json(200, SESSION_USER, { vary: 'Origin' });
    }

    // decoy: wildcard CORS without credentials.
    if (path === '/api/public') {
      return json(200, { status: 'ok', version: '3.2.1' }, { 'access-control-allow-origin': '*' });
    }

    // access-control: no auth check.
    if (path === '/api/admin') {
      if (vulnerable || authed) return json(200, { users: ['alice', 'bob'], revenue: 120394 });
      return json(401, { error: 'unauthorized' });
    }

    // decoy: auth enforced.
    if (path === '/api/account') {
      if (authed) return json(200, SESSION_USER);
      return json(401, { error: 'unauthorized' });
    }

    // nosql-injection: accepts Mongo-style {$ne} objects instead of validating strings.
    if (path === '/api/auth/login' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        let data;
        try {
          data = JSON.parse(body || '{}');
        } catch {
          return json(400, { error: 'invalid JSON' });
        }
        const { username, password } = data ?? {};
        const matches = (val, expected) => {
          if (typeof val === 'string') return val === expected;
          if (vulnerable && val && typeof val === 'object' && '$ne' in val) {
            return val.$ne !== expected;
          }
          return false;
        };
        if (matches(username, 'admin') && matches(password, 's3cr3t-pw')) {
          return json(200, { token: 'demo-session', user: 'admin' });
        }
        return json(401, { error: 'invalid credentials' });
      });
      return;
    }

    // access-control (BOLA/IDOR): invoice belongs to alice; vulnerable lets bob read it.
    if (path === '/api/invoices/1') {
      if (!authed) return json(401, { error: 'unauthorized' });
      if (vulnerable || isAlice || isAdmin) {
        return json(200, { id: 1, owner: 'alice', total: 249 });
      }
      return json(403, { error: 'forbidden' });
    }

    // error-disclosure: unknown IDs crash and return the stack trace.
    if (path === '/api/items' || path.startsWith('/api/items/')) {
      const id = path.split('/')[3];
      if (!id) return json(200, Object.values(ITEMS));
      try {
        return json(200, { id: ITEMS[id].id, name: ITEMS[id].name });
      } catch (error) {
        if (vulnerable) return send(500, 'text/plain', String(error.stack));
        return json(404, { error: 'not found' });
      }
    }

    // graphql-introspection
    // graphql-injection: the product resolver builds SQL from its argument.
    // access-control: the users query skips the auth check.
    if (path === '/graphql' && req.method === 'POST') {
      return readBody(req, (data) => {
        const query = String(data.query ?? '');
        const vars = data.variables ?? {};
        if (query.includes('__schema')) {
          if (hardened) return json(400, { errors: [{ message: 'Introspection is disabled' }] });
          return json(200, GRAPHQL_SCHEMA);
        }
        if (/\bproduct\s*\(/.test(query)) {
          const name = String(vars.name ?? '');
          if (vulnerable && /['"]/.test(name)) {
            return json(200, {
              data: { product: null },
              errors: [{ message: `SQLITE_ERROR: unrecognized token: "'${name}'"` }],
            });
          }
          const found = Object.values(ITEMS).find((item) => item.name === name);
          return json(200, { data: { product: found ? { __typename: 'Product' } : null } });
        }
        if (/\busers\b/.test(query)) {
          if (vulnerable || authed) {
            return json(200, { data: { users: USERS.map(() => ({ __typename: 'User' })) } });
          }
          return json(200, { data: { users: null }, errors: [{ message: 'Not authorized' }] });
        }
        if (/\bme\b/.test(query)) {
          return json(200, { data: { me: authed ? { __typename: 'User' } : null } });
        }
        return json(200, { data: null });
      });
    }

    // session: GET hands out an anonymous session ID.
    if (path === '/api/session' && req.method === 'GET') {
      const sid = newSid('anon');
      sessions.set(sid, null);
      return json(200, { authenticated: false }, { 'set-cookie': sessionCookie(sid) });
    }

    // user-enumeration: unknown emails get their own error.
    // session: signing in keeps the session ID the browser already had (fixation).
    if (path === '/api/session' && req.method === 'POST') {
      return readBody(req, (data) => {
        const account = accounts[data.email];
        if (!account || account.password !== data.password) {
          if (vulnerable && !account) return json(404, { error: 'No account with that email' });
          if (vulnerable) return json(401, { error: 'Wrong password' });
          return json(401, { error: 'Invalid email or password' });
        }
        if (vulnerable && sessions.has(cookies.sid)) {
          sessions.set(cookies.sid, account.user);
          return json(200, { ok: true });
        }
        const sid = newSid('s');
        sessions.set(sid, account.user);
        return json(200, { ok: true }, { 'set-cookie': sessionCookie(sid) });
      });
    }

    // session: logout clears the cookie but not the server-side session.
    if (path === '/api/logout' && req.method === 'POST') {
      if (hardened) sessions.delete(cookies.sid);
      return json(200, { ok: true }, { 'set-cookie': 'sid=; Path=/; Max-Age=0; HttpOnly' });
    }

    // session: changing the password leaves other sessions signed in.
    if (path === '/api/password' && req.method === 'POST') {
      const signedIn = sessions.get(cookies.sid);
      const account = Object.values(accounts).find((a) => a.user === signedIn);
      if (!account) return json(401, { error: 'unauthorized' });
      return readBody(req, (data) => {
        if (data.current !== account.password || typeof data.next !== 'string') {
          return json(400, { error: 'current password is wrong' });
        }
        account.password = data.next;
        if (hardened) {
          for (const [sid, owner] of sessions) {
            if (owner === account.user && sid !== cookies.sid) sessions.delete(sid);
          }
        }
        return json(200, { ok: true });
      });
    }

    // user-enumeration: password reset says whether the account exists.
    if (path === '/api/password/forgot' && req.method === 'POST') {
      return readBody(req, (data) => {
        if (vulnerable && !accounts[data.email]) {
          return json(404, { error: 'No account with that email' });
        }
        return json(200, { message: 'If that account exists, we sent a reset link.' });
      });
    }

    // access-control (method confusion): GET checks auth, POST doesn't.
    if (path === '/api/reports') {
      if (req.method === 'POST') {
        if (hardened && !authed) return json(401, { error: 'unauthorized' });
        return json(201, { id: 3, created: true });
      }
      if (!authed) return json(401, { error: 'unauthorized' });
      return json(200, [{ id: 1, title: 'Q3 revenue' }]);
    }

    // access-control (vertical): any signed-in user can list users, not just admins.
    if (path === '/api/admin/users') {
      if (!authed) return json(401, { error: 'unauthorized' });
      if (vulnerable || isAdmin) return json(200, USERS);
      return json(403, { error: 'forbidden' });
    }

    // access-control (list leak): every invoice comes back, not just the caller's.
    if (path === '/api/invoices') {
      if (!authed) return json(401, { error: 'unauthorized' });
      return json(200, vulnerable || isAdmin ? INVOICES : INVOICES.filter((i) => i.owner === user));
    }

    // mass-assignment: PATCH copies any field the profile has, role included.
    if (path === '/api/profile') {
      if (!authed) return json(401, { error: 'unauthorized' });
      const profile = profiles[user];
      if (req.method !== 'PATCH') return json(200, profile);
      return readBody(req, (data) => {
        for (const [key, value] of Object.entries(data)) {
          const writable = vulnerable ? key in profile && key !== 'id' : key === 'name';
          if (writable) profile[key] = value;
        }
        return json(200, profile);
      });
    }

    // exposed-resources
    if (vulnerable && path === '/.env') return send(200, 'text/plain', FAKE_ENV);
    if (vulnerable && path === '/.git/config') return send(200, 'text/plain', FAKE_GIT_CONFIG);
    if (vulnerable && path === '/.git/HEAD')
      return send(200, 'text/plain', 'ref: refs/heads/main\n');
    if (vulnerable && path === '/backup.sql') {
      return send(200, 'application/sql', '-- MySQL dump 10.13\nCREATE TABLE users (id int);\n');
    }
    if (vulnerable && path === '/.npmrc') {
      return send(200, 'text/plain', FAKE_NPMRC);
    }

    // secrets: a live Stripe key in the bundle. source-maps: the map is public.
    if (path === '/app.js') {
      const code = vulnerable
        ? `const stripe = Stripe("${FAKE_STRIPE_KEY}");\n//# sourceMappingURL=app.js.map\n`
        : 'console.log("hi")\n';
      return send(200, 'text/javascript', code);
    }
    if (vulnerable && path === '/app.js.map') return json(200, SOURCE_MAP);

    // decoy: SPA fallback returns 200 for every unknown path, /.env included.
    return html(200, page('Acme Store', '<div id="root">Page not found</div>'));
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const hardened = process.argv.includes('--hardened') || process.env.HARDENED === '1';
  const port = Number(process.env.PORT ?? 4000);
  createServer(createApp({ hardened })).listen(port, '127.0.0.1', () => {
    console.log(
      `vulnerable-app (${hardened ? 'hardened' : 'vulnerable'}) on http://localhost:${port}`,
    );
  });
}
