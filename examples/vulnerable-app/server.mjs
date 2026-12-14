// Deliberately vulnerable demo app. Don't deploy it. See README.md.
// Planted issues are tagged with the check that should catch them; "decoy"
// routes look suspicious but are safe.

import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

const SESSION_USER = { id: 7, name: 'alice', email: 'alice@example.test' };
const ITEMS = { 1: { id: 1, name: 'Widget' }, 2: { id: 2, name: 'Gadget' } };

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

const GRAPHQL_SCHEMA = {
  data: { __schema: { queryType: { name: 'Query' }, mutationType: { name: 'Mutation' } } },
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

  return (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;
    const authed = req.headers.authorization === 'Bearer demo-token';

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
      return html(200, page('Sign in', '<h1>Sign in</h1><form method="post"></form>'), {
        'set-cookie': cookie,
      });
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
    if (path === '/api/me') {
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
    if (path === '/graphql' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const introspection = body.includes('__schema');
        if (introspection && hardened) {
          return json(400, { errors: [{ message: 'Introspection is disabled' }] });
        }
        if (introspection) return json(200, GRAPHQL_SCHEMA);
        return json(200, { data: null });
      });
      return;
    }

    // exposed-resources
    if (vulnerable && path === '/.env') return send(200, 'text/plain', FAKE_ENV);
    if (vulnerable && path === '/.git/config') return send(200, 'text/plain', FAKE_GIT_CONFIG);

    if (path === '/app.js') return send(200, 'text/javascript', 'console.log("hi")');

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
