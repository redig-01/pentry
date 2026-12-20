import type { IncomingMessage, ServerResponse } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { scan } from '../src/scanner.js';
import { silentLogger } from '../src/logger.js';
import { cspIssues } from '../src/checks/security-headers.js';
import { findInsecureForms } from '../src/checks/transport-security.js';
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

const query = (req: IncomingMessage) => new URL(req.url ?? '/', 'http://x').searchParams;
const html = (res: ServerResponse, body: string, headers: Record<string, string> = {}) => {
  res.writeHead(200, { 'content-type': 'text/html', ...headers });
  res.end(body);
};
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');

describe('open-redirect', () => {
  it('flags a Location header that follows the next parameter', async () => {
    const report = await run(
      (req, res) => {
        const next = query(req).get('next');
        if (next) res.writeHead(302, { location: next }).end();
        else html(res, 'home');
      },
      ['open-redirect'],
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('"next"');
  });

  it('catches protocol-relative bypasses of a scheme blocklist', async () => {
    const report = await run(
      (req, res) => {
        const next = query(req).get('next') ?? '/';
        res.writeHead(302, { location: /^https?:/.test(next) ? '/' : next }).end();
      },
      ['open-redirect'],
    );
    expect(report.findings).toHaveLength(1);
  });

  it('flags meta refresh redirects', async () => {
    const report = await run(
      (req, res) => {
        const to = query(req).get('url') ?? '/';
        html(res, `<meta http-equiv="refresh" content="0; url=${to}">`);
      },
      ['open-redirect'],
    );
    expect(report.findings).toHaveLength(1);
  });

  it('passes when only relative paths are followed', async () => {
    const report = await run(
      (req, res) => {
        const next = query(req).get('next') ?? '/';
        const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/';
        res.writeHead(302, { location: safe }).end();
      },
      ['open-redirect'],
    );
    expect(report.findings).toEqual([]);
  });
});

describe('host-header', () => {
  it('flags links built from Host and X-Forwarded-Host', async () => {
    const report = await run(
      (req, res) => {
        const host = req.headers['x-forwarded-host'] ?? req.headers.host;
        html(res, `<a href="http://${host}/reset?t=1">reset</a>`);
      },
      ['host-header'],
    );
    expect(report.findings.map((f) => f.title).sort()).toEqual([
      'Host header is trusted when building URLs',
      'X-Forwarded-Host header is trusted when building URLs',
    ]);
  });

  it('passes when links use a fixed base URL', async () => {
    const report = await run(
      (_req, res) => html(res, '<a href="https://app.example/reset">reset</a>'),
      ['host-header'],
    );
    expect(report.findings).toEqual([]);
  });
});

describe('cors look-alike and null origins', () => {
  it('flags a credentialed "null" origin', async () => {
    const report = await run(
      (req, res) => {
        const headers: Record<string, string> = { 'content-type': 'application/json' };
        if (req.headers.origin === 'null') {
          headers['access-control-allow-origin'] = 'null';
          headers['access-control-allow-credentials'] = 'true';
        }
        res.writeHead(200, headers).end('{}');
      },
      ['cors'],
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      title: 'CORS trusts the "null" origin',
      severity: 'high',
    });
  });

  it('flags an allowlist that matches on a suffix', async () => {
    const report = await run(
      (req, res) => {
        const origin = req.headers.origin ?? '';
        const headers: Record<string, string> = { 'content-type': 'application/json' };
        if (origin.endsWith(req.headers.host ?? '-'))
          headers['access-control-allow-origin'] = origin;
        res.writeHead(200, headers).end('{}');
      },
      ['cors'],
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      title: 'CORS allowlist accepts look-alike origins',
      severity: 'low',
    });
  });

  it('passes an exact-match allowlist', async () => {
    const report = await run(
      (req, res) => {
        const own = `http://${req.headers.host}`;
        const headers: Record<string, string> = {
          'content-type': 'application/json',
          vary: 'Origin',
        };
        if (req.headers.origin === own) {
          headers['access-control-allow-origin'] = own;
          headers['access-control-allow-credentials'] = 'true';
        }
        res.writeHead(200, headers).end('{}');
      },
      ['cors'],
    );
    expect(report.findings).toEqual([]);
  });

  it('flags dynamic CORS responses missing Vary: Origin and ignores static headers', async () => {
    const report = await run(
      (req, res) => {
        const own = `http://${req.headers.host}`;
        const headers: Record<string, string> = { 'content-type': 'application/json' };
        if (req.url === '/dynamic' && req.headers.origin === own) {
          headers['access-control-allow-origin'] = own;
        }
        if (req.url === '/static') {
          headers['access-control-allow-origin'] = '*';
        }
        res.writeHead(200, headers).end('{}');
      },
      ['cors'],
      { routes: ['/dynamic', '/static'] },
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      severity: 'low',
      title: 'Dynamic CORS response missing Vary: Origin header',
    });
    expect(new URL(report.findings[0]!.target).pathname).toBe('/dynamic');
  });
});

describe('weak CSP', () => {
  it('lists what makes a policy weak', () => {
    expect(cspIssues("default-src 'self'")).toEqual([]);
    expect(
      cspIssues("script-src 'self' 'unsafe-inline' 'unsafe-eval' *").map((i) => i.text),
    ).toEqual([
      "script-src allows 'unsafe-inline'",
      'script-src allows *',
      "script-src allows 'unsafe-eval'",
    ]);
    expect(cspIssues("script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic' https:")).toEqual([]);
    expect(cspIssues("img-src 'self'")[0]!.text).toContain('no script-src');
  });

  it('reports a weak policy once', async () => {
    const report = await run(
      (_req, res) =>
        html(res, 'x', {
          'content-security-policy': "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        }),
      ['security-headers'],
    );
    expect(report.findings.filter((f) => f.title.includes('does not stop'))).toHaveLength(1);
  });
});

describe('template-injection', () => {
  it('flags evaluated template arithmetic', async () => {
    const report = await run(
      (req, res) => {
        const q = query(req).get('q') ?? '';
        html(
          res,
          q.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a, b) => String(Number(a) * Number(b))),
        );
      },
      ['template-injection'],
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('1787569');
  });

  it('ignores results that were already on the page', async () => {
    const report = await run(
      (_req, res) => html(res, 'Order #1787569 shipped'),
      ['template-injection'],
    );
    expect(report.findings).toEqual([]);
  });
});

describe('sql-injection', () => {
  it('flags a database error triggered by a quote', async () => {
    const report = await run(
      (req, res) => {
        const id = query(req).get('id') ?? '';
        if (id.includes("'")) {
          res.writeHead(500).end(`error: syntax error at or near "'"`);
        } else html(res, 'ok');
      },
      ['sql-injection'],
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('PostgreSQL');
  });

  it('ignores error text the page always shows', async () => {
    const report = await run(
      (_req, res) => html(res, 'Docs: "syntax error at or near" means a typo in your query.'),
      ['sql-injection'],
    );
    expect(report.findings).toEqual([]);
  });
});

describe('secrets', () => {
  const key = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

  it('flags keys in same-origin scripts and masks them', async () => {
    const report = await run(
      (req, res) => {
        if (req.url === '/bundle.js') {
          res.writeHead(200, { 'content-type': 'text/javascript' }).end(`const k = "${key}";`);
        } else html(res, '<script src="/bundle.js"></script>');
      },
      ['secrets'],
    );
    expect(report.findings).toHaveLength(1);
    const [finding] = report.findings;
    expect(finding!.title).toBe('AWS access key ID exposed in /bundle.js');
    expect(finding!.description).not.toContain(key);
    expect(finding!.evidence?.response.bodySnippet).toBeUndefined();
  });

  it('passes clean pages', async () => {
    const report = await run((_req, res) => html(res, 'nothing here'), ['secrets']);
    expect(report.findings).toEqual([]);
  });
});

describe('source-maps', () => {
  it('flags a public map without source content as low', async () => {
    const report = await run(
      (req, res) => {
        if (req.url === '/a.js') {
          res
            .writeHead(200, { 'content-type': 'text/javascript' })
            .end('x()\n//# sourceMappingURL=a.js.map');
        } else if (req.url === '/a.js.map') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ version: 3, sources: ['a.ts'], mappings: 'AAAA' }));
        } else html(res, '<script src="/a.js"></script>');
      },
      ['source-maps'],
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.severity).toBe('low');
  });

  it('ignores an HTML fallback served at the .map path', async () => {
    const report = await run(
      (req, res) => {
        if (req.url === '/a.js')
          res.writeHead(200, { 'content-type': 'text/javascript' }).end('x()');
        else html(res, '<script src="/a.js"></script>');
      },
      ['source-maps'],
    );
    expect(report.findings).toEqual([]);
  });
});

describe('jwt', () => {
  const none = `${b64({ alg: 'none' })}.${b64({ sub: '1', password: 'x' })}.`;
  const good = `${b64({ alg: 'HS256' })}.${b64({ sub: '1', exp: 9999999999 })}.c2ln`;

  it('flags alg none, missing exp and sensitive claims', async () => {
    const report = await run(
      (_req, res) => html(res, 'hi', { 'set-cookie': `token=${none}; HttpOnly` }),
      ['jwt'],
    );
    expect(report.findings.map((f) => f.title).sort()).toEqual([
      'JWT has no expiry',
      'JWT is unsigned (alg: none)',
      'JWT payload contains sensitive data',
    ]);
  });

  it('checks the configured auth token too', async () => {
    const report = await run((_req, res) => html(res, 'hi'), ['jwt'], {
      auth: { headers: { authorization: `Bearer ${none}` } },
    });
    expect(report.findings.length).toBe(3);
  });

  it('passes a signed token with an expiry', async () => {
    const report = await run(
      (_req, res) => {
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ token: good }));
      },
      ['jwt'],
    );
    expect(report.findings).toEqual([]);
  });
});

describe('csrf', () => {
  const form = '<form method="POST" action="/transfer"><input name="amount"></form>';

  it('flags a POST form without a token when cookies lack SameSite', async () => {
    const report = await run(
      (_req, res) => html(res, form, { 'set-cookie': 'sid=1; HttpOnly' }),
      ['csrf'],
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.description).toContain('/transfer');
  });

  it('passes when cookies are SameSite=Lax', async () => {
    const report = await run(
      (_req, res) => html(res, form, { 'set-cookie': 'sid=1; HttpOnly; SameSite=Lax' }),
      ['csrf'],
    );
    expect(report.findings).toEqual([]);
  });

  it('passes forms with a token and GET forms', async () => {
    const report = await run(
      (_req, res) =>
        html(
          res,
          '<form method="post"><input type="hidden" name="_csrf" value="x"></form>' +
            '<form method="get" action="/search"></form>',
          { 'set-cookie': 'sid=1' },
        ),
      ['csrf'],
    );
    expect(report.findings).toEqual([]);
  });
});

describe('jsonp', () => {
  it('flags a callback-wrapped response', async () => {
    const report = await run(
      (req, res) => {
        const cb = query(req).get('callback');
        res.writeHead(200, { 'content-type': cb ? 'application/javascript' : 'application/json' });
        res.end(cb ? `/**/ typeof ${cb} === 'function' && ${cb}({"a":1});` : '{"a":1}');
      },
      ['jsonp'],
    );
    expect(report.findings).toHaveLength(1);
  });

  it('passes when the callback is ignored', async () => {
    const report = await run(
      (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"a":1}');
      },
      ['jsonp'],
    );
    expect(report.findings).toEqual([]);
  });
});

describe('exposed-resources additions', () => {
  it('flags new paths only when the content matches', async () => {
    const report = await run(
      (req, res) => {
        if (req.url === '/.npmrc') res.writeHead(200).end('//registry.npmjs.org/:_authToken=abc');
        else if (req.url === '/.DS_Store') res.writeHead(200).end('\x00\x00\x00\x01Bud1');
        else html(res, '<div id="root"></div>');
      },
      ['exposed-resources'],
    );
    expect(report.findings.map((f) => f.title)).toEqual([
      'Sensitive file exposed: /.npmrc',
      'Sensitive file exposed: /.DS_Store',
    ]);
    expect(report.findings[1]!.severity).toBe('low');
  });
});

describe('transport-security forms', () => {
  it('finds forms that post over http', () => {
    expect(
      findInsecureForms('<form action="http://a.example/login"></form><form action="/x"></form>'),
    ).toEqual(['http://a.example/login']);
  });
});
