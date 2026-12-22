import { execFileSync } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import '../src/vitest.js';
import { createBaseline } from '../src/baseline.js';
import { affectedRoutes, changedFiles } from '../src/changed.js';
import { loadConfigFile } from '../src/config-file.js';
import { resolveConfig } from '../src/config.js';
import { readHar } from '../src/discovery/har.js';
import { discoverNextRoutes } from '../src/discovery/nextjs.js';
import { readStorageState } from '../src/discovery/storage-state.js';
import { silentLogger } from '../src/logger.js';
import { cypressTasks, recordTraffic } from '../src/recorder.js';
import { ScanReport } from '../src/report.js';
import { scan } from '../src/scanner.js';
import type { AcceptRule, Check, Finding, ResolvedRoute } from '../src/types.js';

const dirs: string[] = [];
const tempDir = () => {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'pentry-tests-')));
  dirs.push(dir);
  return dir;
};
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const base = new URL('http://localhost:3000');
const quiet = { logger: silentLogger };
const json = (res: ServerResponse, status: number, data: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(data));
};

const check = (id: string): Check => ({
  id,
  title: id,
  description: '',
  severity: 'high',
  passive: true,
  run: async () => [],
});
const finding = (over: Partial<Finding> = {}): Finding => ({
  checkId: 'cors',
  title: 'Any origin',
  severity: 'high',
  description: 'd',
  remediation: 'fix it',
  references: [],
  target: 'http://localhost:3000/api/a',
  fingerprint: 'cors:a',
  reproduce: "curl -i 'http://localhost:3000/api/a'",
  ...over,
});
function reportOf(
  findings: Finding[],
  accept: AcceptRule[] = [],
  options: { now?: Date; failedChecks?: string[] } = {},
) {
  const config = resolveConfig({ target: base.href, accept });
  return new ScanReport(findings, config, [check('cors'), check('jwt')], options);
}

describe('matchers', () => {
  it('toPass shows the finding, the curl command and the fix', () => {
    expect(reportOf([])).toPass();
    const report = reportOf([finding()]);
    expect(report).not.toPass();
    expect(() => expect(report).toPass()).toThrow(/Any origin[\s\S]*curl -i[\s\S]*Fix: fix it/);
  });

  it('toHaveNoFindings looks at one check, at any severity', () => {
    const report = reportOf([finding({ severity: 'info' })]);
    expect(report).toPass();
    expect(report).toHaveNoFindings('jwt');
    expect(report).not.toHaveNoFindings('cors');
    expect(report).not.toHaveNoFindings();
  });

  it('toHaveNoFindings rejects a check that was not run or did not finish', () => {
    expect(() => expect(reportOf([])).toHaveNoFindings('corz')).toThrow(/not part of this scan/);
    const crashed = reportOf([], [], { failedChecks: ['jwt'] });
    expect(() => expect(crashed).toHaveNoFindings('jwt')).toThrow(/incomplete/);
    expect(crashed).toHaveNoFindings('cors');
  });

  it('scan takes an app or a URL directly', async () => {
    const app = (_req: IncomingMessage, res: ServerResponse) => json(res, 200, {});
    const options = { ...quiet, checks: [check('mine')], replaceChecks: true };
    expect((await scan(app, options)).config.target).toBe('http://app.localhost');
    const server = createServer(app).listen(0, '127.0.0.1');
    await new Promise((resolve) => server.once('listening', resolve));
    const { port } = server.address() as { port: number };
    expect(await scan(`http://127.0.0.1:${port}`, options)).toPass();
    expect(await scan(server, options)).toPass();
    server.close();
  });
});

describe('accept', () => {
  const rule = { check: 'cors', reason: 'Partner needs it (SEC-9)', until: '2027-01-31' };
  const at = (day: string) => ({ now: new Date(`${day}T23:00:00Z`) });

  it('passes through its last day, then blocks again and says why', () => {
    const live = reportOf([finding()], [rule], at('2027-01-31'));
    expect(live).toPass();
    expect(live.review()).toMatchObject({ accepted: 1, blocking: 0 });
    expect(live.review()).not.toHaveProperty('expired');

    const lapsed = reportOf([finding()], [rule], at('2027-02-01'));
    expect(lapsed).not.toPass();
    for (const format of ['console', 'markdown', 'html', 'sarif'] as const) {
      expect(lapsed.format(format)).toContain('expired on 2027-01-31');
    }
  });

  it('shows the reason in every report', () => {
    const live = reportOf([finding()], [rule], at('2027-01-01'));
    for (const format of ['console', 'json', 'sarif', 'junit', 'markdown', 'html'] as const) {
      expect(live.format(format)).toContain('Partner needs it');
    }
  });

  it('needs every condition to match', () => {
    const accepted = (extra: Partial<AcceptRule>) =>
      reportOf([finding()], [{ ...rule, ...extra }], at('2027-01-01')).ok;
    expect(accepted({ path: '/api/**' })).toBe(true);
    expect(accepted({ path: '/admin/**' })).toBe(false);
    expect(accepted({ fingerprint: 'cors:b' })).toBe(false);
    expect(accepted({ check: 'jwt' })).toBe(false);
  });

  it('is not copied into a baseline', () => {
    const live = reportOf(
      [finding(), finding({ checkId: 'jwt', fingerprint: 'jwt:a' })],
      [rule],
      at('2027-01-01'),
    );
    expect(createBaseline(live, '2027-01-01').fingerprints).toEqual(['jwt:a']);
  });

  it.each([
    [{ check: 'cors', until: '2027-01-31' }, /needs a "reason"/],
    [{ check: 'cors', reason: ' ', until: '2027-01-31' }, /needs a "reason"/],
    [{ check: 'cors', reason: 'x' }, /needs "until"/],
    [{ check: 'cors', reason: 'x', until: '2027-02-31' }, /needs "until"/],
    [{ reason: 'x', until: '2027-01-31' }, /"fingerprint" or a "check"/],
  ])('rejects %o', (bad, message) => {
    expect(() => resolveConfig({ target: base.href, accept: [bad as AcceptRule] })).toThrow(
      message,
    );
  });
});

describe('proof in Markdown', () => {
  it('is left out unless asked for, and cannot break out of its block', () => {
    const report = reportOf([finding({ reproduce: "curl 'http://x' --data-raw '```\n# hi'" })]);
    expect(report.format('markdown')).not.toContain('curl');
    expect(report.format('markdown', { proof: true })).toContain(
      "````bash\ncurl 'http://x' --data-raw '``` # hi'\n````",
    );
  });
});

const entry = (method: string, url: string, extra: Record<string, unknown> = {}, status = 200) => ({
  request: { method, url, headers: [], ...extra },
  response: { status },
});
const har = (...entries: unknown[]) => ({ log: { entries } });
const jsonBody = (data: unknown) => ({
  postData: { mimeType: 'application/json', text: JSON.stringify(data) },
});

describe('recorded traffic', () => {
  it('becomes routes, one per shape, without third parties, assets or logout', () => {
    const { routes } = readHar(
      har(
        entry('GET', 'http://127.0.0.1:3000/api/users/1?full=1'),
        entry('GET', 'http://localhost:3000/api/users/2?page=1'),
        entry('POST', 'http://localhost:3000/api/notes', jsonBody({ text: 'hi' })),
        entry('POST', 'http://localhost:3000/login', jsonBody({ email: 'a', password: 'b' })),
        entry('GET', 'https://analytics.example/collect'),
        entry('GET', 'http://localhost:3000/app.js'),
        entry('GET', 'http://localhost:3000/logout'),
        entry('GET', 'http://localhost:3000/missing', {}, 404),
      ),
      base,
    );
    expect(routes).toEqual([
      { path: '/api/users/1', method: 'GET', params: ['full', 'page'] },
      {
        path: '/api/notes',
        method: 'POST',
        params: ['text'],
        contentType: 'json',
        body: { text: 'hi' },
      },
      { path: '/login', method: 'POST', params: ['email', 'password'], contentType: 'json' },
    ]);
  });

  it('keeps loopback traffic out of a scan of a remote target', () => {
    const recording = har(
      entry('GET', 'http://localhost:3000/a', { headers: [{ name: 'Cookie', value: 'sid=1' }] }),
    );
    expect(readHar(recording, new URL('https://staging.example'))).toEqual({ routes: [] });
  });

  const cookies = (value: string) => ({ headers: [{ name: 'Cookie', value }] });
  const token = (exp: number) =>
    `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify({ exp })).toString('base64url')}.x`;
  const bearer = (value: string) => ({
    headers: [{ name: 'Authorization', value: `Bearer ${value}` }],
  });

  it('keeps the session when a later request sends other cookies', () => {
    const recording = har(
      entry('GET', 'http://localhost:3000/api/me', cookies('sid=old')),
      entry('GET', 'http://localhost:3000/api/me', cookies('sid=alice')),
      entry('GET', 'http://localhost:3000/pricing', cookies('theme=dark')),
    );
    expect(readHar(recording, base).auth).toEqual({ cookie: 'sid=alice; theme=dark' });
  });

  it('leaves other local apps out, unless the target itself was not recorded', () => {
    const other = entry('GET', 'http://localhost:9999/other', bearer('other'));
    const mine = entry('GET', 'http://localhost:3000/mine', bearer('mine'));
    expect(readHar(har(mine, other), base)).toEqual({
      auth: { headers: { authorization: 'Bearer mine' } },
      routes: [{ path: '/mine', method: 'GET', params: [] }],
    });
    expect(readHar(har(other), base).routes).toHaveLength(1);
  });

  it('refuses an expired token instead of scanning signed out', async () => {
    const file = join(tempDir(), 'old.har');
    writeFileSync(
      file,
      JSON.stringify(har(entry('GET', 'http://localhost:3000/a', bearer(token(1))))),
    );
    const app = (_req: IncomingMessage, res: ServerResponse) => json(res, 200, {});
    await expect(scan({ app, discover: { har: file } }, quiet)).rejects.toThrow(
      /session has expired/,
    );
  });

  it('counts what a very large recording leaves out', () => {
    const many = Array.from({ length: 1003 }, (_, i) =>
      entry('GET', `http://localhost:3000/p${i}`),
    );
    expect(readHar(har(...many), base).dropped).toBe(3);
  });

  it('brings the session, and never replays recorded writes', async () => {
    const dir = tempDir();
    const file = join(dir, 'e2e.har');
    const headers = [{ name: 'Cookie', value: 'sid=alice' }];
    writeFileSync(
      file,
      JSON.stringify(
        har(
          entry('GET', 'http://localhost:3000/api/me', { headers }),
          entry('DELETE', 'http://localhost:3000/api/me', { headers }),
          entry('PUT', 'http://localhost:3000/api/me', { headers, ...jsonBody({ a: 1 }) }),
        ),
      ),
    );
    const seen: string[] = [];
    const report = await scan(
      {
        app: (req: IncomingMessage, res: ServerResponse) => {
          seen.push(`${req.method} ${req.url} ${req.headers.cookie ?? '-'}`);
          json(res, 200, {});
        },
        discover: { har: file },
      },
      quiet,
    );
    expect(report.complete).toBe(true);
    expect(seen).toContain('GET /api/me sid=alice');
    expect(seen.filter((line) => /^(?:PUT|DELETE)/.test(line))).toEqual([]);
    expect(JSON.stringify(report)).not.toContain('sid=alice');
  });

  it('writes what a Playwright context sent, in a folder git ignores', async () => {
    const dir = join(tempDir(), 'traffic');
    const listeners = new Set<(request: never) => void>();
    const context = {
      on: (_: string, fn: (request: never) => void) => listeners.add(fn),
      off: (_: string, fn: (request: never) => void) => listeners.delete(fn),
    };
    const save = recordTraffic(context, dir);
    const request = {
      method: () => 'POST',
      url: () => 'http://localhost:3000/api/notes',
      postData: () => '{"text":"hi"}',
      allHeaders: async () => ({ 'content-type': 'application/json', cookie: 'sid=1' }),
      response: async () => ({ status: () => 201 }),
    };
    for (const fn of listeners) fn(request as never);
    const file = (await save())!;
    expect(listeners.size).toBe(0);
    expect(readdirSync(dir)).toContain('.gitignore');
    expect(readHar(JSON.parse(readFileSync(file, 'utf8')), base)).toEqual({
      auth: { cookie: 'sid=1' },
      routes: [
        {
          path: '/api/notes',
          method: 'POST',
          params: ['text'],
          contentType: 'json',
          body: { text: 'hi' },
        },
      ],
    });
    expect(cypressTasks(dir)['pentry:save']([])).toBeNull();
  });
});

describe('Playwright storage state', () => {
  const save = (state: unknown) => {
    const file = join(tempDir(), 'user.json');
    writeFileSync(file, JSON.stringify(state));
    return file;
  };
  const cookie = (over = {}) => ({
    name: 'sid',
    value: '1',
    domain: 'localhost',
    expires: -1,
    ...over,
  });

  it('gives an identity its cookies and token', () => {
    const file = save({
      cookies: [cookie(), cookie({ name: 'other', domain: 'example.com' })],
      origins: [
        {
          origin: 'http://localhost:3000',
          localStorage: [{ name: 'auth', value: '{"t":"eyJa.eyJb.c"}' }],
        },
      ],
    });
    expect(readStorageState(file, base)).toEqual({
      cookie: 'sid=1',
      headers: { authorization: 'Bearer eyJa.eyJb.c' },
    });
  });

  it('refuses a session that expired or belongs to another site', () => {
    expect(() => readStorageState(save({ cookies: [cookie({ expires: 1 })] }), base)).toThrow(
      /expired/,
    );
    expect(() =>
      readStorageState(save({ cookies: [cookie({ domain: 'example.com' })] }), base),
    ).toThrow(/nothing for localhost/);
  });

  it('prefers the token saved for the target, and refuses an expired one', () => {
    const jwt = (exp: number) =>
      `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify({ exp })).toString('base64url')}.x`;
    const stored = (origin: string, value: string) => ({
      origin,
      localStorage: [{ name: 't', value }],
    });
    const mine = jwt(9999999999);
    const file = save({
      origins: [stored('http://localhost:9999', jwt(9999999998)), stored(base.origin, mine)],
    });
    expect(readStorageState(file, base).headers).toEqual({ authorization: `Bearer ${mine}` });
    const old = save({ cookies: [cookie()], origins: [stored(base.origin, jwt(1))] });
    expect(() => readStorageState(old, base)).toThrow(/token has expired/);
  });

  it('is found next to the config file', async () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'bob.json'), '{}');
    writeFileSync(
      join(dir, 'c.json'),
      JSON.stringify({ identities: { bob: { storageState: './bob.json' } } }),
    );
    const { identities } = await loadConfigFile(join(dir, 'c.json'));
    expect(identities).toEqual({ bob: { storageState: join(dir, 'bob.json') } });
  });
});

describe('changed routes', () => {
  function repo(files: Record<string, string>) {
    const root = tempDir();
    const git = (...args: string[]) =>
      execFileSync(
        'git',
        ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args],
        {
          cwd: root,
          stdio: 'pipe',
        },
      );
    const write = (name: string, text: string) => {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), text);
    };
    for (const [name, text] of Object.entries(files)) write(name, text);
    git('init', '-q');
    git('add', '.');
    git('commit', '-qm', 'one');
    return { root, git, write };
  }
  const route = (path: string, file?: string): ResolvedRoute => ({
    path,
    method: 'GET',
    protected: false,
    params: [],
    allow: [],
    deny: [],
    ...(file ? { file } : {}),
  });
  const routes = ['/', '/api/users', '/api/users/1', '/api/orders/1', '/health'].map((p) =>
    route(p),
  );
  const app = {
    'src/server.ts':
      "import users from './users.js';\nimport { orders } from './orders.js';\n" +
      "const app = express();\napp.use(json());\napp.use('/api/users', users);\n" +
      "app.use('/api/orders', orders);\napp.get('/health', ok);\napp.listen(3000);\n",
    'src/users.ts':
      "import { db } from './db.js';\nr.get('/', list);\nr.get('/:id', one);\nexport default r;\n",
    'src/orders.ts':
      "import { db } from './db.js';\nexport const orders = r;\nr.get('/:id', one);\n",
    'src/db.ts': 'export const db = 1;\n',
    'src/guard.ts': 'export const guard = 1;\n',
    'README.md': 'hi\n',
    Dockerfile: 'FROM node\n',
  };
  const pick = (root: string) => {
    const { files } = changedFiles('HEAD', root);
    const result = affectedRoutes(routes, files, root);
    return result.full ? `full: ${result.reason}` : result.routes.map((r) => r.path);
  };
  const edit = (name: string, text = '// edit\n') => {
    const { root, write } = repo(app);
    write(name, `${(app as Record<string, string>)[name] ?? ''}${text}`);
    return pick(root);
  };

  it('follow the router file through its mount path', () => {
    expect(edit('src/users.ts')).toEqual(['/', '/api/users', '/api/users/1']);
    expect(edit('src/orders.ts')).toEqual(['/', '/api/orders/1']);
  });

  it('include every route that imports the changed file', () => {
    expect(edit('src/db.ts')).toEqual(['/', '/api/users', '/api/users/1', '/api/orders/1']);
  });

  it('fall back to everything when the change could reach anything', () => {
    expect(edit('src/server.ts')).toMatch(/^full: .*sets up the app/);
    expect(edit('src/guard.ts')).toMatch(/^full: .*can't be tied/);
    expect(edit('Dockerfile')).toMatch(/^full/);
    expect(edit('src/new.ts', 'export {}\n')).toMatch(/^full/);
  });

  it('fall back when shared code reaches the app itself', () => {
    const { root, write, git } = repo({
      ...app,
      'src/server.ts': `import { guard } from './guard.js';\napp.use(guard);\n${app['src/server.ts']}`,
    });
    write('src/guard.ts', 'export const guard = 2;\n');
    expect(pick(root)).toMatch(/^full: src\/guard\.ts is used by src\/server\.ts/);
    git('checkout', '-q', '.');
    rmSync(join(root, 'src/users.ts'));
    expect(pick(root)).toMatch(/^full/);
  });

  const withFiles = (files: Record<string, string>, changed: string) => {
    const { root, write } = repo({ ...app, ...files });
    write(changed, `${files[changed] ?? (app as Record<string, string>)[changed]}// edit\n`);
    return pick(root);
  };

  it('see a router used as a helper too, not just mounted', () => {
    const users = "r.get('/', list);\nexport const canAccess = 1;\nexport default r;\n";
    const orders = (use: string) =>
      `import { canAccess } from './users.js';\nexport const orders = r;\n${use}\n`;
    for (const use of ["r.get('/:id', canAccess, one);", "r.get('/:id', (q) => canAccess(id));"]) {
      expect(
        withFiles({ 'src/users.ts': users, 'src/orders.ts': orders(use) }, 'src/users.ts'),
      ).toContain('/api/orders/1');
    }
  });

  it('take every route under the mount, so unreadable ones are not lost', () => {
    const users = "r.get('/', list);\nr.get(PATHS.one, one);\nexport default r;\n";
    expect(withFiles({ 'src/users.ts': users }, 'src/users.ts')).toContain('/api/users/1');
  });

  it('scan everything when an unmounted file has a route that cannot be read', () => {
    const file = (extra: string) =>
      withFiles({ 'src/solo.ts': `app.get('/health', ok);\n${extra}\n` }, 'src/solo.ts');
    expect(file('')).toEqual(['/', '/health']);
    for (const extra of [
      'app.get(PATHS.x, y);',
      "app.route({ url: '/x' });",
      "app.get(['/a'], y);",
      "app.get('/unknown', y);",
    ]) {
      expect(file(extra)).toMatch(/^full/);
    }
  });

  it('follow imports through aliases and workspace packages', () => {
    for (const spec of ['@lib/db', 'src/db', '#db.js']) {
      const orders = `import { db } from '${spec}';\nexport const orders = r;\nr.get('/:id', one);\n`;
      expect(withFiles({ 'src/orders.ts': orders }, 'src/db.ts')).toContain('/api/orders/1');
    }
    const files = {
      'packages/kit/package.json': '{ "name": "@acme/kit" }',
      'packages/kit/lib/deep.ts': 'export const k = 1;\n',
      'src/orders.ts':
        "import { k } from '@acme/kit';\nexport const orders = r;\nr.get('/:id', one);\n",
    };
    expect(withFiles(files, 'packages/kit/lib/deep.ts')).toContain('/api/orders/1');
  });

  it('skip everything but the home page when only docs and tests changed', () => {
    expect(edit('README.md')).toEqual(['/']);
    expect(edit('src/users.test.ts')).toEqual(['/']);
  });

  it('use the file behind each Next.js route', () => {
    const page = "import { x } from '@/lib/x';\nexport default 1;\n";
    const { root, write } = repo({
      'app/page.tsx': 'export default 1;\n',
      'app/a/page.tsx': page,
      'app/api/b/route.ts': 'export async function GET() {}\n',
      'lib/x.ts': 'export const x = 1;\n',
      'app/layout.tsx': 'export default 1;\n',
    });
    const found = discoverNextRoutes(root).map((r) => route(r.path, r.file));
    const run = () => {
      const result = affectedRoutes(found, changedFiles('HEAD', root).files, root);
      return result.full ? 'full' : result.routes.map((r) => r.path).sort();
    };
    write('lib/x.ts', 'export const x = 2;\n');
    expect(run()).toEqual(['/', '/a']);
    write('app/api/b/route.ts', 'export async function GET() { return 1 }\n');
    expect(run()).toEqual(['/', '/a', '/api/b']);
    write('app/layout.tsx', 'export default 2;\n');
    expect(run()).toBe('full');
  });

  it('say in the report that the scan was partial', () => {
    const config = resolveConfig({ target: base.href });
    const partial = { since: 'origin/main', scanned: 2, total: 9 };
    const report = new ScanReport([], { ...config, partial }, [check('cors')]);
    for (const format of ['console', 'markdown', 'html', 'sarif'] as const) {
      expect(report.format(format)).toContain('Partial scan: 2 of 9 routes');
    }
  });

  it.each(['middleware.ts', 'app/layout.tsx'])(
    'scan everything when %s shares the change',
    (name) => {
      const { root, write } = repo({
        'app/a/page.tsx': "import { x } from '@/lib/x';\n",
        'app/b/page.tsx': 'export default 1;\n',
        'lib/x.ts': 'export const x = 1;\n',
        [name]: "import { x } from '@/lib/x';\n",
      });
      const found = discoverNextRoutes(root).map((r) => route(r.path, r.file));
      write('lib/x.ts', 'export const x = 2;\n');
      expect(affectedRoutes(found, changedFiles('HEAD', root).files, root).full).toBe(true);
    },
  );

  it('reject a ref that does not exist or looks like an option', () => {
    const { root } = repo({ 'a.ts': '1' });
    expect(() => changedFiles('nope', root)).toThrow(/fetch-depth: 0/);
    expect(() => changedFiles('--output=x', root)).toThrow(/Invalid git ref/);
    expect(() => changedFiles('HEAD', tempDir())).toThrow(/needs a git repository/);
  });
});

describe('framework hints', () => {
  const scanWith = (poweredBy?: string) =>
    scan(
      {
        app: (_req: IncomingMessage, res: ServerResponse) => {
          if (poweredBy) res.setHeader('x-powered-by', poweredBy);
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end('<p>hi</p>');
        },
        checks: ['security-headers'],
      },
      quiet,
    );

  it('name the call for the framework that answered', async () => {
    expect((await scanWith('Express')).findings[0]!.remediation).toContain(
      'Express: `app.use(helmet())',
    );
    expect((await scanWith('Next.js')).findings[0]!.remediation).toContain(
      '`headers()` in `next.config`',
    );
    expect((await scanWith()).findings[0]!.remediation).not.toMatch(/Express|Next\.js/);
  });
});

describe('the same problem on many discovered routes', () => {
  const grouped = ['/one', '/two', '/three'].map((path) =>
    finding({
      checkId: 'cors',
      title: `Leak on ${path}`,
      fingerprint: `cors:${path}`,
      target: `http://localhost:3000${path}`,
      group: 'g',
    }),
  );

  it('reads as one entry but stays one finding per route', () => {
    const report = reportOf(grouped);
    expect(report.review().blocking).toBe(3);
    expect(report.brief()).toContain('+2 more');
    expect(report.format('console')).toMatch(/Also on 2 more:.*\/two, \/three/);
    const markdown = report.format('markdown');
    expect(markdown.match(/\*\*Fix:/g)).toHaveLength(1);
    for (const path of ['/one', '/two', '/three']) expect(markdown).toContain(`Leak on ${path}`);
  });

  it('is not hidden by accepting one of them', () => {
    const rule = { check: 'cors', path: '/one', reason: 'known', until: '2027-01-31' };
    const report = reportOf(grouped, [rule], { now: new Date('2027-01-01') });
    expect(report.review()).toMatchObject({ accepted: 1, blocking: 2 });
  });
});
