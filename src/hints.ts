import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isFastifyApp } from './discovery/fastify.js';
import { expressStack } from './discovery/express.js';
import { isNextProject } from './discovery/nextjs.js';

export type Framework = 'express' | 'fastify' | 'next' | 'hono' | 'koa';

const NAMES: Record<Framework, string> = {
  express: 'Express',
  fastify: 'Fastify',
  next: 'Next.js',
  hono: 'Hono',
  koa: 'Koa',
};

type Hints = Partial<Record<Framework, string>>;

const HINTS: Record<string, Hints> = {
  'security-headers': {
    express: '`app.use(helmet())` before your routes (npm i helmet)',
    fastify: '`app.register(helmet)` from `@fastify/helmet`',
    next: 'return them from `headers()` in `next.config`',
    hono: '`app.use(secureHeaders())` from `hono/secure-headers`',
    koa: '`app.use(helmet())` from `koa-helmet`',
  },
  cookies: {
    express: "`res.cookie(name, value, { httpOnly: true, secure: true, sameSite: 'lax' })`",
    fastify:
      "`reply.setCookie(name, value, { httpOnly: true, secure: true, sameSite: 'lax' })` from `@fastify/cookie`",
    next: "`(await cookies()).set(name, value, { httpOnly: true, secure: true, sameSite: 'lax' })`",
    hono: "`setCookie(c, name, value, { httpOnly: true, secure: true, sameSite: 'Lax' })`",
    koa: "`ctx.cookies.set(name, value, { httpOnly: true, secure: true, sameSite: 'lax' })`",
  },
  cors: {
    express: "`cors({ origin: ['https://your-app.example'] })`, never `origin: true`",
    fastify: "`app.register(cors, { origin: ['https://your-app.example'] })`",
    next: 'set `Access-Control-Allow-Origin` to one fixed origin in the route handler',
    hono: "`cors({ origin: ['https://your-app.example'] })` from `hono/cors`",
    koa: '`cors({ origin })` from `@koa/cors`, with a function that checks an allowlist',
  },
  'cache-control': {
    express: "`res.set('Cache-Control', 'no-store')`",
    fastify: "`reply.header('Cache-Control', 'no-store')`",
    next: "add `headers: { 'Cache-Control': 'no-store' }` to the response",
    hono: "`c.header('Cache-Control', 'no-store')`",
    koa: "`ctx.set('Cache-Control', 'no-store')`",
  },
  'info-disclosure': {
    express: "`app.disable('x-powered-by')`",
    next: '`poweredByHeader: false` in `next.config`',
  },
  'error-disclosure': {
    express:
      'run with `NODE_ENV=production`, or end with `app.use((err, req, res, next) => res.sendStatus(500))`',
    fastify: '`app.setErrorHandler((err, req, reply) => reply.code(500).send())`',
    next: 'serve the production build (`next build && next start`), not `next dev`',
    hono: "`app.onError((err, c) => c.text('Server error', 500))`",
    koa: 'leave `ctx.app.silent` off and never send `err.stack` in `ctx.body`',
  },
  'access-control': {
    express:
      "compare the record's owner with the signed-in user in the handler, and put role checks on the router: `app.use('/api/admin', requireRole('admin'), router)`",
    fastify: '`app.addHook("onRequest", requireUser)` inside the plugin that holds the routes',
    next: "check the session inside each route handler; middleware alone isn't enough",
    hono: "`app.use('/api/admin/*', requireRole('admin'))` above the routes",
    koa: '`router.use(requireUser)` above the routes',
  },
  'mass-assignment': {
    express: 'pick the fields you accept: `const { name, email } = req.body`',
    fastify: 'set `additionalProperties: false` in the route `schema.body`',
    next: 'parse the body with a schema and pass on only the fields it names',
    hono: 'use `zValidator` and pass on `c.req.valid("json")`',
    koa: 'pick the fields you accept from `ctx.request.body`',
  },
  csrf: {
    express: "set `sameSite: 'lax'` on the session cookie and add a token (npm i csrf-csrf)",
    fastify: '`app.register(csrf)` from `@fastify/csrf-protection`',
    next: 'use Server Actions, which check the origin, instead of a plain POST form',
    hono: '`app.use(csrf())` from `hono/csrf`',
  },
  session: {
    express: 'call `req.session.regenerate()` at login and `req.session.destroy()` at logout',
    fastify: 'call `req.session.regenerate()` at login and `req.session.destroy()` at logout',
  },
  'open-redirect': {
    express:
      "only pass `res.redirect()` a path you built, or check it starts with a single '/' first",
    next: "only pass `redirect()` a path you built, or check it starts with a single '/' first",
  },
  'reflected-input': {
    express: 'render through a template engine that escapes instead of `res.send()` with a string',
    hono: 'use the `html` helper or JSX, which escape, instead of `c.html()` with a string',
  },
  'source-maps': {
    next: 'remove `productionBrowserSourceMaps: true` from `next.config`',
  },
};

export function hintFor(checkId: string, framework: Framework | undefined): string | undefined {
  const hint = framework && HINTS[checkId]?.[framework];
  return hint && `${NAMES[framework]}: ${hint}.`;
}

export function frameworkOf(app: unknown): Framework | undefined {
  if (!app || (typeof app !== 'object' && typeof app !== 'function')) return undefined;
  if (isFastifyApp(app)) return 'fastify';
  if (expressStack(app as Parameters<typeof expressStack>[0])) return 'express';
  const obj = app as Record<string, unknown>;
  if (typeof obj.fetch === 'function' && Array.isArray(obj.routes)) return 'hono';
  if (typeof obj.callback === 'function' && Array.isArray(obj.middleware)) return 'koa';
  return undefined;
}

export function frameworkFromHeader(poweredBy: string | undefined): Framework | undefined {
  if (/next\.js/i.test(poweredBy ?? '')) return 'next';
  return /express/i.test(poweredBy ?? '') ? 'express' : undefined;
}

// Only a guess, so it has to be the one framework the project depends on.
export function frameworkOfProject(cwd: string): Framework | undefined {
  if (isNextProject(cwd)) return 'next';
  const file = join(cwd, 'package.json');
  if (!existsSync(file)) return undefined;
  let deps: Record<string, string>;
  try {
    deps =
      (JSON.parse(readFileSync(file, 'utf8')) as { dependencies?: Record<string, string> })
        .dependencies ?? {};
  } catch {
    return undefined;
  }
  const found = (['next', 'express', 'fastify', 'hono', 'koa'] as const).filter((n) => deps[n]);
  return found.length === 1 ? found[0] : undefined;
}
