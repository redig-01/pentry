import { cookieHeader, encodeBody, login, type LoginResult } from '../auth.js';
import type {
  AuthConfig,
  Check,
  CheckContext,
  Finding,
  HttpResponse,
  LoginRecipe,
} from '../types.js';
import { isSuccess } from './shared.js';

const REFS = [
  'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
  'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
];

const cookieNames = (setCookies: string[]): Set<string> =>
  new Set(setCookies.map((c) => c.split('=')[0]!.trim()).filter(Boolean));

const isLoginRedirect = (res: HttpResponse): boolean =>
  res.status >= 300 && res.status < 400 && /login|signin|auth/i.test(res.headers['location'] ?? '');

const works = (res: HttpResponse): boolean => isSuccess(res) && !isLoginRedirect(res);

function checkPath(ctx: CheckContext, name: string, recipe: LoginRecipe): string | undefined {
  if (recipe.check) return recipe.check;
  const routes = ctx.routes.filter((r) => r.method === 'GET' && !r.operation);
  return (
    routes.find((r) => r.allow.includes(name))?.path ??
    routes.find((r) => r.protected && r.allow.length === 0)?.path
  );
}

export const sessionCheck: Check = {
  id: 'session',
  title: 'Session handling',
  description:
    'For identities with a login recipe: session fixation, sessions that survive logout, and sessions that survive a password change.',
  severity: 'medium',
  passive: false,
  serial: true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    for (const [name, recipe] of Object.entries(ctx.config.recipes)) {
      const path = checkPath(ctx, name, recipe);
      if (!path) {
        ctx.log.debug(`session: no route to check "${name}" against; set "check" on its recipe`);
        continue;
      }
      const probe = (auth?: AuthConfig) =>
        ctx.http.request({ method: 'GET', path, ...(auth ? { auth } : { identity: 'anonymous' }) });
      const anonymous = await probe();
      if (works(anonymous)) {
        ctx.log.debug(
          `session: ${path} answers anonymous requests, so it can't tell sessions apart`,
        );
        continue;
      }
      const fresh = async (): Promise<LoginResult | undefined> => {
        const result = await login(ctx.http, recipe.login).catch(() => undefined);
        return result && works(await probe(result.auth)) ? result : undefined;
      };

      findings.push(...(await fixation(ctx, name, recipe, probe)));
      findings.push(...(await logout(ctx, name, recipe, fresh, probe)));
      findings.push(...(await passwordChange(ctx, name, recipe, fresh, probe)));
    }
    return findings;
  },
};

type Probe = (auth?: AuthConfig) => Promise<HttpResponse>;

async function fixation(
  ctx: CheckContext,
  name: string,
  recipe: LoginRecipe,
  probe: Probe,
): Promise<Finding[]> {
  let pre: HttpResponse | undefined;
  for (const path of [recipe.login.path, '/']) {
    pre = await ctx.http.request({ method: 'GET', path, identity: 'anonymous' });
    if (pre.setCookies.length) break;
  }
  if (!pre?.setCookies.length) return [];
  const preCookie = cookieHeader(pre.setCookies);
  if (!preCookie) return [];

  const encoded = encodeBody(recipe.login.body, recipe.login.contentType);
  const signedIn = await ctx.http.request({
    method: (recipe.login.method ?? 'POST').toUpperCase(),
    path: recipe.login.path,
    headers: { ...encoded.headers, cookie: preCookie },
    body: encoded.body,
  });
  if (signedIn.status >= 400) return [];
  const renewed = cookieNames(signedIn.setCookies);
  const kept = [...cookieNames(pre.setCookies)].filter((c) => !renewed.has(c));
  if (!kept.length) return [];

  const res = await probe({ cookie: preCookie });
  if (!works(res)) return [];
  return [
    ctx.finding({
      key: `session-fixation:${name}`,
      title: `Session fixation: the pre-login session ID works after "${name}" logs in`,
      severity: 'high',
      description:
        `Before login the app set ${kept.join(', ')}. Logging in as "${name}" with that cookie ` +
        `didn't replace it, and the same value then opened ${res.evidence.request.url}. Anyone ` +
        'who can plant a session ID in a victim’s browser gets their session once they log in.',
      remediation:
        'Issue a new session ID on every login (e.g. `req.session.regenerate()` in ' +
        'express-session) and discard the old one.',
      references: [...REFS, 'https://cwe.mitre.org/data/definitions/384.html'],
      target: res.evidence.request.url,
      evidence: res.evidence,
      proof: res.body.slice(0, 120) || `HTTP ${res.status}`,
    }),
  ];
}

async function logout(
  ctx: CheckContext,
  name: string,
  recipe: LoginRecipe,
  fresh: () => Promise<LoginResult | undefined>,
  probe: Probe,
): Promise<Finding[]> {
  if (!recipe.logout) return [];
  const session = await fresh();
  if (!session) return [];
  const target = typeof recipe.logout === 'string' ? { path: recipe.logout } : recipe.logout;
  const out = await ctx.http.request({
    method: (target.method ?? 'POST').toUpperCase(),
    path: target.path,
    auth: session.auth,
  });
  if (out.status >= 400) {
    ctx.log.debug(`session: logout for "${name}" returned ${out.status}`);
    return [];
  }
  const res = await probe(session.auth);
  if (!works(res)) return [];
  const kind = session.auth.cookie ? 'session cookie' : 'token';
  return [
    ctx.finding({
      key: `logout:${name}`,
      title: `Session still valid after logout ("${name}")`,
      severity: 'medium',
      description:
        `After logging out at ${target.path}, the same ${kind} still opened ` +
        `${res.evidence.request.url} (${res.status}). Logout only clears the browser side, so a ` +
        'stolen session keeps working.',
      remediation:
        'Invalidate the session on the server at logout (destroy it in the session store, or keep ' +
        'a denylist of revoked token IDs until they expire).',
      references: [...REFS, 'https://cwe.mitre.org/data/definitions/613.html'],
      target: res.evidence.request.url,
      evidence: res.evidence,
      proof: res.body.slice(0, 120) || `HTTP ${res.status}`,
    }),
  ];
}

async function newPasswordLogins(ctx: CheckContext, recipe: LoginRecipe): Promise<AuthConfig[]> {
  const body = recipe.login.body;
  const field = Object.keys(body).find((key) => /pass/i.test(key));
  if (!field || !recipe.changePassword) return [];
  const candidates = Object.values(recipe.changePassword.body).filter(
    (value): value is string => typeof value === 'string' && value !== body[field],
  );
  for (const password of new Set(candidates)) {
    const signedIn = { ...recipe.login, body: { ...body, [field]: password } };
    const result = await login(ctx.http, signedIn).catch(() => undefined);
    if (result) return [result.auth];
  }
  return [];
}

async function passwordChange(
  ctx: CheckContext,
  name: string,
  recipe: LoginRecipe,
  fresh: () => Promise<LoginResult | undefined>,
  probe: Probe,
): Promise<Finding[]> {
  const change = recipe.changePassword;
  if (!change) return [];
  const older = await fresh();
  const actor = await fresh();
  if (!older || !actor) return [];

  const contentType = recipe.login.contentType ?? 'json';
  const send = (body: Record<string, unknown>, auth: AuthConfig) => {
    const encoded = encodeBody(body, contentType);
    return ctx.http.request({
      method: (change.method ?? 'POST').toUpperCase(),
      path: change.path,
      headers: encoded.headers,
      body: encoded.body,
      auth,
    });
  };
  const changed = await send(change.body, actor.auth);
  if (!isSuccess(changed)) {
    ctx.log.warn(`session: password change for "${name}" returned ${changed.status}; skipped`);
    return [];
  }
  const res = await probe(older.auth);
  const revertWith = async (auth: AuthConfig) =>
    isSuccess(await send(change.revert, auth).catch(() => changed));
  let reverted = await revertWith(actor.auth);
  // An app that ends every session on a password change needs a new login first.
  for (const auth of reverted ? [] : await newPasswordLogins(ctx, recipe)) {
    if ((reverted = await revertWith(auth))) break;
  }
  if (!reverted) ctx.log.warn(`session: could not change "${name}"'s password back`);

  if (!works(res)) return [];
  return [
    ctx.finding({
      key: `password-change:${name}`,
      title: `Sessions survive a password change ("${name}")`,
      severity: 'medium',
      description:
        `After "${name}" changed their password, a session created before the change still ` +
        `opened ${res.evidence.request.url}. Changing a password is how users lock out someone ` +
        'who stole their session, and here it doesn’t.',
      remediation:
        'Invalidate every other session for the user when the password changes (rotate a ' +
        'per-user session version and check it on each request).',
      references: [...REFS, 'https://cwe.mitre.org/data/definitions/613.html'],
      target: res.evidence.request.url,
      evidence: res.evidence,
      proof: res.body.slice(0, 120) || `HTTP ${res.status}`,
    }),
  ];
}
