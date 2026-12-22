import { encodeBody } from '../auth.js';
import type { Check, CheckContext, Finding, HttpResponse, LoginRecipe } from '../types.js';

const WRONG_PASSWORD = 'pentry-Wrong-Password-1!';
const PASSWORD_FIELD = /pass/i;
const USER_FIELD = /user|email|login|name|account|phone/i;

interface Pair {
  known: HttpResponse;
  unknown: HttpResponse;
}

function userField(body: Record<string, unknown>): string | undefined {
  return Object.keys(body).find(
    (key) => USER_FIELD.test(key) && !PASSWORD_FIELD.test(key) && typeof body[key] === 'string',
  );
}

const fakeUser = (real: string): string =>
  real.includes('@') ? 'pentry-no-such-user@example.invalid' : 'pentry_no_such_user';

const escape = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function normalize(res: HttpResponse, names: string[]): string {
  const pattern = new RegExp(
    [...names]
      .sort((a, b) => b.length - a.length)
      .map(escape)
      .join('|'),
    'g',
  );
  return res.body
    .replace(pattern, '\u0000')
    .replace(/\b[0-9a-f-]{16,}\b/gi, '<id>')
    .replace(/\d+/g, '0');
}

const quote = (res: HttpResponse): string => {
  const text = res.body.replace(/\s+/g, ' ').trim();
  return `${res.status}${text ? ` ${text.length > 70 ? `${text.slice(0, 69)}…` : text}` : ''}`;
};

// Each request is sent twice so a body with a timestamp or token doesn't count as a difference.
async function compare(
  send: (user: string) => Promise<HttpResponse>,
  real: string,
): Promise<Pair | undefined> {
  const fake = fakeUser(real);
  const [k1, u1, k2, u2] = [await send(real), await send(fake), await send(real), await send(fake)];
  const names = [real, fake];
  if (k1.status === k2.status && u1.status === u2.status && k1.status !== u1.status) {
    return { known: k1, unknown: u1 };
  }
  const stable =
    normalize(k1, names) === normalize(k2, names) && normalize(u1, names) === normalize(u2, names);
  if (stable && normalize(k1, names) !== normalize(u1, names)) return { known: k1, unknown: u1 };
  return undefined;
}

export const userEnumerationCheck: Check = {
  id: 'user-enumeration',
  title: 'User enumeration',
  description:
    'Compares login (and password reset, if configured) responses for a real and a made-up account.',
  severity: 'medium',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const seen = new Set<string>();
    for (const recipe of Object.values(ctx.config.recipes)) {
      const field = userField(recipe.login.body);
      if (!field) continue;
      const real = String(recipe.login.body[field]);

      if (!seen.has(recipe.login.path)) {
        seen.add(recipe.login.path);
        const password = Object.keys(recipe.login.body).find((k) => PASSWORD_FIELD.test(k));
        const pair = await compare((user) => {
          const body = { ...recipe.login.body, [field]: user };
          if (password) body[password] = WRONG_PASSWORD;
          return post(ctx, recipe.login.path, recipe.login.method, body, recipe);
        }, real);
        if (pair) findings.push(report(ctx, 'login', recipe.login.path, pair));
      }

      const reset = recipe.passwordReset;
      if (reset && !seen.has(reset.path)) {
        seen.add(reset.path);
        const resetField = reset.field ?? (field in recipe.login.body ? field : 'email');
        const value = reset.value ?? String(recipe.login.body[resetField] ?? real);
        const pair = await compare(
          (user) => post(ctx, reset.path, 'POST', { [resetField]: user }, recipe),
          value,
        );
        if (pair) findings.push(report(ctx, 'password reset', reset.path, pair));
      }
    }
    return findings;
  },
};

function post(
  ctx: CheckContext,
  path: string,
  method: string | undefined,
  body: Record<string, unknown>,
  recipe: LoginRecipe,
): Promise<HttpResponse> {
  const encoded = encodeBody(body, recipe.login.contentType);
  return ctx.http.request({
    method: (method ?? 'POST').toUpperCase(),
    path,
    headers: encoded.headers,
    body: encoded.body,
    identity: 'anonymous',
  });
}

function report(ctx: CheckContext, flow: string, path: string, pair: Pair): Finding {
  return ctx.finding({
    key: `${flow}:${path}`,
    title: `User enumeration: ${flow} at ${path} reveals which accounts exist`,
    severity: 'medium',
    description:
      `The ${flow} endpoint answers differently for a real account than for one that doesn't ` +
      `exist (real: ${quote(pair.known)}; made up: ${quote(pair.unknown)}). An attacker can use ` +
      'that to build a list of valid accounts for password spraying or phishing.',
    remediation:
      'Return the same status and message whether or not the account exists ("Invalid email or ' +
      'password", "If that account exists, we sent an email").',
    references: [
      'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account',
      'https://cwe.mitre.org/data/definitions/204.html',
    ],
    target: pair.unknown.evidence.request.url,
    evidence: pair.unknown.evidence,
    proof: `real account → ${quote(pair.known)} · unknown account → ${quote(pair.unknown)}`,
  });
}
