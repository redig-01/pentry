import type { AuthConfig, Check, CheckContext, Evidence, Finding, FindingInput } from '../types.js';
import { defaultAuthForRoute, observeRoutes, routeLabel } from './shared.js';

const JWT = /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g;
const SINGLE_JWT = /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/;
const SENSITIVE_CLAIM =
  /pass(?:word|wd)?$|secret|ssn|social_?security|credit_?card|card_?number|cvv|private_?key|api_?key/i;

interface Decoded {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

function decode(token: string): Decoded | undefined {
  const [header, payload] = token.split('.');
  try {
    const parse = (part: string) =>
      JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as Record<string, unknown>;
    const out = { header: parse(header!), payload: parse(payload!) };
    return typeof out.header === 'object' && typeof out.payload === 'object' ? out : undefined;
  } catch {
    return undefined;
  }
}

function stripSnippet(evidence: Evidence | undefined): Evidence | undefined {
  if (!evidence) return undefined;
  return {
    ...evidence,
    response: { ...evidence.response, bodySnippet: undefined },
  };
}

function findAuthJwt(
  auth: AuthConfig | undefined,
): { headerName: string; headerValue: string; token: string } | undefined {
  if (!auth) return undefined;
  for (const [k, v] of Object.entries(auth.headers ?? {})) {
    const match = SINGLE_JWT.exec(v);
    if (match) return { headerName: k.toLowerCase(), headerValue: v, token: match[0] };
  }
  if (auth.cookie) {
    const match = SINGLE_JWT.exec(auth.cookie);
    if (match) return { headerName: 'cookie', headerValue: auth.cookie, token: match[0] };
  }
  return undefined;
}

function makeAlgNone(token: string, decoded: Decoded): string {
  const parts = token.split('.');
  const header = Buffer.from(JSON.stringify({ ...decoded.header, alg: 'none' })).toString(
    'base64url',
  );
  return `${header}.${parts[1]!}.`;
}

function tamperSignature(token: string): string | undefined {
  const parts = token.split('.');
  const sig = parts[2];
  if (!sig) return undefined;
  const last = sig[sig.length - 1]!;
  const flipped = last === 'A' ? 'B' : 'A';
  return `${parts[0]!}.${parts[1]!}.${sig.slice(0, -1)}${flipped}`;
}

interface Seen {
  source: string;
  where: string;
  token: string;
  evidence?: Evidence;
  target: string;
}

const REFERENCES = [
  'https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html',
  'https://datatracker.ietf.org/doc/html/rfc8725',
];

export const jwtCheck: Check = {
  id: 'jwt',
  title: 'JSON Web Token weaknesses',
  description:
    'Decodes JWTs and flags unsigned tokens, missing expiry, sensitive claims, and accepted forged tokens.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const seen: Seen[] = [];
    const add = (
      source: string,
      where: string,
      text: string,
      target: string,
      evidence?: Evidence,
    ) => {
      for (const [token] of text.matchAll(JWT)) {
        if (!seen.some((s) => s.token === token)) {
          seen.push({ source, where, token, target, evidence: stripSnippet(evidence) });
        }
      }
    };

    for (const { route, res } of await observeRoutes(ctx)) {
      const label = routeLabel(route);
      const target = res.evidence.request.url;
      for (const cookie of res.setCookies) {
        const name = cookie.split('=')[0]!.trim();
        add(
          `${label}:${name}`,
          `the "${name}" cookie set by ${label}`,
          cookie,
          target,
          res.evidence,
        );
      }
      add(label, `the response from ${label}`, res.body, target, res.evidence);
    }
    const auth = ctx.config.auth;
    const configured = [...Object.values(auth?.headers ?? {}), auth?.cookie ?? ''].join(' ');
    add('config', 'the configured auth credentials', configured, ctx.baseUrl.href);
    for (const [name, idAuth] of Object.entries(ctx.config.identities)) {
      const idText = [...Object.values(idAuth.headers ?? {}), idAuth.cookie ?? ''].join(' ');
      add(
        `identity:${name}`,
        `the configured "${name}" identity credentials`,
        idText,
        ctx.baseUrl.href,
      );
    }

    const findings: Finding[] = [];
    for (const { source, where, token, target, evidence } of seen) {
      const jwt = decode(token);
      if (!jwt) continue;
      const alg = String(jwt.header['alg'] ?? '');
      const push = (input: Omit<FindingInput, 'target' | 'evidence' | 'references'>) =>
        findings.push(
          ctx.finding({
            ...input,
            key: `${input.key}:${source}`,
            references: REFERENCES,
            target,
            evidence,
            proof: `JWT header ${JSON.stringify(jwt.header)}, claims: ${Object.keys(jwt.payload).join(', ') || 'none'}`,
          }),
        );

      if (alg.toLowerCase() === 'none') {
        push({
          key: 'alg-none',
          title: 'JWT is unsigned (alg: none)',
          severity: 'high',
          description:
            `A JWT in ${where} uses "alg": "none" and carries no signature. If the server ` +
            'accepts tokens like this, anyone can forge one with any user ID or role.',
          remediation:
            'Sign every token, and have the verifier pin the expected algorithm instead of ' +
            'reading it from the token header.',
        });
      }
      if (jwt.payload['exp'] === undefined) {
        push({
          key: 'no-exp',
          title: 'JWT has no expiry',
          severity: 'low',
          description:
            `A JWT in ${where} has no "exp" claim, so it stays valid forever. A leaked token ` +
            'can be replayed until the signing key is rotated.',
          remediation:
            'Set a short "exp" on access tokens and use refresh tokens for long sessions.',
        });
      }
      const sensitive = Object.keys(jwt.payload).filter((k) => SENSITIVE_CLAIM.test(k));
      if (sensitive.length > 0) {
        push({
          key: 'sensitive-claims',
          title: 'JWT payload contains sensitive data',
          severity: 'medium',
          description:
            `A JWT in ${where} has claims named ${sensitive.map((k) => `"${k}"`).join(', ')}. ` +
            'JWT payloads are only base64-encoded, so anyone holding the token can read them.',
          remediation:
            'Keep tokens to identifiers and scopes. Look up anything sensitive server-side.',
        });
      }
    }

    // Active JWT forgery verification on protected / allow-listed routes.
    const protectedRoutes = ctx.routes.filter(
      (r) => r.method !== 'DELETE' && !r.graphql && (r.protected || r.allow.length > 0),
    );
    for (const route of protectedRoutes) {
      const routeAuth = defaultAuthForRoute(ctx.config, route);
      const authConfig =
        routeAuth.identity && routeAuth.identity !== 'anonymous'
          ? ctx.config.identities[routeAuth.identity]
          : ctx.config.auth;
      const foundJwt = findAuthJwt(authConfig);
      if (!foundJwt) continue;
      const decoded = decode(foundJwt.token);
      if (!decoded) continue;

      const anonRes = await ctx.http.request({
        method: route.method,
        path: route.path,
        identity: 'anonymous',
      });
      if (anonRes.status !== 401 && anonRes.status !== 403) continue;

      const authRes = await ctx.http.request({
        method: route.method,
        path: route.path,
        ...routeAuth,
      });
      if (authRes.status < 200 || authRes.status >= 300) continue;

      const label = routeLabel(route);
      const sendForged = (forged: string) =>
        ctx.http.request({
          method: route.method,
          path: route.path,
          identity: 'anonymous',
          headers: { [foundJwt.headerName]: foundJwt.headerValue.replace(foundJwt.token, forged) },
        });

      const alg = String(decoded.header['alg'] ?? '').toLowerCase();
      if (alg !== 'none') {
        const res = await sendForged(makeAlgNone(foundJwt.token, decoded));
        if (res.status >= 200 && res.status < 300) {
          findings.push(
            ctx.finding({
              key: `active-alg-none:${label}`,
              title: `Server accepts unsigned JWT (alg: none): ${label}`,
              severity: 'critical',
              description:
                `${label} rejected an unauthenticated request (${anonRes.status}) but returned ` +
                `${res.status} for a forged JWT with "alg": "none" and an empty signature. ` +
                'Any attacker can forge arbitrary identities and roles.',
              remediation:
                'Reject "alg": "none" and pin allowed signing algorithms explicitly in your JWT verifier.',
              references: REFERENCES,
              target: res.evidence.request.url,
              evidence: stripSnippet(res.evidence),
              proof: `Forged token accepted: HTTP ${res.status}`,
            }),
          );
        }
      }

      const tampered = tamperSignature(foundJwt.token);
      if (tampered) {
        const res = await sendForged(tampered);
        if (res.status >= 200 && res.status < 300) {
          findings.push(
            ctx.finding({
              key: `active-invalid-sig:${label}`,
              title: `Server accepts JWT with invalid signature: ${label}`,
              severity: 'critical',
              description:
                `${label} rejected an unauthenticated request (${anonRes.status}) but returned ` +
                `${res.status} when the JWT signature was modified. The server is decoding tokens ` +
                'without verifying their signature.',
              remediation:
                'Use your JWT library’s verify() function with the signing secret/public key on every request.',
              references: REFERENCES,
              target: res.evidence.request.url,
              evidence: stripSnippet(res.evidence),
              proof: `Forged token accepted: HTTP ${res.status}`,
            }),
          );
        }
      }
    }

    return findings;
  },
};
