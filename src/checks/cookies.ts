import type { Check, CheckContext, Finding, Severity } from '../types.js';
import { observeRoutes } from './shared.js';

interface CookieFlagRule {
  test: (attrs: string) => boolean;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  httpsOnly?: boolean;
}

const RULES: CookieFlagRule[] = [
  {
    test: (a) => !/;\s*httponly/i.test(a),
    title: 'Cookie missing HttpOnly flag',
    severity: 'medium',
    description:
      'A cookie was set without the HttpOnly flag, so it is readable from JavaScript. If the ' +
      'cookie holds a session or auth token, any XSS becomes a full account takeover.',
    remediation: 'Add the HttpOnly attribute to session/auth cookies.',
  },
  {
    test: (a) => !/;\s*secure/i.test(a),
    title: 'Cookie missing Secure flag',
    severity: 'medium',
    httpsOnly: true,
    description:
      'A cookie was set over HTTPS without the Secure flag, so the browser will also send it ' +
      'over plain HTTP, where it can be intercepted.',
    remediation: 'Add the Secure attribute so the cookie is only sent over HTTPS.',
  },
  {
    test: (a) => !/;\s*samesite/i.test(a),
    title: 'Cookie missing SameSite attribute',
    severity: 'low',
    description:
      'A cookie was set without an explicit SameSite attribute. Relying on browser defaults ' +
      'leaves CSRF protection inconsistent across clients.',
    remediation: 'Set SameSite=Lax (or Strict) explicitly on cookies.',
  },
  {
    test: (a) => /;\s*samesite\s*=\s*none/i.test(a) && !/;\s*secure/i.test(a),
    title: 'Cookie sets SameSite=None without Secure',
    severity: 'medium',
    description:
      'A cookie specifies SameSite=None without the Secure attribute. Modern browsers reject ' +
      'such cookies outright, and older clients may send them over unencrypted HTTP.',
    remediation:
      'Add the Secure attribute whenever SameSite=None is used, or switch to SameSite=Lax.',
  },
];

const REFERENCES = [
  'https://owasp.org/www-community/controls/SecureCookieAttribute',
  'https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie',
];

export const cookiesCheck: Check = {
  id: 'cookies',
  title: 'Cookie security flags',
  description: 'Checks Set-Cookie responses for HttpOnly, Secure, and SameSite attributes.',
  severity: 'medium',
  passive: true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const isHttps = ctx.baseUrl.protocol === 'https:';
    const reported = new Set<string>();

    for (const { res } of await observeRoutes(ctx)) {
      for (const cookie of res.setCookies) {
        const name = cookie.split('=', 1)[0]?.trim() ?? 'cookie';

        for (const rule of RULES) {
          if (rule.httpsOnly && !isHttps) continue;
          const key = `${name}:${rule.title}`;
          if (reported.has(key) || !rule.test(cookie)) continue;
          reported.add(key);
          findings.push(
            ctx.finding({
              key,
              title: `${rule.title} (${name})`,
              severity: rule.severity,
              description: rule.description,
              remediation: rule.remediation,
              references: REFERENCES,
              target: res.evidence.request.url,
              evidence: res.evidence,
              proof: `set-cookie: ${cookie.replace(/=[^;]*/, '=[redacted]')}`,
            }),
          );
        }

        const prefixKey = `${name}:prefix`;
        const prefixIssue = checkCookiePrefix(name, cookie);
        if (prefixIssue && !reported.has(prefixKey)) {
          reported.add(prefixKey);
          findings.push(
            ctx.finding({
              key: prefixKey,
              title: `Cookie prefix requirements not met (${name})`,
              severity: 'medium',
              description: prefixIssue,
              remediation:
                '`__Host-` cookies must set Secure, Path=/, and no Domain; `__Secure-` cookies ' +
                'must set Secure. Otherwise the prefix gives a false sense of safety.',
              references: [
                'https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie#cookie_prefixes',
              ],
              target: res.evidence.request.url,
              evidence: res.evidence,
              proof: `set-cookie: ${cookie.replace(/=[^;]*/, '=[redacted]')}`,
            }),
          );
        }
      }
    }

    return findings;
  },
};

function checkCookiePrefix(name: string, cookie: string): string | null {
  const secure = /;\s*secure/i.test(cookie);
  if (name.startsWith('__Host-')) {
    const pathRoot = /;\s*path=\/(;|\s|$)/i.test(cookie);
    const hasDomain = /;\s*domain=/i.test(cookie);
    if (!secure || !pathRoot || hasDomain) {
      return `Cookie "${name}" uses the __Host- prefix but does not meet its requirements (Secure, Path=/, no Domain).`;
    }
  } else if (name.startsWith('__Secure-') && !secure) {
    return `Cookie "${name}" uses the __Secure- prefix but is not marked Secure.`;
  }
  return null;
}
