import type { Check, CheckContext, Finding } from '../types.js';
import { isHtml, observeRoutes, routeLabel } from './shared.js';

const FORM = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
const TOKEN_FIELD =
  /<input\b[^>]*\bname\s*=\s*["']?[^"'\s>]*(?:csrf|xsrf|_token|authenticity_token|requestverificationtoken|nonce)/i;

const attr = (attrs: string, name: string): string | undefined =>
  new RegExp(`\\b${name}\\s*=\\s*["']?([^"'\\s>]*)`, 'i').exec(attrs)?.[1];

export const csrfCheck: Check = {
  id: 'csrf',
  title: 'Cross-site request forgery',
  description:
    'Flags POST forms without an anti-CSRF token when cookies are not SameSite-protected.',
  severity: 'medium',
  passive: true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const observations = await observeRoutes(ctx);

    const observedCookies = observations.flatMap(({ res }) => res.setCookies);
    const unprotectedCookies = observedCookies
      .filter((c) => !/;\s*samesite\s*=\s*(?:lax|strict)/i.test(c))
      .map((c) => c.split('=')[0]!.trim());

    const hasConfiguredCookieAuth =
      Boolean(ctx.config.auth?.cookie) ||
      Object.values(ctx.config.identities).some((id) => Boolean(id.cookie));
    const configuredCookieFallback = observedCookies.length === 0 && hasConfiguredCookieAuth;

    if (unprotectedCookies.length === 0 && !configuredCookieFallback) return [];

    const reason =
      unprotectedCookies.length > 0
        ? `the app sets cookies without SameSite=Lax/Strict (${[...new Set(unprotectedCookies)].join(', ')})`
        : 'cookie-based authentication is configured and no SameSite=Lax/Strict Set-Cookie header was observed';

    const findings: Finding[] = [];
    for (const { route, res } of observations) {
      if (!isHtml(res)) continue;
      for (const [form, attrs, inner] of res.body.matchAll(FORM)) {
        if ((attr(attrs!, 'method') ?? 'get').toLowerCase() !== 'post') continue;
        if (TOKEN_FIELD.test(inner!)) continue;

        const action = attr(attrs!, 'action') || route.path;
        let target = action;
        try {
          const resolvedAction = new URL(action, res.evidence.request.url);
          if (resolvedAction.origin !== ctx.baseUrl.origin) continue;
          target = resolvedAction.pathname;
        } catch {
          // Keep non-URL action values as-is.
        }
        const label = routeLabel(route);
        findings.push(
          ctx.finding({
            key: `${route.path}:${action}`,
            title: `POST form without CSRF token: ${label}`,
            severity: 'medium',
            ...(route.source === 'config' ? {} : { group: target }),
            description:
              `The form on ${label} posts to ${action} with no anti-CSRF token, and ${reason}. ` +
              'Another site can submit this form on behalf of a logged-in user.',
            remediation:
              'Add a per-session CSRF token to every state-changing form and verify it server-side, ' +
              'and set SameSite=Lax (or Strict) on session cookies.',
            references: [
              'https://owasp.org/www-community/attacks/csrf',
              'https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html',
            ],
            target: res.evidence.request.url,
            evidence: res.evidence,
            proof: form.slice(0, form.indexOf('>') + 1),
          }),
        );
      }
    }

    return findings;
  },
};
