import type { Check, CheckContext, Finding, HttpResponse } from '../types.js';
import {
  isInjectableRoute,
  mapWithConcurrency,
  paramSets,
  probeFormats,
  probeWithFallback,
  routeLabel,
} from './shared.js';

const SENTINEL_HOST = 'pentry-redirect.example';

const REDIRECT_PARAMS = [
  'next',
  'url',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'redirectTo',
  'return',
  'returnTo',
  'return_to',
  'returnUrl',
  'continue',
  'dest',
  'destination',
  'goto',
  'target',
  'to',
  'r',
];

const BODY_REDIRECT = new RegExp(
  `(?:http-equiv\\s*=\\s*["']?refresh["']?[^>]*content\\s*=\\s*["'][^"']*url\\s*=\\s*["']?|` +
    `location(?:\\.href)?\\s*=\\s*["']|location\\.(?:replace|assign)\\(\\s*["'])` +
    `(?:https?:)?//${SENTINEL_HOST.replace(/\./g, '\\.')}/([\\w-]+)`,
  'i',
);

function redirectedParam(res: HttpResponse): string | undefined {
  const location = res.headers['location'];
  if (res.status >= 300 && res.status < 400 && location) {
    try {
      const url = new URL(location, res.evidence.request.url);
      if (url.hostname === SENTINEL_HOST) return url.pathname.slice(1) || '?';
    } catch {
      return undefined;
    }
  }
  return BODY_REDIRECT.exec(res.body)?.[1];
}

export const openRedirectCheck: Check = {
  id: 'open-redirect',
  title: 'Open redirect',
  description:
    'Sends an external URL in redirect-style parameters and checks where the app sends you.',
  severity: 'medium',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter(isInjectableRoute);
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const sets = route.params.length > 0 ? paramSets(route, REDIRECT_PARAMS) : [REDIRECT_PARAMS];
      const attempts = [
        ...sets.map((params) => ({ params, prefix: `https://${SENTINEL_HOST}/` })),
        ...sets.map((params) => ({ params, prefix: `//${SENTINEL_HOST}/` })),
      ];

      for (const format of probeFormats(route)) {
        for (const { params, prefix } of attempts) {
          const outcome = await probeWithFallback(
            ctx,
            route,
            params,
            format,
            (list) => list.map((p) => [p, `${prefix}${p}`]),
            (res) => redirectedParam(res),
          );
          if (!outcome) continue;

          const label = routeLabel(route);
          return [
            ctx.finding({
              key: label,
              title: `Open redirect: ${label}`,
              severity: 'medium',
              description:
                `The "${outcome.hit}" parameter accepted ${prefix}… and ${label} redirected the browser ` +
                'there. Attackers use open redirects to make phishing links look like they belong ' +
                'to your domain, and to steal OAuth codes and tokens passed in redirect URLs.',
              remediation:
                'Only redirect to relative paths or to an allowlist of hosts. Reject values that ' +
                'start with "//" or a scheme, and resolve the URL before checking its host.',
              references: [
                'https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html',
                'https://cwe.mitre.org/data/definitions/601.html',
              ],
              target: outcome.res.evidence.request.url,
              evidence: outcome.res.evidence,
              proof: outcome.res.headers['location'] ? 'location' : SENTINEL_HOST,
            }),
          ];
        }
      }
      return [];
    });

    return perRoute.flat();
  },
};
