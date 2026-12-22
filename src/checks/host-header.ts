import type { Check, CheckContext, Finding, HttpResponse } from '../types.js';
import {
  alsoAffects,
  defaultAuthForRoute,
  isStaticAssetPath,
  mapWithConcurrency,
  type Observation,
  routeLabel,
} from './shared.js';

const PROBE_HOST = 'pentry-host.example';

const PROBES = [
  { key: 'x-forwarded-host', header: 'X-Forwarded-Host' },
  { key: 'host', header: 'Host' },
];

function reflectsHost(res: HttpResponse): boolean {
  const location = res.headers['location'] ?? '';
  if (location.includes(`//${PROBE_HOST}`)) return true;
  return new RegExp(`(?:https?:)?//${PROBE_HOST.replace(/\./g, '\\.')}[/"'\\s>:]`, 'i').test(
    res.body,
  );
}

export const hostHeaderCheck: Check = {
  id: 'host-header',
  title: 'Host header injection',
  description:
    'Sends a spoofed Host / X-Forwarded-Host and checks whether it ends up in links or redirects.',
  severity: 'medium',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const routes = ctx.routes.filter((r) => r.method === 'GET' && !isStaticAssetPath(r.path));

    for (const probe of PROBES) {
      const results = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
        const res = await ctx.http.request({
          method: 'GET',
          path: route.path,
          headers: { [probe.key]: PROBE_HOST },
          ...defaultAuthForRoute(ctx.config, route),
        });
        return reflectsHost(res) ? { route, res } : undefined;
      });
      const affected = results.filter((entry): entry is Observation => Boolean(entry));
      const [first, ...others] = affected;
      if (!first) continue;

      findings.push(
        ctx.finding({
          key: probe.key,
          title: `${probe.header} header is trusted when building URLs`,
          severity: 'medium',
          description:
            `A request to ${routeLabel(first.route)} with "${probe.header}: ${PROBE_HOST}" came ` +
            'back with that host in a redirect or an absolute link. If the app builds password ' +
            'reset links, cache keys or redirects this way, an attacker can point them at their ' +
            `own server.${alsoAffects(others)}`,
          remediation:
            'Build absolute URLs from a configured base URL, not from request headers. Only ' +
            'honor X-Forwarded-Host when it is set by a proxy you control.',
          references: [
            'https://portswigger.net/web-security/host-header',
            'https://cwe.mitre.org/data/definitions/644.html',
          ],
          target: first.res.evidence.request.url,
          evidence: first.res.evidence,
          proof: PROBE_HOST,
        }),
      );
    }

    return findings;
  },
};
