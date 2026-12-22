import type { Check, CheckContext, Finding, HttpRequestOptions } from '../types.js';
import {
  BODY_METHODS,
  defaultAuthForRoute,
  isInjectableRoute,
  mapWithConcurrency,
} from './shared.js';

const SIGNATURES: Array<{ stack: string; pattern: RegExp }> = [
  { stack: 'Node.js', pattern: /\bat\s+[\w.<>]+\s+\(.*:\d+:\d+\)/ },
  { stack: 'Node.js', pattern: /\/node_modules\/.*:\d+:\d+/ },
  { stack: 'Python', pattern: /Traceback \(most recent call last\):/ },
  { stack: 'Java', pattern: /\bat\s+[\w.$]+\([\w.]+\.java:\d+\)/ },
  { stack: 'PHP', pattern: /Fatal error:.*on line \d+|Stack trace:\s*#0/ },
  { stack: 'Ruby', pattern: /\b(?:app\/controllers|gems)\/.*\.rb:\d+:in / },
  { stack: '.NET', pattern: /\bat System\.[\w.]+\(.*\) in .*:line \d+/ },
];

export const errorDisclosureCheck: Check = {
  id: 'error-disclosure',
  title: 'Verbose error disclosure',
  description: 'Detects stack traces / framework internals leaked in error responses.',
  severity: 'medium',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter(isInjectableRoute);
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const base = route.path.replace(/\/$/, '');
      const label = route.method === 'GET' ? route.path : `${route.method} ${route.path}`;
      const auth = defaultAuthForRoute(ctx.config, route);
      const probes: HttpRequestOptions[] = [
        { method: 'GET', path: `${base}/pentry-nonexistent-aaa`, ...auth },
        {
          method: 'GET',
          path: `${route.path}${route.path.includes('?') ? '&' : '?'}pentry=%27%22%5B%5D`,
          ...auth,
        },
      ];
      if (BODY_METHODS.has(route.method)) {
        probes.push({
          method: route.method,
          path: route.path,
          headers: { 'content-type': 'application/json' },
          body: '{"pentry":',
          ...auth,
        });
      }

      for (const probe of probes) {
        const res = await ctx.http.request(probe);
        const hit = SIGNATURES.find((s) => s.pattern.test(res.body));
        if (!hit) continue;

        return ctx.finding({
          key: label,
          title: `Stack trace disclosed in error response (${label})`,
          severity: 'medium',
          ...(route.source === 'config' ? {} : { group: hit.stack }),
          description:
            `An error response from ${label} exposed a ${hit.stack} stack trace / internal ` +
            'paths. This leaks framework versions, file layout, and logic that aid an attacker.',
          remediation:
            'Return generic error pages in production. Disable debug/verbose error output and ' +
            'log details server-side instead.',
          references: [
            'https://owasp.org/www-community/Improper_Error_Handling',
            'https://cwe.mitre.org/data/definitions/209.html',
          ],
          target: res.evidence.request.url,
          evidence: res.evidence,
          proof: hit.pattern.exec(res.body)?.[0],
        });
      }
      return undefined;
    });

    const seen = new Set<string>();
    return perRoute.filter((f): f is Finding => {
      if (!f || seen.has(f.fingerprint)) return false;
      seen.add(f.fingerprint);
      return true;
    });
  },
};
