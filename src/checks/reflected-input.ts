import type { Check, CheckContext, Finding, HttpResponse } from '../types.js';
import {
  isHtml,
  isInjectableRoute,
  mapWithConcurrency,
  paramSets,
  probeFormats,
  probeWithFallback,
  routeLabel,
} from './shared.js';

const MARKER = 'pentryXSS9z3';

interface Probe {
  param: string;
  marker: string;
}

// The first param keeps the bare marker so old `?q=` fingerprints still match.
function buildProbes(params: string[]): Probe[] {
  return params.map((param, i) => ({ param, marker: i === 0 ? MARKER : `${MARKER}${i}` }));
}

const payload = (marker: string): string => `${marker}<svg/onload>"`;

function reflectedParams(res: HttpResponse, probes: Probe[]): string[] {
  if (!isHtml(res)) return [];
  return probes
    .filter(({ marker }) => {
      if (res.body.includes(`${marker}<svg`)) return true;
      const attrBreakout = new RegExp(
        `<[^>]+\\b[\\w:-]+\\s*=\\s*"[^"]*${marker}(?:<svg\\/onload>|&lt;svg\\/onload&gt;)"`,
        'i',
      );
      return attrBreakout.test(res.body);
    })
    .map(({ param }) => param);
}

export const reflectedInputCheck: Check = {
  id: 'reflected-input',
  title: 'Reflected input (potential XSS)',
  description: 'Injects a benign marker and detects unencoded reflection in HTML responses.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter(isInjectableRoute);
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const label = routeLabel(route);

      for (const format of probeFormats(route)) {
        for (const params of paramSets(route)) {
          const outcome = await probeWithFallback(
            ctx,
            route,
            params,
            format,
            (list) => buildProbes(list).map((p) => [p.param, payload(p.marker)]),
            (res, list) => {
              const reflected = reflectedParams(res, buildProbes(list));
              return reflected.length > 0 ? reflected : undefined;
            },
          );
          if (!outcome) continue;

          const names = outcome.hit.map((p) => `"${p}"`).join(', ');
          return [
            ctx.finding({
              key: label,
              title: `Reflected input without output encoding: ${label}`,
              severity: 'high',
              description:
                `A marker containing HTML metacharacters, sent in the ${names} ` +
                `parameter${outcome.hit.length > 1 ? 's' : ''}, was reflected unencoded into the HTML ` +
                `response from ${route.path}. Reflecting attacker-controlled input verbatim into ` +
                'HTML is the precondition for reflected cross-site scripting (XSS).',
              remediation:
                'Context-aware output encoding for all user input rendered into HTML. Prefer ' +
                'auto-escaping templates and a strict Content-Security-Policy as defense in depth.',
              references: [
                'https://owasp.org/www-community/attacks/xss/',
                'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
              ],
              target: outcome.res.evidence.request.url,
              evidence: outcome.res.evidence,
              proof: MARKER,
            }),
          ];
        }
      }
      return [];
    });

    return perRoute.flat();
  },
};
