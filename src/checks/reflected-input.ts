import type { Check, CheckContext, Finding, HttpResponse, ResolvedRoute } from '../types.js';
import { BODY_METHODS, isHtml } from './shared.js';

const MARKER = 'pentryXSS9z3';

const COMMON_PARAMS = [
  'q',
  'query',
  'search',
  's',
  'term',
  'keyword',
  'name',
  'id',
  'user',
  'username',
  'email',
  'message',
  'msg',
  'text',
  'title',
  'comment',
  'error',
  'redirect',
  'url',
  'next',
  'return',
  'page',
  'lang',
];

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
      const raw = res.body.includes(`${marker}<svg`);
      const encoded = [`${marker}&lt;`, `${marker}%3C`, `${marker}\\u003c`].some((form) =>
        res.body.includes(form),
      );
      return raw && !encoded;
    })
    .map(({ param }) => param);
}

function send(ctx: CheckContext, route: ResolvedRoute, probes: Probe[]): Promise<HttpResponse> {
  if (BODY_METHODS.has(route.method)) {
    const form = new URLSearchParams(probes.map((p) => [p.param, payload(p.marker)]));
    return ctx.http.request({
      method: route.method,
      path: route.path,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
  }
  const url = new URL(ctx.http.resolve(route.path));
  for (const p of probes) url.searchParams.set(p.param, payload(p.marker));
  return ctx.http.request({ method: 'GET', path: url.toString() });
}

export const reflectedInputCheck: Check = {
  id: 'reflected-input',
  title: 'Reflected input (potential XSS)',
  description: 'Injects a benign marker and detects unencoded reflection in HTML responses.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    for (const route of ctx.routes) {
      if (route.method === 'DELETE') continue;

      const declared = route.params.length > 0 ? route.params : ['q'];
      const common = COMMON_PARAMS.filter((p) => !declared.includes(p));
      const label = route.method === 'GET' ? route.path : `${route.method} ${route.path}`;

      for (const params of [declared, common]) {
        const probes = buildProbes(params);
        const res = await send(ctx, route, probes);
        const reflected = reflectedParams(res, probes);
        if (reflected.length === 0) continue;

        const names = reflected.map((p) => `"${p}"`).join(', ');
        findings.push(
          ctx.finding({
            key: label,
            title: `Reflected input without output encoding: ${label}`,
            severity: 'high',
            description:
              `A marker containing HTML metacharacters, sent in the ${names} ` +
              `parameter${reflected.length > 1 ? 's' : ''}, was reflected unencoded into the HTML ` +
              `response from ${route.path}. Reflecting attacker-controlled input verbatim into ` +
              'HTML is the precondition for reflected cross-site scripting (XSS).',
            remediation:
              'Context-aware output encoding for all user input rendered into HTML. Prefer ' +
              'auto-escaping templates and a strict Content-Security-Policy as defense in depth.',
            references: [
              'https://owasp.org/www-community/attacks/xss/',
              'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
            ],
            target: res.evidence.request.url,
            evidence: res.evidence,
          }),
        );
        break;
      }
    }

    return findings;
  },
};
