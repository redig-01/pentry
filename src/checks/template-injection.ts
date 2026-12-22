import type { Check, CheckContext, Finding } from '../types.js';
import {
  defaultAuthForRoute,
  isInjectableRoute,
  mapWithConcurrency,
  paramSets,
  probeFormats,
  probeWithFallback,
  routeLabel,
  trailingIdPath,
} from './shared.js';

const ENGINES = [
  {
    syntax: '{{1337*1337}}',
    result: '1787569',
    engines: 'Jinja2, Twig, Nunjucks, Handlebars helpers',
  },
  {
    syntax: '${1337*1338}',
    result: '1788906',
    engines: 'JavaScript template literals, FreeMarker, Thymeleaf',
  },
  { syntax: '<%= 1337*1339 %>', result: '1790243', engines: 'EJS, ERB' },
  { syntax: '#{1337*1340}', result: '1791580', engines: 'Pug, Ruby string interpolation' },
];

const PAYLOAD = ENGINES.map((e) => e.syntax).join('');

export const templateInjectionCheck: Check = {
  id: 'template-injection',
  title: 'Server-side template injection',
  description:
    'Sends template arithmetic in parameters and flags responses where it was evaluated.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter(isInjectableRoute);
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const normal = await ctx.observe(route).catch(() => undefined);
      const findHit = (body: string) =>
        ENGINES.find((e) => body.includes(e.result) && !normal?.body.includes(e.result));

      let matched:
        | { res: Awaited<ReturnType<typeof ctx.http.request>>; hit: (typeof ENGINES)[number] }
        | undefined;

      for (const format of probeFormats(route)) {
        for (const params of paramSets(route)) {
          const outcome = await probeWithFallback(
            ctx,
            route,
            params,
            format,
            (list) => list.map((p) => [p, PAYLOAD]),
            (res) => findHit(res.body),
          );
          if (outcome) {
            matched = outcome;
            break;
          }
        }
        if (matched) break;
      }

      if (!matched && route.method === 'GET') {
        const idPath = trailingIdPath(route.path, PAYLOAD);
        if (idPath) {
          const res = await ctx.http.request({
            method: 'GET',
            path: idPath,
            ...defaultAuthForRoute(ctx.config, route),
          });
          const hit = findHit(res.body);
          if (hit) matched = { res, hit };
        }
      }

      if (!matched) return [];

      const label = routeLabel(route);
      return [
        ctx.finding({
          key: label,
          title: `Server-side template injection: ${label}`,
          severity: 'high',
          description:
            `Input containing ${matched.hit.syntax} came back as ${matched.hit.result}, so ${label} evaluates ` +
            `user input as a template (${matched.hit.engines}). Template injection usually leads to ` +
            'reading server files or running code on the server.',
          remediation:
            'Never build templates from user input. Pass input to the template as data, and ' +
            'keep template strings static.',
          references: [
            'https://portswigger.net/web-security/server-side-template-injection',
            'https://cwe.mitre.org/data/definitions/1336.html',
          ],
          target: matched.res.evidence.request.url,
          evidence: matched.res.evidence,
          proof: matched.hit.result,
        }),
      ];
    });

    return perRoute.flat();
  },
};
