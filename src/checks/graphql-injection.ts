import type { Check, CheckContext, Finding, HttpResponse } from '../types.js';
import { defaultAuthForRoute, mapWithConcurrency, routeKey, routeLabel } from './shared.js';
import { SQL_ERRORS, SQL_PAYLOAD, sqlErrorText } from './sql-injection.js';

// Mutations are left alone: a probe that works there would write data.
export const graphqlInjectionCheck: Check = {
  id: 'graphql-injection',
  title: 'SQL injection through GraphQL arguments',
  description:
    'Sends a quote character in each string argument of discovered GraphQL queries and flags database errors.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter((r) => r.graphql?.kind === 'query' && r.graphql.probe);
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const probe = route.graphql!.probe!;
      const send = (variables: Record<string, unknown>): Promise<HttpResponse> =>
        ctx.http.request({
          method: 'POST',
          path: route.path,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ query: probe.query, variables }),
          ...defaultAuthForRoute(ctx.config, route),
        });

      const normal = await send(probe.variables);
      for (const arg of probe.strings) {
        const res = await send({ ...probe.variables, [arg]: SQL_PAYLOAD });
        const hit = SQL_ERRORS.find(
          (s) => s.pattern.test(res.body) && !s.pattern.test(normal.body),
        );
        if (!hit) continue;
        const label = routeLabel(route);
        return [
          ctx.finding({
            key: `${routeKey(route)}:${arg}`,
            title: `SQL injection in GraphQL: ${route.graphql!.field}(${arg})`,
            severity: 'high',
            description:
              `A quote character in the "${arg}" argument of ${label} made the resolver return a ` +
              `${hit.db} error. The argument reaches a SQL query as code rather than as a value.`,
            remediation:
              'Use parameterized queries in the resolver, and mask resolver errors before they ' +
              'reach clients (e.g. Apollo `formatError`).',
            references: [
              'https://owasp.org/www-community/attacks/SQL_Injection',
              'https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html',
            ],
            target: res.evidence.request.url,
            evidence: res.evidence,
            proof: sqlErrorText(res.body),
          }),
        ];
      }
      return [];
    });
    return perRoute.flat();
  },
};
