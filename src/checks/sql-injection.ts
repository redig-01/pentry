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

export const SQL_ERRORS: Array<{ db: string; pattern: RegExp }> = [
  {
    db: 'MySQL',
    pattern: /You have an error in your SQL syntax|ER_PARSE_ERROR|mysqli?_fetch|MySqlException/i,
  },
  {
    db: 'PostgreSQL',
    pattern:
      /syntax error at or near|unterminated quoted string at or near|PG::SyntaxError|PSQLException/i,
  },
  {
    db: 'SQLite',
    pattern: /SQLITE_ERROR|sqlite3\.OperationalError|unrecognized token:|SQLiteException/i,
  },
  {
    db: 'SQL Server',
    pattern:
      /Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|SqlException/i,
  },
  { db: 'Oracle', pattern: /\bORA-0\d{4}\b|quoted string not properly terminated/i },
  {
    db: 'SQL',
    pattern:
      /SQLSTATE\[42\w+\]|(?:SequelizeDatabaseError|QueryFailedError)[\s\S]{0,200}(?:syntax|unterminated|unclosed|parse|token|quote)/i,
  },
];

export const SQL_PAYLOAD = `1'"`;

export const sqlErrorText = (body: string): string | undefined =>
  SQL_ERRORS.map((s) => s.pattern.exec(body)?.[0]).find(Boolean);

export const sqlInjectionCheck: Check = {
  id: 'sql-injection',
  title: 'SQL injection (error-based)',
  description: 'Sends quote characters in parameters and flags database errors in the response.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter(isInjectableRoute);
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const normal = await ctx.observe(route).catch(() => undefined);
      const findHit = (body: string) =>
        SQL_ERRORS.find((s) => s.pattern.test(body) && !(normal && s.pattern.test(normal.body)));

      let matched: { res: Awaited<ReturnType<typeof ctx.http.request>>; db: string } | undefined;

      for (const format of probeFormats(route)) {
        for (const params of paramSets(route)) {
          const outcome = await probeWithFallback(
            ctx,
            route,
            params,
            format,
            (list) => list.map((p) => [p, SQL_PAYLOAD]),
            (res) => findHit(res.body)?.db,
          );
          if (outcome) {
            matched = { res: outcome.res, db: outcome.hit };
            break;
          }
        }
        if (matched) break;
      }

      if (!matched && route.method === 'GET') {
        const idPath = trailingIdPath(route.path, SQL_PAYLOAD);
        if (idPath) {
          const res = await ctx.http.request({
            method: 'GET',
            path: idPath,
            ...defaultAuthForRoute(ctx.config, route),
          });
          const hit = findHit(res.body);
          if (hit) matched = { res, db: hit.db };
        }
      }

      if (!matched) return [];

      const label = routeLabel(route);
      return [
        ctx.finding({
          key: label,
          title: `SQL injection: database error from ${label}`,
          severity: 'high',
          description:
            `A quote character in a parameter made ${label} return a ${matched.db} error. The input ` +
            'reaches the query as SQL rather than as a value, which usually means the query is ' +
            'built by string concatenation and is injectable.',
          remediation:
            'Use parameterized queries or your ORM’s query builder for every value. Never ' +
            'concatenate request input into SQL, and return generic errors to clients.',
          references: [
            'https://owasp.org/www-community/attacks/SQL_Injection',
            'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
          ],
          target: matched.res.evidence.request.url,
          evidence: matched.res.evidence,
          proof: sqlErrorText(matched.res.body),
        }),
      ];
    });

    return perRoute.flat();
  },
};
