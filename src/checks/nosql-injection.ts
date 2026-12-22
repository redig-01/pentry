import type { Check, CheckContext, Finding, HttpResponse } from '../types.js';
import {
  BODY_METHODS,
  defaultAuthForRoute,
  isInjectableRoute,
  mapWithConcurrency,
  routeLabel,
} from './shared.js';

const ERROR_SIGNATURE =
  /MongoServerError|MongoError|BSONError|unknown top level operator|unknown operator:|cannot apply \$(?:ne|gt|regex)|\$where.*(?:error|exception)/i;

const SENTINEL = 'pentry_nosql_none_9z3';

const REFERENCES = [
  'https://owasp.org/www-community/attacks/NoSQL_Injection',
  'https://cwe.mitre.org/data/definitions/943.html',
];

function isBypass(
  normal: HttpResponse | undefined,
  sentinelRes: HttpResponse,
  operatorRes: HttpResponse,
): boolean {
  const deniedSentinel =
    sentinelRes.status === 401 || sentinelRes.status === 403 || sentinelRes.status === 404;
  return (
    deniedSentinel &&
    operatorRes.status === 200 &&
    operatorRes.body.trim().length > 0 &&
    operatorRes.body !== sentinelRes.body &&
    operatorRes.body !== normal?.body
  );
}

function isErrorHit(
  normal: HttpResponse | undefined,
  sentinelRes: HttpResponse,
  operatorRes: HttpResponse,
): boolean {
  return (
    ERROR_SIGNATURE.test(operatorRes.body) &&
    !ERROR_SIGNATURE.test(sentinelRes.body) &&
    !(normal && ERROR_SIGNATURE.test(normal.body))
  );
}

export const nosqlInjectionCheck: Check = {
  id: 'nosql-injection',
  title: 'NoSQL injection',
  description:
    'Probes JSON bodies and query parameters with MongoDB-style operators ($ne) to detect errors or auth/query bypasses.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter(isInjectableRoute);
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const label = routeLabel(route);
      const auth = defaultAuthForRoute(ctx.config, route);
      const normal = await ctx.observe(route).catch(() => undefined);

      if (BODY_METHODS.has(route.method)) {
        if (route.contentType === 'form') return [];
        const groups =
          route.params.length > 0
            ? [route.params]
            : [
                ['username', 'password'],
                ['email', 'password'],
                ['id', 'q', 'search'],
              ];

        for (const group of groups) {
          const sentinelBody = Object.fromEntries(group.map((p) => [p, SENTINEL]));
          const operatorBody = Object.fromEntries(group.map((p) => [p, { $ne: SENTINEL }]));

          const sentinelRes = await ctx.http.request({
            method: route.method,
            path: route.path,
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(sentinelBody),
            ...auth,
          });
          const operatorRes = await ctx.http.request({
            method: route.method,
            path: route.path,
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(operatorBody),
            ...auth,
          });

          if (isErrorHit(normal, sentinelRes, operatorRes)) {
            return [
              ctx.finding({
                key: `${label}:error`,
                title: `NoSQL injection: database error from ${label}`,
                severity: 'high',
                description:
                  `Sending a JSON {$ne} operator to ${label} triggered a NoSQL operator error ` +
                  'that did not occur for a plain string value. Request input may be passed ' +
                  'directly into a database query filter.',
                remediation:
                  'Validate request fields as primitive strings/numbers (e.g. with Zod) before ' +
                  'building database queries, and never spread raw request objects into filters.',
                references: REFERENCES,
                target: operatorRes.evidence.request.url,
                evidence: operatorRes.evidence,
                proof: operatorRes.body.slice(0, 120) || `HTTP ${operatorRes.status}`,
              }),
            ];
          }
          if (isBypass(normal, sentinelRes, operatorRes)) {
            return [
              ctx.finding({
                key: `${label}:bypass`,
                title: `NoSQL injection: operator bypass on ${label}`,
                severity: 'critical',
                description:
                  `${label} denied a plain sentinel string (${sentinelRes.status}) but returned ` +
                  `200 when given a JSON {"$ne": ...} operator object. Attackers can bypass ` +
                  'authentication or read records without knowing valid values.',
                remediation:
                  'Enforce strict primitive types (e.g. string) for every query parameter before ' +
                  'querying the database, and reject object values containing "$" operators.',
                references: REFERENCES,
                target: operatorRes.evidence.request.url,
                evidence: operatorRes.evidence,
                proof: operatorRes.body.slice(0, 120) || `HTTP ${operatorRes.status}`,
              }),
            ];
          }
        }
        return [];
      }

      if (route.method === 'GET') {
        const params = route.params.length > 0 ? route.params : ['username', 'user', 'email', 'id'];
        for (const param of params) {
          const sentinelUrl = new URL(ctx.http.resolve(route.path));
          sentinelUrl.searchParams.set(param, SENTINEL);
          const operatorUrl = new URL(ctx.http.resolve(route.path));
          operatorUrl.searchParams.set(`${param}[$ne]`, SENTINEL);

          const sentinelRes = await ctx.http.request({
            method: 'GET',
            path: sentinelUrl.toString(),
            ...auth,
          });
          const operatorRes = await ctx.http.request({
            method: 'GET',
            path: operatorUrl.toString(),
            ...auth,
          });

          if (isErrorHit(normal, sentinelRes, operatorRes)) {
            return [
              ctx.finding({
                key: `${label}:error`,
                title: `NoSQL injection: database error from ${label}`,
                severity: 'high',
                description:
                  `Sending "${param}[$ne]" to ${label} triggered a NoSQL operator error that did ` +
                  'not occur for a plain string value.',
                remediation:
                  'Validate query parameter types strictly as strings/numbers and disable nested ' +
                  'object query parsing if unused.',
                references: REFERENCES,
                target: operatorRes.evidence.request.url,
                evidence: operatorRes.evidence,
                proof: operatorRes.body.slice(0, 120) || `HTTP ${operatorRes.status}`,
              }),
            ];
          }
          if (isBypass(normal, sentinelRes, operatorRes)) {
            return [
              ctx.finding({
                key: `${label}:bypass`,
                title: `NoSQL injection: operator bypass on ${label}`,
                severity: 'critical',
                description:
                  `${label} returned ${sentinelRes.status} for a plain "${param}" value but ` +
                  `returned 200 with different content for "${param}[$ne]".`,
                remediation:
                  'Validate query parameters as primitive strings/numbers and reject nested ' +
                  'operator objects.',
                references: REFERENCES,
                target: operatorRes.evidence.request.url,
                evidence: operatorRes.evidence,
                proof: operatorRes.body.slice(0, 120) || `HTTP ${operatorRes.status}`,
              }),
            ];
          }
        }
      }

      return [];
    });

    return perRoute.flat();
  },
};
