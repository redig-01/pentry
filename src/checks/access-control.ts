import type {
  Check,
  CheckContext,
  Finding,
  HttpRequestOptions,
  HttpResponse,
  ResolvedRoute,
} from '../types.js';
import {
  BODY_METHODS,
  granted,
  refused,
  isSuccess,
  parseJson,
  routeKey,
  routeLabel,
} from './shared.js';

const ID_SEGMENT = /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const ID_FIELDS = ['id', '_id', 'uuid'];
const BFLA_REFS = [
  'https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/',
  'https://cwe.mitre.org/data/definitions/285.html',
];

function requestForRoute(route: ResolvedRoute, identity: string): HttpRequestOptions {
  const options: HttpRequestOptions = {
    method: route.method,
    path: route.path,
    identity,
  };
  if (route.body !== undefined && BODY_METHODS.has(route.method)) {
    if (typeof route.body === 'string') {
      options.body = route.body;
    } else {
      options.headers = { 'content-type': 'application/json' };
      options.body = JSON.stringify(route.body);
    }
  }
  return options;
}

function isLoginRedirect(status: number, location: string | undefined): boolean {
  return status >= 300 && status < 400 && /login|signin|auth/i.test(location ?? '');
}

export const accessControlCheck: Check = {
  id: 'access-control',
  title: 'Broken access control',
  description:
    'Verifies authentication and authorization policies (`protected`, `allow`, `deny`) across identities.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const identityNames = Object.keys(ctx.config.identities);
    const controlledRoutes = ctx.routes.filter(
      (r) => r.protected || r.allow.length > 0 || r.deny.length > 0,
    );

    for (const route of controlledRoutes) {
      const label = routeLabel(route);
      const allowsAnon = route.allow.includes('anonymous');
      const deniedSet = new Set<string>(route.deny);

      if (route.protected || (route.allow.length > 0 && !allowsAnon)) {
        deniedSet.add('anonymous');
      }
      if (route.allow.length > 0 && !allowsAnon) {
        for (const name of identityNames) {
          if (!route.allow.includes(name)) deniedSet.add(name);
        }
      }

      const deniedIdentities = [
        ...(deniedSet.has('anonymous') ? ['anonymous'] : []),
        ...[...deniedSet].filter((id) => id !== 'anonymous').sort(),
      ];

      // Run denied identities first so DELETE routes still exist when unauthorized callers probe them.
      for (const id of deniedIdentities) {
        const res = await ctx.http.request(requestForRoute(route, id));
        if (granted(route, res)) {
          if (id === 'anonymous') {
            findings.push(
              ctx.finding({
                key: routeKey(route),
                title: `Protected route reachable without authentication: ${route.operation ? label : route.path}`,
                severity: 'high',
                description:
                  `${label} is declared as protected, but an unauthenticated request returned ` +
                  `${res.status} instead of 401/403. This endpoint exposes data or actions to ` +
                  'anonymous users (broken access control).',
                remediation:
                  'Enforce authentication/authorization on this route server-side before returning ' +
                  'any data. Do not rely on the client hiding the route.',
                references: [
                  'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
                  'https://cwe.mitre.org/data/definitions/284.html',
                ],
                target: res.evidence.request.url,
                evidence: res.evidence,
                proof: res.body.slice(0, 120) || `HTTP ${res.status}`,
              }),
            );
          } else {
            findings.push(
              ctx.finding({
                key: `${routeKey(route)}:deny:${id}`,
                title: `Broken authorization: "${id}" can access ${label}`,
                severity: 'high',
                description:
                  `${label} is restricted against identity "${id}", but a request made as "${id}" ` +
                  `returned ${res.status}. This indicates broken object-level or function-level ` +
                  'authorization (BOLA/IDOR or BFLA).',
                remediation:
                  'Verify the caller’s role and resource ownership server-side on every request, ' +
                  'returning 403 (or 404 when hiding existence) for unauthorized identities.',
                references: [
                  'https://cwe.mitre.org/data/definitions/639.html',
                  'https://cwe.mitre.org/data/definitions/863.html',
                  'https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/',
                  'https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/',
                ],
                target: res.evidence.request.url,
                evidence: res.evidence,
                proof: res.body.slice(0, 120) || `HTTP ${res.status}`,
              }),
            );
          }
          continue;
        }

        if ((res.status === 401 || res.status === 403) && !route.graphql) {
          if (route.method === 'GET') {
            const headRes = await ctx.http.request({
              method: 'HEAD',
              path: route.path,
              identity: id,
            });
            if (headRes.status >= 200 && headRes.status < 300) {
              findings.push(
                ctx.finding({
                  key: `${route.method} ${route.path}:head-bypass:${id}`,
                  title: `Broken access control via HEAD override: "${id}" on ${label}`,
                  severity: 'high',
                  description:
                    `${label} denied "${id}" with ${res.status}, but a HEAD request to the same path ` +
                    `returned ${headRes.status}. Authorization middleware must apply to all HTTP methods.`,
                  remediation:
                    'Apply auth middleware consistently across GET, HEAD, and all route handlers, ' +
                    'rather than checking `req.method === "GET"`.',
                  references: [
                    'https://cwe.mitre.org/data/definitions/650.html',
                    'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
                  ],
                  target: headRes.evidence.request.url,
                  evidence: headRes.evidence,
                }),
              );
            }
          } else if (
            route.method === 'DELETE' ||
            route.method === 'PUT' ||
            route.method === 'PATCH'
          ) {
            const overrideRes = await ctx.http.request({
              method: 'POST',
              path: route.path,
              headers: { 'x-http-method-override': route.method },
              identity: id,
            });
            if (overrideRes.status >= 200 && overrideRes.status < 300) {
              const controlRes = await ctx.http.request({
                method: 'POST',
                path: route.path,
                identity: id,
              });
              if (controlRes.status < 200 || controlRes.status >= 300) {
                findings.push(
                  ctx.finding({
                    key: `${route.method} ${route.path}:method-override:${id}`,
                    title: `Broken access control via X-HTTP-Method-Override: "${id}" on ${label}`,
                    severity: 'high',
                    description:
                      `${label} denied "${id}" with ${res.status}, but POST with ` +
                      `X-HTTP-Method-Override: ${route.method} returned ${overrideRes.status} ` +
                      `(while a plain POST returned ${controlRes.status}).`,
                    remediation:
                      'Disable X-HTTP-Method-Override or run authorization checks after resolving ' +
                      'the effective HTTP method.',
                    references: [
                      'https://cwe.mitre.org/data/definitions/650.html',
                      'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
                    ],
                    target: overrideRes.evidence.request.url,
                    evidence: overrideRes.evidence,
                  }),
                );
              }
            }
          }
        }
      }

      for (const id of route.allow) {
        const res = await ctx.http.request(requestForRoute(route, id));
        const refusedGraphql = route.graphql !== undefined && refused(route, res);
        const denied =
          refusedGraphql ||
          res.status === 401 ||
          res.status === 403 ||
          res.status === 404 ||
          res.status >= 500 ||
          isLoginRedirect(res.status, res.headers['location']);
        if (!denied) continue;

        findings.push(
          ctx.finding({
            key: `${routeKey(route)}:allow:${id}`,
            title: `Allowed identity "${id}" could not access ${label} (${res.status})`,
            severity: 'medium',
            description:
              `${label} declares "${id}" as allowed, but a request made as "${id}" returned ` +
              `${res.status}. Verify the test credentials and route authorization policy.`,
            remediation:
              'Confirm the identity has valid credentials and permissions for this route, or update ' +
              'the route’s `allow` policy if access should be denied.',
            references: [
              'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
              'https://cwe.mitre.org/data/definitions/284.html',
            ],
            target: res.evidence.request.url,
            evidence: res.evidence,
          }),
        );
      }
    }

    findings.push(...(await methodConfusion(ctx)), ...(await listLeaks(ctx)));
    return findings;
  },
};

const isControlled = (r: ResolvedRoute): boolean =>
  r.protected || r.allow.length > 0 || r.deny.length > 0;

const deniesAnonymous = (r: ResolvedRoute): boolean =>
  r.protected ||
  (r.allow.length > 0 && !r.allow.includes('anonymous')) ||
  r.deny.includes('anonymous');

// Discovered PUT and DELETE routes are skipped: an unprotected one would really run.
async function methodConfusion(ctx: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];
  const guarded = ctx.routes.filter(
    (r) => r.method === 'GET' && !r.operation && isControlled(r) && deniesAnonymous(r),
  );
  for (const route of guarded) {
    const siblings = ctx.routes.filter(
      (r) =>
        r.path === route.path &&
        !r.operation &&
        !isControlled(r) &&
        ['POST', 'PUT', 'PATCH', 'DELETE'].includes(r.method) &&
        (r.source === 'config' || r.method === 'POST'),
    );
    if (!siblings.length) continue;
    const control = await ctx.http.request({
      method: 'GET',
      path: route.path,
      identity: 'anonymous',
    });
    if (control.status !== 401 && control.status !== 403) continue;

    for (const sibling of siblings) {
      const options = requestForRoute(sibling, 'anonymous');
      if (options.body === undefined && BODY_METHODS.has(sibling.method)) {
        options.headers = { 'content-type': 'application/json' };
        options.body = '{}';
      }
      const res = await ctx.http.request(options);
      if (!isSuccess(res)) continue;
      findings.push(
        ctx.finding({
          key: `${routeKey(sibling)}:method-confusion`,
          title: `${sibling.method} ${route.path} works without authentication; GET requires it`,
          severity: 'high',
          description:
            `GET ${route.path} refuses anonymous requests (${control.status}), but an anonymous ` +
            `${sibling.method} to the same path returned ${res.status}. Authentication is only ` +
            'enforced for some methods, so the write path is open.',
          remediation:
            'Attach the auth middleware to the path or router rather than to individual method ' +
            'handlers, so every method on a protected path is checked.',
          references: ['https://cwe.mitre.org/data/definitions/650.html', ...BFLA_REFS],
          target: res.evidence.request.url,
          evidence: res.evidence,
          proof: res.body.slice(0, 120) || `HTTP ${res.status}`,
        }),
      );
    }
  }
  return findings;
}

const hasId = (item: unknown, id: string): boolean =>
  Boolean(item) &&
  typeof item === 'object' &&
  ID_FIELDS.some((field) => {
    const value = (item as Record<string, unknown>)[field];
    return value !== undefined && value !== null && String(value) === id;
  });

// Only the list's own items count, so an order's line item with id 1 isn't invoice 1.
function containsId(data: unknown, id: string): unknown {
  const lists: unknown[][] = [];
  if (Array.isArray(data)) lists.push(data);
  else if (data && typeof data === 'object') {
    for (const value of Object.values(data as Record<string, unknown>)) {
      if (Array.isArray(value)) lists.push(value);
    }
  }
  for (const list of lists) {
    const hit = list.find((item) => hasId(item, id));
    if (hit) return hit;
  }
  return undefined;
}

// An object a user can't open directly shouldn't appear in the list they can open.
async function listLeaks(ctx: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];
  const named = new Set(Object.keys(ctx.config.identities));
  const reported = new Set<string>();
  for (const route of ctx.routes) {
    if (route.method !== 'GET' || route.operation || !isControlled(route)) continue;
    const parts = route.path.split('?')[0]!.split('/');
    const id = parts.pop()!;
    if (!ID_SEGMENT.test(id) || parts.length < 2) continue;
    const parent = parts.join('/');

    const denied = [...named].filter(
      (name) =>
        route.deny.includes(name) ||
        (route.allow.length > 0 &&
          !route.allow.includes(name) &&
          !route.allow.includes('anonymous')),
    );
    for (const name of denied) {
      if (reported.has(`${parent}:${name}:${id}`)) continue;
      let res: HttpResponse;
      try {
        res = await ctx.http.request({ method: 'GET', path: parent, identity: name });
      } catch {
        continue;
      }
      if (!isSuccess(res)) continue;
      const leaked = containsId(parseJson(res.body), id);
      if (!leaked) continue;
      reported.add(`${parent}:${name}:${id}`);
      findings.push(
        ctx.finding({
          key: `GET ${parent}:list-leak:${name}:${id}`,
          title: `List endpoint leaks objects: "${name}" sees ${route.path} in ${parent}`,
          severity: 'high',
          description:
            `"${name}" is not allowed to read ${route.path}, but GET ${parent} as "${name}" ` +
            `returned that object in its list. The collection isn't filtered by owner, so every ` +
            'object is readable through the list even when the detail route is locked down.',
          remediation:
            'Filter list queries by the caller (e.g. `WHERE owner_id = :userId`) in the data layer, ' +
            'using the same ownership rule as the detail route.',
          references: [
            'https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/',
            'https://cwe.mitre.org/data/definitions/639.html',
          ],
          target: res.evidence.request.url,
          evidence: res.evidence,
          proof: JSON.stringify(leaked),
        }),
      );
    }
  }
  return findings;
}
