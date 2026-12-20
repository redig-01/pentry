import type { Check, CheckContext, Finding, HttpRequestOptions, ResolvedRoute } from '../types.js';
import { BODY_METHODS, routeLabel } from './shared.js';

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
        if (res.status >= 200 && res.status < 300) {
          if (id === 'anonymous') {
            findings.push(
              ctx.finding({
                key: `${route.method} ${route.path}`,
                title: `Protected route reachable without authentication: ${route.path}`,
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
              }),
            );
          } else {
            findings.push(
              ctx.finding({
                key: `${route.method} ${route.path}:deny:${id}`,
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
              }),
            );
          }
          continue;
        }

        if (res.status === 401 || res.status === 403) {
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
        const denied =
          res.status === 401 ||
          res.status === 403 ||
          res.status === 404 ||
          res.status >= 500 ||
          isLoginRedirect(res.status, res.headers['location']);
        if (!denied) continue;

        findings.push(
          ctx.finding({
            key: `${route.method} ${route.path}:allow:${id}`,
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

    return findings;
  },
};
