import type { Check, CheckContext, Finding, HttpResponse } from '../types.js';
import { defaultAuthForRoute, mapWithConcurrency } from './shared.js';

const PROBE_ORIGIN = 'https://pentry-cors-probe.example';

export const corsCheck: Check = {
  id: 'cors',
  title: 'CORS misconfiguration',
  description: 'Probes Access-Control-Allow-Origin / -Credentials for unsafe reflection.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const { protocol, host, origin: ownOrigin } = ctx.baseUrl;
    const lookalikes = [
      { origin: 'null', kind: 'null' },
      { origin: `${protocol}//${host}.pentry-cors-probe.example`, kind: 'lookalike' },
      { origin: `${protocol}//pentry${host}`, kind: 'lookalike' },
    ];

    const routes = ctx.routes.filter((r) => !r.operation);
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const found: Finding[] = [];
      const simple = route.method === 'GET' || route.method === 'HEAD';
      const auth = simple ? defaultAuthForRoute(ctx.config, route) : {};
      const send = (origin: string) =>
        ctx.http.request({
          method: simple ? 'GET' : 'OPTIONS',
          path: route.path,
          headers: simple ? { origin } : { origin, 'access-control-request-method': route.method },
          ...auth,
        });

      const res = await send(PROBE_ORIGIN);
      const probeAcao = res.headers['access-control-allow-origin'];
      if (probeAcao !== PROBE_ORIGIN) {
        const trusted = await findTrustedOrigin(lookalikes, send);
        if (trusted) {
          found.push(trustedOriginFinding(ctx, route.path, trusted.kind, trusted.res));
          return found;
        }
      }

      const acao = probeAcao;
      const acac = res.headers['access-control-allow-credentials'];

      if (acao === PROBE_ORIGIN && acac?.toLowerCase() === 'true') {
        found.push(
          ctx.finding({
            key: `${route.path}:reflected-credentialed`,
            title: 'CORS reflects arbitrary origin with credentials',
            severity: 'critical',
            description:
              `The server reflected an attacker-controlled Origin (${PROBE_ORIGIN}) in ` +
              'Access-Control-Allow-Origin while also setting Access-Control-Allow-Credentials: true. ' +
              'Any website can read authenticated responses from this endpoint on behalf of a ' +
              'logged-in victim, bypassing the same-origin policy.',
            remediation:
              'Never reflect the Origin header when credentials are allowed. Validate the Origin ' +
              'against a strict allowlist and echo only known-good origins.',
            references: [
              'https://portswigger.net/web-security/cors',
              'https://developer.mozilla.org/docs/Web/HTTP/CORS',
            ],
            target: res.evidence.request.url,
            evidence: res.evidence,
            proof: 'access-control-allow-origin',
          }),
        );
      } else if (acao === PROBE_ORIGIN) {
        found.push(
          ctx.finding({
            key: `${route.path}:reflected`,
            title: 'CORS reflects arbitrary origin',
            severity: 'medium',
            description:
              `The server reflected an attacker-controlled Origin (${PROBE_ORIGIN}). While ` +
              'credentials are not allowed, this still exposes any non-credentialed data to ' +
              'cross-origin readers and often indicates an over-permissive CORS policy.',
            remediation: 'Validate Origin against an allowlist instead of reflecting it.',
            references: ['https://portswigger.net/web-security/cors'],
            target: res.evidence.request.url,
            evidence: res.evidence,
            proof: 'access-control-allow-origin',
          }),
        );
        // Browsers reject this combination, but it usually means the policy is misunderstood.
      } else if (acao === '*' && acac?.toLowerCase() === 'true') {
        found.push(
          ctx.finding({
            key: `${route.path}:wildcard-credentialed`,
            title: 'CORS wildcard combined with credentials',
            severity: 'low',
            description:
              'Access-Control-Allow-Origin is "*" while Access-Control-Allow-Credentials is true. ' +
              'Browsers will reject this combination, but it indicates a misconfigured CORS policy ' +
              'that may be "fixed" insecurely by reflecting the Origin instead.',
            remediation:
              'Decide whether the endpoint truly needs credentials. If so, use a strict origin ' +
              'allowlist; if not, drop the credentials flag.',
            references: ['https://developer.mozilla.org/docs/Web/HTTP/CORS'],
            target: res.evidence.request.url,
            evidence: res.evidence,
            proof: 'access-control-allow-origin',
          }),
        );
      } else {
        const ownRes = await send(ownOrigin);
        const ownAcao = ownRes.headers['access-control-allow-origin'];
        if (
          ownAcao === ownOrigin &&
          ownAcao !== probeAcao &&
          !/\borigin\b/i.test(ownRes.headers['vary'] ?? '')
        ) {
          found.push(
            ctx.finding({
              key: `${route.path}:missing-vary-origin`,
              title: 'Dynamic CORS response missing Vary: Origin header',
              severity: 'low',
              description:
                `The response varied Access-Control-Allow-Origin based on the Origin header ` +
                `(${ownOrigin}) without sending "Vary: Origin". Shared caches or CDNs may serve ` +
                'one origin’s CORS header to other origins.',
              remediation:
                'Add "Vary: Origin" (preserving any existing Vary values) whenever ' +
                'Access-Control-Allow-Origin depends on the request Origin.',
              references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Vary'],
              target: ownRes.evidence.request.url,
              evidence: ownRes.evidence,
              proof: 'access-control-allow-origin',
            }),
          );
        }
      }
      return found;
    });

    return perRoute.flat();
  },
};

type Send = (origin: string) => Promise<HttpResponse>;

async function findTrustedOrigin(
  probes: Array<{ origin: string; kind: string }>,
  send: Send,
): Promise<{ kind: string; origin: string; res: HttpResponse } | undefined> {
  for (const probe of probes) {
    const res = await send(probe.origin);
    if (res.headers['access-control-allow-origin'] === probe.origin) return { ...probe, res };
  }
  return undefined;
}

function trustedOriginFinding(
  ctx: CheckContext,
  path: string,
  kind: string,
  res: HttpResponse,
): Finding {
  const origin = res.evidence.request.headers['origin'];
  const credentialed = res.headers['access-control-allow-credentials']?.toLowerCase() === 'true';
  const what =
    kind === 'null'
      ? 'the "null" origin, which any page can send from a sandboxed iframe or a data: URL'
      : `the look-alike origin ${origin}, so the allowlist matches on a prefix or suffix`;
  return ctx.finding({
    key: `${path}:${kind}${credentialed ? '-credentialed' : ''}`,
    title:
      kind === 'null'
        ? 'CORS trusts the "null" origin'
        : 'CORS allowlist accepts look-alike origins',
    severity: credentialed ? 'high' : 'low',
    description:
      `Access-Control-Allow-Origin echoed ${what}.` +
      (credentialed
        ? ' Credentials are allowed too, so an attacker page can read authenticated responses.'
        : ' Credentials are not allowed, which limits this to data readable without a session.'),
    remediation:
      'Compare the full Origin against an exact allowlist. Never allow "null", and do not use ' +
      'startsWith/endsWith/regex without anchors to match origins.',
    references: [
      'https://portswigger.net/web-security/cors',
      'https://developer.mozilla.org/docs/Web/HTTP/CORS',
    ],
    target: res.evidence.request.url,
    evidence: res.evidence,
    proof: 'access-control-allow-origin',
  });
}
