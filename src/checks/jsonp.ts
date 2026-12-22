import type { Check, CheckContext, Finding } from '../types.js';
import { defaultAuthForRoute, isStaticAssetPath, mapWithConcurrency } from './shared.js';

const CALLBACK = 'pentryJsonp';
const CALLBACK_PARAMS = ['callback', 'cb', 'jsonp', 'jsoncallback', 'jsonpcallback'];
const WRAPPED = new RegExp(
  `^\\s*(?:/\\*\\*/\\s*)?(?:typeof\\s+${CALLBACK}[^;(]*?(?:;|&&)\\s*)?${CALLBACK}\\s*\\(`,
);

export const jsonpCheck: Check = {
  id: 'jsonp',
  title: 'JSONP endpoints',
  description: 'Flags endpoints that wrap their response in a caller-chosen JavaScript callback.',
  severity: 'medium',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter((r) => r.method === 'GET' && !isStaticAssetPath(r.path));
    const perRoute = await mapWithConcurrency(routes, ctx.config.concurrency, async (route) => {
      const url = new URL(ctx.http.resolve(route.path));
      for (const p of CALLBACK_PARAMS) url.searchParams.set(p, CALLBACK);
      const res = await ctx.http.request({
        method: 'GET',
        path: url.toString(),
        ...defaultAuthForRoute(ctx.config, route),
      });
      if (res.status >= 400 || !WRAPPED.test(res.body)) return [];

      return [
        ctx.finding({
          key: route.path,
          title: `JSONP callback accepted: ${route.path}`,
          severity: 'medium',
          description:
            `${route.path} wraps its response in whatever callback name the caller passes. Any ` +
            'site can load it with a <script> tag and read the data with the visitor’s cookies, ' +
            'bypassing the same-origin policy.',
          remediation:
            'Remove JSONP support and use CORS with an origin allowlist. If it has to stay, never ' +
            'return user-specific data from it.',
          references: [
            'https://cwe.mitre.org/data/definitions/346.html',
            'https://portswigger.net/research/json-hijacking-for-the-modern-web',
          ],
          target: res.evidence.request.url,
          evidence: res.evidence,
          proof: CALLBACK,
        }),
      ];
    });

    return perRoute.flat();
  },
};
