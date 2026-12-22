import type { Check, CheckContext, Finding, HttpResponse } from '../types.js';
import { collectScripts, observeRoutes, scriptRoute } from './shared.js';

const MAP_COMMENT = /[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*(?:\*\/)?\s*$/;

function parseMap(res: HttpResponse): { sources: number; withContent: boolean } | undefined {
  if (res.status !== 200) return undefined;
  try {
    const map = JSON.parse(res.body.replace(/^\)\]\}'[^\n]*\n/, '')) as {
      version?: unknown;
      sources?: unknown;
      sourcesContent?: unknown;
      mappings?: unknown;
    };
    if (map.version !== 3 || !Array.isArray(map.sources) || typeof map.mappings !== 'string') {
      return undefined;
    }
    return {
      sources: map.sources.length,
      withContent: Array.isArray(map.sourcesContent) && map.sourcesContent.length > 0,
    };
  } catch {
    return undefined;
  }
}

export const sourceMapsCheck: Check = {
  id: 'source-maps',
  title: 'Public source maps',
  description: 'Checks whether same-origin scripts publish their source maps.',
  severity: 'low',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const scripts = await collectScripts(ctx, await observeRoutes(ctx));
    const checked = new Set<string>();

    for (const { url, page, res } of scripts) {
      if (!res) continue;
      const tail = res.body.slice(-500).trimEnd();
      const declared = MAP_COMMENT.exec(tail)?.[1];
      if (declared?.startsWith('data:')) continue;

      const mapUrl = new URL(declared ?? `${new URL(url).pathname}.map`, url);
      if (mapUrl.origin !== ctx.baseUrl.origin || checked.has(mapUrl.href)) continue;
      checked.add(mapUrl.href);

      const mapRes = await ctx
        .observe(scriptRoute(mapUrl.pathname + mapUrl.search, page.route.allow))
        .catch(() => undefined);
      const map = mapRes && parseMap(mapRes);
      if (!mapRes || !map) continue;

      findings.push(
        ctx.finding({
          key: mapUrl.pathname,
          title: `Source map published: ${mapUrl.pathname}`,
          severity: map.withContent ? 'medium' : 'low',
          description:
            `${mapUrl.pathname} is a public source map for ${new URL(url).pathname} listing ` +
            `${map.sources} source file(s)` +
            (map.withContent
              ? ' with their full original source, including comments and internal routes.'
              : '. It reveals the original file layout and names.') +
            ' Attackers use it to read your frontend code and find hidden endpoints.',
          remediation:
            'Stop deploying .map files to production, or upload them only to your error tracker ' +
            '(Sentry and similar) and keep them off the public web server.',
          references: ['https://cwe.mitre.org/data/definitions/540.html'],
          target: mapRes.evidence.request.url,
          evidence: mapRes.evidence,
          proof: '"sources"',
        }),
      );
    }

    return findings;
  },
};
