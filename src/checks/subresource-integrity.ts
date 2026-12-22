import type { Check, CheckContext, Finding } from '../types.js';
import { isHtml, observeRoutes } from './shared.js';

export const subresourceIntegrityCheck: Check = {
  id: 'subresource-integrity',
  title: 'Subresource Integrity',
  description: 'Detects cross-origin scripts/styles loaded without an integrity hash.',
  severity: 'low',
  passive: true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const origin = ctx.baseUrl.origin;
    const reported = new Set<string>();

    for (const { res } of await observeRoutes(ctx)) {
      if (!isHtml(res)) continue;
      for (const url of findUnprotected(res.body, origin)) {
        if (reported.has(url)) continue;
        reported.add(url);
        findings.push(
          ctx.finding({
            key: url,
            title: 'Cross-origin resource loaded without Subresource Integrity',
            severity: 'low',
            description:
              `The page loads "${url}" from a third-party origin without an integrity hash. If that ` +
              'origin is compromised, it can serve arbitrary code/styles that the page trusts.',
            remediation:
              'Add an `integrity` (and `crossorigin`) attribute to cross-origin <script>/<link> tags, ' +
              'or self-host the resource.',
            references: ['https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity'],
            target: res.evidence.request.url,
            evidence: res.evidence,
            proof: url,
          }),
        );
      }
    }

    return findings;
  },
};

function findUnprotected(html: string, origin: string): string[] {
  const tags = html.match(/<(?:script|link)\b[^>]*>/gi) ?? [];
  const out: string[] = [];
  for (const tag of tags) {
    if (/\bintegrity\s*=/i.test(tag)) continue;
    if (/^<link/i.test(tag) && !/rel\s*=\s*["']?stylesheet/i.test(tag)) continue;
    const srcMatch = tag.match(/(?:src|href)\s*=\s*["']([^"']+)["']/i);
    const url = srcMatch?.[1];
    if (!url || !/^https?:\/\//i.test(url)) continue;
    if (url.startsWith(origin)) continue;
    out.push(url);
  }
  return [...new Set(out)].slice(0, 10);
}
