import { isLocalHost } from '../config.js';
import type { Check, CheckContext, Finding } from '../types.js';
import { alsoAffects, isHtml, isRoot, observeRoutes } from './shared.js';

export const transportSecurityCheck: Check = {
  id: 'transport-security',
  title: 'Transport security',
  description: 'Detects mixed content, forms posting over HTTP and missing HTTP→HTTPS redirects.',
  severity: 'medium',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const isHttps = ctx.baseUrl.protocol === 'https:';

    const observations = await observeRoutes(ctx);

    if (isHttps) {
      const [first, ...others] = observations.filter(
        ({ res }) => isHtml(res) && findInsecureRefs(res.body).length > 0,
      );
      if (first) {
        const { res } = first;
        const insecure = findInsecureRefs(res.body);
        findings.push(
          ctx.finding({
            key: 'mixed-content',
            title: 'Mixed content: HTTPS page loads http:// resources',
            severity: 'medium',
            description:
              `The HTTPS page references ${insecure.length} resource(s) over plain HTTP ` +
              `(e.g. ${insecure[0]}). These can be blocked or tampered with, undermining the ` +
              `security of the whole page.${alsoAffects(others)}`,
            remediation:
              'Serve all subresources over HTTPS, and add "upgrade-insecure-requests" to your CSP.',
            references: ['https://developer.mozilla.org/docs/Web/Security/Mixed_content'],
            target: res.evidence.request.url,
            evidence: res.evidence,
          }),
        );
      }

      const forms = observations.filter(
        ({ res }) => isHtml(res) && findInsecureForms(res.body).length > 0,
      );
      const [form, ...otherForms] = forms;
      if (form) {
        const action = findInsecureForms(form.res.body)[0];
        findings.push(
          ctx.finding({
            key: 'insecure-form',
            title: 'Form submits over plain HTTP',
            severity: 'medium',
            description:
              `A form on this HTTPS page posts to ${action}. Whatever the user types, passwords ` +
              `included, is sent unencrypted.${alsoAffects(otherForms)}`,
            remediation: 'Point form actions at https:// URLs or use relative paths.',
            references: ['https://developer.mozilla.org/docs/Web/Security/Mixed_content'],
            target: form.res.evidence.request.url,
            evidence: form.res.evidence,
          }),
        );
      }
    } else if (!isLocalHost(ctx.baseUrl.hostname)) {
      const res = observations.find(({ route }) => isRoot(route))?.res;
      if (!res) return findings;
      const redirectsToHttps =
        res.status >= 300 &&
        res.status < 400 &&
        (res.headers['location'] ?? '').startsWith('https:');
      if (!redirectsToHttps) {
        findings.push(
          ctx.finding({
            key: 'no-https-redirect',
            title: 'No HTTP→HTTPS redirect',
            severity: 'medium',
            description:
              'The plain-HTTP origin did not redirect to HTTPS. Traffic (including cookies and ' +
              'credentials) can be intercepted on the network.',
            remediation:
              'Redirect all HTTP requests to HTTPS (301) and serve HSTS on the HTTPS responses.',
            references: [
              'https://owasp.org/www-project-secure-headers/#http-strict-transport-security',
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

function findInsecureRefs(html: string): string[] {
  const matches = html.match(/(?:src|href)\s*=\s*["']http:\/\/[^"']+["']/gi) ?? [];
  return matches.slice(0, 5).map((m) => m.replace(/^(?:src|href)\s*=\s*["']|["']$/gi, ''));
}

export function findInsecureForms(html: string): string[] {
  const matches = html.match(/<form\b[^>]*\baction\s*=\s*["']?http:\/\/[^"'\s>]+/gi) ?? [];
  return matches.map((m) => m.replace(/^[\s\S]*action\s*=\s*["']?/i, ''));
}
