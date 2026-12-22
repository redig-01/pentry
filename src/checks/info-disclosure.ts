import type { Check, CheckContext, Finding } from '../types.js';
import { alsoAffects, observeRoutes } from './shared.js';

const FINGERPRINT_HEADERS = ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version'];

export const infoDisclosureCheck: Check = {
  id: 'info-disclosure',
  title: 'Information disclosure',
  description: 'Detects server/framework version banners and fingerprinting headers.',
  severity: 'low',
  passive: true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const observations = await observeRoutes(ctx);

    const [banner, ...otherBanners] = observations.filter(({ res }) =>
      /\d/.test(res.headers['server'] ?? ''),
    );
    if (banner) {
      findings.push(
        ctx.finding({
          key: 'server-version',
          title: 'Server header leaks software version',
          severity: 'low',
          description:
            `The Server header advertises "${banner.res.headers['server']}". Exposing exact ` +
            'versions lets attackers look up known vulnerabilities for your stack without any ' +
            `probing.${alsoAffects(otherBanners)}`,
          remediation: 'Remove or genericize the Server header at your app or reverse proxy.',
          references: ['https://owasp.org/www-project-secure-headers/#server'],
          target: banner.res.evidence.request.url,
          evidence: banner.res.evidence,
          proof: 'server',
        }),
      );
    }

    for (const header of FINGERPRINT_HEADERS) {
      const [first, ...others] = observations.filter(({ res }) => res.headers[header]);
      if (!first) continue;
      findings.push(
        ctx.finding({
          key: header,
          title: `Framework fingerprint via ${header}`,
          severity: 'info',
          description:
            `The "${header}: ${first.res.headers[header]}" header reveals the framework powering ` +
            `this app, aiding targeted attacks.${alsoAffects(others)}`,
          remediation: `Disable the ${header} header (e.g. app.disable('x-powered-by') in Express).`,
          references: ['https://owasp.org/www-project-secure-headers/#x-powered-by'],
          target: first.res.evidence.request.url,
          evidence: first.res.evidence,
          proof: header,
        }),
      );
    }

    return findings;
  },
};
