import type { Check, CheckContext, Finding } from '../types.js';

const MARKER_HEADER = 'x-pentry-trace';
const MARKER = 'pentry-trace-7f3a';

export const httpMethodsCheck: Check = {
  id: 'http-methods',
  title: 'Dangerous HTTP methods',
  description: 'Detects enabled TRACE/TRACK methods that enable Cross-Site Tracing.',
  severity: 'medium',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    for (const method of ['TRACE', 'TRACK']) {
      let res;
      try {
        res = await ctx.http.request({
          method,
          path: '/',
          headers: { [MARKER_HEADER]: MARKER },
        });
      } catch (error) {
        ctx.log.debug(`http-methods: ${method} request failed: ${String(error)}`);
        continue;
      }

      // Require the echo: catch-all handlers return 200 for any method.
      if (res.status >= 200 && res.status < 300 && res.body.includes(MARKER)) {
        findings.push(
          ctx.finding({
            key: method,
            title: `HTTP ${method} method enabled (Cross-Site Tracing)`,
            severity: 'medium',
            description:
              `The server answered an HTTP ${method} request with ${res.status} and echoed the ` +
              'request headers back in the body. That echo can be abused (Cross-Site Tracing) ' +
              'to read headers and cookies that are otherwise inaccessible to scripts.',
            remediation: `Disable the ${method} method at your web server or reverse proxy.`,
            references: ['https://owasp.org/www-community/attacks/Cross_Site_Tracing'],
            target: res.evidence.request.url,
            evidence: res.evidence,
            proof: MARKER,
          }),
        );
      }
    }

    return findings;
  },
};
