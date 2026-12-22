import type { Check, CheckContext, Finding, HttpResponse, Severity } from '../types.js';
import { alsoAffects, isHtml, isRoot, isSuccess, observeRoutes } from './shared.js';

interface HeaderRule {
  header: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  references: string[];
  httpsOnly?: boolean;
  expect?: RegExp;
  documentOnly?: boolean;
}

const RULES: HeaderRule[] = [
  {
    header: 'content-security-policy',
    documentOnly: true,
    title: 'Missing Content-Security-Policy header',
    severity: 'medium',
    description:
      'No Content-Security-Policy was set. A CSP is the most effective defense-in-depth ' +
      'control against cross-site scripting and data injection attacks.',
    remediation:
      'Set a Content-Security-Policy header. Start strict (e.g. "default-src \'self\'") and ' +
      'loosen only as needed.',
    references: [
      'https://owasp.org/www-community/controls/Content_Security_Policy',
      'https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy',
    ],
  },
  {
    header: 'strict-transport-security',
    title: 'Missing HTTP Strict-Transport-Security (HSTS) header',
    severity: 'medium',
    httpsOnly: true,
    description:
      'HSTS was not set over HTTPS. Without it, clients can be downgraded to HTTP and are ' +
      'exposed to man-in-the-middle attacks on the first request.',
    remediation:
      'Send "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload" on HTTPS responses.',
    references: ['https://owasp.org/www-project-secure-headers/#http-strict-transport-security'],
  },
  {
    header: 'x-content-type-options',
    title: 'Missing or invalid X-Content-Type-Options header',
    severity: 'low',
    expect: /nosniff/i,
    description:
      'Without "X-Content-Type-Options: nosniff", browsers may MIME-sniff responses, which can ' +
      'turn benign uploads into executable content.',
    remediation: 'Set "X-Content-Type-Options: nosniff" on all responses.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options'],
  },
  {
    header: 'x-frame-options',
    documentOnly: true,
    title: 'No clickjacking protection (X-Frame-Options / frame-ancestors)',
    severity: 'medium',
    description:
      'Neither X-Frame-Options nor a CSP "frame-ancestors" directive was found. The page can be ' +
      'embedded in a malicious frame and used for clickjacking.',
    remediation:
      'Set "X-Frame-Options: DENY" (or SAMEORIGIN) and/or a CSP "frame-ancestors" directive.',
    references: ['https://owasp.org/www-community/attacks/Clickjacking'],
  },
  {
    header: 'referrer-policy',
    documentOnly: true,
    title: 'Missing Referrer-Policy header',
    severity: 'low',
    description:
      'No Referrer-Policy was set. Full URLs (which may contain sensitive tokens) can leak to ' +
      'third-party sites via the Referer header.',
    remediation: 'Set "Referrer-Policy: strict-origin-when-cross-origin" or stricter.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy'],
  },
  {
    header: 'permissions-policy',
    documentOnly: true,
    title: 'Missing Permissions-Policy header',
    severity: 'low',
    description:
      'No Permissions-Policy was set. This header restricts which browser features (camera, ' +
      'geolocation, microphone, …) the page and its iframes may use.',
    remediation:
      "Set a Permissions-Policy that disables features you don't use, e.g. " +
      '"geolocation=(), camera=(), microphone=()".',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy'],
  },
  {
    header: 'cross-origin-opener-policy',
    documentOnly: true,
    title: 'Missing Cross-Origin-Opener-Policy header',
    severity: 'low',
    description:
      'No Cross-Origin-Opener-Policy (COOP) was set. COOP isolates your browsing context from ' +
      'cross-origin windows, mitigating cross-window attacks like XS-Leaks.',
    remediation: 'Set "Cross-Origin-Opener-Policy: same-origin".',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy'],
  },
];

export const securityHeadersCheck: Check = {
  id: 'security-headers',
  title: 'Security headers',
  description: 'Verifies that standard hardening response headers are present and correct.',
  severity: 'medium',
  passive: true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const observations = await observeRoutes(ctx);
    const isHttps = ctx.baseUrl.protocol === 'https:';

    for (const rule of RULES) {
      if (rule.httpsOnly && !isHttps) continue;

      const affected = observations.filter(({ route, res }) => {
        if (!isRoot(route) && (!isSuccess(res) || (rule.documentOnly && !isHtml(res)))) {
          return false;
        }
        return violates(rule, res);
      });
      const [first, ...others] = affected;
      if (!first) continue;

      findings.push(
        ctx.finding({
          key: rule.header,
          title: rule.title,
          severity: rule.severity,
          description: rule.description + alsoAffects(others),
          remediation: rule.remediation,
          references: rule.references,
          target: first.res.evidence.request.url,
          evidence: first.res.evidence,
          proof:
            first.res.headers[rule.header] !== undefined
              ? rule.header
              : `No ${rule.header} header in the response`,
        }),
      );
    }

    const weak = observations
      .filter(({ route, res }) => isRoot(route) || (isSuccess(res) && isHtml(res)))
      .map((o) => ({ ...o, issues: cspIssues(o.res.headers['content-security-policy']) }))
      .filter((o) => o.issues.length > 0);
    const [first, ...others] = weak;
    if (first) {
      const severity = first.issues.some((i) => i.severity === 'medium') ? 'medium' : 'low';
      findings.push(
        ctx.finding({
          key: 'content-security-policy:weak',
          title: 'Content-Security-Policy does not stop script injection',
          severity,
          description:
            `The CSP is set but ${first.issues.map((i) => i.text).join('; ')}. An injected ` +
            `script would still run, so the policy gives little protection against XSS.` +
            alsoAffects(others),
          remediation:
            "Remove 'unsafe-inline' and 'unsafe-eval' from script-src, list only the hosts you " +
            "load scripts from, and use nonces or hashes (with 'strict-dynamic') for inline scripts.",
          references: [
            'https://developer.mozilla.org/docs/Web/HTTP/CSP',
            'https://csp-evaluator.withgoogle.com/',
          ],
          target: first.res.evidence.request.url,
          evidence: first.res.evidence,
          proof: 'content-security-policy',
        }),
      );
    }

    return findings;
  },
};

interface CspIssue {
  severity: Severity;
  text: string;
}

export function cspIssues(csp: string | undefined): CspIssue[] {
  if (!csp) return [];
  const directives = new Map<string, string[]>();
  for (const part of csp.split(';')) {
    const [name, ...sources] = part.trim().toLowerCase().split(/\s+/);
    if (name && !directives.has(name)) directives.set(name, sources);
  }
  const script = directives.get('script-src') ?? directives.get('default-src');
  if (!script) return [{ severity: 'medium', text: 'has no script-src or default-src directive' }];

  const issues: CspIssue[] = [];
  const hasNonceOrHash = script.some((s) => /^'(?:nonce-|sha(?:256|384|512)-)/.test(s));
  if (script.includes("'unsafe-inline'") && !hasNonceOrHash) {
    issues.push({ severity: 'medium', text: "script-src allows 'unsafe-inline'" });
  }
  const broad = script.filter((s) => ['*', 'http:', 'https:', 'data:'].includes(s));
  if (broad.length > 0 && !script.includes("'strict-dynamic'")) {
    issues.push({ severity: 'medium', text: `script-src allows ${broad.join(', ')}` });
  }
  if (script.includes("'unsafe-eval'")) {
    issues.push({ severity: 'low', text: "script-src allows 'unsafe-eval'" });
  }
  return issues;
}

function violates(rule: HeaderRule, res: HttpResponse): boolean {
  const value = res.headers[rule.header];
  if (!value) {
    if (rule.header === 'x-frame-options') {
      const csp = res.headers['content-security-policy'];
      if (csp && /frame-ancestors/i.test(csp)) return false;
    }
    return true;
  }
  return rule.expect ? !rule.expect.test(value) : false;
}
