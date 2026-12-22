import type { Check, CheckContext, Evidence, Finding, Severity } from '../types.js';
import { collectScripts, observeRoutes, routeLabel } from './shared.js';

const PATTERNS: Array<{ id: string; name: string; severity: Severity; pattern: RegExp }> = [
  {
    id: 'private-key',
    name: 'private key',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/,
  },
  {
    id: 'aws',
    name: 'AWS access key ID',
    severity: 'high',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    id: 'stripe',
    name: 'Stripe live secret key',
    severity: 'critical',
    pattern: /\b[sr]k_live_[0-9a-zA-Z]{24,}\b/,
  },
  {
    id: 'github',
    name: 'GitHub token',
    severity: 'high',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b/,
  },
  {
    id: 'slack',
    name: 'Slack token',
    severity: 'high',
    pattern: /\bxox[abprs]-[0-9A-Za-z-]{10,}\b/,
  },
  {
    id: 'slack-webhook',
    name: 'Slack webhook URL',
    severity: 'medium',
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/,
  },
  { id: 'npm', name: 'npm access token', severity: 'high', pattern: /\bnpm_[A-Za-z0-9]{36}\b/ },
  {
    id: 'sendgrid',
    name: 'SendGrid API key',
    severity: 'high',
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/,
  },
  {
    id: 'openai',
    name: 'OpenAI API key',
    severity: 'high',
    pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,200}T3BlbkFJ[A-Za-z0-9_-]{20,200}/,
  },
  {
    id: 'anthropic',
    name: 'Anthropic API key',
    severity: 'high',
    pattern: /\bsk-ant-[a-z]{1,20}\d{2}-[A-Za-z0-9_-]{80,200}/,
  },
  {
    id: 'google',
    name: 'Google API key',
    severity: 'low',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/,
  },
];

const mask = (secret: string): string =>
  secret.length <= 12 ? `${secret.slice(0, 4)}…` : `${secret.slice(0, 8)}…${secret.slice(-2)}`;

interface Source {
  label: string;
  body: string;
  evidence: Evidence;
}

function maskedExcerpt(body: string, at: number, secret: string): string {
  const start = Math.max(0, at - 60);
  const end = Math.min(body.length, at + secret.length + 60);
  const text = body.slice(start, at) + mask(secret) + body.slice(at + secret.length, end);
  return `${start > 0 ? '…' : ''}${text.replace(/\s+/g, ' ').trim()}${end < body.length ? '…' : ''}`;
}

export const secretsCheck: Check = {
  id: 'secrets',
  title: 'Secrets in responses',
  description: 'Looks for API keys, tokens and private keys in pages and same-origin scripts.',
  severity: 'high',
  passive: true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const observations = await observeRoutes(ctx);
    const scripts = await collectScripts(ctx, observations);

    const sources: Source[] = [
      ...observations.map(({ route, res }) => ({
        label: routeLabel(route),
        body: res.body,
        evidence: res.evidence,
      })),
      ...scripts.flatMap(({ url, res }) =>
        res ? [{ label: new URL(url).pathname, body: res.body, evidence: res.evidence }] : [],
      ),
    ];

    for (const source of sources) {
      for (const p of PATTERNS) {
        const match = p.pattern.exec(source.body);
        if (!match) continue;
        findings.push(
          ctx.finding({
            key: `${p.id}:${source.label}`,
            title: `${p.name[0]!.toUpperCase()}${p.name.slice(1)} exposed in ${source.label}`,
            severity: p.severity,
            description:
              `The response from ${source.label} contains what looks like a ${p.name} ` +
              `(${mask(match[0])}). Anyone who loads the page can copy it.` +
              (p.id === 'google'
                ? ' Browser keys for Maps and similar APIs are meant to be public; check that ' +
                  'this one is restricted by HTTP referrer and API.'
                : ''),
            remediation:
              'Revoke and rotate the credential now, then move it to server-side configuration. ' +
              'Frontend bundles and API responses should never contain secrets.',
            references: [
              'https://cwe.mitre.org/data/definitions/798.html',
              'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
            ],
            target: source.evidence.request.url,
            evidence: {
              ...source.evidence,
              response: {
                ...source.evidence.response,
                bodySnippet: undefined,
                excerpt: maskedExcerpt(source.body, match.index, match[0]),
              },
            },
          }),
        );
      }
    }

    return findings;
  },
};
