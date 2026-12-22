import type { Finding, Severity } from '../types.js';
import type { ScanReport } from '../report.js';
import { notices } from './review.js';

declare const __PENTRY_VERSION__: string | undefined;
const VERSION = typeof __PENTRY_VERSION__ === 'string' ? __PENTRY_VERSION__ : 'dev';
const HOME = 'https://github.com/redig-01/pentry';

// GitHub reads security-severity to sort results into critical/high/medium/low.
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '3.0',
  info: '1.0',
};

export function sarifReporter(report: ScanReport): string {
  const findings = report.orderedFindings();
  const review = report.review();
  const rulesById = new Map<string, ReturnType<typeof toRule>>();
  for (const f of findings) {
    if (!rulesById.has(f.checkId)) rulesById.set(f.checkId, toRule(f));
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Pentry',
            semanticVersion: VERSION === 'dev' ? undefined : VERSION,
            informationUri: HOME,
            rules: [...rulesById.values()],
          },
        },
        automationDetails: { id: `pentry/${report.config.target}/` },
        invocations: [
          {
            executionSuccessful: report.complete,
            exitCode: report.exitCode,
            toolExecutionNotifications: notices(review).map((text) => ({
              level: report.complete ? 'warning' : 'error',
              message: { text },
            })),
          },
        ],
        properties: { review },
        results: findings.map((f) => toResult(f, report)),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

function toRule(f: Finding) {
  return {
    id: f.checkId,
    name: f.checkId,
    shortDescription: { text: f.title },
    fullDescription: { text: f.description },
    help: {
      text: `${f.remediation}${f.references[0] ? `\n${f.references[0]}` : ''}`,
      markdown: `**Fix:** ${f.remediation}${f.references.length ? `\n\n${f.references.map((r) => `- ${r}`).join('\n')}` : ''}`,
    },
    helpUri: f.references[0] ?? HOME,
    defaultConfiguration: { level: sarifLevel(f.severity) },
    properties: {
      tags: ['security', 'dast'],
      precision: 'high',
      'security-severity': SECURITY_SEVERITY[f.severity],
    },
  };
}

function toResult(f: Finding, report: ScanReport) {
  const accepted = report.acceptedBy(f);
  const excerpt = f.evidence?.response.excerpt;
  const extra = [excerpt && `Proof: ${excerpt}`, f.reproduce && `Reproduce: ${f.reproduce}`]
    .filter(Boolean)
    .join('\n');
  return {
    ruleId: f.checkId,
    level: sarifLevel(f.severity),
    message: {
      text: `${f.title}. ${f.description} Fix: ${f.remediation}${extra ? `\n${extra}` : ''}`,
    },
    partialFingerprints: { pentryFingerprint: f.fingerprint },
    baselineState: report.isBaselined(f)
      ? 'unchanged'
      : report.comparison === 'matched'
        ? 'new'
        : undefined,
    ...(accepted
      ? {
          suppressions: [
            { kind: 'external', justification: `${accepted.reason} (until ${accepted.until})` },
          ],
        }
      : {}),
    properties: {
      severity: f.severity,
      'security-severity': SECURITY_SEVERITY[f.severity],
      target: f.target,
      disposition: report.disposition(f),
      ...(excerpt ? { proof: excerpt } : {}),
      ...(f.reproduce ? { reproduce: f.reproduce } : {}),
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.target || report.config.target },
        },
      },
    ],
  };
}

function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium' || severity === 'low') return 'warning';
  return 'note';
}
