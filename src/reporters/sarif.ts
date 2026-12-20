import type { Finding, Severity } from '../types.js';
import type { ScanReport } from '../report.js';
import { notices } from './review.js';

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
            informationUri: 'https://www.npmjs.com/package/@red_official/pentry',
            rules: [...rulesById.values()],
          },
        },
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
    helpUri: f.references[0] ?? 'https://www.npmjs.com/package/@red_official/pentry',
    defaultConfiguration: { level: sarifLevel(f.severity) },
  };
}

function toResult(f: Finding, report: ScanReport) {
  return {
    ruleId: f.checkId,
    level: sarifLevel(f.severity),
    message: { text: `${f.title}. ${f.description} Fix: ${f.remediation}` },
    partialFingerprints: { pentryFingerprint: f.fingerprint },
    baselineState: report.isBaselined(f)
      ? 'unchanged'
      : report.comparison === 'matched'
        ? 'new'
        : undefined,
    properties: { severity: f.severity, target: f.target, disposition: report.disposition(f) },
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
