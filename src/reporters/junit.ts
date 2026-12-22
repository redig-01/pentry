import type { ScanReport } from '../report.js';

export function junitReporter(report: ScanReport): string {
  const cases: string[] = [];
  const failed = new Set(report.execution.failed);
  const hasFindings = new Set(report.findings.map((f) => f.checkId));
  for (const f of report.orderedFindings()) {
    const proof = f.evidence?.response.excerpt ? `\nProof: ${f.evidence.response.excerpt}` : '';
    const reproduce = f.reproduce ? `\nReproduce: ${f.reproduce}` : '';
    const detail = esc(
      `${f.description}\nFix: ${f.remediation}\nTarget: ${f.target}${proof}${reproduce}`,
    );
    const disposition = report.disposition(f);
    const rule = report.acceptedBy(f);
    const why = rule ? esc(` until ${rule.until} (${rule.reason})`) : '';
    const result =
      disposition === 'blocking'
        ? `<failure type="${f.severity}" message="${esc(f.title)}">${detail}</failure>`
        : `<system-out>${disposition}${why}: ${detail}</system-out>`;
    cases.push(
      `<testcase classname="pentry.${esc(f.checkId)}" name="${esc(f.title)}">${result}</testcase>`,
    );
  }
  for (const id of report.checkIds) {
    const name = esc(id);
    if (failed.has(id)) {
      cases.push(
        `<testcase classname="pentry" name="${name}"><error type="execution" message="Check did not complete"/></testcase>`,
      );
    } else if (!hasFindings.has(id)) {
      cases.push(`<testcase classname="pentry" name="${name}" />`);
    }
  }
  if (!report.execution.selected) {
    cases.push(
      '<testcase classname="pentry" name="configuration"><error type="configuration" message="No checks selected"/></testcase>',
    );
  }

  const review = report.review();
  const stats = `tests="${cases.length}" failures="${review.blocking}" errors="${failed.size + Number(!report.execution.selected)}"`;
  const properties = Object.entries({
    status: review.status,
    threshold: review.threshold,
    comparison: review.comparison,
    completed: review.execution.completed,
    selected: review.execution.selected,
    advisory: review.advisory,
    accepted: review.accepted,
    resolved: review.resolved ?? 'unknown',
  }).map(([key, value]) => `<property name="pentry.${key}" value="${value}"/>`);
  return `<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="pentry" ${stats}>
  <testsuite name="${esc(report.config.target)}" ${stats}>
    <properties>${properties.join('')}</properties>
    ${cases.join('\n    ')}
  </testsuite>
</testsuites>
`;
}

function esc(value: string): string {
  return value
    .replace(/[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/gu, '\ufffd')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}
