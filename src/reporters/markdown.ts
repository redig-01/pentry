import type { ScanReport } from '../report.js';
import { SEVERITIES, type Finding, type SeveritySummary } from '../types.js';
import { headline, notices, progress, totals } from './review.js';

// PRs can be public. Omit targets, request evidence, raw exceptions and fingerprints.
// Quote dynamic text as literals, including markup that could close a details section.
function literal(text: string): string {
  return text
    .replace(/\p{Cc}/gu, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/[\\`*_[\]#|@~]/g, (char) => `&#${char.charCodeAt(0)};`);
}

function detail(f: Finding): string {
  return `**${f.severity.toUpperCase()}** · ${literal(f.title)} · <code>${literal(f.checkId)}</code>\n\n**Fix:** ${literal(f.remediation)}`;
}

export function markdownReporter(report: ScanReport, summary: SeveritySummary): string {
  const review = report.review();
  const lines = [
    '## Pentry security report',
    '',
    `**${headline(review)}** · ${progress(review)}`,
    '',
    totals(review),
    '',
  ];
  for (const message of notices(review)) lines.push(`> ${literal(message)}`, '');
  if (!report.findings.length) return lines.join('\n');

  const sorted = report.orderedFindings();
  const visible = Math.min(review.blocking, 3);
  for (const f of sorted.slice(0, visible)) lines.push(detail(f), '');

  function fold(label: string, findings: Finding[]) {
    if (!findings.length) return;
    lines.push(`<details><summary>${label} (${findings.length})</summary>`, '');
    for (const f of findings) lines.push(detail(f), '');
    lines.push('</details>', '');
  }
  fold('Additional blockers', sorted.slice(visible, review.blocking));
  fold('Below threshold', sorted.slice(review.blocking, review.blocking + review.advisory));
  fold('Previously accepted', sorted.slice(review.blocking + review.advisory));
  lines.push(
    '<details><summary>All findings by severity</summary>',
    '',
    '| Severity | Count |',
    '| --- | ---: |',
  );
  for (const severity of [...SEVERITIES].reverse()) {
    if (summary[severity]) lines.push(`| ${severity} | ${summary[severity]} |`);
  }
  lines.push('', '</details>', '');
  return lines.join('\n');
}
