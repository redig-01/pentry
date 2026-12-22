import type { FormatOptions, ScanReport } from '../report.js';
import { SEVERITIES, type SeveritySummary } from '../types.js';
import { entriesOf, type Entry, headline, notices, progress, totals } from './review.js';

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

// The fence has to be longer than any run of backticks inside the command.
function fenced(command: string): string {
  const longest = Math.max(2, ...[...command.matchAll(/`+/g)].map((m) => m[0].length));
  const fence = '`'.repeat(longest + 1);
  return `\n\n${fence}bash\n${command.replace(/[\r\n]+/g, ' ')}\n${fence}`;
}

export function markdownReporter(
  report: ScanReport,
  summary: SeveritySummary,
  options: FormatOptions = {},
): string {
  const detail = ({ finding: f, others }: Entry): string => {
    const rule = report.acceptedBy(f);
    return (
      `**${f.severity.toUpperCase()}** · ${literal(f.title)} · <code>${literal(f.checkId)}</code>` +
      `\n\n**Fix:** ${literal(f.remediation)}` +
      (rule ? `\n\n**Accepted until ${rule.until}:** ${literal(rule.reason)}` : '') +
      (options.proof && f.reproduce ? fenced(f.reproduce) : '') +
      (others.length
        ? `\n\nThe same on ${others.length} more:\n\n${others.map((o) => `- ${literal(o.title)}`).join('\n')}`
        : '')
    );
  };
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
  const blocking = entriesOf(report, sorted.slice(0, review.blocking));
  for (const entry of blocking.slice(0, 3)) lines.push(detail(entry), '');

  function fold(label: string, entries: Entry[]) {
    if (!entries.length) return;
    const count = entries.reduce((n, { others }) => n + 1 + others.length, 0);
    lines.push(`<details><summary>${label} (${count})</summary>`, '');
    for (const entry of entries) lines.push(detail(entry), '');
    lines.push('</details>', '');
  }
  fold('Additional blockers', blocking.slice(3));
  const advisory = sorted.slice(review.blocking, review.blocking + review.advisory);
  fold('Below threshold', entriesOf(report, advisory));
  fold('Previously accepted', entriesOf(report, sorted.slice(review.blocking + review.advisory)));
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
