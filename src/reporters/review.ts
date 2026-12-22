import type { Review, ScanReport } from '../report.js';
import type { Finding } from '../types.js';

export function headline(review: Review): string {
  if (review.status === 'incomplete') return 'Incomplete run';
  if (review.blocking) {
    const qualifier = review.comparison === 'none' ? '' : 'new ';
    return `${review.blocking} ${qualifier}blocker${review.blocking === 1 ? '' : 's'}`;
  }
  if (review.comparison !== 'none') return 'No new blockers';
  return review.advisory ? 'No blocking findings' : 'No issues found.';
}

export function completion({ execution }: Review): string {
  return `${execution.completed} of ${execution.selected} checks completed`;
}

export function progress(review: Review): string {
  return `${completion(review)} · Threshold: ${review.threshold}`;
}

export function counts(review: Review): [string, number][] {
  const items: [string, number][] = [
    ['Blocking', review.blocking],
    ['Below threshold', review.advisory],
  ];
  if (review.comparison !== 'none' || review.accepted) items.push(['Accepted', review.accepted]);
  if (review.resolved !== null) items.push(['Resolved vs baseline', review.resolved]);
  return items;
}

export function totals(review: Review): string {
  return counts(review)
    .map(([label, count]) => `${count} ${label.toLowerCase()}`)
    .join(' · ');
}

export function notices(review: Review): string[] {
  const messages: string[] = [];
  if (!review.execution.selected)
    messages.push('No checks selected. Review the configured check list.');
  if (review.execution.failed.length)
    messages.push(`Could not complete: ${review.execution.failed.join(', ')}. See the job log.`);
  if (review.partial) {
    const { since, scanned, total } = review.partial;
    messages.push(`Partial scan: ${scanned} of ${total} routes, the ones changed since ${since}.`);
  }
  for (const rule of review.expired ?? []) {
    messages.push(
      `Accept for ${rule.check ?? 'one finding'} expired on ${rule.until}, so it counts again. Reason given: ${rule.reason}`,
    );
  }
  switch (review.comparison) {
    case 'legacy':
      messages.push('Fingerprint-only baseline. Resolutions cannot be verified.');
      break;
    case 'scope-changed':
      messages.push('Scope changed. Resolutions cannot be verified.');
      break;
    case 'incomplete':
      messages.push('Resolutions are unavailable until the run completes.');
      break;
  }
  return messages;
}

export interface Entry {
  finding: Finding;
  others: Finding[];
}

// The same problem on many discovered routes reads as one entry. Each route is still its
// own finding, so accepting or fixing one never hides another.
export function entriesOf(report: ScanReport, findings: Finding[]): Entry[] {
  const entries: Entry[] = [];
  const open = new Map<string, Entry>();
  for (const finding of findings) {
    const rule = report.acceptedBy(finding);
    const key = JSON.stringify([
      finding.checkId,
      finding.group,
      finding.severity,
      report.disposition(finding),
      rule?.reason,
      rule?.until,
    ]);
    const entry = finding.group === undefined ? undefined : open.get(key);
    if (entry) entry.others.push(finding);
    else {
      const added = { finding, others: [] };
      entries.push(added);
      if (finding.group !== undefined) open.set(key, added);
    }
  }
  return entries;
}
