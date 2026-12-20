import type { Review } from '../report.js';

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
  if (review.comparison !== 'none') items.push(['Accepted', review.accepted]);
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
