import type { ScanReport } from './report.js';
import { entriesOf, type Entry } from './reporters/review.js';
import type { Severity } from './types.js';
import { SEVERITIES, SEVERITY_ORDER } from './types.js';

interface MatcherResult {
  pass: boolean;
  message: () => string;
}

export interface PentryAssertions<R = void> {
  toPass(): R;
  toHaveNoFindings(checkId?: string): R;
  toBeSecure(): R;
  toHaveNoFindingsAbove(severity: Severity): R;
}

function describe({ finding: f, others }: Entry): string {
  const lines = [`  • [${f.severity}] ${f.title} (${f.target})`];
  if (others.length) lines.push(`    Also on: ${others.map((o) => o.target).join(', ')}`);
  if (f.evidence?.response.excerpt) lines.push(`    Proof: ${f.evidence.response.excerpt}`);
  if (f.reproduce) lines.push(`    ${f.reproduce}`);
  lines.push(`    Fix: ${f.remediation}`);
  return lines.join('\n');
}

const plural = (n: number): string => `${n} finding${n === 1 ? '' : 's'}`;

export const pentryMatchers = {
  toPass(received: ScanReport): MatcherResult {
    assertReport(received, 'toPass');
    const pass = received.ok;
    return {
      pass,
      message: () => {
        if (pass) return 'expected the scan to have blocking findings, but it passed';
        if (!received.complete) return received.failureSummary();
        const blocking = received
          .orderedFindings()
          .filter((f) => received.disposition(f) === 'blocking');
        return (
          `expected the scan to pass, but it has ${plural(blocking.length)} at or above ` +
          `"${received.config.failOn}":\n${entriesOf(received, blocking).map(describe).join('\n')}`
        );
      },
    };
  },

  toHaveNoFindings(received: ScanReport, checkId?: string): MatcherResult {
    assertReport(received, 'toHaveNoFindings');
    // A misspelled or excluded check would otherwise pass forever.
    if (checkId !== undefined && !received.checkIds.includes(checkId)) {
      throw new Error(`toHaveNoFindings: "${checkId}" was not part of this scan.`);
    }
    const unfinished =
      checkId === undefined ? !received.complete : received.execution.failed.includes(checkId);
    if (unfinished) return { pass: false, message: () => received.failureSummary() };
    const offending = received
      .newFindings()
      .filter((f) => checkId === undefined || f.checkId === checkId);
    const pass = offending.length === 0;
    const from = checkId ? ` from "${checkId}"` : '';
    return {
      pass,
      message: () =>
        pass
          ? `expected findings${from}, but there were none`
          : `expected no findings${from}, but there ${offending.length === 1 ? 'is' : 'are'} ` +
            `${offending.length}:\n${entriesOf(received, offending).map(describe).join('\n')}`,
    };
  },

  toBeSecure(received: ScanReport): MatcherResult {
    assertReport(received, 'toBeSecure');
    const pass = received.ok;
    return {
      pass,
      message: () =>
        pass
          ? `expected the scan to have blocking findings, but it was clean`
          : received.failureSummary(),
    };
  },

  toHaveNoFindingsAbove(received: ScanReport, severity: Severity): MatcherResult {
    assertReport(received, 'toHaveNoFindingsAbove');
    if (!SEVERITIES.includes(severity)) {
      throw new Error(`Invalid severity. Choose ${SEVERITIES.join(', ')}.`);
    }
    if (!received.complete) return { pass: false, message: () => received.failureSummary() };
    const threshold = SEVERITY_ORDER[severity];
    const offending = received.newFindings().filter((f) => SEVERITY_ORDER[f.severity] >= threshold);
    const pass = offending.length === 0;
    return {
      pass,
      message: () =>
        pass
          ? `expected findings at or above "${severity}", but found none`
          : `expected no findings at or above "${severity}", but found ${offending.length}:\n` +
            offending.map((f) => `  • [${f.severity}] ${f.title} (${f.target})`).join('\n'),
    };
  },
};

function assertReport(value: unknown, matcher: string): asserts value is ScanReport {
  if (!value || typeof (value as ScanReport).ok !== 'boolean') {
    throw new Error(
      `${matcher}: expected a Pentry ScanReport (the result of \`await scan(...)\`).`,
    );
  }
}
