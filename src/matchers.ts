import type { ScanReport } from './report.js';
import type { Severity } from './types.js';
import { SEVERITIES, SEVERITY_ORDER } from './types.js';

interface MatcherResult {
  pass: boolean;
  message: () => string;
}

export const pentryMatchers = {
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
