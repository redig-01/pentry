import type { Disposition, Review, ScanReport } from '../report.js';
import type { AcceptRule, Finding, SeveritySummary } from '../types.js';

export interface JsonReport {
  tool: 'pentry';
  version: 2;
  target: string;
  summary: SeveritySummary;
  total: number;
  review: Review;
  resolvedFingerprints: string[] | null;
  findings: Array<Finding & { disposition: Disposition; accepted?: AcceptRule }>;
}

export function jsonReporter(report: ScanReport): JsonReport {
  return {
    tool: 'pentry',
    version: 2,
    target: report.config.target,
    summary: report.summary(),
    total: report.findings.length,
    review: report.review(),
    resolvedFingerprints: report.resolvedFingerprints(),
    findings: report.orderedFindings().map((f) => {
      const accepted = report.acceptedBy(f);
      return { ...f, disposition: report.disposition(f), ...(accepted ? { accepted } : {}) };
    }),
  };
}
