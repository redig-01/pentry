import type { Disposition, Review, ScanReport } from '../report.js';
import type { Finding, SeveritySummary } from '../types.js';

export interface JsonReport {
  tool: 'pentry';
  version: 2;
  target: string;
  summary: SeveritySummary;
  total: number;
  review: Review;
  resolvedFingerprints: string[] | null;
  findings: Array<Finding & { disposition: Disposition }>;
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
    findings: report.orderedFindings().map((f) => ({ ...f, disposition: report.disposition(f) })),
  };
}
