import { consoleReporter } from './reporters/console.js';
import { htmlReporter } from './reporters/html.js';
import { jsonReporter } from './reporters/json.js';
import { junitReporter } from './reporters/junit.js';
import { markdownReporter } from './reporters/markdown.js';
import { sarifReporter } from './reporters/sarif.js';
import type { Check, Finding, ResolvedConfig, Severity, SeveritySummary } from './types.js';
import { SEVERITY_ORDER, SEVERITIES } from './types.js';

export type ReportFormat = 'console' | 'json' | 'sarif' | 'junit' | 'markdown' | 'html';

export interface ScanReportOptions {
  baseline?: Set<string>;
}

export class ScanReport {
  readonly baseline: Set<string>;

  constructor(
    readonly findings: Finding[],
    readonly config: ResolvedConfig,
    private readonly checks: Check[],
    options: ScanReportOptions = {},
  ) {
    this.baseline = options.baseline ?? new Set();
  }

  summary(): SeveritySummary {
    const summary = { info: 0, low: 0, medium: 0, high: 0, critical: 0 } as SeveritySummary;
    for (const f of this.findings) summary[f.severity]++;
    return summary;
  }

  isBaselined(finding: Finding): boolean {
    return this.baseline.has(finding.fingerprint);
  }

  newFindings(): Finding[] {
    return this.findings.filter((f) => !this.isBaselined(f));
  }

  baselinedFindings(): Finding[] {
    return this.findings.filter((f) => this.isBaselined(f));
  }

  blockingCount(): number {
    const threshold = SEVERITY_ORDER[this.config.failOn];
    return this.newFindings().filter((f) => SEVERITY_ORDER[f.severity] >= threshold).length;
  }

  get ok(): boolean {
    return this.blockingCount() === 0;
  }

  bySeverity(severity: Severity): Finding[] {
    return this.findings.filter((f) => f.severity === severity);
  }

  failureSummary(): string {
    if (this.ok) return '';
    const summary = this.summary();
    const threshold = SEVERITY_ORDER[this.config.failOn];
    const lines = this.newFindings()
      .filter((f) => SEVERITY_ORDER[f.severity] >= threshold)
      .map((f) => `  • [${f.severity}] ${f.title} (${f.target})`);
    const baselinedNote = this.baseline.size
      ? `\n(${this.baselinedFindings().length} baselined finding(s) ignored.)`
      : '';
    return (
      `Pentry: ${this.blockingCount()} new security finding(s) at or above "${this.config.failOn}":\n` +
      lines.join('\n') +
      `\n\nTotals: ${SEVERITIES.map((s) => `${summary[s]} ${s}`).join(', ')}` +
      baselinedNote
    );
  }

  assert(): void {
    if (this.ok) return;
    throw new Error(this.failureSummary());
  }

  format(format: ReportFormat = 'console'): string {
    const summary = this.summary();
    switch (format) {
      case 'json':
        return jsonReporter(this.findings, this.config, summary);
      case 'sarif':
        return sarifReporter(this.findings, this.config);
      case 'junit':
        return junitReporter(this.findings, this.config, this.checks);
      case 'markdown':
        return markdownReporter(this, summary);
      case 'html':
        return htmlReporter(this, summary);
      case 'console':
      default:
        return consoleReporter(this, summary);
    }
  }

  toJSON(): unknown {
    return JSON.parse(this.format('json'));
  }
}
