import {
  scopeFor,
  validateBaselineTarget,
  type Baseline,
  type ComparisonStatus,
} from './baseline.js';
import { briefReporter, consoleReporter } from './reporters/console.js';
import { htmlReporter } from './reporters/html.js';
import { jsonReporter, type JsonReport } from './reporters/json.js';
import { junitReporter } from './reporters/junit.js';
import { markdownReporter } from './reporters/markdown.js';
import { sarifReporter } from './reporters/sarif.js';
import { pathPattern } from './policies.js';
import type {
  AcceptRule,
  Check,
  Finding,
  PartialScan,
  ResolvedConfig,
  Severity,
  SeveritySummary,
} from './types.js';
import { SEVERITY_ORDER, SEVERITIES } from './types.js';

export const REPORT_FORMATS = ['console', 'json', 'sarif', 'junit', 'markdown', 'html'] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];
export type ReportStatus = 'passed' | 'failed' | 'incomplete';
export type Disposition = 'blocking' | 'advisory' | 'accepted';

export interface ScanReportOptions {
  baseline?: Baseline;
  failedChecks?: readonly string[];
  now?: Date;
}

export interface FormatOptions {
  /** Adds the curl command for each finding to the Markdown report. */
  proof?: boolean;
}

export interface Execution {
  readonly selected: number;
  readonly completed: number;
  readonly failed: readonly string[];
}

export interface Review {
  status: ReportStatus;
  threshold: Severity;
  execution: Execution;
  comparison: ComparisonStatus;
  blocking: number;
  advisory: number;
  accepted: number;
  /** Accept rules whose `until` has passed. Their findings block again. */
  expired?: AcceptRule[];
  /** Set when only the routes changed since a git ref were scanned. */
  partial?: PartialScan;
  /** null means there isn't enough evidence to calculate a count. */
  resolved: number | null;
}

export class ScanReport {
  readonly baseline: Set<string>;
  readonly scope: string;
  readonly comparison: ComparisonStatus;
  readonly execution: Execution;
  readonly checkIds: readonly string[];
  private readonly accepts: AcceptRule[];
  private readonly lapsed: AcceptRule[];

  constructor(
    readonly findings: Finding[],
    readonly config: ResolvedConfig,
    checks: Check[],
    options: ScanReportOptions = {},
  ) {
    this.checkIds = Object.freeze(checks.map((check) => check.id));
    const failedIds = new Set(options.failedChecks);
    const failed = this.checkIds.filter((id) => failedIds.has(id));
    if (failed.length !== failedIds.size)
      throw new Error('Failed check IDs must match selected checks.');
    this.execution = Object.freeze({
      selected: checks.length,
      completed: checks.length - failed.length,
      failed: Object.freeze(failed),
    });
    const today = (options.now ?? new Date()).toISOString().slice(0, 10);
    const rules = config.accept ?? [];
    this.accepts = rules.filter((rule) => rule.until >= today);
    this.lapsed = rules.filter((rule) => rule.until < today);
    this.scope = scopeFor(config, this.checkIds);
    const { baseline } = options;
    if (baseline) validateBaselineTarget(baseline, config.target);
    this.baseline = new Set(baseline instanceof Set ? baseline : baseline?.fingerprints);
    if (!baseline) this.comparison = 'none';
    else if (!this.complete) this.comparison = 'incomplete';
    else if (baseline instanceof Set || baseline.version === 1) this.comparison = 'legacy';
    else this.comparison = baseline.scope === this.scope ? 'matched' : 'scope-changed';
  }

  summary(): SeveritySummary {
    const summary = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
    for (const f of this.findings) summary[f.severity]++;
    return summary;
  }

  isBaselined(finding: Finding): boolean {
    return this.baseline.has(finding.fingerprint);
  }

  /** The live accept rule covering a finding, if there is one. */
  acceptedBy(finding: Finding): AcceptRule | undefined {
    return this.accepts.find((rule) => matchesAccept(rule, finding));
  }

  disposition(finding: Finding): Disposition {
    if (this.isBaselined(finding) || this.acceptedBy(finding)) return 'accepted';
    return SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[this.config.failOn]
      ? 'blocking'
      : 'advisory';
  }

  newFindings(): Finding[] {
    return this.findings.filter((f) => this.disposition(f) !== 'accepted');
  }

  baselinedFindings(): Finding[] {
    return this.findings.filter((f) => this.isBaselined(f));
  }

  resolvedFingerprints(): string[] | null {
    if (this.comparison !== 'matched') return null;
    const current = new Set(this.findings.map((f) => f.fingerprint));
    return [...this.baseline].filter((id) => !current.has(id)).sort();
  }

  /** Keep the original result array in check order for programmatic callers. */
  orderedFindings(): Finding[] {
    const rank = { blocking: 0, advisory: 1, accepted: 2 };
    return [...this.findings].sort(
      (a, b) =>
        rank[this.disposition(a)] - rank[this.disposition(b)] ||
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity],
    );
  }

  blockingCount(): number {
    let count = 0;
    for (const finding of this.findings) {
      if (this.disposition(finding) === 'blocking') count++;
    }
    return count;
  }

  get complete(): boolean {
    return this.execution.selected > 0 && this.execution.failed.length === 0;
  }

  private outcome(blocking: number): ReportStatus {
    if (!this.complete) return 'incomplete';
    return blocking ? 'failed' : 'passed';
  }

  get status(): ReportStatus {
    return this.outcome(this.blockingCount());
  }

  get ok(): boolean {
    return this.status === 'passed';
  }

  get exitCode(): 0 | 1 | 2 {
    return !this.complete ? 2 : this.ok ? 0 : 1;
  }

  review(): Review {
    const counts = { blocking: 0, advisory: 0, accepted: 0 };
    for (const finding of this.findings) counts[this.disposition(finding)]++;
    const expired = this.lapsed.filter((rule) => this.findings.some((f) => matchesAccept(rule, f)));
    return {
      status: this.outcome(counts.blocking),
      threshold: this.config.failOn,
      execution: this.execution,
      comparison: this.comparison,
      ...counts,
      ...(expired.length ? { expired } : {}),
      ...(this.config.partial ? { partial: this.config.partial } : {}),
      resolved: this.resolvedFingerprints()?.length ?? null,
    };
  }

  bySeverity(severity: Severity): Finding[] {
    return this.findings.filter((f) => f.severity === severity);
  }

  failureSummary(): string {
    if (this.ok) return '';
    const lines: string[] = [];
    if (!this.complete) {
      const problem =
        this.execution.selected === 0
          ? 'No checks selected.'
          : `Checks failed to run: ${this.execution.failed.join(', ')}.`;
      lines.push(`Pentry: incomplete run. ${problem}`);
    }
    const blocking = this.orderedFindings().filter((f) => this.disposition(f) === 'blocking');
    if (blocking.length) {
      lines.push(
        `Pentry: ${blocking.length} new security finding(s) at or above "${this.config.failOn}":`,
      );
      for (const f of blocking) lines.push(`  • [${f.severity}] ${f.title} (${f.target})`);
    }
    if (this.baseline.size)
      lines.push(`(${this.baselinedFindings().length} baselined finding(s) ignored.)`);
    for (const rule of this.review().expired ?? []) {
      lines.push(`An accept for ${rule.check ?? rule.fingerprint} expired on ${rule.until}.`);
    }
    const summary = this.summary();
    lines.push('', `Totals: ${SEVERITIES.map((s) => `${summary[s]} ${s}`).join(', ')}`);
    return lines.join('\n');
  }

  assert(): void {
    if (!this.ok) throw new Error(this.failureSummary());
  }

  format(format: ReportFormat = 'console', options: FormatOptions = {}): string {
    switch (format) {
      case 'json':
        return JSON.stringify(jsonReporter(this), null, 2);
      case 'sarif':
        return sarifReporter(this);
      case 'junit':
        return junitReporter(this);
      case 'markdown':
        return markdownReporter(this, this.summary(), options);
      case 'html':
        return htmlReporter(this, this.summary());
      case 'console':
        return consoleReporter(this, this.summary());
      default:
        throw new Error(`Unknown report format: ${format}`);
    }
  }

  /** One line per blocking finding; everything else is counted. */
  brief(): string {
    return briefReporter(this, this.summary());
  }

  toJSON(): JsonReport {
    // Consumers may redact evidence from this copy before sharing it.
    return structuredClone(jsonReporter(this));
  }
}

function matchesAccept(rule: AcceptRule, f: Finding): boolean {
  if (rule.fingerprint && rule.fingerprint !== f.fingerprint) return false;
  if (rule.check && rule.check !== f.checkId) return false;
  if (!rule.path) return true;
  const path = /^https?:\/\/[^/]+(\/[^?#]*)?/.exec(f.target)?.[1] ?? '/';
  return pathPattern(rule.path).test(path);
}
