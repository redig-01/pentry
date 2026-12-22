import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import type { ScanReport } from './report.js';
import type { ResolvedConfig } from './types.js';

export interface BaselineFile {
  tool: 'pentry';
  version: 1 | 2;
  createdAt: string;
  target?: string;
  fingerprints: string[];
  /** Present in v2. A v1 snapshot can accept matches but can't establish a resolution. */
  scope?: string;
}

export type Baseline = Set<string> | BaselineFile;
export type ComparisonStatus = 'none' | 'matched' | 'legacy' | 'scope-changed' | 'incomplete';

export const DEFAULT_BASELINE_PATH = 'pentry-baseline.json';

function validate(data: unknown): asserts data is BaselineFile {
  const b = data as Partial<BaselineFile> | null;
  if (!b || b.tool !== 'pentry' || (b.version !== 1 && b.version !== 2)) {
    throw new Error('Expected a Pentry baseline (version 1 or 2).');
  }
  if (typeof b.createdAt !== 'string' || !Number.isFinite(Date.parse(b.createdAt))) {
    throw new Error('Invalid baseline creation date.');
  }
  if (b.target !== undefined && (typeof b.target !== 'string' || !b.target.trim())) {
    throw new Error('Invalid baseline target.');
  }
  if (
    !Array.isArray(b.fingerprints) ||
    b.fingerprints.some((f) => typeof f !== 'string' || !f.trim())
  ) {
    throw new Error('Expected a baseline array of nonempty fingerprint strings.');
  }
  if (
    b.version === 2 &&
    (!b.target || typeof b.scope !== 'string' || !/^[a-f0-9]{64}$/.test(b.scope))
  ) {
    throw new Error('Version 2 baselines require a target and scope.');
  }
}

/** Explicit comparisons require a readable, valid file. */
export function readBaseline(path: string): BaselineFile {
  if (!existsSync(path)) throw new Error(`Baseline file not found: ${path}`);
  try {
    const data: unknown = JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, ''));
    validate(data);
    return data;
  } catch (error) {
    const detail = error instanceof SyntaxError ? 'Invalid JSON.' : String(error);
    throw new Error(`Cannot read baseline "${path}". ${detail}`, { cause: error });
  }
}

/** Retain the optional fingerprint-only loader for 1.x consumers. */
export function loadBaseline(path: string): Set<string> {
  return existsSync(path) ? new Set(readBaseline(path).fingerprints) : new Set();
}

export function validateBaselineTarget(baseline: Baseline, target: string): void {
  if (baseline instanceof Set) return;
  validate(baseline);
  if (baseline.target !== undefined && baseline.target !== target) {
    throw new Error(
      'Baseline target does not match the configured target. Use the matching snapshot.',
    );
  }
}

// Compare coverage, not presentation, timing, or the severity threshold.
// Never include auth values, request bodies or headers in a snapshot.
export function scopeFor(config: ResolvedConfig, checkIds: readonly string[]): string {
  const routes = config.routes
    .map((r) =>
      JSON.stringify([
        r.method,
        r.path,
        r.protected,
        [...r.params].sort(),
        [...r.allow].sort(),
        [...r.deny].sort(),
        r.contentType ?? null,
        ...(r.operation ? [r.operation] : []),
      ]),
    )
    .sort();
  const ignore = config.ignore
    .map((r) => JSON.stringify([r.check, r.fingerprint, r.expires]))
    .sort();
  const scope = JSON.stringify({
    checks: [...checkIds].sort(),
    routes,
    ignore,
    authenticated: !!config.auth,
    identities: Object.keys(config.identities).sort(),
  });
  return createHash('sha256').update(scope).digest('hex');
}

export function createBaseline(report: ScanReport, createdAt: string): BaselineFile {
  if (!report.complete) throw new Error('Cannot record a baseline from an incomplete run.');
  return {
    tool: 'pentry',
    version: 2,
    createdAt,
    target: report.config.target,
    scope: report.scope,
    // An accept rule has an end date. Copying it here would make it permanent.
    fingerprints: [
      ...new Set(report.findings.filter((f) => !report.acceptedBy(f)).map((f) => f.fingerprint)),
    ].sort(),
  };
}

export function writeBaseline(path: string, baseline: BaselineFile): void {
  validate(baseline);
  writeFileSync(path, `${JSON.stringify(baseline, null, 2)}\n`, 'utf8');
}
