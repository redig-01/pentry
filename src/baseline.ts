import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import type { ScanReport } from './report.js';

export interface BaselineFile {
  tool: 'pentry';
  version: number;
  createdAt: string;
  target?: string;
  fingerprints: string[];
}

export const DEFAULT_BASELINE_PATH = 'pentry-baseline.json';

export function loadBaseline(path: string): Set<string> {
  if (!existsSync(path)) return new Set();
  const data = JSON.parse(readFileSync(path, 'utf8')) as BaselineFile;
  return new Set(data.fingerprints ?? []);
}

export function createBaseline(report: ScanReport, createdAt: string): BaselineFile {
  return {
    tool: 'pentry',
    version: 1,
    createdAt,
    target: report.config.target,
    fingerprints: [...new Set(report.findings.map((f) => f.fingerprint))].sort(),
  };
}

export function writeBaseline(path: string, baseline: BaselineFile): void {
  writeFileSync(path, `${JSON.stringify(baseline, null, 2)}\n`, 'utf8');
}
