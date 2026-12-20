import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createBaseline,
  loadBaseline,
  readBaseline,
  writeBaseline,
  type BaselineFile,
} from '../src/baseline.js';
import { scan, silentLogger } from '../src/scanner.js';
import { resolveConfig } from '../src/config.js';
import { ScanReport } from '../src/report.js';
import type { Check, Finding, PentryConfig } from '../src/types.js';

const target = 'http://localhost:3000';
const date = '2026-12-19T15:00:00Z';
const check: Check = {
  id: 'fixture',
  title: 'Sample',
  description: 'Sample',
  severity: 'low',
  passive: true,
  run: async () => [],
};
const fixture = (fingerprint: string): Finding => ({
  fingerprint,
  checkId: check.id,
  severity: 'high',
  title: 'Item ' + fingerprint,
  target,
  description: 'Private details',
  references: [],
  remediation: 'Fix',
});
const options = { checks: [check], replaceChecks: true, logger: silentLogger };
function run(ids: string[], config: Partial<PentryConfig> = {}, baseline?: BaselineFile) {
  return new ScanReport(ids.map(fixture), resolveConfig({ target, ...config }), [check], {
    baseline,
  });
}

const baseline = createBaseline(run(['one', 'two']), date);
const dirs: string[] = [];
function filename() {
  const dir = mkdtempSync(join(tmpdir(), 'pentry-review-'));
  dirs.push(dir);
  return join(dir, 'baseline.json');
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('reviewed baseline snapshots', () => {
  it('reports changed, accepted and resolved counts together', () => {
    const report = run(['two', 'three'], {}, baseline);
    expect(report.review()).toMatchObject({
      status: 'failed',
      blocking: 1,
      accepted: 1,
      resolved: 1,
      comparison: 'matched',
    });
    expect(report.resolvedFingerprints()).toEqual(['one']);
    expect(report.format('markdown')).toContain('1 resolved vs baseline');
    expect(report.format('html')).toContain('<dt>Resolved vs baseline</dt><dd>1</dd>');
    expect(report.toJSON().resolvedFingerprints).toEqual(['one']);
    expect(report.format('junit')).toContain('name="pentry.resolved" value="1"');
    expect(JSON.parse(report.format('sarif')).runs[0].results[0].baselineState).toBe('new');
    expect(report.format('console')).toContain('1 resolved vs baseline');
  });
  it('uses zero only when no stored fingerprints disappeared', () => {
    expect(run(['one', 'two'], {}, baseline).review().resolved).toBe(0);
    expect(run([], {}, baseline).review().resolved).toBe(2);
    expect(run([]).review()).toMatchObject({ resolved: null, comparison: 'none' });
  });
  it('loads version 2 files and keeps the fingerprint-only helper compatible', async () => {
    const path = filename();
    writeBaseline(path, baseline);
    expect(readBaseline(path)).toEqual(baseline);
    expect(loadBaseline(path)).toEqual(new Set(['one', 'two']));
    const result = await scan({ target, baseline: path }, options);
    expect(result.resolvedFingerprints()).toEqual(['one', 'two']);
    expect(result.review().accepted).toBe(0);
  });
  it('can still match legacy files and sets without inferring a fix', async () => {
    const legacy: BaselineFile = {
      tool: 'pentry',
      version: 1,
      createdAt: date,
      fingerprints: ['one', 'two'],
    };
    const path = filename();
    writeBaseline(path, legacy);
    const report = run(['one'], {}, readBaseline(path));
    expect(report.review()).toMatchObject({
      status: 'passed',
      accepted: 1,
      resolved: null,
      comparison: 'legacy',
    });
    expect(report.format('markdown')).toMatch(/Fingerprint-only/);
    const manual = await scan(
      { target, baseline: 'absent' },
      { ...options, baseline: loadBaseline(path) },
    );
    expect(manual.comparison).toBe('legacy');
    expect(manual.resolvedFingerprints()).toBeNull();
  });
  it('does not claim a resolution after an execution error', async () => {
    const report = await scan(
      { target },
      {
        ...options,
        baseline,
        checks: [
          {
            ...check,
            run: async () => {
              throw Error('no data');
            },
          },
        ],
      },
    );
    expect(report.review()).toMatchObject({
      comparison: 'incomplete',
      resolved: null,
      status: 'incomplete',
    });
    expect(report.format('markdown')).toContain('Resolutions are unavailable');
    expect(report.format('html')).toContain('aria-label="Unavailable"');
  });
  it.each([
    { routes: ['/other'] },
    { routes: [{ path: '/', protected: true }] },
    { routes: [{ path: '/', params: ['new'] }] },
    { ignore: ['one'] },
    { auth: { cookie: 'test' } },
  ])('withholds resolutions after scope changes: %j', (config) => {
    const report = run(['two'], config, baseline);
    expect(report.review()).toMatchObject({
      comparison: 'scope-changed',
      accepted: 1,
      resolved: null,
    });
    expect(report.format('markdown')).toContain('Scope changed');
  });
  it('compares the actual selected checks, independent of order', () => {
    const config = resolveConfig({ target });
    const other = { ...check, id: 'other' };
    const a = new ScanReport([], config, [check, other]);
    const b = new ScanReport([], config, [other, check]);
    expect(a.scope).toEqual(b.scope);
    expect(a.scope).not.toEqual(baseline.scope);
  });
  it('does not persist auth, finding text or route names in scope', () => {
    const auth = { headers: { Authorization: 'private value' } };
    const a = createBaseline(run(['one'], { auth, routes: ['/test-a', '/test-b'] }), date);
    const b = run(['one'], {
      auth,
      routes: ['/test-b', '/test-a'],
      failOn: 'critical',
      concurrency: 1,
    });
    expect(JSON.stringify(a)).not.toMatch(
      /private value|Authorization|Private details|test-a|test-b/,
    );
    expect(a.scope).toBe(b.scope);
  });
  it('rejects a missing or unrelated explicit baseline before invoking a check', async () => {
    const runStub = vi.fn(async () => []);
    const opts = { ...options, checks: [{ ...check, run: runStub }] };
    const path = filename();
    await expect(scan({ target, baseline: path }, opts)).rejects.toThrow(/not found/);
    writeBaseline(path, { ...baseline, target: 'http://localhost:9999' });
    await expect(scan({ target, baseline: path }, opts)).rejects.toThrow(/does not match/);
    expect(runStub).not.toHaveBeenCalled();
  });
  it.each([
    '{',
    'null',
    '{}',
    JSON.stringify({ ...baseline, tool: 'other' }),
    JSON.stringify({ ...baseline, version: 3 }),
    JSON.stringify({ ...baseline, fingerprints: [1] }),
    JSON.stringify({ ...baseline, scope: undefined }),
    JSON.stringify({ ...baseline, createdAt: 'bad date' }),
  ])('rejects a malformed snapshot (%#)', (text) => {
    const file = filename();
    writeFileSync(file, text);
    expect(() => readBaseline(file)).toThrow(/baseline/i);
  });
});
