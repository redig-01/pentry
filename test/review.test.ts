import { describe, expect, it, vi } from 'vitest';
import {
  scan,
  silentLogger,
  pentryMatchers,
  createBaseline,
  ScanReport,
  resolveConfig,
} from '../src/index.js';
import type { Check, Finding, Severity } from '../src/types.js';
import { REPORT_FORMATS } from '../src/report.js';

const target = 'http://localhost:3000';
function fixture(id: string, run: Check['run']): Check {
  return {
    id,
    title: id,
    description: 'in-memory fixture',
    severity: 'medium',
    passive: true,
    run,
  };
}
function finding(id: string, severity: Severity = 'medium'): Finding {
  return {
    fingerprint: id,
    checkId: 'sample',
    title: id,
    description: 'fixture',
    remediation: 'Example fix',
    target,
    severity,
    references: [],
  };
}
const sample = fixture('sample', async () => []);
const error = fixture('unavailable', async () => {
  throw new Error('private exception details');
});

function simulate(...checks: Check[]) {
  return scan({ target }, { replaceChecks: true, checks, logger: silentLogger });
}

describe('execution and policy outcomes', () => {
  it('requires a valid threshold on matcher calls from JavaScript', async () => {
    const report = await simulate(sample);
    expect(() => pentryMatchers.toHaveNoFindingsAbove(report, 'typo' as Severity)).toThrow(
      /severity/,
    );
  });

  it('deduplicates failures and rejects inconsistent execution metadata', () => {
    const config = resolveConfig({ target });
    const report = new ScanReport([], config, [sample], { failedChecks: ['sample', 'sample'] });
    expect(report.execution).toEqual({ selected: 1, completed: 0, failed: ['sample'] });
    expect(() => new ScanReport([], config, [sample], { failedChecks: ['other'] })).toThrow(
      /selected/,
    );
  });

  it('confirms a completed run even if a different check is disabled', async () => {
    const report = await scan(
      { target, exclude: ['unavailable'] },
      { checks: [sample, error], replaceChecks: true, logger: silentLogger },
    );
    expect(report.review()).toEqual({
      status: 'passed',
      execution: { selected: 1, completed: 1, failed: [] },
      comparison: 'none',
      threshold: 'medium',
      blocking: 0,
      advisory: 0,
      accepted: 0,
      resolved: null,
    });
    expect(report.exitCode).toBe(0);
    expect(() => report.assert()).not.toThrow();
    expect(pentryMatchers.toBeSecure(report).pass).toBe(true);
    expect(report.format('markdown')).toContain('No issues found');
  });

  it.each([
    { name: 'no checks selected', checks: [], completed: 0 },
    { name: 'only check threw', checks: [error], completed: 0 },
    { name: 'one of two threw', checks: [sample, error], completed: 1 },
  ])('never marks incomplete as green: $name', async ({ checks, completed }) => {
    const report = await simulate(...checks);
    expect(report.status).toBe('incomplete');
    expect(report.execution).toMatchObject({ selected: checks.length, completed });
    expect(report.ok).toBe(false);
    expect(report.exitCode).toBe(2);
    expect(() => report.assert()).toThrow(/incomplete/i);
    expect(pentryMatchers.toBeSecure(report).pass).toBe(false);
    expect(pentryMatchers.toHaveNoFindingsAbove(report, 'critical').pass).toBe(false);
    expect(() => createBaseline(report, new Date().toISOString())).toThrow(/incomplete/i);
    for (const format of REPORT_FORMATS) {
      const output = report.format(format);
      expect(output).not.toMatch(/No issues found|No new blockers|private exception details/i);
      expect(output).toMatch(/incomplete/i);
    }
    expect(report.format('junit')).toContain('failures="0" errors="1"');
    expect(report.format('junit')).toContain('<error ');
    const { runs } = JSON.parse(report.format('sarif'));
    expect(runs[0].invocations[0].executionSuccessful).toBe(false);
    expect(runs[0].invocations[0].toolExecutionNotifications[0].level).toBe('error');
  });

  it('keeps blockers visible on a partially completed run', async () => {
    const report = await simulate(
      fixture('sample', async () => [finding('one')]),
      error,
    );
    expect(report.review()).toMatchObject({ blocking: 1, status: 'incomplete' });
    expect(report.execution.failed).toEqual(['unavailable']);
    expect(report.failureSummary()).toContain('one');
    expect(report.format('junit')).toContain('failures="1" errors="1"');
    expect(report.format('markdown')).toContain('1 blocking');
  });

  it('orders execution errors by registration, independent of completion time', async () => {
    const slow = fixture('first', async () => {
      await new Promise((resolve) => setTimeout(resolve, 5));
      throw Error('failure');
    });
    expect((await simulate(slow, error)).execution.failed).toEqual(['first', 'unavailable']);
  });

  it('rejects ambiguous IDs and unknown check names before invoking a check', async () => {
    const run = vi.fn(async () => []);
    const check = fixture('known', run);
    await expect(simulate(check, check)).rejects.toThrow(/unique/);
    await expect(
      scan({ target, checks: ['known', 'typo'] }, { replaceChecks: true, checks: [check] }),
    ).rejects.toThrow('Unknown check ID: typo');
    expect(run).not.toHaveBeenCalled();
  });
});

describe('one decision for all six report formats', () => {
  const config = resolveConfig({ target });
  const known = Array.from({ length: 20 }, (_, i) => finding('Accepted ' + i, 'high'));
  const baseline = new Set(known.map((item) => item.fingerprint));
  const blocker = finding('New item');

  it('lets callers edit JSON for publication without changing the report', () => {
    const original = finding('one');
    original.references.push('https://example.com');
    const report = new ScanReport([original], config, [sample]);
    const json = report.toJSON();
    json.findings[0]!.references.length = 0;
    expect(original.references).toEqual(['https://example.com']);
  });

  it('keeps the first three blockers visible and folds the rest in severity order', () => {
    const findings = [
      finding('Fourth'),
      finding('Third', 'high'),
      finding('First', 'critical'),
      finding('Second', 'critical'),
    ];
    const report = new ScanReport(findings, config, [sample]);
    const markdown = report.format('markdown');
    expect(markdown.split('<details>')[0]).toMatch(/First[\s\S]*Second[\s\S]*Third/);
    expect(markdown.split('<details>')[0]).not.toContain('Fourth');
    expect(markdown).toContain('Additional blockers (1)');
    expect(markdown).toContain('Fourth');
  });

  it('shows a blocking medium above twenty accepted highs without mutating findings', () => {
    const findings = [...known, blocker];
    const report = new ScanReport(findings, config, [sample], { baseline });
    expect(report.exitCode).toBe(1);
    expect(report.review()).toMatchObject({
      status: 'failed',
      accepted: 20,
      blocking: 1,
      advisory: 0,
      comparison: 'legacy',
      resolved: null,
    });
    expect(report.failureSummary()).toContain('New item');
    expect(report.failureSummary()).not.toContain('Accepted 0');
    expect(report.format('markdown')).toContain('Previously accepted (20)');
    for (const format of REPORT_FORMATS) {
      const output = report.format(format);
      expect(output).toContain('New item');
      expect(output).toContain('Accepted 0');
      expect(output.indexOf('New item')).toBeLessThan(output.indexOf('Accepted 0'));
    }
    expect(report.findings[0]).toBe(known[0]);
    expect(report.toJSON().findings[0]?.disposition).toBe('blocking');
    expect(JSON.parse(report.format('json'))).toEqual(JSON.parse(JSON.stringify(report)));
    const xml = report.format('junit');
    expect(xml).toContain('tests="21" failures="1" errors="0"');
    expect(xml.match(/<failure /g)).toHaveLength(1);
    const run = JSON.parse(report.format('sarif')).runs[0];
    expect(run.invocations[0].executionSuccessful).toBe(true);
    expect(run.properties.review).toEqual(report.review());
    expect(run.results[1].baselineState).toBe('unchanged');
  });
  it('keeps accepted issues visible without breaking JUnit', () => {
    const report = new ScanReport(known, config, [sample], { baseline });
    report.assert();
    expect(report.format('junit')).toContain('tests="20" failures="0" errors="0"');
    expect(report.format('junit')).not.toContain('<failure');
    expect(report.format('markdown')).toContain('No new blockers');
  });
  it('does not turn an advisory into a failure', () => {
    const report = new ScanReport([blocker], resolveConfig({ target, failOn: 'high' }), [sample]);
    expect(report.exitCode).toBe(0);
    expect(report.review().advisory).toBe(1);
    expect(report.format('markdown')).toContain('Below threshold (1)');
    expect(report.format('junit')).toContain('failures="0" errors="0"');
    expect(report.toJSON().findings[0]?.disposition).toBe('advisory');
  });
  it('keeps markup, secret evidence and mentions out of the PR body', () => {
    const f = finding('a</summary> @maintainer [link](https://example.com) <img> | &');
    f.description = 'internal-description';
    f.target = 'http://localhost/?key=private-value';
    f.references = ['javascript:example', 'https://example.com'];
    f.evidence = {
      request: { method: 'GET', url: f.target, headers: {}, body: 'secret-body' },
      response: { status: 200, headers: {}, bodySnippet: 'private-body' },
    };
    const report = new ScanReport([f], config, [sample]);
    expect(report.format('markdown')).not.toMatch(
      /@maintainer|<img>|\[link\]|private-value|secret-body|private-body|internal-description/,
    );
    expect(report.format('html')).not.toMatch(/<img>|javascript:example/);
    expect(report.format('junit')).toContain('&lt;img&gt;');
    expect(report.format('html')).toContain('&lt;img&gt;');
  });
});

describe('standalone HTML report', () => {
  const config = resolveConfig({ target });

  it('opens just the first actionable row and leaves accepted rows closed', () => {
    const accepted = finding('Previously reviewed', 'high');
    const baseline = new Set([accepted.fingerprint]);
    const rows = [accepted, finding('Follow-up', 'low'), finding('Current change')];
    const html = new ScanReport(rows, config, [sample], { baseline }).format('html');
    expect(html.match(/<details open>/g)).toHaveLength(1);
    expect(html.split('</details>')[0]).toContain('Current change');
    expect(html.indexOf('Follow-up')).toBeLessThan(html.indexOf('Previously reviewed'));
    expect(html.indexOf('Current change')).toBeLessThan(html.indexOf('Run details'));
    const known = new ScanReport([accepted], config, [sample], { baseline }).format('html');
    expect(known).not.toContain('<details open>');
    expect(known).toContain('Previously accepted');
  });

  it('does not render empty groups or a severity chart for a clean run', () => {
    const html = new ScanReport([], config, [sample]).format('html');
    expect(html).toContain('No issues found');
    expect(html).toContain('Checks completed');
    expect(html).not.toMatch(/<details|<div class="distribution"|<h2>All findings/);
  });

  it('keeps full reference links and omits private evidence from the document', () => {
    const row = finding('Example');
    const url = 'https://example.com/docs/http/reference/Example';
    row.references = [url, 'invalid', 'data:text/plain,hidden'];
    row.evidence = {
      request: { method: 'GET', url: target + '/details', headers: { cookie: 'private-header' } },
      response: { status: 200, headers: {}, bodySnippet: 'private-body' },
    };
    const html = new ScanReport([row], config, [sample]).format('html');
    expect(html).toContain(`href="${url}"`);
    expect(html).toContain('example.com/…/Example');
    expect(html).toContain('GET ' + target + '/details');
    expect(html).not.toMatch(
      /private-header|private-body|data:text|<script src=|<link rel="stylesheet"/,
    );
  });
});
