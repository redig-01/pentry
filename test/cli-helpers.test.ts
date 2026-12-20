import { mkdtempSync, writeFileSync, existsSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfigFile, findConfigFile } from '../src/config-file.js';
import { scaffoldInit } from '../src/init.js';
import { createBaseline, writeBaseline, loadBaseline } from '../src/baseline.js';
import { resolveConfig } from '../src/config.js';
import { ScanReport } from '../src/report.js';
import type { Finding, PentryConfig } from '../src/types.js';

const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'pentry-test-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  while (dirs.length) {
    const dir = dirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('config-file loader', () => {
  it.each(['null', '[]', '"a string"', 'false'])('rejects non-object JSON (%s)', async (data) => {
    const file = join(tempDir(), 'pentry.config.json');
    writeFileSync(file, data);
    await expect(loadConfigFile(file)).rejects.toThrow('configuration object');
  });

  it('accepts UTF-8 with a BOM and omits file contents from parse errors', async () => {
    const file = join(tempDir(), 'pentry.config.json');
    writeFileSync(file, '\uFEFF{"failOn":"critical"}');
    expect(await loadConfigFile(file)).toEqual({ failOn: 'critical' });
    writeFileSync(file, '{"private":"sample",broken');
    await expect(loadConfigFile(file)).rejects.toThrow(`Invalid JSON in config file "${file}".`);
  });

  it.each([
    { failOn: 'typo' },
    { allowExternal: 'false' },
    { baseline: ' ' },
    { checks: 'single' },
    { exclude: [''] },
    { overrides: [] },
    { overrides: { one: { enabled: 'no' } } },
    { overrides: { one: { severity: 'unknown' } } },
    { ignore: [{}] },
    { ignore: [{ check: 1, fingerprint: 'abc' }] },
    { ignore: [{ check: 'one', expires: '2026-02-30' }] },
    { ignore: [{ check: 'one', expires: 'tomorrow' }] },
  ])('rejects malformed policy settings (%j)', (policy) => {
    expect(() =>
      resolveConfig({ target: 'http://localhost', ...policy } as unknown as PentryConfig),
    ).toThrow();
  });

  it('loads a JSON config', async () => {
    const dir = tempDir();
    const file = join(dir, 'pentry.config.json');
    writeFileSync(file, JSON.stringify({ target: 'http://localhost:3000', failOn: 'high' }));
    const cfg = await loadConfigFile(file);
    expect(cfg.target).toBe('http://localhost:3000');
    expect(cfg.failOn).toBe('high');
  });

  it('finds a config file by convention', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'pentry.config.json'), '{}');
    expect(findConfigFile(dir)).toBe(join(dir, 'pentry.config.json'));
  });

  it('throws a clear error for a missing file', async () => {
    await expect(loadConfigFile('does-not-exist.json')).rejects.toThrow(/not found/i);
  });
});

describe('init scaffolder', () => {
  it.each(['mjs', 'cjs', 'js', 'ts'])(
    'preserves existing %s config without creating a second one',
    (ext) => {
      const dir = tempDir();
      const name = `pentry.config.${ext}`;
      writeFileSync(join(dir, name), 'original');
      const result = scaffoldInit(dir);
      expect(result.skipped).toEqual([name]);
      expect(result.created).toEqual(['pentry.security.test.mjs']);
      expect(readFileSync(join(dir, name), 'utf8')).toBe('original');
      expect(existsSync(join(dir, 'pentry.config.json'))).toBe(false);
    },
  );

  it.each([
    ['jest', '@jest/globals'],
    ['vitest', 'vitest'],
    ['node', 'node:test'],
  ])('loads config beside the %s test at runtime', async (runner, source) => {
    const dir = tempDir();
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ devDependencies: { [runner]: '*' } }),
    );
    const target = 'http://localhost:9753';
    scaffoldInit(dir, target);
    const code = readFileSync(join(dir, 'pentry.security.test.mjs'), 'utf8');
    expect(code).toContain(`from '${source}'`);
    expect(code).toContain('import.meta.url');
    expect(code).toContain('loadConfigFile(config)');
    expect(code).not.toMatch(/localhost|failOn/);
    expect(await loadConfigFile(join(dir, 'pentry.config.json'))).toMatchObject({
      target,
      failOn: 'high',
    });
  });

  it('creates a config and a test, then skips on re-run', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ devDependencies: { vitest: '^1' } }));

    const first = scaffoldInit(dir);
    expect(first.runner).toBe('vitest');
    expect(first.created).toContain('pentry.config.json');
    expect(first.created).toContain('pentry.security.test.mjs');
    expect(existsSync(join(dir, 'pentry.config.json'))).toBe(true);

    const second = scaffoldInit(dir);
    expect(second.created).toHaveLength(0);
    expect(second.skipped.length).toBeGreaterThan(0);
  });

  it('falls back to node:test with no test runner', () => {
    const dir = tempDir();
    const result = scaffoldInit(dir);
    expect(result.runner).toBe('node');
    const test = readFileSync(join(dir, 'pentry.security.test.mjs'), 'utf8');
    expect(test).toContain("from 'node:test'");
  });
});

describe('baseline file round-trip', () => {
  it('writes and reloads fingerprints', () => {
    const dir = tempDir();
    const path = join(dir, 'pentry-baseline.json');
    const config = resolveConfig({ target: 'http://localhost:3000' });
    const findings = ['b', 'a', 'a'].map((fingerprint) => ({ fingerprint }) as Finding);
    const report = new ScanReport(findings, config, [
      {
        id: 'fixture',
        title: 'Fixture',
        severity: 'low',
        passive: true,
        description: 'test',
        run: async () => [],
      },
    ]);
    writeBaseline(path, createBaseline(report, '2026-01-01T00:00:00Z'));
    const loaded = loadBaseline(path);
    expect([...loaded].sort()).toEqual(['a', 'b']);
  });

  it('returns an empty set when the baseline file is missing', () => {
    expect(loadBaseline(join(tempDir(), 'nope.json')).size).toBe(0);
  });
});
