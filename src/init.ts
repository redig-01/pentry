import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, resolve as resolvePath } from 'node:path';
import { findConfigFile } from './config-file.js';

export interface InitResult {
  created: string[];
  skipped: string[];
  runner: 'vitest' | 'jest' | 'node';
}

const CONFIG_FILENAME = 'pentry.config.json';
const TEST_FILENAME = 'pentry.security.test.mjs';

export function scaffoldInit(
  cwd: string = process.cwd(),
  target = 'http://localhost:3000',
): InitResult {
  const runner = detectRunner(cwd);
  const created: string[] = [];
  const skipped: string[] = [];

  const existing = findConfigFile(cwd);
  if (existing) {
    skipped.push(basename(existing));
  } else {
    writeFileSync(
      resolvePath(cwd, CONFIG_FILENAME),
      `${JSON.stringify(configTemplate(target), null, 2)}\n`,
      'utf8',
    );
    created.push(CONFIG_FILENAME);
  }

  const testPath = resolvePath(cwd, TEST_FILENAME);
  if (existsSync(testPath)) {
    skipped.push(TEST_FILENAME);
  } else {
    writeFileSync(testPath, testTemplate(runner), 'utf8');
    created.push(TEST_FILENAME);
  }

  return { created, skipped, runner };
}

function detectRunner(cwd: string): InitResult['runner'] {
  try {
    const pkg = JSON.parse(readFileSync(resolvePath(cwd, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const deps = { ...pkg.dependencies, ...pkg.devDependencies };
    if (deps.vitest) return 'vitest';
    if (deps.jest) return 'jest';
  } catch {
    // No readable package.json.
  }
  return 'node';
}

function configTemplate(target: string) {
  return {
    target,
    routes: ['/'],
    failOn: 'high',
  };
}

function testTemplate(runner: InitResult['runner']): string {
  const source = { node: 'node:test', vitest: 'vitest', jest: '@jest/globals' }[runner];
  return `import { test } from '${source}';
import { fileURLToPath } from 'node:url';
import { findConfigFile, loadConfigFile, scan } from '@red_official/pentry';

test('app has no security regressions', async () => {
  const config = findConfigFile(fileURLToPath(new URL('.', import.meta.url)));
  if (!config) throw new Error('Missing Pentry configuration next to this test.');
  const report = await scan(await loadConfigFile(config));
  report.assert();
});
`;
}
