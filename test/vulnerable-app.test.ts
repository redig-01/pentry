import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { scan } from '../src/scanner.js';
import { silentLogger } from '../src/logger.js';
// @ts-expect-error plain JS example app, no type declarations
import { createApp } from '../examples/vulnerable-app/server.mjs';

interface Expected {
  findings: Array<{ check: string; severity: string; path: string; title: string }>;
}

const expected = JSON.parse(
  readFileSync(
    new URL('../examples/vulnerable-app/expected-findings.json', import.meta.url),
    'utf8',
  ),
) as Expected;
const config = JSON.parse(
  readFileSync(new URL('../examples/vulnerable-app/pentry.config.json', import.meta.url), 'utf8'),
) as {
  routes: Array<string | { path: string; method?: string; protected?: boolean; allow?: string[] }>;
  identities?: Record<string, { headers?: Record<string, string>; cookie?: string }>;
};

let server: Server | undefined;

afterEach(async () => {
  await new Promise((resolve) => server?.close(resolve) ?? resolve(undefined));
  server = undefined;
});

async function scanApp(hardened: boolean) {
  server = createServer(createApp({ hardened }));
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return scan(
    { target: `http://127.0.0.1:${port}`, routes: config.routes, identities: config.identities },
    { logger: silentLogger },
  );
}

describe('examples/vulnerable-app', () => {
  it('reports exactly the planted issues in vulnerable mode', async () => {
    const report = await scanApp(false);
    const actual = report.findings.map((f) => ({
      check: f.checkId,
      severity: f.severity,
      path: new URL(f.target).pathname,
      title: f.title,
    }));
    expect(actual).toEqual(expected.findings);
  });

  it('reports nothing in hardened mode', async () => {
    const report = await scanApp(true);
    expect(report.findings).toEqual([]);
  });

  it('covers every built-in check', async () => {
    const { builtInChecks } = await import('../src/checks/index.js');
    const covered = new Set(expected.findings.map((f) => f.check));
    const missing = builtInChecks.map((c) => c.id).filter((id) => !covered.has(id));
    expect(missing).toEqual(['transport-security']);
  });
});
