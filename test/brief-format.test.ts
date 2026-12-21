import { afterEach, describe, expect, it } from 'vitest';
import { scan } from '../src/scanner.js';
import { silentLogger } from '../src/logger.js';
import { startFixture, type Fixture } from './fixture-server.js';

let fixture: Fixture | undefined;

afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
});

const strip = (s: string) =>
  s.replace(new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, 'g'), '');

describe('brief format', () => {
  it('lists blocking findings one per line and counts the rest', async () => {
    fixture = await startFixture((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html', server: 'nginx/1.18.0' });
      res.end('<h1>hi</h1>');
    });
    const report = await scan(
      { target: fixture.url, checks: ['security-headers', 'info-disclosure'], failOn: 'medium' },
      { logger: silentLogger },
    );
    const lines = strip(report.brief()).split('\n');
    expect(lines).toContain('MED   security-headers  Missing Content-Security-Policy header /');
    expect(lines.some((l) => /^\s+\+ \d+ below threshold$/.test(l))).toBe(true);
    expect(lines.some((l) => l.includes('Server header leaks'))).toBe(false);
  });
});
