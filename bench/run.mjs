// Scans examples/vulnerable-app against dist/ (run `npm run build` first).
// Usage: node bench/run.mjs [--runs 10] [--latency 25] [--json out.json]

import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { cpus, platform, release } from 'node:os';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { loadConfigFile, scan, silentLogger } from '../dist/index.js';
import { createApp } from '../examples/vulnerable-app/server.mjs';

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = args.indexOf(name);
  return i === -1 ? fallback : args[i + 1];
};
const RUNS = Number(flag('--runs', 10));
const LATENCY = Number(flag('--latency', 25));
const JSON_OUT = flag('--json', undefined);

const readJson = (rel) => JSON.parse(readFileSync(new URL(rel, import.meta.url), 'utf8'));
const expected = readJson('../examples/vulnerable-app/expected-findings.json').findings;
const demoConfig = await loadConfigFile(
  fileURLToPath(new URL('../examples/vulnerable-app/pentry.config.json', import.meta.url)),
);
const pkg = readJson('../package.json');

async function startApp(hardened, latency) {
  const handler = createApp({ hardened });
  const stats = { requests: 0, inFlight: 0, peak: 0 };
  const server = createServer((req, res) => {
    stats.requests++;
    stats.inFlight++;
    stats.peak = Math.max(stats.peak, stats.inFlight);
    res.on('close', () => stats.inFlight--);
    if (latency > 0) setTimeout(() => handler(req, res), latency);
    else handler(req, res);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, stats, close: () => new Promise((resolve) => server.close(resolve)) };
}

const key = (f) => `${f.check}|${f.path}|${f.title}`;

function score(findings) {
  const actual = findings.map((f) => ({
    check: f.checkId,
    path: new URL(f.target).pathname,
    title: f.title,
  }));
  const want = new Set(expected.map(key));
  const got = new Set(actual.map(key));
  const tp = [...got].filter((k) => want.has(k));
  const fp = [...got].filter((k) => !want.has(k));
  const fn = [...want].filter((k) => !got.has(k));
  return { tp: tp.length, fp, fn };
}

async function runMode(hardened, concurrency, latency = 0) {
  const times = [];
  let requests = 0;
  let peak = 0;
  let last;
  for (let i = 0; i < RUNS; i++) {
    const app = await startApp(hardened, latency);
    const t0 = performance.now();
    last = await scan({ ...demoConfig, target: app.url, concurrency }, { logger: silentLogger });
    times.push(performance.now() - t0);
    requests = app.stats.requests;
    peak = Math.max(peak, app.stats.peak);
    await app.close();
  }
  times.sort((a, b) => a - b);
  return {
    findings: last.findings,
    medianMs: times[Math.floor(times.length / 2)],
    minMs: times[0],
    maxMs: times[times.length - 1],
    requests,
    peakInFlight: peak,
  };
}

function packageSize() {
  try {
    const out = execSync('npm pack --dry-run --json', { stdio: ['ignore', 'pipe', 'ignore'] });
    const [info] = JSON.parse(out.toString());
    return { tarballBytes: info.size, unpackedBytes: info.unpackedSize, files: info.entryCount };
  } catch {
    return undefined;
  }
}

const vuln = await runMode(false, 6);
const vulnSerial = await runMode(false, 1);
const hard = await runMode(true, 6);
const slow = LATENCY > 0 ? await runMode(false, 6, LATENCY) : undefined;
const slowSerial = LATENCY > 0 ? await runMode(false, 1, LATENCY) : undefined;

const vulnScore = score(vuln.findings);
const results = {
  pentry: pkg.version,
  node: process.version,
  os: `${platform()} ${release()}`,
  cpu: cpus()[0]?.model?.trim(),
  runs: RUNS,
  routes: demoConfig.routes.length,
  checks: new Set(expected.map((f) => f.check)).size,
  planted: expected.length,
  vulnerable: {
    detected: vulnScore.tp,
    missed: vulnScore.fn,
    falsePositives: vulnScore.fp,
    medianMs: vuln.medianMs,
    minMs: vuln.minMs,
    maxMs: vuln.maxMs,
    requests: vuln.requests,
  },
  vulnerableSerial: { medianMs: vulnSerial.medianMs },
  withLatency: slow && {
    latencyMs: LATENCY,
    medianMs: slow.medianMs,
    serialMedianMs: slowSerial.medianMs,
    peakInFlight: slow.peakInFlight,
  },
  hardened: {
    falsePositives: hard.findings.map((f) => `${f.checkId}|${f.title}`),
    medianMs: hard.medianMs,
    requests: hard.requests,
  },
  runtimeDependencies: Object.keys(pkg.dependencies ?? {}).length,
  package: packageSize(),
};

const ms = (n) => `${n.toFixed(0)} ms`;
const kb = (n) => `${(n / 1024).toFixed(1)} kB`;
const lines = [
  `Pentry ${results.pentry} · Node ${results.node} · ${results.os} · ${results.cpu}`,
  `${RUNS} runs per configuration, ${results.routes} routes, median reported.`,
  '',
  '| Metric | Result |',
  '| --- | --- |',
  `| Planted issues detected | ${results.vulnerable.detected} / ${results.planted} |`,
  `| False positives (vulnerable mode) | ${results.vulnerable.falsePositives.length} |`,
  `| False positives (hardened mode) | ${results.hardened.falsePositives.length} |`,
  `| Requests per scan | ${results.vulnerable.requests} |`,
  `| Scan time, instant responses, concurrency 6 / 1 | ${ms(results.vulnerable.medianMs)} / ${ms(results.vulnerableSerial.medianMs)} |`,
];
if (results.withLatency) {
  const l = results.withLatency;
  lines.push(
    `| Scan time, ${l.latencyMs} ms per response, concurrency 6 / 1 | ${ms(l.medianMs)} / ${ms(l.serialMedianMs)} |`,
    `| Peak concurrent requests (concurrency 6) | ${l.peakInFlight} |`,
  );
}
lines.push(`| Runtime dependencies | ${results.runtimeDependencies} |`);
if (results.package) {
  lines.push(
    `| npm tarball / unpacked | ${kb(results.package.tarballBytes)} / ${kb(results.package.unpackedBytes)} |`,
  );
}
for (const miss of results.vulnerable.missed) lines.push(`\nMISSED: ${miss}`);
for (const fp of [...results.vulnerable.falsePositives, ...results.hardened.falsePositives]) {
  lines.push(`\nFALSE POSITIVE: ${fp}`);
}
console.log(lines.join('\n'));

if (JSON_OUT) writeFileSync(JSON_OUT, `${JSON.stringify(results, null, 2)}\n`);

const failed =
  results.vulnerable.missed.length > 0 ||
  results.vulnerable.falsePositives.length > 0 ||
  results.hardened.falsePositives.length > 0;
process.exit(failed ? 1 : 0);
