import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const windows = process.platform === 'win32';
const bash = windows
  ? join(process.env.ProgramFiles ?? 'C:/Program Files', 'Git/bin/bash.exe')
  : 'bash';
const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// Shell functions replace both external commands. No registry or GitHub access.
const runner = `
npx() {
  if [ -n "\${GH_TOKEN:-}" ]; then return 99; fi
  printf '%s\\n' "$@" >"$RUNNER_TEMP/args"
  if [ "$OUTPUT_MODE" = normal ]; then printf '## Pentry security report\\n\\n%s\\n' "$RESULT" >"$REPORT"; fi
  if [ "$OUTPUT_MODE" = huge ]; then node -e 'console.log("## Pentry security report\\\\n\\\\n1 blocker\\\\n<details>"+"x".repeat(65000))' >"$REPORT"; fi
  return "$EXIT_CODE"
}
gh() {
  if [ "$2" != "-X" ]; then
    printf '%s\\n' "$EXISTING"
    return 0
  fi
  echo "$3 $4" >"$RUNNER_TEMP/call"
  cat "$REPORT.comment" >"$RUNNER_TEMP/body"
  return "$POST_CODE"
}
source scripts/action.sh
`;

function invoke(env: Record<string, string> = {}, fork = false) {
  const dir = mkdtempSync(join(tmpdir(), 'pentry-action-'));
  dirs.push(dir);
  const event = join(dir, 'event.json');
  writeFileSync(event, JSON.stringify({ pull_request: { number: 15, head: { repo: { fork } } } }));
  const read = (file: string) =>
    existsSync(join(dir, file)) ? readFileSync(join(dir, file), 'utf8') : '';
  const child = spawnSync(bash, ['--noprofile', '--norc', '-c', runner], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      GITHUB_EVENT_PATH: event,
      GITHUB_REPOSITORY: 'org/project',
      GITHUB_RUN_ID: '5',
      GITHUB_SERVER_URL: 'https://github.com',
      GH_TOKEN: 'placeholder',
      RUNNER_TEMP: dir.replaceAll('\\', '/'),
      GITHUB_STEP_SUMMARY: join(dir, 'summary').replaceAll('\\', '/'),
      TARGET: 'http://localhost:3000/private',
      FORMAT: 'console',
      ROUTES: '',
      CONFIG: '',
      BASELINE: '',
      OUTPUT: '',
      PENTRY_VERSION: '1.2.0',
      FAIL_ON: '',
      SUMMARY: 'true',
      COMMENT: 'true',
      EXISTING: '',
      EXIT_CODE: '0',
      POST_CODE: '0',
      OUTPUT_MODE: 'normal',
      RESULT: 'No new blockers',
      ...env,
    },
  });
  if (child.error) throw child.error;
  expect(child.stderr).toBe('');
  return {
    code: child.status,
    log: child.stdout,
    body: read('body'),
    call: read('call'),
    summary: read('summary'),
    args: read('args'),
  };
}

describe.skipIf(windows && !existsSync(bash))('Action review delivery', () => {
  it('uses the project threshold, links to the run, and hides the target in the marker', () => {
    const result = invoke();
    expect(result.code).toBe(0);
    expect(result.args).not.toContain('--fail-on');
    expect(result.summary).toContain('No new blockers');
    expect(result.call.trim()).toBe('POST repos/org/project/issues/15/comments');
    expect(result.body).toContain('actions/runs/5');
    expect(result.body).not.toContain('private');
  });
  it('updates the existing review and preserves the policy failure', () => {
    const result = invoke({
      EXISTING: '123',
      EXIT_CODE: '1',
      FAIL_ON: 'high',
      RESULT: '1 blocker',
      SUMMARY: 'false',
    });
    expect(result.code).toBe(1);
    expect(result.call.trim()).toBe('PATCH repos/org/project/issues/comments/123');
    expect(result.body).toContain('1 blocker');
    expect(result.summary).toBe('');
    expect(result.args).toContain('--fail-on\nhigh');
  });
  it('replaces a stale green comment on a startup error', () => {
    const result = invoke({ EXISTING: '123', EXIT_CODE: '2', OUTPUT_MODE: 'missing' });
    expect(result.code).toBe(2);
    expect(result.body).toContain('Incomplete run');
    expect(result.summary).toContain('Incomplete run');
  });
  it('discards a passing summary if the CLI failed while writing output', () => {
    const result = invoke({ EXIT_CODE: '2' });
    expect(result.code).toBe(2);
    expect(result.body).toContain('Incomplete run');
    expect(result.summary).not.toContain('No new blockers');
  });
  it('preserves the completion count on an incomplete report', () => {
    const result = invoke({
      EXIT_CODE: '2',
      RESULT: '**Incomplete run** · 3 of 4 checks completed',
    });
    expect(result.code).toBe(2);
    expect(result.body).toContain('3 of 4 checks completed');
    expect(result.summary).toContain('3 of 4 checks completed');
  });
  it('leaves fork PRs alone while preserving the job summary', () => {
    const result = invoke({}, true);
    expect(result.call).toBe('');
    expect(result.summary).toContain('No new blockers');
  });
  it('keeps a short verdict in a large comment and the full job summary', () => {
    const result = invoke({ OUTPUT_MODE: 'huge', EXIT_CODE: '1' });
    expect(result.body).toContain('1 blocker');
    expect(result.body).not.toContain('<details>');
    expect(result.body.length).toBeLessThan(60000);
    expect(result.summary.length).toBeGreaterThan(60000);
  });
  it('preserves the result on a comment API failure', () => {
    const result = invoke({ POST_CODE: '1' });
    expect(result.code).toBe(0);
    expect(result.log).toContain('::warning::');
  });
  it('forwards allow-external, only, exclude, and passive inputs', () => {
    const result = invoke({
      ALLOW_EXTERNAL: 'true',
      ONLY: 'security-headers,cors',
      EXCLUDE: 'info-disclosure',
      PASSIVE: 'true',
    });
    expect(result.code).toBe(0);
    expect(result.args).toContain('--allow-external');
    expect(result.args).toContain('--only\nsecurity-headers,cors');
    expect(result.args).toContain('--exclude\ninfo-disclosure');
    expect(result.args).toContain('--passive');
  });
  it('forwards har and proof, and changed on pull requests only', () => {
    const inputs = { CHANGED: 'origin/main', HAR: 'pentry-traffic', PROOF: 'true' };
    const pr = invoke({ ...inputs, GITHUB_EVENT_NAME: 'pull_request' });
    expect(pr.args).toContain('--changed\norigin/main\n--har\npentry-traffic\n--proof');
    const push = invoke({ ...inputs, GITHUB_EVENT_NAME: 'push' });
    expect(push.args).not.toContain('--changed');
    expect(push.args).toContain('--proof');
  });
});
