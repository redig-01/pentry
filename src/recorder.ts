import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const DEFAULT_TRAFFIC_DIR = 'pentry-traffic';

export interface RecordedRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  status?: number;
}

// Recordings hold live session cookies, so the folder ignores itself in git.
export function writeRecording(
  requests: RecordedRequest[],
  dir = DEFAULT_TRAFFIC_DIR,
): string | undefined {
  if (!requests.length) return undefined;
  mkdirSync(dir, { recursive: true });
  const ignore = join(dir, '.gitignore');
  if (!existsSync(ignore)) writeFileSync(ignore, '*\n', 'utf8');
  const file = join(dir, `${Date.now()}-${randomUUID().slice(0, 8)}.har`);
  writeFileSync(file, JSON.stringify(toHar(requests)), 'utf8');
  return file;
}

function toHar(requests: RecordedRequest[]) {
  return {
    log: {
      version: '1.2',
      creator: { name: 'Pentry', version: '1' },
      entries: requests.map((r) => ({
        request: {
          method: r.method,
          url: r.url,
          headers: Object.entries(r.headers).map(([name, value]) => ({ name, value })),
          ...(r.body
            ? { postData: { mimeType: r.headers['content-type'] ?? '', text: r.body } }
            : {}),
        },
        response: { status: r.status ?? 0 },
      })),
    },
  };
}

interface PlaywrightRequest {
  method(): string;
  url(): string;
  postData(): string | null;
  allHeaders(): Promise<Record<string, string>>;
  response(): Promise<{ status(): number } | null>;
}

export interface PlaywrightContext {
  on(event: 'requestfinished', listener: (request: PlaywrightRequest) => void): unknown;
  off(event: 'requestfinished', listener: (request: PlaywrightRequest) => void): unknown;
}

/** Records a Playwright browser context. Call the returned function to write the file. */
export function recordTraffic(
  context: PlaywrightContext,
  dir?: string,
): () => Promise<string | undefined> {
  const pending: Array<Promise<RecordedRequest | undefined>> = [];
  const listener = (request: PlaywrightRequest) => {
    pending.push(
      (async () => ({
        method: request.method(),
        url: request.url(),
        headers: await request.allHeaders(),
        body: request.postData() ?? undefined,
        status: (await request.response())?.status(),
      }))().catch(() => undefined),
    );
  };
  context.on('requestfinished', listener);
  return async () => {
    context.off('requestfinished', listener);
    const requests = (await Promise.all(pending)).filter((r) => r !== undefined);
    return writeRecording(requests, dir);
  };
}

/** The Node half of the Cypress recorder. Pass it to `on('task', …)`. */
export function cypressTasks(dir?: string) {
  return {
    'pentry:save': (requests: RecordedRequest[]): string | null =>
      writeRecording(requests, dir) ?? null,
  };
}
