import type { RecordedRequest } from './recorder.js';

interface CypressRequest {
  method: string;
  url: string;
  headers: Record<string, string | string[]>;
  body: unknown;
  on(event: 'response', listener: (res: { statusCode: number }) => void): void;
}

interface CypressGlobals {
  cy: {
    intercept(
      match: { url: string; middleware: boolean },
      handler: (req: CypressRequest) => void,
    ): unknown;
    task(name: string, arg: unknown, options?: { log: boolean }): unknown;
  };
  beforeEach(fn: () => void): void;
  afterEach(fn: () => void): void;
}

const asText = (body: unknown): string | undefined => {
  if (body === undefined || body === null || body === '') return undefined;
  return typeof body === 'string' ? body : JSON.stringify(body);
};

/** Records every request your Cypress tests make. Call it once in the support file. */
export function recordTraffic(): void {
  const { cy, beforeEach, afterEach } = globalThis as unknown as CypressGlobals;
  let requests: RecordedRequest[] = [];

  beforeEach(() => {
    requests = [];
    cy.intercept({ url: '**', middleware: true }, (req) => {
      const headers: Record<string, string> = {};
      for (const [name, value] of Object.entries(req.headers)) {
        headers[name.toLowerCase()] = [value].flat().join(', ');
      }
      const entry: RecordedRequest = {
        method: req.method,
        url: req.url,
        headers,
        body: asText(req.body),
      };
      requests.push(entry);
      req.on('response', (res) => {
        entry.status = res.statusCode;
      });
    });
  });

  afterEach(() => {
    cy.task('pentry:save', requests, { log: false });
  });
}
