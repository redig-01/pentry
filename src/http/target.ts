import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { EPHEMERAL_APP_TARGET } from '../config.js';
import type { AppTarget, FastifyLikeApp, FetchHandler, NodeRequestListener } from '../types.js';
import { FETCH_FORBIDDEN_METHODS } from './raw.js';

export interface StartedAppTarget {
  url: string;
  logicalTarget: string;
  close(): Promise<void>;
}

function isServer(app: AppTarget): app is Server {
  return (
    typeof app === 'object' &&
    app !== null &&
    typeof (app as Server).listen === 'function' &&
    typeof (app as Server).address === 'function' &&
    typeof (app as Server).close === 'function'
  );
}

function isFastifyApp(app: AppTarget): app is FastifyLikeApp {
  return (
    typeof app === 'object' &&
    app !== null &&
    typeof (app as FastifyLikeApp).ready === 'function' &&
    isServer((app as FastifyLikeApp).server)
  );
}

function isKoaApp(app: AppTarget): app is { callback: () => NodeRequestListener } {
  return (
    typeof app === 'object' &&
    app !== null &&
    typeof (app as { callback?: unknown }).callback === 'function'
  );
}

function isFetchApp(app: AppTarget): app is { fetch: FetchHandler } {
  return (
    typeof app === 'object' &&
    app !== null &&
    typeof (app as { fetch?: unknown }).fetch === 'function'
  );
}

function formatServerUrl(server: Server): string {
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Pentry: could not determine the listening port of `app`.');
  }
  const { address, port, family } = addr as AddressInfo;
  const host =
    address === '::' || address === '0.0.0.0'
      ? '127.0.0.1'
      : family === 'IPv6' || address.includes(':')
        ? `[${address}]`
        : address;
  return `http://${host}:${port}`;
}

function listenEphemeral(server: Server): Promise<StartedAppTarget> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error) => {
      reject(error);
    };
    server.once('error', onError);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', onError);
      let url: string;
      try {
        url = formatServerUrl(server);
      } catch (error) {
        server.closeAllConnections?.();
        server.close(() => reject(error));
        return;
      }
      resolve({
        url,
        logicalTarget: EPHEMERAL_APP_TARGET,
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections?.();
            server.close(() => done());
          }),
      });
    });
  });
}

function readRequestBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function toFetchListener(fetchHandler: FetchHandler): NodeRequestListener {
  return (req, res) => {
    void handleFetchRequest(fetchHandler, req, res);
  };
}

async function handleFetchRequest(
  fetchHandler: FetchHandler,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const method = (req.method ?? 'GET').toUpperCase();
  if (FETCH_FORBIDDEN_METHODS.has(method)) {
    res.writeHead(405, { 'content-type': 'text/plain' });
    res.end('Method Not Allowed');
    return;
  }

  try {
    const host = req.headers.host ?? '127.0.0.1';
    const url = new URL(req.url ?? '/', `http://${host}`);
    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
      if (value === undefined) continue;
      if (Array.isArray(value)) {
        for (const item of value) headers.append(key, item);
      } else {
        headers.set(key, value);
      }
    }

    const hasBody = method !== 'GET' && method !== 'HEAD';
    const body = hasBody ? await readRequestBody(req) : undefined;
    const request = new Request(url, {
      method,
      headers,
      body: body && body.length > 0 ? new Uint8Array(body) : undefined,
    });

    const response = await fetchHandler(request);
    res.statusCode = response.status;
    res.statusMessage = response.statusText || res.statusMessage;

    const getSetCookie = (response.headers as Headers & { getSetCookie?: () => string[] })
      .getSetCookie;
    const setCookies =
      typeof getSetCookie === 'function' ? getSetCookie.call(response.headers) : [];
    response.headers.forEach((value, key) => {
      if (key.toLowerCase() === 'set-cookie') return;
      res.setHeader(key, value);
    });
    if (setCookies.length > 0) {
      res.setHeader('set-cookie', setCookies);
    }

    const payload = Buffer.from(await response.arrayBuffer());
    res.end(payload);
  } catch (error) {
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'text/plain' });
    }
    res.end(error instanceof Error ? error.message : 'Internal Server Error');
  }
}

export function resolveAppLogicalTarget(app: AppTarget): string {
  if (isServer(app) && app.listening && app.address() && typeof app.address() !== 'string') {
    return formatServerUrl(app);
  }
  if (
    isFastifyApp(app) &&
    app.server.listening &&
    app.server.address() &&
    typeof app.server.address() !== 'string'
  ) {
    return formatServerUrl(app.server);
  }
  return EPHEMERAL_APP_TARGET;
}

export async function startAppTarget(app: AppTarget): Promise<StartedAppTarget> {
  if (isFastifyApp(app)) {
    await app.ready();
    return startAppTarget(app.server);
  }
  if (isServer(app)) {
    if (app.listening && app.address() && typeof app.address() !== 'string') {
      const url = formatServerUrl(app);
      return { url, logicalTarget: url, close: async () => {} };
    }
    return listenEphemeral(app);
  }
  if (typeof app === 'function') {
    return listenEphemeral(createServer(app));
  }
  if (isKoaApp(app)) {
    return listenEphemeral(createServer(app.callback()));
  }
  if (isFetchApp(app)) {
    return listenEphemeral(createServer(toFetchListener(app.fetch.bind(app))));
  }
  throw new Error(
    'Pentry: unrecognized `app`. Pass a Node request listener, Express/Koa/Fastify app, ' +
      'http.Server, or an object with a `fetch(request)` handler (e.g. Hono).',
  );
}
