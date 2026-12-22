import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';

export const FETCH_FORBIDDEN_METHODS = new Set(['CONNECT', 'TRACE', 'TRACK']);

export interface RawResponse {
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
}

export function rawRequest(
  url: string,
  method: string,
  headers: Record<string, string>,
  body: string | undefined,
  timeoutMs: number,
  maxBody: number,
): Promise<RawResponse> {
  const target = new URL(url);
  const send = target.protocol === 'https:' ? httpsRequest : httpRequest;

  return new Promise((resolve, reject) => {
    let keepPartial: (() => void) | undefined;
    const req = send(target, { method, headers }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      const finish = () => {
        clearTimeout(timer);
        const out: Record<string, string> = {};
        for (const [key, value] of Object.entries(res.headers)) {
          if (key === 'set-cookie' || value === undefined) continue;
          out[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : value;
        }
        resolve({
          status: res.statusCode ?? 0,
          headers: out,
          setCookies: res.headers['set-cookie'] ?? [],
          body: Buffer.concat(chunks).toString('utf8').slice(0, maxBody),
        });
      };
      res.on('data', (chunk: Buffer) => {
        if (size < maxBody) chunks.push(chunk);
        size += chunk.length;
      });
      keepPartial = finish;
      res.on('end', finish);
      res.on('error', finish);
    });
    const timer = setTimeout(() => {
      keepPartial?.();
      req.destroy(new Error(`${method} ${url} timed out`));
    }, timeoutMs);
    req.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    if (body !== undefined) req.write(body);
    req.end();
  });
}
