import { bodyOf } from './http/client.js';
import type { Evidence } from './types.js';

const WINDOW = 70;
const SKIP_HEADERS = new Set(['user-agent', 'content-length', 'connection']);

const quote = (value: string): string => `'${value.replace(/'/g, `'\\''`)}'`;
const oneLine = (text: string): string => text.replace(/\s+/g, ' ').trim();

export function toCurl(evidence: Evidence): string {
  const { method, url, headers, body } = evidence.request;
  const parts = ['curl', '-i'];
  if (/[[\]{}]/.test(url)) parts.push('-g');
  if (method === 'HEAD') parts.push('-I');
  else if (method !== 'GET' || body !== undefined) parts.push('-X', method);
  parts.push(quote(url));
  for (const [name, value] of Object.entries(headers)) {
    if (SKIP_HEADERS.has(name)) continue;
    parts.push('-H', quote(`${name}: ${value === '[redacted]' ? '<redacted>' : value}`));
  }
  if (body !== undefined && body !== '') parts.push('--data-raw', quote(body));
  return parts.join(' ');
}

export function excerptFor(evidence: Evidence, proof: string): string {
  const body = bodyOf(evidence) ?? evidence.response.bodySnippet ?? '';
  const at = proof ? body.indexOf(proof) : -1;
  if (at !== -1) {
    const start = Math.max(0, at - WINDOW);
    const end = Math.min(body.length, at + proof.length + WINDOW);
    return `${start > 0 ? '…' : ''}${oneLine(body.slice(start, end))}${end < body.length ? '…' : ''}`;
  }
  const header = proof.toLowerCase();
  const value = evidence.response.headers[header];
  if (value !== undefined) return `${header}: ${value}`;
  return proof;
}

export function withProof(evidence: Evidence, proof: string | undefined): Evidence {
  if (proof === undefined || evidence.response.excerpt !== undefined) return evidence;
  const excerpt = excerptFor(evidence, proof);
  return { ...evidence, response: { ...evidence.response, excerpt } };
}
