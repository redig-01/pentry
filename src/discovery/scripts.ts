import { isStaticAssetPath } from '../checks/shared.js';
import type { RouteSpec } from '../types.js';

const LITERAL = /(["'`])((?:\$\{[^{}`]{1,60}\})?\/[^"'`\s<>\\]{1,200})\1/g;
const CALL =
  /(?:\.\s*(get|post|put|patch|delete|head|request|ajax|getJSON)|\bfetch|\baxios|\$fetch)\s*(?:<[^<>]{0,60}>)?\(\s*$/;
const API_PREFIX = /^\/(?:api|rest|graphql|rpc|trpc|v\d+)(?:\/|$)/i;
const WRITE_OPTION = /^\s*,\s*\{[^{}]{0,200}\bmethod\s*:\s*["'`](?!get\b)/i;
// Some apps change things on GET, so paths named after an action are left alone.
const ACTION =
  /log-?out|sign-?out|delete|remove|destroy|reset|revoke|disable|unsubscribe|change-?password|apply|checkout|cancel/i;

export function scriptEndpoints(source: string): RouteSpec[] {
  const found = new Map<string, Set<string>>();
  for (const match of source.matchAll(LITERAL)) {
    const start = match.index;
    const after = source.slice(start + match[0].length, start + match[0].length + 260);
    const call = CALL.exec(source.slice(Math.max(0, start - 90), start));
    if (call?.[1] && !/^(?:get|getJSON|request|ajax)$/.test(call[1])) continue;
    if (WRITE_OPTION.test(after)) continue;

    let raw = match[2]!.replace(/^\$\{[^{}]*\}/, '');
    if (!raw.startsWith('/') || raw.startsWith('//')) continue;
    if (raw.endsWith('/') && /^\s*(?:\+|\.concat\()/.test(after)) raw += '1';
    if (!call && !API_PREFIX.test(raw)) continue;

    const [pathPart = '', query = ''] = raw.split('#')[0]!.split('?');
    const path = pathPart.replace(/\$\{[^{}]*\}/g, '1').replace(/(^|\/):[A-Za-z_]\w*/g, '$11');
    if (!/^\/[\w\-./~%@]*$/.test(path) || isStaticAssetPath(path) || ACTION.test(path)) continue;

    const params = found.get(path) ?? new Set<string>();
    for (const pair of query.split('&')) {
      const name = pair.split('=')[0]!;
      if (/^[\w\-.[\]]+$/.test(name)) params.add(name);
    }
    found.set(path, params);
  }
  return [...found].map(([path, params]) => ({ path, method: 'GET', params: [...params] }));
}
