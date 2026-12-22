import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { DiscoverOptions, RouteSpec } from '../types.js';

const PAGE = /^page\.(?:[jt]sx?|mdx)$/;
const ROUTE = /^route\.[jt]sx?$/;
const PAGES_FILE = /\.(?:[jt]sx?|mdx)$/;
const HANDLER =
  /export\s+(?:async\s+)?(?:function\s+|const\s+|let\s+)(GET|POST|PUT|PATCH|DELETE)\b|export\s*\{([^}]*)\}/g;
const CONFIG_FILES = ['next.config.js', 'next.config.mjs', 'next.config.ts', 'next.config.cjs'];

export const isNextProject = (dir: string): boolean =>
  CONFIG_FILES.some((name) => existsSync(join(dir, name)));

// Reads the app/ and pages/ routers from disk. Nothing is imported or run.
export function discoverNextRoutes(dir = '.', options: DiscoverOptions = {}): RouteSpec[] {
  const root = resolve(dir);
  const out: RouteSpec[] = [];
  for (const base of [root, join(root, 'src')]) {
    walkApp(join(base, 'app'), [], out, options);
    walkPages(join(base, 'pages'), [], out, options);
  }
  const seen = new Set<string>();
  return out.filter((r) => {
    const key = `${r.method} ${r.path}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function entries(dir: string): string[] {
  try {
    return statSync(dir).isDirectory() ? readdirSync(dir) : [];
  } catch {
    return [];
  }
}

function segmentPath(segment: string, options: DiscoverOptions): string | null | undefined {
  if (segment.startsWith('(') && segment.endsWith(')')) return null;
  if (segment.startsWith('@') || segment.startsWith('_')) return undefined;
  const optionalCatchAll = /^\[\[\.\.\.(.+)\]\]$/.exec(segment);
  if (optionalCatchAll) return null;
  const catchAll = /^\[\.\.\.(.+)\]$/.exec(segment);
  if (catchAll) return options.pathParams?.[catchAll[1]!] ?? 'a';
  const dynamic = /^\[(.+)\]$/.exec(segment);
  if (dynamic) return options.pathParams?.[dynamic[1]!] ?? '1';
  return segment;
}

const toPath = (parts: string[]): string => `/${parts.join('/')}`;

function walkApp(dir: string, parts: string[], out: RouteSpec[], options: DiscoverOptions): void {
  for (const name of entries(dir)) {
    const full = join(dir, name);
    if (PAGE.test(name)) out.push({ path: toPath(parts), method: 'GET', file: full });
    else if (ROUTE.test(name)) {
      for (const method of handlerMethods(full)) {
        out.push({ path: toPath(parts), method, file: full });
      }
    } else if (statSync(full).isDirectory()) {
      const segment = segmentPath(name, options);
      if (segment === undefined) continue;
      walkApp(full, segment === null ? parts : [...parts, segment], out, options);
    }
  }
}

function walkPages(dir: string, parts: string[], out: RouteSpec[], options: DiscoverOptions): void {
  for (const name of entries(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      const segment = segmentPath(name, options);
      if (segment === undefined) continue;
      walkPages(full, segment === null ? parts : [...parts, segment], out, options);
      continue;
    }
    if (!PAGES_FILE.test(name)) continue;
    const stem = name.replace(PAGES_FILE, '');
    if (/^_(?:app|document|error|middleware)$/.test(stem) || stem === '404' || stem === '500') {
      continue;
    }
    const segment = stem === 'index' ? null : segmentPath(stem, options);
    if (segment === undefined) continue;
    out.push({
      path: toPath(segment === null ? parts : [...parts, segment]),
      method: 'GET',
      file: full,
    });
  }
}

function handlerMethods(file: string): string[] {
  let source: string;
  try {
    source = readFileSync(file, 'utf8');
  } catch {
    return [];
  }
  const methods = new Set<string>();
  for (const match of source.matchAll(HANDLER)) {
    if (match[1]) methods.add(match[1]);
    for (const name of match[2]?.split(',') ?? []) {
      const exported = name
        .split(/\s+as\s+/)
        .pop()!
        .trim();
      if (/^(?:GET|POST|PUT|PATCH|DELETE)$/.test(exported)) methods.add(exported);
    }
  }
  return [...methods];
}
