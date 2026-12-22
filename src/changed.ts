import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { join, posix, relative } from 'node:path';
import type { ResolvedRoute } from './types.js';

const CODE = /\.(?:[cm]?[jt]sx?)$/;
// Files that can't change how the running app answers.
const HARMLESS =
  /^(?:tests?|e2e|cypress|docs|\.github|\.vscode)\/|(?:^|\/)__(?:tests|mocks)__\/|\.(?:test|spec|stories)\.[cm]?[jt]sx?$|\.d\.ts$|\.(?:md|png|jpe?g|gif|svg|ico|webp|css|scss|less)$|(?:^|\/)(?:LICENSE|\.gitignore|\.editorconfig|\.prettierrc[^/]*|eslint\.config\.[cm]?[jt]s)$/i;
const APP_ENTRY =
  /\.listen\s*\(|\bexpress\s*\(\s*\)|\b[Ff]astify\s*\(|\bnew\s+(?:Hono|Koa|Elysia)\b/;
// Next.js runs these around other routes without anything importing them.
const WRAPS_ROUTES =
  /(?:^|\/)(?:middleware|proxy|instrumentation|layout|template|_app|_document)\.[cm]?[jt]sx?$/;
const APPLIES_TO_ALL = /\.\s*(?:use|register|addHook|decorate)\s*\(/;
const VERB = String.raw`\.\s*(?:get|post|put|patch|delete|all|route|head|options)\s*`;
const ANY_ROUTE_CALL = new RegExp(`${VERB}[(<]`);
const ALL_ROUTE_CALLS = new RegExp(`${VERB}[(<]`, 'g');
const READABLE_CALL = new RegExp(
  `${VERB}(?:<[^<>]*>)?\\(\\s*(?:"[^"\\n]*"|'[^'\\n]*'|\`[^\`$]*\`)`,
  'g',
);
const ROUTE_CALL = new RegExp(`${VERB}(?:<[^<>]*>)?\\(\\s*(["'\`])(/[^"'\`$\\n]*)\\1`, 'g');
const IMPORT = /(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)(["'])([^"'\n]+)\1/g;
const MAX_FILES = 5000;

export interface ChangedRoutes {
  routes: ResolvedRoute[];
  full: boolean;
  reason: string;
}

interface Mount {
  prefix: string;
  anchored: boolean;
}

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

const lines = (out: string): string[] => out.split('\0').filter(Boolean);

export function changedFiles(base: string, cwd: string): { root: string; files: string[] } {
  if (!base.trim() || base.startsWith('-')) throw new Error(`Invalid git ref "${base}".`);
  let root: string;
  try {
    root = git(cwd, ['rev-parse', '--show-toplevel']).trim();
  } catch (error) {
    throw new Error('--changed needs a git repository.', { cause: error });
  }
  try {
    const mergeBase = git(root, ['merge-base', base, 'HEAD']).trim();
    const files = [
      ...lines(git(root, ['diff', '--name-only', '--no-renames', '-z', mergeBase, '--'])),
      ...lines(git(root, ['ls-files', '--others', '--exclude-standard', '-z'])),
    ];
    return { root, files: [...new Set(files)] };
  } catch (error) {
    throw new Error(
      `Can't compare with "${base}". In CI, fetch the full history first (fetch-depth: 0).`,
      { cause: error },
    );
  }
}

interface Importer {
  file: string;
  name: string | undefined;
}

const stemOf = (file: string): string => file.replace(CODE, '').replace(/\/index$/, '');

// Reads every source file once and links each to the files that import it.
class Sources {
  private readonly text = new Map<string, string>();
  private readonly byLastPart = new Map<string, string[]>();
  private readonly packages = new Map<string, string>();
  readonly importers = new Map<string, Importer[]>();
  readonly complete: boolean;

  constructor(root: string) {
    const all = lines(git(root, ['ls-files', '-z', '--cached', '--others', '--exclude-standard']));
    const files = [...new Set(all)].filter((f) => CODE.test(f) && !HARMLESS.test(f));
    this.complete = files.length <= MAX_FILES;
    if (!this.complete) return;

    for (const file of files) {
      const path = join(root, file);
      if (!existsSync(path)) continue;
      this.text.set(file, readFileSync(path, 'utf8'));
      const last = posix.basename(stemOf(file));
      this.byLastPart.set(last, [...(this.byLastPart.get(last) ?? []), file]);
    }
    for (const file of all.filter((f) => f.endsWith('/package.json'))) {
      const name = existsSync(join(root, file))
        ? /"name"\s*:\s*"([^"]+)"/.exec(readFileSync(join(root, file), 'utf8'))?.[1]
        : undefined;
      if (name) this.packages.set(name, `${posix.dirname(file)}/`);
    }
    for (const [file, source] of this.text) {
      for (const match of source.matchAll(IMPORT)) {
        const name = importedName(source, match.index);
        if (name === null) continue;
        for (const target of this.resolve(file, match[2]!)) {
          this.importers.set(target, [...(this.importers.get(target) ?? []), { file, name }]);
        }
      }
    }
  }

  read(file: string): string | undefined {
    return this.text.get(file);
  }

  // An alias can point anywhere, so every file it could mean counts.
  private resolve(from: string, spec: string): string[] {
    const plain = spec.replace(/\.[cm]?[jt]sx?$/, '');
    if (spec.startsWith('.')) {
      const stem = posix.join(posix.dirname(from), plain).replace(/\/index$/, '');
      return this.withStem((s) => s === stem, posix.basename(stem));
    }
    for (const [name, dir] of this.packages) {
      if (spec === name || spec.startsWith(`${name}/`)) {
        return [...this.text.keys()].filter((f) => f.startsWith(dir));
      }
    }
    const tails = [plain.replace(/^[@~#]\/?/, ''), plain.split('/').slice(1).join('/')]
      .map((tail) => tail.replace(/\/index$/, ''))
      .filter(Boolean);
    return [
      ...new Set(
        tails.flatMap((tail) =>
          this.withStem((s) => s === tail || s.endsWith(`/${tail}`), posix.basename(tail)),
        ),
      ),
    ];
  }

  private withStem(matches: (stem: string) => boolean, last: string): string[] {
    return (this.byLastPart.get(last) ?? []).filter((file) => matches(stemOf(file)));
  }
}

// router.use(guard) changes every route below it, including ones in other files.
function appliesToAll(source: string, name: string | undefined): boolean {
  if (!name) return APPLIES_TO_ALL.test(source);
  return new RegExp(`${APPLIES_TO_ALL.source}[^;]*?\\b${name}\\b`).test(source);
}

// The one name an import brings in, undefined for several, or null for types only.
function importedName(source: string, at: number): string | undefined | null {
  const before = source.slice(Math.max(0, at - 2000), at);
  const required = /(?:const|let|var)\s+(?:(\w+)|\{\s*(\w+)\s*\})\s*=\s*$/.exec(before);
  if (required) return required[1] ?? required[2];
  const clause = before.slice(before.lastIndexOf('import'));
  if (/^import\s+type\s+[\w{*]/.test(clause)) return null;
  const only =
    /^import\s+(\w+)\s*$/.exec(clause) ??
    /^import\s+\*\s+as\s+(\w+)\s*$/.exec(clause) ??
    /^import\s*\{\s*(?:\w+\s+as\s+)?(\w+)\s*,?\s*\}\s*$/.exec(clause);
  return only?.[1];
}

const normal = (path: string): string =>
  path
    .split('?')[0]!
    .replace(/\/{2,}/g, '/')
    .replace(/(.)\/$/, '$1');

function pathSource(path: string): string {
  return normal(path)
    .split('/')
    .filter(Boolean)
    .map((part) => {
      if (/^(?:\*|\{\*)/.test(part)) return '/.+';
      if (/[:*{}()]/.test(part)) return '/[^/]+';
      return `/${part.replace(/[.+?^$|[\]\\]/g, '\\$&')}`;
    })
    .join('');
}

const isUnder = (path: string, { prefix, anchored }: Mount): boolean =>
  new RegExp(`${anchored ? '^' : ''}${pathSource(prefix)}(?:/|$)`).test(normal(path));

const isRoute = (path: string, literal: string, anchored: boolean): boolean =>
  new RegExp(`${anchored ? '^' : ''}${pathSource(literal) || '/'}$`).test(normal(path));

const hasFixedPart = (literal: string): boolean =>
  literal.split('/').some((part) => part && !/[:*{]/.test(part));

// app.use('/users', users), app.register(users, { prefix: '/users' }), users(app).
// Empty unless mounting is the only thing the importer does with it.
function localMounts(source: string, name: string | undefined): string[] {
  if (!name) return [];
  const out: string[] = [];
  const find = (pattern: string) => {
    for (const match of source.matchAll(new RegExp(pattern, 'g'))) out.push(match[2] ?? '');
  };
  find(
    `\\.\\s*(?:use|route|mount)\\(\\s*(["'\`])(/[^"'\`$\\n]*)\\1\\s*,[^;\\n]*?\\b${name}(?:\\.routes\\(\\))?\\s*\\)`,
  );
  find(
    `\\.\\s*register\\(\\s*${name}\\s*,\\s*\\{[^{}]*\\bprefix\\s*:\\s*(["'\`])(/[^"'\`$\\n]*)\\1`,
  );
  find(`\\.\\s*(?:use|register)\\(\\s*${name}(?:\\.routes\\(\\))?\\s*\\)`);
  find(`(?<![.\\w])${name}\\(\\s*(?:app|server|router|fastify|api)\\s*\\)`);
  const uses = source.match(new RegExp(`(?<![\\w'"\`/.-])${name}\\b(?!['"\`])`, 'g'))?.length ?? 0;
  return uses === out.length + 1 ? out : [];
}

function mountsOf(file: string, sources: Sources, seen = new Set<string>()): Mount[] {
  if (seen.has(file)) return [];
  const path = new Set([...seen, file]);
  const out: Mount[] = [];
  for (const { file: importer, name } of sources.importers.get(file) ?? []) {
    const source = sources.read(importer) ?? '';
    const local = localMounts(source, name);
    if (!local.length) continue;
    const above = mountsOf(importer, sources, path);
    const parents = above.length ? above : [{ prefix: '', anchored: APP_ENTRY.test(source) }];
    for (const parent of parents) {
      for (const prefix of local) out.push({ ...parent, prefix: `${parent.prefix}${prefix}` });
    }
  }
  return out;
}

export function affectedRoutes(
  routes: ResolvedRoute[],
  files: string[],
  root: string,
): ChangedRoutes {
  const relevant = files.filter((f) => !HARMLESS.test(f));
  const home = routes.filter((r) => r.path === '/' && r.method === 'GET');
  if (!relevant.length) {
    return { routes: home, full: false, reason: 'no app code changed' };
  }
  const everything = (reason: string): ChangedRoutes => ({ routes, full: true, reason });

  const sources = new Sources(root);
  if (!sources.complete) return everything('the project has too many files to trace');
  const byFile = new Map<string, ResolvedRoute[]>();
  for (const route of routes) {
    if (!route.file) continue;
    const file = relative(realpathSync.native(root), realpathSync.native(route.file)).replace(
      /\\/g,
      '/',
    );
    byFile.set(file, [...(byFile.get(file) ?? []), route]);
  }

  // Undefined when any route in the file can't be pinned down.
  const routesIn = (file: string): ResolvedRoute[] | undefined => {
    const own = byFile.get(file);
    if (own) return own;
    const source = sources.read(file) ?? '';
    if (!ANY_ROUTE_CALL.test(source)) return undefined;
    const mounts = mountsOf(file, sources);
    if (mounts.length && mounts.every(({ prefix }) => hasFixedPart(prefix))) {
      const hits = routes.filter((r) => mounts.some((mount) => isUnder(r.path, mount)));
      return hits.length ? hits : undefined;
    }

    const calls = [...source.matchAll(ALL_ROUTE_CALLS)].length;
    if (calls !== [...source.matchAll(READABLE_CALL)].length) return undefined;
    const places = mounts.length ? mounts : [{ prefix: '', anchored: false }];
    const hits: ResolvedRoute[] = [];
    for (const [, , literal] of source.matchAll(ROUTE_CALL)) {
      for (const { prefix, anchored } of places) {
        const path = `${prefix}${literal}`;
        if (!anchored && !hasFixedPart(path)) return undefined;
        const matching = routes.filter((r) => isRoute(r.path, path, anchored));
        if (!matching.length) return undefined;
        hits.push(...matching);
      }
    }
    return hits.length ? hits : undefined;
  };

  const selected = new Set<ResolvedRoute>(home);
  for (const changed of relevant) {
    const source = sources.read(changed);
    if (source === undefined) return everything(`${changed} can't be tied to a route`);
    if (APP_ENTRY.test(source) && !mountsOf(changed, sources).length) {
      return everything(`${changed} sets up the app`);
    }

    // Every chain of imports has to end at a known route, or the change could reach more.
    const queue = [changed];
    const seen = new Set(queue);
    let matched = false;
    while (queue.length) {
      const file = queue.shift()!;
      const found = routesIn(file);
      if (found) matched = true;
      for (const route of found ?? []) selected.add(route);
      const importers = sources.importers.get(file) ?? [];
      if (!found && (!importers.length || WRAPS_ROUTES.test(file))) {
        return everything(
          file === changed
            ? `${changed} can't be tied to a route`
            : `${changed} is used by ${file}, which can't be tied to a route`,
        );
      }
      for (const { file: importer, name } of importers) {
        const code = sources.read(importer) ?? '';
        // Mounting a route file doesn't make the importer's own routes depend on it.
        if (found && localMounts(code, name).length) continue;
        if (APP_ENTRY.test(code) || appliesToAll(code, name)) {
          return everything(`${changed} is used by ${importer}`);
        }
        if (!seen.has(importer)) {
          seen.add(importer);
          queue.push(importer);
        }
      }
    }
    if (!matched) return everything(`${changed} can't be tied to a route`);
  }
  const picked = routes.filter((r) => selected.has(r));
  return { routes: picked, full: false, reason: `${relevant.length} changed file(s)` };
}
