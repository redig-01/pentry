import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve as resolvePath } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { PentryConfig } from './types.js';

export const CONFIG_FILENAMES = [
  'pentry.config.js',
  'pentry.config.mjs',
  'pentry.config.cjs',
  'pentry.config.json',
  'pentry.config.ts',
];

export function findConfigFile(cwd: string = process.cwd()): string | undefined {
  for (const name of CONFIG_FILENAMES) {
    const path = resolvePath(cwd, name);
    if (existsSync(path)) return path;
  }
  return undefined;
}

export async function loadConfigFile(file: string): Promise<Partial<PentryConfig>> {
  const path = resolvePath(process.cwd(), file);
  if (!existsSync(path)) throw new Error(`Config file not found: ${file}`);

  if (path.endsWith('.json')) {
    let data: unknown;
    try {
      data = JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, ''));
    } catch (error) {
      if (error instanceof SyntaxError) {
        throw new Error(`Invalid JSON in config file "${file}".`, { cause: error });
      }
      throw error;
    }
    return withLocalPaths(configObject(data, file), path);
  }

  let mod: { default?: Partial<PentryConfig> };
  try {
    mod = (await import(pathToFileURL(path).href)) as { default?: Partial<PentryConfig> };
  } catch (error) {
    if (path.endsWith('.ts')) {
      throw new Error(
        `Could not load TypeScript config "${file}". Run Pentry under a TS-aware runtime ` +
          `(e.g. \`tsx\`) or use a .js/.mjs/.json config. Original error: ${describe(error)}`,
        { cause: error },
      );
    }
    throw error;
  }

  if (!mod.default) {
    throw new Error(`Config file "${file}" must have a default export (e.g. defineConfig({...})).`);
  }
  return withLocalPaths(configObject(mod.default, file), path);
}

const SCHEMA_FILE = /\.(?:graphql|gql|json)$/i;

// Schema files in a config file are relative to that file, like any other config.
function withLocalPaths(config: Partial<PentryConfig>, path: string): Partial<PentryConfig> {
  const local = (file: string) => {
    if (isAbsolute(file) || file.startsWith('/') || /^https?:/i.test(file)) return file;
    const candidate = resolvePath(dirname(path), file);
    return existsSync(candidate) ? candidate : file;
  };
  const saved = <T>(provider: T): T => {
    const file = (provider as { storageState?: unknown } | undefined)?.storageState;
    return typeof file === 'string' ? { ...provider, storageState: local(file) } : provider;
  };
  const signedIn: Partial<PentryConfig> = {
    ...config,
    ...(config.auth ? { auth: saved(config.auth) } : {}),
    ...(config.identities && typeof config.identities === 'object'
      ? {
          identities: Object.fromEntries(
            Object.entries(config.identities).map(([name, provider]) => [name, saved(provider)]),
          ),
        }
      : {}),
  };
  const discover = config.discover;
  if (!discover || typeof discover !== 'object') return signedIn;
  const next = { ...discover };
  if (typeof next.openapi === 'string') next.openapi = local(next.openapi);
  if (typeof next.graphql === 'string' && SCHEMA_FILE.test(next.graphql)) {
    next.graphql = local(next.graphql);
  } else if (next.graphql && typeof next.graphql === 'object' && next.graphql.schema) {
    next.graphql = { ...next.graphql, schema: local(next.graphql.schema) };
  }
  if (typeof next.nextjs === 'string') next.nextjs = local(next.nextjs);
  if (typeof next.har === 'string') next.har = local(next.har);
  else if (Array.isArray(next.har)) next.har = next.har.map(local);
  return { ...signedIn, discover: next };
}

function configObject(value: unknown, file: string): Partial<PentryConfig> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`Expected a configuration object in "${file}".`);
  }
  return value as Partial<PentryConfig>;
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
