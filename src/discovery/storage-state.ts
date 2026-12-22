import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { AuthConfig } from '../types.js';
import { bothLoopback, isExpiredJwt, isLoopback, sameApp } from './har.js';

interface StorageState {
  cookies?: Array<{ name: string; value: string; domain?: string; expires?: number }>;
  origins?: Array<{ origin: string; localStorage?: Array<{ name: string; value: string }> }>;
}

const JWT = /eyJ[\w-]+\.[\w-]+\.[\w-]+/;

const sameHost = (host: string, target: string): boolean =>
  host === target || target.endsWith(`.${host}`) || (isLoopback(host) && isLoopback(target));

// The file Playwright writes with context.storageState({ path }).
export function readStorageState(file: string, base: URL, now = Date.now()): AuthConfig {
  const path = resolve(file);
  if (!existsSync(path)) throw new Error(`storage state ${file} not found`);
  let state: StorageState;
  try {
    state = JSON.parse(readFileSync(path, 'utf8')) as StorageState;
  } catch (error) {
    throw new Error(`storage state ${file} is not valid JSON`, { cause: error });
  }

  const cookies = (state.cookies ?? []).filter((c) =>
    sameHost((c.domain ?? '').replace(/^\./, ''), base.hostname),
  );
  const live = cookies.filter((c) => !c.expires || c.expires < 0 || c.expires * 1000 > now);
  const origins = (state.origins ?? []).flatMap((o) => {
    try {
      return [{ url: new URL(o.origin), items: o.localStorage ?? [] }];
    } catch {
      return [];
    }
  });
  const exact = origins.filter(({ url }) => sameApp(url, base));
  const usable = exact.length ? exact : origins.filter(({ url }) => bothLoopback(url, base));
  const tokens = usable
    .flatMap(({ items }) => items)
    .map((item) => JWT.exec(item.value)?.[0])
    .filter((value) => value !== undefined);
  const token = tokens.find((value) => !isExpiredJwt(value, now));
  if (tokens.length && !token) {
    throw new Error(`storage state ${file} can't sign in: its token has expired`);
  }

  if (!live.length && !token) {
    const why = cookies.length ? 'its cookies have expired' : `it has nothing for ${base.host}`;
    throw new Error(`storage state ${file} can't sign in: ${why}`);
  }
  return {
    ...(live.length ? { cookie: live.map((c) => `${c.name}=${c.value}`).join('; ') } : {}),
    ...(token ? { headers: { authorization: `Bearer ${token}` } } : {}),
  };
}
