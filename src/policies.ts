import type { Policy, ResolvedRoute } from './types.js';

const escape = (text: string): string => text.replace(/[.+?^${}()|[\]\\]/g, '\\$&');

export function pathPattern(match: string): RegExp {
  const parts = match.replace(/\/+$/, '').split('/');
  let source = '';
  for (const part of parts.slice(1)) {
    if (part === '**') source += '(?:/.*)?';
    else if (part === '*') source += '/[^/]+';
    else source += `/${part.split('*').map(escape).join('[^/]*')}`;
  }
  return new RegExp(`^${source || '/'}/?$`);
}

const fieldPattern = (match: string): RegExp =>
  new RegExp(`^${match.split('*').map(escape).join('.*')}$`);

export function policyMatches(policy: Policy, route: ResolvedRoute): boolean {
  if (route.graphql) {
    const name = `${route.graphql.kind}.${route.graphql.field}`;
    return /^(?:query|mutation)\./.test(policy.match) && fieldPattern(policy.match).test(name);
  }
  if (!policy.match.startsWith('/')) return false;
  const methods = policy.methods ?? (route.source === 'config' ? undefined : ['GET']);
  if (methods && !methods.includes(route.method)) return false;
  return pathPattern(policy.match).test(route.path);
}

// The first matching policy wins. Routes with their own rules keep them.
export function applyPolicies(routes: ResolvedRoute[], policies: Policy[]): ResolvedRoute[] {
  if (!policies.length) return routes;
  return routes.map((route) => {
    if (route.protected || route.allow.length || route.deny.length) return route;
    const policy = policies.find((p) => policyMatches(p, route));
    if (!policy) return route;
    return {
      ...route,
      protected: policy.protected ?? false,
      allow: [...(policy.allow ?? [])],
      deny: [...(policy.deny ?? [])],
    };
  });
}
