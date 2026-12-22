import type {
  Check,
  CheckContext,
  Finding,
  HttpResponse,
  ResolvedRoute,
  Severity,
} from '../types.js';
import { excerptFor } from '../proof.js';
import { defaultAuthForRoute, isSuccess, parseJson, routeKey, routeLabel } from './shared.js';

type Json = Record<string, unknown>;

interface Group {
  name: string;
  severity: Severity;
  fields: (before: Json) => Json;
  impact: string;
}

const pick = (before: Json, field: string, text: string): unknown =>
  typeof before[field] === 'number' ? 1337 : text;

const GROUPS: Group[] = [
  {
    name: 'privilege',
    severity: 'high',
    fields: () => ({
      role: 'admin',
      isAdmin: true,
      is_admin: true,
      admin: true,
      roles: ['admin'],
      permissions: ['*'],
    }),
    impact: 'Any user can make themselves an administrator.',
  },
  {
    name: 'ownership',
    severity: 'high',
    fields: (before) => ({
      ownerId: pick(before, 'ownerId', 'pentry-owner'),
      owner_id: pick(before, 'owner_id', 'pentry-owner'),
      userId: pick(before, 'userId', 'pentry-owner'),
      user_id: pick(before, 'user_id', 'pentry-owner'),
      tenantId: pick(before, 'tenantId', 'pentry-tenant'),
    }),
    impact: 'Users can move records into another account or tenant.',
  },
  {
    name: 'status',
    severity: 'medium',
    fields: () => ({ verified: true, emailVerified: true, email_verified: true, approved: true }),
    impact: 'Users can mark their own account as verified or approved.',
  },
];

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

function objectOf(res: HttpResponse): Json | undefined {
  if (!isSuccess(res)) return undefined;
  const json = parseJson(res.body);
  if (!json || typeof json !== 'object' || Array.isArray(json)) return undefined;
  const record = json as Json;
  for (const wrapper of ['data', 'user', 'result', 'item']) {
    const inner = record[wrapper];
    if (inner && typeof inner === 'object' && !Array.isArray(inner)) return inner as Json;
  }
  return record;
}

export const massAssignmentCheck: Check = {
  id: 'mass-assignment',
  title: 'Mass assignment',
  description:
    'Adds role, owner and status fields to create/update requests you list with a `body`, then reads the object back to see if they stuck.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const routes = ctx.routes.filter(
      (r) =>
        r.source === 'config' &&
        ['POST', 'PUT', 'PATCH'].includes(r.method) &&
        r.body !== undefined &&
        typeof r.body === 'object' &&
        !r.graphql,
    );
    const findings: Finding[] = [];
    for (const route of routes) findings.push(...(await probe(ctx, route)));
    return findings;
  },
};

async function probe(ctx: CheckContext, route: ResolvedRoute): Promise<Finding[]> {
  const auth = defaultAuthForRoute(ctx.config, route);
  const body = route.body as Json;
  const send = (payload: Json) =>
    ctx.http.request({
      method: route.method,
      path: route.path,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      ...auth,
    });
  const read = async (created: Json | undefined): Promise<HttpResponse | undefined> => {
    let path = route.path;
    if (route.method === 'POST') {
      const id = created?.id ?? created?._id ?? created?.uuid;
      if (typeof id !== 'string' && typeof id !== 'number') return undefined;
      path = `${route.path.replace(/\/$/, '')}/${encodeURIComponent(String(id))}`;
    }
    const res = await ctx.http.request({ method: 'GET', path, ...auth });
    return objectOf(res) ? res : undefined;
  };

  const first = await send(body);
  const baseline = objectOf(first);
  if (!baseline) return [];
  const before = objectOf((await read(baseline)) ?? first) ?? baseline;

  interface Hit {
    group: Group;
    fields: string[];
    values: Json;
    res: HttpResponse;
    proofRes: HttpResponse;
    persisted: boolean;
  }
  const hits: Hit[] = [];
  for (const group of GROUPS) {
    const extra = group.fields(before);
    const res = await send({ ...body, ...extra });
    const echoed = objectOf(res);
    if (!echoed) continue;
    const readBack = await read(echoed);
    const after = readBack ? objectOf(readBack)! : echoed;

    const stuck = Object.keys(extra).filter((field) => {
      if (!same(after[field], extra[field]) || same(before[field], extra[field])) return false;
      // Without a read-back, only trust fields the object already had.
      return readBack !== undefined || field in before;
    });
    if (!stuck.length) continue;
    hits.push({
      group,
      fields: stuck,
      values: extra,
      res,
      proofRes: readBack ?? res,
      persisted: readBack !== undefined,
    });

    // A POST made a new record, so there's nothing to put back.
    const restorable = stuck.filter((field) => field in before);
    if (route.method !== 'POST' && restorable.length) {
      const revert = Object.fromEntries(restorable.map((field) => [field, before[field]]));
      await send({ ...body, ...revert }).catch(() => undefined);
    }
  }
  if (!hits.length) return [];

  const fields = hits
    .flatMap((h) => h.fields)
    .sort((a, b) => Number(b in before) - Number(a in before));
  const values = Object.assign({}, ...hits.map((h) => h.values)) as Json;
  const [lead] = hits;
  const severity = hits.some((h) => h.group.severity === 'high') ? 'high' : 'medium';
  const label = routeLabel(route);
  const named = fields.slice(0, 3).join(', ');
  const more = fields.length > 3 ? ` and ${fields.length - 3} more` : '';
  const shown = fields.map((f) => `${f}=${JSON.stringify(values[f])}`).join(', ');
  const proof = `"${fields[0]}":${JSON.stringify(values[fields[0]!])}`;
  const proofRes = hits.find((h) => h.fields.includes(fields[0]!))!.proofRes;
  return [
    ctx.finding({
      key: `${routeKey(route)}:mass-assignment`,
      title: `Mass assignment on ${label}: ${named}${more} accepted`,
      severity,
      description:
        `${label} accepted ${shown} from the request body` +
        (lead!.persisted
          ? ' and the stored object kept them'
          : ' and returned the changed object') +
        `. ${[...new Set(hits.map((h) => h.group.impact))].join(' ')} ` +
        (route.method === 'POST'
          ? 'Pentry created test records to check this and did not delete them.'
          : 'Pentry put back the fields the object already had.'),
      remediation:
        'Copy only the fields a client may change into the model (an allowlist or a DTO), ' +
        'and set role, owner and status fields from server-side state.',
      references: [
        'https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/915.html',
      ],
      target: lead!.res.evidence.request.url,
      evidence: {
        ...lead!.res.evidence,
        response: { ...proofRes.evidence.response, excerpt: excerptFor(proofRes.evidence, proof) },
      },
    }),
  ];
}
