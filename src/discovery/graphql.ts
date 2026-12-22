import type { GraphqlField, RouteSpec } from '../types.js';

type Kind = 'OBJECT' | 'INTERFACE' | 'UNION' | 'SCALAR' | 'ENUM' | 'INPUT_OBJECT';

interface Arg {
  name: string;
  type: string;
}

interface TypeDef {
  kind: Kind;
  fields: Array<{ name: string; type: string; args: Arg[] }>;
  values: string[];
}

export interface GraphqlSchema {
  query?: string;
  mutation?: string;
  types: Map<string, TypeDef>;
}

export const INTROSPECTION_QUERY = `query PentryIntrospection {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      kind name
      fields { name args { name type { ...T } } type { ...T } }
      inputFields { name type { ...T } }
      enumValues { name }
    }
  }
}
fragment T on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } }`;

const BUILTIN_SCALARS = ['String', 'ID', 'Int', 'Float', 'Boolean'];
const baseName = (type: string): string => type.replace(/[[\]!]/g, '');

interface IntrospectedType {
  kind: string;
  name?: string | null;
  ofType?: IntrospectedType | null;
}

function typeString(ref: IntrospectedType | null | undefined): string {
  if (!ref) return 'String';
  if (ref.kind === 'NON_NULL') return `${typeString(ref.ofType)}!`;
  if (ref.kind === 'LIST') return `[${typeString(ref.ofType)}]`;
  return ref.name ?? 'String';
}

export function parseIntrospection(json: unknown): GraphqlSchema | undefined {
  const root = json as {
    data?: { __schema?: unknown };
    __schema?: unknown;
  };
  const schema = (root?.data?.__schema ?? root?.__schema) as
    | {
        queryType?: { name?: string } | null;
        mutationType?: { name?: string } | null;
        types?: Array<{
          kind: string;
          name: string;
          fields?: Array<{
            name: string;
            type: IntrospectedType;
            args?: Array<{ name: string; type: IntrospectedType }>;
          }> | null;
          inputFields?: Array<{ name: string; type: IntrospectedType }> | null;
          enumValues?: Array<{ name: string }> | null;
        }>;
      }
    | undefined;
  if (!schema || !Array.isArray(schema.types)) return undefined;
  const types = new Map<string, TypeDef>();
  for (const t of schema.types) {
    if (!t?.name || t.name.startsWith('__')) continue;
    const fields = (t.fields ?? t.inputFields ?? []).map((f) => ({
      name: f.name,
      type: typeString(f.type),
      args: ((f as { args?: Array<{ name: string; type: IntrospectedType }> }).args ?? []).map(
        (a) => ({ name: a.name, type: typeString(a.type) }),
      ),
    }));
    types.set(t.name, {
      kind: t.kind as Kind,
      fields,
      values: (t.enumValues ?? []).map((v) => v.name),
    });
  }
  return {
    query: schema.queryType?.name ?? undefined,
    mutation: schema.mutationType?.name ?? undefined,
    types,
  };
}

function stripSdl(sdl: string): string {
  return sdl
    .replace(/"""[\s\S]*?"""/g, ' ')
    .replace(/"(?:[^"\\\n]|\\.)*"/g, '""')
    .replace(/#[^\n]*/g, ' ')
    .replace(/@\w+(?:\s*\([^)]*\))?/g, ' ')
    .replace(/=\s*(?:\{[^{}]*\}|\[[^[\]]*\])/g, ' ');
}

export function parseSdl(sdl: string): GraphqlSchema {
  const text = stripSdl(sdl);
  const types = new Map<string, TypeDef>();
  for (const name of BUILTIN_SCALARS) types.set(name, { kind: 'SCALAR', fields: [], values: [] });

  const block = /(?:extend\s+)?(type|interface|input|enum)\s+(\w+)[^{]*\{([^}]*)\}/g;
  for (const [, keyword, name, body = ''] of text.matchAll(block)) {
    const kind: Kind =
      keyword === 'input'
        ? 'INPUT_OBJECT'
        : keyword === 'enum'
          ? 'ENUM'
          : keyword === 'interface'
            ? 'INTERFACE'
            : 'OBJECT';
    const def = types.get(name!) ?? { kind, fields: [], values: [] };
    if (kind === 'ENUM') {
      def.values.push(...(body.match(/\b\w+\b/g) ?? []));
    } else {
      const field = /(\w+)\s*(?:\(([^)]*)\))?\s*:\s*([[\]\w!]+)/g;
      for (const [, fieldName, args = '', type] of body.matchAll(field)) {
        def.fields.push({
          name: fieldName!,
          type: type!,
          args: [...args.matchAll(/(\w+)\s*:\s*([[\]\w!]+)/g)].map(([, n, t]) => ({
            name: n!,
            type: t!,
          })),
        });
      }
    }
    types.set(name!, def);
  }
  for (const [, name] of text.matchAll(/\bscalar\s+(\w+)/g)) {
    types.set(name!, { kind: 'SCALAR', fields: [], values: [] });
  }
  for (const [, name] of text.matchAll(/\bunion\s+(\w+)\s*=/g)) {
    types.set(name!, { kind: 'UNION', fields: [], values: [] });
  }
  const schemaBlock = /\bschema\s*\{([^}]*)\}/.exec(text)?.[1] ?? '';
  const root = (op: string, fallback: string) =>
    new RegExp(`\\b${op}\\s*:\\s*(\\w+)`).exec(schemaBlock)?.[1] ??
    (types.has(fallback) ? fallback : undefined);
  return { query: root('query', 'Query'), mutation: root('mutation', 'Mutation'), types };
}

function sampleValue(schema: GraphqlSchema, type: string, depth = 0): unknown {
  if (type.startsWith('[')) {
    const inner = type.replace(/!$/, '').slice(1, -1);
    const value = sampleValue(schema, inner, depth);
    return value === undefined ? undefined : [value];
  }
  const name = baseName(type);
  if (name === 'Int') return 1;
  if (name === 'Float') return 1.5;
  if (name === 'Boolean') return true;
  const def = schema.types.get(name);
  if (!def || def.kind === 'SCALAR') return '1';
  if (def.kind === 'ENUM') return def.values[0];
  if (def.kind === 'INPUT_OBJECT' && depth < 2) {
    const out: Record<string, unknown> = {};
    for (const field of def.fields) {
      if (!field.type.endsWith('!')) continue;
      const value = sampleValue(schema, field.type, depth + 1);
      if (value === undefined) return undefined;
      out[field.name] = value;
    }
    return out;
  }
  return undefined;
}

export const isStringType = (schema: GraphqlSchema | undefined, type: string): boolean => {
  if (type.startsWith('[')) return false;
  const name = baseName(type);
  if (name === 'String' || name === 'ID') return true;
  const def = schema?.types.get(name);
  return def?.kind === 'SCALAR' && !BUILTIN_SCALARS.includes(name);
};

export function buildOperation(
  schema: GraphqlSchema,
  kind: 'query' | 'mutation',
  field: string,
  args: Arg[],
  returnType: string,
  include: (arg: Arg) => boolean = (arg) => arg.type.endsWith('!'),
): { query: string; variables: Record<string, unknown> } | undefined {
  const used = args.filter(include);
  const variables: Record<string, unknown> = {};
  for (const arg of used) {
    const value = sampleValue(schema, arg.type);
    if (value === undefined) return undefined;
    variables[arg.name] = value;
  }
  const returns = schema.types.get(baseName(returnType))?.kind;
  const selection =
    returns === 'OBJECT' || returns === 'INTERFACE' || returns === 'UNION' ? ' { __typename }' : '';
  const defs = used.map((a) => `$${a.name}: ${a.type}`).join(', ');
  const call = used.map((a) => `${a.name}: $${a.name}`).join(', ');
  const query = `${kind}${defs ? ` Pentry(${defs})` : ' Pentry'} { ${field}${call ? `(${call})` : ''}${selection} }`;
  return { query, variables };
}

export function graphqlRoutes(schema: GraphqlSchema, endpoint: string): RouteSpec[] {
  const out: RouteSpec[] = [];
  for (const kind of ['query', 'mutation'] as const) {
    const typeName = schema[kind];
    const def = typeName ? schema.types.get(typeName) : undefined;
    for (const field of def?.fields ?? []) {
      if (field.name.startsWith('__')) continue;
      const op = buildOperation(schema, kind, field.name, field.args, field.type);
      if (!op) continue;
      const strings = field.args.filter((a) => isStringType(schema, a.type)).map((a) => a.name);
      const probe = strings.length
        ? buildOperation(
            schema,
            kind,
            field.name,
            field.args,
            field.type,
            (a) => a.type.endsWith('!') || strings.includes(a.name),
          )
        : undefined;
      const graphql: GraphqlField = {
        kind,
        field: field.name,
        ...(probe ? { probe: { ...probe, strings } } : {}),
      };
      out.push({
        path: endpoint,
        method: 'POST',
        contentType: 'json',
        operation: `${kind} ${field.name}`,
        body: op,
        graphql,
      });
    }
  }
  return out;
}
