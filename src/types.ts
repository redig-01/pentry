import type { IncomingMessage, Server, ServerResponse } from 'node:http';

export type NodeRequestListener = (req: IncomingMessage, res: ServerResponse) => void;
export type FetchHandler = (request: Request) => Response | Promise<Response>;
export interface FastifyLikeApp {
  ready: () => Promise<unknown>;
  server: Server;
}
export type AppTarget =
  | NodeRequestListener
  | Server
  | FastifyLikeApp
  | { fetch: FetchHandler }
  | { callback: () => NodeRequestListener };

export type AuthProvider = AuthConfig | ((baseUrl: string) => AuthConfig | Promise<AuthConfig>);

export interface CrawlOptions {
  maxPages?: number;
}
export type CrawlConfig = boolean | CrawlOptions;

export interface DiscoverOptions {
  pathParams?: Record<string, string>;
}

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export interface RequestEvidence {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface ResponseEvidence {
  status: number;
  headers: Record<string, string>;
  bodySnippet?: string;
}

export interface Evidence {
  request: RequestEvidence;
  response: ResponseEvidence;
}

export interface Finding {
  checkId: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  references: string[];
  target: string;
  fingerprint: string;
  evidence?: Evidence;
}

export interface RouteSpec {
  path: string;
  method?: string;
  protected?: boolean;
  params?: string[];
  /** Identities permitted to access this route (may include `'anonymous'`). */
  allow?: string[];
  /** Identities that must be denied access to this route (e.g. `'anonymous'`, `'bob'`). */
  deny?: string[];
  /** Preferred body encoding for POST/PUT/PATCH probes. */
  contentType?: 'json' | 'form';
  /** Optional body sent by access-control checks for POST/PUT/PATCH routes. */
  body?: Record<string, unknown> | string;
}

export interface ResolvedRoute {
  path: string;
  method: string;
  protected: boolean;
  params: string[];
  allow: string[];
  deny: string[];
  contentType?: 'json' | 'form';
  body?: Record<string, unknown> | string;
}

export interface AuthConfig {
  headers?: Record<string, string>;
  cookie?: string;
}

export interface CheckOverride {
  severity?: Severity;
  enabled?: boolean;
}

export interface IgnoreRule {
  fingerprint?: string;
  check?: string;
  reason?: string; // For humans; the scanner ignores it.
  expires?: string; // YYYY-MM-DD. The finding comes back after this date.
}

export interface PentryConfig {
  target?: string;
  app?: AppTarget;
  routes?: Array<string | RouteSpec>;
  checks?: string[];
  exclude?: string[];
  ignore?: Array<string | IgnoreRule>;
  overrides?: Record<string, CheckOverride>;
  baseline?: string;
  failOn?: Severity;
  allowExternal?: boolean;
  timeout?: number;
  concurrency?: number;
  auth?: AuthProvider;
  identities?: Record<string, AuthProvider>;
  passiveOnly?: boolean;
  crawl?: CrawlConfig;
  maxBodyCapture?: number;
}

export interface ResolvedConfig {
  target: string;
  baseUrl: URL;
  routes: ResolvedRoute[];
  checks: string[];
  exclude: string[];
  ignore: IgnoreRule[];
  overrides: Record<string, CheckOverride>;
  baseline?: string;
  failOn: Severity;
  allowExternal: boolean;
  timeout: number;
  concurrency: number;
  auth?: AuthConfig;
  identities: Record<string, AuthConfig>;
  passiveOnly: boolean;
  crawl: { enabled: boolean; maxPages: number };
  maxBodyCapture: number;
}

export interface HttpRequestOptions {
  method?: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
  includeAuth?: boolean;
  identity?: string;
}

export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
  evidence: Evidence;
}

export interface Logger {
  info(message: string): void;
  warn(message: string): void;
  debug(message: string): void;
}

export interface HttpClient {
  request(options: HttpRequestOptions): Promise<HttpResponse>;
  get(path: string, options?: Omit<HttpRequestOptions, 'path' | 'method'>): Promise<HttpResponse>;
  resolve(path: string): string;
}

export type FindingInput = Omit<Finding, 'checkId' | 'fingerprint'> & {
  key?: string;
};

export interface CheckContext {
  http: HttpClient;
  config: ResolvedConfig;
  baseUrl: URL;
  routes: ResolvedRoute[];
  log: Logger;
  finding(input: FindingInput): Finding;
  observe(route: ResolvedRoute): Promise<HttpResponse>;
}

export interface Check {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  passive: boolean;
  run(ctx: CheckContext): Promise<Finding[]>;
}

export type SeveritySummary = Record<Severity, number>;
