export { scan, Scanner, silentLogger } from './scanner.js';
export type { ScanOptions } from './scanner.js';

export { ScanReport } from './report.js';
export type {
  ReportFormat,
  ScanReportOptions,
  ReportStatus,
  Disposition,
  Execution,
  Review,
} from './report.js';
export type { JsonReport } from './reporters/json.js';

export { defineConfig, resolveConfig, isLocalHost, UnauthorizedTargetError } from './config.js';
export { findConfigFile, loadConfigFile, CONFIG_FILENAMES } from './config-file.js';

export {
  loadBaseline,
  readBaseline,
  createBaseline,
  writeBaseline,
  DEFAULT_BASELINE_PATH,
} from './baseline.js';
export type { Baseline, BaselineFile, ComparisonStatus } from './baseline.js';

export { scaffoldInit } from './init.js';
export type { InitResult } from './init.js';

export {
  discoverRoutes,
  discoverExpressRoutes,
  discoverHonoRoutes,
  discoverOpenApiRoutes,
} from './discovery/index.js';

export { pentryMatchers } from './matchers.js';

export { builtInChecks, getCheck } from './checks/index.js';
export {
  securityHeadersCheck,
  cookiesCheck,
  cacheControlCheck,
  infoDisclosureCheck,
  subresourceIntegrityCheck,
  corsCheck,
  transportSecurityCheck,
  httpMethodsCheck,
  accessControlCheck,
  reflectedInputCheck,
  errorDisclosureCheck,
  exposedResourcesCheck,
  graphqlIntrospectionCheck,
  csrfCheck,
  hostHeaderCheck,
  jsonpCheck,
  jwtCheck,
  nosqlInjectionCheck,
  openRedirectCheck,
  secretsCheck,
  sourceMapsCheck,
  sqlInjectionCheck,
  templateInjectionCheck,
} from './checks/index.js';

export { createLogger } from './logger.js';
export { SEVERITIES, SEVERITY_ORDER } from './types.js';

export type {
  AppTarget,
  FastifyLikeApp,
  NodeRequestListener,
  FetchHandler,
  AuthProvider,
  CrawlConfig,
  CrawlOptions,
  DiscoverOptions,
  Check,
  CheckContext,
  Finding,
  FindingInput,
  Evidence,
  RequestEvidence,
  ResponseEvidence,
  PentryConfig,
  ResolvedConfig,
  RouteSpec,
  ResolvedRoute,
  AuthConfig,
  CheckOverride,
  IgnoreRule,
  Severity,
  SeveritySummary,
  HttpClient,
  HttpRequestOptions,
  HttpResponse,
  Logger,
} from './types.js';
