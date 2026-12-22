import type { Check } from '../types.js';
import { accessControlCheck } from './access-control.js';
import { cacheControlCheck } from './cache-control.js';
import { cookiesCheck } from './cookies.js';
import { corsCheck } from './cors.js';
import { errorDisclosureCheck } from './error-disclosure.js';
import { exposedResourcesCheck } from './exposed-resources.js';
import { graphqlIntrospectionCheck } from './graphql-introspection.js';
import { httpMethodsCheck } from './http-methods.js';
import { infoDisclosureCheck } from './info-disclosure.js';
import { reflectedInputCheck } from './reflected-input.js';
import { securityHeadersCheck } from './security-headers.js';
import { subresourceIntegrityCheck } from './subresource-integrity.js';
import { transportSecurityCheck } from './transport-security.js';
import { csrfCheck } from './csrf.js';
import { hostHeaderCheck } from './host-header.js';
import { jsonpCheck } from './jsonp.js';
import { jwtCheck } from './jwt.js';
import { nosqlInjectionCheck } from './nosql-injection.js';
import { openRedirectCheck } from './open-redirect.js';
import { secretsCheck } from './secrets.js';
import { sourceMapsCheck } from './source-maps.js';
import { sqlInjectionCheck } from './sql-injection.js';
import { templateInjectionCheck } from './template-injection.js';
import { massAssignmentCheck } from './mass-assignment.js';
import { graphqlInjectionCheck } from './graphql-injection.js';
import { userEnumerationCheck } from './user-enumeration.js';
import { sessionCheck } from './session.js';

export const builtInChecks: Check[] = [
  securityHeadersCheck,
  cookiesCheck,
  cacheControlCheck,
  infoDisclosureCheck,
  subresourceIntegrityCheck,
  corsCheck,
  transportSecurityCheck,
  httpMethodsCheck,
  accessControlCheck,
  massAssignmentCheck,
  reflectedInputCheck,
  templateInjectionCheck,
  sqlInjectionCheck,
  nosqlInjectionCheck,
  graphqlInjectionCheck,
  openRedirectCheck,
  hostHeaderCheck,
  jsonpCheck,
  csrfCheck,
  jwtCheck,
  errorDisclosureCheck,
  exposedResourcesCheck,
  secretsCheck,
  sourceMapsCheck,
  graphqlIntrospectionCheck,
  userEnumerationCheck,
  sessionCheck,
];

export {
  accessControlCheck,
  cacheControlCheck,
  cookiesCheck,
  corsCheck,
  errorDisclosureCheck,
  exposedResourcesCheck,
  graphqlIntrospectionCheck,
  httpMethodsCheck,
  infoDisclosureCheck,
  reflectedInputCheck,
  securityHeadersCheck,
  subresourceIntegrityCheck,
  transportSecurityCheck,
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
  massAssignmentCheck,
  graphqlInjectionCheck,
  userEnumerationCheck,
  sessionCheck,
};

export function getCheck(id: string): Check | undefined {
  return builtInChecks.find((check) => check.id === id);
}
