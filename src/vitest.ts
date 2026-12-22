import { expect } from 'vitest';
import { pentryMatchers, type PentryAssertions } from './matchers.js';

expect.extend(pentryMatchers);

declare module 'vitest' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type, @typescript-eslint/no-unused-vars, @typescript-eslint/no-explicit-any
  interface Matchers<T = any> extends PentryAssertions {}
}
