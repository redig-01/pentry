import { pentryMatchers, type PentryAssertions } from './matchers.js';

const { expect } = globalThis as unknown as {
  expect?: { extend(matchers: typeof pentryMatchers): void };
};
if (!expect) {
  throw new Error('Load @red_official/pentry/jest from `setupFilesAfterEnv` in your Jest config.');
}
expect.extend(pentryMatchers);

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace jest {
    // eslint-disable-next-line @typescript-eslint/no-empty-object-type
    interface Matchers<R> extends PentryAssertions<R> {}
  }
}
