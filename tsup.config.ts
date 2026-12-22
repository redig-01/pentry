import { readFileSync } from 'node:fs';
import { defineConfig } from 'tsup';

const { version } = JSON.parse(readFileSync('package.json', 'utf8')) as { version: string };

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    cli: 'src/cli.ts',
    matchers: 'src/matchers.ts',
    vitest: 'src/vitest.ts',
    jest: 'src/jest.ts',
    cypress: 'src/cypress.ts',
  },
  external: ['vitest'],
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: false,
  target: 'node18',
  splitting: false,
  shims: true,
  define: { __PENTRY_VERSION__: JSON.stringify(version) },
});
