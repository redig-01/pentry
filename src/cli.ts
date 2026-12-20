#!/usr/bin/env node
import { runCli } from './cli-run.js';
import { UnauthorizedTargetError } from './config.js';
import { colors } from './util/colors.js';

runCli(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    if (error instanceof UnauthorizedTargetError) {
      process.stderr.write(`${colors.red('✗')} ${error.message}\n`);
      process.exitCode = 2;
      return;
    }
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`${colors.red('✗ Pentry failed:')} ${message}\n`);
    process.exitCode = 2;
  });
