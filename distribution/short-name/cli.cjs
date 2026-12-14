#!/usr/bin/env node
/* global require, process, console */
/* eslint-disable @typescript-eslint/no-require-imports */
const { dirname, resolve } = require('node:path');
const { pathToFileURL } = require('node:url');
const manifest = require.resolve('@red_official/pentry/package.json');
const cli = resolve(dirname(manifest), require(manifest).bin.pentry);
process.argv[1] = cli;
import(pathToFileURL(cli).href).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
