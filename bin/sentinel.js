#!/usr/bin/env node
'use strict';
/* SENTINEL CLI entry — cross-platform (Windows / Linux / macOS). */
require('../cli/index.js').main(process.argv).catch(err => {
  console.error('\x1b[38;5;203m  fatal: ' + (err && err.message || err) + '\x1b[0m');
  process.exit(1);
});
