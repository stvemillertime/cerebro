#!/usr/bin/env node
import { main } from './main.ts';

main(process.argv.slice(2)).then(
  (code) => {
    // exitCode (not exit()) so piped stdout is flushed first.
    process.exitCode = code;
  },
  (e: unknown) => {
    process.stderr.write(`cerebro: internal error: ${(e as Error).stack ?? String(e)}\n`);
    process.exitCode = 3;
  },
);
