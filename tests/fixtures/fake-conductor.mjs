#!/usr/bin/env node
// A stand-in for the conductor binary, driven by environment variables:
//   FAKE_VERSION  printed for --version (default 0.14.0)
//   FAKE_REPORT   a SARIF fixture copied to --output on `run`; empty or unset
//                 means no log is written
//   FAKE_STDERR   text written to stderr on `run`
//   FAKE_EXIT     exit code of `run` (default 0)
//   FAKE_HANG     on `run`, ignore SIGTERM and never exit; with FAKE_PIDFILE,
//                 first start a sleeper child (same process group) and write its pid there
//   FAKE_PATHLOG  append the PATH this process was given, one line per start
import { spawn } from 'node:child_process';
import { appendFileSync, copyFileSync, writeFileSync } from 'node:fs';

const args = process.argv.slice(2);
if (process.env.FAKE_PATHLOG) appendFileSync(process.env.FAKE_PATHLOG, `${process.env.PATH ?? ''}\n`);
if (args[0] === '--version') {
  console.log(process.env.FAKE_VERSION ?? '0.14.0');
  process.exit(0);
}
if (args[0] !== 'run') {
  console.error(`fake-conductor: unexpected arguments: ${args.join(' ')}`);
  process.exit(64);
}
if (process.env.FAKE_HANG) {
  if (process.env.FAKE_PIDFILE) {
    const sleeper = spawn('sleep', ['300'], { stdio: 'ignore' });
    writeFileSync(process.env.FAKE_PIDFILE, String(sleeper.pid));
  }
  process.on('SIGTERM', () => {});
  setInterval(() => {}, 1000);
} else {
  const out = args.indexOf('--output');
  if (process.env.FAKE_REPORT && out !== -1) copyFileSync(process.env.FAKE_REPORT, args[out + 1]);
  if (process.env.FAKE_STDERR) console.error(process.env.FAKE_STDERR);
  process.exit(Number(process.env.FAKE_EXIT ?? 0));
}
