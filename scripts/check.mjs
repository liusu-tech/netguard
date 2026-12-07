#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const logDir = path.join(root, 'packages', 'check');
fs.mkdirSync(logDir, { recursive: true });

const requested = new Set(process.argv.slice(2));
const runAll = requested.size === 0;

function runStep(group, name, cmd, args, cwd = root) {
  if (!runAll && !requested.has(group)) return;
  const started = Date.now();
  process.stdout.write(`[${group}] ${name} ... `);
  const res = spawnSync(cmd, args, {
    cwd,
    encoding: 'utf-8',
    shell: false,
    env: { ...process.env, RUST_BACKTRACE: '1' },
  });
  const elapsed = ((Date.now() - started) / 1000).toFixed(1);
  const logFile = path.join(logDir, `${group}-${name.replace(/[^a-z0-9_-]/gi, '_')}.log`);
  fs.writeFileSync(logFile, `${res.stdout ?? ''}\n${res.stderr ?? ''}`, 'utf-8');
  if (res.status !== 0) {
    process.stdout.write(`FAIL (${elapsed}s) -> ${path.relative(root, logFile)}\n`);
    if (res.stderr) process.stderr.write(res.stderr.slice(-2000) + '\n');
    if (res.stdout) process.stderr.write(res.stdout.slice(-2000) + '\n');
    process.exit(res.status ?? 1);
  }
  process.stdout.write(`OK (${elapsed}s)\n`);
}

function resolveNpmCliJs() {
  if (process.env.npm_execpath && fs.existsSync(process.env.npm_execpath)) {
    return process.env.npm_execpath;
  }
  const nodeDir = path.dirname(process.execPath);
  const candidates = [
    path.join(nodeDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

function npmExec(args) {
  const npmCli = resolveNpmCliJs();
  if (npmCli) {
    return [process.execPath, [npmCli, ...args]];
  }
  return ['npm', args];
}

const [npmBin, typecheckArgs] = npmExec(['run', 'typecheck']);
const [, testArgs] = npmExec(['run', 'test']);
const [, buildArgs] = npmExec(['run', 'build']);

runStep('web', 'typecheck', npmBin, typecheckArgs);
runStep('web', 'vitest', npmBin, testArgs);
runStep('web', 'build', npmBin, buildArgs);

runStep('rust', 'fmt', 'cargo', ['fmt', '--all', '--', '--check']);
runStep('rust', 'clippy', 'cargo', ['clippy', '--workspace', '--all-targets', '--', '-D', 'warnings']);
runStep('rust', 'test', 'cargo', ['test', '--workspace']);

console.log('All requested checks passed.');
