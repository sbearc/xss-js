/** update.js — auto-update from GitHub: check, pull, re-exec latest. */
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFile } from 'node:fs/promises';
const run = promisify(execFile);
const RAW_PACKAGE = 'https://raw.githubusercontent.com/sbearc/xss-js/main/package.json';

export function compareVersions(a, b) {
  const pa = String(a).split('.').map(Number); const pb = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) { if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0); }
  return 0;
}
export async function checkForUpdate(rootDir) {
  const local = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  const res = await fetch(`${RAW_PACKAGE}?t=${Date.now()}`, { signal: AbortSignal.timeout(4000), headers: { 'cache-control': 'no-cache' } });
  if (!res.ok) throw new Error(`update check HTTP ${res.status}`);
  const remote = await res.json();
  return { current: local.version, latest: remote.version, updateAvailable: compareVersions(remote.version, local.version) > 0 };
}
export async function selfUpdate(rootDir) {
  const { stdout } = await run('git', ['pull', '--ff-only'], { cwd: rootDir, timeout: 60000 });
  return stdout.trim();
}
