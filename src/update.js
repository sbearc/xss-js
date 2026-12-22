/** update.js — auto-update via git: compare remote HEAD, pull, re-exec latest. */
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFile } from 'node:fs/promises';
const run = promisify(execFile);

export function compareVersions(a, b) {
  const pa = String(a).split('.').map(Number); const pb = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) { if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0); }
  return 0;
}
export async function checkForUpdate(rootDir) {
  const local = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  const [{ stdout: headOut }, { stdout: remoteOut }] = await Promise.all([
    run('git', ['rev-parse', 'HEAD'], { cwd: rootDir, timeout: 15000 }),
    run('git', ['ls-remote', 'origin', 'HEAD'], { cwd: rootDir, timeout: 15000 }),
  ]);
  const head = headOut.trim();
  const remoteHead = remoteOut.trim().split(/\s+/)[0];
  return {
    current: local.version, latest: local.version,
    head, remoteHead,
    updateAvailable: Boolean(remoteHead) && remoteHead !== head,
  };
}
export async function selfUpdate(rootDir) {
  const { stdout } = await run('git', ['pull', '--ff-only'], { cwd: rootDir, timeout: 60000 });
  return stdout.trim();
}
