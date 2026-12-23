/** state.js — scan checkpoint/resume + CONFIRMED PoC re-verification. */
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';

export const STATE_VERSION = 1;

export async function saveCheckpoint(file, state) {
  if (!file) return null;
  await mkdir(dirname(file) || '.', { recursive: true });
  const payload = { version: STATE_VERSION, savedAt: new Date().toISOString(), ...state };
  await writeFile(file, JSON.stringify(payload, null, 2), 'utf8');
  return payload;
}

export async function loadCheckpoint(file) {
  if (!file) return null;
  try {
    const data = JSON.parse(await readFile(file, 'utf8'));
    if (data.version !== STATE_VERSION || !Array.isArray(data.results)) return null;
    return data;
  } catch { return null; }
}

/**
 * Re-run every CONFIRMED finding that carries a clickable PoC URL once
 * more before the final report. A PoC that no longer executes is
 * downgraded to POTENTIAL (flaky/stale proof must not ship as VULN);
 * one that executes again is marked reverified. Findings without a PoC
 * URL (DOM-input, stored, postMessage) are left untouched and counted
 * as skipped — never silently claimed reverified.
 */
export async function applyReverification(findings, rerun, { cap = 20 } = {}) {
  const stats = { checked: 0, reverified: 0, downgraded: 0, skipped: 0 };
  if (typeof rerun !== 'function') return { findings, stats };
  for (const f of findings) {
    if (f.classification !== 'CONFIRMED') continue;
    if (!f.pocUrl || stats.checked >= cap) { stats.skipped++; continue; }
    stats.checked++;
    let ok = false;
    try { ok = Boolean(await rerun(f)); } catch { ok = false; }
    if (ok) {
      f.reverified = true;
      f.evidence = `${f.evidence} [reverified: PoC re-executed before final report]`;
      stats.reverified++;
    } else {
      f.reverified = false;
      f.classification = 'POTENTIAL';
      if (f.status === 'VULN') f.status = 'POTENTIAL';
      f.evidence = `${f.evidence} [reverification FAILED: PoC did not re-execute; downgraded CONFIRMED -> POTENTIAL]`;
      stats.downgraded++;
    }
  }
  return { findings, stats };
}
