/**
 * scope.js — bug bounty program capture from security.txt (RFC 9116).
 *
 * Discovery modes (dork / GitHub search) return mostly tools, blogs and
 * platform pages. A target only counts as a bug bounty program target when
 * its own origin serves a security.txt with a Contact field. SPA shells that
 * answer 200 HTML for every path are not security.txt files.
 */

const FIELDS = ['contact', 'policy', 'scope', 'acknowledgments'];

export function parseSecurityTxt(text) {
  const fields = { contact: [], policy: [], scope: [], acknowledgments: [] };
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([A-Za-z-]+)\s*:\s*(.+)$/.exec(line);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const value = match[2].trim();
    if (FIELDS.includes(key) && value) fields[key].push(value);
  }
  return fields;
}

export function hasSecurityFields(fields) {
  return FIELDS.some((key) => fields[key].length > 0);
}

/** RFC 9116 requires Contact; without it there is no program to report to. */
export function isProgramTarget(fields) {
  return fields.contact.length > 0;
}

export function formatScopeLine(origin, fields) {
  if (!fields || !hasSecurityFields(fields)) return `scope ${origin}: no security.txt`;
  const parts = [`Contact: ${fields.contact.join(', ') || '-'}`];
  if (fields.policy.length) parts.push(`Policy: ${fields.policy.join(', ')}`);
  if (fields.scope.length) parts.push(`Scope: ${fields.scope.join(', ')}`);
  if (fields.acknowledgments.length) parts.push(`Acknowledgments: ${fields.acknowledgments.join(', ')}`);
  return `scope ${origin}: found | ${parts.join(' | ')}`.slice(0, 500);
}

async function fetchSecurityTxt(origin, fetchImpl, timeoutMs) {
  for (const path of ['/.well-known/security.txt', '/security.txt']) {
    try {
      const res = await fetchImpl(`${origin}${path}`, {
        headers: { 'user-agent': 'xss.js' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) continue;
      const fields = parseSecurityTxt(await res.text());
      if (hasSecurityFields(fields)) return fields;
    } catch { /* unreachable / timeout: not a program target */ }
  }
  return null;
}

/**
 * Check every discovered URL's origin (deduped, order preserved), log one
 * scope line per origin, and return only program targets (Contact present).
 */
export async function captureProgramTargets(urls, {
  fetchImpl = fetch,
  log = (line) => console.error(line),
  concurrency = 20,
  timeoutMs = 5000,
} = {}) {
  const byOrigin = new Map();
  for (const url of urls) {
    try {
      const parsed = new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`);
      if (!byOrigin.has(parsed.origin)) byOrigin.set(parsed.origin, url);
    } catch { /* skip unparseable discovery results */ }
  }
  const origins = [...byOrigin.keys()];
  const results = new Array(origins.length);
  for (let i = 0; i < origins.length; i += concurrency) {
    await Promise.all(origins.slice(i, i + concurrency).map(async (origin, j) => {
      results[i + j] = await fetchSecurityTxt(origin, fetchImpl, timeoutMs);
    }));
  }
  const programTargets = [];
  origins.forEach((origin, i) => {
    log(formatScopeLine(origin, results[i]));
    if (results[i] && isProgramTarget(results[i])) programTargets.push(byOrigin.get(origin));
  });
  log(`scope: ${programTargets.length}/${origins.length} program targets (security.txt Contact)`);
  return programTargets;
}
