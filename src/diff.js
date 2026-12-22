/** diff.js — compare two scan reports (remediation verification). */
const keyOf = (f) => [f.category, f.url ?? '', f.parameter ?? ''].join('|');
export function diffReports(previous, current) {
  const prev = new Map((previous.findings ?? []).map((f) => [keyOf(f), f]));
  const cur = new Map((current.findings ?? []).map((f) => [keyOf(f), f]));
  const added = [], resolved = [], changed = [];
  for (const [k, f] of cur) {
    if (!prev.has(k)) added.push(f);
    else if ((prev.get(k).classification ?? prev.get(k).status) !== (f.classification ?? f.status)) {
      changed.push({ before: prev.get(k), after: f });
    }
  }
  for (const [k, f] of prev) if (!cur.has(k)) resolved.push(f);
  return {
    added, resolved, changed,
    summary: { added: added.length, resolved: resolved.length, changed: changed.length },
  };
}
export function formatDiff(diff) {
  const line = (sign, f) => `${sign} [${f.status}] ${f.category} ${f.url ?? ''} param=${f.parameter ?? '-'} ${f.classification ?? ''}`;
  return [
    `Diff vs previous report: +${diff.summary.added} new, -${diff.summary.resolved} resolved, ~${diff.summary.changed} changed`,
    ...diff.added.map((f) => line('+', f)),
    ...diff.resolved.map((f) => line('-', f)),
    ...diff.changed.map(({ before, after }) =>
      `~ ${after.category} ${after.url ?? ''}: ${before.classification ?? before.status} -> ${after.classification ?? after.status}`),
  ].join('\n');
}
