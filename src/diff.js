/** diff.js — compare two scan reports (remediation verification). */
const keyOf = (f) => [f.category, f.url ?? '', f.parameter ?? ''].join('|');
export function diffReports(previous, current) {
  const prev = new Map((previous.findings ?? []).map((f) => [keyOf(f), f]));
  const cur = new Map((current.findings ?? []).map((f) => [keyOf(f), f]));
  const added = [], resolved = [], changed = [];
  for (const [k, f] of cur) {
    if (!prev.has(k)) added.push(f);
    else if ((prev.get(k).classification ?? prev.get(k).status) !== (f.classification ?? f.status)
      || (prev.get(k).severity ?? '') !== (f.severity ?? '')
      || (prev.get(k).status ?? '') !== (f.status ?? '')) {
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
    // Listing shows actionable findings only; INFO churn stays in counts.
    ...diff.added.filter((f) => f.status !== 'INFO').slice(0, 20).map((f) => line('+', f)),
    ...diff.resolved.filter((f) => f.status !== 'INFO').slice(0, 20).map((f) => line('-', f)),
    ...diff.changed.map(({ before, after }) =>
      `~ ${after.category} ${after.url ?? ''}: ${before.classification ?? before.status}/${before.severity ?? '-'} -> ${after.classification ?? after.status}/${after.severity ?? '-'}`),
  ].join('\n');
}
