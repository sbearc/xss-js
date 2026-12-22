/**
 * report.js — JSON + standalone HTML report rendering.
 * All interpolated values are HTML-escaped: a report about XSS must not
 * itself become an XSS vector when opened.
 */
export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

export function toJson(analysis) {
  return JSON.stringify(analysis, null, 2);
}

export function toHtml(analysis) {
  const rows = (analysis.findings ?? []).map((f) => `<tr>
    <td>${escapeHtml(f.status)}${f.severity ? `<br>${escapeHtml(f.severity)}` : ''}</td>
    <td>${escapeHtml(f.category)}${f.cwe ? `<br>${escapeHtml(f.cwe)}` : ''}</td>
    <td><strong>${escapeHtml(f.title)}</strong><br>${escapeHtml(f.detail ?? '')}
    ${f.evidence ? `<br><code>${escapeHtml(f.evidence)}</code>` : ''}
    ${f.affectedParameter ? `<br><em>Affected:</em> ${escapeHtml(f.affectedParameter)}` : ''}
    ${f.reproducibleSteps ? `<br><em>Reproduce:</em><ol>${f.reproducibleSteps.map((s) => `<li>${escapeHtml(s)}</li>`).join('')}</ol>` : ''}
    ${f.remediation ? `<em>Fix:</em> ${escapeHtml(f.remediation)}` : ''}
    ${f.next ? `<br><em>Next:</em> ${escapeHtml(f.next)}` : ''}</td></tr>`).join('\n');
  const reflections = (analysis.reflections ?? []).map((r) =>
    `<li><strong>${escapeHtml(r.context)}</strong> (${escapeHtml(r.risk)}) — ${escapeHtml(r.note)}<br><code>${escapeHtml(r.snippet)}</code></li>`).join('\n');
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>xss.js report — ${escapeHtml(analysis.generatedAt)}</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.5;color:#111}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.5rem;vertical-align:top;text-align:left}
code{background:#f2f2f2;padding:.1rem .3rem;word-break:break-all}.rule{background:#fff7e0;border:1px solid #e0c060;padding:1rem}</style>
</head><body>
<h1>xss.js — XSS research report</h1>
<p>Generated: ${escapeHtml(analysis.generatedAt)} · Findings: ${escapeHtml(analysis.summary?.findingCount ?? 0)} ·
Confirmed XSS from static analysis: <strong>0</strong> (by design)</p>
<p class="rule"><strong>Evidence rule:</strong> ${escapeHtml(analysis.evidenceRule)}</p>
<h2>Findings</h2>
<table><thead><tr><th>Status</th><th>Category</th><th>Detail</th></tr></thead><tbody>
${rows || '<tr><td colspan="3">No findings.</td></tr>'}
</tbody></table>
<h2>Reflections</h2>
<ul>${reflections || '<li>None recorded (no marker supplied or not reflected).</li>'}</ul>
<h2>Raw analysis (JSON)</h2>
<pre>${escapeHtml(toJson(analysis))}</pre>
</body></html>`;
}
