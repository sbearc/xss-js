/**
 * analyzer.js — orchestration + evidence discipline.
 *
 * Combines the modules into one analysis object. Finding status is capped:
 *   - "observed"              : fact directly seen (reflection, field, header)
 *   - "candidate"             : pattern that deserves manual tracing
 *   - "needs-execution-proof" : candidate that must not be called XSS yet
 * This toolkit NEVER emits "confirmed/valid XSS" — that label requires
 * reproducible execution proof gathered by the researcher in an authorized
 * environment, recorded outside static analysis.
 */
import { detectContexts } from './context.js';
import { scanDom } from './dom.js';
import { inventoryHtml } from './html.js';
import { analyzeUrl, analyzeHeaders } from './inputs.js';
import { detectDefenses } from './filters.js';

export const EVIDENCE_RULE =
  'Reflection, a sink, or a surviving character is not XSS. A finding may be called valid only with reproducible execution proof in an authorized environment (own lab / in-scope test account), with request + render context captured.';

export function analyze({ html = '', js = '', url = null, headers = null, marker = null } = {}) {
  const findings = [];
  const result = {
    tool: 'xss.js', version: '1.0.0', generatedAt: new Date().toISOString(),
    evidenceRule: EVIDENCE_RULE,
    inputs: {}, reflections: [], dom: null, defenses: null, findings,
  };

  if (url) result.inputs.url = analyzeUrl(url);
  if (headers) result.inputs.headers = analyzeHeaders(headers);

  const combined = [html, js].filter(Boolean).join('\n');
  if (html) {
    result.inputs.html = inventoryHtml(html);
    if (result.inputs.html.hiddenInputs.length) {
      findings.push({
        status: 'observed', category: 'context-based', title: 'Hidden input(s) present',
        detail: result.inputs.html.hiddenInputs.map((f) => f.name).join(', '),
        next: 'Hidden values are attacker-controlled on submit; check where each round-tripped value is rendered.',
      });
    }
  }
  if (marker && html) {
    result.reflections = detectContexts(html, marker);
    for (const r of result.reflections) {
      findings.push({
        status: r.risk === 'info' ? 'observed' : 'needs-execution-proof',
        category: r.context === 'template-expression' ? 'csti' : 'context-based',
        title: `Marker reflected in ${r.context}`,
        detail: r.note, evidence: r.snippet,
        next: 'Measure probe-character survival in this exact context, then prove or disprove execution in your lab.',
      });
    }
    if (!result.reflections.length) {
      findings.push({ status: 'observed', category: 'reflected', title: 'Marker not reflected in provided HTML', detail: 'No occurrence of the marker in the supplied source.', next: 'Check other render surfaces / stored & blind paths before concluding.' });
    }
  }
  if (combined) {
    result.dom = scanDom(combined);
    for (const hint of result.dom.flowHints) {
      findings.push({
        status: 'needs-execution-proof', category: 'dom-based',
        title: `Possible source→sink flow (${hint.type}) into ${hint.sink}`,
        detail: hint.code, next: 'Trace the data flow manually; prove execution with an inert marker in a local copy.',
      });
    }
    result.defenses = detectDefenses([combined, typeof headers === 'string' ? headers : ''].join('\n'));
    for (const w of result.defenses.csp.weaknesses) {
      findings.push({ status: 'candidate', category: 'context-based', title: 'CSP weakness / gap', detail: w, next: 'CSP is defense in depth; confirm whether any candidate actually executes under it.' });
    }
  }
  result.summary = {
    findingCount: findings.length,
    byStatus: Object.fromEntries(['observed', 'candidate', 'needs-execution-proof']
      .map((s) => [s, findings.filter((f) => f.status === s).length])),
    confirmedXss: 0,
    note: 'confirmedXss is always 0 from static analysis — see evidenceRule.',
  };
  return result;
}
