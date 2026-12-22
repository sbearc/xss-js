/**
 * dom.js — static DOM source/sink scanner for JS/HTML source.
 *
 * Finds dangerous sinks (innerHTML, document.write, eval, …), attacker-
 * controllable sources (location.*, postMessage, storage, …), sanitizer
 * signals, and same-line / simple variable-flow hints connecting them.
 * Static hits are CANDIDATES only: a sink is not a vulnerability until a
 * source→sink path is traced and execution is proven in a lab.
 */

export const SINKS = [
  { name: 'innerHTML assignment', pattern: /\.innerHTML\s*\+?=/, severity: 'high-candidate' },
  { name: 'outerHTML assignment', pattern: /\.outerHTML\s*\+?=/, severity: 'high-candidate' },
  { name: 'document.write/writeln', pattern: /document\.write(?:ln)?\s*\(/, severity: 'high-candidate' },
  { name: 'insertAdjacentHTML', pattern: /\.insertAdjacentHTML\s*\(/, severity: 'high-candidate' },
  { name: 'eval()', pattern: /\beval\s*\(/, severity: 'high-candidate' },
  { name: 'Function constructor', pattern: /\bnew\s+Function\s*\(/, severity: 'high-candidate' },
  { name: 'setTimeout/setInterval with string', pattern: /\bset(?:Timeout|Interval)\s*\(\s*['"`]/, severity: 'medium-candidate' },
  { name: 'jQuery .html()', pattern: /\$\([^)]*\)\.html\s*\(/, severity: 'high-candidate' },
  { name: 'React dangerouslySetInnerHTML', pattern: /dangerouslySetInnerHTML/, severity: 'high-candidate' },
  { name: 'Vue v-html', pattern: /\bv-html\s*=/, severity: 'high-candidate' },
  { name: 'Angular bypassSecurityTrust*', pattern: /bypassSecurityTrust\w*\s*\(/, severity: 'high-candidate' },
  { name: 'location assignment (URL sink)', pattern: /(?:window\.)?location(?:\.href)?\s*=[^=]/, severity: 'medium-candidate' },
  { name: 'element.src/href assignment', pattern: /\.(?:src|href)\s*=\s*(?!['"]https?:)/, severity: 'medium-candidate' },
  { name: 'Range.createContextualFragment', pattern: /createContextualFragment\s*\(/, severity: 'medium-candidate' },
  { name: 'DOMParser parseFromString text/html', pattern: /parseFromString\s*\([^)]*text\/html/, severity: 'medium-candidate' },
];

export const SOURCES = [
  { name: 'location.hash', pattern: /location\.hash/ },
  { name: 'location.search', pattern: /location\.search/ },
  { name: 'location.href read', pattern: /location\.href(?!\s*=)/ },
  { name: 'document.URL / documentURI', pattern: /document\.(?:URL|documentURI)/ },
  { name: 'document.referrer', pattern: /document\.referrer/ },
  { name: 'window.name', pattern: /window\.name/ },
  { name: 'postMessage listener', pattern: /addEventListener\s*\(\s*['"]message['"]/ },
  { name: 'localStorage read', pattern: /localStorage\.getItem\s*\(/ },
  { name: 'sessionStorage read', pattern: /sessionStorage\.getItem\s*\(/ },
  { name: 'URLSearchParams', pattern: /new\s+URLSearchParams\s*\(/ },
  { name: 'document.cookie read', pattern: /document\.cookie(?!\s*=)/ },
];

export const SANITIZER_SIGNALS = [
  { name: 'DOMPurify', pattern: /DOMPurify\.sanitize\s*\(/ },
  { name: 'sanitize-html', pattern: /sanitizeHtml\s*\(|sanitize-html/ },
  { name: 'Trusted Types policy', pattern: /trustedTypes\.createPolicy\s*\(/ },
  { name: 'textContent assignment (safe sink)', pattern: /\.textContent\s*=/ },
  { name: 'escapeHtml-style helper', pattern: /\bescape(?:Html|HTML|Xml)?\s*\(/ },
  { name: 'Angular DomSanitizer sanitize', pattern: /\.sanitize\s*\(\s*SecurityContext/ },
];

function scanLines(source, defs, kind) {
  const hits = [];
  source.split(/\r?\n/).forEach((line, i) => {
    for (const def of defs) {
      if (def.pattern.test(line)) {
        hits.push({ kind, name: def.name, severity: def.severity ?? 'info', line: i + 1, code: line.trim().slice(0, 200) });
      }
    }
  });
  return hits;
}

export function scanDom(source) {
  const sinks = scanLines(source, SINKS, 'sink');
  const sources = scanLines(source, SOURCES, 'source');
  const sanitizers = scanLines(source, SANITIZER_SIGNALS, 'sanitizer');

  // Flow hints: source and sink on the same line, or a variable assigned
  // from a source and later appearing on a sink line (simple, lexical).
  const flowHints = [];
  const lines = source.split(/\r?\n/);
  lines.forEach((line, i) => {
    const hasSource = SOURCES.some((s) => s.pattern.test(line));
    const sink = SINKS.find((s) => s.pattern.test(line));
    if (hasSource && sink && line.length < 500) flowHints.push({ type: 'same-line', line: i + 1, sink: sink.name, code: line.trim().slice(0, 200) });
  });
  const taintedVars = new Map();
  lines.forEach((line, i) => {
    const assign = line.match(/(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*(.+)/);
    if (assign && SOURCES.some((s) => s.pattern.test(assign[2]))) taintedVars.set(assign[1], i + 1);
  });
  for (const sink of sinks) {
    const code = lines[sink.line - 1] ?? '';
    for (const [v, fromLine] of taintedVars) {
      if (code.length < 500 && new RegExp(`\\b${v}\\b`).test(code) && sink.line !== fromLine) {
        flowHints.push({ type: 'variable-flow', variable: v, sourceLine: fromLine, sinkLine: sink.line, sink: sink.name, code: code.trim().slice(0, 200) });
      }
    }
  }

  const postMessageNoOrigin = sources.some((s) => s.name === 'postMessage listener')
    && !/\.origin\s*(?:===|!==|==)/.test(source) && !/allowedOrigins|originAllowlist/i.test(source);

  return {
    sinks, sources, sanitizers, flowHints,
    warnings: postMessageNoOrigin
      ? ['postMessage listener found with no visible origin comparison — verify origin validation manually.']
      : [],
    verdict: flowHints.length
      ? 'candidate: source→sink flow hint(s) found — trace manually and prove execution in a lab before claiming DOM XSS.'
      : 'no source→sink flow hint from static scan — not proof of safety; sinks/sources listed for manual review.',
  };
}
