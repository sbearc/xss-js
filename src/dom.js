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
  // (?!\s*['"]https?:) — the \s* inside the lookahead matters: with
  // =\s*(?!['"]https?:) the \s* backtracks to zero and the lookahead
  // succeeds on the space, so `j.src = 'https://…gtm.js?id=' + i`
  // (GTM loader) matched as a sink. Constant-https src is not a sink.
  { name: 'element.src/href assignment', pattern: /\.(?:src|href)\s*=(?!\s*['"]https?:)/, severity: 'medium-candidate' },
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

/* Constant-argument sinks carry no input, however scary the sink name:
 *   el.insertAdjacentHTML('afterbegin', '<style id="georedirect…">…</style>')
 *   el.innerHTML = '<b>static</b>';  eval('1+1');  document.write('x')
 * A tainted variable elsewhere on the line (receiver, id lookup) does not
 * make the constant argument attacker-controlled. Template literals with
 * ${…} are NOT constant (the literal pattern excludes `$`). */
const LITERAL = String.raw`(?:'[^'\\]*(?:\\.[^'\\]*)*'|"[^"\\]*(?:\\.[^"\\]*)*"|` + '`[^`\\\\$]*(?:\\\\.[^`\\\\$]*)*`' + ')';
const LITERAL_EXPR = `${LITERAL}(?:\\s*\\+\\s*${LITERAL})*`;
const CONSTANT_SINK_PATTERNS = {
  insertAdjacentHTML: new RegExp(String.raw`\.insertAdjacentHTML\s*\(\s*${LITERAL_EXPR}\s*,\s*${LITERAL_EXPR}\s*\)`),
  'innerHTML assignment': new RegExp(String.raw`\.innerHTML\s*\+?=\s*${LITERAL_EXPR}\s*(?:;|,|\)|$)`),
  innerHTML: new RegExp(String.raw`\.innerHTML\s*\+?=\s*${LITERAL_EXPR}\s*(?:;|,|\)|$)`),
  'outerHTML assignment': new RegExp(String.raw`\.outerHTML\s*\+?=\s*${LITERAL_EXPR}\s*(?:;|,|\)|$)`),
  outerHTML: new RegExp(String.raw`\.outerHTML\s*\+?=\s*${LITERAL_EXPR}\s*(?:;|,|\)|$)`),
  'document.write/writeln': new RegExp(String.raw`document\.write(?:ln)?\s*\(\s*${LITERAL_EXPR}\s*\)`),
  'document.write': new RegExp(String.raw`document\.write(?:ln)?\s*\(\s*${LITERAL_EXPR}\s*\)`),
  'eval()': new RegExp(String.raw`\beval\s*\(\s*${LITERAL_EXPR}\s*\)`),
  eval: new RegExp(String.raw`\beval\s*\(\s*${LITERAL_EXPR}\s*\)`),
  'Function constructor': new RegExp(String.raw`\bnew\s+Function\s*\(\s*${LITERAL_EXPR}\s*\)`),
  Function: new RegExp(String.raw`\bFunction\s*\(\s*${LITERAL_EXPR}\s*\)`),
  'jQuery .html()': new RegExp(String.raw`\.html\s*\(\s*${LITERAL_EXPR}\s*\)`),
  'element.src/href assignment': new RegExp(String.raw`\.(?:src|href)\s*=\s*${LITERAL_EXPR}\s*(?:;|,|\)|$)`),
  'element.src/href': new RegExp(String.raw`\.(?:src|href)\s*=\s*${LITERAL_EXPR}\s*(?:;|,|\)|$)`),
  'location assignment (URL sink)': new RegExp(String.raw`(?:window\.)?location(?:\.href)?\s*=\s*${LITERAL_EXPR}\s*(?:;|,|\)|$)`),
  'React dangerouslySetInnerHTML': new RegExp(String.raw`dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*${LITERAL_EXPR}\s*\}\}`),
};

/** True when the named sink (or any known sink) is fed only string literals. */
export function isConstantSink(line, sinkName = null) {
  const text = String(line ?? '');
  if (sinkName && CONSTANT_SINK_PATTERNS[sinkName]) return CONSTANT_SINK_PATTERNS[sinkName].test(text);
  return Object.values(CONSTANT_SINK_PATTERNS).some((re) => re.test(text));
}

/* Known analytics/tag loaders: constant https host + id/dataLayer vars.
 *   j.src = 'https://www.googletagmanager.com/gtm.js?id=' + i + dl;
 * The variable tail is a container id, not attacker markup; a source
 * expression (location.*, e.data, storage…) in the tail disqualifies it. */
const TRUSTED_LOADER_HOSTS = [
  'www.googletagmanager.com', 'www.googletagservices.com', 'www.google-analytics.com',
  'connect.facebook.net', 'analytics.twitter.com', 'snap.licdn.com', 'bat.bing.com',
  'mc.yandex.ru', 'static.hotjar.com', 'cdn.segment.com', 'plausible.io',
];
const TRUSTED_LOADER_RE = new RegExp(
  String.raw`\.(?:src|href)\s*=\s*(['"])https://(?:${TRUSTED_LOADER_HOSTS.map((h) => h.replace(/\./g, '\\.')).join('|')})/[^'"]*\1`
  + String.raw`(?:\s*\+\s*[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)*\s*(?:;|,|\)|$)`);
const SOURCE_EXPR_RE = /location\.|document\.(?:URL|documentURI|referrer|cookie)|window\.name|URLSearchParams|searchParams\.get|(?:localStorage|sessionStorage)\.getItem|(?:event|e|msg)\.data/;

export function isTrustedLoaderSink(line) {
  const text = String(line ?? '');
  const m = text.match(TRUSTED_LOADER_RE);
  return Boolean(m) && !SOURCE_EXPR_RE.test(m[0]);
}

/** Argument/RHS text of a sink on a line — flow linkage must land HERE,
 *  not in the receiver (`getElementsByTagName(tainted)[0].insertAdjacentHTML('…','…')`). */
export function sinkArgumentText(line, sinkName) {
  const text = String(line ?? '');
  const def = SINKS.find((s) => s.name === sinkName);
  const m = def ? text.match(def.pattern) : null;
  if (!m) return text;
  const rest = text.slice(m.index);
  if (/assignment|location/.test(sinkName)) {
    const eq = rest.indexOf('=');
    return eq === -1 ? rest : rest.slice(eq + 1);
  }
  const open = rest.indexOf('(');
  if (open === -1) return rest;
  let depth = 0; let quote = null;
  for (let i = open; i < rest.length; i++) {
    const ch = rest[i];
    if (quote) { if (ch === '\\') i++; else if (ch === quote) quote = null; continue; }
    if (ch === "'" || ch === '"' || ch === '`') quote = ch;
    else if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return rest.slice(open + 1, i);
  }
  return rest.slice(open + 1);
}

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
    if (line.length >= 500) return;
    // Source must land in the sink argument/RHS, and constant-argument /
    // trusted-loader sinks are not flow hints at all (georedirect style
    // injection, GTM loader — paydo FP class).
    const sink = SINKS.find((s) => s.pattern.test(line)
      && !isConstantSink(line, s.name) && !isTrustedLoaderSink(line)
      && SOURCES.some((src) => src.pattern.test(sinkArgumentText(line, s.name))));
    if (sink) flowHints.push({ type: 'same-line', line: i + 1, sink: sink.name, code: line.trim().slice(0, 200) });
  });
  const taintedVars = new Map();
  lines.forEach((line, i) => {
    const assign = line.match(/(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*(.+)/);
    if (assign && SOURCES.some((s) => s.pattern.test(assign[2]))) taintedVars.set(assign[1], i + 1);
  });
  for (const sink of sinks) {
    const code = lines[sink.line - 1] ?? '';
    if (isConstantSink(code, sink.name) || isTrustedLoaderSink(code)) continue;
    const argText = sinkArgumentText(code, sink.name);
    for (const [v, fromLine] of taintedVars) {
      // Tainted var must appear in the sink argument/RHS — appearing in the
      // receiver (getElementsByTagName(o)[0].insertAdjacentHTML(…)) is not flow.
      if (code.length < 500 && new RegExp(`\\b${v}\\b`).test(argText) && sink.line !== fromLine) {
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
