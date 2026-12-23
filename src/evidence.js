/**
 * evidence.js — accuracy layer (v2.3.0): taxonomy, severity discipline,
 * CSP assessment, PostMessage origin analysis, sink reachability,
 * encoding/context differential, and server-side evidence classification.
 *
 * Core rules:
 *  - Categories are distinct: HTML markup control != XSS (script execution),
 *    CSS rule control != XSS, template fingerprint != SSTI, DB error != SQLi.
 *  - Severity follows proven impact: POTENTIAL is one level below the
 *    category's CONFIRMED severity; FALSE POSITIVE / informational = info.
 *    Severity is never raised on assumption (e.g. SSTI compilation != RCE,
 *    missing CSP != XSS).
 *  - Every CONFIRMED needs a named proofType with reproducible evidence.
 */

import { isConstantSink, isTrustedLoaderSink } from './dom.js';

export const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical'];

export function downgradeSeverity(severity, steps = 1) {
  const i = SEVERITY_ORDER.indexOf(severity);
  if (i === -1) return 'info';
  return SEVERITY_ORDER[Math.max(0, i - steps)];
}

/** Category taxonomy: CWE, CONFIRMED severity, proof required to confirm. */
export const TAXONOMY = {
  'REFLECTED XSS': { cwe: 'CWE-79', confirmedSeverity: 'high', proof: 'execution', note: 'Script execution in victim origin; markup reflection alone is HTML Injection.' },
  'STORED XSS': { cwe: 'CWE-79', confirmedSeverity: 'high', proof: 'execution', note: 'Stored payload executes on render for another/self surface.' },
  'DOM XSS': { cwe: 'CWE-79', confirmedSeverity: 'high', proof: 'execution', note: 'Source reaches sink AND executes; sink write alone is potential.' },
  'POSTMESSAGE XSS': { cwe: 'CWE-79', confirmedSeverity: 'high', proof: 'execution', note: 'Cross-origin message reaches sink and executes; origin analysis required.' },
  'MUTATION XSS': { cwe: 'CWE-79', confirmedSeverity: 'medium', proof: 'execution', note: 'Sanitizer reparse mutation must be browser-proven.' },
  'BLIND XSS': { cwe: 'CWE-79', confirmedSeverity: 'high', proof: 'execution', note: 'Collector hit mapped to one input; never inferred from surface alone.' },
  'HTML INJECTION': { cwe: 'CWE-79', confirmedSeverity: 'medium', proof: 'markup', note: 'Attacker markup parsed as live DOM; script execution not required and not claimed.' },
  'CSS INJECTION': { cwe: 'CWE-79', confirmedSeverity: 'medium', proof: 'computed-style', note: 'Injected CSS rule applied; not XSS unless execution separately proven.' },
  'SSTI': { cwe: 'CWE-1336', confirmedSeverity: 'medium', proof: 'expression-evaluation', note: 'Template expression evaluation proven; RCE/sandbox escape needs separate proof and raises severity only then.' },
  'SQL INJECTION': { cwe: 'CWE-89', confirmedSeverity: 'high', proof: 'boolean-differential', note: 'Reproducible boolean/error differential; timing alone never confirms; no extraction.' },
  'NOSQL INJECTION': { cwe: 'CWE-943', confirmedSeverity: 'high', proof: 'operator-differential', note: 'Operator object alters query semantics in lab.' },
  'CSTI': { cwe: 'CWE-79', confirmedSeverity: 'medium', proof: 'execution', note: 'Client template expression evaluated in browser.' },
  'JAVASCRIPT INJECTION': { cwe: 'CWE-94', confirmedSeverity: 'high', proof: 'execution', note: 'Input evaluated as code (eval/Function) with input trace.' },
  'SVG INJECTION': { cwe: 'CWE-79', confirmedSeverity: 'medium', proof: 'markup', note: 'SVG markup/script context; severity rises only with execution proof.' },
  'MARKDOWN INJECTION': { cwe: 'CWE-79', confirmedSeverity: 'medium', proof: 'markup', note: 'Rendered HTML from markdown reaches DOM unsanitized.' },
  'XML INJECTION': { cwe: 'CWE-91', confirmedSeverity: 'medium', proof: 'parser-behavior', note: 'XXE/entity behavior depends on parser config; presence of XML is not a finding.' },
  'JSON INJECTION': { cwe: 'CWE-74', confirmedSeverity: 'medium', proof: 'structure-control', note: 'Input controls JSON structure/keys consumed downstream.' },
  'CRLF INJECTION': { cwe: 'CWE-113', confirmedSeverity: 'medium', proof: 'header-split', note: 'CRLF survives into response header value.' },
  'PATH XSS': { cwe: 'CWE-79', confirmedSeverity: 'high', proof: 'execution', note: 'Path/hash fixture executes in page origin; encoded reflection is not XSS.' },
  'REDIRECT XSS': { cwe: 'CWE-79', confirmedSeverity: 'high', proof: 'execution', note: 'javascript:/data: redirect value executes on navigation click.' },
  'OPEN REDIRECT': { cwe: 'CWE-601', confirmedSeverity: 'medium', proof: 'external-redirect', note: 'External destination reached without allowlist.' },
  'PATH TRAVERSAL': { cwe: 'CWE-22', confirmedSeverity: 'high', proof: 'file-access', note: 'Detection only in this toolkit; confirmation needs lab file-access proof.' },
  'HTTP PARAMETER POLLUTION': { cwe: 'CWE-235', confirmedSeverity: 'low', proof: 'parser-differential', note: 'Duplicate params alone are informational; impact needs front/back parser differential.' },
  'PROTOTYPE POLLUTION': { cwe: 'CWE-1321', confirmedSeverity: 'high', proof: 'prototype-mutation', note: 'Object.prototype actually mutated in lab; merge pattern alone is potential.' },
  'DOM CLOBBERING': { cwe: 'CWE-79', confirmedSeverity: 'medium', proof: 'clobbered-access', note: 'Named element actually shadows a JS global/config access.' },
  'CSP': { cwe: 'CWE-693', confirmedSeverity: 'low', proof: 'policy-observation', note: 'Missing/weak CSP is defense-in-depth weakness, never an XSS finding by itself.' },
  'COOKIE': { cwe: 'CWE-1004', confirmedSeverity: 'low', proof: 'attribute-observation', note: 'Missing HttpOnly matters only with a separate XSS.' },
  'INVENTORY': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'Attack-surface inventory.' },
  'HIDDEN PARAM': { cwe: 'CWE-200', confirmedSeverity: 'low', proof: 'marker-differential', note: 'Undocumented parameter proven to exist by inert-marker reflection/response-change; XSS still needs fixture execution.' },
  'PATH PARAM': { cwe: 'CWE-200', confirmedSeverity: 'low', proof: 'marker-differential', note: 'Numeric/ID path segment identified as parameter; reflection proven by inert-marker segment probe.' },
  'ROUTE DISCOVERY': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'Routes extracted from HTML/JS/sitemap/robots/Wayback plus common-path and numeric sibling probing.' },
  'DOM COVERAGE': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'DOM sources/sinks/sanitizers/frameworks and source->sink chains tested vs confirmed in Chromium.' },
  'SPA CRAWL': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'Headless Chromium SPA crawl: safe clicks, search-form fill, route + XHR/fetch/WebSocket capture.' },
  'PATH INVENTORY': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'Every identified path with its query/form/hidden/path parameters and scanned status.' },
  'COVERAGE': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'Scan coverage summary.' },
  'LOGIN WALL': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'Authenticated surface not reached.' },
  'JS-RECON PATTERN': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'Static pattern only; no LAN scan.' },
  'BROWSER VERIFICATION': { cwe: 'CWE-200', confirmedSeverity: 'info', proof: 'observation', note: 'Verification engine status/fallback.' },
};

export function taxonomyFor(category) {
  return TAXONOMY[String(category).toUpperCase()] ?? { cwe: 'CWE-74', confirmedSeverity: 'medium', proof: 'observation', note: '' };
}

/** Severity for a classification: confirmed = taxonomy, potential = -1, else info. */
export function severityFor(category, classification) {
  const t = taxonomyFor(category);
  if (classification === 'CONFIRMED' || classification === 'confirmed') return t.confirmedSeverity;
  if (classification === 'POTENTIAL' || classification === 'potential') return downgradeSeverity(t.confirmedSeverity);
  return 'info';
}

/* ---------------- CSP assessment ---------------- */

export function assessCsp(cspValue) {
  if (!cspValue) {
    return {
      present: false, grade: 'absent', directives: {}, issues: ['no Content-Security-Policy'],
      blocksInlineScript: false, blocksInlineStyle: false, severity: 'low',
      note: 'Absence of CSP is a defense-in-depth gap (low), not evidence of XSS.',
    };
  }
  const directives = {};
  for (const part of String(cspValue).split(';')) {
    const [name, ...values] = part.trim().split(/\s+/).filter(Boolean);
    if (name) directives[name.toLowerCase()] = values;
  }
  const scriptSrc = directives['script-src'] ?? directives['default-src'] ?? null;
  const styleSrc = directives['style-src'] ?? directives['default-src'] ?? null;
  const issues = [];
  const has = (list, v) => Boolean(list?.includes(v));
  if (!scriptSrc) issues.push('no script-src/default-src: inline script unrestricted');
  if (has(scriptSrc, "'unsafe-inline'")) issues.push("script-src allows 'unsafe-inline'");
  if (has(scriptSrc, "'unsafe-eval'")) issues.push("script-src allows 'unsafe-eval'");
  if (has(scriptSrc, '*')) issues.push('script-src wildcard *');
  if (scriptSrc?.some((v) => v === 'data:' || v === 'blob:')) issues.push('script-src allows data:/blob:');
  if (!directives['object-src'] && !has(directives['default-src'], "'none'")) issues.push("object-src not restricted to 'none'");
  if (!directives['base-uri']) issues.push('base-uri not set (base-tag injection surface)');
  if (has(styleSrc, "'unsafe-inline'")) issues.push("style-src allows 'unsafe-inline'");
  const nonceOrHash = scriptSrc?.some((v) => v.startsWith("'nonce-") || v.startsWith("'sha"));
  const blocksInlineScript = Boolean(scriptSrc) && !has(scriptSrc, "'unsafe-inline'");
  const blocksInlineStyle = Boolean(styleSrc) && !has(styleSrc, "'unsafe-inline'");
  const grade = issues.length === 0 ? 'strong'
    : blocksInlineScript && !has(scriptSrc, "'unsafe-eval'") ? 'moderate' : 'weak';
  return {
    present: true, grade, directives, issues, blocksInlineScript, blocksInlineStyle,
    nonceOrHash: Boolean(nonceOrHash),
    severity: grade === 'strong' ? 'info' : 'low',
    note: blocksInlineScript
      ? 'CSP blocks inline script/event handlers: markup injection may exist without XSS execution.'
      : 'CSP does not block inline script execution.',
  };
}

/* ---------------- PostMessage origin validation analysis ---------------- */

export function analyzeOriginValidation(code) {
  const text = String(code ?? '');
  const hasListener = /addEventListener\s*\(\s*['"]message['"]|onmessage\s*=/.test(text);
  if (!hasListener) return { hasListener: false, classification: 'no-listener', checks: [], note: 'No message listener found in analyzed code.' };
  const checks = [];
  // Strict: equality against literal, allowlist Set/array includes of origins.
  if (/(?:event|e|msg|message)\.origin\s*(?:===|!==|==|!=)\s*['"]https?:\/\/[^'"]+['"]/.test(text)
    || /['"]https?:\/\/[^'"]+['"]\s*(?:===|!==)\s*(?:event|e)\.origin/.test(text)) {
    checks.push({ type: 'strict-equality', strength: 'strong' });
  }
  if (/(?:allowedOrigins|allowlist|trustedOrigins|ALLOWED_ORIGINS)\b[^;]{0,120}\.includes\s*\(\s*(?:event|e)\.origin\s*\)/.test(text)
    || /new\s+Set\s*\([^)]*https?:\/\/[^)]*\)[^;]{0,80}\.has\s*\(\s*(?:event|e)\.origin\s*\)/.test(text)) {
    checks.push({ type: 'allowlist', strength: 'strong' });
  }
  // Weak: substring / prefix / unanchored regex on origin (attacker origin can contain the string).
  if (/(?:event|e)\.origin\s*\.\s*(?:includes|indexOf|startsWith|endsWith|match|search)\s*\(/.test(text)) {
    checks.push({ type: 'substring-or-prefix', strength: 'weak', note: 'origin.includes/startsWith is bypassable (e.g. https://trusted.evil.example or evil-trusted.example)' });
  }
  if (/\.test\s*\(\s*(?:event|e)\.origin\s*\)/.test(text) && !/\^https\?:\\\/\\\//.test(text)) {
    checks.push({ type: 'regex-unanchored', strength: 'weak' });
  }
  if (/(?:event|e)\.origin\s*(?:===|!==)\s*['"]\*['"]|postMessage\s*\([^,]+,\s*['"]\*['"]\s*\)/.test(text)) {
    checks.push({ type: 'wildcard', strength: 'none' });
  }
  const strong = checks.some((c) => c.strength === 'strong');
  const weak = checks.some((c) => c.strength === 'weak');
  return {
    hasListener: true,
    classification: strong ? 'strict' : weak ? 'weak' : 'none',
    checks,
    note: strong ? 'Strict origin validation present in code; browser cross-origin test should be blocked.'
      : weak ? 'Weak origin check: substring/prefix matching is bypassable; browser proof still required.'
        : 'No origin validation found; browser cross-origin proof still required for CONFIRMED.',
  };
}

/* ---------------- Sink reachability ---------------- */

const SOURCE_PATTERNS = [
  { name: 'location.hash', pattern: /location\.hash/ },
  { name: 'location.search', pattern: /location\.search/ },
  { name: 'document.URL/referrer', pattern: /document\.(?:URL|documentURI|referrer)/ },
  { name: 'postMessage data', pattern: /(?:event|e|msg)\.data/ },
  { name: 'URLSearchParams', pattern: /URLSearchParams|searchParams\.get/ },
  { name: 'storage', pattern: /(?:localStorage|sessionStorage)\.getItem/ },
  { name: 'window.name', pattern: /window\.name/ },
];
const SINK_PATTERNS = [
  { name: 'innerHTML', pattern: /\.innerHTML\s*\+?=/ },
  { name: 'outerHTML', pattern: /\.outerHTML\s*=/ },
  { name: 'insertAdjacentHTML', pattern: /insertAdjacentHTML\s*\(/ },
  { name: 'document.write', pattern: /document\.write(?:ln)?\s*\(/ },
  { name: 'eval', pattern: /\beval\s*\(/ },
  { name: 'Function', pattern: /\bFunction\s*\(/ },
  { name: 'jQuery.html', pattern: /\.html\s*\(/ },
  { name: 'element.src/href', pattern: /\.(?:src|href)\s*=/ },
];
const SANITIZER_PATTERN = /DOMPurify\.sanitize|sanitizeHtml|escapeHtml|escapeHTML|he\.encode|_\.escape|textContent/;

/** Remove block comments, HTML comments, and full-line // comments. */
export function stripComments(text) {
  return String(text ?? '')
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '))
    .split('\n')
    .map((line) => (/^\s*\/\//.test(line) ? '' : line))
    .join('\n');
}

export function sinkReachability(code) {
  const clean = stripComments(code);
  const lines = clean.split('\n');
  const results = [];
  lines.forEach((line, i) => {
    for (const sink of SINK_PATTERNS) {
      if (!sink.pattern.test(line)) continue;
      // Sink name inside a quoted string with no code sink outside quotes.
      const quoted = line.match(/(['"])((?:(?!\1).)*)\1/g) ?? [];
      const inStringOnly = quoted.some((q) => sink.pattern.test(q))
        && !sink.pattern.test(line.replace(/(['"])((?:(?!\1).)*)\1/g, "''"));
      // Source linkage: source on the sink line, or a variable tainted by a
      // source assignment earlier in the file used on the sink line.
      // Mere proximity of a source in nearby lines is NOT linkage.
      const tainted = new Set();
      for (const prev of lines.slice(0, i)) {
        const m = prev.match(/(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*([^;]+)/);
        if (m && SOURCE_PATTERNS.some((s) => s.pattern.test(m[2]))) tainted.add(m[1]);
      }
      const sources = SOURCE_PATTERNS.filter((s) => s.pattern.test(line)).map((s) => s.name);
      for (const v of tainted) {
        if (new RegExp(`\\b${v}\\b`).test(line.split('=').slice(1).join('='))) sources.push(`tainted:${v}`);
      }
      const sanitized = SANITIZER_PATTERN.test(line);
      const deadCode = /^\s*(?:if\s*\(\s*false|return\s*;)/.test(lines[i - 1] ?? '') || /\/\*\s*disabled/.test(line);
      // Constant-argument sinks (insertAdjacentHTML('afterbegin','<style…>'),
      // innerHTML = '<b>static</b>') and known analytics loaders
      // (GTM src = constant https host + id vars) carry no user input.
      const constantOnly = isConstantSink(line, sink.name);
      const trustedLoader = isTrustedLoaderSink(line);
      let reachability;
      if (inStringOnly || deadCode) reachability = 'unreachable';
      else if (trustedLoader) reachability = 'trusted-loader';
      else if (constantOnly) reachability = 'constant-only';
      else if (sanitized) reachability = 'sanitized';
      else if (sources.length) reachability = 'reachable';
      else reachability = 'conditional';
      results.push({
        sink: sink.name, line: i + 1, code: line.trim().slice(0, 200),
        sources, sanitized, reachability,
        note: {
          reachable: 'Source in nearby flow reaches sink without visible sanitizer; browser proof still required.',
          conditional: 'Sink present; source linkage not visible in nearby lines (manual trace / browser proof).',
          sanitized: 'Sanitizer/encoder on sink line; verify sanitizer config instead of claiming XSS.',
          unreachable: 'Sink in comment/string/dead code; not a finding.',
          'constant-only': 'Sink called with constant only; no input reaches it on this line.',
          'trusted-loader': 'Known analytics/tag loader: constant https host + id variables only; not a DOM XSS sink flow.',
        }[reachability],
      });
    }
  });
  return results;
}

/* ---------------- Encoding / context differential ---------------- */

/**
 * Compare baseline vs probe response around the marker: which structural
 * characters survive raw AT the marker, and in what context the marker sits.
 * Differential verdict prevents "reflected => vulnerable" leaps.
 */
export function encodingDifferential({ baseline = '', probeResponse = '', marker, probeChars = ['<', '>', '"', "'", '`', '/', '='] }) {
  const idx = String(probeResponse).indexOf(marker);
  if (idx === -1) {
    return { reflected: false, verdict: 'not-reflected', survivedRaw: [], encoded: [], context: null,
      note: 'Marker absent from probe response; no reflection evidence.' };
  }
  // Measure only the probe tail: stop before the page's own closing tags,
  // whose raw < > would otherwise fake structural survival.
  const window = String(probeResponse).slice(idx, idx + marker.length + 60)
    .split(/<\/(?:div|p|span|td|li|h1|h2|body|html|textarea|title)>/i)[0];
  const survivedRaw = probeChars.filter((c) => window.includes(c));
  const encodedForms = { '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
  const encoded = probeChars.filter((c) => encodedForms[c] && window.includes(encodedForms[c]));
  const before = String(probeResponse).slice(Math.max(0, idx - 200), idx);
  let context = 'html-text';
  if (/<script[^>]*>[^<]*$/.test(before)) context = 'script';
  else if (/<style[^>]*>[^<]*$/.test(before)) context = 'style';
  else if (/<!--[^>]*$/.test(before)) context = 'html-comment';
  else if (/<[^>]*=\s*["'][^"']*$/.test(before)) context = 'attribute-quoted';
  else if (/<[^>]*=\s*[^\s"'>]*$/.test(before)) context = 'attribute-unquoted';
  else if (/<textarea[^>]*>[^<]*$/.test(before)) context = 'textarea';
  const markupCapable = ['html-text', 'attribute-unquoted', 'script'].includes(context)
    && survivedRaw.includes('<') && survivedRaw.includes('>');
  const verdict = markupCapable ? 'markup-capable'
    : encoded.length && !survivedRaw.includes('<') ? 'encoded-safe'
      : context === 'html-comment' || context === 'textarea' ? 'inert-context'
        : 'reflected-only';
  return {
    reflected: true, context, survivedRaw, encoded, verdict,
    baselineHasMarker: String(baseline).includes(marker),
    note: {
      'markup-capable': 'Structural characters survive raw in a markup-capable context; browser execution proof still separates HTML Injection from XSS.',
      'encoded-safe': 'Structural characters are encoded at the marker; reflection is not injection.',
      'inert-context': 'Marker lands in comment/textarea context; breakout characters must be proven separately.',
      'reflected-only': 'Marker reflected without proven structural survival; informational only.',
    }[verdict],
  };
}

/* ---------------- Server-side evidence classification ---------------- */

export function classifySstiEvidence(obs = {}) {
  // obs: { fingerprint, delimiterConsumed, expressionEvaluated, resultValue,
  //        expectedValue, objectAccess, sandboxEscape, errorLeaksEngine }
  if (obs.sandboxEscape || obs.objectAccess) {
    return { classification: 'CONFIRMED', severity: 'high', proofType: 'sandbox-escape',
      note: 'Template object/sandbox access proven in lab; RCE claim still needs command-execution proof.' };
  }
  if (obs.expressionEvaluated && obs.resultValue !== undefined && String(obs.resultValue) === String(obs.expectedValue)) {
    return { classification: 'CONFIRMED', severity: 'medium', proofType: 'expression-evaluation',
      note: 'Unique arithmetic expression evaluated by server template; proves SSTI compilation, not RCE. Severity stays medium without sandbox-escape proof.' };
  }
  if (obs.delimiterConsumed || obs.errorLeaksEngine) {
    return { classification: 'POTENTIAL', severity: 'low', proofType: 'delimiter-behavior',
      note: 'Delimiters consumed or engine error leaked; evaluation not yet proven.' };
  }
  if (obs.fingerprint) {
    return { classification: 'INFO', severity: 'info', proofType: 'fingerprint',
      note: 'Engine fingerprint only; most apps render templates safely with user data as variables.' };
  }
  return { classification: 'FALSE POSITIVE', severity: 'info', proofType: 'none',
    note: 'Probe shown literally / no template behavior observed.' };
}

export function classifySqliEvidence(obs = {}) {
  // obs: { errorFingerprint, booleanDifferential, booleanReproduced,
  //        parameterizedBound, timingDeltaMs, operatorDifferential }
  if (obs.parameterizedBound) {
    return { classification: 'FALSE POSITIVE', severity: 'info', proofType: 'parameterized',
      note: 'Probe bound as data (parameterized query); injection disproven for this parameter.' };
  }
  if (obs.booleanDifferential && obs.booleanReproduced) {
    return { classification: 'CONFIRMED', severity: 'high', proofType: 'boolean-differential',
      note: 'Reproducible true/false response differential in lab; data extraction not attempted or claimed.' };
  }
  if (obs.operatorDifferential) {
    return { classification: 'CONFIRMED', severity: 'high', proofType: 'operator-differential',
      note: 'NoSQL operator object altered query semantics in lab (CWE-943).' };
  }
  if (obs.errorFingerprint) {
    return { classification: 'POTENTIAL', severity: 'medium', proofType: 'error-fingerprint',
      note: 'Verbose DB error confirms query reaches DB; injection not yet proven.' };
  }
  if (obs.timingDeltaMs && obs.timingDeltaMs > 2000) {
    return { classification: 'POTENTIAL', severity: 'medium', proofType: 'timing-only',
      note: 'Timing delta alone never confirms (network jitter); needs boolean/error corroboration.' };
  }
  return { classification: 'FALSE POSITIVE', severity: 'info', proofType: 'none',
    note: 'No differential, error, or operator behavior observed.' };
}
