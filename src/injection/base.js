/**
 * injection/base.js — shared framework for every Web Injection module.
 *
 * Each category module declares: metadata (CWE, severity, remediation),
 * context patterns, source patterns, sink patterns, sanitizer patterns,
 * an inert marker builder, a local-lab sample, and optionally a custom
 * detector. This factory turns that declaration into a uniform module API:
 *
 *   mod.meta                    category metadata
 *   mod.marker()                inert safe-test marker/probe for the category
 *   mod.analyze(input)          -> { module, contexts, sources, sinks,
 *                                   sanitizers, encoding, findings }
 *   mod.validateLab()           -> runs analyze() on the built-in local-lab
 *                                   sample; proves the DETECTOR works locally
 *                                   (this validates detection, not a vuln)
 *
 * Finding status discipline:
 *   informational — defense/encoding/context fact worth recording
 *   potential     — pattern that needs manual tracing + lab proof
 *   confirmed     — ONLY when the researcher supplies explicit lab evidence
 *                   (input.labEvidence = { executionProof: true, note })
 *                   AND the marker is observed in a dangerous context.
 *                   Static analysis alone can never produce "confirmed".
 *
 * Input shape: { text, url, headers, marker, labEvidence }
 *   text    — page/source/response body to analyze (local file content)
 *   url     — URL string for parameter/source mapping (parsed, never fetched)
 *   headers — "Name: value" text block or object
 * Nothing here touches the network.
 */
import { describeEncoding } from '../encoding.js';
import { analyzeUrl, analyzeHeaders } from '../inputs.js';
import { generateMarker } from '../marker.js';
import { stripComments, downgradeSeverity } from '../evidence.js';
import { isConstantSink, isTrustedLoaderSink } from '../dom.js';

// Generic sanitizer/encoder signals: sink on same line => informational, not potential.
const GENERIC_SANITIZER = /DOMPurify\.sanitize|sanitizeHtml|escapeHtml|escapeHTML|he\.encode|_\.escape|CSS\.escape|encodeURIComponent|rehype-sanitize|\besc\(/;
// Constant-only sink calls carry no input: eval('1+1'), SQL concat of literals.
const CONSTANT_SINK = /\beval\s*\(\s*(['"`])[^'"`]*\1\s*\)|(?:SELECT|INSERT|UPDATE|DELETE)[^;\n]*['"`]\s*\+\s*['"`][^'"`]*['"`]\s*[;)]|\.cssText\s*=\s*(['"])[^'"]*\2/i;

export const FINDING_STATUSES = ['confirmed', 'potential', 'informational'];

function lineHits(text, defs, kind) {
  const hits = [];
  String(text ?? '').split(/\r?\n/).forEach((line, i) => {
    for (const def of defs ?? []) {
      if (def.pattern.test(line)) {
        hits.push({ kind, name: def.name, line: i + 1, code: line.trim().slice(0, 200), lineLength: line.length, note: def.note });
      }
    }
  });
  return hits;
}

export function mapSources(input) {
  const sources = [];
  if (input.url) {
    try {
      const u = analyzeUrl(input.url);
      for (const p of [...u.query, ...u.fragmentParams]) {
        sources.push({ type: p.source, name: p.name, value: p.value, rawValue: p.rawValue, encoding: p.encoding });
      }
      for (const s of u.pathSegments) sources.push({ type: 'path', name: `segment[${s.index}]`, value: s.value, encoding: s.encoding });
    } catch { /* invalid URL is reported by the url command; mapping just skips */ }
  }
  if (input.headers) {
    try {
      for (const h of analyzeHeaders(input.headers)) {
        sources.push({ type: 'header', name: h.name, value: h.value, encoding: h.encoding, interesting: h.interesting });
      }
    } catch { /* ignore malformed headers in mapping */ }
  }
  return sources;
}

export function defineModule(config) {
  const meta = {
    id: config.id, name: config.name, cwe: config.cwe, severity: config.severity,
    description: config.description, remediation: config.remediation,
    contexts: (config.contexts ?? []).map((c) => c.name),
    sources: (config.sources ?? []).map((s) => s.name),
    sinks: (config.sinks ?? []).map((s) => s.name),
    sanitizers: (config.sanitizers ?? []).map((s) => s.name),
  };

  function marker() {
    const token = generateMarker(`HEMKEL_${config.id.replace(/-/g, '_').toUpperCase()}`);
    return { token, probe: config.probe ? config.probe(token) : token, inert: true,
      note: 'Inert marker/probe for local lab or explicitly authorized target only. Measures parsing/encoding/reflection; cannot execute or alter data by itself.' };
  }

  function analyze(input = {}) {
    const text = stripComments(String(input.text ?? ''));
    const sources = mapSources(input);
    const contexts = lineHits(text, config.contexts, 'context');
    const sourceHits = lineHits(text, config.sources, 'source');
    const sinks = lineHits(text, config.sinks, 'sink');
    const sanitizers = lineHits(text, config.sanitizers, 'sanitizer');
    const findings = [];

    const markerInText = input.marker ? text.includes(input.marker) : false;
    const dangerousContext = contexts.length > 0 || sinks.length > 0;
    const labConfirmed = Boolean(input.labEvidence?.executionProof) && markerInText && dangerousContext;

    const push = (f) => findings.push({
      module: config.id, category: config.name, cwe: config.cwe,
      severity: f.severity ?? config.severity, status: f.status,
      title: f.title, evidence: f.evidence ?? null,
      affectedParameter: f.affectedParameter ?? null,
      context: f.context ?? null,
      reproducibleSteps: f.reproducibleSteps ?? config.reproSteps,
      remediation: config.remediation,
    });

    // Sink + (source in code OR mapped input source) => potential.
    // Accuracy gates (v2.3): sanitizer on the sink line or constant-only
    // sink => informational; POTENTIAL severity is one level below the
    // category CONFIRMED severity (never raised on assumption).
    for (const sink of sinks) {
      const linkedSource = (sink.lineLength ?? 0) <= 500 ? (sourceHits.find((s) => s.line === sink.line) ?? null) : null; // same-line source->sink only, never on minified mega-lines
      const missingRequiredContext = config.sinkRequires && !config.sinkRequires.test(text);
      const sanitizedLine = GENERIC_SANITIZER.test(sink.code)
        || sanitizers.some((s) => s.line === sink.line);
      const constantOnly = CONSTANT_SINK.test(sink.code)
        || isConstantSink(sink.code) || isTrustedLoaderSink(sink.code);
      if ((sanitizedLine || constantOnly || missingRequiredContext || (!linkedSource && !(markerInText && (sink.lineLength ?? 0) <= 500))) && !labConfirmed) {
        push({
          status: 'informational', severity: 'info',
          title: `${config.name} sink with ${sanitizedLine ? 'sanitizer on same line' : constantOnly ? 'constant-only input' : !linkedSource ? 'no linked input source' : 'no impact context'}: ${sink.name}`,
          evidence: `line ${sink.line}: ${sink.code} — verify sanitizer configuration; not counted as potential`,
          context: contexts[0]?.name ?? null,
          affectedParameter: linkedSource ? `${linkedSource.type ?? 'code'}:${linkedSource.name}` : null,
        });
        continue;
      }
      push({
        status: labConfirmed ? 'confirmed' : 'potential',
        severity: labConfirmed ? config.severity : downgradeSeverity(config.severity),
        title: `${config.name} sink: ${sink.name}`,
        evidence: `line ${sink.line}: ${sink.code}`,
        context: contexts[0]?.name ?? null,
        affectedParameter: linkedSource ? `${linkedSource.type ?? 'code'}:${linkedSource.name}` : null,
      });
    }
    // Context hit without sink: informational unless marker reflected there.
    if (!sinks.length) {
      for (const ctx of contexts.slice(0, 3)) {
        push({
          status: markerInText ? 'potential' : 'informational',
          severity: markerInText ? downgradeSeverity(config.severity) : 'info',
          title: `${config.name} context: ${ctx.name}`,
          evidence: `line ${ctx.line}: ${ctx.code}`, context: ctx.name,
        });
      }
    }
    for (const san of sanitizers.slice(0, 3)) {
      push({
        status: 'informational', severity: 'info',
        title: `Sanitization/defense signal: ${san.name}`,
        evidence: `line ${san.line}: ${san.code}`,
      });
    }
    // Category-specific detector (param-level checks etc.).
    if (config.detect) {
      for (const f of config.detect({ text, sources, input, markerInText }) ?? []) {
        const status = f.status === 'confirmed' && !labConfirmed ? 'potential' : f.status;
        push({ ...f, status,
          severity: f.severity ?? (status === 'potential' ? downgradeSeverity(config.severity) : undefined) });
      }
    }
    if (labConfirmed) {
      push({
        status: 'confirmed', title: `${config.name} confirmed by supplied lab evidence`,
        evidence: input.labEvidence.note ?? 'Researcher-supplied execution proof in local lab / authorized target.',
        affectedParameter: sources[0] ? `${sources[0].type}:${sources[0].name}` : null,
      });
    }

    return {
      module: config.id, name: config.name, cwe: config.cwe, severity: config.severity,
      contexts, sources: { mapped: sources, inCode: sourceHits }, sinks, sanitizers,
      encoding: {
        markerReflected: markerInText,
        values: sources.map((s) => ({ parameter: `${s.type}:${s.name}`, layers: s.encoding?.layers ?? describeEncoding(s.value).layers })),
      },
      findings,
      statusSummary: Object.fromEntries(FINDING_STATUSES.map((s) => [s, findings.filter((f) => f.status === s).length])),
    };
  }

  function validateLab() {
    const sample = config.labSample;
    const result = analyze({ text: sample.text, url: sample.url, headers: sample.headers, marker: sample.marker });
    const ok = result.findings.some((f) => f.status === 'potential' || f.status === 'confirmed');
    return {
      module: config.id, ok,
      expectation: sample.expectation,
      findings: result.findings.length, statusSummary: result.statusSummary,
      note: 'Local-lab detector validation only: proves this module detects its sample pattern. It does not confirm any real-world vulnerability.',
    };
  }

  return { meta, marker, analyze, validateLab, labSample: config.labSample };
}
