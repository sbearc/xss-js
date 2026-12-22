/**
 * injection/index.js — registry + orchestrator for all Web Injection modules.
 *
 *   INJECTION_MODULES        all 16 category modules
 *   getInjectionModule(id)   one module or null
 *   analyzeInjections(input) run every module, aggregate findings
 *   validateAllLabs()        local-lab detector validation for every module
 */
import htmlInjection from './html-injection.js';
import cssInjection from './css-injection.js';
import ssti from './ssti.js';
import csti from './csti.js';
import javascriptInjection from './javascript-injection.js';
import svgInjection from './svg-injection.js';
import markdownInjection from './markdown-injection.js';
import xmlInjection from './xml-injection.js';
import jsonInjection from './json-injection.js';
import sqlNosqlInjection from './sql-nosql-injection.js';
import crlfInjection from './crlf-injection.js';
import openRedirect from './open-redirect.js';
import pathTraversal from './path-traversal.js';
import hpp from './hpp.js';
import prototypePollution from './prototype-pollution.js';
import domClobbering from './dom-clobbering.js';
import { fingerprintEngines, inertEngineProbes, ENGINES } from './template-engines.js';
import { FINDING_STATUSES } from './base.js';

export const INJECTION_MODULES = [
  htmlInjection, cssInjection, ssti, csti, javascriptInjection, svgInjection,
  markdownInjection, xmlInjection, jsonInjection, sqlNosqlInjection,
  crlfInjection, openRedirect, pathTraversal, hpp, prototypePollution, domClobbering,
];

export function getInjectionModule(id) {
  return INJECTION_MODULES.find((m) => m.meta.id === id) ?? null;
}

export function analyzeInjections(input = {}) {
  const modules = INJECTION_MODULES.map((m) => m.analyze(input));
  const findings = modules.flatMap((r) => r.findings);
  return {
    tool: 'xss.js (Web Injection Research Toolkit)',
    generatedAt: new Date().toISOString(),
    scope: 'Local lab or explicitly authorized target only. Static analysis: "confirmed" requires researcher-supplied lab execution proof.',
    engines: fingerprintEngines(input.text ?? ''),
    modules,
    findings,
    summary: {
      moduleCount: modules.length,
      findingCount: findings.length,
      byStatus: Object.fromEntries(FINDING_STATUSES.map((s) => [s, findings.filter((f) => f.status === s).length])),
      bySeverity: Object.fromEntries(['critical', 'high', 'medium', 'low', 'info']
        .map((s) => [s, findings.filter((f) => f.severity === s).length])),
    },
  };
}

export function validateAllLabs() {
  const results = INJECTION_MODULES.map((m) => m.validateLab());
  return {
    ok: results.every((r) => r.ok),
    passed: results.filter((r) => r.ok).length,
    total: results.length,
    results,
    note: 'Detector validation on built-in local-lab samples; not confirmation of any real vulnerability.',
  };
}

export { fingerprintEngines, inertEngineProbes, ENGINES };
