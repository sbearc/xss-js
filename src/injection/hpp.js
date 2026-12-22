/** hpp.js — HTTP Parameter Pollution: duplicate parameters, parser differentials (CWE-235). */
import { defineModule } from './base.js';

export default defineModule({
  id: 'hpp', name: 'HTTP Parameter Pollution', cwe: 'CWE-235', severity: 'low',
  description: 'Same parameter supplied multiple times (query/body/array syntax) so front-end validation and back-end logic read different values; also query+body merging differentials.',
  remediation: 'Reject or deterministically normalize duplicate parameters at the edge; use one parser end-to-end; type-check values (string vs array).',
  probe: (m) => m,
  contexts: [
    { name: 'parameter parsing', pattern: /req\.query|URLSearchParams|parse_str|request\.args/ },
    { name: 'array parameter syntax', pattern: /\w+\[\]=|\w+\[\w+\]=/ },
  ],
  sources: [
    { name: 'duplicate-prone parameter', pattern: /id|amount|role|redirect|email|token/i },
  ],
  sinks: [
    { name: 'first/last value ambiguity', pattern: /query\.\w+\[0\]|Array\.isArray\(req\.query/ },
    { name: 'merged params object', pattern: /\{\s*\.\.\.req\.query\s*,\s*\.\.\.req\.body|Object\.assign\(\{\},\s*req\.query/ },
  ],
  sanitizers: [
    { name: 'hpp middleware / duplicate rejection', pattern: /\bhpp\s*\(|duplicate.*param|param.*duplicate/i },
  ],
  detect: ({ sources, input }) => {
    const findings = [];
    if (input.url) {
      const raw = input.url.split('#')[0].split('?')[1] ?? '';
      const counts = {};
      for (const pair of raw.split('&').filter(Boolean)) {
        const name = decodeURIComponent(pair.split('=')[0].replace(/\[\]$/, ''));
        counts[name] = (counts[name] ?? 0) + 1;
      }
      for (const [name, count] of Object.entries(counts)) {
        if (count > 1) findings.push({
          status: 'informational', severity: 'info', title: `Duplicate parameter "${name}" x${count}`,
          evidence: `query string repeats ${name}; parsers differ on first/last/array handling`,
          affectedParameter: `query:${name}`,
        });
      }
    }
    for (const s of sources.filter((x) => /\[\]$/.test(x.name))) {
      findings.push({
        status: 'informational', severity: 'info',
        title: 'Array-syntax parameter', evidence: `${s.type}:${s.name}`,
        affectedParameter: `${s.type}:${s.name}`,
      });
    }
    return findings;
  },
  reproSteps: [
    'In local lab, send the marker parameter twice with different values and log which value each layer (validator, handler, DB) sees.',
    'A differential between validation and use is the finding; identical handling closes it.',
  ],
  labSample: {
    text: 'const role = req.query.role; // HEMKEL_HPP_LAB\nif (Array.isArray(role)) role = role[0];',
    url: 'http://localhost:3000/api?role=user&role=HEMKEL_HPP_LAB',
    marker: 'HEMKEL_HPP_LAB',
    expectation: 'duplicate role parameter => informational (differential unproven) + sink potential',
  },
});
