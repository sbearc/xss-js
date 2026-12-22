/** prototype-pollution.js — DETECTION: __proto__/constructor.prototype into merges (CWE-1321). */
import { defineModule } from './base.js';

const POLLUTION_KEY = /__proto__|constructor\s*(?:\.|\[)["']?\s*prototype|\["__proto__"\]/;

export default defineModule({
  id: 'prototype-pollution', name: 'Prototype Pollution (detection)', cwe: 'CWE-1321', severity: 'high',
  description: 'Detection of user-controlled keys (__proto__, constructor.prototype) reaching deep merge/assign/set operations, and pollution-shaped JSON/query input.',
  remediation: 'Block __proto__/constructor/prototype keys at parse; use Map/null-prototype objects; schema-validate; freeze prototypes in sensitive services; update merge libraries.',
  probe: (m) => `{"${m}":"${m}"}`,
  contexts: [
    { name: 'deep merge / extend', pattern: /merge\s*\(|extend\s*\(|defaultsDeep|assignIn/ },
    { name: 'json body parsing', pattern: /JSON\.parse|bodyParser|express\.json/ },
  ],
  sources: [
    { name: 'request body/query object', pattern: /req\.(?:body|query)|JSON\.parse/ },
    { name: 'pollution key in input', pattern: POLLUTION_KEY },
  ],
  sinks: [
    { name: 'lodash merge/extend with input', pattern: /_\.(?:merge|extend|defaultsDeep|set)\s*\([^)]*(?:req|input|body|query)/ },
    { name: 'Object.assign with input', pattern: /Object\.assign\s*\([^)]*(?:req\.body|input|parsed)/ },
    { name: 'recursive merge function', pattern: /function\s+\w*[Mm]erge|deepMerge|deepExtend/ },
    { name: 'bracket set with user key', pattern: /\w+\[\s*(?:key|k|prop|input)\s*\]\s*=/ },
  ],
  sanitizers: [
    { name: 'proto key blocklist', pattern: /__proto__.*(?:delete|block|reject|filter)|blockedKeys|forbiddenKeys/ },
    { name: 'null-prototype object', pattern: /Object\.create\(null\)/ },
    { name: 'schema validation', pattern: /zod|joi\.|ajv/ },
  ],
  detect: ({ text, sources }) => {
    const findings = [];
    if (POLLUTION_KEY.test(text)) findings.push({
      status: 'potential', title: 'Pollution-shaped key present in analyzed input/code',
      evidence: 'contains __proto__ or constructor.prototype path',
    });
    for (const s of sources.filter((x) => POLLUTION_KEY.test(x.name) || POLLUTION_KEY.test(String(x.value)))) {
      findings.push({
        status: 'potential', title: 'Pollution key in parameter',
        evidence: `${s.type}:${s.name}`, affectedParameter: `${s.type}:${s.name}`,
      });
    }
    return findings;
  },
  reproSteps: [
    'In local lab, merge a marker object containing a harmless unique key via the suspected path and check Object.prototype in a fresh object.',
    'Pollution proof = marker key visible on {} after merge, in your lab process only; then remove it and patch key filtering.',
  ],
  labSample: {
    text: 'const _ = require("lodash");\n_.merge({}, JSON.parse(req.body)); // HEMKEL_PP_LAB {"__proto__":{"polluted":"HEMKEL_PP_LAB"}}',
    marker: 'HEMKEL_PP_LAB',
    expectation: 'merge sink + __proto__ key => potential',
  },
});
