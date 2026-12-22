import { test } from 'node:test';
import assert from 'node:assert/strict';
import { INJECTION_MODULES, getInjectionModule, analyzeInjections, validateAllLabs } from '../src/injection/index.js';

const EXPECTED = ['html-injection', 'css-injection', 'ssti', 'csti', 'javascript-injection',
  'svg-injection', 'markdown-injection', 'xml-injection', 'json-injection', 'sql-nosql-injection',
  'crlf-injection', 'open-redirect', 'path-traversal', 'hpp', 'prototype-pollution', 'dom-clobbering'];

test('all 16 injection modules registered with full metadata', () => {
  assert.deepEqual(INJECTION_MODULES.map((m) => m.meta.id), EXPECTED);
  for (const m of INJECTION_MODULES) {
    assert.match(m.meta.cwe, /^CWE-\d+$/, m.meta.id);
    assert.ok(['critical', 'high', 'medium', 'low'].includes(m.meta.severity), m.meta.id);
    assert.ok(m.meta.description.length > 30 && m.meta.remediation.length > 20, m.meta.id);
    assert.ok(m.meta.contexts.length && m.meta.sources.length && m.meta.sinks.length, m.meta.id);
    assert.equal(getInjectionModule(m.meta.id), m);
  }
  assert.equal(getInjectionModule('nope'), null);
});

test('every module marker/probe is inert', () => {
  for (const m of INJECTION_MODULES) {
    const { token, probe, inert } = m.marker();
    assert.equal(inert, true);
    assert.ok(probe.includes(token), m.meta.id);
    assert.doesNotMatch(probe, /alert\s*\(|on\w+\s*=|javascript:|UNION\s+SELECT|OR\s+1\s*=\s*1|\{\{\s*\d+\s*\*\s*\d+/i, m.meta.id);
  }
});

test('every module validates on its local-lab sample', () => {
  const v = validateAllLabs();
  assert.equal(v.total, 16);
  assert.equal(v.passed, 16, JSON.stringify(v.results.filter((r) => !r.ok)));
  assert.equal(v.ok, true);
});

test('finding schema: status/CWE/severity/evidence/parameter/steps/remediation', () => {
  const r = analyzeInjections({
    text: 'db.query("SELECT * FROM u WHERE id = \'" + req.query.id + "\'");',
    url: 'http://localhost:3000/login?next=https://example.invalid/&role=user&role=admin',
  });
  assert.equal(r.summary.moduleCount, 16);
  assert.ok(r.findings.length > 0);
  for (const f of r.findings) {
    assert.ok(['confirmed', 'potential', 'informational'].includes(f.status), JSON.stringify(f));
    assert.match(f.cwe, /^CWE-\d+$/);
    assert.ok(f.severity && f.title && f.remediation);
    assert.ok(Array.isArray(f.reproducibleSteps) && f.reproducibleSteps.length >= 2);
    assert.ok('evidence' in f && 'affectedParameter' in f);
  }
  // Static analysis alone never confirms.
  assert.equal(r.summary.byStatus.confirmed, 0);
  assert.ok(r.findings.some((f) => f.module === 'sql-nosql-injection' && f.status === 'potential'));
  assert.ok(r.findings.some((f) => f.module === 'open-redirect' && f.affectedParameter === 'query:next'));
  assert.ok(r.findings.some((f) => f.module === 'hpp' && /Duplicate parameter "role"/.test(f.title)));
});

test('confirmed requires explicit lab evidence + marker in dangerous context', () => {
  const mod = getInjectionModule('html-injection');
  const input = { text: 'el.innerHTML = comment; // MARKER_LAB', marker: 'MARKER_LAB' };
  assert.equal(mod.analyze(input).statusSummary.confirmed, 0);
  const withEvidence = mod.analyze({ ...input, labEvidence: { executionProof: true, note: 'Lab: marker markup rendered as element in own test page.' } });
  assert.ok(withEvidence.statusSummary.confirmed >= 1);
  // Evidence without marker observation does not confirm.
  const noMarker = mod.analyze({ text: 'el.innerHTML = comment;', marker: 'ABSENT', labEvidence: { executionProof: true } });
  assert.equal(noMarker.statusSummary.confirmed, 0);
});

test('param-level detectors: traversal, crlf, pollution, json operator', () => {
  const r = analyzeInjections({
    url: 'http://localhost:3000/x?file=../lab.txt&next=/home%0d%0aX-Lab:1&name[$ne]=x&__proto__[polluted]=y',
  });
  const byModule = (id) => r.findings.filter((f) => f.module === id && f.status === 'potential');
  assert.ok(byModule('path-traversal').length >= 1);
  assert.ok(byModule('crlf-injection').length >= 1);
  assert.ok(byModule('json-injection').length >= 1);
  assert.ok(byModule('prototype-pollution').length >= 1);
});
