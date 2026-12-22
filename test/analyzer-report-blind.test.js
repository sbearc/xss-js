import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { analyze } from '../src/analyzer.js';
import { toJson, toHtml, escapeHtml } from '../src/report.js';
import { blindPlan, createLocalCollector } from '../src/blind.js';

test('analyzer caps status; never confirms XSS from static analysis', async () => {
  const html = await readFile(new URL('../examples/lab.html', import.meta.url), 'utf8');
  const a = analyze({ html, url: 'http://localhost:3000/search?q=demo#tab=x', marker: 'HEMKEL_XSS_MARKER_DEMO' });
  assert.equal(a.summary.confirmedXss, 0);
  assert.ok(a.reflections.length >= 4, `reflections=${a.reflections.length}`);
  const contexts = new Set(a.reflections.map((r) => r.context));
  assert.ok(contexts.has('html-text') && contexts.has('url-attribute'));
  assert.ok(a.findings.every((f) => ['observed', 'candidate', 'needs-execution-proof'].includes(f.status)));
  assert.ok(a.findings.some((f) => f.title.includes('Hidden input')));
  assert.ok(a.dom.flowHints.length >= 1);
  assert.doesNotThrow(() => JSON.parse(toJson(a)));
});

test('html report escapes everything (report is not an XSS vector)', () => {
  const a = analyze({ html: '<p><img src=x onerror=alert(1)></p>', marker: 'ZZZ' });
  a.findings.push({ status: 'candidate', category: 'x', title: '<script>alert(1)</script>', detail: '"><svg onload=x>', next: 'n' });
  const html = toHtml(a);
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(html.includes('&lt;script&gt;'));
  assert.equal(escapeHtml(`a&<>"'`), 'a&amp;&lt;&gt;&quot;&#39;');
});

test('blind plan: unique marker per field, sends nothing', () => {
  const plan = blindPlan(['name', 'comment']);
  assert.equal(plan.markers.length, 2);
  assert.notEqual(plan.markers[0].marker, plan.markers[1].marker);
  assert.match(plan.reference, /xss\.report/);
  assert.match(plan.reference, /sends nothing|Do not point/);
});

test('local collector binds loopback, logs marker+origin only', async () => {
  const collector = createLocalCollector();
  const addr = await collector.listen(0);
  try {
    assert.equal(addr.address, '127.0.0.1');
    const hit = await fetch(`http://127.0.0.1:${addr.port}/hit?marker=DEMO1&origin=${encodeURIComponent('http://localhost/admin?secret=1')}`);
    assert.equal(hit.status, 204);
    const hits = await (await fetch(`http://127.0.0.1:${addr.port}/hits`)).json();
    assert.equal(hits.length, 1);
    assert.equal(hits[0].marker, 'DEMO1');
    assert.equal(hits[0].origin, 'http://localhost/admin'); // query stripped
    assert.deepEqual(Object.keys(hits[0]).sort(), ['at', 'marker', 'origin']);
  } finally { await collector.close(); }
});
