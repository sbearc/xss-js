import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanDom } from '../src/dom.js';
import { analyzeCsp, detectDefenses } from '../src/filters.js';

test('dom scan: sinks, sources, sanitizers, flow hints', () => {
  const r = scanDom(`
    const q = new URLSearchParams(location.search).get('q');
    document.getElementById('a').innerHTML = q;
    document.getElementById('b').textContent = q;
    eval(location.hash.slice(1));
    el.innerHTML = DOMPurify.sanitize(stored);
  `);
  assert.ok(r.sinks.some((s) => s.name === 'innerHTML assignment'));
  assert.ok(r.sinks.some((s) => s.name === 'eval()'));
  assert.ok(r.sources.some((s) => s.name === 'location.hash'));
  assert.ok(r.sanitizers.some((s) => s.name === 'DOMPurify'));
  assert.ok(r.flowHints.some((h) => h.type === 'variable-flow' && h.variable === 'q'));
  assert.ok(r.flowHints.some((h) => h.type === 'same-line'));
  assert.match(r.verdict, /candidate/);
});

test('dom scan: postMessage without origin check warns; clean code does not confirm safety', () => {
  const r = scanDom(`window.addEventListener('message', e => { el.innerHTML = e.data; });`);
  assert.equal(r.warnings.length, 1);
  const clean = scanDom(`const x = 1; console.log(x);`);
  assert.equal(clean.flowHints.length, 0);
  assert.match(clean.verdict, /not proof of safety/);
});

test('csp analysis flags unsafe-inline and missing directives', () => {
  const weak = analyzeCsp("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'");
  assert.ok(weak.weaknesses.some((w) => w.includes('unsafe-inline')));
  assert.ok(weak.weaknesses.some((w) => w.includes('base-uri')));
  assert.equal(analyzeCsp(null).present, false);
  const strong = analyzeCsp("default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script'");
  assert.deepEqual(strong.weaknesses, []);
});

test('defense detection: sanitizers, escape hatches, blacklist', () => {
  const r = detectDefenses(`
    const clean = DOMPurify.sanitize(html);
    return <div dangerouslySetInnerHTML={{__html: clean}} />;
    value.replace(/<script|onerror/gi, '');
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'">
  `);
  const names = r.signals.map((s) => s.name);
  assert.ok(names.includes('DOMPurify'));
  assert.ok(r.signals.some((s) => s.kind === 'escape-hatch'));
  assert.ok(names.some((n) => n.includes('Blacklist')));
  assert.equal(r.csp.present, true);
});
