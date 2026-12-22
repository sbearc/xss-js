import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detectContexts } from '../src/context.js';
import { analyzeUrl, analyzeHeaders } from '../src/inputs.js';
import { inventoryHtml } from '../src/html.js';

const M = 'MARKER_X';
const ctx = (html) => detectContexts(html, M).map((r) => r.context);

test('context detection across output contexts', () => {
  assert.deepEqual(ctx(`<p>${M}</p>`), ['html-text']);
  assert.deepEqual(ctx(`<input value="${M}">`), ['html-attribute-double-quoted']);
  assert.deepEqual(ctx(`<input value='${M}'>`), ['html-attribute-single-quoted']);
  assert.deepEqual(ctx(`<input value=${M}>`), ['html-attribute-unquoted']);
  assert.deepEqual(ctx(`<a href="/p?n=${M}">x</a>`), ['url-attribute']);
  assert.deepEqual(ctx(`<div onclick="go('${M}')">x</div>`), ['event-handler-attribute']);
  assert.deepEqual(ctx(`<script>const x = '${M}';</script>`), ['script-string']);
  assert.deepEqual(ctx(`<title>${M}</title>`), ['rcdata-title']);
  assert.deepEqual(ctx(`<textarea>${M}</textarea>`), ['rcdata-textarea']);
  assert.deepEqual(ctx(`<!-- ${M} -->`), ['html-comment']);
  assert.deepEqual(ctx(`<p>{{${M}}}</p>`), ['template-expression']);
  assert.deepEqual(ctx('<p>nothing</p>'), []);
});

test('url analysis: path, query, fragment params', () => {
  const r = analyzeUrl('http://localhost:3000/a/b?q=%3Cdemo%3E&x=1#tab=profile&y=2');
  assert.deepEqual(r.pathSegments.map((s) => s.value), ['a', 'b']);
  assert.equal(r.query[0].name, 'q');
  assert.ok(r.query[0].encoding.layers.includes('percent-encoding'));
  assert.deepEqual(r.fragmentParams.map((p) => p.name), ['tab', 'y']);
  assert.throws(() => analyzeUrl('not a url'), /Invalid URL/);
});

test('header analysis flags interesting headers', () => {
  const r = analyzeHeaders('Referer: http://localhost/\nX-Custom: 1\nUser-Agent: lab');
  assert.equal(r.find((h) => h.name === 'Referer').interesting, true);
  assert.equal(r.find((h) => h.name === 'X-Custom').interesting, false);
  assert.equal(analyzeHeaders({ Host: 'localhost' })[0].interesting, true);
});

test('html inventory: forms, hidden inputs, fields, handlers', () => {
  const inv = inventoryHtml(`<form action="/s" method="post">
    <input type="text" name="q" value="demo">
    <input type="hidden" name="csrf" value="tok">
    <textarea name="comment"></textarea>
    <button type="submit" onclick="go()">Go</button></form>
    <a href="/p?n=1">p</a>`);
  assert.equal(inv.forms[0].method, 'post');
  assert.deepEqual(inv.hiddenInputs.map((f) => f.name), ['csrf']);
  assert.ok(inv.fields.some((f) => f.element === 'textarea' && f.name === 'comment'));
  assert.deepEqual(inv.inlineHandlers.map((h) => h.attribute), ['onclick']);
  assert.ok(inv.urlAttributes.some((u) => u.attribute === 'href'));
});
