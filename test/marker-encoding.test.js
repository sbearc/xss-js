import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateMarker, inertPolyglot, templateProbe, findMarkers } from '../src/marker.js';
import { describeEncoding, survivalMatrix } from '../src/encoding.js';
import { CATEGORIES, getCategory } from '../src/categories.js';

test('marker is unique, prefixed, and validated', () => {
  const a = generateMarker(); const b = generateMarker('LAB');
  assert.match(a, /^HEMKEL_XSS_[0-9A-F]{12}$/);
  assert.match(b, /^LAB_[0-9A-F]{12}$/);
  assert.notEqual(generateMarker(), generateMarker());
  assert.throws(() => generateMarker('bad prefix!'), /Invalid marker prefix/);
});

test('inert polyglot carries punctuation but nothing executable', () => {
  const p = inertPolyglot('MARKER1');
  for (const ch of ['"', "'", '`', '<', '>', '/', '=', '&', ';']) assert.ok(p.includes(ch), ch);
  assert.doesNotMatch(p, /script|svg|img|on\w+\s*=|javascript:|alert|eval/i);
  assert.equal(templateProbe('M'), '{{M}}');
  assert.deepEqual(findMarkers('a M b M', 'M'), [2, 6]);
});

test('encoding layers detected', () => {
  assert.ok(describeEncoding('%3Cdemo%3E').layers.includes('percent-encoding'));
  assert.ok(describeEncoding('%253C').layers.includes('double-percent-encoding'));
  assert.ok(describeEncoding('&lt;demo&gt;').layers.includes('html-entities'));
  assert.ok(describeEncoding('\\u003c').layers.includes('unicode-escapes'));
  assert.equal(describeEncoding('a+b').decodedOnce, 'a b');
});

test('survival matrix distinguishes raw vs encoded vs stripped', () => {
  const m = survivalMatrix('M " < > /', 'M &quot; &lt; > ');
  const by = Object.fromEntries(m.rows.map((r) => [r.char, r.status]));
  assert.equal(by['"'], 'html-entity-encoded');
  assert.equal(by['<'], 'html-entity-encoded');
  assert.equal(by['>'], 'survived-raw');
  assert.equal(by['/'], 'stripped-or-transformed');
  assert.match(m.summary.interpretation, /do not both survive|NOT proof/);
});

test('all 9 categories documented with evidence rules', () => {
  assert.deepEqual(CATEGORIES.map((c) => c.id),
    ['reflected', 'stored', 'dom-based', 'blind', 'self', 'mutation', 'csti', 'html-injection', 'context-based']);
  for (const c of CATEGORIES) {
    for (const k of ['flow', 'safeTest', 'evidenceRequired', 'remediation']) assert.ok(c[k]?.length > 20, `${c.id}.${k}`);
    assert.ok(c.entryPoints.length && c.contexts.length && c.falsePositives.length, c.id);
  }
  assert.match(getCategory('blind').safeTest, /never sends|collector you own/i);
  assert.equal(getCategory('nope'), null);
});
