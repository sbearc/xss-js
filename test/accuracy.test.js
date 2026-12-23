import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeInjections, INJECTION_MODULES } from '../src/injection/index.js';
import {
  TAXONOMY, severityFor, assessCsp, analyzeOriginValidation, sinkReachability,
  encodingDifferential, classifySstiEvidence, classifySqliEvidence,
} from '../src/evidence.js';
import { createVulnerableLab } from '../examples/vulnerable-lab.js';
import { verifyWithBrowser } from '../src/browser-verify.js';
import { scanTarget } from '../src/scanner.js';
import { scanDom } from '../src/dom.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const run = promisify(execFile);
const CLI = new URL('../xss.js', import.meta.url).pathname;

const potentials = (text, url = 'http://127.0.0.1/?q=test') =>
  analyzeInjections({ text, url }).findings.filter((f) => f.status === 'potential');

/* Regression: every false positive found in the v2.3 audit */
test('FP regression: sanitized sinks are not potential', () => {
  assert.equal(potentials('<script>el.innerHTML = DOMPurify.sanitize(comment);</script>').length, 0);
  assert.equal(potentials('<script>el.innerHTML = escapeHtml(comment);</script>').length, 0);
  assert.equal(potentials('<script>el.innerHTML = DOMPurify.sanitize(marked.parse(md));</script>').length, 0);
});

test('FP regression: comments, !== operator, constant sinks', () => {
  assert.equal(potentials('// never use innerHTML = userInput\nconst s = 1;').length, 0);
  assert.equal(potentials("<script>if (e.origin !== 'https://trusted.example') return; el.textContent = e.data;</script>").length, 0);
  assert.equal(potentials("<script>const x = eval('1+1');</script>").length, 0);
  assert.equal(potentials("const q = 'SELECT * FROM users WHERE id = ' + '1';").length, 0);
});

test('FP regression: allowlist redirect, JSON spread, clobber form, HPP duplicate', () => {
  assert.equal(potentials('<script>if (allowlist.includes(next)) location.href = next;</script>').length, 0);
  assert.equal(potentials('<script>const cfg = {...defaults, ...JSON.parse(input)};</script>').length, 0);
  assert.equal(potentials("<form id='config'><input name='apiUrl'></form>").length, 0);
  const hpp = analyzeInjections({ text: 'x', url: 'http://127.0.0.1/?a=1&a=2' })
    .findings.filter((f) => f.module === 'hpp');
  assert.ok(hpp.every((f) => f.status !== 'potential'), 'duplicate param alone must not be potential');
});

test('FP regression: cot.gg minified mega-line, constant cssText, plain id, absent SSTI probe', () => {
  // Constant cssText safe-area probe: 'css' inside cssText is not a source.
  assert.equal(potentials('<script>e.style.cssText="position:fixed;top:0;visibility:hidden";</script>')
    .filter((f) => f.module === 'css-injection').length, 0);
  // Plain layout id is not clobbering, even with innerHTML elsewhere.
  assert.equal(potentials('<aside class="rail" id="rail"></aside><script>el.innerHTML = x;</script>')
    .filter((f) => f.module === 'dom-clobbering').length, 0);
  // Minified mega-line: source words and sink words co-occur by chance.
  const mega = '<script>' + 'var id=1,search=2;'.repeat(40) + "db.query('SELECT * FROM u WHERE id=' + req.query.id);</script>";
  assert.ok(mega.length > 500);
  assert.equal(potentials(mega).filter((f) => f.module === 'sql-nosql-injection').length, 0);
  // SSTI: delimiter absent because probe never reflected is not consumption.
  assert.equal(classifySstiEvidence({ delimiterConsumed: false }).classification, 'FALSE POSITIVE');
});

test('true positives still detected, potential severity downgraded', () => {
  const html = potentials('<script>el.innerHTML = location.hash;</script>');
  assert.ok(html.some((f) => f.module === 'html-injection' && f.severity === 'low'));
  const sql = potentials("db.query('SELECT * FROM u WHERE id=' + req.query.id);");
  assert.ok(sql.some((f) => f.module === 'sql-nosql-injection' && f.severity === 'medium'));
});

test('taxonomy: CWE + severity discipline for every category/module', () => {
  const expectedCwe = {
    'html-injection': 'CWE-79', 'css-injection': 'CWE-79', ssti: 'CWE-1336', csti: 'CWE-79',
    'javascript-injection': 'CWE-94', 'svg-injection': 'CWE-79', 'markdown-injection': 'CWE-79',
    'xml-injection': 'CWE-91', 'json-injection': 'CWE-74', 'sql-nosql-injection': 'CWE-89',
    'crlf-injection': 'CWE-113', 'open-redirect': 'CWE-601', 'path-traversal': 'CWE-22',
    hpp: 'CWE-235', 'prototype-pollution': 'CWE-1321', 'dom-clobbering': 'CWE-79',
  };
  assert.equal(INJECTION_MODULES.length, 16);
  for (const mod of INJECTION_MODULES) {
    assert.equal(mod.meta.cwe, expectedCwe[mod.meta.id], mod.meta.id);
    assert.ok(['low', 'medium', 'high'].includes(mod.meta.severity), mod.meta.id);
  }
  // No severity inflation: HTML/CSS confirmed = medium, potential = low, FP = info.
  assert.equal(severityFor('HTML INJECTION', 'CONFIRMED'), 'medium');
  assert.equal(severityFor('HTML INJECTION', 'POTENTIAL'), 'low');
  assert.equal(severityFor('CSS INJECTION', 'CONFIRMED'), 'medium');
  assert.equal(severityFor('REFLECTED XSS', 'CONFIRMED'), 'high');
  assert.equal(severityFor('REFLECTED XSS', 'FALSE POSITIVE'), 'info');
  assert.equal(severityFor('CSP', 'CONFIRMED'), 'low');
  assert.equal(TAXONOMY.SSTI.confirmedSeverity, 'medium', 'SSTI compilation != RCE severity');
});

test('CSP assessment grades and inline blocking', () => {
  assert.equal(assessCsp(null).grade, 'absent');
  assert.equal(assessCsp(null).severity, 'low');
  const strong = assessCsp("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'");
  assert.equal(strong.blocksInlineScript, true);
  assert.ok(['strong', 'moderate'].includes(strong.grade));
  const weak = assessCsp("script-src 'unsafe-inline' 'unsafe-eval' *");
  assert.equal(weak.grade, 'weak');
  assert.equal(weak.blocksInlineScript, false);
  assert.ok(weak.issues.length >= 3);
});

test('origin validation analysis: strict vs weak vs none', () => {
  assert.equal(analyzeOriginValidation(
    "window.addEventListener('message', e => { if (e.origin !== 'https://trusted.example') return; });").classification, 'strict');
  assert.equal(analyzeOriginValidation(
    "window.addEventListener('message', e => { if (!e.origin.includes('trusted')) return; el.innerHTML = e.data; });").classification, 'weak');
  assert.equal(analyzeOriginValidation(
    "window.addEventListener('message', e => { el.innerHTML = e.data; });").classification, 'none');
  assert.equal(analyzeOriginValidation('const x = 1;').classification, 'no-listener');
});

test('sink reachability classification', () => {
  const r = sinkReachability(`
    el.innerHTML = location.hash;
    el2.innerHTML = DOMPurify.sanitize(x);
    // el3.innerHTML = y;
    const s = 'innerHTML = ';
    eval('1+1');
    el4.innerHTML = someVar;
  `);
  const byLine = Object.fromEntries(r.map((x) => [x.line, x.reachability]));
  assert.equal(byLine[2], 'reachable');
  assert.equal(byLine[3], 'sanitized');
  assert.equal(byLine[6], 'constant-only');
  assert.equal(byLine[7], 'conditional');
  assert.ok(!r.some((x) => x.line === 4), 'comment sink excluded');
});

test('encoding/context differential verdicts', () => {
  const marker = 'HEMKEL_DIFF_1';
  const raw = encodingDifferential({ probeResponse: `<div>${marker} " ' < ></div>`, marker });
  assert.equal(raw.verdict, 'markup-capable');
  const enc = encodingDifferential({ probeResponse: `<div>${marker} &quot; &#39; &lt; &gt;</div>`, marker });
  assert.equal(enc.verdict, 'encoded-safe');
  const comment = encodingDifferential({ probeResponse: `<!-- ${marker} -->`, marker });
  assert.equal(comment.verdict, 'inert-context');
  assert.equal(encodingDifferential({ probeResponse: '<div>none</div>', marker }).verdict, 'not-reflected');
});

test('server-side evidence classification: SSTI and SQLi', () => {
  assert.equal(classifySstiEvidence({ fingerprint: true }).classification, 'INFO');
  const ssti = classifySstiEvidence({ expressionEvaluated: true, resultValue: 49, expectedValue: 49 });
  assert.equal(ssti.classification, 'CONFIRMED');
  assert.equal(ssti.severity, 'medium', 'evaluation alone must not claim RCE severity');
  assert.equal(classifySstiEvidence({ sandboxEscape: true }).severity, 'high');
  assert.equal(classifySqliEvidence({ errorFingerprint: true }).classification, 'POTENTIAL');
  assert.equal(classifySqliEvidence({ timingDeltaMs: 5000 }).classification, 'POTENTIAL');
  assert.equal(classifySqliEvidence({ booleanDifferential: true, booleanReproduced: true }).classification, 'CONFIRMED');
  assert.equal(classifySqliEvidence({ parameterizedBound: true }).classification, 'FALSE POSITIVE');
});

async function withLab(fn) {
  const lab = createVulnerableLab();
  const addr = await lab.listen(0);
  try { return await fn(`http://127.0.0.1:${addr.port}`); }
  finally { await lab.close(); }
}

test('browser: XSS CONFIRMED only with execution proof; CSP route splits HTML vs XSS', async (t) => {
  await withLab(async (base) => {
    const vuln = await verifyWithBrowser(`${base}/?q=test`, { getParams: [{ name: 'q' }], html: '', csp: null }, {});
    if (!vuln.available) return t.skip(`Chromium unavailable: ${vuln.reason}`);
    const byCat = Object.fromEntries(vuln.records.map((r) => [r.category, r]));
    assert.equal(byCat['REFLECTED XSS'].classification, 'CONFIRMED');
    assert.equal(byCat['REFLECTED XSS'].proofType, 'execution');
    assert.equal(byCat['REFLECTED XSS'].severity, 'high');
    assert.equal(byCat['HTML INJECTION'].classification, 'CONFIRMED');
    assert.equal(byCat['HTML INJECTION'].severity, 'medium');
    assert.equal(byCat['DOM XSS'].proofType, 'execution');
    assert.equal(byCat['POSTMESSAGE XSS'].proofType, 'execution');

    const csp = await verifyWithBrowser(`${base}/csp?q=test`,
      { getParams: [{ name: 'q' }], html: '', csp: "default-src 'self'; script-src 'self'" }, {});
    const cspByCat = Object.fromEntries(csp.records.map((r) => [r.category, r]));
    assert.equal(cspByCat['HTML INJECTION'].classification, 'CONFIRMED', 'markup still proven under CSP');
    assert.equal(cspByCat['REFLECTED XSS'].classification, 'POTENTIAL', 'CSP-blocked execution must not confirm XSS');
    assert.match(cspByCat['REFLECTED XSS'].evidence, /CSP/);
    assert.equal(csp.browserClosed, true);
  });
});

test('scanner lab: SSTI/SQLi server-side classification on fixtures', async () => {
  await withLab(async (base) => {
    const ssti = await scanTarget(`${base}/ssti?name=test`, { timeout: 5000 });
    const sstiFinding = ssti.findings.find((f) => f.category === 'SSTI' && f.classification === 'CONFIRMED');
    assert.ok(sstiFinding, JSON.stringify(ssti.findings.map((f) => [f.category, f.classification])));
    assert.equal(sstiFinding.severity, 'medium');

    const sqli = await scanTarget(`${base}/sqli?id=1`, { timeout: 5000 });
    const sqliFinding = sqli.findings.find((f) => f.category === 'SQL INJECTION' && f.classification === 'CONFIRMED');
    assert.ok(sqliFinding, JSON.stringify(sqli.findings.map((f) => [f.category, f.classification])));
    assert.equal(sqliFinding.severity, 'high');
  });
});

test('scanner passive: no server-side probes, no VULN', async () => {
  await withLab(async (base) => {
    const r = await scanTarget(`${base}/ssti?name=test`, { timeout: 5000, passive: true });
    assert.equal(r.summary.VULN, 0);
    assert.ok(!r.findings.some((f) => f.classification === 'CONFIRMED'));
  });
});

test('one command runs everything: --url alone verifies + reports', async (t) => {
  await withLab(async (base) => {
    const { stdout, stderr } = await run('node', [CLI, '--url', `${base}/?q=test`, '--no-color'],
      { env: { ...process.env, NO_COLOR: '1' }, timeout: 90000 });
    if (/Chromium unavailable/.test(stdout)) return t.skip('Chromium unavailable');
    assert.match(stdout, /classification=CONFIRMED/, 'browser verification must run without extra flags');
    assert.match(stderr, /Reports: reports\/report\.json/);
  });
});

test('json injection: plain path segments are not operator-shaped', async () => {
  const { analyzeInjections } = await import('../src/injection/index.js');
  const r = analyzeInjections({ text: '<html></html>', url: 'https://xss-game.appspot.com/level1/frame' });
  const json = r.findings.filter((f) => f.category === 'JSON INJECTION' && f.status === 'potential');
  assert.equal(json.length, 0, JSON.stringify(json));
});

test('FP regression: paydo georedirect constant insertAdjacentHTML + GTM loader', () => {
  const code = [
    "var o = 'head';",
    "var q = new URLSearchParams(location.search).get('q');",
    "var i = 'GTM-XXXX'; var dl = 'dataLayer';",
    `g.getElementsByTagName(o)[0].insertAdjacentHTML('afterbegin','<style id="georedirect1761222460213style">body{opacity:0.0 !important;}</style>');`,
    `g.getElementsByTagName(o)[0].insertAdjacentHTML('afterbegin','<style id="georedirect1779356674487style">body{opacity:0.0 !important;}</style>');`,
    "j.src = 'https://www.googletagmanager.com/gtm.js?id=' + i + dl;",
    "j2.src = 'https://www.googletagmanager.com/gtag/js?id=' + i;",
  ].join('\n');
  // No source->sink flow hint: constant args + trusted loader only.
  assert.equal(scanDom(code).flowHints.length, 0, JSON.stringify(scanDom(code).flowHints));
  assert.equal(potentials(`<script>${code}</script>`).length, 0);
  const reach = sinkReachability(code);
  assert.ok(reach.filter((r) => r.sink === 'insertAdjacentHTML')
    .every((r) => r.reachability === 'constant-only'), JSON.stringify(reach));
  assert.ok(reach.filter((r) => r.sink === 'element.src/href')
    .every((r) => r.reachability === 'trusted-loader'), JSON.stringify(reach));
  // True positives survive: user source into the same sinks stays a hint.
  const tp = scanDom("var q = new URLSearchParams(location.search).get('q');\nel.insertAdjacentHTML('beforeend', q);\nel.innerHTML = location.hash;");
  assert.ok(tp.flowHints.some((h) => h.sink === 'insertAdjacentHTML'));
  assert.ok(tp.flowHints.some((h) => h.sink === 'innerHTML assignment'));
  // Trusted host with a real source in the tail is not a trusted loader.
  const evilTail = sinkReachability("j.src = 'https://www.googletagmanager.com/gtm.js?id=' + location.hash;");
  assert.ok(!evilTail.some((r) => r.reachability === 'trusted-loader'));
});

test('FP regression generic: constant sinks + analytics loaders on any site', () => {
  const code = [
    "var q = new URLSearchParams(location.search).get('q');",
    "el.innerHTML = '<div class=\"banner123456789\">Sale</div>';",
    "el.outerHTML = '<section>static</section>';",
    "document.write('<p>cookie notice</p>');",
    "eval('1+1');",
    "box.insertAdjacentHTML('beforeend', '<style>.x{opacity:1}</style>');",
    "s.src = 'https://connect.facebook.net/en_US/fbevents.js?id=' + pixelId;",
    "h.src = 'https://static.hotjar.com/c/hotjar-' + siteId + '.js';",
    "a.src = 'https://cdn.segment.com/analytics.js/v1/' + writeKey + '/analytics.min.js';",
    "p.src = 'https://plausible.io/js/script.js';",
  ].join('\n');
  assert.equal(scanDom(code).flowHints.length, 0, JSON.stringify(scanDom(code).flowHints));
  assert.equal(potentials(`<script>${code}</script>`, 'https://shop.example.test/').length, 0);
  // Same sinks with a real source stay flow hints, on any site.
  const tp = scanDom("var q = location.hash;\nel.innerHTML = q;\ndocument.write(location.search);");
  assert.ok(tp.flowHints.length >= 2, JSON.stringify(tp.flowHints));
});
