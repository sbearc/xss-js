import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import {
  contextFixtures, adaptivePairs, hoistingFixtures, verifyWithBrowser,
} from '../src/browser-verify.js';
import { scanTarget } from '../src/scanner.js';

test('jlajara fixtures present: js-expression, short flag, adaptive pairs, hoisting', () => {
  const fixtures = contextFixtures('HEMKEL_TEST_12345678');
  const contexts = fixtures.map((f) => f.context);
  for (const c of ['js-expr-comma', 'js-expr-minus', 'js-expr-plus', 'short-svg']) {
    assert.ok(contexts.includes(c), c);
  }
  const short = fixtures.find((f) => f.context === 'short-svg');
  assert.ok(short.probe.length < 45, short.probe);
  assert.deepEqual(adaptivePairs(['b', 'svg', 'blockquote'], ['oncontextmenu', 'onmouseout']),
    [{ tag: 'b', event: 'oncontextmenu' }, { tag: 'b', event: 'onmouseout' },
     { tag: 'blockquote', event: 'onmouseout' }, { tag: 'blockquote', event: 'oncontextmenu' }]);
  assert.ok(hoistingFixtures('startTimer', 'M').every((f) => f.probe.includes('startTimer')));
  assert.deepEqual(hoistingFixtures('bad-name!', 'M'), []);
});

async function withServer(fn) {
  const server = createServer((req, res) => {
    let u;
    try { u = new URL(req.url, 'http://127.0.0.1'); }
    catch { u = { pathname: String(req.url).split('?')[0], searchParams: new URLSearchParams() }; }
    const q = u.searchParams.get('q') ?? '';
    const html = (body) => res.writeHead(200, { 'content-type': 'text/html' }).end(body);
    if (u.pathname === '/handler') {
      html(`<html><body onload="startTimer('${q}')"><script>function startTimer(x){}</script></body></html>`);
    } else if (u.pathname === '/fragattr') {
      html(`<html><body><div id="out"></div><script>
        document.getElementById('out').innerHTML = "<img src='/static/cloud" + location.hash.slice(1) + ".jpg' />";
      </script></body></html>`);
    } else if (u.pathname === '/scriptsrc') {
      html(`<html><body><script>
        if (/^https?:\\/\\//.test(location.hash.slice(1)) || location.hash.startsWith('#data:')) {
          const s = document.createElement('script');
          s.src = location.hash.slice(1);
          document.body.appendChild(s);
        }
      </script></body></html>`);
    } else if (u.pathname === '/hoist') {
      html(`<html><body><script>undefinedFn('${q}');</script></body></html>`);
    } else if (u.pathname === '/redirect') {
      const next = u.searchParams.get('next') ?? '/';
      html(`<html><body><a href="${next}">Next</a></body></html>`);
    } else if (u.pathname === '/adaptive') {
      const filtered = q
        .replace(/<\/?(svg|img|details|marquee|body|input|video|math|form|a|script)[^>]*>/gi, '')
        .replace(/\bon(load|error|toggle|start|focus|click|mouseover)\s*=/gi, 'data-blocked=');
      html(`<html><body><div>${filtered}</div></body></html>`);
    } else if (u.pathname === '/short') {
      html(`<html><body><form method="get"><input name="q" maxlength="40"></form><div>${q.slice(0, 40)}</div></body></html>`);
    } else if (u.pathname === '/jsrecon') {
      html(`<html><body><script>const ws = new WebSocket('ws://192.168.1.1:8080');</script></body></html>`);
    } else {
      res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>nf</body></html>');
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try { return await fn(`http://127.0.0.1:${server.address().port}`); }
  finally { server.closeAllConnections?.(); await new Promise((r) => server.close(r)); }
}

const confirmed = (r, cat) => r.records?.some((x) => x.category === cat && x.classification === 'CONFIRMED');

test('jlajara lab: inline handler js-expression + fragment attr-breakout + script-src data', async (t) => {
  await withServer(async (base) => {
    const handler = await verifyWithBrowser(`${base}/handler?q=1000`, { getParams: [{ name: 'q' }], pathFixtures: false }, { timeout: 8000 });
    if (!handler.available) return t.skip(`Chromium unavailable: ${handler.reason}`);
    assert.ok(confirmed(handler, 'REFLECTED XSS'), JSON.stringify(handler.records.map((r) => [r.category, r.classification])));

    const frag = await verifyWithBrowser(`${base}/fragattr`, { getParams: [], pathFixtures: false }, { timeout: 8000 });
    assert.ok(confirmed(frag, 'DOM XSS'), JSON.stringify(frag.records.map((r) => [r.category, r.classification, r.detail?.variant])));

    const gadget = await verifyWithBrowser(`${base}/scriptsrc`, { getParams: [], pathFixtures: false }, { timeout: 8000 });
    assert.ok(confirmed(gadget, 'DOM XSS'), JSON.stringify(gadget.records.map((r) => [r.category, r.classification, r.detail?.variant])));
  });
});

test('jlajara lab: hoisting rescue + redirect javascript click', async (t) => {
  await withServer(async (base) => {
    const hoist = await verifyWithBrowser(`${base}/hoist?q=x`, { getParams: [{ name: 'q' }], pathFixtures: false }, { timeout: 8000 });
    if (!hoist.available) return t.skip(`Chromium unavailable: ${hoist.reason}`);
    assert.ok(confirmed(hoist, 'REFLECTED XSS'), JSON.stringify(hoist.records.map((r) => [r.category, r.classification, r.detail?.fixture?.context ?? r.evidence])));

    const redir = await verifyWithBrowser(`${base}/redirect?next=/home`, { getParams: [{ name: 'next' }], pathFixtures: false }, { timeout: 8000 });
    assert.ok(confirmed(redir, 'REDIRECT XSS'), JSON.stringify(redir.records.map((r) => [r.category, r.classification])));
  });
});

test('jlajara lab: adaptive pair survives blacklist, short fixture beats truncation, js-recon INFO', async (t) => {
  await withServer(async (base) => {
    const adaptive = await scanTarget(`${base}/adaptive?q=hi`, {
      timeout: 8000, verify: true, browser: 'chromium', submitForms: false,
    });
    if (!adaptive.verification?.available) return t.skip(`Chromium unavailable: ${adaptive.verification?.reason}`);
    assert.ok(adaptive.coverage.adaptivePairs?.some((x) => x.includes('oncontextmenu')),
      JSON.stringify(adaptive.coverage));
    assert.ok(adaptive.findings.some((f) => f.status === 'VULN' && /adaptive pair/.test(f.evidence)),
      JSON.stringify(adaptive.findings.filter((f) => f.status === 'VULN').map((f) => f.evidence)));

    const short = await scanTarget(`${base}/short?q=hi`, {
      timeout: 8000, verify: true, browser: 'chromium', submitForms: false,
    });
    assert.equal(short.coverage.maxLength, 40);
    assert.ok(short.findings.some((f) => f.status === 'VULN' && f.classification === 'CONFIRMED'),
      JSON.stringify(short.findings.filter((f) => f.status === 'VULN').map((f) => f.evidence)));

    const recon = await scanTarget(`${base}/jsrecon`, { timeout: 8000, verify: false, browser: null });
    assert.ok(recon.findings.some((f) => f.category === 'JS-RECON PATTERN' && f.status === 'INFO'));
  });
});
