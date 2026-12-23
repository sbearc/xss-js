import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { buildPlanParams, detectBlockers, scanTarget } from '../src/scanner.js';
import { analyzeUrl } from '../src/inputs.js';

test('buildPlanParams: all sources reach the plan, juicy names first', () => {
  const plan = buildPlanParams({
    getParams: [{ name: 'utm_source' }, { name: 'utm_medium' }],
    fragmentParams: analyzeUrl('https://x.test/#/search?q=hi&page=2').fragmentParams,
    minedParams: ['callback', 'utm_campaign'],
    forms: [{ method: 'get' }, { method: 'post' }],
    fields: [
      { formIndex: 0, name: 'name', type: 'text' },
      { formIndex: 1, name: 'comment', type: 'textarea' },
      { formIndex: 1, name: 'csrf', type: 'hidden' },
    ],
    links: ['https://x.test/list?sort=asc', '/#/results?query=hi'],
    endpoints: ['/api/search?redirect=/home'],
    cap: 12,
  });
  const labels = plan.map((p) => `${p.source}:${p.name}`);
  for (const want of ['query:utm_source', 'fragment:q', 'fragment:page', 'js-mined:callback',
    'form-get:name', 'form-post:comment', 'link:sort', 'fragment:query', 'link:redirect']) {
    assert.ok(labels.includes(want), `${want} missing from ${labels}`);
  }
  assert.ok(labels.includes('hidden-form-post:csrf'), `hidden field in plan: ${labels}`);
  // Priority: search/q/redirect/callback ahead of utm noise.
  assert.ok(labels.indexOf('fragment:q') < labels.indexOf('query:utm_source'), labels.join(','));
  assert.ok(labels.indexOf('link:redirect') < labels.indexOf('query:utm_medium'), labels.join(','));
});

test('detectBlockers: login wall, WAF, strict CSP, no surface', () => {
  assert.ok(detectBlockers({ finalUrl: 'https://x.test/login?next=/app', rawUrl: 'https://x.test/app' })
    .some((b) => b.startsWith('login wall')));
  assert.ok(detectBlockers({ html: '<form><input type="password" name="pw"></form>' })
    .some((b) => b.startsWith('login wall')));
  assert.ok(detectBlockers({ status: 403 }).some((b) => b.includes('403')));
  assert.ok(detectBlockers({ status: 429 }).some((b) => b.includes('429')));
  assert.ok(detectBlockers({ csp: { blocksInlineScript: true, grade: 'strict' } })
    .some((b) => b.includes('CSP')));
  assert.ok(detectBlockers({ paramsFound: 0, forms: 0 })
    .some((b) => b.includes('no parameters')));
  assert.deepEqual(detectBlockers({ paramsFound: 2, forms: 1, status: 200 }), []);
});

async function withServer(fn) {
  const server = createServer((req, res) => {
    let u;
    try { u = new URL(req.url, 'http://127.0.0.1'); }
    catch { u = { pathname: String(req.url).split('?')[0], searchParams: new URLSearchParams() }; }
    const html = (body) => res.writeHead(200, { 'content-type': 'text/html' }).end(body);
    if (u.pathname === '/app.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' })
        .end("const minedCb = new URLSearchParams(location.search).get('callback');");
    } else if (u.pathname === '/spa') {
      html(`<html><body>
        <form method="get" action="/spa"><input name="name"></form>
        <div id="out"></div><script src="/app.js"></script>
        <script>
          const hashQ = new URLSearchParams(location.hash.split('?')[1] || '').get('q');
          const name = new URLSearchParams(location.search).get('name');
          const cb = new URLSearchParams(location.search).get('callback');
          document.getElementById('out').innerHTML = hashQ || name || cb || '';
        </script></body></html>`);
    } else if (u.pathname.startsWith('/reflect/')) {
      // Server reflects decoded path segment raw into HTML, no parameters.
      html(`<html><body><h1>${decodeURIComponent(u.pathname.slice('/reflect/'.length))}</h1></body></html>`);
    } else if (u.pathname.startsWith('/dompath')) {
      html(`<html><body><div id="out"></div><script>
        document.getElementById('out').innerHTML = decodeURIComponent(location.pathname);
      </script></body></html>`);
    } else if (u.pathname === '/plain') {
      html('<html><body><h1>static brochure page</h1></body></html>');
    } else if (u.pathname === '/login') {
      html('<html><body><form method="post"><input name="user"><input type="password" name="pw"></form></body></html>');
    } else {
      res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>not found</body></html>');
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try { return await fn(`http://127.0.0.1:${server.address().port}`); }
  finally { server.closeAllConnections?.(); await new Promise((r) => server.close(r)); }
}

test('real-world lab: SPA hash + form + JS-mined params execute in Chromium', async (t) => {
  await withServer(async (base) => {
    const r = await scanTarget(`${base}/spa#/search?q=hi`, {
      timeout: 8000, verify: true, browser: 'chromium', submitForms: false,
    });
    if (!r.verification?.available) return t.skip(`Chromium unavailable: ${r.verification?.reason}`);
    assert.ok(r.coverage.paramsFound >= 3, JSON.stringify(r.coverage));
    assert.ok(r.coverage.paramsExecuted >= 3, JSON.stringify(r.coverage));
    const confirmed = r.findings.filter((f) => f.status === 'VULN' && f.classification === 'CONFIRMED');
    assert.ok(confirmed.some((f) => /^(fragment:q|query:name|query:callback)$/.test(f.parameter ?? '')),
      JSON.stringify(confirmed.map((f) => [f.category, f.parameter])));
  });
});

test('path fixtures: no-parameter path reflection and DOM pathname CONFIRMED', async (t) => {
  await withServer(async (base) => {
    const reflected = await scanTarget(`${base}/reflect/hello`, {
      timeout: 8000, verify: true, browser: 'chromium', submitForms: false,
    });
    if (!reflected.verification?.available) return t.skip(`Chromium unavailable: ${reflected.verification?.reason}`);
    const pathFinding = reflected.findings.find((f) => f.category === 'PATH XSS');
    assert.ok(pathFinding, JSON.stringify(reflected.findings.map((f) => f.category)));
    assert.equal(pathFinding.status, 'VULN', pathFinding.evidence);
    assert.equal(reflected.coverage.pathFixtures, 6);

    const dom = await scanTarget(`${base}/dompath`, {
      timeout: 8000, verify: true, browser: 'chromium', submitForms: false,
    });
    const domFinding = dom.findings.find((f) => f.category === 'PATH XSS');
    assert.ok(domFinding, JSON.stringify(dom.findings.map((f) => f.category)));
    assert.equal(domFinding.status, 'VULN', domFinding.evidence);
  });
});

test('coverage: no-parameter page and login wall are reported, not silent', async (t) => {
  await withServer(async (base) => {
    const plain = await scanTarget(`${base}/plain`, {
      timeout: 8000, verify: true, browser: 'chromium', submitForms: false,
    });
    if (!plain.verification?.available) return t.skip(`Chromium unavailable: ${plain.verification?.reason}`);
    assert.equal(plain.coverage.paramsFound, 0, JSON.stringify(plain.coverage));
    assert.ok(plain.coverage.blockers.some((b) => b.includes('no parameters')), JSON.stringify(plain.coverage));
    assert.ok(plain.coverage.pathFixtures > 0, 'path fixtures still executed without parameters');
    assert.ok(!plain.findings.some((f) => f.category === 'PATH XSS' && f.status === 'VULN'));
    assert.ok(plain.findings.some((f) => f.category === 'COVERAGE'));

    const login = await scanTarget(`${base}/login`, {
      timeout: 8000, verify: false, browser: null, submitForms: false,
    });
    assert.ok(login.findings.some((f) => f.category === 'LOGIN WALL'), JSON.stringify(login.findings.map((f) => f.category)));
    assert.ok(login.coverage.blockers.some((b) => b.startsWith('login wall')));
  });
});
