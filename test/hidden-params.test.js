import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { discoverHiddenParams, HIDDEN_PARAM_WORDS } from '../src/hidden-params.js';
import { resolveWordlistSubdomains } from '../src/recon.js';
import { scanTarget, scanUrls } from '../src/scanner.js';

test('discoverHiddenParams: reflected + response-change, known names skipped, budget capped', async () => {
  assert.ok(HIDDEN_PARAM_WORDS.length >= 80);
  assert.ok(HIDDEN_PARAM_WORDS.includes('debug_reflect'));
  let requests = 0;
  const fetchFn = async (u) => {
    requests++;
    const x = new URL(u);
    let body = '<html><body>baseline page content here</body></html>';
    if (x.searchParams.has('debug_reflect')) body = `<html><body>${x.searchParams.get('debug_reflect')}</body></html>`;
    else if (x.searchParams.has('admin')) body = `<html><body>${'admin panel '.repeat(60)}</body></html>`;
    return { ok: true, status: 200, text: body };
  };
  const r = await discoverHiddenParams({
    url: 'https://lab.test/page?q=known',
    baseline: { status: 200, text: '<html><body>baseline page content here</body></html>' },
    knownNames: ['q'], fetchFn,
  });
  const names = r.found.map((f) => f.name).sort();
  assert.deepEqual(names, ['admin', 'debug_reflect'], JSON.stringify(r));
  assert.match(r.found.find((f) => f.name === 'debug_reflect').evidence, /reflected/);
  assert.match(r.found.find((f) => f.name === 'admin').evidence, /response-change/);
  assert.ok(!r.found.some((f) => f.name === 'q'), 'known param not probed');
  assert.ok(requests <= 48, `requests=${requests}`);
  assert.equal(r.requests, requests);
});

test('resolveWordlistSubdomains: mock DNS queues resolving labels only, wildcard guarded', async () => {
  const alive = new Set(['api.example.test', 'app.example.test', 'staging.example.test']);
  const resolver = async (host) => {
    if (alive.has(host)) return [{ address: '192.0.2.1', family: 4 }];
    throw Object.assign(new Error('NXDOMAIN'), { code: 'ENOTFOUND' });
  };
  const r = await resolveWordlistSubdomains('example.test', { resolver });
  assert.deepEqual(r.subs, ['api.example.test', 'app.example.test', 'staging.example.test']);
  assert.ok(r.checked >= 50 && r.checked <= 60, `checked=${r.checked}`);
  assert.equal(r.wildcard, false);
  // Excluded (already known) labels are not re-checked.
  const r2 = await resolveWordlistSubdomains('example.test', { resolver, exclude: ['api.example.test'] });
  assert.deepEqual(r2.subs, ['app.example.test', 'staging.example.test']);
  // Wildcard DNS: everything resolves -> nothing trusted.
  const wild = await resolveWordlistSubdomains('example.test', {
    resolver: async () => [{ address: '192.0.2.1', family: 4 }],
  });
  assert.equal(wild.wildcard, true);
  assert.deepEqual(wild.subs, []);
});

test('scanUrls: CT/Wayback/external all empty -> wordlist DNS fallback queues + scans subdomains', async () => {
  const originalFetch = globalThis.fetch;
  const fetched = [];
  globalThis.fetch = async (url) => {
    const u = String(url);
    fetched.push(u);
    if (u.includes('crt.sh')) return new Response('rate limited', { status: 429 });
    if (u.includes('web.archive.org')) return new Response('down', { status: 503 });
    return new Response('<html><body>hello</body></html>',
      { status: 200, headers: { 'content-type': 'text/html' } });
  };
  const alive = new Set(['api.example.test', 'dashboard.example.test']);
  const dnsResolver = async (host) => {
    if (alive.has(host)) return [{ address: '192.0.2.1', family: 4 }];
    throw Object.assign(new Error('NXDOMAIN'), { code: 'ENOTFOUND' });
  };
  try {
    const live = [];
    const r = await scanUrls(['https://example.test/'], {
      authorized: true, crawl: false, verify: false, browser: null, blind: false,
      submitForms: false, timeout: 2000, concurrency: 3, maxPages: 10,
      externalSubdomains: false, dnsResolver,
    }, { onFinding: (f) => live.push(f) });
    const scanned = r.targets.map((t) => t.url);
    assert.ok(scanned.includes('https://api.example.test/'), JSON.stringify(scanned));
    assert.ok(scanned.includes('https://dashboard.example.test/'), JSON.stringify(scanned));
    assert.ok(fetched.some((u) => u.startsWith('https://api.example.test/')));
    const recon = r.findings.find((f) => f.category === 'SUBDOMAIN RECON');
    assert.ok(recon, 'SUBDOMAIN RECON present');
    assert.match(recon.evidence, /CT=failed/);
    assert.match(recon.evidence, /wordlist=2 resolved\/\d+ checked/);
    assert.match(recon.evidence, /queued=2 \[api\.example\.test, dashboard\.example\.test\]/);
    assert.ok(live.some((f) => f.category === 'SUBDOMAIN RECON'), 'recon emitted live');
    assert.equal(r.summary.coverage.subdomainsFound, 2);
    assert.equal(r.summary.coverage.subdomainsQueued, 2);
    assert.equal(r.summary.coverage.subdomainsScanned, 2);
    assert.deepEqual(r.summary.coverage.subdomainHosts,
      ['api.example.test', 'dashboard.example.test']);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('lab: hidden ?debug_reflect= discovered by probe and CONFIRMED; hidden input field executed', async (t) => {
  const server = createServer((req, res) => {
    let u;
    try { u = new URL(req.url, 'http://127.0.0.1'); }
    catch { u = { pathname: String(req.url).split('?')[0], searchParams: new URLSearchParams() }; }
    const html = (body) => res.writeHead(200, { 'content-type': 'text/html' }).end(body);
    if (u.pathname !== '/') return res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>nf</body></html>');
    // debug_reflect / secret_field reflect raw; neither is documented in the
    // page (secret_field only exists as a hidden input name).
    const reflected = u.searchParams.get('debug_reflect') ?? u.searchParams.get('secret_field');
    if (reflected != null) return html(`<html><body><h1>${reflected}</h1></body></html>`);
    return html(`<html><body><h1>shop</h1>
      <form method="get" action="/">
        <input type="hidden" name="secret_field" value="abc123">
        <input name="visible_q">
      </form></body></html>`);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const r = await scanTarget(`${base}/`, {
      timeout: 8000, verify: true, browser: 'chromium', submitForms: false,
    });
    if (!r.verification?.available) return t.skip(`Chromium unavailable: ${r.verification?.reason}`);
    const hidden = r.findings.find((f) => f.category === 'HIDDEN PARAM');
    assert.ok(hidden, JSON.stringify(r.findings.map((f) => f.category)));
    assert.match(hidden.evidence, /debug_reflect \(marker reflected\)/);
    assert.ok(r.coverage.hiddenParamsFound >= 1, JSON.stringify(r.coverage));
    assert.ok(r.coverage.hiddenParamsExecuted >= 1, JSON.stringify(r.coverage));
    assert.ok(r.coverage.params.includes('hidden-probe:debug_reflect'), JSON.stringify(r.coverage.params));
    assert.ok(r.coverage.params.includes('hidden-form-get:secret_field'), JSON.stringify(r.coverage.params));
    const confirmed = r.findings.filter((f) => f.status === 'VULN' && f.classification === 'CONFIRMED');
    assert.ok(confirmed.some((f) => f.parameter === 'query:debug_reflect'),
      JSON.stringify(confirmed.map((f) => [f.category, f.parameter])));
    assert.ok(confirmed.some((f) => f.parameter === 'query:secret_field'),
      JSON.stringify(confirmed.map((f) => [f.category, f.parameter])));
  } finally {
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
});
