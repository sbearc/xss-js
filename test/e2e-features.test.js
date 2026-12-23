import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spaCrawl, isDestructiveControl, requestSurface } from '../src/spa-crawl.js';
import { verifyWithBrowser, clobberCandidates } from '../src/browser-verify.js';
import { scanUrls } from '../src/scanner.js';
import { diffReports } from '../src/diff.js';
import { applyReverification } from '../src/state.js';

async function withLab(fn) {
  const hits = new Map();
  const server = createServer((req, res) => {
    let u;
    try { u = new URL(req.url, 'http://127.0.0.1'); }
    catch { u = { pathname: String(req.url).split('?')[0] }; }
    hits.set(u.pathname, (hits.get(u.pathname) ?? 0) + 1);
    const html = (body) => res.writeHead(200, { 'content-type': 'text/html' }).end(body);
    if (u.pathname === '/api/search') {
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}');
    } else if (u.pathname === '/spa') {
      html(`<html><body>
        <input type="search" name="q" placeholder="Search">
        <button id="go">Results</button>
        <button id="del">Delete account</button>
        <div id="out"></div>
        <script>
          document.getElementById('go').onclick = () => {
            location.hash = '#/results?q=hello';
            fetch('/api/search?q=hello', { method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ query: 'hello', filters: { tag: 'x' } }) });
          };
        </script></body></html>`);
    } else if (u.pathname === '/pm') {
      html(`<html><body><div id="out"></div><script>
        addEventListener('message', (e) => {
          const v = e.data && (e.data.html || e.data.payload);
          if (v) document.getElementById('out').innerHTML = v;
        });
      </script></body></html>`);
    } else if (u.pathname === '/clobber') {
      html(`<html><body><button id="show">Show</button><div id="out"></div><script>
        document.getElementById('show').onclick = () => {
          document.getElementById('out').innerHTML = document.cfg.html.value;
        };
      </script></body></html>`);
    } else if (u.pathname === '/pp') {
      html(`<html><body><div id="out"></div><script>
        function merge(t, s) { for (const k in s) {
          if (s[k] && typeof s[k] === 'object') merge(t[k] ?? (t[k] = {}), s[k]);
          else t[k] = s[k];
        } return t; }
        const parsed = {};
        for (const [k, v] of new URLSearchParams(location.search)) {
          const parts = k.replace(/\\]/g, '').split('[');
          let cur = parsed;
          parts.forEach((part, i) => { if (i === parts.length - 1) cur[part] = v; else cur = cur[part] ?? (cur[part] = {}); });
        }
        merge({}, parsed);
        document.getElementById('out').innerHTML = ({}).xssMarker || '';
      </script></body></html>`);
    } else if (u.pathname === '/plain' || u.pathname === '/deep') {
      html(`<html><body><h1>${u.pathname}</h1></body></html>`);
    } else {
      res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>not found</body></html>');
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { return await fn(base, hits); } finally { server.close(); }
}

test('spa helpers: destructive denylist + request surface params', () => {
  assert.equal(isDestructiveControl('Delete account', ''), true);
  assert.equal(isDestructiveControl('Results', '#/results'), false);
  const s = requestSurface({ method: 'POST', url: 'http://x.test/api?q=1',
    postData: JSON.stringify({ query: 'a', filters: { tag: 'b' } }) });
  assert.deepEqual(s.params.sort(), ['filters', 'q', 'query', 'tag']);
});

test('headless SPA crawl: click reveals hash route + fetch API surface', async () => {
  await withLab(async (base) => {
    const spa = await spaCrawl(`${base}/spa`, { timeoutMs: 20000, maxPages: 6, maxClicks: 10 });
    assert.equal(spa.available, true, spa.reason ?? '');
    assert.ok(spa.routes.some((r) => r.url.includes('#/results')), JSON.stringify(spa.routes));
    const api = spa.requests.find((r) => r.path === '/api/search');
    assert.ok(api, JSON.stringify(spa.requests));
    assert.ok(api.params.includes('query') && api.params.includes('q'), api.params.join(','));
    assert.ok(spa.clicks >= 1 && spa.formsFilled >= 1, JSON.stringify(spa));
  });
});

test('scanUrls queues SPA routes, checkpoints, diffs vs previous', async () => {
  await withLab(async (base) => {
    const dir = await mkdtemp(join(tmpdir(), 'xss-state-'));
    const stateFile = join(dir, 'scan-state.json');
    const result = await scanUrls([`${base}/plain`], {
      authorized: true, subdomains: false, routeDiscovery: false,
      hiddenParams: false, maxPages: 10, concurrency: 3, stateFile,
      previousReport: { findings: [] },
      spaCrawlFn: async () => ({ available: true,
        routes: [{ url: `${base}/deep`, via: 'click:Deep' }],
        requests: [{ method: 'GET', url: `${base}/api/search?q=x`, origin: base, path: '/api/search', params: ['q'] }],
        websockets: [], clicks: 1, pages: 1, formsFilled: 0 }),
    });
    assert.ok(result.targets.some((t) => t.url === `${base}/deep`), 'SPA route scanned');
    assert.equal(result.summary.coverage.spaRoutes, 1);
    assert.equal(result.summary.coverage.spaRequests, 1);
    assert.ok(result.summary.diff.summary.added > 0);
    const state = JSON.parse(await readFile(stateFile, 'utf8'));
    assert.ok(state.completedUrls.includes(`${base}/plain`));
    assert.ok(state.results.length >= 2);
  });
});

test('resume skips completed targets from checkpoint', async () => {
  await withLab(async (base, hits) => {
    const dir = await mkdtemp(join(tmpdir(), 'xss-resume-'));
    const stateFile = join(dir, 'scan-state.json');
    const opts = { authorized: true, subdomains: false, routeDiscovery: false,
      hiddenParams: false, crawl: false, spaCrawl: false, stateFile, concurrency: 2 };
    const first = await scanUrls([`${base}/plain`], opts);
    assert.equal(first.targets.length, 1);
    const hitsAfterFirst = hits.get('/plain');
    const second = await scanUrls([`${base}/plain`], { ...opts, resume: true });
    assert.equal(second.targets.length, 1);
    assert.equal(second.summary.resumed.completedTargets, 1);
    assert.equal(hits.get('/plain'), hitsAfterFirst, 'completed target not re-fetched');
  });
});

test('DOM active: structured postMessage, clobbering, PP-to-sink CONFIRMED', async () => {
  await withLab(async (base) => {
    assert.ok(clobberCandidates('<script>out.innerHTML=document.cfg.html.value</script>').includes('cfg'));
    const pm = await verifyWithBrowser(`${base}/pm`, { html: '<script>addEventListener("message",e=>{out.innerHTML=e.data.html})</script>' });
    assert.equal(pm.records.find((r) => r.category === 'POSTMESSAGE XSS')?.classification, 'CONFIRMED',
      JSON.stringify(pm.records.filter((r) => r.category === 'POSTMESSAGE XSS')));
    const clob = await verifyWithBrowser(`${base}/clobber`,
      { html: '<script>out.innerHTML=document.cfg.html.value</script>' });
    assert.equal(clob.records.find((r) => r.category === 'DOM CLOBBERING')?.classification, 'CONFIRMED',
      JSON.stringify(clob.records.filter((r) => r.category === 'DOM CLOBBERING')));
    const pp = await verifyWithBrowser(`${base}/pp`, { html: '<div></div>' });
    assert.equal(pp.records.find((r) => r.category === 'PROTOTYPE POLLUTION')?.classification, 'CONFIRMED',
      JSON.stringify(pp.records.filter((r) => r.category === 'PROTOTYPE POLLUTION')));
  });
});

test('diff severity change + reverification downgrades fake PoC', async () => {
  const prev = { findings: [{ category: 'REFLECTED XSS', url: 'http://x/', parameter: 'query:q', status: 'VULN', classification: 'CONFIRMED', severity: 'high' }] };
  const cur = { findings: [
    { category: 'REFLECTED XSS', url: 'http://x/', parameter: 'query:q', status: 'POTENTIAL', classification: 'POTENTIAL', severity: 'medium' },
    { category: 'DOM XSS', url: 'http://x/', parameter: 'fragment', status: 'VULN', classification: 'CONFIRMED', severity: 'high' },
  ] };
  const d = diffReports(prev, cur);
  assert.equal(d.summary.changed, 1);
  assert.equal(d.summary.added, 1);
  const findings = [
    { category: 'REFLECTED XSS', status: 'VULN', classification: 'CONFIRMED', pocUrl: 'http://x/?q=real', evidence: 'a' },
    { category: 'REFLECTED XSS', status: 'VULN', classification: 'CONFIRMED', pocUrl: 'http://x/?q=fake', evidence: 'b' },
    { category: 'DOM XSS', status: 'VULN', classification: 'CONFIRMED', pocUrl: null, evidence: 'c' },
  ];
  const { stats } = await applyReverification(findings, async (f) => f.pocUrl.includes('real'));
  assert.deepEqual(stats, { checked: 2, reverified: 1, downgraded: 1, skipped: 1 });
  assert.equal(findings[0].reverified, true);
  assert.equal(findings[1].classification, 'POTENTIAL');
  assert.equal(findings[1].status, 'POTENTIAL');
});
