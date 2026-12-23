import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import {
  passiveSubdomainSources, publicSuffixNote, resolveWordlistSubdomains,
  subdomainsFromCt,
} from '../src/recon.js';
import { expandSiblingRoutes, pathParamsOf, extractPathsFromJs } from '../src/routes.js';
import { scanTarget, scanUrls } from '../src/scanner.js';

test('routes unit: sibling expansion + path params + JS relative paths', () => {
  assert.deepEqual(expandSiblingRoutes('/level1'),
    ['/level2', '/level3', '/level4', '/level5', '/level6', '/level7', '/level8', '/level9', '/level10']);
  assert.deepEqual(expandSiblingRoutes('/code/0'),
    ['/code/1', '/code/2', '/code/3', '/code/4', '/code/5', '/code/6', '/code/7', '/code/8', '/code/9']);
  assert.equal(pathParamsOf('/code/1')[0].template, '/code/{id}');
  assert.equal(pathParamsOf('/level1')[0].template, '/level{n}');
  const js = extractPathsFromJs(
    "fetch('code/0'); location.href='./feedback/level'; const x='/hint/';",
    'http://127.0.0.1:9/');
  assert.deepEqual(js.map((r) => r.path).sort(), ['/code/0', '/feedback/level', '/hint']);
});

test('passive APIs: parsers merge, failures recorded per source', async () => {
  const fetchImpl = async (url) => {
    const u = String(url);
    if (u.includes('certspotter')) return Response.json([{ dns_names: ['api.example.test', 'example.test', 'evil.test'] }]);
    if (u.includes('hackertarget')) return new Response('error check your search parameter');
    if (u.includes('rapiddns')) return new Response('<td>blog.example.test</td><td>www.example.test</td>');
    if (u.includes('alienvault')) return Response.json({ passive_dns: [{ hostname: 'ws.example.test' }] });
    if (u.includes('urlscan')) return Response.json({ results: [{ page: { domain: 'dashboard.example.test' } }] });
    if (u.includes('collinfo')) return Response.json([{ id: 'CC-MAIN-2025-30' }]);
    if (u.includes('commoncrawl')) return new Response('{"url":"https://staging.example.test/x"}\nnot json\n');
    return new Response('nf', { status: 404 });
  };
  const results = await passiveSubdomainSources('example.test', fetchImpl);
  const byName = Object.fromEntries(results.map((r) => [r.name, r]));
  assert.deepEqual(byName.certspotter.subs, ['api.example.test']);
  assert.equal(byName.hackertarget.status, 'failed');
  assert.deepEqual(byName.rapiddns.subs, ['blog.example.test']);
  assert.deepEqual(byName.otx.subs, ['ws.example.test']);
  assert.deepEqual(byName.urlscan.subs, ['dashboard.example.test']);
  assert.deepEqual(byName.commoncrawl.subs, ['staging.example.test']);
});

test('crt.sh 404: identity query fallback before giving up', async () => {
  const seen = [];
  const fetchImpl = async (url) => {
    seen.push(String(url));
    if (String(url).includes('%25')) return new Response('nf', { status: 404 });
    return Response.json([{ name_value: 'app.example.test\nexample.test' }]);
  };
  assert.deepEqual(await subdomainsFromCt('example.test', fetchImpl, { retries: 0 }),
    ['app.example.test', 'example.test']);
  assert.equal(seen.length, 2);
});

test('scanUrls: passive APIs queue+scan subdomains when CT 404 and external not-found', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('crt.sh')) return new Response('nf', { status: 404 });
    if (u.includes('web.archive.org')) return Response.json([['original']]);
    if (u.includes('certspotter')) return Response.json([{ dns_names: ['api.example.test'] }]);
    if (u.includes('hackertarget')) return new Response('api.example.test,192.0.2.1\napp.example.test,192.0.2.2');
    if (u.includes('rapiddns')) return new Response('nf', { status: 404 });
    if (u.includes('alienvault')) return Response.json({ passive_dns: [] });
    if (u.includes('urlscan')) return Response.json({ results: [] });
    if (u.includes('commoncrawl')) return new Response('down', { status: 503 });
    if (u.includes('xssjs-route-baseline')) {
      return new Response('<html><title>nf</title><body>not found</body></html>', { status: 404 });
    }
    return new Response('<html><head><title>t</title></head><body>hello world page</body></html>',
      { status: 200, headers: { 'content-type': 'text/html' } });
  };
  try {
    const r = await scanUrls(['https://example.test/?q=1'], {
      authorized: true, crawl: true, verify: false, browser: null, blind: false,
      submitForms: false, timeout: 2000, concurrency: 5, maxPages: 10,
      externalSubdomains: false, wordlistSubdomains: false, hiddenParams: false,
    });
    const scanned = r.targets.map((t) => t.url);
    assert.ok(scanned.includes('https://api.example.test/'), JSON.stringify(scanned));
    assert.ok(scanned.includes('https://app.example.test/'), JSON.stringify(scanned));
    const recon = r.findings.find((f) => f.category === 'SUBDOMAIN RECON');
    assert.match(recon.evidence, /CT=failed \(crt\.sh HTTP 404; crt\.sh HTTP 404 \(identity\)\)/);
    assert.match(recon.evidence, /certspotter=1/);
    assert.match(recon.evidence, /hackertarget=2/);
    assert.match(recon.evidence, /rapiddns=failed/);
    assert.match(recon.evidence, /queued=2/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('public suffix host: evidence explains tenant host, not tool failure', async () => {
  assert.match(publicSuffixNote('xss-game.appspot.com'), /public-suffix-host/);
  assert.equal(publicSuffixNote('example.com'), null);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('crt.sh') || u.includes('rapiddns') || u.includes('commoncrawl')) {
      return new Response('nf', { status: 404 });
    }
    if (u.includes('web.archive.org')) return Response.json([['original']]);
    if (u.includes('certspotter')) return Response.json([]);
    if (u.includes('hackertarget')) return new Response('error');
    if (u.includes('alienvault')) return Response.json({ passive_dns: [] });
    if (u.includes('urlscan')) return Response.json({ results: [] });
    const path = new URL(u).pathname;
    if (path !== '/') {
      return new Response('<html><title>404</title><body>not found here</body></html>',
        { status: 404, headers: { 'content-type': 'text/html' } });
    }
    return new Response('<html><head><title>game</title></head><body><a href="/level1">level1</a></body></html>',
      { status: 200, headers: { 'content-type': 'text/html' } });
  };
  try {
    const r = await scanUrls(['https://xss-game.appspot.com/'], {
      authorized: true, crawl: true, verify: false, browser: null, blind: false,
      submitForms: false, timeout: 2000, concurrency: 5, maxPages: 5,
      externalSubdomains: false, hiddenParams: false,
      dnsResolver: async () => [{ address: '192.0.2.1', family: 4 }], // wildcard
      wildcardHttpProbe: async () => ({ status: 404, text: '<title>404</title>not found' }),
    });
    const recon = r.findings.find((f) => f.category === 'SUBDOMAIN RECON');
    assert.match(recon.evidence, /note=public-suffix-host/);
    assert.match(recon.evidence, /wordlist=wildcard-dns differential=0 distinct\/\d+ probed/);
    assert.match(recon.evidence, /found=0/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('wildcard DNS: HTTP differential queues only distinct labels', async () => {
  const r = await resolveWordlistSubdomains('example.test', {
    resolver: async () => [{ address: '192.0.2.1', family: 4 }],
    httpProbe: async (host) => (host.startsWith('api.')
      ? { status: 200, text: `<title>API</title>${'real api surface '.repeat(40)}` }
      : { status: 404, text: '<title>nf</title>not found' }),
  });
  assert.equal(r.wildcard, true);
  assert.deepEqual(r.subs, ['api.example.test']);
  assert.ok(r.checked > 0 && r.checked <= 20);
});

async function labServer(handler) {
  const server = createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}
async function closeLab(server) {
  server.closeAllConnections?.();
  await new Promise((r) => server.close(r));
}

test('lab: sibling levels + JS-string/form-action routes identified and scanned', async () => {
  const { server, base } = await labServer((req, res) => {
    let u;
    try { u = new URL(req.url, 'http://127.0.0.1'); }
    catch { u = { pathname: String(req.url).split('?')[0], searchParams: new URLSearchParams() }; }
    const html = (body, status = 200) => res.writeHead(status, { 'content-type': 'text/html' }).end(body);
    const p = u.pathname.replace(/\/$/, '') || '/';
    if (p === '/') return html(`<html><body><h1>game</h1>
      <script>fetch('code/0'); const next='/level1';</script>
      <form method="post" action="/feedback/level"><input name="msg"></form>
      </body></html>`);
    if (/^\/level[123]$/.test(p)) {
      const n = p.slice(-1);
      return html(`<html><body><h1>Level ${n}</h1><iframe src="/level${n}/frame"></iframe>${'level content '.repeat(n * 10)}</body></html>`);
    }
    if (/^\/level[123]\/frame$/.test(p)) {
      return html(`<html><body>frame ${p} ${u.searchParams.get('query') ?? ''}</body></html>`);
    }
    if (/^\/code\/[01]$/.test(p)) return html(`<html><body>code page ${p} ${'snippet '.repeat(20)}</body></html>`);
    if (p === '/feedback/level') return html('<html><body>feedback form page here</body></html>');
    if (p === '/hint') return html('<html><body>hint page content here</body></html>');
    if (p === '/record') return html('<html><body>record page content here</body></html>');
    return html('<html><head><title>404</title></head><body>not found</body></html>', 404);
  });
  try {
    const r = await scanUrls([`${base}/`], {
      authorized: true, crawl: true, verify: false, browser: null, blind: false,
      submitForms: false, timeout: 3000, concurrency: 5, maxPages: 40, hiddenParams: false,
    });
    const scannedPaths = r.targets.map((t) => new URL(t.url).pathname.replace(/\/$/, '') || '/');
    for (const expected of ['/level1', '/level2', '/level3', '/code/0', '/code/1', '/feedback/level', '/hint', '/record']) {
      assert.ok(scannedPaths.includes(expected), `${expected} in ${JSON.stringify(scannedPaths)}`);
    }
    const inventory = r.findings.find((f) => f.category === 'PATH INVENTORY');
    assert.ok(inventory, 'PATH INVENTORY present');
    assert.match(inventory.evidence, /\/level2/);
    assert.match(inventory.evidence, /\/code\/1 \[path:\/code\/\{id\}\]/);
    assert.match(inventory.evidence, /\/feedback\/level/);
    assert.ok(r.summary.coverage.pathsDiscovered >= 8, JSON.stringify(r.summary.coverage.pathsDiscovered));
    assert.ok(r.summary.coverage.pathsScanned >= 8, JSON.stringify(r.summary.coverage.pathsScanned));
    assert.ok(r.summary.coverage.paramsExecuted <= r.summary.coverage.paramsFound,
      JSON.stringify(r.summary.coverage));
    assert.ok(!r.summary.coverage.blockers.includes('no parameters or forms discovered'),
      JSON.stringify(r.summary.coverage.blockers));
  } finally {
    await closeLab(server);
  }
});

test('lab: hidden POST form + JSON parameters discovered', async () => {
  const { server, base } = await labServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const html = (b) => res.writeHead(200, { 'content-type': 'text/html' }).end(b);
      if (u.pathname === '/') {
        return html(`<html><body><form method="post" action="/feedback/level">
          <input name="msg"></form>
          <script>fetch('/api/data')</script></body></html>`);
      }
      if (u.pathname === '/feedback/level' || u.pathname === '/api/data') {
        const m = body.match(/hemkelhp[a-z0-9]*debugreflectz/);
        return html(m ? `<html><body>echo ${m[0]}</body></html>` : '<html><body>ok</body></html>');
      }
      return res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>nf</body></html>');
    });
  });
  try {
    const r = await scanTarget(`${base}/`, {
      timeout: 5000, verify: false, browser: null, submitForms: false,
    });
    const hidden = r.findings.filter((f) => f.category === 'HIDDEN PARAM');
    assert.ok(hidden.some((f) => /FORM .*debug_reflect \(FORM marker reflected\)/.test(f.evidence)),
      JSON.stringify(hidden.map((f) => f.evidence)));
    assert.ok(hidden.some((f) => /JSON .*debug_reflect \(JSON marker reflected\)/.test(f.evidence)),
      JSON.stringify(hidden.map((f) => f.evidence)));
    assert.ok(r.coverage.hiddenPostParams.includes('debug_reflect'), JSON.stringify(r.coverage));
  } finally {
    await closeLab(server);
  }
});
