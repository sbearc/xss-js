import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import {
  isScannableUrl, sitemapQueueUrls, frontierPriority, scanUrls, scanWebSocketTarget,
} from '../src/scanner.js';
import { mineJs, hasUrlPlaceholder } from '../src/js-mining.js';

test('isScannableUrl: xml/sitemap/feed/static/placeholder out, param/api/html in', () => {
  for (const u of [
    'https://x.test/sitemaps/users-1.xml', 'https://x.test/cms-sitemap.xml',
    'https://x.test/feed', 'https://x.test/rss.xml', 'https://x.test/atom.xml',
    'https://x.test/robots.txt', 'https://x.test/app.js', 'https://x.test/logo.png',
    'https://x.test/v2/disputes/$%7BencodeURIComponent(t.id)%7D/decide',
    'https://x.test/users/${id}', 'https://x.test/users/{id}',
  ]) assert.equal(isScannableUrl(u), false, u);
  for (const u of [
    'https://x.test/', 'https://x.test/search?q=test', 'https://x.test/api/users',
    'https://x.test/v2/network-code/public-rap-sheet', 'https://api.x.test/v1/items?page=2',
  ]) assert.equal(isScannableUrl(u), true, u);
  assert.ok(frontierPriority({ url: 'https://x.test/search?q=1' })
    < frontierPriority({ url: 'https://x.test/api/users' }));
  assert.ok(frontierPriority({ url: 'https://x.test/api/users' })
    < frontierPriority({ url: 'https://x.test/some/spa/route' }));
});

test('sitemapQueueUrls: html queued, child sitemaps separated, xml dropped', () => {
  const origin = 'https://x.test';
  const index = `<sitemapindex>
    <sitemap><loc>${origin}/sitemaps/users-1.xml</loc></sitemap>
    <sitemap><loc>${origin}/sitemaps/casts-1.xml</loc></sitemap></sitemapindex>`;
  const a = sitemapQueueUrls(index, origin);
  assert.deepEqual(a.html, []);
  assert.equal(a.childSitemaps.length, 2);
  const child = `<urlset>
    <url><loc>${origin}/profile/alice</loc></url>
    <url><loc>${origin}/profile/alice</loc></url>
    <url><loc>${origin}/search?q=test</loc></url>
    <url><loc>${origin}/sitemaps/users-2.xml</loc></url>
    <url><loc>https://other.test/page</loc></url></urlset>`;
  const b = sitemapQueueUrls(child, origin);
  assert.deepEqual(b.html, [`${origin}/profile/alice`, `${origin}/search?q=test`]);
  assert.deepEqual(b.childSitemaps, [`${origin}/sitemaps/users-2.xml`]);
});

test('mineJs: unresolved template placeholders never become endpoints', () => {
  const m = mineJs([
    'fetch(`/v2/network-code/disputes/${encodeURIComponent(t.id)}/decide`);',
    'fetch("/api/users/{id}");',
    'fetch("/api/users");',
    'const u = "/sitemaps/users-1.xml";',
    'axios.get(`/api/items/${item.id}`);',
    'axios.get("/api/items");',
  ].join('\n'));
  assert.ok(!m.endpoints.some((e) => hasUrlPlaceholder(e)), JSON.stringify(m.endpoints));
  assert.ok(!m.endpoints.some((e) => e.endsWith('.xml')), JSON.stringify(m.endpoints));
  assert.ok(m.endpoints.includes('/api/users'));
  assert.ok(m.endpoints.includes('/api/items'));
});

test('crawl: sitemap html queued, xml not deep-scanned, dup links once, duplicates do not eat budget', async () => {
  const shell = `<html><head><title>app</title></head><body>
    <a href="/~/compose">compose</a><a href="/~/compose">compose again</a>
    <a href="/route-a">a</a><a href="/route-b">b</a><a href="/route-c">c</a>
    <script>fetch(\`/v2/disputes/\${encodeURIComponent(t.id)}/decide\`);</script>
    </body></html>`;
  const hits = new Map();
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://127.0.0.1').pathname;
    hits.set(path, (hits.get(path) ?? 0) + 1);
    const base = `http://127.0.0.1:${server.address().port}`;
    if (path === '/sitemap.xml') {
      res.writeHead(200, { 'content-type': 'application/xml' }).end(
        `<sitemapindex><sitemap><loc>${base}/sitemaps/users-1.xml</loc></sitemap></sitemapindex>`);
    } else if (path === '/sitemaps/users-1.xml') {
      res.writeHead(200, { 'content-type': 'application/xml' }).end(
        `<urlset><url><loc>${base}/profile/alice</loc></url><url><loc>${base}/sitemaps/users-2.xml</loc></url></urlset>`);
    } else if (path === '/profile/alice') {
      res.writeHead(200, { 'content-type': 'text/html' }).end(
        '<html><body><form method="get" action="/search"><input name="q"></form>alice</body></html>');
    } else if (path === '/search') {
      res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>results</body></html>');
    } else {
      res.writeHead(200, { 'content-type': 'text/html' }).end(shell);
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const done = [];
    const r = await scanUrls([`${base}/`, `${base}/`, `${base}/~/compose`, `${base}/~/compose`], {
      timeout: 5000, concurrency: 3, crawl: true, crawlDepth: 3, maxPages: 4,
      verify: false, browser: null, submitForms: false, subdomains: false, blind: false,
    }, { onProgress: ({ percent, message }) => { if (percent === 100) done.push(message); } });
    const targetUrls = r.targets.map((t) => t.url);
    // No .xml file was deep-scanned as a target.
    assert.ok(!targetUrls.some((u) => u.endsWith('.xml')), JSON.stringify(targetUrls));
    assert.ok(!r.findings.some((f) => f.url.endsWith('.xml') && f.category !== 'NON-HTML RESOURCE'));
    // HTML URL from child sitemap was queued and scanned despite tiny budget
    // and duplicate shell routes ahead of it.
    assert.ok(targetUrls.includes(`${base}/profile/alice`), JSON.stringify(targetUrls));
    // Placeholder mined endpoint never fetched.
    assert.ok(![...hits.keys()].some((p) => p.includes('disputes')), JSON.stringify([...hits.keys()]));
    // Same URL done line at most once.
    const composeDone = done.filter((m) => m.includes('/~/compose'));
    assert.ok(composeDone.length <= 1, JSON.stringify(done));
    assert.equal(new Set(targetUrls).size, targetUrls.length, JSON.stringify(targetUrls));
  } finally {
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
});

test('CSWSH: HIGH only with authenticated session, else POTENTIAL', async () => {
  const server = createServer();
  const sockets = new Set();
  server.on('upgrade', (req, socket) => {
    sockets.add(socket); socket.on('close', () => sockets.delete(socket));
    const key = req.headers['sec-websocket-key'];
    const accept = createHash('sha1')
      .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
      + `Connection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    socket.on('data', (buf) => {
      // Unmask client frame, echo payload back unmasked.
      const len = buf[1] & 0x7f;
      const mask = buf.subarray(2, 6);
      const payload = Buffer.from(buf.subarray(6, 6 + len).map((b, i) => b ^ mask[i % 4]));
      socket.write(Buffer.concat([Buffer.from([0x81, payload.length]), payload]));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const url = `ws://127.0.0.1:${server.address().port}/ws`;
    const unauth = await scanWebSocketTarget(url, { timeout: 3000 });
    const c1 = unauth.findings.find((f) => f.category === 'CSWSH');
    assert.ok(c1, JSON.stringify(unauth.findings));
    assert.equal(c1.status, 'POTENTIAL');
    assert.notEqual(c1.severity, 'high');
    const auth = await scanWebSocketTarget(url, {
      timeout: 3000, headers: { cookie: 'session=lab-test' },
    });
    const c2 = auth.findings.find((f) => f.category === 'CSWSH');
    assert.ok(c2, JSON.stringify(auth.findings));
    assert.equal(c2.status, 'VULN');
    assert.equal(c2.severity, 'high');
    assert.equal(c2.classification, 'CONFIRMED');
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((r) => server.close(r));
  }
});
