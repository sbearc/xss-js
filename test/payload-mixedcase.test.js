import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { contextFixtures, urlWithRawParam, verifyWithBrowser } from '../src/browser-verify.js';

test('mixed-case %20 img fixture present, flag-only, no cookie access', () => {
  const fx = contextFixtures('HEMKEL_TEST_12345678')
    .find((f) => f.context === 'waf-img-mixedcase-pct20');
  assert.ok(fx, 'fixture missing');
  assert.match(fx.probe, /^<Img%20Src=OnXSS%20OnError=window\.__xssExec=/);
  assert.ok(!/alert|document\.cookie/.test(fx.probe), fx.probe);
  assert.equal(fx.raw, true);
  // Raw transport: %20 separators reach the server literally, rest encoded.
  const u = urlWithRawParam('http://127.0.0.1/x?q=1', { name: 'q' }, fx.probe);
  assert.ok(u.href.includes('%3CImg%20Src%3DOnXSS%20OnError%3D'), u.href);
  // Server-side decode turns %20 into attribute-separating spaces.
  assert.match(u.searchParams.get('q'), /^<Img Src=OnXSS OnError=window\.__xssExec=/);
});

test('lab: mixed-case %20 fixture CONFIRMED where lowercase vectors are filtered', async (t) => {
  const server = createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const q = u.searchParams.get('q') ?? '';
    // Case-sensitive blacklist: lowercase tags/events stripped, mixed-case survives.
    const filtered = q
      .replace(/<\/?(svg|details|script|img|body|input|video|audio|marquee|iframe|math|form|a|object|embed|select|textarea|button|div|span|animate|source)\b[^>]*>/g, '')
      .replace(/\bon(error|load|toggle|start|focus|click|mouseover|begin)\s*=/g, 'data-blocked=');
    res.writeHead(200, { 'content-type': 'text/html' })
      .end(`<html><body><div>${filtered}</div></body></html>`);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const r = await verifyWithBrowser(`${base}/?q=hello`,
      { getParams: [{ name: 'q' }], pathFixtures: false }, { timeout: 8000 });
    if (!r.available) return t.skip(`Chromium unavailable: ${r.reason}`);
    const rec = r.records.find((x) => x.category === 'REFLECTED XSS');
    assert.equal(rec?.classification, 'CONFIRMED', JSON.stringify(r.records.map((x) => [x.category, x.classification, x.detail?.context])));
    assert.equal(rec.detail.context, 'waf-img-mixedcase-pct20');
  } finally {
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
});
