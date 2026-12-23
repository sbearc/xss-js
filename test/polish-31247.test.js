import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { routeProbeVerdict, looksLikeNotFound, siblingFamilyOf } from '../src/routes.js';
import { scanUrls, infoTemplateKey, summarizeInfoByCategory, paramPatternKey } from '../src/scanner.js';

const execFileAsync = promisify(execFile);

const levelPage = (n) => `<html><head><title>Level ${n}</title></head><body>
  <nav><a href="/">home</a><a href="/level${n}/source">source</a></nav>
  <h1>Level ${n}</h1><iframe src="/level${n}/frame"></iframe>
  <p>${`challenge content for stage ${n} with distinct words alpha${n} bravo${n} `.repeat(6)}</p>
  </body></html>`;
const framePage = (n) => `<html><head><title>Frame ${n}</title></head><body>
  <form method="get" action="/level${n}/frame"><input name="query"></form>
  <div id="out">${`frame surface words charlie${n} delta${n} `.repeat(6)}</div>
  </body></html>`;
const notFoundPage = (path) => `<html><head><title>Page not found</title></head><body>
  <h1>404 — this level does not exist</h1><p>Sorry, ${path} was not found on this server.</p>
  </body></html>`;

test('unit: route verdict rejects soft-404 siblings, accepts real sibling', () => {
  const baseline = { status: 404, text: '<html><title>404</title><body>not found</body></html>' };
  const ref = { status: 200, text: levelPage(1) };
  // Error page with HTTP 200 + not-found phrase: reject despite status.
  assert.equal(looksLikeNotFound({ status: 200, text: notFoundPage('/level7') }), true);
  assert.deepEqual(
    routeProbeVerdict({ baseline, candidate: { status: 200, text: notFoundPage('/level7') }, siblingRef: ref, strict: true }).valid,
    false);
  // HTTP 404 candidate never queues, even if baseline was 200.
  assert.equal(routeProbeVerdict({
    baseline: { status: 200, text: levelPage(1) },
    candidate: { status: 404, text: notFoundPage('/level7') }, strict: true,
  }).valid, false);
  // Soft-404 shell identical to baseline (path echo normalized): reject.
  const shell = (p) => `<html><head><title>App</title></head><body><div id="root">loading application shell navigation menu dashboard settings profile logout ${p}</div></body></html>`;
  assert.equal(routeProbeVerdict({
    baseline: { status: 200, text: shell('/xssjs-route-baseline-abc') },
    candidate: { status: 200, text: shell('/level7') }, siblingRef: ref, strict: true,
  }).valid, false);
  // Real sibling: same shell structure, different level content: accept.
  assert.equal(routeProbeVerdict({
    baseline, candidate: { status: 200, text: levelPage(2) }, siblingRef: ref, strict: true,
  }).valid, true);
  assert.equal(siblingFamilyOf('/level7/frame').key, '/level{n}/frame');
  assert.equal(siblingFamilyOf('/level7/frame').value, 7);
});

test('unit: INFO template dedupe + category summary + param pattern keys', () => {
  const a = { status: 'INFO', category: 'HIDDEN PARAM', url: 'http://x/level1',
    evidence: 'path=/level1 probed=114 names in 15 requests; found=[none]' };
  const b = { status: 'INFO', category: 'HIDDEN PARAM', url: 'http://x/level2/frame',
    evidence: 'path=/level2/frame probed=113 names in 15 requests; found=[none]' };
  assert.equal(infoTemplateKey(a), infoTemplateKey(b));
  const summary = summarizeInfoByCategory([a, b,
    { status: 'INFO', category: 'COVERAGE' }, { status: 'VULN', category: 'REFLECTED XSS' }]);
  assert.deepEqual(summary, [
    { category: 'HIDDEN PARAM', count: 2 }, { category: 'COVERAGE', count: 1 }]);
  // Same parameter pattern across siblings counts once.
  assert.equal(paramPatternKey('/level1/frame', 'form-get:query'),
    paramPatternKey('/level6/frame', 'query:query'));
  assert.equal(paramPatternKey('/level1', 'path-param:/level{n}'),
    paramPatternKey('/level6', 'path-param:/level{n}'));
  assert.notEqual(paramPatternKey('/level1/frame', 'fragment:query'),
    paramPatternKey('/level1/frame', 'query:query'));
});

async function labServer(handler) {
  const server = createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}

function gameHandler(requestLog) {
  return (req, res) => {
    let u;
    try { u = new URL(req.url, 'http://127.0.0.1'); }
    catch { u = { pathname: String(req.url).split('?')[0] }; }
    const p = u.pathname.replace(/\/$/, '') || '/';
    requestLog.push(p);
    const html = (body, status = 200) => res.writeHead(status, { 'content-type': 'text/html' }).end(body);
    if (p === '/') return html('<html><head><title>game</title></head><body><h1>game</h1><a href="/level1">level1</a></body></html>');
    const level = p.match(/^\/level(\d+)$/);
    if (level) {
      const n = Number(level[1]);
      return n >= 1 && n <= 3 ? html(levelPage(n)) : html(notFoundPage(p), 200); // soft-404
    }
    const frame = p.match(/^\/level(\d+)\/frame$/);
    if (frame) {
      const n = Number(frame[1]);
      return n >= 1 && n <= 3 ? html(framePage(n)) : html(notFoundPage(p), 200);
    }
    const source = p.match(/^\/level(\d+)\/source$/);
    if (source) {
      const n = Number(source[1]);
      return n >= 1 && n <= 3
        ? html(`<html><head><title>Source ${n}</title></head><body><pre>source code stage ${n}</pre></body></html>`)
        : html(notFoundPage(p), 200);
    }
    return html(notFoundPage(p), 404);
  };
}

test('lab: fake siblings 4+ (soft-404 200) not scanned, expansion stops after 2 failures', async () => {
  const requestLog = [];
  const { server, base } = await labServer(gameHandler(requestLog));
  try {
    const r = await scanUrls([`${base}/`], {
      authorized: true, crawl: true, verify: false, browser: null, blind: false,
      submitForms: false, timeout: 3000, concurrency: 5, maxPages: 40, hiddenParams: false,
    });
    const scannedPaths = r.targets.map((t) => new URL(t.url).pathname.replace(/\/$/, '') || '/');
    for (const expected of ['/level1', '/level2', '/level3', '/level1/frame', '/level2/frame', '/level3/frame']) {
      assert.ok(scannedPaths.includes(expected), `${expected} in ${JSON.stringify(scannedPaths)}`);
    }
    for (const fake of ['/level4', '/level5', '/level6', '/level7', '/level10',
      '/level4/frame', '/level7/frame', '/level10/frame', '/level4/source']) {
      assert.ok(!scannedPaths.includes(fake), `${fake} must not scan: ${JSON.stringify(scannedPaths)}`);
    }
    // 2 consecutive failures (4,5) stop the family: 6+ never even probed.
    for (const unprobed of ['/level6', '/level7', '/level8', '/level9', '/level10',
      '/level6/frame', '/level7/frame', '/level10/frame']) {
      assert.ok(!requestLog.includes(unprobed),
        `${unprobed} must not be probed: ${JSON.stringify(requestLog)}`);
    }
    // Params unique per pattern: /level{n} path-param, /level{n}/frame
    // query, /level{n}/frame path-param, /level{n}/source path-param.
    assert.ok(r.summary.coverage.paramsFoundRaw > r.summary.coverage.paramsFound,
      JSON.stringify(r.summary.coverage));
    assert.equal(r.summary.coverage.paramsFound, 4, JSON.stringify(r.summary.coverage));
    assert.ok(r.summary.coverage.paramsExecuted <= r.summary.coverage.paramsFound);
    const inventory = r.findings.find((f) => f.category === 'PATH INVENTORY');
    assert.ok(inventory && !/\/level[4-9]\b/.test(inventory.evidence), inventory?.evidence);
  } finally {
    server.closeAllConnections?.();
    await new Promise((res) => server.close(res));
  }
});

test('cli: INFO repeats summarized, PATH INVENTORY still shown', async () => {
  const requestLog = [];
  const { server, base } = await labServer(gameHandler(requestLog));
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath,
      ['xss.js', '--url', `${base}/`, '--no-update', '--no-report', '--no-verify'],
      { cwd: new URL('..', import.meta.url).pathname, timeout: 60000, killSignal: 'SIGKILL',
        env: { ...process.env, NO_COLOR: '1' } });
    const out = stdout + stderr;
    const hiddenLines = out.split('\n').filter((l) => l.includes('[INFO] HIDDEN PARAM'));
    assert.equal(hiddenLines.length, 1, out.slice(-3000));
    assert.match(out, /INFO summary: .*HIDDEN PARAM x\d+/);
    assert.match(out, /\[INFO\] PATH INVENTORY/);
    assert.match(out, /Surface: params found=\d+ executed=\d+/);
    assert.ok(!/done .*\/level[4-9]\b/.test(out), out.slice(-3000));
  } finally {
    server.closeAllConnections?.();
    await new Promise((res) => server.close(res));
  }
});
