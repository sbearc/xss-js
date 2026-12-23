import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createVulnerableLab } from '../examples/vulnerable-lab.js';
import { scanTarget, scanUrls, isLocalTarget, dedupeFindings, formatFindingLine, contentHash } from '../src/scanner.js';
import { createServer } from 'node:http';

const run = promisify(execFile);
const CLI = new URL('../xss.js', import.meta.url).pathname;

async function withLab(fn) {
  const lab = createVulnerableLab();
  const addr = await lab.listen(0);
  try { return await fn(lab, `http://127.0.0.1:${addr.port}`); }
  finally { await lab.close(); }
}

test('lab scan verifies VULN reflected + DOM, POTENTIAL postmessage', async () => {
  await withLab(async (lab, base) => {
    const r = await scanTarget(`${base}/?q=test`, { timeout: 5000 });
    assert.equal(r.mode, 'lab');
    const vuln = r.findings.filter((f) => f.status === 'VULN');
    assert.ok(vuln.some((f) => f.category === 'REFLECTED XSS' && f.parameter === 'query:q'), JSON.stringify(vuln, null, 1));
    assert.ok(vuln.some((f) => f.category === 'DOM XSS' && /source-to-sink flow confirmed/.test(f.evidence)));
    assert.ok(r.findings.some((f) => f.status === 'POTENTIAL' && f.category === 'POSTMESSAGE XSS'
      && /unvalidated message origin/.test(f.evidence)));
    assert.ok(r.findings.some((f) => f.category === 'STORED XSS'));
    assert.ok(r.findings.some((f) => f.category === 'BLIND XSS'));
    // Inventory: GET/POST params, hidden inputs, forms.
    assert.deepEqual(r.inventory.getParams.map((p) => p.name), ['q']);
    assert.ok(r.inventory.postParams.some((p) => p.name === 'comment'));
    assert.ok(r.inventory.hiddenInputs.some((f) => f.name === 'csrf'));
    // Every finding carries the required fields.
    for (const f of r.findings) {
      assert.ok(f.url && f.category && f.severity && f.evidence && f.remediation, JSON.stringify(f));
      assert.ok(Array.isArray(f.reproducibleSteps) && f.reproducibleSteps.length, f.title);
      assert.match(formatFindingLine(f), /^\[(VULN|POTENTIAL|INFO)\] .+ - http.+ - Evidence: .+/);
    }
    assert.equal(r.summary.total, r.findings.length);
  });
});

test('safe route produces NO false VULN', async () => {
  await withLab(async (lab, base) => {
    const r = await scanTarget(`${base}/safe?q=test`, { timeout: 5000 });
    assert.equal(r.summary.VULN, 0, JSON.stringify(r.findings.filter((f) => f.status === 'VULN')));
    assert.ok(r.findings.some((f) => /encoded \/ safe context|not reflected/.test(f.title)));
  });
});

test('passive mode: single GET, no marker planting, never VULN', async () => {
  await withLab(async (lab, base) => {
    const before = lab.requests.length;
    const r = await scanTarget(`${base}/?q=test`, { timeout: 5000, passive: true });
    assert.equal(r.mode, 'passive');
    assert.equal(r.summary.VULN, 0);
    const sent = lab.requests.slice(before);
    assert.equal(sent.length, 1, JSON.stringify(sent));
    assert.ok(!sent[0].query.includes('HEMKEL'), 'no marker sent in passive mode');
    assert.ok(r.findings.some((f) => f.status === 'POTENTIAL' && f.category === 'DOM XSS'));
  });
});

test('stored verification only with explicit submitForms', async () => {
  await withLab(async (lab, base) => {
    const noSubmit = await scanTarget(`${base}/?q=test`, { timeout: 5000 });
    assert.ok(!lab.requests.some((r) => r.method === 'POST'), 'no POST without --submit-forms');
    assert.ok(!noSubmit.findings.some((f) => f.category === 'STORED XSS' && f.status === 'VULN'));
    const withSubmit = await scanTarget(`${base}/?q=test`, { timeout: 5000, submitForms: true });
    assert.ok(withSubmit.findings.some((f) => f.category === 'STORED XSS' && f.status === 'VULN'),
      JSON.stringify(withSubmit.findings.filter((f) => f.category === 'STORED XSS')));
  });
});

test('dedup, local-target detection, multi-url summary', async () => {
  assert.equal(isLocalTarget('http://127.0.0.1:3000/'), true);
  assert.equal(isLocalTarget('https://example.com/'), false);
  const dup = { status: 'INFO', category: 'CSP', url: 'http://x/', parameter: null, title: 'No CSP' };
  assert.equal(dedupeFindings([dup, { ...dup }]).length, 1);
  await withLab(async (lab, base) => {
    const r = await scanUrls([`${base}/?q=test`, `${base}/safe?q=test`], { timeout: 5000, concurrency: 2, crawl: false });
    assert.equal(r.summary.targets, 2);
    assert.ok(r.summary.VULN >= 2);
    assert.equal(r.summary.total, r.findings.length);
  });
});

test('cli: --help and --url autoscan against local lab', async () => {
  const help = await run('node', [CLI, '--help'], { env: { ...process.env, NO_COLOR: '1' } });
  assert.match(help.stdout, /--url https:\/\/example\.com/);
  await withLab(async (lab, base) => {
    const { stdout, stderr } = await run('node', [CLI, '--url', `${base}/?q=test`, '--no-color'],
      { env: { ...process.env, NO_COLOR: '1' }, timeout: 180000 });
    assert.match(stdout, /\[VULN\] REFLECTED XSS - http:\/\/127\.0\.0\.1/);
    assert.match(stdout, /\[VULN\] DOM XSS - .*Evidence: Chromium source-to-sink execution confirmed/);
    assert.match(stdout, /\[POTENTIAL\] POSTMESSAGE XSS - .*Evidence: unvalidated message origin/);
    assert.match(stderr + stdout, /Summary: targets=\d+ total=\d+ VULN=[1-9]/);
    assert.match(stderr + stdout, /Summary:/); // simple output: no progress spam
  });
});

test('cli: --url --format json emits parseable report, progress on stderr', async () => {
  await withLab(async (lab, base) => {
    const { stdout, stderr } = await run('node', [CLI, '--url', `${base}/safe?q=test`, '--format', 'json'],
      { env: { ...process.env, NO_COLOR: '1' }, timeout: 180000 });
    const report = JSON.parse(stdout);
    assert.ok(!report.findings.some((f) => f.status === 'VULN' && /XSS|INJECTION/.test(f.category)), 'no XSS/INJECTION VULN on safe route');
    assert.ok(report.summary.total > 0);
    assert.match(stderr, /Summary:/);
  });
});

test('dedupe: same evidence across pages collapses per origin, occurrences counted', () => {
  const mk = (url, id) => ({
    status: 'POTENTIAL', category: 'DOM XSS', url, parameter: null,
    title: 'DOM source-to-sink flow hint (variable-flow)',
    evidence: `insertAdjacentHTML: el.insertAdjacentHTML('afterbegin','<style id="georedirect${id}style">') [reachability=conditional]`,
  });
  const deduped = dedupeFindings([
    mk('https://a.example/', '1761222460213'),
    mk('https://a.example/comments', '1779356674487'),
    mk('https://a.example/wp-login.php', '1761222460213'),
    { ...mk('https://a.example/', '1761222460213'), parameter: 'query:q' },
    mk('https://b.example/', '1761222460213'),
  ]);
  assert.equal(deduped.length, 3, JSON.stringify(deduped));
  const collapsed = deduped.find((f) => f.occurrences === 3);
  assert.ok(collapsed, 'three pages, one finding');
  assert.equal(collapsed.affectedUrls.length, 3);
  assert.match(formatFindingLine(collapsed), /\(x3 pages\)/);
});

test('identical shell pages: deep scan skipped, no repeated DOM FP', async () => {
  const shell = (id) => `<html><head><title>shell</title></head><body>
    <a href="/wp-admin/">admin</a><a href="/phpmyadmin">pma</a><a href="/cgi-bin">cgi</a>
    <script>
      var o = 'head'; var i = 'GTM-XXXX'; var dl = 'dataLayer';
      g.getElementsByTagName(o)[0].insertAdjacentHTML('afterbegin','<style id="georedirect${id}style">body{opacity:0.0 !important;}</style>');
      j.src = 'https://www.googletagmanager.com/gtm.js?id=' + i + dl;
    </script></body></html>`;
  assert.equal(contentHash(shell('1761222460213')), contentHash(shell('1779356674487')));
  const hits = new Map();
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://127.0.0.1').pathname;
    hits.set(path, (hits.get(path) ?? 0) + 1);
    res.writeHead(200, { 'content-type': 'text/html' })
      .end(shell(path === '/' ? '1761222460213' : '1779356674487'));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const live = [];
    const r = await scanUrls([`${base}/`], {
      timeout: 5000, concurrency: 3, crawl: true, crawlDepth: 2,
      verify: false, browser: null, submitForms: false, subdomains: false, blind: false,
    }, { onFinding: (f) => live.push(f) });
    const dupes = r.targets.filter((t) => t.inventory?.duplicateOf);
    assert.equal(dupes.length, 3, JSON.stringify(r.targets.map((t) => [t.url, t.inventory?.duplicateOf])));
    for (const t of dupes) assert.equal(t.summary.total, 1, `${t.url} deep scan must be skipped`);
    // Duplicate paths were fetched once (the hash check), never deep-probed.
    for (const path of ['/wp-admin/', '/phpmyadmin', '/cgi-bin']) {
      assert.equal(hits.get(path), 1, `${path} hits=${hits.get(path)}`);
    }
    assert.ok(!r.findings.some((f) => f.status === 'POTENTIAL' && f.category === 'DOM XSS'),
      JSON.stringify(r.findings.filter((f) => f.category === 'DOM XSS')));
    assert.ok(!live.some((f) => f.status === 'POTENTIAL' && f.category === 'DOM XSS'));
    const dupeFinding = r.findings.find((f) => f.category === 'DUPLICATE CONTENT');
    assert.equal(dupeFinding.occurrences, 3);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('dedupe + content hash generic: any dynamic id, any origin/path', () => {
  const mk = (url, id) => ({
    status: 'POTENTIAL', category: 'DOM XSS', url, parameter: null,
    title: 'DOM source-to-sink flow hint (variable-flow)',
    evidence: `innerHTML: el.innerHTML = banner${id} [reachability=conditional]`,
  });
  const deduped = dedupeFindings([
    mk('https://shop.example.test/', '9988776655'),
    mk('https://shop.example.test/cart', '1122334455'),
    mk('https://shop.example.test/checkout', '9988776655'),
    mk('https://blog.example.test/', '9988776655'),
  ]);
  assert.equal(deduped.length, 2, JSON.stringify(deduped));
  assert.equal(deduped.find((f) => f.occurrences === 3).affectedUrls.length, 3);
  const shell = (id, nonce) => `<html><body><div id="widget${id}" nonce="${nonce}"></div>same shell</body></html>`;
  assert.equal(
    contentHash(shell('1234567890', 'abcdef123456')),
    contentHash(shell('9876543210', '123456abcdef')));
  assert.notEqual(contentHash(shell('1234567890', 'x')), contentHash('<html><body>different page</body></html>'));
});
