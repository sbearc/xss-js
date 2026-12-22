import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createVulnerableLab } from '../examples/vulnerable-lab.js';
import { verifyWithBrowser, resolveChromiumPath } from '../src/browser-verify.js';
import { scanTarget } from '../src/scanner.js';

const run = promisify(execFile);
const CLI = new URL('../xss.js', import.meta.url).pathname;

async function withLab(fn) {
  const lab = createVulnerableLab();
  const addr = await lab.listen(0);
  try { return await fn(lab, `http://127.0.0.1:${addr.port}`); }
  finally { await lab.close(); }
}

test('chromium verification CONFIRMS reflected/dom/postmessage/html on lab', async (t) => {
  await withLab(async (lab, base) => {
    const r = await verifyWithBrowser(`${base}/?q=test`, { getParams: [{ name: 'q' }] }, { headless: true, timeout: 10000 });
    if (!r.available) return t.skip(`Chromium unavailable: ${r.reason}`);
    assert.equal(r.browserClosed, true, 'browser must be closed after verification');
    const byCat = Object.fromEntries(r.records.map((x) => [x.category, x.classification]));
    assert.equal(byCat['REFLECTED XSS'], 'CONFIRMED');
    assert.equal(byCat['HTML INJECTION'], 'CONFIRMED');
    assert.equal(byCat['DOM XSS'], 'CONFIRMED');
    assert.equal(byCat['POSTMESSAGE XSS'], 'CONFIRMED');
    const dom = r.records.find((x) => x.category === 'DOM XSS');
    assert.ok(dom.detail.sinkWrites.some((w) => w.sink === 'innerHTML'));
    assert.ok(Array.isArray(dom.detail.network));
  });
});

test('chromium verification: safe route = FALSE POSITIVE, css + stored confirmed', async (t) => {
  await withLab(async (lab, base) => {
    const safe = await verifyWithBrowser(`${base}/safe?q=test`, { getParams: [{ name: 'q' }] }, {});
    if (!safe.available) return t.skip(`Chromium unavailable: ${safe.reason}`);
    assert.equal(safe.summary.CONFIRMED, 0);
    assert.ok(safe.records.every((x) => x.classification === 'FALSE POSITIVE'));
    assert.equal(safe.browserClosed, true);

    const css = await verifyWithBrowser(`${base}/css?theme=x`, { getParams: [{ name: 'theme' }] }, {});
    assert.equal(css.records.find((x) => x.category === 'CSS INJECTION').classification, 'CONFIRMED');

    const stored = await verifyWithBrowser(`${base}/?q=test`, {
      getParams: [], submitForms: true,
      forms: [{ action: '/comment', method: 'post', fields: [{ name: 'comment', type: 'textarea' }] }],
    }, {});
    assert.equal(stored.records.find((x) => x.category === 'STORED XSS').classification, 'CONFIRMED');
    assert.equal(stored.browserClosed, true);
  });
});

test('reflection gate: non-reflected params skip fixture loop (no stuck scan)', async (t) => {
  await withLab(async (lab, base) => {
    const params = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'].map((name) => ({ name }));
    const started = Date.now();
    const r = await verifyWithBrowser(`${base}/safe`, { getParams: params }, {});
    if (!r.available) return t.skip(`Chromium unavailable: ${r.reason}`);
    const reflected = r.records.filter((x) => x.category === 'REFLECTED XSS');
    assert.equal(reflected.length, 8);
    assert.ok(reflected.every((x) => x.classification === 'FALSE POSITIVE'
      && /not reflected/.test(x.evidence) && x.detail.fixturesSkipped >= 73),
      JSON.stringify(reflected.map((x) => x.evidence)));
    assert.ok(Date.now() - started < 30000, '8 non-reflected params must not run 8x73 page loads');
    assert.equal(r.browserClosed, true);
  });
});

test('input-fill: EVERY input column and button is injected, not just first 3', async (t) => {
  const { createServer } = await import('node:http');
  // Vulnerable sink reads the email field (4th column, a type the old
  // selector missed) and only fires from the 4th button (old cap was 3).
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<html><body>
      <input type="text" name="a"><input type="search" name="b">
      <textarea name="c"></textarea><input type="email" name="d">
      <input type="url" name="e"><div contenteditable name="f"></div>
      <select name="g"><option value="x">x</option></select>
      <button>1</button><button>2</button><button>3</button>
      <button id="go">4</button><div id="out"></div>
      <script>document.getElementById('go').onclick = () => {
        document.getElementById('out').innerHTML = document.querySelector('[name=d]').value;
      };</script></body></html>`);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const r = await verifyWithBrowser(`${base}/`, { getParams: [] }, {});
    if (!r.available) return t.skip(`Chromium unavailable: ${r.reason}`);
    const rec = r.records.find((x) => x.category === 'DOM XSS' && x.parameter === 'dom:input');
    assert.ok(rec, JSON.stringify(r.records.map((x) => [x.category, x.parameter])));
    assert.equal(rec.classification, 'CONFIRMED', rec.evidence);
    assert.ok(rec.detail.inputsTested >= 7, JSON.stringify(rec.detail.inputFields));
    assert.ok(rec.detail.inputFields.some((f) => f.type === 'email' && f.name === 'd'));
    assert.ok(rec.detail.buttonsClicked >= 4, `buttonsClicked=${rec.detail.buttonsClicked}`);
  } finally { server.close(); }
});

test('fallback when Chromium unavailable: no crash, no upgrade', async () => {
  const r = await verifyWithBrowser('http://127.0.0.1:1/', { getParams: [{ name: 'q' }] },
    { executablePath: '/nonexistent/chromium-binary' });
  assert.equal(r.available, false);
  assert.match(r.reason, /Chromium launch failed|not installed/);
  assert.equal(r.browserClosed, true);
  assert.ok(resolveChromiumPath('/custom/chrome') === '/custom/chrome');
});

test('scanner integration: --verify upgrades via browser, evidence saved', async (t) => {
  await withLab(async (lab, base) => {
    const dir = await mkdtemp(join(tmpdir(), 'xss-evidence-'));
    const r = await scanTarget(`${base}/?q=test`, {
      timeout: 10000, verify: true, browser: 'chromium', headless: true, evidenceDir: dir,
    });
    if (!r.verification?.available) return t.skip(`Chromium unavailable: ${r.verification?.reason}`);
    assert.equal(r.verification.browserClosed, true);
    assert.ok(r.verification.summary.CONFIRMED >= 4, JSON.stringify(r.verification.summary));
    const vuln = r.findings.filter((f) => f.status === 'VULN');
    assert.ok(vuln.every((f) => f.classification === 'CONFIRMED' && f.verification?.engine === 'playwright-chromium'),
      JSON.stringify(vuln.map((f) => [f.category, f.classification])));
    const files = await readdir(dir);
    assert.ok(files.some((f) => f.endsWith('.json')), files.join(','));
    assert.ok(files.some((f) => f.endsWith('.png')), files.join(','));
  });
});

test('scanner: passive public mode skips browser verification', async () => {
  await withLab(async (lab, base) => {
    const r = await scanTarget(`${base}/?q=test`, { timeout: 5000, passive: true, verify: true, browser: 'chromium' });
    assert.equal(r.summary.VULN, 0);
    assert.ok(r.findings.some((f) => f.category === 'BROWSER VERIFICATION' && /skipped in passive/.test(f.title)));
  });
});

test('cli: --browser chromium --headless --verify on lab', async (t) => {
  await withLab(async (lab, base) => {
    const { stdout, stderr } = await run('node',
      [CLI, '--url', `${base}/?q=test`, '--browser', 'chromium', '--headless', '--verify', '--no-color'],
      { env: { ...process.env, NO_COLOR: '1' }, timeout: 180000 });
    if (/Chromium unavailable/.test(stdout)) return t.skip('Chromium unavailable in this environment');
    assert.match(stdout, /\[VULN\] DOM XSS - .*Chromium source-to-sink execution confirmed/);
    assert.match(stdout, /classification=CONFIRMED/);
    assert.match(stderr + stdout, /Summary: targets=\d+ .*VULN=[1-9]/);
  });
});
