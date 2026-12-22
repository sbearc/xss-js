import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const run = promisify(execFile);
const CLI = new URL('../xss.js', import.meta.url).pathname;
const LAB = new URL('../examples/lab.html', import.meta.url).pathname;
const cli = (...args) => run('node', [CLI, ...args], { env: { ...process.env, NO_COLOR: '1' } });

test('cli help + categories + category detail', async () => {
  assert.match((await cli('help')).stdout, /blind-plan/);
  const cats = JSON.parse((await cli('categories', '--json')).stdout);
  assert.equal(cats.length, 9);
  assert.match((await cli('category', 'mutation')).stdout, /Evidence required/);
});

test('cli marker --polyglot --json is inert', async () => {
  const out = JSON.parse((await cli('marker', '--polyglot', '--json')).stdout);
  assert.match(out.marker, /^HEMKEL_XSS_/);
  assert.doesNotMatch(out.inertPolyglot, /script|on\w+=|javascript:/i);
});

test('cli analyze text/json/html report files', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'xss-js-'));
  const text = await cli('analyze', '--file', LAB, '--marker', 'HEMKEL_XSS_MARKER_DEMO');
  assert.match(text.stdout, /confirmed XSS: 0/);
  assert.match(text.stdout, /needs-execution-proof/);
  await cli('analyze', '--file', LAB, '--marker', 'HEMKEL_XSS_MARKER_DEMO', '--format', 'json', '--out', join(dir, 'r.json'));
  const json = JSON.parse(await readFile(join(dir, 'r.json'), 'utf8'));
  assert.equal(json.summary.confirmedXss, 0);
  await cli('analyze', '--file', LAB, '--marker', 'HEMKEL_XSS_MARKER_DEMO', '--format', 'html', '--out', join(dir, 'r.html'));
  assert.match(await readFile(join(dir, 'r.html'), 'utf8'), /Evidence rule/);
});

test('cli scan/inputs/context/url/encoding/blind-plan smoke', async () => {
  assert.match((await cli('scan', '--file', new URL('../examples/lab.js', import.meta.url).pathname)).stdout, /flow hint/);
  assert.match((await cli('inputs', '--file', LAB)).stdout, /Hidden: 2/);
  assert.match((await cli('context', '--file', LAB, '--marker', 'HEMKEL_XSS_MARKER_DEMO')).stdout, /html-text/);
  assert.match((await cli('url', '--url', 'http://localhost:3000/a?q=1#tab=x')).stdout, /query/);
  assert.match((await cli('encoding', '--input', 'M < >', '--output', 'M &lt; &gt;')).stdout, /html-entity-encoded/);
  assert.match((await cli('blind-plan', '--fields', 'name,comment')).stdout, /sends nothing/);
});

test('cli errors are clean with exit code 2', async () => {
  await assert.rejects(cli('analyze', '--file', '/nonexistent.html'),
    (e) => e.code === 2 && /\[E_IO\]/.test(e.stderr));
  await assert.rejects(cli('bogus-command'),
    (e) => e.code === 2 && /Unknown command/.test(e.stderr));
  await assert.rejects(cli('url', '--url', 'not a url'),
    (e) => e.code === 2 && /Invalid URL/.test(e.stderr));
});

test('cli autoscan exits by itself after Summary (no stuck spinner/prompt)', async () => {
  const { createVulnerableLab } = await import('../examples/vulnerable-lab.js');
  const lab = createVulnerableLab();
  const addr = await lab.listen(0);
  try {
    const { stderr } = await run('node',
      [CLI, '--url', `http://127.0.0.1:${addr.port}/?q=test`, '--no-update', '--no-verify',
        '--no-crawl', '--no-subdomains', '--no-report'],
      { env: { ...process.env, NO_COLOR: '1' }, timeout: 30000 });
    assert.match(stderr, /Summary: targets=1/);
  } finally {
    await lab.close();
  }
});
