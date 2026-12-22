import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const run = promisify(execFile);
const CLI = new URL('../xss.js', import.meta.url).pathname;
const LAB = new URL('../examples/injection-lab.js', import.meta.url).pathname;
const cli = (...args) => run('node', [CLI, ...args], { env: { ...process.env, NO_COLOR: '1' } });

test('cli injection list + single module metadata/marker', async () => {
  const list = JSON.parse((await cli('injection', '--json')).stdout);
  assert.equal(list.length, 16);
  assert.ok(list.some((m) => m.id === 'ssti' && m.cwe === 'CWE-1336'));
  const one = await cli('injection', 'prototype-pollution');
  assert.match(one.stdout, /CWE-1321/);
  assert.match(one.stdout, /inert probe/);
  assert.match(one.stdout, /lab validation: PASS/);
  await assert.rejects(cli('injection', 'bogus'), (e) => e.code === 2);
});

test('cli inject-scan text/json/html on lab sample', async () => {
  const text = await cli('inject-scan', '--file', LAB,
    '--url', 'http://localhost:3000/login?next=https://example.invalid/&role=user&role=admin');
  assert.match(text.stdout, /Modules: 16/);
  assert.match(text.stdout, /confirmed=0/);
  assert.match(text.stdout, /potential=[1-9]/);
  assert.match(text.stdout, /CWE-89/);
  assert.match(text.stdout, /Template engines: EJS/);

  const dir = await mkdtemp(join(tmpdir(), 'xss-inj-'));
  await cli('inject-scan', '--file', LAB, '--format', 'json', '--out', join(dir, 'r.json'));
  const json = JSON.parse(await readFile(join(dir, 'r.json'), 'utf8'));
  assert.equal(json.summary.moduleCount, 16);
  assert.equal(json.summary.byStatus.confirmed, 0);
  assert.ok(json.findings.every((f) => f.cwe && f.remediation && f.reproducibleSteps.length));

  await cli('inject-scan', '--file', LAB, '--format', 'html', '--out', join(dir, 'r.html'));
  const html = await readFile(join(dir, 'r.html'), 'utf8');
  assert.match(html, /CWE-89/);
  assert.match(html, /Reproduce/);
});

test('cli engines fingerprint + probes, lab-validate, analyze --injections', async () => {
  const eng = await cli('engines', '--text', 'from jinja2 import Template; Template(x).render()');
  assert.match(eng.stdout, /Jinja2\s+medium/);
  const probes = JSON.parse((await cli('engines', '--probes', '--json')).stdout);
  assert.equal(probes.probes.probes.length, 7);

  const lab = await cli('lab-validate');
  assert.match(lab.stdout, /16\/16 injection detectors validated/);

  const combined = await cli('analyze', '--file', new URL('../examples/lab.html', import.meta.url).pathname,
    '--marker', 'HEMKEL_XSS_MARKER_DEMO', '--injections');
  assert.match(combined.stdout, /Web Injection modules \(16\)/);
});
