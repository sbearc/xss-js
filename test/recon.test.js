import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseCtEntries, subdomainsFromCt, subdomainsFromUrls, mergeSubdomains, prioritizeSubdomains,
} from '../src/recon.js';
import { scanUrls } from '../src/scanner.js';

test('subdomainsFromUrls: extracts proper subdomains from archived URLs only', () => {
  const subs = subdomainsFromUrls([
    'https://api.example.com/v1/users',
    'https://app.example.com/login?next=/',
    'https://deep.nested.example.com/x',
    'https://example.com/',
    'https://www.example.com/',
    'https://evil-example.com/',
    'https://example.com.evil.test/',
    'not a url',
  ], 'example.com');
  assert.deepEqual(subs, ['api.example.com', 'app.example.com', 'deep.nested.example.com', 'www.example.com']);
});

test('mergeSubdomains: dedupe, drop apex/www/foreign, priority order', () => {
  const merged = mergeSubdomains([
    ['www.example.com', 'blog.example.com', 'api.example.com', 'example.com'],
    ['app.example.com', 'api.example.com', 'staging.example.com', 'evil-example.com', 'ws.example.com', 'admin.example.com'],
  ], 'example.com');
  assert.deepEqual(merged, [
    'api.example.com', 'ws.example.com', 'admin.example.com', 'app.example.com',
    'staging.example.com', 'blog.example.com',
  ]);
  assert.deepEqual(prioritizeSubdomains(['zzz.example.com', 'dev.example.com', 'graphql.example.com']),
    ['graphql.example.com', 'dev.example.com', 'zzz.example.com']);
  // CT parser must not accept lookalike hosts.
  assert.deepEqual(parseCtEntries([{ name_value: 'api.example.com\nevil-example.com' }], 'example.com'),
    ['api.example.com']);
});

test('subdomainsFromCt: retries once on failure', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls++;
    if (calls === 1) return new Response('rate limited', { status: 429 });
    return Response.json([{ name_value: '*.api.example.com\napp.example.com' }]);
  };
  assert.deepEqual(await subdomainsFromCt('example.com', fetchImpl),
    ['api.example.com', 'app.example.com']);
  assert.equal(calls, 2);
});

test('scanUrls: Wayback subdomains queued and scanned even when CT fails', async () => {
  const originalFetch = globalThis.fetch;
  const fetched = [];
  globalThis.fetch = async (url) => {
    const u = String(url);
    fetched.push(u);
    if (u.includes('crt.sh')) return new Response('rate limited', { status: 429 });
    if (u.includes('web.archive.org')) {
      assert.match(u, /matchType=domain/);
      return Response.json([
        ['original'],
        ['https://api.example.test/v1/users'],
        ['https://app.example.test/login'],
        ['https://example.test/'],
        ['https://www.example.test/'],
        ['https://evil-example.test/'],
        ['https://api.example.test/other'],
      ]);
    }
    return new Response('<html><head><title>t</title></head><body>hello</body></html>',
      { status: 200, headers: { 'content-type': 'text/html' } });
  };
  try {
    const live = [];
    // Many main-domain parameter URLs + tiny maxPages: subdomain roots must
    // still win frontier priority and actually be scanned.
    const urls = ['https://example.test/?q=1',
      ...Array.from({ length: 5 }, (_, i) => `https://example.test/page${i}?q=${i}`)];
    const r = await scanUrls(urls, {
      authorized: true, crawl: false, verify: false, browser: null, blind: false,
      submitForms: false, timeout: 2000, concurrency: 3, maxPages: 4, maxSubdomains: 10, wordlistSubdomains: false,
    }, { onFinding: (f) => live.push(f) });
    const scanned = r.targets.map((t) => t.url);
    assert.ok(scanned.includes('https://api.example.test/'), JSON.stringify(scanned));
    assert.ok(scanned.includes('https://app.example.test/'), JSON.stringify(scanned));
    assert.ok(fetched.some((u) => u.startsWith('https://api.example.test/')));
    const recon = r.findings.find((f) => f.category === 'SUBDOMAIN RECON');
    assert.ok(recon, 'SUBDOMAIN RECON finding present');
    assert.match(recon.evidence, /CT=failed/);
    assert.match(recon.evidence, /Wayback=3/);
    assert.match(recon.evidence, /found=2 \[api\.example\.test, app\.example\.test\]; queued=2 \[api\.example\.test, app\.example\.test\]/);
    assert.ok(live.some((f) => f.category === 'SUBDOMAIN RECON'), 'recon emitted live');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('scanUrls passive: subdomains listed only, never queued', async () => {
  const originalFetch = globalThis.fetch;
  const fetched = [];
  globalThis.fetch = async (url) => {
    const u = String(url);
    fetched.push(u);
    if (u.includes('crt.sh')) return Response.json([{ name_value: 'api.example.test' }]);
    if (u.includes('web.archive.org')) return Response.json([['original']]);
    return new Response('<html><body>hello</body></html>',
      { status: 200, headers: { 'content-type': 'text/html' } });
  };
  try {
    const r = await scanUrls(['https://example.test/'], {
      authorized: false, passive: true, crawl: false, verify: false, browser: null,
      blind: false, submitForms: false, timeout: 2000, maxPages: 5,
    });
    assert.ok(!r.targets.some((t) => t.url.includes('api.example.test')));
    assert.ok(!fetched.some((u) => u.startsWith('https://api.example.test/')));
    const recon = r.findings.find((f) => f.category === 'SUBDOMAIN RECON');
    assert.match(recon.evidence, /found=1 \[api\.example\.test\]; queued=0 \[none\]/);
    assert.match(recon.evidence, /wordlist=skipped-passive/);
    assert.match(recon.evidence, /passive: listed only/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('external tools: fake subfinder/sublist3r on PATH parsed+merged+queued, subdomz not-found noted', async () => {
  const { mkdtemp, writeFile, chmod } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { parseHostLines, externalSubdomains } = await import('../src/external-subdomains.js');
  assert.deepEqual(parseHostLines(
    'banner noise\napi.example.test\nhttps://app.example.test/login\nevil-example.test\n{"host":"ws.example.test"}',
    'example.test'),
  ['api.example.test', 'app.example.test', 'ws.example.test']);

  const dir = await mkdtemp(join(tmpdir(), 'xss-fake-tools-'));
  const fake = async (name, lines) => {
    const path = join(dir, name);
    await writeFile(path, `#!/bin/sh\nprintf '%s\\n' ${lines.map((l) => `'${l}'`).join(' ')}\n`);
    await chmod(path, 0o755);
  };
  await fake('subfinder', ['api.example.test', 'blog.example.test']);
  await fake('sublist3r', ['Sublist3r banner', 'app.example.test', 'api.example.test']);
  // subdomz deliberately absent.
  const env = { ...process.env, PATH: dir };
  const direct = await externalSubdomains('example.test', { env, timeoutMs: 5000 });
  assert.deepEqual(direct.map((r) => [r.name, r.status, r.subs.length]), [
    ['subfinder', 'ok', 2], ['sublist3r', 'ok', 2], ['subdomz', 'not-found', 0],
  ]);

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes('crt.sh')) return Response.json([]);
    if (u.includes('web.archive.org')) return Response.json([['original']]);
    return new Response('<html><body>hello</body></html>',
      { status: 200, headers: { 'content-type': 'text/html' } });
  };
  try {
    const r = await scanUrls(['https://example.test/?q=1'], {
      authorized: true, crawl: false, verify: false, browser: null, blind: false,
      submitForms: false, timeout: 2000, concurrency: 3, maxPages: 10,
      externalEnv: env, externalTimeoutMs: 5000, wordlistSubdomains: false,
    });
    const scanned = r.targets.map((t) => t.url);
    for (const host of ['api', 'app', 'blog']) {
      assert.ok(scanned.includes(`https://${host}.example.test/`), JSON.stringify(scanned));
    }
    const recon = r.findings.find((f) => f.category === 'SUBDOMAIN RECON');
    assert.match(recon.evidence, /subfinder=2/);
    assert.match(recon.evidence, /sublist3r=2/);
    assert.match(recon.evidence, /subdomz=not-found/);
    assert.match(recon.evidence, /found=3 \[[^\]]+\]; queued=3 \[[^\]]+\]/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
