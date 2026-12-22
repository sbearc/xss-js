import test from 'node:test';
import assert from 'node:assert/strict';
import { mineJs } from '../src/js-mining.js';
import { analyzeJwt } from '../src/jwt.js';
import { parseCtEntries, parseRobots, parseSitemap, apiPathsFromUrls, techFingerprint } from '../src/recon.js';
import { diffReports } from '../src/diff.js';
import { toSarif } from '../src/sarif.js';
import { contextFixtures } from '../src/browser-verify.js';
import { scanUrls } from '../src/scanner.js';
import { createVulnerableLab } from '../examples/vulnerable-lab.js';

test('js mining: endpoints, ws, sourcemap, secret redacted', () => {
  const m = mineJs('fetch("/api/users"); new WebSocket("ws://h/ws"); const k="sk-lab-1234567890"; //# sourceMappingURL=/a.map');
  assert.ok(m.endpoints.includes('/api/users'));
  assert.ok(m.websockets.length >= 1);
  assert.equal(m.sourceMap, '/a.map');
  assert.equal(m.secrets.length, 1);
  assert.ok(!m.secrets[0].redacted.includes('1234567890'));
});

test('jwt offline analysis flags alg none + no exp', () => {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const a = analyzeJwt(`${b64({ alg: 'none' })}.${b64({ sub: '1' })}.`);
  assert.ok(a.issues.some((i) => i.issue === 'alg=none' && i.severity === 'high'));
  assert.ok(a.issues.some((i) => /no exp/.test(i.issue)));
});

test('recon parsers: CT, robots, sitemap, wayback api paths, tech', () => {
  assert.deepEqual(parseCtEntries([{ name_value: '*.api.example.com\nwww.example.com' }], 'example.com'),
    ['api.example.com', 'www.example.com']);
  assert.ok(parseRobots('Disallow: /api/admin').includes('/api/admin'));
  assert.deepEqual(apiPathsFromUrls(parseSitemap('<loc>https://x/api/users</loc>')), ['/api/users']);
  assert.ok(techFingerprint({ server: 'nginx' }, '__NEXT_DATA__').join(' ').includes('Next.js'));
});

test('diff + sarif shapes', () => {
  const prev = { findings: [{ category: 'REFLECTED XSS', url: 'u', parameter: 'q', status: 'VULN', classification: 'CONFIRMED' }] };
  const cur = { findings: [] };
  assert.equal(diffReports(prev, cur).summary.resolved, 1);
  const sarif = toSarif({ findings: [{ category: 'REFLECTED XSS', status: 'VULN', title: 't', evidence: 'e', url: 'u', severity: 'high' }] });
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results[0].level, 'error');
});

test('context fixtures cover html/script/template/attr/mxss', () => {
  const contexts = contextFixtures('M').map((f) => f.context);
  assert.deepEqual(contexts, ['html', 'script-string-double', 'script-string-single', 'script-template', 'attribute-url', 'mxss-namespace']);
});

test('one-command lab scan: crawl, api, ws, openapi, cors, blind, stored', async (t) => {
  const lab = createVulnerableLab();
  const addr = await lab.listen(0);
  try {
    const result = await scanUrls([`http://127.0.0.1:${addr.port}/?q=test`], {
      verify: true, browser: 'chromium', headless: true, submitForms: true,
      headers: { cookie: 'session=lab-session' }, maxPages: 9, crawlDepth: 1, timeout: 10000,
    });
    const cats = new Set(result.findings.map((f) => f.category));
    if (!result.targets[0].verification?.available) return t.skip('Chromium unavailable');
    for (const expected of ['JSON API REFLECTION', 'OPENAPI DISCOVERY', 'JS MINING',
      'WEBSOCKET REFLECTION', 'CORS', 'STORED XSS', 'BLIND/STORED XSS', 'SECRET IN JS', 'EXPOSURE', 'GRAPHQL INTROSPECTION', 'CSWSH']) {
      assert.ok(cats.has(expected), `missing ${expected}: ${[...cats].join(',')}`);
    }
    assert.ok(result.summary.targets > 1, 'crawl must visit linked pages');
    const reflected = result.findings.filter((f) => f.category === 'REFLECTED XSS' && f.classification === 'CONFIRMED');
    assert.ok(reflected.some((f) => /script-string/.test(f.evidence)), 'script context confirmed via crawl');
    assert.ok(reflected.some((f) => /attribute-url/.test(f.evidence)), 'attr context confirmed via crawl');
    const cors = result.findings.find((f) => f.category === 'CORS');
    assert.equal(cors.classification, 'CONFIRMED');
    const blind = result.findings.find((f) => f.category === 'BLIND/STORED XSS');
    assert.equal(blind.classification, 'CONFIRMED');
    assert.ok(result.findings.some((f) => f.category === 'EXPOSURE' && f.classification === 'CONFIRMED'));
    assert.ok(result.findings.some((f) => f.category === 'GRAPHQL INTROSPECTION' && f.classification === 'CONFIRMED'));
  } finally { await lab.close(); }
});
