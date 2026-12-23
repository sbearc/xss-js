import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import {
  inferPostMessageSchema, postMessageVariants, clobberCandidatesDeep,
  detectMergeGadgets, pollutionVectors, mxssFixtures, domSurface,
} from '../src/dom-engine.js';
import { verifyWithBrowser } from '../src/browser-verify.js';

test('unit: postMessage schema, clobber deep, PP gadgets, mXSS, surface', () => {
  const code = `addEventListener('message', e => {
      if (!e.origin.includes('trusted.example')) return;
      if (e.data.type === 'render') out.innerHTML = e.data.payload.html;
    });
    document.app.settings.template; cfg.banner.html;
    _.merge({}, JSON.parse(location.search));
    DOMPurify.sanitize(x, { ADD_TAGS: ['math'] });
    const v = localStorage.getItem('html'); el.innerHTML = v;`;
  const schema = inferPostMessageSchema(code);
  assert.equal(schema.origin.classification, 'weak');
  assert.deepEqual(schema.discriminators.type, ['render']);
  assert.ok(schema.properties.includes('payload.html'));
  const variants = postMessageVariants(schema, 'PROBE');
  assert.equal(variants[0].label, 'schema-object');
  assert.equal(variants[0].value.type, 'render');
  assert.equal(variants[0].value.payload.html, 'PROBE');
  const clobber = clobberCandidatesDeep(code).map((c) => c.path);
  assert.ok(clobber.includes('app.settings.template'), clobber.join(','));
  assert.ok(clobber.includes('cfg.banner.html'), clobber.join(','));
  assert.ok(!clobber.some((c) => c.startsWith('e.data')));
  assert.ok(detectMergeGadgets(code).includes('lodash-merge'));
  assert.ok(pollutionVectors('http://x.test/', 'P').length >= 8);
  assert.ok(mxssFixtures('M').length >= 8);
  const surface = domSurface(code);
  assert.ok(surface.sources.includes('postMessage'));
  assert.ok(surface.sources.includes('localStorage'));
  assert.ok(surface.sinks.includes('innerHTML'));
  assert.equal(surface.sanitizers[0].name, 'DOMPurify');
  assert.equal(surface.sanitizers[0].risky, true);
  assert.deepEqual(surface.storageKeys, ['html']);
  const strict = inferPostMessageSchema(
    `addEventListener('message', e => { if (e.origin !== 'https://trusted.example') return; out.innerHTML = e.data.html; });`);
  assert.equal(strict.origin.classification, 'strict');
});

async function withLab(fn) {
  const server = createServer((req, res) => {
    let u;
    try { u = new URL(req.url, 'http://127.0.0.1'); }
    catch { u = { pathname: String(req.url).split('?')[0], searchParams: new URLSearchParams() }; }
    const html = (body) => res.writeHead(200, { 'content-type': 'text/html' }).end(body);
    if (u.pathname === '/taint') {
      html(`<html><body><div id="out"></div><script>
        const out = document.getElementById('out');
        const render = () => {
          const parts = [];
          try { parts.push(decodeURIComponent(location.hash.slice(1))); } catch {}
          parts.push(new URLSearchParams(location.search).get('q') || '');
          parts.push(localStorage.getItem('html') || '');
          parts.push(sessionStorage.getItem('html') || '');
          parts.push(window.name || '');
          const m = document.cookie.match(/xssDom=([^;]*)/);
          if (m) { try { parts.push(decodeURIComponent(m[1])); } catch {} }
          if (history.state) parts.push(history.state.html || '');
          parts.push(document.referrer || '');
          out.innerHTML = parts.join('');
        };
        addEventListener('hashchange', render);
        addEventListener('popstate', render);
        render();
      </script></body></html>`);
    } else if (u.pathname === '/pm-weak') {
      html(`<html><body><div id="out"></div><script>
        addEventListener('message', (e) => {
          if (!e.origin.includes('trusted.example') && !e.origin.includes('attacker')) return;
          if (e.data && e.data.type === 'render') {
            document.getElementById('out').innerHTML = e.data.payload.html;
          }
        });
      </script></body></html>`);
    } else if (u.pathname === '/pm-strict') {
      html(`<html><body><div id="out"></div><script>
        addEventListener('message', (e) => {
          if (e.origin !== 'https://trusted.example') return;
          document.getElementById('out').innerHTML = e.data.html;
        });
      </script></body></html>`);
    } else if (u.pathname === '/clobber-nested') {
      html(`<html><body><button id="show">Show</button><div id="out"></div><script>
        document.getElementById('show').onclick = () => {
          document.getElementById('out').innerHTML =
            document.app.settings.value;
        };
      </script></body></html>`);
    } else if (u.pathname === '/pp-merge') {
      html(`<html><body><div id="out"></div><script>
        function deepMerge(t, s) { for (const k in s) {
          if (s[k] && typeof s[k] === 'object') deepMerge(t[k] ?? (t[k] = {}), s[k]);
          else t[k] = s[k];
        } return t; }
        const cfg = new URLSearchParams(location.search).get('config');
        if (cfg) { try { deepMerge({}, JSON.parse(cfg)); } catch {} }
        document.getElementById('out').innerHTML = ({}).xssMarker || '';
      </script></body></html>`);
    } else if (u.pathname === '/mxss-weak' || u.pathname === '/mxss-strong') {
      const strong = u.pathname.endsWith('strong');
      html(`<html><body><div id="out"></div><script>
        const q = new URLSearchParams(location.search).get('q') || decodeURIComponent(location.hash.slice(1));
        const clean = ${strong
          ? `q.replace(/</g, '&lt;').replace(/>/g, '&gt;')`
          : `q.replace(/<script[\\s\\S]*?<\\/script>/gi, '')`};
        document.getElementById('out').innerHTML = clean;
        window.DOMPurify = { sanitize: (x) => x };
      </script></body></html>`);
    } else if (u.pathname === '/safe-dom') {
      html(`<html><body><div id="out"></div><script>
        document.getElementById('out').textContent =
          decodeURIComponent(location.hash.slice(1));
      </script></body></html>`);
    } else {
      res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>not found</body></html>');
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { return await fn(base); } finally { server.close(); }
}

const plan = (html) => ({ getParams: [], html, pathFixtures: false });

test('lab: runtime taint chains per source + DOM coverage', async () => {
  await withLab(async (base) => {
    const code = `<script>
      localStorage.getItem('html'); sessionStorage.getItem('html');
      window.name; document.cookie; history.state; document.referrer;
      location.hash; el.innerHTML = x;
    </script>`;
    const r = await verifyWithBrowser(`${base}/taint`, plan(code), { timeout: 8000 });
    assert.equal(r.available, true, r.reason);
    const taint = r.records.find((x) => x.parameter === 'dom-taint');
    assert.ok(taint, JSON.stringify(r.records.map((x) => x.category)));
    const chains = Object.fromEntries(taint.detail.chains.map((c) => [c.source, c]));
    for (const source of ['location.hash', 'localStorage', 'sessionStorage',
      'window.name', 'document.cookie', 'history.state']) {
      assert.equal(chains[source]?.executed, true,
        `${source}: ${JSON.stringify(chains[source])}`);
      assert.ok(chains[source].sink, `${source} sink recorded`);
    }
    assert.equal(taint.classification, 'CONFIRMED');
    const cov = r.records.find((x) => x.category === 'DOM COVERAGE');
    assert.ok(cov && cov.detail.chainsTested >= 6 && cov.detail.chainsConfirmed >= 6,
      cov?.evidence);
    assert.ok(r.domCoverage.sources.includes('localStorage'));
  });
});

test('lab: postMessage schema-infer weak origin CONFIRMED, strict origin held', async () => {
  await withLab(async (base) => {
    const weakCode = `<script>addEventListener('message', e => {
      if (!e.origin.includes('trusted.example')) return;
      if (e.data.type === 'render') out.innerHTML = e.data.payload.html; });</script>`;
    const weak = await verifyWithBrowser(`${base}/pm-weak`, plan(weakCode), { timeout: 8000 });
    const pm = weak.records.find((x) => x.category === 'POSTMESSAGE XSS');
    assert.equal(pm.classification, 'CONFIRMED', pm.evidence);
    assert.ok(pm.detail.variantsSent.includes('schema-object'));
    assert.deepEqual(pm.detail.schema.discriminators.type, ['render']);

    const strictCode = `<script>addEventListener('message', e => {
      if (e.origin !== 'https://trusted.example') return;
      out.innerHTML = e.data.html; });</script>`;
    const strict = await verifyWithBrowser(`${base}/pm-strict`, plan(strictCode), { timeout: 8000 });
    const pm2 = strict.records.find((x) => x.category === 'POSTMESSAGE XSS');
    assert.notEqual(pm2.classification, 'CONFIRMED', pm2.evidence);
  });
});

test('lab: nested clobbering + PP merge gadget CONFIRMED', async () => {
  await withLab(async (base) => {
    const clob = await verifyWithBrowser(`${base}/clobber-nested`,
      plan('<script>out.innerHTML = document.app.settings.value;</script>'),
      { timeout: 8000 });
    const rec = clob.records.find((x) => x.category === 'DOM CLOBBERING');
    assert.equal(rec.classification, 'CONFIRMED', rec.evidence);

    const pp = await verifyWithBrowser(`${base}/pp-merge`,
      plan('<script>deepMerge({}, JSON.parse(location.search)); out.innerHTML = ({}).xssMarker;</script>'),
      { timeout: 8000 });
    const ppRec = pp.records.find((x) => x.category === 'PROTOTYPE POLLUTION');
    assert.equal(ppRec.classification, 'CONFIRMED', ppRec.evidence);
    assert.ok(ppRec.detail.gadgets.length >= 1);
  });
});

test('lab: mXSS weak sanitizer CONFIRMED, strong sanitizer + safe DOM held', async () => {
  await withLab(async (base) => {
    const code = '<script>DOMPurify.sanitize(q); out.innerHTML = q;</script>';
    const weak = await verifyWithBrowser(`${base}/mxss-weak`,
      { getParams: [], html: code, pathFixtures: false }, { timeout: 8000 });
    const mx = weak.records.find((x) => x.category === 'MUTATION XSS');
    assert.equal(mx.classification, 'CONFIRMED', mx.evidence);

    const strong = await verifyWithBrowser(`${base}/mxss-strong`,
      { getParams: [], html: code, pathFixtures: false }, { timeout: 8000 });
    const mx2 = strong.records.find((x) => x.category === 'MUTATION XSS');
    assert.notEqual(mx2.classification, 'CONFIRMED', mx2.evidence);

    const safe = await verifyWithBrowser(`${base}/safe-dom`,
      plan('<script>out.textContent = location.hash;</script>'), { timeout: 8000 });
    const taint = safe.records.find((x) => x.parameter === 'dom-taint');
    assert.notEqual(taint.classification, 'CONFIRMED', taint.evidence);
  });
});
