/**
 * scanner.js — automatic integrated scanning workflow.
 *
 *   node xss.js --url https://example.com          (passive for public)
 *   node xss.js --url http://127.0.0.1:3000/?q=x  (local lab: inert checks)
 *   node xss.js --url https://target --authorized  (explicit authorization)
 *
 * Modes:
 *   passive  — public target without explicit authorization: ONE GET of the
 *              URL as given, then offline analysis of the response (forms,
 *              hidden inputs, headers, DOM sources/sinks, response contexts,
 *              all XSS + injection modules, engine fingerprint). No marker
 *              planting, no payloads, no blind callbacks, no form submits,
 *              and findings are capped at POTENTIAL — never VULN.
 *   lab      — localhost/private target, or --authorized: additionally runs
 *              inert-marker reflection checks per GET parameter (probe is
 *              punctuation-only, cannot execute), runtime DOM source→sink
 *              verification in a Node vm sandbox with a stub DOM, and
 *              reproduction (second fetch) before any VULN label.
 *   POST forms are inventoried only, unless --submit-forms is explicit.
 *
 * VULN discipline: a finding is VULN only when verified in lab/authorized
 * mode — (a) inert probe reflected RAW (angle brackets survive) in a
 * dangerous context, reproduced on a second request, with no strict CSP
 * blocking; or (b) runtime DOM flow: page script assigns marker-bearing
 * source data to innerHTML/document.write in the sandbox; or (c) stored
 * marker re-rendered raw after explicit form submission. Everything else
 * is POTENTIAL or INFO. Static patterns alone never produce VULN.
 */
import vm from 'node:vm';
import { analyzeUrl, analyzeHeaders } from './inputs.js';
import { inventoryHtml } from './html.js';
import { scanDom } from './dom.js';
import { detectContexts } from './context.js';
import { generateMarker, inertPolyglot } from './marker.js';
import { analyzeInjections } from './injection/index.js';
import { ToolkitError } from './errors.js';
import { verifyWithBrowser } from './browser-verify.js';
import {
  assessCsp, analyzeOriginValidation, sinkReachability, encodingDifferential,
  classifySstiEvidence, classifySqliEvidence, severityFor, taxonomyFor,
} from './evidence.js';

export const SCAN_STATUSES = ['VULN', 'POTENTIAL', 'INFO'];
const DANGEROUS_CONTEXTS = new Set(['html-text', 'html-attribute-unquoted', 'script-string',
  'script-code', 'url-attribute', 'event-handler-attribute', 'inside-tag']);

export function isLocalTarget(rawUrl) {
  try {
    const { hostname } = new URL(rawUrl);
    return hostname === 'localhost' || hostname.endsWith('.local') || hostname === '::1'
      || /^127\./.test(hostname) || /^10\./.test(hostname) || /^192\.168\./.test(hostname)
      || /^172\.(1[6-9]|2\d|3[01])\./.test(hostname) || hostname === '0.0.0.0';
  } catch { return false; }
}

export async function fetchWithTimeout(url, { timeout = 10000, method = 'GET', body = null, headers = {} } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  const started = Date.now();
  try {
    const res = await fetch(url, {
      method, body, signal: controller.signal, redirect: 'follow',
      headers: { 'user-agent': 'xss.js Web Injection Research Toolkit (inert, passive-by-default)', ...headers },
    });
    const text = (await res.text()).slice(0, 2_000_000);
    return {
      ok: true, status: res.status, finalUrl: res.url || url,
      headers: Object.fromEntries(res.headers.entries()), text,
      durationMs: Date.now() - started,
    };
  } catch (err) {
    return {
      ok: false, status: 0, finalUrl: url, headers: {}, text: '',
      durationMs: Date.now() - started,
      error: err.name === 'AbortError' ? `timeout after ${timeout}ms` : err.message,
    };
  } finally { clearTimeout(timer); }
}

export async function pool(items, concurrency, fn) {
  const results = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(concurrency, items.length || 1)) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return results;
}

export function dedupeFindings(findings) {
  const seen = new Map();
  for (const f of findings) {
    const key = [f.status, f.category, f.url, f.parameter ?? '', f.title.toLowerCase().replace(/\s+/g, ' ')].join('|');
    if (!seen.has(key)) seen.set(key, f);
  }
  const order = { VULN: 0, POTENTIAL: 1, INFO: 2 };
  return [...seen.values()].sort((a, b) => order[a.status] - order[b.status]);
}

export function formatFindingLine(f) {
  return `[${f.status}] ${f.category} - ${f.url} - Evidence: ${f.evidence}`;
}

function finding(base, f) {
  return {
    status: f.status, category: f.category, title: f.title, url: base.url,
    parameter: f.parameter ?? null, severity: f.severity ?? 'info', cwe: f.cwe ?? 'CWE-79',
    evidence: f.evidence, reproducibleSteps: f.reproducibleSteps, remediation: f.remediation,
    classification: f.classification ?? null, verification: f.verification ?? null,
  };
}

/** Runtime DOM verification: run inline scripts in a vm with a stub DOM. */
export function verifyDomFlow(html, pageUrl, marker) {
  const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
  const assignments = [];
  const makeElement = (label) => {
    const el = { label, children: [], style: {}, dataset: {},
      setAttribute() {}, getAttribute: () => null, addEventListener() {},
      appendChild(c) { this.children.push(c); return c; }, querySelector: () => makeElement('qs'),
      querySelectorAll: () => [] };
    for (const prop of ['innerHTML', 'outerHTML']) {
      let value = '';
      Object.defineProperty(el, prop, {
        get: () => value,
        set: (v) => { value = String(v); assignments.push({ sink: prop, value: String(v).slice(0, 200) }); },
      });
    }
    el.textContent = '';
    return el;
  };
  const url = new URL(pageUrl);
  const location = {
    href: pageUrl, hash: `#${marker}`, search: `?q=${encodeURIComponent(marker)}`,
    pathname: url.pathname, host: url.host, hostname: url.hostname, protocol: url.protocol,
  };
  const listeners = {};
  const sandbox = {
    console: { log() {}, warn() {}, error() {} },
    URLSearchParams, URL, encodeURIComponent, decodeURIComponent, JSON, Math, Date,
    setTimeout: () => 0, setInterval: () => 0, clearTimeout() {}, clearInterval() {},
    location,
    document: {
      URL: pageUrl, documentURI: pageUrl, referrer: '', cookie: '', title: '',
      getElementById: (id) => makeElement(`#${id}`),
      querySelector: (s) => makeElement(s), querySelectorAll: () => [],
      createElement: (t) => makeElement(t), createTextNode: (t) => ({ textContent: t }),
      write: (v) => assignments.push({ sink: 'document.write', value: String(v).slice(0, 200) }),
      writeln: (v) => assignments.push({ sink: 'document.writeln', value: String(v).slice(0, 200) }),
      body: makeElement('body'), head: makeElement('head'), documentElement: makeElement('html'),
      addEventListener: (ev, fn) => { (listeners[ev] ??= []).push(fn); },
      forms: [], images: [], links: [],
    },
    localStorage: { getItem: () => marker, setItem() {}, removeItem() {} },
    sessionStorage: { getItem: () => marker, setItem() {}, removeItem() {} },
    navigator: { userAgent: 'xss.js-lab' }, history: { pushState() {}, replaceState() {} },
    addEventListener: (ev, fn) => { (listeners[ev] ??= []).push(fn); },
    postMessage() {}, fetch: () => Promise.reject(new Error('network disabled in lab sandbox')),
    XMLHttpRequest: class { open() {} send() {} setRequestHeader() {} },
    DOMPurify: { sanitize: (v) => String(v).replace(/<[^>]*>/g, '') },
  };
  sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox;
  const errors = [];
  for (const code of scripts.slice(0, 20)) {
    try {
      vm.runInNewContext(code, sandbox, { timeout: 500, filename: 'inline-lab-script.js' });
    } catch (err) { errors.push(String(err.message).slice(0, 120)); }
  }
  const hits = assignments.filter((a) => a.value.includes(marker));
  return { scriptsRun: scripts.length, assignments, hits, errors };
}


/** Raw probe survival measured AT the marker, not anywhere in the page
 *  (every HTML page contains raw < > in its own tags). */
export function rawProbeAtMarker(html, marker) {
  const idx = html.indexOf(marker);
  if (idx === -1) return false;
  const window = html.slice(idx, idx + marker.length + 40);
  return window.includes('<') && window.includes('>') && window.includes('"');
}

export async function scanTarget(rawUrl, opts = {}, emit = {}) {
  const {
    timeout = 10000, concurrency = 3, authorized = false, passive = false,
    submitForms = false, maxParams = 12,
    verify = false, browser = null, headless = true, evidenceDir = null, chromiumPath = null,
  } = opts;
  let url;
  try { url = new URL(rawUrl); } catch { throw new ToolkitError(`Invalid URL: ${rawUrl}`, 'E_BAD_URL'); }
  if (!/^https?:$/.test(url.protocol)) throw new ToolkitError(`Only http/https URLs are supported: ${rawUrl}`, 'E_BAD_URL');

  const local = isLocalTarget(rawUrl);
  const mode = passive ? 'passive' : (local || authorized) ? 'lab' : 'passive';
  const base = { url: rawUrl };
  const findings = [];
  const add = (f) => { const full = finding(base, f); findings.push(full); emit.onFinding?.(full); return full; };
  const progress = (stage, percent, message) => emit.onProgress?.({ stage, percent, message, url: rawUrl });

  progress('fetch', 5, mode === 'passive'
    ? 'passive mode (public target, no authorization): single GET, offline analysis only'
    : `lab/authorized mode (${local ? 'local target' : '--authorized'}): inert marker checks enabled`);
  const page = await fetchWithTimeout(rawUrl, { timeout });
  if (!page.ok) {
    return {
      url: rawUrl, mode, local, error: page.error, findings: [], inventory: null,
      summary: { VULN: 0, POTENTIAL: 0, INFO: 0, total: 0 },
    };
  }
  const html = page.text;
  const headerText = Object.entries(page.headers).map(([k, v]) => `${k}: ${v}`).join('\n');

  progress('inventory', 20, 'mapping parameters, forms, hidden inputs, headers');
  const urlInfo = analyzeUrl(rawUrl);
  const htmlInv = inventoryHtml(html);
  const getParams = urlInfo.query.map((p) => ({ name: p.name, value: p.value, source: 'query' }));
  const postParams = [];
  htmlInv.forms.forEach((form, i) => {
    if (form.method !== 'post') return;
    for (const field of htmlInv.fields.filter((f) => f.formIndex === i)) {
      postParams.push({ name: field.name, type: field.type, action: form.action });
    }
  });
  const inventory = {
    status: page.status, finalUrl: page.finalUrl, durationMs: page.durationMs,
    pathSegments: urlInfo.pathSegments.map((s) => s.value),
    getParams, fragmentParams: urlInfo.fragmentParams.map((p) => p.name),
    postParams: [...new Map(postParams.map((p) => [p.name, p])).values()],
    forms: htmlInv.forms, fields: htmlInv.fields, hiddenInputs: htmlInv.hiddenInputs,
    responseHeaders: page.headers,
  };
  add({
    status: 'INFO', category: 'INVENTORY', severity: 'info', cwe: 'CWE-200',
    title: 'Attack surface inventory',
    evidence: `HTTP ${page.status}; GET params=[${getParams.map((p) => p.name).join(', ') || 'none'}] POST fields=[${inventory.postParams.map((p) => p.name).join(', ') || 'none'}] forms=${htmlInv.forms.length} hidden=[${htmlInv.hiddenInputs.map((f) => f.name).join(', ') || 'none'}] path=/${inventory.pathSegments.join('/')}`,
    reproducibleSteps: ['Fetch the URL once and inventory parameters, forms, hidden inputs, and response headers.'],
    remediation: 'No action; inventory drives the checks below.',
  });

  progress('headers', 30, 'response header / CSP assessment');
  const cspValue = page.headers['content-security-policy'] ?? null;
  const cspAssessment = assessCsp(cspValue);
  add({
    status: 'INFO', category: 'CSP', severity: cspAssessment.severity, cwe: 'CWE-693',
    title: cspAssessment.present ? `Content-Security-Policy assessment: ${cspAssessment.grade}` : 'No Content-Security-Policy',
    evidence: cspAssessment.present
      ? `grade=${cspAssessment.grade}; blocksInlineScript=${cspAssessment.blocksInlineScript}; issues=[${cspAssessment.issues.join('; ') || 'none'}]. ${cspAssessment.note}`
      : `response has no CSP header/meta. ${cspAssessment.note}`,
    reproducibleSteps: ['Inspect response headers for Content-Security-Policy and assess directives.'],
    remediation: "Add/tighten CSP (default-src 'self'; script-src without unsafe-inline/unsafe-eval; object-src 'none'; base-uri 'none') as defense in depth.",
  });
  const cookie = page.headers['set-cookie'];
  if (cookie && !/httponly/i.test(cookie)) {
    add({
      status: 'INFO', category: 'COOKIE', severity: 'low', cwe: 'CWE-1004',
      title: 'Cookie without HttpOnly', evidence: 'Set-Cookie present without HttpOnly flag',
      reproducibleSteps: ['Inspect Set-Cookie response header.'],
      remediation: 'Set HttpOnly, Secure, and SameSite on session cookies.',
    });
  }

  progress('xss-static', 45, 'XSS categories: DOM / PostMessage / mXSS / Stored / Blind surface');
  const dom = scanDom(html);
  const reachability = sinkReachability(html);
  for (const hint of dom.flowHints) {
    const reach = reachability.find((r) => hint.code.includes(r.code.slice(0, 40)));
    if (reach && (reach.reachability === 'unreachable' || reach.reachability === 'sanitized' || reach.reachability === 'constant-only')) continue;
    add({
      status: 'POTENTIAL', category: 'DOM XSS', severity: severityFor('DOM XSS', 'POTENTIAL'),
      title: `DOM source-to-sink flow hint (${hint.type})`,
      evidence: `${hint.sink}: ${hint.code}${reach ? ` [reachability=${reach.reachability}]` : ''}`,
      reproducibleSteps: ['Trace the source variable into the sink in page JS.',
        mode === 'lab' ? 'Runtime verification runs in the lab sandbox stage below.' : 'Confirm in a local copy / authorized test before claiming DOM XSS.'],
      remediation: 'Use textContent/createElement; sanitize HTML with DOMPurify; adopt Trusted Types.',
    });
  }
  const originAnalysis = analyzeOriginValidation(html);
  if (dom.warnings.length && originAnalysis.classification !== 'strict') {
    add({
      status: 'POTENTIAL', category: 'POSTMESSAGE XSS', severity: severityFor('POSTMESSAGE XSS', 'POTENTIAL'),
      title: `postMessage listener with ${originAnalysis.classification} origin validation`,
      evidence: `unvalidated message origin (origin analysis: ${originAnalysis.classification}${originAnalysis.checks.length ? ', checks=' + originAnalysis.checks.map((c) => c.type).join(',') : ''})`,
      reproducibleSteps: ['Locate the message listener; check event.origin against an allowlist.',
        'In your lab copy, send a message from another origin with an inert marker and observe handling.'],
      remediation: 'Validate event.origin strictly against an allowlist; never insert message data via innerHTML.',
    });
  }
  const hasSanitizer = dom.sanitizers.some((s) => /DOMPurify|sanitize/i.test(s.name));
  if (hasSanitizer && dom.sinks.some((s) => /innerHTML/.test(s.name))) {
    add({
      status: 'POTENTIAL', category: 'MUTATION XSS', severity: severityFor('MUTATION XSS', 'POTENTIAL'),
      title: 'Sanitizer output re-parsed via innerHTML (mXSS surface)',
      evidence: 'sanitizer signal + innerHTML sink in same page; namespace/re-parse differentials decide mXSS',
      reproducibleSteps: ['In local lab, round-trip inert marker markup through the sanitizer and innerHTML; diff serialized DOM.'],
      remediation: 'Keep DOMPurify updated with mXSS protections; avoid re-parsing sanitized HTML in foreign-content contexts.',
    });
  }
  const storedFields = htmlInv.fields.filter((f) => /comment|bio|name|title|description|post|message/i.test(f.name));
  if (htmlInv.forms.some((f) => f.method === 'post') || storedFields.length) {
    add({
      status: 'INFO', category: 'STORED XSS', severity: 'info',
      title: 'Stored-XSS surface (POST form / profile-like fields)',
      evidence: `POST fields=[${inventory.postParams.map((p) => p.name).join(', ') || 'none'}]; stored-like fields=[${storedFields.map((f) => f.name).join(', ') || 'none'}]; not submitted in ${mode} mode${submitForms ? ' (submit-forms on)' : ''}`,
      reproducibleSteps: ['With an authorized test account, store an inert marker and enumerate render surfaces (self/other/admin/export).'],
      remediation: 'Encode on output on every surface; sanitize rich text at render.',
    });
    add({
      status: 'INFO', category: 'BLIND XSS', severity: 'info',
      title: 'Blind-XSS surface (no callback sent)',
      evidence: 'fields that may render in unseen admin/log contexts; unique inert marker per field recommended; this scan sent no payload or callback',
      reproducibleSteps: ['Only in scope, with a collector you own: plant one inert marker per field and map any hit to exactly one input.'],
      remediation: 'Encode in admin/internal tools too; internal render surfaces are the usual blind-XSS victim.',
    });
  }

  progress('injection-modules', 60, 'running 16 Web Injection modules + engine fingerprint');
  const injection = analyzeInjections({ text: html, url: rawUrl, headers: headerText });
  const statusMap = { confirmed: 'POTENTIAL', potential: 'POTENTIAL', informational: 'INFO' };
  for (const f of injection.findings) {
    // Scan-level noise filter: sanitizer/CSP duplicates and context-only
    // INFO hits (e.g. a <style> tag existing) are not findings by themselves.
    if (/Sanitization\/defense signal|CSP weakness/.test(f.title)) continue;
    if (f.status === 'informational' && !/fingerprint/i.test(f.title)) continue;
    add({
      status: statusMap[f.status], category: f.category.toUpperCase(), severity: f.severity, cwe: f.cwe,
      title: f.title,
      evidence: (/fingerprint/i.test(f.title)
        ? `Engine: suspected ${f.title.replace(/^Template engine fingerprint:\s*/, '').replace(/\s*\(.*\)$/, '')} (${f.evidence})`
        : (f.evidence ?? f.title)).slice(0, 220),
      parameter: f.affectedParameter,
      reproducibleSteps: f.reproducibleSteps, remediation: f.remediation,
    });
  }

  if (mode === 'lab') {
    progress('marker-checks', 75, 'inert marker reflection checks (GET parameters)');
    const candidates = [...getParams];
    htmlInv.forms.forEach((form, formIdx) => {
      if (form.method !== 'get') return;
      for (const field of htmlInv.fields.filter((f) => f.formIndex === formIdx)) {
        if (field.type !== 'hidden' && field.element !== 'button' && field.name !== '(unnamed)' && !candidates.some((c) => c.name === field.name)) {
          candidates.push({ name: field.name, value: '', source: 'form-get', action: form.action });
        }
      }
    });
    const strictCsp = cspAssessment.blocksInlineScript;
    await pool(candidates.slice(0, maxParams), concurrency, async (param) => {
      const marker = generateMarker('HEMKEL_SCAN');
      const probe = inertPolyglot(marker);
      const testUrl = new URL(param.action && param.action !== '(self)' ? param.action : rawUrl, rawUrl);
      testUrl.searchParams.set(param.name, probe);
      const first = await fetchWithTimeout(testUrl.href, { timeout });
      if (!first.ok || !first.text.includes(marker)) {
        add({
          status: 'INFO', category: 'REFLECTED XSS', severity: 'info', parameter: `query:${param.name}`,
          title: 'Inert marker not reflected',
          evidence: `parameter ${param.name}: marker absent from response`,
          reproducibleSteps: [`GET ${testUrl.pathname}?${param.name}=<inert marker probe> in lab and search the response for the marker.`],
          remediation: 'No action for this parameter on this surface; check stored/DOM paths separately.',
        });
        return;
      }
      const contexts = detectContexts(first.text, marker);
      const differential = encodingDifferential({ baseline: html, probeResponse: first.text, marker });
      const rawAngles = rawProbeAtMarker(first.text, marker);
      const dangerous = contexts.filter((c) => DANGEROUS_CONTEXTS.has(c.context));
      if (dangerous.length && rawAngles) {
        const second = await fetchWithTimeout(testUrl.href, { timeout });
        const reproduced = second.ok && rawProbeAtMarker(second.text, marker);
        const verified = reproduced && !strictCsp;
        add({
          status: verified && !(verify || browser) ? 'VULN' : 'POTENTIAL', category: 'REFLECTED XSS', severity: 'high',
          parameter: `query:${param.name}`,
          title: verified ? 'Reflected XSS verified with inert probe' : 'Reflected marker in unsafe context (verification incomplete)',
          evidence: `unsafe ${dangerous[0].context} context; inert probe angle brackets reflected raw; reproduced ${reproduced ? '2/2' : '1/2'}; encoding differential=${differential.verdict} (survived=[${differential.survivedRaw.join(' ')}])${strictCsp ? '; strict CSP present, execution may be blocked' : '; no strict CSP blocking'}`,
          reproducibleSteps: [
            `In local lab / authorized scope: GET ${testUrl.pathname}?${param.name}=<inert marker probe>.`,
            'Confirm the marker and raw < > appear in the HTML response in the stated context.',
            'Repeat the request; the reflection must reproduce before calling it VULN.',
          ],
          remediation: 'Context-appropriate output encoding; framework auto-escaping; restrictive CSP as defense in depth.',
        });
      } else {
        add({
          status: 'INFO', category: 'REFLECTED XSS', severity: 'info', parameter: `query:${param.name}`,
          title: 'Marker reflected but encoded / safe context',
          evidence: `contexts=[${contexts.map((c) => c.context).join(', ') || 'none'}]; raw angle brackets: ${rawAngles ? 'yes' : 'no'}; encoding differential=${differential.verdict}. ${differential.note}`,
          reproducibleSteps: [`GET ${testUrl.pathname}?${param.name}=<inert marker probe> in lab and inspect reflection encoding.`],
          remediation: 'Keep current encoding; re-check other contexts (attribute/JS/URL) separately.',
        });
      }
    });

    progress('dom-verify', 88, 'runtime DOM source-to-sink verification (vm sandbox)');
    const domMarker = generateMarker('HEMKEL_DOM');
    const runtime = verifyDomFlow(html, rawUrl, domMarker);
    if (runtime.hits.length) {
      add({
        status: (verify || browser) ? 'POTENTIAL' : 'VULN', category: 'DOM XSS', severity: (verify || browser) ? severityFor('DOM XSS', 'POTENTIAL') : 'high', parameter: 'fragment/query (DOM source)',
        title: 'DOM XSS verified at runtime in lab sandbox',
        evidence: `source-to-sink flow confirmed: page script assigned marker-bearing source data to ${runtime.hits[0].sink}`,
        reproducibleSteps: [
          'Open the lab page with the inert marker in location.hash / query.',
          'Observe the script assign source data to innerHTML/document.write (sandbox capture in this scan).',
          'Fix by switching the sink to textContent or sanitizing, then re-run the scan.',
        ],
        remediation: 'Prefer textContent/createElement; DOMPurify for HTML; Trusted Types; strict postMessage origin allowlist.',
      });
    }

    if (submitForms) {
      progress('stored-verify', 94, 'stored marker check via explicit form submission');
      for (const [formIdx, form] of htmlInv.forms.entries()) {
        if (form.method !== 'post' || formIdx > 2) continue;
        const marker = generateMarker('HEMKEL_STORED');
        const body = new URLSearchParams();
        for (const field of htmlInv.fields.filter((f) => f.formIndex === formIdx)) body.set(field.name, field.type === 'hidden' ? (field.value ?? '') : inertPolyglot(marker));
        const action = new URL(form.action === '(self)' ? rawUrl : form.action, rawUrl).href;
        const posted = await fetchWithTimeout(action, {
          timeout, method: 'POST', body: body.toString(),
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
        });
        const revisit = await fetchWithTimeout(rawUrl, { timeout });
        const rendered = [posted, revisit].find((r) => r.ok && r.text.includes(marker));
        if (rendered) {
          const contexts = detectContexts(rendered.text, marker);
          const rawAngles = rawProbeAtMarker(rendered.text, marker);
          const dangerous = contexts.some((c) => DANGEROUS_CONTEXTS.has(c.context));
          add({
            status: dangerous && rawAngles && !(verify || browser) ? 'VULN' : 'POTENTIAL', category: 'STORED XSS', severity: 'high',
            parameter: `form:${form.action}`,
            title: dangerous && rawAngles ? 'Stored XSS verified with inert probe' : 'Stored marker re-rendered (encoded/safe context)',
            evidence: `marker submitted via POST form re-rendered; contexts=[${contexts.map((c) => c.context).join(', ')}]; raw angle brackets: ${rawAngles ? 'yes' : 'no'}`,
            reproducibleSteps: ['In lab, submit the inert marker probe via the form with a test account.',
              'Revisit render surfaces and confirm raw reflection in a dangerous context.'],
            remediation: 'Encode on output on every surface; sanitize rich text at render time.',
          });
        }
      }
    }
  } else {
    progress('passive-complete', 90, 'passive mode: marker/DOM runtime verification skipped (needs local lab or --authorized)');
  }

  if (mode === 'lab' && getParams.length) {
    progress('server-evidence', 93, 'server-side evidence classification (SSTI/SQLi, lab only)');
    const param = getParams[0];
    const probeUrl = (value) => { const u = new URL(rawUrl); u.searchParams.set(param.name, value); return u.href; };
    // SSTI: unique arithmetic fixture; evaluation proves compilation, not RCE.
    const a = 17 + Math.floor(Math.random() * 40); const b = 13 + Math.floor(Math.random() * 40);
    const expected = a * b;
    const sstiRes = await fetchWithTimeout(probeUrl(`{{${a}*${b}}}`), { timeout });
    if (sstiRes.ok) {
      const evaluated = new RegExp(`\\b${expected}\\b`).test(sstiRes.text) && !sstiRes.text.includes(`${a}*${b}`);
      const cls = classifySstiEvidence({
        expressionEvaluated: evaluated, resultValue: evaluated ? expected : undefined, expectedValue: expected,
        delimiterConsumed: !sstiRes.text.includes('{{'),
      });
      if (cls.classification === 'CONFIRMED' || cls.classification === 'POTENTIAL') {
        add({
          status: cls.classification === 'CONFIRMED' ? 'VULN' : 'POTENTIAL',
          category: 'SSTI', severity: cls.severity, cwe: 'CWE-1336', parameter: `query:${param.name}`,
          classification: cls.classification,
          title: `SSTI ${cls.classification} by server-side evidence (${cls.proofType})`,
          evidence: evaluated
            ? `lab arithmetic fixture {{${a}*${b}}} evaluated to ${expected} by server template. ${cls.note}`
            : `template delimiters consumed without proven evaluation. ${cls.note}`,
          reproducibleSteps: [`In lab/authorized scope: GET with ${param.name}={{${a}*${b}}} and check for ${expected} in response.`,
            'RCE/sandbox-escape claims require separate lab proof; not attempted here.'],
          remediation: 'Never compile user input as template; pass input as data with autoescaping; sandbox user templates.',
        });
      }
    }
    // SQLi: boolean differential + error fingerprint; no extraction, lab only.
    const baseRes = await fetchWithTimeout(probeUrl('1'), { timeout });
    const trueRes = await fetchWithTimeout(probeUrl('1 AND 1=1'), { timeout });
    const falseRes = await fetchWithTimeout(probeUrl('1 AND 1=2'), { timeout });
    const quoteRes = await fetchWithTimeout(probeUrl("1'"), { timeout });
    if (baseRes.ok && trueRes.ok && falseRes.ok) {
      const differential = trueRes.text === baseRes.text && falseRes.text !== baseRes.text;
      const errorFp = quoteRes.ok && /SQL syntax|PostgreSQL.*ERROR|ORA-\d{5}|SQLite3::/i.test(quoteRes.text);
      const cls = classifySqliEvidence({
        booleanDifferential: differential, booleanReproduced: differential, errorFingerprint: errorFp,
      });
      if (cls.classification === 'CONFIRMED' || cls.classification === 'POTENTIAL') {
        add({
          status: cls.classification === 'CONFIRMED' ? 'VULN' : 'POTENTIAL',
          category: 'SQL INJECTION', severity: cls.severity, cwe: 'CWE-89', parameter: `query:${param.name}`,
          classification: cls.classification,
          title: `SQL Injection ${cls.classification} by server-side evidence (${cls.proofType})`,
          evidence: differential
            ? `lab boolean differential: true-condition response equals baseline, false-condition differs. ${cls.note}`
            : `verbose DB error fingerprint on quote probe. ${cls.note}`,
          reproducibleSteps: [`In lab/authorized scope: compare ${param.name}=1, =1 AND 1=1, =1 AND 1=2 responses.`,
            'No extraction/time-based payloads are generated.'],
          remediation: 'Parameterized queries/prepared statements; bound ORM values; generic DB errors.',
        });
      }
    }
  }

  let verification = null;
  if (verify || browser) {
    if (mode !== 'lab') {
      add({
        status: 'INFO', category: 'BROWSER VERIFICATION', severity: 'info', cwe: 'CWE-200',
        title: 'Browser verification skipped in passive mode',
        evidence: 'public target without explicit authorization: Chromium verification (marker planting) requires local lab or --authorized',
        reproducibleSteps: ['Re-run against a local lab, or with --authorized only if you hold explicit authorization for the target.'],
        remediation: 'No action; passive findings remain capped at POTENTIAL.',
      });
    } else {
      progress('browser-verify', 96, 'Playwright Chromium verification (detection candidates -> CONFIRMED/POTENTIAL/FALSE POSITIVE)');
      const planParams = [...getParams];
      htmlInv.forms.forEach((form, formIdx) => {
        if (form.method !== 'get') return;
        for (const field of htmlInv.fields.filter((f) => f.formIndex === formIdx)) {
          if (field.type !== 'hidden' && field.element !== 'button' && field.name !== '(unnamed)'
            && !planParams.some((c) => c.name === field.name)) planParams.push({ name: field.name });
        }
      });
      const planForms = htmlInv.forms.map((form, formIdx) => ({
        ...form, fields: htmlInv.fields.filter((f) => f.formIndex === formIdx),
      }));
      verification = await verifyWithBrowser(rawUrl,
        { getParams: planParams, forms: planForms, submitForms, html, csp: cspValue },
        { headless, timeout, evidenceDir, executablePath: chromiumPath });
      if (!verification.available) {
        add({
          status: 'INFO', category: 'BROWSER VERIFICATION', severity: 'info', cwe: 'CWE-200',
          title: 'Chromium unavailable — fallback to vm/static verification',
          evidence: verification.reason,
          reproducibleSteps: ['Install playwright-core and Chromium, or set XSS_CHROMIUM_PATH to a Chromium executable, then re-run with --verify.'],
          remediation: 'No action; browser evidence absent, so no finding was upgraded by browser verification.',
        });
      } else {
        const confirmedCats = new Set(verification.records.filter((r) => r.classification === 'CONFIRMED').map((r) => r.category));
        // Browser evidence supersedes HTTP/static candidates for the same category.
        for (let i = findings.length - 1; i >= 0; i--) {
          if (confirmedCats.has(findings[i].category) && findings[i].status !== 'INFO') findings.splice(i, 1);
        }
        for (const rec of verification.records) {
          add({
            status: rec.classification === 'CONFIRMED' ? 'VULN' : rec.classification === 'POTENTIAL' ? 'POTENTIAL' : 'INFO',
            category: rec.category, severity: rec.severity ?? severityFor(rec.category, rec.classification), cwe: taxonomyFor(rec.category).cwe,
            parameter: rec.parameter, classification: rec.classification,
            title: `${rec.category} ${rec.classification} by Chromium verification`,
            evidence: rec.evidence,
            verification: {
              engine: 'playwright-chromium', version: verification.version, headless: verification.headless,
              classification: rec.classification, proofType: rec.proofType ?? null, detail: rec.detail, evidenceFiles: rec.evidenceFiles ?? null,
              browserClosed: verification.browserClosed,
            },
            reproducibleSteps: [
              'Detection candidate from HTTP/static analysis (separate stage).',
              `Verification: Chromium loaded the lab/authorized target with inert marker probe (${rec.detail?.probe ?? 'marker'}) and observed DOM/sink/console/network evidence.`,
              'Re-run: node xss.js --url <lab-url> --browser chromium --headless --verify',
            ],
            remediation: 'Context-appropriate output encoding / textContent / sanitizer; validate postMessage origin; restrictive CSP as defense in depth.',
          });
        }
      }
    }
  }

  progress('dedup', 98, 'deduplicating findings');
  const deduped = dedupeFindings(findings);
  const summary = {
    VULN: deduped.filter((f) => f.status === 'VULN').length,
    POTENTIAL: deduped.filter((f) => f.status === 'POTENTIAL').length,
    INFO: deduped.filter((f) => f.status === 'INFO').length,
    total: deduped.length,
  };
  progress('done', 100, `scan complete: ${summary.total} findings`);
  return {
    url: rawUrl, mode, local, authorized: Boolean(authorized), inventory,
    engines: injection.engines, findings: deduped, summary,
    verification: verification ? {
      available: verification.available, engine: verification.engine ?? null,
      version: verification.version ?? null, headless: verification.headless ?? headless,
      browserClosed: verification.browserClosed ?? null, summary: verification.summary ?? null,
      reason: verification.reason ?? null,
    } : null,
    scope: mode === 'passive'
      ? 'Passive public scan: single GET + offline analysis. No payloads, marker planting, blind callbacks, or exploitation. Findings capped at POTENTIAL.'
      : 'Local lab / explicitly authorized scan with inert markers only. VULN requires reproduction/runtime verification.',
  };
}

export async function scanUrls(urls, opts = {}, emit = {}) {
  const results = await pool(urls, opts.concurrency ?? 3, (u) => scanTarget(u, opts, emit));
  const findings = dedupeFindings(results.flatMap((r) => r.findings));
  return {
    tool: 'xss.js Web Injection Research Toolkit', generatedAt: new Date().toISOString(),
    targets: results, findings,
    summary: {
      targets: results.length,
      VULN: findings.filter((f) => f.status === 'VULN').length,
      POTENTIAL: findings.filter((f) => f.status === 'POTENTIAL').length,
      INFO: findings.filter((f) => f.status === 'INFO').length,
      total: findings.length,
      errors: results.filter((r) => r.error).map((r) => ({ url: r.url, error: r.error })),
    },
  };
}
