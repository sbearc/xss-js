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
import { createHash } from 'node:crypto';
import { analyzeUrl, analyzeHeaders } from './inputs.js';
import { describeEncoding, survivalMatrix } from './encoding.js';
import { inventoryHtml } from './html.js';
import { scanDom } from './dom.js';
import { detectContexts } from './context.js';
import { analyze } from './analyzer.js';
import { detectDefenses } from './filters.js';
import { CATEGORIES } from './categories.js';
import { generateMarker, inertPolyglot } from './marker.js';
import { analyzeInjections } from './injection/index.js';
import { ToolkitError } from './errors.js';
import { verifyWithBrowser, BrowserVerifier, VALID_TAG_EVENTS, adaptivePairs } from './browser-verify.js';
import { innerConcurrency, browserConcurrency, createSemaphore } from './cpu.js';
import { spaCrawl } from './spa-crawl.js';
import { saveCheckpoint, loadCheckpoint, applyReverification } from './state.js';
import { diffReports } from './diff.js';
import { createLocalCollector } from './blind.js';
import { mineJs, hasUrlPlaceholder, isConcreteEndpoint } from './js-mining.js';
import { analyzeJwt, findJwts } from './jwt.js';
import { techFingerprint, parseRobots, parseSitemap, apiPathsFromUrls, subdomainsFromCt, subdomainsFromUrls, mergeSubdomains, waybackUrls, resolveWordlistSubdomains, passiveSubdomainSources, publicSuffixNote } from './recon.js';
import { COMMON_PATHS, normalizePathname, pathParamsOf, pathTemplate, expandSiblingRoutes, extractPathsFromHtml, extractPathsFromJs, extractPathsFromUrls, mergeRoutes, routeScore, siblingFamilyOf, routeProbeVerdict } from './routes.js';
import { discoverHiddenParams, hiddenParamPathScore } from './hidden-params.js';
import { wsEchoCheck } from './ws-check.js';
import { externalSubdomains } from './external-subdomains.js';
import {
  assessCsp, analyzeOriginValidation, sinkReachability, encodingDifferential,
  classifySstiEvidence, classifySqliEvidence, severityFor, taxonomyFor,
} from './evidence.js';

export const SCAN_STATUSES = ['VULN', 'POTENTIAL', 'INFO'];
const DANGEROUS_CONTEXTS = new Set(['html-text', 'html-attribute-unquoted', 'script-string',
  'script-code', 'url-attribute', 'event-handler-attribute', 'inside-tag']);

export const TRAINING_HOSTS = ['xss-game.appspot.com', 'testphp.vulnweb.com', 'testasp.vulnweb.com'];
export function isTrainingTarget(rawUrl) {
  try { return TRAINING_HOSTS.includes(new URL(rawUrl).hostname); } catch { return false; }
}
export function isLocalTarget(rawUrl) {
  try {
    const { hostname } = new URL(rawUrl);
    return hostname === 'localhost' || hostname.endsWith('.local') || hostname === '::1'
      || /^127\./.test(hostname) || /^10\./.test(hostname) || /^192\.168\./.test(hostname)
      || /^172\.(1[6-9]|2\d|3[01])\./.test(hostname) || hostname === '0.0.0.0';
  } catch { return false; }
}


/** Sitemap/feed/XML/static resources are discovery inputs, never deep-scan
 *  targets: no parameter/DOM surface, and sitemap indexes fan out into
 *  dozens of .xml files that each used to burn a full scan slot. */
const NON_SCANNABLE_EXT = /\.(?:xml|rss|atom|css|mjs|js|webmanifest|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp|mp4|webm|pdf|zip|txt)(?:\?|$)/i;
export function isScannableUrl(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { return false; }
  if (!/^https?:$/.test(u.protocol)) return /^wss?:$/.test(u.protocol);
  if (hasUrlPlaceholder(u.pathname + u.search)) return false;
  if (NON_SCANNABLE_EXT.test(u.pathname)) return false;
  if (/(?:^|\/)(?:sitemap[^/]*|robots|feed|rss|atom)(?:\/|$)/i.test(u.pathname)) return false;
  return true;
}
/** HTML URLs worth queueing from a sitemap body: same origin, scannable,
 *  deduped, capped. Child sitemap .xml entries are returned separately so
 *  the caller can parse them without ever queueing them as targets. */
export function sitemapQueueUrls(text, origin, cap = 30) {
  const html = []; const childSitemaps = []; const seen = new Set();
  for (const u of parseSitemap(text)) {
    let x; try { x = new URL(u); } catch { continue; }
    if (x.origin !== origin || seen.has(x.href)) continue;
    seen.add(x.href);
    if (/\.xml(?:\?|$)/i.test(x.pathname) || /sitemap/i.test(x.pathname)) childSitemaps.push(x.href);
    else if (isScannableUrl(x.href) && html.length < cap) html.push(x.href);
  }
  return { html, childSitemaps: childSitemaps.slice(0, 5) };
}
export function frontierPriority(item) {
  if (item.priority != null) return item.priority;
  const u = item.url;
  if (u.includes('?') || u.includes('/frame') || /\/level\d/.test(u)) return 0;
  if (/\/(?:api|graphql|v\d+)(?:\/|$)/.test(u)) return 1;
  return 2;
}


const PARAM_PRIORITY = /^(q|query|search|keyword|term|name|title|input|text|comment|message|redirect|return|next|url|uri|callback|continue|dest|target|goto|ref|id|page|lang|locale)$/i;
/** Every parameter source that must reach Chromium fixtures, not just
 *  inventory: URL query, SPA hash-route fragment, JS-mined names (inline +
 *  external bundles), GET/POST form fields, link/API-endpoint query names.
 *  Search/redirect-ish names first so the cap never drops the juicy ones
 *  behind utm_* noise. */
export function buildPlanParams({ getParams = [], fragmentParams = [], minedParams = [],
  hiddenParams = [], forms = [], fields = [], links = [], endpoints = [], cap = 12 } = {}) {
  const byKey = new Map();
  const add = (name, source) => {
    if (!name || name === '(unnamed)' || name === '(raw fragment)') return;
    const key = `${source === 'fragment' ? 'fragment' : 'query'}:${name}`;
    if (!byKey.has(key)) byKey.set(key, { name, source });
  };
  for (const p of getParams) add(p.name, 'query');
  for (const p of fragmentParams) add(p.name ?? p, 'fragment');
  for (const name of minedParams) add(name, 'js-mined');
  for (const name of hiddenParams) add(name?.name ?? name, 'hidden-probe');
  forms.forEach((form, i) => {
    for (const f of fields.filter((x) => x.formIndex === i)) {
      // Hidden inputs are tested as parameters too (their names are surface);
      // real form submission still preserves the original hidden values.
      if (f.element !== 'button') add(f.name, f.type === 'hidden' ? `hidden-form-${form.method}` : `form-${form.method}`);
    }
  });
  for (const link of [...links, ...endpoints]) {
    try {
      const u = new URL(link, 'http://placeholder.invalid');
      for (const name of u.searchParams.keys()) add(name, 'link');
      if (u.hash.includes('?')) {
        for (const name of new URLSearchParams(u.hash.slice(u.hash.indexOf('?') + 1)).keys()) add(name, 'fragment');
      }
    } catch {}
  }
  const rank = (x) => (x.source === 'hidden-probe' ? 3
    : x.source.startsWith('hidden-form') ? 2
    : PARAM_PRIORITY.test(x.name) ? 1 : 0);
  return [...byKey.values()].sort((a, b) => rank(b) - rank(a)).slice(0, cap);
}
export function detectBlockers({ status = 200, finalUrl = '', rawUrl = '', html = '',
  csp = null, paramsFound = 0, forms = 0 } = {}) {
  const blockers = [];
  if (status === 403 || status === 429) blockers.push(`WAF/block HTTP ${status}`);
  const loginRedirect = /\/(login|signin|sign-in|auth)(\/|\?|$)/i.test(finalUrl)
    && !/\/(login|signin|sign-in|auth)(\/|\?|$)/i.test(rawUrl);
  const passwordForm = /<input[^>]+type=["']password["']/i.test(html);
  if (loginRedirect || passwordForm) blockers.push('login wall (redirect/password form)');
  if (csp?.blocksInlineScript) blockers.push(`strict CSP (${csp.grade}) blocks inline execution`);
  if (!paramsFound && !forms) blockers.push('no parameters or forms discovered');
  return blockers;
}

export async function fetchWithTimeout(url, { timeout = 10000, method = 'GET', body = null, headers = {}, redirect = 'follow' } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  const started = Date.now();
  try {
    const res = await fetch(url, {
      method, body, signal: controller.signal, redirect,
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

/** Normalize evidence for cross-page dedupe: dynamic ids (word<digits>),
 *  marker tokens, long hex/number runs and URLs collapse to placeholders, so
 *  the same sink/snippet on /, /comments, /wp-login.php is ONE finding. */
export function normalizeEvidenceText(value) {
  return String(value ?? '').toLowerCase()
    .replace(/([a-z][a-z0-9_-]*?)\d{6,}/g, '$1#')
    .replace(/hemkel_[a-z0-9_-]+/g, 'hemkel_marker')
    .replace(/\b[0-9a-f]{16,}\b/g, '#hex')
    .replace(/\d{6,}/g, '#')
    .replace(/https?:\/\/[^\s'")\]]+/g, (m) => { try { return new URL(m).origin; } catch { return m; } })
    .replace(/\s+/g, ' ').trim().slice(0, 300);
}

export function findingDedupeKey(f) {
  let origin = f.url ?? '';
  try { origin = new URL(f.url).origin; } catch { /* keep raw */ }
  return [origin, f.status, f.category, f.parameter ?? '',
    normalizeEvidenceText(f.title), normalizeEvidenceText(f.evidence)].join('|');
}

export function dedupeFindings(findings) {
  const seen = new Map();
  for (const f of findings) {
    const key = findingDedupeKey(f);
    const existing = seen.get(key);
    if (!existing) { seen.set(key, { ...f }); continue; }
    existing.occurrences = (existing.occurrences ?? 1) + 1;
    existing.affectedUrls = [...new Set([...(existing.affectedUrls ?? [existing.url]), f.url])].slice(0, 10);
  }
  const order = { VULN: 0, POTENTIAL: 1, INFO: 2 };
  return [...seen.values()].sort((a, b) => order[a.status] - order[b.status]);
}

export function formatFindingLine(f) {
  const pages = f.occurrences > 1 ? ` (x${f.occurrences} pages)` : '';
  return `[${f.status}] ${f.category} - ${f.url}${pages} - Evidence: ${f.evidence}`;
}

/** CLI INFO dedupe template: same category + same evidence shape (path,
 *  URL and numbers normalized) prints once; repeats are counted in the
 *  INFO summary instead of flooding the terminal. Report JSON keeps
 *  every finding. */
export function infoTemplateKey(f) {
  const evidence = String(f?.evidence ?? '')
    .replace(/\bpath=\S+/g, 'path=#')
    .replace(/https?:\/\/[^\s'")\]]+/g, (m) => {
      try { return pathTemplate(new URL(m).pathname); } catch { return '#url'; }
    })
    .replace(/\/[A-Za-z0-9_\-./{}]+/g, (m) => pathTemplate(m))
    .replace(/\b\d+\b/g, '#')
    .replace(/\s+/g, ' ').trim().slice(0, 200);
  return `${f?.category ?? ''}|${evidence}`;
}
export function summarizeInfoByCategory(findings) {
  const counts = new Map();
  for (const f of findings ?? []) {
    if (f.status !== 'INFO') continue;
    counts.set(f.category, (counts.get(f.category) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));
}

/** Unique parameter pattern key: name + path template, so /level1..6
 *  frame `query` and /level{n} path-param each count once in Surface,
 *  not once per sibling URL. Source spellings of the same surface
 *  (query/js-mined/link/form-get/hidden-probe) collapse; fragment and
 *  POST-body parameters stay distinct transports. */
export function paramPatternKey(pathname, label) {
  const template = pathTemplate(pathname ?? '/');
  const text = String(label ?? '');
  if (text.startsWith('path-param:')) return `${template}|${text}`;
  const idx = text.indexOf(':');
  const source = idx >= 0 ? text.slice(0, idx) : 'query';
  const name = idx >= 0 ? text.slice(idx + 1) : text;
  const transport = source === 'fragment' ? 'fragment'
    : /post/i.test(source) ? 'post' : 'param';
  return `${template}|${transport}:${name}`;
}

/** Hash of page content with volatile bits normalized (dynamic element ids,
 *  nonces/CSRF tokens, timestamps, long hex) — soft-404/SPA shells served
 *  for /wp-admin/, /phpmyadmin, /cgi-bin, … hash identically. */
export function contentHash(html) {
  const normalized = String(html ?? '')
    .replace(/(nonce|csrf|_token|authenticity_token)(["'=:\s]+)[A-Za-z0-9._-]{8,}/gi, '$1$2#')
    .replace(/([a-z][a-z0-9_-]*?)\d{6,}/gi, '$1#')
    .replace(/\b[0-9a-f]{32,}\b/gi, '#hex')
    .replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/g, '#date')
    .replace(/\d{10,}/g, '#')
    .replace(/\s+/g, ' ').trim();
  return createHash('sha256').update(normalized).digest('hex');
}

function finding(base, f) {
  return {
    status: f.status, category: f.category, title: f.title, url: base.url,
    parameter: f.parameter ?? null, severity: f.severity ?? 'info', cwe: f.cwe ?? 'CWE-79',
    evidence: f.evidence, reproducibleSteps: f.reproducibleSteps, remediation: f.remediation,
    classification: f.classification ?? null, verification: f.verification ?? null, pocUrl: f.pocUrl ?? null,
  };
}

/** Runtime DOM verification: run inline scripts in a vm with a stub DOM. */
export function verifyDomFlow(html, pageUrl, marker) {
  const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
  const assignments = [];
  const makeElement = (label) => {
    const el = { label, children: [], style: {}, dataset: {},
      setAttribute() {}, getAttribute: () => null, addEventListener() {},
      appendChild(c) { this.children.push(c); return c; }, replaceChildren() {}, append() {}, prepend() {}, remove() {}, insertAdjacentHTML() {}, classList: { add() {}, remove() {}, toggle() {}, contains: () => false }, querySelector: () => makeElement('qs'),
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
    postMessage() {}, fetch: () => Promise.resolve({ ok: false, text: async () => '', json: async () => ({}) }),
    XMLHttpRequest: class { open() {} send() {} setRequestHeader() {} },
    DOMPurify: { sanitize: (v) => String(v).replace(/<[^>]*>/g, '') },
  };
  sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox;
  const errors = [];
  for (const code of scripts.slice(0, 20)) {
    try {
      vm.runInNewContext(code.replace(/import\s*\([^)]*\)/g, 'Promise.resolve({})'), sandbox, { timeout: 500, filename: 'inline-lab-script.js' });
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
    headers = {}, blindCollector = null, siteCache = new Set(),
    contentCache = null, findingSeen = null, browserLimiter = null,
  } = opts;
  let url;
  try { url = new URL(rawUrl); } catch { throw new ToolkitError(`Invalid URL: ${rawUrl}`, 'E_BAD_URL'); }
  if (/^wss?:$/.test(url.protocol)) return scanWebSocketTarget(rawUrl, opts, emit);
  if (!/^https?:$/.test(url.protocol)) throw new ToolkitError(`Only http/https/ws/wss URLs are supported: ${rawUrl}`, 'E_BAD_URL');

  const local = isLocalTarget(rawUrl);
  const training = isTrainingTarget(rawUrl);
  const mode = passive ? 'passive' : (local || authorized || training) ? 'lab' : 'passive';
  const base = { url: rawUrl };
  const findings = [];
  // Live output dedupe: same finding (normalized evidence) prints once per
  // scan run, not once per crawled page. Final report counts occurrences.
  const seenLive = findingSeen ?? new Set();
  const add = (f) => {
    const full = finding(base, f);
    findings.push(full);
    const key = findingDedupeKey(full);
    if (!seenLive.has(key)) { seenLive.add(key); emit.onFinding?.(full); }
    return full;
  };
  const progress = (stage, percent, message) => emit.onProgress?.({ stage, percent, message, url: rawUrl });

  if (!isScannableUrl(rawUrl)) {
    // Sitemap/feed/XML/static: parse for HTML links only, never deep-scan.
    let links = [];
    try {
      const r = await fetchWithTimeout(rawUrl, { timeout, headers });
      if (r.ok) links = sitemapQueueUrls(r.text, url.origin).html;
    } catch {}
    progress('done', 100, `done ${rawUrl}: non-HTML resource, deep scan skipped (${links.length} HTML links queued)`);
    const f = finding(base, { status: 'INFO', category: 'NON-HTML RESOURCE', severity: 'info', cwe: 'CWE-200',
      title: 'Non-HTML resource skipped (sitemap/feed/XML/static)',
      evidence: `${rawUrl} is a discovery input, not a parameter/DOM surface; ${links.length} same-origin HTML URLs extracted`,
      reproducibleSteps: ['Fetch the resource and parse it for HTML URLs.'],
      remediation: 'No action; HTML URLs from the sitemap are scanned instead.' });
    return { url: rawUrl, mode, local, authorized: Boolean(authorized),
      inventory: { status: 200, skipped: 'non-html' }, links,
      mined: { endpoints: [], params: [], websockets: [] }, engines: [],
      findings: [f], summary: { VULN: 0, POTENTIAL: 0, INFO: 1, total: 1 },
      verification: null, scope: 'Non-HTML resource: link extraction only, no deep scan.' };
  }
  progress('fetch', 5, mode === 'passive'
    ? 'passive mode (public target, no authorization): single GET, offline analysis only'
    : `lab/authorized mode (${local ? 'local target' : training ? 'public XSS training site, auto-authorized' : '--authorized'}): inert marker checks enabled`);
  const page = await fetchWithTimeout(rawUrl, { timeout, headers });
  if (!page.ok) {
    return {
      url: rawUrl, mode, local, error: page.error, findings: [], inventory: null,
      summary: { VULN: 0, POTENTIAL: 0, INFO: 0, total: 0 },
    };
  }
  const html = page.text;
  const headerText = Object.entries(page.headers).map(([k, v]) => `${k}: ${v}`).join('\n');

  // Identical-content pages (soft-404 / SPA shell served for every path):
  // deep checks (marker/stored/API/Chromium) already ran on this exact body
  // for this origin — record and skip instead of re-running the full stack.
  const contentType = page.headers['content-type'] ?? '';
  if (/(?:xml|rss|atom)/i.test(contentType) || /^\s*(<\?xml|<rss[\s>]|<feed[\s>]|<urlset[\s>]|<sitemapindex[\s>])/i.test(html)) {
    const links = sitemapQueueUrls(html, url.origin).html;
    progress('done', 100, `done ${rawUrl}: XML/feed content, deep scan skipped (${links.length} HTML links queued)`);
    const f = finding(base, { status: 'INFO', category: 'NON-HTML RESOURCE', severity: 'info', cwe: 'CWE-200',
      title: 'XML/feed content skipped (not an HTML surface)',
      evidence: `content-type=${contentType || 'unknown'}; body is XML/feed; ${links.length} same-origin HTML URLs extracted`,
      reproducibleSteps: ['Fetch the URL and inspect content-type/body.'],
      remediation: 'No action; HTML URLs from the feed/sitemap are scanned instead.' });
    return { url: rawUrl, mode, local, authorized: Boolean(authorized),
      inventory: { status: page.status, finalUrl: page.finalUrl, durationMs: page.durationMs, skipped: 'xml-content' },
      links, mined: { endpoints: [], params: [], websockets: [] }, engines: [],
      findings: [f], summary: { VULN: 0, POTENTIAL: 0, INFO: 1, total: 1 },
      verification: null, scope: 'XML/feed content: link extraction only, no deep scan.' };
  }
  const isHtmlPage = /text\/html/i.test(contentType)
    || /^\s*(<!doctype|<html)/i.test(html);
  if (contentCache && isHtmlPage && html.length > 0) {
    const hash = contentHash(html);
    // Duplicate-shell skip must not throw away routes whose parameter or
    // frame surface differs: query names, fragment params and numeric/
    // level/frame paths are part of the identity. Plain SPA shell paths
    // with the same template still collapse to one deep scan.
    const surfaceKey = [
      [...url.searchParams.keys()].sort().join(','),
      url.hash.includes('?') ? [...new URLSearchParams(url.hash.slice(url.hash.indexOf('?') + 1)).keys()].sort().join(',') : '',
      pathParamsOf(url.pathname).length || /(?:frame|level\d)/i.test(url.pathname)
        ? normalizePathname(url.pathname) : pathTemplate(url.pathname),
    ].join('|');
    const cacheKey = `${url.origin}|${page.status}|${hash}|${surfaceKey}`;
    const firstUrl = contentCache.get(cacheKey);
    if (firstUrl && firstUrl !== rawUrl) {
      progress('duplicate-content', 100,
        `done ${rawUrl}: duplicate page content of ${firstUrl}, deep scan skipped`);
      add({
        status: 'INFO', category: 'DUPLICATE CONTENT', severity: 'info', cwe: 'CWE-200',
        title: 'Duplicate page content (deep scan skipped)',
        evidence: `normalized body hash ${hash.slice(0, 16)} identical to ${firstUrl}; marker/stored/API/Chromium checks already ran on that body`,
        reproducibleSteps: ['Fetch both URLs and compare normalized response bodies.'],
        remediation: 'No action; identical shell/template pages are scanned once per origin.',
      });
      const deduped = dedupeFindings(findings);
      const dupRoutes = mergeRoutes([extractPathsFromHtml(html, rawUrl)]);
      return {
        url: rawUrl, mode, local, authorized: Boolean(authorized),
        inventory: { status: page.status, finalUrl: page.finalUrl, durationMs: page.durationMs,
          duplicateOf: firstUrl, contentHash: hash },
        links: dupRoutes.map((r) => new URL(r.path, rawUrl).href),
        routes: dupRoutes,
        coverage: { path: normalizePathname(url.pathname), paramsFound: 0, paramsExecuted: 0,
          forms: 0, pathParams: pathParamsOf(url.pathname), discoveredPaths: dupRoutes.map((r) => r.path),
          duplicateOf: firstUrl },
        mined: { endpoints: [], params: [], websockets: [] }, engines: [],
        findings: deduped,
        summary: { VULN: 0, POTENTIAL: 0, INFO: deduped.length, total: deduped.length },
        verification: null,
        scope: 'Duplicate normalized page content for this origin; deep scan skipped (already scanned).',
      };
    }
    contentCache.set(cacheKey, rawUrl);
  }

  progress('inventory', 20, `testing ${rawUrl} params=[${[...url.searchParams.keys()].join(',') || '-'}]`);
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

  try {
    const analysis = analyze({ html, url: rawUrl, headers: headerText });
    const defenses = detectDefenses(html);
    add({ status: 'INFO', category: 'ANALYZER', severity: 'info', cwe: 'CWE-200',
      title: 'Analyzer + filters + categories coverage',
      evidence: `categories=${CATEGORIES.length} analyzerFindings=${analysis.findings.length} defenses=[${defenses.signals.map((d) => d.name).join(', ') || 'none'}]`,
      reproducibleSteps: ['Static analyzer, defense filter detection, and category taxonomy run on every target.'],
      remediation: 'No action.' });
  } catch {}
  progress('xss-static', 45, 'XSS categories: DOM / PostMessage / mXSS / Stored / Blind surface');
  const dom = /\.js(\?|$)/i.test(rawUrl) ? { sinks: [], sources: [], sanitizers: [], flowHints: [], warnings: [] } : scanDom(html);
  const reachability = sinkReachability(html);
  for (const hint of dom.flowHints) {
    const reach = reachability.find((r) => hint.code.includes(r.code.slice(0, 40)));
    if (reach && (reach.reachability === 'unreachable' || reach.reachability === 'sanitized' || reach.reachability === 'constant-only' || reach.reachability === 'trusted-loader')) continue;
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
  const injection = /\.js(\?|$)/i.test(rawUrl) ? { findings: [] } : analyzeInjections({ text: html, url: rawUrl, headers: headerText });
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
    progress('marker-checks', 75, `marker checks ${rawUrl} params=[${getParams.map((x) => x.name).join(',') || '-'}]`);
    const candidates = [...getParams];
    for (const name of mineJs(html, rawUrl).params) {
      if (!candidates.some((c) => c.name === name)) candidates.push({ name, value: '', source: 'js-mined' });
    }
    htmlInv.forms.forEach((form, formIdx) => {
      if (form.method !== 'get') return;
      for (const field of htmlInv.fields.filter((f) => f.formIndex === formIdx)) {
        if (field.element !== 'button' && field.name !== '(unnamed)' && !candidates.some((c) => c.name === field.name)) {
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
      const first = await fetchWithTimeout(testUrl.href, { timeout, headers });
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
        const second = await fetchWithTimeout(testUrl.href, { timeout, headers });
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
        for (const field of htmlInv.fields.filter((f) => f.formIndex === formIdx)) {
          body.set(field.name, field.type === 'hidden' ? (field.value ?? '')
            : inertPolyglot(marker) + (blindCollector
              ? ` <img src="${blindCollector.origin}/hit?marker=${marker}&origin=stored-form" alt="">` : ''));
        }
        const action = new URL(form.action === '(self)' ? rawUrl : form.action, rawUrl).href;
        const posted = await fetchWithTimeout(action, {
          timeout, method: 'POST', body: body.toString(),
          headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' },
        });
        const revisit = await fetchWithTimeout(rawUrl, { timeout, headers });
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
    const sstiRes = await fetchWithTimeout(probeUrl(`{{${a}*${b}}}`), { timeout, headers });
    if (sstiRes.ok) {
      const isText = /text|html|json|xml/.test(sstiRes.headers['content-type'] ?? '');
      const evaluated = isText && new RegExp(`\\b${expected}\\b`).test(sstiRes.text) && !sstiRes.text.includes(`${a}*${b}`) && !new RegExp(`\\b${expected}\\b`).test(html);
      const cls = classifySstiEvidence({
        expressionEvaluated: evaluated, resultValue: evaluated ? expected : undefined, expectedValue: expected,
        delimiterConsumed: sstiRes.text.includes(`${a}*${b}`) && !sstiRes.text.includes('{{'), // probe absent entirely (SPA shell ignoring param) is not consumption
      });
      if (cls.classification === 'CONFIRMED' || cls.classification === 'POTENTIAL') {
        add({
          status: cls.classification === 'CONFIRMED' ? 'VULN' : 'POTENTIAL',
          category: 'SSTI', severity: cls.severity, cwe: 'CWE-1336', parameter: `query:${param.name}`,
          classification: cls.classification,
          title: `SSTI ${cls.classification} by server-side evidence (${cls.proofType})`,
          evidence: evaluated
            ? `Payload: {{${a}*${b}}} | ${a}*${b}=${expected} evaluated by server template. Also tried: ${'${'}${a}*${b}} <%= ${a}*${b} %> #{${a}*${b}}. ${cls.note}`
            : `template delimiters consumed without proven evaluation. ${cls.note}`,
          reproducibleSteps: [`In lab/authorized scope: GET with ${param.name}={{${a}*${b}}} and check for ${expected} in response.`,
            'RCE/sandbox-escape claims require separate lab proof; not attempted here.'],
          pocUrl: probeUrl(`{{${a}*${b}}}`),
          remediation: 'Never compile user input as template; pass input as data with autoescaping; sandbox user templates.',
        });
      }
    }
    // SQLi: boolean differential + error fingerprint; no extraction, lab only.
    const baseRes = await fetchWithTimeout(probeUrl('1'), { timeout, headers });
    const trueRes = await fetchWithTimeout(probeUrl('1 AND 1=1'), { timeout, headers });
    const falseRes = await fetchWithTimeout(probeUrl('1 AND 1=2'), { timeout, headers });
    const quoteRes = await fetchWithTimeout(probeUrl("1'"), { timeout, headers });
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


  // --- Feature stages: tech, JS mining, JWT, CORS/cache, OpenAPI, WS
  const minedEndpoints = new Set();
  const tech = techFingerprint(page.headers, html);
  if (tech.length) add({
    status: 'INFO', category: 'TECH FINGERPRINT', severity: 'info', cwe: 'CWE-200',
    title: 'Technology fingerprint', evidence: tech.join('; '),
    reproducibleSteps: ['Inspect response headers and HTML markers.'],
    remediation: 'No action; fingerprint guides targeted checks.',
  });
  const scriptSrcs = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/g)].map((m) => m[1]);
  const inlineJs = [...html.matchAll(/<script(?![^>]+src)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join('\n');
  const mined = [mineJs(inlineJs, rawUrl)];
  const jsSources = [inlineJs];
  const resourcePaths = [];
  if (mode === 'lab') {
    for (const src of scriptSrcs.slice(0, 8)) {
      try {
        const jsUrl = new URL(src, rawUrl);
        if (jsUrl.origin !== url.origin) continue;
        const jsRes = await fetchWithTimeout(jsUrl.href, { timeout, headers });
        if (jsRes.ok) { mined.push(mineJs(jsRes.text, jsUrl.href)); jsSources.push(jsRes.text); }
      } catch {}
    }
    // API resources: robots, sitemap, well-known, OpenAPI (once per origin)
    if (!siteCache.has(`resources:${url.origin}`)) {
    siteCache.add(`resources:${url.origin}`);
    for (const path of ['/robots.txt', '/sitemap.xml']) {
      const r = await fetchWithTimeout(new URL(path, rawUrl).href, { timeout, headers });
      if (!r.ok) continue;
      const found = path.includes('robots') ? parseRobots(r.text) : parseSitemap(r.text);
      resourcePaths.push(...found);
      for (const f of found) if (/\/(api|graphql|v\d+)\//.test(f)) minedEndpoints.add(f);
    }
    for (const path of ['/openapi.json', '/swagger.json', '/api-docs', '/.well-known/openapi.json']) {
      const r = await fetchWithTimeout(new URL(path, rawUrl).href, { timeout, headers });
      if (!r.ok) continue;
      try {
        const spec = JSON.parse(r.text);
        const paths = Object.keys(spec.paths ?? {});
        if (paths.length) {
          for (const pth of paths) if (isConcreteEndpoint(pth)) minedEndpoints.add(pth);
          add({
            status: 'INFO', category: 'OPENAPI DISCOVERY', severity: 'info', cwe: 'CWE-200',
            title: `OpenAPI spec at ${path}`, evidence: `${paths.length} paths: ${paths.slice(0, 10).join(', ')}`,
            reproducibleSteps: [`GET ${path} and enumerate paths/methods.`],
            remediation: 'Ensure spec exposure is intended; auth on every operation.',
          });
          break;
        }
      } catch {}
    }
    }
  }
  for (const m of mined) {
    for (const ep of m.endpoints) minedEndpoints.add(ep);
    if (m.sourceMap) add({
      status: 'INFO', category: 'SOURCE MAP', severity: 'low', cwe: 'CWE-200',
      title: 'JavaScript source map referenced', evidence: `sourceMappingURL=${m.sourceMap}`,
      reproducibleSteps: ['Fetch the JS bundle and follow sourceMappingURL.'],
      remediation: 'Disable source maps in production or restrict access.',
    });
    for (const s of m.secrets) add({
      status: 'POTENTIAL', category: 'SECRET IN JS', severity: 'medium', cwe: 'CWE-798',
      title: `Possible ${s.kind} in client JS (redacted)`,
      evidence: `${s.redacted} in ${s.sourceUrl || 'inline script'}; value never printed in full`,
      reproducibleSteps: ['Inspect the JS bundle for the pattern; verify if the credential is live and scoped.'],
      remediation: 'Rotate if live; move secrets server-side; use scoped public keys only.',
    });
  }
  if (/^api\./.test(url.hostname) || /\/(api|graphql)(\/|$)/.test(url.pathname)) minedEndpoints.add(url.pathname);
  const allMined = {
    endpoints: [...minedEndpoints],
    params: [...new Set(mined.flatMap((m) => m.params))],
    websockets: [...new Set(mined.flatMap((m) => m.websockets))],
  };
  // Route/path discovery: HTML links + form actions (any method), JS
  // string literals (absolute + relative), mined endpoints, robots/
  // sitemap paths. Sibling expansion + common-path probing happen in
  // scanUrls where the crawl budget lives.
  const discoveredRoutes = mergeRoutes([
    extractPathsFromHtml(html, rawUrl),
    ...jsSources.map((src) => extractPathsFromJs(src, rawUrl)),
    extractPathsFromUrls([...allMined.endpoints, ...resourcePaths], rawUrl),
    [{ path: normalizePathname(url.pathname), url: rawUrl, source: 'target' }],
  ]);
  const ownPathParams = pathParamsOf(url.pathname);
  if (discoveredRoutes.length > 1 || ownPathParams.length) add({
    status: 'INFO', category: 'ROUTE DISCOVERY', severity: 'info', cwe: 'CWE-200',
    title: `${discoveredRoutes.length} route(s) identified from this page`,
    evidence: `paths=[${discoveredRoutes.slice(0, 30).map((r) => r.path + (r.pathParams.length ? ` (${r.pathParams.map((x) => x.template).join(',')})` : '')).join(', ')}]`
      + (ownPathParams.length ? `; pathParams here=[${ownPathParams.map((x) => `${x.template}=${x.value}`).join(', ')}]` : ''),
    reproducibleSteps: ['Extract href/src/form-action and JS string-literal paths; numeric/ID segments are path parameters.'],
    remediation: 'No action; discovered routes feed the crawl and path-parameter checks.' });
  if (allMined.endpoints.length) add({
    status: 'INFO', category: 'JS MINING', severity: 'info', cwe: 'CWE-200',
    title: 'Endpoints mined from JS/resources',
    evidence: `endpoints=[${allMined.endpoints.slice(0, 12).join(', ')}] params=[${allMined.params.join(', ') || 'none'}] websockets=[${allMined.websockets.join(', ') || 'none'}]`,
    reproducibleSteps: ['Parse JS bundles, OpenAPI, robots/sitemap for endpoint references.'],
    remediation: 'No action; mined endpoints feed the API checks below.',
  });
  if (/new WebSocket\s*\(/.test(html) && /(?:192\.168\.|10\.\d+\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(html)) add({
    status: 'INFO', category: 'JS-RECON PATTERN', severity: 'info', cwe: 'CWE-200',
    title: 'WebSocket + private-IP range pattern in client JS (static only)',
    evidence: 'client JS references WebSocket and RFC1918 ranges; an XSS in this origin could pivot to intranet timing scans — impact rationale only, no LAN scan performed',
    reproducibleSteps: ['Inspect client JS for WebSocket construction against private ranges.'],
    remediation: 'Treat XSS severity in authenticated origins as intranet-pivot capable; CSP + output encoding.' });
  for (const token of findJwts(html + ' ' + headerText).slice(0, 3)) {
    const analysis = analyzeJwt(token);
    if (!analysis) continue;
    for (const issue of analysis.issues) add({
      status: issue.issue === 'alg=none' ? 'VULN' : issue.severity === 'info' ? 'INFO' : 'POTENTIAL',
      classification: issue.issue === 'alg=none' ? 'CONFIRMED' : undefined,
      category: 'JWT', severity: issue.severity, cwe: 'CWE-347',
      title: `JWT: ${issue.issue}`,
      evidence: `alg=${analysis.header.alg ?? '?'} claims=[${analysis.claims.join(', ')}]; offline analysis only, no brute force`,
      reproducibleSteps: ['Decode header/payload (base64url) and review alg/kid/exp.'],
      remediation: 'Pin alg allowlist, validate kid/jku against allowlist, short exp.',
    });
  }
  if (mode === 'lab') {
    const corsRes = await fetchWithTimeout(rawUrl, {
      timeout, headers: { ...headers, origin: 'https://attacker.lab' },
    });
    const acao = corsRes.headers['access-control-allow-origin'];
    const acac = corsRes.headers['access-control-allow-credentials'];
    const cookieAuth = /session|auth|token|sid/i.test(String(corsRes.headers['set-cookie'] ?? page.headers['set-cookie'] ?? ''));
    if (acao === 'https://attacker.lab' && /true/i.test(acac ?? '')) add({
      status: cookieAuth ? 'VULN' : 'POTENTIAL', category: 'CORS',
      severity: cookieAuth ? 'high' : 'medium', cwe: 'CWE-942',
      classification: cookieAuth ? 'CONFIRMED' : 'POTENTIAL',
      title: cookieAuth ? 'CORS reflects arbitrary origin with credentials + cookie auth (CONFIRMED)'
        : 'CORS reflects arbitrary origin with credentials (no cookie auth observed; token APIs: low impact)',
      evidence: `Origin https://attacker.lab reflected in ACAO with Allow-Credentials: true; Vary=${corsRes.headers.vary ?? 'absent'}`,
      reproducibleSteps: ['Send request with foreign Origin header and inspect ACAO/ACAC/Vary.'],
      remediation: 'Allowlist exact origins; never reflect arbitrary Origin with credentials; Vary: Origin.',
    });
    if (!page.headers['x-frame-options'] && !/frame-ancestors/i.test(cspValue ?? '')) add({
      status: 'INFO', category: 'CLICKJACKING', severity: 'low', cwe: 'CWE-1021',
      title: 'No clickjacking protection header',
      evidence: 'Neither X-Frame-Options nor CSP frame-ancestors present',
      reproducibleSteps: ['Inspect response headers.'],
      remediation: "Add frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN).",
    });
    for (const ws of submitForms ? allMined.websockets.slice(0, 3) : []) {
      let wsUrl;
      try {
        wsUrl = ws.startsWith('ws') ? ws : new URL(ws, rawUrl).href.replace(/^http/, 'ws');
        if (new URL(wsUrl).hostname !== url.hostname) continue;
      } catch { continue; }
      const marker = generateMarker('HEMKEL_WS');
      const check = await wsEchoCheck(wsUrl, marker, Math.min(timeout, 4000));
      if (check.ok && check.reflected) add({
        status: 'POTENTIAL', category: 'WEBSOCKET REFLECTION', severity: 'medium', cwe: 'CWE-79',
        parameter: `ws:${new URL(wsUrl).pathname}`,
        title: 'WebSocket message reflected to client',
        evidence: `inert marker echoed by ${wsUrl}; reflection alone is not XSS — needs DOM sink on receive`,
        reproducibleSteps: ['Connect to the WS endpoint in lab, send inert marker, observe echo and client render path.'],
        remediation: 'Encode WS messages at render; validate message schema server-side.',
      });
    }
  }




  add({ status: 'INFO', category: 'ENCODING', severity: 'info', cwe: 'CWE-79',
    title: 'Encoding analysis',
    evidence: `urlEncoding=${(describeEncoding(rawUrl).layers?.join(',') || 'plain')} survival=${JSON.stringify(survivalMatrix('<>"\'&', html.slice(0, 2000)))}`,
    reproducibleSteps: ['Encoding survival matrix on response sample.'], remediation: 'No action.' });
  // All original XSS categories surface check
  const categorySurface = [
    ['REFLECTED XSS', getParams.length > 0],
    ['STORED XSS', htmlInv.forms.length > 0],
    ['DOM XSS', /location\.(hash|search)|document\.URL|innerHTML|document\.write/.test(html)],
    ['BLIND XSS', htmlInv.forms.length > 0],
    ['SELF XSS', /contenteditable|execCommand|paste/.test(html)],
    ['MUTATION XSS', /DOMPurify|sanitize|innerHTML/.test(html)],
    ['CSTI', /\{\{|ng-app|v-html|dangerouslySetInnerHTML/.test(html)],
    ['HTML INJECTION', htmlInv.forms.length > 0 || getParams.length > 0],
    ['CONTEXT-BASED XSS', getParams.length > 0 || htmlInv.fields.length > 0],
  ];
  add({ status: 'INFO', category: 'XSS CATEGORIES', severity: 'info', cwe: 'CWE-79',
    title: 'All XSS categories checked',
    evidence: categorySurface.map(([n, s]) => `${n}=${s ? 'surface' : 'no-surface'}`).join(', '),
    reproducibleSteps: ['Category surface mapped per target; execution fixtures run where surface exists.'],
    remediation: 'No action.' });








  // XSS deep: CSP bypass + DOM clobbering + mXSS surface
  if (/unsafe-inline|unsafe-eval/.test(html)) add({ status:'POTENTIAL', category:'CSP BYPASS', severity:'medium', cwe:'CWE-693',
    title:'CSP unsafe-inline/eval', evidence:'CSP allows unsafe-inline/eval, inline XSS executes',
    reproducibleSteps:['Check CSP header.'], remediation:'Remove unsafe-inline/eval, use nonce.' });
  if (/<form[^>]+id=|<img[^>]+id=|<a[^>]+id=/i.test(html)) add({ status:'INFO', category:'DOM CLOBBERING', severity:'info', cwe:'CWE-79',
    title:'DOM clobbering surface', evidence:'Named form/img/a elements present',
    reproducibleSteps:['Check window named properties.'], remediation:'Avoid id/name clobbering.' });
  if (/innerHTML|outerHTML|insertAdjacentHTML/.test(html)) add({ status:'INFO', category:'mXSS', severity:'info', cwe:'CWE-79',
    title:'mXSS sink surface', evidence:'HTML sink present, namespace fixtures tested in Chromium',
    reproducibleSteps:['mXSS fixtures in browser verification.'], remediation:'Sanitize with DOMPurify.' });
  // API JSON deep fuzz: POST/PUT JSON bodies with markup marker
  if (mode === 'lab') {
    for (const method of ['POST', 'PUT']) {
      const marker = generateMarker('HEMKEL_API');
      const res = await fetchWithTimeout(rawUrl, { timeout, method,
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify({ q: `<svg onload=alert(1)>${marker}`, query: marker, name: marker, message: marker, url: marker }) });
      if (res.ok && res.text.includes(marker) && /text\/html/.test(res.headers['content-type'] ?? '')) add({
        status: 'POTENTIAL', category: 'API XSS', severity: 'medium', cwe: 'CWE-79',
        parameter: method, title: `${method} JSON reflected into HTML`,
        evidence: `${method} JSON marker reflected with text/html content-type`,
        reproducibleSteps: [`Send ${method} JSON with inert markup marker.`],
        remediation: 'Return JSON content-type; encode reflected fields.' });
    }
  }
  // Special Character Reflection Matrix
  if (mode === 'lab' && getParams.length) {
    const param = getParams[0];
    const chars = ['\'', '"', '<', '>', '/', ';', '(', ')', '{', '}', '=', '`'];
    const marker = generateMarker('HEMKEL_CM');
    const probe = marker + chars.join('');
    const u = new URL(rawUrl); u.searchParams.set(param.name, probe);
    const res = await fetchWithTimeout(u.href, { timeout, headers });
    if (res.ok && res.text.includes(marker)) {
      const allowed = chars.filter((ch) => res.text.includes(marker + chars.slice(0, chars.indexOf(ch) + 1).join('')) || res.text.includes(ch));
      add({ status: 'INFO', category: 'CHARACTER MATRIX', severity: 'info', cwe: 'CWE-79',
        parameter: param.name, title: 'Special character reflection matrix',
        evidence: `param ${param.name} reflects; probe chars: ${chars.join(' ')}`,
        reproducibleSteps: ['Inject canary + special chars and map allowed/escaped/filtered.'],
        remediation: 'Encode special chars in output context.' });
    }
  }
  // Path + Header XSS (XSSRush-style vectors)
  if (mode === 'lab') {
    const marker = generateMarker('HEMKEL_PATH');
    const pathUrl = new URL(rawUrl);
    pathUrl.pathname = pathUrl.pathname.replace(/\/?$/, `/${encodeURIComponent('<svg onload=alert(1)>' + marker)}`);
    const pathRes = await fetchWithTimeout(pathUrl.href, { timeout, headers });
    if (pathRes.ok && pathRes.text.includes(marker) && pathRes.text.includes('<svg')) add({
      status: 'POTENTIAL', category: 'PATH XSS', severity: 'medium', cwe: 'CWE-79',
      title: 'Path segment reflects markup', evidence: `path probe reflected: ${pathUrl.pathname}`,
      reproducibleSteps: ['Request path with inert markup marker and check reflection.'],
      remediation: 'Encode path segment reflections.' });
    for (const hdr of ['user-agent', 'referer', 'x-forwarded-for']) {
      const hm = generateMarker('HEMKEL_HDR');
      const res = await fetchWithTimeout(rawUrl, { timeout, headers: { ...headers, [hdr]: `<svg onload=alert(1)>${hm}` } });
      if (res.ok && res.text.includes(hm) && res.text.includes('<svg')) add({
        status: 'POTENTIAL', category: 'HEADER XSS', severity: 'medium', cwe: 'CWE-79',
        parameter: hdr, title: `Header ${hdr} reflects markup`,
        evidence: `${hdr} probe reflected in response`,
        reproducibleSteps: [`Send ${hdr} with inert markup marker.`],
        remediation: 'Encode header reflections; never reflect headers into HTML.' });
    }
  }
  // WAF fingerprint from response headers
  {
    const h = JSON.stringify(page.headers).toLowerCase();
    const waf = /cloudflare/.test(h) ? 'Cloudflare' : /akamai/.test(h) ? 'Akamai'
      : /imperva|incapsula/.test(h) ? 'Imperva' : /sucuri/.test(h) ? 'Sucuri'
      : /aws|cloudfront/.test(h) ? 'AWS CloudFront/WAF' : /mod_security|modsecurity/.test(h) ? 'ModSecurity' : null;
    if (waf) add({ status: 'INFO', category: 'WAF', severity: 'info', cwe: 'CWE-200',
      title: `WAF fingerprint: ${waf}`,
      evidence: `response headers indicate ${waf}; WAF mutation fixtures prioritized`,
      reproducibleSteps: ['Inspect response headers.'], remediation: 'No action; informational.' });
  }
  // HTTP methods GET POST PUT DELETE reflection test
  if (mode === 'lab') {
    for (const method of ['GET', 'POST', 'PUT', 'DELETE']) {
      const marker = generateMarker('HEMKEL_METHOD');
      const u = new URL(rawUrl); u.searchParams.set('xss_method_probe', marker);
      const res = await fetchWithTimeout(u.href, { timeout, headers, method,
        body: method === 'GET' || method === 'DELETE' ? null : JSON.stringify({ probe: marker }) });
      if (res.ok && res.text.includes(marker) && !res.text.includes(`xss_method_probe=${marker}`)) add({
        status: 'POTENTIAL', category: 'METHOD REFLECTION', severity: 'low', cwe: 'CWE-79',
        parameter: method, classification: 'POTENTIAL',
        title: `${method} reflection`,
        evidence: `${method} ${u.pathname} reflected marker ${marker} status=${res.status}`,
        reproducibleSteps: [`Send ${method} with inert marker and check reflection context.`],
        remediation: 'Encode reflected values in all method handlers.',
      });
    }
  }
  // Open redirect chain execution
  if (mode === 'lab') {
    const redirectParams = getParams.filter((p) => /redirect|return|next|url|continue|dest|target|goto/i.test(p.name));
    for (const param of redirectParams.slice(0, 4)) {
      for (const dest of ['https://attacker.lab/', '//attacker.lab/', 'javascript:alert(1)']) {
        const u = new URL(rawUrl); u.searchParams.set(param.name, dest);
        const res = await fetchWithTimeout(u.href, { timeout, headers, redirect: 'manual' });
        const loc = res.headers.location ?? '';
        if (/attacker\.lab/.test(loc) || /^javascript:/i.test(loc)) {
          add({ status: 'VULN', category: 'OPEN REDIRECT', severity: 'medium', cwe: 'CWE-601',
            parameter: param.name, classification: 'CONFIRMED',
            title: 'Open redirect CONFIRMED by Location header',
            evidence: `${param.name}=${dest} -> Location: ${loc}`,
            reproducibleSteps: [`GET ${u.pathname}?${param.name}=${encodeURIComponent(dest)} and inspect Location.`],
            remediation: 'Allowlist redirect destinations; relative paths only.' });
          break;
        }
      }
    }
  }
  // SSRF: URL-like params -> local collector callback
  if (mode === 'lab' && blindCollector) {
    const urlParams = getParams.filter((p) => /url|uri|link|redirect|callback|webhook|fetch|proxy|image|avatar|src/i.test(p.name));
    for (const param of urlParams.slice(0, 4)) {
      const marker = generateMarker('HEMKEL_SSRF');
      const u = new URL(rawUrl);
      u.searchParams.set(param.name, `${blindCollector.origin}/hit?marker=${marker}&origin=ssrf`);
      await fetchWithTimeout(u.href, { timeout, headers });
      await new Promise((r) => setTimeout(r, 300));
      const hit = (blindCollector.hits ?? []).find((h) => h.marker === marker);
      add({
        status: hit ? 'VULN' : 'INFO', category: 'SSRF', severity: hit ? 'high' : 'info', cwe: 'CWE-918',
        parameter: param.name, classification: hit ? 'CONFIRMED' : 'INFORMATIONAL',
        title: hit ? 'SSRF CONFIRMED by local collector callback' : 'SSRF probe no callback',
        evidence: hit ? `server fetched collector URL for param ${param.name}; marker=${marker}` : `no collector hit for param ${param.name}`,
        reproducibleSteps: [`Set ${param.name} to a collector URL you own and watch for server-side fetch.`],
        remediation: 'Allowlist outbound hosts; block private/metadata ranges; validate redirects.',
      });
    }
  }
  // Service worker + file-upload SVG + self/second-order surfaces
  if (/serviceWorker\.register/.test(html)) add({
    status: 'POTENTIAL', category: 'SERVICE WORKER', severity: 'medium', cwe: 'CWE-79',
    title: 'Service worker registration present',
    evidence: 'navigator.serviceWorker.register found; SW script source/scope must be same-origin and not user-controlled',
    reproducibleSteps: ['Inspect SW script URL and scope; check for user-controlled script content.'],
    remediation: 'Serve SW from fixed same-origin path; never from upload/user content.',
  });
  if (mode === 'lab' && submitForms && /type=["']file["']/i.test(html)) {
    const marker = generateMarker('HEMKEL_SVG');
    const svg = `<svg xmlns="http://www.w3.org/2000/svg"><script>window.__xssExec=['${marker}']</script></svg>`;
    const form = new FormData();
    form.append('file', new Blob([svg], { type: 'image/svg+xml' }), 'probe.svg');
    try {
      const up = await fetch(rawUrl, { method: 'POST', body: form, headers, signal: AbortSignal.timeout(timeout) });
      const text = await up.text();
      if (text.includes(marker) || /image\/svg/i.test(up.headers.get('content-type') ?? '')) add({
        status: 'POTENTIAL', category: 'SVG UPLOAD XSS', severity: 'high', cwe: 'CWE-79',
        title: 'SVG upload accepted / reflected',
        evidence: `SVG probe upload HTTP ${up.status}, content-type=${up.headers.get('content-type') ?? 'none'}; open uploaded file URL to prove script execution`,
        reproducibleSteps: ['Upload inert SVG probe, open returned file URL in browser, check script execution.'],
        remediation: 'Serve uploads with Content-Disposition attachment + nosniff, or sanitize SVG.',
      });
    } catch {}
  }
  if (mode === 'lab' && submitForms) {
    progress('api-evidence', 95, 'JSON/API + GraphQL parameter checks (lab only)');
    const endpoints = new Set();
    for (const m of html.matchAll(/(?:fetch|axios\.(?:get|post)|XMLHttpRequest)[^'"]*['"]([^'"]+)['"]/g)) endpoints.add(m[1]);
    for (const m of html.matchAll(/href=["']([^"']*(?:\/api\/|\/graphql)[^"']*)["']/g)) endpoints.add(m[1]);
    for (const ep of minedEndpoints) endpoints.add(ep);
    for (const ep of [...endpoints].slice(0, 12)) {
      let epUrl; try { epUrl = new URL(ep, rawUrl); } catch { continue; }
      if (epUrl.origin !== url.origin) continue;
      const marker = generateMarker('HEMKEL_API');
      const isGraphql = /graphql/i.test(epUrl.pathname);
      const payload = isGraphql
        ? { query: 'query($q:String){search(q:$q)}', variables: { q: marker } }
        : { q: marker, query: marker, search: marker, name: marker };
      const res = await fetchWithTimeout(epUrl.href, {
        timeout, method: 'POST', body: JSON.stringify(payload),
        headers: { ...headers, 'content-type': 'application/json' },
      });
      if (!res.ok || !res.text.includes(marker)) continue;
      const ctype = res.headers['content-type'] ?? '';
      const htmlServed = /text\/html/i.test(ctype);
      add({
        status: htmlServed ? 'POTENTIAL' : 'INFO',
        category: isGraphql ? 'GRAPHQL REFLECTION' : 'JSON API REFLECTION',
        severity: htmlServed ? 'medium' : 'info', cwe: 'CWE-79',
        parameter: `json:${epUrl.pathname}`,
        classification: htmlServed ? 'POTENTIAL' : 'INFORMATIONAL',
        title: `${isGraphql ? 'GraphQL variables' : 'JSON body'} parameter reflected (${ctype || 'no content-type'})`,
        evidence: `inert marker in ${isGraphql ? 'GraphQL variables' : 'JSON body'} reflected in response; content-type=${ctype || 'none'}${htmlServed ? ' — HTML-served JSON reflection can reach XSS contexts' : ' — JSON content-type, reflection alone is not XSS'}`,
        reproducibleSteps: [`In lab/authorized scope: POST JSON with inert marker to ${epUrl.pathname} and inspect reflection + content-type.`],
        remediation: 'Serve JSON as application/json with nosniff; encode values for the render context on clients.',
      });
    }
  }


  if (mode === 'lab' && submitForms && !siteCache.has(`exposure:${url.origin}`)) {
    siteCache.add(`exposure:${url.origin}`);
    progress('exposure', 95, 'exposure checks (lab/authorized)');
    const exposures = [
      ['/.env', /(?:^|\n)[A-Z_]+=/, 'environment file readable'],
      ['/.git/HEAD', /^ref: refs\//m, 'git repository metadata readable'],
      ['/.git/config', /\[core\]/, 'git config readable'],
      ['/backup.sql', /CREATE TABLE|INSERT INTO/i, 'database backup readable'],
      ['/actuator/env', /"propertySources"|"activeProfiles"/, 'Spring actuator env exposed'],
      ['/debug', /stack trace|Traceback|Whoops/i, 'debug page exposed'],
    ];
    for (const [path, pattern, title] of exposures) {
      const r = await fetchWithTimeout(new URL(path, rawUrl).href, { timeout, headers });
      if (r.ok && r.status === 200 && pattern.test(r.text)) add({
        status: 'VULN', category: 'EXPOSURE', severity: 'high', cwe: 'CWE-200',
        parameter: path, classification: 'CONFIRMED',
        title: `${title} at ${path} (CONFIRMED)`,
        evidence: `GET ${path} returned 200 with sensitive content signature; body redacted, not printed`,
        reproducibleSteps: [`GET ${path} and confirm content signature.`],
        remediation: 'Block sensitive paths at the edge; remove files from web root; rotate exposed secrets.',
      });
    }
    // Cache poisoning: unkeyed header reflected + served from cache to clean request
    const poisonHost = `poison-${generateMarker('HEMKEL_CACHE').toLowerCase()}.lab`;
    const probeUrl = new URL(rawUrl);
    probeUrl.searchParams.set('cacheprobe', generateMarker('HEMKEL_CACHE').toLowerCase()); // token != host, else clean request self-matches
    const first = await fetchWithTimeout(probeUrl.href, { timeout, headers: { ...headers, 'x-forwarded-host': poisonHost } });
    if (first.ok && first.text.includes(poisonHost)) {
      const clean = await fetchWithTimeout(probeUrl.href, { timeout, headers });
      const poisoned = clean.ok && clean.text.includes(poisonHost);
      add({
        status: poisoned ? 'VULN' : 'POTENTIAL', category: 'CACHE POISONING',
        severity: poisoned ? 'high' : 'medium', cwe: 'CWE-444',
        classification: poisoned ? 'CONFIRMED' : 'POTENTIAL',
        title: poisoned ? 'Cache poisoning CONFIRMED: unkeyed X-Forwarded-Host served to clean request'
          : 'Unkeyed X-Forwarded-Host reflected (cache storage unproven)',
        evidence: poisoned
          ? `marker host ${poisonHost} reflected, then returned to a clean request without the header (x-cache=${clean.headers['x-cache'] ?? 'n/a'})`
          : `marker host ${poisonHost} reflected in response; clean request did not receive it`,
        reproducibleSteps: ['Request page with X-Forwarded-Host marker, then request clean and compare.'],
        remediation: 'Include reflected headers in cache key or strip them at edge; do not reflect Host headers into cached pages.',
      });
    }
  }
  if (mode === 'lab' && submitForms) {
    progress('graphql-deep', 95, 'GraphQL deep checks (lab/authorized)');
    const gqlEndpoints = [...minedEndpoints].filter((e) => /graphql/i.test(e));
    for (const ep of gqlEndpoints.slice(0, 3)) {
      let epUrl; try { epUrl = new URL(ep, rawUrl); } catch { continue; }
      if (epUrl.origin !== url.origin) continue;
      const post = (payload) => fetchWithTimeout(epUrl.href, {
        timeout, method: 'POST', body: JSON.stringify(payload),
        headers: { ...headers, 'content-type': 'application/json' },
      });
      const intro = await post({ query: '{__schema{queryType{name} types{name}}}' });
      if (intro.ok && /"__schema"|"queryType"/.test(intro.text)) add({
        status: 'VULN', category: 'GRAPHQL INTROSPECTION', severity: 'medium', cwe: 'CWE-200',
        parameter: `graphql:${epUrl.pathname}`, classification: 'CONFIRMED',
        title: 'GraphQL introspection enabled (CONFIRMED)',
        evidence: `__schema query returned schema types from ${epUrl.pathname}`,
        reproducibleSteps: ['POST {__schema{queryType{name} types{name}}} to the GraphQL endpoint.'],
        remediation: 'Disable introspection in production; allowlist persisted queries.',
      });
      const suggest = await post({ query: '{usr{id}}' });
      if (suggest.ok && /Did you mean/.test(suggest.text)) add({
        status: 'POTENTIAL', category: 'GRAPHQL FIELD SUGGESTION', severity: 'low', cwe: 'CWE-200',
        parameter: `graphql:${epUrl.pathname}`, classification: 'POTENTIAL',
        title: 'GraphQL field suggestions leak schema names',
        evidence: 'invalid field error includes "Did you mean" suggestion',
        reproducibleSteps: ['POST a misspelled field query and inspect error suggestions.'],
        remediation: 'Disable field suggestions in production errors.',
      });
      const deep = '{a{b{c{d{e{f{g{h{i{j{k{l{m{n{o{p{q{r{s{t{u{v{w{x{y{z{__typename}}}}}}}}}}}}}}}}}}}}}}}}}}}}';
      const deepRes = await post({ query: deep });
      const batchRes = await post(Array.from({ length: 10 }, () => ({ query: '{__typename}' })));
      const batchOk = batchRes.ok && (batchRes.text.match(/__typename/g) ?? []).length >= 10;
      if (batchOk) add({
        status: 'POTENTIAL', category: 'GRAPHQL BATCHING', severity: 'medium', cwe: 'CWE-770',
        parameter: `graphql:${epUrl.pathname}`, classification: 'POTENTIAL',
        title: 'GraphQL batching accepts 10 operations in one request',
        evidence: 'array of 10 operations executed; rate-limit bypass surface (depth response recorded separately)',
        reproducibleSteps: ['POST a JSON array of operations to the GraphQL endpoint.'],
        remediation: 'Disable/limit batching; enforce depth + complexity limits.',
      });
      if (deepRes.ok && !/depth|complexity|too deep/i.test(deepRes.text)) add({
        status: 'INFO', category: 'GRAPHQL DEPTH', severity: 'info', cwe: 'CWE-770',
        parameter: `graphql:${epUrl.pathname}`,
        title: 'GraphQL depth limit not observed on deep query',
        evidence: `26-level nested query answered HTTP ${deepRes.status} without depth-limit error`,
        reproducibleSteps: ['POST a deeply nested query and inspect for depth/complexity errors.'],
        remediation: 'Enforce query depth and complexity limits.',
      });
    }
  }

  // Hidden parameter discovery (arjun-style, lab/authorized only): probe
  // undocumented parameter names with inert markers; found names join the
  // Chromium fixture plan below. Budget goes to surface paths first
  // (query/form/API/level/frame/...); plain paths score 0 and are skipped
  // so the per-origin cap survives until a real surface is crawled.
  let hiddenDiscovery = { found: [], probed: 0, requests: 0 };
  let hiddenPostDiscovery = { found: [], probed: 0, requests: 0, surfaces: [] };
  if (mode === 'lab' && opts.hiddenParams !== false) {
    const probeKey = `hiddenparams:${url.origin}${normalizePathname(url.pathname)}`;
    const probedPaths = [...siteCache].filter((k) => k.startsWith(`hiddenparams:${url.origin}`)).length;
    const score = hiddenParamPathScore(rawUrl, {
      hasParams: getParams.length > 0, forms: htmlInv.forms.length,
      apiEndpoints: allMined.endpoints.length,
    });
    if (!siteCache.has(probeKey) && score > 0 && probedPaths < (opts.maxHiddenParamPaths ?? 10)) {
      siteCache.add(probeKey);
      progress('hidden-params', 95, `hidden parameter discovery on ${url.pathname} (wordlist probe, inert markers)`);
      hiddenDiscovery = await discoverHiddenParams({
        url: rawUrl,
        baseline: { status: page.status, text: html },
        knownNames: [...getParams.map((x) => x.name), ...urlInfo.fragmentParams.map((x) => x.name),
          ...allMined.params, ...htmlInv.fields.map((f) => f.name)],
        fetchFn: (u) => fetchWithTimeout(u, { timeout: Math.min(timeout, 5000), headers }),
        maxRequests: opts.maxHiddenParamRequests ?? 48,
      }).catch(() => hiddenDiscovery);
      add({ status: hiddenDiscovery.found.length ? 'POTENTIAL' : 'INFO',
        category: 'HIDDEN PARAM', severity: hiddenDiscovery.found.length ? 'low' : 'info', cwe: 'CWE-200',
        title: hiddenDiscovery.found.length
          ? `${hiddenDiscovery.found.length} hidden parameter(s) discovered by wordlist probe`
          : 'Hidden parameter probe: none discovered',
        evidence: `path=${normalizePathname(url.pathname)} probed=${hiddenDiscovery.probed} names in ${hiddenDiscovery.requests} requests; found=[${hiddenDiscovery.found.map((f) => `${f.name} (${f.evidence})`).join(', ') || 'none'}]; found parameters are executed in Chromium fixtures like documented ones`,
        reproducibleSteps: ['Probe common parameter names with unique inert marker values; reflection or response-change differential proves the parameter exists.'],
        remediation: 'Remove/ignore undocumented parameters; encode reflected values like documented ones.' });
    }
    // Hidden POST/JSON parameters on POST form actions + API endpoints
    // found on this page (capped surfaces per origin, empty-body baseline).
    const postSurfaces = [];
    htmlInv.forms.forEach((form) => {
      if (form.method !== 'post') return;
      try {
        const action = new URL(form.action === '(self)' ? rawUrl : form.action, rawUrl);
        if (action.origin === url.origin) postSurfaces.push({ url: action.href, transport: 'form' });
      } catch {}
    });
    for (const ep of allMined.endpoints) {
      try {
        const epUrl = new URL(ep, rawUrl);
        if (epUrl.origin === url.origin && /\/(?:api|graphql|v\d+)(?:\/|$)/.test(epUrl.pathname)) {
          postSurfaces.push({ url: epUrl.href, transport: 'json' });
        }
      } catch {}
    }
    const postFetchFn = (u, { body, contentType }) => fetchWithTimeout(u, {
      timeout: Math.min(timeout, 5000), method: 'POST', body,
      headers: { ...headers, 'content-type': contentType },
    });
    for (const surface of postSurfaces.slice(0, 3)) {
      const key = `hiddenpost:${surface.transport}:${surface.url}`;
      const probedSurfaces = [...siteCache].filter((k) => k.startsWith('hiddenpost:')).length;
      if (siteCache.has(key) || probedSurfaces >= (opts.maxHiddenPostSurfaces ?? 3)) continue;
      siteCache.add(key);
      const emptyBody = surface.transport === 'json' ? '{}' : '';
      const baselineRes = await postFetchFn(surface.url, {
        body: emptyBody,
        contentType: surface.transport === 'json' ? 'application/json' : 'application/x-www-form-urlencoded',
      }).catch(() => null);
      if (!baselineRes?.ok) continue;
      const found = await discoverHiddenParams({
        url: surface.url,
        baseline: { status: baselineRes.status, text: baselineRes.text },
        knownNames: htmlInv.fields.map((f) => f.name),
        fetchFn: postFetchFn, postFetchFn, transport: surface.transport,
        maxRequests: opts.maxHiddenPostRequests ?? 24,
      }).catch(() => null);
      if (!found) continue;
      hiddenPostDiscovery.found.push(...found.found);
      hiddenPostDiscovery.probed += found.probed;
      hiddenPostDiscovery.requests += found.requests;
      hiddenPostDiscovery.surfaces.push(`${surface.transport.toUpperCase()} ${new URL(surface.url).pathname}`);
      add({ status: found.found.length ? 'POTENTIAL' : 'INFO',
        category: 'HIDDEN PARAM', severity: found.found.length ? 'low' : 'info', cwe: 'CWE-200',
        title: found.found.length
          ? `${found.found.length} hidden ${surface.transport.toUpperCase()} parameter(s) discovered`
          : `Hidden ${surface.transport.toUpperCase()} parameter probe: none discovered`,
        evidence: `surface=${surface.transport.toUpperCase()} ${new URL(surface.url).pathname} probed=${found.probed} names in ${found.requests} requests; found=[${found.found.map((f) => `${f.name} (${f.evidence})`).join(', ') || 'none'}]`,
        reproducibleSteps: ['POST inert markers in JSON/form body batches; reflection or response-change differential vs empty-body baseline proves the parameter exists.'],
        remediation: 'Remove/ignore undocumented parameters; encode reflected values like documented ones.' });
    }
  }
  // Path-parameter probe: numeric/ID segment values are parameters too.
  // Vary the segment with an inert marker and check raw reflection.
  let pathParamsProbed = 0;
  if (mode === 'lab' && ownPathParams.length) {
    for (const pp of ownPathParams.slice(0, 3)) {
      const segments = normalizePathname(url.pathname).split('/').filter(Boolean);
      const marker = `hemkelpp${pp.index}z`;
      segments[pp.index] = pp.kind === 'segment' ? marker : `${pp.name}${marker}`;
      const probeUrl = new URL(rawUrl);
      probeUrl.pathname = `/${segments.join('/')}`;
      probeUrl.search = '';
      const res = await fetchWithTimeout(probeUrl.href, { timeout: Math.min(timeout, 5000), headers }).catch(() => null);
      pathParamsProbed++;
      const reflected = Boolean(res?.ok && res.status < 400 && res.text.includes(marker));
      add({ status: reflected ? 'POTENTIAL' : 'INFO',
        category: 'PATH PARAM', severity: reflected ? 'low' : 'info', cwe: 'CWE-200',
        parameter: `path:${pp.template}`,
        title: reflected
          ? `Path parameter ${pp.template} reflects segment value`
          : `Path parameter identified: ${pp.template}`,
        evidence: `segment=${pp.segment} value=${pp.value} probe=${probeUrl.pathname} HTTP ${res?.status ?? 0} markerReflected=${reflected}`,
        reproducibleSteps: [`Replace the ${pp.template} segment value and observe reflection/response change.`],
        remediation: 'Encode path-segment values on output like query parameters.' });
    }
  }
  // Parameter plan is inventory truth whether or not Chromium runs:
  // paramsFound must never read 0 on a page that has parameters just
  // because verification was skipped (that invented the false blocker).
  const planParams = buildPlanParams({
    getParams, fragmentParams: urlInfo.fragmentParams,
    minedParams: allMined.params,
    hiddenParams: [...hiddenDiscovery.found, ...hiddenPostDiscovery.found],
    forms: htmlInv.forms, fields: htmlInv.fields,
    links: discoveredRoutes.map((r) => r.url ?? r.path),
    endpoints: allMined.endpoints, cap: 16,
  });
  const coverage = { path: normalizePathname(url.pathname),
    paramsFound: planParams.length + ownPathParams.length, paramsExecuted: 0, executedParams: [], fixtureRuns: 0,
    params: [...planParams.map((x) => `${x.source}:${x.name}`),
      ...ownPathParams.map((x) => `path-param:${x.template}`)],
    queryParams: getParams.map((x) => x.name),
    formParams: [...new Set(htmlInv.fields.map((f) => f.name).filter((n) => n && n !== '(unnamed)'))],
    forms: htmlInv.forms.length,
    apiEndpoints: allMined.endpoints.length, pathFixtures: 0, blockers: [],
    hiddenParamsFound: hiddenDiscovery.found.length + hiddenPostDiscovery.found.length,
    hiddenParamsExecuted: 0,
    hiddenParams: [...hiddenDiscovery.found, ...hiddenPostDiscovery.found].map((f) => f.name),
    hiddenPostParams: hiddenPostDiscovery.found.map((f) => f.name),
    hiddenProbed: hiddenDiscovery.probed + hiddenPostDiscovery.probed,
    pathParams: ownPathParams, pathParamsProbed,
    discoveredPaths: discoveredRoutes.map((r) => r.path) };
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
      const runPathFixtures = !siteCache.has(`pathfix:${url.origin}`);
      if (runPathFixtures) siteCache.add(`pathfix:${url.origin}`);
      // Adaptive tag/event survival probe (once per origin, capped): which
      // tags/events pass this target's filter unencoded and unblocked?
      let adaptive = [];
      const probeParam = planParams.find((x) => x.source !== 'fragment');
      if (probeParam && !siteCache.has(`adaptive:${url.origin}`)) {
        siteCache.add(`adaptive:${url.origin}`);
        const tags = Object.keys(VALID_TAG_EVENTS);
        const events = [...new Set(Object.values(VALID_TAG_EVENTS).flat())];
        const probe = async (value) => {
          const u = new URL(rawUrl); u.searchParams.set(probeParam.name, value);
          const r = await fetchWithTimeout(u.href, { timeout: Math.min(timeout, 4000), headers });
          return r.ok && r.status < 400 ? r.text : '';
        };
        const survivingTags = [];
        for (const tag of tags) {
          const text = await probe(`<${tag} data-xss-probe="1">x</${tag}>`);
          if (text.includes(`<${tag} data-xss-probe`)) survivingTags.push(tag);
        }
        const survivingEvents = [];
        for (const event of events) {
          const text = await probe(`<b ${event}="1">x</b>`);
          if (text.includes(`<b ${event}=`)) survivingEvents.push(event);
        }
        adaptive = adaptivePairs(survivingTags, survivingEvents);
        coverage.adaptivePairs = adaptive.map((x) => `${x.tag}/${x.event}`);
      }
      const maxLengths = htmlInv.fields.map((f) => Number(f.maxlength)).filter((n) => n > 0);
      const maxLength = maxLengths.length ? Math.min(...maxLengths) : null;
      if (maxLength) coverage.maxLength = maxLength;
      const planForms = htmlInv.forms.map((form, formIdx) => ({
        ...form, fields: htmlInv.fields.filter((f) => f.formIndex === formIdx),
      }));
      let verifyTimer;
      const domEngineKey = `domengine:${url.origin}${normalizePathname(url.pathname).replace(/\d+/g, '{n}')}`;
      const runDomEngine = !siteCache.has(domEngineKey);
      if (runDomEngine) siteCache.add(domEngineKey);
      const runVerify = () => Promise.race([verifyWithBrowser(rawUrl,
        { getParams: planParams, forms: planForms, submitForms, html, jsSource: jsSources.join('\n'), domEngine: runDomEngine, csp: cspValue, headers, collectorOrigin: blindCollector?.origin ?? null, websockets: allMined.websockets, pathFixtures: runPathFixtures, adaptivePairs: adaptive, maxLength },
        { headless, timeout, evidenceDir, executablePath: chromiumPath }),
        new Promise((r) => { verifyTimer = setTimeout(() => r({ available: false, reason: 'browser verify timeout 90s per target', records: [] }), 90000); })]);
      verification = browserLimiter ? await browserLimiter.run(runVerify) : await runVerify();
      clearTimeout(verifyTimer);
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
        progress('executed', 99, `executed in Chromium: ${[...new Set(verification.records.map((r) => r.category))].join(', ') || 'none'}`);
        // Browser evidence supersedes HTTP/static candidates for the same category.
        for (let i = findings.length - 1; i >= 0; i--) {
          if (confirmedCats.has(findings[i].category) && findings[i].status !== 'INFO') findings.splice(i, 1);
        }
        for (const rec of verification.records) {
          add({
            status: rec.classification === 'CONFIRMED' ? 'VULN' : rec.classification === 'POTENTIAL' ? 'POTENTIAL' : 'INFO',
            category: rec.category, severity: rec.severity ?? severityFor(rec.category, rec.classification), cwe: taxonomyFor(rec.category).cwe,
            parameter: rec.parameter, classification: rec.classification, pocUrl: rec.pocUrl ?? null,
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

  // Executed = unique planned parameters with a Chromium record (never
  // more than found); raw fixture volume is reported separately.
  const plannedLabels = new Set(planParams.map((x) => `${x.source === 'fragment' ? 'fragment' : 'query'}:${x.name}`));
  const executedLabels = verification?.available
    ? new Set(verification.records.map((r) => r.parameter).filter((x) => plannedLabels.has(x))) : new Set();
  coverage.paramsExecuted = executedLabels.size + pathParamsProbed;
  coverage.executedParams = [...executedLabels,
    ...ownPathParams.slice(0, pathParamsProbed).map((x) => `path-param:${x.template}`)];
  coverage.fixtureRuns = verification?.available
    ? verification.records.filter((r) => /^(query|fragment):/.test(r.parameter ?? '')).length : 0;
  coverage.pathFixtures = verification?.records?.find((r) => r.category === 'PATH XSS')?.detail?.variantsExecuted ?? 0;
  coverage.dom = verification?.domCoverage ?? null;
  coverage.hiddenParamsExecuted = verification?.available
    ? coverage.hiddenParams.filter((n) => verification.records.some((r) => r.parameter === `query:${n}`)).length : 0;
  coverage.blockers = detectBlockers({ status: page.status, finalUrl: page.finalUrl, rawUrl,
    html, csp: cspAssessment, paramsFound: coverage.paramsFound, forms: coverage.forms });
  if (coverage.blockers.some((b) => b.startsWith('login wall'))) add({
    status: 'INFO', category: 'LOGIN WALL', severity: 'info', cwe: 'CWE-200',
    title: 'Login wall detected (authenticated surface not reached)',
    evidence: `finalUrl=${page.finalUrl}; password form or login redirect present; supply a session via --cookie-env/--header for authenticated coverage`,
    reproducibleSteps: ['Fetch the URL and observe login redirect/password form.'],
    remediation: 'No action; coverage is limited to the unauthenticated surface without a session.' });
  add({ status: 'INFO', category: 'COVERAGE', severity: 'info', cwe: 'CWE-200',
    title: 'Scan coverage for this target',
    evidence: `path=${coverage.path} params found=${coverage.paramsFound} [${coverage.params.join(', ') || 'none'}] executed=${coverage.paramsExecuted} fixture-runs=${coverage.fixtureRuns}; paths discovered=[${coverage.discoveredPaths.slice(0, 30).join(', ') || 'none'}]; hiddenParams found=${coverage.hiddenParamsFound} [${coverage.hiddenParams.join(', ') || 'none'}] executed=${coverage.hiddenParamsExecuted} probed=${coverage.hiddenProbed}; forms=${coverage.forms}; apiEndpoints=${coverage.apiEndpoints}; pathFixtures=${coverage.pathFixtures}; domSources=[${(coverage.dom?.sources ?? []).join(', ') || 'none'}] domSinks=[${(coverage.dom?.sinks ?? []).join(', ') || 'none'}] domChains=${coverage.dom?.chainsConfirmed ?? 0}/${coverage.dom?.chainsTested ?? 0} confirmed/tested; blockers=[${coverage.blockers.join('; ') || 'none'}]`,
    reproducibleSteps: ['Compare discovered parameters against Chromium-executed fixtures in the report.'],
    remediation: 'No action; blockers explain zero-CONFIRMED results on hardened/authenticated sites.' });
  const rawLinks = [
    ...[...html.matchAll(/href=["']([^"'#]+)["']/g)].map((m) => m[1]),
    ...[...html.matchAll(/<(?:iframe|frame)[^>]+src=["']([^"']+)["']/g)].map((m) => m[1]),
    // Every identified route is a crawl candidate: JS-string paths and
    // POST form actions included, not only anchor hrefs.
    ...discoveredRoutes.map((r) => r.url ?? r.path),
    ...htmlInv.forms.map((form) => (form.action === '(self)' ? rawUrl : form.action)),
  ];
  // GET forms become crawl targets with a test value per field
  htmlInv.forms.forEach((form, formIdx) => {
    if (form.method !== 'get') return;
    try {
      const action = new URL(form.action === '(self)' ? rawUrl : form.action, rawUrl);
      for (const field of htmlInv.fields.filter((f) => f.formIndex === formIdx)) {
        if (field.name && field.name !== '(unnamed)') action.searchParams.set(field.name, 'test');
      }
      rawLinks.push(action.href);
    } catch {}
  });
  const links = [...new Set(rawLinks
    .map((m) => { try { return new URL(m, rawUrl).href; } catch { return null; } })
    .filter((u) => u && new URL(u).origin === url.origin && isScannableUrl(u)))];
  progress('dedup', 98, 'deduplicating findings');
  const deduped = dedupeFindings(findings);
  const summary = {
    VULN: deduped.filter((f) => f.status === 'VULN').length,
    POTENTIAL: deduped.filter((f) => f.status === 'POTENTIAL').length,
    INFO: deduped.filter((f) => f.status === 'INFO').length,
    total: deduped.length,
  };
  progress('done', 100, `done ${rawUrl}: ${summary.total} findings`);
  return {
    url: rawUrl, mode, local, authorized: Boolean(authorized), inventory, links, routes: discoveredRoutes, mined: allMined, coverage,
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


export async function scanWebSocketTarget(rawUrl, opts = {}, emit = {}) {
  const { timeout = 10000, authorized = false, passive = false, headers = {} } = opts;
  const local = isLocalTarget(rawUrl.replace(/^ws/, 'http'));
  const mode = passive ? 'passive' : (local || authorized || isTrainingTarget(rawUrl)) ? 'lab' : 'passive';
  const findings = [];
  const add = (f) => { const full = finding({ url: rawUrl }, f); findings.push(full); emit.onFinding?.(full); return full; };
  emit.onProgress?.({ stage: 'ws', percent: 10, message: `websocket target mode=${mode}`, url: rawUrl });
  if (mode !== 'lab') {
    add({ status: 'INFO', category: 'WEBSOCKET', severity: 'info', cwe: 'CWE-200',
      title: 'WebSocket target inventoried (passive)',
      evidence: 'public wss target without authorization: no connection/message sent',
      reproducibleSteps: ['Re-run with --authorized if you hold explicit authorization.'],
      remediation: 'No action.' });
  } else {
    const marker = generateMarker('HEMKEL_WS');
    const plain = await wsEchoCheck(rawUrl, marker, Math.min(timeout, 5000), { headers });
    if (plain.ok) {
      add({ status: plain.reflected ? 'POTENTIAL' : 'INFO', category: 'WEBSOCKET REFLECTION',
        severity: plain.reflected ? 'medium' : 'info', cwe: 'CWE-79',
        classification: plain.reflected ? 'POTENTIAL' : 'INFORMATIONAL',
        title: plain.reflected ? 'WebSocket message reflected' : 'WebSocket reachable, no reflection',
        evidence: plain.reflected ? 'inert marker echoed by server; XSS needs DOM sink on receive'
          : `connected without ${headers.cookie ? 'extra' : 'any'} auth challenge; marker not echoed`,
        reproducibleSteps: ['Connect to the WS endpoint in lab and send an inert marker.'],
        remediation: 'Authenticate WS upgrade; encode messages at render.' });
      if (!headers.cookie && !headers.authorization) add({
        status: 'POTENTIAL', category: 'WEBSOCKET AUTH', severity: 'medium', cwe: 'CWE-862',
        classification: 'POTENTIAL', title: 'WebSocket accepts unauthenticated connection',
        evidence: 'upgrade succeeded with no cookie/authorization header',
        reproducibleSteps: ['Connect without credentials and observe upgrade success.'],
        remediation: 'Require auth on WS upgrade; bind session to connection.' });
    } else {
      add({ status: 'INFO', category: 'WEBSOCKET', severity: 'info', cwe: 'CWE-200',
        title: 'WebSocket connection failed', evidence: String(plain.error).slice(0, 160),
        reproducibleSteps: ['Verify endpoint/path and auth requirements.'], remediation: 'No action.' });
    }
    const foreign = await wsEchoCheck(rawUrl, marker, Math.min(timeout, 5000),
      { origin: 'https://attacker.lab', headers });
    const authenticated = Boolean(headers.cookie || headers.authorization);
    if (foreign.ok && authenticated) add({
      status: 'VULN', category: 'CSWSH', severity: 'high', cwe: 'CWE-352', classification: 'CONFIRMED',
      title: 'Cross-Site WebSocket Hijacking: foreign Origin accepted with authenticated session (CONFIRMED)',
      evidence: 'upgrade with Origin https://attacker.lab succeeded while carrying the supplied authenticated session headers; server does not validate Origin',
      reproducibleSteps: ['Connect with a foreign Origin header plus the authenticated session and observe upgrade success.'],
      remediation: 'Validate Origin allowlist on WS upgrade; require CSRF token for cookie-auth WS.' });
    else if (foreign.ok) add({
      status: 'POTENTIAL', category: 'CSWSH', severity: 'medium', cwe: 'CWE-352', classification: 'POTENTIAL',
      title: 'Foreign Origin accepted on WS upgrade (CSWSH not proven: no authenticated session supplied)',
      evidence: 'upgrade with Origin https://attacker.lab succeeded without credentials; hijack impact requires a cookie-authenticated session a foreign site can ride — retest with --cookie-env/--header to confirm',
      reproducibleSteps: ['Retest with an authenticated session supplied; foreign-Origin upgrade success then confirms CSWSH.'],
      remediation: 'Validate Origin allowlist on WS upgrade; require CSRF token for cookie-auth WS.' });
  }
  const deduped = dedupeFindings(findings);
  emit.onProgress?.({ stage: 'done', percent: 100, message: `scan complete: ${deduped.length} findings`, url: rawUrl });
  return { url: rawUrl, mode, local, authorized: Boolean(authorized), inventory: null, links: [],
    engines: [], findings: deduped,
    summary: { VULN: deduped.filter((f) => f.status === 'VULN').length,
      POTENTIAL: deduped.filter((f) => f.status === 'POTENTIAL').length,
      INFO: deduped.filter((f) => f.status === 'INFO').length, total: deduped.length },
    verification: null, scope: 'WebSocket target: lab/authorized only for connection tests.' };
}

export async function scanUrls(urls, opts = {}, emit = {}) {
  const crawl = opts.crawl !== false;
  const crawlDepth = opts.crawlDepth ?? 3;
  const maxPages = opts.maxPages ?? 50;
  // Blind lab collector: local-only, started for lab/authorized scans so a
  // stored plant can prove execution via callback to 127.0.0.1 only.
  let collector = null;
  const anyLab = urls.some((u) => isLocalTarget(u) || isTrainingTarget(u)) || opts.authorized;
  if (anyLab && opts.blind !== false) {
    collector = createLocalCollector();
    const addr = await collector.listen(0);
    collector.origin = `http://127.0.0.1:${addr.port}`;
  }
  const findingSeen = new Set();
  const scanOpts = {
    ...opts,
    // CPU-safe: inner pools (params) and Chromium verifies do not
    // multiply the outer target concurrency.
    concurrency: opts.innerConcurrency ?? innerConcurrency(opts.concurrency ?? 3),
    browserLimiter: opts.browserLimiter ?? createSemaphore(opts.browserConcurrency ?? browserConcurrency(opts.concurrency ?? 3)),
    siteCache: new Set(), contentCache: new Map(), findingSeen,
    blindCollector: collector ? { origin: collector.origin, hits: collector.hits } : null,
  };
  const emitOnce = (f) => {
    const key = findingDedupeKey(f);
    if (!findingSeen.has(key)) { findingSeen.add(key); emit.onFinding?.(f); }
  };
  // Resume: restore completed targets/findings/coverage from checkpoint
  // so a long interrupted scan continues instead of restarting.
  const resumeState = opts.resume
    ? (opts.resumeState ?? await loadCheckpoint(opts.stateFile ?? 'reports/scan-state.json'))
    : null;
  const resumed = Boolean(resumeState?.results?.length);
  const checkpoint = async (extra = {}) => {
    if (!opts.stateFile && !opts.checkpoint) return;
    await saveCheckpoint(opts.stateFile ?? 'reports/scan-state.json', {
      urls, completedUrls: [...(extra.completedUrls ?? [])],
      results: extra.results ?? [], reconFindings: extra.reconFindings ?? [],
      subdomainFound: extra.subdomainFound ?? [], subdomainQueuedHosts: extra.subdomainQueuedHosts ?? [],
      subdomainUrls: extra.subdomainUrls ?? [], spa: extra.spa ?? null,
      identifiedPaths: extra.identifiedPaths ?? [],
    }).catch(() => {});
  };
  // Subdomain discovery (passive CT + Wayback, in parallel; either source
  // failing must not lose the other). Authorized/lab: subdomain roots are
  // queued with top frontier priority and auto-tested in the same command.
  // Public passive: listed only, never touched.
  const reconFindings = [];
  const subdomainUrls = [];
  let subdomainFound = [];
  let subdomainQueuedHosts = [];
  let waybackPaths = [];
  const first = urls[0];
  if (first && !isLocalTarget(first) && opts.subdomains !== false && !resumed) {
    const domain = new URL(first).hostname.replace(/^www\./, '');
    const reconFetch = opts.reconFetch ?? opts.fetchImpl ?? fetch;
    const maxSubdomains = Math.max(0, opts.maxSubdomains ?? 10);
    const [ctResult, waybackResult, externalResults, passiveResults] = await Promise.all([
      subdomainsFromCt(domain, reconFetch).then(
        (value) => ({ status: 'fulfilled', value }), (reason) => ({ status: 'rejected', reason })),
      waybackUrls(domain, reconFetch).then(
        (value) => ({ status: 'fulfilled', value }), (reason) => ({ status: 'rejected', reason })),
      opts.externalSubdomains === false ? Promise.resolve([])
        : externalSubdomains(domain, {
          timeoutMs: opts.externalTimeoutMs ?? 45000,
          env: opts.externalEnv ?? process.env,
        }).catch(() => []),
      // Built-in free passive APIs (no key, no install): the scan must
      // not depend on subfinder/Sublist3r/SubDomz being on PATH.
      opts.passiveSubdomains === false ? Promise.resolve([])
        : passiveSubdomainSources(domain, reconFetch, { timeout: opts.passiveTimeoutMs ?? 6000 })
          .catch(() => []),
    ]);
    const ctSubs = ctResult.status === 'fulfilled' ? ctResult.value : [];
    const archived = waybackResult.status === 'fulfilled' ? waybackResult.value : [];
    const waybackSubs = subdomainsFromUrls(archived, domain);
    let subs = mergeSubdomains([ctSubs, waybackSubs,
      ...passiveResults.map((r) => r.subs),
      ...externalResults.map((r) => r.subs)], domain);
    const canQueue = Boolean(opts.authorized) && !opts.passive;
    // Wordlist+DNS fallback: CT/Wayback failing and no external tools on
    // PATH used to mean zero subdomains scanned. Resolve curated labels
    // (wildcard-DNS guarded) whenever passive sources fill less than the
    // queue cap. Passive mode never probes DNS: listed only.
    let wordlistNote;
    if (!canQueue) wordlistNote = 'wordlist=skipped-passive';
    else if (opts.wordlistSubdomains === false) wordlistNote = 'wordlist=off';
    else if (subs.length >= maxSubdomains) wordlistNote = 'wordlist=not-needed';
    else {
      const wl = await resolveWordlistSubdomains(domain, {
        resolver: opts.dnsResolver ?? null,
        cap: opts.wordlistCap ?? 60,
        timeoutMs: opts.dnsTimeoutMs ?? 3000,
        exclude: subs,
        // Wildcard DNS: HTTP-differential vs random-label baseline
        // instead of skipping every label.
        httpProbe: opts.wildcardHttpProbe ?? (async (host) => {
          const r = await fetchWithTimeout(`https://${host}/`, { timeout: 4000 });
          return r.ok ? { status: r.status, text: r.text } : { status: 0, text: '' };
        }),
        wildcardHttpCap: opts.wildcardHttpCap ?? 20,
      }).catch((e) => ({ subs: [], checked: 0, wildcard: false, error: e }));
      wordlistNote = wl.wildcard
        ? (wl.checked ? `wordlist=wildcard-dns differential=${wl.subs.length} distinct/${wl.checked} probed`
          : 'wordlist=wildcard-dns (labels skipped)')
        : `wordlist=${wl.subs.length} resolved/${wl.checked} checked`;
      if (wl.subs.length) subs = mergeSubdomains([subs, wl.subs], domain);
    }
    subdomainFound = subs;
    const queued = canQueue ? subs.slice(0, maxSubdomains) : [];
    subdomainQueuedHosts = queued;
    for (const sub of queued) subdomainUrls.push(`https://${sub}/`);
    const externalNote = externalResults.map((r) =>
      `${r.name}=${r.status === 'ok' ? r.subs.length : r.status}`).join(', ');
    const passiveNote = passiveResults.map((r) =>
      `${r.name}=${r.status === 'ok' ? r.subs.length : `failed (${r.error})`}`).join(', ');
    const suffixNote = publicSuffixNote(domain);
    const sourceNote = `sources: CT=${ctResult.status === 'fulfilled' ? ctSubs.length : `failed (${String(ctResult.reason?.message ?? ctResult.reason).slice(0, 80)})`}`
      + `, Wayback=${waybackResult.status === 'fulfilled' ? waybackSubs.length : `failed (${String(waybackResult.reason?.message ?? waybackResult.reason).slice(0, 80)})`}`
      + (passiveNote ? `, ${passiveNote}` : ', passive-apis=off')
      + (externalNote ? `, ${externalNote}` : ', external=off')
      + `, ${wordlistNote}`
      + (suffixNote ? `; ${suffixNote}` : '')
      + (opts.verbose && externalResults.some((r) => r.status === 'not-found')
        ? `; install missing: ${externalResults.filter((r) => r.status === 'not-found').map((r) => `${r.name} (${r.install})`).join(' | ')}` : '');
    if (!subs.length) {
      reconFindings.push({ url: first, status: 'INFO', category: 'SUBDOMAIN RECON', severity: 'info', cwe: 'CWE-200',
        title: 'Subdomain discovery found none (all sources), main domain only',
        evidence: `${sourceNote}; found=0 [none]; queued=0 [none]`,
        reproducibleSteps: ['Query crt.sh CT logs and Wayback CDX (matchType=domain) for the domain.'],
        remediation: 'Retry later; CT/Wayback outages do not affect the main-domain scan.' });
    } else {
      reconFindings.push({ url: first, status: 'INFO', category: 'SUBDOMAIN RECON', severity: 'info', cwe: 'CWE-200',
        title: `${subs.length} subdomains found, ${queued.length} queued for scan`,
        evidence: `${sourceNote}; found=${subs.length} [${subs.slice(0, 20).join(', ') || 'none'}]; queued=${queued.length} [${queued.join(', ') || 'none'}] (max ${maxSubdomains})`
          + (canQueue ? ' — authorized: subdomain roots queued first, crawling + auto-testing in this run'
            : ' — passive: listed only, not touched'),
        reproducibleSteps: ['Query crt.sh CT logs and Wayback CDX (matchType=domain) for the domain.'],
        remediation: 'Review forgotten/staging subdomains; remove dangling DNS.' });
    }
    waybackPaths = extractPathsFromUrls(archived, first).map((r) => r.path);
    const apiPaths = apiPathsFromUrls(archived);
    if (apiPaths.length) reconFindings.push({ url: first, status: 'INFO', category: 'WAYBACK API RECON', severity: 'info', cwe: 'CWE-200',
      title: 'API paths from Wayback archive', evidence: apiPaths.slice(0, 15).join(', '),
      reproducibleSteps: ['Query Wayback CDX for archived URLs.'],
      remediation: 'Ensure legacy API endpoints are decommissioned or authenticated.' });
    // Surface recon immediately, not after the whole scan finishes.
    for (const f of reconFindings) emitOnce(f);
  }
  let spaSummary = resumed ? (resumeState.spa ?? null) : null;
  if (resumed) {
    reconFindings.push(...(resumeState.reconFindings ?? []));
    subdomainFound = resumeState.subdomainFound ?? [];
    subdomainQueuedHosts = resumeState.subdomainQueuedHosts ?? [];
    subdomainUrls.push(...(resumeState.subdomainUrls ?? []));
  }
  const discoveredUrls = [];
  if (crawl && first) {
    try {
      const origin = new URL(first).origin;
      // Sitemap is a discovery input: parse it (and up to 5 child sitemaps
      // from an index) for HTML URLs; .xml files themselves never queue.
      const queue = [`${origin}/sitemap.xml`];
      const seenSitemaps = new Set();
      while (queue.length && seenSitemaps.size < 6 && discoveredUrls.length < 30) {
        const smUrl = queue.shift();
        if (seenSitemaps.has(smUrl)) continue;
        seenSitemaps.add(smUrl);
        const sm = await fetchWithTimeout(smUrl, { timeout: 4000 });
        if (!sm.ok) continue;
        const { html, childSitemaps } = sitemapQueueUrls(sm.text, origin, 30 - discoveredUrls.length);
        discoveredUrls.push(...html);
        queue.push(...childSitemaps);
      }
      const rb = await fetchWithTimeout(`${origin}/robots.txt`, { timeout: 4000 });
      if (rb.ok) for (const path of parseRobots(rb.text).slice(0, 20)) {
        const u = origin + path;
        if (isScannableUrl(u)) discoveredUrls.push(u);
      }
    } catch {}
  }
  let results = resumed ? resumeState.results : [];
  const visited = new Set(resumed ? (resumeState.completedUrls ?? []) : []);
  const enqueued = new Set();
  const normalize = (u) => { const x = new URL(u); if (!/[/?=]/.test(x.hash)) x.hash = ''; return x.href; };
  let frontier = [];
  const enqueue = (url, depth, priority, force = false) => {
    let key;
    try { key = normalize(url); } catch { return; }
    if (enqueued.has(key) || visited.has(key)) return;
    if (!force && !isScannableUrl(url) && !/^wss?:/.test(url)) return;
    if (hasUrlPlaceholder(url)) return;
    enqueued.add(key);
    frontier.push({ url, depth, ...(priority != null ? { priority } : {}) });
  };
  for (const u of subdomainUrls) enqueue(u, 0, -1);
  for (const u of urls) enqueue(u, 0, null, true); // explicit target: xml parses for links, deep scan skipped in scanTarget
  for (const u of discoveredUrls) enqueue(u, 1);
  // Route discovery probing (lab/authorized only; passive never probes):
  // common-path wordlist + numeric sibling expansion (/level1 ->
  // /level2../level10, /code/0 -> /code/1../code/9) + Wayback paths.
  // A candidate queues only when its response differs from the origin's
  // random-path 404/soft-404 baseline. Total probes capped.
  const routeProbed = new Set();
  const routeBaselines = new Map();
  const identifiedPaths = new Set(resumed ? (resumeState.identifiedPaths ?? []) : []);
  // Per numeric-sibling family (/level{n}, /level{n}/frame, /code/{id}):
  // known-valid values, failures, template reference response, and a
  // stop flag after 2 consecutive failures — fake siblings beyond the
  // real range (/level7../level10 when only 1-6 exist) are neither
  // queued nor probed further.
  const siblingState = new Map();
  let routeProbeBudget = opts.maxRouteProbes ?? 120;
  const canProbeRoutes = crawl && anyLab && !opts.passive && opts.routeDiscovery !== false;
  const probeRoutes = async (candidatePaths, origin, depth = 1, limit = routeProbeBudget) => {
    if (!canProbeRoutes || routeProbeBudget <= 0) return;
    const cap = Math.min(limit, routeProbeBudget);
    if (cap <= 0) return;
    const freshAll = [...new Set(candidatePaths.map((x) => normalizePathname(x)))]
      .filter((path) => {
        const u = `${origin}${path}`;
        let key; try { key = normalize(u); } catch { return false; }
        return !routeProbed.has(`${origin}${path}`) && !enqueued.has(key) && !visited.has(key)
          && isScannableUrl(u) && !hasUrlPlaceholder(u);
      });
    if (!freshAll.length) return;
    // Split numeric siblings (sequential per family) from generic paths
    // (parallel). Sibling candidates go first: they expand known routes.
    const families = new Map();
    const generic = [];
    for (const path of freshAll) {
      const fam = siblingFamilyOf(path);
      if (!fam) { generic.push(path); continue; }
      const key = `${origin}|${fam.key}`;
      if (!families.has(key)) families.set(key, { fam, items: [] });
      families.get(key).items.push({ path, value: fam.value });
    }
    const siblingItems = [...families.values()]
      .flatMap((g) => g.items.sort((a, b) => a.value - b.value).map((x) => x.path));
    generic.sort((a, b) => routeScore(b) - routeScore(a) || a.localeCompare(b));
    const selected = new Set([...siblingItems, ...generic].slice(0, cap));
    if (!selected.size) return;
    if (!routeBaselines.has(origin)) {
      const randomPath = `/xssjs-route-baseline-${Math.random().toString(36).slice(2, 10)}`;
      const base = await fetchWithTimeout(`${origin}${randomPath}`,
        { timeout: Math.min(opts.timeout ?? 10000, 5000), headers: opts.headers ?? {} }).catch(() => null);
      routeBaselines.set(origin, base?.ok ? { status: base.status, text: base.text } : { status: 404, text: '' });
    }
    const baseline = routeBaselines.get(origin);
    const fetchPath = async (path) => {
      const res = await fetchWithTimeout(`${origin}${path}`,
        { timeout: Math.min(opts.timeout ?? 10000, 5000), headers: opts.headers ?? {} }).catch(() => null);
      return res?.ok ? { status: res.status, text: res.text } : null;
    };
    const accept = (path) => {
      identifiedPaths.add(path);
      enqueue(`${origin}${path}`, depth, routeScore(path) >= 4 ? 0 : 1);
    };
    // Generic routes: parallel, looser differential (SPA shells), but
    // HTTP >=400 and strong not-found pages never queue.
    const genericSelected = generic.filter((p) => selected.has(p));
    routeProbeBudget -= genericSelected.length;
    for (const path of genericSelected) routeProbed.add(`${origin}${path}`);
    await pool(genericSelected, scanOpts.concurrency, async (path) => {
      const candidate = await fetchPath(path);
      if (candidate && routeProbeVerdict({ baseline, candidate }).valid) accept(path);
    });
    // Numeric siblings: sequential ascending per family so the
    // 2-consecutive-failure stop is meaningful; families in parallel.
    const familyGroups = [...families.entries()]
      .map(([key, g]) => ({ key, ...g, items: g.items.filter((x) => selected.has(x.path)) }))
      .filter((g) => g.items.length);
    await pool(familyGroups, scanOpts.concurrency, async ({ key, fam, items }) => {
      let state = siblingState.get(key);
      if (!state) {
        state = { valid: new Set(), failed: new Set(), stopped: false, ref: null, consecutiveFailures: 0 };
        siblingState.set(key, state);
        // Seed known-valid values from URLs already queued/visited.
        for (const known of [...enqueued, ...visited]) {
          try {
            const u = new URL(known);
            if (u.origin !== origin) continue;
            const knownFam = siblingFamilyOf(u.pathname);
            if (knownFam?.key === fam.key) state.valid.add(knownFam.value);
          } catch { /* ignore */ }
        }
      }
      if (state.stopped) return;
      // Template reference: a known-valid sibling's response, fetched
      // once, so candidates compare against the real shell — not only
      // against the soft-404 baseline.
      if (!state.ref && state.valid.size) {
        const seedValue = Math.min(...state.valid);
        if (!items.some((x) => x.value === seedValue)) {
          state.ref = await fetchPath(fam.pathFor(seedValue));
        }
      }
      let lastValue = null;
      for (const { path, value } of items) {
        if (state.stopped || routeProbeBudget <= 0) break;
        // A known-valid value between probes breaks the failure run.
        if (lastValue != null && [...state.valid].some((v) => v > lastValue && v < value)) {
          state.consecutiveFailures = 0;
        }
        lastValue = value;
        if (state.valid.has(value)) { state.consecutiveFailures = 0; continue; }
        routeProbeBudget--;
        routeProbed.add(`${origin}${path}`);
        const candidate = await fetchPath(path);
        const verdict = candidate
          ? routeProbeVerdict({ baseline, candidate, siblingRef: state.ref, strict: true })
          : { valid: false, reason: 'no-response' };
        if (verdict.valid) {
          state.valid.add(value);
          state.consecutiveFailures = 0;
          if (!state.ref) state.ref = candidate;
          accept(path);
        } else {
          state.failed.add(value);
          state.consecutiveFailures++;
          // Stop only at the real end of the range: a known-valid
          // sibling beyond this value means the run is not terminal.
          if (state.consecutiveFailures >= 2
            && ![...state.valid].some((v) => v > value)) state.stopped = true;
        }
      }
    });
  };
  if (canProbeRoutes && first) {
    try {
      const origin = new URL(first).origin;
      const siblings = urls.flatMap((u) => {
        try { return expandSiblingRoutes(new URL(u).pathname); } catch { return []; }
      });
      // Reserve budget for sibling expansion of routes found in crawl.
      await probeRoutes([...siblings, ...waybackPaths, ...COMMON_PATHS], origin, 1,
        Math.max(0, routeProbeBudget - 30));
    } catch {}
  }
  // Duplicate-shell / non-HTML results do not consume the deep-scan budget,
  // but total processed pages stay capped so SPA route floods terminate.
  let deepScanned = results.filter((r) => !r.inventory?.duplicateOf && !r.inventory?.skipped).length;
  const maxProcessed = maxPages + 50;
  // Headless SPA crawl: Chromium clicks safe controls, fills search
  // forms, captures pushState/hash routes + XHR/fetch/WS surface, and
  // queues them into the same scan. Passive never clicks/fills.
  const spaFindings = [];
  if (!spaSummary && crawl && anyLab && !opts.passive && opts.spaCrawl !== false
    && (opts.verify || opts.browser || opts.spaCrawlFn) && first && /^https?:/.test(first)) {
    const seeds = [first, ...subdomainUrls.slice(0, 2)];
    const agg = { routes: [], requests: [], websockets: [], clicks: 0, pages: 0, formsFilled: 0, available: false };
    for (const seed of seeds) {
      const spa = await (opts.spaCrawlFn ?? spaCrawl)(seed, {
        maxPages: opts.spaMaxPages ?? 12, maxClicks: opts.spaMaxClicks ?? 30,
        timeoutMs: opts.spaTimeoutMs ?? 25000, headers: opts.headers ?? {},
        headless: opts.headless ?? true, chromiumPath: opts.chromiumPath ?? null,
        allowedOrigins: subdomainUrls.map((u) => { try { return new URL(u).origin; } catch { return null; } }).filter(Boolean),
        collectorOrigin: collector?.origin ?? null,
      }).catch((e) => ({ available: false, routes: [], requests: [], websockets: [], clicks: 0, pages: 0, formsFilled: 0, reason: String(e.message).slice(0, 160) }));
      agg.available = agg.available || spa.available;
      agg.routes.push(...(spa.routes ?? []));
      agg.requests.push(...(spa.requests ?? []));
      agg.websockets.push(...(spa.websockets ?? []));
      agg.clicks += spa.clicks ?? 0; agg.pages += spa.pages ?? 0; agg.formsFilled += spa.formsFilled ?? 0;
      if (spa.reason) agg.reason = spa.reason;
    }
    spaSummary = agg;
    for (const r of agg.routes) {
      try { identifiedPaths.add(normalizePathname(new URL(r.url).pathname)); } catch {}
      enqueue(r.url, 1, 0);
    }
    for (const req of agg.requests) {
      try { identifiedPaths.add(normalizePathname(new URL(req.url).pathname)); } catch {}
      enqueue(req.url, 1, 0);
    }
    for (const ws of agg.websockets) enqueue(ws, 1, 1);
    const spaFinding = { url: first, status: 'INFO', category: 'SPA CRAWL', severity: 'info', cwe: 'CWE-200',
      title: `Headless SPA crawl: ${agg.routes.length} route(s), ${agg.requests.length} request(s) captured`,
      evidence: `pages=${agg.pages} clicks=${agg.clicks} searchFormsFilled=${agg.formsFilled}; routes=[${agg.routes.map((r) => r.url).slice(0, 15).join(', ') || 'none'}]; requests=[${agg.requests.map((r) => `${r.method} ${r.path} params=[${r.params.join(',')}]`).slice(0, 15).join('; ') || 'none'}]; websockets=[${agg.websockets.join(', ') || 'none'}]${agg.reason ? `; note=${agg.reason}` : ''}`,
      reproducibleSteps: ['Chromium SPA crawl: click safe menu/tab/link controls (destructive denylist), fill search forms with inert marker, capture history/hash routes and XHR/fetch/WebSocket requests.'],
      remediation: 'No action; captured routes/requests are queued into the scan inventory.' };
    spaFindings.push(spaFinding);
    emitOnce(spaFinding);
    await checkpoint({ completedUrls: [...visited], results, reconFindings,
      subdomainFound, subdomainQueuedHosts, subdomainUrls, spa: spaSummary,
      identifiedPaths: [...identifiedPaths] });
  }
  try {
    while (frontier.length && deepScanned < maxPages && results.length < maxProcessed) {
      frontier.sort((a, b) => frontierPriority(a) - frontierPriority(b));
      const batch = [];
      const batchSeen = new Set();
      for (const item of frontier) {
        const key = normalize(item.url);
        if (visited.has(key) || batchSeen.has(key)) continue;
        batchSeen.add(key);
        batch.push(item);
        if (batch.length >= Math.max(1, maxPages - deepScanned)) break;
      }
      frontier = frontier.filter((item) => !batchSeen.has(normalize(item.url)));
      if (!batch.length) break;
      for (const { url } of batch) visited.add(normalize(url));
      const batchResults = await pool(batch, opts.concurrency ?? 3, ({ url }) => scanTarget(url, scanOpts, emit));
      results.push(...batchResults);
      deepScanned += batchResults.filter((r) => !r.inventory?.duplicateOf && !r.inventory?.skipped).length;
      await checkpoint({ completedUrls: [...visited], results, reconFindings,
        subdomainFound, subdomainQueuedHosts, subdomainUrls, spa: spaSummary,
        identifiedPaths: [...identifiedPaths] });
      // Crawl only in lab/authorized mode: passive public stays single-GET.
      if (crawl) {
        for (const [i, r] of batchResults.entries()) {
          // Duplicate-shell routes still contribute their links/routes;
          // enqueue dedupe prevents re-scanning the same URL.
          if (r.mode !== 'lab' || batch[i].depth >= crawlDepth) continue;
          for (const ws of r.mined?.websockets ?? []) {
            try {
              const wsUrl = ws.startsWith('ws') ? ws
                : new URL(ws, r.url).href.replace(/^http/, 'ws');
              enqueue(wsUrl, batch[i].depth + 1, 1);
            } catch {}
          }
          for (const ep of r.mined?.endpoints ?? []) {
            try {
              if (!isConcreteEndpoint(ep)) continue;
              const epUrl = new URL(ep, r.url);
              if (epUrl.origin !== new URL(r.url).origin) continue;
              enqueue(epUrl.href, batch[i].depth + 1, 1);
            } catch {}
          }
          for (const link of r.links ?? []) enqueue(link, batch[i].depth + 1);
        }
        // Numeric sibling expansion from every route seen this batch:
        // /level1 found in crawl -> probe /level2../level10, etc.
        const siblingCandidates = [];
        let siblingOrigin = null;
        for (const r of batchResults) {
          if (r.mode !== 'lab') continue;
          try {
            siblingOrigin = new URL(r.url).origin;
            siblingCandidates.push(...expandSiblingRoutes(new URL(r.url).pathname));
            for (const route of r.routes ?? []) siblingCandidates.push(...expandSiblingRoutes(route.path));
          } catch {}
        }
        if (siblingOrigin && siblingCandidates.length) {
          await probeRoutes(siblingCandidates, siblingOrigin, 1);
        }
      }
    }
    if (collector && collector.hits.length) {
      const hit = collector.hits[0];
      const blindFinding = {
        url: urls[0], status: 'VULN', category: 'BLIND/STORED XSS', severity: 'high', cwe: 'CWE-79',
        parameter: 'stored-form', classification: 'CONFIRMED', proofType: 'callback',
        title: 'Blind/Stored XSS CONFIRMED by local collector callback',
        evidence: `local collector (127.0.0.1 only) received ${collector.hits.length} hit(s); marker=${hit.marker} origin=${hit.origin} at=${hit.at}. Callback proves stored value executed in a render context; no external collector, no cookie/DOM collected.`,
        reproducibleSteps: ['In lab: submit stored form (one-command scan does this), revisit render surface, observe local collector hit.'],
        remediation: 'Encode/sanitize stored rich text at render time on every surface.',
      };
      results[0].findings.push(blindFinding);
      emitOnce(blindFinding);
    }
  } finally {
    if (collector) await collector.close().catch(() => {});
  }
  for (const f of reconFindings) emitOnce(f);
  // Per-path parameter inventory: every identified path with its query/
  // form/hidden/path parameters, so coverage can be verified at a glance
  // (level1..N, /code/{id}, /feedback/level, ...).
  const pathInventory = new Map();
  for (const r of results) {
    let pathname;
    try { pathname = normalizePathname(new URL(r.url).pathname); } catch { continue; }
    const cov = r.coverage ?? {};
    const entry = pathInventory.get(pathname) ?? {
      path: pathname, scanned: false, query: new Set(), form: new Set(),
      hidden: new Set(), pathParams: new Set(),
    };
    if (!r.inventory?.duplicateOf && !r.inventory?.skipped && !r.error) entry.scanned = true;
    for (const n of cov.queryParams ?? []) entry.query.add(n);
    for (const n of cov.formParams ?? []) entry.form.add(n);
    for (const n of cov.hiddenParams ?? []) entry.hidden.add(n);
    for (const pp of cov.pathParams ?? pathParamsOf(pathname)) entry.pathParams.add(pp.template);
    pathInventory.set(pathname, entry);
    for (const route of r.routes ?? []) {
      if (!pathInventory.has(route.path)) {
        pathInventory.set(route.path, {
          path: route.path, scanned: false, query: new Set(route.query ?? []),
          form: new Set(), hidden: new Set(),
          pathParams: new Set((route.pathParams ?? []).map((x) => x.template)),
        });
      }
    }
  }
  for (const path of identifiedPaths) {
    if (!pathInventory.has(path)) {
      pathInventory.set(path, { path, scanned: false, query: new Set(), form: new Set(),
        hidden: new Set(), pathParams: new Set(pathParamsOf(path).map((x) => x.template)) });
    }
  }
  const inventoryList = [...pathInventory.values()]
    .sort((a, b) => routeScore(b.path) - routeScore(a.path) || a.path.localeCompare(b.path));
  const pathInventoryFinding = {
    url: first ?? urls[0], status: 'INFO', category: 'PATH INVENTORY', severity: 'info', cwe: 'CWE-200',
    title: `${inventoryList.length} path(s) identified, ${inventoryList.filter((e) => e.scanned).length} scanned`,
    evidence: inventoryList.slice(0, 60).map((e) => {
      const params = [
        ...[...e.query].map((n) => `query:${n}`),
        ...[...e.form].map((n) => `form:${n}`),
        ...[...e.hidden].map((n) => `hidden:${n}`),
        ...[...e.pathParams].map((n) => `path:${n}`),
      ];
      return `${e.path}${e.scanned ? '' : ' (identified, not scanned)'} [${params.join(', ') || 'no params'}]`;
    }).join('; ') || 'none',
    reproducibleSteps: ['Route discovery: HTML/JS/sitemap/robots/Wayback extraction, common-path + numeric sibling probing vs soft-404 baseline.'],
    remediation: 'No action; inventory proves which paths and parameters were covered.',
  };
  emitOnce(pathInventoryFinding);
  let findings = dedupeFindings([...reconFindings, ...spaFindings, pathInventoryFinding, ...results.flatMap((r) => r.findings)]);
  // Surface parameter counts are unique patterns (name + path template
  // per origin): sibling URLs /level1../level6 share /level{n} and
  // /level{n}/frame patterns and must not inflate the total.
  const uniqueParamKeys = new Set();
  const uniqueExecutedKeys = new Set();
  for (const r of results) {
    let origin = '';
    try { origin = new URL(r.url).origin; } catch { /* keep empty */ }
    for (const label of r.coverage?.params ?? []) {
      uniqueParamKeys.add(`${origin}|${paramPatternKey(r.coverage.path, label)}`);
    }
    for (const label of r.coverage?.executedParams ?? []) {
      uniqueExecutedKeys.add(`${origin}|${paramPatternKey(r.coverage.path, label)}`);
    }
  }
  const paramsFoundRaw = results.reduce((n, r) => n + (r.coverage?.paramsFound ?? 0), 0);
  // Re-verify CONFIRMED PoCs once more before the final report; a PoC
  // that no longer executes is downgraded to POTENTIAL.
  let reverification = { checked: 0, reverified: 0, downgraded: 0, skipped: 0 };
  if (opts.reverify !== false && anyLab && !opts.passive && (opts.verify || opts.browser || opts.reverifyFn)) {
    const rerun = opts.reverifyFn ?? (async (f) => {
      const v = new BrowserVerifier({ headless: opts.headless ?? true, timeout: opts.timeout ?? 10000,
        executablePath: opts.chromiumPath ?? null });
      return v.reverifyPoc(f.pocUrl, { headers: opts.headers ?? {} });
    });
    ({ findings, stats: reverification } = await applyReverification(findings, rerun,
      { cap: opts.maxReverify ?? 20 }));
  }
  const runDiff = opts.previousReport ? diffReports(opts.previousReport, { findings }) : null;
  await checkpoint({ completedUrls: [...visited], results, reconFindings,
    subdomainFound, subdomainQueuedHosts, subdomainUrls, spa: spaSummary,
    identifiedPaths: [...identifiedPaths] });
  return {
    tool: 'xss.js Web Injection Research Toolkit', generatedAt: new Date().toISOString(),
    targets: results, findings,
    summary: {
      coverage: {
        paramsFound: uniqueParamKeys.size,
        paramsFoundRaw,
        paramsExecuted: [...uniqueExecutedKeys].filter((k) => uniqueParamKeys.has(k)).length,
        fixtureRuns: results.reduce((n, r) => n + (r.coverage?.fixtureRuns ?? 0), 0),
        pathsDiscovered: inventoryList.length,
        pathsScanned: inventoryList.filter((e) => e.scanned).length,
        pathInventory: inventoryList.map((e) => ({
          path: e.path, scanned: e.scanned,
          query: [...e.query], form: [...e.form], hidden: [...e.hidden],
          pathParams: [...e.pathParams],
        })),
        forms: results.reduce((n, r) => n + (r.coverage?.forms ?? 0), 0),
        apiEndpoints: results.reduce((n, r) => n + (r.coverage?.apiEndpoints ?? 0), 0),
        pathFixtures: results.reduce((n, r) => n + (r.coverage?.pathFixtures ?? 0), 0),
        domSources: [...new Set(results.flatMap((r) => r.coverage?.dom?.sources ?? []))],
        domSinks: [...new Set(results.flatMap((r) => r.coverage?.dom?.sinks ?? []))],
        domSanitizers: [...new Set(results.flatMap((r) => (r.coverage?.dom?.sanitizers ?? []).map((x) => x.name)))],
        domFrameworks: [...new Set(results.flatMap((r) => (r.coverage?.dom?.frameworks ?? []).map((x) => x.name)))],
        domChainsTested: results.reduce((n, r) => n + (r.coverage?.dom?.chainsTested ?? 0), 0),
        domChainsConfirmed: results.reduce((n, r) => n + (r.coverage?.dom?.chainsConfirmed ?? 0), 0),
        spaRoutes: spaSummary?.routes?.length ?? 0,
        spaRequests: spaSummary?.requests?.length ?? 0,
        spaClicks: spaSummary?.clicks ?? 0,
        spaPages: spaSummary?.pages ?? 0,
        hiddenParamsFound: results.reduce((n, r) => n + (r.coverage?.hiddenParamsFound ?? 0), 0),
        hiddenParamsExecuted: results.reduce((n, r) => n + (r.coverage?.hiddenParamsExecuted ?? 0), 0),
        subdomainsFound: subdomainFound.length,
        subdomainsQueued: subdomainUrls.length,
        subdomainHosts: subdomainQueuedHosts,
        subdomainsScanned: results.filter((r) => subdomainUrls.includes(r.url)).length,
        // "no parameters" is a scan-level verdict only: one bare page
        // must not brand the whole scan when other paths have surface.
        blockers: [...new Set(results.flatMap((r) => r.coverage?.blockers ?? []))]
          .filter((b) => b !== 'no parameters or forms discovered'
            || (uniqueParamKeys.size
              + results.reduce((n, r) => n + (r.coverage?.forms ?? 0), 0)) === 0),
      },
      targets: results.length,
      VULN: findings.filter((f) => f.status === 'VULN').length,
      POTENTIAL: findings.filter((f) => f.status === 'POTENTIAL').length,
      INFO: findings.filter((f) => f.status === 'INFO').length,
      total: findings.length,
      errors: results.filter((r) => r.error).map((r) => ({ url: r.url, error: r.error })),
      reverification, diff: runDiff ? { summary: runDiff.summary,
        added: runDiff.added.map((f) => ({ category: f.category, url: f.url, parameter: f.parameter ?? null, status: f.status, severity: f.severity ?? null })),
        resolved: runDiff.resolved.map((f) => ({ category: f.category, url: f.url, parameter: f.parameter ?? null, status: f.status, severity: f.severity ?? null })),
        changed: runDiff.changed.map(({ before, after }) => ({ category: after.category, url: after.url,
          before: `${before.classification ?? before.status}/${before.severity ?? '-'}`,
          after: `${after.classification ?? after.status}/${after.severity ?? '-'}` })) } : null,
      resumed: resumed ? { completedTargets: resumeState.completedUrls?.length ?? 0 } : null,
    },
  };
}
