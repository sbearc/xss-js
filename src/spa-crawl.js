/**
 * spa-crawl.js — headless SPA crawl: real Chromium runs the JS, clicks
 * safe menu/tab/link controls, fills search forms with an inert marker,
 * and captures routes (pushState/hashchange) plus XHR/fetch/WebSocket
 * request surface that static crawling never sees. Destructive controls
 * (logout/delete/checkout/...) are never clicked. Lab/authorized only;
 * passive mode never clicks or fills.
 */
import { createHash } from 'node:crypto';
import { BrowserVerifier } from './browser-verify.js';
import { generateMarker } from './marker.js';

const DESTRUCTIVE = /logout|log\s*out|sign\s*out|delete|remove|destroy|checkout|pay\b|payment|purchase|buy\b|order|submit|save|confirm|approve|transfer|withdraw|deposit|unsubscribe|cancel\s*(account|subscription|order)|close\s*account|reset|password/i;
const DESTRUCTIVE_URL = /\/(logout|signout|delete|remove|destroy|checkout|pay|purchase|order|transfer|withdraw|unsubscribe)(\/|$|\?)/i;

export function isDestructiveControl(text = '', href = '') {
  return DESTRUCTIVE.test(String(text)) || DESTRUCTIVE_URL.test(String(href));
}

/** Query + JSON/form body parameter names from one captured request. */
export function requestSurface(req) {
  const params = new Set();
  let url;
  try { url = new URL(req.url); } catch { return null; }
  for (const k of url.searchParams.keys()) params.add(k);
  const body = req.postData ?? '';
  if (body) {
    try {
      const json = JSON.parse(body);
      const walk = (v, depth = 0) => {
        if (!v || typeof v !== 'object' || depth > 3) return;
        for (const [k, val] of Object.entries(v)) { params.add(k); walk(val, depth + 1); }
      };
      walk(json);
    } catch {
      try { for (const k of new URLSearchParams(body).keys()) params.add(k); } catch {}
    }
  }
  return {
    method: req.method ?? 'GET', url: req.url, origin: url.origin,
    path: url.pathname, params: [...params],
  };
}

const domHash = (html) => createHash('sha256')
  .update(String(html).replace(/\s+/g, ' ').slice(0, 20000)).digest('hex').slice(0, 16);

export async function spaCrawl(rawUrl, opts = {}) {
  const {
    maxPages = 12, maxClicks = 30, timeoutMs = 25000, headers = {},
    headless = true, chromiumPath = null, allowedOrigins = [],
    collectorOrigin = null,
  } = opts;
  const empty = { available: false, routes: [], requests: [], websockets: [],
    clicks: 0, pages: 0, formsFilled: 0, reason: null };
  const verifier = new BrowserVerifier({ headless, timeout: 10000, executablePath: chromiumPath });
  const launched = await verifier.launch();
  if (!launched.available) return { ...empty, reason: launched.reason };
  const origin = new URL(rawUrl).origin;
  const origins = new Set([origin, ...allowedOrigins]);
  const routes = new Map(); // url -> {url, via}
  const requests = new Map();
  const websockets = new Set();
  const visitedStates = new Set();
  const clickedSigs = new Set();
  let clicks = 0, pages = 0, formsFilled = 0;
  const deadline = Date.now() + timeoutMs;
  const marker = generateMarker('HEMKEL_SPA');
  let context = null;
  try {
    ({ context } = await verifier.openBridgedContext(rawUrl, { headers, collectorOrigin, allowedOrigins }));
    const { page } = await verifier.openPage(context);
    page.on('request', (req) => {
      const surface = requestSurface({ method: req.method(), url: req.url(), postData: req.postData() });
      if (!surface || !origins.has(surface.origin)) return;
      if (/\.(js|css|png|jpe?g|svg|ico|woff2?|map)(\?|$)/i.test(surface.path)) return;
      const key = `${surface.method} ${surface.url} [${surface.params.join(',')}]`;
      if (!requests.has(key)) requests.set(key, surface);
    });
    page.on('websocket', (ws) => websockets.add(ws.url()));
    const captureRoute = (via) => {
      const url = page.url();
      try { if (!origins.has(new URL(url).origin)) return; } catch { return; }
      if (!routes.has(url)) routes.set(url, { url, via });
    };
    const queue = [rawUrl];
    while (queue.length && pages < maxPages && Date.now() < deadline) {
      const stateUrl = queue.shift();
      await page.goto(stateUrl, { waitUntil: 'load' }).catch(() => {});
      await page.waitForTimeout(350);
      captureRoute('visit');
      const hash = domHash(await page.content().catch(() => ''));
      const stateKey = `${page.url()}|${hash}`;
      if (visitedStates.has(stateKey)) continue;
      visitedStates.add(stateKey);
      pages++;
      // Fill search forms with inert marker (never password/destructive).
      const filled = await page.evaluate((m) => {
        let n = 0;
        for (const input of document.querySelectorAll('input')) {
          const hint = `${input.type} ${input.name} ${input.id} ${input.placeholder ?? ''}`.toLowerCase();
          if (input.type === 'password' || input.type === 'hidden') continue;
          if (/search|query|\bq\b|keyword/.test(hint)) {
            input.focus(); input.value = m;
            input.dispatchEvent(new Event('input', { bubbles: true }));
            input.dispatchEvent(new Event('change', { bubbles: true }));
            n++;
          }
        }
        return n;
      }, marker).catch(() => 0);
      if (filled) {
        formsFilled += filled;
        await page.keyboard.press('Enter').catch(() => {});
        await page.waitForTimeout(450);
        captureRoute('search-form');
        const after = page.url();
        if (after !== stateUrl && !visitedStates.has(after)) queue.push(after);
        await page.goto(stateUrl, { waitUntil: 'load' }).catch(() => {});
        await page.waitForTimeout(250);
      }
      // Click safe controls one by one; re-collect after each because
      // SPA re-renders detach handles.
      for (let round = 0; round < maxClicks && clicks < maxClicks && Date.now() < deadline; round++) {
        const controls = await page.evaluate(() => {
          const els = [...document.querySelectorAll('a[href],button,[role="tab"],[role="menuitem"],[role="button"]')];
          return els.slice(0, 80).map((el, i) => ({
            i, text: (el.innerText || el.textContent || '').trim().slice(0, 60),
            href: el.getAttribute('href') ?? '',
          }));
        }).catch(() => []);
        const next = controls.find((c) => {
          const sig = `${c.text}|${c.href}`;
          return !clickedSigs.has(sig) && !isDestructiveControl(c.text, c.href)
            && !/^(javascript:|mailto:|tel:)/i.test(c.href);
        });
        if (!next) break;
        clickedSigs.add(`${next.text}|${next.href}`);
        const before = page.url();
        const clicked = await page.evaluate((idx) => {
          const els = [...document.querySelectorAll('a[href],button,[role="tab"],[role="menuitem"],[role="button"]')];
          const el = els[idx];
          if (!el) return false;
          try { el.click(); return true; } catch { return false; }
        }, next.i).catch(() => false);
        if (!clicked) continue;
        clicks++;
        await page.waitForTimeout(450);
        captureRoute(`click:${next.text || next.href}`);
        const afterUrl = page.url();
        let afterOrigin = null;
        try { afterOrigin = new URL(afterUrl).origin; } catch {}
        if (afterOrigin && !origins.has(afterOrigin)) {
          await page.goto(stateUrl, { waitUntil: 'load' }).catch(() => {});
          await page.waitForTimeout(250);
          continue;
        }
        const afterHash = domHash(await page.content().catch(() => ''));
        if (!visitedStates.has(`${afterUrl}|${afterHash}`) && afterUrl !== before) queue.push(afterUrl);
        // Same-URL SPA state change: keep clicking from the new state;
        // visitedStates dedupe on next visit prevents loops.
      }
    }
    return {
      available: true, routes: [...routes.values()], requests: [...requests.values()],
      websockets: [...websockets], clicks, pages, formsFilled, reason: null,
    };
  } catch (err) {
    return { ...empty, available: routes.size > 0, routes: [...routes.values()],
      requests: [...requests.values()], websockets: [...websockets],
      clicks, pages, formsFilled, reason: String(err.message).slice(0, 200) };
  } finally {
    if (context) await context.close().catch(() => {});
    await verifier.close();
  }
}
