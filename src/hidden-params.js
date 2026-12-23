/**
 * hidden-params.js — arjun-style hidden parameter discovery (inert).
 *
 * Undocumented query parameters never appear in HTML/JS, so inventory-driven
 * plans never test them. Probe a wordlist of common parameter names in
 * batches, each with its own unique inert marker value:
 *   - marker reflected in the batch response  -> that parameter exists
 *   - batch response differs significantly from baseline but no marker
 *     reflected -> bisect the batch down to single parameters and confirm
 *     with a second, different marker (response-change differential)
 * Found parameters are handed to the normal Chromium fixture plan; this
 * module only proves existence, never XSS by itself.
 *
 * Lab/authorized mode only (caller enforces). Request budget is capped.
 */
export const HIDDEN_PARAM_WORDS = [
  'q', 'search', 'query', 'keyword', 'term', 'id', 'page', 'redirect', 'url',
  'next', 'callback', 'return', 'return_url', 'returnUrl', 'continue', 'dest',
  'destination', 'target', 'goto', 'ref', 'referrer', 'source', 'campaign',
  'lang', 'locale', 'debug', 'debug_mode', 'debug_reflect', 'test', 'test_mode',
  'admin', 'preview', 'format', 'type', 'view', 'sort', 'order', 'filter',
  'name', 'title', 'input', 'text', 'comment', 'message', 'email', 'token',
  'key', 'api_key', 'auth', 'session', 'user', 'username', 'account', 'mode',
  'action', 'method', 'file', 'path', 'template', 'theme', 'layout', 'tab',
  'section', 'category', 'tag', 'author', 'date', 'year', 'month', 'limit',
  'offset', 'per_page', 'size', 'width', 'height', 'color', 'bg', 'style',
  'version', 'v', 'env', 'stage', 'beta', 'feature', 'flag', 'config',
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
  'gclid', 'fbclid', 'mc_cid', 'output', 'json', 'xml', 'raw', 'full',
  'detail', 'expand', 'include', 'fields', 'select', 'where', 'group',
  'state', 'code', 'error', 'status', 'msg', 'notice', 'alert', 'info',
];

const markerFor = (word, salt) => `hemkelhp${salt}${word.replace(/[^a-z0-9]/gi, '')}z`;
const normalizeBody = (text, markers = []) => {
  let t = String(text ?? '');
  for (const m of markers) t = t.split(m).join('MARKER');
  return t.replace(/\b[0-9a-f]{16,}\b/gi, '#hex').replace(/\d{6,}/g, '#')
    .replace(/\s+/g, ' ').trim();
};
export function responseDiffers(baseline, candidate, markers = []) {
  if (!candidate?.ok) return false;
  if (candidate.status !== baseline.status) return true;
  const a = normalizeBody(baseline.text, markers);
  const b = normalizeBody(candidate.text, markers);
  if (a === b) return false;
  const lenDiff = Math.abs(a.length - b.length);
  return lenDiff > Math.max(200, a.length * 0.05);
}

async function pool(items, concurrency, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, items.length || 1)) }, async () => {
    while (next < items.length) { const i = next++; results[i] = await fn(items[i], i); }
  }));
  return results;
}

/**
 * @param {object} o
 * @param {string} o.url target URL (existing query params are preserved)
 * @param {{status:number,text:string}} o.baseline already-fetched page
 * @param {string[]} o.knownNames names already in the plan (skipped)
 * @param {(url:string)=>Promise<{ok:boolean,status:number,text:string}>} o.fetchFn
 * @param {number} o.maxRequests hard request budget (default 48)
 */
const SURFACE_PATH = /(?:level|frame|code|feedback|hint|file|record|search|api|graphql|admin|profile|settings|upload|view|edit|user|account|dashboard|login|auth|page|item|post|comment|message|order|product|report|preview|debug|play|game|challenge)/i;
/** Which crawl paths deserve the hidden-param probe budget first: query
 *  params, forms, API endpoints and surface-y path words. Plain static
 *  paths score 0 and are skipped so the cap survives until a real
 *  surface path (level/frame/api/...) is crawled. Root always probes. */
export function hiddenParamPathScore(url, { hasParams = false, forms = 0, apiEndpoints = 0 } = {}) {
  let pathname = '/';
  try { pathname = new URL(url).pathname; } catch {}
  let score = 0;
  if (pathname === '/') score += 2;
  if (hasParams) score += 3;
  if (forms) score += 2;
  if (apiEndpoints) score += 2;
  if (SURFACE_PATH.test(pathname)) score += 2;
  if (/\/\d+(?:\/|$)/.test(pathname) || /[a-z]\d+(?:\/|$)/i.test(pathname)) score += 1;
  return score;
}

export async function discoverHiddenParams({
  url, baseline, knownNames = [], fetchFn, words = HIDDEN_PARAM_WORDS,
  batchSize = 8, concurrency = 4, maxRequests = 48,
  transport = 'query', postFetchFn = null,
} = {}) {
  const known = new Set(knownNames.map((n) => String(n).toLowerCase()));
  const candidates = [...new Set(words)].filter((w) => !known.has(w.toLowerCase()));
  const salt = Math.random().toString(36).slice(2, 8);
  let requests = 0;
  const found = new Map();
  const probe = async (names, saltSuffix = '') => {
    if (requests >= maxRequests) return null;
    requests++;
    const markers = names.map((n) => markerFor(n, salt + saltSuffix));
    let res = null;
    if (transport === 'json' || transport === 'form') {
      // Hidden POST/JSON parameters: markers ride in the body, baseline
      // is the caller's empty-body response for the same endpoint.
      const fields = Object.fromEntries(names.map((n, i) => [n, markers[i]]));
      const body = transport === 'json' ? JSON.stringify(fields) : new URLSearchParams(fields).toString();
      const contentType = transport === 'json' ? 'application/json' : 'application/x-www-form-urlencoded';
      res = await (postFetchFn ?? fetchFn)(url, { method: 'POST', body, contentType }).catch(() => null);
    } else {
      const u = new URL(url);
      names.forEach((n, i) => u.searchParams.set(n, markers[i]));
      res = await fetchFn(u.href).catch(() => null);
    }
    return res ? { res, markers } : null;
  };
  const checkBatch = async (names) => {
    const out = await probe(names);
    if (!out) return;
    const { res, markers } = out;
    let anyReflected = false;
    names.forEach((n, i) => {
      if (res.text.includes(markers[i])) {
        found.set(n, { name: n, transport, evidence: transport === 'query' ? 'marker reflected' : `${transport.toUpperCase()} marker reflected` });
        anyReflected = true;
      }
    });
    if (anyReflected) {
      // A reflected parameter must not mask a second, response-changing one
      // in the same batch (the reflected marker alone may not move the
      // length differential): re-probe the rest once; request cap bounds it.
      const rest = names.filter((n) => !found.has(n));
      if (rest.length) await checkBatch(rest);
      return;
    }
    if (!responseDiffers(baseline, res, markers)) return;
    if (names.length === 1) {
      // Confirm response-change with a second, different marker value so a
      // one-off dynamic page does not invent a parameter.
      const again = await probe(names, 'b');
      if (again && (again.res.text.includes(again.markers[0])
        || responseDiffers(baseline, again.res, again.markers))) {
        found.set(names[0], { name: names[0], transport, evidence: `${transport === 'query' ? '' : `${transport.toUpperCase()} `}response-change differential (2/2)` });
      }
      return;
    }
    const mid = Math.ceil(names.length / 2);
    await checkBatch(names.slice(0, mid));
    await checkBatch(names.slice(mid));
  };
  const batches = [];
  for (let i = 0; i < candidates.length; i += batchSize) batches.push(candidates.slice(i, i + batchSize));
  await pool(batches, concurrency, (batch) => checkBatch(batch));
  return { found: [...found.values()], probed: candidates.length, requests };
}
