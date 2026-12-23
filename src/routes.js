/**
 * routes.js — route/path discovery + path-parameter identification.
 *
 * Parameter surface hides in paths, not only query strings: /code/0,
 * /level1, /feedback/level, /users/{id}. Extract candidate paths from
 * HTML (href/src/form action), JS string literals (fetch/axios/location/
 * href/src, absolute and relative), sitemap/robots/Wayback URL lists and
 * a bounded common-path wordlist; recognize numeric/ID segments as path
 * parameters; expand numeric siblings (/level1 -> /level2../level10,
 * /code/0 -> /code/1../code/9) for differential probing by the caller.
 * This module is pure: no requests are made here.
 */
import { hasUrlPlaceholder, isConcreteEndpoint } from './js-mining.js';

export const COMMON_PATHS = [
  '/code/0', '/code/1', '/feedback', '/feedback/level', '/file', '/hint',
  '/level1', '/record', '/admin', '/api', '/search', '/profile',
  '/settings', '/upload', '/download', '/view', '/edit', '/delete',
  '/login', '/register', '/dashboard', '/account', '/user', '/users',
  '/post', '/posts', '/comment', '/comments', '/page', '/item', '/items',
  '/product', '/products', '/order', '/orders', '/cart', '/checkout',
  '/message', '/messages', '/notification', '/notifications', '/help',
  '/about', '/contact', '/news', '/blog', '/article', '/articles',
  '/category', '/tag', '/tags', '/author', '/archive', '/preview',
  '/debug', '/test', '/demo', '/play', '/game', '/challenge', '/frame',
  '/source', '/result', '/results', '/report', '/reports', '/export',
  '/import', '/backup', '/config', '/status', '/health', '/metrics',
  '/graphql', '/oauth', '/auth', '/callback', '/redirect', '/share',
  '/embed', '/widget', '/static', '/assets', '/media', '/images',
  '/files', '/docs', '/doc', '/wiki', '/forum', '/chat', '/room',
  '/rooms', '/group', '/groups', '/team', '/project', '/projects',
  '/task', '/tasks', '/ticket', '/tickets', '/invoice', '/billing',
  '/payment', '/wallet', '/history', '/activity', '/log', '/logs',
];

/** Normalize a pathname for dedupe: trailing slash collapsed (root kept),
 *  duplicate slashes collapsed, percent-encoding left as-is. */
export function normalizePathname(pathname) {
  let p = String(pathname ?? '/').split(/[?#]/)[0] || '/';
  if (!p.startsWith('/')) p = `/${p}`;
  p = p.replace(/\/{2,}/g, '/');
  if (p.length > 1) p = p.replace(/\/+$/, '');
  return p || '/';
}

const ID_SEGMENT = /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{20,})$/i;
const SUFFIX_SEGMENT = /^([a-zA-Z][a-zA-Z_-]*?)(\d+)$/;

/**
 * Path parameters in a pathname: pure numeric/ID segments (/code/0 ->
 * /code/{id}) and number-suffix segments (/level1 -> /level{n}).
 * @returns {{index:number, segment:string, name:string, value:string,
 *   template:string, kind:'segment'|'suffix'}[]}
 */
export function pathParamsOf(pathname) {
  const path = normalizePathname(pathname);
  const segments = path.split('/').filter(Boolean);
  const out = [];
  segments.forEach((segment, i) => {
    let decoded = segment;
    try { decoded = decodeURIComponent(segment); } catch {}
    if (ID_SEGMENT.test(decoded)) {
      const name = segments[i - 1] ? `${segments[i - 1]}_id` : 'id';
      const template = `/${segments.map((s, j) => (j === i ? '{id}' : s)).join('/')}`;
      out.push({ index: i, segment, name, value: decoded, template, kind: 'segment' });
      return;
    }
    const m = decoded.match(SUFFIX_SEGMENT);
    if (m && m[1].length >= 2) {
      const template = `/${segments.map((s, j) => (j === i ? `${m[1]}{n}` : s)).join('/')}`;
      out.push({ index: i, segment, name: m[1], value: m[2], template, kind: 'suffix' });
    }
  });
  return out;
}

export function pathTemplate(pathname) {
  const params = pathParamsOf(pathname);
  if (!params.length) return normalizePathname(pathname);
  const segments = normalizePathname(pathname).split('/').filter(Boolean);
  for (const p of params) {
    segments[p.index] = p.kind === 'segment' ? '{id}' : `${p.name}{n}`;
  }
  return `/${segments.join('/')}`;
}

/**
 * Numeric sibling expansion: /level1 -> /level2../level10 (plus /level0
 * when starting above 1 is skipped; range is 1..10 excluding self),
 * /code/0 -> /code/1../code/9, /users/123 -> neighbours within a small
 * window. Capped, self excluded.
 */
export function expandSiblingRoutes(pathname, cap = 10) {
  const path = normalizePathname(pathname);
  const segments = path.split('/').filter(Boolean);
  const out = new Set();
  for (const p of pathParamsOf(path)) {
    const n = Number(p.value);
    if (!Number.isFinite(n)) continue;
    let values;
    if (p.kind === 'suffix') values = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    else if (n <= 9) values = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    else values = [n - 2, n - 1, n + 1, n + 2, n + 3].filter((v) => v >= 0);
    for (const v of values) {
      if (v === n) continue;
      const next = [...segments];
      next[p.index] = p.kind === 'segment' ? String(v) : `${p.name}${v}`;
      out.add(`/${next.join('/')}`);
      if (out.size >= cap) return [...out];
    }
  }
  return [...out];
}

function toSameOriginPath(raw, baseUrl) {
  const text = String(raw ?? '').trim();
  if (!text || text.startsWith('#') || /^(?:javascript|data|mailto|tel):/i.test(text)) return null;
  if (hasUrlPlaceholder(text)) return null;
  try {
    const u = new URL(text, baseUrl);
    const base = new URL(baseUrl);
    if (u.origin !== base.origin) return null;
    if (!isConcreteEndpoint(u.pathname)) return null;
    return { url: u.href, path: normalizePathname(u.pathname), query: [...u.searchParams.keys()] };
  } catch { return null; }
}

/** Paths from HTML: href/src/action/data-url attributes, form actions
 *  (any method — a POST-only /feedback/level is still a route). */
export function extractPathsFromHtml(html, baseUrl) {
  const out = new Map();
  const add = (raw, source) => {
    const hit = toSameOriginPath(raw, baseUrl);
    if (hit && !out.has(hit.path)) out.set(hit.path, { ...hit, source });
  };
  for (const m of String(html ?? '').matchAll(/\b(?:href|src|action|data-url|data-href|formaction)\s*=\s*["']([^"']+)["']/gi)) {
    add(m[1], 'html');
  }
  return [...out.values()];
}

/** Paths from JS string literals: fetch/axios/location/href/src and any
 *  quoted absolute or relative path-like string ('code/0',
 *  './feedback/level', '/level1/frame'). */
export function extractPathsFromJs(source, baseUrl) {
  const out = new Map();
  const add = (raw, sourceName) => {
    const hit = toSameOriginPath(raw, baseUrl);
    if (hit && !out.has(hit.path)) out.set(hit.path, { ...hit, source: sourceName });
  };
  const text = String(source ?? '');
  for (const m of text.matchAll(/(?:fetch|axios\.\w+|location(?:\.href|\.assign|\.replace)?\s*=|window\.open|\.src\s*=|\.href\s*=)\s*\(?\s*['"`]([^'"`]+)['"`]/g)) {
    add(m[1], 'js-call');
  }
  for (const m of text.matchAll(/['"`](\/?(?:\.\/)?[a-zA-Z0-9][a-zA-Z0-9_\-./]{1,80}(?:\?[^'"`\s]*)?)['"`]/g)) {
    const raw = m[1];
    // Relative literals must look like routes, not filenames/words.
    if (!raw.startsWith('/') && !raw.includes('/')) continue;
    if (/\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|map|json|txt|xml)$/i.test(raw.split('?')[0])) continue;
    add(raw, 'js-string');
  }
  return [...out.values()];
}

/** Paths from a URL list (sitemap locs, robots paths, Wayback originals). */
export function extractPathsFromUrls(urls, baseUrl) {
  const out = new Map();
  for (const raw of urls ?? []) {
    const hit = toSameOriginPath(raw, baseUrl);
    if (hit && !out.has(hit.path)) out.set(hit.path, { ...hit, source: 'url-list' });
  }
  return [...out.values()];
}

const SURFACE_WORDS = /(?:level|code|frame|feedback|hint|file|record|search|api|graphql|admin|profile|settings|upload|download|view|edit|delete|user|account|dashboard|login|auth|page|item|post|comment|message|order|product|report|preview|debug|test|play|game|challenge)/i;
/** Higher = probe/scan earlier: path params and surface words first. */
export function routeScore(path) {
  const p = normalizePathname(path);
  let score = 0;
  if (pathParamsOf(p).length) score += 4;
  if (SURFACE_WORDS.test(p)) score += 2;
  if (p === '/') score += 1;
  score -= Math.max(0, p.split('/').filter(Boolean).length - 2);
  return score;
}

export function prioritizeRoutes(routes) {
  return [...routes].sort((a, b) =>
    routeScore(b.path ?? b) - routeScore(a.path ?? a)
    || String(a.path ?? a).localeCompare(String(b.path ?? b)));
}

/** Merge route lists: dedupe by normalized path, keep first source,
 *  attach pathParams, priority order, cap. */
export function mergeRoutes(lists, cap = 120) {
  const byPath = new Map();
  for (const list of lists ?? []) {
    for (const r of list ?? []) {
      const path = normalizePathname(r.path ?? r);
      if (!byPath.has(path)) {
        byPath.set(path, {
          path, url: r.url ?? null, source: r.source ?? 'discovered',
          query: r.query ?? [], pathParams: pathParamsOf(path),
        });
      }
    }
  }
  return prioritizeRoutes([...byPath.values()]).slice(0, cap);
}

/** --- Route-probe validation (soft-404 / fake sibling rejection) --- */

const NOT_FOUND_PHRASE = /\b(?:404|not\s+found|page\s+not\s+found|no\s+such\s+(?:page|level|route|file|resource)|does(?:n['’]t|\s+not)\s+exist|could(?:n['’]t|\s+not)\s+be\s+found|cannot\s+be\s+found|invalid\s+(?:level|page|route|url|path)|unknown\s+(?:level|page|route)|tidak\s+ditemukan|halaman\s+tidak\s+(?:ada|ditemukan)|level\s+tidak\s+(?:ada|ditemukan))\b/i;

function stripTags(html) {
  return String(html ?? '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&(?:nbsp|amp|lt|gt|quot|#39);/gi, ' ')
    .replace(/\s+/g, ' ').trim();
}
export function titleOf(html) {
  return stripTags(String(html ?? '').match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] ?? '');
}
function headingsOf(html) {
  return [...String(html ?? '').matchAll(/<h[12][^>]*>([\s\S]*?)<\/h[12]>/gi)]
    .map((m) => stripTags(m[1])).join(' ');
}

/** Strong not-found signal: phrase in title/heading, or phrase in the
 *  first chunk of visible body text — an error page served with HTTP 200
 *  (soft-404) must not pass as a real sibling route. A long content page
 *  merely mentioning "not found" deep in the body is not flagged. */
export function looksLikeNotFound(res) {
  const text = String(res?.text ?? '');
  if (!text) return false;
  if (NOT_FOUND_PHRASE.test(titleOf(text))) return true;
  if (NOT_FOUND_PHRASE.test(headingsOf(text))) return true;
  const body = stripTags(text);
  return body.length <= 2000 && NOT_FOUND_PHRASE.test(body.slice(0, 800));
}

function tokenSet(html) {
  const normalized = stripTags(html).toLowerCase()
    .replace(/[a-z][a-z0-9_-]*?\d+/g, (m) => m.replace(/\d+$/, '#'))
    .replace(/\b\d+\b/g, '#');
  return new Set(normalized.split(/[^a-z0-9#]+/).filter((w) => w.length >= 3));
}
function jaccard(a, b) {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}
/** Visible-text similarity with numbers/level names normalized, so an
 *  error page echoing the requested path still matches the baseline. */
export function textSimilarity(aHtml, bHtml) {
  return jaccard(tokenSet(aHtml), tokenSet(bHtml));
}
function structuralSet(html) {
  const text = String(html ?? '');
  const out = new Set();
  for (const m of text.matchAll(/<\/?([a-z][a-z0-9]*)\b/gi)) out.add(`tag:${m[1].toLowerCase()}`);
  for (const m of text.matchAll(/\b(?:href|src|action)\s*=\s*["']([^"']+)["']/gi)) {
    try { out.add(`link:${pathTemplate(new URL(m[1], 'http://placeholder.invalid').pathname)}`); }
    catch { /* ignore */ }
  }
  for (const m of text.matchAll(/<(?:input|select|textarea|button)[^>]*\bname\s*=\s*["']([^"']+)["']/gi)) {
    out.add(`field:${m[1]}`);
  }
  return out;
}
/** Shell-structure similarity: valid siblings share tags/nav links/fields
 *  even when their level content differs; error pages usually do not. */
export function structuralSimilarity(aHtml, bHtml) {
  return jaccard(structuralSet(aHtml), structuralSet(bHtml));
}

/** Numeric sibling family of a path: /level7/frame -> template
 *  /level{n}/frame, value 7. Null when no numeric path parameter. */
export function siblingFamilyOf(pathname) {
  const path = normalizePathname(pathname);
  const param = pathParamsOf(path).find((p) => /^\d+$/.test(p.value));
  if (!param) return null;
  const segments = path.split('/').filter(Boolean);
  return {
    key: param.template, template: param.template, index: param.index,
    kind: param.kind, name: param.name, value: Number(param.value),
    pathFor: (v) => {
      const next = [...segments];
      next[param.index] = param.kind === 'segment' ? String(v) : `${param.name}${v}`;
      return `/${next.join('/')}`;
    },
  };
}

/**
 * Decide whether a probed route is real. Strict mode (numeric siblings):
 * HTTP >=400 never queues, not-found phrases reject even on 200, a body
 * near-identical to the random-path soft-404 baseline rejects, and a
 * candidate sharing neither text nor shell structure with a known-valid
 * sibling rejects. Generic mode keeps the looser differential so SPA
 * shells behind common paths are not thrown away.
 */
export function routeProbeVerdict({ baseline = null, candidate = null, siblingRef = null, strict = false } = {}) {
  if (!candidate?.status) return { valid: false, reason: 'no-response' };
  if (candidate.status >= 400) return { valid: false, reason: `http-${candidate.status}` };
  if (looksLikeNotFound(candidate)) return { valid: false, reason: 'not-found-phrase' };
  const baselineSimilarity = baseline?.text ? textSimilarity(baseline.text, candidate.text) : 0;
  if (baseline?.text && baseline.status === candidate.status
    && baselineSimilarity >= (strict ? 0.82 : 0.92)) {
    return { valid: false, reason: 'soft-404-baseline', baselineSimilarity };
  }
  if (strict && siblingRef?.text) {
    const siblingText = textSimilarity(siblingRef.text, candidate.text);
    const siblingStructure = structuralSimilarity(siblingRef.text, candidate.text);
    if (siblingText < 0.25 && siblingStructure < 0.35) {
      return { valid: false, reason: 'sibling-template-mismatch', baselineSimilarity, siblingText, siblingStructure };
    }
    return { valid: true, reason: 'sibling-match', baselineSimilarity, siblingText, siblingStructure };
  }
  if (!baseline?.status) return { valid: true, reason: 'no-baseline', baselineSimilarity };
  if (baseline.status !== candidate.status) return { valid: true, reason: 'status-differs', baselineSimilarity };
  const titleDiffers = titleOf(baseline.text) !== titleOf(candidate.text);
  const lenDiff = Math.abs(String(baseline.text ?? '').length - String(candidate.text ?? '').length);
  const differs = titleDiffers || lenDiff > Math.max(200, String(baseline.text ?? '').length * 0.1);
  return { valid: differs, reason: differs ? 'differs-from-baseline' : 'same-as-baseline', baselineSimilarity };
}
