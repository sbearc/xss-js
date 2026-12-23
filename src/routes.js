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
