/** js-mining.js — endpoints/params/source maps/secrets (redacted) from JS. */
const SECRET_PATTERNS = [
  ['api-key', /\b(?:sk|pk|api[_-]?key)[-_][A-Za-z0-9-]{20,}/gi],
  ['aws-access-key', /\bAKIA[0-9A-Z]{16}\b/g],
  ['bearer-token', /\bBearer\s+[A-Za-z0-9._-]{16,}/g],
  ['private-key', /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g],
];
/** Unresolved template/JS-expression placeholders are not concrete paths:
 *  /v2/disputes/${encodeURIComponent(t.id)}/decide, /users/{id}, {{id}}. */
export function hasUrlPlaceholder(value) {
  const text = String(value ?? '');
  let decoded = text;
  try { decoded = decodeURIComponent(text); } catch {}
  return /\$\{|%24%7b|encodeURIComponent\s*\(|\{\{|\{[a-zA-Z_][\w-]*\}|\+\s*[a-zA-Z_$][\w$]*\s*\+/.test(decoded)
    || /\$\{/.test(text);
}
const NON_HTML_EXT = /\.(?:xml|rss|atom|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp|mp4|webm|pdf|zip|txt)(?:\?|$)/i;
export function isConcreteEndpoint(value) {
  const text = String(value ?? '');
  return Boolean(text) && !hasUrlPlaceholder(text) && !NON_HTML_EXT.test(text)
    && !/(?:^|\/)(?:sitemap|robots|feed|rss|atom)(?:[./]|$)/i.test(text.split('?')[0]);
}
export function mineJs(source, sourceUrl = '') {
  const endpoints = new Set();
  for (const m of source.matchAll(/['"`](\/(?:api|graphql|v\d+)\/[^'"`\s]*)['"`]/g)) if (isConcreteEndpoint(m[1])) endpoints.add(m[1]);
  for (const m of source.matchAll(/(?:fetch|axios\.\w+)\(\s*['"`]([^'"`]+)['"`]/g)) if (isConcreteEndpoint(m[1])) endpoints.add(m[1]);
  for (const m of source.matchAll(/['"`](\/[a-zA-Z0-9_\-./]{2,60})['"`]/g)) {
    if (isConcreteEndpoint(m[1])) endpoints.add(m[1]);
  }
  const params = new Set();
  for (const m of source.matchAll(/[?&]([a-zA-Z_][\w-]*)=/g)) params.add(m[1]);
  // FindSomething-style: parameter names read by the app itself
  for (const m of source.matchAll(/(?:searchParams|URLSearchParams|params|query|req\.query|request\.query)\.(?:get|has)\(\s*['"]([a-zA-Z_][\w-]*)['"]/g)) params.add(m[1]);
  for (const m of source.matchAll(/\.get\(\s*['"]([a-zA-Z_][\w-]*)['"]\s*\)/g)) { if (m[1].length > 1) params.add(m[1]); }
  for (const m of source.matchAll(/(?:location\.search|window\.location)[^;]*?['"]([a-zA-Z_][\w-]*)['"]/g)) params.add(m[1]);
  for (const m of source.matchAll(/\b(?:param|parameter|field|input)[s]?\s*[:=]\s*['"]([a-zA-Z_][\w-]*)['"]/gi)) params.add(m[1]);
  // full URLs embedded in JS (FindSomething URL extraction)
  for (const m of source.matchAll(/https?:\/\/[^'"`\s<>]+/g)) {
    try { const u = new URL(m[0]); for (const k of u.searchParams.keys()) params.add(k); } catch {}
  }
  const websockets = [...source.matchAll(/wss?:\/\/[^'"`\s]+|\/ws\b/g)].map((m) => m[0]);
  const sourceMap = source.match(/sourceMappingURL=([^\s'"]+)/)?.[1] ?? null;
  const secrets = [];
  for (const [kind, re] of SECRET_PATTERNS) {
    for (const m of source.matchAll(re)) {
      secrets.push({ kind, redacted: `${m[0].slice(0, 4)}…[redacted ${m[0].length} chars]`, sourceUrl });
    }
  }
  return { endpoints: [...endpoints], params: [...params], websockets, sourceMap, secrets };
}
