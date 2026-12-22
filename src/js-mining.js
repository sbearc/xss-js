/** js-mining.js — endpoints/params/source maps/secrets (redacted) from JS. */
const SECRET_PATTERNS = [
  ['api-key', /\b(?:sk|pk|api[_-]?key)[-_][A-Za-z0-9-]{8,}/gi],
  ['aws-access-key', /\bAKIA[0-9A-Z]{16}\b/g],
  ['bearer-token', /\bBearer\s+[A-Za-z0-9._-]{16,}/g],
  ['private-key', /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g],
];
export function mineJs(source, sourceUrl = '') {
  const endpoints = new Set();
  for (const m of source.matchAll(/['"`](\/(?:api|graphql|v\d+)\/[^'"`\s]*)['"`]/g)) endpoints.add(m[1]);
  for (const m of source.matchAll(/(?:fetch|axios\.\w+)\(\s*['"`]([^'"`]+)['"`]/g)) endpoints.add(m[1]);
  for (const m of source.matchAll(/['"`](\/[a-zA-Z0-9_\-./]{2,60})['"`]/g)) {
    if (!/\.(css|png|jpg|svg|ico|woff2?|map)$/.test(m[1])) endpoints.add(m[1]);
  }
  const params = new Set();
  for (const m of source.matchAll(/[?&]([a-zA-Z_][\w-]*)=/g)) params.add(m[1]);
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
