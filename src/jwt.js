/** jwt.js — offline JWT analysis. No brute force, no signature attacks. */
export function analyzeJwt(token) {
  const parts = String(token).trim().split('.');
  if (parts.length !== 3) return null;
  const decode = (s) => JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  let header, payload;
  try { header = decode(parts[0]); payload = decode(parts[1]); } catch { return null; }
  const issues = [];
  if (/^none$/i.test(header.alg ?? '')) issues.push({ severity: 'high', issue: 'alg=none' });
  if (/^HS/i.test(header.alg ?? '')) issues.push({ severity: 'low', issue: `symmetric alg ${header.alg}: secret strength matters` });
  if (header.kid && /[/\\.]/.test(String(header.kid))) issues.push({ severity: 'medium', issue: 'kid contains path characters (kid injection surface)' });
  if (header.jku || header.x5u) issues.push({ severity: 'medium', issue: 'jku/x5u header present (key URL injection surface)' });
  if (!payload.exp) issues.push({ severity: 'medium', issue: 'no exp claim (token may never expire)' });
  else if (payload.exp * 1000 < Date.now()) issues.push({ severity: 'info', issue: 'token expired' });
  if (payload.exp && payload.iat && payload.exp - payload.iat > 30 * 86400) {
    issues.push({ severity: 'low', issue: 'lifetime over 30 days' });
  }
  return { header, claims: Object.keys(payload), issues };
}
export function findJwts(text) {
  return [...String(text).matchAll(/\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g)].map((m) => m[0]);
}
