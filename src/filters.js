/**
 * filters.js — filter / sanitization / defense signal detection.
 *
 * Looks for CSP (header or meta), sanitizer libraries, framework escaping,
 * Trusted Types, and blacklist-style keyword stripping. Presence of a
 * defense is context for severity — never proof that a candidate is dead,
 * and absence is never proof that it is exploitable.
 */

export function analyzeCsp(cspValue) {
  if (!cspValue) return { present: false, directives: {}, weaknesses: ['No CSP found in provided headers/meta.'] };
  const directives = {};
  for (const part of String(cspValue).split(';')) {
    const [name, ...values] = part.trim().split(/\s+/).filter(Boolean);
    if (name) directives[name.toLowerCase()] = values;
  }
  const weaknesses = [];
  const scriptSrc = directives['script-src'] ?? directives['default-src'] ?? [];
  if (scriptSrc.includes("'unsafe-inline'")) weaknesses.push("script-src allows 'unsafe-inline' — inline script/event handlers may execute.");
  if (scriptSrc.includes("'unsafe-eval'")) weaknesses.push("script-src allows 'unsafe-eval' — eval-like sinks may execute.");
  if (scriptSrc.includes('*')) weaknesses.push('script-src wildcard — any origin script allowed.');
  if (!directives['object-src']) weaknesses.push('No object-src directive (consider object-src \'none\').');
  if (!directives['base-uri']) weaknesses.push('No base-uri directive — <base> injection could re-root relative script URLs.');
  if (!directives['require-trusted-types-for']) weaknesses.push('Trusted Types not required for DOM sinks.');
  return { present: true, directives, weaknesses };
}

const DEFENSE_SIGNALS = [
  { name: 'DOMPurify', pattern: /DOMPurify/, note: 'Allowlist HTML sanitizer; check version + config + re-parse contexts (mXSS).' },
  { name: 'sanitize-html', pattern: /sanitize-html|sanitizeHtml/, note: 'Server-side allowlist sanitizer; check allowedTags/Attributes config.' },
  { name: 'xss (js-xss) library', pattern: /require\(['"]xss['"]\)|from\s+['"]xss['"]/, note: 'Allowlist sanitizer; check custom whiteList config.' },
  { name: 'Bleach (Python)', pattern: /bleach\.clean/, note: 'Python allowlist sanitizer; check tags/attributes/protocols.' },
  { name: 'Trusted Types', pattern: /trustedTypes|require-trusted-types-for/, note: 'DOM sink enforcement; check default policy for passthrough weaknesses.' },
  { name: 'Framework auto-escaping (React/Vue/Angular interpolation)', pattern: /dangerouslySetInnerHTML|v-html|bypassSecurityTrust/, note: 'Escape hatch in use — the value passed here bypasses framework escaping; trace its origin.', inverse: true },
  { name: 'Blacklist keyword stripping (fragile)', pattern: /replace\s*\(\s*\/<?(?:script|onerror|onload|javascript|svg|img)[^)]*\)/i, note: 'Blacklist replace detected — historically bypassable; treat as weak defense, verify with inert probes only.' },
  { name: 'HttpOnly cookie flag', pattern: /httponly/i, note: 'Limits cookie theft impact; does not prevent XSS itself.' },
  { name: 'X-Content-Type-Options: nosniff', pattern: /x-content-type-options[^\n]*nosniff/i, note: 'Reduces MIME-sniffing XSS via uploads.' },
];

export function detectDefenses(text) {
  const src = String(text ?? '');
  const found = DEFENSE_SIGNALS.filter((d) => d.pattern.test(src))
    .map(({ name, note, inverse }) => ({ name, note, kind: inverse ? 'escape-hatch' : 'defense' }));
  const cspMeta = src.match(/<meta[^>]+http-equiv\s*=\s*["']content-security-policy["'][^>]*content\s*=\s*["']([^"']+)["']/i);
  const cspHeader = src.match(/^content-security-policy\s*:\s*(.+)$/im);
  return { signals: found, csp: analyzeCsp(cspMeta?.[1] ?? cspHeader?.[1] ?? null) };
}
