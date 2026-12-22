/**
 * encoding.js — encoding analysis.
 *
 * Two jobs:
 *  1. describeEncoding(value): what encoding layers does a string carry?
 *     (percent-encoding, double percent-encoding, HTML entities, unicode
 *     escapes, plus-encoding, base64-looking tokens)
 *  2. survivalMatrix(probe, output): given what you sent (inert probe) and
 *     what came back, which probe characters survived raw, which were
 *     entity/percent-encoded, and which disappeared (possible filter).
 */
import { PROBE_CHARS } from './marker.js';

export function describeEncoding(value) {
  const v = String(value ?? '');
  const layers = [];
  if (/%[0-9A-Fa-f]{2}/.test(v)) layers.push('percent-encoding');
  if (/%25[0-9A-Fa-f]{2}/.test(v)) layers.push('double-percent-encoding');
  if (/&(#\d+|#x[0-9A-Fa-f]+|[a-zA-Z]+);/.test(v)) layers.push('html-entities');
  if (/\\u[0-9A-Fa-f]{4}/.test(v)) layers.push('unicode-escapes');
  if (/\\x[0-9A-Fa-f]{2}/.test(v)) layers.push('hex-escapes');
  if (/\+/.test(v) && !/%20/.test(v)) layers.push('plus-for-space (form encoding?)');
  if (/^[A-Za-z0-9+/]{16,}={0,2}$/.test(v.trim())) layers.push('base64-looking token');
  let decoded = null;
  try { decoded = decodeURIComponent(v.replace(/\+/g, ' ')); } catch { decoded = null; }
  return {
    value: v,
    length: v.length,
    layers,
    decodedOnce: decoded !== v ? decoded : null,
    containsRawAngleBrackets: /[<>]/.test(v),
    containsQuotes: /["'`]/.test(v),
  };
}

const ENTITY_FORMS = {
  '<': ['&lt;', '&#60;', '&#x3c;'], '>': ['&gt;', '&#62;', '&#x3e;'],
  '"': ['&quot;', '&#34;', '&#x22;'], "'": ['&#39;', '&#x27;', '&apos;'],
  '&': ['&amp;', '&#38;', '&#x26;'], '`': ['&#96;', '&#x60;'],
  '/': ['&#47;', '&#x2f;'], '=': ['&#61;', '&#x3d;'],
};

export function survivalMatrix(probe, output) {
  const out = String(output ?? '');
  const rows = [];
  for (const ch of PROBE_CHARS) {
    if (!probe.includes(ch)) continue;
    const pct = '%' + ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0');
    let status = 'stripped-or-transformed';
    if (out.includes(ch)) status = 'survived-raw';
    else if ((ENTITY_FORMS[ch] ?? []).some((e) => out.toLowerCase().includes(e))) status = 'html-entity-encoded';
    else if (out.toUpperCase().includes(pct)) status = 'percent-encoded';
    rows.push({ char: ch === ' ' ? '(space)' : ch, status });
  }
  const raw = rows.filter((r) => r.status === 'survived-raw').map((r) => r.char);
  return {
    rows,
    summary: {
      survivedRaw: raw,
      encoded: rows.filter((r) => r.status.endsWith('encoded')).map((r) => r.char),
      stripped: rows.filter((r) => r.status === 'stripped-or-transformed').map((r) => r.char),
      interpretation: raw.includes('<') && raw.includes('>')
        ? 'Angle brackets survive raw in this output — markup context must be checked; this alone is NOT proof of XSS.'
        : 'Angle brackets do not both survive raw here — still check attribute/JS/URL contexts separately.',
    },
  };
}
