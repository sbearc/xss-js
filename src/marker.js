/**
 * marker.js — inert marker & polyglot-probe generation.
 *
 * A marker is a unique, greppable token. The "polyglot" here is deliberately
 * INERT: it carries the punctuation whose survival you want to measure
 * (quotes, angle brackets, backtick, slash, equals, braces) around the marker,
 * but contains no tag name, no event handler, no script, and no URL scheme —
 * so it cannot execute anywhere. It only reveals parsing/encoding behavior.
 */
import { randomBytes } from 'node:crypto';

const SAFE_PREFIX = /^[A-Za-z0-9_-]{1,32}$/;

export function generateMarker(prefix = 'HEMKEL_XSS') {
  if (!SAFE_PREFIX.test(prefix)) {
    throw new Error(`Invalid marker prefix "${prefix}": use 1-32 chars of A-Z a-z 0-9 _ -`);
  }
  return `${prefix}_${randomBytes(6).toString('hex').toUpperCase()}`;
}

/** Characters whose survival in output tells you how a context encodes. */
export const PROBE_CHARS = ['"', "'", '`', '<', '>', '/', '=', '&', ';', '(', ')', '{', '}', '\\', ' '];

export function inertPolyglot(marker) {
  // Punctuation is space-separated so no tag/attribute/handler name can form.
  return `${marker} " ' \` < > / = & ; ( ) { } \\ ${marker}`;
}

export function templateProbe(marker) {
  // CSTI delimiter-survival probe: expression is a bare identifier marker,
  // which evaluates to nothing dangerous even if a template engine runs it.
  return `{{${marker}}}`;
}

export function findMarkers(text, marker) {
  if (!text || !marker) return [];
  const hits = [];
  let from = 0;
  for (;;) {
    const idx = text.indexOf(marker, from);
    if (idx === -1) break;
    hits.push(idx);
    from = idx + marker.length;
  }
  return hits;
}
