/**
 * inputs.js — attack-surface inventory for inputs:
 * URL (path segments, query string, fragment + fragment params), and
 * HTTP headers. Pure parsing; this module sends nothing over the network.
 */
import { describeEncoding } from './encoding.js';
import { ToolkitError } from './errors.js';

function paramList(raw, source) {
  // Parse the RAW string so percent-encoding layers stay visible
  // (URLSearchParams would decode %3C to < and hide the encoding).
  if (!raw) return [];
  return raw.split('&').filter(Boolean).map((pair) => {
    const eq = pair.indexOf('=');
    const rawName = eq === -1 ? pair : pair.slice(0, eq);
    const rawValue = eq === -1 ? '' : pair.slice(eq + 1);
    let value = rawValue;
    try { value = decodeURIComponent(rawValue.replace(/\+/g, ' ')); } catch { /* keep raw */ }
    return {
      source, name: rawName, value, rawValue,
      encoding: describeEncoding(rawValue),
      note: rawValue === '' ? 'empty value — still test name reflection' : undefined,
    };
  });
}

export function analyzeUrl(rawUrl) {
  let url;
  try { url = new URL(rawUrl); }
  catch { throw new ToolkitError(`Invalid URL: ${rawUrl}`, 'E_BAD_URL', 'Example: http://localhost:3000/search?q=demo#tab=profile'); }

  const fragment = url.hash ? url.hash.slice(1) : '';
  const fragmentQuery = fragment.includes('?') ? fragment.slice(fragment.indexOf('?') + 1) : fragment;
  const fragmentParams = fragmentQuery.includes('=')
    ? paramList(fragmentQuery.replace(/^\?/, ''), 'fragment')
    : (fragment ? [{ source: 'fragment', name: '(raw fragment)', value: fragment, encoding: describeEncoding(fragment) }] : []);

  return {
    href: url.href, origin: url.origin, protocol: url.protocol,
    host: url.host, pathname: url.pathname,
    pathSegments: url.pathname.split('/').filter(Boolean).map((segment, i) => ({
      source: 'path', index: i, value: segment, encoding: describeEncoding(segment),
    })),
    query: paramList(url.search.replace(/^\?/, ''), 'query'),
    fragment,
    fragmentParams,
    usernamePresent: Boolean(url.username),
    testPlan: [
      'One inert marker per parameter, one parameter at a time; record reflection context per parameter.',
      'Fragment never reaches the server — fragment reflections are DOM-XSS territory; check JS sources/sinks.',
      'Also test parameter NAME reflection (marker as the name) and duplicate parameters.',
    ],
  };
}

/** Headers that commonly get reflected/logged and are worth an inert-marker check. */
export const INTERESTING_HEADERS = [
  'referer', 'user-agent', 'x-forwarded-for', 'x-forwarded-host', 'x-original-url',
  'x-rewrite-url', 'host', 'cookie', 'accept-language', 'origin', 'x-custom-ip-authorization',
];

export function analyzeHeaders(input) {
  let entries;
  if (typeof input === 'string') {
    entries = input.split(/\r?\n/).filter((l) => l.includes(':'))
      .map((l) => { const i = l.indexOf(':'); return [l.slice(0, i).trim(), l.slice(i + 1).trim()]; });
  } else if (input && typeof input === 'object') {
    entries = Object.entries(input);
  } else {
    throw new ToolkitError('Headers must be a "Name: value" text block or an object', 'E_BAD_HEADERS');
  }
  return entries.map(([name, value]) => ({
    name, value: String(value),
    interesting: INTERESTING_HEADERS.includes(name.toLowerCase()),
    encoding: describeEncoding(String(value)),
    note: INTERESTING_HEADERS.includes(name.toLowerCase())
      ? 'Commonly reflected or logged — inert-marker check worthwhile (blind/stored via logs possible).'
      : undefined,
  }));
}
