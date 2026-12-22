/** recon.js — passive subdomain (CT logs) + tech fingerprint. */
export function parseCtEntries(entries, domain) {
  const subs = new Set();
  for (const e of entries ?? []) {
    for (const name of String(e.name_value ?? '').split('\n')) {
      const clean = name.trim().replace(/^\*\./, '').toLowerCase();
      if (clean.endsWith(domain.toLowerCase())) subs.add(clean);
    }
  }
  return [...subs].sort();
}
export async function subdomainsFromCt(domain, fetchImpl = fetch) {
  const res = await fetchImpl(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, { signal: AbortSignal.timeout(4000) });
  if (!res.ok) throw new Error(`crt.sh HTTP ${res.status}`);
  return parseCtEntries(await res.json(), domain);
}
export function techFingerprint(headers = {}, html = '') {
  const tech = [];
  const server = headers.server ?? headers['x-powered-by'];
  if (server) tech.push(`server: ${server}`);
  if (headers['x-powered-by']) tech.push(`powered-by: ${headers['x-powered-by']}`);
  if (/wp-content|wordpress/i.test(html)) tech.push('WordPress');
  if (/__NEXT_DATA__|_next\/static/.test(html)) tech.push('Next.js');
  if (/ng-version|angular/i.test(html)) tech.push('Angular');
  if (/data-reactroot|react-dom/i.test(html)) tech.push('React');
  if (/__NUXT__|nuxt/i.test(html)) tech.push('Nuxt');
  if (/laravel|csrf-token/i.test(html)) tech.push('Laravel (suspected)');
  if (/django|csrfmiddlewaretoken/i.test(html)) tech.push('Django (suspected)');
  if (/rails|csrf-param/i.test(html)) tech.push('Rails (suspected)');
  if (headers['cf-ray']) tech.push('Cloudflare');
  if (headers['x-vercel-id']) tech.push('Vercel');
  return tech;
}

export function parseRobots(text) {
  return [...String(text).matchAll(/^(?:Disallow|Allow):\s*(\S+)/gim)].map((m) => m[1]).filter((p) => p !== '/');
}
export function parseSitemap(text) {
  return [...String(text).matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1].trim());
}
export function apiPathsFromUrls(urls) {
  const paths = new Set();
  for (const u of urls ?? []) {
    try {
      const x = new URL(u);
      if (/\/(api|graphql|v\d+)\//.test(x.pathname)) paths.add(x.pathname);
    } catch {}
  }
  return [...paths];
}
export async function waybackUrls(domain, fetchImpl = fetch) {
  const res = await fetchImpl(
    `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}/*&output=json&fl=original&collapse=urlkey&limit=200`, { signal: AbortSignal.timeout(4000) });
  if (!res.ok) throw new Error(`wayback HTTP ${res.status}`);
  const rows = await res.json();
  return rows.slice(1).map((r) => r[0]).filter(Boolean);
}

import { lookup } from 'node:dns/promises';
const COMMON_SUBS = ['api', 'www', 'docs', 'app', 'dev', 'staging', 'admin', 'auth', 'ws', 'wss', 'graphql', 'cdn', 'static', 'mail', 'blog', 'support', 'status', 'beta', 'test', 'internal'];
export async function subdomainsFromWordlist(domain) {
  // Wildcard check: random label resolving+answering means wordlist is noise.
  try {
    const probe = `nx-${Math.random().toString(36).slice(2, 10)}.${domain}`;
    await lookup(probe);
    const res = await fetch(`https://${probe}/`, { signal: AbortSignal.timeout(4000), redirect: 'manual' });
    if (res.status < 500) return [];
  } catch {}
  const found = [];
  await Promise.all(COMMON_SUBS.map(async (sub) => {
    const host = `${sub}.${domain}`;
    try {
      await lookup(host);
      const res = await fetch(`https://${host}/`, { signal: AbortSignal.timeout(4000), redirect: 'manual' });
      if (res.status < 500) found.push(host); // wildcard DNS alone is not a subdomain
    } catch {}
  }));
  return found.sort();
}
