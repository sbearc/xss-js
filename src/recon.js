/** recon.js — passive subdomain (CT logs + Wayback) + tech fingerprint. */
const cleanHost = (h) => String(h ?? '').trim().replace(/^\*\./, '').replace(/\.$/, '').toLowerCase();
export function parseCtEntries(entries, domain) {
  const d = cleanHost(domain);
  const subs = new Set();
  for (const e of entries ?? []) {
    for (const name of String(e.name_value ?? '').split('\n')) {
      const clean = cleanHost(name);
      if (clean === d || clean.endsWith(`.${d}`)) subs.add(clean);
    }
  }
  return [...subs].sort();
}
export async function subdomainsFromCt(domain, fetchImpl = fetch, { timeout = 10000, retries = 1 } = {}) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetchImpl(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`,
        { signal: AbortSignal.timeout(timeout) });
      if (!res.ok) throw new Error(`crt.sh HTTP ${res.status}`);
      return parseCtEntries(await res.json(), domain);
    } catch (e) { lastErr = e; }
  }
  throw lastErr;
}
/** Extract proper subdomain hosts from archived/any URLs for a domain. */
export function subdomainsFromUrls(urls, domain) {
  const d = cleanHost(domain);
  const subs = new Set();
  for (const u of urls ?? []) {
    try {
      const host = cleanHost(new URL(u).hostname);
      if (host !== d && host.endsWith(`.${d}`)) subs.add(host);
    } catch {}
  }
  return [...subs].sort();
}
const SUB_PRIORITY = [
  ['api'], ['ws', 'wss', 'graphql', 'socket'], ['app', 'admin', 'auth', 'dashboard', 'login', 'sso', 'portal', 'console'],
  ['staging', 'stage', 'dev', 'test', 'beta', 'uat', 'qa', 'preprod', 'sandbox'],
];
export function subdomainRank(host) {
  const label = cleanHost(host).split('.')[0];
  const i = SUB_PRIORITY.findIndex((g) => g.includes(label));
  return i === -1 ? SUB_PRIORITY.length : i;
}
export function prioritizeSubdomains(subs) {
  return [...subs].sort((a, b) => subdomainRank(a) - subdomainRank(b) || a.localeCompare(b));
}
/** Merge subdomain lists from any sources: dedupe, drop apex + www (same
 *  site as the main target), drop foreign hosts, priority order. */
export function mergeSubdomains(lists, domain) {
  const d = cleanHost(domain);
  const subs = new Set();
  for (const list of lists ?? []) {
    for (const raw of list ?? []) {
      const host = cleanHost(raw);
      if (host && host !== d && host !== `www.${d}` && host.endsWith(`.${d}`)) subs.add(host);
    }
  }
  return prioritizeSubdomains([...subs]);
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
    `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&matchType=domain&output=json&fl=original&collapse=urlkey&limit=500`, { signal: AbortSignal.timeout(10000) });
  if (!res.ok) throw new Error(`wayback HTTP ${res.status}`);
  const rows = await res.json();
  return rows.slice(1).map((r) => r[0]).filter(Boolean);
}

/** Curated wordlist for DNS fallback when CT/Wayback/external tools yield
 *  fewer subdomains than the queue cap (or nothing at all — the common case
 *  when crt.sh is rate-limited and subfinder/Sublist3r/SubDomz are not
 *  installed). ~60 high-value labels, priority order. */
export const COMMON_SUBS = [
  'api', 'app', 'admin', 'auth', 'dashboard', 'staging', 'dev', 'www', 'mail',
  'cdn', 'static', 'docs', 'blog', 'shop', 'portal', 'login', 'sso', 'ws',
  'graphql', 'wss', 'socket', 'stage', 'test', 'beta', 'qa', 'uat', 'preprod',
  'sandbox', 'console', 'panel', 'account', 'accounts', 'secure', 'pay',
  'payment', 'billing', 'checkout', 'store', 'assets', 'media', 'files',
  'upload', 'images', 'support', 'help', 'status', 'internal', 'vpn',
  'remote', 'developers', 'git', 'ci', 'monitor', 'metrics', 'analytics',
  'mobile', 'm', 'web', 'backend', 'frontend', 'service', 'search', 'news',
  'forum', 'chat', 'video', 'learn', 'crm', 'erp', 'wallet', 'bank',
];
async function dnsPool(items, concurrency, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, items.length || 1)) }, async () => {
    while (next < items.length) { const i = next++; results[i] = await fn(items[i], i); }
  }));
  return results;
}
/**
 * Resolve wordlist labels via DNS (A/AAAA/CNAME through lookup). Wildcard
 * DNS is detected first with a random label: if that resolves, every label
 * would "exist" and wordlist results are meaningless, so none are returned.
 * @returns {{subs:string[], checked:number, wildcard:boolean}}
 */
export async function resolveWordlistSubdomains(domain, {
  resolver = null, words = COMMON_SUBS, cap = 60, concurrency = 10,
  timeoutMs = 3000, exclude = [],
} = {}) {
  const d = cleanHost(domain);
  const resolve = resolver ?? (async (host) => {
    const { lookup } = await import('node:dns/promises');
    return lookup(host, { all: true });
  });
  const tryResolve = async (host) => {
    let timer;
    try {
      const out = await Promise.race([
        Promise.resolve().then(() => resolve(host)),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('dns timeout')), timeoutMs); }),
      ]);
      return Array.isArray(out) ? out.length > 0 : Boolean(out);
    } catch { return false; } finally { clearTimeout(timer); }
  };
  const wildcardLabel = `xssjs-wildcard-${Math.random().toString(36).slice(2, 10)}`;
  if (await tryResolve(`${wildcardLabel}.${d}`)) {
    return { subs: [], checked: 0, wildcard: true };
  }
  const excluded = new Set(exclude.map((h) => cleanHost(h)));
  const labels = [...new Set(words.map((w) => cleanHost(w)))]
    .filter((w) => w && !excluded.has(`${w}.${d}`))
    .slice(0, cap);
  const hits = await dnsPool(labels, concurrency, async (label) => {
    const host = `${label}.${d}`;
    return (await tryResolve(host)) ? host : null;
  });
  return { subs: prioritizeSubdomains(hits.filter(Boolean)), checked: labels.length, wildcard: false };
}
export async function subdomainsFromWordlist(domain, opts = {}) {
  return (await resolveWordlistSubdomains(domain, opts)).subs;
}
