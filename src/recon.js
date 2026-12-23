/** recon.js — passive subdomain (CT + Wayback + free passive APIs) + tech fingerprint. */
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
  // Wildcard query first; crt.sh answers 404 for some domains with no
  // wildcard certs, so fall back to the identity query before giving up
  // (its name_value lists can still carry sibling subdomains).
  const queries = [`%25.${domain}`, domain];
  const errors = [];
  for (const [qi, q] of queries.entries()) {
    const attempts = qi === 0 ? retries + 1 : 1;
    for (let attempt = 0; attempt < attempts; attempt++) {
      try {
        const res = await fetchImpl(`https://crt.sh/?q=${encodeURIComponent(q)}&output=json`,
          { signal: AbortSignal.timeout(timeout) });
        if (!res.ok) throw new Error(`crt.sh HTTP ${res.status}${qi ? ' (identity)' : ''}`);
        return parseCtEntries(await res.json(), domain);
      } catch (e) {
        errors.push(e.message);
        if (/HTTP 404/.test(e.message)) break; // retrying a 404 is waste; identity next
      }
    }
  }
  throw new Error(errors.join('; '));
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
function httpSignature(res) {
  const text = String(res?.text ?? '');
  const title = (text.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1] ?? '').trim().toLowerCase();
  let hash = 5381;
  const normalized = text.replace(/\s+/g, ' ').slice(0, 20000);
  for (let i = 0; i < normalized.length; i++) hash = ((hash << 5) + hash + normalized.charCodeAt(i)) >>> 0;
  return { status: res?.status ?? 0, title, length: text.length, hash };
}
export function httpResponseDiffers(baseline, candidate) {
  if (!candidate || !candidate.status) return false;
  if (!baseline || !baseline.status) return candidate.status < 400;
  const a = httpSignature(baseline);
  const b = httpSignature(candidate);
  if (a.status !== b.status) return true;
  if (a.title && b.title && a.title !== b.title) return true;
  const lenDiff = Math.abs(a.length - b.length);
  return a.hash !== b.hash && lenDiff > Math.max(200, a.length * 0.1);
}

/**
 * Resolve wordlist labels via DNS (A/AAAA/CNAME through lookup). Wildcard
 * DNS is detected first with a random label: if that resolves, DNS alone
 * proves nothing, so candidate labels are HTTP-probed (capped) and only
 * those whose response differs significantly from the random-label
 * wildcard baseline (status/title/body) are trusted. Without an
 * httpProbe, wildcard means no labels are returned.
 * @returns {{subs:string[], checked:number, wildcard:boolean}}
 */
export async function resolveWordlistSubdomains(domain, {
  resolver = null, words = COMMON_SUBS, cap = 60, concurrency = 10,
  timeoutMs = 3000, exclude = [], httpProbe = null, wildcardHttpCap = 20,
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
  const excluded = new Set(exclude.map((h) => cleanHost(h)));
  const labels = [...new Set(words.map((w) => cleanHost(w)))]
    .filter((w) => w && !excluded.has(`${w}.${d}`))
    .slice(0, cap);
  const wildcardLabel = `xssjs-wildcard-${Math.random().toString(36).slice(2, 10)}`;
  if (await tryResolve(`${wildcardLabel}.${d}`)) {
    if (!httpProbe) return { subs: [], checked: 0, wildcard: true };
    const baseline = await Promise.resolve()
      .then(() => httpProbe(`${wildcardLabel}.${d}`)).catch(() => null);
    const candidates = labels.slice(0, wildcardHttpCap);
    const hits = await dnsPool(candidates, concurrency, async (label) => {
      const host = `${label}.${d}`;
      const res = await Promise.resolve().then(() => httpProbe(host)).catch(() => null);
      return httpResponseDiffers(baseline, res) ? host : null;
    });
    return { subs: prioritizeSubdomains(hits.filter(Boolean)), checked: candidates.length, wildcard: true };
  }
  const hits = await dnsPool(labels, concurrency, async (label) => {
    const host = `${label}.${d}`;
    return (await tryResolve(host)) ? host : null;
  });
  return { subs: prioritizeSubdomains(hits.filter(Boolean)), checked: labels.length, wildcard: false };
}
export async function subdomainsFromWordlist(domain, opts = {}) {
  return (await resolveWordlistSubdomains(domain, opts)).subs;
}

/** Hosts under a public suffix (appspot.com, github.io, ...) are tenant
 *  names, not registrable domains: subdomains below them practically do
 *  not exist, and recon must say so instead of looking like it failed. */
export const PUBLIC_SUFFIX_HOSTS = [
  'appspot.com', 'github.io', 'gitlab.io', 'netlify.app', 'vercel.app',
  'herokuapp.com', 'azurewebsites.net', 's3.amazonaws.com', 'blogspot.com',
  'wordpress.com', 'firebaseapp.com', 'web.app', 'pages.dev', 'workers.dev',
  'r2.dev', 'ngrok.io', 'trycloudflare.com',
];
export function publicSuffixOf(domain) {
  const d = cleanHost(domain);
  return PUBLIC_SUFFIX_HOSTS.find((s) => d === s || d.endsWith(`.${s}`)) ?? null;
}
export function publicSuffixNote(domain) {
  const suffix = publicSuffixOf(domain);
  if (!suffix || cleanHost(domain) === suffix) return null;
  return `note=public-suffix-host (${cleanHost(domain)} is a tenant under ${suffix}; subdomains below it practically do not exist)`;
}

/** Free passive subdomain APIs, no key, no install. Each parser is
 *  defensive: unexpected shapes yield [] and HTTP errors throw, so the
 *  caller records per-source status without losing other sources. */
async function fetchText(fetchImpl, url, timeout) {
  const res = await fetchImpl(url, { signal: AbortSignal.timeout(timeout) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}
async function fetchJson(fetchImpl, url, timeout) {
  const res = await fetchImpl(url, { signal: AbortSignal.timeout(timeout) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}
const hostsOnly = (names, domain) => mergeSubdomains([names], domain);

export async function subdomainsFromCertSpotter(domain, fetchImpl = fetch, { timeout = 6000 } = {}) {
  const data = await fetchJson(fetchImpl,
    `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`, timeout);
  const names = (Array.isArray(data) ? data : []).flatMap((e) => e?.dns_names ?? []);
  return hostsOnly(names, domain);
}
export async function subdomainsFromHackerTarget(domain, fetchImpl = fetch, { timeout = 6000 } = {}) {
  const text = await fetchText(fetchImpl,
    `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, timeout);
  const names = text.split('\n').map((l) => l.split(',')[0].trim()).filter(Boolean);
  const hosts = hostsOnly(names, domain);
  if (!hosts.length && /error|exceeded|invalid/i.test(text)) {
    throw new Error(text.trim().slice(0, 80));
  }
  return hosts;
}
export async function subdomainsFromRapidDns(domain, fetchImpl = fetch, { timeout = 6000 } = {}) {
  const text = await fetchText(fetchImpl,
    `https://rapiddns.io/subdomain/${encodeURIComponent(domain)}?full=1`, timeout);
  const escaped = cleanHost(domain).replace(/\./g, '\\.');
  const names = [...text.matchAll(new RegExp(`[a-z0-9_-]+(?:\\.[a-z0-9_-]+)*\\.${escaped}`, 'gi'))].map((m) => m[0]);
  return hostsOnly(names, domain);
}
export async function subdomainsFromOtx(domain, fetchImpl = fetch, { timeout = 6000 } = {}) {
  const data = await fetchJson(fetchImpl,
    `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(domain)}/passive_dns`, timeout);
  const names = (data?.passive_dns ?? []).map((e) => e?.hostname).filter(Boolean);
  return hostsOnly(names, domain);
}
export async function subdomainsFromUrlscan(domain, fetchImpl = fetch, { timeout = 6000 } = {}) {
  const data = await fetchJson(fetchImpl,
    `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(`domain:${domain}`)}&size=100`, timeout);
  const names = (data?.results ?? []).flatMap((r) => [r?.page?.domain, r?.task?.domain]).filter(Boolean);
  return hostsOnly(names, domain);
}
export async function subdomainsFromCommonCrawl(domain, fetchImpl = fetch, { timeout = 6000 } = {}) {
  const collections = await fetchJson(fetchImpl, 'https://index.commoncrawl.org/collinfo.json', timeout);
  const indexId = Array.isArray(collections) ? collections[0]?.id : null;
  if (!indexId) throw new Error('commoncrawl: no index');
  const text = await fetchText(fetchImpl,
    `https://index.commoncrawl.org/${encodeURIComponent(indexId)}-index?url=${encodeURIComponent(`*.${domain}`)}&output=json&limit=200`, timeout);
  const urls = text.split('\n').filter(Boolean).map((line) => {
    try { return JSON.parse(line)?.url; } catch { return null; }
  }).filter(Boolean);
  return subdomainsFromUrls(urls, domain);
}

export const PASSIVE_SUBDOMAIN_SOURCES = [
  ['certspotter', subdomainsFromCertSpotter],
  ['hackertarget', subdomainsFromHackerTarget],
  ['rapiddns', subdomainsFromRapidDns],
  ['otx', subdomainsFromOtx],
  ['urlscan', subdomainsFromUrlscan],
  ['commoncrawl', subdomainsFromCommonCrawl],
];
/** Run all passive APIs in parallel; never throws.
 *  @returns {{name:string, status:'ok'|'failed', subs:string[], error?:string}[]} */
export async function passiveSubdomainSources(domain, fetchImpl = fetch, { timeout = 6000 } = {}) {
  return Promise.all(PASSIVE_SUBDOMAIN_SOURCES.map(async ([name, fn]) => {
    try {
      return { name, status: 'ok', subs: await fn(domain, fetchImpl, { timeout }) };
    } catch (e) {
      return { name, status: 'failed', subs: [], error: String(e?.message ?? e).slice(0, 80) };
    }
  }));
}
