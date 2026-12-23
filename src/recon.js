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

import { lookup } from 'node:dns/promises';
const COMMON_SUBS = ['api','www','docs','app','dev','staging','stage','admin','auth','sso','login','ws','wss','socket','graphql','cdn','static','assets','media','img','images','upload','uploads','files','mail','smtp','imap','blog','news','support','help','status','beta','alpha','test','testing','qa','uat','preprod','prod','internal','intranet','vpn','remote','portal','dashboard','panel','console','manage','management','crm','erp','shop','store','checkout','pay','payment','billing','invoice','wallet','bank','secure','security','account','accounts','user','users','profile','community','forum','chat','meet','video','stream','live','tv','radio','podcast','learn','academy','school','course','jobs','careers','hr','people','team','about','press','partners','affiliate','developers','developer','sdk','cli','git','gitlab','jenkins','ci','build','deploy','monitor','metrics','analytics','data','db','database','redis','elastic','search','solr','backup','storage','s3','ftp','ssh','proxy','gateway','edge','origin','cache','lb','node','server','host','cloud','aws','azure','gcp','k8s','docker','registry','repo','packages','npm','pypi','maven','artifacts','releases','download','downloads','update','updates','version','legacy','old','new','v1','v2','v3','mobile','m','ios','android','desktop','web','frontend','backend','service','services','micro','worker','queue','cron','scheduler','webhook','webhooks','callback','oauth','openid','saml','ldap','radius','dns','ns1','ns2','mx','txt','spf','dkim','dmarc','autodiscover','owa','exchange','sharepoint','jira','confluence','wiki','kb','knowledge','training','demo','sandbox','playground','lab','labs','research','ai','ml','bot','agent','assistant','chatbot','voice','speech','translate','maps','geo','location','weather','finance','crypto','blockchain','nft','token','exchange2','trade','trading','market','price','chart','charts','graph','report','reports','export','import','sync','backup2','archive','vault','key','keys','cert','ssl','tls','firewall','waf','ids','ips','siem','soc','noc','ops','devops','sre','platform','infra','infrastructure','network','lan','wan','wifi','iot','device','devices','sensor','camera','printer','scanner','phone','voip','pbx','sip','webrtc','turn','stun','relay','mirror','replica','primary','secondary','master','slave','leader','follower','cluster','shard','partition','region','zone','datacenter','dc','site','sites','location2','office','branch','hq','corp','enterprise','business','customer','customers','client','clients','vendor','supplier','partner2','reseller','distributor','franchise','retail','wholesale','inventory','warehouse','logistics','shipping','delivery','tracking','order','orders','product','products','catalog','category','brand','brands','promo','offer','offers','deal','deals','coupon','coupons','gift','gifts','reward','rewards','loyalty','points','membership','member','members','subscription','subscriptions','plan','plans','pricing','price2','quote','quotes','estimate','proposal','contract','contracts','legal','privacy','terms','policy','policies','compliance','audit','risk','fraud','aml','kyc','identity','verification','verify','confirm','activate','reset','password','forgot','recover','recovery','unlock','lock','suspend','ban','report2','abuse','spam','phishing','malware','virus','threat','vuln','vulnerability','pentest','bug','bugs','issue','issues','ticket','tickets','incident','incidents','alert','alerts','notification','notifications','message','messages','inbox','outbox','sent','draft','trash','spam2','junk','archive2','folder','folders','label','labels','tag','tags','category2','search2','filter','sort','view','list','grid','table','chart2','dashboard2','widget','widgets','component','components','module','modules','plugin','plugins','theme','themes','template','templates','layout','layouts','design','designs','brand2','logo','logos','icon','icons','image2','images2','photo','photos','gallery','album','albums','video2','videos','audio2','music','song','songs','playlist','playlists','podcast2','episode','episodes','book','books','ebook','ebooks','course2','courses','lesson','lessons','quiz','quizzes','exam','exams','test2','tests','grade','grades','student','students','teacher','teachers','class','classes','school2','university','college','campus','library','libraries','museum','museums','event','events','conference','conferences','webinar','webinars','meetup','meetups','workshop','workshops','seminar','seminars','summit','summits','expo','expos','fair','fairs','show','shows','concert','concerts','festival','festivals','game','games','gaming','play','player','players','team2','teams','league','leagues','tournament','tournaments','match','matches','score','scores','stats','statistics','ranking','rankings','leaderboard','leaderboards'];
export async function subdomainsFromWordlist(domain) { return []; } // no guessing: CT + Wayback only
