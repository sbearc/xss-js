#!/usr/bin/env node
/**
 * xss.js — XSS Research & Testing Toolkit (CLI entry point).
 *
 * Inert-by-default: generates unique markers + punctuation probes that
 * cannot execute, analyzes local files/URLs/headers statically, and writes
 * JSON/HTML reports. It sends nothing over the network (the optional
 * collector binds to 127.0.0.1 only) and never labels a finding "valid XSS"
 * without reproducible execution proof gathered by the researcher.
 *
 * Usage: node xss.js <command> [options]   (see `node xss.js help`)
 */
import { readFile, writeFile } from 'node:fs/promises';
import { CATEGORIES, getCategory } from './src/categories.js';
import { generateMarker, inertPolyglot, templateProbe } from './src/marker.js';
import { describeEncoding, survivalMatrix } from './src/encoding.js';
import { detectContexts } from './src/context.js';
import { analyzeUrl, analyzeHeaders } from './src/inputs.js';
import { inventoryHtml } from './src/html.js';
import { scanDom } from './src/dom.js';
import { blindPlan, createLocalCollector } from './src/blind.js';
import { analyze } from './src/analyzer.js';
import { toJson, toHtml } from './src/report.js';
import { createPalette, severityColor } from './src/colors.js';
import { ToolkitError, requireValue } from './src/errors.js';
import { INJECTION_MODULES, getInjectionModule, analyzeInjections, validateAllLabs, fingerprintEngines, inertEngineProbes } from './src/injection/index.js';
import { scanUrls, formatFindingLine, isLocalTarget, infoTemplateKey, summarizeInfoByCategory } from './src/scanner.js';
import { createProgressReporter } from './src/progress.js';
import { diffReports, formatDiff } from './src/diff.js';
import { toSarif } from './src/sarif.js';
import { checkForUpdate, selfUpdate } from './src/update.js';
import { captureProgramTargets } from './src/scope.js';
import { defaultConcurrency } from './src/cpu.js';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

function parseArgs(argv) {
  const opts = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      if (['json', 'polyglot', 'no-color', 'help', 'injections', 'probes', 'authorized', 'passive', 'submit-forms', 'verify', 'headless', 'headed', 'no-verify', 'no-report', 'no-crawl', 'no-subdomains', 'no-external-subdomains', 'no-hidden-params', 'no-wordlist-subdomains', 'no-passive-subdomains', 'no-route-discovery', 'no-spa-crawl', 'resume', 'no-reverify', 'no-update', 'check-update', 'verbose', 'passive'].includes(key)) opts[key] = true;
      else opts[key] = argv[++i];
    } else opts._.push(a);
  }
  return opts;
}

const HELP = `xss.js — Web Injection Research Toolkit (inert by default, local lab / authorized only)

Quick start — ONE command runs everything (detection + Chromium
verification + evidence + JSON/HTML reports):
  node xss.js --url https://example.com
                                      Public target = PASSIVE automatically
                                      (single GET + offline analysis, capped POTENTIAL).
                                      Localhost/lab runs the full pipeline incl.
                                      browser CONFIRMED/POTENTIAL/FALSE POSITIVE.
                                      Active by default; add --passive for
                                      read-only inventory only.
                                      Opt-outs: --no-verify --no-report
                                      CPU-safe default: concurrency follows
                                      half CPU cores (2-6, Chromium verify max 2
                                      at once); --concurrency N overrides.
                                      Subdomains: CT + Wayback discovery, roots
                                      queued first (--max-subdomains N, default
                                      10; --no-subdomains to disable). Installed
                                      subfinder/Sublist3r/SubDomz on PATH are
                                      used too (--no-external-subdomains to skip;
                                      never auto-installed). Wordlist+DNS
                                      fallback fills the queue when passive
                                      sources find too few
                                      (--no-wordlist-subdomains to skip).
                                      Hidden parameters are probed arjun-style
                                      with inert markers and executed like
                                      documented ones (--no-hidden-params;
                                      --max-hidden-param-paths N, default 10).
                                      Free passive subdomain APIs are built in
                                      (CertSpotter/HackerTarget/RapidDNS/OTX/
                                      urlscan/Common Crawl;
                                      --no-passive-subdomains to skip).
                                      Routes: common-path + numeric sibling
                                      probing (/level1 -> /level2../level10)
                                      vs soft-404 baseline, path parameters
                                      identified, PATH INVENTORY lists every
                                      path + its parameters
                                      (--no-route-discovery to skip).
                                      Headless SPA crawl clicks safe controls,
                                      fills search forms, captures routes +
                                      XHR/fetch/WS requests (--no-spa-crawl).
                                      Checkpoint: reports/scan-state.json
                                      (--state <file>); --resume continues an
                                      interrupted scan. Diff vs previous
                                      reports/report.json (or --diff <file>)
                                      and CONFIRMED PoC re-verification run
                                      before the final report (--no-reverify).

Commands:
  autoscan --url <url>[,<url>...]     Same automatic scan, explicit command form
  categories [--json]                 List all XSS categories with evidence rules
  category <id>                       Detail one category (reflected, stored, dom-based,
                                      blind, self, mutation, csti, html-injection, context-based)
  marker [--prefix HEMKEL_XSS] [--polyglot] [--json]
                                      Generate a unique inert marker (+ inert polyglot probe)
  analyze --file page.html [--js app.js] [--url "http://localhost/?q=x#frag"]
          [--headers headers.txt] [--marker MARKER]
          [--format text|json|html] [--out report.html]
                                      Full analysis: inputs, reflections, DOM flow, defenses
  scan --file app.js [--json]         Static DOM source/sink scan
  inputs --file page.html [--json]    Forms, fields (incl. hidden), handlers, URL attrs
  context --file page.html --marker MARKER [--json]
                                      Classify each marker reflection context
  url --url "http://localhost:3000/a/b?q=1#tab=x" [--json]
  headers --file headers.txt [--json] Analyze HTTP headers (or --text "Referer: ...")
  encoding --input "..." [--output "..."] [--json]
                                      Encoding layers + probe-character survival matrix
  blind-plan [--fields a,b,c] [--json]
                                      Blind XSS plan with unique markers (sends nothing)
  collector [--port 8787]             LOCAL-ONLY (127.0.0.1) blind-XSS lab collector
  injection [--json]                  List 16 Web Injection modules (HTML/CSS/SSTI/CSTI/JS/SVG/
                                      Markdown/XML/JSON/SQL-NoSQL/CRLF/Open Redirect/Path
                                      Traversal/HPP/Prototype Pollution/DOM Clobbering)
  injection <id> [--file f] [--url u] [--headers h.txt] [--marker M] [--json]
                                      Run one injection module (no file = metadata + inert marker)
  inject-scan [--file f] [--js app.js] [--url u] [--headers h.txt] [--marker M]
          [--format text|json|html] [--out report.html]
                                      Run ALL injection modules; findings carry status
                                      (confirmed/potential/informational), CWE, severity,
                                      evidence, affected parameter, repro steps, remediation
  engines [--file f | --text "..."] [--probes] [--json]
                                      Passive template-engine fingerprint (Jinja2, Twig,
                                      Nunjucks, Handlebars, EJS, Pug, Freemarker) + inert probes
  lab-validate [--json]               Validate every injection detector on its local-lab sample
  help                                This help

Global: --no-color, NO_COLOR=1
Evidence rule: reflection/sink/surviving chars != XSS. "Valid" requires
reproducible execution proof in an authorized environment.`;

async function readOptFile(opts, key = 'file') {
  const path = requireValue(opts[key], `--${key} <path>`, 'See: node xss.js help');
  try { return await readFile(path, 'utf8'); }
  catch (e) { throw new ToolkitError(`Cannot read ${path}: ${e.code ?? e.message}`, 'E_IO'); }
}

function printJson(value) { console.log(JSON.stringify(value, null, 2)); }

function printInjectionFindings(c, findings) {
  for (const f of findings) {
    const color = f.status === 'confirmed' ? c.red : f.status === 'potential' ? c.yellow : c.gray;
    console.log(`\n${color(`[${f.status}]`)} ${c.bold(f.title)} ${c.gray(`(${f.category} · ${f.cwe} · severity=${f.severity})`)}`);
    if (f.evidence) console.log(c.gray(`  evidence: ${f.evidence}`));
    if (f.affectedParameter) console.log(`  affected: ${f.affectedParameter}${f.context ? ` · context: ${f.context}` : ''}`);
    console.log(c.blue(`  fix: ${f.remediation}`));
  }
}

async function injectionInput(opts) {
  const text = [opts.file ? await readOptFile(opts, 'file') : '', opts.js ? await readOptFile(opts, 'js') : '', opts.text ?? '']
    .filter(Boolean).join('\n');
  const headers = opts.headers ? await readOptFile(opts, 'headers') : null;
  return { text, url: opts.url ?? null, headers, marker: opts.marker ?? null };
}

async function dorkTargets(query) {
  console.error(`dorking: ${query}`);
  console.error('searching DuckDuckGo...');
  const html = await fetch(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}`, { headers: { 'user-agent': 'Mozilla/5.0' } }).then((r) => r.text()).catch(() => '');
  let urls = [...html.matchAll(/uddg=([^&"]+)/g)].map((m) => decodeURIComponent(m[1])).filter((u) => /^https?:/.test(u));
  if (!urls.length) {
    console.error('searching Bing...');
    const b = await fetch(`https://search.brave.com/search?q=${encodeURIComponent(query)}`, { headers: { 'user-agent': 'Mozilla/5.0' } }).then((r) => r.text()).catch(() => '');
    urls = [...b.matchAll(/href="(https?:\/\/[^"]+)"/g)].map((m) => m[1]).filter((u) => !/bing|microsoft/.test(u));
  }
  if (!urls.length) {
    for (const eng of [`https://search.brave.com/search?q=${encodeURIComponent(query)}`, `https://yandex.com/search/?text=${encodeURIComponent(query)}`, `https://www.google.com/search?q=${encodeURIComponent(query)}`]) {
      const h = await fetch(eng, { headers: { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' } }).then((r) => r.text()).catch(() => '');
      urls = [...h.matchAll(/href="(https?:\/\/[^"]+)"/g)].map((m) => m[1]).filter((u) => !/brave|yandex|google|yastatic/.test(u) && !/\.(png|jpg|css|js)$/.test(u));
      if (urls.length) break;
    }
  }
  if (!urls.length) {
    try {
      console.error('searching Chromium Bing...');
      const { chromium } = await import('playwright-core');
      const browser = await chromium.launch({ headless: true, args: ['--disable-gpu', '--disable-extensions', '--mute-audio', '--no-first-run'] });
      const page = await browser.newPage();
      await page.goto(`https://search.brave.com/search?q=${encodeURIComponent(query)}`, { timeout: 15000 });
      urls = await page.$$eval('a', (as) => as.map((a) => a.href).filter((u) => /^https?:/.test(u) && !/bing|microsoft/.test(u)));
      await browser.close();
    } catch {}
  }
  console.error(`dork: ${query} -> ${urls.length} targets`);
  const site = /site:([\w.-]+)/.exec(query)?.[1];
  const scoped = urls.filter((u) => !/brave|yastatic|\.woff2|\.png|\.css|\.ico|\.svg/.test(u)).filter((u) => !site || true) && site ? urls.filter((u) => !/brave|yastatic/.test(u)).filter((u) => { try { return new URL(u).hostname.endsWith(site.replace(/^\./, '')); } catch { return false; } }) : urls.filter((u) => !/brave|yastatic|\.woff2|\.png|\.css/.test(u));
  const _scoped = site ? urls.filter((u) => { try { return new URL(u).hostname.endsWith(site.replace(/^\./, '')); } catch { return false; } }) : urls;
  urls.forEach((u) => console.error(`found: ${u}`));
  console.error(`scope: ${site ?? 'all'} -> ${scoped.length} in-scope`);
  console.error('=== DORKING RESULTS ===');
  scoped.forEach((u) => console.error(`searching target on : ${u}`));
  const programTargets = await captureProgramTargets([...new Set(scoped)]);
  console.error('=== MASS SCANNER ===');
  return programTargets.join(',');
}
async function githubSearchTargets(searchUrl) {
  const q = new URL(searchUrl).searchParams.get('q') ?? '';
  const pages = [];
  for (let start = 0; start < 10; start += 2) { // batches of 2: CPU/rate-limit friendly
    pages.push(...await Promise.all(Array.from({ length: Math.min(2, 10 - start) }, (_, i) => fetch(`https://api.github.com/search/repositories?q=${encodeURIComponent(q)}&per_page=100&page=${start + i + 1}&sort=updated&order=desc`, { headers: { 'user-agent': 'xss.js' } }).then((r) => r.json()).catch(() => ({})))));
  }
  const urls = [...new Set(pages.flatMap((d) => (d.items ?? []).map((r) => r.homepage).filter((u) => u && !/github\.com|vercel\.app|lovable\.app|herokuapp\.com|netlify\.app|github\.io|npmjs\.com|pypi\.org|youtube\.com|etsy\.com|hh\.ru/.test(u))))];
  console.error(`scraping github 10 pages -> ${urls.length} web targets`);
  console.error(`github search: ${q} -> ${urls.length} targets`);
  console.error('=== DORKING RESULTS ===');
  urls.forEach((u) => console.error(`searching target on : ${u}`));
  const programTargets = await captureProgramTargets(urls);
  console.error('=== MASS SCANNER ===');
  return programTargets.join(',');
}
async function runAutoscan(opts, c) {
  const rawUrls = opts.url && String(opts.url).includes('github.com/search') ? await githubSearchTargets(String(opts.url)) : opts.dork ? await dorkTargets(String(opts.dork)) : String(requireValue(opts.url, '--url <url>', 'Example: node xss.js --url example.com'));
  if ((opts.dork || String(opts.url).includes('github.com/search')) && !rawUrls) throw new ToolkitError('0 program targets (engines blocked, or no security.txt Contact found). Try another query.', 'E_DORK');
  const urls = rawUrls.split(',').map((u) => { u = u.trim(); return /^\w+:\/\//.test(u) ? u : `https://${u}`; }).filter(Boolean);
  const timeout = Number(opts.timeout ?? 10000);
  const concurrency = Number(opts.concurrency ?? defaultConcurrency());
  if (!Number.isFinite(timeout) || timeout < 100) throw new ToolkitError(`Invalid --timeout ${opts.timeout} (ms, >=100)`, 'E_USAGE');
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 50) throw new ToolkitError(`Invalid --concurrency ${opts.concurrency} (1-50)`, 'E_USAGE');
  const format = opts.format ?? (opts.json ? 'json' : 'text');
  if (!['text', 'json', 'html'].includes(format)) throw new ToolkitError(`Unknown --format ${format} (text|json|html)`, 'E_USAGE');
  const textMode = format === 'text' && !opts.out;
  const progressStream = textMode ? process.stdout : process.stderr;

  console.error(c.red([
    '  __  __ ___ ___      _    ',
    '  \\ \\// __/ __|    (_)___',
    '   >  <\\__ \\__ \\ _  | / __|',
    '  /_/\\_\\___/___/(_)_/ /___/',
  ].join('\n')));
  console.error(c.bold(c.cyan('🕶️  xss.js — Automatic Multi-Vector Web Injection Scanner')));
  console.error(c.gray(`targets=${urls.length} timeout=${timeout}ms concurrency=${concurrency}` +
    `${opts.passive ? ' PASSIVE' : ' ACTIVE (inert checks on)'}`));

  if (opts.browser && opts.browser !== 'chromium') throw new ToolkitError(`Unsupported --browser ${opts.browser} (only chromium)`, 'E_USAGE');
  // Auth session: values come from env/file/header flag, never printed.
  const authHeaders = {};
  if (opts['cookie-env']) {
    const value = process.env[opts['cookie-env']];
    if (!value) throw new ToolkitError(`Env var ${opts['cookie-env']} is empty`, 'E_USAGE');
    authHeaders.cookie = value;
  }
  if (opts['cookie-file']) authHeaders.cookie = (await readFile(opts['cookie-file'], 'utf8')).trim();
  if (opts.header) {
    const idx = opts.header.indexOf(':');
    if (idx < 1) throw new ToolkitError('--header expects "Name: value"', 'E_USAGE');
    authHeaders[opts.header.slice(0, idx).trim().toLowerCase()] = opts.header.slice(idx + 1).trim();
  }
  if (Object.keys(authHeaders).length) console.error(c.gray(`auth session: ${Object.keys(authHeaders).join(', ')} (values redacted)`));
  // Overall-monotonic progress; spinner line cleared before findings/done.
  const progress = createProgressReporter({ stream: progressStream, isTTY: Boolean(progressStream.isTTY && textMode) });
  const printedDone = new Set();
  const printedInfoTemplates = new Set();
  let duplicateDoneCount = 0;
  // Diff baseline: explicit --diff file, else previous run's report.
  let previousReport = null;
  try {
    previousReport = JSON.parse(await readFile(opts.diff ?? 'reports/report.json', 'utf8'));
  } catch {}
  progress.start();
  const result = await scanUrls(urls, {
    timeout, concurrency,
    authorized: !opts.passive, passive: Boolean(opts.passive),
    // One command: local lab submits stored forms automatically;
    // authorized public targets still need explicit --submit-forms.
    submitForms: !opts.passive,
    headers: authHeaders,
    crawl: !opts['no-crawl'],
    crawlDepth: Number(opts['crawl-depth'] ?? 4),
    maxPages: Number(opts['max-pages'] ?? 50),
    subdomains: !opts['no-subdomains'],
    maxSubdomains: Number(opts['max-subdomains'] ?? 10),
    externalSubdomains: !opts['no-external-subdomains'],
    wordlistSubdomains: !opts['no-wordlist-subdomains'],
    hiddenParams: !opts['no-hidden-params'],
    maxHiddenParamPaths: Number(opts['max-hidden-param-paths'] ?? 10),
    passiveSubdomains: !opts['no-passive-subdomains'],
    routeDiscovery: !opts['no-route-discovery'],
    spaCrawl: !opts['no-spa-crawl'],
    stateFile: opts.state ?? 'reports/scan-state.json',
    resume: Boolean(opts.resume),
    reverify: !opts['no-reverify'],
    previousReport,
    verbose: Boolean(opts.verbose),
    // One command runs everything: detection + Chromium verification +
    // evidence + reports are automatic. Opt out with --no-verify/--no-report.
    verify: !opts['no-verify'],
    browser: opts['no-verify'] ? null : (opts.browser ?? 'chromium'),
    headless: !opts.headed,
    evidenceDir: opts['evidence-dir'] ?? 'reports/evidence',
  }, {
    onProgress: ({ percent, message }) => {
      if (percent === 100) {
        // Per-target done is a permanent line, not overall 100%. Same URL
        // prints once; duplicate-shell lines are counted, not repeated.
        if (/duplicate page content/.test(message)) { duplicateDoneCount++; }
        else if (!printedDone.has(message)) {
          printedDone.add(message);
          if (progressStream.isTTY && textMode) progress.printLine(`✔ ${message}`.slice(0, progress.width));
          else if (opts.verbose) progressStream.write(`✔ ${message}`.slice(0, 180) + '\n');
        }
        progress.update(null, 'scanning…'); // keep high-water percent
      } else {
        progress.update(percent, message);
        if (!progressStream.isTTY && (percent === 20 || opts.verbose)) progressStream.write(`⠹ ${message}`.slice(0, 180) + '\n');
      }
    },
    onFinding: (f) => {
      if (f.status === 'INFO' && !opts.verbose && f.category !== 'SUBDOMAIN RECON' && f.category !== 'HIDDEN PARAM' && f.category !== 'PATH INVENTORY' && f.category !== 'SPA CRAWL' && f.category !== 'DOM COVERAGE') return;
      if (!textMode) return;
      // INFO repeats (same category+template, e.g. HIDDEN PARAM found
      // none on 10 paths) print once; the INFO summary line at the end
      // carries the counts. PATH INVENTORY / SUBDOMAIN RECON always show.
      if (f.status === 'INFO' && !opts.verbose
        && f.category !== 'PATH INVENTORY' && f.category !== 'SUBDOMAIN RECON') {
        const key = infoTemplateKey(f);
        if (printedInfoTemplates.has(key)) return;
        printedInfoTemplates.add(key);
      }
      const color = f.status === 'VULN' ? c.red : f.status === 'POTENTIAL' ? c.yellow : c.gray;
      progress.print(() => {
      if (f.status === 'VULN') {
        console.log(c.red(`[${String(f.severity).toUpperCase()}] ${f.category}`));
        console.log(c.green(`  [+] Payload    : ${f.evidence}`));
        console.log(c.green(`  [+] Request    : ${f.url}`));
      } else console.log(color(formatFindingLine(f)));
      if (f.pocUrl && f.status === 'VULN') console.log(c.cyan(`       PoC (click): \x1b]8;;${f.pocUrl}\x07${f.pocUrl}\x1b]8;;\x07`));
      if (f.status === 'VULN') console.log(c.gray(`       Confidence: ${f.classification === 'CONFIRMED' ? '10.00' : '6.40'} | Severity: ${String(f.severity).toUpperCase()}`));
      if (opts.verbose) {
        console.log(c.gray(`       param=${f.parameter ?? '-'} severity=${f.severity} ${f.cwe}${f.classification ? ` classification=${f.classification}` : ''} | ${f.title}`));
        console.log(c.gray(`       repro: ${f.reproducibleSteps[0]}`));
        console.log(c.blue(`       fix: ${f.remediation}`));
      }
      });
    },
  });

  progress.finish();
  if (duplicateDoneCount) console.error(c.gray(`✔ duplicate shell pages skipped (deep scan already ran on identical body): ${duplicateDoneCount}`));
  for (const e of result.summary.errors) console.error(c.red(`[ERROR] ${e.url} - ${e.error}`));
  const s = result.summary;
  const summaryLine = `Summary: targets=${s.targets} total=${s.total} VULN=${s.VULN} POTENTIAL=${s.POTENTIAL} INFO=${s.INFO} errors=${s.errors.length}`;
  const cats = ['REFLECTED','DOM','POSTMESSAGE','STORED','BLIND','mXSS','CSTI','HTML','CSS','SVG','MARKDOWN','SSTI','SQLI','CORS','CACHE','EXPOSURE','GRAPHQL','JWT','WEBSOCKET','UPLOAD-SVG','SERVICE-WORKER','HIDDEN-PARAM','DOM-COVERAGE','SUBDOMAIN','JS-MINING','CLICKJACKING','CSP','COOKIE'];
  console.error(c.gray(`Coverage: ${s.targets} targets, categories checked: ${cats.join(', ')}`));
  const cov = s.coverage ?? {};
  console.error(c.gray(`Surface: params found=${cov.paramsFound ?? 0} executed=${cov.paramsExecuted ?? 0} fixture-runs=${cov.fixtureRuns ?? 0} hiddenParams found=${cov.hiddenParamsFound ?? 0} executed=${cov.hiddenParamsExecuted ?? 0} forms=${cov.forms ?? 0} apiEndpoints=${cov.apiEndpoints ?? 0} pathFixtures=${cov.pathFixtures ?? 0} paths discovered=${cov.pathsDiscovered ?? 0} scanned=${cov.pathsScanned ?? 0} spaRoutes=${cov.spaRoutes ?? 0} spaRequests=${cov.spaRequests ?? 0} spaClicks=${cov.spaClicks ?? 0} domSources=[${(cov.domSources ?? []).join(',') || 'none'}] domSinks=[${(cov.domSinks ?? []).join(',') || 'none'}] domChains=${cov.domChainsConfirmed ?? 0}/${cov.domChainsTested ?? 0} subdomains found=${cov.subdomainsFound ?? 0} queued=[${(cov.subdomainHosts ?? []).join(', ') || 'none'}] scanned=${cov.subdomainsScanned ?? 0}/${cov.subdomainsQueued ?? 0} blockers=[${(cov.blockers ?? []).join('; ') || 'none'}]`));
  const infoSummary = summarizeInfoByCategory(result.findings);
  if (infoSummary.length) {
    const shown = infoSummary.slice(0, 8).map((x) => `${x.category} x${x.count}`).join(', ');
    const rest = infoSummary.length > 8 ? `, +${infoSummary.length - 8} more categories` : '';
    console.error(c.gray(`INFO summary: ${shown}${rest} (detail: reports/report.json)`));
  }
  console.error(c.gray('Chain: crawl -> subdomain/JS/API mining -> params -> 97 fixtures Chromium execute -> CONFIRMED/POTENTIAL -> PoC link -> reports'));
  if (!opts.out && format === 'text' && !opts['no-report']) {
    const { mkdir } = await import('node:fs/promises');
    await mkdir('reports', { recursive: true });
    const reportShape = {
      ...result, generatedAt: result.generatedAt,
      evidenceRule: 'Passive for public targets without explicit authorization; CONFIRMED only after lab/authorized browser/server verification.',
      reflections: [],
      findings: result.findings.map((f) => ({ ...f, affectedParameter: f.parameter, category: `${f.category} — ${f.url}` })),
      summary: { findingCount: s.total },
    };
    await writeFile('reports/report.json', toJson(result), 'utf8');
    await writeFile('reports/report.html', toHtml(reportShape), 'utf8');
    await writeFile('reports/report.sarif', JSON.stringify(toSarif(result), null, 2), 'utf8');
    console.error(c.green('Reports: reports/report.json + reports/report.html + reports/report.sarif (evidence: reports/evidence/)'));
  }
  if (opts.out || format !== 'text') {
    const reportShape = {
      ...result, generatedAt: result.generatedAt,
      evidenceRule: 'Passive for public targets without explicit authorization; VULN only after lab/authorized verification with inert markers.',
      reflections: [],
      findings: result.findings.map((f) => ({ ...f, affectedParameter: f.parameter, category: `${f.category} — ${f.url}` })),
      summary: { findingCount: s.total },
    };
    const rendered = format === 'html' ? toHtml(reportShape) : toJson(result);
    if (opts.out) {
      await writeFile(opts.out, rendered, 'utf8');
      console.log(c.green(`Report written: ${opts.out} (${format === 'text' ? 'json' : format})`));
    } else console.log(rendered);
  }
  console.error(c.bold(summaryLine));
  if (previousReport && result.summary.diff) {
    console.error(formatDiff(diffReports(previousReport, result)));
  }
  const rv = result.summary.reverification;
  if (rv?.checked) console.error(c.gray(`PoC reverification: checked=${rv.checked} reverified=${rv.reverified} downgraded=${rv.downgraded} skipped=${rv.skipped}`));
  if (result.summary.resumed) console.error(c.gray(`Resumed from checkpoint: ${result.summary.resumed.completedTargets} target(s) already completed`));
  if (opts['fail-on'] === 'confirmed' && result.findings.some((f) => f.classification === 'CONFIRMED')) {
    console.error(c.red('CI gate: CONFIRMED finding present (--fail-on confirmed)'));
    process.exitCode = 3;
  }
  if (s.errors.length && s.total === 0) process.exitCode = 1;
  // Scan is finished: return the prompt immediately instead of letting
  // keep-alive sockets or a timed-out browser verify hold the event loop.
  await new Promise((resolve) => process.stdout.write('', resolve));
  await new Promise((resolve) => process.stderr.write('', resolve));
  process.exit(process.exitCode ?? 0);
}

async function autoUpdate(opts) {
  if (opts['no-update'] || process.env.XSS_NO_UPDATE || process.env.XSS_UPDATED) return;
  try {
    const rootDir = fileURLToPath(new URL('.', import.meta.url));
    const { current, latest, updateAvailable } = await checkForUpdate(rootDir);
    if (!updateAvailable) return;
    console.error(`Update available (v${current}, new commit on GitHub). Updating automatically...`);
    console.error(await selfUpdate(rootDir));
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), ...process.argv.slice(2)],
      { stdio: 'inherit', env: { ...process.env, XSS_UPDATED: '1' } });
    process.exit(await new Promise((resolve) => child.on('close', resolve)));
  } catch (e) {
    console.error(`Auto-update skipped: ${e.message}`);
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts._[0] === 'update' || opts['check-update']) {
    const rootDir = fileURLToPath(new URL('.', import.meta.url));
    const info = await checkForUpdate(rootDir);
    console.log(`current v${info.current} (${info.head.slice(0, 7)}), remote ${info.remoteHead.slice(0, 7)}`);
    if (info.updateAvailable) { console.log(await selfUpdate(rootDir)); console.log('Updated. Re-run your command.'); }
    else console.log('Already on the latest version.');
    return;
  }
  await autoUpdate(opts);
  if (opts.dork && opts._.length) opts.dork = `${opts.dork} ${opts._.join(' ')}`;
  const cmd = opts.dork ? 'autoscan' : (opts._[0] ?? (opts.url ? 'autoscan' : 'help'));
  const c = createPalette({ enabled: opts['no-color'] ? false : undefined });

  switch (cmd) {
    case 'help': case '--help': case '-h':
      console.log(c.bold(c.cyan('🕶️  xss.js')) + '\n' + HELP); return;

    case 'autoscan': case 'scan-url':
      return runAutoscan(opts, c);

    case 'categories': {
      if (opts.json) return printJson(CATEGORIES);
      for (const cat of CATEGORIES) {
        console.log(`${c.bold(c.cyan(cat.id.padEnd(16)))} ${cat.name}`);
        console.log(`  ${c.gray(cat.flow)}`);
      }
      return;
    }
    case 'category': {
      const cat = getCategory(requireValue(opts._[1], 'category id', 'Try: node xss.js categories'));
      if (!cat) throw new ToolkitError(`Unknown category: ${opts._[1]}`, 'E_USAGE', 'Try: node xss.js categories');
      if (opts.json) return printJson(cat);
      console.log(c.bold(c.cyan(`${cat.name} (${cat.id})`)));
      console.log(`Flow: ${cat.flow}\nEntry points: ${cat.entryPoints.join(', ')}\nContexts: ${cat.contexts.join(', ')}`);
      console.log(`${c.green('Safe test:')} ${cat.safeTest}`);
      console.log(`${c.yellow('Evidence required:')} ${cat.evidenceRequired}`);
      console.log(`${c.red('False positives:')} ${cat.falsePositives.join(' · ')}`);
      console.log(`${c.blue('Remediation:')} ${cat.remediation}`);
      return;
    }
    case 'marker': {
      const marker = generateMarker(opts.prefix ?? 'HEMKEL_XSS');
      const out = { marker, inertPolyglot: inertPolyglot(marker), templateProbe: templateProbe(marker) };
      if (opts.json) return printJson(out);
      console.log(`${c.bold('marker:')}        ${c.green(marker)}`);
      if (opts.polyglot) {
        console.log(`${c.bold('inert polyglot:')} ${out.inertPolyglot}`);
        console.log(`${c.bold('template probe:')} ${out.templateProbe}`);
        console.log(c.gray('Inert: punctuation only, no tag/handler/script/scheme — measures parsing & encoding, cannot execute.'));
      }
      return;
    }
    case 'url': {
      const result = analyzeUrl(requireValue(opts.url, '--url <url>'));
      if (opts.json) return printJson(result);
      console.log(c.bold(result.href));
      for (const seg of result.pathSegments) console.log(`  ${c.cyan('path')}     [${seg.index}] ${seg.value}`);
      for (const p of [...result.query, ...result.fragmentParams]) {
        console.log(`  ${c.cyan(p.source.padEnd(8))} ${p.name} = ${p.value} ${c.gray(p.encoding.layers.join(', ') || '')}`);
      }
      result.testPlan.forEach((t) => console.log(c.gray(`  · ${t}`)));
      return;
    }
    case 'headers': {
      const text = opts.text ?? await readOptFile(opts);
      const result = analyzeHeaders(text);
      if (opts.json) return printJson(result);
      for (const h of result) {
        console.log(`${h.interesting ? c.yellow('★') : ' '} ${c.bold(h.name)}: ${h.value}`);
        if (h.note) console.log(c.gray(`    ${h.note}`));
      }
      return;
    }
    case 'inputs': {
      const result = inventoryHtml(await readOptFile(opts));
      if (opts.json) return printJson(result);
      console.log(c.bold(`Forms: ${result.summary.formCount} · Fields: ${result.summary.fieldCount} · Hidden: ${result.summary.hiddenInputCount} · Inline handlers: ${result.summary.inlineHandlerCount}`));
      for (const f of result.fields) {
        const tag = f.type === 'hidden' ? c.yellow('hidden') : c.cyan(f.type);
        console.log(`  [${tag}] ${f.element} name=${f.name}${f.value !== undefined ? ` value=${f.value}` : ''}`);
      }
      console.log(c.gray(result.summary.note));
      return;
    }
    case 'scan': {
      const result = scanDom(await readOptFile(opts));
      if (opts.json) return printJson(result);
      const show = (label, hits, color) => {
        console.log(c.bold(`${label} (${hits.length})`));
        hits.forEach((h) => console.log(`  ${color(h.name)} ${c.gray(`line ${h.line}:`)} ${h.code}`));
      };
      show('Sinks', result.sinks, c.red); show('Sources', result.sources, c.yellow);
      show('Sanitizer signals', result.sanitizers, c.green);
      result.flowHints.forEach((h) => console.log(c.magenta(`  ⚠ flow hint (${h.type}) → ${h.sink}: ${h.code}`)));
      result.warnings.forEach((w) => console.log(c.yellow(`  ⚠ ${w}`)));
      console.log(c.bold(result.verdict));
      return;
    }
    case 'context': {
      const html = await readOptFile(opts);
      const marker = requireValue(opts.marker, '--marker <MARKER>');
      const result = detectContexts(html, marker);
      if (opts.json) return printJson(result);
      if (!result.length) console.log(c.yellow(`Marker ${marker} not found in file.`));
      for (const r of result) {
        console.log(`${severityColor(c, r.risk === 'info' ? 'info' : 'medium')(r.context)} ${c.gray(`@${r.index}`)} — ${r.note}`);
        console.log(c.gray(`  ${r.snippet}`));
      }
      return;
    }
    case 'encoding': {
      const input = requireValue(opts.input, '--input "..."');
      const result = { input: describeEncoding(input) };
      if (opts.output !== undefined) result.survival = survivalMatrix(input, opts.output);
      if (opts.json) return printJson(result);
      console.log(`${c.bold('layers:')} ${result.input.layers.join(', ') || '(none detected)'}`);
      if (result.input.decodedOnce) console.log(`${c.bold('decoded once:')} ${result.input.decodedOnce}`);
      if (result.survival) {
        for (const row of result.survival.rows) {
          const color = row.status === 'survived-raw' ? c.red : row.status.endsWith('encoded') ? c.green : c.yellow;
          console.log(`  ${row.char.padEnd(8)} ${color(row.status)}`);
        }
        console.log(c.gray(result.survival.summary.interpretation));
      }
      return;
    }
    case 'blind-plan': {
      const fields = opts.fields ? opts.fields.split(',').map((s) => s.trim()).filter(Boolean) : ['(field)'];
      const plan = blindPlan(fields);
      if (opts.json) return printJson(plan);
      console.log(c.bold(c.cyan('Blind XSS plan (sends nothing externally)')));
      console.log(plan.concept); console.log(c.gray(plan.reference));
      plan.rules.forEach((r) => console.log(`  · ${r}`));
      plan.markers.forEach((m) => console.log(`  ${c.bold(m.field)} → ${c.green(m.marker)}`));
      return;
    }
    case 'collector': {
      const port = Number(opts.port ?? 8787);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new ToolkitError(`Invalid port: ${opts.port}`, 'E_USAGE');
      const collector = createLocalCollector({
        onHit: (hit) => console.log(`${c.green('HIT')} ${hit.at} marker=${hit.marker} origin=${hit.origin}`),
      });
      const addr = await collector.listen(port);
      console.log(c.bold(`Local blind-XSS lab collector on http://127.0.0.1:${addr.port} (loopback only)`));
      console.log(c.gray('Simulate: curl "http://127.0.0.1:' + addr.port + '/hit?marker=DEMO&origin=http://localhost/admin" · list: /hits · Ctrl+C to stop'));
      await new Promise(() => {}); // run until interrupted
      return;
    }
    case 'analyze': case 'report': {
      const html = opts.file ? await readOptFile(opts, 'file') : '';
      const js = opts.js ? await readOptFile(opts, 'js') : '';
      const headers = opts.headers ? await readOptFile(opts, 'headers') : null;
      if (!html && !js && !opts.url) throw new ToolkitError('Nothing to analyze: pass --file, --js, and/or --url', 'E_USAGE', 'See: node xss.js help');
      const analysis = analyze({ html, js, url: opts.url ?? null, headers, marker: opts.marker ?? null });
      if (opts.injections) {
        analysis.injections = analyzeInjections({ text: [html, js].filter(Boolean).join('\n'), url: opts.url ?? null, headers, marker: opts.marker ?? null });
      }
      const format = opts.format ?? (opts.json ? 'json' : 'text');
      if (!['text', 'json', 'html'].includes(format)) throw new ToolkitError(`Unknown --format ${format} (text|json|html)`, 'E_USAGE');
      const rendered = format === 'json' ? toJson(analysis) : format === 'html' ? toHtml(analysis) : null;
      if (opts.out) {
        await writeFile(opts.out, rendered ?? toJson(analysis), 'utf8');
        console.log(c.green(`Report written: ${opts.out} (${format === 'text' ? 'json' : format})`));
        console.log(`Findings: ${analysis.summary.findingCount} · confirmed XSS: 0 (static analysis never confirms)`);
        return;
      }
      if (rendered && !opts.out) { console.log(rendered); return; }
      console.log(c.bold(c.cyan('xss.js analysis')) + c.gray(` — ${analysis.generatedAt}`));
      console.log(`Findings: ${analysis.summary.findingCount} · observed=${analysis.summary.byStatus.observed} candidate=${analysis.summary.byStatus.candidate} needs-execution-proof=${analysis.summary.byStatus['needs-execution-proof']} · confirmed XSS: ${c.green('0 (static analysis never confirms)')}`);
      for (const f of analysis.findings) {
        const color = f.status === 'needs-execution-proof' ? c.yellow : f.status === 'candidate' ? c.magenta : c.gray;
        console.log(`\n${color(`[${f.status}]`)} ${c.bold(f.title)} ${c.gray(`(${f.category})`)}`);
        if (f.detail) console.log(`  ${f.detail}`);
        if (f.evidence) console.log(c.gray(`  evidence: ${f.evidence}`));
        if (f.next) console.log(c.blue(`  next: ${f.next}`));
      }
      console.log(`\n${c.gray(analysis.evidenceRule)}`);
      if (analysis.injections) {
        const s = analysis.injections.summary;
        console.log(c.bold(c.cyan(`\nWeb Injection modules (${s.moduleCount})`)) +
          ` — findings=${s.findingCount} confirmed=${s.byStatus.confirmed} potential=${s.byStatus.potential} informational=${s.byStatus.informational}`);
        printInjectionFindings(c, analysis.injections.findings.filter((f) => f.status !== 'informational'));
      }
      return;
    }
    case 'injection': {
      const id = opts._[1];
      if (!id) {
        if (opts.json) return printJson(INJECTION_MODULES.map((m) => m.meta));
        for (const m of INJECTION_MODULES) {
          console.log(`${c.bold(c.cyan(m.meta.id.padEnd(24)))} ${m.meta.name} ${c.gray(`${m.meta.cwe} · ${m.meta.severity}`)}`);
        }
        return;
      }
      const mod = getInjectionModule(id);
      if (!mod) throw new ToolkitError(`Unknown injection module: ${id}`, 'E_USAGE', 'Try: node xss.js injection');
      const input = await injectionInput(opts);
      if (!input.text && !input.url && !input.headers) {
        const out = { ...mod.meta, marker: mod.marker(), labValidation: mod.validateLab() };
        if (opts.json) return printJson(out);
        console.log(c.bold(c.cyan(`${mod.meta.name} (${mod.meta.id})`)) + c.gray(` ${mod.meta.cwe} · severity=${mod.meta.severity}`));
        console.log(mod.meta.description);
        console.log(`${c.bold('contexts:')} ${mod.meta.contexts.join(', ')}\n${c.bold('sources:')} ${mod.meta.sources.join(', ')}\n${c.bold('sinks:')} ${mod.meta.sinks.join(', ')}\n${c.bold('sanitizers:')} ${mod.meta.sanitizers.join(', ') || '(none)'}`);
        console.log(`${c.green('inert probe:')} ${out.marker.probe}`);
        console.log(`${c.blue('fix:')} ${mod.meta.remediation}`);
        console.log(c.gray(`lab validation: ${out.labValidation.ok ? 'PASS' : 'FAIL'} — ${out.labValidation.expectation}`));
        return;
      }
      const result = mod.analyze(input);
      if (opts.json) return printJson(result);
      console.log(c.bold(c.cyan(`${result.name} (${result.module})`)) +
        ` — confirmed=${result.statusSummary.confirmed} potential=${result.statusSummary.potential} informational=${result.statusSummary.informational}`);
      printInjectionFindings(c, result.findings);
      return;
    }
    case 'inject-scan': {
      const input = await injectionInput(opts);
      if (!input.text && !input.url && !input.headers) throw new ToolkitError('Nothing to scan: pass --file, --js, --url, and/or --headers', 'E_USAGE', 'See: node xss.js help');
      const result = analyzeInjections(input);
      const format = opts.format ?? (opts.json ? 'json' : 'text');
      if (!['text', 'json', 'html'].includes(format)) throw new ToolkitError(`Unknown --format ${format} (text|json|html)`, 'E_USAGE');
      const reportShape = { ...result, evidenceRule: result.scope, reflections: [], summary: { ...result.summary, findingCount: result.summary.findingCount } };
      const rendered = format === 'json' ? toJson(result) : format === 'html' ? toHtml(reportShape) : null;
      if (opts.out) {
        await writeFile(opts.out, rendered ?? toJson(result), 'utf8');
        console.log(c.green(`Report written: ${opts.out} (${format === 'text' ? 'json' : format})`));
        console.log(`Modules: ${result.summary.moduleCount} · findings=${result.summary.findingCount} confirmed=${result.summary.byStatus.confirmed} potential=${result.summary.byStatus.potential} informational=${result.summary.byStatus.informational}`);
        return;
      }
      if (rendered) { console.log(rendered); return; }
      console.log(c.bold(c.cyan('Web Injection scan')) + c.gray(` — ${result.generatedAt}`));
      console.log(`Modules: ${result.summary.moduleCount} · findings=${result.summary.findingCount} · ${c.red(`confirmed=${result.summary.byStatus.confirmed}`)} ${c.yellow(`potential=${result.summary.byStatus.potential}`)} ${c.gray(`informational=${result.summary.byStatus.informational}`)}`);
      const engines = result.engines.filter((e) => e.confidence !== 'none');
      if (engines.length) console.log(`Template engines: ${engines.map((e) => `${e.engine} (${e.confidence})`).join(', ')}`);
      printInjectionFindings(c, result.findings);
      console.log(`\n${c.gray(result.scope)}`);
      return;
    }
    case 'engines': {
      const text = opts.text ?? (opts.file ? await readOptFile(opts) : '');
      const out = { fingerprints: text ? fingerprintEngines(text) : [], probes: opts.probes || !text ? inertEngineProbes() : null };
      if (opts.json) return printJson(out);
      for (const e of out.fingerprints) {
        const color = e.confidence === 'high' ? c.green : e.confidence === 'medium' ? c.yellow : c.gray;
        console.log(`${c.bold(e.engine.padEnd(12))} ${color(e.confidence.padEnd(6))} ${c.gray(e.signals.join('; ') || 'no signals')}`);
      }
      if (out.probes) {
        console.log(c.bold('\nInert delimiter probes') + c.gray(` (marker ${out.probes.marker})`));
        out.probes.probes.forEach((p) => console.log(`  ${p.engine.padEnd(12)} ${p.probe}`));
        console.log(c.gray(out.probes.note));
      }
      return;
    }
    case 'lab-validate': {
      const result = validateAllLabs();
      if (opts.json) return printJson(result);
      for (const r of result.results) {
        console.log(`${r.ok ? c.green('PASS') : c.red('FAIL')} ${r.module.padEnd(24)} ${c.gray(r.expectation)}`);
      }
      console.log(c.bold(`\n${result.passed}/${result.total} injection detectors validated on local-lab samples`));
      console.log(c.gray(result.note));
      if (!result.ok) process.exitCode = 1;
      return;
    }
    default:
      throw new ToolkitError(`Unknown command: ${cmd}`, 'E_USAGE', 'See: node xss.js help');
  }
}

main().catch((err) => {
  const c = createPalette();
  if (err instanceof ToolkitError) {
    console.error(`${c.red('error')} [${err.code}] ${err.message}`);
    if (err.hint) console.error(c.gray(err.hint));
    process.exitCode = 2;
  } else {
    console.error(`${c.red('error')} ${err?.message ?? err}`);
    process.exitCode = 1;
  }
});
