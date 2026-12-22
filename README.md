# xss.js — Web Injection Research Toolkit 🕶️

XSS (9 categories) + 16 Web Injection modules: HTML, CSS, SSTI, CSTI, JavaScript, SVG, Markdown, XML, JSON, SQL/NoSQL (detection), CRLF, Open Redirect, Path Traversal (detection), HTTP Parameter Pollution, Prototype Pollution (detection), DOM Clobbering — plus passive template-engine fingerprinting (Jinja2, Twig, Nunjucks, Handlebars, EJS, Pug, Freemarker).

Modular, **inert-by-default** Node.js toolkit for XSS research in local labs
and authorized testing. Zero dependencies (Node ≥ 18).

## Safety model (read first)

- Generates **unique inert markers** and a punctuation-only **inert polyglot
  probe** — no tag names, no event handlers, no script, no URL schemes.
  It measures parsing/encoding behavior; it cannot execute anywhere.
- **Sends nothing over the network.** The optional blind-XSS collector binds
  to `127.0.0.1` only, for local simulation, and logs marker + origin path
  only (never cookies/DOM).
- Blind XSS concept reference: <https://xss.report/c/mag> illustrates the
  external-collector pattern. This toolkit never sends payloads or callbacks
  to it or any third party. Use only collectors you own, only in scope.
- **Evidence discipline:** reflection, a DOM sink, or a surviving character
  is *not* XSS. Findings are capped at `observed` / `candidate` /
  `needs-execution-proof`. "Valid" requires reproducible execution proof in
  an authorized environment (your lab / in-scope test account), with the
  storing/reflecting request and render context captured.

## Quick start — one command

```bash
node xss.js --url https://example.com
```

That single command runs everything: inventory, all XSS categories, all 16
injection modules, CSP/origin/reachability analysis, and — for localhost/lab
targets (or `--authorized` targets you may test actively) — Playwright
Chromium verification with CONFIRMED/POTENTIAL/FALSE POSITIVE classification,
evidence in `reports/evidence/`, and reports in `reports/report.json` +
`reports/report.html`. Public targets without authorization are passive-only
automatically. Opt out with `--no-verify` / `--no-report`.

## Advanced: individual modules

```bash
node xss.js --url https://example.com   # automatic integrated scan (passive for public)
node xss.js --url http://127.0.0.1:31337/?q=test   # local lab: inert checks + VULN verification
node examples/vulnerable-lab.js 31337   # start the local vulnerable lab
node xss.js --help
node xss.js categories
node xss.js category blind
node xss.js marker --polyglot
node xss.js analyze --file examples/lab.html --url "http://localhost:3000/search?q=demo#tab=profile" --marker HEMKEL_XSS_MARKER_DEMO
node xss.js analyze --file examples/lab.html --marker HEMKEL_XSS_MARKER_DEMO --format html --out reports/report.html
node xss.js analyze --file examples/lab.html --marker HEMKEL_XSS_MARKER_DEMO --format json --out reports/report.json
node xss.js scan --file examples/lab.js
node xss.js inputs --file examples/lab.html
node xss.js context --file examples/lab.html --marker HEMKEL_XSS_MARKER_DEMO
node xss.js url --url "http://localhost:3000/a/b?q=%3Cdemo%3E#tab=profile&x=1"
node xss.js encoding --input 'MARKER " < >' --output 'MARKER &quot; &lt; &gt;'
node xss.js blind-plan --fields name,comment,user-agent
node xss.js collector --port 8787   # local-only lab collector
node xss.js injection               # list 16 injection modules
node xss.js injection ssti          # module detail + inert probe + lab validation
node xss.js inject-scan --file examples/injection-lab.js --url "http://localhost:3000/login?next=https://example.invalid/&role=user&role=admin"
node xss.js inject-scan --file examples/injection-lab.js --format html --out reports/injection-report.html
node xss.js engines --file app.py   # passive template-engine fingerprint
node xss.js engines --probes        # inert delimiter probes per engine
node xss.js lab-validate            # validate all 16 detectors on local-lab samples
node xss.js analyze --file examples/lab.html --marker HEMKEL_XSS_MARKER_DEMO --injections
npm test
```

Colored output on TTY; `--no-color` or `NO_COLOR=1` disables. `--json` on
most commands for scripting. Exit codes: `0` ok, `2` usage/IO error, `1` other.


## Architecture

```
xss.js            CLI (thin: parse args, dispatch, render)
src/
  categories.js   9 XSS categories: flow, entry points, safe test, evidence, FP, fix
  marker.js       inert marker / polyglot / template probe generation
  encoding.js     encoding layers + probe-character survival matrix
  context.js      reflection context detection (html/attr/url/script/style/…)
  inputs.js       URL (path/query/fragment) + HTTP header inventory
  html.js         forms, fields incl. hidden inputs, handlers, URL attributes
  dom.js          static DOM source/sink/sanitizer scan + flow hints
  filters.js      CSP analysis + sanitizer/defense signal detection
  blind.js        blind-XSS plan + 127.0.0.1-only lab collector
  analyzer.js     orchestration; caps finding status (never "confirmed")
  report.js       JSON + standalone HTML report (fully escaped)
  colors.js       ANSI palette (TTY/NO_COLOR aware)
  errors.js       typed errors with codes + hints
  index.js        public API for programmatic use
  injection/      16 category modules + base framework + template-engines.js
                  (each: contexts, sources, sinks, sanitizers, inert probe,
                   local-lab sample, CWE/severity/remediation)
test/             node:test suite (every module + CLI smoke tests)
docs/             CATEGORIES.md, MODULES.md
examples/         local lab page + JS sample with inert marker
```

Programmatic use:

```js
import { analyze, generateMarker, inertPolyglot } from './src/index.js';
const marker = generateMarker();
console.log(marker, inertPolyglot(marker));
console.log(analyze({ html, url, marker }).summary);
```

## Workflow the toolkit supports

1. **Inventory** inputs (`url`, `inputs`, `headers`) — query, fragment, path,
   hidden fields, headers worth a marker check.
2. **Plant** one inert marker per input (own lab / authorized scope only).
3. **Map reflections** to contexts (`context`, `analyze`) and measure
   character survival per context (`encoding`).
4. **Trace DOM flows** statically (`scan`) — sources, sinks, sanitizers.
5. **Check defenses** (CSP, sanitizers) as severity context, not verdicts.
6. **Prove or drop**: execution proof in your lab, or the finding stays a
   candidate. Report with `analyze --format json|html --out …`.

## Web Injection findings

Every injection finding carries: `status` (**confirmed** / **potential** /
**informational**), `cwe`, `severity`, `evidence`, `affectedParameter`,
`context`, `reproducibleSteps`, and `remediation`. Static analysis caps at
**potential**; **confirmed** requires researcher-supplied lab execution
proof (`labEvidence.executionProof`) plus the marker observed in a dangerous
context. `lab-validate` proves each detector fires on its built-in local-lab
sample — detector validation, not vulnerability confirmation. All testing is
limited to local labs or explicitly authorized targets; the toolkit sends
nothing over the network.

## Automatic scan workflow (`--url`)

`node xss.js --url <target>` runs the integrated workflow with a real-time
progress bar and findings printed as discovered:
`[VULN] DOM XSS - <url> - Evidence: source-to-sink flow confirmed`,
`[POTENTIAL] POSTMESSAGE XSS - <url> - Evidence: unvalidated message origin`,
`[INFO] SSTI - <url> - Evidence: Engine: suspected Jinja2`.
Each finding shows URL, parameter, category, severity, CWE, evidence, safe
reproduction steps, and remediation. Options: `--timeout`, `--concurrency`,
`--format text|json|html`, `--out`, `--authorized`, `--passive`,
`--submit-forms`. Multiple targets: `--url a,b` (concurrency-controlled,
deduplicated, summary at the end).

Modes: **public target without `--authorized` = passive** — one GET plus
offline analysis (GET/POST parameter, path, form, hidden-input, header, DOM
source/sink, and response-context inventory; all XSS categories incl.
Reflected/Stored/DOM/Blind/PostMessage/mXSS; all 16 injection modules;
engine fingerprint). No payloads, marker planting, blind callbacks, or form
submits; findings capped at POTENTIAL. **Localhost/lab or `--authorized`**
adds inert-marker reflection checks and runtime DOM verification (vm
sandbox); **VULN** requires reproduction/verification, never a static
pattern alone. POST forms are submitted only with explicit `--submit-forms`.

## Browser verification engine (Playwright + Chromium)

Detection and verification are separate stages. Detection (HTTP/static)
produces candidates; **verification** (`src/browser-verify.js`, Playwright +
Chromium Headless) loads the lab/authorized target with safe inert markers
and observes the live DOM, JS execution context via sink hooks
(innerHTML/outerHTML/insertAdjacentHTML/document.write), source→sink
tracking, postMessage origin handling, computed styles, console/page errors,
network events, and DOM mutations. Classification:

- **CONFIRMED** — browser proved it: inert marker markup parsed as a live
  DOM element, sink write carried the marker, cross-origin postMessage
  reached a sink, stored marker re-rendered as element, or injected CSS
  rule applied in computed style. Reflection/string presence never confirms.
- **POTENTIAL** — ambiguous observation (sink reached but not parsed, CSP
  may block, incomplete observation).
- **FALSE POSITIVE** — candidate disproven in browser (marker absent or
  escaped text only, no sink write, origin check held).

Covers DOM XSS, Reflected XSS, Stored XSS (explicit `--submit-forms`),
PostMessage, HTML Injection, and CSS Injection. Evidence (marker, probe,
DOM snippet, sink writes, console/network) is embedded in JSON reports and
optionally saved with screenshots via `--evidence-dir`. The browser is
always closed after scanning (`browserClosed` in the result). If
playwright-core/Chromium is unavailable, verification falls back to the
vm/static stage with an explicit INFO finding — nothing is silently
upgraded. Chromium resolution: `XSS_CHROMIUM_PATH`, then the sandboxed image
Chromium at `/opt/hatch/bin/hatch-chromium-sandbox` when present, then
Playwright's bundled Chromium (`npx playwright-core install chromium`).
Install: `npm install` (playwright-core is an optional dependency).

## Accuracy & evidence quality (v2.3.0)

Categories are strictly separated by proof type (`src/evidence.js` taxonomy):
HTML Injection = markup parsed as live DOM (medium); XSS = harmless
execution-proof fixture fired in page origin (high) — markup alone never
confirms XSS, and under a CSP that blocks inline handlers the same surface
is HTML Injection CONFIRMED + XSS POTENTIAL. CSS Injection = computed-style
proof (medium). SSTI = server expression evaluation (medium; RCE needs
separate sandbox-escape proof). SQLi = reproducible boolean differential
(high; error fingerprint or timing alone = POTENTIAL; no extraction).
POTENTIAL severity is always one level below CONFIRMED severity; FALSE
POSITIVE/informational = info; missing CSP = low defense-in-depth, never an
XSS finding. Static analysis strips comments, downgrades sanitized-line and
constant-only sinks to informational, and requires impact context for DOM
clobbering. PostMessage origin validation is classified strict/weak/none,
sink reachability uses taint linkage (reachable/conditional/sanitized/
unreachable/constant-only), CSP is graded with inline-blocking analysis,
and encoding/context differential measures structural-character survival at
the marker. Every CONFIRMED carries proofType + reproducible evidence
(marker, probe, DOM snippet, sink writes, console/network, CSP/origin/
reachability context). Public targets without authorization remain
passive-only: no browser verification, no server-side probes, no VULN.
