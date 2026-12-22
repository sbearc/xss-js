# Module documentation

Every module is dependency-free ESM, documented in its file header, and
covered by `test/`. Import from `src/index.js` or the module directly.

## `src/categories.js`
Taxonomy of the 9 XSS categories: Reflected, Stored, DOM-Based, Blind, Self,
Mutation (mXSS), Client-Side Template Injection, HTML Injection,
Context-Based. Each entry: data flow, entry points, output contexts, a safe
inert-marker test, evidence required before calling it valid, false
positives, remediation. `CATEGORIES`, `getCategory(id)`. See
`docs/CATEGORIES.md` (generated from this data).

## `src/marker.js`
`generateMarker(prefix)` — unique greppable token (`HEMKEL_XSS_<12 hex>`).
`inertPolyglot(marker)` — punctuation probe (`" ' \` < > / = & ; ( ) { } \`)
space-separated around the marker; no tag/handler/script/scheme, cannot
execute. `templateProbe(marker)` — `{{MARKER}}` CSTI delimiter probe.
`findMarkers(text, marker)` — all occurrence indexes. `PROBE_CHARS`.

## `src/encoding.js`
`describeEncoding(value)` — detects percent / double-percent / HTML entity /
unicode / hex escapes, plus-encoding, base64-looking tokens; one decode pass.
`survivalMatrix(probe, output)` — per probe character: `survived-raw`,
`html-entity-encoded`, `percent-encoded`, or `stripped-or-transformed`, with
an interpretation that explicitly refuses to call survival "XSS".

## `src/context.js`
`detectContexts(html, marker)` / `classifyAt(html, index)` — lexical
classification of each reflection: `html-text`, `html-attribute-double/
single-quoted`, `html-attribute-unquoted`, `url-attribute`,
`event-handler-attribute`, `script-string`, `script-code`, `style`,
`style-attribute`, `rcdata-title/textarea`, `html-comment`,
`template-expression`, `inside-tag`. Each hit carries risk label, note, and
evidence snippet for human verification. Lexical, not a full HTML parser —
malformed markup can mislead; verify in a real DOM.

## `src/inputs.js`
`analyzeUrl(url)` — path segments, query params, fragment + fragment params,
per-value encoding description, test plan. Fragment values never reach the
server (DOM territory). `analyzeHeaders(text|object)` — header inventory,
flags commonly reflected/logged headers (Referer, User-Agent,
X-Forwarded-*, …). Pure parsing; sends nothing.

## `src/html.js`
`inventoryHtml(html)` — forms (action/method/enctype), all fields
(input/textarea/select/button) with type/name/value/constraints, hidden
inputs separated out, inline `on*` handlers, URL attributes. Hidden inputs
are attacker-controlled on submit and inventoried like any field.

## `src/dom.js`
`scanDom(source)` — static scan for sinks (innerHTML, document.write, eval,
insertAdjacentHTML, jQuery .html(), dangerouslySetInnerHTML, v-html,
bypassSecurityTrust*, location/src/href assignment, …), sources
(location.hash/search, document.referrer, window.name, postMessage,
storage, URLSearchParams, …), sanitizer signals (DOMPurify, sanitize-html,
Trusted Types, textContent, escape helpers), same-line and simple
variable-flow hints, and a postMessage-without-origin-check warning.
Static hits are candidates only.

## `src/filters.js`
`analyzeCsp(value)` — directive parsing + weaknesses (unsafe-inline/eval,
wildcard script-src, missing object-src/base-uri/Trusted Types).
`detectDefenses(text)` — sanitizer/defense signals (DOMPurify,
sanitize-html, js-xss, Bleach, Trusted Types, HttpOnly, nosniff), escape
hatches (dangerouslySetInnerHTML/v-html/bypassSecurityTrust*), fragile
blacklist-replace detection, CSP from header or meta.

## `src/blind.js`
`blindPlan(fields)` — blind-XSS methodology with a unique marker per field;
references the external-collector concept (e.g. https://xss.report/c/mag)
without sending anything to it. `createLocalCollector()` — HTTP collector
bound to **127.0.0.1 only**: `GET /hit?marker=..&origin=..` logs timestamp +
marker + origin path (query stripped); `GET /hits` lists hits. Never logs
cookies, DOM, or page content. For local-lab simulation only.

## `src/analyzer.js`
`analyze({ html, js, url, headers, marker })` — orchestrates inputs,
reflections, DOM scan, and defenses into one analysis object with findings
capped at `observed` / `candidate` / `needs-execution-proof` and
`summary.confirmedXss` fixed at 0. Exports `EVIDENCE_RULE`.

## `src/report.js`
`toJson(analysis)`, `toHtml(analysis)` — standalone HTML report; every
interpolated value passes through `escapeHtml` so the report cannot become
an XSS vector itself.

## `src/colors.js` / `src/errors.js`
ANSI palette honoring TTY + `NO_COLOR`; typed `ToolkitError` with stable
codes (`E_USAGE`, `E_IO`, `E_BAD_URL`, …) and hints, mapped to exit codes by
the CLI (2 = usage/IO, 1 = other).

## `xss.js` (CLI)
Commands: `categories`, `category <id>`, `marker`, `analyze`/`report`,
`scan`, `inputs`, `context`, `url`, `headers`, `encoding`, `blind-plan`,
`collector`, `help`. `--json` for scripting, `--no-color`, colored TTY
output, clean error messages without stack traces for expected mistakes.

## `src/injection/` — Web Injection modules

`base.js` is the shared framework: source mapping (URL params, fragment,
path, headers), context/source/sink/sanitizer line scanning, encoding
summary, finding construction with status discipline
(confirmed/potential/informational), inert marker generation, and
`validateLab()` detector validation. Each category is its own file:
`html-injection`, `css-injection`, `ssti`, `csti`, `javascript-injection`,
`svg-injection`, `markdown-injection`, `xml-injection`, `json-injection`,
`sql-nosql-injection`, `crlf-injection`, `open-redirect`, `path-traversal`,
`hpp`, `prototype-pollution`, `dom-clobbering` — each declaring contexts,
sources, sinks, sanitizers, an inert probe, reproducible steps, remediation,
and a local-lab sample. `template-engines.js` fingerprints Jinja2, Twig,
Nunjucks, Handlebars, EJS, Pug, and Freemarker passively and provides inert
delimiter probes. `index.js` is the registry/orchestrator
(`analyzeInjections`, `validateAllLabs`). Full per-module detail:
`docs/INJECTION.md` (generated from module metadata).

## `src/scanner.js` — automatic scan workflow

`scanTarget(url, opts, emit)` / `scanUrls(urls, opts, emit)`: mode selection
(passive public vs lab/authorized), fetch with timeout, concurrency pool,
inventory (GET/POST params, paths, forms, hidden inputs, headers), XSS
category checks (Reflected/Stored/DOM/Blind/PostMessage/mXSS), all 16
injection modules, engine fingerprint, inert-marker reflection verification
with reproduction, runtime DOM source→sink verification via `verifyDomFlow`
(Node vm + stub DOM, network disabled), optional stored-form verification,
deduplication, and summary. Progress/finding callbacks drive the CLI's
real-time progress bar and `[VULN]/[POTENTIAL]/[INFO]` output.
`examples/vulnerable-lab.js` is the local lab used by integration tests
(vulnerable `/`, safe `/safe` — the safe route must never produce VULN).

## `src/browser-verify.js` — Playwright Chromium verification engine

`BrowserVerifier` / `verifyWithBrowser(url, plan, opts)`: launches Chromium
(headless by default), instruments pages via init script (sink hooks,
message-listener wrapping, MutationObserver), captures console/page errors
and network events, and classifies each candidate CONFIRMED / POTENTIAL /
FALSE POSITIVE with reproducible evidence. Transport bridge: target-origin
requests are forwarded by Node and fulfilled into the browser (sandboxed
Chromium may not reach cell localhost); rendering/execution/observation are
real Chromium. The postMessage attacker origin is fulfilled locally via
request routing. Browser always closed in `finally`; `browserClosed`
proves cleanup. Fallback returns `{available:false, reason}`.

## `src/evidence.js` — accuracy layer (v2.3.0)

Taxonomy (category → CWE, CONFIRMED severity, required proof), severity
discipline (`severityFor`: potential = confirmed − 1, false positive =
info), `assessCsp` (grade, issues, inline blocking), `analyzeOriginValidation`
(strict/weak/none), `sinkReachability` (taint-linked reachable/conditional/
sanitized/unreachable/constant-only, comments stripped), `encodingDifferential`
(structural survival at marker + context verdict), and server-side evidence
classification (`classifySstiEvidence`, `classifySqliEvidence`).
