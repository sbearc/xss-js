# Web Injection modules

Generated from module metadata in `src/injection/` — single source of truth.

Status discipline: **informational** = defense/context fact · **potential** = pattern needing manual tracing + lab proof · **confirmed** = only with researcher-supplied lab execution proof + marker observed in a dangerous context. Static analysis alone never confirms.

Scope: local lab or explicitly authorized target only. Markers/probes are inert; nothing is sent over the network.

## HTML Injection (`html-injection`)

- **CWE:** CWE-79 · **Severity:** medium
- **Description:** User input rendered as HTML markup: tag/attribute control, defacement, phishing forms, XSS chain precursor.
- **Contexts:** html-text reflection, rich-text render area
- **Sources:** comment/profile field, query parameter
- **Sinks:** innerHTML assignment, server template raw output, jQuery .html()
- **Sanitizers/defenses:** DOMPurify, sanitize-html, textContent (safe)
- **Inert probe shape:** `<b>MARKER</b>`
- **Local-lab validation:** PASS — innerHTML sink linked to query source => potential
- **Remediation:** Allowlist sanitizer (DOMPurify/sanitize-html) at render; strip event/URL attributes; encode text contexts; sandbox user HTML in iframes where feasible.

## CSS Injection (`css-injection`)

- **CWE:** CWE-79 · **Severity:** medium
- **Description:** Input reflected into <style>, style attributes, or CSSOM rules: UI redress, attribute-selector data exfiltration patterns, legacy expression() execution.
- **Contexts:** style element, style attribute, css custom property
- **Sources:** theme/color parameter, query parameter
- **Sinks:** style element content write, style attribute set from input, legacy CSS expression(), CSS url() with variable, @import with variable
- **Sanitizers/defenses:** CSS.escape, color/length allowlist validation
- **Inert probe shape:** `/*MARKER*/`
- **Local-lab validation:** PASS — style sink linked to query source => potential
- **Remediation:** Never interpolate input into CSS; use CSS custom properties with validated values (allowlist colors/lengths); CSP style-src without unsafe-inline where possible.

## Server-Side Template Injection (SSTI) (`ssti`)

- **CWE:** CWE-1336 · **Severity:** high
- **Description:** User input passed as template source (not as data) to Jinja2/Twig/Nunjucks/Handlebars/EJS/Pug/Freemarker etc., enabling expression evaluation up to RCE depending on engine/sandbox.
- **Contexts:** template delimiters in output, template file render
- **Sources:** request parameter into template, template name from input
- **Sinks:** Jinja2 from_string / Template(input), Twig createTemplate, Nunjucks renderString, Handlebars compile(input), EJS render(input), Pug compile/render(input), Freemarker Template from string, generic render with user template
- **Sanitizers/defenses:** autoescaping enabled, sandboxed environment
- **Inert probe shape:** `{{MARKER}}`
- **Local-lab validation:** PASS — Jinja2 Template(input) sink + fingerprint => potential + informational
- **Remediation:** Never compile user input as template; pass input strictly as data with autoescaping on; sandbox/allowlist if user templates are a product feature; keep engine updated.

## Client-Side Template Injection (CSTI) (`csti`)

- **CWE:** CWE-79 · **Severity:** high
- **Description:** Input reflected inside a client template scope (AngularJS/Vue/etc.) where template syntax in input is evaluated in the browser.
- **Contexts:** AngularJS ng-app scope, Vue root / template delimiters, template delimiters in DOM
- **Sources:** reflected search/profile value, location source
- **Sinks:** AngularJS $compile / $interpolate, Vue template from input, innerHTML inside template scope, v-html / ng-bind-html
- **Sanitizers/defenses:** Angular $sanitize, text interpolation only
- **Inert probe shape:** `{{MARKER}}`
- **Local-lab validation:** PASS — ng-app context + $compile sink => potential
- **Remediation:** Never compile user input as client template; text interpolation with escaping only; migrate off EOL AngularJS; CSP without unsafe-eval.

## JavaScript Injection (`javascript-injection`)

- **CWE:** CWE-94 · **Severity:** high
- **Description:** Input interpolated into JavaScript code position (inline script, JSON-in-script, eval-family sinks, javascript: URLs, Node vm/child_process string commands).
- **Contexts:** inline script block, JSON embedded in script, javascript: URL context
- **Sources:** query/hash input, postMessage data
- **Sinks:** eval(), Function constructor, setTimeout string, Node vm runIn*, child_process string command, document.write script
- **Sanitizers/defenses:** JSON.stringify with escaping, Trusted Types
- **Inert probe shape:** `/*MARKER*/`
- **Local-lab validation:** PASS — eval sink + query source => potential
- **Remediation:** Pass data as data (JSON with proper escaping, data attributes); never eval/Function/vm on input; validate URL schemes; CSP without unsafe-inline/unsafe-eval.

## SVG Injection (`svg-injection`)

- **CWE:** CWE-79 · **Severity:** high
- **Description:** User-supplied SVG rendered inline or served as image/svg+xml with script, event handlers, javascript: links, foreignObject, or external entities.
- **Contexts:** inline svg element, svg upload/embed
- **Sources:** file upload, avatar/icon field
- **Sinks:** script inside svg, event handler in svg, foreignObject, javascript: link in svg, external entity in svg, animate/set handler trick
- **Sanitizers/defenses:** DOMPurify SVG profile, CSP sandbox on upload
- **Inert probe shape:** `<desc>MARKER</desc>`
- **Local-lab validation:** PASS — script-in-svg sink + upload source => potential
- **Remediation:** Sanitize SVG with allowlist sanitizer (DOMPurify SVG profile); serve uploads from separate origin with Content-Disposition + nosniff + CSP sandbox; rasterize when possible.

## Markdown Injection (`markdown-injection`)

- **CWE:** CWE-79 · **Severity:** medium
- **Description:** Markdown rendered with raw HTML enabled or unsafe URL schemes allowed in links/images, turning author content into markup/script contexts.
- **Contexts:** markdown render area, raw html in markdown source
- **Sources:** comment/post/README field, file upload .md
- **Sinks:** marked without sanitize, raw HTML enabled, dangerous scheme link in source, rendered via innerHTML
- **Sanitizers/defenses:** DOMPurify after render, rehype-sanitize, raw html disabled
- **Inert probe shape:** `[MARKER](https://example.invalid/MARKER)`
- **Local-lab validation:** PASS — marked + innerHTML sinks => potential
- **Remediation:** Disable raw HTML in the Markdown parser or sanitize output (DOMPurify); allowlist link/image schemes (http/https/mailto); encode link text/URLs.

## XML Injection (`xml-injection`)

- **CWE:** CWE-91 · **Severity:** high
- **Description:** Input interpolated into XML or parsed with external entities enabled (XXE, CWE-611): entity expansion, XSLT injection, SOAP/XML structure control.
- **Contexts:** xml document / doctype, soap / wsdl surface
- **Sources:** xml request body, file upload xml/svg
- **Sinks:** DOCTYPE entity declaration, entity expansion enabled, unsafe XML parser call, XSLT transform of input, XML built by interpolation
- **Sanitizers/defenses:** defusedxml, entities disabled
- **Inert probe shape:** `<!--MARKER-->`
- **Local-lab validation:** PASS — entity-expansion + parser sinks => potential
- **Remediation:** Disable DOCTYPE/external entities in every parser; build XML with encoders/DOM APIs, never string interpolation; schema-validate input.

## JSON Injection (`json-injection`)

- **CWE:** CWE-74 · **Severity:** medium
- **Description:** Input interpolated into JSON text or accepted as nested objects where scalars are expected: structure/field injection, duplicate keys, JSON embedded in HTML breaking script context, NoSQL operator smuggling.
- **Contexts:** json response / body, json embedded in html
- **Sources:** request body / query, nested object parameter
- **Sinks:** JSON built by string interpolation, JSON.parse of input into merge/query, operator object in query, duplicate JSON keys
- **Sanitizers/defenses:** schema validation (zod/joi/ajv), JSON.stringify serializer
- **Inert probe shape:** `{"MARKER":"MARKER"}`
- **Local-lab validation:** PASS — operator object + nested param => potential
- **Remediation:** Build JSON with serializers (JSON.stringify), never interpolation; schema-validate types (reject objects where scalars expected); escape </script> sequences when embedding JSON in HTML.

## SQL / NoSQL Injection (detection) (`sql-nosql-injection`)

- **CWE:** CWE-89 · **Severity:** high
- **Description:** Detection of injection-prone query construction: string-concatenated SQL, raw ORM queries with input, NoSQL operator objects (CWE-943), verbose DB error fingerprints. This module detects patterns; it generates no extraction payloads.
- **Contexts:** sql statement text, nosql query object
- **Sources:** request parameter into query, search/id parameter
- **Sinks:** SQL string concatenation, SQL template literal interpolation, raw query with input, NoSQL $where, NoSQL operator from input, sort/order by interpolation
- **Sanitizers/defenses:** parameterized placeholder, prepared statement, ORM bound query
- **Inert probe shape:** `MARKER`
- **Local-lab validation:** PASS — SQL concatenation sink + query source => potential
- **Remediation:** Parameterized queries / prepared statements everywhere; ORM query builders with bound values; reject operator objects in NoSQL filters; least-privilege DB accounts; generic error messages.

## CRLF Injection (`crlf-injection`)

- **CWE:** CWE-113 · **Severity:** medium
- **Description:** CR/LF characters from input reaching HTTP response headers, redirect Location, cookies, or log lines: response splitting, header injection, log forging.
- **Contexts:** response header set, redirect location, cookie set
- **Sources:** redirect/url parameter, header reflection
- **Sinks:** header value from input, redirect to input, encoded CRLF in value
- **Sanitizers/defenses:** CRLF strip/reject
- **Inert probe shape:** `MARKER`
- **Local-lab validation:** PASS — header sink + encoded CRLF param => potential
- **Remediation:** Reject/strip CR and LF in any value placed in headers/cookies/logs; use framework header APIs that validate; encode log fields.

## Open Redirect (`open-redirect`)

- **CWE:** CWE-601 · **Severity:** medium
- **Description:** Redirect destination taken from user input without allowlist: phishing, OAuth code/token leakage via redirect_uri, bypass of referer-based checks.
- **Contexts:** redirect response, meta refresh
- **Sources:** redirect parameter name, query parameter
- **Sinks:** server redirect to input, client location assignment from input, meta refresh with input
- **Sanitizers/defenses:** relative-path allowlist check, URL host validation
- **Inert probe shape:** `/MARKER`
- **Local-lab validation:** PASS — redirect sink + external next param => potential
- **Remediation:** Allowlist relative paths only; validate parsed URL host against allowlist; never redirect to user-supplied absolute/protocol-relative URLs.

## Path Traversal (detection) (`path-traversal`)

- **CWE:** CWE-22 · **Severity:** high
- **Description:** Detection of input flowing into file paths (read/write/download/include) without canonicalization + base-directory confinement, and traversal sequences in parameter values.
- **Contexts:** file download/read endpoint, include/require of path
- **Sources:** file/path parameter, request parameter
- **Sinks:** fs read with input path, sendFile/download with input, path join with input, traversal sequence in code/value
- **Sanitizers/defenses:** canonicalize + prefix check
- **Inert probe shape:** `MARKER`
- **Local-lab validation:** PASS — sendFile/path.join sink + traversal param => potential
- **Remediation:** Resolve canonical path and verify it stays under the base directory; allowlist file IDs instead of names; reject separators/dot-segments in input.

## HTTP Parameter Pollution (`hpp`)

- **CWE:** CWE-235 · **Severity:** medium
- **Description:** Same parameter supplied multiple times (query/body/array syntax) so front-end validation and back-end logic read different values; also query+body merging differentials.
- **Contexts:** parameter parsing, array parameter syntax
- **Sources:** duplicate-prone parameter
- **Sinks:** first/last value ambiguity, merged params object
- **Sanitizers/defenses:** hpp middleware / duplicate rejection
- **Inert probe shape:** `MARKER`
- **Local-lab validation:** PASS — duplicate role parameter => potential
- **Remediation:** Reject or deterministically normalize duplicate parameters at the edge; use one parser end-to-end; type-check values (string vs array).

## Prototype Pollution (detection) (`prototype-pollution`)

- **CWE:** CWE-1321 · **Severity:** high
- **Description:** Detection of user-controlled keys (__proto__, constructor.prototype) reaching deep merge/assign/set operations, and pollution-shaped JSON/query input.
- **Contexts:** deep merge / extend, json body parsing
- **Sources:** request body/query object, pollution key in input
- **Sinks:** lodash merge/extend with input, Object.assign with input, recursive merge function, bracket set with user key
- **Sanitizers/defenses:** proto key blocklist, null-prototype object, schema validation
- **Inert probe shape:** `{"MARKER":"MARKER"}`
- **Local-lab validation:** PASS — merge sink + __proto__ key => potential
- **Remediation:** Block __proto__/constructor/prototype keys at parse; use Map/null-prototype objects; schema-validate; freeze prototypes in sensitive services; update merge libraries.

## DOM Clobbering (`dom-clobbering`)

- **CWE:** CWE-79 · **Severity:** medium
- **Description:** Injected HTML elements with id/name attributes shadow window/document properties and script globals via named access, redirecting later JS logic (config URLs, form actions, feature flags).
- **Contexts:** user html render area, named element access
- **Sources:** comment/profile html, id/name attribute in markup
- **Sinks:** clobberable id/name attribute, global read without declaration, form named access, anchor id shadowing
- **Sanitizers/defenses:** DOMPurify (id/name handling), explicit const config
- **Inert probe shape:** `<span id="MARKER"></span>`
- **Local-lab validation:** PASS — clobberable id + global read + innerHTML => potential
- **Remediation:** Sanitize HTML (strip id/name or allowlist); reference globals via explicit variables, not window named access; use const/let declarations that cannot be clobbered; Trusted Types + CSP.

## Template engine fingerprinting

Passive signals (imports/API, extensions, syntax, error fingerprints) for: Jinja2 (Python, {{ }} {% %}) · Twig (PHP, {{ }} {% %}) · Nunjucks (JavaScript, {{ }} {% %}) · Handlebars (JavaScript, {{ }} {{{ }}}) · EJS (JavaScript, <% %> <%= %> <%- %>) · Pug (JavaScript, #{ } #[ ]) · Freemarker (Java, ${ } <# >).
Inert probes put a bare marker identifier inside each engine delimiters for local-lab delimiter-survival checks — no arithmetic, attribute access, or calls.
