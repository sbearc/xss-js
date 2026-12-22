# XSS categories

Generated from `src/categories.js` — the single source of truth.

## Reflected XSS (`reflected`)

**Flow:** Request input is echoed in the immediate response without adequate context encoding.

**Entry points:** query string, path segment, HTTP header (Referer, User-Agent), form field echoed on submit

**Contexts:** html-text, html-attribute, url-attribute, script-string

**Safe test (inert marker):** Send a unique inert marker in one parameter at a time in your own lab/authorized target; record where and in which context it reflects and which probe characters survive.

**Evidence required:** Reproducible execution proof in an authorized environment (e.g. marker-controlled DOM change in your own test page), not reflection alone.

**False positives:**

- Marker reflected but fully entity-encoded
- Reflection inside a comment or RCDATA that cannot break out
- CSP blocks execution (still note defense-in-depth gap, not a confirmed XSS)

**Remediation:** Context-appropriate output encoding; framework auto-escaping; validate input shape; CSP as defense in depth.

## Stored XSS (`stored`)

**Flow:** Input is persisted (DB, file, cache, log) and later rendered to the same or another user without adequate encoding.

**Entry points:** profile/display name, comment/post body, filename / EXIF metadata, support ticket, admin log viewer

**Contexts:** html-text, html-attribute, url-attribute, script-string

**Safe test (inert marker):** Store an inert marker via your own test account, then enumerate every render surface (self view, other-user view, admin view, export, email) and record context per surface.

**Evidence required:** Marker stored, then execution proven on a render surface you control, with the storing request and rendering request both captured.

**False positives:**

- Stored value always rendered as text (textContent / escaped template)
- Rich-text sanitizer strips active content consistently on every surface

**Remediation:** Encode on output for every surface; sanitize rich text with an allowlist sanitizer (e.g. DOMPurify) at render time; never trust stored HTML.

## DOM-Based XSS (`dom-based`)

**Flow:** Client-side JavaScript moves data from a source (location, hash, postMessage, storage) into a dangerous sink (innerHTML, document.write, eval) without sanitization.

**Entry points:** location.hash / location.search, document.referrer, window.name, postMessage without origin check, localStorage/sessionStorage

**Contexts:** dom-sink, script-code, url-attribute

**Safe test (inert marker):** Static source→sink scan (this toolkit) plus an inert marker in the fragment of your local copy; observe whether the marker reaches a sink as markup or as text.

**Evidence required:** Traced source→sink path in code AND runtime proof in your lab that attacker-controlled data reaches the sink unsanitized.

**False positives:**

- Sink present but data is constant or sanitized (DOMPurify/Trusted Types)
- innerHTML assigned only static template strings
- postMessage handler validates origin strictly

**Remediation:** Prefer textContent/createElement; DOMPurify for HTML; Trusted Types; strict postMessage origin allowlist.

## Blind XSS (`blind`)

**Flow:** Stored input executes later in a context the tester cannot see directly (admin panel, log viewer, internal tool); proof arrives via an out-of-band callback to a collector the tester owns.

**Entry points:** contact/feedback form, registration fields, User-Agent / Referer in logs, error reports, ticket systems

**Contexts:** html-text, html-attribute, dom-sink

**Safe test (inert marker):** Use ONLY a collector you own and control, only on in-scope targets, with a unique inert marker per field so a hit maps back to exactly one input. This toolkit never sends a payload or callback automatically; see docs for the local collector concept (external services such as xss.report are a reference for the concept, not a default destination).

**Evidence required:** Callback hit on your own collector carrying your unique marker, timestamped, tied to the exact field/account that planted it, within program scope.

**False positives:**

- Hit from your own browser previewing the field
- Scanner/vendor traffic replaying the marker
- Marker reflected in a notification email rendered as text

**Remediation:** Same as stored XSS, plus: encode in admin/internal tools too — internal render surfaces are the usual blind-XSS victim.

## Self-XSS (`self`)

**Flow:** Execution requires the victim to paste attacker-supplied content into their own browser/console or into a field only they can see.

**Entry points:** browser console paste, own-profile preview only visible to self, import/bookmarklet flows

**Contexts:** script-code, html-text

**Safe test (inert marker):** Confirm whether any other user or role can ever view the rendered value; if not, classify as self-XSS and check program policy before reporting.

**Evidence required:** Proof that a second account/role is affected — otherwise it stays self-XSS, which most programs exclude.

**False positives:**

- Assuming self-only when an admin/support view also renders it (that upgrades it to stored/blind)

**Remediation:** Encode anyway (cheap), warn users about console paste scams; prioritize fixes where other users are affected.

## Mutation XSS (mXSS) (`mutation`)

**Flow:** Sanitized HTML mutates when the browser re-parses it in a different context (namespace confusion SVG/MathML, noscript, template, foreign content), turning inert markup active.

**Entry points:** rich-text editor, HTML sanitizer output re-inserted via innerHTML, SVG/MathML upload or embed, noscript/template content

**Contexts:** html-text, dom-sink

**Safe test (inert marker):** In a local lab page, round-trip inert marker markup through the sanitizer and through innerHTML re-parsing; diff the serialized DOM before/after to spot mutation points.

**Evidence required:** Demonstrated mutation in a real browser engine in your lab: sanitizer output that becomes active markup after re-parse, reproducibly.

**False positives:**

- Markup changes cosmetically (attribute order, casing) without becoming active
- Sanitizer + parser contexts match, so no differential exists

**Remediation:** Use a maintained sanitizer (DOMPurify) with mXSS protections; avoid re-parsing sanitized HTML in foreign-content contexts; keep sanitizer updated.

## Client-Side Template Injection (CSTI) (`csti`)

**Flow:** User input is compiled as a client-side template expression (AngularJS/Vue/etc.), so template syntax in input is evaluated.

**Entry points:** search box reflected inside ng-app / Vue root, profile fields rendered by SPA template, error messages inside template scope

**Contexts:** template-expression, html-text

**Safe test (inert marker):** Inert arithmetic-free probe: a unique marker wrapped in template delimiters, e.g. {{MARKER}}, in your lab; check whether delimiters survive and whether the expression is evaluated or shown literally.

**Evidence required:** Template evaluation proven in lab (expression result rendered), plus a path from evaluation to script execution in that framework version.

**False positives:**

- Delimiters shown literally (framework escaping working)
- Server-side template only, input never compiled client-side

**Remediation:** Never compile user input as template; use text interpolation with escaping; migrate off EOL template engines (AngularJS).

## HTML Injection (`html-injection`)

**Flow:** Attacker controls markup structure (tags/attributes) but script execution is blocked or not yet proven; impact ranges from defacement/phishing forms to XSS chains.

**Entry points:** comment body, email HTML rendering, PDF/export generators, markdown with raw HTML enabled

**Contexts:** html-text, html-attribute, url-attribute

**Safe test (inert marker):** Inert structural marker: unique marker inside a harmless formatting element in your lab; record which tags/attributes survive sanitization.

**Evidence required:** Markup control proven; upgrade to XSS only with separate execution proof. Report HTML injection at its own severity.

**False positives:**

- Only allowlisted formatting tags survive, attributes stripped
- Injected markup renders in a sandboxed iframe with no script

**Remediation:** Allowlist sanitizer; strip event-handler and URL attributes; sandbox user HTML in iframes where feasible.

## Context-Based XSS (`context-based`)

**Flow:** The same input is safe in one output context but dangerous in another (HTML text vs quoted attribute vs JS string vs URL vs CSS), because encoding was applied for the wrong context.

**Entry points:** value reused in title + attribute + script, JSON embedded in HTML, URL parameter copied into href and into script

**Contexts:** html-text, html-attribute, script-string, script-code, url-attribute, style

**Safe test (inert marker):** One inert polyglot probe containing quote/bracket/backtick characters around a unique marker; map every reflection point to its context with the context detector and record per-context character survival.

**Evidence required:** Per-context proof: the specific context where encoding fails, with execution proven there — not inferred from another context.

**False positives:**

- Encoded correctly for every context it reaches
- Dangerous-looking context is actually a comment/RCDATA with no breakout

**Remediation:** Encode per context at the point of output; avoid inline script data embedding (use JSON with proper escaping or data attributes); validate URL schemes.
