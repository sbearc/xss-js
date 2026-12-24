# xss.js — Web Injection Research Toolkit 🕶️

XSS (9 categories) + 16 Web Injection modules: HTML, CSS, SSTI, CSTI,
JavaScript, SVG, Markdown, XML, JSON, SQL/NoSQL (detection), CRLF, Open
Redirect, Path Traversal (detection), HTTP Parameter Pollution, Prototype
Pollution (detection), DOM Clobbering — plus passive template-engine
fingerprinting (Jinja2, Twig, Nunjucks, Handlebars, EJS, Pug, Freemarker).

## Run — one command

```bash
node xss.js --url https://example.com
```

That is the only command you need. It runs everything automatically:

- inventory of parameters, forms, hidden inputs, headers, DOM sources/sinks
- all XSS categories and all 16 injection modules
- CSP assessment, PostMessage origin analysis, sink reachability,
  encoding/context differential analysis
- Playwright Chromium verification with **CONFIRMED / POTENTIAL /
  FALSE POSITIVE** classification from real DOM observation, sink tracking,
  console/network evidence (lab/authorized targets)
- crawl of same-origin pages (lab/authorized) and subdomain discovery from
  certificate transparency + Wayback (authorized: subdomains auto-tested;
  public passive: listed only)
- API endpoints collected from JS bundles, OpenAPI/Swagger, HTML, robots.txt,
  sitemap.xml, .well-known and Wayback, then auto-tested (JSON + GraphQL)
- JS mining (endpoints, params, source maps, redacted secrets), tech
  fingerprint, JWT offline analysis, CORS/cache checks, WebSocket checks
- blind/stored proof via a local-only collector callback (lab)
- exposure checks (.env/.git/backup/actuator), GraphQL deep checks
  (introspection, suggestions, batching, depth), cache-poisoning proof
- evidence saved to `reports/evidence/`
- reports written to `reports/report.json`, `reports/report.html` and
  `reports/report.sarif` (CI gate: `--fail-on confirmed`, diff: `--diff`)

Direct targets work too: `node xss.js --url wss://host/ws` (CSWSH, WS auth,
message reflection) and `node xss.js --url https://api.host/api/...`
(JSON/GraphQL, CORS, JWT, exposure). Public targets are **passive-only automatically** (single GET + offline
analysis, findings capped at POTENTIAL). Localhost/lab targets run the full
pipeline. Add `--authorized` only for targets you are explicitly authorized
to test actively. Opt out with `--no-verify` or `--no-report`.

CPU-safe by default: target concurrency is half your CPU cores (2-6),
inner parameter pools cap at 2, and Chromium verification runs at most
2 at once (1 on small runs) — override with `--concurrency N` if you
want it hotter.

Requires Node ≥ 18. Browser verification uses `playwright-core` (optional
dependency) with a local Chromium; if Chromium is unavailable the scan falls
back to static/vm analysis and says so — findings are never silently upgraded.

## Safety model

- Inert markers by default; the execution-proof fixture only sets a flag in
  the page (`window.__xssExec`) — no cookies, no DOM exfiltration, no network
  callbacks, no persistence.
- Blind XSS concept reference: <https://xss.report/c/mag>. This toolkit never
  sends payloads or callbacks to it or any third party. The optional local
  collector binds to `127.0.0.1` only.
- **Evidence discipline:** reflection, a DOM sink, or a surviving character
  is not XSS. CONFIRMED requires reproducible execution/markup/computed-style
  or server-side differential proof. Severity follows proven impact, never
  assumptions: HTML/CSS injection confirm at medium, XSS execution at high,
  SSTI arithmetic evaluation at medium (not RCE), SQLi boolean differential
  at high (no extraction).

## Docs

- `docs/CATEGORIES.md` — XSS categories and evidence rules
- `docs/INJECTION.md` — the 16 injection modules
- `docs/MODULES.md` — module map

## License

MIT
