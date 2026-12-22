/** open-redirect.js — user-controlled redirect targets (CWE-601). */
import { defineModule } from './base.js';

const REDIRECT_PARAMS = /^(?:next|url|redirect|redirect_uri|redirectUrl|returnUrl|return_to|continue|dest|destination|target|goto|out|link|callback)$/i;

export default defineModule({
  id: 'open-redirect', name: 'Open Redirect', cwe: 'CWE-601', severity: 'medium',
  description: 'Redirect destination taken from user input without allowlist: phishing, OAuth code/token leakage via redirect_uri, bypass of referer-based checks.',
  remediation: 'Allowlist relative paths only; validate parsed URL host against allowlist; never redirect to user-supplied absolute/protocol-relative URLs.',
  probe: (m) => `/${m}`,
  contexts: [
    { name: 'redirect response', pattern: /res\.redirect\s*\(|Location\s*:|window\.location\s*=/ },
    { name: 'meta refresh', pattern: /http-equiv\s*=\s*["']refresh["']/i },
  ],
  sources: [
    { name: 'redirect parameter name', pattern: /next|redirect|returnUrl|continue|dest|target/i },
    { name: 'query parameter', pattern: /req\.query|URLSearchParams/ },
  ],
  sinks: [
    { name: 'server redirect to input', pattern: /res\.redirect\s*\(\s*(?:req|input|url|next|target|dest)/ },
    { name: 'client location assignment from input', pattern: /location(?:\.href)?\s*=\s*(?:params|query|input|next|url)/ },
    { name: 'meta refresh with input', pattern: /refresh["'][^>]*url\s*=\s*['"]?\s*\+/i },
  ],
  sanitizers: [
    { name: 'relative-path allowlist check', pattern: /startsWith\(['"]\/['"]\)|isRelative|allowlist|allowedHosts/i },
    { name: 'URL host validation', pattern: /new\s+URL\([^)]*\)\.host\s*===|hostname\s*===\s*['"]/ },
  ],
  detect: ({ sources }) => sources
    .filter((s) => REDIRECT_PARAMS.test(s.name))
    .map((s) => {
      const v = String(s.value ?? '');
      const external = /^(?:https?:)?\/\//i.test(v) || /^\/\\/.test(v);
      return {
        status: external ? 'potential' : 'informational',
        severity: external ? 'medium' : 'info',
        title: external ? 'Redirect parameter carries external/protocol-relative URL' : 'Redirect parameter present (value looks relative)',
        evidence: `${s.type}:${s.name} = ${v.slice(0, 100)}`,
        affectedParameter: `${s.type}:${s.name}`,
      };
    }),
  reproSteps: [
    'In local lab / authorized scope, set the redirect parameter to an external URL you control and observe the Location header.',
    'Test protocol-relative (//host) and backslash variants against your lab allowlist logic only.',
  ],
  labSample: {
    text: 'const next = req.query.next;\nres.redirect(next); // HEMKEL_REDIRECT_LAB',
    url: 'http://localhost:3000/login?next=https://example.invalid/HEMKEL_REDIRECT_LAB',
    marker: 'HEMKEL_REDIRECT_LAB',
    expectation: 'redirect sink + external next param => potential',
  },
});
