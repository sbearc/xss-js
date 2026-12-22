/** crlf-injection.js — CR/LF in header values, redirects, logs (response splitting). */
import { defineModule } from './base.js';

export default defineModule({
  id: 'crlf-injection', name: 'CRLF Injection', cwe: 'CWE-113', severity: 'medium',
  description: 'CR/LF characters from input reaching HTTP response headers, redirect Location, cookies, or log lines: response splitting, header injection, log forging.',
  remediation: 'Reject/strip CR and LF in any value placed in headers/cookies/logs; use framework header APIs that validate; encode log fields.',
  probe: (m) => m,
  contexts: [
    { name: 'response header set', pattern: /setHeader\s*\(|res\.set\s*\(|header\s*\(/ },
    { name: 'redirect location', pattern: /res\.redirect\s*\(|Location\s*:/ },
    { name: 'cookie set', pattern: /Set-Cookie|res\.cookie\s*\(/ },
  ],
  sources: [
    { name: 'redirect/url parameter', pattern: /redirect|returnUrl|next|url|lang|locale/i },
    { name: 'header reflection', pattern: /req\.headers|request\.headers/ },
  ],
  sinks: [
    { name: 'header value from input', pattern: /setHeader\s*\([^,]+,\s*(?:req|input|user|value)/ },
    { name: 'redirect to input', pattern: /res\.redirect\s*\(\s*(?:req|input|url|next|return)/ },
    { name: 'encoded CRLF in value', pattern: /%0d%0a|%0a|%0d|\\r\\n|\\n/i },
  ],
  sanitizers: [
    { name: 'CRLF strip/reject', pattern: /replace\s*\(\s*\/\[\\r\\n\]|includes\(['"]\\n['"]\)|sanitizeHeader/i },
  ],
  detect: ({ sources }) => sources
    .filter((s) => /%0d|%0a|\r|\n/i.test(s.rawValue ?? s.value ?? ''))
    .map((s) => ({
      status: 'potential', title: 'Encoded CR/LF sequence in parameter value',
      evidence: `${s.type}:${s.name} = ${String(s.rawValue ?? s.value).slice(0, 80)}`,
      affectedParameter: `${s.type}:${s.name}`,
    })),
  reproSteps: [
    'In local lab, put the inert marker plus an encoded newline in the redirect/header parameter of your own test server.',
    'Inspect the raw response headers: a split header line proves injection; a single encoded value proves the defense.',
  ],
  labSample: {
    text: 'const next = req.query.next;\nres.setHeader("Location", next); // HEMKEL_CRLF_LAB',
    url: 'http://localhost:3000/go?next=/home%0d%0aX-Lab:HEMKEL_CRLF_LAB',
    marker: 'HEMKEL_CRLF_LAB',
    expectation: 'header sink + encoded CRLF param => potential',
  },
});
