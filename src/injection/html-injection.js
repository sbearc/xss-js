/** html-injection.js — attacker-controlled markup structure (script execution not required). */
import { defineModule } from './base.js';

export default defineModule({
  id: 'html-injection', name: 'HTML Injection', cwe: 'CWE-79', severity: 'medium',
  description: 'User input rendered as HTML markup: tag/attribute control, defacement, phishing forms, XSS chain precursor.',
  remediation: 'Allowlist sanitizer (DOMPurify/sanitize-html) at render; strip event/URL attributes; encode text contexts; sandbox user HTML in iframes where feasible.',
  probe: (m) => `<b>${m}</b>`,
  contexts: [
    { name: 'html-text reflection', pattern: /<(?:div|p|span|td|li)[^>]*>[^<]*HEMKEL|innerHTML|document\.write/ },
    { name: 'rich-text render area', pattern: /class=["'][^"']*(?:rich|markdown|comment|bio)[^"']*["']/i },
  ],
  sources: [
    { name: 'comment/profile field', pattern: /comment|bio|displayName|profile/i },
    { name: 'query parameter', pattern: /req\.query|URLSearchParams|location\.(?:search|hash)/ },
  ],
  sinks: [
    { name: 'innerHTML assignment', pattern: /\.innerHTML\s*\+?=/ },
    { name: 'server template raw output', pattern: /\{\{\{|\|safe\b|<%-|^\s*\w+\s*!=\s*\w|raw\s*\(/ },
    { name: 'jQuery .html()', pattern: /\$\([^)]*\)\.html\s*\(/ },
  ],
  sanitizers: [
    { name: 'DOMPurify', pattern: /DOMPurify\.sanitize/ },
    { name: 'sanitize-html', pattern: /sanitizeHtml|sanitize-html/ },
    { name: 'textContent (safe)', pattern: /\.textContent\s*=/ },
  ],
  reproSteps: [
    'In local lab / authorized account, submit the inert marker wrapped in a harmless formatting tag in one field.',
    'Record which tags/attributes survive on every render surface (self, other user, admin, export, email).',
    'Markup control = HTML injection; upgrade to XSS only with separate execution proof.',
  ],
  labSample: {
    text: 'const comment = req.query.comment;\ndocument.getElementById("c").innerHTML = comment; // HEMKEL_HTML_INJECTION_LAB',
    marker: 'HEMKEL_HTML_INJECTION_LAB',
    expectation: 'innerHTML sink linked to query source => potential',
  },
});
