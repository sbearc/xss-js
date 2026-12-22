/** dom-clobbering.js — HTML injection overwriting JS globals via id/name (named access). */
import { defineModule } from './base.js';

const CLOBBERABLE = /\b(?:id|name)\s*=\s*["'](?:config|settings|options|user|admin|token|api|url|src|href|action|form|window|document|location|name|id|length|event|status|closed|origin|parent|top|self|frames|history|navigator|screen|innerWidth|innerHeight)["']/i;

export default defineModule({
  id: 'dom-clobbering', name: 'DOM Clobbering', cwe: 'CWE-79', severity: 'medium',
  description: 'Injected HTML elements with id/name attributes shadow window/document properties and script globals via named access, redirecting later JS logic (config URLs, form actions, feature flags).',
  remediation: 'Sanitize HTML (strip id/name or allowlist); reference globals via explicit variables, not window named access; use const/let declarations that cannot be clobbered; Trusted Types + CSP.',
  probe: (m) => `<span id="${m}"></span>`,
  // A clobberable id in the app's own markup is not injection; impact needs
  // a global read or an HTML-injection render area in the same document.
  sinkRequires: /innerHTML|v-html|dangerouslySetInnerHTML|\b(?:config|settings|options)\.|window\.\w+\s*[.\[]/,
  contexts: [
    { name: 'user html render area', pattern: /innerHTML|v-html|dangerouslySetInnerHTML|document\.write/ },
    { name: 'named element access', pattern: /window\.\w+|document\.\w+\b|forms\[\w+\]/ },
  ],
  sources: [
    { name: 'comment/profile html', pattern: /comment|bio|profile|post/i },
    { name: 'id/name attribute in markup', pattern: /\b(?:id|name)\s*=\s*["']\w+["']/ },
  ],
  sinks: [
    { name: 'clobberable id/name attribute', pattern: CLOBBERABLE },
    { name: 'global read without declaration', pattern: /\b(?:config|settings|options)\.(?:url|api|src|href)\b/ },
    { name: 'form named access', pattern: /document\.forms|form\.\w+\.value/ },
    { name: 'anchor id shadowing', pattern: /<a[^>]+\b(?:id|name)\s*=\s*["'](?:config|settings|options|user|admin|token|api|url|src|href|action|form|window|document|location|name|id|length|event|status|closed|origin|parent|top|self|frames|history|navigator|screen|innerWidth|innerHeight)["']/i },
  ],
  sanitizers: [
    { name: 'DOMPurify (id/name handling)', pattern: /DOMPurify\.sanitize/ },
    { name: 'explicit const config', pattern: /const\s+(?:config|settings|options)\s*=/ },
  ],
  detect: ({ text }) => {
    const ids = [...text.matchAll(/\b(?:id|name)\s*=\s*["']([\w-]+)["']/gi)].map((m) => m[1]);
    const dupes = ids.filter((v, i) => ids.indexOf(v) !== i);
    return dupes.length ? [{
      status: 'informational', severity: 'info',
      title: `Duplicate id/name values (HTMLCollection clobbering surface): ${[...new Set(dupes)].join(', ')}`,
      evidence: 'duplicate named elements create HTMLCollection globals',
    }] : [];
  },
  reproSteps: [
    'In local lab page, inject the inert marker span id and confirm window[marker] resolves to the element (named access works).',
    'Then check whether app code reads any clobberable global (config/settings/url) without declaration; that read is the impact path.',
  ],
  labSample: {
    text: '<div id="config"></div><a id="config" href="https://example.invalid/">x</a> <!-- HEMKEL_CLOBBER_LAB -->\n<script>fetch(config.url); el.innerHTML = comment;</script>',
    marker: 'HEMKEL_CLOBBER_LAB',
    expectation: 'clobberable id + global read + innerHTML => potential',
  },
});
