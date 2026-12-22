/** javascript-injection.js — input reaching JS code contexts / code-evaluation sinks. */
import { defineModule } from './base.js';

export default defineModule({
  id: 'javascript-injection', name: 'JavaScript Injection', cwe: 'CWE-94', severity: 'high',
  description: 'Input interpolated into JavaScript code position (inline script, JSON-in-script, eval-family sinks, javascript: URLs, Node vm/child_process string commands).',
  remediation: 'Pass data as data (JSON with proper escaping, data attributes); never eval/Function/vm on input; validate URL schemes; CSP without unsafe-inline/unsafe-eval.',
  probe: (m) => `/*${m}*/`,
  contexts: [
    { name: 'inline script block', pattern: /<script[\s>]/i },
    { name: 'JSON embedded in script', pattern: /<script[^>]*>[\s\S]{0,120}(?:JSON\.parse|=\s*\{)/ },
    { name: 'javascript: URL context', pattern: /href\s*=\s*["']?\s*javascript:/i },
  ],
  sources: [
    { name: 'query/hash input', pattern: /location\.(?:hash|search)|URLSearchParams|req\.query/ },
    { name: 'postMessage data', pattern: /addEventListener\s*\(\s*['"]message['"]|e\.data|event\.data/ },
  ],
  sinks: [
    { name: 'eval()', pattern: /\beval\s*\(/ },
    { name: 'Function constructor', pattern: /\bnew\s+Function\s*\(/ },
    { name: 'setTimeout string', pattern: /set(?:Timeout|Interval)\s*\(\s*['"`]/ },
    { name: 'Node vm runIn*', pattern: /vm\.runIn\w+\s*\(|new\s+vm\.Script\s*\(/ },
    { name: 'child_process string command', pattern: /exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)/ },
    { name: 'document.write script', pattern: /document\.write\s*\([^)]*<script/ },
  ],
  sanitizers: [
    { name: 'JSON.stringify with escaping', pattern: /JSON\.stringify\s*\([^)]*\)\.replace/ },
    { name: 'Trusted Types', pattern: /trustedTypes\.createPolicy/ },
  ],
  reproSteps: [
    'In local lab, place the inert JS comment marker in the input; determine whether it lands in string, code, or JSON context (context command).',
    'Quote/backslash survival in string context and </script> survival decide breakout; prove execution only in your lab page.',
  ],
  labSample: {
    text: 'const q = new URLSearchParams(location.search).get("q");\neval(q); // HEMKEL_JS_LAB',
    marker: 'HEMKEL_JS_LAB',
    expectation: 'eval sink + query source => potential',
  },
});
