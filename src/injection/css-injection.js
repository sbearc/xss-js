/** css-injection.js — user input inside CSS contexts (style element/attribute, CSSOM). */
import { defineModule } from './base.js';

export default defineModule({
  id: 'css-injection', name: 'CSS Injection', cwe: 'CWE-79', severity: 'medium',
  description: 'Input reflected into <style>, style attributes, or CSSOM rules: UI redress, attribute-selector data exfiltration patterns, legacy expression() execution.',
  remediation: 'Never interpolate input into CSS; use CSS custom properties with validated values (allowlist colors/lengths); CSP style-src without unsafe-inline where possible.',
  probe: (m) => `/*${m}*/`,
  contexts: [
    { name: 'style element', pattern: /<style[\s>]/i },
    { name: 'style attribute', pattern: /\sstyle\s*=\s*["']/i },
    { name: 'css custom property', pattern: /--[\w-]+\s*:/ },
  ],
  sources: [
    { name: 'theme/color parameter', pattern: /\b(?:theme|color|bg|font|css)\b/i },
    { name: 'query parameter', pattern: /req\.query|URLSearchParams|location\.search/ },
  ],
  sinks: [
    { name: 'style element content write', pattern: /createElement\(['"]style['"]\)|\.cssText\s*=|insertRule\s*\(/ },
    { name: 'style attribute set from input', pattern: /setAttribute\(['"]style['"]|\.style\.\w+\s*=\s*[^'"\s]/ },
    { name: 'legacy CSS expression()', pattern: /expression\s*\(/i },
    { name: 'CSS url() with variable', pattern: /url\(\s*['"]?\s*\+|url\(\$\{/ },
    { name: '@import with variable', pattern: /@import\s+[^;]*\+|@import\s+url\(\$\{/ },
  ],
  sanitizers: [
    { name: 'CSS.escape', pattern: /CSS\.escape\s*\(/ },
    { name: 'color/length allowlist validation', pattern: /isValidColor|validateColor|allowlist.*color/i },
  ],
  reproSteps: [
    'In local lab, place the inert CSS comment marker in the theme/color input; check whether it lands inside <style> or a style attribute.',
    'Measure which characters survive (braces, semicolons, url() parentheses) via encoding analysis.',
    'Rule-breaking requires surviving structural characters; marker reflection alone is informational.',
  ],
  labSample: {
    text: 'const theme = new URLSearchParams(location.search).get("theme");\nconst s = document.createElement("style"); s.textContent = theme; // HEMKEL_CSS_LAB\nel.style.cssText = theme;',
    marker: 'HEMKEL_CSS_LAB',
    expectation: 'style sink linked to query source => potential',
  },
});
