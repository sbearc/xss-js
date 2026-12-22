/** csti.js — Client-Side Template Injection: input compiled by a browser template engine. */
import { defineModule } from './base.js';

export default defineModule({
  id: 'csti', name: 'Client-Side Template Injection (CSTI)', cwe: 'CWE-79', severity: 'medium',
  description: 'Input reflected inside a client template scope (AngularJS/Vue/etc.) where template syntax in input is evaluated in the browser.',
  remediation: 'Never compile user input as client template; text interpolation with escaping only; migrate off EOL AngularJS; CSP without unsafe-eval.',
  probe: (m) => `{{${m}}}`,
  contexts: [
    { name: 'AngularJS ng-app scope', pattern: /ng-app|ng-controller|angular\.module/ },
    { name: 'Vue root / template delimiters', pattern: /new\s+Vue|createApp|\{\{[^}]+\}\}/ },
    { name: 'template delimiters in DOM', pattern: /\{\{[^}]+\}\}|\[\[[^\]]+\]\]/ },
  ],
  sources: [
    { name: 'reflected search/profile value', pattern: /search|query|profile|name/i },
    { name: 'location source', pattern: /location\.(?:hash|search)/ },
  ],
  sinks: [
    { name: 'AngularJS $compile / $interpolate', pattern: /\$compile\s*\(|\$interpolate\s*\(/ },
    { name: 'Vue template from input', pattern: /template\s*:\s*(?:input|user|req|location)/ },
    { name: 'innerHTML inside template scope', pattern: /ng-app[\s\S]{0,200}innerHTML|innerHTML[\s\S]{0,200}ng-app/ },
    { name: 'v-html / ng-bind-html', pattern: /v-html\s*=|ng-bind-html/ },
  ],
  sanitizers: [
    { name: 'Angular $sanitize', pattern: /\$sanitize\s*\(/ },
    { name: 'text interpolation only', pattern: /\{\{\s*[\w.]+\s*\}\}/ },
  ],
  reproSteps: [
    'In local lab, reflect the inert {{MARKER}} probe inside the template scope; literal display = escaping works, consumed delimiters = evaluation candidate.',
    'Confirm which framework/version compiles it; sandbox escape reachability is version-specific and lab-proven only.',
  ],
  labSample: {
    text: '<div ng-app="app"><p>{{HEMKEL_CSTI_LAB}}</p></div>\n<script>const q = location.search; el.innerHTML = q; $compile(el)($scope);</script>',
    marker: 'HEMKEL_CSTI_LAB',
    expectation: 'ng-app context + $compile sink => potential',
  },
});
