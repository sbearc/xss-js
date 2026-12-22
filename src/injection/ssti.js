/** ssti.js — Server-Side Template Injection: input compiled as a server template. */
import { defineModule } from './base.js';
import { fingerprintEngines } from './template-engines.js';

export default defineModule({
  id: 'ssti', name: 'Server-Side Template Injection (SSTI)', cwe: 'CWE-1336', severity: 'high',
  description: 'User input passed as template source (not as data) to Jinja2/Twig/Nunjucks/Handlebars/EJS/Pug/Freemarker etc., enabling expression evaluation up to RCE depending on engine/sandbox.',
  remediation: 'Never compile user input as template; pass input strictly as data with autoescaping on; sandbox/allowlist if user templates are a product feature; keep engine updated.',
  probe: (m) => `{{${m}}}`,
  contexts: [
    { name: 'template delimiters in output', pattern: /\{\{[^}]+\}\}|\{%[^%]+%\}|<%[^%]+%>|\$\{[^}]+\}/ },
    { name: 'template file render', pattern: /render_template|renderTemplate|\.render\s*\(|Template\s*\(/ },
  ],
  sources: [
    { name: 'request parameter into template', pattern: /req\.(?:query|body|params)|request\.(?:args|form|values)/ },
    { name: 'template name from input', pattern: /template.*(?:req|request|input|param)/i },
  ],
  sinks: [
    { name: 'Jinja2 from_string / Template(input)', pattern: /from_string\s*\(|jinja2\.Template\s*\(|Template\(\s*(?:req|request|input|user)/ },
    { name: 'Twig createTemplate', pattern: /createTemplate\s*\(|Twig.*render.*\$_(?:GET|POST|REQUEST)/ },
    { name: 'Nunjucks renderString', pattern: /renderString\s*\(/ },
    { name: 'Handlebars compile(input)', pattern: /Handlebars\.compile\s*\(\s*(?:req|input|user|template)/ },
    { name: 'EJS render(input)', pattern: /ejs\.render\s*\(\s*(?:req|input|user|template)/ },
    { name: 'Pug compile/render(input)', pattern: /pug\.(?:compile|render)\s*\(\s*(?:req|input|user|template)/ },
    { name: 'Freemarker Template from string', pattern: /new\s+Template\s*\([^,]+,\s*(?:input|user|request)/ },
    { name: 'generic render with user template', pattern: /\.render\s*\(\s*(?:req|request|input|userInput)/ },
  ],
  sanitizers: [
    { name: 'autoescaping enabled', pattern: /autoescape\s*[:=]\s*true|select_autoescape/ },
    { name: 'sandboxed environment', pattern: /SandboxedEnvironment|sandbox\s*[:=]\s*true/ },
  ],
  detect: ({ text }) => fingerprintEngines(text)
    .filter((e) => e.confidence !== 'none')
    .map((e) => ({
      status: 'informational', severity: 'info',
      title: `Template engine fingerprint: ${e.engine} (${e.confidence})`,
      evidence: e.signals.join('; '),
    })),
  reproSteps: [
    'Fingerprint the engine passively (syntax, error text, extensions) — see `engines` command.',
    'In local lab / authorized scope, submit the inert delimiter marker {{MARKER}}; check whether delimiters are consumed/evaluated or shown literally.',
    'Evaluation of a bare marker identifier proves template compilation, not RCE; severity follows engine sandbox + reachable objects, proven in lab only.',
  ],
  labSample: {
    text: 'from jinja2 import Template\nname = request.args.get("name")\nhtml = Template(name).render()  # HEMKEL_SSTI_LAB {{HEMKEL_SSTI_LAB}}',
    marker: 'HEMKEL_SSTI_LAB',
    expectation: 'Jinja2 Template(input) sink + fingerprint => potential + informational',
  },
});
