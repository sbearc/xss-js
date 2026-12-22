/**
 * injection/template-engines.js — passive template-engine fingerprinting.
 *
 * Identifies Jinja2, Twig, Nunjucks, Handlebars, EJS, Pug, and Freemarker
 * from signals already present in supplied text: imports/API calls, file
 * extensions, template syntax, and error-message fingerprints. It also
 * provides INERT delimiter probes (marker identifier inside the engine's
 * delimiters) for local-lab delimiter-survival checks.
 *
 * Passive only: nothing is sent anywhere, no expression is evaluated here,
 * and probes contain a bare marker identifier — no arithmetic, no attribute
 * access, no function calls.
 */
import { generateMarker } from '../marker.js';

export const ENGINES = [
  {
    id: 'jinja2', name: 'Jinja2', language: 'Python', delimiters: ['{{ }}', '{% %}'],
    probe: (m) => `{{${m}}}`,
    signals: [
      { label: 'jinja2 import/API', pattern: /from\s+jinja2|import\s+jinja2|jinja2\.Template|render_template|select_autoescape|SandboxedEnvironment/ },
      { label: '.jinja/.jinja2/.j2 extension', pattern: /\.(?:jinja2?|j2)\b/ },
      { label: 'Jinja error fingerprint', pattern: /jinja2\.exceptions|TemplateSyntaxError|UndefinedError.*jinja/i },
      { label: 'Jinja filter syntax', pattern: /\{\{[^}]+\|\s*(?:safe|e|escape|upper|lower|length|join|default)\b/ },
    ],
  },
  {
    id: 'twig', name: 'Twig', language: 'PHP', delimiters: ['{{ }}', '{% %}'],
    probe: (m) => `{{${m}}}`,
    signals: [
      { label: 'Twig PHP API', pattern: /Twig\\\\|new\s+\\?Twig|createTemplate\s*\(|twig.*render/i },
      { label: '.twig extension', pattern: /\.twig\b/ },
      { label: 'Twig error fingerprint', pattern: /Twig\\\\Error|Twig_Error|Unexpected token.*Twig/i },
      { label: 'Twig filter syntax', pattern: /\{\{[^}]+\|\s*(?:raw|e|escape|upper|lower|length|join|default)\b/ },
    ],
  },
  {
    id: 'nunjucks', name: 'Nunjucks', language: 'JavaScript', delimiters: ['{{ }}', '{% %}'],
    probe: (m) => `{{${m}}}`,
    signals: [
      { label: 'nunjucks import/API', pattern: /require\(['"]nunjucks['"]\)|from\s+['"]nunjucks['"]|nunjucks\.(?:render|renderString|configure)/ },
      { label: '.njk/.nunjucks extension', pattern: /\.(?:njk|nunjucks)\b/ },
      { label: 'Nunjucks error fingerprint', pattern: /nunjucks.*(?:Template render error|unknown block tag)|Error: template not found.*nunjucks/i },
    ],
  },
  {
    id: 'handlebars', name: 'Handlebars', language: 'JavaScript', delimiters: ['{{ }}', '{{{ }}}'],
    probe: (m) => `{{${m}}}`,
    signals: [
      { label: 'Handlebars API', pattern: /Handlebars\.(?:compile|registerHelper|registerPartial|SafeString)/ },
      { label: '.hbs/.handlebars extension', pattern: /\.(?:hbs|handlebars)\b/ },
      { label: 'triple-stache raw output', pattern: /\{\{\{[^}]+\}\}\}/ },
      { label: 'Handlebars error fingerprint', pattern: /Handlebars\.Exception|Parse error on line.*handlebars/i },
    ],
  },
  {
    id: 'ejs', name: 'EJS', language: 'JavaScript', delimiters: ['<% %>', '<%= %>', '<%- %>'],
    probe: (m) => `<%= ${m} %>`,
    signals: [
      { label: 'ejs import/API', pattern: /require\(['"]ejs['"]\)|from\s+['"]ejs['"]|ejs\.(?:render|compile|renderFile)/ },
      { label: '.ejs extension', pattern: /\.ejs\b/ },
      { label: 'EJS tag syntax', pattern: /<%[-=_#]?\s*[\w.]/ },
      { label: 'EJS error fingerprint', pattern: /ejs.*(?:Could not find the include file|Unexpected token)/i },
    ],
  },
  {
    id: 'pug', name: 'Pug', language: 'JavaScript', delimiters: ['#{ }', '#[ ]'],
    probe: (m) => `#{${m}}`,
    signals: [
      { label: 'pug import/API', pattern: /require\(['"]pug['"]\)|from\s+['"]pug['"]|pug\.(?:compile|render|renderFile)/ },
      { label: '.pug/.jade extension', pattern: /\.(?:pug|jade)\b/ },
      { label: 'Pug interpolation syntax', pattern: /#\{[\w.]+\}/ },
      { label: 'Pug error fingerprint', pattern: /pug.*(?:unexpected token|inconsistent indentation)|Jade.*error/i },
    ],
  },
  {
    id: 'freemarker', name: 'Freemarker', language: 'Java', delimiters: ['${ }', '<# >'],
    probe: (m) => `\${${m}}`,
    signals: [
      { label: 'Freemarker Java API', pattern: /freemarker\.template|new\s+Configuration\s*\(.*Version|Template\s+\w+\s*=\s*cfg\.getTemplate/ },
      { label: '.ftl/.ftlh extension', pattern: /\.(?:ftl|ftlh|ftlx)\b/ },
      { label: 'Freemarker directive syntax', pattern: /<#(?:assign|if|list|include|macro)\b|\$\{[\w.]+\}/ },
      { label: 'Freemarker error fingerprint', pattern: /freemarker\.core|TemplateException|FreeMarker template error/i },
    ],
  },
];

export function fingerprintEngines(text) {
  const src = String(text ?? '');
  return ENGINES.map((engine) => {
    const matched = engine.signals.filter((s) => s.pattern.test(src)).map((s) => s.label);
    const confidence = matched.length >= 2 ? 'high' : matched.length === 1 ? 'medium' : 'none';
    return {
      engine: engine.name, id: engine.id, language: engine.language,
      delimiters: engine.delimiters, confidence, signals: matched,
    };
  }).sort((a, b) => b.signals.length - a.signals.length);
}

export function inertEngineProbes() {
  const marker = generateMarker('HEMKEL_ENGINE');
  return {
    marker,
    note: 'Inert delimiter-survival probes for local lab / authorized target: bare marker identifier, no arithmetic or attribute access. Literal display = not compiled; consumed delimiters = template compilation candidate.',
    probes: ENGINES.map((e) => ({ engine: e.name, id: e.id, probe: e.probe(marker) })),
  };
}
