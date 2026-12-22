/** markdown-injection.js — Markdown rendering with raw HTML / unsafe link schemes. */
import { defineModule } from './base.js';

export default defineModule({
  id: 'markdown-injection', name: 'Markdown Injection', cwe: 'CWE-79', severity: 'medium',
  description: 'Markdown rendered with raw HTML enabled or unsafe URL schemes allowed in links/images, turning author content into markup/script contexts.',
  remediation: 'Disable raw HTML in the Markdown parser or sanitize output (DOMPurify); allowlist link/image schemes (http/https/mailto); encode link text/URLs.',
  probe: (m) => `[${m}](https://example.invalid/${m})`,
  contexts: [
    { name: 'markdown render area', pattern: /markdown|marked|remark|showdown|micromark/i },
    { name: 'raw html in markdown source', pattern: /^\s*<(?:div|p|span|table|details)\b/im },
  ],
  sources: [
    { name: 'comment/post/README field', pattern: /comment|post|readme|description|bio/i },
    { name: 'file upload .md', pattern: /\.md["')\s]|text\/markdown/i },
  ],
  sinks: [
    { name: 'marked without sanitize', pattern: /marked\s*\(|marked\.parse\s*\(/ },
    { name: 'raw HTML enabled', pattern: /html\s*:\s*true|allowDangerousHtml|rehype-raw|sanitize\s*:\s*false/ },
    { name: 'dangerous scheme link in source', pattern: /\]\(\s*(?:javascript|data|vbscript):/i },
    { name: 'rendered via innerHTML', pattern: /innerHTML\s*=\s*(?:marked|md\.render|renderMarkdown)/ },
  ],
  sanitizers: [
    { name: 'DOMPurify after render', pattern: /DOMPurify\.sanitize\s*\(\s*(?:marked|md\.render|html)/ },
    { name: 'rehype-sanitize', pattern: /rehype-sanitize|sanitizeSchema/ },
    { name: 'raw html disabled', pattern: /html\s*:\s*false/ },
  ],
  reproSteps: [
    'In local lab, render Markdown containing the inert marker link plus harmless raw formatting; record what survives.',
    'Scheme handling and raw-HTML survival are separate checks; execution proof only in your lab renderer.',
  ],
  labSample: {
    text: 'import { marked } from "marked";\nconst html = marked(comment, { }); // HEMKEL_MD_LAB\nel.innerHTML = marked(comment);',
    marker: 'HEMKEL_MD_LAB',
    expectation: 'marked + innerHTML sinks => potential',
  },
});
