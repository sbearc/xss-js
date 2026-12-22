/** svg-injection.js — SVG upload/embed content carrying script, handlers, foreignObject, XXE. */
import { defineModule } from './base.js';

export default defineModule({
  id: 'svg-injection', name: 'SVG Injection', cwe: 'CWE-79', severity: 'medium',
  description: 'User-supplied SVG rendered inline or served as image/svg+xml with script, event handlers, javascript: links, foreignObject, or external entities.',
  remediation: 'Sanitize SVG with allowlist sanitizer (DOMPurify SVG profile); serve uploads from separate origin with Content-Disposition + nosniff + CSP sandbox; rasterize when possible.',
  probe: (m) => `<desc>${m}</desc>`,
  contexts: [
    { name: 'inline svg element', pattern: /<svg[\s>]/i },
    { name: 'svg upload/embed', pattern: /image\/svg\+xml|\.svg["')\s]|<object[^>]+svg|<embed[^>]+svg/i },
  ],
  sources: [
    { name: 'file upload', pattern: /upload|multer|multipart|req\.file/i },
    { name: 'avatar/icon field', pattern: /avatar|icon|logo/i },
  ],
  sinks: [
    { name: 'script inside svg', pattern: /<svg[\s\S]{0,400}<script/i },
    { name: 'event handler in svg', pattern: /<svg[\s\S]{0,400}\son\w+\s*=/i },
    { name: 'foreignObject', pattern: /<foreignObject/i },
    { name: 'javascript: link in svg', pattern: /<a[^>]+(?:href|xlink:href)\s*=\s*["']\s*javascript:/i },
    { name: 'external entity in svg', pattern: /<!ENTITY[^>]+SYSTEM/i },
    { name: 'animate/set handler trick', pattern: /<(?:animate|set)[^>]+(?:onbegin|attributeName\s*=\s*["']href)/i },
  ],
  sanitizers: [
    { name: 'DOMPurify SVG profile', pattern: /DOMPurify\.sanitize[^)]*USE_PROFILES|DOMPurify\.sanitize/ },
    { name: 'CSP sandbox on upload', pattern: /content-security-policy[^\n]*sandbox/i },
  ],
  reproSteps: [
    'In local lab, upload an SVG containing only the inert <desc> marker; record content-type, disposition, origin, and whether it renders inline.',
    'Check sanitizer survival of structural elements in lab copies; script execution proof only in your own lab viewer.',
  ],
  labSample: {
    text: '<svg xmlns="http://www.w3.org/2000/svg"><desc>HEMKEL_SVG_LAB</desc><script>/*lab*/</script></svg>\n// upload handler: req.file, served as image/svg+xml',
    marker: 'HEMKEL_SVG_LAB',
    expectation: 'script-in-svg sink + upload source => potential',
  },
});
