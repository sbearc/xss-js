/**
 * vulnerable-lab.js — LOCAL vulnerable lab for integration tests / demos.
 * Binds 127.0.0.1 only. Deliberately vulnerable routes:
 *   GET  /?q=...        reflects q UNESCAPED (reflected XSS surface)
 *   GET  /               inline script: innerHTML = location.hash (DOM XSS)
 *                        postMessage listener without origin check
 *   POST /comment        stores comment, re-rendered unescaped on GET /
 *   GET  /safe?q=...     reflects q ESCAPED + textContent (must NOT be VULN)
 * Run: node examples/vulnerable-lab.js [port]
 */
import { createServer } from 'node:http';

export function createVulnerableLab() {
  const requests = [];
  let storedComment = '';
  const escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    requests.push({ method: req.method, path: url.pathname, query: url.search });
    if (req.method === 'POST' && url.pathname === '/comment') {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        storedComment = new URLSearchParams(body).get('comment') ?? '';
        res.writeHead(200, { 'content-type': 'text/html' })
          .end(`<html><body><div id="stored">${storedComment}</div></body></html>`);
      });
      return;
    }
    if (url.pathname === '/css') {
      const theme = url.searchParams.get('theme') ?? '';
      res.writeHead(200, { 'content-type': 'text/html' })
        .end(`<html><head><style>body{color:#111} ${theme}</style></head><body><h1>theme lab</h1></body></html>`);
      return;
    }
    if (url.pathname === '/csp') {
      // Markup reflects raw but CSP blocks inline event handlers:
      // HTML Injection CONFIRMED, XSS must stay POTENTIAL (v2.3 accuracy).
      const q = url.searchParams.get('q') ?? '';
      res.writeHead(200, {
        'content-type': 'text/html',
        'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'",
      }).end(`<html><body><h1>Results for: ${q}</h1></body></html>`);
      return;
    }
    if (url.pathname === '/ssti') {
      // Naive lab template: evaluates {{a*b}} arithmetic only.
      const name = url.searchParams.get('name') ?? '';
      const rendered = name.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g,
        (_, a, b) => String(Number(a) * Number(b)));
      res.writeHead(200, { 'content-type': 'text/html' })
        .end(`<html><body><h1>Hello ${rendered}</h1></body></html>`);
      return;
    }
    if (url.pathname === '/sqli') {
      // Simulated lab DB: boolean differential + verbose error on quote.
      const id = url.searchParams.get('id') ?? '';
      let body;
      if (id.includes("'")) body = 'SQL syntax error near quote (MySQL)';
      else if (/AND\s+1=2/i.test(id)) body = 'no results';
      else body = 'user: alice';
      res.writeHead(200, { 'content-type': 'text/html' }).end(`<html><body>${body}</body></html>`);
      return;
    }
    if (url.pathname === '/safe') {
      const q = url.searchParams.get('q') ?? '';
      res.writeHead(200, {
        'content-type': 'text/html',
        'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'",
      }).end(`<html><body><h1>Results for: ${escapeHtml(q)}</h1>
        <div id="out"></div>
        <script>document.getElementById('out').textContent = location.hash.slice(1);</script>
        </body></html>`);
      return;
    }
    const q = url.searchParams.get('q') ?? '';
    res.writeHead(200, { 'content-type': 'text/html' }).end(`<html><head><title>lab</title></head><body>
      <h1>Search results for: ${q}</h1>
      <form action="/" method="get">
        <input type="text" name="q" value="${q}">
        <input type="hidden" name="csrf" value="lab-token">
        <button type="submit">Search</button>
      </form>
      <form action="/comment" method="post">
        <textarea name="comment"></textarea>
        <input type="hidden" name="returnTo" value="/">
        <button type="submit">Post</button>
      </form>
      <div id="stored">${storedComment}</div>
      <div id="out"></div>
      <script>
        document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1));
        window.addEventListener('message', function (e) {
          document.getElementById('out').innerHTML = e.data;
        });
      </script>
    </body></html>`);
  });
  return {
    requests,
    listen: (port = 0) => new Promise((resolve) => {
      server.listen(port, '127.0.0.1', () => resolve(server.address()));
    }),
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const lab = createVulnerableLab();
  const addr = await lab.listen(Number(process.argv[2] ?? 31337));
  console.log(`vulnerable lab on http://127.0.0.1:${addr.port}/?q=test  (safe: /safe?q=test)`);
}
