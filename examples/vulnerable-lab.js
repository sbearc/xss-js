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
import { createHash } from 'node:crypto';

export function createVulnerableLab() {
  const requests = [];
  const sockets = new Set();
  let storedComment = '';
  const labCache = new Map(); // keyed by URL only: headers are unkeyed (real cache behavior)
  const escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const server = createServer((req, res) => {
    let url;
    try { url = new URL(req.url, 'http://127.0.0.1'); }
    catch { url = { pathname: String(req.url).split('?')[0], search: '', searchParams: new URLSearchParams() }; }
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
    if (url.pathname === '/script') {
      const q = url.searchParams.get('q') ?? '';
      res.writeHead(200, { 'content-type': 'text/html' })
        .end(`<html><body><script>var name = "${q}"; document.title = name;</script>script lab</body></html>`);
      return;
    }
    if (url.pathname === '/attr') {
      const q = url.searchParams.get('q') ?? '';
      res.writeHead(200, { 'content-type': 'text/html' })
        .end(`<html><body><a id="go" href="${q}">go</a></body></html>`);
      return;
    }
    if (url.pathname === '/api/search' || url.pathname === '/graphql') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        let parsed = {}; try { parsed = JSON.parse(body || '{}'); } catch {}
        if (Array.isArray(parsed)) {
          res.writeHead(200, { 'content-type': 'application/json' })
            .end(JSON.stringify(parsed.map(() => ({ data: { __typename: 'Query' } }))));
          return;
        }
        const value = parsed.variables?.q ?? parsed.q ?? '';
        if (url.pathname === '/graphql' && /__schema|__type/.test(parsed.query ?? '')) {
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
            data: { __schema: { queryType: { name: 'Query' }, types: [{ name: 'User' }, { name: 'Query' }] } },
          }));
          return;
        }
        if (url.pathname === '/graphql' && /usr|emial/.test(parsed.query ?? '')) {
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
            errors: [{ message: 'Cannot query field "usr" on type "Query". Did you mean "user"?' }],
          }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ results: [value] }));
      });
      return;
    }
    if (url.pathname === '/private') {
      const authed = /session=lab-session/.test(req.headers.cookie ?? '');
      res.writeHead(authed ? 200 : 401, { 'content-type': 'text/html' })
        .end(authed ? '<html><body>private dashboard</body></html>' : '<html><body>login required</body></html>');
      return;
    }
    if (url.pathname === '/app.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' }).end(
        'fetch("/api/search",{method:"POST"}); fetch("/graphql",{method:"POST"}); const k="sk-lab-1234567890abcdef";' +
        'const ws=new WebSocket("ws://"+location.host+"/ws");' +
        '//# sourceMappingURL=/app.js.map');
      return;
    }
    if (url.pathname === '/openapi.json') {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        openapi: '3.0.0', info: { title: 'lab', version: '1' },
        paths: { '/api/search': { post: {} }, '/private': { get: {} } },
      }));
      return;
    }
    if (url.pathname === '/cors') {
      const origin = req.headers.origin ?? '';
      res.writeHead(200, {
        'content-type': 'text/html',
        ...(origin ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true', 'set-cookie': 'session=lab-cors; Path=/' } : {}),
      }).end('<html><body>cors lab</body></html>');
      return;
    }
    if (url.pathname === '/.env') {
      res.writeHead(200, { 'content-type': 'text/plain' }).end('APP_ENV=lab\nDB_PASSWORD=lab-only-not-real\n');
      return;
    }
    if (url.pathname === '/.git/HEAD') {
      res.writeHead(200, { 'content-type': 'text/plain' }).end('ref: refs/heads/main\n');
      return;
    }
    if (url.pathname === '/cache') {
      const key = url.pathname + url.search;
      if (!labCache.has(key)) {
        const host = req.headers['x-forwarded-host'] ?? 'lab.local';
        labCache.set(key, `<html><body><a href="https://${host}/">home</a> cached page</body></html>`);
      }
      res.writeHead(200, { 'content-type': 'text/html', 'x-cache': 'HIT' }).end(labCache.get(key));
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
      <nav><a href="/script?q=test">script</a> <a href="/attr?q=test">attr</a>
      <a href="/cors">cors</a> <a href="/cache">cache</a> <a href="/private">private</a></nav>
      <script src="/app.js"></script>
      <div id="stored">${storedComment}</div>
      <div id="out"></div>
      <script>
        document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1));
        try { var labWs = new WebSocket('ws://' + location.host + '/ws');
          labWs.onmessage = function (e) { document.getElementById('out').innerHTML = e.data; }; } catch (e) {}
        window.addEventListener('message', function (e) {
          document.getElementById('out').innerHTML = e.data;
        });
      </script>
    </body></html>`);
  });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  server.on('upgrade', (req, socket) => { sockets.add(socket); socket.on('close', () => sockets.delete(socket));
    const key = req.headers['sec-websocket-key'];
    if (!key) { socket.destroy(); return; }
    const accept = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);
    socket.on('data', (buf) => {
      if (buf.length < 2) return;
      const len = buf[1] & 0x7f; const masked = buf[1] & 0x80;
      let offset = 2; const mask = masked ? buf.subarray(2, 6) : null;
      if (masked) offset = 6;
      const payload = Buffer.from(buf.subarray(offset, offset + len));
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      const frame = Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
      socket.write(frame);
    });
  });
  return {
    requests,
    listen: (port = 0) => new Promise((resolve) => {
      server.listen(port, '127.0.0.1', () => resolve(server.address()));
    }),
    close: () => new Promise((resolve) => { for (const s of sockets) s.destroy(); server.closeAllConnections?.(); server.close(resolve); }),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const lab = createVulnerableLab();
  const addr = await lab.listen(Number(process.argv[2] ?? 31337));
  console.log(`vulnerable lab on http://127.0.0.1:${addr.port}/?q=test  (safe: /safe?q=test)`);
}
