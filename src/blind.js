/**
 * blind.js — Blind XSS planning + LOCAL-ONLY collector.
 *
 * Concept reference: services such as https://xss.report/c/mag show the
 * collector pattern (unique marker per field → callback proves execution in
 * a context you cannot see). This toolkit deliberately does NOT send any
 * payload or callback to any external service, automatically or otherwise.
 * The collector below binds to 127.0.0.1 only, for local-lab simulation,
 * and logs only the marker + timestamp + a redacted origin/path — never
 * cookies, DOM, or page content.
 */
import { createServer } from 'node:http';
import { generateMarker } from './marker.js';

export function blindPlan(fields = ['(field)']) {
  return {
    concept: 'Plant a unique inert marker per field on an in-scope target with your own test account; a hit on a collector YOU own proves later execution in an unseen render context (e.g. admin panel).',
    reference: 'https://xss.report/c/mag illustrates the external-collector concept. Do not point payloads at third-party collectors you do not control; this toolkit sends nothing externally.',
    rules: [
      'Only in-scope targets, only your own test accounts, only a collector you own.',
      'One unique marker per field so a hit identifies exactly one input.',
      'Record plant time, account, field, and marker; a hit without that mapping is weak evidence.',
      'A hit proves execution in the rendering context that fired it — capture timestamp + origin path only; do not collect cookies/DOM of other users.',
      'No hit ≠ safe: the value may render in a context that has not been viewed yet.',
    ],
    markers: fields.map((field) => ({ field, marker: generateMarker('HEMKEL_BLIND') })),
  };
}

export function createLocalCollector({ onHit } = {}) {
  const hits = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/hit') {
      const hit = {
        at: new Date().toISOString(),
        marker: (url.searchParams.get('marker') ?? '').slice(0, 64),
        // Origin/path only, query stripped: enough to map the render surface.
        origin: (url.searchParams.get('origin') ?? '').split('?')[0].slice(0, 200),
      };
      hits.push(hit);
      onHit?.(hit);
      res.writeHead(204).end();
    } else if (url.pathname === '/hits') {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(hits, null, 2));
    } else {
      res.writeHead(404, { 'content-type': 'text/plain' }).end('local blind-xss lab collector: /hit?marker=..&origin=.. , /hits\n');
    }
  });
  return {
    hits,
    listen: (port = 8787) => new Promise((resolve) => {
      server.listen(port, '127.0.0.1', () => resolve(server.address()));
    }),
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }),
  };
}
