/** ws-check.js — minimal WebSocket client for lab message-reflection check. */
import { randomBytes, createHash } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
export function wsEchoCheck(wsUrl, message, timeout = 4000, { origin = null, headers = {} } = {}) {
  return new Promise((resolve) => {
    const u = new URL(wsUrl);
    const key = randomBytes(16).toString('base64');
    const secure = u.protocol === 'wss:';
    const socket = secure
      ? tls.connect(Number(u.port || 443), u.hostname, { servername: u.hostname })
      : net.connect(Number(u.port || 80), u.hostname);
    let buffer = Buffer.alloc(0); let upgraded = false;
    const done = (v) => { socket.destroy(); resolve(v); };
    const timer = setTimeout(() => done({ ok: false, error: 'timeout' }), timeout);
    socket.on('error', (e) => { clearTimeout(timer); done({ ok: false, error: e.message }); });
    socket.on(secure ? 'secureConnect' : 'connect', () => {
      const extra = [
        ...(origin ? [`Origin: ${origin}`] : []),
        ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
      ].join('\r\n');
      socket.write(`GET ${u.pathname}${u.search} HTTP/1.1\r\nHost: ${u.host}\r\nUpgrade: websocket\r\n`
        + `Connection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n${extra ? extra + '\r\n' : ''}\r\n`);
    });
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!upgraded) {
        const text = buffer.toString('latin1');
        if (!text.includes('101')) { clearTimeout(timer); return done({ ok: false, error: 'upgrade refused' }); }
        upgraded = true;
        const payload = Buffer.from(message);
        const mask = randomBytes(4);
        const masked = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]));
        const header = payload.length < 126
          ? Buffer.from([0x81, 0x80 | payload.length])
          : Buffer.from([0x81, 0x80 | 126, payload.length >> 8, payload.length & 0xff]);
        socket.write(Buffer.concat([header, mask, masked]));
        buffer = Buffer.alloc(0);
        return;
      }
      if (buffer.length >= 2) {
        const len = buffer[1] & 0x7f;
        const echoed = buffer.subarray(2, 2 + len).toString('utf8');
        clearTimeout(timer);
        done({ ok: true, echoed, reflected: echoed.includes(message) });
      }
    });
  });
}
