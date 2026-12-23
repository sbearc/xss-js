/** external-subdomains.js — optional user-installed subdomain tools.
 *
 * Uses tools the USER already installed on PATH; never downloads/installs:
 *   subfinder  (projectdiscovery/subfinder)  subfinder -d <domain> -silent
 *   Sublist3r  (aboul3la/Sublist3r)          sublist3r -d <domain>
 *   SubDomz    (0xPugal/SubDomz)             subdomz.sh -d <domain> -s
 * Missing/failing tools are reported, never fatal. No shell: argv only,
 * domain validated as a hostname before it reaches any tool.
 */
import { spawn } from 'node:child_process';
import { accessSync, constants } from 'node:fs';
import { delimiter, join } from 'node:path';

export const EXTERNAL_SUBDOMAIN_TOOLS = [
  {
    name: 'subfinder',
    candidates: ['subfinder'],
    args: (domain) => ['-d', domain, '-silent', '-duc', '-timeout', '10', '-max-time', '1'],
    install: 'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
  },
  {
    name: 'sublist3r',
    candidates: ['sublist3r', 'Sublist3r', 'sublist3r.py'],
    args: (domain) => ['-d', domain],
    install: 'git clone https://github.com/aboul3la/Sublist3r && pip install -r Sublist3r/requirements.txt',
  },
  {
    name: 'subdomz',
    candidates: ['subdomz', 'SubDomz', 'subdomz.sh', 'SubDomz.sh'],
    args: (domain) => ['-d', domain, '-s'],
    install: 'git clone https://github.com/0xPugal/SubDomz && cd SubDomz && ./install.sh',
  },
];

export function findOnPath(candidates, env = process.env, platform = process.platform) {
  const dirs = String(env.PATH ?? env.Path ?? '').split(delimiter).filter(Boolean);
  const exts = platform === 'win32'
    ? String(env.PATHEXT ?? '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean)
    : [''];
  for (const dir of dirs) {
    for (const name of candidates) {
      for (const ext of exts) {
        const candidate = join(dir, name + (name.includes('.') ? '' : ext.toLowerCase()));
        try { accessSync(candidate, constants.X_OK); return candidate; } catch {}
        if (ext) {
          const upper = join(dir, name + ext.toUpperCase());
          try { accessSync(upper, constants.X_OK); return upper; } catch {}
        }
      }
    }
  }
  return null;
}

/** Parse host-per-line tool output (banners/noise tolerated). */
export function parseHostLines(text, domain) {
  const d = String(domain).toLowerCase();
  const subs = new Set();
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    let line = rawLine.trim().replace(/\x1b\[[0-9;]*m/g, '');
    const jsonHost = line.match(/"host"\s*:\s*"([^"]+)"/);
    if (jsonHost) line = jsonHost[1];
    line = line.replace(/^https?:\/\//i, '').split(/[\s/:]/)[0]
      .replace(/^\*\./, '').replace(/\.$/, '').toLowerCase();
    if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(line)
      && (line === d || line.endsWith(`.${d}`))) subs.add(line);
  }
  return [...subs].sort();
}

function runTool(tool, domain, { timeoutMs, env }) {
  const bin = findOnPath(tool.candidates, env);
  if (!bin) return Promise.resolve({ name: tool.name, status: 'not-found', subs: [], install: tool.install });
  return new Promise((resolve) => {
    let stdout = '';
    let settled = false;
    const done = (status, error = null) => {
      if (settled) return;
      settled = true;
      resolve({ name: tool.name, status, subs: parseHostLines(stdout, domain), error, install: tool.install });
    };
    let child;
    try {
      child = spawn(bin, tool.args(domain), { env, shell: false, windowsHide: true });
    } catch (e) { done('failed', e.message); return; }
    const timer = setTimeout(() => { child.kill('SIGKILL'); done('timeout', `timeout after ${timeoutMs}ms`); }, timeoutMs);
    child.stdout?.on('data', (chunk) => { if (stdout.length < 2_000_000) stdout += chunk; });
    child.stderr?.on('data', () => {});
    child.on('error', (e) => { clearTimeout(timer); done('failed', e.message); });
    child.on('close', (code) => {
      clearTimeout(timer);
      done(code === 0 || stdout ? 'ok' : 'failed', code === 0 ? null : `exit ${code}`);
    });
  });
}

/** Run every installed external tool in parallel. Never throws. */
export async function externalSubdomains(domain, { timeoutMs = 45000, env = process.env } = {}) {
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(domain)) {
    return EXTERNAL_SUBDOMAIN_TOOLS.map((t) => ({ name: t.name, status: 'skipped', subs: [], error: 'invalid domain', install: t.install }));
  }
  return Promise.all(EXTERNAL_SUBDOMAIN_TOOLS.map((tool) => runTool(tool, domain, { timeoutMs, env })));
}
