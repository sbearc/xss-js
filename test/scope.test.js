import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSecurityTxt, formatScopeLine, captureProgramTargets } from '../src/scope.js';

test('parseSecurityTxt reads contact/policy, ignores comments and junk', () => {
  const fields = parseSecurityTxt('# hi\r\nContact: mailto:team@owlsec.org\r\nPolicy: https://owlsec.org/policy\nExpires: 2027-01-01\n');
  assert.deepEqual(fields.contact, ['mailto:team@owlsec.org']);
  assert.deepEqual(fields.policy, ['https://owlsec.org/policy']);
});

test('scope line always carries | Contact:', () => {
  assert.equal(
    formatScopeLine('https://owlsec.org', parseSecurityTxt('Contact: mailto:team@owlsec.org\nPolicy: https://owlsec.org/p')),
    'scope https://owlsec.org: found | Contact: mailto:team@owlsec.org | Policy: https://owlsec.org/p',
  );
  assert.equal(
    formatScopeLine('https://ui.particle.academy', parseSecurityTxt('Contact: mailto:glenn@impactivism.net')),
    'scope https://ui.particle.academy: found | Contact: mailto:glenn@impactivism.net',
  );
  assert.match(formatScopeLine('https://x.example', parseSecurityTxt('Policy: https://x.example/p')), /\| Contact: - \| Policy:/);
  assert.equal(formatScopeLine('https://x.example', null), 'scope https://x.example: no security.txt');
  // SPA shell answering 200 HTML is not a security.txt
  assert.equal(formatScopeLine('https://discord.gg', parseSecurityTxt('<html>app</html>')), 'scope https://discord.gg: no security.txt');
});

test('captureProgramTargets keeps only Contact origins, dedupes, preserves order', async () => {
  const bodies = {
    'https://owlsec.org/.well-known/security.txt': 'Contact: mailto:team@owlsec.org\n',
    'https://tool.example/.well-known/security.txt': '<html>spa shell</html>',
    'https://tool.example/security.txt': '<html>spa shell</html>',
    'https://nocon.example/.well-known/security.txt': 'Policy: https://nocon.example/p\n',
    'https://particle.example/security.txt': 'Contact: mailto:glenn@impactivism.net\n',
  };
  const fetchImpl = async (url) => bodies[url]
    ? { ok: true, text: async () => bodies[url] }
    : { ok: false, text: async () => '' };
  const lines = [];
  const targets = await captureProgramTargets([
    'https://tool.example/app',
    'https://owlsec.org/',
    'https://owlsec.org/other',
    'https://nocon.example/',
    'https://particle.example/ui',
    'https://dead.example/',
  ], { fetchImpl, log: (l) => lines.push(l) });
  assert.deepEqual(targets, ['https://owlsec.org/', 'https://particle.example/ui']);
  assert.ok(lines.includes('scope https://owlsec.org: found | Contact: mailto:team@owlsec.org'));
  assert.ok(lines.includes('scope https://tool.example: no security.txt'));
  assert.ok(lines.includes('scope https://dead.example: no security.txt'));
  assert.equal(lines.at(-1), 'scope: 2/5 program targets (security.txt Contact)');
});
