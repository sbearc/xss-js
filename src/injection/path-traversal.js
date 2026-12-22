/** path-traversal.js — DETECTION: user input reaching filesystem paths (CWE-22). */
import { defineModule } from './base.js';

const TRAVERSAL = /(?:\.\.\/|\.\.\\|%2e%2e[%/\\]|%252e%252e|\.\.%2f|\.\.%5c)/i;

export default defineModule({
  id: 'path-traversal', name: 'Path Traversal (detection)', cwe: 'CWE-22', severity: 'high',
  description: 'Detection of input flowing into file paths (read/write/download/include) without canonicalization + base-directory confinement, and traversal sequences in parameter values.',
  remediation: 'Resolve canonical path and verify it stays under the base directory; allowlist file IDs instead of names; reject separators/dot-segments in input.',
  probe: (m) => m,
  contexts: [
    { name: 'file download/read endpoint', pattern: /download|readFile|sendFile|createReadStream/i },
    { name: 'include/require of path', pattern: /\binclude\s*\(|\brequire\s*\(\s*(?:req|input|path)/ },
  ],
  sources: [
    { name: 'file/path parameter', pattern: /file|path|name|doc|template|page|download/i },
    { name: 'request parameter', pattern: /req\.(?:query|params|body)/ },
  ],
  sinks: [
    { name: 'fs read with input path', pattern: /readFile(?:Sync)?\s*\([^)]*(?:req|input|file|path|name)/ },
    { name: 'sendFile/download with input', pattern: /(?:sendFile|download)\s*\([^)]*(?:req|input|file|path)/ },
    { name: 'path join with input', pattern: /path\.join\s*\([^)]*(?:req|input|file|name)/ },
    { name: 'traversal sequence in code/value', pattern: TRAVERSAL },
  ],
  sanitizers: [
    { name: 'canonicalize + prefix check', pattern: /realpath|resolve\s*\([^)]*\)\.startsWith|startsWith\(baseDir|basename\s*\(/ },
  ],
  detect: ({ sources }) => sources
    .filter((s) => TRAVERSAL.test(s.rawValue ?? '') || TRAVERSAL.test(String(s.value ?? '')))
    .map((s) => ({
      status: 'potential', title: 'Traversal sequence in parameter value',
      evidence: `${s.type}:${s.name} = ${String(s.rawValue ?? s.value).slice(0, 80)}`,
      affectedParameter: `${s.type}:${s.name}`,
    })),
  reproSteps: [
    'Trace the parameter into the filesystem call in code; absence of canonicalize+confine is the core evidence.',
    'In local lab with your own files, request a lab file outside the base dir via dot-segments and confirm confinement behavior.',
    'This toolkit generates no traversal payloads for third-party targets; detection + lab validation only.',
  ],
  labSample: {
    text: 'const file = req.query.file;\nres.sendFile(path.join(__dirname, "public", file)); // HEMKEL_PATH_LAB',
    url: 'http://localhost:3000/download?file=../HEMKEL_PATH_LAB.txt',
    marker: 'HEMKEL_PATH_LAB',
    expectation: 'sendFile/path.join sink + traversal param => potential',
  },
});
