/** json-injection.js — JSON structure control: string-built JSON, JSON-in-HTML, operator objects. */
import { defineModule } from './base.js';

export default defineModule({
  id: 'json-injection', name: 'JSON Injection', cwe: 'CWE-74', severity: 'medium',
  description: 'Input interpolated into JSON text or accepted as nested objects where scalars are expected: structure/field injection, duplicate keys, JSON embedded in HTML breaking script context, NoSQL operator smuggling.',
  remediation: 'Build JSON with serializers (JSON.stringify), never interpolation; schema-validate types (reject objects where scalars expected); escape </script> sequences when embedding JSON in HTML.',
  probe: (m) => `{"${m}":"${m}"}`,
  contexts: [
    { name: 'json response / body', pattern: /application\/json|JSON\.(?:parse|stringify)/ },
    { name: 'json embedded in html', pattern: /<script[^>]*type=["']application\/json["']|window\.__\w+__\s*=/ },
  ],
  sources: [
    { name: 'request body / query', pattern: /req\.(?:body|query)|request\.json/ },
    { name: 'nested object parameter', pattern: /\[\$?\w+\]=|\{\s*"\$\w+"\s*:/ },
  ],
  sinks: [
    { name: 'JSON built by string interpolation', pattern: /['"`]\{\s*["']\w+["']\s*:\s*["']\s*['"`]\s*\+|`\{[^`]*\$\{/ },
    { name: 'JSON.parse of input into merge/query', pattern: /(?:merge|assign|extend|find|findOne|update)\s*\([^)]*JSON\.parse\s*\([^)]*(?:req|input|body)/ },
    { name: 'operator object in query', pattern: /\{\s*"\$(?:gt|ne|where|regex|exists)"\s*:/ },
    { name: 'duplicate JSON keys', pattern: /"(\w+)"\s*:[^,}]+,\s*"\1"\s*:/ },
  ],
  sanitizers: [
    { name: 'schema validation (zod/joi/ajv)', pattern: /zod|joi\.|ajv|yup\.|class-validator/ },
    { name: 'JSON.stringify serializer', pattern: /JSON\.stringify\s*\(/ },
  ],
  detect: ({ sources }) => sources
    .filter((s) => /\w+\[\$\w+\]/.test(s.name) || /^\{\s*"\$/.test(String(s.value).trim()))
    .map((s) => ({
      status: 'potential', title: 'Nested/operator-shaped parameter value',
      evidence: `${s.type}:${s.name} = ${String(s.value).slice(0, 80)}`,
      affectedParameter: `${s.type}:${s.name}`,
    })),
  reproSteps: [
    'In local lab, send the inert marker object as a field value; check whether the API accepts objects where scalars are expected.',
    'Duplicate-key and embedded-JSON behavior are parser-specific; verify against your lab stack only.',
  ],
  labSample: {
    text: 'const body = JSON.parse(req.body);\ndb.users.find({ name: body.name }); // HEMKEL_JSON_LAB {"$ne":null}',
    url: 'http://localhost:3000/api?name[$ne]=HEMKEL_JSON_LAB',
    marker: 'HEMKEL_JSON_LAB',
    expectation: 'operator object + nested param => potential',
  },
});
