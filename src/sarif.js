/** sarif.js — SARIF 2.1.0 output for GitHub code scanning / CI. */
const LEVEL = { VULN: 'error', POTENTIAL: 'warning', INFO: 'note' };
export function toSarif(result) {
  const rules = [...new Map(result.findings.map((f) => [f.category, {
    id: f.category.replace(/\s+/g, '-'),
    name: f.category,
    shortDescription: { text: f.category },
    properties: { cwe: f.cwe ?? null, tags: ['security'] },
  }])).values()];
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'xss.js', version: '3.0.0', rules } },
      results: result.findings.map((f) => ({
        ruleId: f.category.replace(/\s+/g, '-'),
        level: LEVEL[f.status] ?? 'note',
        message: { text: `${f.title} — ${f.evidence}`.slice(0, 1000) },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.url ?? 'unknown' } } }],
        properties: { severity: f.severity, classification: f.classification ?? null, parameter: f.parameter ?? null },
      })),
    }],
  };
}
