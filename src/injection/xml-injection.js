/** xml-injection.js — XML injection / XXE surface: DOCTYPE entities, XSLT, SOAP, SVG/XML parsers. */
import { defineModule } from './base.js';

export default defineModule({
  id: 'xml-injection', name: 'XML Injection', cwe: 'CWE-91', severity: 'medium',
  description: 'Input interpolated into XML or parsed with external entities enabled (XXE, CWE-611): entity expansion, XSLT injection, SOAP/XML structure control.',
  remediation: 'Disable DOCTYPE/external entities in every parser; build XML with encoders/DOM APIs, never string interpolation; schema-validate input.',
  probe: (m) => `<!--${m}-->`,
  contexts: [
    { name: 'xml document / doctype', pattern: /<\?xml|<!DOCTYPE/i },
    { name: 'soap / wsdl surface', pattern: /soap|wsdl|text\/xml|application\/xml/i },
  ],
  sources: [
    { name: 'xml request body', pattern: /req\.body|request\.data|xml.*input|input.*xml/i },
    { name: 'file upload xml/svg', pattern: /upload.*(?:xml|svg)|\.(?:xml|svg)["')\s]/i },
  ],
  sinks: [
    { name: 'DOCTYPE entity declaration', pattern: /<!ENTITY\s+\w+\s+(?:SYSTEM|PUBLIC)/i },
    { name: 'entity expansion enabled', pattern: /resolve_entities\s*=\s*True|noent\s*[:=]\s*true|expandEntityReferences\s*=\s*true|XMLParser\([^)]*resolve_entities/ },
    { name: 'unsafe XML parser call', pattern: /etree\.fromstring\s*\(|parseString\s*\(|DocumentBuilderFactory|XMLReader|SAXParser/ },
    { name: 'XSLT transform of input', pattern: /XSLT\s*\(|transform\s*\([^)]*(?:input|user|req)/ },
    { name: 'XML built by interpolation', pattern: /<\w+>\s*['"`]\s*\+|<\w+>\$\{/ },
  ],
  sanitizers: [
    { name: 'defusedxml', pattern: /defusedxml/ },
    { name: 'entities disabled', pattern: /resolve_entities\s*=\s*False|disallow-doctype|noent\s*[:=]\s*false|FEATURE_SECURE_PROCESSING/ },
  ],
  reproSteps: [
    'In local lab, parse XML containing only the inert comment marker; confirm parser settings (DOCTYPE/entity handling) from config/code.',
    'Entity behavior is proven with local lab files only — never external entity fetches against third parties.',
  ],
  labSample: {
    text: 'from lxml import etree\nparser = etree.XMLParser(resolve_entities=True)\nroot = etree.fromstring(req_body)  # HEMKEL_XML_LAB <!--HEMKEL_XML_LAB-->',
    marker: 'HEMKEL_XML_LAB',
    expectation: 'entity-expansion + parser sinks => potential',
  },
});
