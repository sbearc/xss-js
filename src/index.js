/**
 * index.js — public API surface for programmatic use.
 *   import { analyze, generateMarker, inertPolyglot } from './src/index.js';
 */
export { CATEGORIES, getCategory } from './categories.js';
export { generateMarker, inertPolyglot, templateProbe, findMarkers, PROBE_CHARS } from './marker.js';
export { describeEncoding, survivalMatrix } from './encoding.js';
export { detectContexts, classifyAt } from './context.js';
export { analyzeUrl, analyzeHeaders, INTERESTING_HEADERS } from './inputs.js';
export { inventoryHtml } from './html.js';
export { scanDom, SINKS, SOURCES, SANITIZER_SIGNALS, isConstantSink, isTrustedLoaderSink } from './dom.js';
export { analyzeCsp, detectDefenses } from './filters.js';
export { blindPlan, createLocalCollector } from './blind.js';
export { analyze, EVIDENCE_RULE } from './analyzer.js';
export { toJson, toHtml, escapeHtml } from './report.js';
export { ToolkitError } from './errors.js';
export { INJECTION_MODULES, getInjectionModule, analyzeInjections, validateAllLabs, fingerprintEngines, inertEngineProbes, ENGINES } from './injection/index.js';
export { scanTarget, scanUrls, isLocalTarget, dedupeFindings, findingDedupeKey, normalizeEvidenceText, contentHash, formatFindingLine, verifyDomFlow } from './scanner.js';
export { createProgressReporter } from './progress.js';
export { BrowserVerifier, verifyWithBrowser, resolveChromiumPath } from './browser-verify.js';
export { TAXONOMY, severityFor, assessCsp, analyzeOriginValidation, sinkReachability, encodingDifferential, classifySstiEvidence, classifySqliEvidence } from './evidence.js';
export { spaCrawl, isDestructiveControl, requestSurface } from './spa-crawl.js';
export { saveCheckpoint, loadCheckpoint, applyReverification } from './state.js';
export { diffReports, formatDiff } from './diff.js';
export { domSurface, inferPostMessageSchema, postMessageVariants, clobberCandidatesDeep, detectMergeGadgets, pollutionVectors, detectSanitizerFramework, mxssFixtures, classifyOriginValidation } from './dom-engine.js';
export { defaultConcurrency, innerConcurrency, browserConcurrency, createSemaphore } from './cpu.js';
