/**
 * context.js — reflection context detection.
 *
 * Given HTML source and a marker, classify every occurrence into the output
 * context it landed in. Context decides which encoding was required; the
 * same reflection can be harmless in one context and dangerous in another.
 * This is a lexical scanner (not a full HTML parser) — results are labeled
 * with the evidence snippet so a human can verify each classification.
 */
import { findMarkers } from './marker.js';

const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'xlink:href', 'poster', 'background', 'cite', 'data']);
const RCDATA_TAGS = new Set(['title', 'textarea']);

function lastTagBefore(html, idx) {
  const before = html.slice(0, idx);
  const open = before.lastIndexOf('<');
  const close = before.lastIndexOf('>');
  if (open === -1 || open < close) return null; // not inside a tag
  return { start: open, text: before.slice(open) };
}

function enclosingBlock(html, idx, tag) {
  const lower = html.toLowerCase();
  const open = lower.lastIndexOf(`<${tag}`, idx);
  if (open === -1) return false;
  const close = lower.lastIndexOf(`</${tag}>`, idx);
  return open > close;
}

export function classifyAt(html, idx) {
  const snippet = html.slice(Math.max(0, idx - 60), idx + 60).replace(/\s+/g, ' ');
  const base = { index: idx, snippet };

  // HTML comment
  const commentOpen = html.lastIndexOf('<!--', idx);
  const commentClose = html.lastIndexOf('-->', idx);
  if (commentOpen > commentClose) return { ...base, context: 'html-comment', risk: 'info', note: 'Inside comment; breakout would need --> to survive.' };

  if (enclosingBlock(html, idx, 'script')) {
    const before = html.slice(html.toLowerCase().lastIndexOf('<script', idx), idx);
    const quote = [...before].reverse().find((c) => c === '"' || c === "'" || c === '`');
    const inString = quote && (before.split(quote).length % 2 === 0);
    return inString
      ? { ...base, context: 'script-string', risk: 'high-candidate', note: `Inside ${quote}-quoted JS string in <script>; quote/backslash survival decides breakout.` }
      : { ...base, context: 'script-code', risk: 'high-candidate', note: 'Inside <script> code position; any surviving syntax is significant.' };
  }
  if (enclosingBlock(html, idx, 'style')) return { ...base, context: 'style', risk: 'medium-candidate', note: 'Inside <style>; CSS context encoding applies.' };
  for (const tag of RCDATA_TAGS) {
    if (enclosingBlock(html, idx, tag)) return { ...base, context: `rcdata-${tag}`, risk: 'medium-candidate', note: `Inside <${tag}> (RCDATA); only a surviving </${tag}> breaks out.` };
  }

  const tag = lastTagBefore(html, idx);
  if (tag) {
    const m = tag.text.match(/<\s*([a-zA-Z][\w:-]*)/);
    const tagName = m ? m[1].toLowerCase() : 'unknown';
    const attrMatch = tag.text.match(/([\w:-]+)\s*=\s*"([^"]*)$/)
      ?? tag.text.match(/([\w:-]+)\s*=\s*'([^']*)$/)
      ?? tag.text.match(/([\w:-]+)\s*=\s*([^\s"'`=<>]*)$/);
    // Normalize to [_, attr, quote]: quoted forms carry the quote char.
    if (attrMatch) {
      const q = tag.text.slice(tag.text.indexOf('=', tag.text.indexOf(attrMatch[1])) + 1).trimStart()[0];
      attrMatch[2] = (q === '"' || q === "'") ? q : '';
    }
    if (attrMatch) {
      const [, attr, quote] = attrMatch;
      const a = attr.toLowerCase();
      if (/^on\w+$/.test(a)) return { ...base, context: 'event-handler-attribute', tag: tagName, attribute: a, risk: 'high-candidate', note: `Inside ${a}= handler on <${tagName}>; JS context.` };
      if (URL_ATTRS.has(a)) return { ...base, context: 'url-attribute', tag: tagName, attribute: a, risk: 'high-candidate', note: `Inside ${a}= URL attribute on <${tagName}>; scheme validation decides impact.` };
      if (a === 'style') return { ...base, context: 'style-attribute', tag: tagName, attribute: a, risk: 'medium-candidate', note: 'Inside style= attribute; CSS context.' };
      return {
        ...base, context: quote ? `html-attribute-${quote === '"' ? 'double' : 'single'}-quoted` : 'html-attribute-unquoted',
        tag: tagName, attribute: a, risk: quote ? 'medium-candidate' : 'high-candidate',
        note: quote ? `Inside ${quote}-quoted ${a}= on <${tagName}>.` : `Inside UNQUOTED ${a}= on <${tagName}>; space/backtick survival matters.`,
      };
    }
    return { ...base, context: 'inside-tag', tag: tagName, risk: 'medium-candidate', note: `Inside <${tagName} ...> tag markup (attribute-name position?).` };
  }

  // Template delimiters in text?
  const around = html.slice(Math.max(0, idx - 4), idx + 80);
  if (around.includes('{{')) return { ...base, context: 'template-expression', risk: 'medium-candidate', note: 'Marker sits inside {{ }} delimiters in HTML text — check CSTI.' };

  return { ...base, context: 'html-text', risk: 'medium-candidate', note: 'HTML text node; angle-bracket survival decides markup control.' };
}

export function detectContexts(html, marker) {
  return findMarkers(html, marker).map((idx) => classifyAt(html, idx));
}
