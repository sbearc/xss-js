/**
 * html.js — form / field / attribute inventory from HTML source.
 * Lexical extraction (regex-based) for triage: forms, every input-like field
 * (including hidden inputs), textareas, selects, buttons, and attributes
 * that carry URLs or inline handlers. Verify against a real DOM before
 * drawing conclusions — malformed HTML can fool any lexical scanner.
 */

function parseAttrs(attrText) {
  const attrs = {};
  const re = /([\w:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+)))?/g;
  let m;
  while ((m = re.exec(attrText)) !== null) {
    attrs[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return attrs;
}

function tags(html, name) {
  const re = new RegExp(`<${name}\\b([^>]*)>`, 'gi');
  return [...html.matchAll(re)].map((m) => ({ index: m.index, attrs: parseAttrs(m[1]) }));
}

export function inventoryHtml(html) {
  const lower = html.toLowerCase();
  const formRanges = tags(html, 'form').map((f) => {
    const close = lower.indexOf('</form>', f.index);
    return { start: f.index, end: close === -1 ? html.length : close, attrs: f.attrs };
  });
  const forms = formRanges.map((f) => ({
    action: f.attrs.action ?? '(self)', method: (f.attrs.method ?? 'get').toLowerCase(),
    enctype: f.attrs.enctype ?? 'application/x-www-form-urlencoded',
    autocomplete: f.attrs.autocomplete, novalidate: 'novalidate' in f.attrs,
  }));
  const formIndexAt = (idx) => formRanges.findIndex((r) => idx > r.start && idx < r.end);

  const fields = [
    ...tags(html, 'input').map((t) => ({ element: 'input', formIndex: formIndexAt(t.index), ...pickField(t.attrs) })),
    ...tags(html, 'textarea').map((t) => ({ element: 'textarea', formIndex: formIndexAt(t.index), ...pickField(t.attrs), type: 'textarea' })),
    ...tags(html, 'select').map((t) => ({ element: 'select', formIndex: formIndexAt(t.index), ...pickField(t.attrs), type: 'select' })),
    ...tags(html, 'button').map((t) => ({ element: 'button', formIndex: formIndexAt(t.index), ...pickField(t.attrs), type: t.attrs.type ?? 'submit' })),
  ];

  const hiddenInputs = fields.filter((f) => f.type === 'hidden');
  const inlineHandlers = [...html.matchAll(/<([a-zA-Z][\w:-]*)[^>]*\s(on\w+)\s*=/gi)]
    .map((m) => ({ tag: m[1].toLowerCase(), attribute: m[2].toLowerCase(), index: m.index }));
  const urlAttributes = [...html.matchAll(/<([a-zA-Z][\w:-]*)[^>]*\s(href|src|action|formaction)\s*=\s*["']([^"']*)["']/gi)]
    .map((m) => ({ tag: m[1].toLowerCase(), attribute: m[2].toLowerCase(), value: m[3].slice(0, 120) }));

  return {
    forms, fields, hiddenInputs, inlineHandlers, urlAttributes,
    summary: {
      formCount: forms.length, fieldCount: fields.length,
      hiddenInputCount: hiddenInputs.length,
      inlineHandlerCount: inlineHandlers.length,
      note: 'Hidden inputs are still attacker-controlled on submit — inventory them like any field; never trust their round-tripped value.',
    },
  };
}

function pickField(attrs) {
  return {
    name: attrs.name ?? '(unnamed)', id: attrs.id, type: (attrs.type ?? 'text').toLowerCase(),
    value: attrs.value !== undefined ? String(attrs.value).slice(0, 80) : undefined,
    placeholder: attrs.placeholder, maxlength: attrs.maxlength,
    pattern: attrs.pattern, required: 'required' in attrs,
    autocomplete: attrs.autocomplete,
  };
}
