// dom-convert.js — DOM-conversion consumer (Wave 12 / Phase E, D1 + D11)
//
// Converts unsafe HTML + JS inputs into safer equivalents:
//
//   HTML-side (this file):
//     * inline event handlers (onclick, onload, …) → external
//       `<page>.handlers.js` with addEventListener calls,
//       referenced by a `data-handler="N"` attribute on the
//       element.
//     * inline `style="…"` attributes → `el.style.setProperty`
//       calls in the same handlers file, again keyed by
//       `data-handler="N"`.
//     * `href="javascript:…"` → `addEventListener('click', …)`
//       in the handlers file, with preventDefault().
//     * inline `<script>…</script>` blocks → external
//       `<page>.js` / `<page>.N.js` files, referenced by
//       `<script src="…">`.
//     * inline `<style>…</style>` blocks → external
//       `<page>.css` / `<page>.N.css` files, referenced by
//       `<link rel="stylesheet" href="…">`.
//
//   JS-side (next commit):
//     * `el.innerHTML = concrete string` → `createElement` /
//       `appendChild` tree (parsed via the vendored HTML
//       parser and re-emitted as imperative DOM calls).
//     * tainted navigation (`location.href = user`,
//       `frame.src = user`) → wrapped in a `__safeNav`
//       protocol filter.
//     * `eval(dynamicArg)` → `/* [blocked: eval with dynamic
//       argument] */ void 0`.
//     * `document.write(literal)` →
//       `document.body.appendChild(document.createTextNode(literal))`.
//
// Public API:
//
//   const dc = require('jsanalyze/consumers/dom-convert');
//   const out = await dc.convertProject(files, options?);
//     // files: { 'page.html': '<html>…', 'app.js': '…' }
//     // returns: { 'page.html': '…rewritten…',
//     //            'page.handlers.js': '…',
//     //            'page.js': '…',
//     //            'page.css': '…' }
//     // Only files that actually changed appear in the output.
//
//   const out = dc.convertHtmlMarkup(html, pagePath, reserved?);
//     // pure HTML-side conversion. Returns { html, handlers,
//     //   extractedScripts, extractedStyles }.
//
// Design notes
// ------------
//
//   * Zero coupling to engine internals. The consumer uses the
//     vendored HTML parser (src/html.js) directly and, for the
//     JS-side step (next commit), the public Trace from
//     `analyze()`. No walker or transfer-function access.
//
//   * Source-preserving. HTML rewrites mutate the flat token
//     stream in place and re-emit via `html.serializeTokens`,
//     so unchanged regions keep their original byte sequence.
//     Only the attributes / tag names / nested content we
//     explicitly rewrite change.
//
//   * Idempotent. Running the converter twice on the same
//     input produces the same output (modulo collisions
//     between existing handler files and newly generated ones,
//     which are avoided by using page-scoped file names).

'use strict';

const { analyze, html, external, defaultTypeDB: DEFAULT_TDB } = require('../src/index.js');
const HtmlTemplates = require('./html-templates.js');

// Consumer-side DOM rewriter built on the public `jsanalyze` API:
// uses `trace` for semantic effects, taint flows, receiver types, and
// evaluated HTML literals, and the sibling `consumers/html-templates.js`
// helper (which itself uses only public `parse` + `html`) for AST spans
// and HTML accumulator templates.

// --- Runtime helper injected into rewritten JS ---------------------------
//
// Any JS file
// whose rewritten form references `__safeNav` gets this helper
// prepended. It's idempotent: if the input already defines
// `function __safeNav` we don't add a second copy.
const NAV_SAFE_FILTER =
  'function __safeNav(url){try{var s=String(url);var u=new URL(s,location.href);' +
  'if(u.protocol==="https:"||u.protocol==="http:")return s}' +
  'catch(e){}return undefined}';

// --- Safety & escaping helpers ------------------------------------------

const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'data', 'xlink:href']);

const JS_SCRIPT_TYPES = new Set([
  '',
  'module',
  'text/javascript',
  'application/javascript',
  'application/ecmascript',
  'text/ecmascript',
  'application/x-javascript',
  'application/x-ecmascript',
  'text/javascript1.0',
  'text/javascript1.1',
  'text/javascript1.2',
  'text/javascript1.3',
  'text/javascript1.4',
  'text/javascript1.5',
  'text/jscript',
  'text/livescript',
  'text/x-javascript',
  'text/x-ecmascript',
]);

const SINGLE_STMT_PARENTS = new Set([
  'IfStatement',
  'ForStatement',
  'WhileStatement',
  'DoWhileStatement',
  'ForInStatement',
  'ForOfStatement',
  'WithStatement',
  'LabeledStatement',
]);

function isUrlAttr(name) {
  return URL_ATTRS.has(String(name || '').toLowerCase());
}

function isEventAttr(name) {
  const n = String(name || '').toLowerCase();
  return n.length > 2 && n.slice(0, 2) === 'on';
}

function isJsScriptTag(attrs) {
  if (!Array.isArray(attrs)) return true;
  const typeAttr = attrs.find(a => a.name === 'type');
  if (!typeAttr) return true;
  const mime = String(typeAttr.value || '').split(';')[0].trim().toLowerCase();
  return JS_SCRIPT_TYPES.has(mime);
}

// Escape a JS single-quoted string literal cleanly so untrusted HTML ids,
// attribute names, and CSS properties/values can NEVER break out of quotes.
function jsSingleQuote(s) {
  const str = String(s == null ? '' : s);
  let out = "'";
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (c === '\\') out += '\\\\';
    else if (c === "'") out += "\\'";
    else if (c === '\n') out += '\\n';
    else if (c === '\r') out += '\\r';
    else if (c === '\u2028') out += '\\u2028';
    else if (c === '\u2029') out += '\\u2029';
    else out += c;
  }
  return out + "'";
}

// Normalize a URL attribute value per WHATWG URL parsing rules:
// strip ASCII tabs/newlines/CRs anywhere and trim leading/trailing C0 controls
// and spaces before checking the scheme.
function normalizeUrlSchemeCandidate(val) {
  return String(val == null ? '' : val)
    .replace(/[\t\n\r]+/g, '')
    .replace(/^[\x00-\x20]+/, '');
}

function extractJsSchemeBody(val) {
  const norm = normalizeUrlSchemeCandidate(val);
  if (norm.slice(0, 11).toLowerCase() === 'javascript:') {
    return norm.slice(11);
  }
  return null;
}

function isDangerousStaticUrl(val) {
  const norm = normalizeUrlSchemeCandidate(val);
  return /^(?:javascript|vbscript):/i.test(norm) ||
    /^data:\s*text\/html/i.test(norm);
}

// --- CSS declaration parser ---------------------------------------------
//
// Port of the legacy `parseStyleDecls`. Splits a style
// attribute value like `color: red; background: url(a.png);
// margin: 0 !important` into
// `[{prop, value, important}, …]`, respecting quoted strings
// and parenthesised function calls.
function parseStyleDecls(styleVal) {
  const parts = [];
  let depth = 0, cur = '', quote = '';
  for (let i = 0; i < styleVal.length; i++) {
    const c = styleVal[i];
    if (quote) {
      cur += c;
      if (c === '\\' && i + 1 < styleVal.length) {
        i++;
        cur += styleVal[i];
      } else if (c === quote) {
        quote = '';
      }
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      cur += c;
      continue;
    }
    if (c === '(') depth++;
    else if (c === ')' && depth > 0) depth--;
    if (c === ';' && depth === 0) {
      if (cur.trim()) parts.push(cur.trim());
      cur = '';
    } else {
      cur += c;
    }
  }
  if (cur.trim()) parts.push(cur.trim());

  const result = [];
  for (const d of parts) {
    const colon = d.indexOf(':');
    if (colon < 0) continue;
    const rawProp = d.slice(0, colon).trim();
    const prop = rawProp.startsWith('--') ? rawProp : rawProp.toLowerCase();
    let val = d.slice(colon + 1).trim();
    let important = false;
    const impIdx = val.toLowerCase().lastIndexOf('!important');
    if (impIdx >= 0 && impIdx === val.length - '!important'.length) {
      val = val.slice(0, impIdx).trim();
      important = true;
    }
    result.push({ prop, value: val, important });
  }
  return result;
}

// --- Filename & relative-path derivation --------------------------------

function dirOf(filePath) {
  const normalized = String(filePath || '').replace(/\\/g, '/');
  const slashIdx = normalized.lastIndexOf('/');
  return slashIdx >= 0 ? normalized.slice(0, slashIdx + 1) : '';
}

function baseNameOf(pagePath) {
  let b = String(pagePath || '').replace(/\\/g, '/');
  const slashIdx = b.lastIndexOf('/');
  if (slashIdx >= 0) b = b.slice(slashIdx + 1);
  const dotIdx = b.lastIndexOf('.');
  if (dotIdx >= 0) b = b.slice(0, dotIdx);
  return b;
}

function resolveRelativePath(baseDir, ref) {
  if (!ref) return null;
  const cleaned = String(ref).trim().split('#')[0].split('?')[0];
  if (!cleaned) return null;
  // External / non-project URLs stay untouched.
  if (/^[a-z][a-z0-9+.-]*:/i.test(cleaned) || cleaned.startsWith('//')) return null;
  const combined = cleaned.startsWith('/')
    ? cleaned.slice(1)
    : (baseDir + cleaned);
  const segs = combined.split('/');
  const out = [];
  for (const seg of segs) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (out.length > 0) out.pop();
    } else {
      out.push(seg);
    }
  }
  return out.join('/');
}

// --- HTML-side conversion -----------------------------------------------
//
// convertHtmlMarkup(htmlContent, pagePath, reservedIdents?) →
//   { html, handlers, extractedScripts, extractedStyles }
//
// Walks the HTML token stream and applies every HTML-side rewrite:
//   * inline JS <script> (preserving non-JS data/importmap script types)
//   * inline <style>
//   * inline on* handlers, style attrs, and javascript: href/action/src/data
// Escapes all interpolated identifiers/properties so generated handler JS
// is immune to string-breakout code injection, and scopes generated output
// filenames to `pagePath`'s directory to avoid subdirectory collisions.
function convertHtmlMarkup(htmlContent, pagePath, reservedIdents) {  // eslint-disable-line no-unused-vars
  const pageDir = dirOf(pagePath || 'page.html');
  const baseName = baseNameOf(pagePath || 'page.html');
  const handlersRel = baseName + '.handlers.js';
  const handlersFull = pageDir + handlersRel;

  const tokens = html.tokenize(htmlContent);
  let elemCounter = 0;
  const jsLines = [];
  let hasUserHandlerCode = false;
  const extractedScripts = [];
  const extractedStyles = [];
  let scriptIdx = 0;
  let styleIdx = 0;

  function findRawClose(startIdx, tagName) {
    for (let j = startIdx + 1; j < tokens.length; j++) {
      if (tokens[j].type === 'end' && tokens[j].tagName === tagName) return j;
    }
    return -1;
  }

  // First walk: extract executable inline <script> and <style> blocks
  // into external files. Non-JS script types (application/json, importmap,
  // application/ld+json, text/template, etc.) are preserved untouched.
  for (let ti = 0; ti < tokens.length; ti++) {
    const tok = tokens[ti];
    if (tok.type !== 'start') continue;

    if (tok.tagName === 'script') {
      const hasSrc = tok.attrs.some(a => a.name === 'src');
      if (hasSrc) continue;
      if (!isJsScriptTag(tok.attrs)) continue;
      const closeIdx = findRawClose(ti, 'script');
      if (closeIdx < 0) continue;
      let body = '';
      for (let k = ti + 1; k < closeIdx; k++) {
        if (tokens[k].type === 'text') body += tokens[k].value;
      }
      body = body.trim();
      if (!body) continue;
      const relName = scriptIdx === 0 ? baseName + '.js' : baseName + '.' + scriptIdx + '.js';
      const fullName = pageDir + relName;
      scriptIdx++;
      extractedScripts.push({ name: fullName, relName, content: body });
      tok.attrs.push({ name: 'src', nameRaw: 'src', value: relName, quoted: '"', boolean: false });
      for (let k = ti + 1; k < closeIdx; k++) {
        tokens[k] = { type: 'text', value: '', start: 0, end: 0 };
      }
      ti = closeIdx;
      continue;
    }

    if (tok.tagName === 'style') {
      const closeIdx = findRawClose(ti, 'style');
      if (closeIdx < 0) continue;
      let body = '';
      for (let k = ti + 1; k < closeIdx; k++) {
        if (tokens[k].type === 'text') body += tokens[k].value;
      }
      body = body.trim();
      if (!body) {
        // Strip empty inline <style></style> blocks cleanly so strict
        // `style-src 'self'` never encounters an inline <style> element.
        for (let k = ti; k <= closeIdx; k++) {
          tokens[k] = { type: 'text', value: '', start: 0, end: 0 };
        }
        ti = closeIdx;
        continue;
      }
      const relName = styleIdx === 0 ? baseName + '.css' : baseName + '.' + styleIdx + '.css';
      const fullName = pageDir + relName;
      styleIdx++;
      extractedStyles.push({ name: fullName, relName, content: body });
      tokens[ti] = {
        type: 'self',
        tagName: 'link',
        tagRaw: 'link',
        attrs: [
          { name: 'rel', nameRaw: 'rel', value: 'stylesheet', quoted: '"', boolean: false },
          { name: 'href', nameRaw: 'href', value: relName, quoted: '"', boolean: false },
        ],
      };
      for (let k = ti + 1; k <= closeIdx; k++) {
        tokens[k] = { type: 'text', value: '', start: 0, end: 0 };
      }
      ti = closeIdx;
      continue;
    }
  }

  // Second walk: for each start/self tag, extract inline event handlers +
  // style attributes + javascript: URLs (href, action, formaction, src, data).
  for (let ti = 0; ti < tokens.length; ti++) {
    const tok = tokens[ti];
    if (tok.type !== 'start' && tok.type !== 'self') continue;

    const events = [];
    let styleVal = null;
    let jsHref = null;
    let jsAction = null;
    let existingId = null;
    const keepAttrs = [];
    const seenAttrNames = new Set();

    for (const attr of tok.attrs) {
      // HTML5 first-wins duplicate attribute semantics: ignore duplicates.
      if (seenAttrNames.has(attr.name)) continue;
      seenAttrNames.add(attr.name);

      if (isEventAttr(attr.name)) {
        events.push({ event: attr.name.slice(2), handler: attr.value });
        continue;
      }
      if (attr.name === 'href') {
        const jsBody = extractJsSchemeBody(attr.value);
        if (jsBody !== null) {
          jsHref = jsBody;
          continue;
        }
      }
      if (attr.name === 'action' || attr.name === 'formaction') {
        const jsBody = extractJsSchemeBody(attr.value);
        if (jsBody !== null) {
          jsAction = { attr: attr.name, body: jsBody };
          continue;
        }
      }
      if ((attr.name === 'src' || attr.name === 'data') &&
          extractJsSchemeBody(attr.value) !== null) {
        // Strip javascript: from iframe/embed/object/script src/data.
        continue;
      }
      if (attr.name === 'style') {
        styleVal = attr.value;
        continue;
      }
      if (attr.name === 'id') existingId = attr.value;
      keepAttrs.push(attr);
    }

    if (events.length === 0 && jsHref === null && jsAction === null && !styleVal) {
      tok.attrs = keepAttrs;
      continue;
    }

    // Build the selector expression with safe JS string escaping.
    let sel;
    if (existingId) {
      sel = 'document.getElementById(' + jsSingleQuote(existingId) + ')';
    } else {
      const handlerId = String(elemCounter++);
      sel = 'document.querySelector(\'[data-handler="' + handlerId + '"]\')';
      keepAttrs.push({
        name: 'data-handler',
        nameRaw: 'data-handler',
        value: handlerId,
        quoted: '"',
        boolean: false,
      });
    }

    let opCount = events.length + (jsHref !== null ? 1 : 0) + (jsAction !== null ? 1 : 0);
    if (styleVal) opCount += parseStyleDecls(styleVal).length;
    const useVar = opCount > 1;
    const ref = useVar ? 'el' : sel;

    if (useVar) {
      jsLines.push('(function() {');
      jsLines.push('var ' + ref + ' = ' + sel + ';');
    }

    for (const ev of events) {
      hasUserHandlerCode = true;
      const body = ev.handler.trim();
      const evLit = jsSingleQuote(ev.event);
      const returnsSomething = /\breturn\b/.test(body);
      if (returnsSomething) {
        jsLines.push(ref + '.addEventListener(' + evLit + ', function(event) {');
        jsLines.push('  var __r = (function() { ' + body + ' }).call(this);');
        jsLines.push('  if (__r === false) event.preventDefault();');
        jsLines.push('});');
      } else {
        jsLines.push(ref + '.addEventListener(' + evLit +
          ', function(event) { ' + body + ' });');
      }
    }

    if (jsHref !== null) {
      hasUserHandlerCode = true;
      jsLines.push(ref + '.addEventListener(\'click\', function(event) {');
      jsLines.push('  event.preventDefault();');
      jsLines.push('  ' + jsHref);
      jsLines.push('});');
    }

    if (jsAction !== null) {
      hasUserHandlerCode = true;
      const evName = jsAction.attr === 'action' ? 'submit' : 'click';
      jsLines.push(ref + '.addEventListener(' + jsSingleQuote(evName) + ', function(event) {');
      jsLines.push('  event.preventDefault();');
      jsLines.push('  ' + jsAction.body);
      jsLines.push('});');
    }

    if (styleVal) {
      const decls = parseStyleDecls(styleVal);
      for (const d of decls) {
        jsLines.push(ref + '.style.setProperty(' + jsSingleQuote(d.prop) + ', ' +
          jsSingleQuote(d.value) + (d.important ? ', \'important\'' : '') + ');');
      }
    }

    if (useVar) {
      jsLines.push('})();');
    }

    tok.attrs = keepAttrs;
  }

  // Insert the handlers script reference right before </body>, or before the
  // first existing <script>, or at the end of the document.
  if (jsLines.length) {
    const handlerStart = {
      type: 'start',
      tagName: 'script',
      tagRaw: 'script',
      attrs: [{ name: 'src', nameRaw: 'src', value: handlersRel, quoted: '"', boolean: false }],
    };
    const handlerEnd = { type: 'end', tagName: 'script', tagRaw: 'script' };
    const newline = { type: 'text', value: '\n' };
    const handlerTokens = [handlerStart, handlerEnd, newline];

    let inserted = false;
    for (let ti = tokens.length - 1; ti >= 0; ti--) {
      if (tokens[ti].type === 'end' && tokens[ti].tagName === 'body') {
        tokens.splice(ti, 0, ...handlerTokens);
        inserted = true;
        break;
      }
    }
    if (!inserted) {
      for (let ti = 0; ti < tokens.length; ti++) {
        if (tokens[ti].type === 'start' && tokens[ti].tagName === 'script') {
          tokens.splice(ti, 0, ...handlerTokens);
          inserted = true;
          break;
        }
      }
    }
    if (!inserted) {
      tokens.push(...handlerTokens);
    }
  }

  return {
    html: html.serializeTokens(tokens),
    handlers: jsLines.length
      ? { name: handlersFull, relName: handlersRel, content: jsLines.join('\n'), styleOnly: !hasUserHandlerCode }
      : null,
    extractedScripts,
    extractedStyles,
  };
}

// --- JS-side conversion -------------------------------------------------

const SVG_NS = 'http://www.w3.org/2000/svg';
const MATHML_NS = 'http://www.w3.org/1998/Math/MathML';

function elementNsFor(tag, parentNs) {
  if (tag === 'svg') return SVG_NS;
  if (tag === 'math') return MATHML_NS;
  return parentNs || null;
}

function childNsFor(tag, elemNs) {
  if (elemNs === SVG_NS && (tag === 'foreignobject' || tag === 'desc' || tag === 'title')) {
    return null;
  }
  return elemNs;
}

function createElementCall(tag, tagRaw, ns) {
  if (ns) {
    const emitTag = (ns === SVG_NS && tagRaw) ? tagRaw : tag;
    return 'document.createElementNS(' + JSON.stringify(ns) + ', ' + JSON.stringify(emitTag) + ')';
  }
  return 'document.createElement(' + JSON.stringify(tag) + ')';
}

// emitAdoptedStyleSheetCall(cssExpr, parentExpr) — emit a strict-CSP-safe
// Constructable Stylesheet adoption (`new CSSStyleSheet().replaceSync(css)` +
// `adoptedStyleSheets`), avoiding `document.createElement("style")` which
// violates `style-src 'self'` (`style-src-elem`). Targets the ShadowRoot when
// `parentExpr` lives inside Shadow DOM, falling back to `document`.
function emitAdoptedStyleSheetCall(cssExpr, parentExpr) {
  return '(function(){var __ss=new CSSStyleSheet();__ss.replaceSync(' + cssExpr + ');' +
    'var __rn=(' + parentExpr + '&&' + parentExpr + '.getRootNode)?' + parentExpr + '.getRootNode():document;' +
    'var __t=(__rn&&__rn.adoptedStyleSheets)?__rn:document;' +
    '__t.adoptedStyleSheets=__t.adoptedStyleSheets.concat([__ss]);}());';
}

// emitStyleSetAttrReplacement(recv, valExpr, concreteVal) — rewrite
// `recv.setAttribute("style", val)` to CSP-safe CSSOM calls (`style.setProperty`
// for concrete declarations, `style.cssText` for dynamic values), avoiding
// `style-src-attr` violations under strict `style-src 'self'`.
function emitStyleSetAttrReplacement(recv, valExpr, concreteVal) {
  if (typeof concreteVal === 'string') {
    const decls = parseStyleDecls(concreteVal);
    const stmts = ['__e.style.cssText=""'];
    for (const d of decls) {
      stmts.push('__e.style.setProperty(' + JSON.stringify(d.prop) + ',' +
        JSON.stringify(d.value) + (d.important ? ',"important"' : '') + ')');
    }
    return '(function(__e){' + stmts.join(';') + '}(' + recv + '))';
  }
  return '(function(__e){__e.style.cssText=String(' + valExpr + ')}(' + recv + '))';
}

// emitStaticAttrLines(varName, attr) — emit a safe attribute assignment for a
// static HTML/SVG attribute, stripping inline on* handlers, srcdoc, and dangerous
// javascript:/vbscript:/data:text/html URLs. Rewrites `style="..."` to CSP-safe
// `el.style.setProperty(...)` calls and preserves original attribute case for
// SVG attributes (e.g. `viewBox`, `preserveAspectRatio`).
function emitStaticAttrLines(varName, attr, lines, ns) {
  const name = String(attr.name || '').toLowerCase();
  if (isEventAttr(name) || name === 'srcdoc') {
    lines.push('/* [blocked: unsafe attribute ' + JSON.stringify(name) + '] */');
    return;
  }
  if (isUrlAttr(name) && isDangerousStaticUrl(attr.value)) {
    lines.push('/* [blocked: unsafe URL attribute ' + JSON.stringify(name) + '] */');
    return;
  }
  if (name === 'style') {
    const decls = parseStyleDecls(String(attr.value || ''));
    for (const d of decls) {
      lines.push(varName + '.style.setProperty(' + JSON.stringify(d.prop) +
        ', ' + JSON.stringify(d.value) + (d.important ? ', "important"' : '') + ');');
    }
    return;
  }
  const emitName = (ns === SVG_NS && attr.nameRaw) ? attr.nameRaw : name;
  lines.push(varName + '.setAttribute(' + JSON.stringify(emitName) +
    ', ' + JSON.stringify(attr.value) + ');');
}

// emitDomCalls(node, receiverExpr, depth?, varCounter?, initialNs?)
//
// Iterative O(1)-stack DOM-call emitter. Given an HtmlNode (fragment or
// element) and a JS receiver expression, returns imperative DOM calls that
// construct the subtree safely:
//   * NEVER turns `<script>` inside innerHTML/outerHTML/insertAdjacentHTML
//     into live executing `document.createElement("script")` (HTML5 treats
//     `<script>` inserted via innerHTML as inert; converting to createElement
//     would escalate it into live script execution!).
//   * Strips inline `on*` event attributes, `srcdoc`, and dangerous URLs.
//   * Uses `document.createElementNS` for `<svg>` and `<math>` subtrees.
function emitDomCalls(rootNode, receiverExpr, depth, varCounter, initialNs) {
  if (!rootNode) return '';
  if (!varCounter) varCounter = { n: 0 };
  const lines = [];
  const stack = [];
  const initChildren = rootNode.children || [];
  const startNs = initialNs || null;
  for (let i = initChildren.length - 1; i >= 0; i--) {
    stack.push({ child: initChildren[i], parent: receiverExpr, ns: startNs });
  }
  while (stack.length > 0) {
    const { child, parent, ns } = stack.pop();
    if (!child) continue;
    if (child.type === 'text') {
      if (child.value === '') continue;
      lines.push(parent + '.appendChild(document.createTextNode(' +
        JSON.stringify(child.value) + '));');
      continue;
    }
    if (child.type === 'comment') {
      lines.push(parent + '.appendChild(document.createComment(' +
        JSON.stringify(child.value) + '));');
      continue;
    }
    if (child.type !== 'element') continue;
    // Security invariant: `<script>` inserted via innerHTML/outerHTML/
    // insertAdjacentHTML is inert per HTML5. Emitting createElement("script")
    // would execute it! Replace with an inert comment node instead.
    if (child.tag === 'script') {
      lines.push(parent + '.appendChild(document.createComment("[inert script removed]"));');
      continue;
    }
    if (child.tag === 'style') {
      const cssText = (child.children || [])
        .filter(c => c && c.type === 'text')
        .map(c => c.value)
        .join('');
      if (cssText.trim()) {
        lines.push(emitAdoptedStyleSheetCall(JSON.stringify(cssText), parent));
      }
      continue;
    }
    const elemNs = elementNsFor(child.tag, ns);
    const nextNs = childNsFor(child.tag, elemNs);
    const varName = '__n' + (varCounter.n++);
    lines.push('var ' + varName + ' = ' + createElementCall(child.tag, child.tagRaw, elemNs) + ';');
    const seenAttrs = new Set();
    for (const attr of child.attrList || []) {
      if (seenAttrs.has(attr.name)) continue;
      seenAttrs.add(attr.name);
      emitStaticAttrLines(varName, attr, lines, elemNs);
    }
    lines.push(parent + '.appendChild(' + varName + ');');
    const grand = child.children || [];
    for (let i = grand.length - 1; i >= 0; i--) {
      stack.push({ child: grand[i], parent: varName, ns: nextNs });
    }
  }
  return lines.join('\n');
}

function detectLineIndent(source, pos) {
  let lineStart = pos;
  while (lineStart > 0 && source[lineStart - 1] !== '\n') lineStart--;
  let end = lineStart;
  while (end < source.length) {
    const ch = source[end];
    if (ch === ' ' || ch === '\t') end++;
    else break;
  }
  return source.slice(lineStart, end);
}

// Fallback scanner for hand-crafted templates lacking AST `betweenRange`.
// Respects strings, line/block comments, and ASI newlines.
function findOpenStmtEnd(source, openStart, loopStart) {
  let i = openStart;
  let state = 'code';
  let quote = null;
  let sawEq = false;
  let sawLiteral = false;
  while (i < loopStart) {
    const ch = source[i];
    if (state === 'code') {
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
        state = 'string';
        i++;
        continue;
      }
      if (ch === '/' && source[i + 1] === '/') {
        state = 'line-comment';
        i += 2;
        continue;
      }
      if (ch === '/' && source[i + 1] === '*') {
        state = 'block-comment';
        i += 2;
        continue;
      }
      if (ch === '=') sawEq = true;
      if (ch === ';') return i + 1;
      if ((ch === '\n' || ch === '\r') && sawEq && sawLiteral) return i + 1;
      i++;
      continue;
    }
    if (state === 'string') {
      if (ch === '\\') { i += 2; continue; }
      if (ch === quote) {
        state = 'code';
        if (sawEq) sawLiteral = true;
        i++;
        continue;
      }
      i++;
      continue;
    }
    if (state === 'line-comment') {
      if (ch === '\n' || ch === '\r') {
        state = 'code';
        if (sawEq && sawLiteral) return i + 1;
      }
      i++;
      continue;
    }
    if (state === 'block-comment') {
      if (ch === '*' && source[i + 1] === '/') {
        state = 'code';
        i += 2;
        continue;
      }
      i++;
      continue;
    }
  }
  return loopStart;
}

// emitChildBlock(child, parentRef, jsSource) — return lines creating one
// dynamic child element safely:
//   * Blocks `<script>` tags (inert comment instead of live script).
//   * Strips `on*` and `srcdoc` attributes.
//   * Guards dynamic URL attributes (`href`/`src`/`action`/`formaction`/`data`)
//     with `__safeNav(...)` and blocks dangerous static URLs.
//   * Emits all `textParts` (prefix/suffix text + expressions) without loss.
function emitChildBlock(child, parentRef, jsSource, parentNs) {
  if (child && Array.isArray(child.treeNodes) && child.treeNodes.length > 0) {
    return emitTemplateTree(child.treeNodes, parentRef, jsSource, parentNs);
  }
  if (child && child.tree) {
    return emitTemplateTree(child.tree, parentRef, jsSource, parentNs);
  }
  if (child.tag === 'script') {
    return [parentRef + '.appendChild(document.createComment("[inert script removed]"));'];
  }
  if (child.tag === 'style') {
    const cssPieces = [];
    if (Array.isArray(child.textParts) && child.textParts.length > 0) {
      for (const p of child.textParts) {
        if (p.kind === 'literal' && p.value !== '') cssPieces.push(JSON.stringify(p.value));
        else if (p.kind === 'expr') cssPieces.push('String(' + jsSource.slice(p.start, p.end) + ')');
      }
    } else if (child.textExpr) {
      cssPieces.push('String(' + jsSource.slice(child.textExpr.start, child.textExpr.end) + ')');
    }
    if (cssPieces.length === 0) return [];
    return [emitAdoptedStyleSheetCall(cssPieces.join(' + '), parentRef)];
  }
  const elemNs = elementNsFor(child.tag, parentNs);
  const lines = [];
  lines.push('var __c = ' + createElementCall(child.tag, child.tagRaw, elemNs) + ';');
  const seenAttrs = new Set();
  for (const attr of child.attrs || []) {
    const name = String(attr.name || '').toLowerCase();
    if (seenAttrs.has(name)) continue;
    seenAttrs.add(name);
    if (isEventAttr(name) || name === 'srcdoc') {
      lines.push('/* [blocked: unsafe attribute ' + JSON.stringify(name) + '] */');
      continue;
    }
    const emitName = (elemNs === SVG_NS && attr.nameRaw) ? attr.nameRaw : name;
    if (attr.parts.length === 1 && attr.parts[0].kind === 'literal') {
      emitStaticAttrLines('__c', { name, nameRaw: attr.nameRaw, value: attr.parts[0].value }, lines, elemNs);
      continue;
    }
    const pieces = attr.parts.map(p => {
      if (p.kind === 'literal') return JSON.stringify(p.value);
      return '(' + jsSource.slice(p.start, p.end) + ')';
    });
    const valExpr = pieces.join(' + ');
    if (name === 'style') {
      lines.push('__c.style.cssText = ' + valExpr + ';');
    } else if (isUrlAttr(name)) {
      lines.push('var __u = __safeNav(' + valExpr + ');');
      lines.push('if (__u !== undefined) __c.setAttribute(' +
        JSON.stringify(emitName) + ', __u);');
    } else {
      lines.push('__c.setAttribute(' + JSON.stringify(emitName) + ', ' + valExpr + ');');
    }
  }
  lines.push(parentRef + '.appendChild(__c);');
  if (Array.isArray(child.textParts) && child.textParts.length > 0) {
    for (const p of child.textParts) {
      if (p.kind === 'literal') {
        if (p.value !== '') {
          lines.push('__c.appendChild(document.createTextNode(' +
            JSON.stringify(p.value) + '));');
        }
      } else if (p.kind === 'expr') {
        const textSrc = jsSource.slice(p.start, p.end);
        lines.push('__c.appendChild(document.createTextNode(' + textSrc + '));');
      }
    }
  } else if (child.textExpr) {
    const textSrc = jsSource.slice(child.textExpr.start, child.textExpr.end);
    lines.push('__c.appendChild(document.createTextNode(' + textSrc + '));');
  }
  return lines;
}

// emitTemplateTree(rootNode, parentRef, jsSource, parentNs) — iterative
// O(1)-stack emitter for arbitrary-depth nested dynamic HTML templates
// (produced by `parseFragmentTree`). Neutralizes `<script>`, strips `on*` and
// `srcdoc`, guards dynamic URL attributes with `__safeNav(...)`, preserves
// SVG/MathML namespaces, and emits safe `createTextNode` for every text slot.
function emitTemplateTree(rootOrList, parentRef, jsSource, parentNs) {
  const lines = [];
  let varCounter = 0;
  const stack = [];
  if (Array.isArray(rootOrList)) {
    for (let i = rootOrList.length - 1; i >= 0; i--) {
      stack.push({ node: rootOrList[i], parent: parentRef, ns: parentNs || null });
    }
  } else {
    stack.push({ node: rootOrList, parent: parentRef, ns: parentNs || null });
  }
  while (stack.length > 0) {
    const { node, parent, ns } = stack.pop();
    if (!node) continue;
    if (node.type === 'text') {
      for (const p of node.parts || []) {
        if (p.kind === 'literal') {
          if (p.value !== '') {
            lines.push(parent + '.appendChild(document.createTextNode(' +
              JSON.stringify(p.value) + '));');
          }
        } else if (p.kind === 'expr') {
          lines.push(parent + '.appendChild(document.createTextNode(' +
            jsSource.slice(p.start, p.end) + '));');
        }
      }
      continue;
    }
    if (node.type === 'comment') {
      lines.push(parent + '.appendChild(document.createComment(' +
        JSON.stringify(node.text || '') + '));');
      continue;
    }
    if (node.type === 'element') {
      if (node.tag === 'script') {
        lines.push(parent + '.appendChild(document.createComment("[inert script removed]"));');
        continue;
      }
      if (node.tag === 'style') {
        const cssPieces = [];
        for (const kid of node.children || []) {
          if (kid && kid.type === 'text') {
            for (const p of kid.parts || []) {
              if (p.kind === 'literal' && p.value !== '') cssPieces.push(JSON.stringify(p.value));
              else if (p.kind === 'expr') cssPieces.push('String(' + jsSource.slice(p.start, p.end) + ')');
            }
          }
        }
        if (cssPieces.length > 0) {
          lines.push(emitAdoptedStyleSheetCall(cssPieces.join(' + '), parent));
        }
        continue;
      }
      const elemNs = elementNsFor(node.tag, ns);
      const varName = '__c' + (varCounter++);
      lines.push('var ' + varName + ' = ' + createElementCall(node.tag, node.tagRaw, elemNs) + ';');
      const seenAttrs = new Set();
      for (const attr of node.attrs || []) {
        const name = String(attr.name || '').toLowerCase();
        if (seenAttrs.has(name)) continue;
        seenAttrs.add(name);
        if (isEventAttr(name) || name === 'srcdoc') {
          lines.push('/* [blocked: unsafe attribute ' + JSON.stringify(name) + '] */');
          continue;
        }
        const emitName = (elemNs === SVG_NS && attr.nameRaw) ? attr.nameRaw : name;
        if (attr.parts.length === 1 && attr.parts[0].kind === 'literal') {
          emitStaticAttrLines(varName, { name, nameRaw: attr.nameRaw, value: attr.parts[0].value }, lines, elemNs);
          continue;
        }
        const pieces = attr.parts.map(p => {
          if (p.kind === 'literal') return JSON.stringify(p.value);
          return '(' + jsSource.slice(p.start, p.end) + ')';
        });
        const valExpr = pieces.join(' + ');
        if (name === 'style') {
          lines.push(varName + '.style.cssText = ' + valExpr + ';');
        } else if (isUrlAttr(name)) {
          lines.push('var __u = __safeNav(' + valExpr + ');');
          lines.push('if (__u !== undefined) ' + varName + '.setAttribute(' +
            JSON.stringify(emitName) + ', __u);');
        } else {
          lines.push(varName + '.setAttribute(' + JSON.stringify(emitName) + ', ' + valExpr + ');');
        }
      }
      lines.push(parent + '.appendChild(' + varName + ');');
      const nextNs = childNsFor(node.tag, elemNs);
      const kids = node.children || [];
      for (let i = kids.length - 1; i >= 0; i--) {
        stack.push({ node: kids[i], parent: varName, ns: nextNs });
      }
    }
  }
  return lines;
}

// emitBranchBody — emit DOM calls for a nested template inside a caller-provided
// receiver expression (or fragment `__f` for outerHTML).
function emitBranchBody(tmpl, receiver, jsSource) {
  if (!tmpl) return null;
  if (tmpl.kind === 'concrete' && tmpl.nodes) {
    return emitDomCalls(tmpl.nodes, receiver);
  }
  if (tmpl.kind === 'child' && tmpl.child) {
    return emitChildBlock(tmpl.child, receiver, jsSource).join('\n');
  }
  if (tmpl.kind === 'branch') {
    const testSrc = jsSource.slice(tmpl.testExpr.start, tmpl.testExpr.end);
    const lines = [];
    lines.push('if (' + testSrc + ') {');
    const conseqBody = emitBranchBody(tmpl.consequent, receiver, jsSource);
    if (conseqBody) {
      for (const l of conseqBody.split('\n')) lines.push('  ' + l);
    }
    lines.push('} else {');
    const altBody = emitBranchBody(tmpl.alternate, receiver, jsSource);
    if (altBody) {
      for (const l of altBody.split('\n')) lines.push('  ' + l);
    }
    lines.push('}');
    return lines.join('\n');
  }
  if (tmpl.kind === 'block-loop') {
    const sh = tmpl.loopShape;
    const lines = [];
    if (tmpl.beforeRange) {
      const beforeSrc = jsSource.slice(tmpl.beforeRange.start, tmpl.beforeRange.end).trim();
      if (beforeSrc) lines.push(beforeSrc);
    }
    let parentRef;
    if (tmpl.outer) {
      if (tmpl.outer.tag === 'script') {
        lines.push(receiver + '.appendChild(document.createComment("[inert script removed]"));');
        if (tmpl.afterRange) {
          const afterSrc = jsSource.slice(tmpl.afterRange.start, tmpl.afterRange.end).trim();
          if (afterSrc) lines.push(afterSrc);
        }
        return lines.join('\n');
      }
      lines.push('var __p = document.createElement(' +
        JSON.stringify(tmpl.outer.tag) + ');');
      const seenAttrs = new Set();
      for (const a of tmpl.outer.attrList || []) {
        if (seenAttrs.has(a.name)) continue;
        seenAttrs.add(a.name);
        emitStaticAttrLines('__p', a, lines);
      }
      lines.push(receiver + '.appendChild(__p);');
      parentRef = '__p';
    } else {
      parentRef = receiver;
    }
    if (tmpl.betweenRange) {
      const betweenSrc = jsSource.slice(tmpl.betweenRange.start, tmpl.betweenRange.end).trim();
      if (betweenSrc) lines.push(betweenSrc);
    }
    const sites = (tmpl.accumSites || []).slice().sort((a, b) => a.start - b.start);
    let loopSrc = jsSource.slice(sh.loopStart, sh.headerEnd);
    let cursor = sh.headerEnd;
    for (const site of sites) {
      loopSrc += jsSource.slice(cursor, site.start);
      const indent = detectLineIndent(jsSource, site.start);
      const childLines = emitChildBlock(site.child, parentRef, jsSource);
      loopSrc += childLines.join('\n' + indent);
      cursor = site.end;
    }
    loopSrc += jsSource.slice(cursor, sh.bodyEnd);
    loopSrc += jsSource.slice(sh.bodyEnd, sh.loopEnd);
    lines.push(loopSrc);
    if (tmpl.afterRange) {
      const afterSrc = jsSource.slice(tmpl.afterRange.start, tmpl.afterRange.end).trim();
      if (afterSrc) lines.push(afterSrc);
    }
    return lines.join('\n');
  }
  return null;
}

// --- Emit code from a structured HtmlTemplate ---------------------------
function emitFromTemplate(jsSource, ih, site) {
  const tmpl = ih.template;
  if (!tmpl) return null;
  const isOuter = ih.kind === 'outerHTML' || tmpl.targetProp === 'outerHTML';

  if (tmpl.kind === 'concrete' && ih.parsedHtml) {
    const recvSpan = (site && site.receiver) || tmpl.receiver || null;
    if (!recvSpan) return null;
    const receiver = jsSource.slice(recvSpan.start, recvSpan.end);

    if (isOuter) {
      const body = emitDomCalls(ih.parsedHtml, '__f');
      const lines = [];
      lines.push('var __f = document.createDocumentFragment();');
      if (body) lines.push(body);
      lines.push(receiver + '.parentNode.replaceChild(__f, ' + receiver + ');');
      return {
        start: ih.location.pos,
        end: ih.location.endPos,
        replacement: lines.join('\n'),
        isMultiStmt: true,
        singleSite: true,
      };
    }

    const body = emitDomCalls(ih.parsedHtml, receiver);
    return {
      start: ih.location.pos,
      end: ih.location.endPos,
      replacement: body ? (receiver + '.replaceChildren();\n' + body) : (receiver + '.replaceChildren();'),
      isMultiStmt: !!body,
      singleSite: true,
    };
  }

  if (tmpl.kind === 'append') {
    const receiver = jsSource.slice(tmpl.receiver.start, tmpl.receiver.end);
    const targetRef = isOuter ? '__f' : receiver;
    let body;
    if (tmpl.nodes) {
      body = emitDomCalls(tmpl.nodes, targetRef);
    } else if (tmpl.child) {
      body = emitChildBlock(tmpl.child, targetRef, jsSource).join('\n');
    } else {
      return null;
    }
    if (isOuter) {
      const lines = ['var __f = document.createDocumentFragment();'];
      if (body) lines.push(body);
      lines.push(receiver + '.parentNode.replaceChild(__f, ' + receiver + ');');
      return {
        start: tmpl.rangeStart,
        end: tmpl.rangeEnd,
        replacement: lines.join('\n'),
        isMultiStmt: true,
        singleSite: true,
      };
    }
    const pre = tmpl.operator === '=' ? receiver + '.replaceChildren();\n' : '';
    return {
      start: tmpl.rangeStart,
      end: tmpl.rangeEnd,
      replacement: pre + body,
      isMultiStmt: true,
      singleSite: true,
    };
  }

  if (tmpl.kind === 'switch') {
    const receiver = jsSource.slice(tmpl.receiver.start, tmpl.receiver.end);
    const targetRef = isOuter ? '__f' : receiver;
    const discSrc = jsSource.slice(tmpl.discriminant.start, tmpl.discriminant.end);
    const lines = [];
    if (isOuter) {
      lines.push('var __f = document.createDocumentFragment();');
    } else {
      lines.push(receiver + '.replaceChildren();');
    }
    lines.push('switch (' + discSrc + ') {');
    for (const c of tmpl.cases) {
      if (c.fallthrough) {
        if (c.testExpr) {
          const testSrc = jsSource.slice(c.testExpr.start, c.testExpr.end);
          lines.push('  case ' + testSrc + ':');
        } else {
          lines.push('  default:');
        }
        continue;
      }
      if (c.testExpr) {
        const testSrc = jsSource.slice(c.testExpr.start, c.testExpr.end);
        lines.push('  case ' + testSrc + ': {');
      } else {
        lines.push('  default: {');
      }
      const body = emitBranchBody(c.template, targetRef, jsSource);
      if (body) {
        for (const l of body.split('\n')) lines.push('    ' + l);
      }
      lines.push('    break;');
      lines.push('  }');
    }
    lines.push('}');
    if (isOuter) {
      lines.push(receiver + '.parentNode.replaceChild(__f, ' + receiver + ');');
    }
    return {
      start: tmpl.rangeStart,
      end: tmpl.rangeEnd,
      replacement: lines.join('\n'),
      isMultiStmt: true,
      singleSite: false,
    };
  }

  if (tmpl.kind === 'branch') {
    const receiver = jsSource.slice(tmpl.receiver.start, tmpl.receiver.end);
    const targetRef = isOuter ? '__f' : receiver;
    const testSrc = jsSource.slice(tmpl.testExpr.start, tmpl.testExpr.end);
    const lines = [];
    if (isOuter) {
      lines.push('var __f = document.createDocumentFragment();');
    } else {
      lines.push(receiver + '.replaceChildren();');
    }
    lines.push('if (' + testSrc + ') {');
    const conseqBody = emitBranchBody(tmpl.consequent, targetRef, jsSource);
    if (conseqBody) {
      for (const l of conseqBody.split('\n')) lines.push('  ' + l);
    }
    lines.push('} else {');
    const altBody = emitBranchBody(tmpl.alternate, targetRef, jsSource);
    if (altBody) {
      for (const l of altBody.split('\n')) lines.push('  ' + l);
    }
    lines.push('}');
    if (isOuter) {
      lines.push(receiver + '.parentNode.replaceChild(__f, ' + receiver + ');');
    }
    return {
      start: tmpl.rangeStart,
      end: tmpl.rangeEnd,
      replacement: lines.join('\n'),
      isMultiStmt: true,
      singleSite: !!tmpl.singleSite,
    };
  }

  if (tmpl.kind === 'loop') {
    const receiver = jsSource.slice(tmpl.receiver.start, tmpl.receiver.end);
    const targetRef = isOuter ? '__f' : receiver;
    const pre = [];
    if (isOuter) {
      pre.push('var __f = document.createDocumentFragment();');
    } else {
      pre.push(receiver + '.replaceChildren();');
    }
    let parentRef;
    let outerNs = null;
    if (tmpl.outer) {
      if (tmpl.outer.tag === 'script') {
        pre.push(targetRef + '.appendChild(document.createComment("[inert script removed]"));');
        if (isOuter) pre.push(receiver + '.parentNode.replaceChild(__f, ' + receiver + ');');
        return {
          start: tmpl.rangeStart,
          end: tmpl.rangeEnd,
          replacement: pre.join('\n'),
          isMultiStmt: true,
          singleSite: false,
        };
      }
      outerNs = elementNsFor(tmpl.outer.tag, null);
      pre.push('var __p = ' + createElementCall(tmpl.outer.tag, tmpl.outer.tagRaw, outerNs) + ';');
      const seenAttrs = new Set();
      for (const a of tmpl.outer.attrList || []) {
        if (seenAttrs.has(a.name)) continue;
        seenAttrs.add(a.name);
        emitStaticAttrLines('__p', a, pre, outerNs);
      }
      pre.push(targetRef + '.appendChild(__p);');
      parentRef = '__p';
      outerNs = childNsFor(tmpl.outer.tag, outerNs);
    } else {
      parentRef = targetRef;
    }

    const sh = tmpl.loopShape;
    const sites = (tmpl.accumSites || []).slice().sort((a, b) => a.start - b.start);

    let loopSrc = jsSource.slice(sh.loopStart, sh.headerEnd);
    let cursor = sh.headerEnd;
    for (const site of sites) {
      loopSrc += jsSource.slice(cursor, site.start);
      const indent = detectLineIndent(jsSource, site.start);
      const childLines = emitChildBlock(site.child, parentRef, jsSource, outerNs);
      loopSrc += childLines.join('\n' + indent);
      cursor = site.end;
    }
    loopSrc += jsSource.slice(cursor, sh.bodyEnd);
    loopSrc += jsSource.slice(sh.bodyEnd, sh.loopEnd);

    let bookkeeping = '';
    if (tmpl.betweenRange !== undefined) {
      if (tmpl.betweenRange) {
        bookkeeping = jsSource.slice(tmpl.betweenRange.start, tmpl.betweenRange.end).trim();
        if (bookkeeping) bookkeeping += '\n';
      }
    } else {
      const openStmtEnd = findOpenStmtEnd(jsSource, tmpl.rangeStart, sh.loopStart);
      bookkeeping = jsSource.slice(openStmtEnd, sh.loopStart).trimStart();
    }

    const post = isOuter
      ? '\n' + receiver + '.parentNode.replaceChild(__f, ' + receiver + ');'
      : '';

    return {
      start: tmpl.rangeStart,
      end: tmpl.rangeEnd,
      replacement: pre.join('\n') + '\n' + bookkeeping + loopSrc + post,
      isMultiStmt: true,
      singleSite: false,
    };
  }

  if (tmpl.kind === 'map-loop') {
    const receiver = jsSource.slice(tmpl.receiver.start, tmpl.receiver.end);
    const targetRef = isOuter ? '__f' : receiver;
    const pre = [];
    if (isOuter) {
      pre.push('var __f = document.createDocumentFragment();');
    } else if (tmpl.operator !== '+=') {
      pre.push(receiver + '.replaceChildren();');
    }
    if (tmpl.betweenRange) {
      const bk = jsSource.slice(tmpl.betweenRange.start, tmpl.betweenRange.end).trim();
      if (bk) pre.push(bk);
    }
    const mapBody = emitMapLoopBody(tmpl, targetRef, jsSource);
    if (mapBody === null) return null;
    if (mapBody) pre.push(mapBody);
    if (isOuter) {
      pre.push(receiver + '.parentNode.replaceChild(__f, ' + receiver + ');');
    }
    return {
      start: tmpl.rangeStart,
      end: tmpl.rangeEnd,
      replacement: pre.join('\n'),
      isMultiStmt: true,
      singleSite: !tmpl.multiStmt,
    };
  }

  return null;
}

// Emit DOM creation statements for a `loop` template (optional outer element +
// preserved bookkeeping + loop body with each accumulator append rewritten).
function emitLoopBody(tmpl, targetRef, jsSource) {
  const pre = [];
  let parentRef;
  let outerNs = null;
  if (tmpl.outer) {
    if (tmpl.outer.tag === 'script') {
      return targetRef + '.appendChild(document.createComment("[inert script removed]"));';
    }
    outerNs = elementNsFor(tmpl.outer.tag, null);
    pre.push('var __p = ' + createElementCall(tmpl.outer.tag, tmpl.outer.tagRaw, outerNs) + ';');
    const seenAttrs = new Set();
    for (const a of tmpl.outer.attrList || []) {
      if (seenAttrs.has(a.name)) continue;
      seenAttrs.add(a.name);
      emitStaticAttrLines('__p', a, pre, outerNs);
    }
    pre.push(targetRef + '.appendChild(__p);');
    parentRef = '__p';
    outerNs = childNsFor(tmpl.outer.tag, outerNs);
  } else {
    parentRef = targetRef;
  }

  const sh = tmpl.loopShape;
  const sites = (tmpl.accumSites || []).slice().sort((a, b) => a.start - b.start);

  let loopSrc = jsSource.slice(sh.loopStart, sh.headerEnd);
  let cursor = sh.headerEnd;
  for (const site of sites) {
    loopSrc += jsSource.slice(cursor, site.start);
    const indent = detectLineIndent(jsSource, site.start);
    const childLines = emitChildBlock(site.child, parentRef, jsSource, outerNs);
    loopSrc += childLines.join('\n' + indent);
    cursor = site.end;
  }
  loopSrc += jsSource.slice(cursor, sh.bodyEnd);
  loopSrc += jsSource.slice(sh.bodyEnd, sh.loopEnd);

  let bookkeeping = '';
  if (tmpl.betweenRange !== undefined) {
    if (tmpl.betweenRange) {
      bookkeeping = jsSource.slice(tmpl.betweenRange.start, tmpl.betweenRange.end).trim();
      if (bookkeeping) bookkeeping += '\n';
    }
  } else {
    const openStmtEnd = findOpenStmtEnd(jsSource, tmpl.rangeStart, sh.loopStart);
    bookkeeping = jsSource.slice(openStmtEnd, sh.loopStart).trimStart();
  }

  return (pre.length > 0 ? pre.join('\n') + '\n' : '') + bookkeeping + loopSrc;
}

// Emit DOM creation statements for a `map-loop` template (optional outer
// wrapper element + `.forEach(...)` callback appending children to `targetRef`).
function emitMapLoopBody(tmpl, targetRef, jsSource) {
  if (!tmpl || tmpl.kind !== 'map-loop') return null;
  const lines = [];
  let parentRef;
  let outerNs = null;
  if (tmpl.outer) {
    if (tmpl.outer.tag === 'script') {
      lines.push(targetRef + '.appendChild(document.createComment("[inert script removed]"));');
      return lines.join('\n');
    }
    outerNs = elementNsFor(tmpl.outer.tag, null);
    lines.push('var __p = ' + createElementCall(tmpl.outer.tag, tmpl.outer.tagRaw, outerNs) + ';');
    const seenAttrs = new Set();
    for (const a of tmpl.outer.attrList || []) {
      if (seenAttrs.has(a.name)) continue;
      seenAttrs.add(a.name);
      emitStaticAttrLines('__p', a, lines, outerNs);
    }
    lines.push(targetRef + '.appendChild(__p);');
    parentRef = '__p';
    outerNs = childNsFor(tmpl.outer.tag, outerNs);
  } else {
    parentRef = targetRef;
  }

  const arraySrc = jsSource.slice(tmpl.arrayExpr.start, tmpl.arrayExpr.end);
  const paramList = (tmpl.params || []).map(p => jsSource.slice(p.start, p.end)).join(', ');
  const cbOpen = tmpl.isArrow
    ? ('(' + paramList + ') => {')
    : ('function(' + paramList + ') {');
  const bodyLines = [];
  if (tmpl.prefixRange) {
    const prefixSrc = jsSource.slice(tmpl.prefixRange.start, tmpl.prefixRange.end).trim();
    if (prefixSrc) {
      for (const l of prefixSrc.split('\n')) bodyLines.push('  ' + l);
    }
  }
  if (tmpl.nodes) {
    const domBody = emitDomCalls(tmpl.nodes, parentRef, 0, null, outerNs);
    if (domBody) {
      for (const l of domBody.split('\n')) bodyLines.push('  ' + l);
    }
  } else if (tmpl.child) {
    for (const l of emitChildBlock(tmpl.child, parentRef, jsSource, outerNs)) {
      bodyLines.push('  ' + l);
    }
  } else {
    return null;
  }
  const thisArgSuffix = tmpl.thisArgExpr
    ? ', ' + jsSource.slice(tmpl.thisArgExpr.start, tmpl.thisArgExpr.end)
    : '';
  lines.push(arraySrc + '.forEach(' + cbOpen + '\n' +
    bodyLines.join('\n') + '\n}' + thisArgSuffix + ');');
  return lines.join('\n');
}

// Wrap a single-site multi-statement replacement when it sits inside a
// braceless control-flow slot (`if (c) el.innerHTML = ...;`) or an expression
// context (`() => el.innerHTML = ...`).
function wrapReplacementForContext(rewrite, site) {
  if (!rewrite || !site || !rewrite.singleSite || !rewrite.isMultiStmt) return rewrite;
  if (site.parentType && site.parentType !== 'ExpressionStatement') {
    const indented = rewrite.replacement.split('\n').map(l => '  ' + l).join('\n');
    return {
      start: rewrite.start,
      end: rewrite.end,
      replacement: '(function() {\n' + indented + '\n})()',
    };
  }
  if (site.parentType === 'ExpressionStatement' &&
      site.enclosingStmtType && SINGLE_STMT_PARENTS.has(site.enclosingStmtType)) {
    const indented = rewrite.replacement.split('\n').map(l => '  ' + l).join('\n');
    return {
      start: site.stmtStart != null ? site.stmtStart : rewrite.start,
      end: site.stmtEnd != null ? site.stmtEnd : rewrite.end,
      replacement: '{\n' + indented + '\n}',
    };
  }
  return rewrite;
}

// convertJsFile(jsSource, trace, filename?) → string
function convertJsFile(jsSource, trace, filename) {
  const replacements = [];

  const matchesFile = loc => {
    if (!loc) return false;
    if (filename == null) return true;
    return loc.file === filename;
  };

  // --- 1. innerHTML / outerHTML → DOM calls -----------------------------
  //
  // Aggregate ALL walked innerHtmlAssignments at the same source position so
  // multi-caller functions (`render("<b>a</b>"); render(userInput);`) NEVER
  // hardcode the site to the first caller's concrete string!
  const traceByPos = Object.create(null);
  const concreteConflict = new Set();
  for (const ih of trace.innerHtmlAssignments || []) {
    if (!matchesFile(ih.location)) continue;
    const k = ih.location.pos + ':' + ih.location.endPos;
    const existing = traceByPos[k];
    if (!existing) {
      traceByPos[k] = Object.assign({}, ih);
    } else {
      if (existing.concrete !== ih.concrete || ih.concrete == null) {
        concreteConflict.add(k);
      }
    }
  }
  for (const k of concreteConflict) {
    const rec = traceByPos[k];
    rec.concrete = null;
    rec.parsedHtml = null;
    if (rec.template && rec.template.kind === 'concrete') {
      rec.template = null;
    }
  }

  const walkedNonDom = new Set();
  for (const w of trace.walkedHtmlSites || []) {
    if (!matchesFile(w)) continue;
    const k = w.pos + ':' + w.endPos;
    if (!traceByPos[k]) walkedNonDom.add(k);
  }

  const fileTag = filename || '<input>.js';
  const astCache = Object.create(null);

  // Build exact AST syntax-span table for traced taint sinks and semantic-effect
  // call sites in this file (single cached `parse()` via `HtmlTemplates`).
  const wantedSpans = new Map();
  function addWantedSpan(loc) {
    if (!loc || loc.pos == null || loc.endPos == null || !matchesFile(loc)) return;
    let s = wantedSpans.get(loc.pos);
    if (!s) { s = new Set(); wantedSpans.set(loc.pos, s); }
    s.add(loc.endPos);
  }
  for (const flow of trace.taintFlows || []) {
    if (flow && flow.sink && flow.sink.location) addWantedSpan(flow.sink.location);
  }
  for (const c of trace.calls || []) {
    const eff = c && c.resolved && c.resolved.effect;
    if (eff && (eff.kind === 'html-write' || eff.kind === 'dom-attr-write' || eff.kind === 'code-eval')) {
      addWantedSpan(c.site);
    }
  }
  const syntaxBySpan = wantedSpans.size > 0
    ? HtmlTemplates.extractSyntaxSpans(jsSource, fileTag, astCache, wantedSpans)
    : Object.create(null);

  const siteList = HtmlTemplates.findAllAssignments(jsSource, fileTag, astCache);
  const siteContextByPos = Object.create(null);
  for (const site of siteList) {
    siteContextByPos[site.pos + ':' + site.endPos] = site;
  }

  // --- 0. Self-contained `HTMLStyleElement` injections (TypeDB-driven) ---
  // Derive `styleCreateSpans`, `textNodeCreateSpans`, `domAppendSpans`, and
  // `walkedCallSpans` strictly from `trace.calls` (TypeDB returnType / effect /
  // targetType), so aliased `Document` variables (`const d = document;
  // const s = d.createElement(tag)`) are matched by type while shadowed plain
  // JS objects (`const document = { createElement() {} }`) are never touched.
  const styleCreateSpans = new Set();
  const textNodeCreateSpans = new Set();
  const domAppendSpans = new Set();
  const walkedCallSpans = new Set();
  for (const c of trace.calls || []) {
    if (!matchesFile(c.site) || c.site.pos == null || c.site.endPos == null) continue;
    const ck = c.site.pos + ':' + c.site.endPos;
    walkedCallSpans.add(ck);
    const res = c.resolved;
    if (!res || res.isUserClosure) continue;
    const eff = res.effect;
    if (res.returnType === 'HTMLStyleElement') {
      styleCreateSpans.add(ck);
    } else if (eff && eff.kind === 'dom-element-create' && typeof eff.tagArg === 'number') {
      const ta = c.args && c.args[eff.tagArg];
      if (ta && ta.kind === 'concrete' && typeof ta.value === 'string' && ta.value.toLowerCase() === 'style') {
        styleCreateSpans.add(ck);
      }
    }
    if (eff && eff.kind === 'dom-text-create') {
      textNodeCreateSpans.add(ck);
    }
    if (res.targetType && (res.prop === 'appendChild' || res.prop === 'append')) {
      domAppendSpans.add(ck);
    }
  }
  const styleInjections = HtmlTemplates.findAllStyleElementInjections(jsSource, fileTag, astCache, {
    styleCreateSpans,
    textNodeCreateSpans,
    domAppendSpans,
    walkedCallSpans,
  });
  const styleOwnedInnerHtmlSpans = new Set();
  for (const inj of styleInjections) {
    replacements.push({
      start: inj.createSpan.start,
      end: inj.createSpan.end,
      replacement: 'new CSSStyleSheet()',
    });
    for (const w of inj.writes) {
      const exprSrc = jsSource.slice(w.exprStart, w.exprEnd).trim();
      if (w.kind === 'innerHTML') {
        styleOwnedInnerHtmlSpans.add(w.start + ':' + w.end);
        if (jsSource[w.end] === ';') {
          styleOwnedInnerHtmlSpans.add(w.start + ':' + (w.end + 1));
        }
      }
      replacements.push({
        start: w.start,
        end: w.end,
        replacement: inj.varName + '.replaceSync(String(' + exprSrc + '))',
      });
    }
    for (const a of inj.appends) {
      const parentSrc = jsSource.slice(a.parentStart, a.parentEnd).trim();
      replacements.push({
        start: a.start,
        end: a.end,
        replacement: '(function(__rn){var __t=(__rn&&__rn.adoptedStyleSheets)?__rn:document;' +
          'if(__t.adoptedStyleSheets.indexOf(' + inj.varName + ')<0)' +
          '__t.adoptedStyleSheets=__t.adoptedStyleSheets.concat([' + inj.varName + ']);}' +
          '((' + parentSrc + '&&' + parentSrc + '.getRootNode)?' + parentSrc + '.getRootNode():document))',
      });
    }
  }

  const stmtOffsets = new Set();
  for (const site of siteList) {
    if (site.kind !== 'innerHTML' && site.kind !== 'outerHTML') continue;
    const key = site.pos + ':' + site.endPos;
    if (stmtOffsets.has(key)) continue;
    stmtOffsets.add(key);
    if (walkedNonDom.has(key) || styleOwnedInnerHtmlSpans.has(key)) continue;

    let ih = traceByPos[key];
    if (!ih || !ih.template) {
      const astTmpl = HtmlTemplates.extractTemplate(jsSource, site.pos, fileTag, astCache);
      const tmpl = (astTmpl && astTmpl.kind !== 'opaque')
        ? astTmpl
        : ((ih && ih.concrete != null && ih.parsedHtml)
            ? { kind: 'concrete', html: ih.concrete, nodes: ih.parsedHtml }
            : astTmpl);
      if (!ih) {
        ih = {
          kind: site.kind,
          location: {
            file: site.file, line: site.line, col: site.col,
            pos: site.pos, endPos: site.endPos,
          },
          value: null,
          labels: [],
          concrete: tmpl && tmpl.kind === 'concrete' ? tmpl.html : null,
          parsedHtml: tmpl && tmpl.kind === 'concrete' ? tmpl.nodes : null,
          template: tmpl,
        };
      } else {
        ih.template = tmpl;
        if (tmpl && tmpl.kind === 'concrete') {
          ih.concrete = tmpl.html;
          ih.parsedHtml = tmpl.nodes;
        }
      }
    }
    const rawRewrite = emitFromTemplate(jsSource, ih, site);
    const rewrite = wrapReplacementForContext(rawRewrite, site);
    if (rewrite) replacements.push(rewrite);
  }

  // --- 2. Tainted navigation / URL / setAttribute / srcdoc / script sinks -
  const handledSinkSpans = new Set();
  for (const flow of trace.taintFlows || []) {
    if (!matchesFile(flow.sink && flow.sink.location)) continue;
    if (!flow.sink) continue;
    const spanKey = flow.sink.location.pos + ':' + flow.sink.location.endPos;
    if (handledSinkSpans.has(spanKey)) continue;

    const sinkKind = flow.sink.kind;
    const sinkProp = flow.sink.prop || '';
    const isSetAttrSink = sinkProp === 'setAttribute' || sinkProp.startsWith('setAttribute(');
    const isSetAttrNSSink = sinkProp === 'setAttributeNS' || sinkProp.startsWith('setAttributeNS(');
    const isAnySetAttr = isSetAttrSink || isSetAttrNSSink;
    const isNav = sinkKind === 'navigation' ||
      (sinkKind === 'url' && (
        sinkProp === 'src' || sinkProp === 'href' ||
        sinkProp === 'action' || sinkProp === 'formaction' ||
        sinkProp === 'formAction' || sinkProp === 'data' || isAnySetAttr
      ));
    const isEventSetAttr = sinkKind === 'code' && isAnySetAttr;
    const isTaintedSrcdoc = sinkKind === 'html' &&
      (sinkProp === 'srcdoc' || sinkProp === 'setAttribute(srcdoc)' || sinkProp === 'setAttributeNS(srcdoc)');
    const isTaintedScriptBody = sinkKind === 'code' &&
      (sinkProp === 'textContent' || sinkProp === 'text' || sinkProp === 'innerText');
    if (!isNav && !isEventSetAttr && !isTaintedSrcdoc && !isTaintedScriptBody) continue;

    const syn = syntaxBySpan[spanKey] || null;
    if (!syn) continue;
    const isAssign = syn.kind === 'assign' && syn.operator === '=';
    const isCall = syn.kind === 'call';

    // Case 2a-block: tainted `iframe.srcdoc = expr`, `iframe.setAttribute("srcdoc", expr)`,
    // or `script.textContent = expr`.
    if ((isTaintedSrcdoc && (isAssign || isCall)) || (isTaintedScriptBody && isAssign)) {
      handledSinkSpans.add(spanKey);
      replacements.push({
        start: flow.sink.location.pos,
        end: flow.sink.location.endPos,
        replacement: isTaintedSrcdoc
          ? '/* [blocked: unsafe dynamic srcdoc] */ void 0'
          : '/* [blocked: unsafe dynamic script body] */ void 0',
      });
      continue;
    }

    // Case 2a: `el.setAttribute(attr, val)` / `el.setAttributeNS(ns, attr, val)`
    if (isCall && syn.receiver && (syn.method === 'setAttribute' || syn.method === 'setAttributeNS')) {
      const recv = jsSource.slice(syn.receiver.start, syn.receiver.end).trim();
      const method = syn.method;
      const isNS = method === 'setAttributeNS';
      const args = (syn.args || []).map(a => jsSource.slice(a.start, a.end).trim());
      const valIdx = isNS ? 2 : 1;
      if (args.length > valIdx) {
        if (isEventSetAttr) {
          handledSinkSpans.add(spanKey);
          replacements.push({
            start: flow.sink.location.pos,
            end: flow.sink.location.endPos,
            replacement: '/* [blocked: unsafe ' + method + ' event handler] */ void 0',
          });
          continue;
        }
        const prefixArgs = args.slice(0, valIdx).join(', ');
        const valExpr = args[valIdx];
        const restArgs = args.length > valIdx + 1 ? ', ' + args.slice(valIdx + 1).join(', ') : '';
        handledSinkSpans.add(spanKey);
        replacements.push({
          start: flow.sink.location.pos,
          end: flow.sink.location.endPos,
          replacement: '(function(){var __u=__safeNav(' + valExpr +
            ');if(__u!==undefined)' + recv + '.' + method + '(' + prefixArgs +
            ',__u' + restArgs + ')}())',
        });
        continue;
      }
    }

    // Case 2b: call-based navigation (`location.assign(x)`, `location.replace(x)`,
    // `navigation.navigate(x)`, `window.open(x, ...)`, `open(x, ...)`).
    if (isNav && isCall && syn.callee && syn.args && syn.args.length >= 1) {
      const calleeText = jsSource.slice(syn.callee.start, syn.callee.end).trim();
      const args = syn.args.map(a => jsSource.slice(a.start, a.end).trim());
      const urlArg = args[0];
      const tailArgs = args.length > 1 ? ', ' + args.slice(1).join(', ') : '';
      handledSinkSpans.add(spanKey);
      replacements.push({
        start: flow.sink.location.pos,
        end: flow.sink.location.endPos,
        replacement: '(function(){var __u=__safeNav(' + urlArg +
          ');if(__u!==undefined)' + calleeText + '(__u' + tailArgs + ')}())',
      });
      continue;
    }

    // Case 2c: assignment (`location.href = rhs`, `document.querySelector("a").href = rhs`,
    // `el.src = rhs`, `window.location = rhs`, etc.).
    if (isNav && isAssign && syn.left && syn.right) {
      const target = jsSource.slice(syn.left.start, syn.left.end).trim();
      const rhs = jsSource.slice(syn.right.start, syn.right.end).trim();
      if (syn.rightIsStringLiteral && !isDangerousStaticUrl(syn.rightStringValue)) {
        continue;
      }
      handledSinkSpans.add(spanKey);
      const wrapped = '(function(){var __u=__safeNav(' + rhs +
        ');if(__u!==undefined)' + target + '=__u}())';
      replacements.push({
        start: flow.sink.location.pos,
        end: flow.sink.location.endPos,
        replacement: wrapped,
      });
    }
  }

  // --- 3. eval / Function / timers / document.write / setAttribute (TypeDB-resolved) -
  // Track every walked call position whose TypeDB resolution did NOT classify it
  // as an HTML call sink, so Step 5's uncalled-function AST fallback never
  // rewrites plain-object methods like `buf.insertAdjacentHTML(...)`.
  const walkedNonDomCallSites = new Set();
  const walkedNonDomAttrSites = new Set();
  for (const c of trace.calls || []) {
    if (!matchesFile(c.site)) continue;
    const eff = c.resolved && c.resolved.effect;
    const isHtmlCallEff = !!(eff && eff.kind === 'html-write' &&
      (eff.method === 'insertAdjacentHTML' || eff.method === 'setHTMLUnsafe' || eff.method === 'createContextualFragment'));
    if (!isHtmlCallEff) {
      walkedNonDomCallSites.add(c.site.pos + ':' + c.site.endPos);
    }
    const isAttrEff = !!(eff && eff.kind === 'dom-attr-write');
    if (!isAttrEff) {
      walkedNonDomAttrSites.add(c.site.pos + ':' + c.site.endPos);
    }
    if (!eff) continue;
    const isEval = eff.kind === 'code-eval' && eff.form === 'eval';
    const isFunctionCtor = eff.kind === 'code-eval' && eff.form === 'function-ctor';
    const timerName = (eff.kind === 'code-eval' && eff.form === 'timer') ? eff.timerName : null;
    const isDocWrite = eff.kind === 'html-write' && (eff.method === 'document.write' || eff.method === 'document.writeln');
    const isDocWriteln = isDocWrite && !!eff.newline;
    const isSetAttr = eff.kind === 'dom-attr-write' && !eff.ns;
    const isSetAttrNS = eff.kind === 'dom-attr-write' && !!eff.ns;

    if (isEval) {
      const arg0 = c.args[0];
      if (arg0 && arg0.kind === 'concrete' && typeof arg0.value === 'string') continue;
      replacements.push({
        start: c.site.pos,
        end: c.site.endPos,
        replacement: '/* [blocked: eval with dynamic argument] */ void 0',
      });
      continue;
    }
    if (isFunctionCtor) {
      const anyDynamic = (c.args || []).some(a => !a || a.kind !== 'concrete' || typeof a.value !== 'string');
      if (!anyDynamic) continue;
      replacements.push({
        start: c.site.pos,
        end: c.site.endPos,
        replacement: '/* [blocked: Function constructor with dynamic argument] */ (function(){})',
      });
      continue;
    }
    if (timerName) {
      const arg0 = c.args[0];
      const isCallable = !!(arg0 && (
        arg0.kind === 'closure' ||
        arg0.kind === 'boundMethod' ||
        arg0.boundCall ||
        arg0.typeName === 'Function'
      ));
      const isStringOrTaintedCode = !!(arg0 && !isCallable && (
        (arg0.kind === 'concrete' && typeof arg0.value === 'string') ||
        arg0.kind === 'strPattern' ||
        (arg0.kind === 'oneOf' && Array.isArray(arg0.values) && arg0.values.some(v => typeof v === 'string')) ||
        (arg0.labels && (arg0.labels.size > 0 || (Array.isArray(arg0.labels) && arg0.labels.length > 0)))
      ));
      if (isStringOrTaintedCode) {
        replacements.push({
          start: c.site.pos,
          end: c.site.endPos,
          replacement: '/* [blocked: ' + timerName + ' with string/tainted code argument] */ 0',
        });
      }
      continue;
    }
    if (isDocWrite) {
      const arg0 = c.args[0];
      if (arg0 && arg0.kind === 'concrete' && typeof arg0.value === 'string') {
        replacements.push({
          start: c.site.pos,
          end: c.site.endPos,
          replacement: 'document.body.appendChild(document.createTextNode(' +
            JSON.stringify(arg0.value) + '))',
        });
        continue;
      }
      // Dynamic HTML template passed to document.write/writeln → DocumentFragment.
      if (c.args.length === 1) {
        const tpl = HtmlTemplates.extractCallArgTemplate(jsSource, c.site.pos, 0, fileTag, astCache);
        let body = null;
        let spanStart = c.site.pos;
        let spanEnd = c.site.endPos;
        let isSingle = true;
        if (tpl && tpl.kind === 'concrete' && tpl.nodes) {
          body = emitDomCalls(tpl.nodes, '__f');
        } else if (tpl && tpl.kind === 'child' && tpl.child) {
          body = emitChildBlock(tpl.child, '__f', jsSource).join('\n');
        } else if (tpl && tpl.kind === 'map-loop') {
          const bk = tpl.betweenRange ? jsSource.slice(tpl.betweenRange.start, tpl.betweenRange.end).trim() : '';
          const mb = emitMapLoopBody(tpl, '__f', jsSource);
          body = mb === null ? null : (bk ? bk + '\n' + mb : mb);
          if (tpl.multiStmt) { spanStart = tpl.rangeStart; spanEnd = tpl.rangeEnd; isSingle = false; }
        } else if (tpl && tpl.kind === 'loop') {
          body = emitLoopBody(tpl, '__f', jsSource);
          spanStart = tpl.rangeStart;
          spanEnd = tpl.rangeEnd;
          isSingle = false;
        }
        if (body) {
          const rawRewrite = {
            start: spanStart,
            end: spanEnd,
            replacement: 'var __f = document.createDocumentFragment();\n' + body + '\ndocument.body.appendChild(__f);',
            isMultiStmt: true,
            singleSite: isSingle,
          };
          const siteCtx = isSingle ? (siteContextByPos[c.site.pos + ':' + c.site.endPos] || null) : null;
          replacements.push(wrapReplacementForContext(rawRewrite, siteCtx));
          continue;
        }
      }
      // Bare dynamic/tainted document.write(expr) → safe createTextNode.
      const synDocWrite = syntaxBySpan[c.site.pos + ':' + c.site.endPos] || null;
      if (synDocWrite && synDocWrite.kind === 'call' && synDocWrite.args && synDocWrite.args.length >= 1) {
        const rawArgs = synDocWrite.args.map(a => jsSource.slice(a.start, a.end).trim());
        const textExpr = rawArgs.length === 1
          ? 'String(' + rawArgs[0] + ')' + (isDocWriteln ? ' + "\\n"' : '')
          : '[' + rawArgs.join(', ') + '].join("")' + (isDocWriteln ? ' + "\\n"' : '');
        replacements.push({
          start: c.site.pos,
          end: c.site.endPos,
          replacement: 'document.body.appendChild(document.createTextNode(' + textExpr + '))',
        });
      }
      continue;
    }
    if (isSetAttr || isSetAttrNS) {
      const attrArg = isSetAttrNS ? c.args[1] : c.args[0];
      const valArg = isSetAttrNS ? c.args[2] : c.args[1];
      const valIdx = isSetAttrNS ? 2 : 1;
      const method = isSetAttrNS ? 'setAttributeNS' : 'setAttribute';
      const spanKey = c.site.pos + ':' + c.site.endPos;
      if (handledSinkSpans.has(spanKey)) continue;
      if (attrArg && attrArg.kind === 'concrete' && typeof attrArg.value === 'string') {
        const attrName = attrArg.value.toLowerCase();
        if (isEventAttr(attrName) || attrName === 'srcdoc') {
          handledSinkSpans.add(spanKey);
          replacements.push({
            start: c.site.pos,
            end: c.site.endPos,
            replacement: attrName === 'srcdoc'
              ? '/* [blocked: unsafe ' + method + ' srcdoc] */ void 0'
              : '/* [blocked: unsafe ' + method + ' event handler] */ void 0',
          });
          continue;
        }
        if (attrName === 'style') {
          const synSet = syntaxBySpan[spanKey] || null;
          if (synSet && synSet.kind === 'call' && synSet.receiver && synSet.args && synSet.args.length > valIdx) {
            const recv = jsSource.slice(synSet.receiver.start, synSet.receiver.end).trim();
            const valExpr = jsSource.slice(synSet.args[valIdx].start, synSet.args[valIdx].end).trim();
            const concreteStyle = (valArg && valArg.kind === 'concrete' && typeof valArg.value === 'string')
              ? valArg.value : null;
            handledSinkSpans.add(spanKey);
            replacements.push({
              start: c.site.pos,
              end: c.site.endPos,
              replacement: emitStyleSetAttrReplacement(recv, valExpr, concreteStyle),
            });
          }
          continue;
        }
        if (isUrlAttr(attrName)) {
          if (valArg && valArg.kind === 'concrete' &&
              typeof valArg.value === 'string') {
            if (isDangerousStaticUrl(valArg.value)) {
              handledSinkSpans.add(spanKey);
              replacements.push({
                start: c.site.pos,
                end: c.site.endPos,
                replacement: '/* [blocked: unsafe URL ' + method + '] */ void 0',
              });
            }
            continue;
          }
          // Tainted or dynamic URL value on an untyped receiver: wrap in __safeNav.
          const hasTaint = !!(valArg && valArg.labels &&
            ((valArg.labels instanceof Set && valArg.labels.size > 0) ||
             (Array.isArray(valArg.labels) && valArg.labels.length > 0)));
          if (hasTaint) {
            const synSet = syntaxBySpan[spanKey] || null;
            if (synSet && synSet.kind === 'call' && synSet.receiver && synSet.args && synSet.args.length > valIdx) {
              const recv = jsSource.slice(synSet.receiver.start, synSet.receiver.end).trim();
              const argTexts = synSet.args.map(a => jsSource.slice(a.start, a.end).trim());
              const prefixArgs = argTexts.slice(0, valIdx).join(', ');
              const restArgs = argTexts.length > valIdx + 1
                ? ', ' + argTexts.slice(valIdx + 1).join(', ')
                : '';
              handledSinkSpans.add(spanKey);
              replacements.push({
                start: c.site.pos,
                end: c.site.endPos,
                replacement: '(function(){var __u=__safeNav(' + argTexts[valIdx] +
                  ');if(__u!==undefined)' + recv + '.' + method + '(' + prefixArgs +
                  ',__u' + restArgs + ')}())',
              });
              continue;
            }
          }
        }
      }
    }
  }

  // --- 3b. Uncalled/exported `el.setAttribute('style', ...)` fallback ---
  // Rewrite `setAttribute('style', ...)` / `setAttributeNS(ns, 'style', ...)`
  // inside uncalled helper functions as well (skipping walked non-DOM objects).
  const astStyleAttrs = HtmlTemplates.findAllStyleSetAttrCalls(jsSource, fileTag, astCache);
  for (const sc of astStyleAttrs) {
    const key = sc.pos + ':' + sc.endPos;
    if (handledSinkSpans.has(key) || walkedNonDomAttrSites.has(key)) continue;
    const syn = sc.syntax;
    if (!syn || !syn.receiver || !syn.args || syn.args.length <= sc.valIdx) continue;
    const recv = jsSource.slice(syn.receiver.start, syn.receiver.end).trim();
    const valExpr = jsSource.slice(syn.args[sc.valIdx].start, syn.args[sc.valIdx].end).trim();
    handledSinkSpans.add(key);
    replacements.push({
      start: sc.pos,
      end: sc.endPos,
      replacement: emitStyleSetAttrReplacement(recv, valExpr, sc.valLit),
    });
  }

  // --- 5. insertAdjacentHTML / setHTMLUnsafe / createContextualFragment -
  // Combine TypeDB-resolved traced calls with engine-pre-extracted AST calls
  // in uncalled/exported helper functions (excluding walked non-DOM calls).
  const htmlSinkCalls = [];
  const seenHtmlSinkCallKeys = new Set();
  for (const c of trace.calls || []) {
    if (!matchesFile(c.site)) continue;
    const eff = c.resolved && c.resolved.effect;
    if (!eff || eff.kind !== 'html-write' ||
        (eff.method !== 'insertAdjacentHTML' && eff.method !== 'setHTMLUnsafe' && eff.method !== 'createContextualFragment')) {
      continue;
    }
    const methodName = eff.method;
    const key = c.site.pos + ':' + c.site.endPos;
    if (seenHtmlSinkCallKeys.has(key)) continue;
    seenHtmlSinkCallKeys.add(key);
    const argIdx = methodName === 'insertAdjacentHTML' ? 1 : 0;
    htmlSinkCalls.push({
      methodName,
      site: c.site,
      args: c.args || [],
      syntax: syntaxBySpan[key] || null,
      argTemplate: HtmlTemplates.extractCallArgTemplate(jsSource, c.site.pos, argIdx, fileTag, astCache),
    });
  }
  const astCalls = HtmlTemplates.findAllHtmlSinkCalls(jsSource, fileTag, astCache);
  for (const ac of astCalls) {
    const key = ac.pos + ':' + ac.endPos;
    if (seenHtmlSinkCallKeys.has(key) || walkedNonDomCallSites.has(key)) continue;
    seenHtmlSinkCallKeys.add(key);
    const synthArgs = ac.methodName === 'insertAdjacentHTML'
      ? [ac.posLit !== null ? { kind: 'concrete', value: ac.posLit } : null, null]
      : [null];
    const argIdx = ac.methodName === 'insertAdjacentHTML' ? 1 : 0;
    htmlSinkCalls.push({
      methodName: ac.methodName,
      site: { pos: ac.pos, endPos: ac.endPos },
      args: synthArgs,
      syntax: ac.syntax || null,
      argTemplate: HtmlTemplates.extractCallArgTemplate(jsSource, ac.pos, argIdx, fileTag, astCache),
    });
  }
  for (const c of htmlSinkCalls) {
    const methodName = c.methodName;
    const syn = c.syntax && c.syntax.kind === 'call' ? c.syntax : null;
    if (!syn || !syn.receiver) continue;
    const recv = jsSource.slice(syn.receiver.start, syn.receiver.end).trim();

    if (methodName === 'setHTMLUnsafe') {
      const htmlArg = c.args[0];
      let body = null;
      let spanStart = c.site.pos;
      let spanEnd = c.site.endPos;
      let isSingle = true;
      if (htmlArg && htmlArg.kind === 'concrete' && typeof htmlArg.value === 'string') {
        const parsed = html.parse(htmlArg.value);
        body = emitDomCalls(parsed, recv);
      } else if (c.argTemplate) {
        const tpl = c.argTemplate;
        if (tpl && tpl.kind === 'concrete' && tpl.nodes) {
          body = emitDomCalls(tpl.nodes, recv);
        } else if (tpl && tpl.kind === 'child' && tpl.child) {
          body = emitChildBlock(tpl.child, recv, jsSource).join('\n');
        } else if (tpl && tpl.kind === 'map-loop') {
          const bk = tpl.betweenRange ? jsSource.slice(tpl.betweenRange.start, tpl.betweenRange.end).trim() : '';
          const mb = emitMapLoopBody(tpl, recv, jsSource);
          body = mb === null ? null : (bk ? bk + '\n' + mb : mb);
          if (tpl.multiStmt) { spanStart = tpl.rangeStart; spanEnd = tpl.rangeEnd; isSingle = false; }
        } else if (tpl && tpl.kind === 'loop') {
          body = emitLoopBody(tpl, recv, jsSource);
          spanStart = tpl.rangeStart;
          spanEnd = tpl.rangeEnd;
          isSingle = false;
        }
      }
      if (body === null) continue;
      const rawRewrite = {
        start: spanStart,
        end: spanEnd,
        replacement: body ? (recv + '.replaceChildren();\n' + body) : (recv + '.replaceChildren();'),
        isMultiStmt: !!body,
        singleSite: isSingle,
      };
      const siteCtx = isSingle ? (siteContextByPos[c.site.pos + ':' + c.site.endPos] || null) : null;
      replacements.push(wrapReplacementForContext(rawRewrite, siteCtx));
      continue;
    }

    if (methodName === 'createContextualFragment') {
      const htmlArg = c.args[0];
      let body = null;
      let multiTpl = null;
      if (htmlArg && htmlArg.kind === 'concrete' && typeof htmlArg.value === 'string') {
        const parsed = html.parse(htmlArg.value);
        body = emitDomCalls(parsed, '__f');
      } else if (c.argTemplate) {
        const tpl = c.argTemplate;
        if (tpl && tpl.kind === 'concrete' && tpl.nodes) {
          body = emitDomCalls(tpl.nodes, '__f');
        } else if (tpl && tpl.kind === 'child' && tpl.child) {
          body = emitChildBlock(tpl.child, '__f', jsSource).join('\n');
        } else if (tpl && tpl.kind === 'map-loop') {
          const bk = tpl.betweenRange ? jsSource.slice(tpl.betweenRange.start, tpl.betweenRange.end).trim() : '';
          const mb = emitMapLoopBody(tpl, '__f', jsSource);
          body = mb === null ? null : (bk ? bk + '\n' + mb : mb);
          if (tpl.multiStmt) multiTpl = tpl;
        } else if (tpl && tpl.kind === 'loop') {
          body = emitLoopBody(tpl, '__f', jsSource);
          multiTpl = tpl;
        }
      }
      if (body === null) continue;
      if (multiTpl && multiTpl.declPrefixRange) {
        const declPrefix = jsSource.slice(multiTpl.declPrefixRange.start, multiTpl.declPrefixRange.end);
        const lines = ['var __f = document.createDocumentFragment();'];
        if (body) lines.push(body);
        lines.push(declPrefix + '__f;');
        replacements.push({
          start: multiTpl.rangeStart,
          end: multiTpl.rangeEnd,
          replacement: lines.join('\n'),
        });
        continue;
      }
      const lines = ['(function(){', '  var __f = document.createDocumentFragment();'];
      if (body) {
        for (const l of body.split('\n')) lines.push('  ' + l);
      }
      lines.push('  return __f;', '})()');
      replacements.push({
        start: c.site.pos,
        end: c.site.endPos,
        replacement: lines.join('\n'),
      });
      continue;
    }

    // insertAdjacentHTML(position, html)
    const pos = c.args[0];
    const htmlArg = c.args[1];
    if (!pos || pos.kind !== 'concrete' || typeof pos.value !== 'string') continue;
    const position = pos.value;
    const known = ['beforebegin', 'afterbegin', 'beforeend', 'afterend'];
    if (known.indexOf(position) < 0) continue;

    let body = null;
    let spanStart = c.site.pos;
    let spanEnd = c.site.endPos;
    let isSingle = true;
    if (htmlArg && htmlArg.kind === 'concrete' && typeof htmlArg.value === 'string') {
      const parsed = html.parse(htmlArg.value);
      body = emitDomCalls(parsed, '__f');
    } else if (c.argTemplate) {
      const tpl = c.argTemplate;
      if (tpl && tpl.kind === 'concrete' && tpl.nodes) {
        body = emitDomCalls(tpl.nodes, '__f');
      } else if (tpl && tpl.kind === 'child' && tpl.child) {
        body = emitChildBlock(tpl.child, '__f', jsSource).join('\n');
      } else if (tpl && tpl.kind === 'map-loop') {
        const bk = tpl.betweenRange ? jsSource.slice(tpl.betweenRange.start, tpl.betweenRange.end).trim() : '';
        const mb = emitMapLoopBody(tpl, '__f', jsSource);
        body = mb === null ? null : (bk ? bk + '\n' + mb : mb);
        if (tpl.multiStmt) { spanStart = tpl.rangeStart; spanEnd = tpl.rangeEnd; isSingle = false; }
      } else if (tpl && tpl.kind === 'loop') {
        body = emitLoopBody(tpl, '__f', jsSource);
        spanStart = tpl.rangeStart;
        spanEnd = tpl.rangeEnd;
        isSingle = false;
      }
    }
    if (body === null) continue;

    const lines = [];
    lines.push('var __f = document.createDocumentFragment();');
    if (body) lines.push(body);
    if (position === 'beforeend') {
      lines.push(recv + '.appendChild(__f);');
    } else if (position === 'afterbegin') {
      lines.push(recv + '.insertBefore(__f, ' + recv + '.firstChild);');
    } else if (position === 'beforebegin') {
      lines.push(recv + '.parentNode.insertBefore(__f, ' + recv + ');');
    } else if (position === 'afterend') {
      lines.push(recv + '.parentNode.insertBefore(__f, ' + recv + '.nextSibling);');
    }
    const rawRewrite = {
      start: spanStart,
      end: spanEnd,
      replacement: lines.join('\n'),
      isMultiStmt: true,
      singleSite: isSingle,
    };
    const siteCtx = isSingle ? (siteContextByPos[c.site.pos + ':' + c.site.endPos] || null) : null;
    replacements.push(wrapReplacementForContext(rawRewrite, siteCtx));
  }

  // --- Prune overlaps keeping OUTER / earlier spans, then apply reverse -
  replacements.sort((a, b) => (a.start - b.start) || (b.end - a.end));
  const pruned = [];
  let lastEnd = -1;
  for (const r of replacements) {
    if (r.start < lastEnd) continue;
    pruned.push(r);
    lastEnd = r.end;
  }

  let result = jsSource;
  for (let i = pruned.length - 1; i >= 0; i--) {
    const r = pruned[i];
    let end = r.end;
    if (r.replacement.endsWith(';') && result[end] === ';') {
      end++;
    }
    result = result.slice(0, r.start) + r.replacement + result.slice(end);
  }

  // --- Prepend __safeNav helper ONLY if dom-convert emitted one -------
  const emittedSafeNav = pruned.some(r => r.replacement.indexOf('__safeNav(') >= 0);
  if (emittedSafeNav && result.indexOf('function __safeNav') < 0) {
    result = NAV_SAFE_FILTER + '\n' + result;
  }

  return result;
}

// --- External script vendoring helpers (opt-in only) ---------------------

const ES_IMPORT_SPEC_RE = /(?:^|[;\n\r])\s*(?:import\s*(['"])([^'"\n\r]+)\1|(?:import|export)\s*(?:\*|\{[^}]*\}|[^;'"{}\n\r]+)\s*from\s*(['"])([^'"\n\r]+)\3)/g;

function isModuleScriptTag(attrs) {
  const typeAttr = (attrs || []).find(a => a.name === 'type');
  if (!typeAttr || typeAttr.value == null) return false;
  return String(typeAttr.value).split(';')[0].trim().toLowerCase() === 'module';
}

function shortStableHash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h.toString(36);
}

function vendorPathForUrl(rawUrl, usedPaths, urlToVendorPath) {
  if (urlToVendorPath.has(rawUrl)) return urlToVendorPath.get(rawUrl);
  let hostPart = 'remote';
  let segs = [];
  let querySuffix = '';
  let parsed = null;
  if (typeof URL === 'function') {
    try { parsed = new URL(rawUrl); } catch (_) { parsed = null; }
  }
  if (parsed) {
    hostPart = String(parsed.host || 'remote').replace(/[^a-zA-Z0-9._-]/g, '_');
    segs = String(parsed.pathname || '')
      .split('/')
      .filter(s => s && s !== '.' && s !== '..')
      .map(s => s.replace(/[^a-zA-Z0-9._-]/g, '_'));
    if (parsed.search) querySuffix = '_' + shortStableHash(parsed.search);
  } else {
    const cleaned = String(rawUrl).replace(/^[a-z]+:\/\//i, '').split('#')[0];
    const qIdx = cleaned.indexOf('?');
    const pathOnly = qIdx >= 0 ? cleaned.slice(0, qIdx) : cleaned;
    if (qIdx >= 0) querySuffix = '_' + shortStableHash(cleaned.slice(qIdx));
    const parts = pathOnly.split('/').filter(s => s && s !== '.' && s !== '..');
    if (parts.length > 0) {
      hostPart = parts[0].replace(/[^a-zA-Z0-9._-]/g, '_');
      segs = parts.slice(1).map(s => s.replace(/[^a-zA-Z0-9._-]/g, '_'));
    }
  }
  if (segs.length === 0) segs = ['index.js'];
  let last = segs[segs.length - 1];
  let ext = '.js';
  if (/\.mjs$/i.test(last)) {
    ext = '.mjs';
    last = last.slice(0, -4);
  } else if (/\.js$/i.test(last)) {
    ext = '.js';
    last = last.slice(0, -3);
  }
  segs[segs.length - 1] = (last || 'script') + querySuffix + ext;
  const basePath = 'external/' + hostPart + '/' + segs.join('/');
  let candidate = basePath;
  let counter = 1;
  while (usedPaths.has(candidate)) {
    const dot = basePath.lastIndexOf('.');
    candidate = basePath.slice(0, dot) + '.' + (counter++) + basePath.slice(dot);
  }
  usedPaths.add(candidate);
  urlToVendorPath.set(rawUrl, candidate);
  return candidate;
}

function relativePathBetween(fromDir, toPath, requireDotPrefix) {
  const fromSegs = String(fromDir || '').replace(/\\/g, '/').split('/').filter(Boolean);
  const toSegs = String(toPath || '').replace(/\\/g, '/').split('/').filter(Boolean);
  let common = 0;
  while (common < fromSegs.length && common < toSegs.length && fromSegs[common] === toSegs[common]) {
    common++;
  }
  const ups = [];
  for (let i = common; i < fromSegs.length; i++) ups.push('..');
  const rel = ups.concat(toSegs.slice(common)).join('/');
  if (requireDotPrefix && !rel.startsWith('./') && !rel.startsWith('../')) {
    return './' + rel;
  }
  return rel;
}

// --- Project-level entry point ------------------------------------------
//
// convertProject(files, options?) → { filename: content }
async function convertProject(files, options) {
  options = options || {};
  const output = {};
  const keys = Object.keys(files);
  const htmlPaths = keys.filter(p => /\.html?$/i.test(p)).sort();

  // Build opt-in external script lookup:
  //   1. Pre-fetched external scripts from `options.trace.htmlResources.scripts`
  //   2. Live opt-in loader from `options.fetchExternal` / `options.loadExternal`
  // Offline by default when neither is supplied.
  const prefetchedByUrl = new Map();
  if (options.trace && options.trace.files &&
      options.trace.htmlResources && Array.isArray(options.trace.htmlResources.scripts)) {
    for (const entry of options.trace.htmlResources.scripts) {
      if (!entry || entry.status !== 'fetched' || !entry.resolvedPath) continue;
      const src = options.trace.files[entry.resolvedPath];
      if (typeof src !== 'string') continue;
      const rec = { resolvedUrl: entry.resolvedUrl || entry.resolvedPath, source: src };
      if (entry.resolvedUrl) prefetchedByUrl.set(entry.resolvedUrl, rec);
      if (entry.resolvedPath) prefetchedByUrl.set(entry.resolvedPath, rec);
      if (entry.url && (/^https?:\/\//i.test(entry.url) || entry.url.startsWith('//'))) {
        prefetchedByUrl.set(entry.url, rec);
      }
    }
  }
  const externalLoader = external.createExternalLoader(options);
  const externalEnabled = externalLoader.enabled || prefetchedByUrl.size > 0;
  const externalBaseUrl = (options.fetchExternal && typeof options.fetchExternal === 'object' && options.fetchExternal.baseUrl)
    ? options.fetchExternal.baseUrl
    : (options.contextUrl || null);

  async function loadExternalForConvert(specifier, fromFile, kind, isModule) {
    const resolvedUrl = external.resolveExternalUrl(specifier, fromFile, externalBaseUrl, kind);
    if (resolvedUrl && prefetchedByUrl.has(resolvedUrl)) {
      const hit = prefetchedByUrl.get(resolvedUrl);
      return { status: 'fetched', resolvedUrl: hit.resolvedUrl, source: hit.source };
    }
    if (prefetchedByUrl.has(specifier)) {
      const hit = prefetchedByUrl.get(specifier);
      return { status: 'fetched', resolvedUrl: hit.resolvedUrl, source: hit.source };
    }
    if (!externalLoader.enabled) {
      return { status: 'external', resolvedUrl, source: null };
    }
    return await externalLoader.resolveAndLoad(specifier, { fromFile, kind, isModule });
  }

  // --- Stage 1: HTML-side conversion + opt-in external script vendoring ---
  const pageScripts = Object.create(null);    // page → [resolvedJsPath, ...] in source order
  const pendingJs = Object.create(null);      // resolvedPath → source
  const generatedJs = new Set();              // files newly generated by Stage 1
  const styleOnlyJs = new Set();              // generated *.handlers.js containing only style.setProperty
  const vendoredPaths = new Set();            // external scripts vendored locally
  const vendorUrlByPath = Object.create(null);// local vendorPath → original remote URL
  const urlToVendorPath = new Map();          // original remote URL → local vendorPath
  const usedPaths = new Set(keys);

  const jsPaths = keys.filter(p => /\.m?js$/i.test(p));
  for (const p of jsPaths) pendingJs[p] = files[p];

  for (const page of htmlPaths) {
    const pageDir = dirOf(page);
    const result = convertHtmlMarkup(files[page], page);
    let anyChange = false;
    if (result.handlers) {
      output[result.handlers.name] = result.handlers.content;
      pendingJs[result.handlers.name] = result.handlers.content;
      generatedJs.add(result.handlers.name);
      usedPaths.add(result.handlers.name);
      if (result.handlers.styleOnly) styleOnlyJs.add(result.handlers.name);
      anyChange = true;
    }
    for (const s of result.extractedScripts) {
      output[s.name] = s.content;
      pendingJs[s.name] = s.content;
      generatedJs.add(s.name);
      usedPaths.add(s.name);
      anyChange = true;
    }
    for (const s of result.extractedStyles) {
      output[s.name] = s.content;
      usedPaths.add(s.name);
      anyChange = true;
    }

    const pageScriptList = [];
    const orderedTokens = html.tokenize(result.html);
    let htmlRewrittenForExternal = false;
    for (const tok of orderedTokens) {
      if (tok.type !== 'start' || tok.tagName !== 'script') continue;
      if (!isJsScriptTag(tok.attrs)) continue;
      const srcAttr = (tok.attrs || []).find(a => a.name === 'src');
      if (!srcAttr) continue;
      const resolved = resolveRelativePath(pageDir, srcAttr.value);
      if (resolved && (pendingJs[resolved] != null || Object.prototype.hasOwnProperty.call(files, resolved))) {
        pageScriptList.push(resolved);
        continue;
      }
      if (externalEnabled) {
        const isMod = isModuleScriptTag(tok.attrs);
        const outcome = await loadExternalForConvert(srcAttr.value, page, 'html-script', isMod);
        if (outcome && outcome.status === 'fetched' && typeof outcome.source === 'string') {
          const remoteKey = outcome.resolvedUrl || srcAttr.value;
          const vendorPath = vendorPathForUrl(remoteKey, usedPaths, urlToVendorPath);
          if (!vendoredPaths.has(vendorPath)) {
            vendoredPaths.add(vendorPath);
            vendorUrlByPath[vendorPath] = remoteKey;
            pendingJs[vendorPath] = outcome.source;
            output[vendorPath] = outcome.source;
          }
          srcAttr.value = relativePathBetween(pageDir, vendorPath, false);
          // Strip stale SRI / CORS attributes since the script is now local and converted.
          tok.attrs = (tok.attrs || []).filter(a => a.name !== 'integrity' && a.name !== 'crossorigin');
          pageScriptList.push(vendorPath);
          htmlRewrittenForExternal = true;
          anyChange = true;
          continue;
        }
      }
      if (resolved) pageScriptList.push(resolved);
    }
    pageScripts[page] = pageScriptList;

    const finalHtml = htmlRewrittenForExternal
      ? html.serializeTokens(orderedTokens)
      : result.html;
    if (anyChange || finalHtml !== files[page]) {
      output[page] = finalHtml;
    }
  }

  // Transitive external ES module vendoring (`import ... from 'https://...'` or
  // relative imports inside a fetched remote ES module) when external loading is opted in.
  const vendoredDepsByFile = Object.create(null);
  if (externalEnabled) {
    const moduleScanQueue = [];
    const scannedModules = new Set();
    for (const p of Object.keys(pendingJs)) {
      if (!styleOnlyJs.has(p)) moduleScanQueue.push(p);
    }
    for (let qi = 0; qi < moduleScanQueue.length; qi++) {
      const curPath = moduleScanQueue[qi];
      if (scannedModules.has(curPath)) continue;
      scannedModules.add(curPath);
      const src = pendingJs[curPath];
      if (!src || (src.indexOf('import') < 0 && src.indexOf('export') < 0)) continue;
      const fromRef = vendorUrlByPath[curPath] || curPath;
      const curDir = dirOf(curPath);
      const specEdits = [];
      ES_IMPORT_SPEC_RE.lastIndex = 0;
      let m;
      while ((m = ES_IMPORT_SPEC_RE.exec(src)) !== null) {
        const spec = m[2] || m[4];
        if (!spec) continue;
        // Skip already-present local relative imports when `curPath` is local.
        if (!vendorUrlByPath[curPath]) {
          const localDep = resolveRelativePath(curDir, spec);
          if (localDep && (pendingJs[localDep] != null || Object.prototype.hasOwnProperty.call(files, localDep))) {
            continue;
          }
        }
        const outcome = await loadExternalForConvert(spec, fromRef, 'es-import', true);
        if (outcome && outcome.status === 'fetched' && typeof outcome.source === 'string') {
          const remoteKey = outcome.resolvedUrl || spec;
          const depVendorPath = vendorPathForUrl(remoteKey, usedPaths, urlToVendorPath);
          if (!vendoredPaths.has(depVendorPath)) {
            vendoredPaths.add(depVendorPath);
            vendorUrlByPath[depVendorPath] = remoteKey;
            pendingJs[depVendorPath] = outcome.source;
            output[depVendorPath] = outcome.source;
            moduleScanQueue.push(depVendorPath);
          }
          if (!vendoredDepsByFile[curPath]) vendoredDepsByFile[curPath] = [];
          if (vendoredDepsByFile[curPath].indexOf(depVendorPath) < 0) {
            vendoredDepsByFile[curPath].push(depVendorPath);
          }
          const relSpec = relativePathBetween(curDir, depVendorPath, true);
          const matchStr = m[0];
          const quoteChar = m[1] || m[3];
          const needle = quoteChar + spec + quoteChar;
          const relIdx = matchStr.lastIndexOf(needle);
          if (relIdx >= 0) {
            specEdits.push({
              start: m.index + relIdx,
              end: m.index + relIdx + needle.length,
              replacement: quoteChar + relSpec + quoteChar,
            });
          }
        }
      }
      if (specEdits.length > 0) {
        specEdits.sort((a, b) => a.start - b.start);
        let rewritten = src;
        for (let ei = specEdits.length - 1; ei >= 0; ei--) {
          rewritten = rewritten.slice(0, specEdits[ei].start) +
            specEdits[ei].replacement +
            rewritten.slice(specEdits[ei].end);
        }
        pendingJs[curPath] = rewritten;
        output[curPath] = rewritten;
      }
    }
  }

  // --- Stage 2: JS-side conversion with project-level scope ------------
  const TDB = options.typeDB || DEFAULT_TDB;

  const projects = [];
  const seenInProject = new Set();
  function addWithVendoredDeps(filePath, projFiles, projOrder) {
    const stack = [{ p: filePath, expanded: false }];
    const visiting = new Set();
    while (stack.length > 0) {
      const top = stack.pop();
      if (projFiles[top.p] != null || pendingJs[top.p] == null) continue;
      if (top.expanded) {
        projFiles[top.p] = pendingJs[top.p];
        projOrder.push(top.p);
        seenInProject.add(top.p);
        continue;
      }
      if (visiting.has(top.p)) continue;
      visiting.add(top.p);
      stack.push({ p: top.p, expanded: true });
      const deps = vendoredDepsByFile[top.p];
      if (deps) {
        for (let di = deps.length - 1; di >= 0; di--) {
          if (projFiles[deps[di]] == null && !visiting.has(deps[di])) {
            stack.push({ p: deps[di], expanded: false });
          }
        }
      }
    }
  }
  for (const page of htmlPaths) {
    const order = pageScripts[page] || [];
    if (order.length === 0) continue;
    const projFiles = Object.create(null);
    const projOrder = [];
    for (const p of order) {
      addWithVendoredDeps(p, projFiles, projOrder);
    }
    if (projOrder.length > 0) {
      projects.push({ page, order: projOrder, files: projFiles });
    }
  }
  for (const p of Object.keys(pendingJs)) {
    if (seenInProject.has(p)) continue;
    const projFiles = Object.create(null);
    const projOrder = [];
    addWithVendoredDeps(p, projFiles, projOrder);
    if (projOrder.length > 0) {
      projects.push({ page: null, order: projOrder, files: projFiles });
    }
  }

  // Track latest rewritten content per JS path so a shared script loaded by
  // multiple HTML pages accumulates rewrites cleanly without overwriting an
  // earlier page's rewrite with unmodified original source.
  const currentJs = Object.assign(Object.create(null), pendingJs);

  for (const project of projects) {
    // Reuse a caller-supplied precomputed `options.trace` whenever every
    // user-JS file in this project is already present unmodified in
    // `options.trace.files` (and any Stage-1 generated file is purely
    // `style.setProperty` declarations with no user sinks to rewrite).
    const canReuseProjectTrace =
      options.trace != null &&
      options.trace.files != null &&
      htmlPaths.length <= 1 &&
      project.order.every(p =>
        styleOnlyJs.has(p) || (!generatedJs.has(p) && options.trace.files[p] === currentJs[p])
      );

    let trace;
    if (canReuseProjectTrace) {
      trace = options.trace;
    } else {
      const liveFiles = Object.create(null);
      for (const p of project.order) liveFiles[p] = currentJs[p];

      const analyzeOpts = {
        typeDB: TDB,
        project: project.order,
        includeUncalledFunctions: true,
      };
      if (project.page && files[project.page]) {
        analyzeOpts.htmlSchemaSources = [files[project.page]];
      } else if (htmlPaths.length > 0) {
        analyzeOpts.htmlSchemaSources = htmlPaths.map(hp => files[hp]);
      }
      if (options.accept !== undefined) analyzeOpts.accept = options.accept;
      if (options.smtTimeoutMs !== undefined) analyzeOpts.smtTimeoutMs = options.smtTimeoutMs;
      if (options.z3 !== undefined) analyzeOpts.z3 = options.z3;
      if (options.contextUrl !== undefined) analyzeOpts.contextUrl = options.contextUrl;
      if (options.fetchExternal !== undefined) analyzeOpts.fetchExternal = options.fetchExternal;
      if (options.loadExternal !== undefined) analyzeOpts.loadExternal = options.loadExternal;

      trace = await analyze(liveFiles, analyzeOpts);
    }

    for (const jsPath of project.order) {
      if (canReuseProjectTrace && styleOnlyJs.has(jsPath)) continue;
      const src = currentJs[jsPath];
      if (src == null) continue;
      const rewritten = convertJsFile(src, trace, jsPath);
      if (rewritten !== src) {
        currentJs[jsPath] = rewritten;
        output[jsPath] = rewritten;
      }
    }
  }

  return output;
}

module.exports = {
  convertProject,
  convertHtmlMarkup,
  convertJsFile,
  parseStyleDecls,
  emitDomCalls,
};
