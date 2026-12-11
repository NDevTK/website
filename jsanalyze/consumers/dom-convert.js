// dom-convert.js — DOM-conversion consumer
//
// Rewrites a web project so it can run under a strict
// Content-Security-Policy, without changing what the pages do.
//
//   HTML files (`convertHtmlMarkup`)
//     * inline event handlers (onclick, onload, …) → listeners in an
//       external `<page>.handlers.js`, found through the element's id or a
//       generated `data-handler="N"` attribute. The handler body keeps its
//       scope chain (element → form owner → document → global), its
//       `this`, its `event` parameter and its return-value semantics; see
//       `inlineHandlerLines`. Handlers of <body>/<frameset> for
//       window-reflecting events are registered on `window`. Because the
//       handlers file runs after the elements it binds, pages with element
//       `onload` / `onerror` attributes also get `<page>.handlers.early.js`,
//       a recorder placed in front of the first such element whose events
//       are replayed once the listeners exist.
//     * inline `style="…"` attributes → `el.style.setProperty` calls in the
//       same handlers file.
//     * `href="javascript:…"` → `href="#"` plus a click listener that runs
//       the code only when no earlier listener cancelled the event;
//       `action` / `formaction` likewise.
//     * inline `<script>` blocks → `<page>.js` / `<page>.N.js`, inline
//       `<style>` blocks → `<page>.css` / `<page>.N.css`.
//
//   JS files (`convertJsFile`, driven by the analysis Trace)
//     * HTML sinks — `innerHTML =` / `+=`, `outerHTML =`,
//       `insertAdjacentHTML`, `setHTMLUnsafe`, `createContextualFragment`,
//       `document.write(ln)` — become explicit DOM construction. The new
//       nodes are built in a detached DocumentFragment while the original
//       expressions are evaluated once, in their original order; the
//       receiver is evaluated once, before the value; the fragment is then
//       committed with a single mutation. Used as an expression, the
//       rewritten sink still yields the assigned value.
//
//       Every interpolated piece is classified:
//         - a constant, or markup with a statically known shape (ternary /
//           logical branches, a local helper function returning an HTML
//           template, `array.map(cb).join("")`, string accumulators built
//           by loops / if / switch) → built structurally;
//         - provably plain text (numbers, values without `<` or `&`) → a
//           text node, merged with the text around it;
//         - untrusted according to the analysis → a text node, reported as
//           `text-coerced`;
//         - anything else is trusted markup of unknown content → parsed at
//           run time by an injected helper, in the context of its parent
//           element, with script-executing constructs removed, reported as
//           `sanitized-fallback`.
//       A piece is only built on its own when that provably gives the tree
//       the HTML parser builds for the whole string; markup whose tree
//       depends on tree-construction rules `src/html.js` does not implement
//       (see HTML_CAPS) goes through the run-time helper as a whole.
//     * a static inline event handler inside an HTML string → a listener on
//       the created element; a dynamic one is removed (`blocked`).
//     * `document.write` of static or untrusted-text markup, at the top
//       level of a classic script → the same construction, inserted where
//       the parser would have put it (after the running script). Calls that
//       may run after parsing, write `<script>`, or write unbalanced markup
//       are left alone and reported.
//     * untrusted URLs reaching navigation / resource sinks → wrapped in a
//       scheme allowlist (`__safeNav`: http: and https: by default).
//     * `eval` / `Function` / string timers with dynamic code, untrusted
//       `srcdoc`, script text and event-handler attributes → removed
//       (`blocked`).
//
// Public API
// ----------
//
//   const dc = require('jsanalyze/consumers/dom-convert');
//
//   const { files, diagnostics } = await dc.convertProjectDetailed(input, options?);
//   const files = await dc.convertProject(input, options?);
//     // input:  { 'page.html': '<html>…', 'app.js': '…' }
//     // files:  { 'page.html': '…rewritten…', 'page.handlers.js': '…',
//     //           'page.js': '…', 'page.css': '…', 'app.js': '…' }
//     // Only files that changed or were generated appear. convertProject
//     // returns the same map; the diagnostics hang off it as a
//     // non-enumerable `diagnostics` property.
//     // options: analyze() options, plus
//     //   onDiagnostic(d)       called once per diagnostic
//     //   untrustedUrlSchemes   extra schemes `__safeNav` accepts, e.g.
//     //                         ['mailto:', 'tel:'] (never script schemes)
//
//   const { code, diagnostics } = dc.convertJsFileDetailed(src, trace, name?, options?);
//   const code = dc.convertJsFile(src, trace, name?, options?);
//
//   const { html, handlers, early, extractedScripts, extractedStyles, diagnostics } =
//     dc.convertHtmlMarkup(html, pagePath);
//
// Diagnostics
// -----------
//
// One record per site, in the coordinates of the file that was converted:
//
//   { kind, code, file, line, col, start, end, message, detail? }
//
//   kind 'converted'          what was rewritten; `detail.how` says how
//                             ('static-dom', 'dom', 'dom-with-runtime-fragments',
//                             'runtime-fragment', 'accumulator-loop', …)
//        'text-coerced'       an untrusted value is inserted as text
//        'sanitized-fallback' a trusted value of unknown content is parsed
//                             by the sanitizing run-time helper
//        'url-guarded'        a dynamic URL passes a scheme check first
//        'blocked'            a construct was removed (dynamic handler, eval,
//                             string timer, srcdoc, script-scheme URL, …)
//        'unconverted'        a recognised HTML / code / navigation sink was
//                             left as it is; `message` gives the reason
//
// `text-coerced`, `sanitized-fallback`, `url-guarded` and `blocked` are the
// deliberate behaviour changes; `unconverted` lists everything a caller
// still has to look at. A project with nothing to
// convert yields an empty file map and no diagnostics.
//
// Design notes
// ------------
//
//   * Only the public API of `../src/index.js` is used: `analyze` (the
//     Trace), `parse` (ESTree with offsets), `html` (tokenizer / tree
//     builder). Lexical scopes, constants and helper functions are resolved
//     on the parse tree by `./html-templates.js`.
//
//   * Source-preserving. Untouched code keeps its bytes; HTML rewrites edit
//     the token stream and re-serialise it.
//
//   * Nothing generated can clash with the program: temporaries and helper
//     names are chosen against every identifier of the file (and of the
//     other scripts of the project), temporaries are block-scoped `const`s
//     inside a `{ … }` block or an arrow function, and runtime helpers are
//     emitted once per file, after the directive prologue.
//
//   * Converting the output again changes nothing.

'use strict';

const { analyze, html, external, defaultTypeDB: DEFAULT_TDB } = require('../src/index.js');
const HtmlTemplates = require('./html-templates.js');

// Consumer-side DOM rewriter built on the public `jsanalyze` API:
// uses `trace` for semantic effects, taint flows, receiver types, and
// evaluated HTML literals, and the sibling `consumers/html-templates.js`
// helper (which itself uses only public `parse` + `html`) for AST spans
// and HTML accumulator templates.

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
  const diagnostics = [];
  let lineStarts = null;
  const report = (kind, code, tok, message, detail) => {
    const start = tok && tok.start != null ? tok.start : 0;
    const end = tok && tok.end != null ? tok.end : start;
    if (!lineStarts) lineStarts = lineStartsOf(htmlContent);
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= start) lo = mid; else hi = mid - 1;
    }
    const d = {
      kind, code, file: pagePath || 'page.html', line: lo + 1, col: start - lineStarts[lo] + 1,
      start, end, message,
    };
    if (detail) d.detail = detail;
    diagnostics.push(d);
  };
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
      report('converted', 'inline-script', tok, 'inline <script> moved to ' + relName, { file: fullName });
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
      report('converted', 'inline-style', tok, 'inline <style> moved to ' + relName, { file: fullName });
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
  let firstResourceHandlerToken = -1;
  let lastHandlerElement = null;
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
          jsHref = decodeJsUrlBody(jsBody);
          // The element stays a link (focusable, :link styling, activation
          // by keyboard); its click listener cancels the "#" navigation.
          keepAttrs.push(Object.assign({}, attr, { value: '#', quoted: attr.quoted || '"' }));
          continue;
        }
      }
      if (attr.name === 'action' || attr.name === 'formaction') {
        const jsBody = extractJsSchemeBody(attr.value);
        if (jsBody !== null) {
          jsAction = { attr: attr.name, body: decodeJsUrlBody(jsBody) };
          continue;
        }
      }
      if ((attr.name === 'src' || attr.name === 'data') &&
          extractJsSchemeBody(attr.value) !== null) {
        // Strip javascript: from iframe/embed/object/script src/data.
        report('blocked', 'script-url', tok,
          attr.name + '="javascript:…" removed from <' + tok.tagName + '>', { attribute: attr.name });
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

    // Event handler attributes on <body>/<frameset> for window-reflecting
    // events are handlers of the Window object.
    const reflects = tok.tagName === 'body' || tok.tagName === 'frameset';
    const onWindow = (ev) => reflects && WINDOW_REFLECTING_EVENTS.has(ev.event);
    const styleDecls = styleVal ? parseStyleDecls(styleVal) : [];
    const elementOps = events.filter(ev => !onWindow(ev)).length +
      (jsHref !== null ? 1 : 0) + (jsAction !== null ? 1 : 0) + styleDecls.length;

    // Build the selector expression with safe JS string escaping.
    let sel = null;
    if (elementOps > 0) {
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
    }

    const useVar = elementOps > 1;
    const ref = useVar ? 'el' : sel;

    if (useVar) {
      jsLines.push('(function() {');
      jsLines.push('var ' + ref + ' = ' + sel + ';');
    }

    for (const ev of events) {
      hasUserHandlerCode = true;
      const win = onWindow(ev);
      let lines = inlineHandlerLines(win ? 'window' : ref, ev.event, ev.handler, win, tok.tagName);
      if (!win && (ev.event === 'load' || ev.event === 'error')) {
        // A resource can finish loading (or fail) before this file runs:
        // replay what the early recorder saw for this element.
        lines = withEarlyReplay(lines, ref, ev.event);
        if (firstResourceHandlerToken < 0) firstResourceHandlerToken = ti;
      }
      for (const l of lines) jsLines.push(l);
      report('converted', 'inline-handler', tok,
        'on' + ev.event + ' attribute of <' + tok.tagName + '> moved to ' + handlersRel +
        (win ? ' as a window listener' : ' as an addEventListener call'),
        { attribute: 'on' + ev.event, target: win ? 'window' : 'element' });
    }

    if (jsHref !== null) {
      hasUserHandlerCode = true;
      for (const l of jsUrlListenerLines(ref, 'click', jsHref)) jsLines.push(l);
      report('converted', 'javascript-url', tok,
        'href="javascript:…" of <' + tok.tagName + '> replaced by href="#" and a click listener in ' + handlersRel +
        ' (the code runs as a function with this = window; a string result does not replace the document)',
        { attribute: 'href' });
    }

    if (jsAction !== null) {
      hasUserHandlerCode = true;
      const evName = jsAction.attr === 'action' ? 'submit' : 'click';
      for (const l of jsUrlListenerLines(ref, evName, jsAction.body)) jsLines.push(l);
      report('converted', 'javascript-url', tok,
        jsAction.attr + '="javascript:…" of <' + tok.tagName + '> replaced by a ' + evName + ' listener in ' + handlersRel,
        { attribute: jsAction.attr });
    }

    if (styleDecls.length > 0) {
      for (const d of styleDecls) {
        jsLines.push(ref + '.style.setProperty(' + jsSingleQuote(d.prop) + ', ' +
          jsSingleQuote(d.value) + (d.important ? ', \'important\'' : '') + ');');
      }
      report('converted', 'style-attribute', tok,
        'style attribute of <' + tok.tagName + '> moved to ' + handlersRel + ' as style.setProperty calls',
        { attribute: 'style' });
    }

    if (useVar) {
      jsLines.push('})();');
    }

    tok.attrs = keepAttrs;
    lastHandlerElement = tok;
  }

  // Where the handlers script goes: every element it looks up must exist,
  // and it should run before any later script — a script that follows the
  // last element with a handler may trigger events or add listeners of its
  // own, and inline handlers come first. So: in front of the first script
  // after that element; without one, right before </body>; without a
  // </body>, at the very end.
  if (jsLines.length) {
    const handlerTokens = [
      { type: 'start', tagName: 'script', tagRaw: 'script',
        attrs: [{ name: 'src', nameRaw: 'src', value: handlersRel, quoted: '"', boolean: false }] },
      { type: 'end', tagName: 'script', tagRaw: 'script' },
      { type: 'text', value: '\n' },
    ];
    const from = lastHandlerElement ? tokens.indexOf(lastHandlerElement) : -1;
    let at = -1;
    for (let ti = from + 1; from >= 0 && ti < tokens.length; ti++) {
      const t = tokens[ti];
      if (t.type === 'start' && t.tagName === 'script' && isJsScriptTag(t.attrs)) { at = ti; break; }
    }
    if (at < 0) {
      for (let ti = tokens.length - 1; ti >= 0; ti--) {
        if (tokens[ti].type === 'end' && tokens[ti].tagName === 'body') { at = ti; break; }
      }
    }
    if (at < 0) {
      at = tokens.length;
      for (let ti = tokens.length - 1; ti >= 0; ti--) {
        const t = tokens[ti];
        if (t.type === 'end' && t.tagName === 'html') { at = ti; continue; }
        if (t.type === 'text' && /^\s*$/.test(t.value)) continue;
        break;
      }
    }
    if (firstResourceHandlerToken >= 0) jsLines.push('if (window.__jsaEarlyEvents) window.__jsaEarlyEvents.stop();');
    tokens.splice(at, 0, ...handlerTokens);
  }

  // onload / onerror of an element may fire while the document is still
  // being parsed, long before the handlers script runs. A tiny recorder
  // script placed in front of the first such element keeps those events.
  let early = null;
  if (firstResourceHandlerToken >= 0) {
    const earlyRel = baseName + '.handlers.early.js';
    early = { name: pageDir + earlyRel, relName: earlyRel, content: EARLY_RECORDER_SOURCE };
    let at = firstResourceHandlerToken;
    for (let ti = 0; ti < firstResourceHandlerToken; ti++) {
      if (tokens[ti].type === 'end' && tokens[ti].tagName === 'head') { at = ti; break; }
    }
    tokens.splice(at, 0,
      { type: 'start', tagName: 'script', tagRaw: 'script',
        attrs: [{ name: 'src', nameRaw: 'src', value: earlyRel, quoted: '"', boolean: false }] },
      { type: 'end', tagName: 'script', tagRaw: 'script' });
  }

  return {
    html: html.serializeTokens(tokens),
    handlers: jsLines.length
      ? { name: handlersFull, relName: handlersRel, content: jsLines.join('\n'), styleOnly: !hasUserHandlerCode }
      : null,
    early,
    extractedScripts,
    extractedStyles,
    diagnostics,
  };
}

// Records load / error events of subresources until the handlers file has
// registered the listeners that replace onload / onerror attributes. The
// target is stored next to the event: browsers may clear `event.target` once
// dispatch is over.
const EARLY_RECORDER_SOURCE =
  '(function(){if(window.__jsaEarlyEvents)return;var q=window.__jsaEarlyEvents=[];' +
  'function r(e){q.push({event:e,target:e.target,type:e.type})}document.addEventListener("load",r,true);document.addEventListener("error",r,true);' +
  'q.stop=function(){document.removeEventListener("load",r,true);document.removeEventListener("error",r,true);q.length=0}})();';

// `X.addEventListener(type, FN);` → the same registration, followed by a
// replay of the events of that type the recorder saw on the element.
function withEarlyReplay(lines, ref, eventName) {
  const text = lines.join('\n');
  const head = ref + '.addEventListener(' + jsSingleQuote(eventName) + ', ';
  if (text.indexOf(head) !== 0 || text.slice(-2) !== ');') return lines;
  const fn = text.slice(head.length, -2);
  const ev = jsSingleQuote(eventName);
  return ('(function(el, fn) { el.addEventListener(' + ev + ', fn); ' +
    '(window.__jsaEarlyEvents || []).forEach(function(r) { if (r.target === el && r.type === ' + ev + ') fn.call(el, r.event); }); ' +
    '})(' + ref + ', ' + fn + ');').split('\n');
}

// Window-reflecting event handler attributes of <body> / <frameset>.
const WINDOW_REFLECTING_EVENTS = new Set(('blur error focus load resize scroll afterprint beforeprint ' +
  'beforeunload hashchange languagechange message messageerror offline online pagehide pageshow ' +
  'popstate rejectionhandled storage unhandledrejection unload pagereveal pageswap').split(' '));
const FORM_ASSOCIATED_TAGS = new Set(['button', 'fieldset', 'input', 'object', 'output', 'select', 'textarea']);

// The body of a javascript: URL is percent-decoded before it is evaluated.
function decodeJsUrlBody(body) {
  if (body.indexOf('%') < 0) return body;
  try {
    return decodeURIComponent(body);
  } catch (_) {
    return body.replace(/%([0-9A-Fa-f]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
  }
}

function freshIn(code, base) {
  let name = base;
  for (let i = 1; code.indexOf(name) >= 0; i++) name = base + i;
  return name;
}

// inlineHandlerLines — the listener that stands for one inline event handler
// attribute in the generated `<page>.handlers.js` (a classic, sloppy-mode
// script, which is why `with` can be used).
//
// What the HTML Standard specifies for an event handler content attribute
// and how each point is reproduced:
//
//   * the body runs as the body of `function(event)` — for an ErrorEvent on
//     Window, `function(event, source, lineno, colno, error)` called with the
//     event's message, filename, lineno, colno and error;
//   * its scope chain is: the element, the element's form owner (form
//     associated elements only), the document, then the global scope — three
//     nested `with` blocks, so the body text itself stays untouched;
//   * `this` is the event's current target (the element, or window);
//   * return value: `false` cancels the event; for window.onerror `true`
//     cancels; for beforeunload any non-null value cancels and becomes
//     `event.returnValue`;
//   * the listener is registered in attribute order, before the click
//     listener that replaces a `javascript:` href on the same element.
function inlineHandlerLines(target, eventName, rawBody, onWindowObject, tagName) {
  const body = String(rawBody == null ? '' : rawBody).trim();
  const evLit = jsSingleQuote(eventName);
  const r = freshIn(body, '__r');
  const windowError = onWindowObject && eventName === 'error';
  const scopeOpen = onWindowObject
    ? 'with (document) { '
    : 'with (document) { ' + (FORM_ASSOCIATED_TAGS.has(tagName) ? 'with (this.form || {}) { ' : '') + 'with (this) { ';
  const scopeClose = onWindowObject ? ' }' : (FORM_ASSOCIATED_TAGS.has(tagName) ? ' } } }' : ' } }');
  const invoke = windowError
    ? '(function(event, source, lineno, colno, error) { ' + body + '\n}).apply(this, ' +
      '(typeof ErrorEvent === \'function\' && ' + freshIn(body, '__e') + ' instanceof ErrorEvent) ? [' +
      ['message', 'filename', 'lineno', 'colno', 'error'].map(k => freshIn(body, '__e') + '.' + k).join(', ') +
      '] : [' + freshIn(body, '__e') + '])'
    : '(function(event) { ' + body + '\n}).call(this, event)';
  const param = windowError ? freshIn(body, '__e') : 'event';
  if (!/\breturn\b/.test(body)) {
    return [target + '.addEventListener(' + evLit + ', function(' + param + ') { ' + scopeOpen + invoke + ';' + scopeClose + ' });'];
  }
  let after;
  if (windowError) after = 'if (' + r + ' === true) ' + param + '.preventDefault();';
  else if (eventName === 'beforeunload') {
    after = 'if (' + r + ' != null) { event.preventDefault(); if (event.returnValue === \'\') event.returnValue = ' + r + '; }';
  } else after = 'if (' + r + ' === false) event.preventDefault();';
  return [
    target + '.addEventListener(' + evLit + ', function(' + param + ') {',
    '  var ' + r + '; ' + scopeOpen + r + ' = ' + invoke + ';' + scopeClose,
    '  ' + after,
    '});',
  ];
}

// A javascript: URL in href/action runs as the element's default action:
// only when no earlier listener cancelled the event, and with this = window.
// A form is only submitted by a real submission (user action, requestSubmit),
// never by a script-made `submit` event, hence the isTrusted check there.
function jsUrlListenerLines(ref, eventName, code) {
  return [
    ref + '.addEventListener(' + jsSingleQuote(eventName) + ', function(event) {',
    '  if (event.defaultPrevented' + (eventName === 'submit' ? ' || !event.isTrusted' : '') + ') return;',
    '  event.preventDefault();',
    '  (function() { ' + String(code).trim() + '\n  }).call(window);',
    '});',
  ];
}

// --- JS-side conversion -------------------------------------------------

const SVG_NS = 'http://www.w3.org/2000/svg';
const MATHML_NS = 'http://www.w3.org/1998/Math/MathML';
const XLINK_NS = 'http://www.w3.org/1999/xlink';
const XML_NS = 'http://www.w3.org/XML/1998/namespace';
const XMLNS_NS = 'http://www.w3.org/2000/xmlns/';

// HTML parser fix-ups for foreign content (HTML §13.2.6.5): the tokenizer
// lowercases every name, then SVG element/attribute names with a canonical
// mixed-case spelling are restored, and a fixed set of prefixed attributes
// is placed in the XLink / XML / XMLNS namespaces.
const SVG_TAG_CASE = Object.create(null);
('altGlyph altGlyphDef altGlyphItem animateColor animateMotion animateTransform clipPath ' +
 'feBlend feColorMatrix feComponentTransfer feComposite feConvolveMatrix feDiffuseLighting ' +
 'feDisplacementMap feDistantLight feDropShadow feFlood feFuncA feFuncB feFuncG feFuncR ' +
 'feGaussianBlur feImage feMerge feMergeNode feMorphology feOffset fePointLight ' +
 'feSpecularLighting feSpotLight feTile feTurbulence foreignObject glyphRef linearGradient ' +
 'radialGradient textPath').split(' ').forEach(n => { SVG_TAG_CASE[n.toLowerCase()] = n; });
const SVG_ATTR_CASE = Object.create(null);
('attributeName attributeType baseFrequency baseProfile calcMode clipPathUnits diffuseConstant ' +
 'edgeMode filterUnits glyphRef gradientTransform gradientUnits kernelMatrix kernelUnitLength ' +
 'keyPoints keySplines keyTimes lengthAdjust limitingConeAngle markerHeight markerUnits ' +
 'markerWidth maskContentUnits maskUnits numOctaves pathLength patternContentUnits ' +
 'patternTransform patternUnits pointsAtX pointsAtY pointsAtZ preserveAlpha ' +
 'preserveAspectRatio primitiveUnits refX refY repeatCount repeatDur requiredExtensions ' +
 'requiredFeatures specularConstant specularExponent spreadMethod startOffset stdDeviation ' +
 'stitchTiles surfaceScale systemLanguage tableValues targetX targetY textLength viewBox ' +
 'viewTarget xChannelSelector yChannelSelector zoomAndPan')
  .split(' ').forEach(n => { SVG_ATTR_CASE[n.toLowerCase()] = n; });
const FOREIGN_ATTR_NS = Object.assign(Object.create(null), {
  'xlink:actuate': XLINK_NS, 'xlink:arcrole': XLINK_NS, 'xlink:href': XLINK_NS,
  'xlink:role': XLINK_NS, 'xlink:show': XLINK_NS, 'xlink:title': XLINK_NS,
  'xlink:type': XLINK_NS, 'xml:lang': XML_NS, 'xml:space': XML_NS,
  'xmlns': XMLNS_NS, 'xmlns:xlink': XMLNS_NS,
});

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
    const emitTag = ns === SVG_NS ? (SVG_TAG_CASE[tag] || tag) : tag;
    return 'document.createElementNS(' + JSON.stringify(ns) + ', ' + JSON.stringify(emitTag) + ')';
  }
  return 'document.createElement(' + JSON.stringify(tag) + ')';
}

// Attribute name as the HTML parser would store it on an element in `ns`.
function parsedAttrName(name, ns) {
  const lower = String(name || '').toLowerCase();
  if (ns === SVG_NS) return SVG_ATTR_CASE[lower] || lower;
  if (ns === MATHML_NS && lower === 'definitionurl') return 'definitionURL';
  return lower;
}

function setAttrCall(varName, name, ns, valueExpr) {
  const lower = String(name || '').toLowerCase();
  if (ns && FOREIGN_ATTR_NS[lower]) {
    return varName + '.setAttributeNS(' + JSON.stringify(FOREIGN_ATTR_NS[lower]) + ', ' +
      JSON.stringify(lower) + ', ' + valueExpr + ');';
  }
  return varName + '.setAttribute(' + JSON.stringify(parsedAttrName(name, ns)) + ', ' + valueExpr + ');';
}

// emitAdoptedStyleSheetCall(cssExpr, parentExpr) — emit a strict-CSP-safe
// Constructable Stylesheet adoption (`new CSSStyleSheet().replaceSync(css)` +
// `adoptedStyleSheets`), avoiding `document.createElement("style")` which
// violates `style-src 'self'` (`style-src-elem`). Targets the ShadowRoot when
// `parentExpr` lives inside Shadow DOM, falling back to `document`.
function emitAdoptedStyleSheetCall(cssExpr, parentExpr, fc) {
  // An arrow keeps `this` / `arguments` of the CSS expression; the local
  // names are free in the file.
  const ss = fc ? fc.fixed('__ss') : '__ss';
  const rn = fc ? fc.fixed('__rn') : '__rn';
  const t = fc ? fc.fixed('__t') : '__t';
  return '(()=>{var ' + ss + '=new CSSStyleSheet();' + ss + '.replaceSync(' + cssExpr + ');' +
    'var ' + rn + '=(' + parentExpr + '&&' + parentExpr + '.getRootNode)?' + parentExpr + '.getRootNode():document;' +
    'var ' + t + '=(' + rn + '&&' + rn + '.adoptedStyleSheets)?' + rn + ':document;' +
    t + '.adoptedStyleSheets=' + t + '.adoptedStyleSheets.concat([' + ss + ']);})();';
}

// emitStyleSetAttrReplacement(recv, valExpr, concreteVal) — rewrite
// `recv.setAttribute("style", val)` to CSP-safe CSSOM calls (`style.setProperty`
// for concrete declarations, `style.cssText` for dynamic values), avoiding
// `style-src-attr` violations under strict `style-src 'self'`.
function emitStyleSetAttrReplacement(recv, valExpr, concreteVal, elVar) {
  const e = elVar || '__e';
  if (typeof concreteVal === 'string') {
    const decls = parseStyleDecls(concreteVal);
    const stmts = [e + '.style.cssText=""'];
    for (const d of decls) {
      stmts.push(e + '.style.setProperty(' + JSON.stringify(d.prop) + ',' +
        JSON.stringify(d.value) + (d.important ? ',"important"' : '') + ')');
    }
    return '((' + e + ')=>{' + stmts.join(';') + '})(' + recv + ')';
  }
  return '((' + e + ')=>{' + e + '.style.cssText=String(' + valExpr + ')})(' + recv + ')';
}

// --- Runtime helpers injected into rewritten JS ---------------------------
//
// Each helper is prepended to a rewritten file only when the conversion of
// that file references it. `%NAME%` is replaced by a name that is free in
// the file (see NameAllocator), so a user identifier can never capture or
// replace a helper.

const RUNTIME_HELPERS = {
  // UNTRUSTED URL reaching a navigation or resource-load sink: scheme
  // allowlist. The default list is exactly http: and https: — the set the
  // analyzer itself accepts as a verified navigation guard, so converted
  // code re-analyses with no remaining URL flow. `options.untrustedUrlSchemes`
  // widens it (e.g. ['mailto:', 'tel:', 'sms:', 'blob:']); %EXTRA% is the
  // generated clause. A rejected URL is reported with console.warn and the
  // sink is left untouched.
  nav: {
    base: '__safeNav',
    code: 'function %NAME%(url){var s=String(url);try{var u=new URL(s,location.href);' +
      'if(u.protocol==="https:"||u.protocol==="http:")return s%EXTRA%}catch(e){}' +
      'if(typeof console!=="undefined"&&console.warn)' +
      'console.warn("[dom-convert] blocked untrusted URL (scheme not allowed): "+s.slice(0,64));' +
      'return undefined}',
  },
  // TRUSTED dynamic URL written into a URL attribute of generated markup:
  // treated exactly like a static attribute value, i.e. every scheme is kept
  // except the ones that run script under the page's origin (javascript:,
  // vbscript:, data:text/html), which a strict CSP would block anyway.
  url: {
    base: '__safeUrl',
    code: 'function %NAME%(url){var s=String(url);' +
      'if(!/^(?:javascript|vbscript):|^data:\\s*text\\/html/i.test(s.replace(/[\\t\\n\\r]+/g,"").replace(/^[\\x00-\\x20]+/,"")))return s;' +
      'if(typeof console!=="undefined"&&console.warn)' +
      'console.warn("[dom-convert] blocked script-scheme URL: "+s.slice(0,64));' +
      'return undefined}',
  },
  // Parse trusted markup in the context of `c` exactly as `c.innerHTML = h`
  // would, then make it CSP-compatible: script elements become inert
  // comments, on* / srcdoc attributes and script-scheme URL attributes are
  // removed, style attributes are re-applied through the CSSOM.
  html: {
    base: '__jsaHtml',
    code: 'function %NAME%(c,h){var d=(c&&c.ownerDocument)||document;' +
      'if(c&&c.nodeType!==1)c=c.parentNode;if(!c||c.nodeType!==1)c=d.createElement("div");' +
      'h=h===null?"":String(h);var r=d.createRange();r.selectNodeContents(c);' +
      'var f=r.createContextualFragment(h),q=[f],n,x,i,a,k,v;' +
      'while(q.length){n=q.pop();' +
      'if(n.nodeType===1){k=n.localName;' +
      'if(k==="script"||((k==="animate"||k==="set"||k==="animatetransform"||k==="animateTransform")&&' +
      '/^(?:xlink:)?href$/i.test(n.getAttribute("attributeName")||""))){' +
      'n.parentNode.replaceChild(d.createComment(k==="script"?"[inert script removed]":"[blocked: unsafe animation]"),n);continue}' +
      'for(i=n.attributes.length-1;i>=0;i--){a=n.attributes[i];k=a.name.toLowerCase();v=a.value;' +
      'if(k.slice(0,2)==="on"||k==="srcdoc")n.removeAttributeNode(a);' +
      'else if((k==="href"||k==="src"||k==="action"||k==="formaction"||k==="data"||k==="xlink:href")&&' +
      '/^(?:javascript|vbscript):|^data:\\s*text\\/html/i.test(v.replace(/[\\t\\n\\r]+/g,"").replace(/^[\\x00-\\x20]+/,"")))' +
      'n.removeAttributeNode(a);' +
      'else if(k==="style"&&n.style){n.removeAttributeNode(a);n.style.cssText=v}}' +
      'if(n.content&&n.content.nodeType===11)q.push(n.content)}' +
      'for(x=n.lastChild;x;x=x.previousSibling)q.push(x)}' +
      'return f}',
  },
  // Character references in a dynamic attribute piece are decoded the way the
  // HTML parser decodes them inside an attribute value.
  attr: {
    base: '__jsaAttr',
    code: 'function %NAME%(v){v=String(v);if(v.indexOf("&")<0)return v;' +
      'var e=document.createElement("div"),r=document.createRange();r.selectNodeContents(e);' +
      'var n=r.createContextualFragment("<i t=\\""+v.replace(/"/g,"&quot;")+"\\"></i>").firstChild;' +
      'return n&&n.getAttribute?n.getAttribute("t"):v}',
  },
  // Escape an untrusted piece so the HTML parser reads it as text.
  esc: {
    base: '__jsaEsc',
    code: 'function %NAME%(v){return String(v).replace(/[&<>"\']/g,function(c){' +
      'return c==="&"?"&amp;":c==="<"?"&lt;":c===">"?"&gt;":c===\'"\'?"&quot;":"&#39;"})}',
  },
  // Apply a declaration list through the CSSOM (no inline style attribute).
  style: {
    base: '__jsaStyle',
    code: 'function %NAME%(e,s){s=String(s);var p=[],c="",q="",d=0,i,h,k,v,m;' +
      'for(i=0;i<s.length;i++){h=s[i];' +
      'if(q){c+=h;if(h==="\\\\"&&i+1<s.length)c+=s[++i];else if(h===q)q="";continue}' +
      'if(h===\'"\'||h==="\'"){q=h;c+=h;continue}' +
      'if(h==="(")d++;else if(h===")"&&d>0)d--;' +
      'if(h===";"&&d===0){p.push(c);c=""}else c+=h}' +
      'p.push(c);' +
      'for(i=0;i<p.length;i++){k=p[i].indexOf(":");if(k<0)continue;' +
      'v=p[i].slice(k+1).trim();m=/!\\s*important$/i.test(v);if(m)v=v.replace(/!\\s*important$/i,"").trim();' +
      'k=p[i].slice(0,k).trim();if(k)e.style.setProperty(k.slice(0,2)==="--"?k:k.toLowerCase(),v,m?"important":"")}}',
  },
  // document.write during parsing inserts at the parser's position: right
  // after the running classic script, and after whatever the same script
  // wrote before (remembered on the script element). Outside that situation
  // (deferred/async/module script, after load, or a script in <head> whose
  // output the parser would move into <body>) static markup is handed to
  // the real document.write; dynamic content is appended to <body>.
  write: {
    base: '__jsaWrite',
    code: 'function %NAME%(f,h){var d=document,s=d.currentScript,p=s&&s.parentNode,a,l;' +
      'if(p&&d.readyState==="loading"&&!s.async&&!(s.defer&&s.src)&&s.type!=="module"&&' +
      'p!==d.head&&p!==d.documentElement){a=s.__jsaTail;if(!a||a.parentNode!==p)a=s;l=f.lastChild;' +
      'p.insertBefore(f,a.nextSibling);if(l)s.__jsaTail=l;return}' +
      'if(typeof h==="string"){d.write(h);return}' +
      'if(typeof console!=="undefined"&&console.warn)' +
      'console.warn("[dom-convert] write() outside of <body> parsing: content appended to <body>");' +
      'if(d.body)d.body.appendChild(f)}',
  },
  // Scope chain of an inline event handler: element, form owner, document.
  scope: {
    base: '__jsaScope',
    code: 'function %NAME%(e){var d=e.ownerDocument||document,c=[e];' +
      'if(/^(?:BUTTON|FIELDSET|INPUT|OBJECT|OUTPUT|SELECT|TEXTAREA)$/.test(e.tagName)&&e.form)c.push(e.form);' +
      'c.push(d);function o(k){for(var i=0;i<c.length;i++)if(k in c[i])return c[i];return null}' +
      'return{has:function(k){return o(k)!==null},at:o,' +
      'get:function(k){var x=o(k),v=x[k];return typeof v==="function"?v.bind(x):v}}}',
  },
};

// --- HTML tree-builder capabilities ----------------------------------------
//
// `src/html.js` is a pragmatic tree builder. Instead of assuming what it can
// and cannot do, probe it once: each flag below is true when the parser
// builds the tree a browser builds for the probe input. Inputs that need a
// capability the parser lacks are not converted statically (they go through
// the runtime fragment helper or are reported as unconverted), so a better
// tree builder is picked up automatically.

function htmlParseWithContext(src, contextTag) {
  if (contextTag) {
    try {
      return html.parse(src, { context: contextTag, contextElement: contextTag });
    } catch (_) { /* older signature */ }
  }
  return html.parse(src);
}

const HTML_CAPS = (() => {
  const kids = (s, ctx) => {
    try { return htmlParseWithContext(s, ctx).children || []; } catch (_) { return []; }
  };
  const tagAt = (list, i) => (list[i] && list[i].type === 'element' ? list[i].tag : null);
  const caps = {};
  let k = kids('<b><i>x</b>y</i>');
  caps.adoption = k.length === 2 && tagAt(k, 0) === 'b' && tagAt(k, 1) === 'i';
  k = kids('<table>x<tr><td>y</td></tr></table>');
  caps.table = k.length === 2 && k[0].type === 'text' && tagAt(k, 1) === 'table' &&
    tagAt(k[1].children, 0) === 'tbody';
  k = kids('<td>x</td>', 'div');
  caps.context = k.length === 1 && k[0].type === 'text';
  k = kids('<p><span>x<div>y</div>');
  caps.pscope = k.length === 2 && tagAt(k, 1) === 'div';
  k = kids('<p>x<li>y');
  caps.pclose = k.length === 2 && tagAt(k, 1) === 'li';
  k = kids('x</p></br>');
  caps.strayEnd = k.length === 3 && tagAt(k, 1) === 'p' && tagAt(k, 2) === 'br';
  k = kids('<body><p>x</p></body>');
  caps.structural = k.length === 1 && tagAt(k, 0) === 'p';
  k = kids('<a>1<a>2</a></a>');
  caps.nested = k.length === 2 && tagAt(k, 1) === 'a';
  k = kids('<h1>a<h2>b</h2>');
  caps.heading = k.length === 2 && tagAt(k, 1) === 'h2';
  k = kids('<svg><div>x</div></svg>');
  caps.foreignBreakout = k.length === 2 && tagAt(k, 1) === 'div';
  k = kids('<pre>\nx</pre>');
  caps.preNewline = k.length === 1 && k[0].children.length === 1 && k[0].children[0].value === 'x';
  k = kids('<textarea>&amp;</textarea>');
  caps.rcdata = k.length === 1 && k[0].children.length === 1 && k[0].children[0].value === '&';
  k = kids('<div/>x');
  caps.selfClosing = k.length === 1 && tagAt(k, 0) === 'div' && k[0].children.length === 1;
  k = kids('<select><div>x</div></select>');
  caps.select = k.length === 1 && k[0].children.length === 1 && k[0].children[0].type === 'text';
  k = kids('<div><span>x</div>y');
  caps.blockEnd = k.length === 2 && k[1].type === 'text';
  return Object.freeze(caps);
})();

const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link',
  'meta', 'param', 'source', 'track', 'wbr']);
const RAW_TEXT_TAGS = new Set(['script', 'style', 'textarea', 'title', 'iframe', 'noscript']);
const RCDATA_TAGS = new Set(['textarea', 'title']);
const FORMATTING_TAGS = new Set(['a', 'b', 'big', 'code', 'em', 'font', 'i', 'nobr', 's', 'small',
  'strike', 'strong', 'tt', 'u']);
const OPTIONAL_END_TAGS = new Set(['li', 'dd', 'dt', 'p', 'option', 'optgroup', 'rb', 'rp', 'rt',
  'rtc', 'tbody', 'thead', 'tfoot', 'tr', 'td', 'th', 'caption', 'colgroup']);
const P_CLOSING_TAGS = new Set(['address', 'article', 'aside', 'blockquote', 'center', 'details',
  'dialog', 'dir', 'div', 'dl', 'fieldset', 'figcaption', 'figure', 'footer', 'form', 'h1', 'h2',
  'h3', 'h4', 'h5', 'h6', 'header', 'hgroup', 'hr', 'li', 'dd', 'dt', 'listing', 'main', 'menu',
  'nav', 'ol', 'p', 'plaintext', 'pre', 'search', 'section', 'summary', 'table', 'ul', 'xmp']);
const BUTTON_SCOPE_BOUNDARY = new Set(['applet', 'caption', 'html', 'table', 'td', 'th', 'marquee',
  'object', 'template', 'button']);
const LIST_ITEM_STOP = new Set(['ul', 'ol', 'dl', 'table', 'td', 'th', 'caption', 'template',
  'button', 'object', 'marquee', 'applet', 'blockquote', 'section', 'article', 'aside', 'nav',
  'header', 'footer', 'main', 'fieldset', 'form', 'details', 'figure', 'li', 'dd', 'dt']);
const HEADING_TAGS = new Set(['h1', 'h2', 'h3', 'h4', 'h5', 'h6']);
const TABLE_PART_PARENTS = {
  caption: ['table'], colgroup: ['table'], tbody: ['table'], thead: ['table'], tfoot: ['table'],
  col: ['colgroup'], tr: ['tbody', 'thead', 'tfoot'], td: ['tr'], th: ['tr'],
};
const TABLE_CONTEXT_TAGS = new Set(['table', 'tbody', 'thead', 'tfoot', 'tr', 'colgroup']);
const TABLE_PASSTHROUGH_TAGS = new Set(['script', 'style', 'template']);
const STRUCTURAL_TAGS = new Set(['html', 'head', 'body', 'frameset', 'frame']);
const UNSUPPORTED_TAGS = new Set(['plaintext', 'xmp', 'listing', 'noembed', 'noframes', 'image',
  'isindex', 'keygen', 'menuitem', 'math_annotation']);
const FOREIGN_BREAKOUT_TAGS = new Set(['b', 'big', 'blockquote', 'body', 'br', 'center', 'code',
  'dd', 'div', 'dl', 'dt', 'em', 'embed', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'head', 'hr', 'i',
  'img', 'li', 'listing', 'menu', 'meta', 'nobr', 'ol', 'p', 'pre', 'ruby', 's', 'small', 'span',
  'strong', 'strike', 'sub', 'sup', 'table', 'tt', 'u', 'ul', 'var', 'font']);
const SVG_HTML_INTEGRATION = new Set(['foreignobject', 'desc', 'title']);
const MATHML_TEXT_INTEGRATION = new Set(['mi', 'mo', 'mn', 'ms', 'mtext', 'annotation-xml']);
const LEGACY_ENTITY_RE = new RegExp('^(?:' + ('AElig AMP Aacute Acirc Agrave Aring Atilde Auml ' +
  'COPY Ccedil ETH Eacute Ecirc Egrave Euml GT Iacute Icirc Igrave Iuml LT Ntilde Oacute Ocirc ' +
  'Ograve Oslash Otilde Ouml QUOT REG THORN Uacute Ucirc Ugrave Uuml Yacute aacute acirc acute ' +
  'aelig agrave amp aring atilde auml brvbar ccedil cedil cent copy curren deg divide eacute ' +
  'ecirc egrave eth euml frac12 frac14 frac34 gt iacute icirc iexcl igrave iquest iuml laquo lt ' +
  'macr micro middot nbsp not ntilde oacute ocirc ograve ordf ordm oslash otilde ouml para ' +
  'plusmn pound quot raquo reg sect shy sup1 sup2 sup3 szlig thorn times uacute ucirc ugrave ' +
  'uml uuml yacute yen yuml').split(' ').join('|') + ')');

// Placeholders stand in for dynamic pieces while the static skeleton of an
// HTML string is parsed. Private-use code points cannot occur in markup
// syntax, so the tokenizer treats them as ordinary text / name characters.
const PH_OPEN = '\uE000';
const PH_CLOSE = '\uE001';
const PH_RE = /\uE000(\d+)\uE001/g;
const PH_ANY_RE = /[\uE000\uE001]/;

function phText(i) { return PH_OPEN + i + PH_CLOSE; }
function phComment(i) { return '<!--' + PH_OPEN + i + PH_CLOSE + '-->'; }

function isWhitespaceOnly(s) {
  return /^[ \t\n\r\f]*$/.test(s);
}

// Character references the tree builder left undecoded although a browser
// would decode them.
function hasUndecodedEntity(raw) {
  const re = /&([A-Za-z][A-Za-z0-9]*)(;?)/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    if (html.decodeEntities(m[0], false) !== m[0]) continue;
    if (m[2] === ';' || LEGACY_ENTITY_RE.test(m[1])) return true;
  }
  return false;
}

// scanMarkup(src, chain) — simulate the HTML tree builder over the token
// stream for the subset of markup on which every conforming builder agrees
// (explicitly nested elements plus the classic implied end tags), and report
// the first construct outside that subset.
//
//   chain:   open elements the markup is parsed inside, outermost first:
//            [{ tag, ns }] (empty = unknown context).
//   returns: { hazard, strayEnd, open: [tags left open at EOF],
//              shape: [[depth, tag], …], endsBelow: bool }
//
// `hazard` is null when the simple-subset simulation applies; `shape` is the
// element pre-order it predicts, which callers compare against html.parse.
function scanMarkup(src, chain, opts) {
  const tokens = html.tokenize(src);
  const base = (chain || []).map(c => ({ tag: c.tag, ns: c.ns || null, base: true }));
  const stack = base.slice();
  const res = { hazard: null, strayEnd: false, open: [], shape: [], minDepth: base.length };
  const knownCtx = base.length > 0;
  const top = () => (stack.length ? stack[stack.length - 1] : null);
  const fail = (why) => { if (!res.hazard) res.hazard = why; };
  const inForeign = () => {
    const t = top();
    return !!(t && t.ns && !t.htmlInside);
  };
  const pop = () => {
    stack.pop();
    if (stack.length < res.minDepth) res.minDepth = stack.length;
  };
  let afterNewlineSensitive = false;

  for (let ti = 0; ti < tokens.length && !res.hazard; ti++) {
    const tok = tokens[ti];
    const t = top();
    if (tok.type === 'text' || tok.type === 'cdata') {
      const raw = src.slice(tok.start, tok.end);
      if (tok.type === 'cdata' && !inForeign()) fail('CDATA section outside foreign content');
      if (raw.indexOf('\u0000') >= 0) fail('NUL character');
      if (afterNewlineSensitive && !HTML_CAPS.preNewline && raw[0] === '\n') {
        fail('leading newline after <pre>/<textarea> start tag');
      }
      if (!tok.raw && hasUndecodedEntity(raw)) fail('character reference the tree builder does not know');
      if (tok.raw && t && RCDATA_TAGS.has(t.tag) && !HTML_CAPS.rcdata && raw.indexOf('&') >= 0 &&
          hasUndecodedEntity(raw)) {
        fail('character reference the tree builder does not know');
      }
      if (t && !t.ns && TABLE_CONTEXT_TAGS.has(t.tag) && !isWhitespaceOnly(tok.value) && !HTML_CAPS.table) {
        fail('text directly inside <' + t.tag + '> (foster parenting)');
      }
      afterNewlineSensitive = false;
      continue;
    }
    afterNewlineSensitive = false;
    if (tok.type === 'comment' || tok.type === 'doctype') continue;

    if (tok.type === 'end') {
      const name = tok.tagName;
      let found = -1;
      for (let k = stack.length - 1; k >= 0; k--) {
        if (stack[k].tag === name) { found = k; break; }
      }
      if (found < 0 || stack[found].base) {
        // No open element of this name inside the markup itself.
        if ((name === 'p' || name === 'br') && !HTML_CAPS.strayEnd) fail('stray </' + name + '> creates an element');
        res.strayEnd = true;
        continue;
      }
      if (found !== stack.length - 1) {
        if (FORMATTING_TAGS.has(name) && !HTML_CAPS.adoption) {
          fail('mis-nested formatting element </' + name + '> (adoption agency)');
        }
        for (let k = stack.length - 1; k > found; k--) {
          if (!OPTIONAL_END_TAGS.has(stack[k].tag)) {
            if (FORMATTING_TAGS.has(stack[k].tag) ? !HTML_CAPS.adoption : !HTML_CAPS.blockEnd) {
              fail('</' + name + '> closes <' + stack[k].tag + '> implicitly');
            }
          }
        }
      }
      while (stack.length > found) pop();
      continue;
    }

    // Start / self-closing tag.
    const name = tok.tagName;
    const foreign = inForeign();
    if (PH_ANY_RE.test(name)) { fail('dynamic tag name'); break; }
    if (hasUndecodedEntity(src.slice(tok.start, tok.end))) fail('character reference the tree builder does not know');
    if (foreign) {
      if (FOREIGN_BREAKOUT_TAGS.has(name) && !HTML_CAPS.foreignBreakout) {
        if (name !== 'font' || tok.attrs.some(a => a.name === 'color' || a.name === 'face' || a.name === 'size')) {
          fail('<' + name + '> breaks out of foreign content');
        }
      }
      res.shape.push([stack.length, name]);
      if (tok.type === 'self') continue;
      const el = { tag: name, ns: t.ns };
      if (t.ns === SVG_NS && SVG_HTML_INTEGRATION.has(name)) el.htmlInside = true;
      if (t.ns === MATHML_NS && MATHML_TEXT_INTEGRATION.has(name)) {
        el.htmlInside = true;
        el.mathText = true;
      }
      stack.push(el);
      continue;
    }
    if (t && t.mathText) fail('element inside a MathML text integration point');
    if (STRUCTURAL_TAGS.has(name) && !HTML_CAPS.structural) fail('<' + name + '> inside a fragment');
    if (UNSUPPORTED_TAGS.has(name)) fail('<' + name + '> needs a full HTML tree builder');
    if (tok.type === 'self' && !VOID_TAGS.has(name) && name !== 'svg' && name !== 'math' &&
        !HTML_CAPS.selfClosing) {
      // `<div/>` is a plain start tag in HTML; the element stays open.
      let rest = false;
      for (let k = ti + 1; k < tokens.length; k++) {
        if (tokens[k].type !== 'text' || tokens[k].value !== '') { rest = true; break; }
      }
      if (rest) fail('self-closing syntax on non-void <' + name + '>');
    }

    // Implied end tags for the current node.
    for (;;) {
      const cur = top();
      if (!cur || cur.ns) break;
      const c = cur.tag;
      const closes =
        (c === 'p' && P_CLOSING_TAGS.has(name)) ||
        (c === 'li' && name === 'li') ||
        ((c === 'dt' || c === 'dd') && (name === 'dt' || name === 'dd')) ||
        (c === 'tr' && (name === 'tr' || name === 'tbody' || name === 'thead' || name === 'tfoot')) ||
        ((c === 'td' || c === 'th') && (name === 'td' || name === 'th' || name === 'tr' ||
          name === 'tbody' || name === 'thead' || name === 'tfoot')) ||
        (c === 'option' && (name === 'option' || name === 'optgroup')) ||
        (c === 'optgroup' && name === 'optgroup') ||
        ((c === 'thead' || c === 'tbody' || c === 'tfoot') &&
          (name === 'thead' || name === 'tbody' || name === 'tfoot')) ||
        ((c === 'caption' || c === 'colgroup') && TABLE_PART_PARENTS[name] && name !== 'col');
      if (!closes) break;
      // An element of the enclosing context can never be closed by markup
      // that is built as a separate piece.
      if (cur.base) { fail('<' + name + '> implicitly closes the enclosing <' + c + '>'); break; }
      pop();
    }
    const cur = top();
    // An open <p> (or list item) further down the stack is closed too.
    if (P_CLOSING_TAGS.has(name)) {
      for (let k = stack.length - 1; k >= 0; k--) {
        const s = stack[k];
        if (s.ns || BUTTON_SCOPE_BOUNDARY.has(s.tag)) break;
        if (s.tag === 'p') {
          if (s.base || !HTML_CAPS.pscope) fail('<' + name + '> closes an open <p> through <' + top().tag + '>');
          break;
        }
      }
    }
    if (name === 'li' || name === 'dd' || name === 'dt') {
      for (let k = stack.length - 1; k >= 0; k--) {
        const s = stack[k];
        if (s.ns) break;
        const same = name === 'li' ? s.tag === 'li' : (s.tag === 'dd' || s.tag === 'dt');
        if (same) {
          if (s.base || !HTML_CAPS.pscope) fail('<' + name + '> closes an open <' + s.tag + '> through <' + top().tag + '>');
          break;
        }
        if (LIST_ITEM_STOP.has(s.tag)) break;
      }
    }
    if (HEADING_TAGS.has(name) && cur && !cur.ns && HEADING_TAGS.has(cur.tag) &&
        (cur.base || !HTML_CAPS.heading)) {
      fail('<' + name + '> inside an open heading');
    }
    if (name === 'a' || name === 'button' || name === 'form' || name === 'nobr' || name === 'select') {
      for (let k = stack.length - 1; k >= 0; k--) {
        if (stack[k].ns) break;
        if (stack[k].tag === name) {
          if (stack[k].base || !HTML_CAPS.nested) fail('nested <' + name + '>');
          break;
        }
        if (name === 'button' && BUTTON_SCOPE_BOUNDARY.has(stack[k].tag)) break;
      }
    }
    // Table structure.
    if (TABLE_PART_PARENTS[name]) {
      if (!cur) {
        // A helper's markup is validated again inside each caller's context.
        if (!(opts && opts.anyContext)) {
          res.needsContext = name;
          fail('<' + name + '> at the top level needs the receiver element as parsing context');
        }
      } else if (cur.tag === 'template') {
        // any table part is allowed directly inside a template
      } else if (TABLE_PART_PARENTS[name].indexOf(cur.tag) < 0 || cur.ns) {
        if (cur.base && !cur.ns && cur.tag === 'table' && name === 'tr' && stack.length === base.length) {
          res.impliedTbody = true;
        }
        if (!(HTML_CAPS.table && (cur.base ? HTML_CAPS.context : true))) {
          fail('<' + name + '> inside <' + cur.tag + '> (implied table structure)');
        }
      }
    } else if (cur && !cur.ns && TABLE_CONTEXT_TAGS.has(cur.tag) && !TABLE_PASSTHROUGH_TAGS.has(name)) {
      if (!(name === 'input' && tok.attrs.some(a => a.name === 'type' && a.value.toLowerCase() === 'hidden')) &&
          !HTML_CAPS.table) {
        fail('<' + name + '> directly inside <' + cur.tag + '> (foster parenting)');
      }
    }
    if (cur && !cur.ns && cur.tag === 'select' && !HTML_CAPS.select &&
        name !== 'option' && name !== 'optgroup' && name !== 'hr' && !TABLE_PASSTHROUGH_TAGS.has(name)) {
      fail('<' + name + '> inside <select>');
    }
    if (cur && !cur.ns && (cur.tag === 'option' || cur.tag === 'optgroup') && !HTML_CAPS.select) {
      for (let k = stack.length - 1; k >= 0; k--) {
        if (stack[k].tag === 'select') { fail('<' + name + '> inside <select>'); break; }
      }
    }

    res.shape.push([stack.length, name]);
    if (name === 'svg' || name === 'math') {
      if (tok.type !== 'self') stack.push({ tag: name, ns: name === 'svg' ? SVG_NS : MATHML_NS });
      continue;
    }
    if (VOID_TAGS.has(name)) continue;
    if (RAW_TEXT_TAGS.has(name)) {
      // The tokenizer delivers the raw content as one text token followed by
      // the end tag; keep the element open so the end tag matches it.
      stack.push({ tag: name, ns: null });
      afterNewlineSensitive = name === 'textarea';
      continue;
    }
    stack.push({ tag: name, ns: null });
    afterNewlineSensitive = name === 'pre';
  }

  for (let k = base.length; k < stack.length; k++) res.open.push(stack[k].tag);
  res.endsBelow = res.minDepth < base.length;
  if (!knownCtx && !res.hazard) {
    // Unknown receiver: nothing more to check; table parts at the top level
    // were rejected above because their fate depends on the context element.
  }
  return res;
}

function treeShape(root, depth0) {
  const out = [];
  const stack = [];
  const kids = root.children || [];
  for (let i = kids.length - 1; i >= 0; i--) stack.push({ node: kids[i], depth: depth0 });
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (!node || node.type !== 'element') continue;
    out.push([depth, node.tag]);
    const ch = node.children || [];
    for (let i = ch.length - 1; i >= 0; i--) stack.push({ node: ch[i], depth: depth + 1 });
  }
  return out;
}

function sameShape(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i][0] !== b[i][0] || a[i][1] !== b[i][1]) return false;
  }
  return true;
}

// The children of the innermost chain element after parsing `src` inside
// `chain`.
function parseInChain(src, chain) {
  const last = chain && chain.length ? chain[chain.length - 1] : null;
  if (!last) return html.parse(src);
  if (HTML_CAPS.context) return htmlParseWithContext(src, last.tag);
  if (last.ns) {
    // Foreign content is tokenized differently (self-closing tags, raw
    // text, namespaces): parse inside a foreign root and unwrap it.
    const rootTag = last.ns === SVG_NS ? 'svg' : 'math';
    const root = html.parse('<' + rootTag + '>' + src + '</' + rootTag + '>');
    const wrap = root.children && root.children.length === 1 ? root.children[0] : null;
    if (!wrap || wrap.type !== 'element' || wrap.tag !== rootTag) throw new Error('foreign content escapes its root');
    return { type: 'fragment', children: wrap.children || [] };
  }
  // Without fragment-context support the simple builder is context free for
  // the inputs scanMarkup accepts, so parse the markup on its own.
  return html.parse(src);
}

// checkedParse(src, chain) → { root } | { hazard }
// Parse markup only when the tree builder is known to produce the browser's
// tree for it.
function checkedParse(src, chain, opts) {
  const scan = scanMarkup(src, chain, opts);
  if (scan.hazard) return { hazard: scan.hazard, scan };
  let root;
  try {
    root = parseInChain(src, chain);
  } catch (e) {
    return { hazard: 'HTML parser failed: ' + (e && e.message), scan };
  }
  if (!sameShape(scan.shape, treeShape(root, (chain || []).length))) {
    return { hazard: 'markup needs HTML tree-construction rules the static parser does not implement', scan };
  }
  return { root, scan };
}

// canonTree(root) — canonical string of a parsed tree. Adjacent text is
// concatenated, so trees that differ only in how text is split compare equal.
function canonTree(root) {
  const parts = [];
  const stack = [{ node: root, close: null }];
  while (stack.length > 0) {
    const fr = stack.pop();
    if (fr.close !== null) { parts.push(fr.close); continue; }
    const node = fr.node;
    if (!node) continue;
    if (node.type === 'text') {
      parts.push(node.value.replace(/[\u0001\u0002]/g, ''));
      continue;
    }
    if (node.type === 'comment') { parts.push('\u0001!' + node.value + '\u0002'); continue; }
    if (node.type === 'doctype') continue;
    if (node.type === 'element') {
      let open = '\u0001<' + node.tag + (node.namespace ? '@' + node.namespace : '');
      const seen = new Set();
      for (const a of node.attrList || []) {
        if (seen.has(a.name)) continue;
        seen.add(a.name);
        open += ' ' + a.name + '=' + JSON.stringify(a.value);
      }
      parts.push(open + '\u0002');
      stack.push({ node: null, close: '\u0001/' + node.tag + '\u0002' });
    }
    const ch = node.children || [];
    for (let i = ch.length - 1; i >= 0; i--) stack.push({ node: ch[i], close: null });
  }
  return parts.join('');
}

// --- Per-file conversion context -------------------------------------------

class ConversionRetry extends Error {}

function lineStartsOf(source) {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function createFileContext(jsSource, filename, trace, options, carry) {
  const fileTag = filename || '<input>.js';
  const astCache = Object.create(null);
  let ast = null;
  let scopes = null;
  try {
    ast = HtmlTemplates.parseAst(jsSource, fileTag, astCache);
    scopes = HtmlTemplates.analyzeScopes(ast);
  } catch (_) {
    ast = null;
    scopes = null;
  }
  const reserved = new Set(options.reservedNames || []);
  if (scopes) for (const n of scopes.allNames) reserved.add(n);
  // Names that only occur inside strings or comments are reserved too: a
  // helper named like text in the file would be confusing even when legal.
  const idRe = /[A-Za-z_$][A-Za-z0-9_$]*/g;
  let m;
  while ((m = idRe.exec(jsSource)) !== null) {
    if (m[0].charCodeAt(0) === 95 /* _ */) reserved.add(m[0]);
  }
  const identifiers = scopes ? scopes.allNames : reserved;
  const fixedNames = Object.create(null);
  const helpers = Object.create(null);
  const present = Object.create(null);
  let lineStarts = null;

  const fc = {
    src: jsSource,
    file: fileTag,
    filename,
    astCache,
    ast,
    scopes,
    trace,
    options,
    diagnostics: [],
    twins: new Map(),
    twinInserts: [],
    deferredChecks: [],
    blacklist: carry.blacklist,
    staticEnv: scopes ? { scopes, mayBe: (trace && trace.mayBe) || null, budget: 20000 } : null,
    // Conversions of sinks that lie inside code another conversion copies
    // (a callback, a loop body, an interpolated expression): copied source
    // text always carries them.
    innerReps: [],
    text(node) { return fc.slice(node.start, node.end); },
    slice(start, end) {
      return fc.innerReps.length ? applyReplacements(jsSource, start, end, fc.innerReps) : jsSource.slice(start, end);
    },
    // A name that is free everywhere in this file (and in every other file
    // of the project when the caller supplied `reservedNames`).
    fixed(base) {
      if (fixedNames[base]) return fixedNames[base];
      let name = base;
      // Only identifiers that really occur in code can clash; text in
      // strings/comments does not make `base` unusable.
      for (let i = 1; identifiers.has(name) || (options.reservedNames && options.reservedNames.has &&
          options.reservedNames.has(name)) || isTakenFixed(name); i++) {
        name = base + i;
      }
      fixedNames[base] = name;
      return name;
    },
    isFree(name) { return !reserved.has(name) && !isTakenFixed(name); },
    helper(kind) {
      if (!helpers[kind]) {
        // A previous conversion of this file may already have added the
        // helper: reuse it only when it is, structurally, the same function.
        const base = RUNTIME_HELPERS[kind].base;
        const b = scopes ? scopes.rootScope.vars.get(base) : null;
        if (b && b.kind === 'function' && b.declCount === 1 && b.fnNode &&
            jsSource.slice(b.fnNode.start, b.fnNode.end) === helperSource(kind, base, options)) {
          helpers[kind] = base;
          present[kind] = true;
        } else {
          helpers[kind] = fc.fixed(base);
        }
      }
      return helpers[kind];
    },
    usedHelpers() {
      const out = Object.create(null);
      for (const k in helpers) if (!present[k]) out[k] = helpers[k];
      return out;
    },
    dropHelper(kind) { delete helpers[kind]; },
    pos(offset) {
      if (!lineStarts) lineStarts = lineStartsOf(jsSource);
      let lo = 0;
      let hi = lineStarts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (lineStarts[mid] <= offset) lo = mid; else hi = mid - 1;
      }
      return { line: lo + 1, col: offset - lineStarts[lo] + 1 };
    },
    diag(kind, code, span, message, detail) {
      const start = span && span.start != null ? span.start : 0;
      const end = span && span.end != null ? span.end : start;
      const p = fc.pos(start);
      const d = { kind, code, file: fileTag, line: p.line, col: p.col, start, end, message };
      if (detail) d.detail = detail;
      fc.diagnostics.push(d);
      return d;
    },
  };
  function isTakenFixed(name) {
    for (const k in fixedNames) if (fixedNames[k] === name) return true;
    return false;
  }
  return fc;
}

// Per-site temporaries: `prefix + n`, skipping every identifier of the file.
function createTempAllocator(fc) {
  const counters = Object.create(null);
  return function temp(prefix) {
    for (;;) {
      const n = counters[prefix] || 0;
      counters[prefix] = n + 1;
      const name = prefix + n;
      if (fc.isFree(name)) return name;
    }
  };
}

// --- HTML-valued expressions → parts -----------------------------------------
//
// An expression whose value reaches an HTML sink is flattened into parts:
//
//   { k: 'lit',  value }
//   { k: 'dyn',  node, hint }            arbitrary expression
//   { k: 'cond', node, mode, test, cons: Part[], alt: Part[] }
//                                         `?:`, `||`, `&&`, `??`
//   { k: 'loop', node, array, cb | helper, thisArg }
//                                         `array.map(cb).join("")`
//   { k: 'call', node, binding }          call of a local function
//
// `hint` records how the original converts the piece to a string: 'default'
// (`+` concatenation) or 'string' (template literal substitution).

function matchMapJoin(fc, node) {
  if (!node || node.type !== 'CallExpression' || node.optional) return null;
  const jc = node.callee;
  if (!jc || jc.type !== 'MemberExpression' || jc.optional || HtmlTemplates.memberName(jc) !== 'join') return null;
  if (!Array.isArray(node.arguments) || node.arguments.length !== 1) return null;
  if (HtmlTemplates.isPureStringLiteral(node.arguments[0]) !== '') return null;
  const mapCall = jc.object;
  if (!mapCall || mapCall.type !== 'CallExpression' || mapCall.optional) return null;
  const mc = mapCall.callee;
  if (!mc || mc.type !== 'MemberExpression' || mc.optional || mc.computed ||
      HtmlTemplates.memberName(mc) !== 'map') return null;
  const args = mapCall.arguments || [];
  if (args.length < 1 || args.length > 2) return null;
  if (args.some(a => a.type === 'SpreadElement')) return null;
  const cb = args[0];
  if (HtmlTemplates.isFunctionNode(cb)) {
    if (cb.async || cb.generator) return null;
    return { k: 'loop', node, array: mc.object, cb, helper: null, thisArg: args[1] || null };
  }
  if (cb.type === 'Identifier' && args.length === 1) {
    const b = fc.scopes.resolve(cb);
    if (b && HtmlTemplates.isSingleAssignment(b) && b.fnNode && !fc.blacklist.has(b.fnNode)) {
      return { k: 'loop', node, array: mc.object, cb: null, helper: b, thisArg: null };
    }
  }
  return null;
}

// isStringExpr(fc, node) — the expression certainly evaluates to a string, so
// a `+` it takes part in is a concatenation (never an addition).
function isStringExpr(fc, node, depth) {
  depth = depth || 0;
  if (!node || depth > 4000) return false;
  const memo = fc.stringMemo || (fc.stringMemo = new Map());
  if (memo.has(node)) return memo.get(node);
  memo.set(node, false);          // cycles (recursive helpers) count as unknown
  let r = false;
  switch (node.type) {
    case 'Literal': r = typeof node.value === 'string'; break;
    case 'TemplateLiteral': r = true; break;
    case 'BinaryExpression':
      r = node.operator === '+' &&
        (isStringExpr(fc, node.right, depth + 1) || isStringExpr(fc, node.left, depth + 1));
      break;
    case 'ConditionalExpression':
      r = isStringExpr(fc, node.consequent, depth + 1) && isStringExpr(fc, node.alternate, depth + 1);
      break;
    case 'AssignmentExpression':
      r = node.operator === '=' && isStringExpr(fc, node.right, depth + 1);
      break;
    case 'Identifier': {
      const sv = HtmlTemplates.staticValue(node, fc.staticEnv);
      r = !!(sv && sv.values && sv.values.length > 0 && sv.values.every(v => typeof v === 'string'));
      break;
    }
    case 'CallExpression': {
      const c = node.callee;
      if (!c || node.optional) break;
      if (c.type === 'MemberExpression' && !c.optional) {
        const m = HtmlTemplates.memberName(c);
        // Array.prototype.join and String.prototype methods of string receivers.
        if (m === 'join' && node.arguments.length <= 1 && c.object.type === 'CallExpression') { r = true; break; }
        if ((m === 'toUpperCase' || m === 'toLowerCase' || m === 'trim' || m === 'concat' || m === 'repeat' ||
             m === 'slice' || m === 'replace') && isStringExpr(fc, c.object, depth + 1)) { r = true; break; }
        break;
      }
      if (c.type !== 'Identifier') break;
      const b = fc.scopes.resolve(c);
      if (b === null && c.name === 'String') { r = true; break; }
      if (!b || !HtmlTemplates.isSingleAssignment(b) || !b.fnNode || b.fnNode.async || b.fnNode.generator) break;
      const fn = b.fnNode;
      if (!fn.body) break;
      if (fn.body.type !== 'BlockStatement') { r = isStringExpr(fc, fn.body, depth + 1); break; }
      const rets = ownReturnStatements(fn);
      r = rets.length > 0 && alwaysReturnsValue(fn.body) &&
        rets.every(x => x.argument && isStringExpr(fc, x.argument, depth + 1));
      break;
    }
    default: r = false;
  }
  memo.set(node, r);
  return r;
}

// opt.mode says how the consumer of the whole expression converts a
// non-string value: 'value' (an `innerHTML` setter: null → ""), 'join'
// (`Array.prototype.join`: null and undefined → ""), 'concat' (the value is
// concatenated) or 'arg' (a DOMString argument: ToString).
// Pieces below the top level are always in a concatenation.
function flattenHtmlExpr(fc, root, opt) {
  const structure = !opt || opt.structure !== false;
  const mode = (opt && opt.mode) || 'value';
  const nullText = (top, v) => {
    const m = top ? mode : 'concat';
    if (v === null) return (m === 'concat' || m === 'arg') ? 'null' : '';
    return m === 'join' ? '' : 'undefined';
  };
  const out = [];
  const stack = [{ node: root, hint: mode === 'arg' ? 'tostring' : 'default', top: true }];
  const pushLit = (value) => {
    if (value === '') return;
    const last = out[out.length - 1];
    if (last && last.k === 'lit') last.value += value;
    else out.push({ k: 'lit', value });
  };
  while (stack.length > 0) {
    const item = stack.pop();
    if (item.lit !== undefined) { pushLit(item.lit); continue; }
    const { node, hint, top } = item;
    if (!node) continue;
    if (node.type === 'BinaryExpression' && node.operator === '+' && isStringExpr(fc, node)) {
      stack.push({ node: node.right, hint: 'default', top: false });
      stack.push({ node: node.left, hint: 'default', top: false });
      continue;
    }
    if (node.type === 'TemplateLiteral') {
      const quasis = node.quasis || [];
      const exprs = node.expressions || [];
      for (let i = quasis.length - 1; i >= 0; i--) {
        if (i < exprs.length) stack.push({ node: exprs[i], hint: 'string', top: false });
        const cooked = quasis[i] && quasis[i].value ? quasis[i].value.cooked : '';
        stack.push({ lit: cooked == null ? '' : cooked });
      }
      continue;
    }
    const sub = top ? (mode === 'arg' ? 'concat' : mode) : 'concat';
    if (node.type === 'Literal' && !node.regex) {
      if (typeof node.value === 'string') { pushLit(node.value); continue; }
      if (node.value === null) { pushLit(nullText(top, null)); continue; }
      if (typeof node.value === 'number' || typeof node.value === 'boolean') {
        pushLit(String(node.value));
        continue;
      }
    }
    if (structure && node.type === 'ConditionalExpression') {
      out.push({
        k: 'cond', node, mode: '?:', test: node.test, hint, coerce: sub,
        cons: flattenHtmlExpr(fc, node.consequent, { structure, mode: sub }),
        alt: flattenHtmlExpr(fc, node.alternate, { structure, mode: sub }),
      });
      continue;
    }
    if (structure && node.type === 'LogicalExpression' &&
        (node.operator === '||' || node.operator === '&&' || node.operator === '??')) {
      const self = {
        k: 'dyn', node: node.left, hint, coerce: sub, tempOf: null,
        falsy: node.operator === '&&', nullish: node.operator === '??' ? false : undefined,
      };
      const rest = flattenHtmlExpr(fc, node.right, { structure, mode: sub });
      const part = {
        k: 'cond', node, mode: node.operator, test: node.left, hint, coerce: sub,
        cons: node.operator === '&&' ? rest : [self],
        alt: node.operator === '&&' ? [self] : rest,
      };
      self.tempOf = part;
      out.push(part);
      continue;
    }
    if (structure && node.type === 'CallExpression') {
      const loop = matchMapJoin(fc, node);
      if (loop) { loop.hint = hint; loop.coerce = sub; out.push(loop); continue; }
      if (!node.optional && node.callee && node.callee.type === 'Identifier') {
        const b = fc.scopes.resolve(node.callee);
        if (b && HtmlTemplates.isSingleAssignment(b) && b.fnNode && !fc.blacklist.has(b.fnNode)) {
          out.push({ k: 'call', node, binding: b, hint, coerce: sub });
          continue;
        }
      }
    }
    // A name bound once to a constant is part of the static template.
    if (node.type === 'Identifier') {
      const sv = HtmlTemplates.staticValue(node, fc.staticEnv);
      if (sv && sv.values && sv.values.length === 1) {
        const v = sv.values[0];
        // Only when the constant carries characters that mean something to
        // the HTML tokenizer; a plain word stays an ordinary text piece.
        if (typeof v === 'string' && /[<&"'`]/.test(v)) {
          pushLit(v);
          continue;
        }
        if ((v === null || v === undefined) && top && mode !== 'concat' && mode !== 'arg') { pushLit(nullText(top, v)); continue; }
      }
    }
    out.push({ k: 'dyn', node, hint, coerce: sub });
  }
  return out;
}

function partsAreStatic(parts) {
  return parts.every(p => p.k === 'lit');
}

function partsLiteral(parts) {
  return parts.map(p => p.value).join('');
}

function normalizeNewlines(s) {
  return s.indexOf('\r') < 0 ? s : s.replace(/\r\n?/g, '\n');
}

// --- Template construction ---------------------------------------------------
//
// buildTemplate(fc, parts, K) parses the static skeleton of a part list and
// returns a build plan, or { fail, code } when the markup cannot be built
// node by node with a guarantee of producing the browser's tree.
//
// K: {
//   chain:    [{ tag, ns }]   open elements the markup is parsed inside
//   tainted:  bool            the analysis saw untrusted data reach this sink
//   sub:      bool            the markup is one piece of a larger string
//   coerce:   'concat' | 'value' | 'join'
//   scripts:  'inert' | 'live'   innerHTML-style vs document.write-style
// }
//
// Plan nodes:
//   { t: 'el', tag, ns, attrs: [{ name, parts }], kids, raw }
//   { t: 'text', parts }      parts: [{ lit } | { dyn: index }]
//   { t: 'comment', parts }
//   { t: 'slot', index }      markup-producing part (cond / loop / call / runtime)

const UNQUOTED_ATTR_SAFE_RE = /^[^\s"'=<>`]+$/;
// The parser accepts almost any attribute name; setAttribute only XML names.
const SETTABLE_ATTR_NAME_RE = /^[A-Za-z_:][A-Za-z0-9_.:\-]*$/;

function classifyDyn(fc, part, K) {
  if (part.falsy) return 'plain';
  const sv = HtmlTemplates.staticValue(part.node, fc.staticEnv);
  part.sv = sv;
  if (HtmlTemplates.isPlainStatic(sv)) return 'plain';
  if (K.tainted) return 'untrusted';
  return 'markup';
}

function staticMayBeEmpty(sv) {
  if (!sv) return true;
  if (sv.values) return sv.values.some(v => String(v) === '');
  return sv.type === 'string' || !sv.type;
}

function buildTemplate(fc, parts, K) {
  const fail = (why, code) => ({ fail: why, code: code || 'unsupported-markup' });
  const dyn = [];
  let s1 = '';
  for (const p of parts) {
    if (p.k === 'lit') { s1 += normalizeNewlines(p.value); continue; }
    s1 += phText(dyn.length);
    dyn.push(p);
  }
  if (dyn.length === 0 && s1 === '') {
    return { plan: [], parts, dyn, K, skel: '', empty: true, subs: [] };
  }

  // Phase 1: where does each piece land in the token stream?
  const where = new Array(dyn.length).fill(null);
  const note = (text, w) => {
    PH_RE.lastIndex = 0;
    let m;
    while ((m = PH_RE.exec(text)) !== null) {
      const i = +m[1];
      if (i < where.length && where[i] === null) where[i] = w;
      else if (i < where.length) where[i] = { w: 'lost' };
    }
  };
  if (dyn.length > 0) {
    let lastStart = null;
    for (const tok of html.tokenize(s1)) {
      if (tok.type === 'text' || tok.type === 'cdata') {
        note(tok.value, tok.raw ? { w: 'raw', tag: lastStart } : { w: 'data' });
      } else if (tok.type === 'comment') {
        // `</` + dynamic piece: the piece supplies an end tag's name (the
        // placeholder itself tokenizes as a bogus comment).
        note(tok.value, tok.bogus && s1.startsWith('</', tok.start) ? { w: 'tag' } : { w: 'comment' });
      } else if (tok.type === 'doctype') {
        note(tok.value, { w: 'lost' });
      } else if (tok.type === 'end') {
        note(s1.slice(tok.start, tok.end), { w: 'tag' });
      } else {
        lastStart = tok.tagName;
        note(tok.tagName, { w: 'tag' });
        const seen = new Set();
        for (const a of tok.attrs || []) {
          note(a.name, { w: 'attrname' });
          const dup = seen.has(a.name);
          seen.add(a.name);
          note(a.value, { w: dup ? 'dupattr' : 'attr', quoted: a.quoted, name: a.name, tag: tok.tagName });
        }
      }
    }
  }

  for (let i = 0; i < dyn.length; i++) dyn[i].where = where[i];

  // Phase 2: choose a stand-in per piece and parse the skeleton.
  let s2 = '';
  {
    let di = 0;
    for (const p of parts) {
      if (p.k === 'lit') { s2 += normalizeNewlines(p.value); continue; }
      const i = di++;
      const w = where[i];
      if (!w || w.w === 'lost') return fail('a dynamic piece falls in a position the HTML tokenizer discards');
      if (w.w === 'tag') return fail('dynamic tag name', 'dynamic-tag-name');
      if (w.w === 'attrname') return fail('dynamic attribute name', 'dynamic-attribute-name');
      p.where = w;
      if (w.w === 'data') {
        if (p.k === 'dyn' && p.forceSlot) {
          p.cls = 'markup';
          p.form = 'slot';
        } else if (p.k === 'dyn') {
          p.cls = classifyDyn(fc, p, K);
          p.form = p.cls === 'markup' ? 'slot' : 'text';
        } else {
          p.form = 'slot';
        }
      } else {
        // Attribute values, comments and raw text take the piece as a string.
        p.form = 'text';
        if (p.k === 'dyn') p.cls = classifyDyn(fc, p, K);
        else {
          p.sv = HtmlTemplates.staticValue(p.node, fc.staticEnv);
          p.cls = HtmlTemplates.isPlainStatic(p.sv) ? 'plain' : (K.tainted ? 'untrusted' : 'markup');
        }
        if (w.w === 'attr' && w.quoted == null) {
          const sv = p.sv;
          const ok = sv && (sv.values
            ? sv.values.every(v => UNQUOTED_ATTR_SAFE_RE.test(String(v)))
            : (sv.type === 'number' || sv.type === 'boolean' || sv.type === 'bigint'));
          if (!ok) return fail('dynamic piece in an unquoted attribute value', 'dynamic-unquoted-attribute');
        }
        if (w.w === 'comment') {
          const sv = p.sv;
          const ok = sv && (sv.values
            ? sv.values.every(v => !/[<>&]|--/.test(String(v)))
            : (sv.type === 'number' || sv.type === 'boolean' || sv.type === 'bigint'));
          if (!ok) return fail('dynamic piece inside an HTML comment');
        }
        if (w.w === 'raw' && w.tag !== 'script' && w.tag !== 'style' && p.cls === 'markup') {
          return fail('dynamic piece inside <' + w.tag + '> raw text');
        }
      }
      s2 += p.form === 'slot' ? phComment(i) : phText(i);
    }
  }

  const parsed = checkedParse(s2, K.chain, K);
  if (parsed.hazard) {
    const sc = parsed.scan || {};
    const f = fail(parsed.hazard, sc.needsContext ? 'needs-context' : (sc.impliedTbody ? 'needs-tbody' : 'tree-construction'));
    if (sc.needsContext) f.needs = sc.needsContext;
    return f;
  }
  const scan = parsed.scan;
  if (K.sub && scan.strayEnd) return fail('a piece of markup closes an element it did not open', 'unbalanced-piece');
  const hasRuntimeSlot = dyn.some(p => p.k === 'dyn' && p.form === 'slot');
  if (hasRuntimeSlot && (scan.strayEnd || scan.open.some(t => !OPTIONAL_END_TAGS.has(t)))) {
    // `open + text + "</div>"`: the dynamic pieces evidently carry tags that
    // pair with the static ones, so they cannot be parsed on their own.
    return fail('the static markup around a dynamic markup piece is not balanced', 'unbalanced-dynamic-markup');
  }

  // Tree → plan.
  const placed = new Array(dyn.length).fill(0);
  const order = [];
  const splitParts = (value, decode) => {
    const out = [];
    let last = 0;
    PH_RE.lastIndex = 0;
    let m;
    const lit = (s) => { if (s !== '') out.push({ lit: decode ? html.decodeEntities(s, false) : s }); };
    while ((m = PH_RE.exec(value)) !== null) {
      lit(value.slice(last, m.index));
      const i = +m[1];
      placed[i]++;
      order.push(i);
      out.push({ dyn: i });
      last = m.index + m[0].length;
    }
    lit(value.slice(last));
    return out;
  };
  const rootNs = K.chain && K.chain.length ? (K.chain[K.chain.length - 1].ns || null) : null;
  const plan = [];
  let bad = null;
  const work = [{ kids: parsed.root.children || [], out: plan, ns: rootNs, raw: null }];
  while (work.length > 0 && !bad) {
    const fr = work.pop();
    for (const child of fr.kids) {
      if (!child) continue;
      if (child.type === 'text') {
        if (child.value === '') continue;
        const decode = fr.raw && RCDATA_TAGS.has(fr.raw) && !HTML_CAPS.rcdata;
        const tp = splitParts(child.value, decode);
        const prev = fr.out[fr.out.length - 1];
        if (prev && prev.t === 'text') prev.parts = prev.parts.concat(tp);
        else if (tp.length) fr.out.push({ t: 'text', parts: tp });
        continue;
      }
      if (child.type === 'comment') {
        PH_RE.lastIndex = 0;
        const whole = PH_RE.exec(child.value);
        if (whole && whole[0].length === child.value.length && dyn[+whole[1]] && dyn[+whole[1]].form === 'slot') {
          placed[+whole[1]]++;
          order.push(+whole[1]);
          fr.out.push({ t: 'slot', index: +whole[1] });
        } else {
          fr.out.push({ t: 'comment', parts: splitParts(child.value, false) });
        }
        continue;
      }
      if (child.type !== 'element') continue;
      if (PH_ANY_RE.test(child.tag)) { bad = fail('dynamic tag name', 'dynamic-tag-name'); break; }
      if (child.tag === 'script' && K.scripts === 'live') {
        bad = fail('the markup contains a <script> element that the original call would execute', 'live-script');
        break;
      }
      const ns = elementNsFor(child.tag, fr.ns);
      const el = { t: 'el', tag: child.tag, ns, attrs: [], kids: [], raw: null };
      const seen = new Set();
      for (const a of child.attrList || []) {
        if (PH_ANY_RE.test(a.name)) { bad = fail('dynamic attribute name', 'dynamic-attribute-name'); break; }
        if (!SETTABLE_ATTR_NAME_RE.test(a.name)) {
          bad = fail('attribute name ' + JSON.stringify(a.name) + ' cannot be set through setAttribute');
          break;
        }
        if (seen.has(a.name)) {
          // Duplicate attribute: the parser drops it, but its pieces are
          // still evaluated by the original expression.
          PH_RE.lastIndex = 0;
          let m;
          while ((m = PH_RE.exec(a.value)) !== null) {
            placed[+m[1]]++;
            order.push(+m[1]);
            el.attrs.push({ name: null, dropped: true, parts: [{ dyn: +m[1] }] });
          }
          continue;
        }
        seen.add(a.name);
        el.attrs.push({ name: a.name, quoted: a.quoted, parts: splitParts(a.value, false) });
      }
      if (bad) break;
      fr.out.push(el);
      if (!ns && RAW_TEXT_TAGS.has(child.tag)) el.raw = child.tag;
      else if (ns && (child.tag === 'script' || child.tag === 'style')) el.raw = child.tag;
      // Depth-first, document order: finish this element before its siblings.
      const restIdx = fr.kids.indexOf(child) + 1;
      work.push({ kids: fr.kids.slice(restIdx), out: fr.out, ns: fr.ns, raw: fr.raw });
      work.push({ kids: child.children || [], out: el.kids, ns: childNsFor(child.tag, ns), raw: el.raw });
      break;
    }
  }
  if (bad) return bad;
  for (let i = 0; i < dyn.length; i++) {
    if (placed[i] !== 1) return fail('a dynamic piece does not survive HTML tokenization unchanged');
  }
  for (let i = 1; i < order.length; i++) {
    if (order[i] < order[i - 1]) {
      return fail('tree construction reorders dynamic pieces', 'tree-construction');
    }
  }

  const tpl = { plan, parts, dyn, K, skel: s2, scan, subs: new Array(dyn.length).fill(null) };

  // Structural pieces: build their own templates and prove that building
  // them separately gives the tree the parser builds for the whole string.
  const slotChains = new Array(dyn.length).fill(null);
  {
    const walk = [{ nodes: plan, chain: K.chain || [] }];
    while (walk.length > 0) {
      const fr = walk.pop();
      for (const n of fr.nodes) {
        if (n.t === 'slot') slotChains[n.index] = fr.chain;
        else if (n.t === 'el') walk.push({ nodes: n.kids, chain: fr.chain.concat([{ tag: n.tag, ns: childNsFor(n.tag, n.ns) }]) });
      }
    }
  }
  for (let i = 0; i < dyn.length; i++) {
    const p = dyn[i];
    if (p.form !== 'slot') continue;
    const chain = slotChains[i];
    if (!chain) return fail('internal: slot without a position');
    const subK = { chain, tainted: K.tainted, sub: true, coerce: 'concat', scripts: K.scripts,
      anyContext: K.anyContext && chain.length === 0 };
    if (p.k === 'dyn') {
      // Runtime-parsed piece. A table/select/foreign parent parses its
      // content differently, which the helper handles through its context
      // element; nothing to prove statically.
      continue;
    }
    if (p.k === 'cond') {
      const cons = buildTemplate(fc, p.cons, subK);
      if (cons.fail) return cons;
      const alt = buildTemplate(fc, p.alt, subK);
      if (alt.fail) return alt;
      const exC = expandSkeletons(cons);
      const exA = expandSkeletons(alt);
      if (!exC || !exA) return fail('too many markup variants in a conditional', 'tree-construction');
      const bad2 = composeCheck(K, s2, i, exC.concat(exA), chain);
      if (bad2) return fail(bad2, 'tree-construction');
      tpl.subs[i] = { cons, alt };
      continue;
    }
    if (p.k === 'loop') {
      const body = p.helper ? twinFor(fc, p.helper, K.tainted, 'join') : inlineCallbackTemplates(fc, p.cb, subK);
      if (!body || body.fail) {
        const f = fail((body && body.fail) || 'map callback does not return an HTML template',
          (body && body.code) || 'unsupported-callback');
        if (body && body.needs) f.needs = body.needs;
        return f;
      }
      const skels = body.skels;
      const combos = [];
      for (const a of skels) {
        combos.push(a + a);
        combos.push(a + a + a);
        for (const b of skels) if (a !== b) combos.push(a + b);
      }
      if (body.pending) {
        fc.deferredChecks.push({ twin: body, K, skel: s2, index: i, chain, loop: true });
      } else {
        const bad2 = composeCheck(K, s2, i, skels.concat(combos), chain);
        if (bad2) return fail(bad2, 'tree-construction');
      }
      if (body.rootRuntime && chainNeedsContext(chain)) {
        return fail('helper output is parsed at run time and needs its parent as context', 'tree-construction');
      }
      tpl.subs[i] = { body };
      continue;
    }
    if (p.k === 'call') {
      const twin = twinFor(fc, p.binding, K.tainted, 'concat');
      if (!twin || twin.fail) {
        // Not an HTML helper: its result is an ordinary dynamic string.
        const idx = parts.indexOf(p);
        const demoted = parts.slice();
        demoted[idx] = { k: 'dyn', node: p.node, hint: p.hint, coerce: p.coerce };
        return buildTemplate(fc, demoted, K);
      }
      if (twin.pending) {
        fc.deferredChecks.push({ twin, K, skel: s2, index: i, chain, loop: false });
      } else {
        const bad2 = composeCheck(K, s2, i, twin.skels, chain);
        if (bad2) return fail(bad2, 'tree-construction');
      }
      if (twin.rootRuntime && chainNeedsContext(chain)) {
        return fail('helper output is parsed at run time and needs its parent as context', 'tree-construction');
      }
      tpl.subs[i] = { twin };
      continue;
    }
  }
  return tpl;
}

// The element a table part must be a child of.
const TABLE_PART_HOME = {
  tr: 'tbody', td: 'tr', th: 'tr', tbody: 'table', thead: 'table', tfoot: 'table',
  caption: 'table', colgroup: 'table', col: 'colgroup',
};

// buildTemplate, and when the receiver's element type is unknown and the
// markup starts with a table part, a second attempt that assumes the
// receiver is the element such markup is written into (`<tr>` → a table
// section). The assumption is recorded on the result as `assumed`.
function buildTemplateAssuming(fc, parts, K, allowAssume) {
  const tpl = buildTemplate(fc, parts, K);
  if (tpl.fail && tpl.code === 'needs-tbody' && K.chain && K.chain.length === 1) {
    // Rows written into a known <table>: the parser wraps them in one
    // implied <tbody>; build them for that tbody and add it at commit.
    const t2 = buildTemplate(fc, parts, Object.assign({}, K, { chain: K.chain.concat([{ tag: 'tbody', ns: null }]) }));
    if (t2.fail) return tpl;
    t2.wrapTbody = true;
    return t2;
  }
  if (!tpl.fail || !allowAssume || tpl.code !== 'needs-context' || (K.chain && K.chain.length) ||
      !TABLE_PART_HOME[tpl.needs]) return tpl;
  const home = TABLE_PART_HOME[tpl.needs];
  const t2 = buildTemplate(fc, parts, Object.assign({}, K, { chain: [{ tag: home, ns: null }] }));
  if (t2.fail) return tpl;
  t2.assumed = home;
  return t2;
}

function chainNeedsContext(chain) {
  const last = chain && chain.length ? chain[chain.length - 1] : null;
  if (!last) return false;
  return !!last.ns || TABLE_CONTEXT_TAGS.has(last.tag) || last.tag === 'select' ||
    RAW_TEXT_TAGS.has(last.tag);
}

// composeCheck — `skel` contains the comment stand-in for piece `index`.
// For every alternative markup string the piece can produce, the tree of the
// whole string must equal the tree of the skeleton with the alternative's own
// tree spliced in at the stand-in. Returns a reason string on mismatch.
function composeCheck(K, skel, index, alternatives, innerChain) {
  const marker = phComment(index);
  const base = checkedParse(skel, K.chain, K);
  if (base.hazard) return base.hazard;
  const baseCanon = canonTree(base.root);
  const markerCanon = '\u0001!' + phText(index) + '\u0002';
  const at = baseCanon.indexOf(markerCanon);
  if (at < 0) return 'internal: stand-in not found';
  const seen = new Set();
  for (const alt of alternatives) {
    if (seen.has(alt)) continue;
    seen.add(alt);
    // Stand-ins inside the alternative use their own numbering; shift them
    // out of the way so they stay opaque markers on both sides.
    const shifted = alt.replace(PH_RE, (m0, d) => PH_OPEN + (100000 + (+d)) + PH_CLOSE);
    const whole = checkedParse(skel.replace(marker, () => shifted), K.chain, K);
    if (whole.hazard) return whole.hazard;
    const piece = checkedParse(shifted, innerChain, innerChain.length === 0 ? K : null);
    if (piece.hazard) return piece.hazard;
    if (piece.scan.strayEnd) return 'a piece of markup closes an element it did not open';
    const expect = baseCanon.slice(0, at) + canonTree(piece.root) + baseCanon.slice(at + markerCanon.length);
    if (canonTree(whole.root) !== expect) {
      return 'a markup piece changes how the surrounding markup is parsed';
    }
  }
  return null;
}

// Every concrete markup string a built template can stand for, with the
// stand-ins of structural pieces expanded (dynamic text / run-time pieces
// stay as opaque markers). Used to prove composition at the use site.
const MAX_SKELETON_VARIANTS = 16;

function expandSkeletons(tpl, guard) {
  guard = guard || new Set();
  let variants = [tpl.skel];
  for (let i = 0; i < tpl.dyn.length; i++) {
    const p = tpl.dyn[i];
    if (p.form !== 'slot' || p.k === 'dyn') continue;
    const sub = tpl.subs[i];
    let alts = [];
    if (p.k === 'cond') {
      alts = expandSkeletons(sub.cons, guard).concat(expandSkeletons(sub.alt, guard));
    } else {
      const body = p.k === 'loop' ? sub.body : sub.twin;
      if (guard.has(body)) {
        alts = [''];
      } else {
        guard.add(body);
        for (const t of body.templates || []) alts = alts.concat(expandSkeletons(t, guard));
        guard.delete(body);
        if (p.k === 'loop') alts = [''].concat(alts, alts.map(a => a + a));
      }
    }
    alts = Array.from(new Set(alts)).map(a =>
      a.replace(PH_RE, (m0, d) => PH_OPEN + ((i + 1) * 1000 + (+d % 1000)) + PH_CLOSE));
    const marker = phComment(i);
    const next = [];
    for (const v of variants) {
      for (const a of alts) {
        next.push(v.replace(marker, () => a));
        if (next.length > MAX_SKELETON_VARIANTS) return null;
      }
    }
    variants = next;
  }
  return variants;
}

// --- Helper functions that return HTML ---------------------------------------
//
// `function row(x) { return "<li>" + x + "</li>"; }` used inside an HTML
// string cannot stay a string producer: its result would have to be parsed
// again. For each such helper a twin is emitted next to it that runs the same
// statements but returns a DocumentFragment built from the returned
// template; converted sinks call the twin instead of the original.

function ownReturnStatements(fn) {
  const out = [];
  HtmlTemplates.traverse(fn.body, (node) => {
    if (node !== fn.body && (HtmlTemplates.isFunctionNode(node) || node.type === 'ClassExpression' ||
        node.type === 'ClassDeclaration')) return false;
    if (node.type === 'ReturnStatement') out.push(node);
  });
  return out;
}

function alwaysReturnsValue(stmt) {
  if (!stmt) return false;
  if (stmt.type === 'ReturnStatement') return !!stmt.argument;
  if (stmt.type === 'ThrowStatement') return true;
  if (stmt.type === 'BlockStatement') {
    const b = stmt.body || [];
    return b.length > 0 && alwaysReturnsValue(b[b.length - 1]);
  }
  if (stmt.type === 'IfStatement') {
    return !!stmt.alternate && alwaysReturnsValue(stmt.consequent) && alwaysReturnsValue(stmt.alternate);
  }
  return false;
}

function templatesOfFunction(fc, fn, K, mode) {
  const res = { templates: [], returns: [], exprTpl: null, nullSensitive: false, rootRuntime: false };
  const add = (expr) => {
    const parts = flattenHtmlExpr(fc, expr, { mode });
    const tpl = buildTemplate(fc, parts, K);
    if (tpl.fail) return tpl;
    if (parts.length === 1 && parts[0].k === 'dyn') res.nullSensitive = true;
    if (tpl.plan.some(n => n.t === 'slot' && tpl.dyn[n.index].k === 'dyn')) res.rootRuntime = true;
    for (let i = 0; i < tpl.dyn.length; i++) {
      const sub = tpl.subs[i];
      const inner = sub && (sub.twin || sub.body);
      if (inner && inner.rootRuntime && tpl.plan.some(n => n.t === 'slot' && n.index === i)) res.rootRuntime = true;
    }
    res.templates.push(tpl);
    return tpl;
  };
  if (!fn.body) return { fail: 'function has no body' };
  if (fn.body.type !== 'BlockStatement') {
    const tpl = add(fn.body);
    if (tpl.fail) return tpl;
    res.exprTpl = tpl;
    return res;
  }
  for (const ret of ownReturnStatements(fn)) {
    if (!ret.argument) { res.bareReturn = true; continue; }
    const tpl = add(ret.argument);
    if (tpl.fail) return tpl;
    res.returns.push({ node: ret, tpl });
  }
  res.fallsThrough = !alwaysReturnsValue(fn.body);
  return res;
}

function inlineCallbackTemplates(fc, cb, K) {
  const res = templatesOfFunction(fc, cb, K, 'join');
  if (res.fail) return res;
  res.fn = cb;
  res.skels = [];
  for (const t of res.templates) {
    const ex = expandSkeletons(t);
    if (!ex) return { fail: 'too many markup variants in a map callback' };
    res.skels = res.skels.concat(ex);
  }
  // A callback inside the converted statement can use its parent as context.
  res.rootRuntime = false;
  return res;
}

function twinFor(fc, binding, tainted, mode) {
  const fn = binding.fnNode;
  if (!fn || fn.async || fn.generator || !fn.body) return null;
  if (fc.blacklist.has(fn)) return null;
  const key = tainted ? 'tainted' : 'clean';
  let perFn = fc.twins.get(fn);
  if (!perFn) { perFn = {}; fc.twins.set(fn, perFn); }
  let twin = perFn[key];
  if (!twin) {
    twin = perFn[key] = {
      fn, binding, tainted, state: 'building', pending: true, fail: null,
      name: null, templates: [], returns: [], exprTpl: null, skels: [],
    };
    // Where can the twin be declared? Right after the statement that
    // declares the helper, in the same statement list.
    let stmt = fn;
    for (;;) {
      const l = fc.scopes.link(stmt);
      const p = l && l.parent;
      if (!p) { stmt = null; break; }
      if (p.type === 'Program' || p.type === 'BlockStatement' || p.type === 'StaticBlock' ||
          p.type === 'SwitchCase') break;
      if (p.type === 'VariableDeclarator' || p.type === 'VariableDeclaration' ||
          p.type === 'ExportNamedDeclaration') { stmt = p; continue; }
      stmt = null;
      break;
    }
    const isDecl = fn.type === 'FunctionDeclaration';
    const declStmt = stmt && !isDecl
      ? (stmt.type === 'ExportNamedDeclaration' ? stmt.declaration : stmt) : null;
    if (!stmt || (!isDecl && (!declStmt || declStmt.type !== 'VariableDeclaration'))) {
      twin.state = 'failed';
      twin.fail = 'helper is not declared in a statement list';
    } else {
      twin.stmt = stmt;
      twin.kind = isDecl ? 'function' : declStmt.kind;
      twin.name = fc.fixed('__frag_' + binding.name + (tainted ? '_text' : ''));
      // The twin's markup is checked against each caller's context, so table
      // parts at its top level are acceptable here.
      const K = { chain: [], anyContext: true, tainted, sub: true, coerce: 'concat', scripts: 'inert' };
      const res = templatesOfFunction(fc, fn, K, 'concat');
      if (res.fail) {
        twin.state = 'failed';
        twin.fail = res.fail;
      } else if (res.bareReturn || res.fallsThrough) {
        twin.state = 'failed';
        twin.fail = 'helper does not return a value on every path';
      } else if (!res.templates.some(t => t.dyn.some(p => p.k !== 'dyn') ||
          t.parts.some(p => p.k === 'lit' && /[<&]/.test(p.value)))) {
        // `function label() { return cfg.label; }` is an ordinary value: it is
        // parsed where it is used, with its parent as context.
        twin.state = 'failed';
        twin.fail = 'helper does not return markup';
      } else {
        Object.assign(twin, res);
        twin.state = 'done';
      }
    }
    twin.pending = false;
    if (twin.state === 'failed') {
      if (twin.usedWhilePending) {
        // Another template already relies on this twin: start over without it.
        fc.blacklist.add(fn);
        throw new ConversionRetry('helper twin failed after use');
      }
    } else {
      for (const t of twin.templates) {
        const ex = expandSkeletons(t);
        if (!ex) {
          twin.state = 'failed';
          twin.fail = 'too many markup variants';
          if (twin.usedWhilePending) {
            fc.blacklist.add(fn);
            throw new ConversionRetry('helper twin failed after use');
          }
          break;
        }
        twin.skels = twin.skels.concat(ex);
      }
    }
  }
  if (twin.state === 'failed') return { fail: twin.fail };
  if (twin.state === 'building') {
    twin.usedWhilePending = true;
    twin.used = true;
    return twin;
  }
  if (mode === 'join' && twin.nullSensitive) {
    return { fail: 'helper may return null/undefined, which join("") and string concatenation render differently' };
  }
  twin.used = true;
  return twin;
}

// --- Plan emission --------------------------------------------------------------

function exprNeedsParens(node) {
  if (!node) return true;
  switch (node.type) {
    case 'Identifier': case 'Literal': case 'ThisExpression': case 'TemplateLiteral':
    case 'MemberExpression': case 'CallExpression': case 'ArrayExpression':
      return false;
    default:
      return true;
  }
}

function createEmitter(fc, opts) {
  return {
    fc,
    lines: [],
    depth: 0,
    temp: opts.temp || createTempAllocator(fc),
    rootCtx: opts.rootCtx || null,
    siteNode: opts.siteNode || null,
    fallbackReason: opts.fallbackReason || null,
    needNormalize: false,
    sinkName: opts.sinkName || 'innerHTML',
    push(line) { this.lines.push('  '.repeat(this.depth) + line); },
  };
}

function partSource(E, part) {
  if (part.pre) return part.pre;
  if (part.tempOf) return part.tempOf.tempName;
  return E.fc.text(part.node);
}

// JS expression for a string made of literal and dynamic pieces.
function mixedValueExpr(E, tpl, parts, wrap) {
  const fc = E.fc;
  const bits = parts.map((p) => {
    if (p.lit !== undefined) return { lit: true, text: JSON.stringify(p.lit) };
    const part = tpl.dyn[p.dyn];
    let src = partSource(E, part);
    if (wrap) src = wrap(part, src);
    else if (part.hint === 'tostring' && parts.length > 1 && !part.pre) src = 'String(' + src + ')';
    else if (part.hint === 'string' && parts.length > 1) src = '`${' + src + '}`';
    else if (!part.tempOf && exprNeedsParens(part.node)) src = '(' + src + ')';
    return { lit: false, text: src, part };
  });
  if (bits.length === 1) {
    if (!bits[0].lit && !wrap && !bits[0].part.tempOf && bits[0].text[0] === '(') {
      return fc.text(bits[0].part.node);
    }
    return bits[0].text;
  }
  const lead = (!bits[0].lit && !bits[1].lit) ? '"" + ' : '';
  return lead + bits.map(b => b.text).join(' + ');
}

function reportCoerced(E, tpl, parts, where) {
  for (const p of parts) {
    if (p.dyn === undefined) continue;
    const part = tpl.dyn[p.dyn];
    if (part.cls !== 'untrusted' || part.reported) continue;
    part.reported = true;
    E.fc.diag('text-coerced', where === 'attr' ? 'untrusted-attribute-value' : 'untrusted-text', part.node,
      where === 'attr'
        ? 'untrusted value is written with setAttribute (character references in it are not decoded)'
        : 'untrusted value is inserted as a text node instead of being parsed as markup',
      { sink: E.sinkName, expression: E.fc.text(part.node).slice(0, 120) });
  }
}

function evalForEffect(E, tpl, parts) {
  for (const p of parts) {
    if (p.dyn === undefined) continue;
    const part = tpl.dyn[p.dyn];
    if (part.tempOf) continue;
    if (!HtmlTemplates.isPureExpr(part.node)) E.push('void (' + E.fc.text(part.node) + ');');
  }
}

function emitAttr(E, tpl, v, el, attr) {
  const fc = E.fc;
  const ns = el.ns;
  const isStatic = attr.parts.every(p => p.lit !== undefined);
  if (attr.dropped) { evalForEffect(E, tpl, attr.parts); return; }
  const name = attr.name;
  const staticValue = isStatic ? attr.parts.map(p => p.lit).join('') : null;
  const where = E.siteNode || { start: 0, end: 0 };
  if (isEventAttr(name)) {
    if (isStatic) {
      const lines = handlerListenerLines(fc, v, name, staticValue, E);
      if (lines) {
        for (const l of lines) E.push(l);
        fc.diag('converted', 'inline-handler', where,
          'inline ' + name + ' handler in an HTML string converted to addEventListener',
          { sink: E.sinkName, attribute: name });
        return;
      }
    } else {
      evalForEffect(E, tpl, attr.parts);
    }
    E.push('/* [blocked: unsafe attribute ' + JSON.stringify(name) + '] */');
    fc.diag('blocked', 'inline-handler', where,
      isStatic ? 'inline ' + name + ' handler could not be converted and was removed'
        : 'inline ' + name + ' handler built from dynamic text was removed',
      { sink: E.sinkName, attribute: name });
    return;
  }
  if (name === 'srcdoc') {
    evalForEffect(E, tpl, attr.parts);
    E.push('/* [blocked: unsafe attribute "srcdoc"] */');
    fc.diag('blocked', 'srcdoc', where, 'srcdoc attribute removed (inline document)', { sink: E.sinkName });
    return;
  }
  if (isStatic) {
    if (isUrlAttr(name) && isDangerousStaticUrl(staticValue)) {
      E.push('/* [blocked: unsafe URL attribute ' + JSON.stringify(name) + '] */');
      fc.diag('blocked', 'script-url', where, name + ' attribute with a script-scheme URL removed',
        { sink: E.sinkName, attribute: name });
      return;
    }
    if (name === 'style') {
      for (const d of parseStyleDecls(staticValue)) {
        E.push(v + '.style.setProperty(' + JSON.stringify(d.prop) +
          ', ' + JSON.stringify(d.value) + (d.important ? ', "important"' : '') + ');');
      }
      return;
    }
    E.push(setAttrCall(v, name, ns, JSON.stringify(staticValue)));
    return;
  }
  // Dynamic attribute value.
  const untrusted = attr.parts.some(p => p.dyn !== undefined && tpl.dyn[p.dyn].cls === 'untrusted');
  const wrap = (part, src) => {
    if (part.cls === 'markup') return fc.helper('attr') + '(' + src + ')';
    if (attr.parts.length === 1) return src;
    if (part.hint === 'string') return '`${' + src + '}`';
    return (!part.tempOf && !part.pre && exprNeedsParens(part.node)) ? '(' + src + ')' : src;
  };
  const valueExpr = mixedValueExpr(E, tpl, attr.parts, wrap);
  if (name === 'style') {
    if (untrusted) {
      evalForEffect(E, tpl, attr.parts);
      E.push('/* [blocked: untrusted style attribute] */');
      fc.diag('blocked', 'untrusted-style', where, 'style attribute built from untrusted data removed',
        { sink: E.sinkName });
    } else {
      E.push(fc.helper('style') + '(' + v + ', ' + valueExpr + ');');
    }
    return;
  }
  reportCoerced(E, tpl, attr.parts, 'attr');
  if (isUrlAttr(name)) {
    const u = E.temp('__u');
    const helper = untrusted ? fc.helper('nav') : fc.helper('url');
    E.push('const ' + u + ' = ' + helper + '(' + valueExpr + ');');
    E.push('if (' + u + ' !== undefined) ' + setAttrCall(v, name, ns, u));
    fc.diag('url-guarded', untrusted ? 'untrusted-url-attribute' : 'dynamic-url-attribute', where,
      untrusted
        ? 'untrusted ' + name + ' value is only set when its scheme is http: or https:'
        : 'dynamic ' + name + ' value is not set when it is a javascript:/vbscript:/data:text/html URL',
      { sink: E.sinkName, attribute: name });
    return;
  }
  E.push(setAttrCall(v, name, ns, valueExpr));
}

function nonNullProven(part) {
  const sv = part.sv;
  if (!sv) return false;
  if (sv.values) return sv.values.every(x => x !== null && x !== undefined);
  return !!sv.type;
}

// Emit the statements that build `tpl` under `parentVar`. `isRoot` is true
// while `parentVar` is the detached fragment of the conversion site.
function emitTemplate(E, tpl, parentVar, isRoot) {
  const fc = E.fc;
  const ctxFor = (parent, root) => (root ? (E.rootCtx || 'null') : parent);
  const stack = [{ nodes: tpl.plan, i: 0, parent: parentVar, root: isRoot }];
  while (stack.length > 0) {
    const fr = stack[stack.length - 1];
    if (fr.i >= fr.nodes.length) { stack.pop(); continue; }
    const n = fr.nodes[fr.i++];
    const P = fr.parent;
    if (n.t === 'text') {
      const onlyDyn = n.parts.every(p => p.dyn !== undefined);
      reportCoerced(E, tpl, n.parts, 'text');
      if (n.parts.length === 1 && onlyDyn) {
        const part = tpl.dyn[n.parts[0].dyn];
        if (staticMayBeEmpty(part.sv) || part.cls === 'untrusted') E.needNormalize = true;
        if (part.coerce && part.coerce !== 'concat' && !nonNullProven(part) && !part.tempOf && !part.pre) {
          const t = E.temp('__t');
          E.push('const ' + t + ' = ' + fc.text(part.node) + ';');
          E.push(P + '.appendChild(document.createTextNode(' + t +
            (part.coerce === 'join' ? ' == null' : ' === null') + ' ? "" : ' + t + '));');
          continue;
        }
        E.push(P + '.appendChild(document.createTextNode(' + partSource(E, part) + '));');
        continue;
      }
      if (onlyDyn) E.needNormalize = true;
      E.push(P + '.appendChild(document.createTextNode(' + mixedValueExpr(E, tpl, n.parts) + '));');
      continue;
    }
    if (n.t === 'comment') {
      E.push(P + '.appendChild(document.createComment(' +
        (n.parts.length ? mixedValueExpr(E, tpl, n.parts) : '""') + '));');
      continue;
    }
    if (n.t === 'el') {
      if (n.raw === 'script') {
        for (const kid of n.kids) if (kid.t === 'text') evalForEffect(E, tpl, kid.parts);
        for (const a of n.attrs) evalForEffect(E, tpl, a.parts);
        E.push(P + '.appendChild(document.createComment("[inert script removed]"));');
        fc.diag('blocked', 'inert-script', E.siteNode || { start: 0, end: 0 },
          '<script> inside an HTML string is replaced by a comment node (it would not have run either)',
          { sink: E.sinkName });
        continue;
      }
      if (n.raw === 'style' && !n.ns) {
        const css = [];
        for (const kid of n.kids) {
          if (kid.t !== 'text') continue;
          for (const p of kid.parts) {
            if (p.lit !== undefined) { if (p.lit !== '') css.push(JSON.stringify(p.lit)); } else {
              css.push('String(' + partSource(E, tpl.dyn[p.dyn]) + ')');
            }
          }
        }
        for (const a of n.attrs) evalForEffect(E, tpl, a.parts);
        if (css.length > 0) {
          E.push(emitAdoptedStyleSheetCall(css.join(' + '), E.rootCtx || P, fc.fixed ? fc : null));
          fc.diag('converted', 'style-element', E.siteNode || { start: 0, end: 0 },
            '<style> inside an HTML string is applied through adoptedStyleSheets instead of a style element',
            { sink: E.sinkName });
        }
        continue;
      }
      const v = E.temp('__n');
      E.push('const ' + v + ' = ' + createElementCall(n.tag, n.tag, n.ns) + ';');
      for (const a of n.attrs) emitAttr(E, tpl, v, n, a);
      E.push(P + '.appendChild(' + v + ');');
      // A template element keeps its children in its content fragment.
      if (n.kids.length) {
        stack.push({ nodes: n.kids, i: 0, parent: (n.tag === 'template' && !n.ns) ? v + '.content' : v, root: false });
      }
      continue;
    }
    if (n.t === 'slot') {
      E.needNormalize = true;
      emitSlot(E, tpl, n.index, P, fr.root, ctxFor(P, fr.root));
    }
  }
}

function emitSlot(E, tpl, index, P, isRoot, ctxExpr) {
  const fc = E.fc;
  const part = tpl.dyn[index];
  const sub = tpl.subs[index];
  if (part.k === 'dyn') {
    const H = fc.helper('html');
    const src = partSource(E, part);
    if (!part.reported) {
      part.reported = true;
      const detail = { sink: E.sinkName, expression: fc.text(part.node).slice(0, 120) };
      if (E.fallbackReason) detail.reason = E.fallbackReason;
      fc.diag('sanitized-fallback', part.escaped ? 'runtime-fragment-escaped' : 'runtime-fragment', part.node,
        (part.escaped
          ? 'markup is parsed at run time with every untrusted piece HTML-escaped; '
          : 'value is not statically known: it is parsed at run time in the context of its parent element; ') +
        'script elements, on* attributes, script-scheme URLs and srcdoc are removed',
        detail);
    }
    if (part.escaped) {
      E.push(P + '.appendChild(' + H + '(' + ctxExpr + ', ' + part.escaped + '));');
      return;
    }
    if (part.pre) {
      E.push(P + '.appendChild(' + H + '(' + ctxExpr + ', ' +
        (part.coerce === 'concat' ? '"" + ' : '') + part.pre + '));');
      return;
    }
    if (part.coerce === 'join' && !part.tempOf) {
      const t = E.temp('__t');
      E.push('const ' + t + ' = ' + src + ';');
      E.push('if (' + t + ' != null) ' + P + '.appendChild(' + H + '(' + ctxExpr + ', ' + t + '));');
      return;
    }
    let value = src;
    if (part.coerce === 'concat' || part.tempOf) {
      value = part.hint === 'string' ? '`${' + src + '}`'
        : '"" + ' + ((!part.tempOf && exprNeedsParens(part.node)) ? '(' + src + ')' : src);
    }
    E.push(P + '.appendChild(' + H + '(' + ctxExpr + ', ' + value + '));');
    return;
  }
  if (part.k === 'cond') {
    let test;
    if (part.mode === '?:') {
      test = fc.text(part.test);
    } else {
      part.tempName = E.temp('__t');
      E.push('const ' + part.tempName + ' = ' + fc.text(part.test) + ';');
      test = part.mode === '??' ? part.tempName + ' != null' : part.tempName;
    }
    const branch = (t) => {
      E.depth++;
      emitTemplate(E, t, P, isRoot);
      E.depth--;
    };
    E.push('if (' + test + ') {');
    branch(sub.cons);
    if (sub.alt.plan.length > 0) {
      E.push('} else {');
      branch(sub.alt);
    }
    E.push('}');
    return;
  }
  if (part.k === 'call') {
    const call = part.node;
    E.push(P + '.appendChild(' + sub.twin.name + fc.slice(call.callee.end, call.end) + ');');
    return;
  }
  if (part.k === 'loop') {
    const arr = fc.text(part.array);
    const recv = exprNeedsParens(part.array) ? '(' + arr + ')' : arr;
    const body = sub.body;
    if (part.helper) {
      const a = E.temp('__a');
      E.push(recv + '.forEach((...' + a + ') => { ' + P + '.appendChild(' + body.name + '(...' + a + ')); });');
      return;
    }
    const cb = part.cb;
    const lines = functionWithBuiltReturns(E, cb, body, (inner, t) => {
      inner.rootCtx = E.rootCtx;
      emitTemplate(inner, t, P, isRoot);
    }, null);
    const tail = part.thisArg ? ', ' + fc.text(part.thisArg) : '';
    E.push(recv + '.forEach(' + lines[0]);
    for (let i = 1; i < lines.length - 1; i++) E.lines.push(lines[i]);
    E.push(lines[lines.length - 1] + tail + ');');
  }
}

// Source of function `fn` with every returned template replaced by code that
// builds it. `build(E2, tpl)` emits the construction; `finish` (optional)
// returns the lines that end a rewritten return (default: `return;`).
// Returns the function's text as lines; the first line ends with `{`.
function functionWithBuiltReturns(E, fn, info, build, extraReps) {
  const fc = E.fc;
  const src = fc.src;
  const sub = (tpl, tail) => {
    const inner = createEmitter(fc, { temp: E.temp, rootCtx: E.rootCtx, siteNode: E.siteNode, sinkName: E.sinkName });
    inner.depth = 1;
    build(inner, tpl);
    if (inner.needNormalize) E.needNormalize = true;
    return inner.lines.concat(tail ? ['  ' + tail] : []);
  };
  const params = (fn.params || []).map(p => fc.slice(p.start, p.end)).join(', ');
  const arrow = fn.type === 'ArrowFunctionExpression';
  if (fn.body.type !== 'BlockStatement') {
    const head = (info.keepHead ? src.slice(fn.start, src.lastIndexOf('=>', fn.body.start) + 2) : '(' + params + ') =>') + ' {';
    return [head].concat(sub(info.exprTpl, info.exprTail || null), ['}']);
  }
  const reps = [];
  const overlapsReturn = (r) => info.returns.some(ret => r.start < ret.node.end && r.end > ret.node.start);
  for (const r of (extraReps || []).concat(fc.innerReps)) {
    if (!overlapsReturn(r) && reps.indexOf(r) < 0) reps.push(r);
  }
  for (const r of info.returns) {
    const lines = sub(r.tpl, info.returnTail || 'return;');
    // The statement's own terminator goes with it (`if (c) return a; else …`).
    let end = r.node.end;
    let k = end;
    while (k < src.length && /\s/.test(src[k])) k++;
    if (src[k] === ';') end = k + 1;
    reps.push({ start: r.node.start, end, replacement: '{\n' + lines.join('\n') + '\n}' });
  }
  let head = src.slice(fn.start, fn.body.start + 1);
  if (info.renameTo && fn.id) {
    head = src.slice(fn.start, fn.id.start) + info.renameTo + src.slice(fn.id.end, fn.body.start + 1);
  } else if (!info.keepHead) {
    head = arrow ? '(' + params + ') => {' : 'function' + (fn.id ? ' ' + fn.id.name : '') + '(' + params + ') {';
  }
  // User code is kept verbatim (one entry, never re-indented).
  return [head, applyReplacements(src, fn.body.start + 1, fn.body.end - 1, reps), '}'];
}

// Apply non-overlapping replacements that lie inside [start, end).
function applyReplacements(source, start, end, reps) {
  const inside = reps.filter(r => r.start >= start && r.end <= end)
    .sort((a, b) => (a.start - b.start) || (b.end - a.end));
  let out = '';
  let cursor = start;
  for (const r of inside) {
    if (r.start < cursor) continue;
    out += source.slice(cursor, r.start) + r.replacement;
    cursor = r.end;
  }
  return out + source.slice(cursor, end);
}

// --- Inline event handlers inside HTML strings --------------------------------
//
// `"<button onclick=\"save()\">"` creates an element whose handler body runs
// with the element, its form owner and the document on the scope chain. The
// converted code may be strict (modules, classes), so `with` is unavailable:
// free identifiers of the handler body are resolved instead. Names that are
// never properties of an element, a form or a document stay plain global
// references; every other free name is looked up on the scope chain first
// through the injected scope helper and falls back to the global reference.

const HANDLER_GLOBAL_NAMES = new Set(('window self globalThis document console alert confirm prompt ' +
  'setTimeout clearTimeout setInterval clearInterval requestAnimationFrame cancelAnimationFrame ' +
  'queueMicrotask fetch JSON Math Date Array Object String Number Boolean RegExp Error TypeError ' +
  'Promise Symbol Map Set WeakMap WeakSet parseInt parseFloat isNaN isFinite encodeURIComponent ' +
  'decodeURIComponent encodeURI decodeURI undefined NaN Infinity localStorage sessionStorage ' +
  'navigator history screen performance XMLHttpRequest FormData URLSearchParams CustomEvent Event ' +
  'jQuery $ eval').split(' '));

function handlerListenerLines(fc, elVar, attrName, code, E) {
  const prefix = '(function(event){\n';
  const wrapped = prefix + code + '\n})';
  let ast;
  let hs;
  try {
    ast = HtmlTemplates.parseAst(wrapped, '<handler>.js', null);
    hs = HtmlTemplates.analyzeScopes(ast);
  } catch (_) {
    return null;
  }
  const st = ast.body && ast.body.length === 1 ? ast.body[0] : null;
  const fn = st && st.type === 'ExpressionStatement' ? st.expression : null;
  // The handler text must be exactly one function body.
  if (!fn || fn.type !== 'FunctionExpression' || fn.end < wrapped.length - 1) return null;
  if (hs.hasWith || hs.hasDirectEval) return null;
  const module = fc.ast && fc.ast.sourceType === 'module';
  const units = [];
  for (const [name, refs] of hs.unresolved) {
    if (name === 'arguments') continue;
    // The fallback reference is evaluated where the listener is created; it
    // must mean the global, as it does for an inline handler.
    const local = E.siteNode ? fc.scopes.lookupFrom(E.siteNode, name) : null;
    if (local && (local.scope !== fc.scopes.rootScope || module)) return null;
    if (HANDLER_GLOBAL_NAMES.has(name)) continue;
    for (const ref of refs) {
      const p = ref.parent;
      if (p && p.type === 'UpdateExpression') units.push({ node: p, kind: 'update', name });
      else if (p && p.type === 'AssignmentExpression' && ref.key === 'left') units.push({ node: p, kind: 'assign', name });
      else if (p && p.type === 'UnaryExpression' && p.operator === 'typeof') units.push({ node: p, kind: 'typeof', name });
      else if (p && p.type === 'UnaryExpression' && p.operator === 'delete') return null;
      else if (ref.write) return null;
      else if (p && p.type === 'Property' && p.shorthand && p.value === ref.node) units.push({ node: p, kind: 'shorthand', name });
      else units.push({ node: ref.node, kind: 'read', name });
    }
  }
  let scopeVar = null;
  if (units.length > 0) {
    scopeVar = '__s';
    for (let i = 1; hs.allNames.has(scopeVar) || !fc.isFree(scopeVar); i++) scopeVar = '__s' + i;
  }
  units.sort((a, b) => (a.node.start - b.node.start) || (b.node.end - a.node.end));
  const render = (start, end) => {
    let out = '';
    let cursor = start;
    for (const u of units) {
      if (u.node.start < cursor || u.node.end > end || u.node.start < start) continue;
      out += wrapped.slice(cursor, u.node.start);
      const q = JSON.stringify(u.name);
      const has = scopeVar + '.has(' + q + ')';
      const at = scopeVar + '.at(' + q + ').' + u.name;
      if (u.kind === 'read') {
        out += '(' + has + ' ? ' + scopeVar + '.get(' + q + ') : ' + u.name + ')';
      } else if (u.kind === 'typeof') {
        out += '(' + has + ' ? typeof ' + scopeVar + '.get(' + q + ') : typeof ' + u.name + ')';
      } else if (u.kind === 'shorthand') {
        out += u.name + ': (' + has + ' ? ' + scopeVar + '.get(' + q + ') : ' + u.name + ')';
      } else if (u.kind === 'update') {
        const op = u.node.operator;
        out += u.node.prefix
          ? '(' + has + ' ? ' + op + at + ' : ' + op + u.name + ')'
          : '(' + has + ' ? ' + at + op + ' : ' + u.name + op + ')';
      } else {
        const rhs = '(' + render(u.node.right.start, u.node.right.end) + ')';
        out += '(' + has + ' ? ' + at + ' ' + u.node.operator + ' ' + rhs + ' : ' +
          u.name + ' ' + u.node.operator + ' ' + rhs + ')';
      }
      cursor = u.node.end;
    }
    return out + wrapped.slice(cursor, end);
  };
  const body = render(prefix.length, prefix.length + code.length);
  const returnsValue = ownReturnStatements(fn).some(r => r.argument);
  const scopeDecl = scopeVar ? 'const ' + scopeVar + ' = ' + fc.helper('scope') + '(this); ' : '';
  const ev = JSON.stringify(attrName.slice(2));
  if (!returnsValue) {
    return [elVar + '.addEventListener(' + ev + ', function(event) { ' + scopeDecl + body + '\n});'];
  }
  return [
    elVar + '.addEventListener(' + ev + ', function(event) {',
    '  if ((function(event) { ' + scopeDecl + body + '\n  }).call(this, event) === false) event.preventDefault();',
    '});',
  ];
}

// --- Conversion sites -----------------------------------------------------------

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

function isSimpleRef(node) {
  let n = node;
  for (;;) {
    if (!n) return false;
    if (n.type === 'Identifier' || n.type === 'ThisExpression') return true;
    if (n.type === 'MemberExpression' && !n.computed && !n.optional) { n = n.object; continue; }
    return false;
  }
}

// Is the value of expression `node` observed by the surrounding code?
function isValueUsed(fc, node) {
  let cur = node;
  for (;;) {
    const l = fc.scopes.link(cur);
    const p = l && l.parent;
    if (!p) return true;
    if (p.type === 'ExpressionStatement') return false;
    if (p.type === 'SequenceExpression') {
      if (l.index < p.expressions.length - 1) return false;
      cur = p;
      continue;
    }
    if (p.type === 'UnaryExpression') return p.operator !== 'void';
    if (p.type === 'LogicalExpression' && l.key === 'right') { cur = p; continue; }
    if (p.type === 'ConditionalExpression' && l.key !== 'test') { cur = p; continue; }
    if (p.type === 'ForStatement') return !(l.key === 'init' || l.key === 'update');
    return true;
  }
}

// Tag / namespace of the element an expression evaluates to, when the source
// (or the project's pages) make it certain.
function elementInfoOf(fc, node, depth) {
  depth = depth || 0;
  if (!node || depth > 6) return null;
  if (node.type === 'Identifier') {
    const b = fc.scopes.resolve(node);
    if (b && HtmlTemplates.isSingleAssignment(b) && b.initNode) return elementInfoOf(fc, b.initNode, depth + 1);
    return null;
  }
  const isDocument = (n) => n && n.type === 'Identifier' && n.name === 'document' && fc.scopes.resolve(n) === null;
  if (node.type === 'MemberExpression' && isDocument(node.object)) {
    const m = HtmlTemplates.memberName(node);
    if (m === 'body') return { tag: 'body', ns: null };
    if (m === 'head') return { tag: 'head', ns: null };
    return null;
  }
  if (node.type === 'CallExpression' && node.callee && node.callee.type === 'MemberExpression' &&
      isDocument(node.callee.object)) {
    const m = HtmlTemplates.memberName(node.callee);
    const lit = (i) => (node.arguments[i] ? HtmlTemplates.isPureStringLiteral(node.arguments[i]) : null);
    if (m === 'createElement' && lit(0) !== null) return { tag: lit(0).toLowerCase(), ns: null };
    if (m === 'createElementNS' && lit(0) !== null && lit(1) !== null) {
      if (lit(0) === SVG_NS) return { tag: lit(1).toLowerCase(), ns: SVG_NS };
      if (lit(0) === MATHML_NS) return { tag: lit(1).toLowerCase(), ns: MATHML_NS };
      if (lit(0) === 'http://www.w3.org/1999/xhtml') return { tag: lit(1).toLowerCase(), ns: null };
      return null;
    }
    const ids = fc.options.pageElements && fc.options.pageElements.ids;
    if (ids) {
      let id = null;
      if (m === 'getElementById') id = lit(0);
      else if (m === 'querySelector' && lit(0) !== null && /^#[A-Za-z_][\w-]*$/.test(lit(0))) id = lit(0).slice(1);
      if (id !== null && Object.prototype.hasOwnProperty.call(ids, id) && ids[id]) return ids[id];
    }
  }
  return null;
}

function chainForElement(info) {
  if (!info) return [];
  return [{ tag: info.tag, ns: info.ns ? childNsFor(info.tag, info.ns) : elementNsFor(info.tag, null) }];
}

function wrapStatementBlock(fc, lines, at) {
  const indent = detectLineIndent(fc.src, at);
  return '{\n' + lines.map(l => indent + '  ' + l).join('\n') + '\n' + indent + '}';
}

function wrapExpressionIife(fc, lines, at) {
  const indent = detectLineIndent(fc.src, at);
  return '(() => {\n' + lines.map(l => indent + '  ' + l).join('\n') + '\n' + indent + '})()';
}

const SINK_LABEL = {
  innerHTML: 'innerHTML', outerHTML: 'outerHTML', insertAdjacentHTML: 'insertAdjacentHTML',
  setHTMLUnsafe: 'setHTMLUnsafe', createContextualFragment: 'createContextualFragment',
  write: 'document.write', writeln: 'document.writeln',
};

// Statements that write the built fragment `F` into the document.
function commitLines(site, R, F, empty) {
  const k = site.kind;
  if (k === 'innerHTML' || k === 'setHTMLUnsafe') {
    const target = site.templateContent ? R + '.content' : R;
    if (site.op === '+=') return empty ? ['void ' + R + ';'] : [target + '.appendChild(' + F + ');'];
    return [target + '.replaceChildren(' + (empty ? '' : F) + ');'];
  }
  if (k === 'outerHTML') {
    return empty ? [R + '.remove();'] : [R + '.parentNode.replaceChild(' + F + ', ' + R + ');'];
  }
  if (k === 'insertAdjacentHTML') {
    if (site.position === 'beforeend') return [R + '.appendChild(' + F + ');'];
    if (site.position === 'afterbegin') return [R + '.insertBefore(' + F + ', ' + R + '.firstChild);'];
    if (site.position === 'beforebegin') return [R + '.parentNode.insertBefore(' + F + ', ' + R + ');'];
    return [R + '.parentNode.insertBefore(' + F + ', ' + R + '.nextSibling);'];
  }
  return [];
}

// How often does the commit code mention the receiver?
function receiverUses(site) {
  const k = site.kind;
  if (k === 'innerHTML' || k === 'setHTMLUnsafe') return 1;
  if (k === 'insertAdjacentHTML' && site.position === 'beforeend') return 1;
  return 2;
}

function contextExprFor(site, R) {
  const k = site.kind;
  if (k === 'outerHTML') return R + '.parentNode';
  if (k === 'insertAdjacentHTML' && (site.position === 'beforebegin' || site.position === 'afterend')) {
    return R + '.parentNode';
  }
  if (k === 'createContextualFragment') return R + '.startContainer';
  if (k === 'write' || k === 'writeln') return '(document.currentScript && document.currentScript.parentNode)';
  return R;
}

// convertSinkSite — the one place where an HTML sink becomes DOM construction.
// Returns a replacement record or null (after reporting why).
function convertSinkSite(fc, site, state) {
  const sinkName = SINK_LABEL[site.kind] || site.kind;
  const node = site.node;
  const unconverted = (code, why, extra) => {
    fc.diag('unconverted', code, node, sinkName + ' left unchanged: ' + why,
      Object.assign({ sink: sinkName }, extra || {}));
    return null;
  };
  const isCallSink = site.kind !== 'innerHTML' && site.kind !== 'outerHTML';
  const isWrite = site.kind === 'write' || site.kind === 'writeln';
  const stmtLink = fc.scopes.link(node);
  const stmt = stmtLink && stmtLink.parent && stmtLink.parent.type === 'ExpressionStatement' ? stmtLink.parent : null;
  const valueUsed = stmt ? false : (isCallSink && site.kind !== 'createContextualFragment' ? false : isValueUsed(fc, node));
  const needsValue = site.kind === 'createContextualFragment' || (!isCallSink && valueUsed);

  if (site.kind === 'outerHTML' && site.op === '+=') {
    return unconverted('outerhtml-append', '`outerHTML +=` re-serialises the element itself');
  }
  if (site.kind === 'insertAdjacentHTML' && !site.position) {
    return unconverted('dynamic-position', 'the position argument is not one of the four literal positions');
  }
  if (isWrite && !site.duringParsing) {
    return unconverted('write-after-parsing',
      'the call is not at the top level of a classic script, so it may run after parsing, where ' +
      'document.write replaces the document');
  }
  if (!stmt) {
    const ctxUse = HtmlTemplates.usesFunctionContext(site.wholeExpr || node);
    if (ctxUse.await || ctxUse.yield) {
      return unconverted('await-in-expression',
        'the sink is used as an expression and contains await/yield, which cannot move into a helper function');
    }
  }

  const tainted = !!site.tainted;
  const recvInfo = site.recvNode ? elementInfoOf(fc, site.recvNode) : null;
  let chain = [];
  if (site.kind === 'innerHTML' || site.kind === 'setHTMLUnsafe' ||
      (site.kind === 'insertAdjacentHTML' && (site.position === 'afterbegin' || site.position === 'beforeend'))) {
    chain = chainForElement(recvInfo);
    if (recvInfo && recvInfo.tag === 'template' && !recvInfo.ns) {
      site.templateContent = site.kind !== 'insertAdjacentHTML';
      chain = [{ tag: 'template', ns: null }];
    }
  }
  const mode = isCallSink ? 'arg' : 'value';
  const K = {
    chain, tainted, sub: false, coerce: mode,
    scripts: isWrite ? 'live' : (site.kind === 'createContextualFragment' ? 'strip' : 'inert'),
  };
  const temp = createTempAllocator(fc);
  const F = fc.fixed('__f');
  const recvSrc = site.recvNode ? fc.text(site.recvNode) : null;

  // The HTML value: one expression, or several arguments of document.write.
  const htmlNodes = site.htmlNodes;
  const flat = (structure) => {
    let parts = [];
    for (const hn of htmlNodes) {
      parts = parts.concat(flattenHtmlExpr(fc, hn, { mode, structure }));
    }
    if (site.kind === 'writeln') parts.push({ k: 'lit', value: '\n' });
    // Adjacent literals from separate arguments form one string.
    const merged = [];
    for (const p of parts) {
      const last = merged[merged.length - 1];
      if (p.k === 'lit' && last && last.k === 'lit') last.value += p.value;
      else merged.push(p.k === 'lit' ? { k: 'lit', value: p.value } : p);
    }
    return merged;
  };

  let parts = flat(!needsValue || site.kind === 'createContextualFragment');
  // Untrusted data cannot go through the run-time parser, so for a receiver
  // of unknown type the natural parent of the written table parts is assumed.
  let tpl = buildTemplateAssuming(fc, parts, K, tainted && !isWrite && site.kind !== 'createContextualFragment');
  if (!tpl.fail && tainted && parts.length === 1 && parts[0].k === 'dyn' && parts[0].cls === 'untrusted' &&
      !valueIsPlainData(site.value)) {
    // The whole value is one expression the converter cannot take apart,
    // yet it is markup assembled elsewhere with untrusted data inside:
    // showing it as text would destroy the markup, parsing it is unsafe.
    return unconverted('untrusted-markup-mix',
      'the value is markup assembled outside this statement and contains untrusted data');
  }
  let how = null;
  let hoist = false;
  let fallbackReason = null;
  let guardConcrete = null;

  const wholeValuePart = () => {
    if (htmlNodes.length !== 1) return null;
    return [{ k: 'dyn', node: htmlNodes[0], hint: 'default', coerce: isCallSink ? 'concat' : 'value', forceSlot: true }];
  };

  if (isWrite && !tpl.fail && tpl.scan && (tpl.scan.strayEnd || tpl.scan.open.length > 0)) {
    return unconverted('unbalanced-write',
      'the written markup opens or closes elements across calls, so it cannot be built as a self-contained fragment');
  }
  if (isWrite && !tpl.fail && tpl.dyn.some(p => p.k === 'dyn' && p.form === 'slot')) {
    return unconverted('dynamic-write',
      'the written markup contains a value that is not statically known and may itself open or close elements');
  }
  if (tpl.fail) {
    fallbackReason = tpl.fail;
    const failCode = tpl.code;
    if (isWrite) return unconverted(failCode, tpl.fail);
    if (!tainted) {
      // Whole value parsed at run time in the receiver's context: exact for
      // trusted markup, whatever its shape.
      const wp = wholeValuePart();
      const t2 = wp ? buildTemplate(fc, wp, K) : null;
      if (!t2 || t2.fail) return unconverted(failCode, tpl.fail);
      parts = wp;
      tpl = t2;
      how = 'runtime-fragment';
    } else {
      // Untrusted pieces are escaped, then the whole string is parsed at run
      // time; pieces in positions where escaping is not enough stay put.
      const esc = escapedStringExpr(fc, parts);
      if (!esc) return unconverted(failCode, tpl.fail + ' (and the value contains untrusted data)');
      if (htmlNodes.length !== 1) return unconverted(failCode, tpl.fail);
      const wp = [{ k: 'dyn', node: htmlNodes[0], hint: 'default', coerce: 'concat', escaped: esc, forceSlot: true }];
      const t2 = buildTemplate(fc, wp, Object.assign({}, K, { tainted: false }));
      if (t2.fail) return unconverted(failCode, tpl.fail);
      if (needsValue) return unconverted(failCode, tpl.fail + ' (and the value contains untrusted data)');
      parts = wp;
      tpl = t2;
      how = 'runtime-fragment-escaped';
    }
  } else if (needsValue && site.kind !== 'createContextualFragment' && !partsAreStatic(parts)) {
    hoist = true;
  }

  // A sink whose whole value is one unknown string, but which the analysis
  // saw receive exactly one concrete string: build that string statically
  // and keep the run-time path for any other value.
  if (!how && stmt && !tainted && parts.length === 1 && parts[0].k === 'dyn' && parts[0].form === 'slot' &&
      typeof site.concrete === 'string') {
    const st = buildTemplate(fc, [{ k: 'lit', value: site.concrete }], K);
    if (!st.fail) guardConcrete = st;
  }
  if (!how) {
    const runtime = tpl.dyn.some(p => p.k === 'dyn' && p.form === 'slot');
    how = partsAreStatic(parts) ? 'static-dom' : (runtime ? 'dom-with-runtime-fragments' : 'dom');
  }

  // Receiver: evaluated once, before the value, unless neither order nor
  // repetition can be observed.
  const pure = htmlNodes.every(hn => HtmlTemplates.isPureExpr(hn));
  let R = recvSrc;
  const lines = [];
  if (recvSrc !== null) {
    const simple = isSimpleRef(site.recvNode);
    const uses = receiverUses(site) + (tplUsesRootContext(tpl) || guardConcrete ? 1 : 0);
    const rb = site.recvNode.type === 'Identifier' ? fc.scopes.resolve(site.recvNode) : null;
    const fixedBinding = !!rb && !rb.dynamic && (rb.kind === 'const' || (rb.writes === 0 && rb.declCount === 1 && !rb.loopStmt));
    const keep = (pure && (simple || uses === 1)) || site.recvNode.type === 'ThisExpression' || fixedBinding;
    if (!keep) {
      R = fc.fixed('__r');
      lines.push('const ' + R + ' = ' + recvSrc + ';');
    }
  }
  const E = createEmitter(fc, { temp, rootCtx: contextExprFor(site, R), siteNode: node, sinkName, fallbackReason });

  let valueExpr = null;
  if (hoist) {
    const bits = [];
    for (const p of parts) {
      if (p.k === 'lit') { bits.push(JSON.stringify(p.value)); continue; }
      const t = temp('__v');
      const src = fc.text(p.node);
      if (parts.length === 1) {
        lines.push('const ' + t + ' = ' + src + ';');
        valueExpr = t;
        const s = temp('__v');
        lines.push('const ' + s + ' = ' + t + ' === null ? "" : String(' + t + ');');
        p.pre = s;
      } else {
        lines.push('const ' + t + ' = ' + (p.hint === 'string' ? '`${' + src + '}`' : '"" + (' + src + ')') + ';');
        p.pre = t;
        bits.push(t);
      }
    }
    if (valueExpr === null) valueExpr = bits.join(' + ');
  } else if (needsValue && site.kind !== 'createContextualFragment') {
    valueExpr = how === 'static-dom'
      ? (exprNeedsParens(htmlNodes[0]) ? '(' + fc.text(htmlNodes[0]) + ')' : fc.text(htmlNodes[0]))
      : null;
    if (valueExpr === null) {
      // Run-time fallback of the whole value: evaluate once, reuse.
      const t = temp('__v');
      lines.push('const ' + t + ' = ' + fc.text(htmlNodes[0]) + ';');
      tpl.dyn[0].pre = t;
      tpl.dyn[0].preRaw = true;
      valueExpr = t;
    }
  }

  const empty = !!tpl.empty && !guardConcrete;
  if (!empty) {
    lines.push('const ' + F + ' = document.createDocumentFragment();');
    if (guardConcrete) {
      const t = temp('__v');
      lines.push('const ' + t + ' = ' + fc.text(htmlNodes[0]) + ';');
      tpl.dyn[0].pre = t;
      tpl.dyn[0].preRaw = true;
      E.push('if (' + t + ' === ' + JSON.stringify(site.concrete) + ') {');
      E.depth++;
      emitTemplate(E, guardConcrete, F, true);
      E.depth--;
      E.push('} else {');
      E.depth++;
      emitTemplate(E, tpl, F, true);
      E.depth--;
      E.push('}');
    } else {
      emitTemplate(E, tpl, F, true);
    }
    for (const l of E.lines) lines.push(l);
    if (E.needNormalize) lines.push(F + '.normalize();');
  }

  if (tpl.wrapTbody && !empty) {
    const w = temp('__w');
    lines.push('const ' + w + ' = document.createElement("tbody");');
    lines.push(w + '.appendChild(' + F + ');');
    lines.push(F + '.appendChild(' + w + ');');
  }
  if (tpl.assumed) {
    const ctxEl = contextExprFor(site, R);
    if (tpl.assumed === 'tbody' && !empty) {
      // Rows written into a <table> get the tbody the parser would imply.
      const w = temp('__w');
      lines.push('if (' + ctxEl + '.localName === "table") { const ' + w + ' = document.createElement("tbody"); ' +
        w + '.appendChild(' + F + '); ' + F + '.appendChild(' + w + '); }');
    }
    fc.diag('converted', 'assumed-context', node,
      sinkName + ': the element type of the receiver is unknown; the markup starts with a table part, so the receiver is ' +
      'assumed to be a <' + tpl.assumed + '> (the parser would drop these tags inside any other element)',
      { sink: sinkName, assumedContext: tpl.assumed });
  }
  if (isWrite) {
    const W = fc.helper('write');
    const lit = partsAreStatic(parts) ? ', ' + JSON.stringify(partsLiteral(parts)) : '';
    if (empty) lines.push('void 0;');
    else lines.push(W + '(' + F + lit + ');');
  } else if (site.kind === 'createContextualFragment') {
    if (empty) lines.push('const ' + F + ' = document.createDocumentFragment();');
  } else {
    for (const l of commitLines(site, R, F, empty)) lines.push(l);
  }

  const detail = { sink: sinkName, how };
  if (fallbackReason) detail.reason = fallbackReason;
  fc.diag('converted', 'html-sink', node, sinkName + ' converted to DOM construction (' + how + ')', detail);

  if (stmt) {
    return { start: stmt.start, end: stmt.end, replacement: wrapStatementBlock(fc, lines, stmt.start), site: true };
  }
  if (site.kind === 'createContextualFragment') lines.push('return ' + F + ';');
  else if (valueExpr !== null) lines.push('return ' + valueExpr + ';');
  return { start: node.start, end: node.end, replacement: wrapExpressionIife(fc, lines, node.start), site: true };
}

// Does emitting `tpl` mention the site's context element (run-time parsing
// at the top level, or a <style> that needs the receiver's root)?
function tplUsesRootContext(tpl) {
  if (tpl.plan.some(n => n.t === 'slot')) return true;
  const stack = [tpl.plan];
  while (stack.length > 0) {
    for (const n of stack.pop()) {
      if (n.t !== 'el') continue;
      if (n.raw === 'style') return true;
      stack.push(n.kids);
    }
  }
  for (const sub of tpl.subs || []) {
    if (!sub) continue;
    const inner = sub.cons ? [sub.cons, sub.alt] : ((sub.body && !sub.body.name && sub.body.templates) || []);
    if (inner.some(tplUsesRootContext)) return true;
  }
  return false;
}

// Is the analysis value of a sink known to be data derived from a source
// (as opposed to a string assembled from tags and data)? Requires the
// engine's symbolic form of the value: without it the structure is unknown.
function valueIsPlainData(v) {
  if (!v || typeof v !== 'object') return false;
  const sp = v.strPattern;
  if (sp) {
    if ((sp.prefix && sp.prefix.indexOf('<') >= 0) || (sp.suffix && sp.suffix.indexOf('<') >= 0)) return false;
    if (Array.isArray(sp.contains) && sp.contains.some(c => String(c).indexOf('<') >= 0)) return false;
  }
  if (!v.formula || !v.formula.ast) return false;
  const stack = [v.formula.ast];
  let budget = 5000;
  let symbols = 0;
  while (stack.length > 0 && budget-- > 0) {
    const n = stack.pop();
    if (!n || typeof n !== 'object') continue;
    if (typeof n.lit === 'string' && n.lit.indexOf('<') >= 0) return false;
    if (n.sym) symbols++;
    if (Array.isArray(n.args)) for (const a of n.args) stack.push(a);
  }
  return symbols > 0 && budget > 0;
}

// String expression equal to the original HTML value with every untrusted
// piece HTML-escaped, or null when a piece sits where escaping cannot keep it
// inert (tag/attribute names, unquoted attribute values, raw text).
function escapedStringExpr(fc, parts) {
  const out = [];
  for (const p of parts) {
    if (p.k === 'lit') { out.push(JSON.stringify(p.value)); continue; }
    if (p.k === 'dyn') {
      const src = '(' + fc.text(p.node) + ')';
      const sv = HtmlTemplates.staticValue(p.node, fc.staticEnv);
      if (HtmlTemplates.isPlainStatic(sv)) { out.push(src); continue; }
      const w = p.where;
      if (w && !(w.w === 'data' || (w.w === 'attr' && w.quoted != null))) return null;
      if (w && w.w === 'attr' && (isEventAttr(w.name) || w.name === 'srcdoc' || w.name === 'style')) return null;
      out.push(fc.helper('esc') + src);
      continue;
    }
    if (p.k === 'cond' && p.mode === '?:') {
      const a = escapedStringExpr(fc, p.cons);
      const b = escapedStringExpr(fc, p.alt);
      if (!a || !b) return null;
      out.push('(' + fc.text(p.test) + ' ? ' + a + ' : ' + b + ')');
      continue;
    }
    return null;
  }
  return out.length ? '"" + ' + out.join(' + ') : '""';
}

// --- String accumulators -----------------------------------------------------
//
// `var h = "<ul>"; for (…) { h += "<li>" + x + "</li>"; } h += "</ul>";
// el.innerHTML = h;` and its if/else, switch, forEach, reduce and array-push
// relatives are recognised by html-templates.js as multi-statement templates.
// They are rebuilt in place: the accumulator disappears, every append builds
// nodes into a detached fragment, and the sink statement commits it.

function staticElementPlan(outer, parentNs) {
  const ns = elementNsFor(outer.tag, parentNs);
  const attrs = [];
  const seen = new Set();
  for (const a of outer.attrList || []) {
    if (seen.has(a.name)) continue;
    seen.add(a.name);
    attrs.push({ name: a.name, quoted: a.quoted, parts: a.value === '' ? [] : [{ lit: a.value }] });
  }
  return { t: 'el', tag: outer.tag, ns, attrs, kids: [], raw: null };
}

function rawLines(E, text) {
  const t = String(text || '').trim();
  if (t) E.lines.push('  '.repeat(E.depth) + t);
}

// Prove that pieces appended one after another under `chain` compose.
function appendsCompose(fc, tpls, chain, anyContext) {
  let alts = [];
  for (const t of tpls) {
    const ex = expandSkeletons(t);
    if (!ex) return false;
    alts = alts.concat(ex);
  }
  alts = Array.from(new Set(alts));
  const combos = alts.slice();
  for (const a of alts) {
    combos.push(a + a);
    for (const b of alts) if (a !== b) combos.push(a + b);
    if (combos.length > 64) return false;
  }
  return composeCheck({ chain, anyContext }, phComment(0), 0, combos, chain) === null;
}

function emitAccumOuter(E, outer, target, ctx) {
  if (!outer) return { parent: target, chain: ctx.chain, isRoot: ctx.isRoot };
  if (outer.tag === 'script' || outer.tag === 'style' || RAW_TEXT_TAGS.has(outer.tag)) return null;
  const rootNs = ctx.chain.length ? (ctx.chain[ctx.chain.length - 1].ns || null) : null;
  const probe = checkedParse('<' + outer.tag + '></' + outer.tag + '>', ctx.chain);
  if (probe.hazard) {
    const home = probe.scan && probe.scan.needsContext ? TABLE_PART_HOME[probe.scan.needsContext] : null;
    if (!home || !ctx.tainted || ctx.chain.length > 0 || !ctx.isRoot) return null;
    ctx.assumed = home;
    ctx.chain = [{ tag: home, ns: null }];
    if (checkedParse('<' + outer.tag + '></' + outer.tag + '>', ctx.chain).hazard) return null;
  }
  const el = staticElementPlan(outer, rootNs);
  const v = E.temp('__p');
  E.push('const ' + v + ' = ' + createElementCall(el.tag, el.tag, el.ns) + ';');
  for (const a of el.attrs) emitAttr(E, { dyn: [] }, v, el, a);
  E.push(target + '.appendChild(' + v + ');');
  return {
    parent: v,
    chain: ctx.chain.concat([{ tag: el.tag, ns: childNsFor(el.tag, el.ns) }]),
    isRoot: false,
  };
}

function emitAccumLoop(E, tmpl, target, ctx) {
  const fc = E.fc;
  const o = emitAccumOuter(E, tmpl.outer, target, ctx);
  if (!o) return false;
  if (tmpl.betweenRange) rawLines(E, fc.slice(tmpl.betweenRange.start, tmpl.betweenRange.end));
  const K = { chain: o.chain, tainted: ctx.tainted, sub: true, coerce: 'concat', scripts: ctx.scripts };
  const sites = (tmpl.accumSites || []).slice().sort((a, b) => a.start - b.start);
  const tpls = [];
  for (const site of sites) {
    if (!site.exprNode) return false;
    const tpl = buildTemplateAssuming(fc, flattenHtmlExpr(fc, site.exprNode, { mode: 'concat' }), K,
      ctx.tainted && o.isRoot && !ctx.assumed);
    if (tpl.fail) return false;
    if (tpl.assumed) {
      ctx.assumed = tpl.assumed;
      K.chain = o.chain = ctx.chain = [{ tag: tpl.assumed, ns: null }];
    }
    tpls.push(tpl);
  }
  if (!appendsCompose(fc, tpls, o.chain, false)) return false;
  const reps = [];
  sites.forEach((site, i) => {
    const inner = createEmitter(fc, { temp: E.temp, rootCtx: E.rootCtx, siteNode: E.siteNode, sinkName: E.sinkName });
    emitTemplate(inner, tpls[i], o.parent, o.isRoot);
    if (inner.needNormalize) E.needNormalize = true;
    const ind = detectLineIndent(fc.src, site.start);
    reps.push({
      start: site.start,
      end: site.end,
      replacement: '{\n' + inner.lines.map(l => ind + '  ' + l).join('\n') + '\n' + ind + '}',
    });
  });
  const sh = tmpl.loopShape;
  E.lines.push('  '.repeat(E.depth) + applyReplacements(fc.src, sh.loopStart, sh.loopEnd, reps.concat(fc.innerReps)));
  return true;
}

function emitAccumMapLoop(E, tmpl, target, ctx) {
  const fc = E.fc;
  const cb = tmpl.cbNode;
  if (!cb || !tmpl.bodyExprNode) return false;
  const o = emitAccumOuter(E, tmpl.outer, target, ctx);
  if (!o) return false;
  if (tmpl.betweenRange) rawLines(E, fc.slice(tmpl.betweenRange.start, tmpl.betweenRange.end));
  let parts = flattenHtmlExpr(fc, tmpl.bodyExprNode, { mode: 'concat' });
  if (tmpl.accName) {
    // reduce: `acc + <piece>` — the accumulator itself is the fragment.
    const first = parts[0];
    if (!first || first.k !== 'dyn' || first.node.type !== 'Identifier' || first.node.name !== tmpl.accName) return false;
    parts = parts.slice(1);
    if (parts.some(p => p.node && HtmlTemplates.referencesIdentifier(p.node, tmpl.accName))) return false;
  }
  const K = { chain: o.chain, tainted: ctx.tainted, sub: true, coerce: 'concat', scripts: ctx.scripts };
  const tpl = buildTemplateAssuming(fc, parts, K, ctx.tainted && o.isRoot && !ctx.assumed);
  if (tpl.fail) return false;
  if (tpl.assumed) {
    ctx.assumed = tpl.assumed;
    o.chain = ctx.chain = [{ tag: tpl.assumed, ns: null }];
  }
  if (!appendsCompose(fc, [tpl], o.chain, false)) return false;
  const arraySrc = fc.slice(tmpl.arrayExpr.start, tmpl.arrayExpr.end);
  const paramList = (tmpl.params || []).map(p => fc.slice(p.start, p.end)).join(', ');
  E.push(arraySrc + '.forEach(' + (tmpl.isArrow ? '(' + paramList + ') => {' : 'function(' + paramList + ') {'));
  E.depth++;
  if (tmpl.prefixRange) rawLines(E, fc.slice(tmpl.prefixRange.start, tmpl.prefixRange.end));
  emitTemplate(E, tpl, o.parent, o.isRoot);
  E.depth--;
  E.push('}' + (tmpl.thisArgExpr ? ', ' + fc.slice(tmpl.thisArgExpr.start, tmpl.thisArgExpr.end) : '') + ');');
  E.needNormalize = true;
  return true;
}

// One arm of a branch / switch template: the whole value of the sink.
function emitAccumArm(E, t, target, ctx) {
  const fc = E.fc;
  if (!t) return false;
  const K = { chain: ctx.chain, tainted: ctx.tainted, sub: false, coerce: 'value', scripts: ctx.scripts };
  if (t.kind === 'concrete' || t.kind === 'child') {
    if (t.kind === 'child' && !t.exprNode) return false;
    const parts = t.kind === 'concrete'
      ? (t.html === '' ? [] : [{ k: 'lit', value: t.html }])
      : flattenHtmlExpr(fc, t.exprNode, { mode: 'value' });
    const tpl = buildTemplateAssuming(fc, parts, K, ctx.tainted && ctx.isRoot && !ctx.assumed);
    if (tpl.fail) return false;
    if (tpl.assumed) {
      ctx.assumed = tpl.assumed;
      ctx.chain = [{ tag: tpl.assumed, ns: null }];
    }
    emitTemplate(E, tpl, target, ctx.isRoot);
    return true;
  }
  if (t.kind === 'branch') {
    E.push('if (' + fc.slice(t.testExpr.start, t.testExpr.end) + ') {');
    E.depth++;
    if (!emitAccumArm(E, t.consequent, target, ctx)) return false;
    E.depth--;
    E.push('} else {');
    E.depth++;
    if (!emitAccumArm(E, t.alternate, target, ctx)) return false;
    E.depth--;
    E.push('}');
    E.needNormalize = E.needNormalize || false;
    return true;
  }
  if (t.kind === 'block-loop') {
    if (t.beforeRange) rawLines(E, fc.slice(t.beforeRange.start, t.beforeRange.end));
    if (!emitAccumLoop(E, t, target, ctx)) return false;
    if (t.afterRange) rawLines(E, fc.slice(t.afterRange.start, t.afterRange.end));
    return true;
  }
  return false;
}

function emitAccumTemplate(E, tmpl, target, ctx) {
  const fc = E.fc;
  if (tmpl.kind === 'loop') return emitAccumLoop(E, tmpl, target, ctx);
  if (tmpl.kind === 'map-loop') return emitAccumMapLoop(E, tmpl, target, ctx);
  if (tmpl.kind === 'branch') return emitAccumArm(E, tmpl, target, ctx);
  if (tmpl.kind === 'switch') {
    E.push('switch (' + fc.slice(tmpl.discriminant.start, tmpl.discriminant.end) + ') {');
    for (const c of tmpl.cases) {
      const label = c.testExpr ? 'case ' + fc.slice(c.testExpr.start, c.testExpr.end) + ':' : 'default:';
      if (c.fallthrough) { E.push('  ' + label); continue; }
      E.push('  ' + label + ' {');
      E.depth += 2;
      if (!emitAccumArm(E, c.template, target, ctx)) return false;
      E.push('break;');
      E.depth -= 2;
      E.push('  }');
    }
    E.push('}');
    return true;
  }
  return false;
}

// The statement list a node sits in, and the statement that holds the node.
function enclosingStatement(fc, node) {
  let cur = node;
  for (;;) {
    const l = fc.scopes.link(cur);
    const p = l && l.parent;
    if (!p) return null;
    if (l.index >= 0 && (l.key === 'body' || l.key === 'consequent') && Array.isArray(p[l.key]) &&
        (p.type === 'Program' || p.type === 'BlockStatement' || p.type === 'StaticBlock' || p.type === 'SwitchCase')) {
      return { stmt: cur, list: p[l.key], index: l.index };
    }
    if (HtmlTemplates.isFunctionNode(p)) return null;
    cur = p;
  }
}

function convertAccumulatorSite(fc, site, tmpl) {
  const sinkName = SINK_LABEL[site.kind] || site.kind;
  if (tmpl.rangeStart == null || tmpl.rangeEnd == null) return null;
  if (site.kind === 'outerHTML' && site.op === '+=') return null;
  if (site.kind === 'insertAdjacentHTML' && !site.position) return null;
  const isWrite = site.kind === 'write' || site.kind === 'writeln';
  if (isWrite && (!site.duringParsing || site.htmlNodes.length !== 1)) return null;
  const where = enclosingStatement(fc, site.node);
  if (!where) return null;
  // The rewritten statements move into one block: nothing declared in
  // between may be needed after it.
  for (const st of where.list) {
    if (st.start < tmpl.rangeStart || st.end > tmpl.rangeEnd || st === where.stmt) continue;
    if (st.type === 'ClassDeclaration' || st.type === 'FunctionDeclaration') return null;
    // The first statement of the range declares the accumulator itself,
    // which disappears.
    if (st.type === 'VariableDeclaration' && st.kind !== 'var' && st.start !== tmpl.rangeStart) return null;
  }
  // How is the call's value bound (`const frag = range.createContextualFragment(h)`)?
  let bind = null;
  const stmt = where.stmt;
  if (stmt.type === 'VariableDeclaration') {
    if (site.kind !== 'createContextualFragment' || stmt.declarations.length !== 1 ||
        stmt.declarations[0].id.type !== 'Identifier' || stmt.declarations[0].init !== site.node) return null;
    bind = { decl: stmt.kind === 'var' ? 'var' : 'let', name: stmt.declarations[0].id.name };
  } else if (stmt.type === 'ExpressionStatement' && stmt.expression !== site.node) {
    const e = stmt.expression;
    if (site.kind !== 'createContextualFragment' || e.type !== 'AssignmentExpression' || e.operator !== '=' ||
        e.right !== site.node) return null;
    bind = { target: fc.text(e.left) };
  } else if (stmt.type !== 'ExpressionStatement') {
    return null;
  }

  const recvInfo = site.recvNode ? elementInfoOf(fc, site.recvNode) : null;
  let chain = [];
  if (site.kind === 'innerHTML' || site.kind === 'setHTMLUnsafe' ||
      (site.kind === 'insertAdjacentHTML' && (site.position === 'afterbegin' || site.position === 'beforeend'))) {
    chain = chainForElement(recvInfo);
  }
  const F = fc.fixed('__f');
  const recvSrc = site.recvNode ? fc.text(site.recvNode) : null;
  const simple = site.recvNode ? isSimpleRef(site.recvNode) : false;
  const E = createEmitter(fc, {
    rootCtx: recvSrc !== null && simple ? contextExprFor(site, recvSrc) : null,
    siteNode: site.node,
    sinkName,
  });
  const ctx = {
    chain, tainted: !!site.tainted, isRoot: true,
    scripts: isWrite ? 'live' : (site.kind === 'createContextualFragment' ? 'strip' : 'inert'),
  };
  const mark = fc.diagnostics.length;
  let ok = false;
  try {
    ok = emitAccumTemplate(E, tmpl, F, ctx);
  } catch (e) {
    if (e instanceof ConversionRetry) throw e;
    ok = false;
  }
  if (!ok) {
    fc.diagnostics.length = mark;
    return null;
  }
  const lines = ['const ' + F + ' = document.createDocumentFragment();'].concat(E.lines);
  if (E.needNormalize) lines.push(F + '.normalize();');
  if (ctx.assumed) {
    if (ctx.assumed === 'tbody' && recvSrc !== null && simple) {
      const w = E.temp('__w');
      lines.push('if (' + contextExprFor(site, recvSrc) + '.localName === "table") { const ' + w +
        ' = document.createElement("tbody"); ' + w + '.appendChild(' + F + '); ' + F + '.appendChild(' + w + '); }');
    }
    fc.diag('converted', 'assumed-context', site.node,
      sinkName + ': the element type of the receiver is unknown; the markup starts with a table part, so the ' +
      'receiver is assumed to be a <' + ctx.assumed + '>',
      { sink: sinkName, assumedContext: ctx.assumed });
  }
  if (isWrite) {
    lines.push(fc.helper('write') + '(' + F + ');');
  } else if (site.kind === 'createContextualFragment') {
    if (bind && bind.name) lines.push(bind.name + ' = ' + F + ';');
    else if (bind) lines.push(bind.target + ' = ' + F + ';');
  } else {
    let R = recvSrc;
    if (!simple && receiverUses(site) > 1) {
      R = fc.fixed('__r');
      lines.push('const ' + R + ' = ' + recvSrc + ';');
    }
    for (const l of commitLines(site, R, F, false)) lines.push(l);
  }
  fc.diag('converted', 'html-sink', { start: tmpl.rangeStart, end: tmpl.rangeEnd },
    sinkName + ' string accumulator converted to DOM construction',
    { sink: sinkName, how: 'accumulator-' + tmpl.kind });
  // A call whose value is bound (`const frag = r.createContextualFragment(h)`,
  // `x = r.createContextualFragment(h)`) is replaced together with the
  // whole statement that binds it, not just the call expression.
  const rangeStart = bind ? Math.min(tmpl.rangeStart, stmt.start) : tmpl.rangeStart;
  const rangeEnd = bind ? Math.max(tmpl.rangeEnd, stmt.end) : tmpl.rangeEnd;
  const block = wrapStatementBlock(fc, lines, rangeStart);
  const indent = detectLineIndent(fc.src, rangeStart);
  return {
    start: rangeStart,
    end: rangeEnd,
    replacement: (bind && bind.name ? bind.decl + ' ' + bind.name + ';\n' + indent : '') + block,
    site: true,
  };
}

// --- Twins of HTML helper functions ---------------------------------------------

function twinInsertions(fc, siteReplacements) {
  const out = [];
  const F = fc.fixed('__f');
  for (const [fn, perFn] of fc.twins) {
    for (const key of Object.keys(perFn)) {
      const twin = perFn[key];
      if (twin.state !== 'done' || !twin.used) continue;
      const E = createEmitter(fc, { rootCtx: null, siteNode: fn, sinkName: 'helper ' + twin.binding.name });
      const info = {
        keepHead: true,
        exprTpl: twin.exprTpl,
        returns: twin.returns,
        returnTail: 'return ' + F + ';',
        exprTail: 'return ' + F + ';',
        renameTo: fn.type === 'FunctionDeclaration' ? twin.name : null,
      };
      // Conversions of sinks inside the helper apply to its twin as well.
      const inner = siteReplacements.filter(r => r.start >= fn.start && r.end <= fn.end &&
        !twin.returns.some(ret => r.start < ret.node.end && r.end > ret.node.start));
      const lines = functionWithBuiltReturns(E, fn, info, (em, tpl) => {
        em.rootCtx = null;
        em.push('const ' + F + ' = document.createDocumentFragment();');
        emitTemplate(em, tpl, F, true);
      }, inner);
      let text = lines.join('\n');
      if (fn.type !== 'FunctionDeclaration') text = twin.kind + ' ' + twin.name + ' = ' + text + ';';
      const indent = detectLineIndent(fc.src, twin.stmt.start);
      out.push({ start: twin.stmt.end, end: twin.stmt.end, replacement: '\n' + indent + text, insert: true });
      fc.diag('converted', 'html-helper', fn,
        'helper ' + twin.binding.name + '() returns HTML: fragment-building twin ' + twin.name + '() emitted',
        { helper: twin.binding.name, twin: twin.name });
    }
  }
  return out;
}

// --- convertJsFile -----------------------------------------------------------------

function hasLabels(v) {
  const l = v && v.labels;
  if (!l) return false;
  if (l instanceof Set) return l.size > 0;
  return Array.isArray(l) && l.length > 0;
}

// Does this call run while the HTML parser is still working? True for code
// at the top level of a classic script and inside functions that are invoked
// right there (`(function () { … })()`).
function runsDuringParsing(fc, node) {
  if (fc.options.scriptKind && fc.options.scriptKind !== 'classic') return false;
  if (fc.ast.sourceType === 'module') return false;
  let cur = node;
  for (;;) {
    const fn = fc.scopes.enclosingFunction(cur);
    if (!fn) return true;
    if (fn.type === 'StaticBlock' || fn.async || fn.generator) return false;
    const l = fc.scopes.link(fn);
    const call = l && l.parent;
    if (!call || call.type !== 'CallExpression' || l.key !== 'callee') return false;
    cur = call;
  }
}

function untrustedSchemeClause(options) {
  const list = Array.isArray(options.untrustedUrlSchemes) ? options.untrustedUrlSchemes : [];
  const ok = list.map(s => String(s).toLowerCase())
    .filter(s => /^[a-z][a-z0-9+.-]*:$/.test(s) && s !== 'javascript:' && s !== 'vbscript:' &&
      s !== 'data:' && s !== 'http:' && s !== 'https:');
  if (ok.length === 0) return '';
  return ';if(' + ok.map(s => 'u.protocol===' + JSON.stringify(s)).join('||') + ')return s';
}

function helperSource(kind, name, options) {
  return RUNTIME_HELPERS[kind].code.replace(/%NAME%/g, name)
    .replace('%EXTRA%', kind === 'nav' ? untrustedSchemeClause(options) : '');
}

// convertJsFile(jsSource, trace, filename?, options?) → string
// convertJsFileDetailed(…) → { code, diagnostics }
//
// options:
//   onDiagnostic(d)       called for every diagnostic
//   reservedNames         Set of identifiers used by other files of the project
//   pageElements          { ids: { id: { tag, ns } } } from the project's pages
//   scriptKind            'classic' | 'module' | 'defer' | 'async'
//   untrustedUrlSchemes   extra schemes accepted for untrusted URLs
function convertJsFileDetailed(jsSource, trace, filename, options) {
  options = options || {};
  const carry = { blacklist: new Set() };
  let res = null;
  for (let attempt = 0; attempt < 12 && !res; attempt++) {
    try {
      res = convertJsFileOnce(jsSource, trace || {}, filename, options, carry);
    } catch (e) {
      if (!(e instanceof ConversionRetry)) throw e;
    }
  }
  if (!res) res = { code: jsSource, diagnostics: [] };
  if (typeof options.onDiagnostic === 'function') {
    for (const d of res.diagnostics) options.onDiagnostic(d);
  }
  return res;
}

function convertJsFile(jsSource, trace, filename, options) {
  return convertJsFileDetailed(jsSource, trace, filename, options).code;
}

function convertJsFileOnce(jsSource, trace, filename, options, carry) {
  const fc = createFileContext(jsSource, filename, trace, options, carry);
  if (!fc.ast || !fc.scopes) return { code: jsSource, diagnostics: [] };
  const fileTag = fc.file;
  const astCache = fc.astCache;
  const replacements = [];

  const matchesFile = loc => {
    if (!loc) return false;
    if (filename == null) return true;
    return loc.file === filename;
  };

  // Assignment / call nodes by source span.
  const nodeBySpan = new Map();
  HtmlTemplates.traverse(fc.ast, (node) => {
    if (node.type === 'AssignmentExpression' || node.type === 'CallExpression' || node.type === 'NewExpression') {
      nodeBySpan.set(node.start + ':' + node.end, node);
    }
  });
  const nodeAt = (pos, endPos) => nodeBySpan.get(pos + ':' + endPos) ||
    (jsSource[endPos - 1] === ';' ? nodeBySpan.get(pos + ':' + (endPos - 1)) : undefined) || null;

  // Runtime helpers a previous conversion put into this file are not
  // program code: nothing inside them is a conversion site.
  const helperRanges = [];
  const helperFns = new Set();
  // A value that already went through one of our URL checks
  // (`const u = __safeNav(x); if (u !== undefined) el.setAttribute("href", u)`).
  const isGuardedValue = (node) => {
    if (!node || node.type !== 'Identifier') return false;
    const b = fc.scopes.resolve(node);
    const init = b && b.initNode;
    if (!init || init.type !== 'CallExpression' || init.callee.type !== 'Identifier') return false;
    const hb = fc.scopes.resolve(init.callee);
    return !!(hb && hb.fnNode && helperFns.has(hb.fnNode));
  };
  for (const [name, b] of fc.scopes.rootScope.vars) {
    if (!b || b.kind !== 'function' || !b.fnNode) continue;
    const text = jsSource.slice(b.fnNode.start, b.fnNode.end);
    for (const kind of Object.keys(RUNTIME_HELPERS)) {
      if (name.indexOf(RUNTIME_HELPERS[kind].base) === 0 && text === helperSource(kind, name, options)) {
        helperRanges.push([b.fnNode.start, b.fnNode.end]);
        if (kind === 'nav' || kind === 'url') helperFns.add(b.fnNode);
      }
    }
  }
  const inHelper = (pos) => helperRanges.some(r => pos >= r[0] && pos < r[1]);

  // --- innerHTML / outerHTML observations from the trace -------------------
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
      traceByPos[k] = Object.assign({}, ih, { labels: (ih.labels || []).slice() });
    } else {
      if (existing.concrete !== ih.concrete || ih.concrete == null) concreteConflict.add(k);
      for (const l of ih.labels || []) if (existing.labels.indexOf(l) < 0) existing.labels.push(l);
    }
  }
  for (const k of concreteConflict) traceByPos[k].concrete = null;

  const walkedNonDom = new Set();
  for (const w of trace.walkedHtmlSites || []) {
    if (!matchesFile(w)) continue;
    const k = w.pos + ':' + w.endPos;
    if (!traceByPos[k]) walkedNonDom.add(k);
  }
  const taintedSinkSpans = new Set();
  for (const flow of trace.taintFlows || []) {
    const loc = flow && flow.sink && flow.sink.location;
    if (loc && matchesFile(loc)) taintedSinkSpans.add(loc.pos + ':' + loc.endPos);
  }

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
  const callBySpan = Object.create(null);
  for (const c of trace.calls || []) {
    if (!c || !c.site || !matchesFile(c.site)) continue;
    const eff = c.resolved && c.resolved.effect;
    if (eff && (eff.kind === 'html-write' || eff.kind === 'dom-attr-write' || eff.kind === 'code-eval')) {
      addWantedSpan(c.site);
    }
    callBySpan[c.site.pos + ':' + c.site.endPos] = c;
  }
  const syntaxBySpan = wantedSpans.size > 0
    ? HtmlTemplates.extractSyntaxSpans(jsSource, fileTag, astCache, wantedSpans)
    : Object.create(null);

  const U = fc.fixed('__u');
  const spanNode = (span) => nodeAt(span.start, span.end);
  const movable = (span) => {
    // Code moved into an arrow function must not contain await / yield.
    const n = spanNode(span);
    if (!n) return true;
    const u = HtmlTemplates.usesFunctionContext(n);
    return !(u.await || u.yield);
  };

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
    if (eff && eff.kind === 'dom-text-create') textNodeCreateSpans.add(ck);
    if (res.targetType && (res.prop === 'appendChild' || res.prop === 'append')) domAppendSpans.add(ck);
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
    fc.diag('converted', 'style-element', inj.createSpan,
      'injected <style> element converted to a constructable stylesheet (adoptedStyleSheets)',
      { sink: 'createElement("style")' });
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
    const RN = fc.fixed('__rn');
    const T = fc.fixed('__t');
    for (const a of inj.appends) {
      const parentSrc = jsSource.slice(a.parentStart, a.parentEnd).trim();
      replacements.push({
        start: a.start,
        end: a.end,
        replacement: '((' + RN + ')=>{var ' + T + '=(' + RN + '&&' + RN + '.adoptedStyleSheets)?' + RN + ':document;' +
          'if(' + T + '.adoptedStyleSheets.indexOf(' + inj.varName + ')<0)' +
          T + '.adoptedStyleSheets=' + T + '.adoptedStyleSheets.concat([' + inj.varName + ']);})' +
          '((' + parentSrc + '&&' + parentSrc + '.getRootNode)?' + parentSrc + '.getRootNode():document)',
      });
    }
  }

  // --- 1. HTML sinks → DOM construction -----------------------------------
  const sites = [];
  const siteKeys = new Set();
  for (const s of HtmlTemplates.findAllAssignments(jsSource, fileTag, astCache)) {
    if (s.kind !== 'innerHTML' && s.kind !== 'outerHTML') continue;
    if (inHelper(s.pos)) continue;
    const key = s.pos + ':' + s.endPos;
    if (siteKeys.has(key)) continue;
    siteKeys.add(key);
    if (styleOwnedInnerHtmlSpans.has(key)) continue;
    const node = nodeAt(s.pos, s.endPos);
    if (!node || node.type !== 'AssignmentExpression') continue;
    if (walkedNonDom.has(key)) {
      // Rewriting `x.innerHTML = …` into DOM calls would break a receiver
      // that is not an element (a plain object with an innerHTML field).
      fc.diag('unconverted', 'receiver-not-dom', node,
        s.kind + ' left unchanged: the analysis reached this assignment but could not show that ' +
        JSON.stringify(jsSource.slice(node.left.object.start, node.left.object.end).slice(0, 60)) +
        ' is a DOM element', { sink: s.kind });
      continue;
    }
    const ih = traceByPos[key] || null;
    sites.push({
      kind: s.kind,
      node,
      recvNode: node.left.object,
      htmlNodes: [node.right],
      op: node.operator,
      tainted: !!(ih && ih.labels && ih.labels.length > 0) || taintedSinkSpans.has(key),
      value: ih ? ih.value : null,
      concrete: ih && typeof ih.concrete === 'string' ? ih.concrete : null,
      accumulator: () => HtmlTemplates.extractTemplate(jsSource, s.pos, fileTag, astCache),
    });
  }

  // Calls: TypeDB-resolved html-write effects plus syntactic matches in code
  // the engine did not walk (excluding receivers it resolved to non-DOM).
  const walkedNonDomCallSites = new Set();
  const walkedNonDomAttrSites = new Set();
  const htmlCallKinds = new Map();
  for (const c of trace.calls || []) {
    if (!matchesFile(c.site)) continue;
    const eff = c.resolved && c.resolved.effect;
    const key = c.site.pos + ':' + c.site.endPos;
    const isHtmlCallEff = !!(eff && eff.kind === 'html-write' &&
      (eff.method === 'insertAdjacentHTML' || eff.method === 'setHTMLUnsafe' || eff.method === 'createContextualFragment'));
    if (isHtmlCallEff) htmlCallKinds.set(key, eff.method);
    else walkedNonDomCallSites.add(key);
    if (eff && eff.kind === 'html-write' && (eff.method === 'document.write' || eff.method === 'document.writeln')) {
      htmlCallKinds.set(key, eff.newline ? 'writeln' : 'write');
    }
    if (!(eff && eff.kind === 'dom-attr-write')) walkedNonDomAttrSites.add(key);
  }
  for (const ac of HtmlTemplates.findAllHtmlSinkCalls(jsSource, fileTag, astCache)) {
    const key = ac.pos + ':' + ac.endPos;
    if (htmlCallKinds.has(key) || inHelper(ac.pos)) continue;
    if (walkedNonDomCallSites.has(key)) {
      fc.diag('unconverted', 'receiver-not-dom', { start: ac.pos, end: ac.endPos },
        ac.methodName + ' left unchanged: the analysis reached this call but could not show that its receiver is a DOM node',
        { sink: ac.methodName });
      continue;
    }
    htmlCallKinds.set(key, ac.methodName);
  }
  // document.write in code the engine did not walk.
  HtmlTemplates.traverse(fc.ast, (node) => {
    if (node.type !== 'CallExpression' || !node.callee || node.callee.type !== 'MemberExpression') return;
    const m = HtmlTemplates.memberName(node.callee);
    if (m !== 'write' && m !== 'writeln') return;
    const o = node.callee.object;
    if (!o || o.type !== 'Identifier' || o.name !== 'document' || fc.scopes.resolve(o) !== null) return;
    const key = node.start + ':' + node.end;
    if (htmlCallKinds.has(key) || walkedNonDomCallSites.has(key)) return;
    htmlCallKinds.set(key, m);
  });
  for (const [key, kind] of htmlCallKinds) {
    if (siteKeys.has(key)) continue;
    siteKeys.add(key);
    const sep = key.indexOf(':');
    const pos = +key.slice(0, sep);
    if (inHelper(pos)) continue;
    const node = nodeAt(pos, +key.slice(sep + 1));
    if (!node || node.type !== 'CallExpression' || !node.callee || node.callee.type !== 'MemberExpression') continue;
    const args = node.arguments || [];
    const traced = callBySpan[key] || null;
    const site = { kind, node, recvNode: node.callee.object, htmlNodes: [], op: '=', tainted: false, concrete: null };
    if (args.some(a => a.type === 'SpreadElement')) {
      fc.diag('unconverted', 'spread-arguments', node,
        (SINK_LABEL[kind] || kind) + ' left unchanged: called with spread arguments', { sink: SINK_LABEL[kind] || kind });
      continue;
    }
    let argIdx = 0;
    if (kind === 'insertAdjacentHTML') {
      if (args.length < 2) continue;
      argIdx = 1;
      let position = HtmlTemplates.isPureStringLiteral(args[0]);
      const tp = traced && traced.args && traced.args[0];
      if (position === null && tp && tp.kind === 'concrete' && typeof tp.value === 'string' &&
          HtmlTemplates.isPureExpr(args[0])) position = tp.value;
      position = typeof position === 'string' ? position.toLowerCase() : null;
      site.position = ['beforebegin', 'afterbegin', 'beforeend', 'afterend'].indexOf(position) >= 0 ? position : null;
      site.htmlNodes = [args[1]];
    } else if (kind === 'write' || kind === 'writeln') {
      site.recvNode = null;
      site.htmlNodes = args.slice();
      site.duringParsing = runsDuringParsing(fc, node);
      if (args.length === 0) continue;
    } else {
      if (args.length < 1) continue;
      site.htmlNodes = [args[0]];
    }
    if (traced && traced.args) {
      for (let i = (kind === 'insertAdjacentHTML' ? 1 : 0); i < traced.args.length; i++) {
        if (hasLabels(traced.args[i])) site.tainted = true;
      }
      const ha = traced.args[argIdx];
      if (site.htmlNodes.length === 1) site.value = ha || null;
      if (site.htmlNodes.length === 1 && ha && ha.kind === 'concrete' && typeof ha.value === 'string') {
        site.concrete = ha.value;
      }
    }
    if (taintedSinkSpans.has(key)) site.tainted = true;
    site.accumulator = site.htmlNodes.length === 1
      ? () => HtmlTemplates.extractCallArgTemplate(jsSource, pos, argIdx, fileTag, astCache)
      : null;
    sites.push(site);
  }

  const siteReplacements = [];
  for (const site of sites) {
    const html0 = site.htmlNodes[0];
    const accumCandidate = site.accumulator && html0 &&
      (html0.type === 'Identifier' || html0.type === 'CallExpression' ||
       html0.type === 'BinaryExpression' || html0.type === 'TemplateLiteral');
    site.tmpl = null;
    if (accumCandidate) {
      let tmpl = null;
      try { tmpl = site.accumulator(); } catch (_) { tmpl = null; }
      const multi = tmpl && (tmpl.kind === 'loop' || tmpl.kind === 'switch' ||
        (tmpl.kind === 'branch' && !tmpl.singleSite) ||
        (tmpl.kind === 'map-loop' && (tmpl.multiStmt || tmpl.accName)));
      if (multi && tmpl.rangeStart != null) site.tmpl = tmpl;
    }
    site.order = site.tmpl ? Math.min(site.tmpl.rangeStart, site.node.start) : site.node.start;
  }
  // Innermost first: a sink inside a callback, a loop body or an
  // interpolated expression is converted before the code around it.
  sites.sort((a, b) => (b.order - a.order) || (a.node.end - b.node.end));
  const writeSites = [];
  for (const site of sites) {
    let rep = null;
    const mark = fc.diagnostics.length;
    if (site.tmpl) rep = convertAccumulatorSite(fc, site, site.tmpl);
    if (!rep) rep = convertSinkSite(fc, site);
    if (rep) {
      replacements.push(rep);
      siteReplacements.push(rep);
      fc.innerReps.push(rep);
    }
    if ((site.kind === 'write' || site.kind === 'writeln') && site.duringParsing) {
      writeSites.push({ site, rep, diags: fc.diagnostics.slice(mark) });
    }
  }
  // document.write calls that run during parsing share the parser's
  // insertion point. A call left as it is may leave an element open (or run
  // a script), and content built with DOM calls would then land in the wrong
  // place — so within one script either all of them are converted or none.
  if (writeSites.some(w => !w.rep) && writeSites.some(w => w.rep)) {
    for (const w of writeSites) {
      if (!w.rep) continue;
      for (const list of [replacements, siteReplacements, fc.innerReps]) {
        const at = list.indexOf(w.rep);
        if (at >= 0) list.splice(at, 1);
      }
      for (const d of w.diags) {
        const at = fc.diagnostics.indexOf(d);
        if (at >= 0) fc.diagnostics.splice(at, 1);
      }
      fc.diag('unconverted', 'write-mixed', w.site.node,
        (SINK_LABEL[w.site.kind]) + ' left unchanged: another document.write in this script cannot be converted, ' +
        'and converting only some of them would change where their output lands',
        { sink: SINK_LABEL[w.site.kind] });
    }
    fc.dropHelper('write');
  }

  // Recognised HTML sinks this converter has no model for.
  HtmlTemplates.traverse(fc.ast, (node) => {
    if (inHelper(node.start)) return false;
    if (node.type === 'CallExpression' && node.callee && node.callee.type === 'MemberExpression' &&
        !node.callee.computed && node.callee.property.name === 'html' && node.arguments.length === 1 &&
        !HtmlTemplates.isFunctionNode(node.arguments[0])) {
      const lit = HtmlTemplates.isPureStringLiteral(node.arguments[0]);
      if (lit === null || /[<&]/.test(lit)) {
        fc.diag('unconverted', 'library-html-call', node,
          '.html(…) call left unchanged: library HTML sink (the receiver is not a DOM node the converter can rewrite)',
          { sink: '.html()' });
      }
    }
    if (node.type === 'AssignmentExpression' && node.left && node.left.type === 'MemberExpression' &&
        node.left.computed) {
      const m = HtmlTemplates.memberName(node.left);
      if (m === 'innerHTML' || m === 'outerHTML') {
        fc.diag('unconverted', 'computed-property', node,
          m + ' written through a computed property access was left unchanged', { sink: m });
      }
    }
  });

  // --- 2. Tainted navigation / URL / setAttribute / srcdoc / script sinks -
  const handledSinkSpans = new Set();
  const NAV = () => fc.helper('nav');
  const guardIife = (valueExpr, action, span, wantValue) => {
    // `action(U)` is the original sink applied to the checked URL.
    if (wantValue) {
      const V = fc.fixed('__v');
      return '(()=>{var ' + V + '=' + valueExpr + ',' + U + '=' + NAV() + '(' + V + ');if(' + U + '!==undefined)' +
        action(U) + ';return ' + V + '})()';
    }
    return '(()=>{var ' + U + '=' + NAV() + '(' + valueExpr + ');if(' + U + '!==undefined)' + action(U) + '})()';
  };
  const guardDiag = (span, what) => {
    fc.diag('url-guarded', 'untrusted-url', span,
      what + ': untrusted URL is only used when its scheme is http: or https:' +
      (untrustedSchemeClause(options) ? ' (or an extra scheme from options.untrustedUrlSchemes)' : '') +
      '; other URLs are rejected with a console warning',
      { sink: what });
  };
  for (const flow of trace.taintFlows || []) {
    if (!matchesFile(flow.sink && flow.sink.location)) continue;
    if (!flow.sink) continue;
    const spanKey = flow.sink.location.pos + ':' + flow.sink.location.endPos;
    if (handledSinkSpans.has(spanKey) || inHelper(flow.sink.location.pos)) continue;
    const span = { start: flow.sink.location.pos, end: flow.sink.location.endPos };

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
    if (!syn) {
      fc.diag('unconverted', 'unsupported-sink-syntax', span,
        'untrusted data reaches ' + (sinkProp || sinkKind) + ' in a syntactic form the converter does not rewrite',
        { sink: sinkProp || sinkKind });
      continue;
    }
    const isAssign = syn.kind === 'assign' && syn.operator === '=';
    const isCall = syn.kind === 'call';

    // Case 2a-block: tainted `iframe.srcdoc = expr`, `iframe.setAttribute("srcdoc", expr)`,
    // or `script.textContent = expr`.
    if ((isTaintedSrcdoc && (isAssign || isCall)) || (isTaintedScriptBody && isAssign)) {
      handledSinkSpans.add(spanKey);
      replacements.push({
        start: span.start,
        end: span.end,
        replacement: isTaintedSrcdoc
          ? '/* [blocked: unsafe dynamic srcdoc] */ void 0'
          : '/* [blocked: unsafe dynamic script body] */ void 0',
      });
      fc.diag('blocked', isTaintedSrcdoc ? 'srcdoc' : 'script-body', span,
        isTaintedSrcdoc ? 'untrusted srcdoc document removed' : 'untrusted script text removed',
        { sink: sinkProp });
      continue;
    }

    // Case 2a: `el.setAttribute(attr, val)` / `el.setAttributeNS(ns, attr, val)`
    if (isCall && syn.receiver && (syn.method === 'setAttribute' || syn.method === 'setAttributeNS')) {
      const recv = jsSource.slice(syn.receiver.start, syn.receiver.end).trim();
      const method = syn.method;
      const isNS = method === 'setAttributeNS';
      const args = (syn.args || []).map(a => jsSource.slice(a.start, a.end).trim());
      const valIdx = isNS ? 2 : 1;
      const callNode = spanNode(span);
      if (!isEventSetAttr && callNode && callNode.arguments && isGuardedValue(callNode.arguments[valIdx])) continue;
      if (args.length > valIdx) {
        if (isEventSetAttr) {
          handledSinkSpans.add(spanKey);
          replacements.push({
            start: span.start,
            end: span.end,
            replacement: '/* [blocked: unsafe ' + method + ' event handler] */ void 0',
          });
          fc.diag('blocked', 'inline-handler', span, 'untrusted event-handler attribute removed', { sink: method });
          continue;
        }
        if (!movable(span)) {
          fc.diag('unconverted', 'await-in-expression', span, method + ' with untrusted URL left unchanged: contains await/yield', { sink: method });
          continue;
        }
        const prefixArgs = args.slice(0, valIdx).join(', ');
        const valExpr = args[valIdx];
        const restArgs = args.length > valIdx + 1 ? ', ' + args.slice(valIdx + 1).join(', ') : '';
        handledSinkSpans.add(spanKey);
        replacements.push({
          start: span.start,
          end: span.end,
          replacement: guardIife(valExpr, u => recv + '.' + method + '(' + prefixArgs + ',' + u + restArgs + ')', span, false),
        });
        guardDiag(span, method);
        continue;
      }
    }

    // Case 2b: call-based navigation (`location.assign(x)`, `location.replace(x)`,
    // `navigation.navigate(x)`, `window.open(x, ...)`, `open(x, ...)`).
    if (isNav && isCall && syn.callee && syn.args && syn.args.length >= 1) {
      if (!movable(span)) {
        fc.diag('unconverted', 'await-in-expression', span, 'navigation call left unchanged: contains await/yield', { sink: sinkProp });
        continue;
      }
      const calleeText = jsSource.slice(syn.callee.start, syn.callee.end).trim();
      const args = syn.args.map(a => jsSource.slice(a.start, a.end).trim());
      const urlArg = args[0];
      const tailArgs = args.length > 1 ? ', ' + args.slice(1).join(', ') : '';
      handledSinkSpans.add(spanKey);
      replacements.push({
        start: span.start,
        end: span.end,
        replacement: guardIife(urlArg, u => calleeText + '(' + u + tailArgs + ')', span, false),
      });
      guardDiag(span, calleeText);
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
      if (!movable(span)) {
        fc.diag('unconverted', 'await-in-expression', span, 'URL assignment left unchanged: contains await/yield', { sink: target });
        continue;
      }
      handledSinkSpans.add(spanKey);
      const n = spanNode(span);
      const wantValue = !!n && fc.scopes.link(n) && isValueUsed(fc, n);
      replacements.push({
        start: span.start,
        end: span.end,
        replacement: guardIife(rhs, u => target + '=' + u, span, wantValue),
      });
      guardDiag(span, target);
    }
  }

  // --- 3. eval / Function / timers / setAttribute (TypeDB-resolved) --------
  const E_VAR = fc.fixed('__e');
  for (const c of trace.calls || []) {
    if (!matchesFile(c.site)) continue;
    const eff = c.resolved && c.resolved.effect;
    if (!eff || inHelper(c.site.pos)) continue;
    const span = { start: c.site.pos, end: c.site.endPos };
    const isEval = eff.kind === 'code-eval' && eff.form === 'eval';
    const isFunctionCtor = eff.kind === 'code-eval' && eff.form === 'function-ctor';
    const timerName = (eff.kind === 'code-eval' && eff.form === 'timer') ? eff.timerName : null;
    const isSetAttr = eff.kind === 'dom-attr-write' && !eff.ns;
    const isSetAttrNS = eff.kind === 'dom-attr-write' && !!eff.ns;

    if (isEval) {
      const arg0 = c.args[0];
      if (arg0 && arg0.kind === 'concrete' && typeof arg0.value === 'string') {
        fc.diag('unconverted', 'static-eval', span,
          'eval of a constant string left unchanged: it still needs \'unsafe-eval\' under a Content-Security-Policy',
          { sink: 'eval' });
        continue;
      }
      replacements.push({
        start: c.site.pos,
        end: c.site.endPos,
        replacement: '/* [blocked: eval with dynamic argument] */ void 0',
      });
      fc.diag('blocked', 'eval', span, 'eval with a dynamic argument removed (evaluates to undefined)', { sink: 'eval' });
      continue;
    }
    if (isFunctionCtor) {
      const anyDynamic = (c.args || []).some(a => !a || a.kind !== 'concrete' || typeof a.value !== 'string');
      if (!anyDynamic) {
        fc.diag('unconverted', 'static-function-constructor', span,
          'Function constructor with constant source left unchanged: it still needs \'unsafe-eval\'',
          { sink: 'Function' });
        continue;
      }
      replacements.push({
        start: c.site.pos,
        end: c.site.endPos,
        replacement: '/* [blocked: Function constructor with dynamic argument] */ (function(){})',
      });
      fc.diag('blocked', 'function-constructor', span,
        'Function constructor with a dynamic argument replaced by an empty function', { sink: 'Function' });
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
        hasLabels(arg0)
      ));
      if (isStringOrTaintedCode) {
        replacements.push({
          start: c.site.pos,
          end: c.site.endPos,
          replacement: '/* [blocked: ' + timerName + ' with string/tainted code argument] */ 0',
        });
        fc.diag('blocked', 'timer-string', span,
          timerName + ' with a code string removed (the timer is not scheduled)', { sink: timerName });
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
          fc.diag('blocked', attrName === 'srcdoc' ? 'srcdoc' : 'inline-handler', span,
            method + '(' + JSON.stringify(attrName) + ', …) removed', { sink: method, attribute: attrName });
          continue;
        }
        if (attrName === 'style') {
          const synSet = syntaxBySpan[spanKey] || null;
          if (synSet && synSet.kind === 'call' && synSet.receiver && synSet.args && synSet.args.length > valIdx &&
              movable(span)) {
            const recv = jsSource.slice(synSet.receiver.start, synSet.receiver.end).trim();
            const valExpr = jsSource.slice(synSet.args[valIdx].start, synSet.args[valIdx].end).trim();
            const concreteStyle = (valArg && valArg.kind === 'concrete' && typeof valArg.value === 'string')
              ? valArg.value : null;
            handledSinkSpans.add(spanKey);
            replacements.push({
              start: c.site.pos,
              end: c.site.endPos,
              replacement: emitStyleSetAttrReplacement(recv, valExpr, concreteStyle, E_VAR),
            });
            fc.diag('converted', 'style-attribute', span,
              method + '("style", …) converted to CSSOM calls', { sink: method });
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
              fc.diag('blocked', 'script-url', span, method + ' of a script-scheme URL removed',
                { sink: method, attribute: attrName });
            }
            continue;
          }
          // Tainted URL value on an untyped receiver: wrap in the scheme guard.
          const callNode = nodeAt(c.site.pos, c.site.endPos);
          if (hasLabels(valArg) && !(callNode && callNode.arguments && isGuardedValue(callNode.arguments[valIdx]))) {
            const synSet = syntaxBySpan[spanKey] || null;
            if (synSet && synSet.kind === 'call' && synSet.receiver && synSet.args && synSet.args.length > valIdx &&
                movable(span)) {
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
                replacement: guardIife(argTexts[valIdx],
                  u => recv + '.' + method + '(' + prefixArgs + ',' + u + restArgs + ')', span, false),
              });
              guardDiag(span, method);
              continue;
            }
          }
        }
      }
    }
  }
  // eval / Function in code the engine did not walk.
  HtmlTemplates.traverse(fc.ast, (node) => {
    if (inHelper(node.start)) return false;
    if (node.type !== 'CallExpression' && node.type !== 'NewExpression') return;
    const cal = node.callee;
    if (!cal || cal.type !== 'Identifier' || (cal.name !== 'eval' && cal.name !== 'Function')) return;
    if (fc.scopes.resolve(cal) !== null) return;
    if (node.type === 'NewExpression' && cal.name !== 'Function') return;
    if (callBySpan[node.start + ':' + node.end]) return;
    fc.diag('unconverted', 'unanalysed-code-evaluation', node,
      cal.name + ' call in code the analysis did not reach was left unchanged', { sink: cal.name });
  });

  // --- 3b. Uncalled/exported `el.setAttribute('style', ...)` fallback ---
  // Rewrite `setAttribute('style', ...)` / `setAttributeNS(ns, 'style', ...)`
  // inside uncalled helper functions as well (skipping walked non-DOM objects).
  const astStyleAttrs = HtmlTemplates.findAllStyleSetAttrCalls(jsSource, fileTag, astCache);
  for (const sc of astStyleAttrs) {
    const key = sc.pos + ':' + sc.endPos;
    if (handledSinkSpans.has(key) || walkedNonDomAttrSites.has(key) || inHelper(sc.pos)) continue;
    const syn = sc.syntax;
    if (!syn || !syn.receiver || !syn.args || syn.args.length <= sc.valIdx) continue;
    if (!movable({ start: sc.pos, end: sc.endPos })) continue;
    const recv = jsSource.slice(syn.receiver.start, syn.receiver.end).trim();
    const valExpr = jsSource.slice(syn.args[sc.valIdx].start, syn.args[sc.valIdx].end).trim();
    handledSinkSpans.add(key);
    replacements.push({
      start: sc.pos,
      end: sc.endPos,
      replacement: emitStyleSetAttrReplacement(recv, valExpr, sc.valLit, E_VAR),
    });
    fc.diag('converted', 'style-attribute', { start: sc.pos, end: sc.endPos },
      'setAttribute("style", …) converted to CSSOM calls', { sink: 'setAttribute' });
  }

  // Composition checks that had to wait for a helper twin to be complete.
  for (const chk of fc.deferredChecks) {
    const twin = chk.twin;
    let bad = twin.state !== 'done';
    if (!bad) {
      let alts = twin.skels;
      if (chk.loop) {
        alts = alts.slice();
        for (const a of twin.skels) { alts.push(a + a); for (const b of twin.skels) if (a !== b) alts.push(a + b); }
      }
      bad = composeCheck(chk.K, chk.skel, chk.index, alts, chk.chain) !== null;
    }
    if (bad && !carry.blacklist.has(twin.fn)) {
      carry.blacklist.add(twin.fn);
      throw new ConversionRetry('deferred helper check failed');
    }
  }

  // --- Prune overlaps keeping OUTER / earlier spans, then apply -----------
  replacements.sort((a, b) => (a.start - b.start) || (b.end - a.end));
  const pruned = [];
  let lastEnd = -1;
  for (const r of replacements) {
    if (r.start < lastEnd) {
      // A converted sink nested inside another rewritten range survives only
      // if the outer rewrite copied it.
      const outer = pruned[pruned.length - 1];
      if (r.site && !(outer && outer.replacement.indexOf(r.replacement) >= 0)) dropSiteDiagnostics(fc, r);
      continue;
    }
    pruned.push(r);
    lastEnd = r.end;
  }
  const inserts = twinInsertions(fc, siteReplacements.filter(r => pruned.indexOf(r) >= 0));
  for (const ins of inserts) {
    const swallowed = pruned.some(r => ins.start > r.start && ins.start < r.end);
    if (swallowed) {
      // The helper's declaration lies inside a rewritten range.
      for (const [fn] of fc.twins) {
        if (fn.end <= ins.start && ins.start - fn.end < 4096) carry.blacklist.add(fn);
      }
      throw new ConversionRetry('helper declaration was rewritten');
    }
  }

  // Runtime helpers go after the directive prologue so `"use strict"` stays
  // a directive.
  const used = fc.usedHelpers();
  const helperKinds = Object.keys(RUNTIME_HELPERS).filter(k => used[k]);
  let prologueEnd = 0;
  for (const st of fc.ast.body || []) {
    if (st.type === 'ExpressionStatement' && st.expression && st.expression.type === 'Literal' &&
        typeof st.expression.value === 'string') {
      prologueEnd = st.end;
      continue;
    }
    break;
  }
  fc.diagnostics.sort((a, b) => (a.start - b.start) || (a.end - b.end));
  if (pruned.length === 0 && inserts.length === 0) {
    return { code: jsSource, diagnostics: fc.diagnostics };
  }

  const edits = pruned.concat(inserts).sort((a, b) => (a.start - b.start) || (a.end - b.end));
  let result = '';
  let cursor = 0;
  for (const r of edits) {
    if (r.start < cursor) continue;
    result += jsSource.slice(cursor, r.start) + r.replacement;
    cursor = r.end;
    // A statement-level block needs no terminator of its own.
    if (!r.insert && r.replacement.endsWith(';') && jsSource[cursor] === ';') cursor++;
  }
  result += jsSource.slice(cursor);

  if (helperKinds.length > 0) {
    const text = helperKinds.map(k => helperSource(k, used[k], options)).join('\n');
    if (prologueEnd > 0) {
      // Offsets before the prologue end are unchanged by the edits above.
      result = result.slice(0, prologueEnd) + '\n' + text + result.slice(prologueEnd);
    } else {
      result = text + '\n' + result;
    }
  }
  return { code: result, diagnostics: fc.diagnostics };
}

function dropSiteDiagnostics(fc, rep) {
  for (let i = fc.diagnostics.length - 1; i >= 0; i--) {
    const d = fc.diagnostics[i];
    if (d.kind === 'converted' && d.code === 'html-sink' && d.start >= rep.start && d.end <= rep.end) {
      d.kind = 'unconverted';
      d.code = 'nested-in-rewritten-code';
      d.message = (d.detail && d.detail.sink ? d.detail.sink : 'sink') +
        ' left unchanged: it sits inside another expression that was rewritten';
    }
  }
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
// convertProjectDetailed(files, options?) → { files, diagnostics }
// convertProject(files, options?)         → files (with a non-enumerable
//                                           `diagnostics` property)
//
// `files` maps every changed or generated path to its new content.
// `diagnostics` lists, per site, what was converted and how, every
// deliberate behaviour change, and every recognised sink left unchanged.
async function convertProject(files, options) {
  const res = await convertProjectDetailed(files, options);
  Object.defineProperty(res.files, 'diagnostics', {
    value: res.diagnostics, enumerable: false, writable: true, configurable: true,
  });
  return res.files;
}

// Elements with an id, per page: { id: { tag, ns } }. Ids that occur twice
// with different element types are dropped.
function collectPageElements(htmlSource, into) {
  let foreign = [];
  for (const tok of html.tokenize(htmlSource)) {
    if (tok.type === 'end') {
      if (foreign.length && foreign[foreign.length - 1] === tok.tagName) foreign.pop();
      continue;
    }
    if (tok.type !== 'start' && tok.type !== 'self') continue;
    const ns = foreign.length ? (foreign[0] === 'svg' ? SVG_NS : MATHML_NS)
      : (tok.tagName === 'svg' ? SVG_NS : (tok.tagName === 'math' ? MATHML_NS : null));
    if (tok.type === 'start' && (tok.tagName === 'svg' || tok.tagName === 'math')) foreign.push(tok.tagName);
    const idAttr = (tok.attrs || []).find(a => a.name === 'id');
    if (!idAttr || !idAttr.value) continue;
    const info = { tag: tok.tagName, ns };
    if (Object.prototype.hasOwnProperty.call(into, idAttr.value)) {
      const prev = into[idAttr.value];
      if (prev && (prev.tag !== info.tag || prev.ns !== info.ns)) into[idAttr.value] = null;
    } else {
      into[idAttr.value] = info;
    }
  }
  return into;
}

// emitDomCalls(fragment, receiverExpr) — statements that append the parsed
// static tree `fragment` (an HtmlNode from `html.parse`) to `receiverExpr`.
// Kept for callers that already hold a parsed tree; the tree is emitted as
// is, without the tree-construction checks convertJsFile applies.
function emitDomCalls(rootNode, receiverExpr) {
  if (!rootNode) return '';
  const src = html.serialize(rootNode);
  const tpl = buildTemplate({ staticEnv: null }, src === '' ? [] : [{ k: 'lit', value: src }],
    { chain: [], tainted: false, sub: false, coerce: 'value', scripts: 'inert', lenient: true });
  if (tpl.fail) return '';
  const names = new Set();
  const fake = {
    src: '', diagnostics: [], isFree: (n) => !names.has(n), fixed: (b) => b,
    helper: (k) => RUNTIME_HELPERS[k].base, diag() {}, text: () => '', scopes: null,
  };
  const E = createEmitter(fake, { rootCtx: receiverExpr, sinkName: 'innerHTML' });
  emitTemplate(E, tpl, receiverExpr, true);
  return E.lines.join('\n');
}

async function convertProjectDetailed(files, options) {
  options = options || {};
  const output = {};
  const diagnostics = [];
  const report = (d) => {
    diagnostics.push(d);
    if (typeof options.onDiagnostic === 'function') options.onDiagnostic(d);
  };
  const scriptKinds = Object.create(null);     // js path → 'classic' | 'module' | 'defer' | 'async'
  const pageIds = Object.create(null);         // page → { id: { tag, ns } }
  const noteScriptKind = (p, kind) => {
    if (!scriptKinds[p] || scriptKinds[p] === 'classic') scriptKinds[p] = kind;
  };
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
    for (const d of result.diagnostics || []) report(d);
    pageIds[page] = collectPageElements(files[page], Object.create(null));
    let anyChange = false;
    if (result.handlers) {
      output[result.handlers.name] = result.handlers.content;
      pendingJs[result.handlers.name] = result.handlers.content;
      generatedJs.add(result.handlers.name);
      usedPaths.add(result.handlers.name);
      if (result.handlers.styleOnly) styleOnlyJs.add(result.handlers.name);
      anyChange = true;
    }
    if (result.early) {
      output[result.early.name] = result.early.content;
      usedPaths.add(result.early.name);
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
      if (resolved) {
        noteScriptKind(resolved, isModuleScriptTag(tok.attrs) ? 'module'
          : ((tok.attrs || []).some(a => a.name === 'async') ? 'async'
            : ((tok.attrs || []).some(a => a.name === 'defer') ? 'defer' : 'classic')));
      }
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

  // Identifiers of every script in the project: generated helper and
  // temporary names avoid all of them, because classic scripts share one
  // global scope.
  const reservedNames = new Set();
  for (const p of Object.keys(pendingJs)) {
    try {
      const sc = HtmlTemplates.analyzeScopes(HtmlTemplates.parseAst(pendingJs[p], p, null));
      for (const [name, b] of sc.rootScope.vars) { if (b) reservedNames.add(name); }
      for (const name of sc.unresolved.keys()) reservedNames.add(name);
    } catch (_) { /* unparsable file: nothing to reserve */ }
  }
  const mergedIds = Object.create(null);
  for (const hp of htmlPaths) {
    for (const id of Object.keys(pageIds[hp] || {})) {
      const info = pageIds[hp][id];
      if (!Object.prototype.hasOwnProperty.call(mergedIds, id)) mergedIds[id] = info;
      else if (!info || !mergedIds[id] || mergedIds[id].tag !== info.tag || mergedIds[id].ns !== info.ns) mergedIds[id] = null;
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
      const converted = convertJsFileDetailed(src, trace, jsPath, {
        reservedNames,
        pageElements: { ids: project.page ? (pageIds[project.page] || mergedIds) : mergedIds },
        scriptKind: scriptKinds[jsPath] || (htmlPaths.length > 0 && !project.page ? null : 'classic'),
        untrustedUrlSchemes: options.untrustedUrlSchemes,
      });
      for (const d of converted.diagnostics) report(d);
      const rewritten = converted.code;
      if (rewritten !== src) {
        currentJs[jsPath] = rewritten;
        output[jsPath] = rewritten;
      }
    }
  }

  return { files: output, diagnostics };
}

module.exports = {
  convertProject,
  convertProjectDetailed,
  convertHtmlMarkup,
  convertJsFile,
  convertJsFileDetailed,
  parseStyleDecls,
  emitDomCalls,
};
