// html.js — HTML tokenizer, tree builder and source-preserving serializers
//
// This module implements the parsing algorithm of the WHATWG HTML
// Standard (https://html.spec.whatwg.org/multipage/parsing.html):
//
//   * Tokenization, including RCDATA / RAWTEXT / PLAINTEXT, the
//     script-data escaped and double-escaped states, CDATA sections
//     (foreign content only), bogus comments, DOCTYPEs, duplicate
//     attribute removal and character references (the complete named
//     table, legacy semicolon-less names, the attribute-value
//     exception, numeric references and the Windows-1252 remapping).
//   * Tree construction: every insertion mode, the stack of open
//     elements with its scope queries, the list of active formatting
//     elements (Noah's Ark clause, reconstruction, adoption agency),
//     foster parenting, templates, foreign content (SVG / MathML,
//     integration points, breakout tags) and the fragment case.
//
// The two stages are run together, exactly as the standard requires:
// the tokenizer's state after a start tag (and whether `<![CDATA[` is
// a CDATA section) is decided by the tree builder, never by the tag
// name alone. `tokenize()` therefore runs the tree builder too and
// simply discards the tree.
//
// Scripting is assumed to be ENABLED (the case being analysed), so
// `<noscript>` content is raw text.
//
// Deliberate choices where the living standard and deployed parsers
// differ (see the notes next to the code):
//
//   * `<select>` follows the current standard (no "in select"
//     insertion mode; `select` is a scope boundary).
//   * `<?target ...>` is tokenized as a comment token (`bogus: true`)
//     ending at the first `>`. The standard now creates a processing
//     instruction node for most targets; the extent of the construct
//     is identical and neither form creates elements.
//
// ---------------------------------------------------------------------
// API
// ---------------------------------------------------------------------
//
//   tokenize(src, options?)   → Token[]
//   parse(src, options?)      → HtmlNode (a `fragment` root)
//   serialize(node)           → string   (HTML fragment serialization)
//   serializeTokens(tokens, options?) → string
//   endState(src, options?)   → the tokenizer state after `src`
//   decodeEntities(s, inAttribute?) → string
//   urlScheme(value) / isJavascriptUrl(value) / javascriptUrlBody(value)
//   sniffHtml(text)           → boolean
//
// options.context selects the parsing context:
//
//   '#document'       parse as a complete document (the tree gets the
//                     implied html / head / body elements);
//   'div', 'tbody', … parse as a fragment, as `element.innerHTML = src`
//                     does for an HTML element with that tag name
//                     (`'svg'` and `'math'` denote the SVG / MathML
//                     root elements);
//   { tag, namespace?: 'html' | 'svg' | 'mathml', attrs?: {…},
//     insideForm?: boolean }
//                     a fragment context given explicitly (`attrs`
//                     matters for MathML annotation-xml; `insideForm`
//                     says the element has a <form> ancestor);
//   undefined / 'auto'
//                     inferred from the first tag of the input, the way
//                     DOM libraries pick a wrapper: a DOCTYPE or
//                     html / head / body / frameset tag selects
//                     '#document'; tr → tbody; td / th → tr;
//                     tbody / thead / tfoot / caption / colgroup →
//                     table; col → colgroup; frame → frameset;
//                     anything else → div.
//
// Tokens (every token also has `start`, `end` and `src`, the exact
// source text it covers; the tokens partition the input):
//
//   { type: 'text', value, raw?, rcdata?, rawTag? }
//       `raw: true`  — the content of a text-only element (script,
//                      style, title, textarea, xmp, iframe, noembed,
//                      noframes, noscript, plaintext in HTML): not
//                      markup. `rawTag` names the element.
//       `rcdata: true` — additionally set for `<title>` / `<textarea>`,
//                      whose content is entity-decoded; all other raw
//                      text is taken literally.
//   { type: 'start' | 'self', tagName, tagRaw, attrs, … }
//       `attrs` is `[{ name, nameRaw, value, quoted, boolean }]` with
//       duplicates already removed (the first occurrence wins, as the
//       standard requires); the dropped ones are in `droppedAttrs`.
//       `type` is 'self' for a tag written with a trailing `/>`
//       (`selfClosing: true`). The slash only closes void and foreign
//       elements; on any other HTML element it is ignored and the
//       element stays open, which is flagged `slashIgnored: true`.
//       A start tag that puts the tokenizer into a text-only state
//       (`<script/>`, `<title/>` … in HTML) is always 'start'.
//       Annotations from tree construction:
//         ns: 'svg' | 'mathml'  element is in that namespace;
//         ignored: true         the tag was dropped by the tree builder
//                               (no element was created);
//         merged: true          a repeated <html> / <body> tag whose
//                               attributes were merged into the
//                               existing element; attributes that were
//                               already present carry `ignored: true`;
//         inert: true           the element is inside `<template>`
//                               contents (not part of the document,
//                               never executed).
//   { type: 'end', tagName, tagRaw }
//   { type: 'comment', value, bogus? }
//   { type: 'doctype', value, name, publicId, systemId, forceQuirks }
//   { type: 'cdata', value }     (foreign content only)
//   { type: 'ignored', kind }    source text that produces no token in
//       the standard: `</>` (kind 'empty-end-tag') and a tag cut off
//       by the end of input (kind 'eof-in-tag', with `partial`:
//       { end, tagName, tagRaw, attrs, stoppedIn, attr } describing
//       what had been read — see `endState`).
//
// Tree nodes:
//
//   { type: 'fragment', children, loc, context }
//       `context` is the parsing context that was used, in the form
//       options.context accepts.
//   { type: 'element', tag, tagRaw, attrs, attrList, children, loc,
//     namespace?: 'svg' | 'mathml', name?, implied? }
//       `tag` is the lowercase tag name; foreign elements also carry
//       `name`, the case-adjusted name (`foreignObject`). `attrs` is a
//       prototype-less map; `attrList` the ordered attribute objects
//       (shared with the token; `adjustedName` is set where the
//       standard fixes the case, e.g. `viewBox`). The contents of a
//       `<template>` are its `children`.
//   { type: 'text', value, loc } | { type: 'comment', value, loc }
//   { type: 'doctype', value, name, publicId, systemId, loc }
//
// Everything is iterative; nesting depth is limited only by memory.
// Tokenizing and tree building take time linear in the input plus the
// size of the tree the standard requires (see the notes on the stack
// of open elements below).

'use strict';

const ENTITY_DATA = require('./html-entities.js');

// --- Element classes -----------------------------------------------------

// Void elements per the HTML Standard. Checked lowercase.
const VOID_ELEMENTS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img',
  'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

// Elements the fragment serialization algorithm also writes without an
// end tag.
const SERIALIZE_AS_VOID = new Set([
  'basefont', 'bgsound', 'frame', 'keygen',
]);

// HTML elements whose content the tokenizer does not treat as markup
// (when scripting is enabled). Only meaningful for elements in the HTML
// namespace: inside SVG / MathML these names are ordinary elements.
const RCDATA_ELEMENTS = new Set(['textarea', 'title']);
const RAWTEXT_ELEMENTS = new Set([
  'script', 'style', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript',
  'plaintext',
]);
// Union of the two, kept under its historical name.
const RAW_TEXT_ELEMENTS = new Set([...RAWTEXT_ELEMENTS, ...RCDATA_ELEMENTS]);

const NS_HTML = 'html';
const NS_SVG = 'svg';
const NS_MATHML = 'mathml';

// --- Character classes ---------------------------------------------------

function isAsciiAlpha(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}
function isAsciiAlnum(code) {
  return (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122);
}
// Tokenizer whitespace: TAB, LF, FF, SPACE — and CR, which the input
// stream preprocessing turns into LF before the tokenizer sees it.
function isWs(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12;
}
function isTagNameEnd(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 ||
    code === 47 /* / */ || code === 62 /* > */;
}

const UPPER_RE = /[A-Z]/;
const UPPER_RE_G = /[A-Z]/g;
function lowerChar(c) { return String.fromCharCode(c.charCodeAt(0) + 32); }
// ASCII-only lowercasing: `String.prototype.toLowerCase` also maps
// non-ASCII characters (U+212A KELVIN SIGN → `k`), which the standard
// does not.
function asciiLower(s) {
  return UPPER_RE.test(s) ? s.replace(UPPER_RE_G, lowerChar) : s;
}

const NON_WS_RE = /[^\t\n\f\r ]/;
const NON_WS_RE_G = /[^\t\n\f\r ]+/g;
const NUL_RE_G = /\0/g;
const CR_RE_G = /\r\n?/g;

function normalizeNewlines(s) {
  return s.indexOf('\r') >= 0 ? s.replace(CR_RE_G, '\n') : s;
}
function replaceNul(s) {
  return s.indexOf('\0') >= 0 ? s.replace(NUL_RE_G, '\uFFFD') : s;
}
function leadingWsLength(s) {
  let k = 0;
  while (k < s.length && isWs(s.charCodeAt(k))) k++;
  return k;
}

// --- Character references ------------------------------------------------

// name → replacement, for every name in the standard's table (without
// the leading `&` and trailing `;`).
const ENTITY_MAP = new Map();
// The legacy names that are also recognised without a semicolon.
const LEGACY_ENTITY_MAP = new Map();
let legacyMaxLength = 0;
let legacyMinLength = Infinity;

(function loadEntityTable() {
  function add(nameField, value) {
    let name = nameField;
    if (name.charCodeAt(name.length - 1) === 33 /* ! */) {
      name = name.slice(0, -1);
      LEGACY_ENTITY_MAP.set(name, value);
      if (name.length > legacyMaxLength) legacyMaxLength = name.length;
      if (name.length < legacyMinLength) legacyMinLength = name.length;
    }
    ENTITY_MAP.set(name, value);
  }
  let cp = 0;
  for (const group of ENTITY_DATA.SINGLE.split(',')) {
    const colon = group.indexOf(':');
    cp += parseInt(group.slice(0, colon), 36);
    const value = String.fromCodePoint(cp);
    for (const name of group.slice(colon + 1).split('/')) add(name, value);
  }
  for (const entry of ENTITY_DATA.MULTI.split(',')) {
    const colon = entry.indexOf(':');
    let value = '';
    for (const part of entry.slice(colon + 1).split('.')) {
      value += String.fromCodePoint(parseInt(part, 36));
    }
    add(entry.slice(0, colon), value);
  }
})();

// Prototype-less name → replacement object, kept for consumers that
// used the old (partial) table.
const NAMED_ENTITIES = Object.create(null);
for (const [name, value] of ENTITY_MAP) NAMED_ENTITIES[name] = value;

// Numeric references in the C1 range are remapped as Windows-1252.
const C1_REMAP = [
  0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
  0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
  0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
  0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
];

function numericReference(cp) {
  if (cp === 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return '\uFFFD';
  if (cp >= 0x80 && cp <= 0x9F) {
    const mapped = C1_REMAP[cp - 0x80];
    if (mapped !== 0) cp = mapped;
  }
  return String.fromCodePoint(cp);
}

// decodeEntities(s, inAttribute) — replace character references in `s`
// as the tokenizer does. `inAttribute` selects the attribute-value
// rule: a named reference without `;` that is followed by `=` or an
// ASCII alphanumeric is left alone.
function decodeEntities(s, inAttribute) {
  let amp = s.indexOf('&');
  if (amp < 0) return s;
  const n = s.length;
  let out = '';
  let last = 0;
  while (amp >= 0) {
    const i = amp + 1;
    let rep = null;
    let end = i;
    const c = s.charCodeAt(i);
    if (c === 35 /* # */) {
      let j = i + 1;
      const x = s.charCodeAt(j);
      const hex = x === 120 /* x */ || x === 88 /* X */;
      if (hex) j++;
      const digitsStart = j;
      let cp = 0;
      for (; j < n; j++) {
        const d = s.charCodeAt(j);
        let v;
        if (d >= 48 && d <= 57) v = d - 48;
        else if (hex && d >= 65 && d <= 70) v = d - 55;
        else if (hex && d >= 97 && d <= 102) v = d - 87;
        else break;
        // Saturate instead of overflowing: anything above U+10FFFF
        // decodes to U+FFFD however many digits follow.
        if (cp <= 0x10FFFF) cp = cp * (hex ? 16 : 10) + v;
      }
      if (j > digitsStart) {
        if (s.charCodeAt(j) === 59 /* ; */) j++;
        rep = numericReference(cp);
        end = j;
      }
    } else if (isAsciiAlnum(c)) {
      let j = i + 1;
      while (j < n && isAsciiAlnum(s.charCodeAt(j))) j++;
      if (s.charCodeAt(j) === 59 /* ; */) {
        const value = ENTITY_MAP.get(s.slice(i, j));
        if (value !== undefined) {
          rep = value;
          end = j + 1;
        }
      }
      if (rep === null) {
        // Longest legacy name that is a prefix of the run.
        let len = j - i < legacyMaxLength ? j - i : legacyMaxLength;
        for (; len >= legacyMinLength; len--) {
          const value = LEGACY_ENTITY_MAP.get(s.slice(i, i + len));
          if (value === undefined) continue;
          if (inAttribute) {
            const next = s.charCodeAt(i + len);
            if (next === 61 /* = */ || isAsciiAlnum(next)) break;
          }
          rep = value;
          end = i + len;
          break;
        }
      }
    }
    if (rep !== null) {
      out += s.slice(last, amp) + rep;
      last = end;
      amp = s.indexOf('&', end);
    } else {
      amp = s.indexOf('&', i);
    }
  }
  return last === 0 ? s : out + s.slice(last);
}

// Value of an attribute as the tokenizer computes it from its source
// text: newline normalization, NUL replacement, character references.
function decodeAttrValue(raw) {
  let s = raw;
  if (s.indexOf('\r') >= 0) s = s.replace(CR_RE_G, '\n');
  if (s.indexOf('\0') >= 0) s = s.replace(NUL_RE_G, '\uFFFD');
  return s.indexOf('&') >= 0 ? decodeEntities(s, true) : s;
}

// --- URL helpers -----------------------------------------------------------

// The URL parser's preprocessing of its input: remove leading and
// trailing C0 control or space, then every ASCII tab or newline.
function cleanUrl(value) {
  const s = String(value == null ? '' : value);
  let a = 0;
  let b = s.length;
  while (a < b && s.charCodeAt(a) <= 0x20) a++;
  while (b > a && s.charCodeAt(b - 1) <= 0x20) b--;
  const t = a === 0 && b === s.length ? s : s.slice(a, b);
  return /[\t\n\r]/.test(t) ? t.replace(/[\t\n\r]+/g, '') : t;
}

const SCHEME_RE = /^([A-Za-z][A-Za-z0-9+.\-]*):/;

// urlScheme(value) → the lowercase scheme the URL parser would find in
// `value` (e.g. 'javascript' for "java\tscript:alert(1)"), or null for
// a relative reference.
function urlScheme(value) {
  const m = SCHEME_RE.exec(cleanUrl(value));
  return m ? asciiLower(m[1]) : null;
}

function isJavascriptUrl(value) {
  return urlScheme(value) === 'javascript';
}

function hexValue(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

// Percent-decode `s` and decode the bytes as UTF-8, as a browser does
// before evaluating the body of a `javascript:` URL.
function percentDecode(s) {
  if (s.indexOf('%') < 0) return s;
  const n = s.length;
  const bytes = new Uint8Array(n * 3);
  let k = 0;
  for (let i = 0; i < n; i++) {
    let c = s.charCodeAt(i);
    if (c === 37 /* % */) {
      const hi = hexValue(s.charCodeAt(i + 1));
      const lo = hexValue(s.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        bytes[k++] = hi * 16 + lo;
        i += 2;
        continue;
      }
    }
    if (c >= 0xD800 && c <= 0xDBFF) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xDC00 && d <= 0xDFFF) {
        c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00);
        i++;
      } else {
        c = 0xFFFD;
      }
    } else if (c >= 0xDC00 && c <= 0xDFFF) {
      c = 0xFFFD;
    }
    if (c < 0x80) {
      bytes[k++] = c;
    } else if (c < 0x800) {
      bytes[k++] = 0xC0 | (c >> 6);
      bytes[k++] = 0x80 | (c & 0x3F);
    } else if (c < 0x10000) {
      bytes[k++] = 0xE0 | (c >> 12);
      bytes[k++] = 0x80 | ((c >> 6) & 0x3F);
      bytes[k++] = 0x80 | (c & 0x3F);
    } else {
      bytes[k++] = 0xF0 | (c >> 18);
      bytes[k++] = 0x80 | ((c >> 12) & 0x3F);
      bytes[k++] = 0x80 | ((c >> 6) & 0x3F);
      bytes[k++] = 0x80 | (c & 0x3F);
    }
  }
  return new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes.subarray(0, k));
}

// javascriptUrlBody(value) → the script source a browser evaluates when
// navigating to `value`, or null when `value` is not a `javascript:`
// URL. The body is percent-decoded (`javascript:alert%281%29` runs
// `alert(1)`).
function javascriptUrlBody(value) {
  const s = cleanUrl(value);
  const m = SCHEME_RE.exec(s);
  if (!m || asciiLower(m[1]) !== 'javascript') return null;
  return percentDecode(s.slice(m[0].length));
}

// --- Tag scanning ----------------------------------------------------------

function cleanName(raw) {
  return replaceNul(asciiLower(raw));
}

// Scan a start tag (`<` at `start`) or end tag (`</` at `start`) whose
// first name character is known to be an ASCII letter, following the
// tokenizer's tag-name / attribute states. `complete` is false when the
// input ends inside the tag, in which case the standard emits nothing.
function scanTag(src, start, isEnd) {
  const n = src.length;
  let i = start + (isEnd ? 2 : 1);
  const nameStart = i;
  while (i < n && !isTagNameEnd(src.charCodeAt(i))) i++;
  const tagRaw = src.slice(nameStart, i);
  const attrs = [];
  let dropped = null;
  let seen = null;
  let selfClosing = false;
  let complete = false;
  // For a tag cut off by the end of input: the part it stopped in, and
  // the attribute being read (even if it is a duplicate).
  let stoppedIn = i >= n ? 'tag-name' : 'between-attributes';
  let lastAttr = null;
  for (;;) {
    // Before attribute name.
    while (i < n && isWs(src.charCodeAt(i))) i++;
    if (i >= n) break;
    let c = src.charCodeAt(i);
    if (c === 62 /* > */) {
      i++;
      complete = true;
      break;
    }
    if (c === 47 /* / */) {
      // Self-closing start tag state: only `/>` closes; a lone `/` is
      // skipped.
      i++;
      if (src.charCodeAt(i) === 62) {
        i++;
        selfClosing = true;
        complete = true;
        break;
      }
      continue;
    }
    // Attribute name. The first character is always part of the name,
    // which is how `=onerror` becomes an attribute called "=onerror".
    const an = i;
    i++;
    while (i < n) {
      c = src.charCodeAt(i);
      if (isWs(c) || c === 47 || c === 62 || c === 61 /* = */) break;
      i++;
    }
    const nameRaw = src.slice(an, i);
    const name = cleanName(nameRaw);
    stoppedIn = i >= n ? 'attribute-name' : 'between-attributes';
    // After attribute name.
    while (i < n && isWs(src.charCodeAt(i))) i++;
    let value = '';
    let quoted = null;
    let isBoolean = true;
    let cutOff = false;
    if (src.charCodeAt(i) === 61 /* = */) {
      isBoolean = false;
      i++;
      // Before attribute value.
      while (i < n && isWs(src.charCodeAt(i))) i++;
      if (i >= n) {
        cutOff = true;
        stoppedIn = 'attribute-value';
      } else {
        c = src.charCodeAt(i);
        if (c === 34 /* " */ || c === 39 /* ' */) {
          quoted = c === 34 ? '"' : "'";
          const close = src.indexOf(quoted, i + 1);
          if (close < 0) {
            value = decodeAttrValue(src.slice(i + 1));
            i = n;
            cutOff = true;
            stoppedIn = 'attribute-value';
          } else {
            value = decodeAttrValue(src.slice(i + 1, close));
            i = close + 1;
          }
        } else if (c !== 62) {
          const vs = i;
          while (i < n) {
            c = src.charCodeAt(i);
            if (isWs(c) || c === 62) break;
            i++;
          }
          value = decodeAttrValue(src.slice(vs, i));
          if (i >= n) {
            cutOff = true;
            stoppedIn = 'attribute-value';
          }
        }
      }
    }
    const attr = { name, nameRaw, value, quoted, boolean: isBoolean };
    lastAttr = attr;
    // Duplicate attributes: the first one wins, later ones are removed
    // from the token.
    let dup = false;
    if (seen !== null) {
      dup = seen.has(name);
      if (!dup) seen.add(name);
    } else {
      for (let k = 0; k < attrs.length; k++) {
        if (attrs[k].name === name) { dup = true; break; }
      }
      if (!dup && attrs.length >= 8) {
        seen = new Set();
        for (let k = 0; k < attrs.length; k++) seen.add(attrs[k].name);
        seen.add(name);
      }
    }
    if (dup) {
      if (dropped === null) dropped = [];
      dropped.push(attr);
    } else {
      attrs.push(attr);
    }
    if (cutOff) break;
  }
  return {
    tagName: cleanName(tagRaw),
    tagRaw,
    attrs,
    dropped,
    selfClosing,
    complete,
    stoppedIn,
    lastAttr: stoppedIn === 'attribute-name' || stoppedIn === 'attribute-value' ? lastAttr : null,
    end: complete ? i : n,
  };
}

function matchesNameAt(src, at, name) {
  for (let k = 0; k < name.length; k++) {
    if ((src.charCodeAt(at + k) | 0x20) !== name.charCodeAt(k)) return false;
  }
  return true;
}

// End of RCDATA / RAWTEXT content starting at `from`: the index of the
// "appropriate end tag" (`</name` followed by whitespace, `/` or `>`),
// or the end of input.
function findRawEnd(src, from, name) {
  const n = src.length;
  if (name === null) return n;
  let p = from;
  for (;;) {
    const k = src.indexOf('</', p);
    if (k < 0) return n;
    if (matchesNameAt(src, k + 2, name) &&
        isTagNameEnd(src.charCodeAt(k + 2 + name.length))) {
      return k;
    }
    p = k + 2;
  }
}

// End of script data starting at `from`, honouring the escaped
// (`<!--`) and double-escaped (`<!-- <script`) states: inside
// `<!-- <script> … </script>` the inner end tag does not close the
// element. Returns the index of the terminating `</script`, or the end
// of input.
function findScriptEnd(src, from, name) {
  const n = src.length;
  if (name === null) return n;
  let mode = 0;       // 0 script data, 1 escaped, 2 double escaped
  let p = from;
  let lt = -2;        // cached next `<` (-2 unknown, -1 none)
  let dash = -2;      // cached next `-->`
  for (;;) {
    if (lt !== -1 && lt < p) lt = src.indexOf('<', p);
    if (lt === -1) return n;
    if (mode !== 0) {
      if (dash !== -1 && dash < p) dash = src.indexOf('-->', p);
      if (dash !== -1 && dash < lt) {
        mode = 0;
        p = dash + 3;
        continue;
      }
    }
    const c = src.charCodeAt(lt + 1);
    if (c === 47 /* / */) {
      if (matchesNameAt(src, lt + 2, 'script') && isTagNameEnd(src.charCodeAt(lt + 8))) {
        if (mode !== 2) return lt;
        mode = 1;
        p = lt + 9;
        continue;
      }
      p = lt + 2;
      continue;
    }
    if (mode === 0) {
      if (c === 33 /* ! */ && src.charCodeAt(lt + 2) === 45 && src.charCodeAt(lt + 3) === 45) {
        mode = 1;
        // The dashes of `<!--` count towards a closing `-->`.
        p = lt + 2;
        continue;
      }
    } else if (mode === 1) {
      if (matchesNameAt(src, lt + 1, 'script') && isTagNameEnd(src.charCodeAt(lt + 7))) {
        mode = 2;
        p = lt + 8;
        continue;
      }
    }
    p = lt + 1;
  }
}

// --- DOCTYPE ---------------------------------------------------------------

// Parse the inside of a DOCTYPE (`body` is the text after `<!DOCTYPE`
// up to, not including, the closing `>`; `closed` is false when the
// input ended first). Follows the DOCTYPE tokenizer states, including
// which malformations set the force-quirks flag.
function parseDoctype(body, closed) {
  const n = body.length;
  let i = 0;
  let name = null;
  let publicId = null;
  let systemId = null;
  function skipWs() {
    while (i < n && isWs(body.charCodeAt(i))) i++;
  }
  function atQuote() {
    return i < n && (body[i] === '"' || body[i] === "'");
  }
  // Reads the quoted identifier at `i`; returns null when it is cut
  // off by the `>` (or end of input) that ended the DOCTYPE.
  function readId() {
    const close = body.indexOf(body[i], i + 1);
    const id = replaceNul(normalizeNewlines(close < 0 ? body.slice(i + 1) : body.slice(i + 1, close)));
    i = close < 0 ? n : close + 1;
    return { id, cut: close < 0 };
  }
  function done(forceQuirks) {
    return { name, publicId, systemId, forceQuirks };
  }
  skipWs();
  if (i >= n) return done(true);
  const ns = i;
  while (i < n && !isWs(body.charCodeAt(i))) i++;
  name = cleanName(body.slice(ns, i));
  skipWs();
  if (i >= n) return done(!closed);
  const keyword = asciiLower(body.slice(i, i + 6));
  if (keyword !== 'public' && keyword !== 'system') return done(true);
  i += 6;
  skipWs();
  if (!atQuote()) return done(true);
  let r = readId();
  if (keyword === 'public') {
    publicId = r.id;
    if (r.cut) return done(true);
    skipWs();
    if (i >= n) return done(!closed);
    if (!atQuote()) return done(true);
    r = readId();
  }
  systemId = r.id;
  if (r.cut) return done(true);
  skipWs();
  // Anything after the system identifier is ignored without forcing
  // quirks mode; only running out of input directly after it does.
  return done(i >= n && !closed);
}

const QUIRKS_PUBLIC_PREFIXES = [
  '+//silmaril//dtd html pro v0r11 19970101//',
  '-//as//dtd html 3.0 aswedit + extensions//',
  '-//advasoft ltd//dtd html 3.0 aswedit + extensions//',
  '-//ietf//dtd html 2.0 level 1//',
  '-//ietf//dtd html 2.0 level 2//',
  '-//ietf//dtd html 2.0 strict level 1//',
  '-//ietf//dtd html 2.0 strict level 2//',
  '-//ietf//dtd html 2.0 strict//',
  '-//ietf//dtd html 2.0//',
  '-//ietf//dtd html 2.1e//',
  '-//ietf//dtd html 3.0//',
  '-//ietf//dtd html 3.2 final//',
  '-//ietf//dtd html 3.2//',
  '-//ietf//dtd html 3//',
  '-//ietf//dtd html level 0//',
  '-//ietf//dtd html level 1//',
  '-//ietf//dtd html level 2//',
  '-//ietf//dtd html level 3//',
  '-//ietf//dtd html strict level 0//',
  '-//ietf//dtd html strict level 1//',
  '-//ietf//dtd html strict level 2//',
  '-//ietf//dtd html strict level 3//',
  '-//ietf//dtd html strict//',
  '-//ietf//dtd html//',
  '-//metrius//dtd metrius presentational//',
  '-//microsoft//dtd internet explorer 2.0 html strict//',
  '-//microsoft//dtd internet explorer 2.0 html//',
  '-//microsoft//dtd internet explorer 2.0 tables//',
  '-//microsoft//dtd internet explorer 3.0 html strict//',
  '-//microsoft//dtd internet explorer 3.0 html//',
  '-//microsoft//dtd internet explorer 3.0 tables//',
  '-//netscape comm. corp.//dtd html//',
  '-//netscape comm. corp.//dtd strict html//',
  "-//o'reilly and associates//dtd html 2.0//",
  "-//o'reilly and associates//dtd html extended 1.0//",
  "-//o'reilly and associates//dtd html extended relaxed 1.0//",
  '-//sq//dtd html 2.0 hotmetal + extensions//',
  '-//softquad software//dtd hotmetal pro 6.0::19990601::extensions to html 4.0//',
  '-//softquad//dtd hotmetal pro 4.0::19971010::extensions to html 4.0//',
  '-//spyglass//dtd html 2.0 extended//',
  '-//sun microsystems corp.//dtd hotjava html//',
  '-//sun microsystems corp.//dtd hotjava strict html//',
  '-//w3c//dtd html 3 1995-03-24//',
  '-//w3c//dtd html 3.2 draft//',
  '-//w3c//dtd html 3.2 final//',
  '-//w3c//dtd html 3.2//',
  '-//w3c//dtd html 3.2s draft//',
  '-//w3c//dtd html 4.0 frameset//',
  '-//w3c//dtd html 4.0 transitional//',
  '-//w3c//dtd html experimental 19960712//',
  '-//w3c//dtd html experimental 970421//',
  '-//w3c//dtd w3 html//',
  '-//w3o//dtd w3 html 3.0//',
  '-//webtechs//dtd mozilla html 2.0//',
  '-//webtechs//dtd mozilla html//',
];

// Whether a DOCTYPE token puts the document in quirks mode (which
// changes one parsing rule: `<table>` does not close an open `<p>`).
function doctypeIsQuirky(tok) {
  if (tok.forceQuirks || tok.name !== 'html') return true;
  const pub = tok.publicId === null ? null : asciiLower(tok.publicId);
  const sys = tok.systemId === null ? null : asciiLower(tok.systemId);
  if (sys === 'http://www.ibm.com/data/dtd/v11/ibmxhtml1-transitional.dtd') return true;
  if (pub === null) return false;
  if (pub === '-//w3o//dtd w3 html strict 3.0//en//' ||
      pub === '-/w3c/dtd html 4.0 transitional/en' ||
      pub === 'html') {
    return true;
  }
  for (let k = 0; k < QUIRKS_PUBLIC_PREFIXES.length; k++) {
    if (pub.startsWith(QUIRKS_PUBLIC_PREFIXES[k])) return true;
  }
  if (sys === null &&
      (pub.startsWith('-//w3c//dtd html 4.01 frameset//') ||
       pub.startsWith('-//w3c//dtd html 4.01 transitional//'))) {
    return true;
  }
  return false;
}

// --- Tree builder: element categories --------------------------------------

const F_SPECIAL = 1;        // "special" category
const F_SCOPE = 2;          // boundary for "has an element in scope"
const F_LIST = 4;           // extra boundary for list item scope (ol, ul)
const F_BUTTON = 8;         // extra boundary for button scope
const F_TSCOPE = 16;        // boundary for table scope (html, table, template)
const F_LSTOP = 32;         // stops the li / dd / dt start-tag walk
const F_MODE = 64;          // consulted by "reset the insertion mode"
const F_IMPLIED = 128;      // popped by "generate implied end tags"
const F_IMPLIED_ALL = 256;  // … additionally popped by "thoroughly"
const F_HIP = 512;          // HTML integration point
const F_MTIP = 1024;        // MathML text integration point
const F_TABLEISH = 2048;    // table, tbody, tfoot, thead, tr (foster parenting)
const F_HEADING = 4096;     // h1 … h6

const HTML_FLAGS = new Map();
(function buildFlags() {
  function flag(names, f) {
    for (const name of names.split(' ')) HTML_FLAGS.set(name, (HTML_FLAGS.get(name) || 0) | f);
  }
  flag('address applet area article aside base basefont bgsound blockquote body br button ' +
       'caption center col colgroup dd details dir div dl dt embed fieldset figcaption figure ' +
       'footer form frame frameset h1 h2 h3 h4 h5 h6 head header hgroup hr html iframe img input ' +
       'keygen li link listing main marquee menu meta nav noembed noframes noscript object ol p ' +
       'param plaintext pre script search section select source style summary table tbody td ' +
       'template textarea tfoot th thead title tr track ul wbr xmp', F_SPECIAL);
  flag('applet caption html table td th marquee object select template', F_SCOPE);
  flag('ol ul', F_LIST);
  flag('button', F_BUTTON);
  flag('html table template', F_TSCOPE);
  flag('td th tr tbody thead tfoot caption colgroup table template head body frameset html', F_MODE);
  flag('dd dt li optgroup option p rb rp rt rtc', F_IMPLIED);
  flag('caption colgroup tbody td tfoot th thead tr', F_IMPLIED_ALL);
  flag('table tbody tfoot thead tr', F_TABLEISH);
  flag('h1 h2 h3 h4 h5 h6', F_HEADING);
  for (const [name, f] of HTML_FLAGS) {
    if ((f & F_SPECIAL) && name !== 'address' && name !== 'div' && name !== 'p') {
      HTML_FLAGS.set(name, f | F_LSTOP);
    }
  }
})();

const FOREIGN_SPECIAL = F_SPECIAL | F_SCOPE | F_LSTOP;

function foreignFlags(ns, name, attrs) {
  if (ns === NS_SVG) {
    if (name === 'foreignobject' || name === 'desc' || name === 'title') {
      return FOREIGN_SPECIAL | F_HIP;
    }
    return 0;
  }
  switch (name) {
    case 'mi': case 'mo': case 'mn': case 'ms': case 'mtext':
      return FOREIGN_SPECIAL | F_MTIP;
    case 'annotation-xml': {
      for (let k = 0; k < attrs.length; k++) {
        if (attrs[k].name !== 'encoding') continue;
        const v = asciiLower(attrs[k].value);
        if (v === 'text/html' || v === 'application/xhtml+xml') return FOREIGN_SPECIAL | F_HIP;
      }
      return FOREIGN_SPECIAL;
    }
    default:
      return 0;
  }
}

// Start tags that pop out of foreign content.
const BREAKOUT_TAGS = new Set(('b big blockquote body br center code dd div dl dt em embed ' +
  'h1 h2 h3 h4 h5 h6 head hr i img li listing menu meta nobr ol p pre ruby s small span ' +
  'strong strike sub sup table tt u ul var').split(' '));

const SVG_TAG_NAMES = new Map();
for (const name of ('altGlyph altGlyphDef altGlyphItem animateColor animateMotion ' +
  'animateTransform clipPath feBlend feColorMatrix feComponentTransfer feComposite ' +
  'feConvolveMatrix feDiffuseLighting feDisplacementMap feDistantLight feDropShadow feFlood ' +
  'feFuncA feFuncB feFuncG feFuncR feGaussianBlur feImage feMerge feMergeNode feMorphology ' +
  'feOffset fePointLight feSpecularLighting feSpotLight feTile feTurbulence foreignObject ' +
  'glyphRef linearGradient radialGradient textPath').split(' ')) {
  SVG_TAG_NAMES.set(name.toLowerCase(), name);
}

const SVG_ATTR_NAMES = new Map();
for (const name of ('attributeName attributeType baseFrequency baseProfile calcMode ' +
  'clipPathUnits diffuseConstant edgeMode filterUnits glyphRef gradientTransform ' +
  'gradientUnits kernelMatrix kernelUnitLength keyPoints keySplines keyTimes lengthAdjust ' +
  'limitingConeAngle markerHeight markerUnits markerWidth maskContentUnits maskUnits ' +
  'numOctaves pathLength patternContentUnits patternTransform patternUnits pointsAtX ' +
  'pointsAtY pointsAtZ preserveAlpha preserveAspectRatio primitiveUnits refX refY ' +
  'repeatCount repeatDur requiredExtensions requiredFeatures specularConstant ' +
  'specularExponent spreadMethod startOffset stdDeviation stitchTiles surfaceScale ' +
  'systemLanguage tableValues targetX targetY textLength viewBox viewTarget ' +
  'xChannelSelector yChannelSelector zoomAndPan').split(' ')) {
  SVG_ATTR_NAMES.set(name.toLowerCase(), name);
}

// "in body" start tag dispatch.
const BODY_START = new Map();
const BODY_END = new Map();
(function buildDispatch() {
  function reg(map, code, names) {
    for (const name of names.split(' ')) map.set(name, code);
  }
  reg(BODY_START, 1, 'html');
  reg(BODY_START, 2, 'base basefont bgsound link meta noframes script style template title');
  reg(BODY_START, 3, 'body');
  reg(BODY_START, 4, 'frameset');
  reg(BODY_START, 5, 'address article aside blockquote center details dialog dir div dl ' +
    'fieldset figcaption figure footer header hgroup main menu nav ol p search section summary ul');
  reg(BODY_START, 6, 'h1 h2 h3 h4 h5 h6');
  reg(BODY_START, 7, 'pre listing');
  reg(BODY_START, 8, 'form');
  reg(BODY_START, 9, 'li');
  reg(BODY_START, 10, 'dd dt');
  reg(BODY_START, 11, 'plaintext');
  reg(BODY_START, 12, 'button');
  reg(BODY_START, 13, 'a');
  reg(BODY_START, 14, 'b big code em font i s small strike strong tt u');
  reg(BODY_START, 15, 'nobr');
  reg(BODY_START, 16, 'applet marquee object');
  reg(BODY_START, 17, 'table');
  reg(BODY_START, 18, 'area br embed img keygen wbr');
  reg(BODY_START, 19, 'input');
  reg(BODY_START, 20, 'param source track');
  reg(BODY_START, 21, 'hr');
  reg(BODY_START, 22, 'image');
  reg(BODY_START, 23, 'textarea');
  reg(BODY_START, 24, 'xmp');
  reg(BODY_START, 25, 'iframe');
  reg(BODY_START, 26, 'noembed noscript');
  reg(BODY_START, 27, 'select');
  reg(BODY_START, 28, 'option');
  reg(BODY_START, 29, 'optgroup');
  reg(BODY_START, 30, 'rb rtc');
  reg(BODY_START, 31, 'rp rt');
  reg(BODY_START, 32, 'math');
  reg(BODY_START, 33, 'svg');
  reg(BODY_START, 34, 'caption col colgroup frame head tbody td tfoot th thead tr');

  reg(BODY_END, 1, 'template');
  reg(BODY_END, 2, 'body');
  reg(BODY_END, 3, 'html');
  reg(BODY_END, 4, 'address article aside blockquote button center details dialog dir div dl ' +
    'fieldset figcaption figure footer header hgroup listing main menu nav ol pre search ' +
    'section select summary ul');
  reg(BODY_END, 5, 'form');
  reg(BODY_END, 6, 'p');
  reg(BODY_END, 7, 'li');
  reg(BODY_END, 8, 'dd dt');
  reg(BODY_END, 9, 'h1 h2 h3 h4 h5 h6');
  reg(BODY_END, 10, 'a b big code em font i nobr s small strike strong tt u');
  reg(BODY_END, 11, 'applet marquee object');
  reg(BODY_END, 12, 'br');
})();

const HEAD_START_TAGS = new Set(('base basefont bgsound link meta noframes script style ' +
  'template title').split(' '));
const TABLE_STRUCTURE_TAGS = new Set(('caption col colgroup tbody td tfoot th thead tr').split(' '));
const TABLE_SECTION_TAGS = new Set(['tbody', 'tfoot', 'thead']);

// Insertion modes. ("in table text" is folded into character handling;
// "in head noscript" cannot occur because scripting is enabled.)
const M_INITIAL = 0;
const M_BEFORE_HTML = 1;
const M_BEFORE_HEAD = 2;
const M_IN_HEAD = 3;
const M_AFTER_HEAD = 4;
const M_IN_BODY = 5;
const M_TEXT = 6;
const M_IN_TABLE = 7;
const M_IN_CAPTION = 8;
const M_IN_COLUMN_GROUP = 9;
const M_IN_TABLE_BODY = 10;
const M_IN_ROW = 11;
const M_IN_CELL = 12;
const M_IN_TEMPLATE = 13;
const M_AFTER_BODY = 14;
const M_IN_FRAMESET = 15;
const M_AFTER_FRAMESET = 16;
const M_AFTER_AFTER_BODY = 17;
const M_AFTER_AFTER_FRAMESET = 18;

// Tokenizer content states the tree builder can request.
const T_DATA = 0;
const T_RCDATA = 1;
const T_RAWTEXT = 2;
const T_SCRIPT = 3;
const T_PLAINTEXT = 4;

// Parent links live under a symbol so trees stay acyclic for JSON,
// structured clone and key enumeration.
const PARENT = Symbol('jsanalyze.html.parent');
// The value a text / comment / doctype / CDATA token had when it was
// produced, so the serializer can tell whether `src` still describes it.
const ORIGINAL_VALUE = Symbol('jsanalyze.html.originalValue');

// --- Tree builder: the stack of open elements ------------------------------
//
// The standard describes the stack as a list that is searched from the
// current node upwards ("has an element in scope", "any other end
// tag", the `<li>` walk, "reset the insertion mode", the adoption
// agency's furthest-block search …). Done literally, each of those is
// linear in the nesting depth and adversarial input makes parsing
// quadratic. Here every entry is a cell in a doubly linked list
// (removal and insertion anywhere are O(1), as the adoption agency
// needs) and the searches are answered from indexes maintained on
// push / pop:
//
//   * per tag name, the open elements with that name (a second linked
//     list threaded through the cells; `nameTop` maps to the lowest);
//   * the special-category elements (a third linked list), and for
//     every cell the nearest special element above it (`spBefore`);
//   * per scope kind, the open boundary elements (a plain stack; they
//     are only ever pushed and popped), and for every cell the nearest
//     boundary above it (`sbD`, `sbL`, `sbB`, `sbT`);
//   * the elements that stop the `<li>` walk and those that decide
//     "reset the insertion mode" (stacks with lazy deletion).
//
// With these, "X is in scope" is `boundaryTop === X || boundaryTop ===
// X.sb`, and so on — constant time, same answers as the walk.

function Cell(node, tok, name, ns, flags) {
  this.node = node;
  this.tok = tok;
  this.name = name;
  this.ns = ns;
  this.flags = flags;
  this.key = ns === NS_HTML ? name : '\0' + name;
  this.prev = null;
  this.next = null;
  this.namePrev = null;
  this.nameNext = null;
  this.spPrev = null;
  this.spNext = null;
  this.spBefore = null;
  this.sbD = null;
  this.sbL = null;
  this.sbB = null;
  this.sbT = null;
  this.lastHtml = null;
  this.afe = null;
  this.alive = false;
  this.inertTemplate = false;
}

function lastOf(arr) {
  return arr.length > 0 ? arr[arr.length - 1] : null;
}

function dropBoundary(arr, cell) {
  if (arr[arr.length - 1] === cell) {
    arr.pop();
    return;
  }
  const i = arr.lastIndexOf(cell);
  if (i >= 0) arr.splice(i, 1);
}

function hasNamedAttr(tok, name) {
  const attrs = tok.attrs;
  for (let k = 0; k < attrs.length; k++) if (attrs[k].name === name) return true;
  return false;
}

function attrValue(tok, name) {
  const attrs = tok.attrs;
  for (let k = 0; k < attrs.length; k++) if (attrs[k].name === name) return attrs[k].value;
  return null;
}

function isHiddenInput(tok) {
  const type = attrValue(tok, 'type');
  return type !== null && asciiLower(type) === 'hidden';
}

function TreeBuilder(srcLength, context, options) {
  this.srcLength = srcLength;
  this.rootNode = null;
  // Fragment context ({ name, ns, flags }) or null for a document.
  this.ctx = null;
  this.doc = { type: 'fragment', children: [], loc: { start: 0, end: srcLength } };

  // Stack of open elements.
  this.top = null;
  this.bottom = null;
  this.size = 0;
  this.nameTop = new Map();
  this.spTop = null;
  this.spBottom = null;
  this.lStack = [];
  this.mStack = [];
  this.bD = [];
  this.bL = [];
  this.bB = [];
  this.bT = [];

  // List of active formatting elements: a doubly linked list plus, per
  // marker scope, indexes by tag name and by (name, attributes).
  this.afeTail = null;
  this.afeScopes = [{ names: new Map(), noah: new Map() }];

  this.mode = M_INITIAL;
  this.originalMode = M_INITIAL;
  this.templateModes = [];
  this.headNode = null;
  this.headTok = null;
  this.formCell = null;
  this.framesetOk = true;
  this.foster = false;
  this.quirks = false;
  this.allowShadowRoots = true;
  this.inertDepth = 0;
  this.skipLF = false;

  // Per-token state.
  this.curStart = 0;
  this.curEnd = 0;
  this.curIsEnd = false;
  this.curName = '';
  // Outputs read by the tokenizer after each start tag.
  this.tokState = T_DATA;
  this.ack = false;
  this.initialTokState = T_DATA;

  // The context in the form `options.context` accepts, recorded on the
  // parsed fragment so it can be serialized for the same context.
  this.contextSpec = '#document';
  if (context !== null) {
    if ((context.ns === NS_HTML && !context.insideForm) ||
        (context.ns === NS_SVG && context.name === 'svg') ||
        (context.ns === NS_MATHML && context.name === 'math')) {
      this.contextSpec = context.name;
    } else {
      const attrs = {};
      for (const a of context.attrs) attrs[a.name] = a.value;
      this.contextSpec = { tag: context.name, namespace: context.ns, attrs, insideForm: !!context.insideForm };
    }
    this.ctx = {
      name: context.name,
      ns: context.ns,
      flags: context.ns === NS_HTML
        ? (HTML_FLAGS.get(context.name) || 0)
        : foreignFlags(context.ns, context.name, context.attrs),
    };
    this.quirks = !!(options && options.quirks);
    this.allowShadowRoots = !!(options && options.allowDeclarativeShadowRoots);
    const rootTok = this.impliedToken('html');
    const root = this.makeNode(rootTok, 'html', NS_HTML, 'html');
    this.rootNode = root;
    this.push(new Cell(root, rootTok, 'html', NS_HTML, HTML_FLAGS.get('html')));
    if (context.ns === NS_HTML) {
      const name = context.name;
      if (name === 'template') {
        this.templateModes.push(M_IN_TEMPLATE);
        // The contents of a template are inert.
        this.inertDepth = 1;
      }
      // The form element pointer starts at the context's nearest form
      // ancestor: inside a form, a nested <form> tag is ignored.
      if (name === 'form' || context.insideForm) {
        this.formCell = new Cell(null, null, 'form', NS_HTML, 0);
      }
      if (name === 'title' || name === 'textarea') this.initialTokState = T_RCDATA;
      else if (name === 'style' || name === 'xmp' || name === 'iframe' ||
               name === 'noembed' || name === 'noframes' || name === 'noscript') {
        this.initialTokState = T_RAWTEXT;
      } else if (name === 'script') this.initialTokState = T_SCRIPT;
      else if (name === 'plaintext') this.initialTokState = T_PLAINTEXT;
    }
    this.resetMode();
  } else if (options && options.allowDeclarativeShadowRoots === false) {
    this.allowShadowRoots = false;
  }
}

const TB = TreeBuilder.prototype;

TB.result = function () {
  if (this.ctx === null) {
    this.doc.context = '#document';
    return this.doc;
  }
  return {
    type: 'fragment',
    children: this.rootNode.children,
    loc: { start: 0, end: this.srcLength },
    context: this.contextSpec,
  };
};

TB.impliedToken = function (name) {
  return {
    type: 'start', start: this.curStart, end: this.curStart,
    tagName: name, tagRaw: name, attrs: [], implied: true,
  };
};

TB.makeNode = function (tok, name, ns, adjustedName) {
  const attrs = Object.create(null);
  const list = tok.attrs;
  for (let k = 0; k < list.length; k++) attrs[list[k].name] = list[k].value;
  const node = {
    type: 'element',
    tag: name,
    tagRaw: tok.tagRaw,
    attrs,
    attrList: list.slice(),
    children: [],
    loc: { start: tok.start, end: tok.end },
    [PARENT]: null,
  };
  if (ns !== NS_HTML) {
    node.namespace = ns;
    node.name = adjustedName;
  }
  if (tok.implied) node.implied = true;
  return node;
};

// --- stack primitives ---

TB.push = function (c) {
  const t = this.top;
  c.prev = t;
  c.next = null;
  if (t !== null) t.next = c; else this.bottom = c;
  this.top = c;
  this.size++;
  c.alive = true;
  c.lastHtml = c.ns === NS_HTML ? c : (t !== null ? t.lastHtml : null);
  const nt = this.nameTop.get(c.key);
  if (nt !== undefined) {
    c.namePrev = nt;
    nt.nameNext = c;
  }
  this.nameTop.set(c.key, c);
  c.spBefore = this.spTop;
  c.sbD = lastOf(this.bD);
  c.sbL = lastOf(this.bL);
  c.sbB = lastOf(this.bB);
  c.sbT = lastOf(this.bT);
  const f = c.flags;
  if (f & F_SPECIAL) {
    c.spPrev = this.spTop;
    if (this.spTop !== null) this.spTop.spNext = c; else this.spBottom = c;
    this.spTop = c;
    if (f & F_LSTOP) this.lStack.push(c);
    if (f & F_MODE) this.mStack.push(c);
    if (f & F_SCOPE) {
      this.bD.push(c);
      this.bL.push(c);
      this.bB.push(c);
    } else {
      if (f & F_LIST) this.bL.push(c);
      if (f & F_BUTTON) this.bB.push(c);
    }
    if (f & F_TSCOPE) this.bT.push(c);
  }
};

TB.unlink = function (c) {
  const p = c.prev;
  const nx = c.next;
  if (p !== null) p.next = nx; else this.bottom = nx;
  if (nx !== null) nx.prev = p; else this.top = p;
  this.size--;
  c.alive = false;
  const np = c.namePrev;
  const nn = c.nameNext;
  if (np !== null) np.nameNext = nn;
  if (nn !== null) nn.namePrev = np;
  else if (np !== null) this.nameTop.set(c.key, np);
  else this.nameTop.delete(c.key);
  const f = c.flags;
  if (f & F_SPECIAL) {
    const sp = c.spPrev;
    const sn = c.spNext;
    if (sp !== null) sp.spNext = sn; else this.spBottom = sn;
    if (sn !== null) sn.spPrev = sp; else this.spTop = sp;
    if (f & F_SCOPE) {
      dropBoundary(this.bD, c);
      dropBoundary(this.bL, c);
      dropBoundary(this.bB, c);
    } else {
      if (f & F_LIST) dropBoundary(this.bL, c);
      if (f & F_BUTTON) dropBoundary(this.bB, c);
    }
    if (f & F_TSCOPE) dropBoundary(this.bT, c);
    // Removal from the middle is cleaned up lazily by lTop / mTop.
    if ((f & F_LSTOP) && this.lStack[this.lStack.length - 1] === c) this.lStack.pop();
    if ((f & F_MODE) && this.mStack[this.mStack.length - 1] === c) this.mStack.pop();
  }
  if (c.inertTemplate) this.inertDepth--;
};

// Source offset at which an element being closed ends: the end of the
// current token when it is that element's end tag, its start otherwise.
TB.closeOffset = function (c) {
  return this.curIsEnd && this.curName === c.name ? this.curEnd : this.curStart;
};

TB.pop = function () {
  this.remove(this.top);
};

TB.remove = function (c) {
  const end = this.closeOffset(c);
  if (end > c.node.loc.end) c.node.loc.end = end;
  this.unlink(c);
};

TB.popUntilCell = function (c) {
  while (this.top !== c) this.pop();
  this.pop();
};

TB.popUntilName = function (name) {
  this.popUntilCell(this.nameTop.get(name));
};

TB.resolveSpecial = function (p) {
  while (p !== null && !p.alive) p = p.spBefore;
  return p;
};

TB.lTop = function () {
  const s = this.lStack;
  while (!s[s.length - 1].alive) s.pop();
  return s[s.length - 1];
};

TB.mTop = function () {
  const s = this.mStack;
  while (!s[s.length - 1].alive) s.pop();
  return s[s.length - 1];
};

// --- scope queries ---

TB.cellInScope = function (c) {
  if (!c.alive) return false;
  const b = lastOf(this.bD);
  return b === c || b === c.sbD;
};

TB.inScope = function (name) {
  const c = this.nameTop.get(name);
  if (c === undefined) return false;
  const b = lastOf(this.bD);
  return b === c || b === c.sbD;
};

TB.inListScope = function (name) {
  const c = this.nameTop.get(name);
  if (c === undefined) return false;
  const b = lastOf(this.bL);
  return b === c || b === c.sbL;
};

TB.inButtonScope = function (name) {
  const c = this.nameTop.get(name);
  if (c === undefined) return false;
  const b = lastOf(this.bB);
  return b === c || b === c.sbB;
};

TB.inTableScope = function (name) {
  const c = this.nameTop.get(name);
  if (c === undefined) return false;
  const b = lastOf(this.bT);
  return b === c || b === c.sbT;
};

TB.parsingTemplate = function () {
  return this.nameTop.has('template') ||
    (this.ctx !== null && this.ctx.ns === NS_HTML && this.ctx.name === 'template');
};

// --- node insertion ---

TB.detach = function (node) {
  const p = node[PARENT];
  if (p === null || p === undefined) return;
  const kids = p.children;
  const i = kids.lastIndexOf(node);
  if (i >= 0) kids.splice(i, 1);
  node[PARENT] = null;
};

// "Appropriate place for inserting a node" for the target cell: sets
// placeParent / placeRef (insert before placeRef, or append when null).
TB.findPlace = function (target) {
  let parent = target.node;
  let ref = null;
  if (this.foster && (target.flags & F_TABLEISH)) {
    const bt = lastOf(this.bT);
    if (bt.name === 'template') {
      parent = bt.node;
    } else if (bt.name === 'table') {
      const tp = bt.node[PARENT];
      if (tp !== null && tp !== undefined) {
        parent = tp;
        ref = bt.node;
      } else {
        parent = bt.prev.node;
      }
    } else {
      parent = this.bottom.node;
    }
  }
  this.placeParent = parent;
  this.placeRef = ref;
};

TB.placeNode = function (node, target) {
  this.findPlace(target);
  const parent = this.placeParent;
  const ref = this.placeRef;
  if (ref === null) {
    parent.children.push(node);
  } else {
    const kids = parent.children;
    const i = kids.lastIndexOf(ref);
    if (i < 0) kids.push(node); else kids.splice(i, 0, node);
  }
  if (node.type === 'element') node[PARENT] = parent;
};

TB.insertElement = function (tok, name) {
  const node = this.makeNode(tok, name, NS_HTML, name);
  this.placeNode(node, this.top);
  const cell = new Cell(node, tok, name, NS_HTML, HTML_FLAGS.get(name) || 0);
  this.push(cell);
  return cell;
};

TB.insertImplied = function (name) {
  return this.insertElement(this.impliedToken(name), name);
};

TB.insertForeign = function (tok, name, ns) {
  const attrs = tok.attrs;
  for (let k = 0; k < attrs.length; k++) {
    const a = attrs[k];
    if (ns === NS_SVG) {
      const adjusted = SVG_ATTR_NAMES.get(a.name);
      if (adjusted !== undefined) a.adjustedName = adjusted;
    } else if (a.name === 'definitionurl') {
      a.adjustedName = 'definitionURL';
    }
  }
  const adjustedName = ns === NS_SVG ? (SVG_TAG_NAMES.get(name) || name) : name;
  const node = this.makeNode(tok, name, ns, adjustedName);
  this.placeNode(node, this.top);
  const cell = new Cell(node, tok, name, ns, foreignFlags(ns, name, attrs));
  this.push(cell);
  tok.ns = ns;
  return cell;
};

TB.insertText = function (text, s, e) {
  if (text === '') return;
  this.findPlace(this.top);
  const kids = this.placeParent.children;
  const ref = this.placeRef;
  if (ref === null) {
    const last = kids.length > 0 ? kids[kids.length - 1] : null;
    if (last !== null && last.type === 'text') {
      last.value += text;
      last.loc.end = e;
    } else {
      kids.push({ type: 'text', value: text, loc: { start: s, end: e } });
    }
    return;
  }
  let i = kids.lastIndexOf(ref);
  if (i < 0) i = kids.length;
  const prev = i > 0 ? kids[i - 1] : null;
  if (prev !== null && prev.type === 'text') {
    prev.value += text;
    prev.loc.end = e;
  } else {
    kids.splice(i, 0, { type: 'text', value: text, loc: { start: s, end: e } });
  }
};

TB.commentNode = function (tok) {
  return { type: 'comment', value: tok.value, loc: { start: tok.start, end: tok.end } };
};

TB.insertComment = function (tok) {
  this.placeNode(this.commentNode(tok), this.top);
};

// --- list of active formatting elements ---

function noahKey(name, tok) {
  const attrs = tok.attrs;
  if (attrs.length === 0) return name;
  const parts = [];
  for (let k = 0; k < attrs.length; k++) parts.push(attrs[k].name + '\0' + attrs[k].value);
  parts.sort();
  return name + '\0' + parts.join('\0');
}

TB.afeLink = function (entry, after) {
  if (after === null) {
    // Append at the end.
    entry.prev = this.afeTail;
    entry.next = null;
    if (this.afeTail !== null) this.afeTail.next = entry;
    this.afeTail = entry;
    return;
  }
  const nx = after.next;
  entry.prev = after;
  entry.next = nx;
  after.next = entry;
  if (nx !== null) nx.prev = entry; else this.afeTail = entry;
};

TB.afeRegister = function (entry) {
  const scope = lastOf(this.afeScopes);
  const key = noahKey(entry.name, entry.tok);
  let family = scope.noah.get(key);
  if (family === undefined) {
    family = [];
    scope.noah.set(key, family);
  }
  entry.family = family;
  family.push(entry);
  let named = scope.names.get(entry.name);
  if (named === undefined) {
    named = [];
    scope.names.set(entry.name, named);
  }
  named.push(entry);
};

TB.afePush = function (cell) {
  const scope = lastOf(this.afeScopes);
  // Noah's Ark clause: at most three entries with the same name and
  // attributes after the last marker; the earliest is dropped.
  const family = scope.noah.get(noahKey(cell.name, cell.tok));
  if (family !== undefined && family.length >= 3) this.afeRemove(family[0]);
  const entry = {
    marker: false, cell, tok: cell.tok, name: cell.name,
    prev: null, next: null, inList: true, family: null,
  };
  this.afeLink(entry, null);
  this.afeRegister(entry);
  cell.afe = entry;
};

TB.afeRemove = function (entry) {
  if (!entry.inList) return;
  entry.inList = false;
  const p = entry.prev;
  const nx = entry.next;
  if (p !== null) p.next = nx;
  if (nx !== null) nx.prev = p; else this.afeTail = p;
  const family = entry.family;
  if (family !== null) {
    const i = family.indexOf(entry);
    if (i >= 0) family.splice(i, 1);
  }
};

TB.afeMarker = function () {
  const entry = { marker: true, cell: null, tok: null, name: '', prev: null, next: null, inList: true, family: null };
  this.afeLink(entry, null);
  this.afeScopes.push({ names: new Map(), noah: new Map() });
};

TB.afeClearToMarker = function () {
  let e = this.afeTail;
  while (e !== null) {
    const p = e.prev;
    e.inList = false;
    if (p !== null) p.next = null;
    this.afeTail = p;
    if (e.marker) {
      this.afeScopes.pop();
      return;
    }
    e = p;
  }
  this.afeScopes[0] = { names: new Map(), noah: new Map() };
};

// The last entry after the last marker with the given tag name.
TB.afeLastNamed = function (name) {
  const named = lastOf(this.afeScopes).names.get(name);
  if (named === undefined) return null;
  while (named.length > 0 && !named[named.length - 1].inList) named.pop();
  return named.length > 0 ? named[named.length - 1] : null;
};

TB.reconstruct = function () {
  let e = this.afeTail;
  if (e === null || e.marker || e.cell.alive) return;
  while (e.prev !== null && !e.prev.marker && !e.prev.cell.alive) e = e.prev;
  for (; e !== null; e = e.next) {
    const cell = this.insertElement(e.tok, e.name);
    e.cell = cell;
    cell.afe = e;
  }
};

// --- common tree-construction steps ---

TB.impliedEnd = function (except) {
  for (;;) {
    const t = this.top;
    if (!(t.flags & F_IMPLIED) || t.name === except) return;
    this.pop();
  }
};

TB.impliedEndThoroughly = function () {
  while (this.top.flags & (F_IMPLIED | F_IMPLIED_ALL)) this.pop();
};

TB.closeP = function () {
  this.impliedEnd('p');
  this.popUntilName('p');
};

TB.rawText = function (tok, name, state) {
  this.insertElement(tok, name);
  this.tokState = state;
  this.originalMode = this.mode;
  this.mode = M_TEXT;
};

TB.clearToTableContext = function () {
  while (!(this.top.flags & F_TSCOPE)) this.pop();
};

TB.clearToTableBodyContext = function () {
  for (;;) {
    const t = this.top;
    if (t.ns === NS_HTML && (TABLE_SECTION_TAGS.has(t.name) || t.name === 'template' || t.name === 'html')) return;
    this.pop();
  }
};

TB.clearToTableRowContext = function () {
  for (;;) {
    const t = this.top;
    if (t.ns === NS_HTML && (t.name === 'tr' || t.name === 'template' || t.name === 'html')) return;
    this.pop();
  }
};

TB.closeCell = function () {
  this.impliedEnd(null);
  while (this.top !== this.bottom) {
    const c = this.top;
    this.pop();
    if (c.ns === NS_HTML && (c.name === 'td' || c.name === 'th')) break;
  }
  this.afeClearToMarker();
  this.mode = M_IN_ROW;
};

TB.closeCaption = function () {
  this.impliedEnd(null);
  this.popUntilName('caption');
  this.afeClearToMarker();
  this.mode = M_IN_TABLE;
};

TB.endTemplate = function () {
  if (!this.nameTop.has('template')) return;
  this.impliedEndThoroughly();
  this.popUntilName('template');
  this.afeClearToMarker();
  this.templateModes.pop();
  this.resetMode();
};

TB.resetMode = function () {
  const m = this.mTop();
  let name;
  let last = false;
  if (m === this.bottom) {
    last = true;
    if (this.ctx !== null) name = this.ctx.ns === NS_HTML ? this.ctx.name : '';
    else name = 'html';
  } else {
    name = m.name;
  }
  switch (name) {
    case 'td': case 'th':
      if (!last) { this.mode = M_IN_CELL; return; }
      break;
    case 'tr': this.mode = M_IN_ROW; return;
    case 'tbody': case 'thead': case 'tfoot': this.mode = M_IN_TABLE_BODY; return;
    case 'caption': this.mode = M_IN_CAPTION; return;
    case 'colgroup': this.mode = M_IN_COLUMN_GROUP; return;
    case 'table': this.mode = M_IN_TABLE; return;
    case 'template': this.mode = lastOf(this.templateModes); return;
    case 'head':
      if (!last) { this.mode = M_IN_HEAD; return; }
      break;
    case 'body': this.mode = M_IN_BODY; return;
    case 'frameset': this.mode = M_IN_FRAMESET; return;
    case 'html': this.mode = this.headNode === null ? M_BEFORE_HEAD : M_AFTER_HEAD; return;
    default: break;
  }
  this.mode = M_IN_BODY;
};

// Merge the attributes of a repeated <html> / <body> start tag into the
// existing element: only attributes it does not have yet are added.
TB.mergeAttrs = function (tok, node) {
  tok.merged = true;
  const attrs = tok.attrs;
  for (let k = 0; k < attrs.length; k++) {
    const a = attrs[k];
    if (a.name in node.attrs) {
      a.ignored = true;
    } else {
      node.attrs[a.name] = a.value;
      node.attrList.push(a);
    }
  }
};

TB.anyOtherEnd = function (name) {
  const c = this.nameTop.get(name);
  if (c === undefined) return;
  // The walk from the current node finds `c` before any special
  // element iff no special element is open below it.
  const s = this.spTop;
  if (c.flags & F_SPECIAL) {
    if (s !== c) return;
  } else if (this.resolveSpecial(c.spBefore) !== s) {
    return;
  }
  this.impliedEnd(name);
  this.popUntilCell(c);
};

TB.adoption = function (name) {
  const cur = this.top;
  if (cur.ns === NS_HTML && cur.name === name && !(cur.afe !== null && cur.afe.inList)) {
    this.pop();
    return;
  }
  // The standard bounds this loop at eight iterations.
  for (let outer = 0; outer < 8; outer++) {
    const fe = this.afeLastNamed(name);
    if (fe === null) {
      this.anyOtherEnd(name);
      return;
    }
    const feCell = fe.cell;
    if (!feCell.alive) {
      this.afeRemove(fe);
      return;
    }
    if (!this.cellInScope(feCell)) return;
    // Furthest block: the first special element below the formatting
    // element.
    const sp = this.resolveSpecial(feCell.spBefore);
    const fb = sp !== null ? sp.spNext : this.spBottom;
    if (fb === null) {
      this.popUntilCell(feCell);
      this.afeRemove(fe);
      return;
    }
    const ca = feCell.prev;
    let bookmark = null;
    let lastNode = fb.node;
    let walk = fb.prev;
    let counter = 0;
    for (;;) {
      counter++;
      const cell = walk;
      walk = cell.prev;
      if (cell === feCell) break;
      const e = cell.afe;
      let inList = e !== null && e.inList && e.cell === cell;
      if (counter > 3 && inList) {
        this.afeRemove(e);
        inList = false;
      }
      if (!inList) {
        this.remove(cell);
        continue;
      }
      const clone = this.makeNode(cell.tok, cell.name, NS_HTML, cell.name);
      cell.node.loc.end = this.curStart;
      cell.node = clone;
      if (bookmark === null) bookmark = e;
      this.detach(lastNode);
      clone.children.push(lastNode);
      lastNode[PARENT] = clone;
      lastNode = clone;
    }
    this.detach(lastNode);
    this.placeNode(lastNode, ca);

    const newNode = this.makeNode(fe.tok, feCell.name, NS_HTML, feCell.name);
    const fbNode = fb.node;
    const kids = fbNode.children;
    newNode.children = kids;
    for (let k = 0; k < kids.length; k++) {
      if (kids[k].type === 'element') kids[k][PARENT] = newNode;
    }
    fbNode.children = [newNode];
    newNode[PARENT] = fbNode;

    const newCell = new Cell(newNode, fe.tok, feCell.name, NS_HTML, feCell.flags);
    const newEntry = {
      marker: false, cell: newCell, tok: fe.tok, name: feCell.name,
      prev: null, next: null, inList: true, family: null,
    };
    newCell.afe = newEntry;
    this.afeLink(newEntry, bookmark !== null ? bookmark : fe);
    this.afeRemove(fe);
    this.afeRegister(newEntry);

    // Replace the formatting element in the stack: the new element goes
    // immediately below the furthest block.
    const namePrev = feCell.namePrev;
    const nameNext = feCell.nameNext;
    this.remove(feCell);
    let pred = null;
    for (let c = fb.prev; c !== null && c !== ca; c = c.prev) {
      if (c.key === newCell.key) { pred = c; break; }
    }
    const nx = fb.next;
    newCell.prev = fb;
    newCell.next = nx;
    fb.next = newCell;
    if (nx !== null) nx.prev = newCell; else this.top = newCell;
    this.size++;
    newCell.alive = true;
    newCell.lastHtml = newCell;
    newCell.spBefore = fb;
    newCell.sbD = (fb.flags & F_SCOPE) ? fb : fb.sbD;
    newCell.sbL = (fb.flags & (F_SCOPE | F_LIST)) ? fb : fb.sbL;
    newCell.sbB = (fb.flags & (F_SCOPE | F_BUTTON)) ? fb : fb.sbB;
    newCell.sbT = (fb.flags & F_TSCOPE) ? fb : fb.sbT;
    let after = pred;
    let before;
    if (after === null) {
      after = namePrev;
      before = after !== null ? after.nameNext : nameNext;
    } else {
      before = after.nameNext;
    }
    newCell.namePrev = after;
    newCell.nameNext = before;
    if (after !== null) after.nameNext = newCell;
    if (before !== null) before.namePrev = newCell; else this.nameTop.set(newCell.key, newCell);
  }
};

// --- token entry points ---

TB.adjustedCurrent = function () {
  return this.ctx !== null && this.size === 1 ? this.ctx : this.top;
};

// True when character tokens are currently handled by the rules for
// foreign content (U+0000 becomes U+FFFD rather than being dropped).
TB.charsAreForeign = function () {
  const acn = this.adjustedCurrent();
  return acn !== null && acn.ns !== NS_HTML && !(acn.flags & (F_MTIP | F_HIP));
};

// True when `<![CDATA[` starts a CDATA section. The standard's wording
// is "the adjusted current node is not an element in the HTML
// namespace"; every browser engine (and parse5) additionally excludes
// HTML and MathML text integration points, so that
// `<svg><foreignObject><![CDATA[…` is a bogus comment ending at the
// first `>`. The engines' behaviour decides what executes, so it is
// what is implemented here.
TB.cdataAllowed = function () {
  return this.charsAreForeign();
};

TB.startTag = function (tok) {
  this.skipLF = false;
  this.curStart = tok.start;
  this.curEnd = tok.end;
  this.curIsEnd = false;
  this.curName = tok.tagName;
  this.ack = false;
  this.tokState = T_DATA;
  if (this.inertDepth > 0) tok.inert = true;
  const name = tok.tagName;
  const acn = this.adjustedCurrent();
  if (acn === null || acn.ns === NS_HTML ||
      ((acn.flags & F_MTIP) && name !== 'mglyph' && name !== 'malignmark') ||
      (acn.ns === NS_MATHML && acn.name === 'annotation-xml' && name === 'svg') ||
      (acn.flags & F_HIP)) {
    this.startHtml(tok, name);
  } else {
    this.startForeign(tok, name, acn);
  }
};

TB.startHtml = function (tok, name) {
  while (this.startByMode(tok, name)) { /* reprocess in the new mode */ }
};

TB.startForeign = function (tok, name, acn) {
  if (BREAKOUT_TAGS.has(name) ||
      (name === 'font' && (hasNamedAttr(tok, 'color') || hasNamedAttr(tok, 'face') || hasNamedAttr(tok, 'size')))) {
    for (;;) {
      const t = this.top;
      if (t.ns === NS_HTML || (t.flags & (F_MTIP | F_HIP))) break;
      this.pop();
    }
    this.startHtml(tok, name);
    return;
  }
  this.insertForeign(tok, name, acn.ns);
  if (tok.selfClosing) {
    this.ack = true;
    this.pop();
  }
};

TB.endTag = function (tok) {
  this.skipLF = false;
  this.curStart = tok.start;
  this.curEnd = tok.end;
  this.curIsEnd = true;
  this.curName = tok.tagName;
  const name = tok.tagName;
  const acn = this.adjustedCurrent();
  if (acn === null || acn.ns === NS_HTML) {
    this.endHtml(tok, name);
    return;
  }
  // Rules for foreign content.
  if (name === 'br' || name === 'p') {
    for (;;) {
      const t = this.top;
      if (t.ns === NS_HTML || (t.flags & (F_MTIP | F_HIP))) break;
      this.pop();
    }
    this.endHtml(tok, name);
    return;
  }
  if (this.top === this.bottom) return;
  // The walk up through the foreign elements below the nearest HTML
  // element: a match there closes it, otherwise the HTML rules apply.
  const c = this.nameTop.get('\0' + name);
  if (c !== undefined && c.lastHtml === this.top.lastHtml) {
    this.popUntilCell(c);
    return;
  }
  this.endHtml(tok, name);
};

TB.endHtml = function (tok, name) {
  while (this.endByMode(tok, name)) { /* reprocess in the new mode */ }
};

TB.comment = function (tok) {
  this.skipLF = false;
  this.curStart = tok.start;
  this.curEnd = tok.end;
  this.curIsEnd = false;
  if (this.top === null) {
    this.doc.children.push(this.commentNode(tok));
    return;
  }
  const acn = this.adjustedCurrent();
  if (acn.ns === NS_HTML) {
    switch (this.mode) {
      case M_INITIAL: case M_BEFORE_HTML: case M_AFTER_AFTER_BODY: case M_AFTER_AFTER_FRAMESET:
        this.doc.children.push(this.commentNode(tok));
        return;
      case M_AFTER_BODY:
        this.bottom.node.children.push(this.commentNode(tok));
        return;
      default:
        break;
    }
  }
  this.insertComment(tok);
};

TB.doctype = function (tok) {
  this.skipLF = false;
  this.curStart = tok.start;
  this.curEnd = tok.end;
  this.curIsEnd = false;
  if (this.mode !== M_INITIAL || this.ctx !== null) return;
  this.doc.children.push({
    type: 'doctype',
    value: tok.value,
    name: tok.name === null ? '' : tok.name,
    publicId: tok.publicId === null ? '' : tok.publicId,
    systemId: tok.systemId === null ? '' : tok.systemId,
    loc: { start: tok.start, end: tok.end },
  });
  this.quirks = doctypeIsQuirky(tok);
  this.mode = M_BEFORE_HTML;
};

// A run of character tokens (the text between two non-character
// tokens). U+0000 is still present: what happens to it depends on
// where the characters are processed.
TB.chars = function (text, s, e) {
  if (this.skipLF) {
    this.skipLF = false;
    if (text.charCodeAt(0) === 10) {
      text = text.slice(1);
      if (text === '') return;
    }
  }
  this.curStart = s;
  this.curEnd = e;
  this.curIsEnd = false;
  if (this.charsAreForeign()) {
    text = replaceNul(text);
    this.insertText(text, s, e);
    if (this.framesetOk && NON_WS_RE.test(text)) this.framesetOk = false;
    return;
  }
  for (;;) {
    switch (this.mode) {
      case M_IN_BODY: case M_IN_CAPTION: case M_IN_CELL: case M_IN_TEMPLATE:
        this.charsInBody(text, s, e);
        return;
      case M_TEXT:
        this.insertText(text, s, e);
        return;
      case M_IN_TABLE: case M_IN_TABLE_BODY: case M_IN_ROW: {
        const t = this.top;
        if (t.ns === NS_HTML && ((t.flags & F_TABLEISH) || t.name === 'template')) {
          // "In table text": the whole run is foster-parented when it
          // contains anything but whitespace.
          if (text.indexOf('\0') >= 0) {
            text = text.replace(NUL_RE_G, '');
            if (text === '') return;
          }
          if (!NON_WS_RE.test(text)) {
            this.insertText(text, s, e);
            return;
          }
        }
        this.foster = true;
        this.charsInBody(text, s, e);
        this.foster = false;
        return;
      }
      case M_INITIAL: case M_BEFORE_HTML: case M_BEFORE_HEAD: {
        const k = leadingWsLength(text);
        if (k === text.length) return;
        if (k > 0) text = text.slice(k);
        if (this.mode === M_INITIAL) {
          this.quirks = true;
          this.mode = M_BEFORE_HTML;
        } else if (this.mode === M_BEFORE_HTML) {
          this.createHtml(null);
        } else {
          this.createHead(null);
        }
        continue;
      }
      case M_IN_HEAD: case M_AFTER_HEAD: {
        const k = leadingWsLength(text);
        if (k > 0) this.insertText(text.slice(0, k), s, e);
        if (k === text.length) return;
        if (k > 0) text = text.slice(k);
        if (this.mode === M_IN_HEAD) {
          this.pop();
          this.mode = M_AFTER_HEAD;
        } else {
          this.insertImplied('body');
          this.framesetOk = true;
          this.mode = M_IN_BODY;
        }
        continue;
      }
      case M_IN_COLUMN_GROUP: {
        const k = leadingWsLength(text);
        if (k > 0) this.insertText(text.slice(0, k), s, e);
        if (k === text.length) return;
        if (k > 0) text = text.slice(k);
        if (!(this.top.ns === NS_HTML && this.top.name === 'colgroup')) {
          // Every non-whitespace character is ignored on its own.
          this.insertText(text.replace(NON_WS_RE_G, ''), s, e);
          return;
        }
        this.pop();
        this.mode = M_IN_TABLE;
        continue;
      }
      case M_AFTER_BODY: case M_AFTER_AFTER_BODY: {
        const k = leadingWsLength(text);
        if (k > 0) this.charsInBody(text.slice(0, k), s, e);
        if (k === text.length) return;
        if (k > 0) text = text.slice(k);
        this.mode = M_IN_BODY;
        continue;
      }
      case M_IN_FRAMESET: case M_AFTER_FRAMESET:
        this.insertText(text.replace(NON_WS_RE_G, ''), s, e);
        return;
      default: {
        // After after frameset: whitespace uses the "in body" rules,
        // everything else is ignored.
        const ws = text.replace(NON_WS_RE_G, '');
        if (ws !== '') this.charsInBody(ws, s, e);
        return;
      }
    }
  }
};

TB.charsInBody = function (text, s, e) {
  if (text.indexOf('\0') >= 0) {
    text = text.replace(NUL_RE_G, '');
    if (text === '') return;
  }
  this.reconstruct();
  this.insertText(text, s, e);
  if (this.framesetOk && NON_WS_RE.test(text)) this.framesetOk = false;
};

TB.createHtml = function (tok) {
  const t = tok === null ? this.impliedToken('html') : tok;
  const node = this.makeNode(t, 'html', NS_HTML, 'html');
  this.doc.children.push(node);
  node[PARENT] = this.doc;
  this.push(new Cell(node, t, 'html', NS_HTML, HTML_FLAGS.get('html')));
  this.mode = M_BEFORE_HEAD;
};

TB.createHead = function (tok) {
  const t = tok === null ? this.impliedToken('head') : tok;
  const cell = this.insertElement(t, 'head');
  this.headNode = cell.node;
  this.headTok = t;
  this.mode = M_IN_HEAD;
};

TB.eof = function (pos) {
  this.skipLF = false;
  this.curStart = pos;
  this.curEnd = pos;
  this.curIsEnd = false;
  this.curName = '';
  for (;;) {
    switch (this.mode) {
      case M_INITIAL:
        this.quirks = true;
        this.mode = M_BEFORE_HTML;
        continue;
      case M_BEFORE_HTML:
        this.createHtml(null);
        continue;
      case M_BEFORE_HEAD:
        this.createHead(null);
        continue;
      case M_IN_HEAD:
        this.pop();
        this.mode = M_AFTER_HEAD;
        continue;
      case M_AFTER_HEAD:
        this.insertImplied('body');
        this.mode = M_IN_BODY;
        continue;
      case M_TEXT:
        this.pop();
        this.mode = this.originalMode;
        continue;
      case M_IN_BODY: case M_IN_TABLE: case M_IN_CAPTION: case M_IN_COLUMN_GROUP:
      case M_IN_TABLE_BODY: case M_IN_ROW: case M_IN_CELL: case M_IN_TEMPLATE:
        if (this.templateModes.length > 0 && this.nameTop.has('template')) {
          this.popUntilName('template');
          this.afeClearToMarker();
          this.templateModes.pop();
          this.resetMode();
          continue;
        }
        break;
      default:
        break;
    }
    break;
  }
  while (this.top !== null) this.pop();
};

// --- insertion modes: start tags (return true to reprocess) ---

TB.startByMode = function (tok, name) {
  switch (this.mode) {
    case M_IN_BODY: return this.startInBody(tok, name);
    case M_INITIAL:
      this.quirks = true;
      this.mode = M_BEFORE_HTML;
      return true;
    case M_BEFORE_HTML:
      if (name === 'html') {
        this.createHtml(tok);
        return false;
      }
      this.createHtml(null);
      return true;
    case M_BEFORE_HEAD:
      if (name === 'html') return this.startInBody(tok, name);
      if (name === 'head') {
        this.createHead(tok);
        return false;
      }
      this.createHead(null);
      return true;
    case M_IN_HEAD: return this.startInHead(tok, name);
    case M_AFTER_HEAD: return this.startAfterHead(tok, name);
    case M_TEXT:
      tok.ignored = true;
      return false;
    case M_IN_TABLE: return this.startInTable(tok, name);
    case M_IN_CAPTION:
      if (TABLE_STRUCTURE_TAGS.has(name)) {
        if (!this.inTableScope('caption')) {
          tok.ignored = true;
          return false;
        }
        this.closeCaption();
        return true;
      }
      return this.startInBody(tok, name);
    case M_IN_COLUMN_GROUP:
      if (name === 'html') return this.startInBody(tok, name);
      if (name === 'col') {
        this.insertElement(tok, name);
        this.pop();
        this.ack = true;
        return false;
      }
      if (name === 'template') return this.startInHead(tok, name);
      if (!(this.top.ns === NS_HTML && this.top.name === 'colgroup')) {
        tok.ignored = true;
        return false;
      }
      this.pop();
      this.mode = M_IN_TABLE;
      return true;
    case M_IN_TABLE_BODY: return this.startInTableBody(tok, name);
    case M_IN_ROW: return this.startInRow(tok, name);
    case M_IN_CELL:
      if (TABLE_STRUCTURE_TAGS.has(name)) {
        if (!this.inTableScope('td') && !this.inTableScope('th')) {
          tok.ignored = true;
          return false;
        }
        this.closeCell();
        return true;
      }
      return this.startInBody(tok, name);
    case M_IN_TEMPLATE: {
      if (HEAD_START_TAGS.has(name)) return this.startInHead(tok, name);
      let next;
      switch (name) {
        case 'caption': case 'colgroup': case 'tbody': case 'tfoot': case 'thead':
          next = M_IN_TABLE; break;
        case 'col': next = M_IN_COLUMN_GROUP; break;
        case 'tr': next = M_IN_TABLE_BODY; break;
        case 'td': case 'th': next = M_IN_ROW; break;
        default: next = M_IN_BODY; break;
      }
      this.templateModes[this.templateModes.length - 1] = next;
      this.mode = next;
      return true;
    }
    case M_AFTER_BODY: case M_AFTER_AFTER_BODY:
      if (name === 'html') return this.startInBody(tok, name);
      this.mode = M_IN_BODY;
      return true;
    case M_IN_FRAMESET:
      if (name === 'html') return this.startInBody(tok, name);
      if (name === 'frameset') {
        this.insertElement(tok, name);
        return false;
      }
      if (name === 'frame') {
        this.insertElement(tok, name);
        this.pop();
        this.ack = true;
        return false;
      }
      if (name === 'noframes') return this.startInHead(tok, name);
      tok.ignored = true;
      return false;
    default:
      // After frameset, after after frameset.
      if (name === 'html') return this.startInBody(tok, name);
      if (name === 'noframes') return this.startInHead(tok, name);
      tok.ignored = true;
      return false;
  }
};

TB.startInHead = function (tok, name) {
  switch (name) {
    case 'html':
      return this.startInBody(tok, name);
    case 'base': case 'basefont': case 'bgsound': case 'link': case 'meta':
      this.insertElement(tok, name);
      this.pop();
      this.ack = true;
      return false;
    case 'title':
      this.rawText(tok, name, T_RCDATA);
      return false;
    case 'noscript': case 'noframes': case 'style':
      this.rawText(tok, name, T_RAWTEXT);
      return false;
    case 'script':
      this.rawText(tok, name, T_SCRIPT);
      return false;
    case 'template': {
      this.afeMarker();
      this.framesetOk = false;
      this.mode = M_IN_TEMPLATE;
      this.templateModes.push(M_IN_TEMPLATE);
      const host = this.top;
      const cell = this.insertElement(tok, name);
      // The contents of a template are inert, except when the template
      // is a declarative shadow root (its contents become the host's
      // live shadow tree) or a `for` patch (its contents replace live
      // content); both are treated as live.
      let live = hasNamedAttr(tok, 'for');
      if (!live && this.allowShadowRoots && host !== this.bottom) {
        const mode = attrValue(tok, 'shadowrootmode');
        if (mode !== null) {
          const m = asciiLower(mode);
          live = m === 'open' || m === 'closed';
        }
      }
      if (!live) {
        cell.inertTemplate = true;
        this.inertDepth++;
      }
      return false;
    }
    case 'head':
      tok.ignored = true;
      return false;
    default:
      this.pop();
      this.mode = M_AFTER_HEAD;
      return true;
  }
};

TB.startAfterHead = function (tok, name) {
  if (name === 'html') return this.startInBody(tok, name);
  if (name === 'body') {
    this.insertElement(tok, name);
    this.framesetOk = false;
    this.mode = M_IN_BODY;
    return false;
  }
  if (name === 'frameset') {
    this.insertElement(tok, name);
    this.mode = M_IN_FRAMESET;
    return false;
  }
  if (HEAD_START_TAGS.has(name)) {
    // Processed inside the (already closed) head element.
    const headCell = new Cell(this.headNode, this.headTok, 'head', NS_HTML, HTML_FLAGS.get('head'));
    this.push(headCell);
    this.startInHead(tok, name);
    const end = this.headNode.loc.end;
    this.remove(headCell);
    this.headNode.loc.end = end;
    return false;
  }
  if (name === 'head') {
    tok.ignored = true;
    return false;
  }
  this.insertImplied('body');
  this.framesetOk = true;
  this.mode = M_IN_BODY;
  return true;
};

TB.startInBody = function (tok, name) {
  switch (BODY_START.get(name)) {
    case 1: // html
      if (this.ctx !== null || this.nameTop.has('template')) {
        tok.ignored = true;
        return false;
      }
      this.mergeAttrs(tok, this.bottom.node);
      return false;
    case 2:
      return this.startInHead(tok, name);
    case 3: { // body
      const second = this.bottom.next;
      if (second === null || second.name !== 'body' || second.ns !== NS_HTML ||
          this.nameTop.has('template')) {
        tok.ignored = true;
        return false;
      }
      this.framesetOk = false;
      this.mergeAttrs(tok, second.node);
      return false;
    }
    case 4: { // frameset
      const second = this.bottom.next;
      if (second === null || second.name !== 'body' || second.ns !== NS_HTML ||
          !this.framesetOk) {
        tok.ignored = true;
        return false;
      }
      this.detach(second.node);
      while (this.top !== this.bottom) this.pop();
      this.insertElement(tok, name);
      this.mode = M_IN_FRAMESET;
      return false;
    }
    case 5:
      if (this.inButtonScope('p')) this.closeP();
      this.insertElement(tok, name);
      return false;
    case 6:
      if (this.inButtonScope('p')) this.closeP();
      if (this.top.flags & F_HEADING) this.pop();
      this.insertElement(tok, name);
      return false;
    case 7:
      if (this.inButtonScope('p')) this.closeP();
      this.insertElement(tok, name);
      this.skipLF = true;
      this.framesetOk = false;
      return false;
    case 8: // form
      if (this.formCell !== null && !this.parsingTemplate()) {
        tok.ignored = true;
        return false;
      }
      if (this.inButtonScope('p')) this.closeP();
      {
        const cell = this.insertElement(tok, name);
        if (!this.parsingTemplate()) this.formCell = cell;
      }
      return false;
    case 9: { // li
      this.framesetOk = false;
      const l = this.lTop();
      if (l.ns === NS_HTML && l.name === 'li') {
        this.impliedEnd('li');
        this.popUntilCell(l);
      }
      if (this.inButtonScope('p')) this.closeP();
      this.insertElement(tok, name);
      return false;
    }
    case 10: { // dd, dt
      this.framesetOk = false;
      const l = this.lTop();
      if (l.ns === NS_HTML && (l.name === 'dd' || l.name === 'dt')) {
        this.impliedEnd(l.name);
        this.popUntilCell(l);
      }
      if (this.inButtonScope('p')) this.closeP();
      this.insertElement(tok, name);
      return false;
    }
    case 11:
      if (this.inButtonScope('p')) this.closeP();
      this.insertElement(tok, name);
      this.tokState = T_PLAINTEXT;
      return false;
    case 12:
      if (this.inScope('button')) {
        this.impliedEnd(null);
        this.popUntilName('button');
      }
      this.reconstruct();
      this.insertElement(tok, name);
      this.framesetOk = false;
      return false;
    case 13: { // a
      const existing = this.afeLastNamed('a');
      if (existing !== null) {
        const cell = existing.cell;
        this.adoption('a');
        if (existing.inList) this.afeRemove(existing);
        if (cell.alive) this.remove(cell);
      }
      this.reconstruct();
      this.afePush(this.insertElement(tok, name));
      return false;
    }
    case 14:
      this.reconstruct();
      this.afePush(this.insertElement(tok, name));
      return false;
    case 15:
      this.reconstruct();
      if (this.inScope('nobr')) {
        this.adoption('nobr');
        this.reconstruct();
      }
      this.afePush(this.insertElement(tok, name));
      return false;
    case 16:
      this.reconstruct();
      this.insertElement(tok, name);
      this.afeMarker();
      this.framesetOk = false;
      return false;
    case 17:
      if (!this.quirks && this.inButtonScope('p')) this.closeP();
      this.insertElement(tok, name);
      this.framesetOk = false;
      this.mode = M_IN_TABLE;
      return false;
    case 18:
      this.reconstruct();
      this.insertElement(tok, name);
      this.pop();
      this.ack = true;
      this.framesetOk = false;
      return false;
    case 19: // input
      if (this.ctx !== null && this.ctx.ns === NS_HTML && this.ctx.name === 'select') {
        tok.ignored = true;
        return false;
      }
      if (this.inScope('select')) this.popUntilName('select');
      this.reconstruct();
      this.insertElement(tok, name);
      this.pop();
      this.ack = true;
      if (!isHiddenInput(tok)) this.framesetOk = false;
      return false;
    case 20:
      this.insertElement(tok, name);
      this.pop();
      this.ack = true;
      return false;
    case 21:
      if (this.inButtonScope('p')) this.closeP();
      if (this.inScope('select')) this.impliedEnd(null);
      this.insertElement(tok, name);
      this.pop();
      this.ack = true;
      this.framesetOk = false;
      return false;
    case 22:
      return this.startInBody(tok, 'img');
    case 23:
      this.insertElement(tok, name);
      this.skipLF = true;
      this.tokState = T_RCDATA;
      this.originalMode = this.mode;
      this.framesetOk = false;
      this.mode = M_TEXT;
      return false;
    case 24:
      if (this.inButtonScope('p')) this.closeP();
      this.reconstruct();
      this.framesetOk = false;
      this.rawText(tok, name, T_RAWTEXT);
      return false;
    case 25:
      this.framesetOk = false;
      this.rawText(tok, name, T_RAWTEXT);
      return false;
    case 26:
      this.rawText(tok, name, T_RAWTEXT);
      return false;
    case 27: // select
      if (this.ctx !== null && this.ctx.ns === NS_HTML && this.ctx.name === 'select') {
        tok.ignored = true;
        return false;
      }
      if (this.inScope('select')) {
        // Acts as the missing </select>; no element is created.
        tok.ignored = true;
        this.popUntilName('select');
        return false;
      }
      this.reconstruct();
      this.insertElement(tok, name);
      this.framesetOk = false;
      return false;
    case 28: // option
      if (this.inScope('select')) {
        this.impliedEnd('optgroup');
      } else if (this.top.ns === NS_HTML && this.top.name === 'option') {
        this.pop();
      }
      this.reconstruct();
      this.insertElement(tok, name);
      return false;
    case 29: // optgroup
      if (this.inScope('select')) {
        this.impliedEnd(null);
      } else if (this.top.ns === NS_HTML && this.top.name === 'option') {
        this.pop();
      }
      this.reconstruct();
      this.insertElement(tok, name);
      return false;
    case 30:
      if (this.inScope('ruby')) this.impliedEnd(null);
      this.insertElement(tok, name);
      return false;
    case 31:
      if (this.inScope('ruby')) this.impliedEnd('rtc');
      this.insertElement(tok, name);
      return false;
    case 32: case 33:
      this.reconstruct();
      this.insertForeign(tok, name, name === 'svg' ? NS_SVG : NS_MATHML);
      if (tok.selfClosing) {
        this.pop();
        this.ack = true;
      }
      return false;
    case 34:
      tok.ignored = true;
      return false;
    default:
      this.reconstruct();
      this.insertElement(tok, name);
      return false;
  }
};

TB.startInTable = function (tok, name) {
  switch (name) {
    case 'caption':
      this.clearToTableContext();
      this.afeMarker();
      this.insertElement(tok, name);
      this.mode = M_IN_CAPTION;
      return false;
    case 'colgroup':
      this.clearToTableContext();
      this.insertElement(tok, name);
      this.mode = M_IN_COLUMN_GROUP;
      return false;
    case 'col':
      this.clearToTableContext();
      this.insertImplied('colgroup');
      this.mode = M_IN_COLUMN_GROUP;
      return true;
    case 'tbody': case 'tfoot': case 'thead':
      this.clearToTableContext();
      this.insertElement(tok, name);
      this.mode = M_IN_TABLE_BODY;
      return false;
    case 'td': case 'th': case 'tr':
      this.clearToTableContext();
      this.insertImplied('tbody');
      this.mode = M_IN_TABLE_BODY;
      return true;
    case 'table':
      if (!this.inTableScope('table')) {
        tok.ignored = true;
        return false;
      }
      this.popUntilName('table');
      this.resetMode();
      return true;
    case 'style': case 'script': case 'template':
      return this.startInHead(tok, name);
    case 'input':
      if (isHiddenInput(tok)) {
        this.insertElement(tok, name);
        this.pop();
        this.ack = true;
        return false;
      }
      break;
    case 'form':
      if (this.formCell !== null && !this.parsingTemplate()) {
        tok.ignored = true;
        return false;
      }
      {
        const cell = this.insertElement(tok, name);
        if (!this.parsingTemplate()) this.formCell = cell;
        this.pop();
      }
      return false;
    default:
      break;
  }
  this.foster = true;
  const again = this.startInBody(tok, name);
  this.foster = false;
  return again;
};

TB.startInTableBody = function (tok, name) {
  switch (name) {
    case 'tr':
      this.clearToTableBodyContext();
      this.insertElement(tok, name);
      this.mode = M_IN_ROW;
      return false;
    case 'th': case 'td':
      this.clearToTableBodyContext();
      this.insertImplied('tr');
      this.mode = M_IN_ROW;
      return true;
    case 'caption': case 'col': case 'colgroup': case 'tbody': case 'tfoot': case 'thead':
      if (!this.inTableScope('tbody') && !this.inTableScope('thead') && !this.inTableScope('tfoot')) {
        tok.ignored = true;
        return false;
      }
      this.clearToTableBodyContext();
      this.pop();
      this.mode = M_IN_TABLE;
      return true;
    default:
      return this.startInTable(tok, name);
  }
};

TB.startInRow = function (tok, name) {
  switch (name) {
    case 'th': case 'td':
      this.clearToTableRowContext();
      this.insertElement(tok, name);
      this.mode = M_IN_CELL;
      this.afeMarker();
      return false;
    case 'caption': case 'col': case 'colgroup': case 'tbody': case 'tfoot': case 'thead': case 'tr':
      if (!this.inTableScope('tr')) {
        tok.ignored = true;
        return false;
      }
      this.clearToTableRowContext();
      this.pop();
      this.mode = M_IN_TABLE_BODY;
      return true;
    default:
      return this.startInTable(tok, name);
  }
};

// --- insertion modes: end tags (return true to reprocess) ---

TB.endByMode = function (tok, name) {
  switch (this.mode) {
    case M_IN_BODY: return this.endInBody(tok, name);
    case M_INITIAL:
      this.quirks = true;
      this.mode = M_BEFORE_HTML;
      return true;
    case M_BEFORE_HTML:
      if (name === 'head' || name === 'body' || name === 'html' || name === 'br') {
        this.createHtml(null);
        return true;
      }
      return false;
    case M_BEFORE_HEAD:
      if (name === 'head' || name === 'body' || name === 'html' || name === 'br') {
        this.createHead(null);
        return true;
      }
      return false;
    case M_IN_HEAD: return this.endInHead(tok, name);
    case M_AFTER_HEAD:
      if (name === 'template') return this.endInHead(tok, name);
      if (name === 'body' || name === 'html' || name === 'br') {
        this.insertImplied('body');
        this.framesetOk = true;
        this.mode = M_IN_BODY;
        return true;
      }
      return false;
    case M_TEXT:
      this.pop();
      this.mode = this.originalMode;
      return false;
    case M_IN_TABLE: return this.endInTable(tok, name);
    case M_IN_CAPTION:
      if (name === 'caption' || name === 'table') {
        if (!this.inTableScope('caption')) return false;
        this.closeCaption();
        return name === 'table';
      }
      switch (name) {
        case 'body': case 'col': case 'colgroup': case 'html': case 'tbody': case 'td':
        case 'tfoot': case 'th': case 'thead': case 'tr':
          return false;
        default:
          return this.endInBody(tok, name);
      }
    case M_IN_COLUMN_GROUP:
      if (name === 'col') return false;
      if (name === 'template') return this.endInHead(tok, name);
      if (!(this.top.ns === NS_HTML && this.top.name === 'colgroup')) return false;
      this.pop();
      this.mode = M_IN_TABLE;
      return name !== 'colgroup';
    case M_IN_TABLE_BODY:
      switch (name) {
        case 'tbody': case 'tfoot': case 'thead':
          if (!this.inTableScope(name)) return false;
          this.clearToTableBodyContext();
          this.pop();
          this.mode = M_IN_TABLE;
          return false;
        case 'table':
          if (!this.inTableScope('tbody') && !this.inTableScope('thead') && !this.inTableScope('tfoot')) {
            return false;
          }
          this.clearToTableBodyContext();
          this.pop();
          this.mode = M_IN_TABLE;
          return true;
        case 'body': case 'caption': case 'col': case 'colgroup': case 'html': case 'td':
        case 'th': case 'tr':
          return false;
        default:
          return this.endInTable(tok, name);
      }
    case M_IN_ROW:
      switch (name) {
        case 'tr': case 'table':
          if (!this.inTableScope('tr')) return false;
          this.clearToTableRowContext();
          this.pop();
          this.mode = M_IN_TABLE_BODY;
          return name === 'table';
        case 'tbody': case 'tfoot': case 'thead':
          if (!this.inTableScope(name) || !this.inTableScope('tr')) return false;
          this.clearToTableRowContext();
          this.pop();
          this.mode = M_IN_TABLE_BODY;
          return true;
        case 'body': case 'caption': case 'col': case 'colgroup': case 'html': case 'td':
        case 'th':
          return false;
        default:
          return this.endInTable(tok, name);
      }
    case M_IN_CELL:
      switch (name) {
        case 'td': case 'th':
          if (!this.inTableScope(name)) return false;
          this.impliedEnd(null);
          this.popUntilName(name);
          this.afeClearToMarker();
          this.mode = M_IN_ROW;
          return false;
        case 'body': case 'caption': case 'col': case 'colgroup': case 'html':
          return false;
        case 'table': case 'tbody': case 'tfoot': case 'thead': case 'tr':
          if (!this.inTableScope(name)) return false;
          this.closeCell();
          return true;
        default:
          return this.endInBody(tok, name);
      }
    case M_IN_TEMPLATE:
      if (name === 'template') return this.endInHead(tok, name);
      return false;
    case M_AFTER_BODY:
      if (name === 'html') {
        if (this.ctx === null) this.mode = M_AFTER_AFTER_BODY;
        return false;
      }
      this.mode = M_IN_BODY;
      return true;
    case M_IN_FRAMESET:
      if (name === 'frameset' && this.top !== this.bottom) {
        this.pop();
        if (this.ctx === null && !(this.top.ns === NS_HTML && this.top.name === 'frameset')) {
          this.mode = M_AFTER_FRAMESET;
        }
      }
      return false;
    case M_AFTER_FRAMESET:
      if (name === 'html') this.mode = M_AFTER_AFTER_FRAMESET;
      return false;
    case M_AFTER_AFTER_BODY:
      this.mode = M_IN_BODY;
      return true;
    default:
      return false;
  }
};

TB.endInHead = function (tok, name) {
  switch (name) {
    case 'head':
      this.pop();
      this.mode = M_AFTER_HEAD;
      return false;
    case 'body': case 'html': case 'br':
      this.pop();
      this.mode = M_AFTER_HEAD;
      return true;
    case 'template':
      this.endTemplate();
      return false;
    default:
      return false;
  }
};

TB.endInTable = function (tok, name) {
  switch (name) {
    case 'table':
      if (!this.inTableScope('table')) return false;
      this.popUntilName('table');
      this.resetMode();
      return false;
    case 'body': case 'caption': case 'col': case 'colgroup': case 'html': case 'tbody':
    case 'td': case 'tfoot': case 'th': case 'thead': case 'tr':
      return false;
    case 'template':
      return this.endInHead(tok, name);
    default: {
      this.foster = true;
      const again = this.endInBody(tok, name);
      this.foster = false;
      return again;
    }
  }
};

TB.endInBody = function (tok, name) {
  switch (BODY_END.get(name)) {
    case 1:
      this.endTemplate();
      return false;
    case 2:
      if (this.inScope('body')) this.mode = M_AFTER_BODY;
      return false;
    case 3:
      if (!this.inScope('body')) return false;
      this.mode = M_AFTER_BODY;
      return true;
    case 4:
      if (!this.inScope(name)) return false;
      this.impliedEnd(null);
      this.popUntilName(name);
      return false;
    case 5: // form
      if (!this.parsingTemplate()) {
        const cell = this.formCell;
        this.formCell = null;
        if (cell === null || !this.cellInScope(cell)) return false;
        this.impliedEnd(null);
        this.remove(cell);
      } else {
        if (!this.inScope('form')) return false;
        this.impliedEnd(null);
        this.popUntilName('form');
      }
      return false;
    case 6:
      if (!this.inButtonScope('p')) this.insertImplied('p');
      this.closeP();
      return false;
    case 7:
      if (!this.inListScope('li')) return false;
      this.impliedEnd('li');
      this.popUntilName('li');
      return false;
    case 8:
      if (!this.inScope(name)) return false;
      this.impliedEnd(name);
      this.popUntilName(name);
      return false;
    case 9:
      if (!this.inScope('h1') && !this.inScope('h2') && !this.inScope('h3') &&
          !this.inScope('h4') && !this.inScope('h5') && !this.inScope('h6')) {
        return false;
      }
      this.impliedEnd(null);
      for (;;) {
        const heading = this.top.flags & F_HEADING;
        this.pop();
        if (heading) break;
      }
      return false;
    case 10:
      this.adoption(name);
      return false;
    case 11:
      if (!this.inScope(name)) return false;
      this.impliedEnd(null);
      this.popUntilName(name);
      this.afeClearToMarker();
      return false;
    case 12: {
      // </br> is treated as <br>.
      this.reconstruct();
      const br = {
        type: 'start', start: tok.start, end: tok.end,
        tagName: 'br', tagRaw: tok.tagRaw, attrs: [],
      };
      this.insertElement(br, 'br');
      this.pop();
      this.framesetOk = false;
      return false;
    }
    default:
      this.anyOtherEnd(name);
      return false;
  }
};

// --- Parsing context -------------------------------------------------------

const AUTO_CONTEXT = new Map([
  ['html', '#document'], ['head', '#document'], ['body', '#document'], ['frameset', '#document'],
  ['tr', 'tbody'], ['td', 'tr'], ['th', 'tr'],
  ['tbody', 'table'], ['thead', 'table'], ['tfoot', 'table'], ['caption', 'table'],
  ['colgroup', 'table'], ['col', 'colgroup'], ['frame', 'frameset'],
]);

// Offset of the first character after leading whitespace, a BOM and
// `<!-- … -->` comments, or -1 when a comment is not closed. With
// `jsSpace` the additional JavaScript white space characters are
// skipped too. The two closing sequences are searched for at most once
// per stretch of input, so many comments stay linear.
function skipLeadingComments(src, jsSpace) {
  const n = src.length;
  let i = 0;
  let ddAt = -2;
  let dbAt = -2;
  for (;;) {
    while (i < n) {
      const c = src.charCodeAt(i);
      if (isWs(c) || c === 0xFEFF ||
          (jsSpace && (c === 0x0B || c === 0xA0 || c === 0x2028 || c === 0x2029))) {
        i++;
      } else {
        break;
      }
    }
    if (!src.startsWith('<!--', i)) return i;
    if (ddAt !== -1 && ddAt < i + 2) ddAt = src.indexOf('-->', i + 2);
    if (dbAt !== -1 && dbAt < i + 4) dbAt = src.indexOf('--!>', i + 4);
    if (ddAt === -1 && dbAt === -1) return -1;
    if (dbAt === -1 || (ddAt !== -1 && ddAt <= dbAt)) i = ddAt + 3;
    else i = dbAt + 4;
  }
}

function inferContext(src) {
  const i = skipLeadingComments(src, false);
  if (i < 0 || src.charCodeAt(i) !== 60 /* < */) return 'div';
  if (src.charCodeAt(i + 1) === 33 /* ! */) {
    return asciiLower(src.slice(i + 2, i + 9)) === 'doctype' ? '#document' : 'div';
  }
  if (!isAsciiAlpha(src.charCodeAt(i + 1))) return 'div';
  let j = i + 1;
  while (j < src.length && !isTagNameEnd(src.charCodeAt(j))) j++;
  return AUTO_CONTEXT.get(asciiLower(src.slice(i + 1, j))) || 'div';
}

function inferContextFromTokens(tokens) {
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (!t) continue;
    if (t.type === 'comment' || t.type === 'ignored') continue;
    if (t.type === 'text') {
      if (!NON_WS_RE.test(String(t.value == null ? '' : t.value).replace(/\uFEFF/g, ''))) continue;
      return 'div';
    }
    if (t.type === 'doctype') return '#document';
    if (t.type === 'start' || t.type === 'self') {
      return AUTO_CONTEXT.get(String(t.tagName)) || 'div';
    }
    return 'div';
  }
  return 'div';
}

// Normalise options.context: null for a document, { name, ns, attrs }
// for a fragment.
function resolveContext(context, infer) {
  let ctx = context;
  if (ctx === undefined || ctx === null || ctx === 'auto') ctx = infer();
  if (ctx === '#document') return null;
  if (typeof ctx === 'string') {
    const name = asciiLower(ctx);
    if (name === 'svg') return { name, ns: NS_SVG, attrs: [] };
    if (name === 'math') return { name, ns: NS_MATHML, attrs: [] };
    return { name, ns: NS_HTML, attrs: [] };
  }
  const ns = ctx.namespace === NS_SVG || ctx.namespace === NS_MATHML ? ctx.namespace : NS_HTML;
  const attrs = [];
  if (ctx.attrs) {
    for (const key of Object.keys(ctx.attrs)) {
      attrs.push({ name: asciiLower(key), value: String(ctx.attrs[key]) });
    }
  }
  return {
    name: asciiLower(String(ctx.tag || ctx.name || 'div')), ns, attrs,
    insideForm: !!ctx.insideForm,
  };
}

// --- Tokenizer ---------------------------------------------------------------

const TOK_TEXT = 'text';
const TOK_START = 'start';
const TOK_END = 'end';
const TOK_SELF = 'self';
const TOK_COMMENT = 'comment';
const TOK_DOCTYPE = 'doctype';
const TOK_CDATA = 'cdata';
const TOK_IGNORED = 'ignored';

// Run the tokenizer and the tree builder over `src`. Returns the token
// list; the tree is available from the builder.
function run(src, builder) {
  const n = src.length;
  const tokens = [];
  let state = builder.initialTokState;
  let endName = null;          // tag name of the "appropriate end tag"
  let i = 0;

  // Character tokens are handed to the tree builder as one run per
  // stretch of text between two other tokens.
  let pend = '';
  let pendStart = 0;
  let pendEnd = 0;

  // Cached forward searches (each needle is searched for at most once
  // per stretch of input, which keeps inputs like 100k unterminated
  // `<!--` or `<!x` linear).
  let gtAt = -2;
  let ddAt = -2;       // `-->`
  let dbAt = -2;       // `--!>`
  let cdAt = -2;       // `]]>`

  // A byte order mark at the start of a document belongs to its
  // encoding, not to its content: decoding removes it before the
  // tokenizer runs. It is kept as an empty text token so that offsets
  // and source text still line up. (In a fragment — a string handed to
  // innerHTML — U+FEFF is an ordinary character.)
  if (builder.ctx === null && src.charCodeAt(0) === 0xFEFF) {
    tokens.push({ type: TOK_TEXT, start: 0, end: 1, value: '', src: '\uFEFF', [ORIGINAL_VALUE]: '' });
    i = 1;
  }

  while (i < n) {
    if (state !== T_DATA) {
      // RCDATA / RAWTEXT / script data / PLAINTEXT: text up to the
      // appropriate end tag.
      let stop;
      if (state === T_PLAINTEXT) stop = n;
      else if (state === T_SCRIPT) stop = findScriptEnd(src, i, endName);
      else stop = findRawEnd(src, i, endName);
      if (stop > i) {
        const raw = src.slice(i, stop);
        let value = replaceNul(normalizeNewlines(raw));
        const rcdata = state === T_RCDATA;
        if (rcdata) value = decodeEntities(value, false);
        const tok = {
          type: TOK_TEXT, start: i, end: stop, value, src: raw, rawTag: endName,
          [ORIGINAL_VALUE]: value,
        };
        tok.raw = true;
        if (rcdata) tok.rcdata = true;
        tokens.push(tok);
        if (pend === '') pendStart = i;
        pend += value;
        pendEnd = stop;
        i = stop;
      }
      if (i >= n) break;
      const tag = scanTag(src, i, true);
      if (!tag.complete) {
        tokens.push({
          type: TOK_IGNORED, kind: 'eof-in-tag', start: i, end: n, src: src.slice(i),
          partial: { end: true, tagName: tag.tagName, tagRaw: tag.tagRaw, attrs: tag.attrs, stoppedIn: tag.stoppedIn, attr: tag.lastAttr },
        });
        i = n;
        break;
      }
      const tok = {
        type: TOK_END, start: i, end: tag.end, tagName: tag.tagName, tagRaw: tag.tagRaw,
        src: src.slice(i, tag.end),
      };
      tokens.push(tok);
      if (pend !== '') {
        builder.chars(pend, pendStart, pendEnd);
        pend = '';
      }
      builder.endTag(tok);
      state = T_DATA;
      endName = null;
      i = tag.end;
      continue;
    }

    // Data state: text up to the next `<` that opens markup.
    let lt;
    let from = i;
    for (;;) {
      lt = src.indexOf('<', from);
      if (lt < 0) { lt = n; break; }
      const c = src.charCodeAt(lt + 1);
      if (isAsciiAlpha(c) || c === 33 /* ! */ || c === 63 /* ? */) break;
      if (c === 47 /* / */) {
        if (lt + 2 >= n) lt = n;      // `</` at the end of input is text
        break;
      }
      from = lt + 1;
    }
    if (lt > i) {
      const raw = src.slice(i, lt);
      let value = normalizeNewlines(raw);
      if (value.indexOf('&') >= 0) value = decodeEntities(value, false);
      let tokValue = value;
      if (value.indexOf('\0') >= 0) {
        // U+0000 is dropped in HTML content and replaced in foreign
        // content; the tree builder decides which applies.
        if (pend !== '') {
          builder.chars(pend, pendStart, pendEnd);
          pend = '';
        }
        tokValue = builder.charsAreForeign()
          ? value.replace(NUL_RE_G, '\uFFFD')
          : value.replace(NUL_RE_G, '');
      }
      tokens.push({
        type: TOK_TEXT, start: i, end: lt, value: tokValue, src: raw,
        [ORIGINAL_VALUE]: tokValue,
      });
      if (pend === '') pendStart = i;
      pend += value;
      pendEnd = lt;
      i = lt;
      if (i >= n) break;
    }

    const c1 = src.charCodeAt(i + 1);
    if (isAsciiAlpha(c1)) {
      const tag = scanTag(src, i, false);
      if (!tag.complete) {
        tokens.push({
          type: TOK_IGNORED, kind: 'eof-in-tag', start: i, end: n, src: src.slice(i),
          partial: { end: false, tagName: tag.tagName, tagRaw: tag.tagRaw, attrs: tag.attrs, stoppedIn: tag.stoppedIn, attr: tag.lastAttr },
        });
        i = n;
        break;
      }
      const tok = {
        type: TOK_START, start: i, end: tag.end, tagName: tag.tagName, tagRaw: tag.tagRaw,
        attrs: tag.attrs, src: src.slice(i, tag.end),
      };
      if (tag.dropped !== null) tok.droppedAttrs = tag.dropped;
      if (tag.selfClosing) tok.selfClosing = true;
      tokens.push(tok);
      if (pend !== '') {
        builder.chars(pend, pendStart, pendEnd);
        pend = '';
      }
      builder.startTag(tok);
      i = tag.end;
      if (builder.tokState !== T_DATA) {
        state = builder.tokState;
        endName = tag.tagName;
      } else if (tag.selfClosing) {
        tok.type = TOK_SELF;
        // `<div/>`: the slash is ignored and the element stays open.
        if (!builder.ack && !tok.ignored) tok.slashIgnored = true;
      }
      continue;
    }

    if (c1 === 47 /* / */) {
      const c2 = src.charCodeAt(i + 2);
      if (isAsciiAlpha(c2)) {
        const tag = scanTag(src, i, true);
        if (!tag.complete) {
          tokens.push({
            type: TOK_IGNORED, kind: 'eof-in-tag', start: i, end: n, src: src.slice(i),
            partial: { end: true, tagName: tag.tagName, tagRaw: tag.tagRaw, attrs: tag.attrs, stoppedIn: tag.stoppedIn, attr: tag.lastAttr },
          });
          i = n;
          break;
        }
        const tok = {
          type: TOK_END, start: i, end: tag.end, tagName: tag.tagName, tagRaw: tag.tagRaw,
          src: src.slice(i, tag.end),
        };
        tokens.push(tok);
        if (pend !== '') {
          builder.chars(pend, pendStart, pendEnd);
          pend = '';
        }
        builder.endTag(tok);
        i = tag.end;
        continue;
      }
      if (c2 === 62 /* > */) {
        // `</>` emits nothing at all.
        tokens.push({ type: TOK_IGNORED, kind: 'empty-end-tag', start: i, end: i + 3, src: '</>' });
        i += 3;
        continue;
      }
    }

    // Comments, DOCTYPE, CDATA sections and bogus comments.
    let tok;
    if (c1 === 33 && src.charCodeAt(i + 2) === 45 && src.charCodeAt(i + 3) === 45) {
      if (ddAt !== -1 && ddAt < i + 2) ddAt = src.indexOf('-->', i + 2);
      if (dbAt !== -1 && dbAt < i + 4) dbAt = src.indexOf('--!>', i + 4);
      let dataEnd;
      let end;
      if (ddAt === -1 && dbAt === -1) {
        dataEnd = n;
        end = n;
        // An unterminated comment drops a trailing `-`, `--` or `--!`
        // that was on its way to closing it.
        const body = src.slice(i + 4);
        if (body.endsWith('--!')) dataEnd = n - 3;
        else if (body.endsWith('--')) dataEnd = n - 2;
        else if (body.endsWith('-')) dataEnd = n - 1;
        if (dataEnd < i + 4) dataEnd = i + 4;
      } else if (dbAt === -1 || (ddAt !== -1 && ddAt <= dbAt)) {
        dataEnd = ddAt;
        end = ddAt + 3;
      } else {
        dataEnd = dbAt;
        end = dbAt + 4;
      }
      const value = dataEnd > i + 4 ? replaceNul(normalizeNewlines(src.slice(i + 4, dataEnd))) : '';
      tok = {
        type: TOK_COMMENT, start: i, end, value, src: src.slice(i, end),
        [ORIGINAL_VALUE]: value,
      };
    } else if (c1 === 33 && asciiLower(src.slice(i + 2, i + 9)) === 'doctype') {
      if (gtAt !== -1 && gtAt < i) gtAt = src.indexOf('>', i);
      const closed = gtAt !== -1;
      const end = closed ? gtAt + 1 : n;
      const inner = src.slice(i + 9, closed ? gtAt : n);
      const d = parseDoctype(inner, closed);
      const value = src.slice(i + 2, closed ? gtAt : n);
      tok = {
        type: TOK_DOCTYPE, start: i, end, value,
        name: d.name, publicId: d.publicId, systemId: d.systemId, forceQuirks: d.forceQuirks,
        src: src.slice(i, end),
        [ORIGINAL_VALUE]: value,
      };
      tokens.push(tok);
      if (pend !== '') {
        builder.chars(pend, pendStart, pendEnd);
        pend = '';
      }
      builder.doctype(tok);
      i = end;
      continue;
    } else {
      let isCdata = false;
      if (c1 === 33 && src.startsWith('[CDATA[', i + 2)) {
        if (pend !== '') {
          builder.chars(pend, pendStart, pendEnd);
          pend = '';
        }
        isCdata = builder.cdataAllowed();
      }
      if (isCdata) {
        if (cdAt !== -1 && cdAt < i + 9) cdAt = src.indexOf(']]>', i + 9);
        const dataEnd = cdAt === -1 ? n : cdAt;
        const end = cdAt === -1 ? n : cdAt + 3;
        const value = normalizeNewlines(src.slice(i + 9, dataEnd));
        const tokValue = replaceNul(value);
        tokens.push({
          type: TOK_CDATA, start: i, end, value: tokValue, src: src.slice(i, end),
          [ORIGINAL_VALUE]: tokValue,
        });
        if (value !== '') {
          if (pend === '') pendStart = i;
          pend += value;
          pendEnd = end;
        }
        i = end;
        continue;
      }
      // Bogus comment: everything up to the next `>`. The data starts
      // after `<!` or `</`, and at the `?` of `<?`.
      if (gtAt !== -1 && gtAt < i) gtAt = src.indexOf('>', i);
      const dataEnd = gtAt === -1 ? n : gtAt;
      const end = gtAt === -1 ? n : gtAt + 1;
      const value = replaceNul(normalizeNewlines(src.slice(c1 === 63 ? i + 1 : i + 2, dataEnd)));
      tok = {
        type: TOK_COMMENT, start: i, end, value, bogus: true, src: src.slice(i, end),
        [ORIGINAL_VALUE]: value,
      };
    }
    tokens.push(tok);
    if (pend !== '') {
      builder.chars(pend, pendStart, pendEnd);
      pend = '';
    }
    builder.comment(tok);
    i = tok.end;
  }

  if (pend !== '') builder.chars(pend, pendStart, pendEnd);
  builder.finalTokState = state;
  builder.finalEndName = endName;
  builder.finalForeign = builder.charsAreForeign();
  builder.eof(n);
  return tokens;
}

function makeBuilder(src, options) {
  const context = resolveContext(options ? options.context : undefined, () => inferContext(src));
  return new TreeBuilder(src.length, context, options);
}

// tokenize(src, options?) → Token[]
function tokenize(src, options) {
  const s = String(src == null ? '' : src);
  return run(s, makeBuilder(s, options));
}

// endState(src, options?) → where a parser stands after reading `src`,
// i.e. what kind of place text appended to `src` would land in:
//
//   { kind: 'data', foreign, open }
//       between tokens. `foreign`: in SVG / MathML content (CDATA
//       sections exist, U+0000 is kept). `open` is '<' or '</' when
//       `src` ends with that — the next character decides whether a
//       tag starts.
//   { kind: 'rcdata' | 'rawtext' | 'script' | 'plaintext', tag }
//       inside a text-only element; appended text is its content until
//       its end tag.
//   { kind: 'tag', end, tagName, attrs, stoppedIn, attrName, quoted }
//       inside an unfinished start or end tag. `stoppedIn` is
//       'tag-name', 'attribute-name', 'attribute-value' or
//       'between-attributes'; in the attribute cases `attrName` names
//       the attribute and `quoted` is '"', "'" or null (unquoted, or
//       the value has not started).
//   { kind: 'comment', bogus } | { kind: 'doctype' } | { kind: 'cdata' }
//       inside an unterminated comment, DOCTYPE or CDATA section.
//
// The answer comes from the tokenizer and tree builder themselves, so
// it accounts for everything they do: foreign content and integration
// points, script-data escapes, tags the tree builder ignores, the
// parsing context.
function endState(src, options) {
  const s = String(src == null ? '' : src);
  const builder = makeBuilder(s, options);
  const tokens = run(s, builder);
  const last = tokens.length > 0 ? tokens[tokens.length - 1] : null;
  if (last !== null && last.type === TOK_IGNORED && last.kind === 'eof-in-tag') {
    const p = last.partial;
    return {
      kind: 'tag', end: p.end, tagName: p.tagName, attrs: p.attrs, stoppedIn: p.stoppedIn,
      attrName: p.attr !== null ? p.attr.name : null,
      quoted: p.attr !== null && p.stoppedIn === 'attribute-value' ? p.attr.quoted : null,
    };
  }
  switch (builder.finalTokState) {
    case T_RCDATA: return { kind: 'rcdata', tag: builder.finalEndName };
    case T_RAWTEXT: return { kind: 'rawtext', tag: builder.finalEndName };
    case T_SCRIPT: return { kind: 'script', tag: builder.finalEndName };
    case T_PLAINTEXT: return { kind: 'plaintext', tag: builder.finalEndName };
    default: break;
  }
  if (last !== null) {
    if (last.type === TOK_COMMENT &&
        !(last.bogus ? last.src.endsWith('>') : last.src.length >= 5 && (last.src.endsWith('-->') || last.src.endsWith('--!>')))) {
      return { kind: 'comment', bogus: !!last.bogus };
    }
    if (last.type === TOK_DOCTYPE && !last.src.endsWith('>')) return { kind: 'doctype' };
    if (last.type === TOK_CDATA && !(last.src.length >= 12 && last.src.endsWith(']]>'))) return { kind: 'cdata' };
  }
  let open = null;
  if (last !== null && last.type === TOK_TEXT) {
    if (last.src.endsWith('</')) open = '</';
    else if (last.src.endsWith('<')) open = '<';
  }
  return { kind: 'data', foreign: builder.finalForeign, open };
}

// parse(src, options?) → HtmlNode (fragment root)
function parse(src, options) {
  const s = String(src == null ? '' : src);
  const builder = makeBuilder(s, options);
  run(s, builder);
  return builder.result();
}

// --- Token-stream serializer -------------------------------------------------
//
// serializeTokens(tokens, options?) → string
//
// Writes a token array (the output of `tokenize`, possibly edited by a
// consumer) back to markup.
//
// Guarantee: re-tokenizing the output (in the same context) yields the
// same tokens — the same tags and attributes, the same text in the same
// kind of content (data, RCDATA, raw text, CDATA), the same comments.
// In particular the output never contains markup that the token array
// did not: text and attribute values are escaped for the context they
// are written into, and that context is tracked with the tree builder,
// not guessed from tag names (`<title>` text is RCDATA in HTML but
// ordinary, escapable text inside `<svg>`).
//
// Source preservation: a token that still says what its `src` says is
// written as `src`, byte for byte, so `serializeTokens(tokenize(x))`
// is `x`. A token is re-synthesised when the consumer changed it (or
// built it from scratch, without `src`):
//
//   * start / self tags: `<` tagRaw attributes `>` (or ` />` for
//     'self'). Attribute values keep their `quoted` style; `&` and the
//     quote character are escaped; an unquoted value that is empty or
//     contains whitespace or any of `"'=<>\`` is written in double
//     quotes. A `boolean` attribute with an empty value is written as
//     the bare name.
//   * text in data content: `&`, `<`, `>` escaped; in RCDATA: `&`, `<`.
//     (Text tokens next to an edited text token are escaped as well, so
//     that pieces can never fuse into a tag or a character reference.)
//   * text in raw-text content (script, style, xmp, iframe, noembed,
//     noframes, noscript, plaintext) cannot be escaped. If edited text
//     would end the element early — it contains the element's end tag,
//     or leaves a script inside an unclosed `<!-- <script>` — the `<`
//     of each offending sequence is written as `\x3C` in `<script>` and
//     `\3C ` in `<style>` (the escapes those languages provide), and as
//     `&lt;` in the other elements. The text is altered but cannot
//     break out. Any other token a consumer places between a raw-text
//     start tag and its end tag is written as the text it would be
//     read as.
//   * comments: `<!--` value `-->`; a value that cannot be a comment's
//     content (it contains `-->` or `--!>`, or starts with `>` or `->`)
//     is altered minimally so it stays one comment.
//   * a tag that was cut off by the end of input ('ignored' token) is
//     kept only while it is still the last token.
//   * `tok.replaceText` on a text token is written verbatim (the
//     consumer vouches for it).
//
// options.context is the parsing context (see `tokenize`), needed for
// the same reason the tokenizer needs it; when omitted it is inferred
// from the first tag token.

function tagMatchesSource(tok, isEnd) {
  const src = tok.src;
  if (typeof src !== 'string' || src.charCodeAt(0) !== 60) return false;
  if (isEnd) {
    if (src.charCodeAt(1) !== 47 || !isAsciiAlpha(src.charCodeAt(2))) return false;
  } else if (!isAsciiAlpha(src.charCodeAt(1))) {
    return false;
  }
  const tag = scanTag(src, 0, isEnd);
  if (!tag.complete || tag.end !== src.length) return false;
  if (tag.tagName !== tok.tagName) return false;
  if (tok.tagRaw != null && tok.tagRaw !== tag.tagRaw) return false;
  if (isEnd) return true;
  if ((tok.type === TOK_SELF) && !tag.selfClosing) return false;
  const attrs = tok.attrs;
  if (!Array.isArray(attrs) || attrs.length !== tag.attrs.length) return false;
  for (let k = 0; k < attrs.length; k++) {
    const a = attrs[k];
    const b = tag.attrs[k];
    if (!a || a.name !== b.name || a.value !== b.value) return false;
    if (a.nameRaw != null && a.nameRaw !== b.nameRaw) return false;
    if ((a.quoted == null ? null : a.quoted) !== b.quoted) return false;
    if (!!a.boolean !== b.boolean) return false;
  }
  return true;
}

const UNQUOTED_UNSAFE_RE = /[\t\n\f\r "'=<>`]/;

function writeAttrValue(value, quote) {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (ch === '&') out += '&amp;';
    else if (ch === quote) out += quote === '"' ? '&quot;' : '&#39;';
    else if (ch === '<') out += '&lt;';
    else if (ch === '\r') out += '&#13;';
    else if (ch !== '\0') out += ch;
  }
  return out;
}

const ATTR_NAME_UNSAFE_RE = /[\t\n\f\r \/>\0]/;

function writeStartTag(tok) {
  const tagName = String(tok.tagName);
  const tagRaw = tok.tagRaw != null && asciiLower(String(tok.tagRaw)) === tagName
    ? String(tok.tagRaw) : tagName;
  let out = '<' + tagRaw;
  const attrs = Array.isArray(tok.attrs) ? tok.attrs : [];
  const seen = new Set();
  // Whether the previous attribute was written as a bare name: a bare
  // name followed by a name starting with `=` would read as name=value.
  let bareAt = -1;
  for (const a of attrs) {
    if (!a || a.name == null) continue;
    const name = String(a.name);
    // An attribute name that would not survive a round trip (empty,
    // containing whitespace, `/` or `>`, or `=` after its first
    // character) and repeated names are dropped.
    if (name === '' || ATTR_NAME_UNSAFE_RE.test(name) || name.indexOf('=', 1) >= 0) continue;
    if (seen.has(name)) continue;
    seen.add(name);
    const nameOut = a.nameRaw != null && cleanName(String(a.nameRaw)) === name &&
      !ATTR_NAME_UNSAFE_RE.test(String(a.nameRaw)) ? String(a.nameRaw) : name;
    if (bareAt >= 0 && nameOut.charCodeAt(0) === 61 /* = */) out += '=""';
    bareAt = -1;
    const value = a.value == null ? '' : String(a.value);
    if (value === '' && a.quoted == null && a.boolean) {
      out += ' ' + nameOut;
      bareAt = out.length;
      continue;
    }
    let q = a.quoted === '"' || a.quoted === "'" ? a.quoted : null;
    if (q === null && (value === '' || UNQUOTED_UNSAFE_RE.test(value))) q = '"';
    if (q === null) {
      out += ' ' + nameOut + '=' + writeAttrValue(value, '');
    } else {
      out += ' ' + nameOut + '=' + q + writeAttrValue(value, q) + q;
    }
  }
  return out + (tok.type === TOK_SELF ? ' />' : '>');
}

function writeEndTag(tok) {
  const tagName = String(tok.tagName);
  const tagRaw = tok.tagRaw != null && asciiLower(String(tok.tagRaw)) === tagName
    ? String(tok.tagRaw) : tagName;
  return '</' + tagRaw + '>';
}

function escapeDataText(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '&') out += '&amp;';
    else if (ch === '<') out += '&lt;';
    else if (ch === '>') out += '&gt;';
    else if (ch === '\r') out += '&#13;';
    else if (ch !== '\0') out += ch;
  }
  return out;
}

function escapeRcdataText(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '&') out += '&amp;';
    else if (ch === '<') out += '&lt;';
    else if (ch === '\r') out += '&#13;';
    else if (ch !== '\0') out += ch;
  }
  return out;
}

// Raw text cannot be escaped; make sure edited text does not end its
// element early (see the contract above). `closed` says whether the
// element's end tag follows: then the text must also leave the
// tokenizer in a state in which that end tag counts.
function writeRawText(value, state, endName, closed) {
  const s = String(value);
  if (state === T_PLAINTEXT || endName === null) return s;
  if (state === T_SCRIPT) {
    if (findScriptEnd(closed ? s + '</script>' : s, 0, 'script') === s.length) return s;
    return s.replace(/<(?=!--|\/?script)/gi, '\\x3C');
  }
  if (findRawEnd(closed ? s + '</' + endName + '>' : s, 0, endName) === s.length) return s;
  const re = new RegExp('<(?=/' + endName + ')', 'gi');
  return s.replace(re, endName === 'style' ? '\\3C ' : '&lt;');
}

function writeComment(value) {
  let s = String(value).replace(NUL_RE_G, '\uFFFD');
  if (s.charCodeAt(0) === 62 /* > */ || s.startsWith('->')) s = ' ' + s;
  s = s.replace(/--(!?)>/g, '--$1&gt;');
  return '<!--' + s + '-->';
}

function writeDoctype(value) {
  return '<!' + String(value).replace(/>/g, '') + '>';
}

// Whether `value` is still what `src` decodes to (recorded when the
// token was produced).
function valueIsUnchanged(tok) {
  return typeof tok.src === 'string' && tok[ORIGINAL_VALUE] === tok.value;
}

// Whether data-state source text ends in something a following piece
// of text could complete: `<`, `</`, or a character reference that
// has not been terminated.
function tailIsOpen(src) {
  let i = src.length;
  if (i === 0) return false;
  const last = src.charCodeAt(i - 1);
  if (last === 60 /* < */) return true;
  if (last === 47 /* / */ && src.charCodeAt(i - 2) === 60) return true;
  while (i > 0) {
    const c = src.charCodeAt(i - 1);
    if (isAsciiAlnum(c) || c === 35 /* # */) i--; else break;
  }
  return i > 0 && src.charCodeAt(i - 1) === 38 /* & */;
}

function isTextLike(tok) {
  return tok.type === TOK_TEXT || tok.type === TOK_CDATA;
}

function textValue(tok) {
  if (tok.replaceText != null) return String(tok.replaceText);
  return tok.value == null ? '' : String(tok.value);
}

function shadowAttr(a) {
  return { name: String(a && a.name), value: a && a.value != null ? String(a.value) : '' };
}

function serializeTokens(tokens, options) {
  const list = [];
  for (const tok of tokens) if (tok) list.push(tok);
  const n = list.length;
  const context = resolveContext(options ? options.context : undefined,
    () => inferContextFromTokens(list));
  const builder = new TreeBuilder(0, context, options);
  let state = builder.initialTokState;
  let endName = null;
  const out = [];
  let pend = '';
  let k = 0;
  while (k < n) {
    const tok = list[k];
    const type = tok.type;

    if (state !== T_DATA) {
      // Everything up to the element's end tag is its text.
      let m = k;
      while (m < n && !(list[m].type === TOK_END && list[m].tagName === endName)) m++;
      let verbatim = true;
      let source = '';
      let text = '';
      for (let j = k; j < m; j++) {
        const t = list[j];
        const kind = t.type;
        let piece;
        let same = false;
        if (kind === TOK_TEXT) {
          piece = textValue(t);
          same = t.replaceText == null && valueIsUnchanged(t) && t.rawTag === endName &&
            t.raw === true && (state === T_RCDATA) === (t.rcdata === true) &&
            (j === k || list[j - 1].end === t.start);
        } else if (kind === TOK_CDATA) piece = textValue(t);
        else if (kind === TOK_START || kind === TOK_SELF) piece = writeStartTag(t);
        else if (kind === TOK_END) piece = writeEndTag(t);
        else if (kind === TOK_COMMENT) piece = writeComment(t.value == null ? '' : t.value);
        else if (kind === TOK_DOCTYPE) piece = writeDoctype(t.value == null ? '' : t.value);
        else piece = '';
        if (same) source += t.src; else if (piece !== '') verbatim = false;
        text += piece;
      }
      if (state === T_RCDATA) {
        out.push(verbatim ? source : escapeRcdataText(text));
      } else {
        out.push(writeRawText(verbatim ? source : text.replace(NUL_RE_G, '\uFFFD'), state, endName, m < n));
      }
      if (m === n && n > k) {
        // An end tag cut off by the end of input stays where it was.
        const tail = list[n - 1];
        if (tail.type === TOK_IGNORED && tail.kind === 'eof-in-tag' && typeof tail.src === 'string') {
          out.push(tail.src);
        }
      }
      if (m < n) {
        out.push(tagMatchesSource(list[m], true) ? list[m].src : writeEndTag(list[m]));
        builder.endTag({ start: 0, end: 0, tagName: endName });
        state = T_DATA;
        endName = null;
      }
      k = m + 1;
      continue;
    }

    if (isTextLike(tok)) {
      // A run of adjacent text tokens. A token is written from source
      // when it is unchanged and cannot fuse with what follows it: its
      // source does not end in an unfinished `<`, `</` or character
      // reference, or the next piece is the text that followed it in
      // the source. Everything else is escaped.
      let m = k;
      while (m < n && isTextLike(list[m])) m++;
      const escaped = [];
      const eligible = [];
      for (let j = k; j < m; j++) {
        const t = list[j];
        const value = textValue(t);
        let same = t.replaceText == null && valueIsUnchanged(t);
        if (t.type === TOK_CDATA) {
          if (pend !== '') {
            builder.chars(pend, 0, 0);
            pend = '';
          }
          if (builder.cdataAllowed()) {
            escaped.push('<![CDATA[' + value.replace(/\]\]>/g, ']]]]><![CDATA[>') + ']]>');
            if (same && !(t.src.endsWith(']]>') || j === n - 1)) same = false;
          } else {
            escaped.push(escapeDataText(value));
            same = false;
          }
        } else {
          escaped.push(t.replaceText != null ? value : escapeDataText(value));
          if (same && t.raw) same = false;
        }
        eligible.push(same);
        pend += value;
      }
      let nextVerbatim = false;
      for (let j = m - 1; j >= k; j--) {
        const t = list[j];
        let verbatim = eligible[j - k];
        if (verbatim && t.type === TOK_TEXT && tailIsOpen(t.src)) {
          if (j === m - 1) verbatim = m === n || !t.src.endsWith('</');
          else verbatim = nextVerbatim && list[j + 1].start === t.end;
        }
        if (verbatim) escaped[j - k] = t.src;
        nextVerbatim = verbatim;
      }
      for (let j = 0; j < escaped.length; j++) out.push(escaped[j]);
      k = m;
      continue;
    }

    k++;
    if (type === TOK_IGNORED) {
      if (typeof tok.src !== 'string') continue;
      // `</>` produces nothing wherever it stands; a tag cut off by the
      // end of input can only stay at the end.
      if (tok.kind === 'empty-end-tag') out.push('</>');
      else if (k === n) out.push(tok.src);
      continue;
    }
    if (pend !== '') {
      builder.chars(pend, 0, 0);
      pend = '';
    }
    if (type === TOK_START || type === TOK_SELF) {
      out.push(tagMatchesSource(tok, false) ? tok.src : writeStartTag(tok));
      const shadow = {
        start: 0, end: 0, tagName: String(tok.tagName), tagRaw: String(tok.tagName),
        attrs: Array.isArray(tok.attrs) ? tok.attrs.map(shadowAttr) : [],
      };
      if (type === TOK_SELF || tok.selfClosing) shadow.selfClosing = true;
      builder.startTag(shadow);
      if (builder.tokState !== T_DATA) {
        state = builder.tokState;
        endName = shadow.tagName;
      }
    } else if (type === TOK_END) {
      out.push(tagMatchesSource(tok, true) ? tok.src : writeEndTag(tok));
      builder.endTag({ start: 0, end: 0, tagName: String(tok.tagName) });
    } else if (type === TOK_COMMENT) {
      const value = tok.value == null ? '' : String(tok.value);
      // A comment that ran to the end of input has to be closed when
      // something now follows it.
      if (valueIsUnchanged(tok) &&
          (k === n ||
           (tok.bogus ? tok.src.endsWith('>') : tok.src.endsWith('-->') || tok.src.endsWith('--!>')))) {
        out.push(tok.src);
      } else {
        out.push(writeComment(value));
      }
      builder.comment({ start: 0, end: 0, value });
    } else if (type === TOK_DOCTYPE) {
      const value = tok.value == null ? '' : String(tok.value);
      if (valueIsUnchanged(tok) && (k === n || tok.src.endsWith('>'))) out.push(tok.src);
      else out.push(writeDoctype(value));
      const body = /^doctype/i.test(value) ? value.slice(7) : value;
      const d = parseDoctype(body.replace(/>/g, ''), true);
      builder.doctype({
        start: 0, end: 0, value, name: d.name, publicId: d.publicId, systemId: d.systemId,
        forceQuirks: d.forceQuirks,
      });
    }
  }
  return out.join('');
}

// --- Tree serializer ---------------------------------------------------------
//
// serialize(node, options?) → string. Writes a tree (or subtree) as
// markup, in the format of the standard's fragment serialization
// algorithm: lowercase HTML tag names, case-adjusted SVG names,
// double-quoted attributes, no end tag for void elements.
//
// It is implemented on top of `serializeTokens`, so whether a text
// node is written raw or escaped is decided by what a parser will do
// with the output, not by the parent's tag name: text below an HTML
// `<script>` or `<style>` is raw, text below `<svg><style>` or
// `<svg><title>` (ordinary elements whose text the parser
// entity-decoded) is escaped. Text and attribute values therefore
// never become markup when the output is parsed again.
//
// As the standard notes, a serialize / parse round trip does not always
// reproduce the element structure (a `<p>` holding a `<div>`, nested
// `<form>`s, …).
//
// options.context: the context the output will be parsed in (see
// `tokenize`). By default it is the context the tree was parsed in
// (`parse` records it on the fragment root as `context`); for a
// hand-built tree, '#document' when there is a DOCTYPE or an `html`
// element at the top, otherwise inferred from the first tag.
function serialize(rootNode, options) {
  if (!rootNode) return '';
  const tokens = [];
  let isDocument = false;
  const stack = [{ node: rootNode, end: null, depth: 0 }];
  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame.end !== null) {
      tokens.push(frame.end);
      continue;
    }
    const node = frame.node;
    if (!node) continue;
    if (node.type === 'text') {
      tokens.push({ type: TOK_TEXT, value: frame.lead ? '\n' + node.value : node.value });
      continue;
    }
    if (node.type === 'comment') {
      tokens.push({ type: TOK_COMMENT, value: node.value });
      continue;
    }
    if (node.type === 'doctype') {
      if (frame.depth <= 1) isDocument = true;
      tokens.push({ type: TOK_DOCTYPE, value: node.value });
      continue;
    }
    const ch = node.children || [];
    if (node.type === 'fragment') {
      for (let i = ch.length - 1; i >= 0; i--) {
        stack.push({ node: ch[i], end: null, depth: frame.depth + 1 });
      }
      continue;
    }
    if (node.type !== 'element') continue;
    const foreign = node.namespace === NS_SVG || node.namespace === NS_MATHML ||
      node.namespace === 'foreign';
    const tag = String(node.tag);
    if (!foreign && tag === 'html' && frame.depth <= 1 && rootNode.type === 'fragment') isDocument = true;
    const attrs = [];
    if (node.attrs) {
      let adjusted = null;
      if (foreign && node.attrList) {
        for (const a of node.attrList) {
          if (a && a.adjustedName) {
            if (adjusted === null) adjusted = Object.create(null);
            adjusted[a.name] = a.adjustedName;
          }
        }
      }
      for (const name in node.attrs) {
        attrs.push({
          name,
          nameRaw: adjusted !== null && adjusted[name] ? adjusted[name] : name,
          value: node.attrs[name],
          quoted: '"',
        });
      }
    }
    tokens.push({
      type: TOK_START, tagName: tag,
      tagRaw: foreign ? (node.name || node.tagRaw || tag) : tag,
      attrs,
    });
    if (!foreign && (VOID_ELEMENTS.has(tag) || SERIALIZE_AS_VOID.has(tag))) continue;
    stack.push({ node: null, end: { type: TOK_END, tagName: tag, tagRaw: foreign ? (node.name || node.tagRaw || tag) : tag }, depth: 0 });
    // The parser drops one newline right after these start tags.
    const lead = !foreign && (tag === 'pre' || tag === 'textarea' || tag === 'listing') &&
      ch.length > 0 && ch[0] && ch[0].type === 'text' && String(ch[0].value).charCodeAt(0) === 10;
    for (let i = ch.length - 1; i >= 0; i--) {
      stack.push({ node: ch[i], end: null, depth: frame.depth + 1, lead: lead && i === 0 });
    }
  }
  let context = options ? options.context : undefined;
  if ((context === undefined || context === null || context === 'auto') && rootNode.type === 'fragment') {
    context = rootNode.context !== undefined ? rootNode.context : (isDocument ? '#document' : undefined);
  }
  return serializeTokens(tokens, Object.assign({}, options, { context }));
}

// --- Input sniffing ----------------------------------------------------------

// sniffHtml(text) → true when `text` is HTML markup rather than
// JavaScript source.
//
// A JavaScript Program can never begin with `<`, with one exception:
// in a classic script `<!--` starts a single-line comment. So, after a
// BOM, whitespace and any `<!-- … -->` comments, text whose next
// character is `<` followed by a tag-name start character, `!`, `/` or
// `?` is HTML. Text that consists only of `<!--` comments, or whose
// first comment is never closed, or that continues with something
// other than `<`, is treated as JavaScript: that is the reading under
// which the rest of the text can contain code (`<!-- hide` … `//-->`
// around a script body), and under the HTML reading it would contain
// no script at all.
function sniffHtml(text) {
  const s = String(text == null ? '' : text);
  const i = skipLeadingComments(s, true);
  if (i < 0 || s.charCodeAt(i) !== 60 /* < */) return false;
  const c = s.charCodeAt(i + 1);
  return isAsciiAlpha(c) || c === 33 /* ! */ || c === 47 /* / */ || c === 63 /* ? */;
}

module.exports = {
  parse,
  serialize,
  serializeTokens,
  tokenize,
  endState,
  decodeEntities,
  urlScheme,
  isJavascriptUrl,
  javascriptUrlBody,
  sniffHtml,
  VOID_ELEMENTS,
  RAW_TEXT_ELEMENTS,
  RAWTEXT_ELEMENTS,
  RCDATA_ELEMENTS,
  NAMED_ENTITIES,
};
