// html.js — HTML literal parser (Wave 12 / Phase E, D10)
//
// A focused HTML tokenizer + tree builder for the subset the
// DOM-conversion consumer needs:
//
//   * Start / end tags with attributes and self-close `/>`
//   * Text nodes (including entity references)
//   * Comments (`<!-- ... -->`)
//   * CDATA (`<![CDATA[ ... ]]>`) — passed through as text
//   * Void elements (area, base, br, col, embed, hr, img,
//     input, link, meta, param, source, track, wbr) — treated
//     as self-closing regardless of the closing tag
//   * Raw-text elements (script, style, textarea, title) —
//     everything up to the matching `</tag>` is treated as a
//     single text node, without tag recognition inside
//
// Intentionally NOT covered:
//
//   * Full HTML5 insertion mode / foster parenting / table
//     misnesting / form-element quirks. The DOM conversion
//     rewrites well-formed fragments; consumers that need
//     full HTML5 pre-parse via a real parser and feed us the
//     output.
//   * HTML5 doctype handling beyond recognition of the `<!DOCTYPE`
//     prefix as a one-shot prefix node.
//
// Output shape (parsed tree):
//
//   type HtmlNode =
//     | { type: 'element', tag: string, attrs: Record<string,string>,
//         children: HtmlNode[], loc: {start,end} }
//     | { type: 'text', value: string, loc: {start,end} }
//     | { type: 'comment', value: string, loc: {start,end} }
//     | { type: 'doctype', value: string, loc: {start,end} }
//     | { type: 'fragment', children: HtmlNode[] }
//
// `loc` offsets index into the input string (start inclusive,
// end exclusive). The root is always a `fragment` with the
// top-level siblings as children.
//
// The parser is iterative (no recursion) so deeply nested
// markup doesn't blow the JS stack. Every error is tolerant:
// unclosed tags, missing end quotes, malformed comments all
// recover by treating the malformed region as text and
// continuing. Unterminated raw-text elements consume to the
// end of the input.

'use strict';

// Void elements per HTML5. Checked lowercase.
const VOID_ELEMENTS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img',
  'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

// Raw-text elements per HTML5 §13.2.5. Everything between the
// open tag and the matching close is treated as a single text
// node. `iframe` and `noscript` are included to match the
// legacy engine's `tokenizeHtml`: their content is NOT parsed
// for HTML inside (for `iframe` because the content is the
// fallback text shown when iframes are disabled; for
// `noscript` because its content is escaped HTML when scripts
// are enabled and parsed HTML otherwise, and we conservatively
// treat it as raw for round-trip safety).
const RAW_TEXT_ELEMENTS = new Set([
  'script', 'style', 'textarea', 'title', 'iframe', 'noscript',
]);

// Block-level elements whose appearance implicitly closes an
// open `<p>`. Matches the HTML5 "optional tags" rules in
// §13.1.2: a `<p>` element is implicitly closed when a block-
// level start tag appears inside it. Without these rules
// real-world markup like `<p>one<p>two<div>three` would nest
// instead of forming three siblings.
const P_CLOSE_ON_OPEN = new Set([
  'address', 'article', 'aside', 'blockquote', 'details', 'div',
  'dl', 'fieldset', 'figcaption', 'figure', 'footer', 'form',
  'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hgroup', 'hr',
  'main', 'menu', 'nav', 'ol', 'p', 'pre', 'section', 'table', 'ul',
]);

// shouldAutoClose(openTag, newTag) — true iff `openTag` on
// the top of the parser stack should be implicitly closed
// when `newTag` is about to be opened. Covers:
//
//   * <p> before a block-level start (see P_CLOSE_ON_OPEN)
//   * <li> before another <li>
//   * <dt>/<dd> before another <dt> or <dd>
//   * <tr> before another <tr>
//   * <td>/<th> before another <td>/<th>/<tr>
//   * <option> before another <option> or <optgroup>
//   * <optgroup> before another <optgroup>
//   * <thead>/<tbody>/<tfoot> before another of themselves
//
// These are the pragmatic subset that produces correct trees
// for real-world tag soup without implementing the full HTML5
// insertion modes (foster parenting, adoption agency, etc.).
function shouldAutoClose(openTag, newTag) {
  if (openTag === 'p' && P_CLOSE_ON_OPEN.has(newTag)) return true;
  if (openTag === 'li' && newTag === 'li') return true;
  if ((openTag === 'dt' || openTag === 'dd') &&
      (newTag === 'dt' || newTag === 'dd')) return true;
  if (openTag === 'tr' && newTag === 'tr') return true;
  if ((openTag === 'td' || openTag === 'th') &&
      (newTag === 'td' || newTag === 'th' || newTag === 'tr')) return true;
  if (openTag === 'option' &&
      (newTag === 'option' || newTag === 'optgroup')) return true;
  if (openTag === 'optgroup' && newTag === 'optgroup') return true;
  if ((openTag === 'thead' || openTag === 'tbody' || openTag === 'tfoot') &&
      (newTag === 'thead' || newTag === 'tbody' || newTag === 'tfoot')) return true;
  return false;
}

// Named entity references the parser decodes in text and
// attribute values. This is the pragmatic subset ported from
// the legacy htmldom engine — covers the ~50 entities that
// appear in real HTML without the 2000-entry HTML5 full
// table. Numeric references (&#NN; / &#xNN;) are handled
// directly. Unknown named refs pass through unchanged so
// round-tripped HTML preserves the exact byte sequence.
const NAMED_ENTITIES = Object.assign(Object.create(null), {
  // Core HTML entities.
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'",
  // Common HTML5 punctuation/syntax entities relevant to URL/XSS decoding.
  colon: ':', tab: '\t', newline: '\n', sol: '/', bsol: '\\',
  lpar: '(', rpar: ')', semi: ';', equals: '=', comma: ',', period: '.',
  excl: '!', num: '#', percnt: '%', ast: '*', plus: '+', quest: '?',
  commat: '@', lsqb: '[', rsqb: ']', Hat: '^', lowbar: '_', grave: '`',
  lcub: '{', verbar: '|', rcub: '}', tilde: '~',
  // Spacing.
  nbsp: '\u00A0', ensp: '\u2002', emsp: '\u2003', thinsp: '\u2009',
  // Punctuation.
  mdash: '\u2014', ndash: '\u2013',
  lsquo: '\u2018', rsquo: '\u2019', ldquo: '\u201C', rdquo: '\u201D',
  bull: '\u2022', hellip: '\u2026',
  // Symbols.
  copy: '\u00A9', reg: '\u00AE', trade: '\u2122', deg: '\u00B0',
  plusmn: '\u00B1', times: '\u00D7', divide: '\u00F7', micro: '\u00B5',
  // Currency.
  cent: '\u00A2', pound: '\u00A3', euro: '\u20AC', yen: '\u00A5',
  // Quotation / direction.
  laquo: '\u00AB', raquo: '\u00BB',
  larr: '\u2190', rarr: '\u2192', uarr: '\u2191', darr: '\u2193',
  // Other common refs.
  para: '\u00B6', sect: '\u00A7',
  iexcl: '\u00A1', iquest: '\u00BF',
  frac12: '\u00BD', frac14: '\u00BC', frac34: '\u00BE',
  sup1: '\u00B9', sup2: '\u00B2', sup3: '\u00B3',
  acute: '\u00B4', cedil: '\u00B8',
});

// Legacy HTML4 named entities that browsers decode even without a trailing `;`
// (unless followed by an ASCII alphanumeric or `=` in attributes).
const LEGACY_NO_SEMI_ENTITIES = Object.assign(Object.create(null), {
  amp: '&', AMP: '&',
  lt: '<', LT: '<',
  gt: '>', GT: '>',
  quot: '"', QUOT: '"',
  nbsp: '\u00A0', copy: '\u00A9', COPY: '\u00A9', reg: '\u00AE', REG: '\u00AE',
});

// Foreign content container tags (HTML5 §13.2.6.5) where `/>` self-closes
// arbitrary elements (e.g. `<svg><path d="..."/><script/></svg>`).
const FOREIGN_CONTAINERS = new Set(['svg', 'math']);

// --- Entity decoding ----------------------------------------------------

function isAsciiDigit(code) { return code >= 48 && code <= 57; }
function isAsciiHexDigit(code) {
  return (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102);
}
function isAsciiAlnum(code) {
  return (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122);
}

function decodeNumericCodePoint(cp) {
  // HTML5 §13.2.5.80: NUL, surrogates, and out-of-range values map to U+FFFD.
  if (cp === 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
    return '\uFFFD';
  }
  return String.fromCodePoint(cp);
}

function decodeEntities(s, inAttribute) {
  if (s.indexOf('&') < 0) return s;
  let out = '';
  let i = 0;
  const n = s.length;
  while (i < n) {
    const ch = s.charCodeAt(i);
    if (ch !== 38 /* & */) { out += s[i]; i++; continue; }

    // 1. Numeric character reference: `&#[0-9]+;?` or `&#[xX][0-9a-fA-F]+;?`
    //    Handles arbitrary leading zeros (no 10-char truncation) and optional
    //    missing semicolon per HTML5, while rejecting non-digit trailing chars
    //    before `;` (e.g. `&#x41xyz;`).
    if (i + 1 < n && s.charCodeAt(i + 1) === 35 /* # */) {
      let j = i + 2;
      let isHex = false;
      if (j < n && (s.charCodeAt(j) === 120 /* x */ || s.charCodeAt(j) === 88 /* X */)) {
        isHex = true;
        j++;
      }
      const digitsStart = j;
      let cp = 0;
      const MAX_CP = 0x110000;
      while (j < n) {
        const dc = s.charCodeAt(j);
        if (isHex) {
          if (!isAsciiHexDigit(dc)) break;
          const val = dc <= 57 ? dc - 48 : (dc <= 70 ? dc - 55 : dc - 87);
          if (cp < MAX_CP) cp = cp * 16 + val;
        } else {
          if (!isAsciiDigit(dc)) break;
          if (cp < MAX_CP) cp = cp * 10 + (dc - 48);
        }
        j++;
      }
      if (j > digitsStart) {
        if (j < n && s.charCodeAt(j) === 59 /* ; */) {
          out += decodeNumericCodePoint(cp);
          i = j + 1;
          continue;
        }
        // Per HTML5, numeric refs decode even without a trailing semicolon,
        // unless immediately followed by alphanumeric characters before a `;`
        // that would indicate malformed syntax like `&#x41xyz;`.
        let looksMalformedSemicolon = false;
        if (j < n && isAsciiAlnum(s.charCodeAt(j))) {
          let k = j;
          while (k < n && isAsciiAlnum(s.charCodeAt(k))) k++;
          if (k < n && s.charCodeAt(k) === 59 /* ; */) {
            looksMalformedSemicolon = true;
          }
        }
        if (!looksMalformedSemicolon) {
          out += decodeNumericCodePoint(cp);
          i = j;
          continue;
        }
      }
      out += s[i];
      i++;
      continue;
    }

    // 2. Named character reference: `&[A-Za-z0-9]+;` (exact own-property lookup)
    //    or legacy HTML4 semicolon-less ref (`&amp`, `&lt`, `&gt`, `&quot`, ...).
    let j = i + 1;
    while (j < n && isAsciiAlnum(s.charCodeAt(j))) j++;
    if (j > i + 1) {
      const name = s.slice(i + 1, j);
      if (j < n && s.charCodeAt(j) === 59 /* ; */) {
        const decoded = NAMED_ENTITIES[name];
        if (decoded !== undefined) {
          out += decoded;
          i = j + 1;
          continue;
        }
        // Case-insensitive match for core uppercase HTML4 refs like `&AMP;`.
        const upperDecoded = LEGACY_NO_SEMI_ENTITIES[name];
        if (upperDecoded !== undefined) {
          out += upperDecoded;
          i = j + 1;
          continue;
        }
      } else {
        // Semicolon-less legacy named ref: in attributes, must NOT be followed
        // by `=` (or alnum, already excluded by scanning all alnum).
        const nextCode = j < n ? s.charCodeAt(j) : -1;
        if (!inAttribute || nextCode !== 61 /* = */) {
          const decoded = LEGACY_NO_SEMI_ENTITIES[name];
          if (decoded !== undefined) {
            out += decoded;
            i = j;
            continue;
          }
        }
      }
    }

    out += s[i];
    i++;
  }
  return out;
}

// --- Tokenizer ----------------------------------------------------------

const TOK_TEXT = 'text';
const TOK_START = 'start';
const TOK_END = 'end';
const TOK_SELF = 'self';
const TOK_COMMENT = 'comment';
const TOK_DOCTYPE = 'doctype';
const TOK_CDATA = 'cdata';

// tokenize(src) → Token[]. Each token is
//   { type, start, end, ...payload }
// Start/self tokens have `tagName` (lowercase) and
// `attrs: Array<{name, nameRaw, value, quoted, boolean}>`. End tokens have `tagName`.
// Text / comment / doctype / cdata tokens carry `value`.
function tokenize(src) {
  const tokens = [];
  const n = src.length;
  let i = 0;
  let foreignDepth = 0;
  while (i < n) {
    const ch = src.charCodeAt(i);
    if (ch === 60 /* < */) {
      // Possible tag-like construct. Peek ahead.
      if (src.startsWith('<!--', i)) {
        // HTML5 §13.2.5.42 abrupt-closing empty comments: `<!-->` and `<!--->`.
        if (i + 4 < n && src.charCodeAt(i + 4) === 62 /* > */) {
          tokens.push({ type: TOK_COMMENT, start: i, end: i + 5, value: '' });
          i += 5;
          continue;
        }
        if (i + 5 < n && src.charCodeAt(i + 4) === 45 /* - */ && src.charCodeAt(i + 5) === 62 /* > */) {
          tokens.push({ type: TOK_COMMENT, start: i, end: i + 6, value: '' });
          i += 6;
          continue;
        }
        // Comments terminate at either `-->` or `--!>` (HTML5 §13.2.5.49).
        const end1 = src.indexOf('-->', i + 4);
        const end2 = src.indexOf('--!>', i + 4);
        let end = -1;
        let closeLen = 3;
        if (end1 >= 0 && (end2 < 0 || end1 <= end2)) {
          end = end1;
          closeLen = 3;
        } else if (end2 >= 0) {
          end = end2;
          closeLen = 4;
        }
        if (end < 0) {
          tokens.push({ type: TOK_COMMENT, start: i, end: n, value: src.slice(i + 4) });
          i = n;
        } else {
          tokens.push({ type: TOK_COMMENT, start: i, end: end + closeLen, value: src.slice(i + 4, end) });
          i = end + closeLen;
        }
        continue;
      }
      if (src.startsWith('<![CDATA[', i)) {
        const end = src.indexOf(']]>', i + 9);
        if (end < 0) {
          tokens.push({ type: TOK_CDATA, start: i, end: n, value: src.slice(i + 9) });
          i = n;
        } else {
          tokens.push({ type: TOK_CDATA, start: i, end: end + 3, value: src.slice(i + 9, end) });
          i = end + 3;
        }
        continue;
      }
      if (src.startsWith('<!', i)) {
        // Doctype or unknown markup declaration. Scan to next >.
        const end = src.indexOf('>', i + 2);
        if (end < 0) {
          tokens.push({ type: TOK_DOCTYPE, start: i, end: n, value: src.slice(i + 2) });
          i = n;
        } else {
          tokens.push({ type: TOK_DOCTYPE, start: i, end: end + 1, value: src.slice(i + 2, end) });
          i = end + 1;
        }
        continue;
      }
      if (src.charCodeAt(i + 1) === 47 /* / */) {
        // End tag. </tagName>
        let j = i + 2;
        while (j < n && !isTagNameTerminator(src.charCodeAt(j))) j++;
        const tagRaw = src.slice(i + 2, j);
        const tagName = tagRaw.toLowerCase();
        // Skip to >.
        while (j < n && src.charCodeAt(j) !== 62 /* > */) j++;
        const end = j < n ? j + 1 : n;
        tokens.push({ type: TOK_END, start: i, end, tagName, tagRaw });
        if (FOREIGN_CONTAINERS.has(tagName) && foreignDepth > 0) foreignDepth--;
        i = end;
        continue;
      }
      // Start / self-close tag.
      const startTok = parseStartTag(src, i);
      if (startTok) {
        // Outside foreign SVG/MathML content, HTML5 ignores `/` on raw-text
        // elements (`<script/>alert(1)</script>` still opens raw-text mode).
        if (foreignDepth === 0 && startTok.type === TOK_SELF &&
            RAW_TEXT_ELEMENTS.has(startTok.tagName)) {
          startTok.type = TOK_START;
        }
        tokens.push(startTok);
        i = startTok.end;
        if (startTok.type === TOK_START && FOREIGN_CONTAINERS.has(startTok.tagName)) {
          foreignDepth++;
        }
        // Raw-text elements (script, style, textarea, title,
        // iframe, noscript): everything from here up to the
        // matching close tag is a single TEXT token. The
        // inner content is NOT tokenized as HTML — this is
        // required by the HTML5 parsing algorithm (§13.2.5
        // "raw text elements" / "escapable raw text elements")
        // AND by the DOM-convert consumer, which extracts
        // inline <script> blocks via their single raw-text
        // child and re-parses the JS independently.
        //
        // Inside foreign content (<svg>/<math>), only <script>
        // and <style> stay raw text; <title> is an HTML integration
        // point. Outside foreign content, all RAW_TEXT_ELEMENTS
        // enter raw-text mode.
        const isRaw = startTok.type === TOK_START && (
          foreignDepth === 0
            ? RAW_TEXT_ELEMENTS.has(startTok.tagName)
            : (startTok.tagName === 'script' || startTok.tagName === 'style')
        );
        if (isRaw) {
          const closePrefix = '</' + startTok.tagName;
          const rawStart = i;
          let k = i;
          while (k < n) {
            if (src.charCodeAt(k) === 60 /* < */ &&
                src.slice(k, k + closePrefix.length).toLowerCase() === closePrefix) {
              // Peek past the close prefix to confirm it's a
              // real end tag (followed by `>`, `/`, or
              // whitespace — not a longer tag name).
              let m = k + closePrefix.length;
              if (m < n && isTagNameTerminator(src.charCodeAt(m))) {
                break;
              }
            }
            k++;
          }
          if (k > rawStart) {
            tokens.push({
              type: TOK_TEXT,
              start: rawStart,
              end: k,
              value: src.slice(rawStart, k),  // NOT entity-decoded
              raw: true,
            });
          }
          i = k;
        }
        continue;
      }
      // Not a recognised tag — emit a literal `<` as text and advance.
      tokens.push({ type: TOK_TEXT, start: i, end: i + 1, value: '<' });
      i++;
      continue;
    }
    // Text run. Scan to next `<`.
    let j = i + 1;
    while (j < n && src.charCodeAt(j) !== 60) j++;
    tokens.push({ type: TOK_TEXT, start: i, end: j, value: decodeEntities(src.slice(i, j), false) });
    i = j;
  }
  return tokens;
}

function isTagNameTerminator(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 ||
    code === 47 /* / */ || code === 62 /* > */;
}

function parseStartTag(src, start) {
  const n = src.length;
  // Must be `<letter...`.
  const ch = src.charCodeAt(start + 1);
  if (!(ch >= 65 && ch <= 90 /* A-Z */) &&
      !(ch >= 97 && ch <= 122 /* a-z */)) {
    return null;
  }
  let i = start + 1;
  // Read tag name.
  while (i < n && !isTagNameTerminator(src.charCodeAt(i))) i++;
  const tagRaw = src.slice(start + 1, i);
  const tagName = tagRaw.toLowerCase();
  const attrs = [];
  // Read attributes.
  while (i < n) {
    // Skip whitespace.
    while (i < n && isWs(src.charCodeAt(i))) i++;
    if (i >= n) break;
    const c = src.charCodeAt(i);
    if (c === 62 /* > */) {
      return { type: TOK_START, start, end: i + 1, tagName, tagRaw, attrs };
    }
    if (c === 47 /* / */) {
      // Possible self-close. Skip /, allow optional whitespace, expect >.
      i++;
      while (i < n && isWs(src.charCodeAt(i))) i++;
      if (i < n && src.charCodeAt(i) === 62) {
        return { type: TOK_SELF, start, end: i + 1, tagName, tagRaw, attrs };
      }
      continue;
    }
    // Attribute name.
    const nameStart = i;
    while (i < n) {
      const cc = src.charCodeAt(i);
      if (isWs(cc) || cc === 61 /* = */ || cc === 62 || cc === 47) break;
      i++;
    }
    if (i === nameStart) {
      // Stuck — advance to avoid infinite loop.
      i++;
      continue;
    }
    const nameRaw = src.slice(nameStart, i);
    const name = nameRaw.toLowerCase();
    let value = '';
    let quoted = null;   // null | '"' | "'"  — preserved for round-trip serialisation
    let isBoolean = false;
    // Skip whitespace.
    while (i < n && isWs(src.charCodeAt(i))) i++;
    if (i < n && src.charCodeAt(i) === 61 /* = */) {
      i++;
      while (i < n && isWs(src.charCodeAt(i))) i++;
      if (i < n) {
        const q = src.charCodeAt(i);
        if (q === 34 /* " */ || q === 39 /* ' */) {
          quoted = src[i];
          i++;
          const valStart = i;
          while (i < n && src[i] !== quoted) i++;
          value = decodeEntities(src.slice(valStart, i), true);
          if (i < n) i++;   // consume closing quote
        } else {
          const valStart = i;
          while (i < n && !isWs(src.charCodeAt(i)) && src.charCodeAt(i) !== 62) i++;
          value = decodeEntities(src.slice(valStart, i), true);
        }
      }
    } else {
      // Boolean attribute — present with no `=` value.
      value = '';
      isBoolean = true;
    }
    attrs.push({ name, nameRaw, value, quoted, boolean: isBoolean });
  }
  // Ran out of input before closing `>`. Return an incomplete tag.
  return { type: TOK_START, start, end: n, tagName, tagRaw, attrs };
}

function isWs(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12;
}

// --- Tree builder -------------------------------------------------------

// parse(src) → HtmlNode fragment. Iterative stack-based tree
// builder. Void elements become leaf `element` nodes with no
// children. Raw-text elements consume all content up to the
// matching end tag as a single text node. Unmatched end tags
// are dropped silently.
function parse(src) {
  const tokens = tokenize(src);
  const root = { type: 'fragment', children: [], loc: { start: 0, end: src.length } };
  const stack = [root];
  let foreignDepth = 0;
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i];
    const top = stack[stack.length - 1];
    switch (tok.type) {
      case TOK_TEXT: {
        top.children.push({ type: 'text', value: tok.value, loc: { start: tok.start, end: tok.end } });
        i++;
        break;
      }
      case TOK_COMMENT: {
        top.children.push({ type: 'comment', value: tok.value, loc: { start: tok.start, end: tok.end } });
        i++;
        break;
      }
      case TOK_DOCTYPE: {
        top.children.push({ type: 'doctype', value: tok.value, loc: { start: tok.start, end: tok.end } });
        i++;
        break;
      }
      case TOK_CDATA: {
        top.children.push({ type: 'text', value: tok.value, loc: { start: tok.start, end: tok.end } });
        i++;
        break;
      }
      case TOK_SELF: {
        const elem = makeElement(tok);
        if (foreignDepth > 0 || FOREIGN_CONTAINERS.has(tok.tagName)) {
          elem.namespace = 'foreign';
        }
        top.children.push(elem);
        i++;
        break;
      }
      case TOK_START: {
        const elem = makeElement(tok);
        const enteringForeign = FOREIGN_CONTAINERS.has(tok.tagName);
        if (foreignDepth > 0 || enteringForeign) {
          elem.namespace = 'foreign';
        }
        // Implicit close: if the current top of stack is an
        // element whose content is auto-terminated by the
        // incoming tag, pop it before pushing the new one. Run
        // in a loop so chained closes work
        // (e.g. `<td>a<td>b` pops the first `<td>`, and
        // `<tr><td>a<tr>` pops both td and tr).
        if (foreignDepth === 0) {
          while (stack.length > 1) {
            const topEl = stack[stack.length - 1];
            if (topEl.type === 'element' && shouldAutoClose(topEl.tag, tok.tagName)) {
              topEl.loc.end = tok.start;
              if (FOREIGN_CONTAINERS.has(topEl.tag) && foreignDepth > 0) foreignDepth--;
              stack.pop();
              continue;
            }
            break;
          }
        }
        // `top` may have changed — re-read it.
        const parent = stack[stack.length - 1];
        if (foreignDepth === 0 && VOID_ELEMENTS.has(tok.tagName)) {
          parent.children.push(elem);
          i++;
          break;
        }
        const isRaw = foreignDepth === 0
          ? RAW_TEXT_ELEMENTS.has(tok.tagName)
          : (tok.tagName === 'script' || tok.tagName === 'style');
        if (isRaw) {
          // Consume tokens up to the matching close tag as a
          // single raw-text node.
          let j = i + 1;
          let rawEnd = tok.end;
          while (j < tokens.length) {
            const t2 = tokens[j];
            if (t2.type === TOK_END && t2.tagName === tok.tagName) break;
            j++;
          }
          if (j < tokens.length) {
            rawEnd = tokens[j].start;
            const raw = src.slice(tok.end, rawEnd);
            if (raw.length > 0) {
              elem.children.push({
                type: 'text',
                value: raw,
                loc: { start: tok.end, end: rawEnd },
              });
            }
            elem.loc.end = tokens[j].end;
            parent.children.push(elem);
            i = j + 1;
          } else {
            // No matching close; raw text runs to end of input.
            const raw = src.slice(tok.end);
            if (raw.length > 0) {
              elem.children.push({
                type: 'text',
                value: raw,
                loc: { start: tok.end, end: src.length },
              });
            }
            elem.loc.end = src.length;
            parent.children.push(elem);
            i = tokens.length;
          }
          break;
        }
        // Normal element: push onto the stack.
        parent.children.push(elem);
        stack.push(elem);
        if (enteringForeign) foreignDepth++;
        i++;
        break;
      }
      case TOK_END: {
        // Find the matching element on the stack and pop to it.
        let found = -1;
        for (let k = stack.length - 1; k >= 1; k--) {
          if (stack[k].type === 'element' && stack[k].tag === tok.tagName) {
            found = k;
            break;
          }
        }
        if (found >= 0) {
          // Pop everything above `found` (implicit close) and
          // then `found` itself.
          for (let k = stack.length - 1; k >= found; k--) {
            stack[k].loc.end = tok.end;
            if (FOREIGN_CONTAINERS.has(stack[k].tag) && foreignDepth > 0) {
              foreignDepth--;
            }
          }
          stack.length = found;
        }
        // Unmatched close tags are silently dropped.
        i++;
        break;
      }
    }
  }
  // Close any remaining open elements at end of input.
  while (stack.length > 1) {
    stack[stack.length - 1].loc.end = src.length;
    stack.pop();
  }
  return root;
}

function makeElement(startTok) {
  // Attribute map: case-insensitive key → value. Per HTML5 §13.2.5.33,
  // duplicate attributes follow FIRST-wins semantics so later copies cannot
  // mask an earlier `href="javascript:..."` or `onerror="..."` attribute.
  const attrs = Object.create(null);
  for (const a of startTok.attrs) {
    if (!(a.name in attrs)) attrs[a.name] = a.value;
  }
  return {
    type: 'element',
    tag: startTok.tagName,
    tagRaw: startTok.tagRaw,       // preserved original casing
    attrs,                          // lowercase-keyed map (first-wins)
    attrList: startTok.attrs.slice(),  // ordered list with nameRaw + quoted
    children: [],
    loc: { start: startTok.start, end: startTok.end },
  };
}

// --- Serialisation ------------------------------------------------------

// serialize(node) → string. Iterative (O(1) JS stack) round-trip serializer
// for testing and for the dom-convert consumer that wants to stringify a
// rewritten subtree. Uses minimal escaping (no entity normalisation beyond
// what's required for well-formed output).
function serialize(rootNode) {
  if (!rootNode) return '';
  const parts = [];
  const stack = [{ node: rootNode, rawText: false, closing: null }];
  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame.closing != null) {
      parts.push(frame.closing);
      continue;
    }
    const node = frame.node;
    if (!node) continue;
    if (node.type === 'text') {
      parts.push(frame.rawText ? node.value : escapeText(node.value));
      continue;
    }
    if (node.type === 'comment') {
      parts.push('<!--' + node.value + '-->');
      continue;
    }
    if (node.type === 'doctype') {
      parts.push('<!' + node.value + '>');
      continue;
    }
    if (node.type === 'fragment') {
      const ch = node.children || [];
      for (let i = ch.length - 1; i >= 0; i--) {
        stack.push({ node: ch[i], rawText: frame.rawText, closing: null });
      }
      continue;
    }
    if (node.type === 'element') {
      let open = '<' + node.tag;
      if (node.attrs) {
        for (const name in node.attrs) {
          open += ' ' + name + '="' + escapeAttr(node.attrs[name]) + '"';
        }
      }
      if (VOID_ELEMENTS.has(node.tag) && node.namespace !== 'foreign') {
        parts.push(open + '>');
        continue;
      }
      parts.push(open + '>');
      stack.push({ node: null, rawText: false, closing: '</' + node.tag + '>' });
      const childRaw = RAW_TEXT_ELEMENTS.has(node.tag);
      const ch = node.children || [];
      for (let i = ch.length - 1; i >= 0; i--) {
        stack.push({ node: ch[i], rawText: childRaw, closing: null });
      }
    }
  }
  return parts.join('');
}

function escapeText(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '&') out += '&amp;';
    else if (ch === '<') out += '&lt;';
    else if (ch === '>') out += '&gt;';
    else out += ch;
  }
  return out;
}

function escapeAttr(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '&') out += '&amp;';
    else if (ch === '"') out += '&quot;';
    else if (ch === '<') out += '&lt;';
    else out += ch;
  }
  return out;
}

// --- Token-stream serializer --------------------------------------------
//
// Round-trip-friendly serializer that works from a flat
// token array (the output of `tokenize` or a mutated copy).
// Preserves original tag/attribute casing and attribute
// quoting so source-level edits can rewrite individual tokens
// in place without disturbing the bytes around them.
//
// Consumer-mutation contract:
//   * Modify tok.attrs in place to add/remove/change
//     attributes.
//   * Set tok.attrs[k].nameRaw to override the serialized
//     attribute name casing; default is the lowercase `name`.
//   * Set tok.attrs[k].quoted to '"' / "'" / null to pick
//     the quote style; default is `"`.
//   * Set tok.tagRaw to rename a tag while preserving
//     original case; default is the lowercase `tagName`.
//   * Set tok.replaceText on a TEXT token to substitute the
//     rendered text without re-escaping the original.
//
// The serializer walks the tokens in order and builds output
// piecewise. Tokens that carry their original source slice
// via `start`/`end` can be re-emitted verbatim using
// `sourceText`, but we deliberately DON'T do that here —
// consumers that want verbatim ranges slice the source
// themselves. This serializer always produces a normalized
// form that's stable regardless of input whitespace.
function serializeTokens(tokens) {
  let out = '';
  let inRawTag = null;
  for (const tok of tokens) {
    if (!tok) continue;
    if (tok.type === TOK_TEXT) {
      if (tok.replaceText != null) out += tok.replaceText;
      else if (tok.raw || inRawTag !== null) out += tok.value;
      else out += escapeText(tok.value);
      continue;
    }
    if (tok.type === TOK_COMMENT) {
      out += '<!--' + tok.value + '-->';
      continue;
    }
    if (tok.type === TOK_DOCTYPE) {
      // Preserve the original doctype markup minus the surrounding <! and >.
      out += '<!' + tok.value + '>';
      continue;
    }
    if (tok.type === TOK_CDATA) {
      out += '<![CDATA[' + tok.value + ']]>';
      continue;
    }
    if (tok.type === TOK_START || tok.type === TOK_SELF) {
      const tagOut = tok.tagRaw || tok.tagName;
      out += '<' + tagOut;
      for (const a of tok.attrs) {
        const nameOut = a.nameRaw || a.name;
        if (a.value === '' && a.quoted == null && a.boolean) {
          // Boolean attribute — emit bare name.
          out += ' ' + nameOut;
          continue;
        }
        const q = a.quoted || '"';
        out += ' ' + nameOut + '=' + q + escapeAttrForQuote(a.value, q) + q;
      }
      if (tok.type === TOK_SELF) out += ' />';
      else out += '>';
      if (tok.type === TOK_START && RAW_TEXT_ELEMENTS.has(tok.tagName)) {
        inRawTag = tok.tagName;
      }
      continue;
    }
    if (tok.type === TOK_END) {
      if (inRawTag !== null && tok.tagName === inRawTag) {
        inRawTag = null;
      }
      out += '</' + (tok.tagRaw || tok.tagName) + '>';
      continue;
    }
  }
  return out;
}

// Escape an attribute value for the given quote char. Inside
// a `"`-quoted value we escape `"` and `&`; inside `'` we
// escape `'` and `&`.
function escapeAttrForQuote(s, quote) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '&') out += '&amp;';
    else if (ch === quote) out += (quote === '"' ? '&quot;' : '&#39;');
    else if (ch === '<') out += '&lt;';
    else out += ch;
  }
  return out;
}

module.exports = {
  parse,
  serialize,
  serializeTokens,
  tokenize,
  decodeEntities,
  VOID_ELEMENTS,
  RAW_TEXT_ELEMENTS,
  NAMED_ENTITIES,
};
