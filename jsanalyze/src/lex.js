// lex.js — self-contained iterative ECMAScript lexer (zero external dependencies)
//
// Produces an ESTree/Pratt-friendly token stream with exact byte offsets and
// 1-based line / 0-based column locations for `src/parse.js`.
// Strictly iterative and catch-free per engine invariants (`no-caps.test.js`).
//
// The ECMAScript lexical grammar has several goal symbols and only the
// syntactic grammar knows which one applies at a given point: a `/` is a
// division operator after an operand and the start of a RegExp literal
// where an operand is expected, and a `}` either closes a block / object or
// resumes the enclosing template literal. This lexer therefore makes NO
// guess from the preceding token. `next()` always reads `/`, `/=`, `}` and
// `` ` `` as plain punctuators, and the parser — which knows exactly where it
// is — asks for the other reading explicitly:
//
//   rescanRegExp(tok)       re-read the `/` or `/=` token `tok` as a RegExp
//   readTemplateSpan(tok)   read template characters after `tok` (the opening
//                           `` ` `` or the `}` closing a `${…}` substitution)
//
// Lexical errors are values, not exceptions: a malformed token comes back
// with type `invalid` and `value: { msg, pos }`, and `errorAt` turns such
// a description into the SyntaxError the parser finally reports. Nothing
// in here throws on bad input.

'use strict';

const KEYWORDS = new Set([
  'break', 'case', 'catch', 'continue', 'debugger', 'default', 'do', 'else',
  'finally', 'for', 'function', 'if', 'return', 'switch', 'throw', 'try',
  'var', 'const', 'while', 'with', 'new', 'this', 'super', 'class', 'extends',
  'export', 'import', 'null', 'true', 'false', 'in', 'instanceof', 'typeof',
  'void', 'delete',
]);

// Cached TokenType descriptors `{ label, keyword }`.
const TOK_TYPES = Object.create(null);
function mkTokType(label, keyword) {
  const key = label + '\0' + (keyword || '');
  if (!TOK_TYPES[key]) {
    TOK_TYPES[key] = Object.freeze({ label, keyword: keyword || undefined });
  }
  return TOK_TYPES[key];
}

const T_EOF       = mkTokType('eof');
const T_INVALID   = mkTokType('invalid');
const T_NAME      = mkTokType('name');
const T_PRIVATE   = mkTokType('privateId');
const T_NUM       = mkTokType('num');
const T_STRING    = mkTokType('string');
const T_REGEXP    = mkTokType('regexp');
const T_TEMPLATE  = mkTokType('template');
const T_INCDEC    = mkTokType('++/--');

const KEYWORD_TYPES = Object.create(null);
for (const kw of KEYWORDS) {
  KEYWORD_TYPES[kw] = mkTokType(kw, kw);
}

const PUNCT_TYPES = Object.create(null);
for (const p of [
  '(', ')', '[', ']', '{', '}', ',', ';', ':', '?', '?.', '...', '.', '=>', '`', '${',
  '~', '!', '+', '-', '*', '/', '%', '**', '&', '|', '^', '&&', '||', '??',
  '==', '!=', '===', '!==', '<', '<=', '>', '>=', '<<', '>>', '>>>',
  '=', '+=', '-=', '*=', '/=', '%=', '**=', '<<=', '>>=', '>>>=',
  '&=', '|=', '^=', '&&=', '||=', '??=',
]) {
  PUNCT_TYPES[p] = mkTokType(p);
}

// RegExp flags defined by ECMAScript (through ES2024 `v`).
const REGEXP_FLAGS = 'dgimsuvy';

function isLineTerminator(cc) {
  return cc === 10 || cc === 13 || cc === 0x2028 || cc === 0x2029;
}

function isWhitespace(cc) {
  return cc === 32 || cc === 9 || cc === 11 || cc === 12 || cc === 0xA0 ||
    cc === 0xFEFF || cc === 0x1680 || (cc >= 0x2000 && cc <= 0x200A) ||
    cc === 0x202F || cc === 0x205F || cc === 0x3000;
}

function isDigit(cc) {
  return cc >= 48 && cc <= 57;
}

function hexVal(cc) {
  if (cc >= 48 && cc <= 57) return cc - 48;
  if (cc >= 65 && cc <= 70) return cc - 55;
  if (cc >= 97 && cc <= 102) return cc - 87;
  return -1;
}

// IdentifierStart / IdentifierPart per ECMAScript: `$`, `_`, and the
// Unicode ID_Start / ID_Continue properties (plus ZWNJ / ZWJ in parts).
// ASCII is decided by range checks; everything else by the host's
// Unicode property tables on the full code point.
const NON_ASCII_ID_START = /\p{ID_Start}/u;
const NON_ASCII_ID_PART = /[\p{ID_Continue}\u200c\u200d]/u;

function isAsciiIdStart(cc) {
  return (cc >= 97 && cc <= 122) || (cc >= 65 && cc <= 90) || cc === 95 || cc === 36;
}

function isAsciiIdPart(cc) {
  return (cc >= 97 && cc <= 122) || (cc >= 65 && cc <= 90) ||
    (cc >= 48 && cc <= 57) || cc === 95 || cc === 36;
}

function isIdStartCodePoint(cp) {
  if (cp < 128) return isAsciiIdStart(cp);
  return NON_ASCII_ID_START.test(String.fromCodePoint(cp));
}

function isIdPartCodePoint(cp) {
  if (cp < 128) return isAsciiIdPart(cp);
  return NON_ASCII_ID_PART.test(String.fromCodePoint(cp));
}

function isHexDigit(cc) { return hexVal(cc) >= 0; }
function isBinDigit(cc) { return cc === 48 || cc === 49; }
function isOctDigit(cc) { return cc >= 48 && cc <= 55; }

// options.module         lex for the Module goal: the Annex B HTML-like
//                        comments (`<!--`, `-->`) are Script-only, so
//                        `a<!--b` is an expression.
// options.compileRegExp  (default true) build the host RegExp object for
//                        each RegExp literal. This is the one operation
//                        that can throw — see rescanRegExp.
function createTokenizer(source, filename, options) {
  const src = String(source == null ? '' : source);
  const len = src.length;
  const fname = filename || '<input>.js';
  const htmlComments = !(options && options.module);
  const compileRegExp = !(options && options.compileRegExp === false);

  let pos = 0;
  let curLine = 1;
  let lineStart = 0;
  // True until the first token has been produced: `-->` is a comment at
  // the very start of the input as well as after a line break.
  let atInputStart = true;
  // Set by skipSpaceAndComments(): a LineTerminator (possibly inside a
  // comment) separates the token about to be read from its predecessor.
  let lineBreakBefore = false;
  // First problem found while reading the current token, `{ msg, pos }`.
  let lexError = null;
  // Out-parameter of readEscape(): `{ msg, pos }` describing the escape
  // it just rejected, or null when it ran off the end of the input.
  let escapeError = null;

  // Line / column of an arbitrary offset. Only used on error paths, so
  // a scan from the start of the input is fine.
  function locOf(p) {
    let line = 1;
    let start = 0;
    let i = 0;
    while (i < p && i < len) {
      const cc = src.charCodeAt(i);
      if (cc === 13) {
        if (i + 1 < len && src.charCodeAt(i + 1) === 10) i++;
        if (i >= p) break;
        line++;
        start = i + 1;
      } else if (cc === 10 || cc === 0x2028 || cc === 0x2029) {
        line++;
        start = i + 1;
      }
      i++;
    }
    return { line, column: p - start };
  }

  // Every lexical and syntactic error is built here so that all of them
  // carry the same shape: `file: message (line:col)`, plus `pos`, `loc`.
  function errorAt(msg, p) {
    const loc = locOf(p);
    const err = new SyntaxError(fname + ': ' + msg + ' (' + loc.line + ':' + loc.column + ')');
    err.pos = p;
    err.loc = loc;
    err.file = fname;
    return err;
  }

  // Record a lexical error at offset `p`. Only the first one per token
  // is kept; the reader carries on to a harmless stopping point.
  function bad(msg, p) {
    if (lexError === null) lexError = { msg, pos: p };
  }

  function curLoc() {
    return { line: curLine, column: pos - lineStart };
  }

  // Consume one LineTerminatorSequence at `pos`.
  function advanceNewline() {
    if (src.charCodeAt(pos) === 13 && pos + 1 < len && src.charCodeAt(pos + 1) === 10) {
      pos += 2;
    } else {
      pos += 1;
    }
    curLine++;
    lineStart = pos;
  }

  function mkToken(type, value, startPos, startLoc) {
    return {
      type,
      value,
      start: startPos,
      end: pos,
      loc: { start: startLoc, end: curLoc() },
      nl: lineBreakBefore,
    };
  }

  // The token just read, or — if reading it hit a lexical error — an
  // `invalid` token describing the error.
  function finish(tok) {
    if (lexError === null) return tok;
    tok.type = T_INVALID;
    tok.value = lexError;
    return tok;
  }

  function skipLineComment() {
    while (pos < len && !isLineTerminator(src.charCodeAt(pos))) pos++;
  }

  function skipSpaceAndComments() {
    lineBreakBefore = false;
    // Hashbang at byte 0 (`#!...`).
    if (pos === 0 && len >= 2 && src.charCodeAt(0) === 35 && src.charCodeAt(1) === 33) {
      pos = 2;
      skipLineComment();
    }
    while (pos < len) {
      const cc = src.charCodeAt(pos);
      if (cc === 32 || cc === 9) {
        pos++;
        continue;
      }
      if (isLineTerminator(cc)) {
        advanceNewline();
        lineBreakBefore = true;
        continue;
      }
      if (cc === 47) { // '/'
        const nx = pos + 1 < len ? src.charCodeAt(pos + 1) : -1;
        if (nx === 47) { // '//'
          pos += 2;
          skipLineComment();
          continue;
        }
        if (nx === 42) { // '/*'
          const startPos = pos;
          pos += 2;
          let closed = false;
          while (pos < len) {
            const c = src.charCodeAt(pos);
            if (c === 42 && pos + 1 < len && src.charCodeAt(pos + 1) === 47) {
              pos += 2;
              closed = true;
              break;
            }
            if (isLineTerminator(c)) {
              advanceNewline();
              lineBreakBefore = true;
            } else {
              pos++;
            }
          }
          if (!closed) bad('Unterminated comment', startPos);
          continue;
        }
        break;
      }
      if (htmlComments) {
        // Annex B HTML open comment `<!--`
        if (cc === 60 && pos + 3 < len &&
            src.charCodeAt(pos + 1) === 33 &&
            src.charCodeAt(pos + 2) === 45 &&
            src.charCodeAt(pos + 3) === 45) {
          pos += 4;
          skipLineComment();
          continue;
        }
        // Annex B HTML close comment `-->`: only where nothing but
        // whitespace and comments precedes it on its line (or in the input).
        if (cc === 45 && (lineBreakBefore || atInputStart) && pos + 2 < len &&
            src.charCodeAt(pos + 1) === 45 &&
            src.charCodeAt(pos + 2) === 62) {
          pos += 3;
          skipLineComment();
          continue;
        }
      }
      if ((cc > 127 || cc === 11 || cc === 12) && isWhitespace(cc)) {
        pos++;
        continue;
      }
      break;
    }
  }

  // Reads the code point of a `\uXXXX` / `\u{…}` escape. `pos` is at the
  // `u`. Returns -1 (with `pos` just past the malformed prefix) when the
  // escape is not well formed; callers decide whether that is an error.
  function readUnicodeEscapeCodePoint() {
    pos++; // 'u'
    if (pos < len && src.charCodeAt(pos) === 123) { // '{'
      pos++;
      let cp = 0;
      let digits = 0;
      while (pos < len) {
        const hv = hexVal(src.charCodeAt(pos));
        if (hv < 0) break;
        cp = cp * 16 + hv;
        if (cp > 0x10FFFF) return -1;
        digits++;
        pos++;
      }
      if (digits === 0 || pos >= len || src.charCodeAt(pos) !== 125) return -1;
      pos++; // '}'
      return cp;
    }
    let code = 0;
    for (let k = 0; k < 4; k++) {
      const hv = pos < len ? hexVal(src.charCodeAt(pos)) : -1;
      if (hv < 0) return -1;
      code = code * 16 + hv;
      pos++;
    }
    return code;
  }

  // Reads one escape sequence; the leading `\` is already consumed.
  // Returns the cooked text, or null when the escape is not valid in
  // this context (described by `escapeError`). The caller reports it —
  // a string literal always, a template only when it is not tagged.
  function readEscape(inTemplate) {
    const escStart = pos - 1;
    escapeError = null;
    if (pos >= len) return null;
    const cc = src.charCodeAt(pos);
    if (isLineTerminator(cc)) { // line continuation
      advanceNewline();
      return '';
    }
    switch (cc) {
      case 110: pos++; return '\n'; // n
      case 114: pos++; return '\r'; // r
      case 116: pos++; return '\t'; // t
      case 98:  pos++; return '\b'; // b
      case 102: pos++; return '\f'; // f
      case 118: pos++; return '\v'; // v
      case 120: { // xHH
        pos++;
        const h1 = pos < len ? hexVal(src.charCodeAt(pos)) : -1;
        const h2 = pos + 1 < len ? hexVal(src.charCodeAt(pos + 1)) : -1;
        if (h1 < 0 || h2 < 0) {
          escapeError = { msg: 'Invalid hexadecimal escape sequence', pos: escStart };
          return null;
        }
        pos += 2;
        return String.fromCharCode((h1 << 4) | h2);
      }
      case 117: { // uXXXX or u{...}
        const cp = readUnicodeEscapeCodePoint();
        if (cp < 0) {
          escapeError = { msg: 'Invalid Unicode escape sequence', pos: escStart };
          return null;
        }
        return String.fromCodePoint(cp);
      }
      default: {
        if (cc >= 48 && cc <= 57) {
          const nextIsDigit = pos + 1 < len && isDigit(src.charCodeAt(pos + 1));
          if (cc === 48 && !nextIsDigit) { pos++; return '\0'; }
          if (inTemplate) {
            pos++;
            escapeError = { msg: 'Octal escape sequence in template literal', pos: escStart };
            return null;
          }
          if (cc >= 56) { pos++; return String.fromCharCode(cc); } // `\8`, `\9`
          // Legacy octal escape (sloppy-mode string literals).
          let oct = cc - 48;
          pos++;
          const c2 = pos < len ? src.charCodeAt(pos) : -1;
          if (c2 >= 48 && c2 <= 55) {
            oct = (oct << 3) | (c2 - 48);
            pos++;
            const c3 = pos < len ? src.charCodeAt(pos) : -1;
            if (oct < 32 && c3 >= 48 && c3 <= 55) {
              oct = (oct << 3) | (c3 - 48);
              pos++;
            }
          }
          return String.fromCharCode(oct);
        }
        // Any other character stands for itself (keep astral pairs whole).
        const cp = src.codePointAt(pos);
        pos += cp > 0xFFFF ? 2 : 1;
        return String.fromCodePoint(cp);
      }
    }
  }

  function readWord(startPos, startLoc, isPrivate) {
    let word = '';
    let hasEscape = false;
    let chunkStart = pos;
    let first = true;
    while (pos < len) {
      const cc = src.charCodeAt(pos);
      if (cc < 128) {
        if (first ? isAsciiIdStart(cc) : isAsciiIdPart(cc)) {
          pos++;
          first = false;
          continue;
        }
        if (cc === 92) { // '\'
          const escStart = pos;
          word += src.slice(chunkStart, pos);
          pos++;
          const cp = (pos < len && src.charCodeAt(pos) === 117) ? readUnicodeEscapeCodePoint() : -1;
          chunkStart = pos;
          if (cp < 0 || !(first ? isIdStartCodePoint(cp) : isIdPartCodePoint(cp))) {
            bad('Invalid Unicode escape sequence', escStart);
            break;
          }
          word += String.fromCodePoint(cp);
          hasEscape = true;
          first = false;
          continue;
        }
        break;
      }
      const cp = src.codePointAt(pos);
      if (!(first ? isIdStartCodePoint(cp) : isIdPartCodePoint(cp))) break;
      pos += cp > 0xFFFF ? 2 : 1;
      first = false;
    }
    word += src.slice(chunkStart, pos);
    if (isPrivate) {
      if (word.length === 0) bad('Unexpected character `#`', startPos);
      return mkToken(T_PRIVATE, word, startPos, startLoc);
    }
    if (word.length === 0) {
      bad('Unexpected character `' + String.fromCodePoint(src.codePointAt(startPos)) + '`', startPos);
      if (pos === startPos) pos += src.codePointAt(startPos) > 0xFFFF ? 2 : 1;
    }
    if (!hasEscape && KEYWORDS.has(word)) {
      return mkToken(KEYWORD_TYPES[word], word, startPos, startLoc);
    }
    return mkToken(T_NAME, word, startPos, startLoc);
  }

  // Reads a run of digits accepted by `isDigitOk`, with numeric
  // separators allowed only BETWEEN two digits. Returns the digits
  // without the separators.
  function readDigits(isDigitOk) {
    let digits = '';
    let chunkStart = pos;
    let lastWasSep = false;
    while (pos < len) {
      const cc = src.charCodeAt(pos);
      if (isDigitOk(cc)) {
        lastWasSep = false;
        pos++;
        continue;
      }
      if (cc === 95) { // '_'
        if (pos === chunkStart && digits.length === 0) {
          bad('Numeric separator is not allowed here', pos);
        } else if (lastWasSep) {
          bad('Only one underscore is allowed as numeric separator', pos);
        }
        digits += src.slice(chunkStart, pos);
        pos++;
        chunkStart = pos;
        lastWasSep = true;
        continue;
      }
      break;
    }
    if (lastWasSep) bad('Numeric separator is not allowed at the end of a number', pos - 1);
    return digits + src.slice(chunkStart, pos);
  }

  // "The SourceCharacter immediately following a NumericLiteral must
  // not be an IdentifierStart or DecimalDigit": `3in x`, `1.toString()`.
  function numberToken(text, isBigInt, startPos, startLoc) {
    if (pos < len) {
      const cc = src.charCodeAt(pos);
      if (cc === 92 || isDigit(cc) || isIdStartCodePoint(src.codePointAt(pos))) {
        bad('Identifier directly after number', pos);
      }
    }
    // `text` is only guaranteed to be a well-formed literal when no
    // error was recorded (BigInt() throws on anything else).
    if (lexError !== null) return mkToken(T_NUM, NaN, startPos, startLoc);
    return mkToken(T_NUM, isBigInt ? BigInt(text) : Number(text), startPos, startLoc);
  }

  function readRadixNumber(prefix, isDigitOk, what, startPos, startLoc) {
    pos += 2;
    const digits = readDigits(isDigitOk);
    if (digits.length === 0) bad('Expected ' + what + ' digits after 0' + prefix, startPos);
    const isBigInt = pos < len && src.charCodeAt(pos) === 110; // 'n'
    if (isBigInt) pos++;
    return numberToken('0' + prefix + digits, isBigInt, startPos, startLoc);
  }

  function readNumber(startPos, startLoc) {
    const first = src.charCodeAt(pos);
    let intPart = '';
    let leadingZero = false;
    if (first === 48) { // '0'
      const nx = pos + 1 < len ? src.charCodeAt(pos + 1) : -1;
      if (nx === 120 || nx === 88) return readRadixNumber('x', isHexDigit, 'hex', startPos, startLoc);
      if (nx === 98 || nx === 66) return readRadixNumber('b', isBinDigit, 'binary', startPos, startLoc);
      if (nx === 111 || nx === 79) return readRadixNumber('o', isOctDigit, 'octal', startPos, startLoc);
      if (isDigit(nx) || nx === 95) {
        // Legacy forms: `017` (octal) and `089` (decimal). No separators.
        let allOctal = true;
        const digStart = pos;
        while (pos < len && isDigit(src.charCodeAt(pos))) {
          if (src.charCodeAt(pos) > 55) allOctal = false;
          pos++;
        }
        if (pos < len && src.charCodeAt(pos) === 95) {
          bad('Numeric separator is not allowed in a legacy octal literal', pos);
        }
        intPart = src.slice(digStart, pos);
        if (allOctal) return numberToken('0o' + intPart, false, startPos, startLoc);
        leadingZero = true;
      }
    }
    if (first !== 46 && !leadingZero) { // not a leading '.'
      intPart = readDigits(isDigit);
      if (pos < len && src.charCodeAt(pos) === 110) { // BigInt suffix
        pos++;
        return numberToken(intPart, true, startPos, startLoc);
      }
    }
    let text = intPart;
    if (pos < len && src.charCodeAt(pos) === 46) { // fraction
      pos++;
      text += '.';
      if (pos < len && (isDigit(src.charCodeAt(pos)) || src.charCodeAt(pos) === 95)) {
        text += readDigits(isDigit);
      }
    }
    if (pos < len && (src.charCodeAt(pos) === 101 || src.charCodeAt(pos) === 69)) { // exponent
      pos++;
      text += 'e';
      if (pos < len && (src.charCodeAt(pos) === 43 || src.charCodeAt(pos) === 45)) {
        text += src[pos++];
      }
      const exp = pos < len && (isDigit(src.charCodeAt(pos)) || src.charCodeAt(pos) === 95)
        ? readDigits(isDigit) : '';
      if (exp.length === 0) bad('Invalid exponent in number literal', startPos);
      text += exp;
    }
    return numberToken(text, false, startPos, startLoc);
  }

  function readString(quote, startPos, startLoc) {
    pos++; // opening quote
    let out = '';
    let chunkStart = pos;
    while (pos < len) {
      const cc = src.charCodeAt(pos);
      if (cc === quote) {
        out += src.slice(chunkStart, pos);
        pos++;
        return mkToken(T_STRING, out, startPos, startLoc);
      }
      if (cc === 92) { // '\'
        out += src.slice(chunkStart, pos);
        pos++;
        const cooked = readEscape(false);
        chunkStart = pos;
        if (cooked === null) {
          if (escapeError === null) break; // `\` at end of input
          bad(escapeError.msg, escapeError.pos);
        } else {
          out += cooked;
        }
        continue;
      }
      if (cc === 10 || cc === 13) break;
      if (cc === 0x2028 || cc === 0x2029) {
        // Allowed unescaped in string literals since ES2019, and they
        // still count as line terminators for position tracking.
        advanceNewline();
        continue;
      }
      pos++;
    }
    bad('Unterminated string constant', startPos);
    return mkToken(T_STRING, out, startPos, startLoc);
  }

  // Read template characters following `afterTok` (the opening `` ` `` or
  // the `}` that closes a substitution) up to the next `${` or the
  // closing `` ` ``, which is consumed as well.
  //
  // The token spans only the characters. `value` is the cooked string,
  // or null when the span contains an escape that is not valid —
  // legal in a tagged template (ES2018), so reporting it is left to the
  // parser, which is told what and where via `invalidEscape`. `raw` has
  // CR and CRLF normalised to LF as the specification requires. `tail`
  // says which terminator was found and `closeEnd` / `closeEndLoc` give
  // the position just past it.
  function readTemplateSpan(afterTok) {
    lexError = null;
    pos = afterTok.end;
    curLine = afterTok.loc.end.line;
    lineStart = afterTok.end - afterTok.loc.end.column;
    lineBreakBefore = false;
    const startPos = pos;
    const startLoc = curLoc();
    let cooked = '';
    let invalid = null;
    let chunkStart = pos;
    while (pos < len) {
      const cc = src.charCodeAt(pos);
      const isTail = cc === 96;
      if (isTail || (cc === 36 && pos + 1 < len && src.charCodeAt(pos + 1) === 123)) {
        cooked += src.slice(chunkStart, pos);
        const tok = mkToken(T_TEMPLATE, invalid ? null : cooked, startPos, startLoc);
        tok.raw = src.slice(startPos, pos).replace(/\r\n?/g, '\n');
        tok.tail = isTail;
        tok.invalidEscape = invalid;
        pos += isTail ? 1 : 2;
        tok.closeEnd = pos;
        tok.closeEndLoc = curLoc();
        return tok;
      }
      if (cc === 92) { // '\'
        cooked += src.slice(chunkStart, pos);
        pos++;
        const piece = readEscape(true);
        chunkStart = pos;
        if (piece === null) {
          if (escapeError === null) break; // `\` at end of input
          if (invalid === null) invalid = escapeError;
        } else {
          cooked += piece;
        }
        continue;
      }
      if (cc === 13) { // CR and CRLF cook to LF
        cooked += src.slice(chunkStart, pos) + '\n';
        advanceNewline();
        chunkStart = pos;
        continue;
      }
      if (cc === 10 || cc === 0x2028 || cc === 0x2029) {
        advanceNewline();
        continue;
      }
      pos++;
    }
    bad('Unterminated template literal', afterTok.start);
    return finish(mkToken(T_TEMPLATE, null, startPos, startLoc));
  }

  // Re-read `tok` — a `/` or `/=` punctuator — as a RegExp literal.
  //
  // Flags are validated structurally. The pattern is handed to the host
  // RegExp engine because the analysis evaluates literal regexes
  // concretely and needs the compiled object.
  function rescanRegExp(tok) {
    lexError = null;
    pos = tok.start;
    curLine = tok.loc.start.line;
    lineStart = tok.start - tok.loc.start.column;
    lineBreakBefore = tok.nl;
    const startPos = pos;
    const startLoc = curLoc();
    pos++; // opening '/'
    const patStart = pos;
    let inClass = false;
    let closed = false;
    while (pos < len) {
      const cc = src.charCodeAt(pos);
      if (isLineTerminator(cc)) break;
      if (cc === 92) { // '\' escapes the next character, whatever it is
        pos++;
        if (pos >= len || isLineTerminator(src.charCodeAt(pos))) break;
        pos++;
        continue;
      }
      if (cc === 91) inClass = true;        // '['
      else if (cc === 93) inClass = false;  // ']'
      else if (cc === 47 && !inClass) { closed = true; break; }
      pos++;
    }
    if (!closed) {
      bad('Unterminated regular expression', startPos);
      return finish(mkToken(T_REGEXP, null, startPos, startLoc));
    }
    const pattern = src.slice(patStart, pos);
    pos++; // closing '/'
    const flagsStart = pos;
    while (pos < len) {
      const cc = src.charCodeAt(pos);
      if (cc === 92) { // an escape is never a valid flag
        bad('Invalid regular expression flag', pos);
        break;
      }
      const cp = src.codePointAt(pos);
      if (!isIdPartCodePoint(cp)) break;
      pos += cp > 0xFFFF ? 2 : 1;
    }
    const flags = src.slice(flagsStart, pos);
    for (let i = 0; i < flags.length; i++) {
      if (REGEXP_FLAGS.indexOf(flags[i]) < 0) {
        bad('Invalid regular expression flag `' + flags[i] + '`', flagsStart + i);
      } else if (flags.indexOf(flags[i]) !== i) {
        bad('Duplicate regular expression flag `' + flags[i] + '`', flagsStart + i);
      }
    }
    if (flags.indexOf('u') >= 0 && flags.indexOf('v') >= 0) {
      bad('Regular expression flags `u` and `v` cannot be combined', flagsStart);
    }
    let compiled = null;
    if (compileRegExp && lexError === null) {
      // The pattern grammar is the host engine's business. If it rejects
      // the pattern, its SyntaxError (which names neither file nor
      // position) is replaced, while still propagating, by one that does.
      let ok = false;
      try {
        compiled = new RegExp(pattern, flags);
        ok = true;
      } finally {
        if (!ok) throw errorAt('Invalid regular expression: /' + pattern + '/' + flags, startPos);
      }
    }
    return finish(mkToken(T_REGEXP, { pattern, flags, value: compiled }, startPos, startLoc));
  }

  function punct(n, startPos, startLoc) {
    pos += n;
    const text = n === 1 ? src[startPos] : src.slice(startPos, pos);
    return mkToken(PUNCT_TYPES[text], text, startPos, startLoc);
  }

  function readToken() {
    skipSpaceAndComments();
    atInputStart = false;
    const startPos = pos;
    const startLoc = curLoc();
    if (pos >= len) return mkToken(T_EOF, undefined, startPos, startLoc);

    const cc = src.charCodeAt(pos);

    // Identifiers & keywords (including `\uXXXX` starts)
    if (isAsciiIdStart(cc) || cc === 92 || cc > 127) {
      return readWord(startPos, startLoc, false);
    }
    if (isDigit(cc)) return readNumber(startPos, startLoc);

    const c2 = pos + 1 < len ? src.charCodeAt(pos + 1) : -1;
    const c3 = pos + 2 < len ? src.charCodeAt(pos + 2) : -1;

    switch (cc) {
      case 40: case 41: case 91: case 93: case 123: case 125: // ( ) [ ] { }
      case 44: case 59: case 58: case 126: case 96:           // , ; : ~ `
        return punct(1, startPos, startLoc);
      case 34: case 39: // " '
        return readString(cc, startPos, startLoc);
      case 35: // '#'
        pos++;
        return readWord(startPos, startLoc, true);
      case 46: // . ... .5
        if (isDigit(c2)) return readNumber(startPos, startLoc);
        if (c2 === 46 && c3 === 46) return punct(3, startPos, startLoc);
        return punct(1, startPos, startLoc);
      case 47: // / /=   (a RegExp only via rescanRegExp)
        return punct(c2 === 61 ? 2 : 1, startPos, startLoc);
      case 63: // ? ?. ?? ??=
        if (c2 === 63) return punct(c3 === 61 ? 3 : 2, startPos, startLoc);
        if (c2 === 46 && !isDigit(c3)) return punct(2, startPos, startLoc);
        return punct(1, startPos, startLoc);
      case 61: // = == === =>
        if (c2 === 62) return punct(2, startPos, startLoc);
        if (c2 === 61) return punct(c3 === 61 ? 3 : 2, startPos, startLoc);
        return punct(1, startPos, startLoc);
      case 33: // ! != !==
        if (c2 === 61) return punct(c3 === 61 ? 3 : 2, startPos, startLoc);
        return punct(1, startPos, startLoc);
      case 43: case 45: // + ++ +=   - -- -=
        if (c2 === cc) {
          pos += 2;
          return mkToken(T_INCDEC, cc === 43 ? '++' : '--', startPos, startLoc);
        }
        return punct(c2 === 61 ? 2 : 1, startPos, startLoc);
      case 42: // * ** *= **=
        if (c2 === 42) return punct(c3 === 61 ? 3 : 2, startPos, startLoc);
        return punct(c2 === 61 ? 2 : 1, startPos, startLoc);
      case 37: case 94: // % %=   ^ ^=
        return punct(c2 === 61 ? 2 : 1, startPos, startLoc);
      case 38: case 124: // & && &= &&=   | || |= ||=
        if (c2 === cc) return punct(c3 === 61 ? 3 : 2, startPos, startLoc);
        return punct(c2 === 61 ? 2 : 1, startPos, startLoc);
      case 60: // < <= << <<=
        if (c2 === 60) return punct(c3 === 61 ? 3 : 2, startPos, startLoc);
        return punct(c2 === 61 ? 2 : 1, startPos, startLoc);
      case 62: { // > >= >> >>= >>> >>>=
        if (c2 === 62) {
          if (c3 === 62) {
            const c4 = pos + 3 < len ? src.charCodeAt(pos + 3) : -1;
            return punct(c4 === 61 ? 4 : 3, startPos, startLoc);
          }
          return punct(c3 === 61 ? 3 : 2, startPos, startLoc);
        }
        return punct(c2 === 61 ? 2 : 1, startPos, startLoc);
      }
      default:
        bad('Unexpected character `' + String.fromCodePoint(src.codePointAt(pos)) + '`', startPos);
        pos += src.codePointAt(pos) > 0xFFFF ? 2 : 1;
        return mkToken(T_INVALID, null, startPos, startLoc);
    }
  }

  // Read the next token in the default lexical mode.
  function next() {
    lexError = null;
    return finish(readToken());
  }

  return { next, rescanRegExp, readTemplateSpan, errorAt };
}

module.exports = { createTokenizer, PUNCT_TYPES };
