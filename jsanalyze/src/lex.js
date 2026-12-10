// lex.js — self-contained iterative ECMAScript lexer (zero external dependencies)
//
// Produces an ESTree/Pratt-friendly token stream with exact byte offsets and
// 1-based line / 0-based column locations for `src/parse.js`.
// Strictly iterative and catch-free per engine invariants (`no-caps.test.js`).

'use strict';

const KEYWORDS = new Set([
  'break', 'case', 'catch', 'continue', 'debugger', 'default', 'do', 'else',
  'finally', 'for', 'function', 'if', 'return', 'switch', 'throw', 'try',
  'var', 'const', 'while', 'with', 'new', 'this', 'super', 'class', 'extends',
  'export', 'import', 'null', 'true', 'false', 'in', 'instanceof', 'typeof',
  'void', 'delete',
]);

// Keywords after which a leading `/` starts a RegExp literal rather than division.
const EXPR_BEFORE_KEYWORDS = new Set([
  'return', 'throw', 'case', 'in', 'instanceof', 'typeof', 'void', 'delete',
  'new', 'do', 'else', 'export', 'default', 'extends',
]);

// Keywords whose parenthesized header `(cond)` is followed by a statement,
// so `/` immediately after `)` begins a RegExp literal (e.g. `if (x) /re/.test(y)`).
const PAREN_STMT_KEYWORDS = new Set(['if', 'while', 'for', 'with']);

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
const T_NAME      = mkTokType('name');
const T_PRIVATE   = mkTokType('privateId');
const T_NUM       = mkTokType('num');
const T_STRING    = mkTokType('string');
const T_REGEXP    = mkTokType('regexp');
const T_TEMPLATE  = mkTokType('template');
const T_BACKTICK  = mkTokType('`');
const T_DOLLAR_L  = mkTokType('${');
const T_INCDEC    = mkTokType('++/--');

const KEYWORD_TYPES = Object.create(null);
for (const kw of KEYWORDS) {
  KEYWORD_TYPES[kw] = mkTokType(kw, kw);
}

const PUNCT_TYPES = Object.create(null);
for (const p of [
  '(', ')', '[', ']', '{', '}', ',', ';', ':', '?', '?.', '...', '.', '=>',
  '~', '!', '+', '-', '*', '/', '%', '**', '&', '|', '^', '&&', '||', '??',
  '==', '!=', '===', '!==', '<', '<=', '>', '>=', '<<', '>>', '>>>',
  '=', '+=', '-=', '*=', '/=', '%=', '**=', '<<=', '>>=', '>>>=',
  '&=', '|=', '^=', '&&=', '||=', '??=',
]) {
  PUNCT_TYPES[p] = mkTokType(p);
}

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

function isIdStart(cc) {
  if ((cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || cc === 95 || cc === 36) return true;
  if (cc < 128) return false;
  return !isWhitespace(cc) && !isLineTerminator(cc);
}

function isIdPart(cc) {
  if ((cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) ||
      (cc >= 48 && cc <= 57) || cc === 95 || cc === 36) return true;
  if (cc < 128) return false;
  return !isWhitespace(cc) && !isLineTerminator(cc);
}

function createTokenizer(source, filename) {
  const src = String(source || '');
  const len = src.length;
  const fname = filename || '<input>.js';

  // Template / brace nesting stack:
  //   { kind: 'template', expectQuasi: boolean }
  //   { kind: 'brace',    braceDepth: number }
  const ctxStack = [];
  // Paren stack tracking whether a `(` belongs to `if`/`while`/`for`/`with`.
  const parenStack = [];
  let lastKeyword = null;
  let sawLineBreakBefore = true;

  const iter = {
    pos: 0,
    curLine: 1,
    lineStart: 0,
    exprAllowed: true,
    getToken,
  };

  function lexError(msg, pos) {
    const p = pos != null ? pos : iter.pos;
    const col = p - iter.lineStart;
    const err = new SyntaxError(fname + ': ' + msg + ' (' + iter.curLine + ':' + col + ')');
    err.pos = p;
    err.loc = { line: iter.curLine, column: col };
    return err;
  }

  function curLoc() {
    return { line: iter.curLine, column: iter.pos - iter.lineStart };
  }

  function advanceNewline() {
    const cc = src.charCodeAt(iter.pos);
    if (cc === 13 && iter.pos + 1 < len && src.charCodeAt(iter.pos + 1) === 10) {
      iter.pos += 2;
    } else {
      iter.pos += 1;
    }
    iter.curLine++;
    iter.lineStart = iter.pos;
  }

  function mkToken(type, value, startPos, startLoc) {
    const endPos = iter.pos;
    const endLoc = curLoc();
    return {
      type,
      value,
      start: startPos,
      end: endPos,
      loc: { start: startLoc, end: endLoc },
    };
  }

  function skipSpaceAndComments() {
    sawLineBreakBefore = false;
    // Hashbang at byte 0 (`#!...`).
    if (iter.pos === 0 && len >= 2 && src.charCodeAt(0) === 35 && src.charCodeAt(1) === 33) {
      iter.pos = 2;
      while (iter.pos < len && !isLineTerminator(src.charCodeAt(iter.pos))) iter.pos++;
      sawLineBreakBefore = true;
    }
    while (iter.pos < len) {
      const cc = src.charCodeAt(iter.pos);
      if (isWhitespace(cc)) {
        iter.pos++;
        continue;
      }
      if (isLineTerminator(cc)) {
        advanceNewline();
        sawLineBreakBefore = true;
        continue;
      }
      if (cc === 47 && iter.pos + 1 < len) { // '/'
        const nx = src.charCodeAt(iter.pos + 1);
        if (nx === 47) { // '//'
          iter.pos += 2;
          while (iter.pos < len && !isLineTerminator(src.charCodeAt(iter.pos))) iter.pos++;
          continue;
        }
        if (nx === 42) { // '/*'
          const startPos = iter.pos;
          iter.pos += 2;
          let closed = false;
          while (iter.pos < len) {
            const c = src.charCodeAt(iter.pos);
            if (c === 42 && iter.pos + 1 < len && src.charCodeAt(iter.pos + 1) === 47) {
              iter.pos += 2;
              closed = true;
              break;
            }
            if (isLineTerminator(c)) {
              advanceNewline();
              sawLineBreakBefore = true;
            } else {
              iter.pos++;
            }
          }
          if (!closed) throw lexError('Unterminated comment', startPos);
          continue;
        }
      }
      // Annex B HTML open comment `<!--`
      if (cc === 60 && iter.pos + 3 < len &&
          src.charCodeAt(iter.pos + 1) === 33 &&
          src.charCodeAt(iter.pos + 2) === 45 &&
          src.charCodeAt(iter.pos + 3) === 45) {
        iter.pos += 4;
        while (iter.pos < len && !isLineTerminator(src.charCodeAt(iter.pos))) iter.pos++;
        continue;
      }
      // Annex B HTML close comment `-->` at start of line
      if (sawLineBreakBefore && cc === 45 && iter.pos + 2 < len &&
          src.charCodeAt(iter.pos + 1) === 45 &&
          src.charCodeAt(iter.pos + 2) === 62) {
        iter.pos += 3;
        while (iter.pos < len && !isLineTerminator(src.charCodeAt(iter.pos))) iter.pos++;
        continue;
      }
      break;
    }
  }

  function readUnicodeEscape() {
    // Assumes `\` already consumed and next char is `u`.
    iter.pos++; // consume 'u'
    if (iter.pos < len && src.charCodeAt(iter.pos) === 123) { // '{'
      iter.pos++;
      let cp = 0;
      let digits = 0;
      while (iter.pos < len && src.charCodeAt(iter.pos) !== 125) {
        const hv = hexVal(src.charCodeAt(iter.pos));
        if (hv < 0) throw lexError('Invalid Unicode escape sequence');
        cp = (cp << 4) | hv;
        if (cp > 0x10FFFF) throw lexError('Code point out of bounds');
        digits++;
        iter.pos++;
      }
      if (digits === 0 || iter.pos >= len || src.charCodeAt(iter.pos) !== 125) {
        throw lexError('Invalid Unicode escape sequence');
      }
      iter.pos++; // consume '}'
      return String.fromCodePoint(cp);
    }
    if (iter.pos + 4 > len) throw lexError('Invalid Unicode escape sequence');
    let code = 0;
    for (let k = 0; k < 4; k++) {
      const hv = hexVal(src.charCodeAt(iter.pos + k));
      if (hv < 0) throw lexError('Invalid Unicode escape sequence');
      code = (code << 4) | hv;
    }
    iter.pos += 4;
    return String.fromCharCode(code);
  }

  function readEscapeChar(inTemplate) {
    // Assumes leading `\` already consumed.
    if (iter.pos >= len) throw lexError('Unterminated escape sequence');
    const cc = src.charCodeAt(iter.pos);
    if (isLineTerminator(cc)) {
      advanceNewline();
      return '';
    }
    iter.pos++;
    switch (cc) {
      case 110: return '\n'; // n
      case 114: return '\r'; // r
      case 116: return '\t'; // t
      case 98:  return '\b'; // b
      case 102: return '\f'; // f
      case 118: return '\v'; // v
      case 120: { // xHH
        if (iter.pos + 2 > len) throw lexError('Invalid hexadecimal escape sequence');
        const h1 = hexVal(src.charCodeAt(iter.pos));
        const h2 = hexVal(src.charCodeAt(iter.pos + 1));
        if (h1 < 0 || h2 < 0) throw lexError('Invalid hexadecimal escape sequence');
        iter.pos += 2;
        return String.fromCharCode((h1 << 4) | h2);
      }
      case 117: { // uXXXX or u{...}
        iter.pos--; // rewind so readUnicodeEscape sees 'u'
        return readUnicodeEscape();
      }
      default: {
        if (!inTemplate && cc >= 48 && cc <= 55) { // octal 0-7
          let oct = cc - 48;
          if (iter.pos < len) {
            const c2 = src.charCodeAt(iter.pos);
            if (c2 >= 48 && c2 <= 55) {
              oct = (oct << 3) | (c2 - 48);
              iter.pos++;
              if (oct < 32 && iter.pos < len) {
                const c3 = src.charCodeAt(iter.pos);
                if (c3 >= 48 && c3 <= 55) {
                  oct = (oct << 3) | (c3 - 48);
                  iter.pos++;
                }
              }
            }
          }
          return String.fromCharCode(oct);
        }
        if (cc === 48) return '\0';
        return String.fromCharCode(cc);
      }
    }
  }

  function readWord(startPos, startLoc, isPrivate) {
    let word = '';
    let hasEscape = false;
    let chunkStart = iter.pos;
    while (iter.pos < len) {
      const cc = src.charCodeAt(iter.pos);
      if (cc === 92) { // '\'
        if (iter.pos + 1 < len && src.charCodeAt(iter.pos + 1) === 117) {
          word += src.slice(chunkStart, iter.pos);
          iter.pos++; // consume '\'
          word += readUnicodeEscape();
          hasEscape = true;
          chunkStart = iter.pos;
          continue;
        }
        break;
      }
      if (iter.pos === startPos + (isPrivate ? 1 : 0)) {
        if (!isIdStart(cc)) break;
      } else {
        if (!isIdPart(cc)) break;
      }
      iter.pos++;
    }
    word += src.slice(chunkStart, iter.pos);
    if (isPrivate) {
      if (word.length === 0) throw lexError('Invalid private identifier', startPos);
      iter.exprAllowed = false;
      lastKeyword = null;
      return mkToken(T_PRIVATE, word, startPos, startLoc);
    }
    if (!hasEscape && KEYWORDS.has(word)) {
      const kwType = KEYWORD_TYPES[word];
      iter.exprAllowed = EXPR_BEFORE_KEYWORDS.has(word);
      lastKeyword = word;
      return mkToken(kwType, word, startPos, startLoc);
    }
    iter.exprAllowed = false;
    lastKeyword = null;
    return mkToken(T_NAME, word, startPos, startLoc);
  }

  function readNumber(startPos, startLoc, startsWithDot) {
    let raw = '';
    if (startsWithDot) {
      raw = '.';
      iter.pos++;
      while (iter.pos < len) {
        const cc = src.charCodeAt(iter.pos);
        if (isDigit(cc)) { raw += src[iter.pos++]; }
        else if (cc === 95) { iter.pos++; }
        else break;
      }
    } else if (src.charCodeAt(iter.pos) === 48 && iter.pos + 1 < len) { // leading '0'
      const nx = src.charCodeAt(iter.pos + 1);
      if (nx === 120 || nx === 88) { // 0x
        iter.pos += 2;
        let digits = '';
        while (iter.pos < len) {
          const cc = src.charCodeAt(iter.pos);
          if (hexVal(cc) >= 0) digits += src[iter.pos++];
          else if (cc === 95) iter.pos++;
          else break;
        }
        if (digits.length === 0) throw lexError('Expected hex digits after 0x', startPos);
        if (iter.pos < len && src.charCodeAt(iter.pos) === 110) {
          iter.pos++;
          iter.exprAllowed = false;
          lastKeyword = null;
          return mkToken(T_NUM, BigInt('0x' + digits), startPos, startLoc);
        }
        iter.exprAllowed = false;
        lastKeyword = null;
        return mkToken(T_NUM, parseInt(digits, 16), startPos, startLoc);
      }
      if (nx === 98 || nx === 66) { // 0b
        iter.pos += 2;
        let digits = '';
        while (iter.pos < len) {
          const cc = src.charCodeAt(iter.pos);
          if (cc === 48 || cc === 49) digits += src[iter.pos++];
          else if (cc === 95) iter.pos++;
          else break;
        }
        if (digits.length === 0) throw lexError('Expected binary digits after 0b', startPos);
        if (iter.pos < len && src.charCodeAt(iter.pos) === 110) {
          iter.pos++;
          iter.exprAllowed = false;
          lastKeyword = null;
          return mkToken(T_NUM, BigInt('0b' + digits), startPos, startLoc);
        }
        iter.exprAllowed = false;
        lastKeyword = null;
        return mkToken(T_NUM, parseInt(digits, 2), startPos, startLoc);
      }
      if (nx === 111 || nx === 79) { // 0o
        iter.pos += 2;
        let digits = '';
        while (iter.pos < len) {
          const cc = src.charCodeAt(iter.pos);
          if (cc >= 48 && cc <= 55) digits += src[iter.pos++];
          else if (cc === 95) iter.pos++;
          else break;
        }
        if (digits.length === 0) throw lexError('Expected octal digits after 0o', startPos);
        if (iter.pos < len && src.charCodeAt(iter.pos) === 110) {
          iter.pos++;
          iter.exprAllowed = false;
          lastKeyword = null;
          return mkToken(T_NUM, BigInt('0o' + digits), startPos, startLoc);
        }
        iter.exprAllowed = false;
        lastKeyword = null;
        return mkToken(T_NUM, parseInt(digits, 8), startPos, startLoc);
      }
      // Decimal or legacy octal
      let digits = '';
      let allOctal = true;
      while (iter.pos < len) {
        const cc = src.charCodeAt(iter.pos);
        if (isDigit(cc)) {
          if (cc > 55) allOctal = false;
          digits += src[iter.pos++];
        } else if (cc === 95) {
          allOctal = false;
          iter.pos++;
        } else {
          break;
        }
      }
      if (digits.length > 1 && allOctal &&
          (iter.pos >= len || (src.charCodeAt(iter.pos) !== 46 &&
                               src.charCodeAt(iter.pos) !== 101 &&
                               src.charCodeAt(iter.pos) !== 69 &&
                               src.charCodeAt(iter.pos) !== 110))) {
        iter.exprAllowed = false;
        lastKeyword = null;
        return mkToken(T_NUM, parseInt(digits, 8), startPos, startLoc);
      }
      raw = digits;
    } else {
      while (iter.pos < len) {
        const cc = src.charCodeAt(iter.pos);
        if (isDigit(cc)) raw += src[iter.pos++];
        else if (cc === 95) iter.pos++;
        else break;
      }
    }

    // Optional BigInt suffix on integer literal
    if (!startsWithDot && iter.pos < len && src.charCodeAt(iter.pos) === 110) {
      iter.pos++;
      iter.exprAllowed = false;
      lastKeyword = null;
      return mkToken(T_NUM, BigInt(raw), startPos, startLoc);
    }

    // Optional fractional part
    if (!startsWithDot && iter.pos < len && src.charCodeAt(iter.pos) === 46) {
      raw += '.';
      iter.pos++;
      while (iter.pos < len) {
        const cc = src.charCodeAt(iter.pos);
        if (isDigit(cc)) raw += src[iter.pos++];
        else if (cc === 95) iter.pos++;
        else break;
      }
    }

    // Optional exponent
    if (iter.pos < len) {
      const e = src.charCodeAt(iter.pos);
      if (e === 101 || e === 69) {
        raw += src[iter.pos++];
        if (iter.pos < len) {
          const s = src.charCodeAt(iter.pos);
          if (s === 43 || s === 45) raw += src[iter.pos++];
        }
        let expDigits = 0;
        while (iter.pos < len) {
          const cc = src.charCodeAt(iter.pos);
          if (isDigit(cc)) { raw += src[iter.pos++]; expDigits++; }
          else if (cc === 95) iter.pos++;
          else break;
        }
        if (expDigits === 0) throw lexError('Invalid exponent in number literal', startPos);
      }
    }

    iter.exprAllowed = false;
    lastKeyword = null;
    return mkToken(T_NUM, Number(raw), startPos, startLoc);
  }

  function readString(quote, startPos, startLoc) {
    iter.pos++; // consume opening quote
    let out = '';
    let chunkStart = iter.pos;
    while (iter.pos < len) {
      const cc = src.charCodeAt(iter.pos);
      if (cc === quote) {
        out += src.slice(chunkStart, iter.pos);
        iter.pos++;
        iter.exprAllowed = false;
        lastKeyword = null;
        return mkToken(T_STRING, out, startPos, startLoc);
      }
      if (cc === 92) { // '\'
        out += src.slice(chunkStart, iter.pos);
        iter.pos++;
        out += readEscapeChar(false);
        chunkStart = iter.pos;
        continue;
      }
      if (cc === 10 || cc === 13) {
        throw lexError('Unterminated string constant', startPos);
      }
      iter.pos++;
    }
    throw lexError('Unterminated string constant', startPos);
  }

  function readTemplateChunk() {
    const startPos = iter.pos;
    const startLoc = curLoc();
    let out = '';
    let rawOut = '';
    let chunkStart = iter.pos;
    let rawChunkStart = iter.pos;
    while (iter.pos < len) {
      const cc = src.charCodeAt(iter.pos);
      if (cc === 96 || (cc === 36 && iter.pos + 1 < len && src.charCodeAt(iter.pos + 1) === 123)) {
        out += src.slice(chunkStart, iter.pos);
        rawOut += src.slice(rawChunkStart, iter.pos);
        const tok = mkToken(T_TEMPLATE, out, startPos, startLoc);
        tok.raw = rawOut;
        return tok;
      }
      if (cc === 92) { // '\'
        out += src.slice(chunkStart, iter.pos);
        iter.pos++;
        out += readEscapeChar(true);
        chunkStart = iter.pos;
        continue;
      }
      if (cc === 13) { // normalize CR and CRLF to LF in template cooked & raw values
        out += src.slice(chunkStart, iter.pos) + '\n';
        rawOut += src.slice(rawChunkStart, iter.pos) + '\n';
        advanceNewline();
        chunkStart = iter.pos;
        rawChunkStart = iter.pos;
        continue;
      }
      if (cc === 10 || cc === 0x2028 || cc === 0x2029) {
        out += src.slice(chunkStart, iter.pos) + src[iter.pos];
        rawOut += src.slice(rawChunkStart, iter.pos) + src[iter.pos];
        advanceNewline();
        chunkStart = iter.pos;
        rawChunkStart = iter.pos;
        continue;
      }
      iter.pos++;
    }
    throw lexError('Unterminated template literal', startPos);
  }

  function readRegExp(startPos, startLoc) {
    iter.pos++; // consume opening '/'
    const patStart = iter.pos;
    let inClass = false;
    let escaped = false;
    while (iter.pos < len) {
      const cc = src.charCodeAt(iter.pos);
      if (isLineTerminator(cc)) {
        throw lexError('Unterminated regular expression', startPos);
      }
      if (escaped) {
        escaped = false;
        iter.pos++;
        continue;
      }
      if (cc === 92) { // '\'
        escaped = true;
        iter.pos++;
        continue;
      }
      if (cc === 91) { // '['
        inClass = true;
        iter.pos++;
        continue;
      }
      if (cc === 93) { // ']'
        inClass = false;
        iter.pos++;
        continue;
      }
      if (cc === 47 && !inClass) { // closing '/'
        const pattern = src.slice(patStart, iter.pos);
        iter.pos++; // consume closing '/'
        const flagsStart = iter.pos;
        while (iter.pos < len) {
          const fc = src.charCodeAt(iter.pos);
          if ((fc >= 97 && fc <= 122) || (fc >= 65 && fc <= 90)) iter.pos++;
          else break;
        }
        const flags = src.slice(flagsStart, iter.pos);
        const reObj = new RegExp(pattern, flags);
        iter.exprAllowed = false;
        lastKeyword = null;
        return mkToken(T_REGEXP, { pattern, flags, value: reObj }, startPos, startLoc);
      }
      iter.pos++;
    }
    throw lexError('Unterminated regular expression', startPos);
  }

  function getToken() {
    // Template literal continuation mode
    if (ctxStack.length > 0 && ctxStack[ctxStack.length - 1].kind === 'template') {
      const top = ctxStack[ctxStack.length - 1];
      if (top.expectQuasi) {
        top.expectQuasi = false;
        return readTemplateChunk();
      }
      if (iter.pos >= len) {
        throw lexError('Unterminated template literal');
      }
      const startPos = iter.pos;
      const startLoc = curLoc();
      const cc = src.charCodeAt(iter.pos);
      if (cc === 96) { // closing '`'
        iter.pos++;
        ctxStack.pop();
        iter.exprAllowed = false;
        lastKeyword = null;
        return mkToken(T_BACKTICK, '`', startPos, startLoc);
      }
      if (cc === 36 && iter.pos + 1 < len && src.charCodeAt(iter.pos + 1) === 123) { // '${'
        iter.pos += 2;
        ctxStack.push({ kind: 'brace', braceDepth: 0 });
        iter.exprAllowed = true;
        lastKeyword = null;
        return mkToken(T_DOLLAR_L, '${', startPos, startLoc);
      }
      throw lexError('Unexpected token in template literal', startPos);
    }

    skipSpaceAndComments();
    const startPos = iter.pos;
    const startLoc = curLoc();
    if (iter.pos >= len) {
      return mkToken(T_EOF, undefined, startPos, startLoc);
    }

    const cc = src.charCodeAt(iter.pos);

    // Identifiers & keywords (including `\uXXXX` starts)
    if (isIdStart(cc) || (cc === 92 && iter.pos + 1 < len && src.charCodeAt(iter.pos + 1) === 117)) {
      return readWord(startPos, startLoc, false);
    }

    // Private identifiers `#name`
    if (cc === 35) {
      iter.pos++;
      return readWord(startPos, startLoc, true);
    }

    // String literals
    if (cc === 34 || cc === 39) {
      return readString(cc, startPos, startLoc);
    }

    // Template literal start `` ` ``
    if (cc === 96) {
      iter.pos++;
      ctxStack.push({ kind: 'template', expectQuasi: true });
      iter.exprAllowed = true;
      lastKeyword = null;
      return mkToken(T_BACKTICK, '`', startPos, startLoc);
    }

    // Numeric literals
    if (isDigit(cc)) {
      return readNumber(startPos, startLoc, false);
    }

    // `.` / `...` / `.5`
    if (cc === 46) {
      const nx = iter.pos + 1 < len ? src.charCodeAt(iter.pos + 1) : -1;
      if (isDigit(nx)) return readNumber(startPos, startLoc, true);
      if (nx === 46 && iter.pos + 2 < len && src.charCodeAt(iter.pos + 2) === 46) {
        iter.pos += 3;
        iter.exprAllowed = true;
        lastKeyword = null;
        return mkToken(PUNCT_TYPES['...'], '...', startPos, startLoc);
      }
      iter.pos++;
      iter.exprAllowed = false;
      lastKeyword = null;
      return mkToken(PUNCT_TYPES['.'], '.', startPos, startLoc);
    }

    // `/` (RegExp literal vs `/` vs `/=`)
    if (cc === 47) {
      if (iter.exprAllowed) {
        return readRegExp(startPos, startLoc);
      }
      if (iter.pos + 1 < len && src.charCodeAt(iter.pos + 1) === 61) {
        iter.pos += 2;
        iter.exprAllowed = true;
        lastKeyword = null;
        return mkToken(PUNCT_TYPES['/='], '/=', startPos, startLoc);
      }
      iter.pos++;
      iter.exprAllowed = true;
      lastKeyword = null;
      return mkToken(PUNCT_TYPES['/'], '/', startPos, startLoc);
    }

    // Braces (tracking template `${ ... }` depth)
    if (cc === 123) { // '{'
      iter.pos++;
      if (ctxStack.length > 0 && ctxStack[ctxStack.length - 1].kind === 'brace') {
        ctxStack[ctxStack.length - 1].braceDepth++;
      }
      iter.exprAllowed = true;
      lastKeyword = null;
      return mkToken(PUNCT_TYPES['{'], '{', startPos, startLoc);
    }
    if (cc === 125) { // '}'
      iter.pos++;
      if (ctxStack.length > 0 && ctxStack[ctxStack.length - 1].kind === 'brace') {
        const top = ctxStack[ctxStack.length - 1];
        if (top.braceDepth === 0) {
          ctxStack.pop();
          if (ctxStack.length > 0 && ctxStack[ctxStack.length - 1].kind === 'template') {
            ctxStack[ctxStack.length - 1].expectQuasi = true;
          }
          iter.exprAllowed = false;
          lastKeyword = null;
          return mkToken(PUNCT_TYPES['}'], '}', startPos, startLoc);
        }
        top.braceDepth--;
      }
      iter.exprAllowed = true;
      lastKeyword = null;
      return mkToken(PUNCT_TYPES['}'], '}', startPos, startLoc);
    }

    // Parentheses (tracking `if`/`while`/`for`/`with` headers for RegExp disambiguation)
    if (cc === 40) { // '('
      iter.pos++;
      parenStack.push(lastKeyword !== null && PAREN_STMT_KEYWORDS.has(lastKeyword));
      iter.exprAllowed = true;
      lastKeyword = null;
      return mkToken(PUNCT_TYPES['('], '(', startPos, startLoc);
    }
    if (cc === 41) { // ')'
      iter.pos++;
      const isStmtHeader = parenStack.length > 0 ? parenStack.pop() : false;
      iter.exprAllowed = isStmtHeader;
      lastKeyword = null;
      return mkToken(PUNCT_TYPES[')'], ')', startPos, startLoc);
    }

    // Brackets & simple punctuators
    if (cc === 91) { iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['['], '[', startPos, startLoc); }
    if (cc === 93) { iter.pos++; iter.exprAllowed = false; lastKeyword = null; return mkToken(PUNCT_TYPES[']'], ']', startPos, startLoc); }
    if (cc === 44) { iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES[','], ',', startPos, startLoc); }
    if (cc === 59) { iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES[';'], ';', startPos, startLoc); }
    if (cc === 58) { iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES[':'], ':', startPos, startLoc); }
    if (cc === 126) { iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['~'], '~', startPos, startLoc); }

    const c2 = iter.pos + 1 < len ? src.charCodeAt(iter.pos + 1) : -1;
    const c3 = iter.pos + 2 < len ? src.charCodeAt(iter.pos + 2) : -1;
    const c4 = iter.pos + 3 < len ? src.charCodeAt(iter.pos + 3) : -1;

    // `?`, `?.`, `??`, `??=`
    if (cc === 63) {
      if (c2 === 63) {
        if (c3 === 61) { iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['??='], '??=', startPos, startLoc); }
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['??'], '??', startPos, startLoc);
      }
      if (c2 === 46 && !(c3 >= 48 && c3 <= 57)) {
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['?.'], '?.', startPos, startLoc);
      }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['?'], '?', startPos, startLoc);
    }

    // `=`, `==`, `===`, `=>`
    if (cc === 61) {
      if (c2 === 62) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['=>'], '=>', startPos, startLoc); }
      if (c2 === 61) {
        if (c3 === 61) { iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['==='], '===', startPos, startLoc); }
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['=='], '==', startPos, startLoc);
      }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['='], '=', startPos, startLoc);
    }

    // `!`, `!=`, `!==`
    if (cc === 33) {
      if (c2 === 61) {
        if (c3 === 61) { iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['!=='], '!==', startPos, startLoc); }
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['!='], '!=', startPos, startLoc);
      }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['!'], '!', startPos, startLoc);
    }

    // `+`, `++`, `+=`
    if (cc === 43) {
      if (c2 === 43) { iter.pos += 2; lastKeyword = null; return mkToken(T_INCDEC, '++', startPos, startLoc); }
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['+='], '+=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['+'], '+', startPos, startLoc);
    }

    // `-`, `--`, `-=`
    if (cc === 45) {
      if (c2 === 45) { iter.pos += 2; lastKeyword = null; return mkToken(T_INCDEC, '--', startPos, startLoc); }
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['-='], '-=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['-'], '-', startPos, startLoc);
    }

    // `*`, `**`, `*=`, `**=`
    if (cc === 42) {
      if (c2 === 42) {
        if (c3 === 61) { iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['**='], '**=', startPos, startLoc); }
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['**'], '**', startPos, startLoc);
      }
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['*='], '*=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['*'], '*', startPos, startLoc);
    }

    // `%`, `%=`
    if (cc === 37) {
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['%='], '%=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['%'], '%', startPos, startLoc);
    }

    // `&`, `&&`, `&=`, `&&=`
    if (cc === 38) {
      if (c2 === 38) {
        if (c3 === 61) { iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['&&='], '&&=', startPos, startLoc); }
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['&&'], '&&', startPos, startLoc);
      }
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['&='], '&=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['&'], '&', startPos, startLoc);
    }

    // `|`, `||`, `|=`, `||=`
    if (cc === 124) {
      if (c2 === 124) {
        if (c3 === 61) { iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['||='], '||=', startPos, startLoc); }
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['||'], '||', startPos, startLoc);
      }
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['|='], '|=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['|'], '|', startPos, startLoc);
    }

    // `^`, `^=`
    if (cc === 94) {
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['^='], '^=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['^'], '^', startPos, startLoc);
    }

    // `<`, `<=`, `<<`, `<<=`
    if (cc === 60) {
      if (c2 === 60) {
        if (c3 === 61) { iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['<<='], '<<=', startPos, startLoc); }
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['<<'], '<<', startPos, startLoc);
      }
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['<='], '<=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['<'], '<', startPos, startLoc);
    }

    // `>`, `>=`, `>>`, `>>=`, `>>>`, `>>>=`
    if (cc === 62) {
      if (c2 === 62) {
        if (c3 === 62) {
          if (c4 === 61) { iter.pos += 4; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['>>>='], '>>>=', startPos, startLoc); }
          iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['>>>'], '>>>', startPos, startLoc);
        }
        if (c3 === 61) { iter.pos += 3; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['>>='], '>>=', startPos, startLoc); }
        iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['>>'], '>>', startPos, startLoc);
      }
      if (c2 === 61) { iter.pos += 2; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['>='], '>=', startPos, startLoc); }
      iter.pos++; iter.exprAllowed = true; lastKeyword = null; return mkToken(PUNCT_TYPES['>'], '>', startPos, startLoc);
    }

    throw lexError('Unexpected character `' + src[iter.pos] + '`', startPos);
  }

  return iter;
}

module.exports = { createTokenizer };
