// regex.js — the engine's single ECMAScript regular-expression front end.
//
// Every piece of the engine that reasons about a regex taken from the
// analysed program goes through this module:
//
//   * `parseRegex(pattern, flags)` — a real parser for ECMAScript regex
//     syntax producing an AST (alternation, sequences, capturing / named /
//     non-capturing groups, lookaround, character classes with ranges,
//     negation and escapes, `\d \w \s`, `\xHH`, `\uHHHH`, `\u{…}`, `\cX`,
//     legacy octal, quantifiers incl. lazy, anchors, `\b`, backreferences,
//     dot, flags `d g i m s u v y`).
//   * semantic queries over the AST: which top-level alternatives are
//     anchored, the alphabet of a (sub)pattern, exact finite languages,
//     abstract runs of a character transducer over the pattern, capture
//     group summaries, and a structural linear/polynomial-time check that
//     gates native evaluation of program regexes.
//
// Design rule: the parser FAILS CLOSED. Anything it does not understand
// (`v`-mode class set operations, inline modifiers, Unicode property
// escapes it cannot enumerate, malformed input) yields `{ ok: false }`
// or an "unknown" character set, and every caller treats that as "no
// fact / do not evaluate". A wrong guess here turns into a silently
// dropped vulnerability, so there are no heuristics.
//
// Strictly iterative (explicit stacks), catch-free, zero dependencies.

'use strict';

const MAX_CP = 0x10FFFF;

// --- Character sets ------------------------------------------------------
//
// A CharSet is a sorted array of disjoint, non-adjacent inclusive
// [lo, hi] code point ranges. `null` denotes "unknown set" (treated as
// "may contain anything" by every consumer).

function csNormalize(ranges) {
  if (ranges.length <= 1) return ranges.slice();
  const sorted = ranges.slice().sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [sorted[0].slice()];
  for (let i = 1; i < sorted.length; i++) {
    const last = out[out.length - 1];
    const r = sorted[i];
    if (r[0] <= last[1] + 1) {
      if (r[1] > last[1]) last[1] = r[1];
    } else {
      out.push(r.slice());
    }
  }
  return out;
}

function csFromChars(str) {
  const ranges = [];
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    ranges.push([c, c]);
  }
  return csNormalize(ranges);
}

function csUnion(a, b) {
  if (a === null || b === null) return null;
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  return csNormalize(a.concat(b));
}

function csNegate(a) {
  if (a === null) return null;
  const out = [];
  let next = 0;
  for (let i = 0; i < a.length; i++) {
    if (a[i][0] > next) out.push([next, a[i][0] - 1]);
    next = a[i][1] + 1;
  }
  if (next <= MAX_CP) out.push([next, MAX_CP]);
  return out;
}

function csHas(a, cp) {
  if (a === null) return true;
  let lo = 0, hi = a.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cp < a[mid][0]) hi = mid - 1;
    else if (cp > a[mid][1]) lo = mid + 1;
    else return true;
  }
  return false;
}

function csIsEmpty(a) {
  return a !== null && a.length === 0;
}

// Number of code points in the set (Infinity for unknown).
function csSize(a) {
  if (a === null) return Infinity;
  let n = 0;
  for (let i = 0; i < a.length; i++) n += a[i][1] - a[i][0] + 1;
  return n;
}

function csIntersects(a, b) {
  if (a === null || b === null) return !(csIsEmpty(a) || csIsEmpty(b));
  let i = 0, j = 0;
  while (i < a.length && j < b.length) {
    if (a[i][1] < b[j][0]) i++;
    else if (b[j][1] < a[i][0]) j++;
    else return true;
  }
  return false;
}

// True iff every member of `a` is in `b`.
function csSubset(a, b) {
  if (b === null) return true;
  if (a === null) return false;
  let j = 0;
  for (let i = 0; i < a.length; i++) {
    while (j < b.length && b[j][1] < a[i][0]) j++;
    if (j >= b.length || b[j][0] > a[i][0] || b[j][1] < a[i][1]) return false;
  }
  return true;
}

const CS_DIGIT = Object.freeze([[0x30, 0x39]]);
const CS_WORD = Object.freeze(csNormalize([[0x30, 0x39], [0x41, 0x5A], [0x5F, 0x5F], [0x61, 0x7A]]));
const CS_SPACE = Object.freeze(csNormalize([
  [0x09, 0x0D], [0x20, 0x20], [0xA0, 0xA0], [0x1680, 0x1680], [0x2000, 0x200A],
  [0x2028, 0x2029], [0x202F, 0x202F], [0x205F, 0x205F], [0x3000, 0x3000], [0xFEFF, 0xFEFF],
]));
const CS_LINE_TERMINATORS = Object.freeze(csNormalize([[0x0A, 0x0A], [0x0D, 0x0D], [0x2028, 0x2029]]));
const CS_ALL = Object.freeze([[0, MAX_CP]]);

// Close a set under the case-insensitive matching relation. The result
// is a SUPERSET of what `/[set]/i` can match, exact on ASCII: both cases
// of every ASCII letter, plus the two non-ASCII code points that
// case-fold onto ASCII letters in Unicode mode (U+017F ſ ~ s, U+212A K ~ k).
function csCaseClose(a, unicode) {
  if (a === null) return null;
  const extra = [];
  for (let i = 0; i < a.length; i++) {
    const lo = a[i][0], hi = a[i][1];
    // Upper-case ASCII overlap -> add lower-case.
    const ulo = Math.max(lo, 0x41), uhi = Math.min(hi, 0x5A);
    if (ulo <= uhi) extra.push([ulo + 32, uhi + 32]);
    const llo = Math.max(lo, 0x61), lhi = Math.min(hi, 0x7A);
    if (llo <= lhi) extra.push([llo - 32, lhi - 32]);
  }
  if (unicode) {
    if (csHas(a, 0x73) || csHas(a, 0x53)) extra.push([0x17F, 0x17F]);
    if (csHas(a, 0x6B) || csHas(a, 0x4B)) extra.push([0x212A, 0x212A]);
    if (csHas(a, 0x17F)) { extra.push([0x73, 0x73]); extra.push([0x53, 0x53]); }
    if (csHas(a, 0x212A)) { extra.push([0x6B, 0x6B]); extra.push([0x4B, 0x4B]); }
  }
  return extra.length === 0 ? a : csNormalize(a.concat(extra));
}

// --- Parser --------------------------------------------------------------
//
// AST node kinds:
//   { type: 'empty' }
//   { type: 'char', cp }
//   { type: 'class', set: CharSet|null }          (null = unknown, e.g. \p{…})
//   { type: 'assert', kind: 'start'|'end'|'wordb'|'nwordb' }
//   { type: 'backref', index }                    (resolved numeric index)
//   { type: 'group', capture, index, name, body }
//   { type: 'look', ahead, negate, body }
//   { type: 'quant', min, max, lazy, body }       (max may be Infinity)
//   { type: 'seq', items: Node[] }
//   { type: 'alt', alts: Node[] }

const VALID_FLAGS = 'dgimsuvy';
const SYNTAX_CHARS = '^$\\.*+?()[]{}|/';

function parseFlags(flags) {
  const out = { d: false, g: false, i: false, m: false, s: false, u: false, v: false, y: false };
  const f = typeof flags === 'string' ? flags : '';
  for (let i = 0; i < f.length; i++) {
    const c = f[i];
    if (VALID_FLAGS.indexOf(c) === -1 || out[c]) return null;
    out[c] = true;
  }
  if (out.u && out.v) return null;
  return out;
}

function isHex(c) {
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
}

function hexVal(c) {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  return c - 0x61 + 10;
}

function isDigit(c) { return c >= 0x30 && c <= 0x39; }
function isOctal(c) { return c >= 0x30 && c <= 0x37; }
function isAsciiLetter(c) { return (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A); }
function isIdStart(c) { return isAsciiLetter(c) || c === 0x5F || c === 0x24; }
function isIdPart(c) { return isIdStart(c) || isDigit(c); }

function fail(error) {
  return { ok: false, error };
}

function mkSeq(items) {
  if (items.length === 0) return { type: 'empty' };
  if (items.length === 1) return items[0];
  return { type: 'seq', items };
}

function mkAlt(alts) {
  if (alts.length === 1) return alts[0];
  return { type: 'alt', alts };
}

// Parse `pattern` under `flags`. Returns
//   { ok: true, ast, flags, groupCount, groupNames }
// or { ok: false, error }.
function parseRegex(pattern, flags) {
  if (typeof pattern !== 'string') return fail('pattern is not a string');
  const fl = parseFlags(flags);
  if (!fl) return fail('invalid flags');
  const unicode = fl.u || fl.v;
  const src = pattern;
  const n = src.length;

  // `v` mode has its own class grammar (set operations, nested classes,
  // string literals). Only class-free `v` patterns are accepted.
  if (fl.v && src.indexOf('[') !== -1) return fail('unsupported: v-mode character class');

  // Pre-scan: count capturing groups and collect group names so `\N`
  // and `\k<name>` can be classified (Annex B: `\N` is a backreference
  // only when N <= number of capturing groups in the whole pattern).
  let groupCount = 0;
  const groupNames = [];
  {
    let inClass = false;
    for (let i = 0; i < n; i++) {
      const c = src.charCodeAt(i);
      if (c === 0x5C) { i++; continue; }
      if (inClass) { if (c === 0x5D) inClass = false; continue; }
      if (c === 0x5B) { inClass = true; continue; }
      if (c !== 0x28) continue;
      if (src.charCodeAt(i + 1) !== 0x3F) { groupCount++; continue; }
      if (src.charCodeAt(i + 2) === 0x3C && src.charCodeAt(i + 3) !== 0x3D && src.charCodeAt(i + 3) !== 0x21) {
        let j = i + 3;
        if (j >= n || !isIdStart(src.charCodeAt(j))) return fail('unsupported group name');
        while (j < n && isIdPart(src.charCodeAt(j))) j++;
        if (src.charCodeAt(j) !== 0x3E) return fail('unsupported group name');
        const name = src.slice(i + 3, j);
        if (groupNames.indexOf(name) !== -1) return fail('unsupported: duplicate group name');
        groupNames.push(name);
        groupCount++;
      }
    }
  }
  const hasNamed = groupNames.length > 0;
  const nameToIndex = Object.create(null);

  // Read one pattern character at `i` (code point in Unicode mode).
  const cpAt = (i) => {
    const c = src.charCodeAt(i);
    if (unicode && c >= 0xD800 && c <= 0xDBFF && i + 1 < n) {
      const d = src.charCodeAt(i + 1);
      if (d >= 0xDC00 && d <= 0xDFFF) return { cp: ((c - 0xD800) << 10) + (d - 0xDC00) + 0x10000, len: 2 };
    }
    return { cp: c, len: 1 };
  };

  // Parse the escape whose backslash sits at `i`. `inClass` selects the
  // ClassEscape grammar. Returns { node | set | cp, next } or { error }.
  //   kind 'cp'    -> single code point
  //   kind 'set'   -> character set (class escape)
  //   kind 'node'  -> assertion / backreference (outside classes only)
  const parseEscape = (i, inClass) => {
    if (i + 1 >= n) return { error: 'trailing backslash' };
    const c = src.charCodeAt(i + 1);
    const ch = src[i + 1];
    let j = i + 2;
    switch (ch) {
      case 'd': return { kind: 'set', set: CS_DIGIT, next: j };
      case 'D': return { kind: 'set', set: csNegate(CS_DIGIT), next: j };
      case 'w': return { kind: 'set', set: CS_WORD, word: true, next: j };
      case 'W': return { kind: 'set', set: csNegate(CS_WORD), nword: true, next: j };
      case 's': return { kind: 'set', set: CS_SPACE, next: j };
      case 'S': return { kind: 'set', set: csNegate(CS_SPACE), next: j };
      case 't': return { kind: 'cp', cp: 0x09, next: j };
      case 'n': return { kind: 'cp', cp: 0x0A, next: j };
      case 'v': return { kind: 'cp', cp: 0x0B, next: j };
      case 'f': return { kind: 'cp', cp: 0x0C, next: j };
      case 'r': return { kind: 'cp', cp: 0x0D, next: j };
      case 'b':
        if (inClass) return { kind: 'cp', cp: 0x08, next: j };
        return { kind: 'node', node: { type: 'assert', kind: 'wordb' }, next: j };
      case 'B':
        if (inClass) return unicode ? { error: 'invalid class escape' } : { kind: 'cp', cp: 0x42, next: j };
        return { kind: 'node', node: { type: 'assert', kind: 'nwordb' }, next: j };
      case 'c': {
        const l = src.charCodeAt(j);
        if (j < n && isAsciiLetter(l)) return { kind: 'cp', cp: l % 32, next: j + 1 };
        return { error: 'unsupported: \\c without control letter' };
      }
      case 'x': {
        if (j + 1 < n && isHex(src.charCodeAt(j)) && isHex(src.charCodeAt(j + 1))) {
          return { kind: 'cp', cp: (hexVal(src.charCodeAt(j)) << 4) | hexVal(src.charCodeAt(j + 1)), next: j + 2 };
        }
        if (unicode) return { error: 'invalid \\x escape' };
        return { kind: 'cp', cp: 0x78, next: j };
      }
      case 'u': {
        if (j + 3 < n && isHex(src.charCodeAt(j)) && isHex(src.charCodeAt(j + 1)) &&
            isHex(src.charCodeAt(j + 2)) && isHex(src.charCodeAt(j + 3))) {
          let cp = 0;
          for (let k = 0; k < 4; k++) cp = (cp << 4) | hexVal(src.charCodeAt(j + k));
          j += 4;
          if (unicode && cp >= 0xD800 && cp <= 0xDBFF && src[j] === '\\' && src[j + 1] === 'u' &&
              j + 5 < n && isHex(src.charCodeAt(j + 2)) && isHex(src.charCodeAt(j + 3)) &&
              isHex(src.charCodeAt(j + 4)) && isHex(src.charCodeAt(j + 5))) {
            let lo = 0;
            for (let k = 2; k < 6; k++) lo = (lo << 4) | hexVal(src.charCodeAt(j + k));
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
              cp = ((cp - 0xD800) << 10) + (lo - 0xDC00) + 0x10000;
              j += 6;
            }
          }
          return { kind: 'cp', cp, next: j };
        }
        if (unicode) {
          if (src[j] !== '{') return { error: 'invalid \\u escape' };
          let k = j + 1;
          let cp = 0;
          let digits = 0;
          while (k < n && isHex(src.charCodeAt(k))) {
            cp = cp * 16 + hexVal(src.charCodeAt(k));
            if (cp > MAX_CP) return { error: 'code point out of range' };
            k++;
            digits++;
          }
          if (digits === 0 || src[k] !== '}') return { error: 'invalid \\u{} escape' };
          return { kind: 'cp', cp, next: k + 1 };
        }
        return { kind: 'cp', cp: 0x75, next: j };
      }
      case 'p':
      case 'P': {
        if (!unicode) return { kind: 'cp', cp: c, next: j };
        if (src[j] !== '{') return { error: 'invalid property escape' };
        const close = src.indexOf('}', j);
        if (close < 0) return { error: 'invalid property escape' };
        const body = src.slice(j + 1, close);
        if (!/^[A-Za-z0-9_]+(=[A-Za-z0-9_]+)?$/.test(body)) return { error: 'invalid property escape' };
        // The property's membership is not enumerated here: unknown set.
        return { kind: 'set', set: null, next: close + 1 };
      }
      case 'k': {
        if (inClass) return unicode ? { error: 'invalid class escape' } : { kind: 'cp', cp: 0x6B, next: j };
        if (!unicode && !hasNamed) return { kind: 'cp', cp: 0x6B, next: j };
        if (src[j] !== '<') return { error: 'invalid named reference' };
        const close = src.indexOf('>', j);
        if (close < 0) return { error: 'invalid named reference' };
        const name = src.slice(j + 1, close);
        if (groupNames.indexOf(name) === -1) return { error: 'unknown group name' };
        return { kind: 'node', node: { type: 'backref', name }, next: close + 1 };
      }
      case '-':
        if (inClass) return { kind: 'cp', cp: 0x2D, next: j };
        if (unicode) return { error: 'invalid escape' };
        return { kind: 'cp', cp: 0x2D, next: j };
      default:
        break;
    }
    if (isDigit(c)) {
      if (c === 0x30 && !(j < n && isDigit(src.charCodeAt(j)))) {
        return { kind: 'cp', cp: 0, next: j };
      }
      if (!inClass && c !== 0x30) {
        // DecimalEscape: the WHOLE digit run is the group number. It is
        // a backreference iff that number is <= the pattern's group
        // count; otherwise Annex B re-reads it as a legacy octal escape.
        let all = 0;
        let kk = i + 1;
        while (kk < n && isDigit(src.charCodeAt(kk))) {
          all = all * 10 + (src.charCodeAt(kk) - 0x30);
          if (all > groupCount) { all = Infinity; break; }
          kk++;
        }
        if (all <= groupCount) return { kind: 'node', node: { type: 'backref', index: all }, next: kk };
        if (unicode) return { error: 'invalid backreference' };
      } else if (unicode) {
        return { error: 'invalid decimal escape' };
      }
      // Annex B legacy octal escape (non-Unicode mode only).
      if (!isOctal(c)) return { kind: 'cp', cp: c, next: j };
      let val = c - 0x30;
      let k = j;
      if (k < n && isOctal(src.charCodeAt(k))) {
        val = val * 8 + (src.charCodeAt(k) - 0x30);
        k++;
        if (c <= 0x33 && k < n && isOctal(src.charCodeAt(k))) {
          val = val * 8 + (src.charCodeAt(k) - 0x30);
          k++;
        }
      }
      return { kind: 'cp', cp: val, next: k };
    }
    // Identity escape.
    if (unicode) {
      if (SYNTAX_CHARS.indexOf(ch) === -1) return { error: 'invalid identity escape' };
      return { kind: 'cp', cp: c, next: j };
    }
    const r = cpAt(i + 1);
    return { kind: 'cp', cp: r.cp, next: i + 1 + r.len };
  };

  // Parse the class whose `[` sits at `i`.
  const parseClass = (i) => {
    let j = i + 1;
    let negate = false;
    if (src[j] === '^') { negate = true; j++; }
    let ranges = [];
    let unknown = false;
    // Pending single-code-point atom that may start a range.
    let first = true;
    while (true) {
      if (j >= n) return { error: 'unterminated character class' };
      if (src[j] === ']' ) { j++; break; }
      // Read one class atom.
      let atomCp = -1;
      let atomSet = null;
      let atomIsSet = false;
      if (src[j] === '\\') {
        const e = parseEscape(j, true);
        if (e.error) return e;
        if (e.kind === 'cp') atomCp = e.cp;
        else if (e.kind === 'set') { atomIsSet = true; atomSet = e.set; }
        else return { error: 'invalid class escape' };
        j = e.next;
      } else {
        const r = cpAt(j);
        atomCp = r.cp;
        j += r.len;
      }
      first = false;
      // Range?
      if (src[j] === '-' && j + 1 < n && src[j + 1] !== ']') {
        let hiCp = -1;
        let hiIsSet = false;
        let hiSet = null;
        let k = j + 1;
        if (src[k] === '\\') {
          const e = parseEscape(k, true);
          if (e.error) return e;
          if (e.kind === 'cp') hiCp = e.cp;
          else if (e.kind === 'set') { hiIsSet = true; hiSet = e.set; }
          else return { error: 'invalid class escape' };
          k = e.next;
        } else {
          const r = cpAt(k);
          hiCp = r.cp;
          k += r.len;
        }
        if (atomIsSet || hiIsSet) {
          // `[\d-x]`: a SyntaxError in Unicode mode; in Annex B the three
          // atoms are members on their own.
          if (unicode) return { error: 'invalid class range' };
          if (atomIsSet) { if (atomSet === null) unknown = true; else ranges = ranges.concat(atomSet); }
          else ranges.push([atomCp, atomCp]);
          ranges.push([0x2D, 0x2D]);
          if (hiIsSet) { if (hiSet === null) unknown = true; else ranges = ranges.concat(hiSet); }
          else ranges.push([hiCp, hiCp]);
          j = k;
          continue;
        }
        if (hiCp < atomCp) return { error: 'class range out of order' };
        ranges.push([atomCp, hiCp]);
        j = k;
        continue;
      }
      if (atomIsSet) {
        if (atomSet === null) unknown = true;
        else ranges = ranges.concat(atomSet);
      } else {
        ranges.push([atomCp, atomCp]);
      }
    }
    void first;
    if (unknown) return { node: { type: 'class', set: null, negated: negate }, next: j };
    let set = csNormalize(ranges);
    return { node: { type: 'class', set, negated: negate }, next: j };
  };

  // Try to read a quantifier at `i`. Returns null when there is none,
  // { error } on a malformed one, or { min, max, lazy, next }.
  const readQuantifier = (i) => {
    if (i >= n) return null;
    const ch = src[i];
    let min, max, j;
    if (ch === '*') { min = 0; max = Infinity; j = i + 1; }
    else if (ch === '+') { min = 1; max = Infinity; j = i + 1; }
    else if (ch === '?') { min = 0; max = 1; j = i + 1; }
    else if (ch === '{') {
      let k = i + 1;
      let a = 0;
      let ad = 0;
      while (k < n && isDigit(src.charCodeAt(k))) { a = a * 10 + (src.charCodeAt(k) - 0x30); k++; ad++; }
      if (ad === 0) return unicode ? { error: 'incomplete quantifier' } : null;
      let b = a;
      if (src[k] === ',') {
        k++;
        let bd = 0;
        let bv = 0;
        while (k < n && isDigit(src.charCodeAt(k))) { bv = bv * 10 + (src.charCodeAt(k) - 0x30); k++; bd++; }
        b = bd === 0 ? Infinity : bv;
      }
      if (src[k] !== '}') return unicode ? { error: 'incomplete quantifier' } : null;
      if (b < a) return { error: 'quantifier range out of order' };
      if (!Number.isSafeInteger(a) || (b !== Infinity && !Number.isSafeInteger(b))) return { error: 'quantifier too large' };
      min = a; max = b; j = k + 1;
    } else {
      return null;
    }
    let lazy = false;
    if (src[j] === '?') { lazy = true; j++; }
    return { min, max, lazy, next: j };
  };

  const frames = [{ kind: 'root', alts: [], seq: [] }];
  let nextGroupIndex = 0;
  let i = 0;

  // Append an atom to the current frame, consuming a following quantifier.
  // Returns an error string or null.
  const pushAtom = (node, quantifiable) => {
    const q = readQuantifier(i);
    if (q && q.error) return q.error;
    if (q) {
      if (!quantifiable) return 'nothing to repeat';
      i = q.next;
      node = { type: 'quant', min: q.min, max: q.max, lazy: q.lazy, body: node };
      const q2 = readQuantifier(i);
      if (q2 && !q2.error) return 'nothing to repeat';
    }
    frames[frames.length - 1].seq.push(node);
    return null;
  };

  while (i < n) {
    const ch = src[i];
    const frame = frames[frames.length - 1];
    if (ch === '|') {
      frame.alts.push(mkSeq(frame.seq));
      frame.seq = [];
      i++;
      continue;
    }
    if (ch === '(') {
      const f = { kind: 'group', alts: [], seq: [], capture: false, index: 0, name: null, look: null };
      if (src[i + 1] === '?') {
        const c2 = src[i + 2];
        if (c2 === ':') { i += 3; }
        else if (c2 === '=') { f.look = { ahead: true, negate: false }; i += 3; }
        else if (c2 === '!') { f.look = { ahead: true, negate: true }; i += 3; }
        else if (c2 === '<' && src[i + 3] === '=') { f.look = { ahead: false, negate: false }; i += 4; }
        else if (c2 === '<' && src[i + 3] === '!') { f.look = { ahead: false, negate: true }; i += 4; }
        else if (c2 === '<') {
          const close = src.indexOf('>', i + 3);
          if (close < 0) return fail('invalid group name');
          f.capture = true;
          f.name = src.slice(i + 3, close);
          f.index = ++nextGroupIndex;
          nameToIndex[f.name] = f.index;
          i = close + 1;
        } else {
          return fail('unsupported group syntax');
        }
      } else {
        f.capture = true;
        f.index = ++nextGroupIndex;
        i++;
      }
      frames.push(f);
      continue;
    }
    if (ch === ')') {
      if (frames.length === 1) return fail('unmatched )');
      frame.alts.push(mkSeq(frame.seq));
      const body = mkAlt(frame.alts);
      frames.pop();
      i++;
      let node;
      let quantifiable = true;
      if (frame.look) {
        node = { type: 'look', ahead: frame.look.ahead, negate: frame.look.negate, body };
        quantifiable = false;
      } else {
        node = { type: 'group', capture: frame.capture, index: frame.index, name: frame.name, body };
      }
      const err = pushAtom(node, quantifiable);
      if (err) return fail(err);
      continue;
    }
    if (ch === '^' || ch === '$') {
      i++;
      const err = pushAtom({ type: 'assert', kind: ch === '^' ? 'start' : 'end' }, false);
      if (err) return fail(err);
      continue;
    }
    if (ch === '.') {
      i++;
      const err = pushAtom({ type: 'class', set: fl.s ? CS_ALL : csNegate(CS_LINE_TERMINATORS), dot: true }, true);
      if (err) return fail(err);
      continue;
    }
    if (ch === '[') {
      const r = parseClass(i);
      if (r.error) return fail(r.error);
      i = r.next;
      const err = pushAtom(r.node, true);
      if (err) return fail(err);
      continue;
    }
    if (ch === '\\') {
      const e = parseEscape(i, false);
      if (e.error) return fail(e.error);
      i = e.next;
      let node;
      let quantifiable = true;
      if (e.kind === 'cp') node = { type: 'char', cp: e.cp };
      else if (e.kind === 'set') node = { type: 'class', set: e.set, negated: false };
      else { node = e.node; quantifiable = node.type !== 'assert'; }
      const err = pushAtom(node, quantifiable);
      if (err) return fail(err);
      continue;
    }
    if (ch === '*' || ch === '+' || ch === '?') return fail('nothing to repeat');
    if (ch === '{') {
      const q = readQuantifier(i);
      if (q && q.error) return fail(q.error);
      if (q) return fail('nothing to repeat');
      if (unicode) return fail('lone quantifier bracket');
    } else if ((ch === '}' || ch === ']') && unicode) {
      return fail('lone quantifier bracket');
    }
    const r = cpAt(i);
    i += r.len;
    const err = pushAtom({ type: 'char', cp: r.cp }, true);
    if (err) return fail(err);
  }
  if (frames.length !== 1) return fail('unterminated group');
  const root = frames[0];
  root.alts.push(mkSeq(root.seq));
  const ast = mkAlt(root.alts);

  // Resolve named backreferences to indices.
  {
    const stack = [ast];
    while (stack.length > 0) {
      const node = stack.pop();
      if (node.type === 'backref' && node.name !== undefined) {
        const idx = nameToIndex[node.name];
        if (!idx) return fail('unknown group name');
        node.index = idx;
      }
      pushChildren(node, stack);
    }
  }
  return { ok: true, ast, flags: fl, groupCount: nextGroupIndex, groupNames, pattern: src };
}

function pushChildren(node, stack) {
  switch (node.type) {
    case 'seq': for (let k = node.items.length - 1; k >= 0; k--) stack.push(node.items[k]); break;
    case 'alt': for (let k = node.alts.length - 1; k >= 0; k--) stack.push(node.alts[k]); break;
    case 'group':
    case 'look':
    case 'quant': stack.push(node.body); break;
    default: break;
  }
}

// Effective set of code points a `char` / `class` node can match under
// the given flags (case-insensitivity closed; negation applied).
function atomSet(node, flags) {
  let set;
  if (node.type === 'char') set = [[node.cp, node.cp]];
  else if (node.type === 'class') set = node.set;
  else return null;
  if (set === null) return null;
  const unicode = !!(flags && (flags.u || flags.v));
  if (flags && flags.i) set = csCaseClose(set, unicode);
  if (node.type === 'class' && node.negated) set = csNegate(set);
  return set;
}

// --- Structural queries --------------------------------------------------

// Strip the leading `^` of a sequence-like node when the node is
// guaranteed to begin with a start-of-input assertion; likewise the
// trailing `$`. Returns { start, end, body } where `body` is the node
// with those assertions removed, or reports start/end = false.
//
// With the `m` flag `^` / `$` also match at line breaks, so they never
// anchor the whole input and are reported as not anchored.
function splitAnchors(node, flags) {
  const multiline = !!(flags && flags.m);
  let items = node.type === 'seq' ? node.items.slice() : (node.type === 'empty' ? [] : [node]);
  let start = false;
  let end = false;
  if (!multiline) {
    while (items.length > 0 && items[0].type === 'assert' && items[0].kind === 'start') {
      start = true;
      items.shift();
    }
    while (items.length > 0 && items[items.length - 1].type === 'assert' &&
           items[items.length - 1].kind === 'end') {
      end = true;
      items.pop();
    }
  }
  return { start, end, body: mkSeq(items) };
}

// Decompose a pattern into its top-level alternatives, looking through
// groups that span an entire alternative (`^(?:a|b)$`, `(^a$)`), and
// report for each whether it is anchored at the start / end of input.
// A group whose alternatives disagree on anchoring is split into one
// entry per alternative only when the group is the whole alternative.
function topAlternatives(ast, flags) {
  const out = [];
  const stack = [{ node: ast, start: false, end: false }];
  while (stack.length > 0) {
    const cur = stack.pop();
    const node = cur.node;
    if (node.type === 'alt') {
      for (let k = node.alts.length - 1; k >= 0; k--) {
        stack.push({ node: node.alts[k], start: cur.start, end: cur.end });
      }
      continue;
    }
    const sp = splitAnchors(node, flags);
    const start = cur.start || sp.start;
    const end = cur.end || sp.end;
    const body = sp.body;
    // A group that is the entire remaining body: look inside it.
    if (body.type === 'group' && (sp.start || sp.end || containsAnchor(body.body))) {
      stack.push({ node: body.body, start, end });
      continue;
    }
    out.push({ start, end, body });
  }
  return out;
}

function containsAnchor(node) {
  const stack = [node];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur.type === 'assert' && (cur.kind === 'start' || cur.kind === 'end')) return true;
    pushChildren(cur, stack);
  }
  return false;
}

// True iff the subtree contains any node kind in `kinds` (object map).
function containsKind(node, kinds) {
  const stack = [node];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (kinds[cur.type]) return true;
    pushChildren(cur, stack);
  }
  return false;
}

// Alphabet: a superset of the code points that can occur in ANY string
// matched by `node` (the consumed text). Lookarounds and word-boundary
// assertions consume nothing and are ignored; a backreference repeats
// text matched by its group, which is inside the same alphabet as long
// as the group is inside `node` — when it is not, the alphabet is
// unknown. Returns a CharSet or null (unknown).
function alphabet(node, flags) {
  let acc = [];
  const groupsInside = new Set();
  const backrefs = [];
  const stack = [node];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur.type === 'char' || cur.type === 'class') {
      const s = atomSet(cur, flags);
      if (s === null) return null;
      acc = csUnion(acc, s);
      continue;
    }
    if (cur.type === 'look') continue;
    if (cur.type === 'backref') { backrefs.push(cur.index); continue; }
    if (cur.type === 'group' && cur.capture) groupsInside.add(cur.index);
    pushChildren(cur, stack);
  }
  for (let k = 0; k < backrefs.length; k++) {
    if (!groupsInside.has(backrefs[k])) return null;
  }
  return acc;
}

// Minimum / maximum match length in code points ({min, max}, max may be
// Infinity). Backreferences are [0, Infinity]; lookarounds are [0, 0].
function lengthRange(node) {
  // Post-order evaluation with an explicit stack.
  const results = new Map();
  const stack = [{ node, visited: false }];
  while (stack.length > 0) {
    const top = stack[stack.length - 1];
    const cur = top.node;
    if (!top.visited) {
      top.visited = true;
      if (cur.type !== 'look') {
        const kids = [];
        pushChildren(cur, kids);
        for (let k = 0; k < kids.length; k++) stack.push({ node: kids[k], visited: false });
      }
      continue;
    }
    stack.pop();
    let r;
    switch (cur.type) {
      case 'char':
      case 'class': r = { min: 1, max: 1 }; break;
      case 'empty':
      case 'assert':
      case 'look': r = { min: 0, max: 0 }; break;
      case 'backref': r = { min: 0, max: Infinity }; break;
      case 'group': r = results.get(cur.body); break;
      case 'quant': {
        const b = results.get(cur.body);
        r = {
          min: b.min * cur.min,
          max: (b.max === 0 || cur.max === 0) ? 0 : b.max * cur.max,
        };
        break;
      }
      case 'seq': {
        let mn = 0, mx = 0;
        for (let k = 0; k < cur.items.length; k++) {
          const b = results.get(cur.items[k]);
          mn += b.min; mx += b.max;
        }
        r = { min: mn, max: mx };
        break;
      }
      case 'alt': {
        let mn = Infinity, mx = 0;
        for (let k = 0; k < cur.alts.length; k++) {
          const b = results.get(cur.alts[k]);
          if (b.min < mn) mn = b.min;
          if (b.max > mx) mx = b.max;
        }
        r = { min: mn, max: mx };
        break;
      }
      default: r = { min: 0, max: Infinity }; break;
    }
    results.set(cur, r);
  }
  return results.get(node);
}

// Number of distinct strings in the language of `node` when it is a
// finite language built only from characters, single-member classes,
// sequences, alternation, groups and bounded quantifiers — an upper
// bound computed arithmetically WITHOUT enumerating. Returns Infinity
// when the language is infinite or uses constructs whose language this
// module does not enumerate (multi-member classes are counted by size).
function finiteLanguageBound(node, flags) {
  const results = new Map();
  const stack = [{ node, visited: false }];
  while (stack.length > 0) {
    const top = stack[stack.length - 1];
    const cur = top.node;
    if (!top.visited) {
      top.visited = true;
      const kids = [];
      if (cur.type !== 'look') pushChildren(cur, kids);
      for (let k = 0; k < kids.length; k++) stack.push({ node: kids[k], visited: false });
      continue;
    }
    stack.pop();
    let r;
    switch (cur.type) {
      case 'empty': r = 1; break;
      case 'char': r = 1; break;
      case 'class': {
        // Size of the RAW class: case variants are handled by the caller
        // (it canonicalises the subject instead of enumerating variants).
        let set = cur.set;
        if (set !== null && cur.negated) set = csNegate(set);
        r = csSize(set);
        break;
      }
      case 'group': r = results.get(cur.body); break;
      case 'seq': {
        r = 1;
        for (let k = 0; k < cur.items.length; k++) r *= results.get(cur.items[k]);
        break;
      }
      case 'alt': {
        r = 0;
        for (let k = 0; k < cur.alts.length; k++) r += results.get(cur.alts[k]);
        break;
      }
      case 'quant': {
        const b = results.get(cur.body);
        if (cur.max === Infinity) { r = (b === 1 && lengthRange(cur.body).max === 0) ? 1 : Infinity; break; }
        // Sum of b^k for k in [min, max].
        r = 0;
        for (let k = cur.min; k <= cur.max; k++) {
          r += Math.pow(b, k);
          if (!Number.isFinite(r)) break;
        }
        break;
      }
      default: r = Infinity; break;      // assert / look / backref
    }
    if (Number.isNaN(r)) r = Infinity;
    results.set(cur, r);
  }
  void flags;
  return results.get(node);
}

// Enumerate the exact finite language of `node`. The caller must have
// checked `finiteLanguageBound(node) <= limit` first; this function
// re-checks while building and returns null if `limit` is exceeded or
// the pattern is not enumerable. Case-insensitive patterns enumerate the
// pattern text as written (callers canonicalise the subject).
function enumerateLanguage(node, limit) {
  if (finiteLanguageBound(node) > limit) return null;
  const results = new Map();
  const stack = [{ node, visited: false }];
  while (stack.length > 0) {
    const top = stack[stack.length - 1];
    const cur = top.node;
    if (!top.visited) {
      top.visited = true;
      const kids = [];
      pushChildren(cur, kids);
      for (let k = 0; k < kids.length; k++) stack.push({ node: kids[k], visited: false });
      continue;
    }
    stack.pop();
    let r;
    switch (cur.type) {
      case 'empty': r = ['']; break;
      case 'char': r = [String.fromCodePoint(cur.cp)]; break;
      case 'class': {
        let set = cur.set;
        if (set !== null && cur.negated) set = csNegate(set);
        if (set === null || csSize(set) > limit) return null;
        r = [];
        for (let a = 0; a < set.length; a++) {
          for (let cp = set[a][0]; cp <= set[a][1]; cp++) r.push(String.fromCodePoint(cp));
        }
        break;
      }
      case 'group': r = results.get(cur.body); break;
      case 'seq': {
        r = [''];
        for (let k = 0; k < cur.items.length; k++) {
          const b = results.get(cur.items[k]);
          const next = [];
          for (let x = 0; x < r.length; x++) for (let y = 0; y < b.length; y++) next.push(r[x] + b[y]);
          if (next.length > limit) return null;
          r = next;
        }
        break;
      }
      case 'alt': {
        r = [];
        for (let k = 0; k < cur.alts.length; k++) {
          const b = results.get(cur.alts[k]);
          for (let y = 0; y < b.length; y++) r.push(b[y]);
          if (r.length > limit) return null;
        }
        break;
      }
      case 'quant': {
        const b = results.get(cur.body);
        if (cur.max === Infinity) {
          if (b.length === 1 && b[0] === '') { r = ['']; break; }
          return null;
        }
        r = [];
        let pow = [''];
        for (let k = 0; k <= cur.max; k++) {
          if (k >= cur.min) {
            for (let y = 0; y < pow.length; y++) r.push(pow[y]);
            if (r.length > limit) return null;
          }
          if (k === cur.max) break;
          const next = [];
          for (let x = 0; x < pow.length; x++) for (let y = 0; y < b.length; y++) next.push(pow[x] + b[y]);
          if (next.length > limit) return null;
          pow = next;
        }
        break;
      }
      default: return null;
    }
    results.set(cur, r);
  }
  const res = results.get(node);
  if (!res) return null;
  // Deduplicate, preserving order.
  const seen = new Set();
  const out = [];
  for (let k = 0; k < res.length; k++) {
    if (!seen.has(res[k])) { seen.add(res[k]); out.push(res[k]); }
  }
  return out;
}

// --- Thompson NFA + abstract transducer runs -----------------------------
//
// The NFA over-approximates the pattern's language: assertions and
// lookarounds are epsilon moves, a backreference is "any text", and a
// counted quantifier {n,m} with m > 1 is a loop (body+ when n >= 1,
// body* when n = 0). Every analysis built on it must therefore be an
// OVER-approximation analysis ("which abstract states can a match end
// in"), which is the sound direction for guard facts.
function buildNfa(node, flags) {
  const eps = [];        // state -> number[]
  const trans = [];      // state -> Array<{ set, to }>
  const newState = () => { eps.push([]); trans.push([]); return eps.length - 1; };
  // Iterative construction: each work item builds `node` between
  // `from` and `to`.
  const start = newState();
  const accept = newState();
  const work = [{ node, from: start, to: accept }];
  while (work.length > 0) {
    const w = work.pop();
    const cur = w.node;
    switch (cur.type) {
      case 'empty':
      case 'assert':
      case 'look':
        eps[w.from].push(w.to);
        break;
      case 'char':
      case 'class':
        trans[w.from].push({ set: atomSet(cur, flags), to: w.to });
        break;
      case 'backref': {
        const mid = newState();
        eps[w.from].push(mid);
        trans[mid].push({ set: null, to: mid });
        eps[mid].push(w.to);
        break;
      }
      case 'group':
        work.push({ node: cur.body, from: w.from, to: w.to });
        break;
      case 'seq': {
        let prev = w.from;
        for (let k = 0; k < cur.items.length; k++) {
          const next = k === cur.items.length - 1 ? w.to : newState();
          work.push({ node: cur.items[k], from: prev, to: next });
          prev = next;
        }
        break;
      }
      case 'alt':
        for (let k = 0; k < cur.alts.length; k++) {
          work.push({ node: cur.alts[k], from: w.from, to: w.to });
        }
        break;
      case 'quant': {
        if (cur.max === 0) { eps[w.from].push(w.to); break; }
        const a = newState();
        const b = newState();
        eps[w.from].push(a);
        eps[b].push(w.to);
        work.push({ node: cur.body, from: a, to: b });
        if (cur.min === 0) eps[w.from].push(w.to);
        if (cur.max > 1) eps[b].push(a);
        break;
      }
      default:
        eps[w.from].push(w.to);
        break;
    }
  }
  return { start, accept, eps, trans };
}

// Run an abstract character transducer over the NFA.
//
//   step(absState, charSet) -> Iterable<absState>
//
// `charSet` is the set of code points one NFA edge can consume (null =
// unknown / any). Abstract states must be strings (or otherwise usable
// as Set members by value). Returns the Set of abstract states reachable
// at the NFA accept state, starting from each of `initial` at the NFA
// start state. Terminates because the product NFA-state x abstract-state
// space is finite for a finite-state `step`.
function runTransducer(nfa, initial, step) {
  const seen = new Set();
  const out = new Set();
  const work = [];
  const push = (q, s) => {
    const key = q + '\u0000' + s;
    if (seen.has(key)) return;
    seen.add(key);
    work.push([q, s]);
  };
  for (const s of initial) push(nfa.start, s);
  while (work.length > 0) {
    const item = work.pop();
    const q = item[0];
    const s = item[1];
    if (q === nfa.accept) out.add(s);
    const e = nfa.eps[q];
    for (let k = 0; k < e.length; k++) push(e[k], s);
    const t = nfa.trans[q];
    for (let k = 0; k < t.length; k++) {
      const nexts = step(s, t[k].set);
      for (const ns of nexts) push(t[k].to, ns);
    }
  }
  return out;
}

// --- Guard summary -------------------------------------------------------
//
// What does a successful `re.test(s)` / `s.match(re)` / `re.exec(s)` /
// `s.search(re) !== -1` say about the WHOLE subject string?
//
//   wholeString  every top-level alternative is anchored at both ends
//                (and the regex is not multiline), so the subject as a
//                whole is in the pattern's language. `alphabet` is then a
//                superset of the subject's characters.
//   startAnchored every alternative is anchored at the start: the
//                subject has a prefix in the language of `prefixBody`.
//
// A sticky or global regex resumes at `lastIndex`; the caller must only
// use this summary when lastIndex is known to be 0 (see `isStateful`).
function guardSummary(parsed) {
  const alts = topAlternatives(parsed.ast, parsed.flags);
  let whole = alts.length > 0;
  let startAnchored = alts.length > 0;
  for (let k = 0; k < alts.length; k++) {
    if (!alts[k].start) { whole = false; startAnchored = false; }
    if (!alts[k].end) whole = false;
  }
  const bodies = alts.map(a => a.body);
  const body = bodies.length === 1 ? bodies[0] : { type: 'alt', alts: bodies };
  // Anchors that remain inside a body (`^a$|b`, `a^b`) are assertions
  // that can only restrict the language further; the body's alphabet and
  // NFA over-approximate it, which is the sound direction.
  return {
    alternatives: alts,
    wholeString: whole,
    startAnchored,
    body,
    alphabet: whole ? alphabet(body, parsed.flags) : null,
  };
}

function isStateful(flags) {
  return !!(flags && (flags.g || flags.y));
}

// --- Capture groups ------------------------------------------------------

// Collect every capturing group node, indexed by group number.
function captureGroups(ast) {
  const out = [];
  const stack = [ast];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur.type === 'group' && cur.capture) out[cur.index] = cur;
    pushChildren(cur, stack);
  }
  return out;
}

// --- Native-evaluation safety (ReDoS gate) --------------------------------
//
// A backtracking matcher is only run on a program-supplied regex when the
// pattern is structurally free of super-linear blowup sources:
//
//   * no backreferences (NP-hard matching);
//   * every repetition that can iterate more than once (`*`, `+`, `{n,}`,
//     `{n,m}` with m > 1) has a body with NO inner repetition and NO
//     optional part, and its alternatives — if any — start with pairwise
//     disjoint character sets and have fixed length. Such a body is
//     deterministic: one way to match each iteration, so `(a+)+`,
//     `(a|aa)+`, `(.*a){20}`, `(\w+\s?)*`, `(x+x+)+` are all rejected;
//   * lookarounds contain no repetition and no nested lookaround.
//
// What remains is polynomial. A backtracking search explores at most
//
//     branchFactor * n^costDegree
//
// alternatives, where
//   * `branchFactor` multiplies the arity of every alternation and 2 for
//     every optional (`x?`) — the written-out choice points (this is what
//     bounds `a?a?a?…aaa`);
//   * `costDegree` counts the repetitions that can be backtracked INTO
//     (a repetition with something after it that may fail), plus one for
//     an unanchored, non-sticky search (one attempt per start offset). A
//     repetition at the very end of the pattern (`\s+`, `[^a-z]*`) never
//     re-tries and does not count.
// Callers compare `estimatedSteps(profile, subjectLength)` against
// NATIVE_REGEX_STEP_BUDGET.
function executionProfile(parsed) {
  const ast = parsed.ast;
  const flags = parsed.flags;
  let loops = 0;
  let branchFactor = 1;
  // Explicit-stack walk carrying "inside a repeating body" / "inside a
  // lookaround" / "nothing follows this node" context.
  const stack = [{ node: ast, inLoop: false, inLook: false, tail: true }];
  while (stack.length > 0) {
    const w = stack.pop();
    const cur = w.node;
    switch (cur.type) {
      case 'backref':
        return { safe: false, reason: 'backreference' };
      case 'quant': {
        if (w.inLook) return { safe: false, reason: 'repetition inside lookaround' };
        if (w.inLoop) return { safe: false, reason: 'nested repetition' };
        const repeating = cur.max > 1;
        if (repeating) {
          if (!w.tail) loops++;
          if (!isDeterministicLoopBody(cur.body, flags)) {
            return { safe: false, reason: 'ambiguous repetition body' };
          }
        } else if (cur.min === 0 && cur.max === 1) {
          branchFactor *= 2;
        }
        stack.push({ node: cur.body, inLoop: w.inLoop || repeating, inLook: w.inLook, tail: w.tail && !repeating });
        break;
      }
      case 'look':
        if (w.inLook) return { safe: false, reason: 'nested lookaround' };
        if (w.inLoop) return { safe: false, reason: 'lookaround inside repetition' };
        stack.push({ node: cur.body, inLoop: false, inLook: true, tail: false });
        break;
      case 'group':
        stack.push({ node: cur.body, inLoop: w.inLoop, inLook: w.inLook, tail: w.tail });
        break;
      case 'seq':
        for (let k = 0; k < cur.items.length; k++) {
          stack.push({
            node: cur.items[k], inLoop: w.inLoop, inLook: w.inLook,
            tail: w.tail && k === cur.items.length - 1,
          });
        }
        break;
      case 'alt':
        if (!w.inLoop) branchFactor *= cur.alts.length;
        for (let k = 0; k < cur.alts.length; k++) {
          stack.push({ node: cur.alts[k], inLoop: w.inLoop, inLook: w.inLook, tail: w.tail });
        }
        break;
      default:
        break;
    }
  }
  const alts = topAlternatives(ast, flags);
  let anchored = alts.length > 0;
  for (let k = 0; k < alts.length; k++) if (!alts[k].start) anchored = false;
  return {
    safe: true,
    loops,
    branchFactor,
    costDegree: loops + (anchored || flags.y ? 0 : 1),
  };
}

// A repetition body is deterministic when it is a fixed-length sequence
// of characters / known classes, or an alternation of such sequences
// whose first positions are pairwise disjoint (so the first character
// decides the alternative). Unknown character sets are rejected.
function isDeterministicLoopBody(body, flags) {
  let node = body;
  while (node.type === 'group') node = node.body;
  const alts = node.type === 'alt' ? node.alts : [node];
  const firsts = [];
  for (let k = 0; k < alts.length; k++) {
    let a = alts[k];
    while (a.type === 'group') a = a.body;
    const items = a.type === 'seq' ? a.items : [a];
    if (items.length === 0) return false;
    for (let j = 0; j < items.length; j++) {
      let it = items[j];
      while (it.type === 'group') it = it.body;
      if (it.type !== 'char' && it.type !== 'class') return false;
      const s = atomSet(it, flags);
      if (s === null || csIsEmpty(s)) return false;
      if (j === 0) firsts.push(s);
    }
  }
  for (let a = 0; a < firsts.length; a++) {
    for (let b = a + 1; b < firsts.length; b++) {
      if (csIntersects(firsts[a], firsts[b])) return false;
    }
  }
  return true;
}

// Upper bound on backtracking steps for a profile on a subject of
// `length` code units (Infinity when unsafe).
function estimatedSteps(profile, length) {
  if (!profile || !profile.safe) return Infinity;
  return profile.branchFactor * Math.pow(Math.max(length, 1), Math.max(profile.costDegree, 1));
}

// Named bounds (documented in src/bounds.js): a program regex is run
// natively only below NATIVE_REGEX_STEP_BUDGET estimated steps; a finite
// regex language is expanded into at most REGEX_FINITE_LANGUAGE_LIMIT
// strings. Exceeding either falls back to the conservative result and
// the caller raises an assumption naming the constant.
const { NATIVE_REGEX_STEP_BUDGET, REGEX_FINITE_LANGUAGE_LIMIT } = require('./bounds.js');

// --- Pattern/flags extraction from abstract regex values ------------------

// A concrete regex value is either a host RegExp (regex literal lexed by
// src/lex.js), or `{ pattern, flags }` (folded `new RegExp(...)`),
// optionally wrapping a host object under `.value`.
function regexSourceOf(v) {
  if (!v || typeof v !== 'object') return null;
  if (v instanceof RegExp) return { pattern: v.source, flags: v.flags, host: v };
  if (typeof v.pattern === 'string') {
    return {
      pattern: v.pattern,
      flags: typeof v.flags === 'string' ? v.flags : '',
      host: v.value instanceof RegExp ? v.value : null,
    };
  }
  if (v.value instanceof RegExp) return { pattern: v.value.source, flags: v.value.flags, host: v.value };
  return null;
}

// Parse the regex denoted by a concrete regex value object, memoised on
// the (immutable) value object itself. Returns the `parseRegex` result
// (possibly `{ ok: false }`), or null when `v` is not a regex value.
const _parseMemo = new WeakMap();
function parseValue(v) {
  const srcInfo = regexSourceOf(v);
  if (!srcInfo) return null;
  let r = _parseMemo.get(v);
  if (!r) {
    r = parseRegex(srcInfo.pattern, srcInfo.flags);
    r.source = srcInfo;
    _parseMemo.set(v, r);
  }
  return r;
}

module.exports = {
  parseRegex,
  parseValue,
  parseFlags,
  regexSourceOf,
  // character sets
  csNormalize, csFromChars, csUnion, csNegate, csHas, csIsEmpty, csSize, csIntersects, csSubset, csCaseClose,
  CS_DIGIT, CS_WORD, CS_SPACE, CS_ALL, CS_LINE_TERMINATORS,
  // queries
  atomSet,
  splitAnchors,
  topAlternatives,
  containsKind,
  alphabet,
  lengthRange,
  finiteLanguageBound,
  enumerateLanguage,
  buildNfa,
  runTransducer,
  guardSummary,
  isStateful,
  captureGroups,
  executionProfile,
  estimatedSteps,
  NATIVE_REGEX_STEP_BUDGET,
  REGEX_FINITE_LANGUAGE_LIMIT,
};
