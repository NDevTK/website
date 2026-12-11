// taint-facts.js — what a sanitizer, escaper or guard PROVES about a
// tainted string, and whether that is enough for the place it lands.
//
// A tainted Value may carry `sanitizedFor`: a frozen Set of FACT TOKENS.
// Every token is a true statement about the value; the abstract domain
// joins token sets by intersection (a statement survives a join only if
// it holds on both sides) and never interprets them. This module is the
// only place that gives tokens a meaning.
//
// Token vocabulary
// ----------------
//
//   Content facts — hold for every attacker-derived character of the
//   value (they survive concatenation with trusted text and taking
//   substrings):
//     '!<' '!>' '!"' "!'" '!&' '!`' '!=' '!:' '!/' '!\\'   the character does not occur
//     '!ws'     no ASCII whitespace (TAB LF FF CR SPACE)
//     'num'     only [0-9A-Za-z.+-] forming number / boolean literal text
//     '&ent'    every '&' starts a character reference written by an
//               escaper (decoding yields only & < > " ' ` = /)
//
//   Shape facts:
//     'atom'    the value is ONE uninterrupted attacker-derived string
//               (no trusted literal text has been concatenated into it)
//     'markup'  the atom is sanitizer-produced well-formed safe markup
//     'U:st:<s>' state of the URL-prefix automaton after the whole value
//     'H:end:<s>' HTML tokenizer state after the whole value (parsed from
//               the data state)
//
//   Sink-class facts — "the WHOLE value is inert at a sink of this
//   class": 'html' (fragment parsed from the data state), 'url' /
//   'navigation' (never a script-scheme URL), 'url-origin' (the URL's
//   origin is not attacker-chosen), 'code', 'css', and
//   'exploit:<shape>'. The sink check (`isInertAtSink`) only ever looks
//   at these; everything else exists so they can be DERIVED when values
//   are combined.
//
// Where facts come from and go
// ----------------------------
//
//   * A guard or sanitizer yields content/shape facts for an atom
//     (`atomFacts`, `factsFromCharSet`, `factsFromLiterals`,
//     `factsFromUrlStates`); `close()` derives the sink-class facts.
//   * EVERY string-building path (`+`, `+=`, template literals, `concat`,
//     `join`, padding) goes through `concatFacts`, which runs the HTML
//     tokenizer and the URL-prefix automaton over the trusted literal
//     text and checks each tainted atom against the context it lands in:
//     an escaper is enough inside element text or a quoted plain
//     attribute, never inside a URL attribute (unless the scheme is
//     proven), an event handler, a script/style body, `srcdoc`, an
//     attribute name or a tag name. The verdict is stored back as the
//     'html' / 'url' / … class facts plus the two end states, so it
//     survives joins and loop widening.
//   * Any other string operation DROPS facts unless it is allowlisted
//     here as preserving them (`propagate`, `replaceFacts`).
//
// Untainted strings
// -----------------
//
// An untainted string is never a finding, but the text in front of a
// tainted piece decides the context that piece lands in. The walk over
// a string under construction therefore never skips a piece:
//
//   * known text (a literal) is tokenized;
//   * an untainted string the engine BUILT (`'<a title="' + cfg.t`) is
//     not concrete any more, so it carries its own summary as tokens —
//     'H:end:<s>' / 'U:st:<s>' (end states when it starts the string)
//     and the content facts '!<' '!>' '!"' "!'" '!ws' its known text
//     satisfies. The domain merges these through `mergePositional`
//     (registered below): two summaries that disagree merge to the
//     UNKNOWN state, they are never dropped;
//   * an untainted value with unknown content and no summary
//     (`document.title`, a config value, a call result) is assumed
//     WELL-FORMED FOR ITS SLOT: element text / a complete fragment in the
//     data state, a value that does not close its attribute inside an
//     attribute value, inert text inside a raw-text element or comment.
//     Where that slot is not known — a tag name, an attribute name,
//     between attributes, a half-read token — the tokenizer state after
//     it is UNKNOWN, and every later tainted piece is reported.
//
// Strictly iterative, catch-free.

'use strict';

const D = require('./domain.js');
const RX = require('./regex.js');

// --- Tokens ---------------------------------------------------------------

const CHAR_TOKENS = Object.freeze(['<', '>', '"', "'", '&', '`', '=', ':', '/', '\\']);
const WS_CHARS = '\t\n\f\r ';
const T_WS = '!ws';
const T_NUM = 'num';
const T_ENT = '&ent';
const T_ATOM = 'atom';
const T_MARKUP = 'markup';
const U_PREFIX = 'U:st:';
const H_PREFIX = 'H:end:';

const C_HTML = 'html';
const C_URL = 'url';
const C_NAV = 'navigation';
const C_ORIGIN = 'url-origin';
const C_CODE = 'code';
const C_CSS = 'css';

function charToken(c) { return '!' + c; }

// Text-context threshold. Markup needs a '<' to start a tag, so "no '<'"
// alone already makes text inert. The engine nevertheless DROPS a flow
// in element text only for a value that also lacks '>' and '"': a
// function that escapes less than that is a partial escaper — inert
// here, exploitable the moment its result is reused in an attribute —
// and stays a reported flow, which the taint-report consumer's
// HTML-context oracle then classifies ("unsolvable" in text context)
// instead of the engine silently discarding it. The single quote is
// checked exactly where it matters (a single-quoted attribute value).
function inertAsText(facts) {
  return !!(facts && facts.has('!<') && facts.has('!>') && facts.has('!"'));
}

function isContentToken(t) {
  return t === T_WS || t === T_NUM || t === T_ENT ||
    (t.length === 2 && t[0] === '!' && CHAR_TOKENS.indexOf(t[1]) !== -1);
}

function findPrefixed(set, prefix) {
  if (!set) return null;
  for (const t of set) {
    if (t.length > prefix.length && t.startsWith(prefix)) return t.slice(prefix.length);
  }
  return null;
}

// --- URL-prefix automaton --------------------------------------------------
//
// Decides, from the START of a URL string, whether its scheme (and
// origin) can still be chosen by an attacker. It follows the WHATWG URL
// parser where that matters: leading C0-control/space is stripped, TAB
// / LF / CR are removed everywhere, schemes are ASCII case-insensitive,
// `\` is `/` for special schemes, extra slashes before the host are
// skipped.
//
// States (strings):
//   '0'      nothing yet
//   'x:<p>'  fixed text <p> so far is a proper prefix-or-whole of a
//            safe scheme name (may still become "<scheme>:")
//   'X'      fixed alpha-led scheme-character text that is not a safe
//            scheme prefix (e.g. "java")
//   'T'      attacker-derived text with no ':' and no '/' '\' so far
//            (possibly empty)
//   'Ts'     attacker-derived text with no ':' (may contain slashes)
//   '/'      exactly one leading slash
//   'a0' 'a1' after "http:" / "http:/"
//   'hE'     in the authority, host still empty
//   'h1'     in the authority, host so far fixed by trusted text
//   'h0'     in the authority, host influenced by the attacker
//   'O'      decided: scheme safe AND origin not attacker-chosen
//   'S'      decided: scheme safe, origin may be attacker-chosen
//   'J'      trusted text selected a script / unknown scheme
//            (`javascript:` …): what follows is code
//   'W' 'Wo' the value AS A WHOLE resolves to a safe-scheme URL ('Wo':
//            with a non-attacker origin), proven by parsing it; nothing
//            is known once more text is appended
//   'B'      attacker-influenced scheme: unsafe
const SPECIAL_SAFE_SCHEMES = Object.freeze(['http', 'https', 'ws', 'wss', 'ftp']);
const OTHER_SAFE_SCHEMES = Object.freeze(['mailto', 'tel', 'sms']);
const ALL_SAFE_SCHEMES = Object.freeze(SPECIAL_SAFE_SCHEMES.concat(OTHER_SAFE_SCHEMES));

function isSafeSchemePrefix(p) {
  for (let i = 0; i < ALL_SAFE_SCHEMES.length; i++) {
    if (ALL_SAFE_SCHEMES[i].startsWith(p)) return true;
  }
  return false;
}

function isAlphaCode(c) { return (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A); }
function isSchemeCode(c) {
  return isAlphaCode(c) || (c >= 0x30 && c <= 0x39) || c === 0x2B || c === 0x2D || c === 0x2E;
}

// One character. `chosen` = the character at this position is not fixed
// by trusted text (an attacker picks it from a set).
function urlStep(st, c, chosen) {
  if (c === 0x09 || c === 0x0A || c === 0x0D) return st;
  if (st === 'O' || st === 'S' || st === 'J' || st === 'B') return st;
  if (st === 'W' || st === 'Wo') return 'B';
  const isSlash = c === 0x2F || c === 0x5C;
  if (st === '0') {
    if (c <= 0x20) return '0';
    if (isAlphaCode(c)) {
      if (chosen) return 'T';
      const p = String.fromCharCode(c).toLowerCase();
      return isSafeSchemePrefix(p) ? 'x:' + p : 'X';
    }
    if (isSlash) return '/';
    return 'O';
  }
  if (st === 'X' || st.charCodeAt(0) === 0x78 /* x:<p> */) {
    const p = st === 'X' ? null : st.slice(2);
    if (isSchemeCode(c)) {
      if (chosen) return 'T';
      if (p === null) return 'X';
      const np = p + String.fromCharCode(c).toLowerCase();
      return isSafeSchemePrefix(np) ? 'x:' + np : 'X';
    }
    if (c === 0x3A) {
      if (p !== null && SPECIAL_SAFE_SCHEMES.indexOf(p) !== -1) return 'a0';
      if (p !== null && OTHER_SAFE_SCHEMES.indexOf(p) !== -1) return 'S';
      return chosen ? 'B' : 'J';
    }
    return 'O';
  }
  if (st === 'T') {
    if (isSchemeCode(c)) return 'T';
    if (c === 0x3A) return 'B';
    if (isSlash) return '/';
    return 'O';
  }
  if (st === 'Ts') {
    if (isSchemeCode(c)) return 'Ts';
    if (c === 0x3A) return 'B';
    return 'S';
  }
  if (st === '/') {
    return isSlash ? 'hE' : 'O';
  }
  if (st === 'a0') return isSlash ? 'a1' : 'S';
  if (st === 'a1') return isSlash ? 'hE' : 'S';
  if (st === 'hE') {
    if (isSlash) return 'hE';
    if (c === 0x3F || c === 0x23) return 'S';
    return chosen ? 'h0' : 'h1';
  }
  if (st === 'h1') {
    if (isSlash || c === 0x3F || c === 0x23) return 'O';
    if (c === 0x40) return chosen ? 'h0' : 'hE';
    return chosen ? 'h0' : 'h1';
  }
  if (st === 'h0') {
    if (isSlash || c === 0x3F || c === 0x23) return 'S';
    return 'h0';
  }
  return 'B';
}

function urlRun(st, text) {
  for (let i = 0; i < text.length; i++) {
    st = urlStep(st, text.charCodeAt(i), false);
    if (st === 'O' || st === 'S' || st === 'J' || st === 'B') return st;
  }
  return st;
}

// Representative characters of the automaton's character categories.
const URL_CATEGORY_REPS = Object.freeze([
  0x20,       // leading-strippable control / space
  0x09,       // removed everywhere
  0x61,       // alpha
  0x31,       // other scheme characters
  0x3A, 0x2F, 0x5C, 0x3F, 0x23, 0x40,
  0x5F,       // everything else
]);
const URL_CATEGORY_SETS = Object.freeze([
  RX.csNormalize([[0x00, 0x08], [0x0B, 0x0C], [0x0E, 0x20]]),
  RX.csNormalize([[0x09, 0x0A], [0x0D, 0x0D]]),
  RX.csNormalize([[0x41, 0x5A], [0x61, 0x7A]]),
  RX.csNormalize([[0x30, 0x39], [0x2B, 0x2B], [0x2D, 0x2E]]),
  [[0x3A, 0x3A]], [[0x2F, 0x2F]], [[0x5C, 0x5C]], [[0x3F, 0x3F]], [[0x23, 0x23]], [[0x40, 0x40]],
  null,
]);
const URL_OTHER_SET = (() => {
  let acc = [];
  for (let i = 0; i < URL_CATEGORY_SETS.length; i++) {
    if (URL_CATEGORY_SETS[i]) acc = RX.csUnion(acc, URL_CATEGORY_SETS[i]);
  }
  return RX.csNegate(acc);
})();

// If `set` denotes one fixed character up to ASCII case (a literal in a
// regex, possibly closed under /i), return its lower-case code; else -1.
function fixedCharOf(set) {
  if (set === null) return -1;
  const n = RX.csSize(set);
  if (n === 1) return set[0][0];
  if (n > 4) return -1;
  let lower = -1;
  for (let i = 0; i < set.length; i++) {
    for (let cp = set[i][0]; cp <= set[i][1]; cp++) {
      let canon = cp;
      if (cp >= 0x41 && cp <= 0x5A) canon = cp + 32;
      else if (cp === 0x17F) canon = 0x73;
      else if (cp === 0x212A) canon = 0x6B;
      if (lower === -1) lower = canon;
      else if (lower !== canon) return -1;
    }
  }
  return isAlphaCode(lower) ? lower : -1;
}

// Step over a regex edge consuming one character from `set`.
function urlStepSet(st, set) {
  const out = new Set();
  const fixed = fixedCharOf(set);
  if (fixed !== -1) {
    out.add(urlStep(st, fixed, false));
    return out;
  }
  for (let i = 0; i < URL_CATEGORY_REPS.length; i++) {
    const catSet = URL_CATEGORY_SETS[i] || URL_OTHER_SET;
    if (set === null || RX.csIntersects(set, catSet)) {
      out.add(urlStep(st, URL_CATEGORY_REPS[i], true));
    }
  }
  return out;
}

// A string that ENDS in state `st`: is it inert as a navigation URL /
// does it have a non-attacker origin?
function urlFinalSchemeSafe(st) { return st !== 'J' && st !== 'B'; }
function urlFinalOriginSafe(st) {
  return st === '0' || st === 'X' || st === 'T' || st === '/' || st === 'h1' || st === 'O' ||
    st === 'Wo' || st.charCodeAt(0) === 0x78;
}
// A string with a prefix reaching `st`, followed by ARBITRARY attacker
// text: which decided state does it collapse to ('O', 'S' or 'B')?
function urlAfterArbitrary(st) {
  if (st === 'O') return 'O';
  if (st === 'S' || st === '/' || st === 'a0' || st === 'a1' || st === 'hE' || st === 'h1' || st === 'h0') return 'S';
  return 'B';
}

// A tainted atom with facts `facts` placed at state `st`. `decoded`:
// the atom sits in an HTML attribute value, i.e. character references
// are decoded before the URL is parsed.
function urlHole(st, facts, decoded) {
  if (st === 'O' || st === 'S' || st === 'B') return st;
  if (st === 'J') return facts && facts.has(T_NUM) ? 'J' : 'B';
  if (st === 'W' || st === 'Wo') return 'B';
  const has = (t) => !!(facts && facts.has(t));
  // Character-absence facts survive entity decoding only when no
  // reference can decode to the character.
  const stable = !decoded || has(charToken('&')) || has(T_ENT);
  const noColon = stable && has(charToken(':'));
  const noSlash = stable && has(charToken('\\')) && has(charToken('/')) && !(decoded && has(T_ENT) && !has(charToken('&')));
  if (st === '0') {
    const own = findPrefixed(facts, U_PREFIX);
    if (own !== null && (own === 'O' || own === 'S')) return own;
    if (own !== null && stable) return own;
    if (noColon) return noSlash ? 'T' : 'Ts';
    return 'B';
  }
  if (st === 'X' || st.charCodeAt(0) === 0x78) return noColon ? 'T' : 'B';
  if (st === 'T') return noColon ? (noSlash ? 'T' : 'Ts') : 'B';
  if (st === 'Ts') return noColon ? 'Ts' : 'B';
  if (st === '/') return noSlash ? '/' : 'S';
  return 'S';
}

// A trusted, non-concrete string at state `st`: assumed empty or benign.
function urlTrusted(st) {
  return st === 'hE' ? 'h1' : st;
}

// --- HTML tokenizer state --------------------------------------------------
//
// A faithful-enough subset of the WHATWG tokenizer to know, at any
// offset of trusted markup, what kind of place a tainted atom would land
// in. State object:
//   k     'data' | 'tagopen' | 'endtagopen' | 'tagname' | 'battr' |
//         'attrname' | 'aattrname' | 'battrval' | 'val' | 'aval' |
//         'selfclose' | 'bogus' | 'decl' | 'comment' | 'raw' |
//         'plaintext' | 'unknown'
//   tag   current tag name / raw-text element name (lower case)
//   end   the current tag is an end tag
//   attr  current attribute name (lower case)
//   q     'd' | 's' | 'u' quoting of the current value
//   ac    attribute class: 'p' plain, 'u' URL (scheme), 'o' URL (origin),
//         'c' code-like (event handler, style, srcdoc, refresh)
//   u     URL automaton state of the current URL attribute value
//   m     partial match buffer (end tag in raw text, `<!-` …)
//   c     comment sub-state
//   rk    raw-text kind: 'rcdata' | 'rawtext' | 'script' | 'style'
//   fo    foreign content (svg / math) has been opened
const HTML_DATA = Object.freeze({ k: 'data' });
const HTML_UNKNOWN = Object.freeze({ k: 'unknown' });

function htmlSer(s) {
  if (s.k === 'data' && !s.fo) return 'data';
  return [s.k, s.tag || '', s.end ? '1' : '', s.attr || '', s.q || '', s.ac || '', s.u || '',
    s.m || '', s.c || '', s.rk || '', s.fo ? '1' : ''].join('\u0001');
}

function htmlDe(str) {
  if (str === 'data') return HTML_DATA;
  const f = str.split('\u0001');
  if (f.length !== 11) return HTML_UNKNOWN;
  const s = { k: f[0] };
  if (f[1]) s.tag = f[1];
  if (f[2]) s.end = true;
  if (f[3]) s.attr = f[3];
  if (f[4]) s.q = f[4];
  if (f[5]) s.ac = f[5];
  if (f[6]) s.u = f[6];
  if (f[7]) s.m = f[7];
  if (f[8]) s.c = f[8];
  if (f[9]) s.rk = f[9];
  if (f[10]) s.fo = true;
  return s;
}

const RAW_KINDS = Object.freeze({
  script: 'script', style: 'style',
  textarea: 'rcdata', title: 'rcdata',
  xmp: 'rawtext', iframe: 'rawtext', noembed: 'rawtext', noframes: 'rawtext',
});

function isWsCode(c) { return c === 0x09 || c === 0x0A || c === 0x0C || c === 0x0D || c === 0x20; }
function lowerChar(c) {
  return (c >= 0x41 && c <= 0x5A) ? String.fromCharCode(c + 32) : String.fromCharCode(c);
}

// Classify an attribute from the TypeDB: the element type's property
// sink for the attribute, then the element-independent attribute sinks.
function attrClass(db, tag, attr) {
  if (attr.startsWith('on')) return 'c';
  if (db) {
    const typeName = db.tagMap && Object.prototype.hasOwnProperty.call(db.tagMap, tag) ? db.tagMap[tag] : null;
    if (typeName) {
      const idx = attrSinkIndex(db);
      const byAttr = idx[typeName];
      if (byAttr && Object.prototype.hasOwnProperty.call(byAttr, attr)) return byAttr[attr];
    }
    const generic = db.attrSinks && Object.prototype.hasOwnProperty.call(db.attrSinks, attr) ? db.attrSinks[attr] : null;
    if (generic === 'code' || generic === 'css' || generic === 'html') return 'c';
    if (generic === 'url' && (!typeName || attr.indexOf(':') !== -1)) return 'u';
  }
  return 'p';
}

// typeName -> { lower-case attribute name -> class }, built once per
// TypeDB from the property sinks of every tag-mapped element type
// (walking `extends`).
function attrSinkIndex(db) {
  if (db._attrSinkIndex) return db._attrSinkIndex;
  const out = Object.create(null);
  const types = db.types || {};
  for (const tag in db.tagMap) {
    if (!Object.prototype.hasOwnProperty.call(db.tagMap, tag)) continue;
    const typeName = db.tagMap[tag];
    if (out[typeName]) continue;
    const byAttr = Object.create(null);
    const seen = new Set();
    let cur = typeName;
    while (cur && !seen.has(cur)) {
      seen.add(cur);
      const td = types[cur];
      if (!td) break;
      if (td.props) {
        for (const p in td.props) {
          if (!Object.prototype.hasOwnProperty.call(td.props, p)) continue;
          const desc = td.props[p];
          if (!desc || !desc.sink) continue;
          const a = p.toLowerCase();
          if (Object.prototype.hasOwnProperty.call(byAttr, a)) continue;
          let cls = 'c';
          if (desc.sink === 'url' || desc.sink === 'navigation') {
            cls = desc.exploit === 'url-script' ? 'o'
              : (desc.exploit === 'url-javascript-scheme' ? 'u' : 'c');
          } else if (desc.sink === 'text') {
            cls = 'p';
          }
          byAttr[a] = cls;
        }
      }
      cur = td.extends || null;
    }
    out[typeName] = byAttr;
  }
  Object.defineProperty(db, '_attrSinkIndex', { value: out, enumerable: false, configurable: true });
  return out;
}

// Advance the tokenizer over trusted text. Returns the new state object;
// `sink.bad` is set when a URL attribute value turns into an
// attacker-influenced unsafe URL while reading trusted text (the
// attacker supplied the scheme name, the trusted text the colon).
function htmlRun(db, state, text, sink) {
  if (state.k === 'unknown' || state.k === 'plaintext' || text.length === 0) return state;
  let s = Object.assign({}, state);
  const emitTag = () => {
    const tag = s.tag || '';
    const fo = !!s.fo;
    if (s.end) {
      s = fo ? { k: 'data', fo: true } : { k: 'data' };
      return;
    }
    if (tag === 'svg' || tag === 'math') { s = { k: 'data', fo: true }; return; }
    if (tag === 'plaintext') { s = { k: 'plaintext' }; return; }
    if (tag === 'noscript') { s = { k: 'unknown' }; return; }
    if (Object.prototype.hasOwnProperty.call(RAW_KINDS, tag)) {
      // Inside foreign content these elements are ordinary elements,
      // unless an HTML integration point intervened: undecidable here.
      if (fo && tag !== 'script') { s = { k: 'unknown' }; return; }
      s = { k: 'raw', tag, rk: RAW_KINDS[tag], m: '' };
      if (fo) s.fo = true;
      return;
    }
    s = fo ? { k: 'data', fo: true } : { k: 'data' };
  };
  const startValue = (q) => {
    s.k = 'val';
    s.q = q;
    s.ac = attrClass(db, s.tag || '', s.attr || '');
    s.u = (s.ac === 'u' || s.ac === 'o') ? '0' : '';
  };
  const valueChar = (c) => {
    if (s.ac !== 'u' && s.ac !== 'o') return;
    // A character reference in trusted URL text: its decoded value is
    // not modelled, so the URL prefix becomes undecided-for-good unless
    // already decided.
    if (c === 0x26) {
      if (s.u !== 'O' && s.u !== 'S' && s.u !== 'J' && s.u !== 'B') {
        s.u = (s.u === 'T' || s.u === 'Ts') ? 'B' : 'J';
        if (s.u === 'B' && sink) sink.bad = true;
      }
      return;
    }
    const before = s.u;
    s.u = urlStep(s.u, c, false);
    if (s.u === 'B' && before !== 'B' && sink) sink.bad = true;
  };
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    switch (s.k) {
      case 'data':
        if (c === 0x3C) s.k = 'tagopen';
        i++;
        break;
      case 'tagopen':
        if (isAlphaCode(c)) { s.k = 'tagname'; s.tag = lowerChar(c); s.end = false; i++; }
        else if (c === 0x21) { s.k = 'decl'; s.m = ''; i++; }
        else if (c === 0x2F) { s.k = 'endtagopen'; i++; }
        else if (c === 0x3F) { s.k = 'bogus'; i++; }
        else { s.k = 'data'; }                       // reprocess in data
        break;
      case 'endtagopen':
        if (isAlphaCode(c)) { s.k = 'tagname'; s.tag = lowerChar(c); s.end = true; i++; }
        else if (c === 0x3E) { s.k = 'data'; i++; }
        else { s.k = 'bogus'; i++; }
        break;
      case 'tagname':
        if (isWsCode(c)) s.k = 'battr';
        else if (c === 0x2F) s.k = 'selfclose';
        else if (c === 0x3E) emitTag();
        else s.tag += lowerChar(c);
        i++;
        break;
      case 'battr':
        if (isWsCode(c)) { i++; }
        else if (c === 0x2F) { s.k = 'selfclose'; i++; }
        else if (c === 0x3E) { emitTag(); i++; }
        else { s.k = 'attrname'; s.attr = lowerChar(c); i++; }
        break;
      case 'attrname':
        if (isWsCode(c)) s.k = 'aattrname';
        else if (c === 0x2F) s.k = 'selfclose';
        else if (c === 0x3E) emitTag();
        else if (c === 0x3D) s.k = 'battrval';
        else s.attr += lowerChar(c);
        i++;
        break;
      case 'aattrname':
        if (isWsCode(c)) { i++; }
        else if (c === 0x2F) { s.k = 'selfclose'; i++; }
        else if (c === 0x3D) { s.k = 'battrval'; i++; }
        else if (c === 0x3E) { emitTag(); i++; }
        else { s.k = 'attrname'; s.attr = lowerChar(c); i++; }
        break;
      case 'battrval':
        if (isWsCode(c)) { i++; }
        else if (c === 0x22) { startValue('d'); i++; }
        else if (c === 0x27) { startValue('s'); i++; }
        else if (c === 0x3E) { emitTag(); i++; }
        else { startValue('u'); }                    // reprocess as value
        break;
      case 'val':
        if (s.q === 'd' && c === 0x22) { s.k = 'aval'; }
        else if (s.q === 's' && c === 0x27) { s.k = 'aval'; }
        else if (s.q === 'u' && isWsCode(c)) { s.k = 'battr'; }
        else if (s.q === 'u' && c === 0x3E) { emitTag(); }
        else valueChar(c);
        i++;
        break;
      case 'aval':
        if (isWsCode(c)) { s.k = 'battr'; i++; }
        else if (c === 0x2F) { s.k = 'selfclose'; i++; }
        else if (c === 0x3E) { emitTag(); i++; }
        else { s.k = 'battr'; }                      // reprocess
        break;
      case 'selfclose':
        if (c === 0x3E) { emitTag(); i++; }
        else { s.k = 'battr'; }                      // reprocess
        break;
      case 'bogus':
        if (c === 0x3E) s = s.fo ? { k: 'data', fo: true } : { k: 'data' };
        i++;
        break;
      case 'decl':
        if (s.m === '' && c === 0x2D) { s.m = '-'; i++; }
        else if (s.m === '-' && c === 0x2D) { s.k = 'comment'; s.c = 'start'; s.m = ''; i++; }
        else if (s.fo && c === 0x5B) { s = { k: 'unknown' }; i = n; }   // CDATA in foreign content
        else { s.k = 'bogus'; s.m = ''; }            // reprocess
        break;
      case 'comment': {
        const cs = s.c;
        if (cs === 'start') {
          if (c === 0x2D) s.c = 'startdash';
          else if (c === 0x3E) s = s.fo ? { k: 'data', fo: true } : { k: 'data' };
          else s.c = 'body';
        } else if (cs === 'startdash') {
          if (c === 0x2D) s.c = 'end';
          else if (c === 0x3E) s = s.fo ? { k: 'data', fo: true } : { k: 'data' };
          else s.c = 'body';
        } else if (cs === 'body') {
          if (c === 0x2D) s.c = 'enddash';
        } else if (cs === 'enddash') {
          s.c = c === 0x2D ? 'end' : 'body';
        } else if (cs === 'end') {
          if (c === 0x3E) s = s.fo ? { k: 'data', fo: true } : { k: 'data' };
          else if (c === 0x21) s.c = 'endbang';
          else if (c !== 0x2D) s.c = 'body';
        } else {
          if (c === 0x2D) s.c = 'enddash';
          else if (c === 0x3E) s = s.fo ? { k: 'data', fo: true } : { k: 'data' };
          else s.c = 'body';
        }
        i++;
        break;
      }
      case 'raw': {
        // Looking for `</tag` followed by whitespace, `/` or `>`.
        const m = s.m || '';
        const want = '</' + s.tag;
        if (m.length === want.length) {
          if (isWsCode(c)) { s = { k: 'battr', tag: s.tag, end: true, fo: s.fo }; if (!s.fo) delete s.fo; i++; }
          else if (c === 0x2F) { s = { k: 'selfclose', tag: s.tag, end: true, fo: s.fo }; if (!s.fo) delete s.fo; i++; }
          else if (c === 0x3E) { s = s.fo ? { k: 'data', fo: true } : { k: 'data' }; i++; }
          else { s.m = ''; }                         // not an end tag: reprocess
          break;
        }
        const ch = lowerChar(c);
        if (ch === want[m.length]) {
          s.m = m + ch;
          i++;
        } else if (m.length > 0) {
          // A script containing `<!--` can enter the "double escaped"
          // tokenizer states where `</script>` no longer closes it.
          if (s.rk === 'script' && m === '<' && c === 0x21) { s = { k: 'unknown' }; i = n; break; }
          s.m = '';                                  // reprocess from scratch
        } else {
          i++;
        }
        break;
      }
      default:
        i = n;
        break;
    }
  }
  return s;
}

// Place a tainted atom carrying `facts` at tokenizer state `st`.
// Returns { ok, state }.
function htmlHole(db, st, facts) {
  const has = (t) => !!(facts && facts.has(t));
  // An atom right after `attr=` starts an unquoted value.
  const s = valueClassFor(db, resolveValueStart(db, st));
  if (has(T_NUM)) {
    // Inert scalar text never changes the context kind; it only extends
    // the name / value being read.
    if (s.k === 'tagopen') return { ok: true, state: s.fo ? { k: 'data', fo: true } : HTML_DATA };
    if (s.k === 'val' && (s.ac === 'u' || s.ac === 'o')) {
      const u = urlHole(s.u, facts, true);
      return { ok: u !== 'B', state: Object.assign({}, s, { u }) };
    }
    return { ok: true, state: s };
  }
  switch (s.k) {
    case 'data':
      if (inertAsText(facts)) return { ok: true, state: s };
      if (has(T_MARKUP) && has(T_ATOM) && !s.fo) return { ok: true, state: s };
      return { ok: false, state: s };
    case 'plaintext':
      return { ok: true, state: s };
    case 'raw':
      if ((s.rk === 'rcdata' || s.rk === 'rawtext') && !s.m && inertAsText(facts)) {
        return { ok: true, state: s };
      }
      return { ok: false, state: s };
    case 'val': {
      const cur = s;
      const q = cur.q;
      let quoteOk;
      if (q === 'd') quoteOk = has(charToken('"'));
      else if (q === 's') quoteOk = has(charToken("'"));
      else {
        quoteOk = has(T_WS) && has(charToken('>')) && has(charToken('"')) && has(charToken("'")) &&
          has(charToken('=')) && has(charToken('<')) && has(charToken('`'));
      }
      if (!quoteOk) return { ok: false, state: cur };
      if (cur.ac === 'p') return { ok: true, state: cur };
      if (cur.ac === 'c') return { ok: false, state: cur };
      const u = urlHole(cur.u, facts, true);
      const next = Object.assign({}, cur, { u });
      if (u === 'B') return { ok: false, state: next };
      // An origin-class attribute must not let the attacker pick the
      // host: 'Ts' / 'S' already concede that.
      if (cur.ac === 'o' && (u === 'S' || u === 'Ts')) return { ok: false, state: next };
      return { ok: true, state: next };
    }
    default:
      return { ok: false, state: s };
  }
}

// A stored 'val' state names its attribute class as the TypeDB in use
// when it was computed saw it. If the TypeDB at hand classifies the
// attribute differently, the class is corrected and a URL prefix that
// was not tracked is undecided-for-good.
function valueClassFor(db, s) {
  if (s.k !== 'val') return s;
  const ac = attrClass(db, s.tag || '', s.attr || '');
  if (ac === s.ac) return s;
  return Object.assign({}, s, { ac, u: (ac === 'u' || ac === 'o') ? 'B' : '' });
}

// Content facts tracked for untainted built strings: the characters that
// can change the tokenizer state inside element text or an attribute
// value.
const TRUSTED_CONTENT = Object.freeze(['!<', '!>', '!"', "!'", T_WS]);
const TRUSTED_CONTENT_ALL = Object.freeze(new Set(TRUSTED_CONTENT));

// Place an untainted, non-concrete piece `d` (see `describeOperand`) at
// tokenizer state `st`. Returns the state after it.
function htmlTrusted(db, st, d) {
  if (st.k === 'unknown' || st.k === 'plaintext') return st;
  // Number / boolean text: digits, letters, '.', '+', '-'.
  if (d.num) return htmlRun(db, st, '0', null);
  const s = valueClassFor(db, resolveValueStart(db, st));
  const has = (t) => !d.built || d.content.has(t);
  switch (s.k) {
    case 'data':
      if (has('!<')) return s;
      // Built text with markup of its own: known only from the plain
      // data state, where its summary was computed.
      return (d.built && !s.fo) ? d.h : HTML_UNKNOWN;
    case 'val': {
      let stays;
      if (s.q === 'd') stays = has('!"');
      else if (s.q === 's') stays = has("!'");
      else stays = has(T_WS) && has('!>') && has('!"') && has("!'");
      if (!stays) return HTML_UNKNOWN;
      if (s.ac !== 'u' && s.ac !== 'o') return s;
      return Object.assign({}, s, { u: d.built ? urlBuilt(s.u, d.u) : urlTrusted(s.u) });
    }
    case 'raw':
      return (!s.m && has('!<')) ? s : HTML_UNKNOWN;
    case 'comment':
      return (!d.built && s.c === 'body') ? s : HTML_UNKNOWN;
    default:
      // Tag open, tag name, attribute name, between attributes, after a
      // closing quote, declaration: the piece could continue anything.
      return HTML_UNKNOWN;
  }
}

// A built untainted string whose own URL state (from the start of a URL)
// is `bu`, appended at URL state `u`.
function urlBuilt(u, bu) {
  if (u === '0') return bu;
  if (u === 'O' || u === 'S' || u === 'J' || u === 'B') return u;
  return 'B';
}

// --- Summaries of untainted strings ----------------------------------------
//
//   { built: false }                          empty text, or an unknown
//                                             value assumed well-formed
//   { built: true, h, u, content, simple }    h: tokenizer state after it
//                                             (from data), u: URL state
//                                             after it (from '0'),
//                                             content: Set ⊆ TRUSTED_CONTENT
const TRUSTED_ATOM = Object.freeze({ built: false });
const HTML_UNKNOWN_SER = htmlSer(HTML_UNKNOWN);

let _lastDb = null;
function summaryDb() { return _lastDb || defaultDb(); }

const _litMemo = new WeakMap();   // db -> Map(text -> summary)
function litSummary(db, text) {
  if (text.length === 0) return TRUSTED_ATOM;
  let memo = _litMemo.get(db);
  if (!memo) { memo = new Map(); _litMemo.set(db, memo); }
  let s = memo.get(text);
  if (s) return s;
  const content = new Set(TRUSTED_CONTENT);
  dropTokensViolatedBy(content, text);
  const h = htmlRun(db, HTML_DATA, text, null);
  // Text an unknown well-formed value may equally stand for: no markup,
  // no quote, no scheme delimiter.
  const simple = h.k === 'data' && !h.fo && content.has('!<') && content.has('!>') &&
    content.has('!"') && content.has("!'") && text.indexOf(':') === -1;
  s = Object.freeze({ built: true, h, u: urlRun('0', text), content: Object.freeze(content), simple });
  memo.set(text, s);
  return s;
}

function summaryFromTokens(set) {
  const hTok = findPrefixed(set, H_PREFIX);
  if (hTok === null) return null;
  const uTok = findPrefixed(set, U_PREFIX);
  const content = new Set();
  for (let i = 0; i < TRUSTED_CONTENT.length; i++) if (set.has(TRUSTED_CONTENT[i])) content.add(TRUSTED_CONTENT[i]);
  return { built: true, h: htmlDe(hTok), u: uTok !== null ? uTok : 'B', content, simple: false };
}

function mergeSummaries(x, y) {
  const xa = !x.built || x.simple;
  const ya = !y.built || y.simple;
  if (xa && ya) return TRUSTED_ATOM;
  const xh = x.built ? htmlSer(x.h) : 'data';
  const yh = y.built ? htmlSer(y.h) : 'data';
  const xu = x.built ? x.u : '0';
  const yu = y.built ? y.u : '0';
  const content = new Set();
  for (let i = 0; i < TRUSTED_CONTENT.length; i++) {
    const t = TRUSTED_CONTENT[i];
    if ((!x.built || x.content.has(t)) && (!y.built || y.content.has(t))) content.add(t);
  }
  return {
    built: true,
    h: xh === yh ? (x.built ? x.h : y.h) : HTML_UNKNOWN,
    u: xu === yu ? xu : 'B',
    content,
    simple: false,
  };
}

// Summary of an untainted Value (iterative over Disjunct variants).
function trustedSummary(db, v) {
  if (!v || v.kind === D.V.BOTTOM) return TRUSTED_ATOM;
  const vs = v.kind === D.V.DISJUNCT && Array.isArray(v.variants) ? v.variants : [v];
  let acc = null;
  const add = (s) => { acc = acc === null ? s : mergeSummaries(acc, s); };
  for (let i = 0; i < vs.length; i++) {
    const x = vs[i];
    if (!x || x.kind === D.V.BOTTOM) continue;
    if (x.kind === D.V.CONCRETE) {
      add(typeof x.value === 'string' ? litSummary(db, x.value) : TRUSTED_ATOM);
    } else if (x.kind === D.V.ONE_OF && Array.isArray(x.values)) {
      for (let j = 0; j < x.values.length; j++) {
        add(typeof x.values[j] === 'string' ? litSummary(db, x.values[j]) : TRUSTED_ATOM);
      }
    } else {
      add((x.sanitizedFor && summaryFromTokens(x.sanitizedFor)) || TRUSTED_ATOM);
    }
  }
  return acc === null ? TRUSTED_ATOM : acc;
}

function summaryTokens(s) {
  if (!s.built) return null;
  const out = new Set(s.content);
  out.add(H_PREFIX + htmlSer(s.h));
  if (s.u !== 'B') out.add(U_PREFIX + s.u);
  return Object.freeze(out);
}

function carriesText(v) {
  if (!v) return false;
  if (v.kind === D.V.CONCRETE) return typeof v.value === 'string' && v.value.length > 0;
  return v.kind === D.V.ONE_OF || v.kind === D.V.DISJUNCT;
}

// Registered with the domain (D.registerPositionalFacts): the
// `sanitizedFor` of the merge of `a` and `b`, given `base`, the
// domain's own merge of the taint facts.
//
//   both tainted      `base` (an intersection: a positional token
//                     survives only when both sides agree);
//   neither tainted   the merged summary of the two untainted strings;
//   one tainted       its facts, minus an end state the untainted side
//                     does not share (for a tainted value a missing end
//                     state means "unknown").
function mergePositional(a, b, base) {
  const la = isLabelled(a);
  const lb = isLabelled(b);
  if (la && lb) return base;
  const db = summaryDb();
  if (!la && !lb) {
    if (!(a && a.sanitizedFor) && !(b && b.sanitizedFor) && !carriesText(a) && !carriesText(b)) return null;
    return summaryTokens(mergeSummaries(trustedSummary(db, a), trustedSummary(db, b)));
  }
  if (!base) return base;
  const hTok = findPrefixed(base, H_PREFIX);
  const uTok = findPrefixed(base, U_PREFIX);
  if (hTok === null && uTok === null) return base;
  const s = trustedSummary(db, la ? b : a);
  const sh = s.built ? htmlSer(s.h) : 'data';
  const su = s.built ? s.u : '0';
  const dropH = hTok !== null && hTok !== sh;
  const dropU = uTok !== null && uTok !== su;
  if (!dropH && !dropU) return base;
  const out = new Set(base);
  if (dropH) out.delete(H_PREFIX + hTok);
  if (dropU) out.delete(U_PREFIX + uTok);
  return freeze(out);
}

// Lattice order on the positional part: is everything `b` states about
// a string prefix true of the untainted value `a`? (For a tainted `a`
// the domain's subset rule already covers it.)
function leqPositional(a, b) {
  if (!a || !b || isLabelled(a)) return true;
  // Disjuncts are compared variant by variant by the domain.
  if (a.kind === D.V.DISJUNCT || b.kind === D.V.DISJUNCT) return true;
  const bs = b.sanitizedFor || null;
  const bH = findPrefixed(bs, H_PREFIX);
  const bU = findPrefixed(bs, U_PREFIX);
  const bUnknownValue = !isLabelled(b) && bH === null && (b.kind === D.V.OPAQUE || b.kind === D.V.TOP);
  if (bH === null && bU === null && !bUnknownValue) return true;
  if (!a.sanitizedFor && !carriesText(a)) {
    if (bUnknownValue) return true;
  }
  const s = trustedSummary(summaryDb(), a);
  if (bUnknownValue) return !s.built || s.simple;
  const sh = s.built ? htmlSer(s.h) : 'data';
  const su = s.built ? s.u : '0';
  if (bH !== null && bH !== HTML_UNKNOWN_SER && bH !== sh) return false;
  if (bU !== null && bU !== su) return false;
  if (!isLabelled(b) && s.built) {
    for (let i = 0; i < TRUSTED_CONTENT.length; i++) {
      if (bs.has(TRUSTED_CONTENT[i]) && !s.content.has(TRUSTED_CONTENT[i])) return false;
    }
  }
  return true;
}

D.registerPositionalFacts({ merge: mergePositional, leq: leqPositional });

// --- Fact construction ------------------------------------------------------

function freeze(set) {
  return set && set.size > 0 ? Object.freeze(set) : null;
}

// Derive every implied token for an ATOM from its content / shape facts.
function closeAtom(tokens) {
  const set = new Set(tokens);
  set.add(T_ATOM);
  if (set.has(T_NUM)) {
    for (let i = 0; i < CHAR_TOKENS.length; i++) set.add(charToken(CHAR_TOKENS[i]));
    set.add(T_WS);
    set.add(C_CODE);
    set.add(C_CSS);
  }
  // HTML: an atom in the data state.
  if (inertAsText(set) || set.has(T_MARKUP)) {
    set.add(C_HTML);
    set.add(H_PREFIX + 'data');
  }
  // URL: derive the automaton state when the guard did not supply one.
  let ust = findPrefixed(set, U_PREFIX);
  if (ust === null && set.has(charToken(':'))) {
    ust = (set.has(charToken('/')) && set.has(charToken('\\'))) ? 'T' : 'Ts';
    set.add(U_PREFIX + ust);
  }
  if (ust !== null) {
    if (urlFinalSchemeSafe(ust)) { set.add(C_URL); set.add(C_NAV); }
    if (urlFinalOriginSafe(ust)) set.add(C_ORIGIN);
  }
  return freeze(set);
}

// Content tokens for a string whose every character lies in `charSet`
// (a regex.js CharSet; null = unknown).
function charSetTokens(charSet) {
  const tokens = new Set();
  if (charSet === null) return tokens;
  for (let i = 0; i < CHAR_TOKENS.length; i++) {
    if (!RX.csHas(charSet, CHAR_TOKENS[i].charCodeAt(0))) tokens.add(charToken(CHAR_TOKENS[i]));
  }
  let ws = false;
  for (let i = 0; i < WS_CHARS.length; i++) if (RX.csHas(charSet, WS_CHARS.charCodeAt(i))) ws = true;
  if (!ws) tokens.add(T_WS);
  if (RX.csSubset(charSet, RX.CS_DIGIT)) tokens.add(T_NUM);
  return tokens;
}

// Facts for an atom whose every character lies in `charSet`.
function factsFromCharSet(charSet) {
  return closeAtom(charSetTokens(charSet));
}

// Facts for an atom known to equal one of `literals` (finite allowlist,
// equality refinement, literal regex alternation).
function factsFromLiterals(literals) {
  if (!Array.isArray(literals) || literals.length === 0) return null;
  const tokens = new Set();
  let allNum = true;
  let present = '';
  let ws = false;
  const states = new Set();
  for (let i = 0; i < literals.length; i++) {
    const v = literals[i];
    const s = String(v);
    for (let k = 0; k < s.length; k++) {
      const ch = s[k];
      if (CHAR_TOKENS.indexOf(ch) !== -1 && present.indexOf(ch) === -1) present += ch;
      if (WS_CHARS.indexOf(ch) !== -1) ws = true;
    }
    if (!(typeof v === 'number' && Number.isFinite(v)) && typeof v !== 'boolean' && !/^\d+$/.test(s)) {
      allNum = false;
    }
    states.add(urlRun('0', s));
  }
  for (let i = 0; i < CHAR_TOKENS.length; i++) {
    if (present.indexOf(CHAR_TOKENS[i]) === -1) tokens.add(charToken(CHAR_TOKENS[i]));
  }
  if (!ws) tokens.add(T_WS);
  if (allNum) tokens.add(T_NUM);
  return closeAtomWithUrlStates(tokens, states);
}

// Collapse the set of URL states a WHOLE string can end in into one
// state token (or null when nothing useful is common to all of them).
// A single state is exact. Several states are summarised by the weakest
// DECIDED verdict that holds for each of them whatever text follows
// ('O' / 'S' are absorbing, so the claim stays true under appending).
function summarizeFinalUrlStates(states) {
  if (!states || states.size === 0) return null;
  if (states.size === 1) {
    for (const s of states) return s === 'B' ? null : s;
  }
  let after = 'O';
  for (const s of states) {
    const a = urlAfterArbitrary(s);
    if (a === 'B') return null;
    if (a === 'S') after = 'S';
  }
  return after;
}

// Build the facts of an atom from content tokens plus the set of URL
// states the WHOLE atom can end in. The whole-value URL class facts are
// taken from the final states themselves (a string that is exactly "/"
// is same-origin even though "/" followed by more text need not be).
function closeAtomWithUrlStates(tokens, states) {
  const t = new Set(tokens);
  const ust = summarizeFinalUrlStates(states);
  if (ust !== null) t.add(U_PREFIX + ust);
  const closed = closeAtom(t);
  if (!states || states.size === 0) return closed;
  let allOrigin = true;
  let allScheme = true;
  for (const s of states) {
    if (!urlFinalOriginSafe(s)) allOrigin = false;
    if (!urlFinalSchemeSafe(s)) allScheme = false;
  }
  if (!allScheme && !allOrigin) return closed;
  const out = new Set(closed);
  if (allScheme) { out.add(C_URL); out.add(C_NAV); }
  if (allOrigin) out.add(C_ORIGIN);
  return freeze(out);
}

// Facts for an atom that has a PREFIX driving the URL automaton into one
// of `states`, followed by arbitrary text (`startsWith`, `^…` regex).
function factsFromUrlPrefixStates(states) {
  if (!states || states.size === 0) return null;
  let after = 'O';
  for (const s of states) {
    const a = urlAfterArbitrary(s);
    if (a === 'B') return null;
    if (a === 'S') after = 'S';
  }
  return closeAtom([U_PREFIX + after]);
}

// Facts a successful regex guard establishes about its WHOLE subject.
// `parsed` is a regex.js parse result. Returns a token Set or null.
function factsFromRegexGuard(parsed) {
  if (!parsed || !parsed.ok) return null;
  // A sticky / global regex resumes at lastIndex: not a whole-string
  // check unless the caller proved lastIndex is 0 (callers pass such
  // regexes only then).
  const g = RX.guardSummary(parsed);
  // A merely start-anchored regex (`/^https:\/\//`) constrains a prefix
  // only. Its exact meaning is carried by the branch's SMT path
  // condition (the solver then refutes e.g. a `javascript:` witness);
  // no whole-string fact is drawn from it.
  if (!g.wholeString) return null;
  const nfa = RX.buildNfa(g.body, parsed.flags);
  const states = RX.runTransducer(nfa, ['0'], urlStepSet);
  return closeAtomWithUrlStates(charSetTokens(g.alphabet), states);
}

// Facts for a capture group's text (always a member of the group body's
// language, regardless of how the whole regex is anchored).
function factsFromRegexNode(node, flags) {
  const alpha = RX.alphabet(node, flags);
  if (alpha === null) return null;
  const nfa = RX.buildNfa(node, flags);
  const states = RX.runTransducer(nfa, ['0'], urlStepSet);
  return closeAtomWithUrlStates(charSetTokens(alpha), states);
}

const NUM_ATOM = closeAtom([T_NUM]);
// Output alphabets of the standard encoders (ECMA-262 / HTML).
const ENCODE_URI_COMPONENT_SET = RX.csUnion(RX.CS_WORD, RX.csFromChars("-.!~*'()%"));
const ENCODE_URI_SET = RX.csUnion(ENCODE_URI_COMPONENT_SET, RX.csFromChars(';/?:@&=+$,#'));
const ESCAPE_SET = RX.csUnion(RX.CS_WORD, RX.csFromChars('@*+-./%'));
const BASE64_SET = RX.csUnion(RX.CS_WORD.filter(r => r[0] !== 0x5F), RX.csFromChars('+/='));

// Named fact bundles a TypeDB `sanitizes` list may reference with a
// leading '@' (`sanitizes: ['@encodeURIComponent']`).
const NAMED_FACTS = Object.freeze({
  encodeURIComponent: factsFromCharSet(ENCODE_URI_COMPONENT_SET),
  encodeURI: factsFromCharSet(ENCODE_URI_SET),
  escape: factsFromCharSet(ESCAPE_SET),
  base64: factsFromCharSet(BASE64_SET),
  markup: closeAtom([T_MARKUP]),
  number: NUM_ATOM,
});

// Expand a TypeDB `sanitizes` list: '@name' entries are replaced by the
// named bundle, other entries are kept verbatim.
function expandSanitizes(list) {
  if (!Array.isArray(list)) return null;
  const plain = new Set();
  let out = null;
  for (let i = 0; i < list.length; i++) {
    const t = list[i];
    if (typeof t === 'string' && t[0] === '@') {
      if (Object.prototype.hasOwnProperty.call(NAMED_FACTS, t.slice(1))) {
        out = unionFacts(out, NAMED_FACTS[t.slice(1)]);
      }
    } else if (typeof t === 'string') {
      plain.add(t);
    }
  }
  return unionFacts(out, freeze(plain));
}

// --- Operand description ----------------------------------------------------

function isLabelled(v) { return !!(v && v.labels && v.labels.size > 0); }

// A tainted value pinned to known finite numbers / booleans: its text is
// inert scalar text. (A merely Number-TYPED unknown value gets no fact
// here; numeric casts are declared in the TypeDB.)
function isInertScalar(v) {
  if (!v) return false;
  if (v.kind === D.V.CONCRETE) {
    const t = typeof v.value;
    return (t === 'number' && Number.isFinite(v.value)) || t === 'boolean' || t === 'bigint';
  }
  if (v.kind === D.V.ONE_OF && Array.isArray(v.values)) {
    return v.values.length > 0 && v.values.every(x =>
      (typeof x === 'number' && Number.isFinite(x)) || typeof x === 'boolean' || typeof x === 'bigint');
  }
  // A value whose symbolic denotation is a string LENGTH is a
  // non-negative integer whatever the string was.
  if (v.formula && v.formula.ast && v.formula.ast.op === 'str.len') return true;
  return false;
}

// Expand '@name' bundle tokens of a stored token set (memoised on the
// frozen Set object).
const _expandMemo = new WeakMap();
function storedFacts(set) {
  if (!set || set.size === 0) return null;
  let needs = false;
  for (const t of set) { if (t.charCodeAt(0) === 0x40) { needs = true; break; } }
  if (!needs) return set;
  let out = _expandMemo.get(set);
  if (!out) {
    out = expandSanitizes(Array.from(set));
    if (out) _expandMemo.set(set, out);
  }
  return out;
}

// The fact tokens of a tainted value: its `sanitizedFor`, or facts
// derived from what the abstract value pins down (a finite set of known
// strings; a number / boolean).
function factsOfValue(v) {
  if (!isLabelled(v)) return null;
  if (isInertScalar(v)) return NUM_ATOM;
  const stored = storedFacts(v.sanitizedFor);
  if (v.kind === D.V.CONCRETE && typeof v.value === 'string') {
    return unionFacts(factsFromLiterals([v.value]), stored);
  }
  if (v.kind === D.V.ONE_OF && Array.isArray(v.values) && v.values.length > 0 &&
      v.values.every(x => typeof x === 'string')) {
    return unionFacts(factsFromLiterals(v.values), stored);
  }
  return stored;
}

// Both token sets describe the SAME string: every token of either holds.
// A value has one URL / HTML end state; when both sides name one, the
// more decided URL state is kept ('O' > 'S' > 'Wo' > 'W' > others).
const URL_STATE_RANK = Object.freeze({ O: 4, S: 3, Wo: 2, W: 1 });
function unionFacts(a, b) {
  a = storedFacts(a);
  b = storedFacts(b);
  if (!a || a.size === 0) return b && b.size > 0 ? b : null;
  if (!b || b.size === 0) return a;
  const out = new Set(a);
  for (const t of b) {
    if (t.startsWith(U_PREFIX)) {
      const mine = findPrefixed(out, U_PREFIX);
      if (mine !== null) {
        const theirs = t.slice(U_PREFIX.length);
        if ((URL_STATE_RANK[theirs] || 0) > (URL_STATE_RANK[mine] || 0)) {
          out.delete(U_PREFIX + mine);
          out.add(t);
        }
        continue;
      }
    }
    if (t.startsWith(H_PREFIX) && findPrefixed(out, H_PREFIX) !== null) continue;
    out.add(t);
  }
  return freeze(out);
}

function intersectFacts(a, b) {
  if (!a || !b) return null;
  if (a === b) return a;
  const out = new Set();
  for (const t of a) if (b.has(t)) out.add(t);
  return freeze(out);
}

// Describe one operand of a string concatenation as a list of
// alternatives, each one of
//   { k: 'lit', text }          trusted text with known content
//   { k: 'trusted', built, … }  trusted text with unknown content: a
//                               summary as in `trustedSummary` (`num`:
//                               number / boolean text)
//   { k: 'tainted', facts }     attacker-derived (facts may be null)
function trustedOperand(v) {
  const s = v.sanitizedFor ? summaryFromTokens(v.sanitizedFor) : null;
  if (s) return { k: 'trusted', built: true, h: s.h, u: s.u, content: s.content };
  const num = v.kind === D.V.INTERVAL ||
    (v.kind === D.V.OPAQUE && (v.typeName === 'Number' || v.typeName === 'Boolean' || v.typeName === 'BigInt'));
  return { k: 'trusted', built: false, num };
}

function describeOperand(v) {
  if (!v || v.kind === D.V.BOTTOM) return [{ k: 'lit', text: '' }];
  if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
    const out = [];
    for (let i = 0; i < v.variants.length; i++) {
      const sub = describeOperand(v.variants[i]);
      for (let j = 0; j < sub.length; j++) out.push(sub[j]);
    }
    return out;
  }
  if (isLabelled(v)) return [{ k: 'tainted', facts: factsOfValue(v) }];
  if (v.kind === D.V.CONCRETE) {
    const x = v.value;
    if (x === null || typeof x !== 'object') return [{ k: 'lit', text: String(x) }];
    return [{ k: 'trusted', built: false }];
  }
  if (v.kind === D.V.ONE_OF && Array.isArray(v.values)) {
    const out = [];
    for (let i = 0; i < v.values.length; i++) {
      const x = v.values[i];
      if (x === null || typeof x !== 'object') out.push({ k: 'lit', text: String(x) });
      else out.push({ k: 'trusted', built: false });
    }
    return out.length > 0 ? out : [{ k: 'trusted', built: false }];
  }
  return [trustedOperand(v)];
}

// --- Concatenation ----------------------------------------------------------

// Summary of an operand standing at the START of a string:
//   html: { ok, state|null }   state null = unknown
//   url:  state string
function leadSummary(db, d) {
  if (d.k === 'lit') {
    const sink = { bad: false };
    const st = htmlRun(db, HTML_DATA, d.text, sink);
    return { htmlOk: true, html: st, url: urlRun('0', d.text) };
  }
  if (d.k === 'trusted') {
    // A built string carries its end states; an unknown value at the
    // start of the string is a complete fragment / benign URL start.
    if (d.built) return { htmlOk: true, html: d.h, url: d.u };
    return { htmlOk: true, html: HTML_DATA, url: '0' };
  }
  const f = d.facts;
  const htmlOk = !!(f && f.has(C_HTML));
  const hEnd = htmlOk ? findPrefixed(f, H_PREFIX) : null;
  const uSt = f ? findPrefixed(f, U_PREFIX) : null;
  return {
    htmlOk,
    html: hEnd !== null ? htmlDe(hEnd) : null,
    url: uSt !== null ? uSt : 'B',
  };
}

// Summary of `a + b` for one pair of UNTAINTED operand alternatives.
function concatTrustedPair(db, da, dbb) {
  const sa = da.k === 'lit' ? litSummary(db, da.text) : (da.built ? da : TRUSTED_ATOM);
  const sb = dbb.k === 'lit' ? litSummary(db, dbb.text) : (dbb.built ? dbb : TRUSTED_ATOM);
  // Appending nothing, or one unknown well-formed value to another.
  if (!sa.built && !sb.built) return TRUSTED_ATOM;
  if (da.k === 'lit' && da.text === '') return sb;
  if (dbb.k === 'lit' && dbb.text === '') return sa;
  const lead = leadSummary(db, da);
  let h = lead.html;
  if (dbb.k === 'lit') h = htmlRun(db, h, dbb.text, null);
  else h = htmlTrusted(db, h, dbb);
  let u = lead.url;
  if (dbb.k === 'lit') u = urlRun(u, dbb.text);
  else u = dbb.built ? urlBuilt(u, dbb.u) : urlTrusted(u);
  const content = new Set();
  for (let i = 0; i < TRUSTED_CONTENT.length; i++) {
    const t = TRUSTED_CONTENT[i];
    if ((!sa.built || sa.content.has(t)) && (!sb.built || sb.content.has(t))) content.add(t);
  }
  return { built: true, h, u, content, simple: false };
}

// Facts of `a + b` for one pair of operand alternatives. Returns a token
// Set, null (tainted, no facts), or — when the result is untainted — a
// `{ trusted: summary }` wrapper.
function concatPair(db, da, dbb) {
  const ta = da.k === 'tainted';
  const tb = dbb.k === 'tainted';
  if (!ta && !tb) return { trusted: concatTrustedPair(db, da, dbb) };
  // Concatenating the empty string is the identity.
  if (da.k === 'lit' && da.text === '') return dbb.facts;
  if (dbb.k === 'lit' && dbb.text === '') return da.facts;

  const out = new Set();
  const fa = ta ? da.facts : null;
  const fb = tb ? dbb.facts : null;

  // Content facts: what every attacker-derived character satisfies.
  const contentSrc = (ta && tb) ? intersectFacts(fa, fb) : (ta ? fa : fb);
  if (contentSrc) {
    for (const t of contentSrc) if (isContentToken(t)) out.add(t);
  }
  const aAtom = ta && !!fa && fa.has(T_ATOM);
  const bAtom = tb && !!fb && fb.has(T_ATOM);
  // A tainted value without any fact is treated as an atom as well: it
  // satisfies no context requirement, so the verdict is "unsafe"
  // wherever a requirement exists.
  const bIsAtom = tb && (bAtom || !fb);
  if (ta && tb && aAtom && bAtom) {
    out.add(T_ATOM);
    if (fa.has(T_MARKUP) && fb.has(T_MARKUP)) out.add(T_MARKUP);
  }

  // --- HTML -----------------------------------------------------------
  const lead = leadSummary(db, da);
  let htmlOk = lead.htmlOk;
  let hState = lead.html;
  if (htmlOk) {
    if (dbb.k === 'lit') {
      if (hState !== null) {
        const sink = { bad: false };
        hState = htmlRun(db, hState, dbb.text, sink);
        if (sink.bad) htmlOk = false;
      }
    } else if (dbb.k === 'trusted') {
      if (hState !== null) hState = htmlTrusted(db, hState, dbb);
    } else if (dbb.k === 'tainted') {
      if (hState === null) {
        htmlOk = false;
      } else if (bIsAtom) {
        const r = htmlHole(db, hState, fb);
        htmlOk = r.ok;
        hState = r.state;
      } else if (hState.k === 'data' && !hState.fo && fb && fb.has(C_HTML)) {
        const e = findPrefixed(fb, H_PREFIX);
        hState = e !== null ? htmlDe(e) : null;
      } else {
        htmlOk = false;
      }
    }
  }
  if (htmlOk) {
    out.add(C_HTML);
    if (hState !== null) out.add(H_PREFIX + htmlSer(hState));
  }

  // --- URL ------------------------------------------------------------
  let u = lead.url;
  if (dbb.k === 'lit') u = urlRun(u, dbb.text);
  else if (dbb.k === 'trusted') u = dbb.built ? urlBuilt(u, dbb.u) : urlTrusted(u);
  else if (bIsAtom) u = urlHole(u, fb, false);
  else if (u === '0') { const e = fb ? findPrefixed(fb, U_PREFIX) : null; u = e !== null ? e : 'B'; }
  else if (u !== 'O' && u !== 'S') u = 'B';
  if (u !== 'B') {
    out.add(U_PREFIX + u);
    if (u === 'J') {
      // Trusted text made this a script URL; it is inert only when every
      // attacker-derived part is inert scalar text.
      if (out.has(T_NUM)) { out.add(C_URL); out.add(C_NAV); }
    } else {
      if (urlFinalSchemeSafe(u)) { out.add(C_URL); out.add(C_NAV); }
      if (urlFinalOriginSafe(u)) out.add(C_ORIGIN);
    }
  }

  // --- Code / CSS -----------------------------------------------------
  if (out.has(T_NUM)) { out.add(C_CODE); out.add(C_CSS); }
  return freeze(out);
}

// A hole at `battrval` (`<img alt=` + x) starts an unquoted value: enter
// the value state so the attribute class is resolved from the TypeDB.
function resolveValueStart(db, s) {
  if (s.k !== 'battrval') return s;
  const ns = Object.assign({}, s, { k: 'val', q: 'u' });
  ns.ac = attrClass(db, ns.tag || '', ns.attr || '');
  ns.u = (ns.ac === 'u' || ns.ac === 'o') ? '0' : '';
  return ns;
}

// The TypeDB used when a caller has none at hand (pure operator code).
let _defaultDb = null;
function defaultDb() {
  if (!_defaultDb) _defaultDb = require('./default-typedb.js');
  return _defaultDb;
}

// Facts of the string concatenation `a + b` of two abstract Values.
// Returns a frozen token Set or null. `db` is the active TypeDB.
//
// For an untainted result the tokens are the summary of the built string
// (null when it is indistinguishable from an unknown well-formed value).
function concatFacts(db, a, b) {
  if (!db) db = defaultDb();
  _lastDb = db;
  const das = describeOperand(a);
  const dbs = describeOperand(b);
  let acc;            // undefined = no tainted pair seen yet
  let trusted = null; // merged summary of the untainted pairs
  for (let i = 0; i < das.length; i++) {
    for (let j = 0; j < dbs.length; j++) {
      const r = concatPair(db, das[i], dbs[j]);
      if (r === null) return null;
      if (!(r instanceof Set)) {
        trusted = trusted === null ? r.trusted : mergeSummaries(trusted, r.trusted);
        continue;
      }
      acc = acc === undefined ? r : intersectFacts(acc, r);
      if (acc === null) return null;
    }
  }
  if (acc === undefined) return trusted === null ? null : summaryTokens(trusted);
  if (trusted === null) return acc;
  // Some alternatives of the result are untainted text: an end state is
  // kept only if they share it.
  const hTok = findPrefixed(acc, H_PREFIX);
  const uTok = findPrefixed(acc, U_PREFIX);
  const sh = trusted.built ? htmlSer(trusted.h) : 'data';
  const su = trusted.built ? trusted.u : '0';
  const dropH = hTok !== null && hTok !== sh;
  const dropU = uTok !== null && uTok !== su;
  if (!dropH && !dropU) return acc;
  const out = new Set(acc);
  if (dropH) out.delete(H_PREFIX + hTok);
  if (dropU) out.delete(U_PREFIX + uTok);
  return freeze(out);
}

// Facts of joining `parts` (abstract Values, in order) with the trusted
// separator text `sep` between consecutive parts.
function concatAllFacts(db, parts, sepValue) {
  if (!parts || parts.length === 0) return null;
  // Fold left over synthetic carrier values so each step reuses
  // `concatFacts`.
  let acc = parts[0];
  for (let i = 1; i < parts.length; i++) {
    if (sepValue) acc = carrier(acc, sepValue, concatFacts(db, acc, sepValue));
    acc = carrier(acc, parts[i], concatFacts(db, acc, parts[i]));
  }
  if (isLabelled(acc)) return factsOfValue(acc);
  return acc && acc.kind !== D.V.CONCRETE && acc.sanitizedFor ? acc.sanitizedFor : null;
}

// Facts of `Array.prototype.join`.
//
//   exact   the array's length and element order are known: the result
//           is the concatenation part0 + sep + part1 + …, so the trusted
//           separator is positioned by the program.
//   !exact  the number of elements is not known (e.g. the pieces of a
//           `split`): the attacker decides how often the separator is
//           emitted, so only facts that hold for every element AND for
//           the separator text survive, and the result is HTML-safe only
//           if every piece is a complete fragment that leaves the
//           tokenizer in the data state.
function joinFacts(db, parts, sepValue, exact) {
  if (!db) db = defaultDb();
  _lastDb = db;
  const norm = (v) => {
    if (v && v.kind === D.V.CONCRETE && (v.value === null || v.value === undefined) && !isLabelled(v)) {
      return D.concrete('', 'string', null);
    }
    return v;
  };
  if (exact) return concatAllFacts(db, parts.map(norm), sepValue);
  let content;                 // undefined until the first tainted piece
  let allHtml = true;
  let allNum = true;
  let anyTainted = false;
  const visit = (v) => {
    const ds = describeOperand(norm(v));
    for (let i = 0; i < ds.length; i++) {
      const d = ds[i];
      if (d.k === 'tainted') {
        anyTainted = true;
        const f = d.facts;
        const mine = new Set();
        if (f) for (const t of f) if (isContentToken(t)) mine.add(t);
        if (content === undefined) content = mine;
        else { for (const t of Array.from(content)) if (!mine.has(t)) content.delete(t); }
        if (!(f && f.has(C_HTML) && findPrefixed(f, H_PREFIX) === 'data')) allHtml = false;
        if (!(f && f.has(T_NUM))) allNum = false;
      } else if (d.k === 'lit') {
        const end = htmlRun(db, HTML_DATA, d.text, null);
        if (end.k !== 'data' || end.fo) allHtml = false;
        if (content !== undefined) dropTokensViolatedBy(content, d.text);
        literalTexts.push(d.text);
      } else if (d.built) {
        // A built untainted piece must itself be a complete fragment.
        if (!(d.h.k === 'data' && !d.h.fo)) allHtml = false;
        anyBuilt = true;
      }
    }
  };
  let anyBuilt = false;
  const literalTexts = [];
  for (let i = 0; i < parts.length; i++) visit(parts[i]);
  if (sepValue) visit(sepValue);
  if (!anyTainted) {
    // Untainted pieces repeated an unknown number of times: a complete
    // fragment only if every piece is one.
    if (literalTexts.every(t => litSummary(db, t).simple !== false) && !anyBuilt) return null;
    const content = new Set(TRUSTED_CONTENT);
    for (let i = 0; i < literalTexts.length; i++) dropTokensViolatedBy(content, literalTexts[i]);
    if (anyBuilt) content.clear();
    return summaryTokens({ built: true, h: allHtml ? HTML_DATA : HTML_UNKNOWN, u: 'B', content });
  }
  // Trusted literal text interleaved an unknown number of times counts
  // against content facts whichever order the pieces were visited in.
  for (let i = 0; i < literalTexts.length; i++) dropTokensViolatedBy(content, literalTexts[i]);
  const out = new Set(content);
  if (allHtml) { out.add(C_HTML); out.add(H_PREFIX + 'data'); }
  if (allNum && out.has(T_NUM)) { out.add(C_CODE); out.add(C_CSS); }
  return freeze(out);
}

// Remove from `content` every content token that trusted `text` violates.
function dropTokensViolatedBy(content, text) {
  if (!content || text.length === 0) return;
  for (let i = 0; i < CHAR_TOKENS.length; i++) {
    if (text.indexOf(CHAR_TOKENS[i]) !== -1) content.delete(charToken(CHAR_TOKENS[i]));
  }
  for (let i = 0; i < WS_CHARS.length; i++) {
    if (text.indexOf(WS_CHARS[i]) !== -1) { content.delete(T_WS); break; }
  }
  if (!/^[0-9]*$/.test(text)) content.delete(T_NUM);
  if (text.indexOf('&') !== -1) content.delete(T_ENT);
}

// A stand-in Value for the concatenation of `a` and `b` carrying `facts`
// (labels are the union; the content is opaque unless both are concrete
// trusted text).
function carrier(a, b, facts) {
  const labels = D.unionLabels(a, b);
  if ((!labels || labels.size === 0) &&
      a && b && a.kind === D.V.CONCRETE && b.kind === D.V.CONCRETE &&
      (a.value === null || typeof a.value !== 'object') &&
      (b.value === null || typeof b.value !== 'object')) {
    return D.concrete(String(a.value) + String(b.value), 'string', null);
  }
  let out = D.opaque([], 'String', null, labels);
  if (facts) out = D.withSanitizedFor(out, facts);
  return out;
}

// --- Propagation through string operations ----------------------------------
//
// `mode`:
//   'identity'   the result is the same string (toString, trim*, repeat)
//   'case'       ASCII punctuation, scheme and host are case-insensitive
//   'substring'  any contiguous part (slice, substring, charAt, split
//                pieces, regex match text)
// Anything else drops every fact.
function propagate(mode, facts) {
  facts = storedFacts(facts);
  if (!facts || facts.size === 0) return null;
  if (mode === 'identity') return facts;
  if (mode === 'case') {
    if (!facts.has(T_MARKUP)) return facts;
    const out = new Set(facts);
    out.delete(T_MARKUP);
    // 'html' may have rested on the markup fact alone.
    if (!inertAsText(out)) { out.delete(C_HTML); dropPrefixed(out, H_PREFIX); }
    return freeze(out);
  }
  if (mode === 'substring') {
    const content = new Set();
    for (const t of facts) if (isContentToken(t) && t !== T_ENT) content.add(t);
    if (!facts.has(T_ATOM)) return freeze(content);
    return closeAtom(content);
  }
  return null;
}

function dropPrefixed(set, prefix) {
  for (const t of Array.from(set)) if (t.startsWith(prefix)) set.delete(t);
}

// The character references an HTML escaper writes.
const ESCAPER_ENTITY_RE = /^&(?:amp|lt|gt|quot|apos|#0*39|#[xX]0*27|#0*34|#[xX]0*22|#0*47|#[xX]0*2[fF]|#0*96|#[xX]0*60|#0*61|#[xX]0*3[dD]);$/;
const ESCAPABLE_PUNCT = '&<>"\'`=/';

// Facts after replacing EVERY occurrence of each character in `removed`
// (a string of single characters) by trusted replacement text.
//   replacements: string[]  the possible replacement texts
//   global:       every occurrence is replaced (not just the first)
// Pass `removed = null` for a pattern that is not "a set of single
// characters": then nothing is known to be removed.
function replaceFacts(facts, removed, replacements, global) {
  facts = storedFacts(facts);
  const has = (t) => !!(facts && facts.has(t));
  const repls = Array.isArray(replacements) ? replacements : null;
  if (!repls) return null;
  // `$&`, `$1`, … re-insert matched (attacker-derived) text: nothing is
  // known to be removed then.
  for (let i = 0; i < repls.length; i++) {
    if (repls[i].indexOf('$') !== -1) { removed = null; break; }
  }
  const replHas = (ch) => {
    for (let i = 0; i < repls.length; i++) if (repls[i].indexOf(ch) !== -1) return true;
    return false;
  };
  // A pattern that can never match (the value provably lacks every
  // character it matches) leaves the string unchanged.
  if (removed && removed.length > 0) {
    let neverMatches = true;
    for (let i = 0; i < removed.length; i++) {
      const ch = removed[i];
      const tok = WS_CHARS.indexOf(ch) !== -1 ? T_WS : charToken(ch);
      if (!(CHAR_TOKENS.indexOf(ch) !== -1 || WS_CHARS.indexOf(ch) !== -1) || !has(tok)) { neverMatches = false; break; }
    }
    if (neverMatches) return facts || null;
  }
  const out = new Set();
  for (let i = 0; i < CHAR_TOKENS.length; i++) {
    const ch = CHAR_TOKENS[i];
    const gone = has(charToken(ch)) || (global && removed !== null && removed.indexOf(ch) !== -1);
    if (gone && !replHas(ch)) out.add(charToken(ch));
  }
  {
    let wsRemoved = global && removed !== null;
    if (wsRemoved) for (let i = 0; i < WS_CHARS.length; i++) if (removed.indexOf(WS_CHARS[i]) === -1) wsRemoved = false;
    let wsInRepl = false;
    for (let i = 0; i < WS_CHARS.length; i++) if (replHas(WS_CHARS[i])) wsInRepl = true;
    if ((has(T_WS) || wsRemoved) && !wsInRepl) out.add(T_WS);
  }
  if (has(T_NUM) && repls.every(r => /^[0-9]*$/.test(r))) out.add(T_NUM);
  // '&ent': every '&' starts an escaper-written reference.
  let punctOnly = removed !== null && removed.length > 0;
  if (punctOnly) for (let i = 0; i < removed.length; i++) if (ESCAPABLE_PUNCT.indexOf(removed[i]) === -1) punctOnly = false;
  const replsEntityOrAmpFree = repls.every(r => r.indexOf('&') === -1 || ESCAPER_ENTITY_RE.test(r));
  const ampHandled = has(T_ENT) || has(charToken('&')) ||
    (global && removed !== null && removed.indexOf('&') !== -1);
  if (punctOnly && replsEntityOrAmpFree && ampHandled && !out.has(charToken('&'))) out.add(T_ENT);
  // Replacing inside an atom yields one attacker-derived string again
  // (a tainted value with no facts at all is such an atom). A composite
  // loses its structure-derived class facts and keeps content facts.
  if (facts && !facts.has(T_ATOM)) return freeze(out);
  // Entity escaping keeps a decided URL prefix decided.
  const ust = facts ? findPrefixed(facts, U_PREFIX) : null;
  const entityEscape = punctOnly && repls.every(r => ESCAPER_ENTITY_RE.test(r));
  if (ust !== null && (ust === 'O' || ust === 'S' || ust === 'W' || ust === 'Wo') && entityEscape) {
    out.add(U_PREFIX + ust);
  }
  return closeAtom(out);
}

// Facts of a tainted value serialised as the text content of an element
// and read back as markup (`el.textContent = s; el.innerHTML`): the HTML
// serialiser escapes `&`, `<`, `>` (and nothing else).
function textSerializationFacts(facts) {
  return replaceFacts(facts, '&<>', ['&amp;', '&lt;', '&gt;'], true);
}

// --- Sink check -------------------------------------------------------------

// Which sink-class fact makes a value inert at this sink? Driven by the
// TypeDB sink descriptor: the exploit shape decides between the two URL
// risks, the element type decides what an `html` write means for raw-
// text elements.
function requiredClass(db, sinkInfo, targetType) {
  if (!sinkInfo) return null;
  const type = sinkInfo.type;
  const exploit = sinkInfo.exploit || null;
  if ((type === 'url' || type === 'navigation') && exploit === 'url-script') return [C_ORIGIN];
  if (type === 'url' || type === 'navigation') return [C_URL, C_NAV];
  if (type === 'html') {
    const raw = db && db.rawTextElementSinks;
    if (raw && targetType && Object.prototype.hasOwnProperty.call(raw, targetType)) return [raw[targetType]];
    return [C_HTML];
  }
  return type ? [type] : null;
}

// True iff `value` (tainted) is provably inert at the sink.
function isInertAtSink(db, sinkInfo, targetType, value) {
  if (!value || !sinkInfo) return false;
  const variants = D.disjunctVariants(value);
  let sawTainted = false;
  for (let i = 0; i < variants.length; i++) {
    const v = variants[i];
    if (!isLabelled(v)) continue;
    sawTainted = true;
    const facts = factsOfValue(v);
    if (!facts) return false;
    if (sinkInfo.exploit && facts.has('exploit:' + sinkInfo.exploit)) continue;
    const req = requiredClass(db, sinkInfo, targetType);
    if (!req) return false;
    let ok = false;
    for (let k = 0; k < req.length; k++) if (facts.has(req[k])) ok = true;
    if (!ok) return false;
  }
  return sawTainted;
}

module.exports = {
  // tokens
  CHAR_TOKENS, charToken, isContentToken,
  T_WS, T_NUM, T_ENT, T_ATOM, T_MARKUP, U_PREFIX, H_PREFIX,
  C_HTML, C_URL, C_NAV, C_ORIGIN, C_CODE, C_CSS,
  // URL automaton
  urlStep, urlRun, urlStepSet, urlHole, urlTrusted,
  urlFinalSchemeSafe, urlFinalOriginSafe, urlAfterArbitrary,
  // HTML tokenizer
  HTML_DATA, htmlRun, htmlHole, htmlSer, htmlDe, attrClass,
  // construction
  closeAtom, factsFromCharSet, factsFromLiterals, factsFromUrlPrefixStates,
  factsFromRegexGuard, factsFromRegexNode, expandSanitizes, NAMED_FACTS, NUM_ATOM,
  // values
  factsOfValue, unionFacts, intersectFacts, isLabelled, isInertScalar,
  // operations
  concatFacts, concatAllFacts, joinFacts, propagate, replaceFacts, textSerializationFacts,
  // untainted strings
  trustedSummary, summaryTokens, mergePositional, leqPositional, htmlTrusted, HTML_UNKNOWN,
  // sinks
  requiredClass, isInertAtSink,
};
