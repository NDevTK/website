// consumers/poc-oracle.js — sound pre-solve pruning + concrete post-solve
// verification for PoC synthesis.
//
// Two independent, complementary checks used by taint-report.js:
//
//   1. `segmentAlphabetForbidsPayload(valExpr, payload, trigger, pathExpr)`
//      SOUND infeasibility pre-check (no Z3 call). The sink value formula is
//      flattened into a sequence of literal and opaque segments
//      (`(str.++ "<div>" X "</div>")`). Each opaque segment carries a set of
//      characters it can NEVER contain, derived from escaper chains
//      (`str.replace_all X "<" "&lt;"`) and from top-level path guards
//      (`(not (str.contains X "<"))`). An NFA then decides whether the payload
//      can occur at all (as substring / prefix / exact match) in ANY string of
//      that shape. Opaque segments are over-approximated (any string avoiding
//      their forbidden set), so "cannot occur" is a mathematical proof of UNSAT.
//      This replaces multi-second Z3 `unknown` timeouts on `replace_all`
//      escapers with a microsecond decision.
//
//   2. `evalSmtString(expr, witness)` + `htmlPocExecutes(html, exploitName)`
//      Concrete post-solve oracle. Z3's `contains` trigger only guarantees the
//      payload appears SOMEWHERE in the sink string — not that it executes.
//      `" onerror="alert(1)` inside `<div>…</div>` body text, or
//      `<img src=x onerror=alert(1)>` inside a quoted `title="…"` attribute,
//      are inert. The oracle evaluates the sink string under the witness,
//      tokenizes it with the project HTML tokenizer, and only accepts PoCs
//      that actually yield an auto-firing script execution vector.

'use strict';

const HTML = require('../src/html.js');

// --- S-expression tree parsing ---------------------------------------------

function skipSpaces(s, i) {
  while (i < s.length && (s[i] === ' ' || s[i] === '\n' || s[i] === '\t' || s[i] === '\r')) i++;
  return i;
}

// Parse one SMT-LIB term starting at `i`. Returns { node, next } or null.
// Nodes: { lit: string } | { int: number } | { sym: string } | { op, args }.
function parseTerm(s, i) {
  i = skipSpaces(s, i);
  if (i >= s.length) return null;
  const ch = s[i];
  if (ch === '"') {
    let j = i + 1;
    let out = '';
    while (j < s.length) {
      if (s[j] === '"') {
        if (s[j + 1] === '"') { out += '"'; j += 2; continue; }
        return { node: { lit: decodeSmtEscapes(out) }, next: j + 1 };
      }
      out += s[j];
      j++;
    }
    return null;
  }
  if (ch === '|') {
    const end = s.indexOf('|', i + 1);
    if (end < 0) return null;
    return { node: { sym: s.slice(i + 1, end) }, next: end + 1 };
  }
  if (ch === '(') {
    let j = skipSpaces(s, i + 1);
    let op = '';
    if (s[j] === '(') {
      // Indexed / qualified heads like `((_ re.loop 1 2) ...)` — unsupported.
      return null;
    }
    while (j < s.length && s[j] !== ' ' && s[j] !== ')' && s[j] !== '(') { op += s[j]; j++; }
    const args = [];
    while (true) {
      j = skipSpaces(s, j);
      if (j >= s.length) return null;
      if (s[j] === ')') return { node: { op, args }, next: j + 1 };
      const sub = parseTerm(s, j);
      if (!sub) return null;
      args.push(sub.node);
      j = sub.next;
    }
  }
  let j = i;
  while (j < s.length && s[j] !== ' ' && s[j] !== ')' && s[j] !== '(') j++;
  const atom = s.slice(i, j);
  if (/^\d+$/.test(atom)) return { node: { int: Number(atom) }, next: j };
  if (atom === 'true' || atom === 'false') return { node: { bool: atom === 'true' }, next: j };
  return { node: { sym: atom }, next: j };
}

function decodeSmtEscapes(raw) {
  if (raw.indexOf('\\u') < 0) return raw;
  return raw.replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (m, hex) => {
    const cp = parseInt(hex, 16);
    return cp <= 0x10FFFF ? String.fromCodePoint(cp) : m;
  });
}

const treeCache = new Map();
function parseSmtTree(expr) {
  if (typeof expr !== 'string') return null;
  if (treeCache.has(expr)) return treeCache.get(expr);
  const r = parseTerm(expr, 0);
  const node = (r && skipSpaces(expr, r.next) === expr.length) ? r.node : null;
  if (treeCache.size > 512) treeCache.clear();
  treeCache.set(expr, node);
  return node;
}

function nodeKey(n) {
  if (!n) return '';
  if (n.lit !== undefined) return JSON.stringify(n.lit);
  if (n.int !== undefined) return String(n.int);
  if (n.bool !== undefined) return String(n.bool);
  if (n.sym !== undefined) return '|' + n.sym + '|';
  return '(' + n.op + ' ' + n.args.map(nodeKey).join(' ') + ')';
}

// --- 1. Sound segment-alphabet infeasibility --------------------------------

// Collect single-character non-occurrence guards from top-level path conjuncts:
// `(not (str.contains T "c"))` and De Morgan `(not (or ... (str.contains T "c") ...))`.
function collectCharGuards(pathNode, out) {
  if (!pathNode || !pathNode.op) return;
  if (pathNode.op === 'and') {
    for (const a of pathNode.args) collectCharGuards(a, out);
    return;
  }
  if (pathNode.op === 'not' && pathNode.args.length === 1) {
    const inner = pathNode.args[0];
    const addContains = (t) => {
      if (t && t.op === 'str.contains' && t.args.length === 2 &&
          t.args[1].lit !== undefined && t.args[1].lit.length === 1) {
        const k = nodeKey(t.args[0]);
        if (!out.has(k)) out.set(k, new Set());
        out.get(k).add(t.args[1].lit);
      }
    };
    if (inner.op === 'or') {
      for (const d of inner.args) addContains(d);
    } else {
      addContains(inner);
    }
  }
}

function setMinusChars(set, str) {
  const out = new Set(set);
  for (const ch of str) out.delete(ch);
  return out;
}

function intersectSets(a, b) {
  const out = new Set();
  for (const x of a) if (b.has(x)) out.add(x);
  return out;
}

// Characters the string term `n` can NEVER contain (sound under-approximation
// of the true forbidden set; empty set = "no knowledge").
function forbiddenChars(n, guards) {
  const own = guards.get(nodeKey(n));
  let base = new Set();
  if (n && n.op) {
    const a = n.args;
    switch (n.op) {
      case 'str.substr':
      case 'str.at':
      case 'js.trim':
      case 'js.trimStart':
      case 'js.trimEnd':
        base = forbiddenChars(a[0], guards);
        break;
      case 'js.toLowerCase':
      case 'js.toUpperCase': {
        // Case mapping never produces a caseless character from a cased one,
        // so caseless forbidden characters stay forbidden.
        for (const ch of forbiddenChars(a[0], guards)) {
          if (ch.toLowerCase() === ch && ch.toUpperCase() === ch) base.add(ch);
        }
        break;
      }
      case 'str.replace_all':
      case 'str.replace': {
        if (a.length === 3 && a[1].lit !== undefined && a[2].lit !== undefined) {
          const needle = a[1].lit;
          const repl = a[2].lit;
          base = setMinusChars(forbiddenChars(a[0], guards), repl);
          if (n.op === 'str.replace_all' && needle.length === 1 && repl.indexOf(needle) < 0) {
            base.add(needle);
          }
        }
        break;
      }
      case 'str.++': {
        let acc = null;
        let litChars = '';
        for (const part of a) {
          if (part.lit !== undefined) { litChars += part.lit; continue; }
          const f = forbiddenChars(part, guards);
          acc = acc === null ? f : intersectSets(acc, f);
        }
        base = acc === null ? new Set() : setMinusChars(acc, litChars);
        break;
      }
      case 'ite':
        if (a.length === 3) {
          const t = a[1].lit !== undefined ? null : forbiddenChars(a[1], guards);
          const e = a[2].lit !== undefined ? null : forbiddenChars(a[2], guards);
          if (t && e) base = intersectSets(t, e);
          else if (t) base = setMinusChars(t, a[2].lit);
          else if (e) base = setMinusChars(e, a[1].lit);
        }
        break;
      default:
        break;
    }
  }
  if (own) for (const ch of own) base.add(ch);
  return base;
}

function flattenSegments(n, guards, out) {
  if (n.lit !== undefined) {
    if (n.lit.length) out.push({ lit: n.lit });
    return;
  }
  if (n.op === 'str.++') {
    for (const p of n.args) flattenSegments(p, guards, out);
    return;
  }
  out.push({ forbid: forbiddenChars(n, guards) });
}

// NFA simulation: can `payload` occur in some string matching `segments`?
//   mode 'contains' — anywhere; 'prefixof' — at offset 0; 'equals' — whole string.
function payloadCanOccur(segments, payload, mode) {
  const n = segments.length;
  // State encoding: segIdx * BIG + offset; segIdx === n is the end state.
  const BIG = 1 + segments.reduce((m, s) => Math.max(m, s.lit ? s.lit.length : 1), 1);
  const enc = (i, o) => i * BIG + o;
  const closure = (states) => {
    const stack = Array.from(states);
    while (stack.length) {
      const st = stack.pop();
      const i = Math.floor(st / BIG);
      const o = st % BIG;
      if (i >= n) continue;
      const seg = segments[i];
      if ((seg.lit && o >= seg.lit.length) || !seg.lit) {
        const nx = enc(i + 1, 0);
        if (!states.has(nx)) { states.add(nx); stack.push(nx); }
      }
    }
    return states;
  };
  let cur = new Set();
  if (mode === 'contains') {
    for (let i = 0; i < n; i++) {
      const seg = segments[i];
      if (seg.lit) for (let o = 0; o < seg.lit.length; o++) cur.add(enc(i, o));
      else cur.add(enc(i, 0));
    }
    cur.add(enc(n, 0));
  } else {
    cur.add(enc(0, 0));
  }
  cur = closure(cur);
  for (let p = 0; p < payload.length; p++) {
    const ch = payload[p];
    const next = new Set();
    for (const st of cur) {
      const i = Math.floor(st / BIG);
      const o = st % BIG;
      if (i >= n) continue;
      const seg = segments[i];
      if (seg.lit) {
        if (o < seg.lit.length && seg.lit[o] === ch) next.add(enc(i, o + 1));
      } else if (!seg.forbid.has(ch)) {
        next.add(enc(i, 0));
      }
    }
    if (next.size === 0) return false;
    cur = closure(next);
  }
  if (mode === 'equals') return cur.has(enc(n, 0));
  return cur.size > 0;
}

function segmentAlphabetForbidsPayload(valExpr, payload, trigger, pathExpr) {
  if (typeof valExpr !== 'string' || typeof payload !== 'string' || !payload) return false;
  if (trigger !== 'contains' && trigger !== 'prefixof' && trigger !== 'equals') return false;
  const valNode = parseSmtTree(valExpr);
  if (!valNode) return false;
  const guards = new Map();
  if (typeof pathExpr === 'string') {
    const pathNode = parseSmtTree(pathExpr);
    if (pathNode) collectCharGuards(pathNode, guards);
  }
  const segments = [];
  flattenSegments(valNode, guards, segments);
  if (!segments.some(s => s.lit || s.forbid.size > 0)) return false;
  return !payloadCanOccur(segments, payload, trigger);
}

function smtStringLit(s) {
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (ch === '"') out += '""';
    else if (cp < 0x20 || cp > 0x7e || ch === '\\') out += '\\u{' + cp.toString(16) + '}';
    else out += ch;
  }
  return out + '"';
}

function nodeToSmt(n) {
  if (n.lit !== undefined) return smtStringLit(n.lit);
  if (n.int !== undefined) return String(n.int);
  if (n.bool !== undefined) return String(n.bool);
  if (n.sym !== undefined) return '|' + n.sym + '|';
  return '(' + n.op + (n.args.length ? ' ' + n.args.map(nodeToSmt).join(' ') : '') + ')';
}

// SMT text of every top-level opaque segment of `valExpr` that could hold the
// ENTIRE payload (no forbidden character of the segment occurs in it). Asking
// the solver `segment = payload` is a sound strengthening of
// `contains(value, payload)` (any model of the former is a model of the
// latter) and is dramatically easier for Z3 than unconstrained `contains`.
function viableOpaqueSegments(valExpr, payload, pathExpr) {
  if (typeof valExpr !== 'string' || typeof payload !== 'string' || !payload) return [];
  const valNode = parseSmtTree(valExpr);
  if (!valNode || valNode.op !== 'str.++') return [];
  const guards = new Map();
  if (typeof pathExpr === 'string') {
    const pathNode = parseSmtTree(pathExpr);
    if (pathNode) collectCharGuards(pathNode, guards);
  }
  const parts = [];
  const walk = (n) => {
    if (n.op === 'str.++') { for (const p of n.args) walk(p); return; }
    if (n.lit === undefined) parts.push(n);
  };
  walk(valNode);
  const out = [];
  const seen = new Set();
  for (const p of parts) {
    const forbid = forbiddenChars(p, guards);
    let ok = true;
    for (const ch of payload) if (forbid.has(ch)) { ok = false; break; }
    if (!ok) continue;
    const text = nodeToSmt(p);
    if (!seen.has(text)) { seen.add(text); out.push(text); }
  }
  return out;
}

// --- 2. Concrete SMT evaluation ---------------------------------------------

const UNSUPPORTED = Symbol('unsupported');

function smtSubstr(s, i, len) {
  if (i < 0 || len <= 0 || i >= s.length) return '';
  return s.slice(i, i + Math.min(len, s.length - i));
}

function safeDecode(fn, s) {
  try {
    return fn(s);
  } catch (_) {
    return UNSUPPORTED;
  }
}

function evalNode(n, env) {
  if (!n) return UNSUPPORTED;
  if (n.lit !== undefined) return n.lit;
  if (n.int !== undefined) return n.int;
  if (n.bool !== undefined) return n.bool;
  if (n.sym !== undefined) {
    return Object.prototype.hasOwnProperty.call(env, n.sym) ? env[n.sym] : UNSUPPORTED;
  }
  const args = [];
  for (const a of n.args) {
    const v = evalNode(a, env);
    if (v === UNSUPPORTED) return UNSUPPORTED;
    args.push(v);
  }
  const str = (k) => typeof args[k] === 'string';
  const num = (k) => typeof args[k] === 'number';
  switch (n.op) {
    case 'str.++':
      return args.every(x => typeof x === 'string') ? args.join('') : UNSUPPORTED;
    case 'str.len':
      return str(0) ? args[0].length : UNSUPPORTED;
    case 'str.substr':
      return str(0) && num(1) && num(2) ? smtSubstr(args[0], args[1], args[2]) : UNSUPPORTED;
    case 'str.at':
      return str(0) && num(1) ? smtSubstr(args[0], args[1], 1) : UNSUPPORTED;
    case 'str.replace':
      if (!(str(0) && str(1) && str(2))) return UNSUPPORTED;
      if (args[1] === '') return args[2] + args[0];
      return args[0].indexOf(args[1]) < 0 ? args[0]
        : args[0].slice(0, args[0].indexOf(args[1])) + args[2] +
          args[0].slice(args[0].indexOf(args[1]) + args[1].length);
    case 'str.replace_all':
      if (!(str(0) && str(1) && str(2))) return UNSUPPORTED;
      return args[1] === '' ? args[0] : args[0].split(args[1]).join(args[2]);
    case 'str.indexof':
      if (!(str(0) && str(1) && num(2))) return UNSUPPORTED;
      if (args[2] < 0 || args[2] > args[0].length) return -1;
      return args[0].indexOf(args[1], args[2]);
    case 'str.contains': return str(0) && str(1) ? args[0].indexOf(args[1]) >= 0 : UNSUPPORTED;
    case 'str.prefixof': return str(0) && str(1) ? args[1].startsWith(args[0]) : UNSUPPORTED;
    case 'str.suffixof': return str(0) && str(1) ? args[1].endsWith(args[0]) : UNSUPPORTED;
    case '+': return args.every(x => typeof x === 'number') ? args.reduce((p, q) => p + q, 0) : UNSUPPORTED;
    case '-':
      if (!args.every(x => typeof x === 'number')) return UNSUPPORTED;
      return args.length === 1 ? -args[0] : args.slice(1).reduce((p, q) => p - q, args[0]);
    case '*': return args.every(x => typeof x === 'number') ? args.reduce((p, q) => p * q, 1) : UNSUPPORTED;
    case '=': return args.length === 2 ? args[0] === args[1] : UNSUPPORTED;
    case '<': return num(0) && num(1) ? args[0] < args[1] : UNSUPPORTED;
    case '<=': return num(0) && num(1) ? args[0] <= args[1] : UNSUPPORTED;
    case '>': return num(0) && num(1) ? args[0] > args[1] : UNSUPPORTED;
    case '>=': return num(0) && num(1) ? args[0] >= args[1] : UNSUPPORTED;
    case 'not': return typeof args[0] === 'boolean' ? !args[0] : UNSUPPORTED;
    case 'and': return args.every(x => typeof x === 'boolean') ? args.every(Boolean) : UNSUPPORTED;
    case 'or': return args.every(x => typeof x === 'boolean') ? args.some(Boolean) : UNSUPPORTED;
    case 'ite': return typeof args[0] === 'boolean' ? (args[0] ? args[1] : args[2]) : UNSUPPORTED;
    case 'js.toLowerCase': return str(0) ? args[0].toLowerCase() : UNSUPPORTED;
    case 'js.toUpperCase': return str(0) ? args[0].toUpperCase() : UNSUPPORTED;
    case 'js.trim': return str(0) ? args[0].trim() : UNSUPPORTED;
    case 'js.trimStart': return str(0) ? args[0].trimStart() : UNSUPPORTED;
    case 'js.trimEnd': return str(0) ? args[0].trimEnd() : UNSUPPORTED;
    case 'js.decodeURIComponent': return str(0) ? safeDecode(decodeURIComponent, args[0]) : UNSUPPORTED;
    case 'js.decodeURI': return str(0) ? safeDecode(decodeURI, args[0]) : UNSUPPORTED;
    case 'js.atob':
      return str(0) && typeof globalThis.atob === 'function'
        ? safeDecode(globalThis.atob, args[0]) : UNSUPPORTED;
    default:
      return UNSUPPORTED;
  }
}

// Evaluate a String-sorted SMT expression under a Z3 witness. Returns the
// concrete string, or null when any operator/symbol is unsupported/missing
// (callers MUST then skip the oracle rather than reject the PoC).
function evalSmtString(expr, witness) {
  if (!witness || typeof witness !== 'object') return null;
  const node = parseSmtTree(expr);
  if (!node) return null;
  const v = evalNode(node, witness);
  return typeof v === 'string' ? v : null;
}

// --- 3. HTML execution oracle -----------------------------------------------

const CANARY = 'alert(1)';

// Event handlers that fire WITHOUT user interaction for a given element.
const AUTO_ERROR_TAGS = new Set(['img', 'image', 'video', 'audio', 'source', 'input', 'object', 'track']);
const AUTO_LOAD_TAGS = new Set(['svg', 'body', 'iframe', 'frameset', 'object', 'embed', 'style', 'link']);
const ANIMATION_TAGS = new Set(['animate', 'set', 'animatetransform', 'animatemotion']);

function attrMap(tok) {
  const m = Object.create(null);
  for (const a of tok.attrs || []) {
    if (!(a.name in m)) m[a.name] = a.value == null ? '' : String(a.value);
  }
  return m;
}

function handlerAutoFires(tag, event, attrs) {
  if ((event === 'onfocus' || event === 'onfocusin') && 'autofocus' in attrs) return true;
  if (event === 'onerror' && AUTO_ERROR_TAGS.has(tag)) return true;
  if (event === 'onload' && AUTO_LOAD_TAGS.has(tag)) return true;
  if (event === 'onbegin' && ANIMATION_TAGS.has(tag)) return true;
  if (event === 'ontoggle' && tag === 'details' && 'open' in attrs) return true;
  return false;
}

function isJavascriptUrl(v) {
  // Browsers strip leading C0 controls/space and ASCII tab/newline anywhere.
  const cleaned = String(v).replace(/[\t\n\r]/g, '').replace(/^[\u0000-\u0020]+/, '').toLowerCase();
  return cleaned.startsWith('javascript:') && cleaned.indexOf(CANARY) >= 0;
}

// Does `html` (assigned via `exploitName`'s sink) execute the alert(1) canary?
//   'html-innerHTML'      — fragment parsing; <script> is inert.
//   'html-document-write' — streaming parser; <script> executes.
function htmlPocExecutes(html, exploitName, depth) {
  if (typeof html !== 'string') return null;
  const scriptsRun = exploitName !== 'html-innerHTML';
  const tokens = HTML.tokenize(html);
  for (let k = 0; k < tokens.length; k++) {
    const tok = tokens[k];
    if (tok.type !== 'start' && tok.type !== 'self') continue;
    const tag = tok.tagName;
    const attrs = attrMap(tok);
    if (tag === 'script' && scriptsRun && !('src' in attrs)) {
      const body = tokens[k + 1];
      if (body && body.type === 'text' && String(body.value).indexOf(CANARY) >= 0) return true;
    }
    for (const name of Object.keys(attrs)) {
      if (name.startsWith('on') && attrs[name].indexOf(CANARY) >= 0 &&
          handlerAutoFires(tag, name, attrs)) {
        return true;
      }
    }
    if (tag === 'iframe' && 'srcdoc' in attrs && (depth || 0) < 3 &&
        htmlPocExecutes(attrs.srcdoc, 'html-document-write', (depth || 0) + 1)) {
      return true;
    }
    if ((tag === 'iframe' || tag === 'frame' || tag === 'embed') && 'src' in attrs &&
        isJavascriptUrl(attrs.src)) {
      return true;
    }
    if (tag === 'object' && 'data' in attrs && isJavascriptUrl(attrs.data)) return true;
  }
  return false;
}

const HTML_ORACLE_EXPLOITS = new Set(['html-innerHTML', 'html-document-write']);

module.exports = {
  parseSmtTree,
  segmentAlphabetForbidsPayload,
  payloadCanOccur,
  viableOpaqueSegments,
  evalSmtString,
  htmlPocExecutes,
  HTML_ORACLE_EXPLOITS,
};
