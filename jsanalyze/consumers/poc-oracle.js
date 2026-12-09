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
//   - `(not (str.contains T "c"))`
//   - `(not (or ... (str.contains T "c") ...))` (De Morgan)
//   - `(= (str.contains T "c") false)` / `(= false (str.contains T "c"))`
//   - `(= (str.indexof T "c" 0) (- 1))` / `(< (str.indexof T "c" 0) 0)` /
//     `(<= (str.indexof T "c" 0) (- 1))` / `(not (>= (str.indexof T "c" 0) 0))` /
//     `(not (> (str.indexof T "c" 0) (- 1)))`
function smtIntVal(n) {
  if (!n) return null;
  if (n.int !== undefined) return n.int;
  if (n.op === '-' && n.args.length === 1 && n.args[0].int !== undefined) {
    return -n.args[0].int;
  }
  return null;
}

function indexOfZeroSingleChar(t) {
  if (!t || t.op !== 'str.indexof' || t.args.length !== 3) return null;
  if (t.args[1].lit === undefined || t.args[1].lit.length !== 1) return null;
  if (smtIntVal(t.args[2]) !== 0) return null;
  return { target: t.args[0], ch: t.args[1].lit };
}

function addForbiddenChar(out, targetNode, ch) {
  const k = nodeKey(targetNode);
  if (!out.has(k)) out.set(k, new Set());
  out.get(k).add(ch);
}

function collectCharGuards(pathNode, out) {
  if (!pathNode || !pathNode.op) return;
  if (pathNode.op === 'and') {
    for (const a of pathNode.args) collectCharGuards(a, out);
    return;
  }
  if (pathNode.op === '=' && pathNode.args.length === 2) {
    const [a0, a1] = pathNode.args;
    // `(= (str.contains T "c") false)` or symmetric
    const cNode = (a0.op === 'str.contains' && a1.bool === false) ? a0
      : ((a1.op === 'str.contains' && a0.bool === false) ? a1 : null);
    if (cNode && cNode.args.length === 2 &&
        cNode.args[1].lit !== undefined && cNode.args[1].lit.length === 1) {
      addForbiddenChar(out, cNode.args[0], cNode.args[1].lit);
      return;
    }
    // `(= (str.indexof T "c" 0) (- 1))` or symmetric
    const io0 = indexOfZeroSingleChar(a0);
    if (io0 && smtIntVal(a1) === -1) { addForbiddenChar(out, io0.target, io0.ch); return; }
    const io1 = indexOfZeroSingleChar(a1);
    if (io1 && smtIntVal(a0) === -1) { addForbiddenChar(out, io1.target, io1.ch); return; }
    return;
  }
  if ((pathNode.op === '<' || pathNode.op === '<=' || pathNode.op === '>' || pathNode.op === '>=') &&
      pathNode.args.length === 2) {
    const [a0, a1] = pathNode.args;
    const io0 = indexOfZeroSingleChar(a0);
    const io1 = indexOfZeroSingleChar(a1);
    const v0 = smtIntVal(a0);
    const v1 = smtIntVal(a1);
    if (io0 && v1 !== null &&
        ((pathNode.op === '<' && v1 <= 0) || (pathNode.op === '<=' && v1 < 0))) {
      addForbiddenChar(out, io0.target, io0.ch);
      return;
    }
    if (io1 && v0 !== null &&
        ((pathNode.op === '>' && v0 <= 0) || (pathNode.op === '>=' && v0 < 0))) {
      addForbiddenChar(out, io1.target, io1.ch);
      return;
    }
    return;
  }
  if (pathNode.op === 'not' && pathNode.args.length === 1) {
    const inner = pathNode.args[0];
    const addNegated = (t) => {
      if (!t || !t.op) return;
      if (t.op === 'str.contains' && t.args.length === 2 &&
          t.args[1].lit !== undefined && t.args[1].lit.length === 1) {
        addForbiddenChar(out, t.args[0], t.args[1].lit);
        return;
      }
      if ((t.op === '>=' || t.op === '>' || t.op === '<=' || t.op === '<') && t.args.length === 2) {
        const io0 = indexOfZeroSingleChar(t.args[0]);
        const io1 = indexOfZeroSingleChar(t.args[1]);
        const v0 = smtIntVal(t.args[0]);
        const v1 = smtIntVal(t.args[1]);
        if (io0 && v1 !== null &&
            ((t.op === '>=' && v1 <= 0) || (t.op === '>' && v1 < 0))) {
          addForbiddenChar(out, io0.target, io0.ch);
          return;
        }
        if (io1 && v0 !== null &&
            ((t.op === '<=' && v0 <= 0) || (t.op === '<' && v0 < 0))) {
          addForbiddenChar(out, io1.target, io1.ch);
          return;
        }
      }
    };
    if (inner.op === 'or') {
      for (const d of inner.args) addNegated(d);
    } else {
      addNegated(inner);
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
      case 'js.toUpperCase':
      case 'str.to_lower':
      case 'str.to_upper': {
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
      case 'js.encodeURIComponent': {
        // RFC 3986 encodeURIComponent NEVER emits HTML/JS/URL delimiters other
        // than [A-Za-z0-9\-_.!~*'()%]; notably `'` `(` `)` `-` ARE emitted!
        for (const ch of '<>"\\;/:=&?#$`{}[] \t\n\r\f\v') base.add(ch);
        break;
      }
      case 'js.encodeURI': {
        // RFC 3986 encodeURI preserves URL syntax (`:/?#[]@!$&'()*+,;=`) while
        // always percent-encoding `<>"\`{}[]` and ASCII whitespace.
        for (const ch of '<>"\\`{}[] \t\n\r\f\v') base.add(ch);
        break;
      }
      case 'js.jsonStringifyInner': {
        // JSON string bodies always escape raw control characters `\n`, `\r`, `\t`.
        for (const ch of '\n\r\t\f\b') base.add(ch);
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

// Extract top-level opaque `(str.replace INNER NEEDLE REPL)` segments from
// `valExpr` where NEEDLE and REPL are concrete strings and NEEDLE is non-empty.
// Used for sound single-replace bypass strengthening (decoy prefix when NEEDLE
// appears in `payload`, or no-op guard when NEEDLE does not).
function singleReplaceSegments(valExpr) {
  if (typeof valExpr !== 'string' || valExpr.indexOf('(str.replace ') < 0) return [];
  const valNode = parseSmtTree(valExpr);
  if (!valNode) return [];
  const out = [];
  const seen = new Set();
  const walk = (n) => {
    if (!n) return;
    if (n.op === 'str.++') {
      for (const p of n.args) walk(p);
      return;
    }
    if (n.op === 'str.replace' && n.args.length === 3 &&
        n.args[1].lit !== undefined && n.args[1].lit.length > 0 &&
        n.args[2].lit !== undefined) {
      const innerExpr = nodeToSmt(n.args[0]);
      const key = innerExpr + '\0' + n.args[1].lit + '\0' + n.args[2].lit;
      if (!seen.has(key)) {
        seen.add(key);
        out.push({
          segExpr: nodeToSmt(n),
          innerExpr,
          needle: n.args[1].lit,
          repl: n.args[2].lit,
        });
      }
    }
  };
  walk(valNode);
  return out;
}

// Extract top-level opaque `(str.replace_all ...)` chains from `valExpr`.
// Each entry carries `{ innerExpr, ops }` where `ops` lists `{ needle, repl }`
// from innermost to outermost. Used for sound exact-preimage strengthening
// (e.g. inverting `replace(/"/g, '\\"')` on `\\";alert(1);//` -> `\";alert(1);//`).
function replaceAllSegments(valExpr) {
  if (typeof valExpr !== 'string' || valExpr.indexOf('(str.replace_all ') < 0) return [];
  const valNode = parseSmtTree(valExpr);
  if (!valNode) return [];
  const out = [];
  const seen = new Set();
  const walk = (n) => {
    if (!n) return;
    if (n.op === 'str.++') {
      for (const p of n.args) walk(p);
      return;
    }
    if (n.op === 'str.replace_all') {
      const ops = [];
      let cur = n;
      while (cur && cur.op === 'str.replace_all' && cur.args.length === 3 &&
             cur.args[1].lit !== undefined && cur.args[1].lit.length > 0 &&
             cur.args[2].lit !== undefined) {
        ops.unshift({ needle: cur.args[1].lit, repl: cur.args[2].lit });
        cur = cur.args[0];
      }
      if (ops.length > 0) {
        const innerExpr = nodeToSmt(cur);
        const key = innerExpr + '\0' + ops.map(o => o.needle + '\x01' + o.repl).join('\x02');
        if (!seen.has(key)) {
          seen.add(key);
          out.push({ segExpr: nodeToSmt(n), innerExpr, ops });
        }
      }
    }
  };
  walk(valNode);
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
    case '=>': return typeof args[0] === 'boolean' && typeof args[1] === 'boolean' ? (!args[0] || args[1]) : UNSUPPORTED;
    case 'ite': return typeof args[0] === 'boolean' ? (args[0] ? args[1] : args[2]) : UNSUPPORTED;
    case 'div': return num(0) && num(1) && args[1] !== 0 ? Math.floor(args[0] / args[1]) : UNSUPPORTED;
    case 'mod': return num(0) && num(1) && args[1] !== 0 ? ((args[0] % args[1]) + Math.abs(args[1])) % Math.abs(args[1]) : UNSUPPORTED;
    case 'str.to_lower':
    case 'js.toLowerCase': return str(0) ? args[0].toLowerCase() : UNSUPPORTED;
    case 'str.to_upper':
    case 'js.toUpperCase': return str(0) ? args[0].toUpperCase() : UNSUPPORTED;
    case 'js.trim': return str(0) ? args[0].trim() : UNSUPPORTED;
    case 'js.trimStart': return str(0) ? args[0].trimStart() : UNSUPPORTED;
    case 'js.trimEnd': return str(0) ? args[0].trimEnd() : UNSUPPORTED;
    case 'js.decodeURIComponent': return str(0) ? safeDecode(decodeURIComponent, args[0]) : UNSUPPORTED;
    case 'js.decodeURI': return str(0) ? safeDecode(decodeURI, args[0]) : UNSUPPORTED;
    case 'js.encodeURIComponent': return str(0) ? safeDecode(encodeURIComponent, args[0]) : UNSUPPORTED;
    case 'js.encodeURI': return str(0) ? safeDecode(encodeURI, args[0]) : UNSUPPORTED;
    case 'js.jsonStringifyInner': return str(0) ? JSON.stringify(args[0]).slice(1, -1) : UNSUPPORTED;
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
  if (event === 'onerror') {
    if (tag === 'img') return 'src' in attrs || 'srcset' in attrs;
    if (tag === 'image') return 'href' in attrs || 'xlink:href' in attrs || 'src' in attrs;
    if (tag === 'input') return String(attrs.type || '').toLowerCase() === 'image' && 'src' in attrs;
    if (tag === 'object') return 'data' in attrs;
    if (tag === 'video' || tag === 'audio' || tag === 'source' || tag === 'track') return 'src' in attrs;
    return false;
  }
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
          handlerAutoFires(tag, name, attrs) &&
          jsCodePocExecutes(attrs[name])) {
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

const HTML_ORACLE_EXPLOITS = new Set(['html-innerHTML', 'html-document-write', 'svg-xml']);

// --- 4. Static HTML slot context classification & attempt ordering ----------
//
// Substitutes unique sentinel markers for opaque segments of `valExpr` and
// tokenizes with the project HTML tokenizer to identify which HTML context(s)
// the attacker-controlled slot lands in (body text, double/single/unquoted
// attribute, URL attribute on iframe/embed/object, raw-text element, comment).
// Used ONLY to reorder TypeDB exploit attempts so context-appropriate shapes
// are tried on the first Z3 call (100% sound — no attempt is ever dropped).

const RAW_HTML_TAGS = new Set(['script', 'style', 'textarea', 'title', 'iframe', 'noscript', 'xmp', 'noembed', 'noframes', 'plaintext']);
const SLOT_MARKER_PREFIX = 'jsanalyzeslot';
const SLOT_MARKER_RE = /jsanalyzeslot(\d+)end/g;

function buildTemplateWithSlots(valNode) {
  const parts = [];
  const slotNodes = [];
  let hasLit = false;
  const walk = (n) => {
    if (n.lit !== undefined) {
      if (n.lit.length) hasLit = true;
      parts.push(n.lit);
      return;
    }
    if (n.op === 'str.++') {
      for (const p of n.args) walk(p);
      return;
    }
    const idx = slotNodes.length;
    slotNodes.push(n);
    parts.push(SLOT_MARKER_PREFIX + idx + 'end');
  };
  walk(valNode);
  return { templateStr: parts.join(''), slotNodes, hasLit };
}

function classifyHtmlContexts(valExpr) {
  if (typeof valExpr !== 'string') return [];
  const valNode = parseSmtTree(valExpr);
  if (!valNode) return [];
  const { templateStr, slotNodes, hasLit } = buildTemplateWithSlots(valNode);
  if (!hasLit || slotNodes.length === 0) return [{ kind: 'body' }];

  const tokens = HTML.tokenize(templateStr);
  const contexts = [];
  for (let k = 0; k < tokens.length; k++) {
    const tok = tokens[k];
    if (tok.type === 'text' && String(tok.value).indexOf(SLOT_MARKER_PREFIX) >= 0) {
      const prev = k > 0 ? tokens[k - 1] : null;
      if (prev && prev.type === 'start' && RAW_HTML_TAGS.has(prev.tagName)) {
        contexts.push({ kind: 'raw', tag: prev.tagName });
      } else {
        contexts.push({ kind: 'body' });
      }
    } else if (tok.type === 'comment' && String(tok.value).indexOf(SLOT_MARKER_PREFIX) >= 0) {
      contexts.push({ kind: 'comment' });
    } else if (tok.type === 'start' || tok.type === 'self') {
      if (String(tok.tagName || '').indexOf(SLOT_MARKER_PREFIX) >= 0) {
        contexts.push({ kind: 'tag-name' });
      }
      const attrs = attrMap(tok);
      for (const a of tok.attrs || []) {
        if (String(a.name || '').indexOf(SLOT_MARKER_PREFIX) >= 0) {
          contexts.push({ kind: 'attr-name', tag: tok.tagName });
        }
        if (String(a.value == null ? '' : a.value).indexOf(SLOT_MARKER_PREFIX) >= 0) {
          const isJsUrlAttr =
            ((tok.tagName === 'iframe' || tok.tagName === 'frame' || tok.tagName === 'embed') && a.name === 'src') ||
            (tok.tagName === 'object' && a.name === 'data');
          contexts.push({
            kind: 'attr',
            tag: tok.tagName,
            attr: a.name,
            quoted: a.quoted || null,
            hasAutoErrorSrc: handlerAutoFires(tok.tagName, 'onerror', attrs),
            isJsUrlAttr,
          });
        }
      }
    }
  }
  return contexts;
}

// Sound fast-path proof: returns true ONLY when
//   (1) every symbolic slot in `valExpr` sits strictly in HTML body Data state
//       (not inside any open tag, attribute, tag/attr name, comment, or raw/script tag),
//   (2) every symbolic slot provably cannot emit `<` (via `str.replace_all` or
//       path guards such as `not(contains(T, "<"))` / `indexOf("<") === -1`), and
//   (3) the surrounding literal markup itself does not already execute.
// Under these conditions, NO HTML payload (tag-based or attribute-breakout) can
// ever execute in the rendered markup — avoiding pointless Z3 solver calls.
function htmlSlotsProvablyInert(valExpr, pathExpr, exploitName) {
  if (!HTML_ORACLE_EXPLOITS.has(exploitName)) return false;
  const valNode = parseSmtTree(valExpr);
  if (!valNode) return false;
  const { templateStr, slotNodes } = buildTemplateWithSlots(valNode);
  if (slotNodes.length === 0) return false;
  const guards = new Map();
  if (pathExpr) collectCharGuards(parseSmtTree(pathExpr), guards);
  for (let i = 0; i < slotNodes.length; i++) {
    if (!forbiddenChars(slotNodes[i], guards).has('<')) return false;
  }
  if (htmlPocExecutes(templateStr, exploitName) !== false) return false;
  const tokens = HTML.tokenize(templateStr);
  let openRawTag = null;
  const safeSlots = new Set();
  for (let k = 0; k < tokens.length; k++) {
    const tok = tokens[k];
    if (tok.type === 'start') {
      if (String(tok.tagName || '').indexOf(SLOT_MARKER_PREFIX) >= 0) return false;
      for (const a of tok.attrs || []) {
        if (String(a.name || '').indexOf(SLOT_MARKER_PREFIX) >= 0) return false;
        if (String(a.value == null ? '' : a.value).indexOf(SLOT_MARKER_PREFIX) >= 0) return false;
      }
      if (!openRawTag && RAW_HTML_TAGS.has(tok.tagName)) openRawTag = tok.tagName;
      continue;
    }
    if (tok.type === 'self') {
      if (String(tok.tagName || '').indexOf(SLOT_MARKER_PREFIX) >= 0) return false;
      for (const a of tok.attrs || []) {
        if (String(a.name || '').indexOf(SLOT_MARKER_PREFIX) >= 0) return false;
        if (String(a.value == null ? '' : a.value).indexOf(SLOT_MARKER_PREFIX) >= 0) return false;
      }
      continue;
    }
    if (tok.type === 'end') {
      if (String(tok.tagName || '').indexOf(SLOT_MARKER_PREFIX) >= 0) return false;
      if (openRawTag && tok.tagName === openRawTag) openRawTag = null;
      continue;
    }
    if (tok.type === 'comment' || tok.type === 'doctype') {
      if (String(tok.value || '').indexOf(SLOT_MARKER_PREFIX) >= 0) return false;
      continue;
    }
    if (tok.type === 'text') {
      const txt = String(tok.value || '');
      if (txt.indexOf(SLOT_MARKER_PREFIX) < 0) continue;
      if (tok.raw || openRawTag) return false;
      const prev = k > 0 ? tokens[k - 1] : null;
      if (prev && prev.type === 'start' && RAW_HTML_TAGS.has(prev.tagName)) return false;
      if (prev && prev.type === 'text' && /<[!/?]?$/.test(String(prev.value || ''))) return false;
      SLOT_MARKER_RE.lastIndex = 0;
      let m;
      while ((m = SLOT_MARKER_RE.exec(txt)) !== null) {
        const before = txt.slice(0, m.index);
        if (/<[!/?]?$/.test(before)) return false;
        safeSlots.add(Number(m[1]));
      }
    }
  }
  return safeSlots.size === slotNodes.length;
}

function attemptPriorityForContexts(attempt, contexts) {
  if (!contexts || contexts.length === 0) return 5;
  const p = String(attempt.payload || '');
  let best = 5;
  for (const c of contexts) {
    if (c.kind === 'body') {
      if (p.startsWith('<') && !p.startsWith('</')) best = Math.min(best, 0);
      else best = Math.min(best, 4);
    } else if (c.kind === 'comment') {
      if (p.startsWith('-->')) best = Math.min(best, 0);
    } else if (c.kind === 'raw') {
      if (p.toLowerCase().startsWith('</' + c.tag + '>')) best = Math.min(best, 0);
    } else if (c.kind === 'attr') {
      if (c.attr && c.attr.startsWith('on') && attempt.name === 'html-squote-arith') {
        best = Math.min(best, 0);
      } else if (c.isJsUrlAttr && p.toLowerCase().startsWith('javascript:')) {
        best = Math.min(best, 0);
      }
      if (c.quoted === '"') {
        if (p.startsWith('">')) best = Math.min(best, 0);
        else if (p.startsWith('" ') && p.indexOf('onerror') >= 0) {
          best = Math.min(best, c.hasAutoErrorSrc ? 0 : 3);
        } else if (p.startsWith('" ')) {
          best = Math.min(best, 1);
        }
      } else if (c.quoted === "'") {
        if (p.startsWith("'>")) best = Math.min(best, 0);
        else if (p.startsWith("' ")) best = Math.min(best, 1);
      } else {
        if (p.indexOf('autofocus') >= 0 && !p.startsWith('"') && !p.startsWith("'")) {
          best = Math.min(best, 0);
        } else if (p.startsWith('<')) {
          best = Math.min(best, 2);
        }
      }
    }
  }
  return best;
}

function prioritizeHtmlAttempts(attempts, valExpr) {
  if (!Array.isArray(attempts) || attempts.length <= 1 || typeof valExpr !== 'string') {
    return attempts;
  }
  const contexts = classifyHtmlContexts(valExpr);
  if (contexts.length === 0) return attempts;
  return attempts
    .map((a, idx) => ({ a, idx, prio: attemptPriorityForContexts(a, contexts) }))
    .sort((x, y) => (x.prio - y.prio) || (x.idx - y.idx))
    .map(x => x.a);
}

// --- 5. JS code context oracle & attempt prioritizer ------------------------
//
// Concrete post-solve oracle for `eval`, `new Function`, `setTimeout(str)`,
// `setInterval(str)`, and inline event-handler attributes (`js-expression`).
// Parses the evaluated JS code string with the vendored Acorn parser and
// walks the ESTree AST iteratively to verify that an executed `alert(1)` call
// actually exists (rejecting syntax errors, code trapped inside string
// literals/comments, and uninvoked function declarations).

const JS_ORACLE_EXPLOITS = new Set(['js-expression']);

let _acornRef = null;
function getAcorn() {
  if (_acornRef) return _acornRef;
  if (typeof globalThis !== 'undefined' && globalThis.acorn && typeof globalThis.acorn.parse === 'function') {
    _acornRef = globalThis.acorn;
    return _acornRef;
  }
  if (typeof require === 'function') {
    try {
      const mod = require('../vendor/acorn.js');
      if (mod && typeof mod.parse === 'function') {
        _acornRef = mod;
        return _acornRef;
      }
    } catch (_) {}
  }
  return null;
}

function isAlertCanaryCall(node) {
  if (!node || node.type !== 'CallExpression') return false;
  const callee = node.callee;
  let isAlert = false;
  if (callee && callee.type === 'Identifier' && callee.name === 'alert') {
    isAlert = true;
  } else if (callee && callee.type === 'MemberExpression' && !callee.computed &&
             callee.property && callee.property.type === 'Identifier' && callee.property.name === 'alert' &&
             callee.object && callee.object.type === 'Identifier' &&
             (callee.object.name === 'window' || callee.object.name === 'self' || callee.object.name === 'globalThis')) {
    isAlert = true;
  }
  if (!isAlert) return false;
  const args = node.arguments || [];
  return args.length >= 1 && args[0] && args[0].type === 'Literal' && args[0].value === 1;
}

// Does `code` parse as valid JavaScript and execute `alert(1)`?
// Returns `null` if Acorn is unavailable (callers skip the oracle),
// `true` if valid and executes `alert(1)`, `false` otherwise.
function jsCodePocExecutes(code, opts) {
  if (typeof code !== 'string') return null;
  const acorn = getAcorn();
  if (!acorn) return null;
  const allowReturn = !!(opts && opts.allowReturn);
  let ast = null;
  try {
    ast = acorn.parse(code, {
      ecmaVersion: 'latest',
      sourceType: 'script',
      allowReturnOutsideFunction: allowReturn,
    });
  } catch (_) {
    return false;
  }
  if (!ast) return false;

  // Iterative AST walk over executed regions. Bodies of uninvoked
  // FunctionDeclaration / FunctionExpression / ArrowFunctionExpression are
  // NOT entered unless the function is immediately invoked as an IIFE.
  const stack = [ast];
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node || typeof node !== 'object') continue;
    if (isAlertCanaryCall(node)) return true;

    if (node.type === 'CallExpression' && node.callee &&
        (node.callee.type === 'FunctionExpression' || node.callee.type === 'ArrowFunctionExpression')) {
      if (node.callee.body) stack.push(node.callee.body);
      if (Array.isArray(node.arguments)) {
        for (let i = 0; i < node.arguments.length; i++) stack.push(node.arguments[i]);
      }
      continue;
    }
    if (node.type === 'FunctionDeclaration' ||
        node.type === 'FunctionExpression' ||
        node.type === 'ArrowFunctionExpression') {
      continue;
    }

    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (k === 'type' || k === 'start' || k === 'end' || k === 'loc' || k === 'range') continue;
      const v = node[k];
      if (!v || typeof v !== 'object') continue;
      if (Array.isArray(v)) {
        for (let j = 0; j < v.length; j++) {
          if (v[j] && typeof v[j] === 'object' && v[j].type) stack.push(v[j]);
        }
      } else if (v.type) {
        stack.push(v);
      }
    }
  }
  return false;
}

// Classify the JS lexical context(s) of every symbolic slot in `valExpr`.
// Used only to prioritize context-matching breakout attempts first (sound).
function classifyJsContexts(valExpr) {
  if (typeof valExpr !== 'string') return [];
  const valNode = parseSmtTree(valExpr);
  if (!valNode) return [];
  const { templateStr, slotNodes, hasLit } = buildTemplateWithSlots(valNode);
  if (!hasLit || slotNodes.length === 0) return [{ kind: 'top', inCall: false }];

  const contexts = [];
  let state = 'code'; // 'code' | 'dquote' | 'squote' | 'template' | 'line-comment' | 'block-comment'
  let parenDepth = 0;
  let tplBraceStack = [];
  let braceDepth = 0;
  let i = 0;
  const n = templateStr.length;

  while (i < n) {
    if (templateStr.startsWith(SLOT_MARKER_PREFIX, i)) {
      const m = templateStr.slice(i).match(/^jsanalyzeslot\d+end/);
      if (m) {
        if (state === 'dquote') contexts.push({ kind: 'dquote', inCall: parenDepth > 0 });
        else if (state === 'squote') contexts.push({ kind: 'squote', inCall: parenDepth > 0 });
        else if (state === 'template') contexts.push({ kind: 'template', inCall: parenDepth > 0 });
        else if (state === 'line-comment') contexts.push({ kind: 'line-comment', inCall: parenDepth > 0 });
        else if (state === 'block-comment') contexts.push({ kind: 'block-comment', inCall: parenDepth > 0 });
        else contexts.push({ kind: parenDepth > 0 ? 'expr' : 'top', inCall: parenDepth > 0 });
        i += m[0].length;
        continue;
      }
    }
    const ch = templateStr[i];
    const nx = i + 1 < n ? templateStr[i + 1] : '';
    if (state === 'dquote') {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '"' || ch === '\n' || ch === '\r') state = 'code';
      i++;
      continue;
    }
    if (state === 'squote') {
      if (ch === '\\') { i += 2; continue; }
      if (ch === "'" || ch === '\n' || ch === '\r') state = 'code';
      i++;
      continue;
    }
    if (state === 'template') {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '`') { state = 'code'; i++; continue; }
      if (ch === '$' && nx === '{') {
        tplBraceStack.push(braceDepth);
        braceDepth++;
        state = 'code';
        i += 2;
        continue;
      }
      i++;
      continue;
    }
    if (state === 'line-comment') {
      if (ch === '\n' || ch === '\r') state = 'code';
      i++;
      continue;
    }
    if (state === 'block-comment') {
      if (ch === '*' && nx === '/') { state = 'code'; i += 2; continue; }
      i++;
      continue;
    }
    if (ch === '"') { state = 'dquote'; i++; continue; }
    if (ch === "'") { state = 'squote'; i++; continue; }
    if (ch === '`') { state = 'template'; i++; continue; }
    if (ch === '/' && nx === '/') { state = 'line-comment'; i += 2; continue; }
    if (ch === '/' && nx === '*') { state = 'block-comment'; i += 2; continue; }
    if (ch === '(') { parenDepth++; i++; continue; }
    if (ch === ')') { if (parenDepth > 0) parenDepth--; i++; continue; }
    if (ch === '{') { braceDepth++; i++; continue; }
    if (ch === '}') {
      if (braceDepth > 0) braceDepth--;
      if (tplBraceStack.length > 0 && tplBraceStack[tplBraceStack.length - 1] === braceDepth) {
        tplBraceStack.pop();
        state = 'template';
      }
      i++;
      continue;
    }
    i++;
  }
  return contexts;
}

function jsAttemptPriorityForContexts(attempt, contexts) {
  if (!contexts || contexts.length === 0) return 5;
  const name = attempt.name || '';
  const p = String(attempt.payload || '');
  let best = 5;
  for (const c of contexts) {
    if (c.kind === 'top') {
      if (name === 'alert-canary') best = Math.min(best, 0);
      else if (name === 'embedded-semi' || name === 'arg-alert') best = Math.min(best, 1);
    } else if (c.kind === 'expr') {
      if (name === 'arg-alert' || name === 'alert-canary') best = Math.min(best, 0);
      else if (name === 'paren-breakout') best = Math.min(best, 1);
      else if (name === 'embedded-semi') best = Math.min(best, 2);
    } else if (c.kind === 'dquote') {
      if (c.inCall && name === 'dquote-call-breakout') best = Math.min(best, 0);
      else if (!c.inCall && name === 'dquote-breakout') best = Math.min(best, 0);
      else if (name === 'dquote-arith-breakout') best = Math.min(best, 1);
      else if (c.inCall && name === 'dquote-call-bs-bypass') best = Math.min(best, 1);
      else if (!c.inCall && name === 'dquote-bs-bypass') best = Math.min(best, 1);
      else if (name === 'dquote-breakout' || name === 'dquote-call-breakout') best = Math.min(best, 2);
      else if (name === 'dquote-bs-bypass' || name === 'dquote-call-bs-bypass') best = Math.min(best, 2);
    } else if (c.kind === 'squote') {
      if (c.inCall && name === 'squote-call-breakout') best = Math.min(best, 0);
      else if (!c.inCall && name === 'squote-breakout') best = Math.min(best, 0);
      else if (name === 'squote-arith-breakout') best = Math.min(best, 1);
      else if (c.inCall && name === 'squote-call-bs-bypass') best = Math.min(best, 1);
      else if (!c.inCall && name === 'squote-bs-bypass') best = Math.min(best, 1);
      else if (name === 'squote-breakout' || name === 'squote-call-breakout') best = Math.min(best, 2);
      else if (name === 'squote-bs-bypass' || name === 'squote-call-bs-bypass') best = Math.min(best, 2);
    } else if (c.kind === 'template') {
      if (name === 'tpl-interp-breakout') best = Math.min(best, 0);
      else if (name === 'tpl-close-breakout') best = Math.min(best, 1);
    } else if (c.kind === 'line-comment') {
      if (p.startsWith('\n')) best = Math.min(best, 0);
    } else if (c.kind === 'block-comment') {
      if (p.startsWith('*/')) best = Math.min(best, 0);
    }
  }
  return best;
}

function prioritizeJsAttempts(attempts, valExpr) {
  if (!Array.isArray(attempts) || attempts.length <= 1 || typeof valExpr !== 'string') {
    return attempts;
  }
  const contexts = classifyJsContexts(valExpr);
  if (contexts.length === 0) return attempts;
  return attempts
    .map((a, idx) => ({ a, idx, prio: jsAttemptPriorityForContexts(a, contexts) }))
    .sort((x, y) => (x.prio - y.prio) || (x.idx - y.idx))
    .map(x => x.a);
}

// Sound check: does `slotNode` provably prevent closing a JS `quote` (`"` or `'`)
// string literal? True iff either:
//   (a) `quote` is strictly forbidden in `slotNode` (e.g. `replace(/"/g, '')` or
//       `not(contains(T, "\""))`) AND `\\` is strictly forbidden (so it cannot
//       escape the closing literal quote to merge two string literals!), OR
//   (b) `slotNode` is a `str.replace_all` chain that escapes `\\` -> `\\\\`
//       BEFORE escaping `quote` -> `\\` + `quote`, with no later replacement
//       re-introducing `\\` or `quote`.
function slotCannotBreakJsString(slotNode, quote, guards) {
  if (slotNode && slotNode.op === 'js.jsonStringifyInner' && quote === '"') {
    // JSON.stringify(str) always escapes `\\` -> `\\\\`, `"` -> `\\"`,
    // `\n` -> `\\n`, `\r` -> `\\r` inside its surrounding `"..."` quotes,
    // so no string input can ever break out of the double-quoted JS literal.
    return true;
  }
  const forbid = forbiddenChars(slotNode, guards);
  if (forbid.has(quote) && forbid.has('\\')) return true;
  if (slotNode && slotNode.op === 'str.replace_all') {
    const ops = [];
    let cur = slotNode;
    while (cur && cur.op === 'str.replace_all' && cur.args.length === 3 &&
           cur.args[1].lit !== undefined && cur.args[1].lit.length > 0 &&
           cur.args[2].lit !== undefined) {
      ops.unshift({ needle: cur.args[1].lit, repl: cur.args[2].lit });
      cur = cur.args[0];
    }
    let bsDoubled = false;
    let quoteEscaped = false;
    for (let i = 0; i < ops.length; i++) {
      const { needle, repl } = ops[i];
      if (needle === '\\' && repl === '\\\\') {
        bsDoubled = true;
        // Re-doubling backslashes after quote escaping would turn `\"` into `\\"`.
        quoteEscaped = false;
      } else if (needle === '\\' && repl.indexOf('\\') < 0 && repl.indexOf(quote) < 0) {
        bsDoubled = true;
      } else if (needle === quote && repl === '\\' + quote && bsDoubled) {
        quoteEscaped = true;
      } else if (needle === quote && repl.indexOf(quote) < 0 && repl.indexOf('\\') < 0) {
        quoteEscaped = true;
      } else {
        if (repl.indexOf('\\') >= 0) bsDoubled = false;
        if (repl.indexOf(quote) >= 0) quoteEscaped = false;
      }
    }
    if (bsDoubled && quoteEscaped) return true;
  }
  return false;
}

// Sound fast-path proof for JS string contexts (mirrors `htmlSlotsProvablyInert`):
// returns true ONLY when every symbolic slot in `valExpr` sits strictly inside
// a `"..."` or `'...'` JS string literal (preceded by an even number of `\\`),
// every slot provably cannot break out of its enclosing quote, and the literal
// template itself does not already execute `alert(1)`.
function jsSlotsProvablyInert(valExpr, pathExpr, exploitName, opts) {
  if (!JS_ORACLE_EXPLOITS.has(exploitName)) return false;
  const valNode = parseSmtTree(valExpr);
  if (!valNode) return false;
  const { templateStr, slotNodes, hasLit } = buildTemplateWithSlots(valNode);
  if (!hasLit || slotNodes.length === 0) return false;
  if (jsCodePocExecutes(templateStr, opts) !== false) return false;

  const contexts = classifyJsContexts(valExpr);
  if (contexts.length !== slotNodes.length) return false;

  const guards = new Map();
  if (pathExpr) collectCharGuards(parseSmtTree(pathExpr), guards);

  for (let i = 0; i < slotNodes.length; i++) {
    const c = contexts[i];
    if (!c || (c.kind !== 'dquote' && c.kind !== 'squote' && c.kind !== 'template')) return false;
    const marker = SLOT_MARKER_PREFIX + i + 'end';
    const pos = templateStr.indexOf(marker);
    if (pos < 0) return false;
    // Count consecutive `\` immediately before the slot in the literal template.
    let bs = 0;
    for (let k = pos - 1; k >= 0 && templateStr[k] === '\\'; k--) bs++;
    if (bs % 2 === 1) return false;
    if (c.kind === 'template') {
      const forbid = forbiddenChars(slotNodes[i], guards);
      const prevCh = pos > 0 ? templateStr[pos - 1] : '';
      const cannotInterp = prevCh === '$' ? forbid.has('{') : (forbid.has('$') || forbid.has('{'));
      if (!(forbid.has('`') && forbid.has('\\') && cannotInterp)) return false;
      continue;
    }
    const quote = c.kind === 'dquote' ? '"' : "'";
    if (!slotCannotBreakJsString(slotNodes[i], quote, guards)) return false;
  }
  return true;
}

module.exports = {
  parseSmtTree,
  segmentAlphabetForbidsPayload,
  payloadCanOccur,
  viableOpaqueSegments,
  singleReplaceSegments,
  replaceAllSegments,
  evalSmtString,
  htmlPocExecutes,
  classifyHtmlContexts,
  htmlSlotsProvablyInert,
  prioritizeHtmlAttempts,
  HTML_ORACLE_EXPLOITS,
  jsCodePocExecutes,
  classifyJsContexts,
  jsSlotsProvablyInert,
  prioritizeJsAttempts,
  JS_ORACLE_EXPLOITS,
};
