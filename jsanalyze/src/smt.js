// smt.js — SMT-LIB v2 formula AST primitives.
//
// Pure functions that build SMT-LIB v2 expressions from
// JavaScript-level operations. Every helper returns a Formula
// record:
//
//   {
//     expr:        string  -- SMT-LIB s-expression
//     sorts:       { [symName]: 'Int' | 'String' | 'Bool' }
//                  -- declarations the formula needs
//     isBool:      boolean -- true iff `expr` is already a Bool
//                              s-expression (no toBool coercion
//                              needed when used in conjunctions)
//     value?:      { kind: 'bool'|'int'|'str', val }
//                  -- present iff fully concrete; used for
//                     compile-time const folding without Z3
//     symName?:    string  -- when this formula IS a single sym,
//                              its name (used by sort upgrade)
//     stringResult?: bool   -- true iff the expression denotes a
//                              String-sorted result (needed by
//                              sort upgrade for cross-comparisons)
//     incompatible?: bool   -- true iff the formula can't be
//                              translated to SMT-LIB cleanly
//                              (sort conflict). Such formulas are
//                              conservatively treated as
//                              satisfiable by the solver layer.
//   }
//
// No module-level state: callers manage their own symbol
// table. The engine's ctx carries `nextSymId` and a
// `regToSym` map so each Opaque value with a source label
// gets exactly one SMT symbol per analysis.
//
// All helpers are total: they accept null operands and
// propagate null where appropriate. They never throw.

'use strict';

// --- Helpers -----------------------------------------------------------

// SMT-LIB quoted symbol name. Z3 accepts pipe-quoted symbols
// containing arbitrary characters except `|` and `\`. Encode
// `~`, `|`, and `\` injectively so ordinary names (like
// `Location.hash_1`) pass through unchanged while arbitrary
// names never collide or break SMT-LIB lexing.
function quoteName(s) {
  const escaped = String(s)
    .replace(/~/g, '~t')
    .replace(/\|/g, '~p')
    .replace(/\\/g, '~b');
  return '|' + escaped + '|';
}

function unquoteName(s) {
  let str = String(s);
  if (str.length >= 2 && str[0] === '|' && str[str.length - 1] === '|') {
    str = str.slice(1, -1);
  }
  return str.replace(/~([tpb])/g, (_, c) => (c === 'p' ? '|' : c === 'b' ? '\\' : '~'));
}

// SMT-LIB v2.6 string literal.
//   * `"` doubles to `""`.
//   * Control chars (< 0x20) and non-ASCII (>= 0x7f) encode as
//     `\u{hex}` per UTF-16 code unit (matching JS `.length` and
//     avoiding embedded NULs or raw newlines).
//   * Literal `\u` sequences escape the backslash as `\u{5c}` so
//     Z3 does not interpret `\u{...}` or `\uHHHH` as escapes.
function quoteString(s) {
  const str = String(s);
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    if (ch === 0x22) {
      out += '""';
    } else if (ch === 0x5c && i + 1 < str.length && str.charCodeAt(i + 1) === 0x75) {
      out += '\\u{5c}';
    } else if (ch < 0x20 || ch >= 0x7f) {
      out += '\\u{' + ch.toString(16) + '}';
    } else {
      out += str[i];
    }
  }
  return out + '"';
}

// Merge two sort tables. Propagates `__conflict` even through
// nested `mergeSorts` calls (since `__conflict` is non-enumerable).
function mergeSorts(a, b) {
  const out = Object.create(null);
  let conflict = !!((a && a.__conflict) || (b && b.__conflict));
  if (a) for (const k in a) out[k] = a[k];
  if (b) for (const k in b) {
    if (out[k] && out[k] !== b[k]) conflict = true;
    out[k] = (out[k] === 'String' || b[k] === 'String') ? 'String' : (out[k] || b[k]);
  }
  if (conflict) Object.defineProperty(out, '__conflict', { value: true });
  return out;
}

// True iff `o` denotes a String-sorted value: a string literal,
// a sym already declared as String, or a string-theory composite
// flagged stringResult.
function isStringSide(o) {
  if (!o) return false;
  if (o.value && o.value.kind === 'str') return true;
  if (o.symName && o.sorts && o.sorts[o.symName] === 'String') return true;
  if (o.stringResult) return true;
  return false;
}

// Effective SMT sort of a Formula: 'Bool' | 'String' | 'Int'.
function sortOf(o) {
  if (!o) return null;
  if (o.isBool) return 'Bool';
  if (isStringSide(o)) return 'String';
  return 'Int';
}

// True iff `o` is a bare symbol still at its default 'Int' sort
// (not yet constrained to 'String' or 'Bool' and not a compound
// expression), so it may be upgraded cleanly to 'String' or 'Bool'.
function isUpgradableBareSym(o) {
  if (!o || !o.symName || o.isBool || o.stringResult || o.incompatible) return false;
  const s = o.sorts && o.sorts[o.symName];
  return !s || s === 'Int';
}

// Build a merged sort map from a list of `{ formula, targetSort }`
// specs, upgrading bare Int-default symbols to `targetSort` without
// spuriously flagging a self-conflict (e.g. `x === x + "a"`).
// Returns `{ sorts, incompatible }`.
function resolveOperandSorts(specs) {
  let sorts = Object.create(null);
  let conflict = false;
  let incompatible = false;

  // Pass 1: merge sorts from non-upgraded operands first so we know
  // every fixed sort constraint before checking upgrades.
  const upgraded = [];
  for (let i = 0; i < specs.length; i++) {
    const { formula: f, targetSort } = specs[i];
    if (!f) { incompatible = true; continue; }
    if (f.incompatible) incompatible = true;
    const cur = sortOf(f);
    if (targetSort && cur !== targetSort) {
      if (isUpgradableBareSym(f)) {
        upgraded.push({ name: f.symName, sort: targetSort });
        continue;
      }
      incompatible = true;
    }
    sorts = mergeSorts(sorts, f.sorts);
    if (sorts.__conflict) conflict = true;
  }

  // Pass 2: install upgraded bare-sym sorts, flagging a conflict
  // only if another operand already fixed that symbol to a
  // different sort.
  for (let i = 0; i < upgraded.length; i++) {
    const { name, sort } = upgraded[i];
    if (sorts[name] && sorts[name] !== sort) {
      conflict = true;
    } else {
      sorts[name] = sort;
    }
  }

  if (conflict) {
    Object.defineProperty(sorts, '__conflict', { value: true });
    incompatible = true;
  }
  return { sorts, incompatible };
}

// Exact JS truthiness of a concrete Formula value record.
function concreteTruthiness(valRec) {
  switch (valRec.kind) {
    case 'bool':   return !!valRec.val;
    case 'int':
    case 'num':    return valRec.val !== 0 && !Number.isNaN(valRec.val);
    case 'str':    return valRec.val !== '';
    case 'null':
    case 'undef':  return false;
    case 'bigint': return valRec.val !== 0n;
    default:       return true;
  }
}

// Coerce a Formula to an SMT-LIB Bool s-expression. Already-Bool
// formulas pass through. Concrete primitives fold to literal
// `true` / `false` using exact JavaScript truthiness (only `""`
// is falsy for strings; `"0"`, `"false"`, etc. are truthy).
// Symbolic strings (both bare syms and composites like
// `(str.substr ...)`) test `(not (= expr ""))`.
function toBool(o) {
  if (!o) return 'true';
  if (o.isBool) return o.expr;
  if (o.value) {
    return concreteTruthiness(o.value) ? 'true' : 'false';
  }
  if (isStringSide(o)) {
    return '(not (= ' + o.expr + ' ""))';
  }
  return '(not (= ' + o.expr + ' 0))';
}

// --- Public formula constructors ---------------------------------------

// mkSym(name, sort) — fresh symbolic variable. Sort defaults to
// 'Int'; pass 'String' explicitly when the caller knows the
// underlying value is a string (e.g. a property whose TypeDB
// readType is 'String'). Later operations may still upgrade
// from Int to String via sort propagation if the caller didn't
// hint, but starting at the right sort lets binary-op formula
// construction pick `str.++` over `+` on the very first use,
// without waiting for an external comparison to drive the
// upgrade. Passing 'Bool' is also accepted; it sets isBool so
// the sym can be used directly in conjunctions.
function mkSym(name, sort) {
  const s = sort || 'Int';
  const sorts = Object.create(null);
  sorts[name] = s;
  const out = {
    expr: quoteName(name),
    sorts,
    isBool: s === 'Bool',
    symName: name,
  };
  if (s === 'String') out.stringResult = true;
  return out;
}

// mkConst(value) — constant primitive. Boolean / integer / string
// literals are folded to their SMT-LIB literal forms. Values with
// no exact Int/String/Bool SMT representation (null, undefined,
// non-integer or non-finite numbers, BigInt, RegExp/objects) are
// tagged `incompatible: true` so concrete-to-concrete folds still
// work while symbolic expressions safely bail out instead of
// sending sort-mismatched or invalid SMT-LIB to Z3.
function mkConst(value) {
  if (typeof value === 'boolean') {
    return {
      expr: value ? 'true' : 'false',
      sorts: Object.create(null),
      isBool: true,
      value: { kind: 'bool', val: value },
    };
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      return {
        expr: '0',
        sorts: Object.create(null),
        isBool: false,
        value: { kind: 'num', val: value },
        incompatible: true,
      };
    }
    const abs = value < 0 ? -value : value;
    const n = value < 0 ? '(- ' + String(abs) + ')' : String(abs);
    return {
      expr: n,
      sorts: Object.create(null),
      isBool: false,
      value: { kind: 'int', val: value },
    };
  }
  if (typeof value === 'string') {
    return {
      expr: quoteString(value),
      sorts: Object.create(null),
      isBool: false,
      value: { kind: 'str', val: value },
      stringResult: true,
    };
  }
  if (value === null) {
    return {
      expr: 'false',
      sorts: Object.create(null),
      isBool: true,
      value: { kind: 'null', val: null },
      incompatible: true,
    };
  }
  if (value === undefined) {
    return {
      expr: 'false',
      sorts: Object.create(null),
      isBool: true,
      value: { kind: 'undef', val: undefined },
      incompatible: true,
    };
  }
  if (typeof value === 'bigint') {
    return {
      expr: '0',
      sorts: Object.create(null),
      isBool: false,
      value: { kind: 'bigint', val: value },
      incompatible: true,
    };
  }
  return {
    expr: 'true',
    sorts: Object.create(null),
    isBool: true,
    value: { kind: 'other', val: value },
    incompatible: true,
  };
}

// mkNot(o) — boolean negation. Concrete fold short-circuits.
function mkNot(o) {
  if (!o) return null;
  if (o.value) return mkConst(!concreteTruthiness(o.value));
  const r = {
    expr: '(not ' + toBool(o) + ')',
    sorts: o.sorts,
    isBool: true,
  };
  if (o.incompatible || (o.sorts && o.sorts.__conflict)) r.incompatible = true;
  return r;
}

// mkAnd(a, b) — conjunction. Either operand being null returns
// the other (so callers can chain `mkAnd(a, mkAnd(b, c))` without
// null-checks). Concrete operands collapse the conjunction and
// identical syntactic clauses deduplicate (`P ∧ P = P`).
function mkAnd(a, b) {
  if (!a) return b;
  if (!b) return a;
  if (a.value) {
    if (concreteTruthiness(a.value)) return b;
    return a.value.kind === 'bool' ? a : mkConst(false);
  }
  if (b.value) {
    if (concreteTruthiness(b.value)) return a;
    return b.value.kind === 'bool' ? b : mkConst(false);
  }
  const sorts = mergeSorts(a.sorts, b.sorts);
  const ta = toBool(a);
  const tb = toBool(b);
  const incompat = !!(a.incompatible || b.incompatible || sorts.__conflict);
  if (!incompat && ta === tb) {
    return { expr: ta, sorts, isBool: true };
  }
  const r = {
    expr: '(and ' + ta + ' ' + tb + ')',
    sorts,
    isBool: true,
  };
  if (incompat) r.incompatible = true;
  return r;
}

// mkOr(a, b) — disjunction. Same null/concrete short-circuits and
// syntactic idempotence (`P ∨ P = P`).
function mkOr(a, b) {
  if (!a) return b;
  if (!b) return a;
  if (a.value) {
    if (concreteTruthiness(a.value)) return a.value.kind === 'bool' ? a : mkConst(true);
    return b;
  }
  if (b.value) {
    if (concreteTruthiness(b.value)) return b.value.kind === 'bool' ? b : mkConst(true);
    return a;
  }
  const sorts = mergeSorts(a.sorts, b.sorts);
  const ta = toBool(a);
  const tb = toBool(b);
  const incompat = !!(a.incompatible || b.incompatible || sorts.__conflict);
  if (!incompat && ta === tb) {
    return { expr: ta, sorts, isBool: true };
  }
  const r = {
    expr: '(or ' + ta + ' ' + tb + ')',
    sorts,
    isBool: true,
  };
  if (incompat) r.incompatible = true;
  return r;
}

// mkCmp(op, l, r) — comparison. Folds fully-concrete operands
// using JavaScript semantics, including the `===`/`!==` strict
// type check. Cross-kind concrete compares are handled correctly
// (e.g. `false === "svg"` folds to false without producing a
// sort-mismatched SMT formula).
function mkCmp(op, l, r) {
  if (!l || !r) return null;
  if (l.value && r.value && l.value.kind !== 'other' && r.value.kind !== 'other') {
    const lv = l.value.val;
    const rv = r.value.val;
    let ok;
    switch (op) {
      case '<':   ok = lv < rv; break;
      case '>':   ok = lv > rv; break;
      case '<=':  ok = lv <= rv; break;
      case '>=':  ok = lv >= rv; break;
      case '==':  ok = lv == rv; break;       // eslint-disable-line eqeqeq
      case '===': ok = lv === rv; break;
      case '!=':  ok = lv != rv; break;       // eslint-disable-line eqeqeq
      case '!==': ok = lv !== rv; break;
      default:    return null;
    }
    return mkConst(ok);
  }

  // Exact SMT-LIB 2 algebraic identity for offset-0 `str.indexof`:
  //   indexOf(s, t, 0) === -1 / < 0 / <= -1  <=>  not(str.contains(s, t))
  //   indexOf(s, t, 0) !== -1 / >= 0 / > -1  <=>  str.contains(s, t)
  // Rewriting directly to `str.contains` avoids Z3's existential offset
  // encoding, which can time out when combined with `str.substr`.
  if (!l.incompatible && !r.incompatible) {
    let io = null;
    let cmpOp = op;
    let numVal = null;
    if (l._indexOfZero && r.value && r.value.kind === 'int') {
      io = l._indexOfZero;
      numVal = r.value.val;
    } else if (r._indexOfZero && l.value && l.value.kind === 'int') {
      io = r._indexOfZero;
      numVal = l.value.val;
      if (op === '<') cmpOp = '>';
      else if (op === '>') cmpOp = '<';
      else if (op === '<=') cmpOp = '>=';
      else if (op === '>=') cmpOp = '<=';
    }
    if (io !== null && numVal !== null) {
      if (((cmpOp === '===' || cmpOp === '==' || cmpOp === '<=') && numVal === -1) ||
          (cmpOp === '<' && numVal === 0)) {
        return mkNot(mkContains(io.haystack, io.needle));
      }
      if (((cmpOp === '!==' || cmpOp === '!=' || cmpOp === '>') && numVal === -1) ||
          (cmpOp === '>=' && numVal === 0)) {
        return mkContains(io.haystack, io.needle);
      }
    }
  }

  const isOrder = (op === '<' || op === '>' || op === '<=' || op === '>=');
  const isEq = (op === '==' || op === '===' || op === '!=' || op === '!==');
  if (!isOrder && !isEq) return null;

  let targetSort;
  if (isOrder) {
    // SMT-LIB `<`, `>`, `<=`, `>=` require Int operands. Comparing
    // Strings or Bools with `<` is not Int-sorted -> incompatible.
    targetSort = 'Int';
  } else {
    const ls = sortOf(l);
    const rs = sortOf(r);
    if (ls === rs) {
      targetSort = ls;
    } else if (isUpgradableBareSym(l) && !isUpgradableBareSym(r)) {
      targetSort = rs;
    } else if (isUpgradableBareSym(r) && !isUpgradableBareSym(l)) {
      targetSort = ls;
    } else {
      // Two fixed incompatible sorts (e.g. String vs Int, String vs Bool).
      targetSort = ls;
    }
  }

  const { sorts, incompatible } = resolveOperandSorts([
    { formula: l, targetSort },
    { formula: r, targetSort },
  ]);

  if (op === '!=' || op === '!==') {
    const rne = {
      expr: '(not (= ' + l.expr + ' ' + r.expr + '))',
      sorts,
      isBool: true,
    };
    if (incompatible) rne.incompatible = true;
    return rne;
  }
  const smtOp = (op === '==' || op === '===') ? '=' : op;
  const re = {
    expr: '(' + smtOp + ' ' + l.expr + ' ' + r.expr + ')',
    sorts,
    isBool: true,
  };
  if (incompatible) re.incompatible = true;
  return re;
}

// Coerce a concrete primitive Formula to its JS string representation
// for `str.++` when concatenated with a string (e.g. `h + 1` -> `h + "1"`).
function coerceConcreteToString(f) {
  if (!f || !f.value) return f;
  if (f.value.kind === 'str') return f;
  if (f.value.kind === 'other' || f.value.kind === 'bigint') return f;
  return mkConst(String(f.value.val));
}

// mkConcat(l, r) — string concatenation via SMT-LIB `str.++`.
// Both folded literal strings collapse to a const; concrete
// primitive non-strings coerce to their JS string literal;
// symbolic non-strings mark the result `incompatible`.
function mkConcat(l, r) {
  if (!l || !r) return null;
  const lc = coerceConcreteToString(l);
  const rc = coerceConcreteToString(r);
  if (lc.value && lc.value.kind === 'str' && rc.value && rc.value.kind === 'str') {
    return mkConst(lc.value.val + rc.value.val);
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: lc, targetSort: 'String' },
    { formula: rc, targetSort: 'String' },
  ]);
  const r2 = {
    expr: '(str.++ ' + lc.expr + ' ' + rc.expr + ')',
    sorts,
    isBool: false,
    stringResult: true,
  };
  if (incompatible) r2.incompatible = true;
  return r2;
}

// mkLength(s) — string length via SMT-LIB `str.len`. Accepts
// bare String/upgradable syms as well as composite String formulas
// like `(str.substr ...)` and `(str.++ ...)`.
function mkLength(s) {
  if (!s) return null;
  if (s.value && s.value.kind === 'str') return mkConst(s.value.val.length);
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
  ]);
  const out = { expr: '(str.len ' + s.expr + ')', sorts, isBool: false };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkContains(haystack, needle) — `str.contains` predicate.
function mkContains(haystack, needle) {
  if (!haystack || !needle) return null;
  if (haystack.value && haystack.value.kind === 'str' &&
      needle.value && needle.value.kind === 'str') {
    return mkConst(haystack.value.val.indexOf(needle.value.val) >= 0);
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: haystack, targetSort: 'String' },
    { formula: needle, targetSort: 'String' },
  ]);
  const out = {
    expr: '(str.contains ' + haystack.expr + ' ' + needle.expr + ')',
    sorts,
    isBool: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkPrefixOf(prefix, full) — `str.prefixof` predicate.
function mkPrefixOf(prefix, full) {
  if (!prefix || !full) return null;
  if (prefix.value && prefix.value.kind === 'str' &&
      full.value && full.value.kind === 'str') {
    return mkConst(full.value.val.indexOf(prefix.value.val) === 0);
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: prefix, targetSort: 'String' },
    { formula: full, targetSort: 'String' },
  ]);
  const out = {
    expr: '(str.prefixof ' + prefix.expr + ' ' + full.expr + ')',
    sorts,
    isBool: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkSuffixOf(suffix, full) — `str.suffixof` predicate.
function mkSuffixOf(suffix, full) {
  if (!suffix || !full) return null;
  if (suffix.value && suffix.value.kind === 'str' &&
      full.value && full.value.kind === 'str') {
    const sv = suffix.value.val;
    const fv = full.value.val;
    return mkConst(fv.length >= sv.length && fv.slice(fv.length - sv.length) === sv);
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: suffix, targetSort: 'String' },
    { formula: full, targetSort: 'String' },
  ]);
  const out = {
    expr: '(str.suffixof ' + suffix.expr + ' ' + full.expr + ')',
    sorts,
    isBool: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkSubstr(s, start, length) — `str.substr`. Matches SMT-LIB v2.6
// semantics (returns "" when start < 0 or length <= 0).
function mkSubstr(s, start, length) {
  if (!s || !start || !length) return null;
  if (s.value && s.value.kind === 'str' &&
      start.value && start.value.kind === 'int' &&
      length.value && length.value.kind === 'int') {
    const sv = s.value.val;
    const a = start.value.val;
    const len = length.value.val;
    if (a < 0 || len <= 0 || a >= sv.length) return mkConst('');
    return mkConst(sv.slice(a, a + len));
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
    { formula: start, targetSort: 'Int' },
    { formula: length, targetSort: 'Int' },
  ]);
  const out = {
    expr: '(str.substr ' + s.expr + ' ' + start.expr + ' ' + length.expr + ')',
    sorts,
    isBool: false,
    stringResult: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkAt(s, i) — `str.at`, single-char substring. JS charAt(i)
// returns '' when i is out of range; Z3 str.at matches.
function mkAt(s, i) {
  if (!s || !i) return null;
  if (s.value && s.value.kind === 'str' &&
      i.value && i.value.kind === 'int') {
    return mkConst(s.value.val.charAt(i.value.val));
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
    { formula: i, targetSort: 'Int' },
  ]);
  const out = {
    expr: '(str.at ' + s.expr + ' ' + i.expr + ')',
    sorts,
    isBool: false,
    stringResult: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkIndexOf(haystack, needle, offset) — `str.indexof`. JS
// indexOf returns -1 when not found; Z3 str.indexof matches for
// non-negative offsets.
function mkIndexOf(haystack, needle, offset) {
  if (!haystack || !needle) return null;
  let off = offset || mkConst(0);
  if (off.value && off.value.kind === 'int' && off.value.val < 0) {
    off = mkConst(0);
  }
  if (haystack.value && haystack.value.kind === 'str' &&
      needle.value && needle.value.kind === 'str' &&
      off.value && off.value.kind === 'int') {
    return mkConst(haystack.value.val.indexOf(needle.value.val, off.value.val));
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: haystack, targetSort: 'String' },
    { formula: needle, targetSort: 'String' },
    { formula: off, targetSort: 'Int' },
  ]);
  const out = {
    expr: '(str.indexof ' + haystack.expr + ' ' + needle.expr + ' ' + off.expr + ')',
    sorts,
    isBool: false,
  };
  if (!incompatible && off.value && off.value.kind === 'int' && off.value.val === 0) {
    out._indexOfZero = { haystack, needle };
  }
  if (incompatible) out.incompatible = true;
  return out;
}

// mkReplace(s, from, to) — `str.replace`. Replaces FIRST match
// only, matching JS's String.prototype.replace(string, string)
// when `to` has no `$` replacement patterns.
function mkReplace(s, from, to) {
  if (!s || !from || !to) return null;
  if (s.value && s.value.kind === 'str' &&
      from.value && from.value.kind === 'str' &&
      to.value && to.value.kind === 'str') {
    const sv = s.value.val, fv = from.value.val, tv = to.value.val;
    const i = sv.indexOf(fv);
    return mkConst(i < 0 ? sv : sv.slice(0, i) + tv + sv.slice(i + fv.length));
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
    { formula: from, targetSort: 'String' },
    { formula: to, targetSort: 'String' },
  ]);
  const out = {
    expr: '(str.replace ' + s.expr + ' ' + from.expr + ' ' + to.expr + ')',
    sorts,
    isBool: false,
    stringResult: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkReplaceAll(s, from, to) — `str.replace_all` (Z3 extension).
// Matches JS String.prototype.replaceAll(string, string) when
// `from` is non-empty and `to` has no `$` patterns.
function mkReplaceAll(s, from, to) {
  if (!s || !from || !to) return null;
  if (s.value && s.value.kind === 'str' &&
      from.value && from.value.kind === 'str' &&
      to.value && to.value.kind === 'str') {
    const fv = from.value.val;
    if (fv === '') return mkConst(s.value.val);
    return mkConst(s.value.val.split(fv).join(to.value.val));
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
    { formula: from, targetSort: 'String' },
    { formula: to, targetSort: 'String' },
  ]);
  const out = {
    expr: '(str.replace_all ' + s.expr + ' ' + from.expr + ' ' + to.expr + ')',
    sorts,
    isBool: false,
    stringResult: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkToLower(s) / mkToUpper(s) — Z3 string-theory extensions.
function mkToLower(s) {
  if (!s) return null;
  if (s.value && s.value.kind === 'str') return mkConst(s.value.val.toLowerCase());
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
  ]);
  const out = {
    expr: '(str.to_lower ' + s.expr + ')',
    sorts,
    isBool: false,
    stringResult: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}
function mkToUpper(s) {
  if (!s) return null;
  if (s.value && s.value.kind === 'str') return mkConst(s.value.val.toUpperCase());
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
  ]);
  const out = {
    expr: '(str.to_upper ' + s.expr + ')',
    sorts,
    isBool: false,
    stringResult: true,
  };
  if (incompatible) out.incompatible = true;
  return out;
}

// mkIte(cond, thenF, elseF) — SMT-LIB `ite`. This is the
// symbolic-heap primitive: when two paths write different
// values into the same heap cell, the merged cell's formula is
// `ite(pathOfA, valueOnA, valueOnB)`, which keeps the causal
// link between the branch that performed the write and the
// value a later read observes.
function mkIte(cond, thenF, elseF) {
  if (!cond || !thenF || !elseF) return null;
  if (cond.value) {
    return concreteTruthiness(cond.value) ? thenF : elseF;
  }
  if (thenF === elseF || (thenF.expr === elseF.expr && sortOf(thenF) === sortOf(elseF) &&
      !thenF.incompatible && !elseF.incompatible)) {
    return thenF;
  }
  if (thenF.value && thenF.value.kind === 'bool' &&
      elseF.value && elseF.value.kind === 'bool') {
    if (thenF.value.val === true && elseF.value.val === false) {
      if (cond.isBool) return cond;
      const out = { expr: toBool(cond), sorts: cond.sorts, isBool: true };
      if (cond.incompatible || (cond.sorts && cond.sorts.__conflict)) out.incompatible = true;
      return out;
    }
    if (thenF.value.val === false && elseF.value.val === true) {
      return mkNot(cond);
    }
  }

  // Determine the common branch sort, upgrading a bare Int-default
  // sym on one branch to match the other branch's fixed sort.
  const ts = sortOf(thenF);
  const es = sortOf(elseF);
  let branchSort;
  if (ts === es) {
    branchSort = ts;
  } else if (isUpgradableBareSym(thenF) && !isUpgradableBareSym(elseF)) {
    branchSort = es;
  } else if (isUpgradableBareSym(elseF) && !isUpgradableBareSym(thenF)) {
    branchSort = ts;
  } else {
    branchSort = ts;
  }

  const { sorts, incompatible } = resolveOperandSorts([
    { formula: cond, targetSort: null },
    { formula: thenF, targetSort: branchSort },
    { formula: elseF, targetSort: branchSort },
  ]);

  const out = {
    expr: '(ite ' + toBool(cond) + ' ' + thenF.expr + ' ' + elseF.expr + ')',
    sorts,
    isBool: branchSort === 'Bool',
  };
  if (branchSort === 'String') out.stringResult = true;
  if (incompatible) out.incompatible = true;
  return out;
}

// mkArith(op, l, r) — integer arithmetic. Supports +, -, *, div, mod.
// Operands must both be Int-sorted; String/Bool → incompatible.
function mkArith(op, l, r) {
  if (!l || !r) return null;
  if (l.value && l.value.kind === 'int' && r.value && r.value.kind === 'int') {
    switch (op) {
      case '+': return mkConst(l.value.val + r.value.val);
      case '-': return mkConst(l.value.val - r.value.val);
      case '*': return mkConst(l.value.val * r.value.val);
      case '/': if (r.value.val !== 0) return mkConst(Math.trunc(l.value.val / r.value.val)); break;
      case '%': if (r.value.val !== 0) return mkConst(l.value.val % r.value.val); break;
    }
  }
  const smtOp = op === '/' ? 'div' : op === '%' ? 'mod' : op;
  if (smtOp !== '+' && smtOp !== '-' && smtOp !== '*' && smtOp !== 'div' && smtOp !== 'mod') {
    return null;
  }
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: l, targetSort: 'Int' },
    { formula: r, targetSort: 'Int' },
  ]);
  const r2 = {
    expr: '(' + smtOp + ' ' + l.expr + ' ' + r.expr + ')',
    sorts,
    isBool: false,
  };
  if (incompatible) r2.incompatible = true;
  return r2;
}

// hasSym(o) — true iff the formula references at least one sym.
// Used by the engine to decide whether SMT can possibly help.
function hasSym(o) {
  if (!o || !o.sorts) return false;
  for (const k in o.sorts) {
    if (k === '__conflict') continue;
    return true;
  }
  return false;
}

// emitDeclarations(formula) — return the SMT-LIB declare-const
// lines a solver needs before asserting `formula`. Used by the
// Z3 driver in Phase D.
function emitDeclarations(formula) {
  if (!formula || !formula.sorts) return '';
  const lines = [];
  for (const k in formula.sorts) {
    if (k === '__conflict') continue;
    lines.push('(declare-const ' + quoteName(k) + ' ' + formula.sorts[k] + ')');
  }
  return lines.join('\n');
}

// --- Canonical SMT-LIB s-expression AST, codecs, prefix/pattern queries & evaluator ---
//
// Single source of truth shared by src/transfer.js, src/z3.js, and consumers
// (eliminates duplicated s-expression parsers across poc-oracle, csp-derive,
// and fetch-trace). Strictly iterative and catch-free.

function decodeSmtEscapes(raw) {
  if (raw.indexOf('\\u') < 0) return raw;
  return raw.replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (m, hex) => {
    const cp = parseInt(hex, 16);
    return cp <= 0x10FFFF ? String.fromCodePoint(cp) : m;
  });
}

function parseSmtStringLit(tok) {
  if (typeof tok !== 'string' || tok.length < 2 || tok[0] !== '"' || tok[tok.length - 1] !== '"') {
    return null;
  }
  let out = '';
  for (let i = 1; i < tok.length - 1; i++) {
    const ch = tok[i];
    if (ch === '"' && i + 1 < tok.length - 1 && tok[i + 1] === '"') {
      out += '"';
      i++;
      continue;
    }
    if (ch === '\\' && tok[i + 1] === 'u' && tok[i + 2] === '{') {
      const end = tok.indexOf('}', i + 3);
      if (end > i + 3 && end < tok.length - 1) {
        const cp = parseInt(tok.slice(i + 3, end), 16);
        if (Number.isFinite(cp) && cp >= 0 && cp <= 0x10FFFF) {
          out += String.fromCodePoint(cp);
          i = end;
          continue;
        }
      }
    }
    out += ch;
  }
  return out;
}

// Read one balanced SMT-LIB s-expression starting at `start` (skipping leading
// spaces, doubled quotes inside `"..."`, and `|...|` quoted symbols).
function readSmtSexp(str, start) {
  let i = start;
  while (i < str.length && (str[i] === ' ' || str[i] === '\n' || str[i] === '\t' || str[i] === '\r')) i++;
  if (i >= str.length) return null;
  const s = i;
  const ch = str[i];
  if (ch === '"') {
    i++;
    while (i < str.length) {
      if (str[i] === '"') {
        if (i + 1 < str.length && str[i + 1] === '"') { i += 2; continue; }
        i++;
        return { expr: str.slice(s, i), next: i };
      }
      i++;
    }
    return null;
  }
  if (ch === '|') {
    i++;
    while (i < str.length && str[i] !== '|') i++;
    if (i >= str.length) return null;
    i++;
    return { expr: str.slice(s, i), next: i };
  }
  if (ch === '(') {
    let depth = 0;
    while (i < str.length) {
      const c = str[i];
      if (c === '"') {
        i++;
        while (i < str.length) {
          if (str[i] === '"') {
            if (i + 1 < str.length && str[i + 1] === '"') { i += 2; continue; }
            i++;
            break;
          }
          i++;
        }
        continue;
      }
      if (c === '|') {
        i++;
        while (i < str.length && str[i] !== '|') i++;
        if (i < str.length) i++;
        continue;
      }
      if (c === '(') depth++;
      else if (c === ')') {
        depth--;
        if (depth === 0) {
          i++;
          return { expr: str.slice(s, i), next: i };
        }
      }
      i++;
    }
    return null;
  }
  while (i < str.length && str[i] !== ' ' && str[i] !== ')' && str[i] !== '(' &&
         str[i] !== '\n' && str[i] !== '\t' && str[i] !== '\r') i++;
  return { expr: str.slice(s, i), next: i };
}

const _smtTreeCache = new Map();

// Strictly iterative SMT-LIB s-expression AST parser.
// Returns `{ lit } | { int } | { bool } | { sym } | { op, args }` or null.
function parseSmtExpr(expr) {
  if (typeof expr !== 'string') return null;
  if (_smtTreeCache.has(expr)) return _smtTreeCache.get(expr);

  const n = expr.length;
  let i = 0;
  const skipWs = () => {
    while (i < n && (expr[i] === ' ' || expr[i] === '\n' || expr[i] === '\t' || expr[i] === '\r')) i++;
  };

  const frames = [];
  let root = null;
  let ok = true;

  const pushVal = (val) => {
    if (frames.length === 0) {
      if (root !== null) { ok = false; return; }
      root = val;
    } else {
      frames[frames.length - 1].args.push(val);
    }
  };

  while (ok) {
    skipWs();
    if (i >= n) break;
    const ch = expr[i];
    if (ch === ')') {
      if (frames.length === 0) { ok = false; break; }
      const done = frames.pop();
      i++;
      pushVal(done);
      continue;
    }
    if (ch === '(') {
      i++;
      skipWs();
      if (i >= n || expr[i] === '(' || expr[i] === ')') { ok = false; break; }
      let op = '';
      while (i < n && expr[i] !== ' ' && expr[i] !== ')' && expr[i] !== '(' &&
             expr[i] !== '\n' && expr[i] !== '\t' && expr[i] !== '\r') {
        op += expr[i++];
      }
      frames.push({ op, args: [] });
      continue;
    }
    if (ch === '"') {
      i++;
      let out = '';
      let closed = false;
      while (i < n) {
        if (expr[i] === '"') {
          if (i + 1 < n && expr[i + 1] === '"') { out += '"'; i += 2; continue; }
          i++;
          closed = true;
          break;
        }
        out += expr[i++];
      }
      if (!closed) { ok = false; break; }
      pushVal({ lit: decodeSmtEscapes(out) });
      continue;
    }
    if (ch === '|') {
      const end = expr.indexOf('|', i + 1);
      if (end < 0) { ok = false; break; }
      pushVal({ sym: expr.slice(i + 1, end), piped: true });
      i = end + 1;
      continue;
    }
    let j = i;
    while (j < n && expr[j] !== ' ' && expr[j] !== ')' && expr[j] !== '(' &&
           expr[j] !== '\n' && expr[j] !== '\t' && expr[j] !== '\r') j++;
    const atom = expr.slice(i, j);
    i = j;
    if (/^\d+$/.test(atom)) pushVal({ int: Number(atom) });
    else if (atom === 'true' || atom === 'false') pushVal({ bool: atom === 'true' });
    else pushVal({ sym: atom });
  }

  const parsed = (ok && frames.length === 0 && root !== null) ? root : null;
  if (_smtTreeCache.size > 512) _smtTreeCache.clear();
  _smtTreeCache.set(expr, parsed);
  return parsed;
}

function nodeKey(root) {
  if (!root) return '';
  const stack = [root];
  const out = [];
  while (stack.length > 0) {
    const item = stack.pop();
    if (typeof item === 'string') { out.push(item); continue; }
    if (!item) continue;
    if (item.lit !== undefined) { out.push(JSON.stringify(item.lit)); continue; }
    if (item.int !== undefined) { out.push(String(item.int)); continue; }
    if (item.bool !== undefined) { out.push(String(item.bool)); continue; }
    if (item.sym !== undefined) { out.push('|' + item.sym + '|'); continue; }
    out.push('(' + item.op);
    stack.push(')');
    for (let i = item.args.length - 1; i >= 0; i--) {
      stack.push(item.args[i]);
      stack.push(' ');
    }
  }
  return out.join('');
}

// Extract the leading static string literal prefix of an SMT string expression
// before the first symbolic operand (iteratively walking `str.++` trees).
function extractStaticPrefix(expr) {
  const root = parseSmtExpr(expr);
  if (!root) return '';
  const stack = [root];
  let prefix = '';
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) break;
    if (n.lit !== undefined) { prefix += n.lit; continue; }
    if (n.op === 'str.++' && Array.isArray(n.args)) {
      for (let i = n.args.length - 1; i >= 0; i--) stack.push(n.args[i]);
      continue;
    }
    break;
  }
  return prefix;
}

// Render an SMT `str.++` tree as a human-readable URL/endpoint pattern with
// `<*>` placeholders for symbolic segments (used by fetch-trace).
function extractConcatPattern(expr) {
  const root = parseSmtExpr(expr);
  if (!root) return null;
  const parts = [];
  let hasLit = false;
  const stack = [root];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.lit !== undefined) {
      if (n.lit.length > 0) {
        hasLit = true;
        parts.push(n.lit);
      }
      continue;
    }
    if (n.op === 'str.++' && Array.isArray(n.args)) {
      for (let i = n.args.length - 1; i >= 0; i--) stack.push(n.args[i]);
      continue;
    }
    if (parts.length === 0 || parts[parts.length - 1] !== '<*>') {
      parts.push('<*>');
    }
  }
  return hasLit ? parts.join('') : null;
}

// --- Catch-free JS string codecs (shared by evalSmtString & src/z3.js) ---

const _B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const _B64_DEC = (() => {
  const t = new Int8Array(128).fill(-1);
  for (let i = 0; i < _B64_CHARS.length; i++) t[_B64_CHARS.charCodeAt(i)] = i;
  return t;
})();

function encodeBase64Latin1(raw) {
  if (typeof raw !== 'string') return null;
  let out = '';
  for (let i = 0; i < raw.length; i += 3) {
    const b0 = raw.charCodeAt(i);
    if (b0 > 255) return null;
    const has1 = i + 1 < raw.length;
    const has2 = i + 2 < raw.length;
    const b1 = has1 ? raw.charCodeAt(i + 1) : 0;
    const b2 = has2 ? raw.charCodeAt(i + 2) : 0;
    if (b1 > 255 || b2 > 255) return null;
    out += _B64_CHARS[b0 >> 2];
    out += _B64_CHARS[((b0 & 3) << 4) | (b1 >> 4)];
    out += has1 ? _B64_CHARS[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += has2 ? _B64_CHARS[b2 & 63] : '=';
  }
  return out;
}

function decodeBase64Latin1(raw) {
  if (typeof raw !== 'string') return null;
  const s = raw.replace(/[\t\n\f\r ]+/g, '');
  if (s.length % 4 === 1) return null;
  let clean = s;
  if (clean.endsWith('==')) clean = clean.slice(0, -2);
  else if (clean.endsWith('=')) clean = clean.slice(0, -1);
  if (clean.indexOf('=') >= 0) return null;
  let out = '';
  let buf = 0;
  let bits = 0;
  for (let i = 0; i < clean.length; i++) {
    const cc = clean.charCodeAt(i);
    if (cc >= 128) return null;
    const v = _B64_DEC[cc];
    if (v < 0) return null;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += String.fromCharCode((buf >> bits) & 0xff);
    }
  }
  return out;
}

function _hexVal(cc) {
  if (cc >= 48 && cc <= 57) return cc - 48;
  if (cc >= 65 && cc <= 70) return cc - 55;
  if (cc >= 97 && cc <= 102) return cc - 87;
  return -1;
}

function _hasLoneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xD800 && c <= 0xDBFF) {
      if (i + 1 >= s.length) return true;
      const nx = s.charCodeAt(i + 1);
      if (nx < 0xDC00 || nx > 0xDFFF) return true;
      i++;
    } else if (c >= 0xDC00 && c <= 0xDFFF) {
      return true;
    }
  }
  return false;
}

function encodePercentUtf8(raw, isUri) {
  if (typeof raw !== 'string' || _hasLoneSurrogate(raw)) return null;
  return isUri ? encodeURI(raw) : encodeURIComponent(raw);
}

const _URI_RESERVED = ';/?:@&=+$,#';

// Catch-free strict UTF-8 percent decoder (matches JS decodeURIComponent / decodeURI).
function decodePercentUtf8(raw, isUri) {
  if (typeof raw !== 'string') return null;
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) !== 37) {
      out += raw[i];
      continue;
    }
    if (i + 2 >= raw.length) return null;
    const h1 = _hexVal(raw.charCodeAt(i + 1));
    const h2 = _hexVal(raw.charCodeAt(i + 2));
    if (h1 < 0 || h2 < 0) return null;
    const b0 = (h1 << 4) | h2;
    if (b0 < 0x80) {
      const ch = String.fromCharCode(b0);
      if (isUri && _URI_RESERVED.indexOf(ch) !== -1) {
        out += raw.slice(i, i + 3);
      } else {
        out += ch;
      }
      i += 2;
      continue;
    }
    let count = 0;
    let cp = 0;
    let minCp = 0;
    if ((b0 & 0xE0) === 0xC0) { count = 2; cp = b0 & 0x1F; minCp = 0x80; }
    else if ((b0 & 0xF0) === 0xE0) { count = 3; cp = b0 & 0x0F; minCp = 0x800; }
    else if ((b0 & 0xF8) === 0xF0) { count = 4; cp = b0 & 0x07; minCp = 0x10000; }
    else return null;
    if (i + count * 3 - 1 >= raw.length) return null;
    for (let k = 1; k < count; k++) {
      const off = i + k * 3;
      if (raw.charCodeAt(off) !== 37) return null;
      const a = _hexVal(raw.charCodeAt(off + 1));
      const b = _hexVal(raw.charCodeAt(off + 2));
      if (a < 0 || b < 0) return null;
      const bk = (a << 4) | b;
      if ((bk & 0xC0) !== 0x80) return null;
      cp = (cp << 6) | (bk & 0x3F);
    }
    if (cp < minCp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return null;
    out += String.fromCodePoint(cp);
    i += count * 3 - 1;
  }
  return out;
}

// Catch-free JSON string body parser + exact round-trip check for `js.jsonStringifyInner`.
function decodeJsonStringInner(raw) {
  if (typeof raw !== 'string') return null;
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const cc = raw.charCodeAt(i);
    if (cc < 0x20 || cc === 0x22) return null; // unescaped control char or `"`
    if (cc !== 0x5c) {
      out += raw[i];
      continue;
    }
    if (i + 1 >= raw.length) return null;
    const nx = raw[++i];
    if (nx === '"' || nx === '\\' || nx === '/') { out += nx; continue; }
    if (nx === 'b') { out += '\b'; continue; }
    if (nx === 'f') { out += '\f'; continue; }
    if (nx === 'n') { out += '\n'; continue; }
    if (nx === 'r') { out += '\r'; continue; }
    if (nx === 't') { out += '\t'; continue; }
    if (nx === 'u') {
      if (i + 4 >= raw.length) return null;
      let code = 0;
      for (let k = 1; k <= 4; k++) {
        const hv = _hexVal(raw.charCodeAt(i + k));
        if (hv < 0) return null;
        code = (code << 4) | hv;
      }
      out += String.fromCharCode(code);
      i += 4;
      continue;
    }
    return null;
  }
  if (JSON.stringify(out).slice(1, -1) !== raw) return null;
  return out;
}

const _EVAL_UNSUPPORTED = Symbol('smt-eval-unsupported');

// Strictly iterative concrete SMT expression evaluator under `witness`.
function evalSmtString(expr, witness) {
  if (!witness || typeof witness !== 'object') return null;
  const root = parseSmtExpr(expr);
  if (!root) return null;

  const stack = [{ node: root, idx: 0, vals: null }];
  let lastVal = _EVAL_UNSUPPORTED;

  while (stack.length > 0) {
    const f = stack[stack.length - 1];
    const n = f.node;
    if (!n) { lastVal = _EVAL_UNSUPPORTED; stack.pop(); continue; }
    if (n.lit !== undefined) { lastVal = n.lit; stack.pop(); continue; }
    if (n.int !== undefined) { lastVal = n.int; stack.pop(); continue; }
    if (n.bool !== undefined) { lastVal = n.bool; stack.pop(); continue; }
    if (n.sym !== undefined) {
      lastVal = Object.prototype.hasOwnProperty.call(witness, n.sym) ? witness[n.sym] : _EVAL_UNSUPPORTED;
      stack.pop();
      continue;
    }
    if (!f.vals) f.vals = [];
    if (f.idx > 0) {
      if (lastVal === _EVAL_UNSUPPORTED) {
        stack.pop();
        continue;
      }
      f.vals.push(lastVal);
    }
    if (f.idx < n.args.length) {
      const child = n.args[f.idx++];
      stack.push({ node: child, idx: 0, vals: null });
      continue;
    }
    stack.pop();
    const args = f.vals;
    const str = (k) => typeof args[k] === 'string';
    const num = (k) => typeof args[k] === 'number';
    let res = _EVAL_UNSUPPORTED;
    switch (n.op) {
      case 'str.++':
        res = args.every(x => typeof x === 'string') ? args.join('') : _EVAL_UNSUPPORTED;
        break;
      case 'str.substr':
        if (str(0) && num(1) && num(2)) {
          res = (args[1] < 0 || args[2] <= 0 || args[1] >= args[0].length)
            ? ''
            : args[0].slice(args[1], args[1] + args[2]);
        }
        break;
      case 'str.at':
        if (str(0) && num(1)) {
          res = (args[1] < 0 || args[1] >= args[0].length) ? '' : args[0][args[1]];
        }
        break;
      case 'str.len':
        res = str(0) ? args[0].length : _EVAL_UNSUPPORTED;
        break;
      case 'str.replace':
        if (str(0) && str(1) && str(2)) {
          if (args[1] === '') res = args[2] + args[0];
          else {
            const p = args[0].indexOf(args[1]);
            res = p < 0 ? args[0] : args[0].slice(0, p) + args[2] + args[0].slice(p + args[1].length);
          }
        }
        break;
      case 'str.replace_all':
        if (str(0) && str(1) && str(2)) {
          res = args[1] === '' ? args[0] : args[0].split(args[1]).join(args[2]);
        }
        break;
      case 'str.indexof':
        if (str(0) && str(1) && num(2)) {
          res = (args[2] < 0 || args[2] > args[0].length) ? -1 : args[0].indexOf(args[1], args[2]);
        }
        break;
      case 'str.contains': res = (str(0) && str(1)) ? args[0].indexOf(args[1]) >= 0 : _EVAL_UNSUPPORTED; break;
      case 'str.prefixof': res = (str(0) && str(1)) ? args[1].startsWith(args[0]) : _EVAL_UNSUPPORTED; break;
      case 'str.suffixof': res = (str(0) && str(1)) ? args[1].endsWith(args[0]) : _EVAL_UNSUPPORTED; break;
      case '+': res = args.every(x => typeof x === 'number') ? args.reduce((a, b) => a + b, 0) : _EVAL_UNSUPPORTED; break;
      case '-':
        if (args.length === 1 && num(0)) res = -args[0];
        else if (args.length === 2 && num(0) && num(1)) res = args[0] - args[1];
        break;
      case '*': res = args.every(x => typeof x === 'number') ? args.reduce((a, b) => a * b, 1) : _EVAL_UNSUPPORTED; break;
      case '=': res = args.length === 2 ? args[0] === args[1] : _EVAL_UNSUPPORTED; break;
      case '<': res = (num(0) && num(1)) ? args[0] < args[1] : _EVAL_UNSUPPORTED; break;
      case '<=': res = (num(0) && num(1)) ? args[0] <= args[1] : _EVAL_UNSUPPORTED; break;
      case '>': res = (num(0) && num(1)) ? args[0] > args[1] : _EVAL_UNSUPPORTED; break;
      case '>=': res = (num(0) && num(1)) ? args[0] >= args[1] : _EVAL_UNSUPPORTED; break;
      case 'not': res = typeof args[0] === 'boolean' ? !args[0] : _EVAL_UNSUPPORTED; break;
      case 'and': res = args.every(x => typeof x === 'boolean') ? args.every(Boolean) : _EVAL_UNSUPPORTED; break;
      case 'or': res = args.every(x => typeof x === 'boolean') ? args.some(Boolean) : _EVAL_UNSUPPORTED; break;
      case '=>': res = (typeof args[0] === 'boolean' && typeof args[1] === 'boolean') ? (!args[0] || args[1]) : _EVAL_UNSUPPORTED; break;
      case 'ite': res = typeof args[0] === 'boolean' ? (args[0] ? args[1] : args[2]) : _EVAL_UNSUPPORTED; break;
      case 'div': res = (num(0) && num(1) && args[1] !== 0) ? Math.floor(args[0] / args[1]) : _EVAL_UNSUPPORTED; break;
      case 'mod': res = (num(0) && num(1) && args[1] !== 0) ? (((args[0] % args[1]) + Math.abs(args[1])) % Math.abs(args[1])) : _EVAL_UNSUPPORTED; break;
      case 'str.to_lower':
      case 'js.toLowerCase': res = str(0) ? args[0].toLowerCase() : _EVAL_UNSUPPORTED; break;
      case 'str.to_upper':
      case 'js.toUpperCase': res = str(0) ? args[0].toUpperCase() : _EVAL_UNSUPPORTED; break;
      case 'js.trim': res = str(0) ? args[0].trim() : _EVAL_UNSUPPORTED; break;
      case 'js.trimStart': res = str(0) ? args[0].trimStart() : _EVAL_UNSUPPORTED; break;
      case 'js.trimEnd': res = str(0) ? args[0].trimEnd() : _EVAL_UNSUPPORTED; break;
      case 'js.decodeURIComponent': {
        const d = str(0) ? decodePercentUtf8(args[0], false) : null;
        res = d !== null ? d : _EVAL_UNSUPPORTED;
        break;
      }
      case 'js.decodeURI': {
        const d = str(0) ? decodePercentUtf8(args[0], true) : null;
        res = d !== null ? d : _EVAL_UNSUPPORTED;
        break;
      }
      case 'js.encodeURIComponent': {
        const e = str(0) ? encodePercentUtf8(args[0], false) : null;
        res = e !== null ? e : _EVAL_UNSUPPORTED;
        break;
      }
      case 'js.encodeURI': {
        const e = str(0) ? encodePercentUtf8(args[0], true) : null;
        res = e !== null ? e : _EVAL_UNSUPPORTED;
        break;
      }
      case 'js.jsonStringifyInner':
        res = str(0) ? JSON.stringify(args[0]).slice(1, -1) : _EVAL_UNSUPPORTED;
        break;
      case 'js.atob': {
        const b = str(0) ? decodeBase64Latin1(args[0]) : null;
        res = b !== null ? b : _EVAL_UNSUPPORTED;
        break;
      }
      default:
        res = _EVAL_UNSUPPORTED;
        break;
    }
    lastVal = res;
  }

  return typeof lastVal === 'string' ? lastVal : null;
}

// Strictly iterative serializer converting an SMT AST node back to SMT-LIB.
function serializeSmtAst(root) {
  if (!root) return '';
  const stack = [root];
  const out = [];
  while (stack.length > 0) {
    const item = stack.pop();
    if (typeof item === 'string') { out.push(item); continue; }
    if (!item) continue;
    if (item.lit !== undefined) { out.push(quoteString(item.lit)); continue; }
    if (item.int !== undefined) {
      out.push(item.int < 0 ? '(- ' + (-item.int) + ')' : String(item.int));
      continue;
    }
    if (item.bool !== undefined) { out.push(item.bool ? 'true' : 'false'); continue; }
    if (item.sym !== undefined) {
      out.push(item.piped ? '|' + item.sym + '|' : item.sym);
      continue;
    }
    out.push('(' + item.op);
    stack.push(')');
    for (let i = item.args.length - 1; i >= 0; i--) {
      stack.push(item.args[i]);
      stack.push(' ');
    }
  }
  return out.join('');
}

// Strictly iterative bottom-up AST rewriter. `visitor(node)` is called on each
// node after its children have been rewritten and returns a replacement node
// (or the same node).
function rewriteSmtAst(root, visitor) {
  if (!root) return null;
  const stack = [{ node: root, idx: 0, args: null, changed: false }];
  let lastVal = null;
  while (stack.length > 0) {
    const f = stack[stack.length - 1];
    const n = f.node;
    if (!n || !Array.isArray(n.args)) {
      stack.pop();
      lastVal = visitor(n);
      continue;
    }
    if (!f.args) f.args = new Array(n.args.length);
    if (f.idx > 0) {
      const prevIdx = f.idx - 1;
      f.args[prevIdx] = lastVal;
      if (lastVal !== n.args[prevIdx]) f.changed = true;
    }
    if (f.idx < n.args.length) {
      const child = n.args[f.idx++];
      stack.push({ node: child, idx: 0, args: null, changed: false });
      continue;
    }
    stack.pop();
    const nextNode = f.changed ? { op: n.op, args: f.args } : n;
    lastVal = visitor(nextNode);
  }
  return lastVal;
}

// AST-based no-op reduction for `(str.replace_all INNER NEEDLE REPL)`:
// replaces each call bottom-up with `INNER` and collects the sound guard
// `(not (str.contains INNER NEEDLE))`.
function reduceReplaceAllNoOp(formula) {
  if (!formula || typeof formula.expr !== 'string' ||
      formula.expr.indexOf('(str.replace_all ') === -1) {
    return { formula, guards: [] };
  }
  const root = parseSmtExpr(formula.expr);
  if (!root) return { formula, guards: [] };
  const guards = [];
  const seen = new Set();
  const rewritten = rewriteSmtAst(root, (n) => {
    if (n && n.op === 'str.replace_all' && Array.isArray(n.args) && n.args.length === 3) {
      const innerStr = serializeSmtAst(n.args[0]);
      const needleStr = serializeSmtAst(n.args[1]);
      const guard = '(not (str.contains ' + innerStr + ' ' + needleStr + '))';
      if (!seen.has(guard)) {
        seen.add(guard);
        guards.push(guard);
      }
      return n.args[0];
    }
    return n;
  });
  if (guards.length === 0) return { formula, guards };
  return {
    formula: {
      expr: serializeSmtAst(rewritten),
      sorts: formula.sorts,
      isBool: formula.isBool,
      stringResult: formula.stringResult,
    },
    guards,
  };
}

// Sound AST check: if `expr` is a direct `(str.replace_all ...)` chain where an
// inner replacement eliminates a single character `c` present in `payload` and
// no outer replacement re-introduces `c`, then `payload` is provably UNSAT.
function replaceAllEliminatesSubstr(expr, payload) {
  if (typeof expr !== 'string' || typeof payload !== 'string' || !payload ||
      expr.indexOf('(str.replace_all ') === -1) {
    return false;
  }
  let cur = parseSmtExpr(expr);
  const outerRepls = [];
  while (cur && cur.op === 'str.replace_all' && Array.isArray(cur.args) && cur.args.length === 3) {
    const needle = cur.args[1] && cur.args[1].lit !== undefined ? cur.args[1].lit : null;
    const repl = cur.args[2] && cur.args[2].lit !== undefined ? cur.args[2].lit : null;
    if (needle === null || repl === null) break;
    if (needle.length === 1 &&
        repl.indexOf(needle) === -1 &&
        payload.indexOf(needle) !== -1 &&
        outerRepls.every(r => r.indexOf(needle) === -1)) {
      return true;
    }
    outerRepls.push(repl);
    cur = cur.args[0];
  }
  return false;
}

// Sound iterative AST check: inspect top-level conjuncts of `basePath` for
// `(not (str.contains valExpr lit))` or De Morgan `(not (or ... (str.contains valExpr lit) ...))`.
function pathForbidsPayloadSubstr(basePath, valExpr, payload) {
  if (!basePath || typeof basePath.expr !== 'string' ||
      typeof valExpr !== 'string' || typeof payload !== 'string' || !payload) {
    return false;
  }
  const pathRoot = parseSmtExpr(basePath.expr);
  const valRoot = parseSmtExpr(valExpr);
  if (!pathRoot || !valRoot) return false;
  const targetKey = nodeKey(valRoot);
  const targetLowerKey = nodeKey({ op: 'js.toLowerCase', args: [valRoot] });
  const payloadLower = payload.toLowerCase();

  const conjStack = [pathRoot];
  while (conjStack.length > 0) {
    const c = conjStack.pop();
    if (!c) continue;
    if (c.op === 'and' && Array.isArray(c.args)) {
      for (let i = 0; i < c.args.length; i++) conjStack.push(c.args[i]);
      continue;
    }
    if (c.op === 'not' && Array.isArray(c.args) && c.args.length === 1) {
      const negStack = [c.args[0]];
      while (negStack.length > 0) {
        const t = negStack.pop();
        if (!t) continue;
        if (t.op === 'or' && Array.isArray(t.args)) {
          for (let i = 0; i < t.args.length; i++) negStack.push(t.args[i]);
          continue;
        }
        if (t.op === 'str.contains' && Array.isArray(t.args) && t.args.length === 2 &&
            t.args[1] && typeof t.args[1].lit === 'string' && t.args[1].lit.length > 0) {
          const hayKey = nodeKey(t.args[0]);
          const lit = t.args[1].lit;
          if (hayKey === targetKey && payload.indexOf(lit) !== -1) return true;
          if (hayKey === targetLowerKey && lit === lit.toLowerCase() &&
              payloadLower.indexOf(lit) !== -1) return true;
        }
      }
    }
  }
  return false;
}

module.exports = {
  mkSym, mkConst, mkNot, mkAnd, mkOr, mkCmp,
  mkConcat, mkLength, mkContains, mkPrefixOf, mkSuffixOf, mkSubstr,
  mkAt, mkIndexOf, mkReplace, mkReplaceAll, mkToLower, mkToUpper,
  mkArith, mkIte,
  hasSym, emitDeclarations,
  // Canonical SMT-LIB AST, rewriters, prefix/pattern queries, catch-free codecs & evaluator
  parseSmtExpr, serializeSmtAst, rewriteSmtAst, nodeKey, readSmtSexp, parseSmtStringLit,
  extractStaticPrefix, extractConcatPattern, evalSmtString,
  reduceReplaceAllNoOp, replaceAllEliminatesSubstr, pathForbidsPayloadSubstr,
  encodeBase64Latin1, decodeBase64Latin1,
  encodePercentUtf8, decodePercentUtf8, decodeJsonStringInner,
  // Internals exposed for tests
  _internals: { quoteName, unquoteName, quoteString, mergeSorts, toBool, isStringSide, sortOf },
};
