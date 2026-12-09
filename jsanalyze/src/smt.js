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

module.exports = {
  mkSym, mkConst, mkNot, mkAnd, mkOr, mkCmp,
  mkConcat, mkLength, mkContains, mkPrefixOf, mkSuffixOf, mkSubstr,
  mkAt, mkIndexOf, mkReplace, mkReplaceAll, mkToLower, mkToUpper,
  mkArith, mkIte,
  hasSym, emitDeclarations,
  // Internals exposed for tests
  _internals: { quoteName, unquoteName, quoteString, mergeSorts, toBool, isStringSide, sortOf },
};
