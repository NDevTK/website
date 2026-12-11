// smt.js — AST-first SMT-LIB v2 formula primitives.
//
// Every constructor builds an immutable structural AST node (`.ast`) and
// exposes `.expr` via a lazy, memoized enumerable getter serialized by
// `serializeSmtAst` — avoiding intermediate string concatenation during
// analysis and eliminating re-parsing in AST rewriters & evaluators.
//
// Formula shape:
//   {
//     ast:         SmtAst  -- { lit } | { int } | { bool } | { sym, piped? } | { op, args }
//     expr:        string  -- lazy cached SMT-LIB s-expression
//     sorts:       { [symName]: 'Int' | 'String' | 'Bool' }
//     isBool:      boolean
//     value?:      { kind: 'bool'|'int'|'str'|..., val }
//     symName?:    string
//     stringResult?: bool
//     incompatible?: bool
//   }
//
// All helpers are total, iterative, and catch-free.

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

const _AST_TRUE  = Object.freeze({ bool: true });
const _AST_FALSE = Object.freeze({ bool: false });
const _AST_ZERO  = Object.freeze({ int: 0 });
const _AST_EMPTY = Object.freeze({ lit: '' });

// Extract the AST of a Formula (O(1) when constructed AST-first) or parse a
// raw SMT-LIB string / legacy `{ expr }` object.
function astOf(f) {
  if (!f) return null;
  if (typeof f === 'string') return parseSmtExpr(f);
  if (f.ast) return f.ast;
  if (typeof f.expr === 'string') return parseSmtExpr(f.expr);
  return null;
}

// Structural AST equality (strictly iterative).
function astEquals(a, b) {
  if (a === b) return true;
  if (!a || !b) return false;
  const stack = [[a, b]];
  while (stack.length > 0) {
    const [x, y] = stack.pop();
    if (x === y) continue;
    if (!x || !y) return false;
    if (x.lit !== undefined || y.lit !== undefined) {
      if (x.lit !== y.lit) return false;
      continue;
    }
    if (x.int !== undefined || y.int !== undefined) {
      if (x.int !== y.int) return false;
      continue;
    }
    if (x.bool !== undefined || y.bool !== undefined) {
      if (x.bool !== y.bool) return false;
      continue;
    }
    if (x.sym !== undefined || y.sym !== undefined) {
      if (x.sym !== y.sym || !!x.piped !== !!y.piped) return false;
      continue;
    }
    if (x.op !== y.op || !Array.isArray(x.args) || !Array.isArray(y.args) ||
        x.args.length !== y.args.length) {
      return false;
    }
    for (let i = 0; i < x.args.length; i++) stack.push([x.args[i], y.args[i]]);
  }
  return true;
}

// Construct a Formula record backed by an AST node with a lazy, memoized
// enumerable `.expr` getter.
function _mkFormula(ast, sorts, isBool, extra) {
  const out = {
    ast,
    sorts,
    isBool: !!isBool,
  };
  if (extra) {
    if (extra.value !== undefined) out.value = extra.value;
    if (extra.symName !== undefined) out.symName = extra.symName;
    if (extra.stringResult) out.stringResult = true;
    if (extra.incompatible) out.incompatible = true;
    if (extra._indexOfZero) out._indexOfZero = extra._indexOfZero;
  }
  Object.defineProperty(out, 'expr', {
    enumerable: true,
    configurable: true,
    get() {
      const s = serializeSmtAst(ast);
      Object.defineProperty(this, 'expr', {
        value: s,
        enumerable: true,
        configurable: true,
        writable: true,
      });
      return s;
    },
  });
  return out;
}

function toBoolAst(o) {
  if (!o) return _AST_TRUE;
  const a = astOf(o);
  if (o.isBool) return a || _AST_TRUE;
  if (o.value) return concreteTruthiness(o.value) ? _AST_TRUE : _AST_FALSE;
  if (isStringSide(o)) {
    return { op: 'not', args: [{ op: '=', args: [a, _AST_EMPTY] }] };
  }
  return { op: 'not', args: [{ op: '=', args: [a, _AST_ZERO] }] };
}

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

function mkSym(name, sort) {
  const s = sort || 'Int';
  const sorts = Object.create(null);
  sorts[name] = s;
  const quoted = quoteName(name);
  const ast = { sym: quoted.slice(1, -1), piped: true };
  return _mkFormula(ast, sorts, s === 'Bool', {
    symName: name,
    stringResult: s === 'String',
  });
}

function mkConst(value) {
  if (typeof value === 'boolean') {
    return _mkFormula(value ? _AST_TRUE : _AST_FALSE, Object.create(null), true, {
      value: { kind: 'bool', val: value },
    });
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      return _mkFormula(_AST_ZERO, Object.create(null), false, {
        value: { kind: 'num', val: value },
        incompatible: true,
      });
    }
    return _mkFormula(value === 0 ? _AST_ZERO : { int: value }, Object.create(null), false, {
      value: { kind: 'int', val: value },
    });
  }
  if (typeof value === 'string') {
    return _mkFormula(value === '' ? _AST_EMPTY : { lit: value }, Object.create(null), false, {
      value: { kind: 'str', val: value },
      stringResult: true,
    });
  }
  if (value === null) {
    return _mkFormula(_AST_FALSE, Object.create(null), true, {
      value: { kind: 'null', val: null },
      incompatible: true,
    });
  }
  if (value === undefined) {
    return _mkFormula(_AST_FALSE, Object.create(null), true, {
      value: { kind: 'undef', val: undefined },
      incompatible: true,
    });
  }
  if (typeof value === 'bigint') {
    return _mkFormula(_AST_ZERO, Object.create(null), false, {
      value: { kind: 'bigint', val: value },
      incompatible: true,
    });
  }
  return _mkFormula(_AST_TRUE, Object.create(null), true, {
    value: { kind: 'other', val: value },
    incompatible: true,
  });
}

// General AST-first custom-operator formula builder (e.g. `js.toLowerCase`,
// `js.trim`, `js.atob`, `js.urlProtocol`, `js.decodeURIComponent`).
function mkApp(op, argFormulas, opts) {
  const args = [];
  let sorts = Object.create(null);
  let incompat = false;
  for (let i = 0; i < argFormulas.length; i++) {
    const f = argFormulas[i];
    if (!f) return null;
    if (f.incompatible) incompat = true;
    sorts = mergeSorts(sorts, f.sorts);
    args.push(astOf(f));
  }
  if (sorts.__conflict) incompat = true;
  const o = opts || {};
  return _mkFormula({ op, args }, sorts, !!o.isBool, {
    stringResult: !!o.stringResult,
    incompatible: incompat || !!o.incompatible,
  });
}

function mkNot(o) {
  if (!o) return null;
  if (o.value) return mkConst(!concreteTruthiness(o.value));
  const b = toBoolAst(o);
  const incompat = !!(o.incompatible || (o.sorts && o.sorts.__conflict));
  // Double-negation elimination: `(not (not X))` ≡ `X` for boolean ASTs.
  if (b && b.op === 'not' && b.args && b.args.length === 1) {
    return _mkFormula(b.args[0], o.sorts, true, { incompatible: incompat });
  }
  return _mkFormula(
    { op: 'not', args: [b] },
    o.sorts,
    true,
    { incompatible: incompat }
  );
}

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
  const ta = toBoolAst(a);
  const tb = toBoolAst(b);
  const incompat = !!(a.incompatible || b.incompatible || sorts.__conflict);
  if (!incompat) {
    if (astEquals(ta, tb)) return _mkFormula(ta, sorts, true);
    if ((ta.op === 'not' && ta.args && ta.args.length === 1 && astEquals(ta.args[0], tb)) ||
        (tb.op === 'not' && tb.args && tb.args.length === 1 && astEquals(tb.args[0], ta))) {
      return mkConst(false);
    }
    // Check top-level conjuncts of `ta` against `tb` (and vice versa) so
    // `(and A B) ∧ A ≡ (and A B)` and `(and A B) ∧ (not A) ≡ false` fold
    // immediately on Layer 2 without spawning redundant or dead path variants.
    const collectConj = (node, out) => {
      const stk = [node];
      while (stk.length > 0) {
        const n = stk.pop();
        if (n && n.op === 'and' && Array.isArray(n.args)) {
          for (let i = n.args.length - 1; i >= 0; i--) stk.push(n.args[i]);
        } else if (n) {
          out.push(n);
        }
      }
    };
    const isNegOf = (x, y) =>
      (x.op === 'not' && x.args && x.args.length === 1 && astEquals(x.args[0], y)) ||
      (y.op === 'not' && y.args && y.args.length === 1 && astEquals(y.args[0], x));
    // Strip tautological `(or X (not X))` conjuncts so `(and (or P (not P)) Q)` ≡ `Q`.
    const isTautOr = (n) => !!(n && n.op === 'or' && Array.isArray(n.args) && n.args.length === 2 &&
      isNegOf(n.args[0], n.args[1]));
    if (isTautOr(ta) && !isTautOr(tb)) return _mkFormula(tb, sorts, true);
    if (isTautOr(tb) && !isTautOr(ta)) return _mkFormula(ta, sorts, true);
    if (ta.op === 'and' || tb.op === 'and') {
      const ca = [];
      const cb = [];
      collectConj(ta, ca);
      collectConj(tb, cb);
      for (let i = 0; i < ca.length; i++) {
        for (let j = 0; j < cb.length; j++) {
          if (isNegOf(ca[i], cb[j])) return mkConst(false);
        }
      }
      // Drop conjuncts in `cb` already implied by `ca`.
      const extraB = [];
      for (let j = 0; j < cb.length; j++) {
        let dup = false;
        for (let i = 0; i < ca.length; i++) {
          if (astEquals(ca[i], cb[j])) { dup = true; break; }
        }
        if (!dup) extraB.push(cb[j]);
      }
      if (extraB.length === 0) return _mkFormula(ta, sorts, true);
      if (extraB.length < cb.length) {
        let cur = ta;
        for (let j = 0; j < extraB.length; j++) {
          cur = { op: 'and', args: [cur, extraB[j]] };
        }
        return _mkFormula(cur, sorts, true);
      }
    }
  }
  return _mkFormula({ op: 'and', args: [ta, tb] }, sorts, true, { incompatible: incompat });
}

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
  const ta = toBoolAst(a);
  const tb = toBoolAst(b);
  const incompat = !!(a.incompatible || b.incompatible || sorts.__conflict);
  if (!incompat && astEquals(ta, tb)) {
    return _mkFormula(ta, sorts, true);
  }
  return _mkFormula({ op: 'or', args: [ta, tb] }, sorts, true, { incompatible: incompat });
}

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
      targetSort = ls;
    }
  }

  const { sorts, incompatible } = resolveOperandSorts([
    { formula: l, targetSort },
    { formula: r, targetSort },
  ]);

  const la = astOf(l);
  const ra = astOf(r);
  if (op === '!=' || op === '!==') {
    return _mkFormula(
      { op: 'not', args: [{ op: '=', args: [la, ra] }] },
      sorts, true, { incompatible }
    );
  }
  const smtOp = (op === '==' || op === '===') ? '=' : op;
  return _mkFormula({ op: smtOp, args: [la, ra] }, sorts, true, { incompatible });
}

function coerceConcreteToString(f) {
  if (!f || !f.value) return f;
  if (f.value.kind === 'str') return f;
  if (f.value.kind === 'other' || f.value.kind === 'bigint') return f;
  return mkConst(String(f.value.val));
}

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
  return _mkFormula(
    { op: 'str.++', args: [astOf(lc), astOf(rc)] },
    sorts, false, { stringResult: true, incompatible }
  );
}

function mkLength(s) {
  if (!s) return null;
  if (s.value && s.value.kind === 'str') return mkConst(s.value.val.length);
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
  ]);
  return _mkFormula({ op: 'str.len', args: [astOf(s)] }, sorts, false, { incompatible });
}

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
  return _mkFormula(
    { op: 'str.contains', args: [astOf(haystack), astOf(needle)] },
    sorts, true, { incompatible }
  );
}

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
  return _mkFormula(
    { op: 'str.prefixof', args: [astOf(prefix), astOf(full)] },
    sorts, true, { incompatible }
  );
}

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
  return _mkFormula(
    { op: 'str.suffixof', args: [astOf(suffix), astOf(full)] },
    sorts, true, { incompatible }
  );
}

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
  return _mkFormula(
    { op: 'str.substr', args: [astOf(s), astOf(start), astOf(length)] },
    sorts, false, { stringResult: true, incompatible }
  );
}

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
  return _mkFormula(
    { op: 'str.at', args: [astOf(s), astOf(i)] },
    sorts, false, { stringResult: true, incompatible }
  );
}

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
  const extra = { incompatible };
  if (!incompatible && off.value && off.value.kind === 'int' && off.value.val === 0) {
    extra._indexOfZero = { haystack, needle };
  }
  return _mkFormula(
    { op: 'str.indexof', args: [astOf(haystack), astOf(needle), astOf(off)] },
    sorts, false, extra
  );
}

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
  return _mkFormula(
    { op: 'str.replace', args: [astOf(s), astOf(from), astOf(to)] },
    sorts, false, { stringResult: true, incompatible }
  );
}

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
  return _mkFormula(
    { op: 'str.replace_all', args: [astOf(s), astOf(from), astOf(to)] },
    sorts, false, { stringResult: true, incompatible }
  );
}

function mkToLower(s) {
  if (!s) return null;
  if (s.value && s.value.kind === 'str') return mkConst(s.value.val.toLowerCase());
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
  ]);
  return _mkFormula(
    { op: 'str.to_lower', args: [astOf(s)] },
    sorts, false, { stringResult: true, incompatible }
  );
}

function mkToUpper(s) {
  if (!s) return null;
  if (s.value && s.value.kind === 'str') return mkConst(s.value.val.toUpperCase());
  const { sorts, incompatible } = resolveOperandSorts([
    { formula: s, targetSort: 'String' },
  ]);
  return _mkFormula(
    { op: 'str.to_upper', args: [astOf(s)] },
    sorts, false, { stringResult: true, incompatible }
  );
}

function mkIte(cond, thenF, elseF) {
  if (!cond || !thenF || !elseF) return null;
  if (cond.value) {
    return concreteTruthiness(cond.value) ? thenF : elseF;
  }
  if (thenF === elseF || (astEquals(astOf(thenF), astOf(elseF)) &&
      sortOf(thenF) === sortOf(elseF) &&
      !thenF.incompatible && !elseF.incompatible)) {
    return thenF;
  }
  if (thenF.value && thenF.value.kind === 'bool' &&
      elseF.value && elseF.value.kind === 'bool') {
    if (thenF.value.val === true && elseF.value.val === false) {
      if (cond.isBool) return cond;
      return _mkFormula(toBoolAst(cond), cond.sorts, true, {
        incompatible: !!(cond.incompatible || (cond.sorts && cond.sorts.__conflict)),
      });
    }
    if (thenF.value.val === false && elseF.value.val === true) {
      return mkNot(cond);
    }
  }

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

  return _mkFormula(
    { op: 'ite', args: [toBoolAst(cond), astOf(thenF), astOf(elseF)] },
    sorts, branchSort === 'Bool',
    { stringResult: branchSort === 'String', incompatible }
  );
}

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
  return _mkFormula(
    { op: smtOp, args: [astOf(l), astOf(r)] },
    sorts, false, { incompatible }
  );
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
function extractStaticPrefix(formulaOrExpr) {
  const root = astOf(formulaOrExpr);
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
function extractConcatPattern(formulaOrExpr) {
  const root = astOf(formulaOrExpr);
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
function evalSmtString(formulaOrExpr, witness) {
  if (!witness || typeof witness !== 'object') return null;
  const root = astOf(formulaOrExpr);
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
      if (Object.prototype.hasOwnProperty.call(witness, n.sym)) {
        lastVal = witness[n.sym];
      } else {
        const unq = unquoteName(n.sym);
        lastVal = Object.prototype.hasOwnProperty.call(witness, unq) ? witness[unq] : _EVAL_UNSUPPORTED;
      }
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

// Rename symbols of a Formula. `map` is a Map from symbol name to new
// symbol name; symbols not in the map are kept. Returns the same Formula
// object when no symbol of it is renamed. The result has the same sort
// / value / flag metadata with the sort table re-keyed.
function renameSymbols(f, map) {
  if (!f || !f.sorts || !map || map.size === 0) return f;
  let hit = false;
  for (const k in f.sorts) { if (map.has(k)) { hit = true; break; } }
  if (!hit) return f;
  const quoted = new Map();
  for (const [from, to] of map) {
    quoted.set(quoteName(from).slice(1, -1), quoteName(to).slice(1, -1));
  }
  const ast = rewriteSmtAst(astOf(f), (n) => {
    if (n && n.sym !== undefined && n.piped && quoted.has(n.sym)) {
      return { sym: quoted.get(n.sym), piped: true };
    }
    return n;
  });
  const sorts = Object.create(null);
  for (const k in f.sorts) sorts[map.has(k) ? map.get(k) : k] = f.sorts[k];
  if (f.sorts.__conflict) Object.defineProperty(sorts, '__conflict', { value: true });
  return _mkFormula(ast, sorts, f.isBool, {
    value: f.value,
    symName: f.symName !== undefined ? (map.has(f.symName) ? map.get(f.symName) : f.symName) : undefined,
    stringResult: f.stringResult,
    incompatible: f.incompatible,
    _indexOfZero: f._indexOfZero,
  });
}

// AST-based no-op reduction for `(str.replace_all INNER NEEDLE REPL)`:
// replaces each call bottom-up with `INNER` and collects the sound guard
// `(not (str.contains INNER NEEDLE))`.
function reduceReplaceAllNoOp(formula) {
  const root = astOf(formula);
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
    formula: _mkFormula(rewritten, formula.sorts, formula.isBool, {
      stringResult: formula.stringResult,
    }),
    guards,
  };
}

// Sound AST check: if `formulaOrExpr` is a direct `(str.replace_all ...)` chain
// where an inner replacement eliminates a single character `c` present in `payload`
// and no outer replacement re-introduces `c`, then `payload` is provably UNSAT.
function replaceAllEliminatesSubstr(formulaOrExpr, payload) {
  if (!formulaOrExpr || typeof payload !== 'string' || !payload) return false;
  let cur = astOf(formulaOrExpr);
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
  if (!basePath || !valExpr || typeof payload !== 'string' || !payload) {
    return false;
  }
  const pathRoot = astOf(basePath);
  const valRoot = astOf(valExpr);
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
  mkSym, mkConst, mkApp, mkNot, mkAnd, mkOr, mkCmp,
  mkConcat, mkLength, mkContains, mkPrefixOf, mkSuffixOf, mkSubstr,
  mkAt, mkIndexOf, mkReplace, mkReplaceAll, mkToLower, mkToUpper,
  mkArith, mkIte,
  hasSym, emitDeclarations,
  // Canonical AST-first SMT primitives, rewriters, prefix/pattern queries, catch-free codecs & evaluator
  astOf, astEquals, parseSmtExpr, serializeSmtAst, rewriteSmtAst, renameSymbols, nodeKey, readSmtSexp, parseSmtStringLit,
  extractStaticPrefix, extractConcatPattern, evalSmtString,
  reduceReplaceAllNoOp, replaceAllEliminatesSubstr, pathForbidsPayloadSubstr,
  encodeBase64Latin1, decodeBase64Latin1,
  encodePercentUtf8, decodePercentUtf8, decodeJsonStringInner,
  // Internals exposed for tests
  _internals: { quoteName, unquoteName, quoteString, mergeSorts, toBool, toBoolAst, isStringSide, sortOf },
};
