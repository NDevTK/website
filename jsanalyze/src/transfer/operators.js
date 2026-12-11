// transfer/operators.js — pure JS/abstract/SMT binary & string/array operator semantics.
// Zero dependencies on worklist, heap, or transfer.js. Catch-free & iterative.

'use strict';

const D = require('../domain.js');
const SMT = require('../smt.js');
const TF = require('../taint-facts.js');

// Produce the SMT formula for a Value: the value's attached
// formula if any, or a const-literal if the value is concrete,
// or null otherwise.
function formulaOf(value) {
  if (!value) return null;
  if (value.formula) return value.formula;
  if (value.kind === D.V.CONCRETE) {
    return SMT.mkConst(value.value);
  }
  return null;
}

function isStringLikeValue(v) {
  if (!v) return false;
  if (v.kind === D.V.CONCRETE && typeof v.value === 'string') return true;
  if (v.kind === D.V.STR_PATTERN) return true;
  if (v.typeName === 'String' || v.typeName === 'string') return true;
  return false;
}

// Nullishness check for `a ?? b`:
//   true  → definitely null or undefined
//   false → definitely neither null nor undefined
//   null  → could be either
function nullishness(v) {
  if (!v) return null;
  switch (v.kind) {
    case D.V.CONCRETE:
      return v.value === null || v.value === undefined;
    case D.V.ONE_OF: {
      let anyN = false, anyNon = false;
      for (const x of v.values) {
        if (x === null || x === undefined) anyN = true;
        else anyNon = true;
      }
      if (anyN && !anyNon) return true;
      if (anyNon && !anyN) return false;
      return null;
    }
    case D.V.OBJECT:
    case D.V.CLOSURE:
    case D.V.INTERVAL:
    case D.V.STR_PATTERN:
      return false;
    default:
      return null;
  }
}

// An untainted built string carrying its prefix summary (taint-facts.js).
function hasPrefixSummary(v) {
  if (!v || !v.sanitizedFor || (v.labels && v.labels.size > 0)) return false;
  for (const t of v.sanitizedFor) if (t.startsWith(TF.H_PREFIX)) return true;
  return false;
}

function computeBinOp(op, a, b, loc, db) {
  // Taint labels propagate through every binary operation. The
  // result inherits the union of both operands' label sets,
  // regardless of whether the value itself folded to a concrete.
  // This is critical for soundness: `"<a>" + location.hash`
  // must produce a string-valued result that still carries the
  // `url` label.
  const labels = D.unionLabels(a, b);
  const tainted = !!(labels && labels.size > 0);
  // Sanitizer / guard facts of the result (src/taint-facts.js):
  //   * `+` builds a string: the facts are RE-DERIVED from the operands
  //     by tokenizing the trusted text and checking every tainted piece
  //     against the HTML / URL context it lands in. (If the `+` turns out
  //     to be numeric, the result is a number, for which any fact holds.)
  //   * bitwise operators coerce to a 32-bit integer (or BigInt): inert
  //     scalar text everywhere. Other arithmetic carries no fact.
  //   * the logical / nullish operators return one of their operands.
  //   * comparisons yield booleans (no facts needed).
  let mergedSan = null;
  if (tainted) {
    if (op === '+') {
      mergedSan = TF.concatFacts(db || null, a, b);
    } else if (op === '|' || op === '&' || op === '^' || op === '<<' || op === '>>' || op === '>>>') {
      mergedSan = TF.NUM_ATOM;
    } else if (op === '||' || op === '&&' || op === '??') {
      mergedSan = D.mergeSanitizedFor(a, b);
    }
  }

  // Assumption ids propagate from both operands. Previously
  // this only pulled from Opaque — but values of any kind may
  // carry assumption ids (a Disjunct envelope, a Top reached
  // via widening, an imprecise-index-joined OneOf). Reading
  // `assumptionIds` off the operand unconditionally picks up
  // every contributing assumption so the flow's audit trail
  // survives through every concat / arith.
  const aIds = (a && a.assumptionIds) || [];
  const bIds = (b && b.assumptionIds) || [];
  let chainIds = aIds;
  if (bIds.length > 0) {
    if (chainIds.length === 0) {
      chainIds = bIds;
    } else {
      const seen = new Set(aIds);
      chainIds = aIds.slice();
      for (const i of bIds) if (!seen.has(i)) { seen.add(i); chainIds.push(i); }
    }
  }

  // B2: build the SMT formula for the result by combining the
  // operands' formulas. This is the symbolic representation
  // Phase D's Z3 layer queries to refute infeasible flows.
  // The formula is constructed even when the value-level
  // result folds to a concrete: a concrete `"<a>" + tainted`
  // still produces a (str.++ "<a>" |sym|) formula so a
  // downstream branch can ask "is this string equal to
  // a specific literal?"
  const formula = buildBinOpFormula(op, a, b);

  const attach = (v) => {
    let out = v;
    if (out && out.labels && out.labels.size > 0) {
      if (mergedSan) out = D.withSanitizedFor(out, mergedSan);
    } else if (op === '+' && out && (out.kind === D.V.OPAQUE || out.kind === D.V.TOP) &&
               (plusIsString || hasPrefixSummary(a) || hasPrefixSummary(b))) {
      // An untainted string built from pieces: it is not a finding, but
      // it keeps the summary of its text (tokenizer / URL end state) so
      // a tainted piece appended later is judged in the right context.
      const summary = TF.concatFacts(db || null, a, b);
      if (summary) out = D.withSanitizedFor(out, summary);
    }
    if (formula) out = D.withFormula(out, formula);
    return out;
  };

  // Logical & nullish short-circuit operators (`||`, `&&`, `??`)
  // return one of their operands directly in JS. Preserving the
  // actual operand values (or their join) keeps ObjectRefs,
  // Closures, DOM typeNames, and Disjuncts intact instead of
  // degrading `(null || { html: h })` or `(elA || elB)` to Top.
  if (op === '||') {
    const ta = D.truthiness(a);
    if (ta === true) return formula ? D.withFormula(a, formula) : a;
    if (ta === false) {
      let out = b;
      if (a && a.labels && a.labels.size > 0) {
        out = D.withLabels(out, a.labels);
        if (mergedSan) out = D.withSanitizedFor(out, mergedSan);
      }
      if (aIds.length > 0) out = D.withAssumptionIds(out, aIds);
      return formula ? D.withFormula(out, formula) : out;
    }
    const joined = D.join(a, b);
    return formula ? D.withFormula(joined, formula) : joined;
  }
  if (op === '&&') {
    const ta = D.truthiness(a);
    if (ta === false) return formula ? D.withFormula(a, formula) : a;
    if (ta === true) {
      let out = b;
      if (a && a.labels && a.labels.size > 0) {
        out = D.withLabels(out, a.labels);
        if (mergedSan) out = D.withSanitizedFor(out, mergedSan);
      }
      if (aIds.length > 0) out = D.withAssumptionIds(out, aIds);
      return formula ? D.withFormula(out, formula) : out;
    }
    const joined = D.join(a, b);
    return formula ? D.withFormula(joined, formula) : joined;
  }
  if (op === '??') {
    const na = nullishness(a);
    if (na === false) return formula ? D.withFormula(a, formula) : a;
    if (na === true) {
      let out = b;
      if (a && a.labels && a.labels.size > 0) {
        out = D.withLabels(out, a.labels);
        if (mergedSan) out = D.withSanitizedFor(out, mergedSan);
      }
      if (aIds.length > 0) out = D.withAssumptionIds(out, aIds);
      return formula ? D.withFormula(out, formula) : out;
    }
    const joined = D.join(a, b);
    return formula ? D.withFormula(joined, formula) : joined;
  }

  const plusIsString = (op === '+') && (isStringLikeValue(a) || isStringLikeValue(b));

  // Strict/loose equality between a guaranteed non-nullish object/function
  // (`ObjectRef` / `Closure`) and a concrete primitive: in JS, an object or
  // function is NEVER `===` to any primitive and NEVER `==` to `null`/`undefined`.
  const isRefVal = (v) => v && (v.kind === D.V.OBJECT || v.kind === D.V.CLOSURE ||
    v.kind === D.V.BOUND_METHOD || v.kind === D.V.KEY_LIST);
  const isPrimConcrete = (v) => v && v.kind === D.V.CONCRETE && (v.value === null || typeof v.value !== 'object');
  if ((isRefVal(a) && isPrimConcrete(b)) || (isRefVal(b) && isPrimConcrete(a))) {
    const prim = isPrimConcrete(a) ? a.value : b.value;
    if (op === '===') return attach(D.concrete(false, 'boolean', loc));
    if (op === '!==') return attach(D.concrete(true, 'boolean', loc));
    if (prim === null || prim === undefined) {
      if (op === '==') return attach(D.concrete(false, 'boolean', loc));
      if (op === '!=') return attach(D.concrete(true, 'boolean', loc));
    }
  }
  // Singleton built-in prototype identity (`Object.getPrototypeOf({}) === Object.prototype`,
  // `Object.getPrototypeOf(new Foo()) !== Object.prototype`): `builtin:*` cells are
  // unique runtime singletons, so equality against them is exact.
  if ((op === '===' || op === '!==' || op === '==' || op === '!=') &&
      a && a.kind === D.V.OBJECT && b && b.kind === D.V.OBJECT &&
      a.objId && b.objId) {
    if (a.objId !== b.objId) {
      // Distinct heap allocation sites never share runtime object identity.
      const isEqOp = (op === '===' || op === '==');
      return attach(D.concrete(!isEqOp, 'boolean', loc));
    }
    if (a.objId.startsWith('builtin:') ||
        (a.typeName && a.typeName.startsWith('class:') && !a.objId.includes('@'))) {
      const isEqOp = (op === '===' || op === '==');
      return attach(D.concrete(isEqOp, 'boolean', loc));
    }
  }
  if ((op === '===' || op === '!==' || op === '==' || op === '!=') &&
      a && a.kind === D.V.CLOSURE && b && b.kind === D.V.CLOSURE &&
      a.functionId && b.functionId && a.functionId !== b.functionId) {
    const isEqOp = (op === '===' || op === '==');
    return attach(D.concrete(!isEqOp, 'boolean', loc));
  }

  // Disjoint type identity: a plain heap Object literal (`{}`) can never be
  // strictly equal (`===`) to a primitive, Closure, BoundMethod, or Opaque
  // carrying a distinct built-in / host interface type (e.g. `Promise === {}`
  // or `Disjunct([Promise1, Promise2]) === {}` in async generator state machines).
  if (op === '===' || op === '!==') {
    const isPlainHeapObj = (v) => !!(v && v.kind === D.V.OBJECT &&
      (!v.typeName || v.typeName === 'Object'));
    const isDisjointAtom = (x) => !!(x && (
      (x.kind === D.V.OPAQUE && x.typeName && x.typeName !== 'Object') ||
      x.kind === D.V.CONCRETE || x.kind === D.V.ONE_OF ||
      x.kind === D.V.INTERVAL || x.kind === D.V.STR_PATTERN ||
      x.kind === D.V.CLOSURE || x.kind === D.V.BOUND_METHOD || x.kind === D.V.KEY_LIST
    ));
    const isDisjointFromPlainObj = (v) => {
      if (!v || v.kind === D.V.BOTTOM) return false;
      const vars = D.disjunctVariants(v);
      return vars.length > 0 && vars.every(isDisjointAtom);
    };
    if ((isPlainHeapObj(a) && isDisjointFromPlainObj(b)) ||
        (isPlainHeapObj(b) && isDisjointFromPlainObj(a))) {
      return attach(D.concrete(op === '!==', 'boolean', loc));
    }
  }

  // Strict comparison against `undefined` for typed non-undefined values
  // (e.g. `void 0 !== strPattern`, `x !== undefined` where `x` is String/Number/Boolean/Function).
  if (op === '===' || op === '!==') {
    const isUndef = (v) => v && v.kind === D.V.CONCRETE && v.value === undefined;
    const isDefTyped = (v) => !!(v && (
      v.kind === D.V.INTERVAL || v.kind === D.V.STR_PATTERN ||
      (v.kind === D.V.OPAQUE && (
        v.strPattern || v.boundCall ||
        v.typeName === 'String' || v.typeName === 'Number' ||
        v.typeName === 'Boolean' || v.typeName === 'Function' ||
        (v.typeName && v.typeName.startsWith('Global'))
      ))
    ));
    if ((isUndef(a) && isDefTyped(b)) || (isUndef(b) && isDefTyped(a))) {
      return attach(D.concrete(op === '!==', 'boolean', loc));
    }
  }

  // Both concrete → fold directly.
  if (a && a.kind === D.V.CONCRETE && b && b.kind === D.V.CONCRETE) {
    const folded = evalJsBinOp(op, a.value, b.value);
    if (folded !== undefined) {
      if (labels && labels.size > 0) {
        return attach(D.opaque(chainIds, typeof folded === 'string' ? 'String' : undefined, loc, labels));
      }
      return attach(D.concrete(folded, undefined, loc));
    }
  }
  // Both OneOf → cartesian product.
  if (a && a.kind === D.V.ONE_OF && b && b.kind === D.V.ONE_OF) {
    const results = [];
    for (const va of a.values) {
      for (const vb of b.values) {
        const r = evalJsBinOp(op, va, vb);
        if (r !== undefined) results.push(r);
      }
    }
    if (results.length > 0) {
      if (labels && labels.size > 0) {
        return attach(D.opaque(chainIds, plusIsString ? 'String' : undefined, loc, labels));
      }
      if (results.length === 1) return attach(D.concrete(results[0], undefined, loc));
      return attach(D.oneOf(results, undefined, loc));
    }
  }
  // Concrete × OneOf → broadcast.
  const isBoolCmp = (op === '===' || op === '!==' || op === '==' || op === '!=' ||
      op === '<' || op === '<=' || op === '>' || op === '>=' ||
      op === 'in' || op === 'instanceof');
  if (a && a.kind === D.V.CONCRETE && b && b.kind === D.V.ONE_OF) {
    const results = [];
    for (const vb of b.values) {
      const r = evalJsBinOp(op, a.value, vb);
      if (r !== undefined) results.push(r);
    }
    if (results.length > 0) {
      if (labels && labels.size > 0) {
        return attach(D.opaque(chainIds, plusIsString ? 'String' : (isBoolCmp ? 'Boolean' : undefined), loc, labels));
      }
      if (results.length === 1) return attach(D.concrete(results[0], undefined, loc));
      return attach(D.oneOf(results, undefined, loc));
    }
  }
  if (b && b.kind === D.V.CONCRETE && a && a.kind === D.V.ONE_OF) {
    const results = [];
    for (const va of a.values) {
      const r = evalJsBinOp(op, va, b.value);
      if (r !== undefined) results.push(r);
    }
    if (results.length > 0) {
      if (labels && labels.size > 0) {
        return attach(D.opaque(chainIds, plusIsString ? 'String' : (isBoolCmp ? 'Boolean' : undefined), loc, labels));
      }
      if (results.length === 1) return attach(D.concrete(results[0], undefined, loc));
      return attach(D.oneOf(results, undefined, loc));
    }
  }
  // Interval arithmetic. Covers the loop-counter case:
  // `i + 1` where `i : Interval(lo, hi)` becomes
  // `Interval(lo+1, hi+1)`, so the refined interval on the
  // next back-edge is a precise shift of the previous one.
  // Without this, the binop fell to Top and the loop
  // counter's lattice value collapsed, triggering
  // imprecise-index downstream even for concrete-bound
  // loops.
  if (a && b && (a.kind === D.V.INTERVAL || a.kind === D.V.CONCRETE) &&
      (b.kind === D.V.INTERVAL || b.kind === D.V.CONCRETE)) {
    const aIsNumericLike = (a.kind === D.V.CONCRETE && typeof a.value === 'number') ||
                           a.kind === D.V.INTERVAL;
    const bIsNumericLike = (b.kind === D.V.CONCRETE && typeof b.value === 'number') ||
                           b.kind === D.V.INTERVAL;
    if (aIsNumericLike && bIsNumericLike) {
      const aLo = a.kind === D.V.INTERVAL ? a.lo : a.value;
      const aHi = a.kind === D.V.INTERVAL ? a.hi : a.value;
      const bLo = b.kind === D.V.INTERVAL ? b.lo : b.value;
      const bHi = b.kind === D.V.INTERVAL ? b.hi : b.value;
      const aIsInt = a.kind === D.V.INTERVAL ? (a.isInt !== false) : Number.isInteger(a.value);
      const bIsInt = b.kind === D.V.INTERVAL ? (b.isInt !== false) : Number.isInteger(b.value);
      const bothInt = aIsInt && bIsInt;
      const intervalResult = computeIntervalBinOp(op, aLo, aHi, bLo, bHi);
      if (intervalResult) {
        const resultLo = intervalResult.lo;
        const resultHi = intervalResult.hi;
        if (labels && labels.size > 0) {
          return attach(D.opaque(chainIds, undefined, loc, labels));
        }
        if (resultLo === resultHi && Number.isFinite(resultLo)) {
          return attach(D.concrete(resultLo, undefined, loc));
        }
        return attach(D.interval(resultLo, resultHi, loc, undefined, bothInt));
      }
    }
  }
  // Distribute string `+` pointwise when one side is a Concrete string and the
  // other side is a Disjunct (`"https://api.example.com/search?" + ("q=<*>" | "q")`),
  // preserving per-variant Concrete strings and `strPattern`s in O(|variants|).
  if (plusIsString && a && b &&
      ((a.kind === D.V.CONCRETE && b.kind === D.V.DISJUNCT) ||
       (b.kind === D.V.CONCRETE && a.kind === D.V.DISJUNCT))) {
    const disj = a.kind === D.V.DISJUNCT ? a : b;
    const isLeftDisj = a.kind === D.V.DISJUNCT;
    let acc = null;
    for (let vi = 0; vi < disj.variants.length; vi++) {
      const vv = disj.variants[vi];
      const part = isLeftDisj ? computeBinOp('+', vv, b, loc, db) : computeBinOp('+', a, vv, loc, db);
      acc = acc ? D.join(acc, part) : part;
    }
    if (acc) return acc;
  }
  // Helper: preserve static string prefix/suffix when concatenating a
  // concrete string (or existing strPattern) with an Opaque value so
  // URL-origin extraction (csp-derive) and URL patterns (fetch-trace)
  // stay precise even when the interpolated operand has no SMT formula.
  const attachStrPattern = (val) => {
    if (!plusIsString || !val || val.kind !== D.V.OPAQUE) return val;
    const aConc = (a && a.kind === D.V.CONCRETE && typeof a.value === 'string') ? a.value : null;
    const bConc = (b && b.kind === D.V.CONCRETE && typeof b.value === 'string') ? b.value : null;
    const aPre = (a && a.strPattern && a.strPattern.prefix) ? a.strPattern.prefix : '';
    const aSuf = (a && a.strPattern && a.strPattern.suffix) ? a.strPattern.suffix : '';
    const bPre = (b && b.strPattern && b.strPattern.prefix) ? b.strPattern.prefix : '';
    const bSuf = (b && b.strPattern && b.strPattern.suffix) ? b.strPattern.suffix : '';
    const pre = aConc !== null ? (aConc + bPre) : aPre;
    const suf = bConc !== null ? (aSuf + bConc) : bSuf;
    if (!pre && !suf) return val;
    return Object.freeze(Object.assign({}, val, {
      strPattern: Object.freeze({ prefix: pre, suffix: suf }),
    }));
  };

  // Opaque on either side propagates with merged chain + labels
  // (tagging string concatenation with `'String'` and comparisons
  // with `'Boolean'` so short-circuit `&&` / `||` merge Phis narrow
  // accurately on Layer 2).
  if ((a && a.kind === D.V.OPAQUE) || (b && b.kind === D.V.OPAQUE)) {
    return attach(attachStrPattern(D.opaque(chainIds, plusIsString ? 'String' : (isBoolCmp ? 'Boolean' : null), loc, labels)));
  }
  // Operands are of kinds we don't know how to combine for this
  // operator (e.g. Interval + StrPattern). Result is Top with
  // the merged labels and assumption chain.
  if (plusIsString) {
    return attach(attachStrPattern(D.opaque(chainIds, 'String', loc, labels)));
  }
  if (isBoolCmp) {
    return attach(D.opaque(chainIds, 'Boolean', loc, labels));
  }
  return attach(D.top(loc, labels, chainIds.length > 0 ? chainIds : null));
}

// computeIntervalBinOp — interval arithmetic. Returns
// { lo, hi } or null if the op isn't interval-compatible.
// Infinity-safe: ∞ ± x = ∞ and ∞ - ∞ is handled as an
// absorbing "unbounded" (returning null so the caller
// falls through to Top — an interval [−∞, +∞] is the
// same as "no information").
function computeIntervalBinOp(op, aLo, aHi, bLo, bHi) {
  if (op === '+') {
    return { lo: aLo + bLo, hi: aHi + bHi };
  }
  if (op === '-') {
    return { lo: aLo - bHi, hi: aHi - bLo };
  }
  if (op === '*') {
    // Multiplication flips sign based on operand signs; we
    // take the min/max of the four corner products. Avoids
    // the need for a separate sign analysis for the common
    // loop case.
    const corners = [aLo * bLo, aLo * bHi, aHi * bLo, aHi * bHi];
    let lo = Infinity, hi = -Infinity;
    for (const c of corners) {
      if (Number.isNaN(c)) return null;
      if (c < lo) lo = c;
      if (c > hi) hi = c;
    }
    return { lo, hi };
  }
  // Comparison ops not modelled here — the caller's
  // existing paths handle concrete/oneOf comparisons; for
  // intervals a comparison against a literal is a Boolean
  // lattice value that collapses to Top unless refinement
  // has already narrowed it.
  return null;
}

// --- Build an SMT formula for a binary op result -------------------------
//
// Given two operand Values and a JS operator, produce the SMT
// formula representing the result. The formula composes the
// operand formulas via the appropriate SMT-LIB primitive:
//
//   '+'  on string operands → str.++
//   '+'  on numeric operands → +
//   '-', '*', '/', '%'        → arith
//   '==', '===', '<', etc.    → cmp
//   logical / bitwise         → not yet (returns null)
//
// Returns null when no operand has a formula or when the op
// doesn't have an SMT translation. Callers handle null by
// leaving the result without a formula (which makes it opaque
// to the SMT layer — consumers fall back to label-based
// reasoning).
function buildBinOpFormula(op, a, b) {
  if (op === '===' || op === '==' || op === '!==' || op === '!=') {
    // Null, undefined, and non-finite numbers (NaN/Infinity) have no exact
    // String/Int/Bool SMT sort; comparing a symbolic operand against them
    // (including `??` lowering `x == null`) must NOT emit a sort-incompatible
    // predicate that would poison the downstream path condition.
    const isNonSmtConst = (v) => !!(v && v.kind === D.V.CONCRETE && (
      v.value === null || v.value === undefined ||
      (typeof v.value === 'number' && !Number.isFinite(v.value))
    ));
    if ((isNonSmtConst(a) && !(b && b.kind === D.V.CONCRETE)) ||
        (isNonSmtConst(b) && !(a && a.kind === D.V.CONCRETE))) {
      return null;
    }
    const disjSide = (a && a.kind === D.V.DISJUNCT && !(b && b.kind === D.V.DISJUNCT))
      ? { disj: a, other: b, swap: false }
      : (b && b.kind === D.V.DISJUNCT && !(a && a.kind === D.V.DISJUNCT))
        ? { disj: b, other: a, swap: true }
        : null;
    if (disjSide) {
      const fo = formulaOf(disjSide.other);
      if (fo && !fo.incompatible) {
        let acc = null;
        let ok = true;
        for (const v of disjSide.disj.variants) {
          const fv = formulaOf(v);
          if (!fv || fv.incompatible) { ok = false; break; }
          const cmp = disjSide.swap ? SMT.mkCmp(op, fo, fv) : SMT.mkCmp(op, fv, fo);
          if (!cmp || cmp.incompatible) { ok = false; break; }
          acc = acc ? SMT.mkOr(acc, cmp) : cmp;
        }
        if (ok && acc && !acc.incompatible) return acc;
      }
    }
  }
  const fa = formulaOf(a);
  const fb = formulaOf(b);
  if (!fa && !fb) return null;
  // If one side has no formula, we can't translate the op
  // soundly. Return null and let the value-side handling carry
  // labels alone.
  if (!fa || !fb) return null;
  // String concat: + when at least one side is a string
  // formula. mkConcat handles the const-fold internally.
  if (op === '+') {
    const aStr = (fa.value && fa.value.kind === 'str') ||
      (fa.symName && fa.sorts && fa.sorts[fa.symName] === 'String') ||
      fa.stringResult;
    const bStr = (fb.value && fb.value.kind === 'str') ||
      (fb.symName && fb.sorts && fb.sorts[fb.symName] === 'String') ||
      fb.stringResult;
    if (aStr || bStr) return SMT.mkConcat(fa, fb);
    return SMT.mkArith('+', fa, fb);
  }
  if (op === '-' || op === '*') {
    return SMT.mkArith(op, fa, fb);
  }
  // JS `/` is IEEE-754 float division (5/2 === 2.5 != div 5 2 === 2)
  // and JS `%` is truncated remainder (-7%3 === -1 != mod -7 3 === 2).
  // Omit symbolic translation rather than risk unsound refutations.
  if (op === '/' || op === '%') {
    return null;
  }
  if (op === '==' || op === '===' || op === '!=' || op === '!==' ||
      op === '<' || op === '<=' || op === '>' || op === '>=') {
    return SMT.mkCmp(op, fa, fb);
  }
  // JS `&&` / `||` return one of their operands (not necessarily a
  // Bool). When both operands share the same non-Bool SMT sort
  // (e.g. `location.hash || "fallback"`), preserve exact value
  // semantics with `ite`. When operand sorts differ (e.g.
  // `if (state.active && b.data.code)` mixing Bool and String),
  // fall back to boolean `mkAnd`/`mkOr` so branch guards remain
  // compatible while downstream cross-sort comparisons still catch
  // mismatches safely.
  if (op === '&&') {
    if (fa.isBool && fb.isBool) return SMT.mkAnd(fa, fb);
    if (SMT._internals.sortOf(fa) === SMT._internals.sortOf(fb)) {
      return SMT.mkIte(fa, fb, fa);
    }
    return SMT.mkAnd(fa, fb);
  }
  if (op === '||') {
    if (fa.isBool && fb.isBool) return SMT.mkOr(fa, fb);
    if (SMT._internals.sortOf(fa) === SMT._internals.sortOf(fb)) {
      return SMT.mkIte(fa, fa, fb);
    }
    return SMT.mkOr(fa, fb);
  }
  // Bitwise / shift / nullish — no SMT translation yet.
  return null;
}

// Evaluate a JavaScript binary op on two concrete primitive
// values. Returns the exact JS result as a primitive, or
// `undefined` if the operation is either not handled or would
// throw a runtime TypeError (e.g. arithmetic across BigInt and
// Number). Never throws itself — all guards are explicit checks.
//
// When this function returns `undefined`, the caller's lattice
// transfer falls through to a more conservative answer. The
// underlying JS exception semantics (TypeError on BigInt mix)
// would be modelled separately when exception flow is
// implemented.
function evalJsBinOp(op, a, b) {
  // Arithmetic and bitwise ops throw TypeError if exactly one operand is
  // a BigInt and the other is not — EXCEPT `+` with a string, which
  // performs string concatenation per ECMA-262 §13.15.3 (`1n + "a" === "1a"`).
  const aIsBig = typeof a === 'bigint';
  const bIsBig = typeof b === 'bigint';
  const mixedBigint = aIsBig !== bIsBig;
  if (op === '+' && ((aIsBig && typeof b === 'string') || (bIsBig && typeof a === 'string'))) {
    return String(a) + String(b);
  }
  const arithLike = op === '+' || op === '-' || op === '*' || op === '/'
    || op === '%' || op === '**' || op === '&' || op === '|' || op === '^'
    || op === '<<' || op === '>>' || op === '>>>';
  if (arithLike && mixedBigint) return undefined;
  switch (op) {
    case '+': return a + b;
    case '-': return a - b;
    case '*': return a * b;
    case '/':
      // Integer division by zero on BigInt throws RangeError.
      if (aIsBig && b === 0n) return undefined;
      return a / b;
    case '%':
      if (aIsBig && b === 0n) return undefined;
      return a % b;
    case '**':
      // Negative BigInt exponents throw RangeError; avoid runaway allocations.
      if (bIsBig && (b < 0n || b > 1024n)) return undefined;
      return a ** b;
    case '==': return a == b;   // eslint-disable-line eqeqeq
    case '!=': return a != b;   // eslint-disable-line eqeqeq
    case '===': return a === b;
    case '!==': return a !== b;
    case '<': return a < b;
    case '<=': return a <= b;
    case '>': return a > b;
    case '>=': return a >= b;
    case '&': return aIsBig ? (a & b) : ((a & b) | 0);
    case '|': return aIsBig ? (a | b) : ((a | b) | 0);
    case '^': return aIsBig ? (a ^ b) : ((a ^ b) | 0);
    case '<<':
      if (aIsBig && (b < -1024n || b > 1024n)) return undefined;
      return a << b;
    case '>>':
      if (aIsBig && (b < -1024n || b > 1024n)) return undefined;
      return a >> b;
    case '>>>':
      // BigInt doesn't support unsigned right shift — throws TypeError.
      if (aIsBig) return undefined;
      return a >>> b;
    case '&&': return a && b;
    case '||': return a || b;
    case '??': return a != null ? a : b;  // eslint-disable-line eqeqeq
    case 'in': return undefined;          // requires heap lookup
    case 'instanceof': return undefined;  // requires type system
    default: return undefined;
  }
}

// Classify whether a binary operation definitely throws or may throw
// a runtime JS exception (TypeError / RangeError). Returns null when
// the operation cannot throw, or `{ kind: 'definite'|'may', errorType }`.
function binOpThrowInfo(op, a, b) {
  if (!a || !b || a.kind === D.V.BOTTOM || b.kind === D.V.BOTTOM) return null;
  if (op === 'in') {
    if (b.kind === D.V.CONCRETE) {
      return { kind: 'definite', errorType: 'TypeError' };
    }
    if (b.kind === D.V.INTERVAL || b.kind === D.V.STR_PATTERN || b.kind === D.V.ONE_OF) {
      return { kind: 'definite', errorType: 'TypeError' };
    }
    if (b.kind === D.V.OPAQUE || b.kind === D.V.TOP) {
      const tn = b.typeName;
      if (tn === 'String' || tn === 'Number' || tn === 'Boolean' || tn === 'BigInt' || tn === 'Symbol') {
        return { kind: 'definite', errorType: 'TypeError' };
      }
      if (!tn) return { kind: 'may', errorType: 'TypeError' };
    }
    if (b.kind === D.V.DISJUNCT && Array.isArray(b.variants)) {
      let allThrow = true;
      let anyThrow = false;
      for (const v of b.variants) {
        const ti = binOpThrowInfo(op, a, v);
        if (ti) anyThrow = true;
        if (!ti || ti.kind !== 'definite') allThrow = false;
      }
      if (anyThrow) return { kind: allThrow ? 'definite' : 'may', errorType: 'TypeError' };
    }
    return null;
  }
  if (op === 'instanceof') {
    if (b.kind === D.V.CONCRETE || b.kind === D.V.INTERVAL || b.kind === D.V.STR_PATTERN) {
      return { kind: 'definite', errorType: 'TypeError' };
    }
    if (b.kind === D.V.OPAQUE && !b.typeName) {
      return { kind: 'may', errorType: 'TypeError' };
    }
    return null;
  }
  if (a.kind === D.V.CONCRETE && b.kind === D.V.CONCRETE) {
    const aIsBig = typeof a.value === 'bigint';
    const bIsBig = typeof b.value === 'bigint';
    if (aIsBig || bIsBig) {
      if (op === '+' && ((aIsBig && typeof b.value === 'string') || (bIsBig && typeof a.value === 'string'))) {
        return null;
      }
      const arithLike = op === '+' || op === '-' || op === '*' || op === '/'
        || op === '%' || op === '**' || op === '&' || op === '|' || op === '^'
        || op === '<<' || op === '>>' || op === '>>>';
      if (arithLike && aIsBig !== bIsBig) return { kind: 'definite', errorType: 'TypeError' };
      if ((op === '/' || op === '%') && bIsBig && b.value === 0n) return { kind: 'definite', errorType: 'RangeError' };
      if (op === '**' && bIsBig && b.value < 0n) return { kind: 'definite', errorType: 'RangeError' };
      if (op === '>>>' && aIsBig) return { kind: 'definite', errorType: 'TypeError' };
    }
  }
  return null;
}

// applySmtCallOp — build an SMT formula for a call's return value
// from a TypeDB method descriptor's `smtOp` hint and the caller-
// side formulas. Returns a Formula or null. Pure — no side
// effects on ctx.
//
// Known string-theory ops are mapped to the corresponding
// `src/smt.js` helper. `unmodelled:*` descriptors are explicit
// "we know this op exists but haven't translated it" markers —
// they return null at this layer; the call site decides whether
// to raise an `unsolvable-math` assumption based on whether the
// precision drop matters (i.e. whether the receiver or args
// carried formulas that would have been composable).
// Helper: resolve a JS `slice`/`substr` index against `lenF`.
// Positive/zero concrete integers pass through; negative concrete
// integers map to `max(0, len + bound)` via SMT `ite`. Symbolic or
// non-integer bounds return null so we never mis-refute.
function resolveJsSliceIndex(boundF, lenF, defaultF) {
  if (!boundF) return defaultF;
  if (boundF.value && boundF.value.kind === 'int') {
    if (boundF.value.val >= 0) return boundF;
    const shifted = SMT.mkArith('+', lenF, boundF);
    const neg = SMT.mkCmp('<', shifted, SMT.mkConst(0));
    return SMT.mkIte(neg, SMT.mkConst(0), shifted);
  }
  return null;
}

function applySmtCallOp(op, recv, args) {
  if (!op) return null;
  switch (op) {
    case 'identity':
      return recv || null;
    case 'identityArg0':
      return (args && args[0]) || null;
    case 'length':
      return SMT.mkLength(recv);
    case 'toLowerCase':
      return SMT.mkToLower(recv);
    case 'toUpperCase':
      return SMT.mkToUpper(recv);
    case 'jsToLowerCase':
    case 'jsToUpperCase':
    case 'jsTrim':
    case 'jsTrimStart':
    case 'jsTrimEnd': {
      if (!recv || !recv.stringResult) return null;
      const fnName = op === 'jsToLowerCase' ? 'js.toLowerCase'
        : (op === 'jsToUpperCase' ? 'js.toUpperCase'
          : (op === 'jsTrim' ? 'js.trim'
            : (op === 'jsTrimStart' ? 'js.trimStart' : 'js.trimEnd')));
      return SMT.mkApp(fnName, [recv], { stringResult: true });
    }
    case 'charAt':
      return SMT.mkAt(recv, args[0] || SMT.mkConst(0));
    case 'at': {
      if (!recv) return null;
      const lenF = SMT.mkLength(recv);
      if (!lenF || lenF.incompatible) return null;
      const idxF = resolveJsSliceIndex(args[0], lenF, SMT.mkConst(0));
      if (!idxF) return null;
      return SMT.mkAt(recv, idxF);
    }
    case 'substr': {
      if (!recv || !args[0]) return null;
      const lenF = SMT.mkLength(recv);
      if (!lenF || lenF.incompatible) return null;
      const startF = resolveJsSliceIndex(args[0], lenF, SMT.mkConst(0));
      if (!startF) return null;
      let subLen;
      if (!args[1]) {
        subLen = SMT.mkArith('-', lenF, startF);
      } else if (args[1].value && args[1].value.kind === 'int') {
        subLen = args[1].value.val <= 0 ? SMT.mkConst(0) : args[1];
      } else {
        return null;
      }
      return SMT.mkSubstr(recv, startF, subLen);
    }
    case 'slice': {
      if (!recv) return null;
      const lenF = SMT.mkLength(recv);
      if (!lenF || lenF.incompatible) return null;
      const startF = resolveJsSliceIndex(args[0], lenF, SMT.mkConst(0));
      const endF = resolveJsSliceIndex(args[1], lenF, lenF);
      if (!startF || !endF) return null;
      const subLen = SMT.mkArith('-', endF, startF);
      return SMT.mkSubstr(recv, startF, subLen);
    }
    case 'substring': {
      // JS `substring(a, b)` clamps negatives to 0 and swaps a/b if a > b.
      if (!recv) return null;
      const lenF = SMT.mkLength(recv);
      if (!lenF || lenF.incompatible) return null;
      let aVal = 0;
      if (args[0]) {
        if (!args[0].value || args[0].value.kind !== 'int') return null;
        aVal = Math.max(0, args[0].value.val);
      }
      if (!args[1]) {
        const startF = SMT.mkConst(aVal);
        return SMT.mkSubstr(recv, startF, SMT.mkArith('-', lenF, startF));
      }
      if (!args[1].value || args[1].value.kind !== 'int') return null;
      const bVal = Math.max(0, args[1].value.val);
      const lo = Math.min(aVal, bVal);
      const hi = Math.max(aVal, bVal);
      return SMT.mkSubstr(recv, SMT.mkConst(lo), SMT.mkConst(hi - lo));
    }
    case 'concat': {
      let out = recv;
      for (let i = 0; i < args.length; i++) {
        if (!out || !args[i]) return null;
        out = SMT.mkConcat(out, args[i]);
      }
      return out;
    }
    case 'replace':
    case 'replaceAll': {
      if (!recv || !args[0] || !args[1]) return null;
      // RegExp first arg or `$` replacement patterns (`$&`, `$$`, `$1`, ...)
      // differ from Z3 literal string replace.
      if (args[0].incompatible || args[1].incompatible) return null;
      if (!args[1].value || args[1].value.kind !== 'str' ||
          args[1].value.val.indexOf('$') !== -1) {
        return null;
      }
      if (op === 'replaceAll' && args[0].value && args[0].value.kind === 'str' &&
          args[0].value.val === '') {
        return null;
      }
      return op === 'replace'
        ? SMT.mkReplace(recv, args[0], args[1])
        : SMT.mkReplaceAll(recv, args[0], args[1]);
    }
    case 'indexOf': {
      if (!recv || !args[0]) return null;
      if (args.length > 1 && args[1]) {
        if (!args[1].value || args[1].value.kind !== 'int') return null;
      }
      return SMT.mkIndexOf(recv, args[0], args[1]);
    }
    case 'includes': {
      if (!recv || !args[0]) return null;
      if (args.length <= 1 || !args[1]) {
        return SMT.mkContains(recv, args[0]);
      }
      if (!args[1].value || args[1].value.kind !== 'int') return null;
      const p = Math.max(0, args[1].value.val);
      if (p === 0) return SMT.mkContains(recv, args[0]);
      const lenF = SMT.mkLength(recv);
      if (!lenF || lenF.incompatible) return null;
      const tail = SMT.mkSubstr(recv, SMT.mkConst(p), SMT.mkArith('-', lenF, SMT.mkConst(p)));
      return SMT.mkContains(tail, args[0]);
    }
    case 'startsWith': {
      if (!recv || !args[0]) return null;
      if (args.length <= 1 || !args[1]) {
        return SMT.mkPrefixOf(args[0], recv);
      }
      if (!args[1].value || args[1].value.kind !== 'int') return null;
      const p = Math.max(0, args[1].value.val);
      if (p === 0) return SMT.mkPrefixOf(args[0], recv);
      const lenF = SMT.mkLength(recv);
      if (!lenF || lenF.incompatible) return null;
      const tail = SMT.mkSubstr(recv, SMT.mkConst(p), SMT.mkArith('-', lenF, SMT.mkConst(p)));
      return SMT.mkPrefixOf(args[0], tail);
    }
    case 'endsWith': {
      if (!recv || !args[0]) return null;
      if (args.length <= 1 || !args[1]) {
        return SMT.mkSuffixOf(args[0], recv);
      }
      if (!args[1].value || args[1].value.kind !== 'int') return null;
      const p = Math.max(0, args[1].value.val);
      const head = SMT.mkSubstr(recv, SMT.mkConst(0), SMT.mkConst(p));
      return SMT.mkSuffixOf(args[0], head);
    }
    default:
      // 'unmodelled:*' and unknown ops fall through.
      return null;
  }
}

module.exports = {
  formulaOf,
  isStringLikeValue,
  nullishness,
  computeBinOp,
  computeIntervalBinOp,
  buildBinOpFormula,
  evalJsBinOp,
  binOpThrowInfo,
  resolveJsSliceIndex,
  applySmtCallOp,
};
