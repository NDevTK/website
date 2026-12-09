// domain.js — abstract domain: Value lattice, State, lattice operations
//
// Everything in this file is pure data + pure functions. No side effects
// beyond creating new immutable records. Every lattice operation is
// monotone: `join(a, b) ⊒ a` and `join(a, b) ⊒ b`.

'use strict';

// --- Value kinds ---------------------------------------------------------
//
// Closed enumeration. The worklist joins always produce one of these
// kinds; no ad-hoc representations leak into the public API.

const V = Object.freeze({
  BOTTOM:      'bottom',      // ⊥ — no value / unreachable
  CONCRETE:    'concrete',    // single primitive or ObjRef
  ONE_OF:      'oneOf',       // finite set of concretes
  INTERVAL:    'interval',    // numeric [lo, hi]
  STR_PATTERN: 'strPattern',  // string with prefix/suffix/contains refinements
  OBJECT:      'object',      // heap object reference
  CLOSURE:     'closure',     // function closure
  OPAQUE:      'opaque',      // unknown; records an assumption chain
  DISJUNCT:    'disjunct',    // disjunction of incompatible-shape variants
  TOP:         'top',         // ⊤ — any value
});

// --- DISJUNCT (per-path type / shape tracking) --------------------------
//
// A Disjunct value represents the union of several "shape variants"
// that cannot be cleanly merged into a single non-Top abstraction.
// The motivating case: a register that holds an HTMLAnchorElement
// on one path and an HTMLIFrameElement on another. Without
// disjuncts, the join would collapse both to Opaque(typeName=null)
// and downstream `el.href = ...` / `el.src = ...` sink lookups
// would fail because they need a concrete typeName to consult
// the TypeDB.
//
// A Disjunct's variants are themselves regular Values — each carries
// its own kind, typeName, value/values, formula, labels, and
// provenance. The Disjunct is essentially a tagged union; its
// own labels field is the union of all variant labels (so taint
// flows still work without iterating every variant).
//
// Operations on Disjuncts fan out: `applyGetProp` resolves the
// property on each variant and rebuilds a Disjunct of the
// per-variant results. `refineByType` filters variants whose
// type doesn't match. Sink classification iterates every variant
// (different element types may have different sinks under the
// same property name).
//
// Variants are normalized at construction time: nested Disjuncts
// are flattened, duplicate variants (by structural key) are
// deduped, and a single-variant Disjunct collapses back to that
// variant. A Disjunct never contains a Bottom variant — those
// are filtered.
//
// The lattice ordering is "subset of variants": leq(a, b) if every
// variant in a has a corresponding variant in b that's >= it.

// --- Value constructors -------------------------------------------------
//
// Every constructed Value is immediately frozen so downstream
// consumers cannot mutate lattice entries. Provenance is a list of
// source Locations where the value acquired its current shape.

// --- Taint labels ------------------------------------------------------
//
// Every value carries an optional frozen `labels` field — a
// read-only Set<string> of taint labels it's accumulated. Labels
// propagate through binary operations, property reads, and call
// results via simple set union; sanitizers clear them. The
// vocabulary is drawn from the TypeDB's `source` fields
// ('url', 'cookie', 'referrer', 'network', 'postMessage', ...)
// plus anything a consumer declares in a custom DB.
//
// Factories accept an optional `labels` argument. When omitted
// the value has no labels. The `withLabels(v, set)` helper
// returns a copy with a new label set attached.
//
// Why a Set<string> instead of an array: taint is unordered,
// and unioning sets is O(|a|+|b|) with no dedup pass.
const EMPTY_LABELS = Object.freeze(new Set());

function freezeLabels(labels) {
  if (!labels) return EMPTY_LABELS;
  if (labels === EMPTY_LABELS) return labels;
  if (labels instanceof Set) {
    if (labels.size === 0) return EMPTY_LABELS;
    // Freeze by wrapping in a new Set (Sets aren't freezable
    // but references can be; we rely on the caller not
    // mutating the returned Set — a convention enforced by
    // `withLabels` being the only mutation API).
    return Object.freeze(new Set(labels));
  }
  if (Array.isArray(labels)) {
    if (labels.length === 0) return EMPTY_LABELS;
    return Object.freeze(new Set(labels));
  }
  return EMPTY_LABELS;
}

function unionLabels(a, b) {
  const la = (a && a.labels) || EMPTY_LABELS;
  const lb = (b && b.labels) || EMPTY_LABELS;
  if (la.size === 0) return lb;
  if (lb.size === 0) return la;
  if (la === lb) return la;
  const out = new Set(la);
  for (const x of lb) out.add(x);
  return Object.freeze(out);
}

// unionAssumptionIds(a, b) — analogue of unionLabels for
// assumption id lists. Each value carries an `assumptionIds`
// array (undefined / empty on most values, populated on
// Opaque / widened Top / imprecise-index over-approximations).
// join() threads the union through so a Top produced by
// widening keeps every id that contributed to it.
function unionAssumptionIds(a, b) {
  const ia = (a && a.assumptionIds) || null;
  const ib = (b && b.assumptionIds) || null;
  if (!ia || ia.length === 0) return ib || null;
  if (!ib || ib.length === 0) return ia || null;
  if (ia === ib) return ia;
  const seen = new Set(ia);
  const out = ia.slice();
  for (const id of ib) {
    if (!seen.has(id)) { seen.add(id); out.push(id); }
  }
  return out;
}

// Return a new value with `labels` added to its label set. Used
// by transfer functions when a read or call produces a tainted
// result.
function withLabels(value, labels) {
  if (!value || value.kind === V.BOTTOM) return value;
  const existing = value.labels || EMPTY_LABELS;
  const incoming = labels instanceof Set ? labels : new Set(labels || []);
  if (incoming.size === 0) return value;
  // Disjuncts: propagate the labels into every variant so each
  // variant carries its share of the taint and downstream
  // operations on the disjunct see the full label set.
  if (value.kind === V.DISJUNCT) {
    const newVariants = value.variants.map(v => withLabels(v, incoming));
    // Rebuild via factory to refresh the disjunct envelope's
    // label set (factory recomputes it as the union).
    return disjunct(newVariants, value.provenance);
  }
  // Union in place is cheaper than rebuilding the set, but the
  // result must stay frozen. Allocate fresh.
  const out = new Set(existing);
  for (const x of incoming) out.add(x);
  const frozen = Object.freeze(out);
  // Clone the value with the new label set. We rebuild via the
  // appropriate factory so the frozen envelope is preserved.
  return cloneWithLabels(value, frozen);
}

// Clone a value's envelope with a new labels field. All factory-
// produced values are frozen; we can't mutate them, so we
// reconstruct via a shallow copy. Adding raw labels clears any
// prior `sanitizedFor` marker because the newly added taint has
// not passed through a sanitizer.
function cloneWithLabels(value, labels) {
  const base = Object.assign({}, value);
  base.labels = labels;
  if (base.sanitizedFor) delete base.sanitizedFor;
  return Object.freeze(base);
}

// --- Context-scoped sanitizer metadata ----------------------------------
//
// Some sanitizers neutralize only specific sink classes (e.g.,
// DOMPurify.sanitize neutralizes 'html' but NOT 'code' / eval;
// encodeURI neutralizes 'html' but NOT 'navigation' / 'url'
// because ':' survives). A Value carrying taint labels may also
// carry a frozen `sanitizedFor: Set<string>` naming the sink
// types it is safe for.
//
// Lattice ordering: more sanitized is LOWER (fewer sinks fire),
// unsanitized (null / empty) is HIGHER.
//   - a ⊑ b requires: if a has labels, then b.sanitizedFor ⊆ a.sanitizedFor.
//   - mergeSanitizedFor(a, b): when only one operand carries
//     labels, keep that operand's sanitizedFor (e.g.
//     `"safe-" + encodeURIComponent(h)` stays safe for html/url);
//     when both carry labels, intersect their sanitizedFor sets
//     (e.g. `DOMPurify.sanitize(a) + b` loses 'html' safety).
function freezeSanitizedFor(s) {
  if (!s) return null;
  if (s instanceof Set) {
    if (s.size === 0) return null;
    return Object.freeze(new Set(s));
  }
  if (Array.isArray(s)) {
    if (s.length === 0) return null;
    return Object.freeze(new Set(s));
  }
  return null;
}

function withSanitizedFor(value, sinks) {
  if (!value || value.kind === V.BOTTOM) return value;
  const san = freezeSanitizedFor(sinks);
  if (!san && !value.sanitizedFor) return value;
  if (value.kind === V.DISJUNCT) {
    const newVariants = value.variants.map(v => withSanitizedFor(v, san));
    return disjunct(newVariants, value.provenance);
  }
  const base = Object.assign({}, value);
  if (san) base.sanitizedFor = san;
  else delete base.sanitizedFor;
  return Object.freeze(base);
}

function mergeSanitizedFor(a, b) {
  const hasLA = !!(a && a.labels && a.labels.size > 0);
  const hasLB = !!(b && b.labels && b.labels.size > 0);
  if (!hasLA && !hasLB) return null;
  if (hasLA && !hasLB) {
    return (a.sanitizedFor && a.sanitizedFor.size > 0) ? a.sanitizedFor : null;
  }
  if (!hasLA && hasLB) {
    return (b.sanitizedFor && b.sanitizedFor.size > 0) ? b.sanitizedFor : null;
  }
  const sa = a.sanitizedFor;
  const sb = b.sanitizedFor;
  if (!sa || sa.size === 0 || !sb || sb.size === 0) return null;
  if (sa === sb) return sa;
  const out = new Set();
  for (const x of sa) {
    if (sb.has(x)) out.add(x);
  }
  return out.size > 0 ? Object.freeze(out) : null;
}

function sanitizedForEqual(sa, sb) {
  const aEmpty = !sa || sa.size === 0;
  const bEmpty = !sb || sb.size === 0;
  if (aEmpty && bEmpty) return true;
  if (aEmpty !== bEmpty) return false;
  if (sa === sb) return true;
  if (sa.size !== sb.size) return false;
  for (const x of sa) if (!sb.has(x)) return false;
  return true;
}

function sanitizedForLeq(a, b) {
  // If `a` carries no taint labels, `a` can fire on zero sinks,
  // so it is below `b` regardless of `b.sanitizedFor`.
  if (!a || !a.labels || a.labels.size === 0) return true;
  const sb = b && b.sanitizedFor;
  if (!sb || sb.size === 0) return true;
  const sa = a.sanitizedFor;
  if (!sa || sa.size === 0) return false;
  if (sa === sb) return true;
  if (sb.size > sa.size) return false;
  for (const x of sb) {
    if (!sa.has(x)) return false;
  }
  return true;
}

function attachMeta(val, ids, sanitizedFor) {
  let out = val;
  if (ids && ids.length > 0) out = withAssumptionIds(out, ids);
  if (sanitizedFor && sanitizedFor.size > 0 && out && out.labels && out.labels.size > 0) {
    out = withSanitizedFor(out, sanitizedFor);
  }
  return out;
}

// --- SMT formula attachment ---------------------------------------------
//
// Every Value can optionally carry a `formula` field — an SMT
// formula record (from src/smt.js) that represents the value
// symbolically. For pure concrete values this is the SMT-LIB
// literal; for opaque source reads it's a fresh symbolic
// variable; for binary-op results it's the symbolic combination
// of operand formulas.
//
// The formula is the bridge to Phase D's Z3 layer: when the
// engine asks "is this branch reachable", it conjoins the path
// condition (built from branch formulas) with the negation of
// the condition under test. Z3 returns sat/unsat/unknown.
//
// `withFormula(v, f)` returns a new frozen Value with the
// formula attached. The Value's lattice kind is preserved.
//
// For Disjuncts, the formula is attached to every variant so
// each variant has the same SMT representation. (A future
// refinement may keep per-variant formulas — for now the call
// site has no way to distinguish them.)
function withFormula(value, formula) {
  if (!value || value.kind === V.BOTTOM) return value;
  if (!formula) return value;
  if (value.kind === V.DISJUNCT) {
    const newVariants = value.variants.map(v => withFormula(v, formula));
    const d = disjunct(newVariants, value.provenance);
    if (d.kind === V.DISJUNCT) {
      const base = Object.assign({}, d);
      base.formula = formula;
      return Object.freeze(base);
    }
    return d;
  }
  const base = Object.assign({}, value);
  base.formula = formula;
  return Object.freeze(base);
}

// `withAssumptionIds(v, ids)` — return a new frozen Value
// with the given assumption ids unioned onto its
// `assumptionIds` field. Works on every Value kind (not
// just Opaque): for Concrete / OneOf / Interval / Array /
// Object / Closure we add the field, and emitTaintFlow
// picks it up when building the flow's assumptionIds.
//
// This is how over-approximations like the
// `imprecise-index` join in applyGetIndex attach their
// assumption id to the produced value so every downstream
// flow carries it in `flow.assumptionIds`.
function withAssumptionIds(value, ids) {
  if (!value || value.kind === V.BOTTOM) return value;
  if (!ids || !ids.length) return value;
  if (value.kind === V.DISJUNCT) {
    const newVariants = value.variants.map(v => withAssumptionIds(v, ids));
    return disjunct(newVariants, value.provenance);
  }
  const existing = value.assumptionIds || EMPTY_IDS;
  const seen = new Set(existing);
  const merged = existing.slice();
  for (const id of ids) {
    if (!seen.has(id)) { seen.add(id); merged.push(id); }
  }
  if (merged.length === existing.length) return value;
  const base = Object.assign({}, value);
  base.assumptionIds = Object.freeze(merged);
  return Object.freeze(base);
}

const EMPTY_IDS = Object.freeze([]);

// --- DOM cells ----------------------------------------------------------
//
// A DOM element is an Opaque value: the analyzer cannot read the
// live tree, so its content is unknowable. But its IDENTITY often
// is knowable — `document.getElementById("out")` denotes the same
// element every time it is evaluated. `withDomCell` tags such a
// value with a stable heap-cell id derived from the access path
// (see transfer.domCellKey), which turns the DOM into a tracked
// state channel: a write through one access path is visible to a
// read through the same path, in a later statement or a different
// event handler.
//
// The tag does NOT change the value's lattice position. It is a
// pointer to a heap cell holding the fields analyzed code wrote;
// anything not written there stays as opaque as before.
function withDomCell(value, cellId) {
  if (!value || !cellId || value.kind === V.BOTTOM) return value;
  if (value.domCell === cellId) return value;
  if (value.kind === V.DISJUNCT) {
    return disjunct(value.variants.map(v => withDomCell(v, cellId)),
      value.provenance);
  }
  const base = Object.assign({}, value);
  base.domCell = cellId;
  return Object.freeze(base);
}

// Read a Value's formula. Falls back to a const formula for
// concrete primitives so callers don't need to special-case.
// Returns null only when the value has no symbolic representation
// (e.g. opaque without an attached symbol, top, bottom).
function valueFormula(value) {
  if (!value) return null;
  if (value.formula) return value.formula;
  // No formula attached. The caller (smt.js) handles null
  // correctly — formulas built from null operands produce null.
  return null;
}

// --- Branch refinement --------------------------------------------------
//
// Given a value and a constraint of the form `value === literal`
// (or `!==`), return a refined value that's sound on the side
// of the branch where the constraint holds. This is the Layer
// 1-2 piece of branch sensitivity: values whose static lattice
// representation contradicts the test become Bottom, eliminating
// the false-positive flow.
//
// Rules:
//   refineEq(Concrete c, lit) →
//     c === lit ? Concrete(c) : Bottom
//   refineEq(OneOf vs, lit) →
//     lit ∈ vs ? Concrete(lit) : Bottom
//   refineEq(Opaque, lit) → Opaque (cannot refine the lattice;
//     the path-condition formula tracks the constraint instead)
//   refineEq(Top, lit) → Top
//   refineEq(Bottom, _) → Bottom
//
//   refineNeq(Concrete c, lit) →
//     c === lit ? Bottom : Concrete(c)
//   refineNeq(OneOf vs, lit) →
//     OneOf (vs - {lit}) — collapses to Concrete when one element remains,
//     Bottom when zero
//   refineNeq(Opaque, lit) → Opaque (no lattice change)
//   refineNeq(Top, lit) → Top
//
// Refinement preserves labels, formulas, and provenance — only the
// shape narrows.
function preserveValueMeta(orig, narrowed) {
  let out = narrowed;
  if (orig.formula) out = withFormula(out, orig.formula);
  if (orig.assumptionIds && orig.assumptionIds.length > 0) out = withAssumptionIds(out, orig.assumptionIds);
  if (orig.sanitizedFor && orig.sanitizedFor.size > 0 && out.labels && out.labels.size > 0) {
    out = withSanitizedFor(out, orig.sanitizedFor);
  }
  return out;
}

function refineEq(value, literal) {
  if (!value) return value;
  if (value.kind === V.BOTTOM) return value;
  // Disjunct: refine every variant independently and recombine.
  // A variant that contradicts the equality becomes Bottom and
  // is dropped by the disjunct factory — this is how per-path
  // type refinement works for mixed-type values like
  // `x = cond ? "admin" : 42`.
  if (value.kind === V.DISJUNCT) {
    return disjunctMap(value, (v) => refineEq(v, literal));
  }
  if (value.kind === V.CONCRETE) {
    return strictEq(value.value, literal) ? value : bottom();
  }
  if (value.kind === V.ONE_OF) {
    for (const v of value.values) {
      if (strictEq(v, literal)) {
        // Build a concrete with the same labels/provenance/formula/meta.
        const c = concrete(literal, value.typeName, value.provenance, value.labels);
        return preserveValueMeta(value, c);
      }
    }
    return bottom();
  }
  // Opaque / Top / Object / Closure / Interval / StrPattern: leave alone.
  // The path condition (B3) carries the equality constraint at the
  // formula level for the SMT layer to consume.
  return value;
}

// Evaluate JS relational comparison `v op literal` without throwing
// (handling string-to-number coercion, null, booleans, BigInt,
// undefined, and NaN faithfully).
function jsRelationalCompare(v, op, literal) {
  if (typeof v === 'symbol') return false;
  switch (op) {
    case '<':  return v < literal;
    case '<=': return v <= literal;
    case '>':  return v > literal;
    case '>=': return v >= literal;
    default:   return true;
  }
}

function invertRangeOp(op) {
  switch (op) {
    case '<':  return '>=';
    case '<=': return '>';
    case '>':  return '<=';
    case '>=': return '<';
    default:   return op;
  }
}

// refineNumericRange(value, op, lit, negated) — narrow a value to
// "values for which `value op lit` holds (or fails when negated)",
// where `op` is one of '<', '<=', '>', '>=' and `lit` is
// a concrete number. Used by refineForBranch when a
// branch tests `x < N` or similar.
//
// Rules:
//   CONCRETE(c) op lit → c if JS comparison matches else Bottom
//   ONE_OF([vs])       → filter vs using JS comparison semantics
//                        (preserving numeric strings like "2" < 5
//                        and undefined/NaN on negated branches)
//   INTERVAL(lo, hi)   → shrink the bound on the side the
//                        comparison constrains (integer -1/+1
//                        adjustment only when both interval and
//                        literal are known integers)
//   OPAQUE / TOP       → unchanged (no lattice narrowing;
//                        the path-condition formula tracks
//                        the constraint for SMT)
function refineNumericRange(value, op, literal, negated) {
  if (!value || value.kind === V.BOTTOM) return value;
  if (typeof literal !== 'number' || !Number.isFinite(literal)) return value;
  const isNeg = !!negated;
  const satisfies = (v) => {
    const res = jsRelationalCompare(v, op, literal);
    return isNeg ? !res : res;
  };
  if (value.kind === V.CONCRETE) {
    return satisfies(value.value) ? value : bottom();
  }
  if (value.kind === V.ONE_OF) {
    const kept = value.values.filter(satisfies);
    if (kept.length === 0) return bottom();
    if (kept.length === 1) {
      return preserveValueMeta(value, concrete(kept[0], value.typeName, value.provenance, value.labels));
    }
    return preserveValueMeta(value, oneOf(kept, value.typeName, value.provenance, value.labels));
  }
  if (value.kind === V.INTERVAL) {
    // Intervals only hold real numbers (never NaN/undefined), so
    // inverting the operator on the negated branch is exact.
    const effOp = isNeg ? invertRangeOp(op) : op;
    let lo = value.lo;
    let hi = value.hi;
    const isInt = value.isInt !== false && Number.isInteger(literal);
    const nextIsInt = value.isInt !== false && Number.isInteger(literal);
    switch (effOp) {
      case '<':
        hi = isInt ? Math.min(hi, literal - 1)
                   : Math.min(hi, literal);
        break;
      case '<=':
        hi = Math.min(hi, literal);
        break;
      case '>':
        lo = isInt ? Math.max(lo, literal + 1)
                   : Math.max(lo, literal);
        break;
      case '>=':
        lo = Math.max(lo, literal);
        break;
    }
    if (lo > hi) return bottom();
    if (lo === hi && Number.isFinite(lo)) {
      return preserveValueMeta(value, concrete(lo, value.typeName, value.provenance, value.labels));
    }
    return preserveValueMeta(value, interval(lo, hi, value.provenance, value.labels, nextIsInt));
  }
  if (value.kind === V.DISJUNCT) {
    return disjunctMap(value, (v) => refineNumericRange(v, op, literal, isNeg));
  }
  return value;
}

function refineNeq(value, literal) {
  if (!value) return value;
  if (value.kind === V.BOTTOM) return value;
  if (value.kind === V.DISJUNCT) {
    return disjunctMap(value, (v) => refineNeq(v, literal));
  }
  if (value.kind === V.CONCRETE) {
    return strictEq(value.value, literal) ? bottom() : value;
  }
  if (value.kind === V.ONE_OF) {
    const remaining = [];
    for (const v of value.values) {
      if (!strictEq(v, literal)) remaining.push(v);
    }
    if (remaining.length === 0) return bottom();
    if (remaining.length === 1) {
      const c = concrete(remaining[0], value.typeName, value.provenance, value.labels);
      return preserveValueMeta(value, c);
    }
    const o = oneOf(remaining, value.typeName, value.provenance, value.labels);
    return preserveValueMeta(value, o);
  }
  return value;
}

// JavaScript strict equality on lattice-extracted primitive
// values. Mirrors `===` semantics including NaN inequality.
function strictEq(a, b) {
  if (a === null && b === null) return true;
  if (a === undefined && b === undefined) return true;
  if (typeof a !== typeof b) return false;
  if (typeof a === 'number') {
    if (Number.isNaN(a) || Number.isNaN(b)) return false;
    return a === b;
  }
  return a === b;
}

// --- typeof / instanceof refinement -------------------------------------
//
// These helpers back Wave 1's B5 extension for runtime type-check
// predicates. They narrow a Value to the subset of shapes that
// are consistent with `typeof v === typeStr` (refineByType) or
// `v instanceof ctorName` (refineInstanceof). Disjunct variants
// are filtered one at a time and the factory collapses or drops
// incompatible variants automatically.
//
// Rules for refineByType(value, typeStr):
//   Concrete:    jsTypeof(value) === typeStr ? keep : Bottom
//   OneOf:       filter values by jsTypeof
//   Opaque:      if typeName is in the db and maps to a
//                JS typeof category that differs from typeStr,
//                Bottom. Otherwise preserve (the formula carries
//                the constraint into the SMT layer).
//   Object:      typeof === 'object' (or 'function' for Closure)
//   Closure:     typeof === 'function'
//   Interval:    typeof === 'number'
//   StrPattern:  typeof === 'string'
//   Disjunct:    map over variants
//   Top/Bottom:  unchanged
function refineByType(value, typeStr, db) {
  if (!value) return value;
  if (value.kind === V.BOTTOM) return value;
  if (value.kind === V.DISJUNCT) {
    return disjunctMap(value, (v) => refineByType(v, typeStr, db));
  }
  if (value.kind === V.CONCRETE) {
    return jsTypeof(value.value) === typeStr ? value : bottom();
  }
  if (value.kind === V.ONE_OF) {
    const remaining = [];
    for (const v of value.values) {
      if (jsTypeof(v) === typeStr) remaining.push(v);
    }
    if (remaining.length === 0) return bottom();
    if (remaining.length === 1) {
      const c = concrete(remaining[0], value.typeName, value.provenance, value.labels);
      return preserveValueMeta(value, c);
    }
    return preserveValueMeta(value, oneOf(remaining, value.typeName, value.provenance, value.labels));
  }
  if (value.kind === V.OBJECT) {
    const t = (value.typeName && value.typeName.startsWith('class:')) ? 'function' : 'object';
    return typeStr === t ? value : bottom();
  }
  if (value.kind === V.CLOSURE || value.boundCall || value.boundMethod) {
    return typeStr === 'function' ? value : bottom();
  }
  if (value.kind === V.INTERVAL)    return typeStr === 'number' ? value : bottom();
  if (value.kind === V.STR_PATTERN) return typeStr === 'string' ? value : bottom();
  if (value.kind === V.OPAQUE && value.typeName) {
    const expected = typeNameToTypeof(value.typeName, db);
    if (expected && expected !== typeStr) return bottom();
    return value;
  }
  // Opaque(null), Top: can't decide, preserve.
  return value;
}

function refineNotByType(value, typeStr, db) {
  if (!value) return value;
  if (value.kind === V.BOTTOM) return value;
  if (value.kind === V.DISJUNCT) {
    return disjunctMap(value, (v) => refineNotByType(v, typeStr, db));
  }
  if (value.kind === V.CONCRETE) {
    return jsTypeof(value.value) === typeStr ? bottom() : value;
  }
  if (value.kind === V.ONE_OF) {
    const remaining = [];
    for (const v of value.values) {
      if (jsTypeof(v) !== typeStr) remaining.push(v);
    }
    if (remaining.length === 0) return bottom();
    if (remaining.length === 1) {
      const c = concrete(remaining[0], value.typeName, value.provenance, value.labels);
      return preserveValueMeta(value, c);
    }
    return preserveValueMeta(value, oneOf(remaining, value.typeName, value.provenance, value.labels));
  }
  if (value.kind === V.OBJECT) {
    const t = (value.typeName && value.typeName.startsWith('class:')) ? 'function' : 'object';
    return typeStr === t ? bottom() : value;
  }
  if (value.kind === V.CLOSURE || value.boundCall || value.boundMethod) {
    return typeStr === 'function' ? bottom() : value;
  }
  if (value.kind === V.INTERVAL)    return typeStr === 'number' ? bottom() : value;
  if (value.kind === V.STR_PATTERN) return typeStr === 'string' ? bottom() : value;
  if (value.kind === V.OPAQUE && value.typeName) {
    const expected = typeNameToTypeof(value.typeName, db);
    if (expected && expected === typeStr) return bottom();
    return value;
  }
  return value;
}

// jsTypeof — mirror of JS `typeof` on a concrete primitive.
function jsTypeof(v) {
  if (v === null) return 'object';
  if (v === undefined) return 'undefined';
  return typeof v;
}

// typeNameToTypeof — map a TypeDB type name to the JS typeof
// category of values of that type, or null if unknown. Callable
// globals (`Global*`, `class:*`, or TypeDB descriptors with
// `.call`/`.construct`) map to `'function'`; `Int` / `Bool` map
// to `'number'` / `'boolean'`.
function typeNameToTypeof(typeName, db) {
  if (!typeName || typeof typeName !== 'string') return null;
  if (typeName === 'string' || typeName === 'String') return 'string';
  if (typeName === 'number' || typeName === 'Number' || typeName === 'Int') return 'number';
  if (typeName === 'boolean' || typeName === 'Boolean' || typeName === 'Bool') return 'boolean';
  if (typeName === 'undefined') return 'undefined';
  if (typeName === 'function' || typeName === 'Function') return 'function';
  if (typeName === 'bigint' || typeName === 'BigInt') return 'bigint';
  if (typeName === 'symbol' || typeName === 'Symbol') return 'symbol';
  if (typeName === 'null') return 'object';
  if (typeName === 'unknown' || typeName === 'any') return null;
  if (typeName.startsWith('Global') || typeName.startsWith('class:')) return 'function';
  if (db && db.types) {
    if (Object.prototype.hasOwnProperty.call(db.types, typeName)) {
      const td = db.types[typeName];
      if (td && (td.call || td.construct)) return 'function';
      return 'object';
    }
    if (typeName === 'Object' || typeName === 'Array' || typeName === 'RegExp' ||
        typeName === 'Date' || typeName === 'Map' || typeName === 'Set' ||
        typeName === 'Error' || typeName === 'Promise') {
      return 'object';
    }
    return null;
  }
  // Without a TypeDB, named DOM/host/builtin types default to 'object'.
  return 'object';
}

function isPrimitiveTypeName(tn) {
  return tn === 'string' || tn === 'String' ||
         tn === 'number' || tn === 'Number' || tn === 'Int' ||
         tn === 'boolean' || tn === 'Boolean' || tn === 'Bool' ||
         tn === 'undefined' || tn === 'null' ||
         tn === 'bigint' || tn === 'BigInt' ||
         tn === 'symbol' || tn === 'Symbol';
}

function hasTypeInDB(db, name) {
  return !!(db && db.types && typeof name === 'string' &&
    Object.prototype.hasOwnProperty.call(db.types, name));
}

// --- instanceof refinement ----------------------------------------------
//
// refineInstanceof(value, ctorName, db) narrows `value` to the
// branch where `value instanceof ctorName` holds. The
// refinement walks the TypeDB `extends` chain (and optionally
// `interfaces`) to decide whether a typeName satisfies
// `instanceof ctorName`.
//
// Primitives never satisfy instanceof (refine → Bottom on the
// positive side; preserve on the negative side). Disjunct
// variants are filtered per-variant, enabling the key use case:
//
//   var el = cond ? createElement('a') : createElement('iframe');
//   if (el instanceof HTMLAnchorElement) {
//       el.href = ...;   // only the anchor variant survives here
//   }
//
// Superclass→subclass narrowing (e.g. `HTMLElement` tested with
// `instanceof HTMLAnchorElement`) narrows `typeName` to the
// subclass rather than returning Bottom, and unknown/user class
// hierarchies are preserved conservatively.
function refineInstanceof(value, ctorName, db) {
  if (!value) return value;
  if (value.kind === V.BOTTOM) return value;
  if (value.kind === V.DISJUNCT) {
    return disjunctMap(value, (v) => refineInstanceof(v, ctorName, db));
  }
  if (value.kind === V.CONCRETE) return bottom();  // primitives fail
  if (value.kind === V.ONE_OF)   return bottom();  // all-primitive collapse
  if (value.kind === V.INTERVAL || value.kind === V.STR_PATTERN) return bottom();
  if (value.kind === V.OBJECT || value.kind === V.OPAQUE || value.kind === V.CLOSURE) {
    if (isPrimitiveTypeName(value.typeName)) return bottom();
    if (ctorName === 'Object') return value;
    if (ctorName === 'Function') {
      if (value.kind === V.CLOSURE) return value;
      if (value.kind === V.OBJECT) return bottom();
      const cat = typeNameToTypeof(value.typeName, db);
      if (cat === 'function') return value;
      if (cat === 'object') return bottom();
      return value;
    }
    if (!value.typeName) return value;     // unknown — preserve
    if (typeChainIncludes(db, value.typeName, ctorName)) return value;
    // Superclass → subclass narrowing (e.g., HTMLElement → HTMLAnchorElement):
    // the runtime value can be a more specific subtype; narrow typeName.
    if (typeChainIncludes(db, ctorName, value.typeName)) {
      const narrowed = Object.assign({}, value);
      narrowed.typeName = ctorName;
      return Object.freeze(narrowed);
    }
    if (value.typeName === 'Object') {
      if (hasTypeInDB(db, ctorName)) {
        const narrowed = Object.assign({}, value);
        narrowed.typeName = ctorName;
        return Object.freeze(narrowed);
      }
      return value;
    }
    // User classes or types not modelled in the TypeDB: preserve
    // conservatively rather than killing reachable branches.
    if (!hasTypeInDB(db, value.typeName) || !hasTypeInDB(db, ctorName)) {
      return value;
    }
    return bottom();
  }
  return value;
}

function refineNotInstanceof(value, ctorName, db) {
  if (!value) return value;
  if (value.kind === V.BOTTOM) return value;
  if (value.kind === V.DISJUNCT) {
    return disjunctMap(value, (v) => refineNotInstanceof(v, ctorName, db));
  }
  // Primitives never satisfy instanceof, so the negation always
  // holds for them — preserve.
  if (value.kind === V.CONCRETE || value.kind === V.ONE_OF ||
      value.kind === V.INTERVAL || value.kind === V.STR_PATTERN) {
    return value;
  }
  if (value.kind === V.CLOSURE && ctorName === 'Function') return bottom();
  if (value.kind === V.OBJECT || value.kind === V.OPAQUE || value.kind === V.CLOSURE) {
    if (!value.typeName) return value;
    if (typeChainIncludes(db, value.typeName, ctorName)) return bottom();
    return value;
  }
  return value;
}

// True iff typeName transitively extends or implements ctorName
// in the TypeDB. Walks the `extends` chain and the optional
// `interfaces` array.
function typeChainIncludes(db, typeName, ctorName) {
  if (!typeName || !ctorName) return false;
  if (typeName === ctorName) return true;
  if (!db || !db.types) return false;
  const seen = new Set();
  let cur = typeName;
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    if (cur === ctorName) return true;
    if (!Object.prototype.hasOwnProperty.call(db.types, cur)) return false;
    const desc = db.types[cur];
    if (!desc) return false;
    if (desc.interfaces) {
      for (const iface of desc.interfaces) {
        if (iface === ctorName) return true;
      }
    }
    cur = desc.extends || null;
  }
  return false;
}

function bottom() {
  return Object.freeze({ kind: V.BOTTOM, labels: EMPTY_LABELS });
}

function top(provenance, labels, assumptionIds) {
  return Object.freeze({
    kind: V.TOP,
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
    // Top values reached via widening carry the assumption ids
    // from the values that converged into them (loop widening,
    // imprecise-index joins, opaque-call returns). emitTaintFlow
    // reads this field verbatim so the flow's assumption list
    // stays accurate across Top.
    assumptionIds: assumptionIds ? Object.freeze(assumptionIds.slice()) : EMPTY_IDS,
  });
}

function concrete(value, typeName, provenance, labels) {
  return Object.freeze({
    kind: V.CONCRETE,
    value,
    typeName: typeName || inferTypeName(value),
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

function oneOf(values, typeName, provenance, labels) {
  // Normalise: sort + dedupe for canonical form.
  const seen = new Set();
  const clean = [];
  for (const v of values) {
    const k = canonKey(v);
    if (!seen.has(k)) { seen.add(k); clean.push(v); }
  }
  clean.sort((a, b) => {
    const ka = canonKey(a);
    const kb = canonKey(b);
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
  // Infer typeName from values when the caller didn't
  // provide one — mirror the Concrete constructor so a
  // OneOf of numbers has typeName 'number', which lets
  // subsequent joins with a same-typed Concrete merge into
  // an extended OneOf instead of falling to a Disjunct.
  let resolvedType = typeName;
  if (!resolvedType && clean.length > 0) {
    const t0 = inferTypeName(clean[0]);
    let sameType = true;
    for (let i = 1; i < clean.length; i++) {
      if (inferTypeName(clean[i]) !== t0) { sameType = false; break; }
    }
    if (sameType) resolvedType = t0;
  }
  return Object.freeze({
    kind: V.ONE_OF,
    values: Object.freeze(clean),
    typeName: resolvedType || null,
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

function interval(lo, hi, provenance, labels, isInt) {
  if (Number.isNaN(lo) || Number.isNaN(hi) || lo > hi) {
    throw new Error('domain: invalid interval [' + lo + ', ' + hi + ']');
  }
  const loFinite = Number.isFinite(lo);
  const hiFinite = Number.isFinite(hi);
  const resolvedIsInt = (typeof isInt === 'boolean')
    ? isInt
    : ((!loFinite || Number.isInteger(lo)) && (!hiFinite || Number.isInteger(hi)) && (loFinite || hiFinite));
  return Object.freeze({
    kind: V.INTERVAL,
    lo, hi,
    isInt: resolvedIsInt,
    typeName: 'number',
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

function strPattern(pattern, provenance, labels) {
  return Object.freeze({
    kind: V.STR_PATTERN,
    pattern: Object.freeze({ ...pattern }),
    typeName: 'string',
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

function objectRef(objId, typeName, provenance, labels) {
  return Object.freeze({
    kind: V.OBJECT,
    objId,
    typeName: typeName || null,
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

function closure(functionId, captureValues, provenance, labels) {
  return Object.freeze({
    kind: V.CLOSURE,
    functionId,
    captures: Object.freeze(captureValues.slice()),
    typeName: 'Function',
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

// Opaque values carry a chain of assumption ids explaining why they
// are opaque. Consumers can walk backwards through the chain to find
// the root cause.
function opaque(assumptionIds, typeName, provenance, labels) {
  return Object.freeze({
    kind: V.OPAQUE,
    assumptionIds: Object.freeze(assumptionIds.slice()),
    typeName: typeName || null,
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

// Helper: join two Closure capture lists pointwise by innerReg.
function joinClosureCaptures(capsA, capsB) {
  if (!capsA || capsA.length === 0) return capsB ? capsB.slice() : [];
  if (!capsB || capsB.length === 0) return capsA.slice();
  const byReg = new Map();
  const order = [];
  for (const c of capsA) {
    if (!c) continue;
    byReg.set(c.innerReg, c);
    order.push(c.innerReg);
  }
  for (const c of capsB) {
    if (!c) continue;
    if (!byReg.has(c.innerReg)) {
      byReg.set(c.innerReg, c);
      order.push(c.innerReg);
    } else {
      const prev = byReg.get(c.innerReg);
      const valA = prev.value || bottom();
      const valB = c.value || bottom();
      const joinedVal = (valA === valB) ? valA : join(valA, valB);
      byReg.set(c.innerReg, {
        innerReg: prev.innerReg,
        outerReg: prev.outerReg != null ? prev.outerReg : c.outerReg,
        value: joinedVal,
      });
    }
  }
  return order.map(r => byReg.get(r));
}

// Helper: merge two variants with identical `variantKey` so dedup
// inside `disjunct()` never discards labels, assumptionIds,
// closure captures, or matching domCell / formula metadata.
function mergeDuplicateVariant(a, b) {
  if (a === b) return a;
  const mergedLabels = unionLabels(a, b);
  const mergedIds = unionAssumptionIds(a, b);
  const mergedSan = mergeSanitizedFor(a, b);
  const prov = mergeProvenance(a, b);
  let out = a;
  if (a.kind === V.CLOSURE && b.kind === V.CLOSURE) {
    out = closure(a.functionId, joinClosureCaptures(a.captures, b.captures), prov, mergedLabels);
  } else {
    const base = Object.assign({}, a);
    base.provenance = prov;
    base.labels = mergedLabels;
    if (a.kind === V.INTERVAL && b.kind === V.INTERVAL) {
      base.isInt = a.isInt !== false && b.isInt !== false;
    }
    if (a.domCell !== b.domCell) delete base.domCell;
    if (a.formula && b.formula && a.formula.expr === b.formula.expr) {
      base.formula = a.formula;
    } else {
      delete base.formula;
    }
    if (mergedSan && mergedLabels.size > 0) base.sanitizedFor = mergedSan;
    else delete base.sanitizedFor;
    out = Object.freeze(base);
  }
  return attachMeta(out, mergedIds, mergedSan);
}

// Disjunct factory. Variants must be Values. The factory:
//   * flattens any nested Disjuncts (a disjunct of disjuncts is a
//     flat disjunct).
//   * filters out Bottom variants (Bottom contributes nothing).
//   * dedupes by `variantKey`, merging labels, assumptionIds, and
//     closure captures across duplicate variants rather than
//     dropping the second variant's metadata.
//   * collapses single-variant disjuncts back to that variant.
//   * absorbs Top: a disjunct containing Top IS Top (preserving
//     union of all labels and assumptionIds).
function disjunct(variants, provenance) {
  // Flatten + filter Bottom.
  const flat = [];
  for (const v of variants) {
    if (!v) continue;
    if (v.kind === V.BOTTOM) continue;
    if (v.kind === V.TOP) {
      // Absorbing element — union labels/assumptionIds and intersect sanitizedFor.
      const labelsAcc = new Set();
      const idsAcc = new Set();
      let sanAcc = undefined;
      for (const w of variants) {
        if (!w || w.kind === V.BOTTOM) continue;
        if (w.labels && w.labels.size > 0) {
          for (const l of w.labels) labelsAcc.add(l);
          if (sanAcc === undefined) {
            sanAcc = (w.sanitizedFor && w.sanitizedFor.size > 0) ? w.sanitizedFor : null;
          } else if (sanAcc !== null) {
            const ws = w.sanitizedFor;
            if (!ws || ws.size === 0) {
              sanAcc = null;
            } else {
              const inter = new Set();
              for (const x of sanAcc) if (ws.has(x)) inter.add(x);
              sanAcc = inter.size > 0 ? Object.freeze(inter) : null;
            }
          }
        }
        if (w.assumptionIds) for (const id of w.assumptionIds) idsAcc.add(id);
      }
      const t = top(
        provenance || (v.provenance || []),
        labelsAcc.size > 0 ? Object.freeze(labelsAcc) : EMPTY_LABELS,
        idsAcc.size > 0 ? Array.from(idsAcc) : null
      );
      return (sanAcc && sanAcc.size > 0) ? withSanitizedFor(t, sanAcc) : t;
    }
    if (v.kind === V.DISJUNCT) {
      for (const inner of v.variants) flat.push(inner);
    } else {
      flat.push(v);
    }
  }
  if (flat.length === 0) return bottom();

  // Dedupe by variantKey, merging duplicate variants' metadata.
  const seenIdx = new Map();
  const unique = [];
  for (const v of flat) {
    const k = variantKey(v);
    if (!seenIdx.has(k)) {
      seenIdx.set(k, unique.length);
      unique.push(v);
    } else {
      const idx = seenIdx.get(k);
      unique[idx] = mergeDuplicateVariant(unique[idx], v);
    }
  }

  if (unique.length === 1) return unique[0];

  // Compute the union of variant labels for the disjunct envelope,
  // and intersect `sanitizedFor` across all tainted variants.
  let unionLabelsSet = null;
  let sanAcc = undefined;
  for (const v of unique) {
    if (v.labels && v.labels.size > 0) {
      if (!unionLabelsSet) unionLabelsSet = new Set(v.labels);
      else for (const l of v.labels) unionLabelsSet.add(l);
      if (sanAcc === undefined) {
        sanAcc = (v.sanitizedFor && v.sanitizedFor.size > 0) ? v.sanitizedFor : null;
      } else if (sanAcc !== null) {
        const vs = v.sanitizedFor;
        if (!vs || vs.size === 0) {
          sanAcc = null;
        } else {
          const inter = new Set();
          for (const x of sanAcc) if (vs.has(x)) inter.add(x);
          sanAcc = inter.size > 0 ? Object.freeze(inter) : null;
        }
      }
    }
  }
  const labelsOut = unionLabelsSet ? Object.freeze(unionLabelsSet) : EMPTY_LABELS;

  // Assumption ids: union of variant ids onto the envelope.
  let unionIds = null;
  for (const v of unique) {
    if (v.assumptionIds && v.assumptionIds.length > 0) {
      if (!unionIds) unionIds = new Set(v.assumptionIds);
      else for (const id of v.assumptionIds) unionIds.add(id);
    }
  }
  const idsOut = unionIds ? Object.freeze(Array.from(unionIds)) : EMPTY_IDS;

  // Provenance: union of variant provenance.
  let provOut;
  if (provenance) {
    provOut = freezeProvenance(provenance);
  } else {
    const allProv = [];
    for (const v of unique) {
      if (v.provenance) for (const p of v.provenance) allProv.push(p);
    }
    provOut = Object.freeze(allProv);
  }

  // Sort variants by key for canonical form (helps stateEquals).
  unique.sort((a, b) => {
    const ka = variantKey(a);
    const kb = variantKey(b);
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });

  const env = {
    kind: V.DISJUNCT,
    variants: Object.freeze(unique),
    typeName: null,        // Disjuncts don't have a single typeName
    provenance: provOut,
    labels: labelsOut,
    assumptionIds: idsOut,
  };
  if (sanAcc && sanAcc.size > 0) env.sanitizedFor = sanAcc;
  return Object.freeze(env);
}

// Structural key for a Value variant. Two variants with the same
// key are merged within a Disjunct.
function variantKey(v) {
  if (!v) return 'null';
  switch (v.kind) {
    case V.BOTTOM:    return 'B';
    case V.TOP:       return 'T';
    case V.CONCRETE:  return 'C:' + canonKey(v.value) + ':' + (v.typeName || '');
    case V.ONE_OF: {
      const ks = [];
      for (const x of v.values) ks.push(canonKey(x));
      return 'O:[' + ks.join(',') + ']:' + (v.typeName || '');
    }
    case V.INTERVAL:    return 'I:' + v.lo + ',' + v.hi;
    case V.STR_PATTERN: return 'P:' + JSON.stringify(v.pattern);
    case V.OBJECT:      return 'R:' + v.objId + ':' + (v.typeName || '');
    case V.CLOSURE:     return 'F:' + v.functionId;
    case V.OPAQUE:
      // Include the assumption chain because two opaque results
      // from different sources should remain distinct.
      return 'X:' + (v.typeName || '') + (v.innerType ? '<' + v.innerType + '>' : '') + ':[' + (v.assumptionIds || []).join(',') + ']';
    case V.DISJUNCT: {
      const ks = [];
      for (const x of v.variants) ks.push(variantKey(x));
      ks.sort();
      return 'D:[' + ks.join('|') + ']';
    }
    default: return '?:' + v.kind;
  }
}

// --- Helpers ------------------------------------------------------------

function inferTypeName(value) {
  if (value === null) return 'null';
  if (value === undefined) return 'undefined';
  switch (typeof value) {
    case 'string': return 'string';
    case 'number': return 'number';
    case 'boolean': return 'boolean';
    case 'bigint': return 'bigint';
    case 'object': return 'object';
    case 'function': return 'function';
    default: return 'unknown';
  }
}

function canonKey(v) {
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  if (typeof v === 'bigint') return 'b:' + v.toString();
  if (v && typeof v === 'object' && typeof v.pattern === 'string') {
    return 're:/' + v.pattern + '/' + (typeof v.flags === 'string' ? v.flags : '');
  }
  return typeof v + ':' + String(v);
}

// valueFingerprint — produce a stable, hashable string summary
// of a Value for the C3 summary cache and D7 recursion guard.
function valueFingerprint(v) {
  if (!v) return 'none';
  const k = v.kind;
  const labelPart = (v.labels && v.labels.size > 0)
    ? ':L[' + Array.from(v.labels).sort().join(',') + ']'
    : '';
  const sanPart = (v.sanitizedFor && v.sanitizedFor.size > 0)
    ? ':S[' + Array.from(v.sanitizedFor).sort().join(',') + ']'
    : '';
  const formPart = (v.formula && v.formula.expr)
    ? ':F[' + v.formula.expr + ']'
    : '';
  const metaPart = labelPart + sanPart;
  switch (k) {
    case V.BOTTOM:   return '_';
    case V.TOP:      return 'T' + metaPart + formPart;
    case V.CONCRETE: return 'c:' + canonKey(v.value) + metaPart;
    case V.ONE_OF:   return 'o:' + (v.values || []).map(canonKey).sort().join(',') + metaPart + formPart;
    case V.INTERVAL: return 'i:' + v.lo + ':' + v.hi + (v.isInt === false ? ':f' : '') + metaPart + formPart;
    case V.STR_PATTERN: {
      const p = v.pattern || {};
      return 's:' + JSON.stringify(p.prefix || '') + ':' + JSON.stringify(p.suffix || '') + metaPart + formPart;
    }
    case V.OPAQUE: {
      const innerPart = v.innerType ? ':I[' + v.innerType + ']' : '';
      const cellPart = v.domCell ? ':D[' + v.domCell + ']' : '';
      const idsPart = (v.assumptionIds && v.assumptionIds.length > 0)
        ? ':A[' + v.assumptionIds.join(',') + ']'
        : '';
      const resPart = v.resolutionValue ? ':PR[' + valueFingerprint(v.resolutionValue) + ']' : '';
      const rejPart = v.rejectionValue ? ':PJ[' + valueFingerprint(v.rejectionValue) + ']' : '';
      return 'O:' + (v.typeName || '?') + innerPart + cellPart + idsPart + resPart + rejPart + metaPart + formPart;
    }
    case V.OBJECT:   return 'R:' + v.objId + ':' + (v.typeName || '?') + metaPart;
    case V.CLOSURE: {
      const capPart = (v.captures && v.captures.length > 0)
        ? ':C[' + v.captures.map(c => (c ? (c.innerReg + '=' + valueFingerprint(c.value)) : '_')).join(',') + ']'
        : '';
      return 'f:' + v.functionId + capPart + metaPart;
    }
    case V.DISJUNCT: {
      const parts = v.variants.map(valueFingerprint).sort();
      return 'D[' + parts.join('|') + ']' + metaPart + formPart;
    }
    default: return String(k) + metaPart;
  }
}

function freezeProvenance(p) {
  if (!p) return Object.freeze([]);
  if (Array.isArray(p)) return Object.freeze(p.slice());
  return Object.freeze([p]);
}

// Helper: true iff all labels in `a` are present in `b`.
function labelsLeq(a, b) {
  const la = a && a.labels;
  if (!la || la.size === 0) return true;
  const lb = b && b.labels;
  if (!lb || lb.size === 0) return false;
  if (la === lb) return true;
  if (la.size > lb.size) return false;
  for (const l of la) {
    if (!lb.has(l)) return false;
  }
  return true;
}

// --- Lattice operations -------------------------------------------------

// widen(old, new) — the widening operator ⊽, distinct from join.
// Extrapolates growing numeric bounds to ±Infinity and growing
// non-numeric OneOf sets (including inside Disjuncts) to Top,
// guaranteeing finite ascending chain height without arbitrary caps.
function widen(a, b) {
  if (!a || a.kind === V.BOTTOM) return b;
  if (!b || b.kind === V.BOTTOM) return a;
  const mergedLabels = unionLabels(a, b);
  const mergedIds = unionAssumptionIds(a, b);
  const mergedSan = mergeSanitizedFor(a, b);
  if (a.kind === V.TOP || b.kind === V.TOP) {
    return attachMeta(top(mergeProvenance(a, b), mergedLabels, mergedIds), null, mergedSan);
  }

  // Disjunct widening: group numeric and same-typed primitive
  // variants across both sides so growing counters or strings
  // mixed with e.g. `undefined` still widen instead of growing
  // an unbounded variant list.
  if (a.kind === V.DISJUNCT || b.kind === V.DISJUNCT) {
    const aVars = a.kind === V.DISJUNCT ? a.variants : [a];
    const bVars = b.kind === V.DISJUNCT ? b.variants : [b];
    const aNums = [];
    const bNums = [];
    const aPrimByType = new Map();
    const bPrimByType = new Map();
    const other = [];
    for (const v of aVars) {
      if (numericRange(v)) {
        aNums.push(v);
      } else if ((v.kind === V.CONCRETE || v.kind === V.ONE_OF) && v.typeName === 'string') {
        const arr = aPrimByType.get('string') || [];
        arr.push(v);
        aPrimByType.set('string', arr);
      } else {
        other.push(v);
      }
    }
    for (const v of bVars) {
      if (numericRange(v)) {
        bNums.push(v);
      } else if ((v.kind === V.CONCRETE || v.kind === V.ONE_OF) && v.typeName === 'string') {
        const arr = bPrimByType.get('string') || [];
        arr.push(v);
        bPrimByType.set('string', arr);
      } else {
        other.push(v);
      }
    }
    if (aNums.length > 0 && bNums.length > 0) {
      let an = aNums[0];
      for (let i = 1; i < aNums.length; i++) an = join(an, aNums[i]);
      let bn = bNums[0];
      for (let i = 1; i < bNums.length; i++) bn = join(bn, bNums[i]);
      other.push(widen(an, bn));
    } else {
      for (const v of aNums) other.push(v);
      for (const v of bNums) other.push(v);
    }
    const aStrs = aPrimByType.get('string') || [];
    const bStrs = bPrimByType.get('string') || [];
    if (aStrs.length > 0 && bStrs.length > 0) {
      let as = aStrs[0];
      for (let i = 1; i < aStrs.length; i++) as = join(as, aStrs[i]);
      let bs = bStrs[0];
      for (let i = 1; i < bStrs.length; i++) bs = join(bs, bStrs[i]);
      other.push(widen(as, bs));
    } else {
      for (const v of aStrs) other.push(v);
      for (const v of bStrs) other.push(v);
    }
    return attachMeta(disjunct(other, mergeProvenance(a, b)), mergedIds, null);
  }

  // Numeric widening path.
  const aRange = numericRange(a);
  const bRange = numericRange(b);
  if (aRange && bRange) {
    const prov = mergeProvenance(a, b);
    const bothInt = aRange.isInt && bRange.isInt;
    if (aRange.lo === bRange.lo && aRange.hi === bRange.hi) {
      return join(a, b);
    }
    const widenedLo = bRange.lo < aRange.lo
      ? Number.NEGATIVE_INFINITY
      : aRange.lo;
    const widenedHi = bRange.hi > aRange.hi
      ? Number.POSITIVE_INFINITY
      : aRange.hi;
    if (widenedLo === aRange.lo && widenedHi === aRange.hi) {
      return join(a, b);
    }
    return attachMeta(makeNumericRange(widenedLo, widenedHi, prov, mergedLabels, bothInt), mergedIds, mergedSan);
  }

  // Non-numeric OneOf widening: if β ⊆ α, keep α (with merged
  // labels & assumptionIds); otherwise promote to Top so string
  // accumulation loops (`s = s + "a"`) converge in finite steps.
  if (a.kind === V.ONE_OF && (b.kind === V.ONE_OF || b.kind === V.CONCRETE) &&
      a.typeName === b.typeName) {
    const aSet = new Set(a.values.map(canonKey));
    const bVals = b.kind === V.ONE_OF ? b.values : [b.value];
    let subsumed = true;
    for (const v of bVals) {
      if (!aSet.has(canonKey(v))) { subsumed = false; break; }
    }
    if (subsumed) {
      if (mergedLabels === (a.labels || EMPTY_LABELS) &&
          sanitizedForEqual(a.sanitizedFor, mergedSan) &&
          (!mergedIds || mergedIds.length === (a.assumptionIds ? a.assumptionIds.length : 0))) {
        return a;
      }
      return attachMeta(oneOf(a.values, a.typeName, mergeProvenance(a, b), mergedLabels), mergedIds, mergedSan);
    }
    return attachMeta(top(mergeProvenance(a, b), mergedLabels, mergedIds), null, mergedSan);
  }
  if (a.kind === V.CONCRETE && b.kind === V.ONE_OF && a.typeName === b.typeName) {
    const aKey = canonKey(a.value);
    const allInA = b.values.every(v => canonKey(v) === aKey);
    if (allInA) {
      return attachMeta(concrete(a.value, a.typeName, mergeProvenance(a, b), mergedLabels), mergedIds, mergedSan);
    }
    return attachMeta(top(mergeProvenance(a, b), mergedLabels, mergedIds), null, mergedSan);
  }

  if (a.kind === V.OPAQUE && b.kind === V.OPAQUE &&
      (!a.typeName || !b.typeName || a.typeName === b.typeName) &&
      (!a.innerType || !b.innerType || a.innerType === b.innerType) &&
      (a.resolutionValue || b.resolutionValue || a.rejectionValue || b.rejectionValue)) {
    const base = join(a, b);
    const extra = {};
    if (a.resolutionValue && b.resolutionValue) {
      extra.resolutionValue = widen(a.resolutionValue, b.resolutionValue);
    } else if (a.resolutionValue || b.resolutionValue) {
      extra.resolutionValue = a.resolutionValue || b.resolutionValue;
    }
    if (a.rejectionValue && b.rejectionValue) {
      extra.rejectionValue = widen(a.rejectionValue, b.rejectionValue);
    } else if (a.rejectionValue || b.rejectionValue) {
      extra.rejectionValue = a.rejectionValue || b.rejectionValue;
    }
    return Object.freeze(Object.assign({}, base, extra));
  }

  return join(a, b);
}

// Helper: coerce a number-shaped value to an (lo, hi, isInt)
// record or return null if it isn't a numeric lattice element.
function numericRange(v) {
  if (!v) return null;
  if (v.kind === V.CONCRETE && typeof v.value === 'number' &&
      Number.isFinite(v.value)) {
    return { lo: v.value, hi: v.value, isInt: Number.isInteger(v.value) };
  }
  if (v.kind === V.ONE_OF && v.typeName === 'number') {
    let lo = Number.POSITIVE_INFINITY, hi = Number.NEGATIVE_INFINITY;
    let allInt = true;
    for (const x of v.values) {
      if (typeof x !== 'number' || !Number.isFinite(x)) return null;
      if (!Number.isInteger(x)) allInt = false;
      if (x < lo) lo = x;
      if (x > hi) hi = x;
    }
    return lo <= hi ? { lo, hi, isInt: allInt } : null;
  }
  if (v.kind === V.INTERVAL) {
    return { lo: v.lo, hi: v.hi, isInt: v.isInt !== false };
  }
  return null;
}

function makeNumericRange(lo, hi, provenance, labels, isInt) {
  if (lo === hi && Number.isFinite(lo)) {
    return concrete(lo, 'number', provenance, labels);
  }
  return interval(lo, hi, provenance, labels, isInt);
}

function join(a, b) {
  if (!a || a.kind === V.BOTTOM) return b;
  if (!b || b.kind === V.BOTTOM) return a;
  const mergedLabels = unionLabels(a, b);
  const mergedIds = unionAssumptionIds(a, b);
  const mergedSan = mergeSanitizedFor(a, b);
  if (a.kind === V.TOP || b.kind === V.TOP) {
    return attachMeta(top(mergeProvenance(a, b), mergedLabels, mergedIds), null, mergedSan);
  }

  // --- Disjunct fan-out ---
  if (a.kind === V.DISJUNCT || b.kind === V.DISJUNCT) {
    const aVariants = a.kind === V.DISJUNCT ? a.variants : [a];
    const bVariants = b.kind === V.DISJUNCT ? b.variants : [b];
    return attachMeta(disjunct(aVariants.concat(bVariants), mergeProvenance(a, b)), mergedIds, null);
  }

  // Opaque + Opaque: preserve monotonicity — if one side has
  // unknown typeName (null), the join's typeName MUST be null
  // (not narrowed to the other side's typeName!).
  if (a.kind === V.OPAQUE && b.kind === V.OPAQUE) {
    const aIds = a.assumptionIds;
    const bIds = b.assumptionIds;
    if (a.typeName && b.typeName && a.typeName !== b.typeName) {
      return disjunct([a, b], mergeProvenance(a, b));
    }
    if (a.typeName && a.typeName === b.typeName &&
        a.innerType && b.innerType && a.innerType !== b.innerType) {
      return disjunct([a, b], mergeProvenance(a, b));
    }
    const seen = new Set(aIds);
    const ids = aIds.slice();
    for (const i of bIds) if (!seen.has(i)) { seen.add(i); ids.push(i); }
    const tn = (a.typeName && b.typeName && a.typeName === b.typeName) ? a.typeName : null;
    let merged = opaque(ids, tn, mergeProvenance(a, b), mergedLabels);
    if (a.innerType && b.innerType && a.innerType === b.innerType) {
      merged = Object.freeze(Object.assign({}, merged, { innerType: a.innerType }));
    }
    if (a.domCell && a.domCell === b.domCell) {
      merged = withDomCell(merged, a.domCell);
    }
    if (a.formula && b.formula && a.formula.expr === b.formula.expr) {
      merged = withFormula(merged, a.formula);
    }
    if (a.jsonDecoded && b.jsonDecoded) {
      merged = Object.freeze(Object.assign({}, merged, { jsonDecoded: true }));
    }
    if (a.blobInfo || b.blobInfo) {
      let bi = null;
      if (a.blobInfo && b.blobInfo) {
        bi = a.blobInfo.kind === b.blobInfo.kind
          ? Object.freeze({
              kind: a.blobInfo.kind,
              contentFormula: (a.blobInfo.contentFormula && b.blobInfo.contentFormula &&
                  a.blobInfo.contentFormula.expr === b.blobInfo.contentFormula.expr)
                ? a.blobInfo.contentFormula
                : null,
            })
          : Object.freeze({ kind: 'unknown', contentFormula: null });
      } else if (a.blobInfo && a.labels && a.labels.size > 0 && !(b.labels && b.labels.size > 0)) {
        bi = a.blobInfo;
      } else if (b.blobInfo && b.labels && b.labels.size > 0 && !(a.labels && a.labels.size > 0)) {
        bi = b.blobInfo;
      }
      if (bi) merged = Object.freeze(Object.assign({}, merged, { blobInfo: bi }));
    }
    merged = attachMeta(merged, null, mergedSan);
    if (a.resolutionValue || b.resolutionValue || a.rejectionValue || b.rejectionValue) {
      const extra = {};
      if (a.resolutionValue || b.resolutionValue) {
        extra.resolutionValue = (a.resolutionValue && b.resolutionValue)
          ? join(a.resolutionValue, b.resolutionValue)
          : (a.resolutionValue || b.resolutionValue);
      }
      if (a.rejectionValue || b.rejectionValue) {
        extra.rejectionValue = (a.rejectionValue && b.rejectionValue)
          ? join(a.rejectionValue, b.rejectionValue)
          : (a.rejectionValue || b.rejectionValue);
      }
      merged = Object.freeze(Object.assign({}, merged, extra));
    }
    return merged;
  }
  if (a.kind === V.OPAQUE || b.kind === V.OPAQUE) {
    return disjunct([a, b], mergeProvenance(a, b));
  }
  // Same concrete value → propagate labels, assumptionIds, sanitizedFor.
  if (a.kind === V.CONCRETE && b.kind === V.CONCRETE && canonKey(a.value) === canonKey(b.value)) {
    if (mergedLabels === (a.labels || EMPTY_LABELS) &&
        sanitizedForEqual(a.sanitizedFor, mergedSan) &&
        (!mergedIds || mergedIds.length === (a.assumptionIds ? a.assumptionIds.length : 0))) {
      return a;
    }
    return attachMeta(concrete(a.value, a.typeName, mergeProvenance(a, b), mergedLabels), mergedIds, mergedSan);
  }
  if (a.kind === V.CONCRETE && b.kind === V.CONCRETE) {
    if (typeof a.value === typeof b.value) {
      return attachMeta(oneOf([a.value, b.value], a.typeName, mergeProvenance(a, b), mergedLabels), mergedIds, mergedSan);
    }
    return disjunct([a, b], mergeProvenance(a, b));
  }
  if (a.kind === V.ONE_OF && b.kind === V.CONCRETE) {
    if (a.typeName && a.typeName === b.typeName) {
      return attachMeta(oneOf(a.values.concat([b.value]), a.typeName, mergeProvenance(a, b), mergedLabels), mergedIds, mergedSan);
    }
    return disjunct([a, b], mergeProvenance(a, b));
  }
  if (a.kind === V.CONCRETE && b.kind === V.ONE_OF) {
    if (b.typeName && a.typeName === b.typeName) {
      return attachMeta(oneOf(b.values.concat([a.value]), b.typeName, mergeProvenance(a, b), mergedLabels), mergedIds, mergedSan);
    }
    return disjunct([a, b], mergeProvenance(a, b));
  }
  if (a.kind === V.ONE_OF && b.kind === V.ONE_OF) {
    if (a.typeName && a.typeName === b.typeName) {
      return attachMeta(oneOf(a.values.concat(b.values), a.typeName, mergeProvenance(a, b), mergedLabels), mergedIds, mergedSan);
    }
    return disjunct([a, b], mergeProvenance(a, b));
  }
  // Interval merges (guard NaN; preserve isInt only if both sides are integer-valued).
  if (a.kind === V.INTERVAL && b.kind === V.INTERVAL) {
    const bothInt = a.isInt !== false && b.isInt !== false;
    return attachMeta(
      interval(Math.min(a.lo, b.lo), Math.max(a.hi, b.hi), mergeProvenance(a, b), mergedLabels, bothInt),
      mergedIds, mergedSan
    );
  }
  if (a.kind === V.CONCRETE && typeof a.value === 'number' && !Number.isNaN(a.value) && b.kind === V.INTERVAL) {
    const bothInt = Number.isInteger(a.value) && b.isInt !== false;
    return attachMeta(
      interval(Math.min(a.value, b.lo), Math.max(a.value, b.hi), mergeProvenance(a, b), mergedLabels, bothInt),
      mergedIds, mergedSan
    );
  }
  if (b.kind === V.CONCRETE && typeof b.value === 'number' && !Number.isNaN(b.value) && a.kind === V.INTERVAL) {
    const bothInt = Number.isInteger(b.value) && a.isInt !== false;
    return attachMeta(
      interval(Math.min(b.value, a.lo), Math.max(b.value, a.hi), mergeProvenance(a, b), mergedLabels, bothInt),
      mergedIds, mergedSan
    );
  }
  if (a.kind === V.ONE_OF && b.kind === V.INTERVAL) {
    const ar = numericRange(a);
    if (ar) {
      return attachMeta(
        interval(Math.min(ar.lo, b.lo), Math.max(ar.hi, b.hi), mergeProvenance(a, b), mergedLabels, ar.isInt && b.isInt !== false),
        mergedIds, mergedSan
      );
    }
  }
  if (b.kind === V.ONE_OF && a.kind === V.INTERVAL) {
    const br = numericRange(b);
    if (br) {
      return attachMeta(
        interval(Math.min(br.lo, a.lo), Math.max(br.hi, a.hi), mergeProvenance(a, b), mergedLabels, br.isInt && a.isInt !== false),
        mergedIds, mergedSan
      );
    }
  }
  // Object refs.
  if (a.kind === V.OBJECT && b.kind === V.OBJECT) {
    if (a.objId === b.objId) {
      if (mergedLabels === (a.labels || EMPTY_LABELS) &&
          sanitizedForEqual(a.sanitizedFor, mergedSan) &&
          (!mergedIds || mergedIds.length === (a.assumptionIds ? a.assumptionIds.length : 0))) {
        return a;
      }
      return attachMeta(objectRef(a.objId, a.typeName, mergeProvenance(a, b), mergedLabels), mergedIds, mergedSan);
    }
    return disjunct([a, b], mergeProvenance(a, b));
  }
  // Same closure: join captures pointwise so neither branch's captured values are dropped.
  if (a.kind === V.CLOSURE && b.kind === V.CLOSURE) {
    if (a.functionId === b.functionId) {
      const joinedCaps = joinClosureCaptures(a.captures, b.captures);
      return attachMeta(
        closure(a.functionId, joinedCaps, mergeProvenance(a, b), mergedLabels),
        mergedIds, mergedSan
      );
    }
    return disjunct([a, b], mergeProvenance(a, b));
  }
  return disjunct([a, b], mergeProvenance(a, b));
}

function closureCapturesLeq(capsA, capsB) {
  if (!capsA || capsA.length === 0) return true;
  if (!capsB || capsB.length === 0) return false;
  const bMap = new Map();
  for (const c of capsB) if (c) bMap.set(c.innerReg, c.value || bottom());
  for (const c of capsA) {
    if (!c) continue;
    const va = c.value || bottom();
    const vb = bMap.has(c.innerReg) ? bMap.get(c.innerReg) : bottom();
    if (!leq(va, vb)) return false;
  }
  return true;
}

function leq(a, b) {
  if (!a || a.kind === V.BOTTOM) return true;
  if (!b || b.kind === V.BOTTOM) return a.kind === V.BOTTOM;
  if (!labelsLeq(a, b)) return false;
  if (!sanitizedForLeq(a, b)) return false;
  if (b.kind === V.TOP) return true;
  if (a.kind === V.TOP) return false;

  // --- Disjunct handling ---
  if (a.kind === V.DISJUNCT) {
    return a.variants.every(va => leq(va, b));
  }
  if (b.kind === V.DISJUNCT) {
    return b.variants.some(vb => leq(a, vb));
  }

  if (a.kind === V.CONCRETE && b.kind === V.CONCRETE) {
    return canonKey(a.value) === canonKey(b.value);
  }
  if (a.kind === V.CONCRETE && b.kind === V.ONE_OF) {
    const key = canonKey(a.value);
    return b.values.some(v => canonKey(v) === key);
  }
  if (a.kind === V.ONE_OF && b.kind === V.ONE_OF) {
    const bkeys = new Set(b.values.map(canonKey));
    return a.values.every(v => bkeys.has(canonKey(v)));
  }
  if (a.kind === V.INTERVAL && b.kind === V.INTERVAL) {
    if (b.isInt !== false && a.isInt === false) return false;
    return a.lo >= b.lo && a.hi <= b.hi;
  }
  if (a.kind === V.CONCRETE && typeof a.value === 'number' && !Number.isNaN(a.value) && b.kind === V.INTERVAL) {
    if (b.isInt !== false && !Number.isInteger(a.value)) return false;
    return a.value >= b.lo && a.value <= b.hi;
  }
  if (a.kind === V.ONE_OF && b.kind === V.INTERVAL) {
    return a.values.length > 0 && a.values.every(v =>
      typeof v === 'number' && !Number.isNaN(v) &&
      (b.isInt === false || Number.isInteger(v)) &&
      v >= b.lo && v <= b.hi
    );
  }
  if (a.kind === V.STR_PATTERN && b.kind === V.STR_PATTERN) {
    return JSON.stringify(a.pattern) === JSON.stringify(b.pattern);
  }
  if (a.kind === V.OBJECT && b.kind === V.OBJECT) {
    return a.objId === b.objId;
  }
  if (a.kind === V.CLOSURE && b.kind === V.CLOSURE) {
    return a.functionId === b.functionId && closureCapturesLeq(a.captures, b.captures);
  }
  if (a.kind === V.OPAQUE && b.kind === V.OPAQUE) {
    const bids = new Set(b.assumptionIds);
    if (!a.assumptionIds.every(i => bids.has(i))) return false;
    if (b.typeName && a.typeName !== b.typeName) return false;
    if (b.innerType && a.innerType !== b.innerType) return false;
    if (b.domCell && a.domCell !== b.domCell) return false;
    if (a.resolutionValue && (!b.resolutionValue || !leq(a.resolutionValue, b.resolutionValue))) return false;
    if (a.rejectionValue && (!b.rejectionValue || !leq(a.rejectionValue, b.rejectionValue))) return false;
    return true;
  }
  return false;
}

// Map a function over each variant of a (potentially disjunctive)
// value. The function `fn(variant)` returns a new Value for each
// variant; the results are recombined into a Disjunct. Bottom
// results are dropped. Useful in transfer functions that need to
// fan out per-type operations like property lookups and method
// dispatch.
//
// If `value` is not a Disjunct, the function is called once on
// the value itself.
function disjunctMap(value, fn) {
  if (!value || value.kind === V.BOTTOM) return value;
  if (value.kind !== V.DISJUNCT) return fn(value);
  const out = [];
  for (const v of value.variants) {
    const r = fn(v);
    if (r && r.kind !== V.BOTTOM) out.push(r);
  }
  if (out.length === 0) return bottom();
  if (out.length === 1) return out[0];
  return disjunct(out);
}

// Iterate the variants of a value as an array. For non-disjunct
// values, returns a single-element array. Useful in code that
// needs to enumerate without rebuilding the result (sink emission).
function disjunctVariants(value) {
  if (!value || value.kind === V.BOTTOM) return [];
  if (value.kind === V.DISJUNCT) return value.variants;
  return [value];
}

function equals(a, b) {
  return leq(a, b) && leq(b, a);
}

function mergeProvenance(a, b) {
  const pa = (a && a.provenance) || [];
  const pb = (b && b.provenance) || [];
  if (pa.length === 0) return pb;
  if (pb.length === 0) return pa;
  if (pa === pb) return pa;  // reference equal — common at joins
  // Deduplicate by location pos so repeated joins with the same
  // source don't produce quadratic growth.
  const seen = new Set();
  const out = [];
  for (const p of pa) {
    const k = p.pos + ':' + p.file;
    if (!seen.has(k)) { seen.add(k); out.push(p); }
  }
  for (const p of pb) {
    const k = p.pos + ':' + p.file;
    if (!seen.has(k)) { seen.add(k); out.push(p); }
  }
  return out;
}

// --- Truthiness evaluation ----------------------------------------------
//
// Returns true / false for concretely determined truthiness, or null
// when the value could be either. Used by Layer 2 reachability.

function truthiness(v) {
  if (!v) return null;
  switch (v.kind) {
    case V.BOTTOM: return null;  // unreachable — caller handles
    case V.TOP:    return null;
    case V.OPAQUE: return null;
    case V.CONCRETE: {
      const x = v.value;
      if (x === null || x === undefined) return false;
      if (x === 0 || x === 0n || x === '' || x === false || Number.isNaN(x)) return false;
      return true;
    }
    case V.ONE_OF: {
      let anyTruthy = false, anyFalsy = false;
      for (const x of v.values) {
        const t = truthiness(concrete(x));
        if (t === true) anyTruthy = true;
        if (t === false) anyFalsy = true;
        if (anyTruthy && anyFalsy) return null;
      }
      if (anyTruthy && !anyFalsy) return true;
      if (anyFalsy && !anyTruthy) return false;
      return null;
    }
    case V.INTERVAL:
      if (v.lo > 0 || v.hi < 0) return true;
      if (v.lo === 0 && v.hi === 0) return false;
      return null;
    case V.STR_PATTERN:
      if (v.pattern.exactLength !== undefined) {
        return v.pattern.exactLength > 0;
      }
      return null;
    case V.OBJECT:
    case V.CLOSURE:
      return true;  // objects/closures are always truthy
    case V.DISJUNCT: {
      // The disjunct is truthy iff EVERY variant is truthy, falsy
      // iff every variant is falsy, otherwise unknown. This is
      // sound because each variant represents a different path;
      // the worklist needs unanimous agreement to short-circuit.
      let anyT = false, anyF = false, anyU = false;
      for (const variant of v.variants) {
        const t = truthiness(variant);
        if (t === true) anyT = true;
        else if (t === false) anyF = true;
        else { anyU = true; break; }
      }
      if (anyU) return null;
      if (anyT && !anyF) return true;
      if (anyF && !anyT) return false;
      return null;
    }
    default:
      return null;
  }
}

// --- State --------------------------------------------------------------
//
// State represents register values, heap cells, path conditions,
// and assumption ids at a program point. It uses **persistent**
// data structures to avoid O(n) copies on every update:
//
//   regs: a linked chain of overlay Maps. Each state's `regs` is
//         an object { own, parent } where `own` is a Map of this
//         state's local writes, and `parent` points to an older
//         state's regs chain that the writes shadow. Lookups walk
//         the chain; writes append to `own` in-place (mutable
//         path) or create a new overlay (frozen path). Merging at
//         joins flattens into a fresh Map.
//
//   heap: same overlay structure.
//
// This gives O(1) writes and O(k) reads where k is the overlay
// depth. k is bounded by the CFG diameter, not the program size,
// so reads stay fast on typical workloads.
//
// The worklist uses `unfreezeState` at block entry to get a
// mutable overlay over the incoming state. All intra-block writes
// hit the new overlay's `own` Map without touching the parent.
// `freezeState` at block exit just marks the overlay frozen so
// subsequent writes allocate a new layer.

function createEmptyOverlay() {
  return { own: new Map(), parent: null };
}

function overlayGet(overlay, key) {
  let o = overlay;
  while (o) {
    if (o.own.has(key)) return o.own.get(key);
    o = o.parent;
  }
  return undefined;
}

function overlayHas(overlay, key) {
  let o = overlay;
  while (o) {
    if (o.own.has(key)) return true;
    o = o.parent;
  }
  return false;
}

// Iterate every key→value pair in an overlay chain, yielding the
// topmost write for each key (skipping shadowed entries).
function* overlayEntries(overlay) {
  const seen = new Set();
  let o = overlay;
  while (o) {
    for (const [k, v] of o.own) {
      if (seen.has(k)) continue;
      seen.add(k);
      yield [k, v];
    }
    o = o.parent;
  }
}

function overlaySize(overlay) {
  let n = 0;
  // eslint-disable-next-line no-unused-vars
  for (const _ of overlayEntries(overlay)) n++;
  return n;
}

// Collapse an overlay chain into a single flat Map. Used at join
// points so future overlays have a single-layer parent.
function overlayFlatten(overlay) {
  const out = new Map();
  for (const [k, v] of overlayEntries(overlay)) out.set(k, v);
  return out;
}

function createState() {
  return Object.freeze({
    regs: createEmptyOverlay(),
    heap: createEmptyOverlay(),
    // State.path — the SMT formula describing the reachability
    // condition for this variant (ABSTRACT-DOMAIN.md §State).
    // `null` means unconditionally reachable (logical top).
    // Merging two equivalent variants (same regs + heap) ORs
    // their paths via `joinPaths` so the surviving variant
    // covers both arrival paths. Splitting across a branch
    // ANDs the branch formula (or its negation) into each
    // child's path. `path` is NOT part of stateEquals — two
    // states with identical (regs, heap) are equivalent
    // variants regardless of path, and must be collapsed with
    // OR to keep the fixpoint finite.
    path: null,
    // State.effects — ordered list of externally-observable
    // writes made along this path (heap writes, console calls,
    // network requests, etc.). Populated by transfer functions
    // that emit side-effect events and consumed by downstream
    // rewriters like the DOM-conversion consumer. Empty at
    // the function entry.
    effects: Object.freeze([]),
    // State.assumptionIds — the set of assumption ids this
    // path has accumulated. Merged by set-union on joins.
    assumptionIds: Object.freeze([]),
    // State.callStack — the call chain for recursion
    // detection, per D7. Each entry is a frame record:
    //   { funcId: <fnId>, argsFp: <arg fingerprint> }
    // Equality of two frames requires BOTH the funcId AND
    // argsFp to match — different arg fingerprints are
    // different contexts even for the same function, so
    // non-infinite recursion proceeds until the callStack
    // actually cycles.
    callStack: Object.freeze([]),
    _frozen: true,
  });
}

// withHeap — return a new frozen state whose heap is replaced
// by the given overlay. Used by applyNew to adopt a callee's
// heap writes after a constructor walk completes.
function withHeap(state, newHeap) {
  return Object.freeze({
    regs: state.regs,
    heap: newHeap,
    path: state.path || null,
    effects: state.effects || EMPTY_EFFECTS,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: true,
  });
}

// withPath — return a new frozen state whose `path` is
// replaced. Used by the worklist when splitting a variant
// across a branch (each child inherits everything except the
// path, which gets the branch formula conjoined in) and when
// merging equivalent variants (the survivor's path becomes
// the disjunction).
function withPath(state, newPath) {
  return Object.freeze({
    regs: state.regs,
    heap: state.heap,
    path: newPath || null,
    effects: state.effects || EMPTY_EFFECTS,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: true,
  });
}

// pushCallStack — return a new frozen state whose callStack
// gains `frame` on top. Used by transfer.applyCall before it
// invokes analyseFunction on the callee, so the callee's
// state records the call chain for D7 recursion detection.
// Frame shape: { funcId, argsFp }.
function pushCallStack(state, frame) {
  const next = state.callStack.concat([Object.freeze(frame)]);
  return Object.freeze({
    regs: state.regs,
    heap: state.heap,
    path: state.path || null,
    effects: state.effects || EMPTY_EFFECTS,
    assumptionIds: state.assumptionIds,
    callStack: Object.freeze(next),
    _frozen: true,
  });
}

// callStackContains — true iff any frame on the stack has
// the same (funcId, argsFp) as `frame`. This is the D7
// recursion guard: a call with the same body AND same arg
// fingerprint already on the stack would loop forever and
// returns opaque; different args for the same body proceed.
function callStackContains(state, frame) {
  if (!state.callStack || state.callStack.length === 0) return false;
  for (const f of state.callStack) {
    if (f.funcId === frame.funcId && f.argsFp === frame.argsFp) return true;
  }
  return false;
}

// createStateSharingHeap — used by inter-procedural call
// lowering (applyCall). Produces a fresh state whose `regs`
// are empty but whose `heap` overlays the caller's, so the
// callee can dereference any ObjectRef / heap cell the caller
// passed as an argument. The callee's path starts as whatever
// the caller passed in (seeded with the caller's current
// path to preserve interprocedural path-sensitivity).
function createStateSharingHeap(callerState) {
  return Object.freeze({
    regs: createEmptyOverlay(),
    heap: callerState && callerState.heap
      ? { own: new Map(), parent: callerState.heap }
      : createEmptyOverlay(),
    path: null,
    effects: Object.freeze([]),
    assumptionIds: Object.freeze([]),
    callStack: (callerState && callerState.callStack) || Object.freeze([]),
    _frozen: true,
  });
}

const EMPTY_EFFECTS = Object.freeze([]);

function setReg(state, register, value) {
  if (!register) return state;
  if (!state._frozen) {
    // Mutable fast path: write to the topmost overlay in place.
    state.regs.own.set(register, value);
    return state;
  }
  // Frozen path: create a new overlay on top of the old one.
  const newRegs = { own: new Map([[register, value]]), parent: state.regs };
  return Object.freeze({
    regs: newRegs,
    heap: state.heap,
    path: state.path || null,
    effects: state.effects || EMPTY_EFFECTS,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: true,
  });
}

function getReg(state, register) {
  if (!register) return bottom();
  return overlayGet(state.regs, register) || bottom();
}

// Create a mutable working copy of `state`. We allocate an empty
// overlay on top of the frozen state's regs/heap so intra-block
// writes don't disturb the parent. O(1) regardless of state size.
function unfreezeState(state) {
  return {
    regs: { own: new Map(), parent: state.regs },
    heap: { own: new Map(), parent: state.heap },
    path: state.path || null,
    effects: state.effects || EMPTY_EFFECTS,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: false,
  };
}

function freezeState(state) {
  if (state._frozen) return state;
  // NB: no overlay-depth flattening. A previous version capped the
  // chain at a constant depth "for performance", but the cap was
  // an arbitrary assumption. Chains grow as the worklist adds
  // layers; lookups and joins are O(depth) in the worst case. The
  // cost is documented as a complexity characteristic rather than
  // hidden behind a magic number. Callers that need tighter
  // performance should restructure the analysis, not tune a
  // constant.
  return Object.freeze({
    regs: state.regs,
    heap: state.heap,
    path: state.path || null,
    effects: state.effects || EMPTY_EFFECTS,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: true,
  });
}

// Find the nearest common ancestor in two overlay chains. Returns
// the shared parent (which may be null) along with the set of
// keys that appear in either chain above that parent.
function overlaysDelta(a, b) {
  // Collect parents of a into a set.
  const aParents = new Set();
  let oa = a;
  while (oa) { aParents.add(oa); oa = oa.parent; }
  // Walk b's parents; the first that's in aParents is the shared base.
  let shared = null;
  let ob = b;
  while (ob) {
    if (aParents.has(ob)) { shared = ob; break; }
    ob = ob.parent;
  }
  // Walk a down to `shared` and collect the union of own keys.
  const keys = new Set();
  let pa = a;
  while (pa && pa !== shared) {
    for (const k of pa.own.keys()) keys.add(k);
    pa = pa.parent;
  }
  let pb = b;
  while (pb && pb !== shared) {
    for (const k of pb.own.keys()) keys.add(k);
    pb = pb.parent;
  }
  return { shared, keys };
}

// widenStates(a, b) — per-register state widening used by
// the worklist at back-edge arrivals. Semantically identical
// to joinStates except that per-register values go through
// `widen()` instead of `join()`, ensuring loop fixpoints
// terminate in finite steps without relying on any numeric
// cap or iteration threshold (D14). Heap cells and effects
// still use join because they have finite lattice height
// structurally — a heap has a bounded set of cells and each
// field's value-widening is handled at the per-field level.
function widenStates(a, b) {
  return joinStatesCore(a, b, widen);
}

function joinStates(a, b) {
  return joinStatesCore(a, b, join);
}

// gatherStates / gatherWidenStates — the whole-program
// fixpoint's merge of a registered callback's exit state into
// the accumulated persisted state (see src/index.js).
//
// This differs from a plain join in one respect: a heap cell
// the callback constrained SYMBOLICALLY keeps its formula even
// though the persisted side holds a plain concrete value.
//
// The justification is the fixpoint's own premise. The engine
// walks every registered callback because it assumes the
// runtime may invoke it; the persisted "callback hasn't run
// yet" value is therefore not a separate possibility that
// survives into the merged state, it is the case the
// callback's own guard already covers. Concretely, for
//
//   var g = {ready:false};
//   onmessage = a => { if (a.data === "flip") g.ready = true; };
//
// the callback's exit denotes `g.ready` as `a.data === "flip"`,
// whose false model IS the "no flip message was sent" world
// that the persisted `false` represents. Adopting the formula
// therefore adds no reachability the plain join didn't already
// have — it only records WHY the cell can be true, which is
// what a PoC needs in order to deliver the prerequisite input.
//
// The lattice element is still the plain join, so soundness and
// convergence are untouched.
function gatherStates(a, b) {
  return joinStatesCore(a, b, join, GATHER_OPTS);
}

function gatherWidenStates(a, b) {
  return joinStatesCore(a, b, widen, GATHER_OPTS);
}

const GATHER_OPTS = Object.freeze({ preferSymbolic: true });

// joinStatesCore — shared implementation of joinStates and
// widenStates parameterised by the per-value combinator
// (join or widen). The two differ only in how per-register
// values are combined; heap-cell and bookkeeping logic is
// identical.
function joinStatesCore(a, b, combine, opts) {
  const isWidening = combine === widen;

  // Fast path: find the nearest common ancestor overlay for regs
  // and heap. Only keys that were written above the shared base
  // need re-joining; everything below is the same in both states.
  const regsDelta = overlaysDelta(a.regs, b.regs);
  const newRegsOwn = new Map();
  for (const name of regsDelta.keys) {
    const va = overlayGet(a.regs, name) || bottom();
    const vb = overlayGet(b.regs, name) || bottom();
    const joined = combine(va, vb);
    // If the joined value equals the shared-base value, we don't
    // need to write it (it's inherited). Saves allocations.
    const inherited = regsDelta.shared
      ? (overlayGet(regsDelta.shared, name) || bottom())
      : bottom();
    if (!equals(joined, inherited)) {
      newRegsOwn.set(name, joined);
    }
  }
  const newRegs = newRegsOwn.size > 0
    ? { own: newRegsOwn, parent: regsDelta.shared }
    : (regsDelta.shared || { own: new Map(), parent: null });

  const heapDelta = overlaysDelta(a.heap, b.heap);
  const newHeapOwn = new Map();
  for (const id of heapDelta.keys) {
    const oa = overlayGet(a.heap, id);
    const ob = overlayGet(b.heap, id);
    let joined;
    if (!oa) joined = ob;
    else if (!ob) joined = oa;
    else joined = joinObject(oa, ob, a.path, b.path, opts, combine);
    newHeapOwn.set(id, joined);
  }
  const newHeap = newHeapOwn.size > 0
    ? { own: newHeapOwn, parent: heapDelta.shared }
    : (heapDelta.shared || { own: new Map(), parent: null });

  const seen = new Set(a.assumptionIds);
  const ids = a.assumptionIds.slice();
  for (const i of b.assumptionIds) if (!seen.has(i)) { seen.add(i); ids.push(i); }
  const effSeen = new Set(a.effects);
  const effMerged = a.effects.slice();
  for (const e of b.effects) if (!effSeen.has(e)) { effSeen.add(e); effMerged.push(e); }

  const joinedPath = isWidening
    ? widenPaths(a.path, b.path)
    : joinPaths(a.path, b.path);
  return Object.freeze({
    regs: newRegs,
    heap: newHeap,
    path: joinedPath,
    effects: Object.freeze(effMerged),
    assumptionIds: Object.freeze(ids),
    callStack: a.callStack,
    _frozen: true,
  });
}

let _smtModule = null;

// Iteratively decompose a Bool SMT s-expression into its top-level
// conjuncts (flattening `(and A B)`). Respects string literals and
// pipe-quoted symbols.
function splitTopConjuncts(expr) {
  const result = [];
  const stack = [expr];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur || !cur.startsWith('(and ') || cur[cur.length - 1] !== ')') {
      result.push(cur);
      continue;
    }
    const parts = [];
    let i = 5;
    const end = cur.length - 1;
    while (i < end) {
      while (i < end && cur[i] === ' ') i++;
      if (i >= end) break;
      const start = i;
      if (cur[i] === '(') {
        let depth = 0;
        let inStr = false;
        let inPipe = false;
        while (i < end) {
          const ch = cur[i];
          if (inStr) {
            if (ch === '"') {
              if (i + 1 < end && cur[i + 1] === '"') { i += 2; continue; }
              inStr = false;
            }
          } else if (inPipe) {
            if (ch === '|') inPipe = false;
          } else if (ch === '"') {
            inStr = true;
          } else if (ch === '|') {
            inPipe = true;
          } else if (ch === '(') {
            depth++;
          } else if (ch === ')') {
            depth--;
            if (depth === 0) { i++; break; }
          }
          i++;
        }
      } else {
        while (i < end && cur[i] !== ' ') i++;
      }
      parts.push(cur.slice(start, i));
    }
    if (parts.length < 2) {
      result.push(cur);
    } else {
      for (let p = parts.length - 1; p >= 0; p--) stack.push(parts[p]);
    }
  }
  return result;
}

function filterSortsForExpr(sourceSorts, expr) {
  if (!_smtModule) _smtModule = require('./smt.js');
  const out = Object.create(null);
  if (!sourceSorts) return out;
  for (const k in sourceSorts) {
    if (k === '__conflict') continue;
    if (expr.indexOf(_smtModule._internals.quoteName(k)) !== -1) {
      out[k] = sourceSorts[k];
    }
  }
  return out;
}

function buildConjunction(conjuncts, sourceSorts) {
  if (conjuncts.length === 0) return null;
  let expr = conjuncts[0];
  for (let i = 1; i < conjuncts.length; i++) {
    expr = '(and ' + expr + ' ' + conjuncts[i] + ')';
  }
  return {
    expr,
    sorts: filterSortsForExpr(sourceSorts, expr),
    isBool: true,
  };
}

function joinPaths(a, b) {
  if (a == null || b == null) return null;
  if (a === b || a.expr === b.expr) return a;
  if (!_smtModule) _smtModule = require('./smt.js');
  // Boolean absorption & common-conjunct factoring:
  //   * a ∨ (a ∧ c) ≡ a
  //   * (C ∧ A) ∨ (C ∧ B) ≡ C ∧ (A ∨ B)
  if (!a.incompatible && !b.incompatible) {
    const ca = splitTopConjuncts(a.expr);
    const cb = splitTopConjuncts(b.expr);
    const cbSet = new Set(cb);
    if (ca.every(c => cbSet.has(c))) return a;
    const caSet = new Set(ca);
    if (cb.every(c => caSet.has(c))) return b;

    // Factor common conjuncts so enclosing outer guards stay at
    // the top level across inner if-else merges and loop widening.
    const common = [];
    const seenCommon = new Set();
    for (let i = 0; i < ca.length; i++) {
      if (cbSet.has(ca[i]) && !seenCommon.has(ca[i])) {
        seenCommon.add(ca[i]);
        common.push(ca[i]);
      }
    }
    if (common.length > 0) {
      const remA = ca.filter(c => !seenCommon.has(c));
      const remB = cb.filter(c => !seenCommon.has(c));
      const commonF = buildConjunction(common, a.sorts);
      if (remA.length === 0 || remB.length === 0) return commonF;
      const fa = buildConjunction(remA, a.sorts);
      const fb = buildConjunction(remB, b.sorts);
      return _smtModule.mkAnd(commonF, _smtModule.mkOr(fa, fb));
    }
  }
  return _smtModule.mkOr(a, b);
}

// Structural path-condition widening for loop back-edges: intersect
// the top-level conjuncts of `a` and `b`. Because `(C ∧ A) ∨ (C ∧ B) ⇒ C`,
// this is a sound over-approximation with strictly decreasing conjunct
// count (guaranteed finite height, no arbitrary size cap) that still
// preserves enclosing outer `if` guards around the loop.
function widenPaths(a, b) {
  if (a == null || b == null) return null;
  if (a === b || a.expr === b.expr) return a;
  if (a.incompatible || b.incompatible) return null;
  const ca = splitTopConjuncts(a.expr);
  const cb = splitTopConjuncts(b.expr);
  const cbSet = new Set(cb);
  const seen = new Set();
  const common = [];
  for (let i = 0; i < ca.length; i++) {
    const c = ca[i];
    if (cbSet.has(c) && !seen.has(c)) {
      seen.add(c);
      common.push(c);
    }
  }
  if (common.length === 0) return null;
  let expr = common[0];
  for (let i = 1; i < common.length; i++) {
    expr = '(and ' + expr + ' ' + common[i] + ')';
  }
  if (expr === a.expr) return a;
  if (expr === b.expr) return b;
  return {
    expr,
    sorts: filterSortsForExpr(a.sorts, expr),
    isBool: true,
  };
}

// --- Symbolic heap values -------------------------------------------------

// The SMT formula denoting a value: its attached formula, or
// the literal for a concrete primitive. Objects, closures and
// unconstrained opaques have no denotation and return null.
function symbolicDenotation(v) {
  if (!v || v.kind === V.BOTTOM) return null;
  if (v.formula) return v.formula;
  if (v.kind === V.CONCRETE) {
    const t = typeof v.value;
    if (t === 'string' || t === 'number' || t === 'boolean') {
      if (!_smtModule) _smtModule = require('./smt.js');
      const c = _smtModule.mkConst(v.value);
      return c && !c.incompatible ? c : null;
    }
  }
  return null;
}

// Build the `ite` formula for a heap field that two merging
// states disagree on. Handles both `(pathA != null)` and the
// symmetric `(pathA == null && pathB != null)` case. Skipped
// during widening merges so `ite` chains stay structurally
// bounded by acyclic merge depth without any arbitrary size cap.
function guardedFieldFormula(fa, fb, pathA, pathB) {
  if (!pathA || !pathB || pathA === pathB || pathA.expr === pathB.expr) return null;
  if (!_smtModule) _smtModule = require('./smt.js');
  const SMT = _smtModule;
  const da = symbolicDenotation(fa);
  const db = symbolicDenotation(fb);
  if (!da || !db) return null;
  let ite = null;
  if (SMT.hasSym(pathA) && !pathA.incompatible) {
    ite = SMT.mkIte(pathA, da, db);
  } else if (SMT.hasSym(pathB) && !pathB.incompatible) {
    ite = SMT.mkIte(pathB, db, da);
  }
  if (!ite || ite.incompatible) return null;
  return ite;
}

// preferSymbolicDenotation(fa, fb) — used by the fixpoint
// gather (see gatherStates). When exactly one of the two merging
// values denotes a formula that mentions symbols, that formula
// is the merged cell's denotation.
function preferSymbolicDenotation(fa, fb) {
  if (!_smtModule) _smtModule = require('./smt.js');
  const SMT = _smtModule;
  const da = symbolicDenotation(fa);
  const db = symbolicDenotation(fb);
  const aSym = !!(da && SMT.hasSym(da) && !da.incompatible);
  const bSym = !!(db && SMT.hasSym(db) && !db.incompatible);
  if (aSym === bSym) return null;
  return aSym ? da : db;
}

// joinObject(a, b, pathA, pathB, opts, combine) — merge two heap cells.
// Uses `combine` (`join` or `widen`) pointwise across fields so heap
// counters widen alongside register counters.
function joinObject(a, b, pathA, pathB, opts, combine) {
  const comb = combine || join;
  const isWidening = comb === widen;
  const fields = new Set();
  for (const k in a.fields) fields.add(k);
  for (const k in b.fields) fields.add(k);
  const newFields = Object.create(null);
  for (const k of fields) {
    const fa = a.fields[k] || bottom();
    const fb = b.fields[k] || bottom();
    let merged = comb(fa, fb);
    if (!merged.formula) {
      if (equals(fa, fb)) {
        // Preserve matching symbolic formula when a sibling field changed.
        if (fa.formula && fb.formula && fa.formula.expr === fb.formula.expr) {
          merged = withFormula(merged, fa.formula);
        }
      } else {
        const guard = !isWidening ? guardedFieldFormula(fa, fb, pathA, pathB) : null;
        if (guard) {
          merged = withFormula(merged, guard);
        } else if (opts && opts.preferSymbolic) {
          const pick = preferSymbolicDenotation(fa, fb);
          if (pick) merged = withFormula(merged, pick);
        }
      }
    }
    newFields[k] = merged;
  }
  return Object.freeze({
    kind: a.kind || b.kind,
    fields: Object.freeze(newFields),
    typeName: (a.typeName && b.typeName && a.typeName === b.typeName) ? a.typeName : null,
    origin: a.origin || b.origin,
  });
}

function objectCellLeq(ca, cb) {
  if (ca === cb) return true;
  if (!ca) return true;
  if (!cb) return false;
  const fa = ca.fields;
  const fb = cb.fields;
  if (fa === fb) return true;
  for (const f in fa) {
    const va = fa[f] || bottom();
    const vb = (fb && fb[f]) || bottom();
    if (!leq(va, vb)) return false;
  }
  return true;
}

function stateLeq(a, b) {
  // a ⊑ b iff every register and every field of every heap cell
  // in a is ⊑ the corresponding entry in b.
  if (a.regs === b.regs && a.heap === b.heap) return true;
  const regsDelta = overlaysDelta(a.regs, b.regs);
  for (const k of regsDelta.keys) {
    const va = overlayGet(a.regs, k) || bottom();
    const vb = overlayGet(b.regs, k) || bottom();
    if (!leq(va, vb)) return false;
  }
  const heapDelta = overlaysDelta(a.heap, b.heap);
  for (const k of heapDelta.keys) {
    const ca = overlayGet(a.heap, k);
    if (!ca) continue;
    const cb = overlayGet(b.heap, k);
    if (!cb || !objectCellLeq(ca, cb)) return false;
  }
  return true;
}

function stateEquals(a, b) {
  return stateLeq(a, b) && stateLeq(b, a);
}

module.exports = {
  V,
  bottom, top, concrete, oneOf, interval, strPattern, objectRef, closure, opaque,
  disjunct, disjunctMap, disjunctVariants, variantKey,
  join, widen, leq, equals, truthiness,
  withLabels, unionLabels, freezeLabels, EMPTY_LABELS,
  withSanitizedFor, mergeSanitizedFor,
  withFormula, withAssumptionIds, withDomCell, valueFormula,
  refineEq, refineNeq, refineNumericRange, refineByType, refineNotByType,
  refineInstanceof, refineNotInstanceof, typeChainIncludes,
  createState, createStateSharingHeap, withHeap, withPath, pushCallStack, callStackContains,
  setReg, getReg, joinStates, widenStates, gatherStates, gatherWidenStates,
  joinObject, joinPaths, widenPaths, stateLeq, stateEquals,
  unfreezeState, freezeState,
  overlayGet, overlayHas, overlayEntries, overlaySize, overlayFlatten,
  inferTypeName, canonKey, valueFingerprint,
};
