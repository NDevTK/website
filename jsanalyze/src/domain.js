// domain.js — abstract domain: Value lattice, State, lattice operations
//
// Everything in this file is pure data + pure functions. No side effects
// beyond creating new immutable records. Every lattice operation is
// monotone: `join(a, b) ⊒ a` and `join(a, b) ⊒ b`.

'use strict';

const { canonicalTypeName, typeLUB } = require('./typedb.js');

// --- Value kinds ---------------------------------------------------------
//
// Closed enumeration. The worklist joins always produce one of these
// kinds; no ad-hoc representations leak into the public API.

const V = Object.freeze({
  BOTTOM:       'bottom',      // ⊥ — no value / unreachable
  CONCRETE:     'concrete',    // single primitive or ObjRef
  ONE_OF:       'oneOf',       // finite set of concretes
  INTERVAL:     'interval',    // numeric [lo, hi]
  STR_PATTERN:  'strPattern',  // string with prefix/suffix/contains refinements
  OBJECT:       'object',      // heap object reference
  CLOSURE:      'closure',     // function closure
  BOUND_METHOD: 'boundMethod', // detached/native built-in or host method reference
  KEY_LIST:     'keyList',     // immutable own-key list for exact for-in iteration
  OPAQUE:       'opaque',      // unknown; records an assumption chain
  DISJUNCT:     'disjunct',    // disjunction of incompatible-shape variants
  TOP:          'top',         // ⊤ — any value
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
function cmpIds(a, b) {
  if (a === b) return 0;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  return String(a) < String(b) ? -1 : 1;
}

function unionAssumptionIds(a, b) {
  const ia = (a && a.assumptionIds) || null;
  const ib = (b && b.assumptionIds) || null;
  if (!ia || ia.length === 0) return ib || null;
  if (!ib || ib.length === 0) return ia || null;
  if (ia === ib) return ia;
  if (ia.length === 1 && ib.length === 1) {
    if (ia[0] === ib[0]) return ia;
    return cmpIds(ia[0], ib[0]) <= 0 ? [ia[0], ib[0]] : [ib[0], ia[0]];
  }
  if (ib.length <= 2) {
    let allIn = true;
    for (let i = 0; i < ib.length; i++) {
      if (ia.indexOf(ib[i]) < 0) { allIn = false; break; }
    }
    if (allIn) return ia;
  }
  const seen = new Set(ia);
  const out = ia.slice();
  for (const id of ib) {
    if (!seen.has(id)) { seen.add(id); out.push(id); }
  }
  out.sort(cmpIds);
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
// Fact tokens that describe a string as the PREFIX of whatever it is
// later concatenated into (tokenizer / URL-automaton end states, see
// src/taint-facts.js "Untainted strings") are meaningful on an untainted
// string too, and a merge cannot simply keep one side's. taint-facts.js
// registers how they merge and compare; without a registration (the
// domain used on its own) values carry taint facts only, as before.
let _positionalFacts = null;
function registerPositionalFacts(impl) { _positionalFacts = impl; }

// Which values keep a `sanitizedFor` set: tainted ones, and untainted
// strings the lattice no longer knows the text of.
function carriesFacts(value, labels) {
  if (labels && labels.size > 0) return true;
  return !!(_positionalFacts && value && (value.kind === V.OPAQUE || value.kind === V.TOP));
}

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
  const base = mergeTaintFacts(a, b);
  return _positionalFacts ? _positionalFacts.merge(a, b, base) : base;
}

function mergeTaintFacts(a, b) {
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
  if (_positionalFacts && !_positionalFacts.leq(a, b)) return false;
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
  if (sanitizedFor && sanitizedFor.size > 0 && out && carriesFacts(out, out.labels)) {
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
  if (orig.sanitizedFor && orig.sanitizedFor.size > 0 && carriesFacts(out, out.labels)) {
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
  if (value.kind === V.KEY_LIST) {
    return typeStr === 'object' ? value : bottom();
  }
  if (value.kind === V.CLOSURE || value.kind === V.BOUND_METHOD || value.boundCall) {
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
  if (value.kind === V.KEY_LIST) {
    return typeStr === 'object' ? bottom() : value;
  }
  if (value.kind === V.CLOSURE || value.kind === V.BOUND_METHOD || value.boundCall) {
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

// typeNameToTypeof — map a canonical TypeDB type name to the JS typeof
// category of values of that type, or null if unknown. TypeDB descriptors
// with `.call`/`.construct` map to `'function'`; non-callable host/namespace
// descriptors (like `GlobalMath`, `GlobalJSON`, `GlobalReflect`, `Window`)
// map to `'object'`.
function typeNameToTypeof(typeName, db) {
  if (!typeName || typeof typeName !== 'string') return null;
  const cn = canonicalTypeName(typeName);
  if (cn === 'String')    return 'string';
  if (cn === 'Number')    return 'number';
  if (cn === 'Boolean')   return 'boolean';
  if (cn === 'undefined') return 'undefined';
  if (cn === 'Function')  return 'function';
  if (cn === 'BigInt' || cn === 'bigint') return 'bigint';
  if (cn === 'Symbol' || cn === 'symbol') return 'symbol';
  if (cn === 'null')      return 'object';
  if (cn === 'unknown' || cn === 'any') return null;
  if (cn.startsWith('class:')) return 'function';
  if (db && db.types) {
    if (Object.prototype.hasOwnProperty.call(db.types, cn)) {
      const td = db.types[cn];
      if (td && (td.call || td.construct)) return 'function';
      return 'object';
    }
    if (cn.startsWith('Global')) {
      return (cn === 'GlobalMath' || cn === 'GlobalJSON' || cn === 'GlobalReflect') ? 'object' : 'function';
    }
    if (cn === 'Object' || cn === 'Array' || cn === 'RegExp' ||
        cn === 'Date' || cn === 'Map' || cn === 'Set' ||
        cn === 'Error' || cn === 'Promise') {
      return 'object';
    }
    return null;
  }
  if (cn.startsWith('Global')) {
    return (cn === 'GlobalMath' || cn === 'GlobalJSON' || cn === 'GlobalReflect') ? 'object' : 'function';
  }
  // Without a TypeDB, named DOM/host/builtin types default to 'object'.
  return 'object';
}

function isPrimitiveTypeName(tn) {
  const cn = canonicalTypeName(tn);
  return cn === 'String' || cn === 'Number' || cn === 'Boolean' ||
         cn === 'undefined' || cn === 'null' ||
         cn === 'BigInt' || cn === 'bigint' ||
         cn === 'Symbol' || cn === 'symbol';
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
  if (value.kind === V.CONCRETE) {
    // Primitives fail. A Concrete can also hold a non-primitive (a
    // regex literal is `Concrete({pattern, flags}, 'RegExp')`), and
    // that IS an object: decide it by its type like any other.
    if (value.value === null || typeof value.value !== 'object') return bottom();
    if (ctorName === 'Object' || !value.typeName) return value;
    if (typeChainIncludes(db, value.typeName, ctorName)) return value;
    return (hasTypeInDB(db, value.typeName) && hasTypeInDB(db, ctorName)) ? bottom() : value;
  }
  if (value.kind === V.ONE_OF)   return bottom();  // all-primitive collapse
  if (value.kind === V.INTERVAL || value.kind === V.STR_PATTERN) return bottom();
  if (value.kind === V.OBJECT || value.kind === V.OPAQUE || value.kind === V.CLOSURE) {
    if (isPrimitiveTypeName(value.typeName)) return bottom();
    if (ctorName === 'Object') return value;
    if (ctorName === 'Function') {
      if (value.kind === V.CLOSURE) return value;
      // A class constructor is a heap object here but a function in JS.
      if (value.kind === V.OBJECT) {
        return (typeof value.typeName === 'string' && value.typeName.startsWith('class:')) ? value : bottom();
      }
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
  if (value.kind === V.CONCRETE && value.value !== null && typeof value.value === 'object') {
    // Concrete non-primitive (regex literal): an object of its type.
    if (ctorName === 'Object') return bottom();
    return (value.typeName && typeChainIncludes(db, value.typeName, ctorName)) ? bottom() : value;
  }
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
    typeName: canonicalTypeName(typeName) || null,
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

function closure(functionId, captureValues, provenance, labels, fnCell) {
  const rec = {
    kind: V.CLOSURE,
    functionId,
    captures: Object.freeze(captureValues.slice()),
    typeName: 'Function',
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  };
  if (fnCell) rec.fnCell = fnCell;
  return Object.freeze(rec);
}

// First-class detached/native method reference (`Object.prototype.toString`,
// `Array.prototype.slice`, `Object.getPrototypeOf`, `Window.addEventListener`, etc.).
function boundMethod(ownerType, methodName, provenance, labels, assumptionIds, namespaceName) {
  const rec = {
    kind: V.BOUND_METHOD,
    ownerType: canonicalTypeName(ownerType) || null,
    methodName: methodName || null,
    typeName: 'Function',
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
    assumptionIds: Object.freeze(assumptionIds ? assumptionIds.slice() : []),
  };
  if (namespaceName) rec.namespaceName = namespaceName;
  return Object.freeze(rec);
}

// First-class immutable own-key list produced by `CAST('forInKeys', obj)` for
// exact finite `for-in` property iteration without heap pollution.
function keyList(keys, isArrayKeys, provenance) {
  return Object.freeze({
    kind: V.KEY_LIST,
    keys: Object.freeze(Array.isArray(keys) ? keys.slice() : []),
    isArrayKeys: !!isArrayKeys,
    typeName: 'Array',
    provenance: freezeProvenance(provenance),
    labels: EMPTY_LABELS,
    assumptionIds: Object.freeze([]),
  });
}

// Opaque values carry a chain of assumption ids explaining why they
// are opaque. Consumers can walk backwards through the chain to find
// the root cause.
function opaque(assumptionIds, typeName, provenance, labels) {
  return Object.freeze({
    kind: V.OPAQUE,
    assumptionIds: Object.freeze(assumptionIds.slice()),
    typeName: canonicalTypeName(typeName) || null,
    provenance: freezeProvenance(provenance),
    labels: freezeLabels(labels),
  });
}

// Strictly iterative helper: break structural self-capture cycles in a
// Closure's captured value (`Closure(F, [..., Closure(F, ...)])`) by
// promoting any nested Closure whose `functionId` is in `ancestorFnIds`
// to `top` (preserving labels and assumptionIds). Guarantees finite height
// (<= |functions|) under widening for monkey-patching decorator loops like
// `obj[k] = (() => { const prev = obj[k]; return () => prev(); })()`.
function breakClosureCaptureCycles(val, fnId) {
  if (!val || typeof val !== 'object') return val;
  if (val.kind === V.CLOSURE) {
    if (val.functionId === fnId) {
      return top(val.provenance, val.labels, val.assumptionIds);
    }
    if (!val.captures || val.captures.length === 0) return val;
    // Check iteratively if any nested capture reaches `fnId`.
    let needsRewrite = false;
    const scanStack = [val];
    const visited = new Set();
    while (scanStack.length > 0) {
      const cur = scanStack.pop();
      if (!cur || typeof cur !== 'object' || visited.has(cur)) continue;
      visited.add(cur);
      if (cur.kind === V.CLOSURE) {
        if (cur !== val && cur.functionId === fnId) { needsRewrite = true; break; }
        if (cur.captures) {
          for (let i = 0; i < cur.captures.length; i++) {
            if (cur.captures[i] && cur.captures[i].value) scanStack.push(cur.captures[i].value);
          }
        }
      } else if (cur.kind === V.DISJUNCT && Array.isArray(cur.variants)) {
        for (let i = 0; i < cur.variants.length; i++) scanStack.push(cur.variants[i]);
      }
    }
    if (!needsRewrite) return val;
    return top(val.provenance, val.labels, val.assumptionIds);
  }
  if (val.kind === V.DISJUNCT && Array.isArray(val.variants)) {
    let changed = false;
    const out = [];
    for (let i = 0; i < val.variants.length; i++) {
      const v = val.variants[i];
      const nv = breakClosureCaptureCycles(v, fnId);
      if (nv !== v) changed = true;
      out.push(nv);
    }
    return changed ? disjunct(out, val.provenance) : val;
  }
  return val;
}

function widenClosurePair(a, b) {
  const mergedLabels = unionLabels(a, b);
  const mergedIds = unionAssumptionIds(a, b);
  const mergedSan = mergeSanitizedFor(a, b);
  const prov = mergeProvenance(a, b);
  const byReg = new Map();
  const order = [];
  for (const c of a.captures || []) {
    if (!c) continue;
    byReg.set(c.innerReg, c);
    order.push(c.innerReg);
  }
  for (const c of b.captures || []) {
    if (!c) continue;
    const prev = byReg.get(c.innerReg);
    const cleanedBVal = c.value ? breakClosureCaptureCycles(c.value, a.functionId) : null;
    if (!prev) {
      byReg.set(c.innerReg, cleanedBVal === c.value ? c : Object.freeze(Object.assign({}, c, { value: cleanedBVal })));
      order.push(c.innerReg);
    } else {
      const va = prev.value || null;
      const vb = cleanedBVal;
      const widenedVal = (va && vb) ? widen(va, vb) : (va || vb);
      byReg.set(c.innerReg, Object.freeze({
        innerReg: prev.innerReg,
        outerReg: prev.outerReg != null ? prev.outerReg : c.outerReg,
        slotKey: prev.slotKey || c.slotKey || null,
        finalOuterReg: prev.finalOuterReg || c.finalOuterReg || null,
        isTopSlot: !!(prev.isTopSlot || c.isTopSlot),
        envCellId: prev.envCellId || c.envCellId || null,
        value: widenedVal,
      }));
    }
  }
  const caps = order.map(r => byReg.get(r));
  const sharedFnCell = (a.fnCell && a.fnCell === b.fnCell) ? a.fnCell : (a.fnCell || b.fnCell || null);
  return attachMeta(closure(a.functionId, caps, prov, mergedLabels, sharedFnCell), mergedIds, mergedSan);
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
        slotKey: prev.slotKey || c.slotKey || null,
        finalOuterReg: prev.finalOuterReg || c.finalOuterReg || null,
        isTopSlot: !!(prev.isTopSlot || c.isTopSlot),
        envCellId: prev.envCellId || c.envCellId || null,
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
    const sharedFnCell = (a.fnCell && a.fnCell === b.fnCell) ? a.fnCell : (a.fnCell || b.fnCell || null);
    out = closure(a.functionId, joinClosureCaptures(a.captures, b.captures), prov, mergedLabels, sharedFnCell);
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
    if (mergedSan && carriesFacts(base, mergedLabels)) base.sanitizedFor = mergedSan;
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
function forInKeyListEqual(a, b) {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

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
    case V.BOUND_METHOD:
      return 'BM:' + (v.ownerType || '') + ':' + (v.namespaceName || '') + ':' + (v.methodName || '');
    case V.KEY_LIST:
      return 'KL:' + (v.isArrayKeys ? '1:' : '0:') + v.keys.join(',');
    case V.OPAQUE: {
      const base = 'X:' + (v.typeName || '') +
        (v.entityId ? ':E[' + v.entityId + ']' : '') +
        (v.innerType ? '<' + v.innerType + '>' : '') +
        (v.domCell ? ':D[' + v.domCell + ']' : '') +
        (v.globalName ? ':GN[' + v.globalName + ']' : '') +
        (v.strPattern ? ':SP[' + (v.strPattern.prefix || '') + '\0' + (v.strPattern.suffix || '') + ']' : '');
      // Keep tainted or symbolically-constrained opaques distinct by their
      // labels and symbolic formula; variants matching on `(base, labels,
      // formula)` collapse via `mergeDuplicateVariant` (which unions their
      // `assumptionIds` and intersects `sanitizedFor`), so Disjuncts never
      // accumulate `2^N` copies differing only in assumption-id chains.
      if ((v.labels && v.labels.size > 0) || formulaHasSym(v.formula)) {
        const lbls = (v.labels && v.labels.size > 0)
          ? Array.from(v.labels).sort().join(',')
          : '';
        const form = formulaHasSym(v.formula) ? v.formula.expr : '';
        return base + ':L[' + lbls + ']:F[' + form + ']';
      }
      return base;
    }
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
function valueFingerprint(v, ignoreAssumptions) {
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
    case V.BOUND_METHOD:
      return 'BM:' + (v.ownerType || '') + ':' + (v.namespaceName || '') + ':' + (v.methodName || '') + metaPart;
    case V.KEY_LIST:
      return 'KL:' + (v.isArrayKeys ? '1:' : '0:') + v.keys.join(',');
    case V.OPAQUE: {
      const innerPart = v.innerType ? ':I[' + v.innerType + ']' : '';
      const cellPart = v.domCell ? ':D[' + v.domCell + ']' : '';
      const gnPart = v.globalName ? ':GN[' + v.globalName + ']' : '';
      const spPart = v.strPattern
        ? ':SP[' + (v.strPattern.prefix || '') + '\0' + (v.strPattern.suffix || '') + ']'
        : '';
      const idsPart = (!ignoreAssumptions && v.assumptionIds && v.assumptionIds.length > 0)
        ? ':A[' + v.assumptionIds.slice().sort(cmpIds).join(',') + ']'
        : '';
      const resPart = v.resolutionValue ? ':PR[' + valueFingerprint(v.resolutionValue, ignoreAssumptions) + ']' : '';
      const rejPart = v.rejectionValue ? ':PJ[' + valueFingerprint(v.rejectionValue, ignoreAssumptions) + ']' : '';
      const entPart = v.entityId ? ':E[' + v.entityId + ']' : '';
      return 'O:' + (v.typeName || '?') + entPart + innerPart + cellPart + gnPart + spPart + idsPart + resPart + rejPart + metaPart + formPart;
    }
    case V.OBJECT:   return 'R:' + v.objId + ':' + (v.typeName || '?') + metaPart;
    case V.CLOSURE: {
      const capPart = (v.captures && v.captures.length > 0)
        ? ':C[' + v.captures.map(c => (c ? (c.innerReg + '=' + valueFingerprint(c.value, ignoreAssumptions)) : '_')).join(',') + ']'
        : '';
      return 'f:' + v.functionId + capPart + metaPart;
    }
    case V.DISJUNCT: {
      const parts = v.variants.map(x => valueFingerprint(x, ignoreAssumptions)).sort();
      return 'D[' + parts.join('|') + ']' + metaPart + formPart;
    }
    default: return String(k) + metaPart;
  }
}

const EMPTY_PROVENANCE = Object.freeze([]);
function freezeProvenance(p) {
  if (!p) return EMPTY_PROVENANCE;
  if (Array.isArray(p)) {
    if (p.length === 0) return EMPTY_PROVENANCE;
    if (Object.isFrozen(p)) return p;
    return Object.freeze(p.slice());
  }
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

// Collapse two Opaque values carrying distinct `strPattern`s into a single
// Opaque carrying their longest common prefix/suffix (or plain Opaque if empty).
// Used by `widen` on loop back-edges so growing `strPattern` sets converge in
// finite lattice height.
function collapseStrPatternPair(a, b) {
  const pa = (a.strPattern && a.strPattern.prefix) || '';
  const pb = (b.strPattern && b.strPattern.prefix) || '';
  let preLen = 0;
  const maxPre = Math.min(pa.length, pb.length);
  while (preLen < maxPre && pa.charCodeAt(preLen) === pb.charCodeAt(preLen)) preLen++;
  const sa = (a.strPattern && a.strPattern.suffix) || '';
  const sb = (b.strPattern && b.strPattern.suffix) || '';
  let sufLen = 0;
  const maxSuf = Math.min(sa.length, sb.length);
  while (sufLen < maxSuf &&
         sa.charCodeAt(sa.length - 1 - sufLen) === sb.charCodeAt(sb.length - 1 - sufLen)) {
    sufLen++;
  }
  const prefix = pa.slice(0, preLen);
  const suffix = sufLen > 0 ? sa.slice(sa.length - sufLen) : '';
  const mergedLabels = unionLabels(a, b);
  const mergedIds = unionAssumptionIds(a, b) || [];
  const mergedSan = mergeSanitizedFor(a, b);
  const tn = (a.typeName && b.typeName && a.typeName === b.typeName) ? a.typeName : 'String';
  let out = opaque(mergedIds, tn, mergeProvenance(a, b), mergedLabels);
  if (prefix || suffix) {
    out = Object.freeze(Object.assign({}, out, {
      strPattern: Object.freeze({ prefix, suffix }),
    }));
  }
  return attachMeta(out, null, mergedSan);
}

// --- Lattice operations -------------------------------------------------

// widen(old, new) — the widening operator ⊽, distinct from join.
// Extrapolates growing numeric bounds to ±Infinity and growing
// non-numeric OneOf sets (including inside Disjuncts) to Top,
// guaranteeing finite ascending chain height without arbitrary caps.
function widen(a, b, db) {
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
      other.push(widen(an, bn, db));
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
      other.push(widen(as, bs, db));
    } else {
      for (const v of aStrs) other.push(v);
      for (const v of bStrs) other.push(v);
    }
    // Widen matching Closure variants by functionId so recursive
    // monkey-patch decorator loops converge in finite steps.
    const aClosById = new Map();
    const otherClos = [];
    for (let i = 0; i < other.length; i++) {
      const v = other[i];
      if (v && v.kind === V.CLOSURE) {
        const prev = aClosById.get(v.functionId);
        if (prev !== undefined) {
          otherClos[prev] = widenClosurePair(otherClos[prev], v);
        } else {
          aClosById.set(v.functionId, otherClos.length);
          otherClos.push(v);
        }
      } else {
        otherClos.push(v);
      }
    }
    // TypeDB supertype widening: when a loop accumulates 3+ distinct plain
    // Opaque subtypes sharing a TypeDB common ancestor (e.g. `HTMLDivElement |
    // HTMLSpanElement | HTMLParagraphElement`), collapse them to their
    // `typeLUB` (`HTMLElement`) instead of growing unboundedly. Also fold any
    // direct subtype into an already-present TypeDB supertype.
    let otherFinal = otherClos;
    if (db) {
      const plainTypedIdx = [];
      for (let i = 0; i < otherClos.length; i++) {
        const v = otherClos[i];
        if (v && v.kind === V.OPAQUE && v.typeName && !v.domCell && !v.innerType &&
            !v.globalName && !v.formula && !v.strPattern && !v.resolutionValue && !v.rejectionValue) {
          plainTypedIdx.push(i);
        }
      }
      if (plainTypedIdx.length >= 2) {
        const dropped = new Set();
        // 1. Fold direct subtypes when a matching supertype with same labels is already present.
        for (let ii = 0; ii < plainTypedIdx.length; ii++) {
          const i = plainTypedIdx[ii];
          if (dropped.has(i)) continue;
          const vi = otherClos[i];
          for (let jj = 0; jj < plainTypedIdx.length; jj++) {
            if (ii === jj) continue;
            const j = plainTypedIdx[jj];
            if (dropped.has(j)) continue;
            const vj = otherClos[j];
            if (vi.typeName !== vj.typeName &&
                typeChainIncludes(db, vi.typeName, vj.typeName) &&
                labelsLeq(vi, vj)) {
              const mergedAids = unionAssumptionIds(vi, vj) || [];
              otherClos[j] = opaque(mergedAids, vj.typeName, mergeProvenance(vi, vj), unionLabels(vi, vj));
              dropped.add(i);
              break;
            }
          }
        }
        // 2. If 3+ distinct subtypes remain with a shared TypeDB ancestor, collapse to their LUB.
        const alive = plainTypedIdx.filter(i => !dropped.has(i));
        const distinctTypes = new Set(alive.map(i => otherClos[i].typeName));
        if (distinctTypes.size >= 3) {
          const aTypeSet = new Set();
          for (const av of aVars) {
            if (av && av.kind === V.OPAQUE && av.typeName) aTypeSet.add(av.typeName);
          }
          let sawNewType = false;
          for (const t of distinctTypes) {
            if (!aTypeSet.has(t)) { sawNewType = true; break; }
          }
          if (sawNewType) {
            let lub = otherClos[alive[0]].typeName;
            for (let k = 1; k < alive.length && lub; k++) {
              lub = typeLUB(db, lub, otherClos[alive[k]].typeName);
            }
            if (lub) {
              let acc = otherClos[alive[0]];
              for (let k = 1; k < alive.length; k++) {
                const vk = otherClos[alive[k]];
                acc = opaque(
                  unionAssumptionIds(acc, vk) || [],
                  lub,
                  mergeProvenance(acc, vk),
                  unionLabels(acc, vk)
                );
                dropped.add(alive[k]);
              }
              otherClos[alive[0]] = acc;
            }
          }
        }
        if (dropped.size > 0) {
          otherFinal = otherClos.filter((_, idx) => !dropped.has(idx));
        }
      }
    }
    // Collapse growing `strPattern` Opaque variants on loop back-edges so
    // prefix/suffix accumulation always converges in finite lattice height.
    const spIdx = [];
    for (let i = 0; i < otherFinal.length; i++) {
      const v = otherFinal[i];
      if (v && v.kind === V.OPAQUE && v.strPattern) spIdx.push(i);
    }
    if (spIdx.length >= 2) {
      const aSpKeys = new Set();
      for (const av of aVars) {
        if (av && av.kind === V.OPAQUE && av.strPattern) {
          aSpKeys.add((av.strPattern.prefix || '') + '\0' + (av.strPattern.suffix || ''));
        }
      }
      let sawNewSp = false;
      for (const idx of spIdx) {
        const sp = otherFinal[idx].strPattern;
        if (!aSpKeys.has((sp.prefix || '') + '\0' + (sp.suffix || ''))) {
          sawNewSp = true;
          break;
        }
      }
      if (sawNewSp) {
        let accSp = otherFinal[spIdx[0]];
        for (let k = 1; k < spIdx.length; k++) {
          accSp = collapseStrPatternPair(accSp, otherFinal[spIdx[k]]);
        }
        const spDrop = new Set(spIdx.slice(1));
        const nextList = [];
        for (let i = 0; i < otherFinal.length; i++) {
          if (i === spIdx[0]) nextList.push(accSp);
          else if (!spDrop.has(i)) nextList.push(otherFinal[i]);
        }
        otherFinal = nextList;
      }
    }
    // Collapse multiple Opaque variants sharing the same structural base
    // `(typeName, innerType, domCell, globalName, strPattern)` (differing
    // only in labels, formulas, or assumption chains) on widen so callback
    // fixpoints and loop back-edges converge in a single widening step
    // instead of bouncing `O:? | O:?:L[a] | O:?:L[a,b] | O:?:L[a]:F[...]`
    // across iterations.
    const opqByBase = new Map();
    let hasDupOpqBase = false;
    for (let i = 0; i < otherFinal.length; i++) {
      const v = otherFinal[i];
      if (v && v.kind === V.OPAQUE && !v.resolutionValue && !v.rejectionValue && !v.boundCall && !v.entityId) {
        const bk = (v.typeName || '') + '\0' + (v.innerType || '') + '\0' +
          (v.domCell || '') + '\0' + (v.globalName || '') + '\0' +
          (v.strPattern ? (v.strPattern.prefix || '') + '\x01' + (v.strPattern.suffix || '') : '');
        let arr = opqByBase.get(bk);
        if (!arr) { arr = [i]; opqByBase.set(bk, arr); }
        else { arr.push(i); hasDupOpqBase = true; }
      }
    }
    if (hasDupOpqBase) {
      const dropOpq = new Set();
      const replOpq = new Map();
      for (const [, idxs] of opqByBase) {
        if (idxs.length < 2) continue;
        let acc = otherFinal[idxs[0]];
        for (let k = 1; k < idxs.length; k++) {
          const vk = otherFinal[idxs[k]];
          const mergedL = unionLabels(acc, vk);
          const mergedA = unionAssumptionIds(acc, vk) || [];
          const mergedS = mergeSanitizedFor(acc, vk);
          let next = opaque(mergedA, acc.typeName || null, mergeProvenance(acc, vk), mergedL);
          if (acc.innerType) next = Object.freeze(Object.assign({}, next, { innerType: acc.innerType }));
          if (acc.domCell) next = withDomCell(next, acc.domCell);
          if (acc.globalName) next = Object.freeze(Object.assign({}, next, { globalName: acc.globalName }));
          if (acc.strPattern) next = Object.freeze(Object.assign({}, next, { strPattern: acc.strPattern }));
          if (acc.formula && vk.formula && acc.formula.expr === vk.formula.expr) {
            next = withFormula(next, acc.formula);
          }
          acc = attachMeta(next, null, mergedS);
          dropOpq.add(idxs[k]);
        }
        replOpq.set(idxs[0], acc);
      }
      const nextList = [];
      for (let i = 0; i < otherFinal.length; i++) {
        if (dropOpq.has(i)) continue;
        nextList.push(replOpq.has(i) ? replOpq.get(i) : otherFinal[i]);
      }
      otherFinal = nextList;
    }
    // If an untyped plain Opaque (`typeName == null`, no domCell/strPattern/
    // innerType/globalName/promise) is present in `otherFinal`, any other plain
    // Opaque variant (e.g. `O:String:F[...]`) is subsumed by it — fold them
    // into the untyped Opaque (unioning labels & assumptionIds) on widen.
    let untypedOpqIdx = -1;
    for (let i = 0; i < otherFinal.length; i++) {
      const v = otherFinal[i];
      if (v && v.kind === V.OPAQUE && !v.typeName && !v.innerType && !v.domCell &&
          !v.globalName && !v.strPattern && !v.resolutionValue && !v.rejectionValue && !v.boundCall && !v.entityId) {
        untypedOpqIdx = i;
        break;
      }
    }
    if (untypedOpqIdx >= 0) {
      let accU = otherFinal[untypedOpqIdx];
      const dropU = new Set();
      for (let i = 0; i < otherFinal.length; i++) {
        if (i === untypedOpqIdx) continue;
        const v = otherFinal[i];
        if (v && v.kind === V.OPAQUE && !v.domCell && !v.globalName &&
            !v.resolutionValue && !v.rejectionValue && !v.boundCall && !v.strPattern && !v.entityId) {
          const mergedL = unionLabels(accU, v);
          const mergedA = unionAssumptionIds(accU, v) || [];
          const mergedS = mergeSanitizedFor(accU, v);
          accU = attachMeta(opaque(mergedA, null, mergeProvenance(accU, v), mergedL), null, mergedS);
          dropU.add(i);
        }
      }
      if (dropU.size > 0) {
        const nextList = [];
        for (let i = 0; i < otherFinal.length; i++) {
          if (dropU.has(i)) continue;
          nextList.push(i === untypedOpqIdx ? accU : otherFinal[i]);
        }
        otherFinal = nextList;
      }
    }
    return attachMeta(disjunct(otherFinal, mergeProvenance(a, b)), mergedIds, null);
  }

  // Same-functionId Closure widening (breaks recursive capture cycles).
  if (a.kind === V.CLOSURE && b.kind === V.CLOSURE && a.functionId === b.functionId) {
    return widenClosurePair(a, b);
  }

  // Distinct `strPattern` Opaque widening on a loop back-edge collapses to
  // common prefix/suffix (or plain Opaque('String')) for finite lattice height.
  if (a.kind === V.OPAQUE && b.kind === V.OPAQUE && a.strPattern && b.strPattern &&
      (a.strPattern.prefix !== b.strPattern.prefix || a.strPattern.suffix !== b.strPattern.suffix)) {
    return collapseStrPatternPair(a, b);
  }

  // Direct subtype/supertype Opaque widening via TypeDB `extends` chain.
  if (db && a.kind === V.OPAQUE && b.kind === V.OPAQUE &&
      a.typeName && b.typeName && a.typeName !== b.typeName &&
      !a.domCell && !b.domCell && !a.innerType && !b.innerType &&
      !a.formula && !b.formula && !a.resolutionValue && !b.resolutionValue &&
      !a.rejectionValue && !b.rejectionValue) {
    if (typeChainIncludes(db, a.typeName, b.typeName)) {
      return attachMeta(opaque(mergedIds || [], b.typeName, mergeProvenance(a, b), mergedLabels), null, mergedSan);
    }
    if (typeChainIncludes(db, b.typeName, a.typeName)) {
      return attachMeta(opaque(mergedIds || [], a.typeName, mergeProvenance(a, b), mergedLabels), null, mergedSan);
    }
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
          sanitizedForEqual(a.sanitizedFor, carriesFacts(a, mergedLabels) ? mergedSan : null) &&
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

  // First-class BoundMethod + BoundMethod: identical methods collapse, distinct form a Disjunct.
  if (a.kind === V.BOUND_METHOD && b.kind === V.BOUND_METHOD) {
    if (a.ownerType === b.ownerType && a.namespaceName === b.namespaceName && a.methodName === b.methodName) {
      return attachMeta(
        boundMethod(a.ownerType, a.methodName, mergeProvenance(a, b), mergedLabels, mergedIds || [], a.namespaceName),
        null, mergedSan
      );
    }
    return disjunct([a, b], mergeProvenance(a, b));
  }

  // First-class KeyList + KeyList: identical key lists stay exact; differing key lists widen to Opaque('Array').
  if (a.kind === V.KEY_LIST && b.kind === V.KEY_LIST) {
    if (forInKeyListEqual(a.keys, b.keys)) {
      return keyList(a.keys, !!(a.isArrayKeys || b.isArrayKeys), mergeProvenance(a, b));
    }
    return opaque([], 'Array', mergeProvenance(a, b));
  }
  if ((a.kind === V.KEY_LIST && b.kind === V.OPAQUE && b.typeName === 'Array') ||
      (b.kind === V.KEY_LIST && a.kind === V.OPAQUE && a.typeName === 'Array')) {
    return attachMeta(opaque(mergedIds || [], 'Array', mergeProvenance(a, b), mergedLabels), null, mergedSan);
  }

  // Opaque + Opaque: preserve monotonicity — if one side has
  // unknown typeName (null), the join's typeName MUST be null
  // (not narrowed to the other side's typeName!).
  if (a.kind === V.OPAQUE && b.kind === V.OPAQUE) {
    const aIds = a.assumptionIds;
    const bIds = b.assumptionIds;
    // An Opaque that stands for ONE specific runtime entity (a bound
    // function, a pending promise, a promise resolver) carries an
    // `entityId`. Two different entities are never blended into one
    // value — that would forget which function to call or which
    // promise to settle — and the same entity keeps its payload.
    if ((a.entityId || null) !== (b.entityId || null)) {
      return disjunct([a, b], mergeProvenance(a, b));
    }
    if (a.entityId) {
      if (a === b) return a;
      let ent = mergeDuplicateVariant(a, b);
      const entExtra = {};
      let hasEntExtra = false;
      if (a.resolutionValue || b.resolutionValue) {
        entExtra.resolutionValue = (a.resolutionValue && b.resolutionValue)
          ? join(a.resolutionValue, b.resolutionValue)
          : (a.resolutionValue || b.resolutionValue);
        hasEntExtra = true;
      }
      if (a.rejectionValue || b.rejectionValue) {
        entExtra.rejectionValue = (a.rejectionValue && b.rejectionValue)
          ? join(a.rejectionValue, b.rejectionValue)
          : (a.rejectionValue || b.rejectionValue);
        hasEntExtra = true;
      }
      // Same `.bind()` site reached with different bound values.
      if (a.boundCall && b.boundCall && a.boundCall !== b.boundCall) {
        const ba = a.boundCall, bb = b.boundCall;
        const n = Math.max(ba.args ? ba.args.length : 0, bb.args ? bb.args.length : 0);
        const args = [];
        for (let i = 0; i < n; i++) {
          const xa = ba.args && ba.args[i], xb = bb.args && bb.args[i];
          args.push((xa && xb) ? (xa === xb ? xa : join(xa, xb)) : (xa || xb));
        }
        entExtra.boundCall = Object.freeze({
          target: ba.target === bb.target ? ba.target : join(ba.target, bb.target),
          thisArg: ba.thisArg === bb.thisArg ? ba.thisArg : join(ba.thisArg, bb.thisArg),
          args: Object.freeze(args),
        });
        hasEntExtra = true;
      }
      if (hasEntExtra) ent = Object.freeze(Object.assign({}, ent, entExtra));
      return ent;
    }
    if (a.typeName && b.typeName && a.typeName !== b.typeName) {
      return disjunct([a, b], mergeProvenance(a, b));
    }
    // A value of a known host type joined with a value of unknown
    // type (`e || window.event`, `el || lookup()`): keep both. Blending
    // them into one untyped Opaque would forget that one side is, say,
    // a MessageEvent whose `.data` is attacker-controlled.
    if (!!a.typeName !== !!b.typeName && (a.typeName || b.typeName) !== 'String' &&
        !a.strPattern && !b.strPattern) {
      return disjunct([a, b], mergeProvenance(a, b));
    }
    if (a.typeName && a.typeName === b.typeName &&
        a.innerType && b.innerType && a.innerType !== b.innerType) {
      return disjunct([a, b], mergeProvenance(a, b));
    }
    if (a.strPattern && b.strPattern &&
        (a.strPattern.prefix !== b.strPattern.prefix || a.strPattern.suffix !== b.strPattern.suffix)) {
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
    if (a.globalName && b.globalName && a.globalName === b.globalName) {
      merged = Object.freeze(Object.assign({}, merged, { globalName: a.globalName }));
    }
    if (a.formula && b.formula && a.formula.expr === b.formula.expr) {
      merged = withFormula(merged, a.formula);
    }
    if (a.jsonDecoded && b.jsonDecoded) {
      merged = Object.freeze(Object.assign({}, merged, { jsonDecoded: true }));
    }
    if (a.staticDataUrl && b.staticDataUrl) {
      merged = Object.freeze(Object.assign({}, merged, { staticDataUrl: true }));
    }
    if (a.strPattern && b.strPattern) {
      const pa = a.strPattern.prefix || '', pb = b.strPattern.prefix || '';
      let preLen = 0;
      const maxPre = Math.min(pa.length, pb.length);
      while (preLen < maxPre && pa.charCodeAt(preLen) === pb.charCodeAt(preLen)) preLen++;
      const sa = a.strPattern.suffix || '', sb = b.strPattern.suffix || '';
      let sufLen = 0;
      const maxSuf = Math.min(sa.length, sb.length);
      while (sufLen < maxSuf &&
             sa.charCodeAt(sa.length - 1 - sufLen) === sb.charCodeAt(sb.length - 1 - sufLen)) {
        sufLen++;
      }
      const prefix = pa.slice(0, preLen);
      const suffix = sufLen > 0 ? sa.slice(sa.length - sufLen) : '';
      if (prefix || suffix) {
        merged = Object.freeze(Object.assign({}, merged, {
          strPattern: Object.freeze({ prefix, suffix }),
        }));
      }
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
        sanitizedForEqual(a.sanitizedFor, carriesFacts(a, mergedLabels) ? mergedSan : null) &&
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
          sanitizedForEqual(a.sanitizedFor, carriesFacts(a, mergedLabels) ? mergedSan : null) &&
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
      const sharedFnCell = (a.fnCell && a.fnCell === b.fnCell) ? a.fnCell : (a.fnCell || b.fnCell || null);
      return attachMeta(
        closure(a.functionId, joinedCaps, mergeProvenance(a, b), mergedLabels, sharedFnCell),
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

function idsSubsetSorted(aIds, bIds) {
  if (!aIds || aIds.length === 0) return true;
  if (aIds === bIds) return true;
  if (!bIds || aIds.length > bIds.length) return false;
  if (aIds.length === 1) return bIds.indexOf(aIds[0]) >= 0;
  // Fast two-pointer scan when both arrays are sorted; fallback to indexOf
  // if an unsorted caller-constructed array is ever encountered.
  let i = 0, j = 0;
  const al = aIds.length, bl = bIds.length;
  while (i < al && j < bl) {
    const c = cmpIds(aIds[i], bIds[j]);
    if (c === 0) { i++; j++; }
    else if (c > 0) { j++; }
    else break;
  }
  if (i === al) return true;
  // Fallback for potentially unsorted legacy arrays:
  for (; i < al; i++) {
    if (bIds.indexOf(aIds[i]) < 0) return false;
  }
  return true;
}

function leq(a, b, db) {
  if (a === b) return true;
  if (!a || a.kind === V.BOTTOM) return true;
  if (!b || b.kind === V.BOTTOM) return a.kind === V.BOTTOM;
  if (!labelsLeq(a, b)) return false;
  if (!sanitizedForLeq(a, b)) return false;
  if (b.kind === V.TOP) return true;
  if (a.kind === V.TOP) return false;

  // --- Disjunct handling ---
  if (a.kind === V.DISJUNCT) {
    const avs = a.variants;
    for (let i = 0; i < avs.length; i++) {
      if (!leq(avs[i], b, db)) return false;
    }
    return true;
  }
  if (b.kind === V.DISJUNCT) {
    const bvs = b.variants;
    for (let i = 0; i < bvs.length; i++) {
      if (leq(a, bvs[i], db)) return true;
    }
    return false;
  }

  if (a.kind === V.CONCRETE && b.kind === V.CONCRETE) {
    return canonKey(a.value) === canonKey(b.value);
  }
  if (a.kind === V.CONCRETE && b.kind === V.ONE_OF) {
    const key = canonKey(a.value);
    const bvs = b.values;
    for (let i = 0; i < bvs.length; i++) {
      if (canonKey(bvs[i]) === key) return true;
    }
    return false;
  }
  if (a.kind === V.ONE_OF && b.kind === V.ONE_OF) {
    if (a.values === b.values) return true;
    if (a.values.length > b.values.length) return false;
    const bkeys = new Set();
    for (let i = 0; i < b.values.length; i++) bkeys.add(canonKey(b.values[i]));
    for (let i = 0; i < a.values.length; i++) {
      if (!bkeys.has(canonKey(a.values[i]))) return false;
    }
    return true;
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
  if (a.kind === V.BOUND_METHOD && b.kind === V.BOUND_METHOD) {
    if (a.ownerType !== b.ownerType || a.namespaceName !== b.namespaceName || a.methodName !== b.methodName) {
      return false;
    }
    return idsSubsetSorted(a.assumptionIds, b.assumptionIds);
  }
  if (a.kind === V.KEY_LIST) {
    if (b.kind === V.KEY_LIST) return forInKeyListEqual(a.keys, b.keys);
    if (b.kind === V.OPAQUE && (!b.typeName || b.typeName === 'Array')) return true;
    return false;
  }
  if (a.kind === V.OPAQUE && b.kind === V.OPAQUE) {
    if ((a.entityId || null) !== (b.entityId || null)) return false;
    if (b.typeName && a.typeName !== b.typeName) {
      if (!(db && a.typeName && typeChainIncludes(db, a.typeName, b.typeName))) return false;
    }
    if (b.innerType && a.innerType !== b.innerType) return false;
    if (b.domCell && a.domCell !== b.domCell) return false;
    if (b.globalName && a.globalName !== b.globalName) return false;
    if (b.strPattern && (b.strPattern.prefix || b.strPattern.suffix)) {
      if (!a.strPattern) return false;
      const ap = a.strPattern.prefix || '', bp = b.strPattern.prefix || '';
      const as = a.strPattern.suffix || '', bs = b.strPattern.suffix || '';
      if (bp && !ap.startsWith(bp)) return false;
      if (bs && !as.endsWith(bs)) return false;
    }
    if (!idsSubsetSorted(a.assumptionIds, b.assumptionIds)) return false;
    if (a.resolutionValue && (!b.resolutionValue || !leq(a.resolutionValue, b.resolutionValue, db))) return false;
    if (a.rejectionValue && (!b.rejectionValue || !leq(a.rejectionValue, b.rejectionValue, db))) return false;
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
  const pa = (a && a.provenance) || EMPTY_PROVENANCE;
  const pb = (b && b.provenance) || EMPTY_PROVENANCE;
  if (pa.length === 0) return pb;
  if (pb.length === 0) return pa;
  if (pa === pb) return pa;  // reference equal — common at joins
  if (pa.length === 1 && pb.length === 1) {
    const p0 = pa[0], p1 = pb[0];
    if (p0 === p1 || (p0 && p1 && p0.pos === p1.pos && p0.file === p1.file)) return pa;
    return Object.freeze([p0, p1]);
  }
  // Deduplicate by location pos so repeated joins with the same
  // source don't produce quadratic growth.
  const seen = new Set();
  const out = [];
  for (const p of pa) {
    const k = p.pos + ':' + p.file;
    if (!seen.has(k)) { seen.add(k); out.push(p); }
  }
  let added = false;
  for (const p of pb) {
    const k = p.pos + ':' + p.file;
    if (!seen.has(k)) { seen.add(k); out.push(p); added = true; }
  }
  if (!added && out.length === pa.length && Object.isFrozen(pa)) return pa;
  return Object.freeze(out);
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
    case V.OPAQUE: return (v.boundCall || v.typeName === 'Function' ||
      v.typeName === 'Symbol' || v.typeName === 'Promise' ||
      (v.typeName && v.typeName.startsWith('Global')) ||
      (v.strPattern && (v.strPattern.prefix || v.strPattern.suffix))) ? true : null;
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
    case V.BOUND_METHOD:
    case V.KEY_LIST:
      return true;  // objects/closures/methods/keyLists are always truthy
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

// --- Persistent 16-way Hash Array Mapped Trie (HAMT) for State Overlays --
//
// Frozen states store `regs` and `heap` in a strictly iterative, path-
// copying 16-way persistent hash trie (32-bit FNV-1a key hash, 4 bits per
// level, depth <= 8 unconditionally — zero magic depth caps or heuristics).
// Intra-block unfrozen states accumulate writes in a tiny mutable `own` Map
// and flush them into the persistent trie on `freezeState`. Structural
// subtree sharing (`nodeA === nodeB`) makes `overlaysDelta` O(changed keys).

const EMPTY_OVERLAY_MAP = new Map();
const EMPTY_KEY_SET = new Set();

function hashOverlayKey(k) {
  const s = typeof k === 'string' ? k : String(k);
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  }
  return h >>> 0;
}

function trieGet(root, key) {
  let node = root;
  if (!node) return undefined;
  const h = hashOverlayKey(key);
  let shift = 0;
  while (node) {
    if (node.tag === 0) {
      return node.key === key ? node.val : undefined;
    }
    if (node.tag === 1) {
      const entries = node.entries;
      for (let i = 0; i < entries.length; i++) {
        if (entries[i][0] === key) return entries[i][1];
      }
      return undefined;
    }
    node = node.children[(h >>> shift) & 15];
    shift += 4;
  }
  return undefined;
}

function trieHas(root, key) {
  let node = root;
  if (!node) return false;
  const h = hashOverlayKey(key);
  let shift = 0;
  while (node) {
    if (node.tag === 0) return node.key === key;
    if (node.tag === 1) {
      const entries = node.entries;
      for (let i = 0; i < entries.length; i++) {
        if (entries[i][0] === key) return true;
      }
      return false;
    }
    node = node.children[(h >>> shift) & 15];
    shift += 4;
  }
  return false;
}

function trieSet(root, key, val) {
  const h = hashOverlayKey(key);
  if (!root) return { tag: 0, hash: h, key, val };
  const pathNodes = [];
  const pathIdx = [];
  let node = root;
  let shift = 0;
  let replacement = null;

  while (true) {
    if (!node) {
      replacement = { tag: 0, hash: h, key, val };
      break;
    }
    if (node.tag === 0) {
      if (node.key === key) {
        if (node.val === val) return root;
        replacement = { tag: 0, hash: h, key, val };
        break;
      }
      if (node.hash === h) {
        replacement = { tag: 1, hash: h, entries: [[node.key, node.val], [key, val]] };
        break;
      }
      const existingLeaf = node;
      const newLeaf = { tag: 0, hash: h, key, val };
      let curShift = shift;
      let idxA = (existingLeaf.hash >>> curShift) & 15;
      let idxB = (h >>> curShift) & 15;
      const splitChain = [];
      while (idxA === idxB && curShift < 32) {
        splitChain.push(idxA);
        curShift += 4;
        idxA = (existingLeaf.hash >>> curShift) & 15;
        idxB = (h >>> curShift) & 15;
      }
      let sub;
      if (curShift >= 32) {
        sub = { tag: 1, hash: h, entries: [[existingLeaf.key, existingLeaf.val], [key, val]] };
      } else {
        const ch = new Array(16).fill(null);
        ch[idxA] = existingLeaf;
        ch[idxB] = newLeaf;
        sub = { tag: 2, children: ch };
      }
      for (let si = splitChain.length - 1; si >= 0; si--) {
        const ch = new Array(16).fill(null);
        ch[splitChain[si]] = sub;
        sub = { tag: 2, children: ch };
      }
      replacement = sub;
      break;
    }
    if (node.tag === 1) {
      if (node.hash === h) {
        const entries = node.entries;
        let found = -1;
        for (let i = 0; i < entries.length; i++) {
          if (entries[i][0] === key) { found = i; break; }
        }
        if (found >= 0 && entries[found][1] === val) return root;
        const next = entries.slice();
        if (found >= 0) next[found] = [key, val];
        else next.push([key, val]);
        replacement = { tag: 1, hash: h, entries: next };
        break;
      }
      const existingCol = node;
      const newLeaf = { tag: 0, hash: h, key, val };
      let curShift = shift;
      let idxA = (existingCol.hash >>> curShift) & 15;
      let idxB = (h >>> curShift) & 15;
      const splitChain = [];
      while (idxA === idxB && curShift < 32) {
        splitChain.push(idxA);
        curShift += 4;
        idxA = (existingCol.hash >>> curShift) & 15;
        idxB = (h >>> curShift) & 15;
      }
      const ch = new Array(16).fill(null);
      ch[idxA] = existingCol;
      ch[idxB] = newLeaf;
      let sub = { tag: 2, children: ch };
      for (let si = splitChain.length - 1; si >= 0; si--) {
        const pCh = new Array(16).fill(null);
        pCh[splitChain[si]] = sub;
        sub = { tag: 2, children: pCh };
      }
      replacement = sub;
      break;
    }
    const idx = (h >>> shift) & 15;
    pathNodes.push(node);
    pathIdx.push(idx);
    node = node.children[idx];
    shift += 4;
  }

  let cur = replacement;
  for (let i = pathNodes.length - 1; i >= 0; i--) {
    const nextCh = pathNodes[i].children.slice();
    nextCh[pathIdx[i]] = cur;
    cur = { tag: 2, children: nextCh };
  }
  return cur;
}

function trieSetMany(root, map) {
  let cur = root;
  for (const [k, v] of map) {
    cur = trieSet(cur, k, v);
  }
  return cur;
}

function collectSubtreeKeys(node, out) {
  if (!node) return;
  const stack = [node];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.tag === 0) {
      out.add(n.key);
    } else if (n.tag === 1) {
      const entries = n.entries;
      for (let i = 0; i < entries.length; i++) out.add(entries[i][0]);
    } else {
      const ch = n.children;
      for (let i = 0; i < 16; i++) if (ch[i]) stack.push(ch[i]);
    }
  }
}

function trieDeltaKeys(rootA, rootB, out) {
  if (rootA === rootB) return;
  const stack = [[rootA, rootB]];
  while (stack.length > 0) {
    const pair = stack.pop();
    const a = pair[0], b = pair[1];
    if (a === b) continue;
    if (!a) { collectSubtreeKeys(b, out); continue; }
    if (!b) { collectSubtreeKeys(a, out); continue; }
    if (a.tag === 2 && b.tag === 2) {
      const ca = a.children, cb = b.children;
      for (let i = 0; i < 16; i++) {
        if (ca[i] !== cb[i]) stack.push([ca[i], cb[i]]);
      }
      continue;
    }
    if (a.tag === 0 && b.tag === 0) {
      if (a.key === b.key) {
        if (a.val !== b.val) out.add(a.key);
      } else {
        out.add(a.key);
        out.add(b.key);
      }
      continue;
    }
    collectSubtreeKeys(a, out);
    collectSubtreeKeys(b, out);
  }
}

// trieForEachDiff(rootA, rootB, visitor) — visit every key where `rootA`
// and `rootB` differ (skipping shared subtrees in O(1)). Stops early as
// soon as `visitor(key, valA, valB)` returns `false`. Zero Set allocation!
function trieForEachDiff(rootA, rootB, visitor) {
  if (rootA === rootB) return true;
  const stack = [[rootA, rootB]];
  while (stack.length > 0) {
    const pair = stack.pop();
    const a = pair[0], b = pair[1];
    if (a === b) continue;
    if (!a) {
      const sub = [b];
      while (sub.length > 0) {
        const n = sub.pop();
        if (!n) continue;
        if (n.tag === 0) {
          if (visitor(n.key, undefined, n.val) === false) return false;
        } else if (n.tag === 1) {
          for (let i = 0; i < n.entries.length; i++) {
            if (visitor(n.entries[i][0], undefined, n.entries[i][1]) === false) return false;
          }
        } else {
          for (let i = 0; i < 16; i++) if (n.children[i]) sub.push(n.children[i]);
        }
      }
      continue;
    }
    if (!b) {
      const sub = [a];
      while (sub.length > 0) {
        const n = sub.pop();
        if (!n) continue;
        if (n.tag === 0) {
          if (visitor(n.key, n.val, undefined) === false) return false;
        } else if (n.tag === 1) {
          for (let i = 0; i < n.entries.length; i++) {
            if (visitor(n.entries[i][0], n.entries[i][1], undefined) === false) return false;
          }
        } else {
          for (let i = 0; i < 16; i++) if (n.children[i]) sub.push(n.children[i]);
        }
      }
      continue;
    }
    if (a.tag === 2 && b.tag === 2) {
      const ca = a.children, cb = b.children;
      for (let i = 0; i < 16; i++) {
        if (ca[i] !== cb[i]) stack.push([ca[i], cb[i]]);
      }
      continue;
    }
    if (a.tag === 0 && b.tag === 0) {
      if (a.key === b.key) {
        if (a.val !== b.val && visitor(a.key, a.val, b.val) === false) return false;
      } else {
        if (visitor(a.key, a.val, undefined) === false) return false;
        if (visitor(b.key, undefined, b.val) === false) return false;
      }
      continue;
    }
    // Mixed branch vs leaf / collision: collect keys of both tiny subtrees
    // and look up exact values in both roots.
    const keys = new Set();
    collectSubtreeKeys(a, keys);
    collectSubtreeKeys(b, keys);
    for (const k of keys) {
      const va = trieGet(rootA, k);
      const vb = trieGet(rootB, k);
      if (va !== vb && visitor(k, va, vb) === false) return false;
    }
  }
  return true;
}

function* trieEntries(root) {
  if (!root) return;
  const stack = [root];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.tag === 0) {
      yield [n.key, n.val];
    } else if (n.tag === 1) {
      const entries = n.entries;
      for (let i = 0; i < entries.length; i++) yield entries[i];
    } else {
      const ch = n.children;
      for (let i = 15; i >= 0; i--) if (ch[i]) stack.push(ch[i]);
    }
  }
}

function makeFrozenOverlay(trie) {
  return { own: EMPTY_OVERLAY_MAP, parent: null, _trie: trie || null, _ver: 0, _mutable: false };
}

function overlayToTrie(overlay) {
  if (!overlay) return null;
  if (overlay._trie !== undefined) {
    if (!overlay.own || overlay.own.size === 0) return overlay._trie;
    return trieSetMany(overlay._trie, overlay.own);
  }
  // Legacy { own, parent } chain fallback (e.g. externally constructed object).
  const chain = [];
  let o = overlay;
  while (o) {
    if (o._trie !== undefined) {
      let t = o._trie;
      if (o.own && o.own.size > 0) t = trieSetMany(t, o.own);
      for (let i = chain.length - 1; i >= 0; i--) {
        t = trieSetMany(t, chain[i].own);
      }
      return t;
    }
    chain.push(o);
    o = o.parent;
  }
  let t = null;
  for (let i = chain.length - 1; i >= 0; i--) {
    t = trieSetMany(t, chain[i].own);
  }
  return t;
}

function freezeOverlay(overlay) {
  if (!overlay) return makeFrozenOverlay(null);
  if (overlay._trie !== undefined && !overlay._mutable && (!overlay.own || overlay.own.size === 0)) {
    return overlay;
  }
  if (overlay._mutable && overlay.own.size === 0 && overlay.parent) {
    return overlay.parent;
  }
  return makeFrozenOverlay(overlayToTrie(overlay));
}

function createEmptyOverlay() {
  return makeFrozenOverlay(null);
}

function overlaySet(overlay, key, value) {
  const baseTrie = overlayToTrie(overlay);
  const nextTrie = trieSet(baseTrie, key, value);
  if (overlay && overlay._trie !== undefined && !overlay._mutable &&
      (!overlay.own || overlay.own.size === 0) && nextTrie === baseTrie) {
    return overlay;
  }
  return makeFrozenOverlay(nextTrie);
}

function overlayMergeMap(overlay, map) {
  if (!map || map.size === 0) return freezeOverlay(overlay);
  const baseTrie = overlayToTrie(overlay);
  const nextTrie = trieSetMany(baseTrie, map);
  if (overlay && overlay._trie !== undefined && !overlay._mutable &&
      (!overlay.own || overlay.own.size === 0) && nextTrie === baseTrie) {
    return overlay;
  }
  return makeFrozenOverlay(nextTrie);
}

function overlayGet(overlay, key) {
  if (!overlay) return undefined;
  if (overlay._trie !== undefined) {
    if (overlay.own && overlay.own.size > 0 && overlay.own.has(key)) {
      return overlay.own.get(key);
    }
    return trieGet(overlay._trie, key);
  }
  let o = overlay;
  while (o) {
    if (o._trie !== undefined) {
      if (o.own && o.own.size > 0 && o.own.has(key)) return o.own.get(key);
      return trieGet(o._trie, key);
    }
    if (o.own.has(key)) return o.own.get(key);
    o = o.parent;
  }
  return undefined;
}

function overlayHas(overlay, key) {
  if (!overlay) return false;
  if (overlay._trie !== undefined) {
    if (overlay.own && overlay.own.size > 0 && overlay.own.has(key)) return true;
    return trieHas(overlay._trie, key);
  }
  let o = overlay;
  while (o) {
    if (o._trie !== undefined) {
      if (o.own && o.own.size > 0 && o.own.has(key)) return true;
      return trieHas(o._trie, key);
    }
    if (o.own.has(key)) return true;
    o = o.parent;
  }
  return false;
}

// Iterate every key→value pair in an overlay, yielding the
// topmost write for each key (skipping shadowed entries).
function* overlayEntries(overlay) {
  if (!overlay) return;
  if (overlay._trie !== undefined) {
    if (!overlay.own || overlay.own.size === 0) {
      yield* trieEntries(overlay._trie);
      return;
    }
    const seen = new Set();
    for (const [k, v] of overlay.own) {
      seen.add(k);
      yield [k, v];
    }
    for (const entry of trieEntries(overlay._trie)) {
      if (!seen.has(entry[0])) yield entry;
    }
    return;
  }
  const seen = new Set();
  let o = overlay;
  while (o) {
    if (o._trie !== undefined) {
      if (o.own && o.own.size > 0) {
        for (const [k, v] of o.own) {
          if (seen.has(k)) continue;
          seen.add(k);
          yield [k, v];
        }
      }
      for (const entry of trieEntries(o._trie)) {
        if (!seen.has(entry[0])) { seen.add(entry[0]); yield entry; }
      }
      return;
    }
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

// Collapse an overlay into a single flat Map.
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
    regs: freezeOverlay(state.regs),
    heap: freezeOverlay(newHeap),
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
    regs: freezeOverlay(state.regs),
    heap: freezeOverlay(state.heap),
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
    regs: freezeOverlay(state.regs),
    heap: freezeOverlay(state.heap),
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
  const fRec = frame.recFp || frame.argsFp;
  let seenSameFn = false;
  let seenRecursiveSameFn = false;
  let ancestorObjIds = null;
  let ancestorObjSites = null;
  let ancestorScalars = null;
  for (const f of state.callStack) {
    if (f.funcId !== frame.funcId) continue;
    seenSameFn = true;
    if (f.isRecursive) seenRecursiveSameFn = true;
    if ((f.recFp || f.argsFp) === fRec) return true;
    // Once a recursive frame has already been widened against an active
    // recursive ancestor (`widenedRec`), matching on widened parameter/this
    // fingerprint (`recParamsFp`) stops multi-site recursion cleanly without
    // churning on per-call-site local capture allocations.
    if (frame.widenedRec && f.widenedRec &&
        frame.recParamsFp != null && f.recParamsFp === frame.recParamsFp) {
      return true;
    }
    // Direct recursive call-site cycle on an unbounded Opaque/Top tree:
    // if the exact same `(funcId, callSiteId)` is already active on the
    // stack with an Opaque/Top argument and the same concrete scalar args,
    // descending further into Opaque properties would never reach a base case.
    if (frame.callSiteId != null && f.callSiteId === frame.callSiteId &&
        frame.hasOpaqueArg && f.hasOpaqueArg &&
        frame.concreteArgsKey === f.concreteArgsKey) {
      return true;
    }
    if (f.argObjIds) {
      if (!ancestorObjIds) ancestorObjIds = new Set();
      for (const id of f.argObjIds) ancestorObjIds.add(id);
    }
    if (f.argObjSites) {
      if (!ancestorObjSites) ancestorObjSites = new Set();
      for (const s of f.argObjSites) ancestorObjSites.add(s);
    }
    if (f.argScalars) {
      if (!ancestorScalars) ancestorScalars = new Set();
      for (const s of f.argScalars) ancestorScalars.add(s);
    }
  }
  // Heap-graph cycle detection: if `frame.funcId` is already active on the
  // call stack, passes at least one heap ObjectRef, and introduces ZERO fresh
  // ObjectRef `objId`s (or at recursive depth >= 2, ZERO fresh allocation sites,
  // e.g. recursive helpers passing `arr.slice()` copies from the same site) and
  // ZERO fresh non-nullish concrete scalars relative to its active ancestor
  // frames, we have closed a cycle in the heap object graph.
  if (seenSameFn && frame.argObjIds && frame.argObjIds.size > 0 && ancestorObjIds) {
    let hasFreshObj = false;
    for (const id of frame.argObjIds) {
      if (!ancestorObjIds.has(id)) { hasFreshObj = true; break; }
    }
    if (hasFreshObj && seenRecursiveSameFn && frame.argObjSites && frame.argObjSites.size > 0 && ancestorObjSites) {
      let hasFreshSite = false;
      for (const s of frame.argObjSites) {
        if (!ancestorObjSites.has(s)) { hasFreshSite = true; break; }
      }
      if (!hasFreshSite) hasFreshObj = false;
    }
    if (!hasFreshObj) {
      let hasFreshScalar = false;
      if (frame.argScalars && frame.argScalars.size > 0) {
        for (const s of frame.argScalars) {
          if (!ancestorScalars || !ancestorScalars.has(s)) { hasFreshScalar = true; break; }
        }
      }
      if (!hasFreshScalar) return true;
    }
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
  let sharedHeap;
  if (callerState && callerState.heap) {
    const ch = callerState.heap;
    if (ch._mutable && ch.own.size > 0) {
      // Flush intra-block heap writes into the persistent trie in place
      // (this mutable overlay is exclusively owned by the current block)
      // so caller and callee share the exact same immutable trie root.
      ch._trie = trieSetMany(ch._trie, ch.own);
      ch.own.clear();
      ch.parent = makeFrozenOverlay(ch._trie);
    }
    sharedHeap = ch._mutable ? (ch.parent || makeFrozenOverlay(ch._trie)) : freezeOverlay(ch);
  } else {
    sharedHeap = createEmptyOverlay();
  }
  return Object.freeze({
    regs: createEmptyOverlay(),
    heap: sharedHeap,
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
    // Mutable fast path: write to the topmost intra-block overlay in place.
    state.regs.own.set(register, value);
    return state;
  }
  // Frozen path: persistent HAMT update (O(log_16 N), <= 8 levels).
  const newRegs = overlaySet(state.regs, register, value);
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

// Create a mutable working copy of `state`. Intra-block writes land in
// tiny mutable `own` Maps on top of the frozen HAMT roots and are flushed
// into the persistent tries by `freezeState`. O(1) regardless of state size.
function unfreezeState(state) {
  const fRegs = freezeOverlay(state.regs);
  const fHeap = freezeOverlay(state.heap);
  return {
    regs: { own: new Map(), parent: fRegs, _trie: fRegs._trie, _ver: 0, _mutable: true },
    heap: { own: new Map(), parent: fHeap, _trie: fHeap._trie, _ver: 0, _mutable: true },
    path: state.path || null,
    effects: state.effects || EMPTY_EFFECTS,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: false,
  };
}

function freezeState(state) {
  if (state._frozen) return state;
  return Object.freeze({
    regs: freezeOverlay(state.regs),
    heap: freezeOverlay(state.heap),
    path: state.path || null,
    effects: state.effects || EMPTY_EFFECTS,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: true,
  });
}

// Compute the set of keys that may differ between overlays `a` and `b`.
// Structural sharing in the persistent 16-way HAMT skips every unchanged
// subtree in O(1), so comparing two large states that differ on K keys
// takes O(K * log_16 N) time.
function overlaysDelta(a, b) {
  if (a === b) return { shared: a, keys: EMPTY_KEY_SET };
  const ta = overlayToTrie(a);
  const tb = overlayToTrie(b);
  if (ta === tb) return { shared: a, keys: EMPTY_KEY_SET };
  const keys = new Set();
  trieDeltaKeys(ta, tb, keys);
  return { shared: null, keys };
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
function widenStates(a, b, opts) {
  return joinStatesCore(a, b, widen, opts);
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
  const db = (opts && opts.typeDB) || null;

  // Fast path: persistent-trie structural diff skips every unchanged
  // subtree in O(1), so only keys that differ between `a` and `b`
  // are re-joined. When `opts && opts.liveRegs` is supplied (e.g.
  // back-edge widening), dead registers are skipped entirely.
  const liveRegs = opts && opts.liveRegs ? opts.liveRegs : null;
  let newRegs = freezeOverlay(a.regs);
  if (a.regs !== b.regs) {
    let newRegsOwn = null;
    if (liveRegs) {
      const ta = overlayToTrie(a.regs);
      const tb = overlayToTrie(b.regs);
      if (ta !== tb) {
        for (const name of liveRegs) {
          const va = trieGet(ta, name) || bottom();
          const vb = trieGet(tb, name) || bottom();
          if (va === vb) continue;
          const joined = isWidening ? widen(va, vb, db) : combine(va, vb);
          if (joined !== va) {
            if (!newRegsOwn) newRegsOwn = new Map();
            newRegsOwn.set(name, joined);
          }
        }
      }
    } else {
      const regsDelta = overlaysDelta(a.regs, b.regs);
      for (const name of regsDelta.keys) {
        const va = overlayGet(a.regs, name) || bottom();
        const vb = overlayGet(b.regs, name) || bottom();
        const joined = isWidening ? widen(va, vb, db) : combine(va, vb);
        if (joined !== va) {
          if (!newRegsOwn) newRegsOwn = new Map();
          newRegsOwn.set(name, joined);
        }
      }
    }
    if (newRegsOwn) newRegs = overlayMergeMap(newRegs, newRegsOwn);
  }

  let newHeap = freezeOverlay(a.heap);
  if (a.heap !== b.heap) {
    const heapDelta = overlaysDelta(a.heap, b.heap);
    let newHeapOwn = null;
    for (const id of heapDelta.keys) {
      const oa = overlayGet(a.heap, id);
      const ob = overlayGet(b.heap, id);
      let joined;
      if (!oa) joined = ob;
      else if (!ob) joined = oa;
      else joined = joinObject(oa, ob, a.path, b.path, opts, combine);
      if (joined !== oa) {
        if (!newHeapOwn) newHeapOwn = new Map();
        newHeapOwn.set(id, joined);
      }
    }
    if (newHeapOwn) newHeap = overlayMergeMap(newHeap, newHeapOwn);
  }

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
  const db = (opts && opts.typeDB) || null;
  const fields = new Set();
  for (const k in a.fields) fields.add(k);
  for (const k in b.fields) fields.add(k);
  const newFields = Object.create(null);
  for (const k of fields) {
    const fa = a.fields[k] || bottom();
    const fb = b.fields[k] || bottom();
    let merged = isWidening ? widen(fa, fb, db) : comb(fa, fb);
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
  const cell = {
    kind: a.kind || b.kind,
    fields: Object.freeze(newFields),
    typeName: (a.typeName && b.typeName && a.typeName === b.typeName) ? a.typeName : null,
    origin: a.origin || b.origin,
  };
  if (a.proto !== undefined && a.proto === b.proto) {
    cell.proto = a.proto;
  } else if (a.proto !== undefined && b.proto === undefined) {
    cell.proto = a.proto;
  } else if (b.proto !== undefined && a.proto === undefined) {
    cell.proto = b.proto;
  }
  if (cell.proto === null || (a.nullProto && b.nullProto)) {
    cell.nullProto = true;
  }
  if (a.classChain && b.classChain && a.classChain === b.classChain) {
    cell.classChain = a.classChain;
  } else if (a.classChain && !b.classChain) {
    cell.classChain = a.classChain;
  } else if (b.classChain && !a.classChain) {
    cell.classChain = b.classChain;
  }
  if (a.nonEnum || b.nonEnum) {
    const mergedNE = new Set();
    if (a.nonEnum) {
      for (const k of a.nonEnum) {
        if ((b.nonEnum && b.nonEnum.has(k)) || !Object.prototype.hasOwnProperty.call(b.fields, k)) {
          mergedNE.add(k);
        }
      }
    }
    if (b.nonEnum) {
      for (const k of b.nonEnum) {
        if ((a.nonEnum && a.nonEnum.has(k)) || !Object.prototype.hasOwnProperty.call(a.fields, k)) {
          mergedNE.add(k);
        }
      }
    }
    if (mergedNE.size > 0) cell.nonEnum = Object.freeze(mergedNE);
  }
  if (a.nonWritable || b.nonWritable) {
    const mergedNW = new Set();
    if (a.nonWritable) {
      for (const k of a.nonWritable) {
        if ((b.nonWritable && b.nonWritable.has(k)) || !Object.prototype.hasOwnProperty.call(b.fields, k)) {
          mergedNW.add(k);
        }
      }
    }
    if (b.nonWritable) {
      for (const k of b.nonWritable) {
        if ((a.nonWritable && a.nonWritable.has(k)) || !Object.prototype.hasOwnProperty.call(a.fields, k)) {
          mergedNW.add(k);
        }
      }
    }
    if (mergedNW.size > 0) cell.nonWritable = Object.freeze(mergedNW);
  }
  if (a.frozen && b.frozen) cell.frozen = true;
  if (a.sealed && b.sealed) cell.sealed = true;
  if (a.nonExtensible && b.nonExtensible) cell.nonExtensible = true;
  return Object.freeze(cell);
}

function objectCellLeq(ca, cb, db) {
  if (ca === cb) return true;
  if (!ca) return true;
  if (!cb) return false;
  const fa = ca.fields;
  const fb = cb.fields;
  if (fa === fb) return true;
  for (const f in fa) {
    const va = fa[f] || bottom();
    const vb = (fb && fb[f]) || bottom();
    if (!leq(va, vb, db)) return false;
  }
  return true;
}

function stateLeq(a, b, db) {
  // a ⊑ b iff every register and every field of every heap cell
  // in a is ⊑ the corresponding entry in b.
  if (a.regs === b.regs && a.heap === b.heap) return true;
  const regsDelta = overlaysDelta(a.regs, b.regs);
  for (const k of regsDelta.keys) {
    const va = overlayGet(a.regs, k) || bottom();
    const vb = overlayGet(b.regs, k) || bottom();
    if (!leq(va, vb, db)) return false;
  }
  const heapDelta = overlaysDelta(a.heap, b.heap);
  for (const k of heapDelta.keys) {
    const ca = overlayGet(a.heap, k);
    if (!ca) continue;
    const cb = overlayGet(b.heap, k);
    if (!cb || !objectCellLeq(ca, cb, db)) return false;
  }
  return true;
}

function stateEquals(a, b) {
  return stateLeq(a, b) && stateLeq(b, a);
}

// Strict equivalence of two abstract values for variant merging:
// requires both lattice equality AND identical symbolic formula so
// merging two variants never drops a distinct SMT expression.
function valueEquivalentForMerge(a, b) {
  if (a === b) return true;
  if (!equals(a, b)) return false;
  const fa = a && a.formula ? a.formula.expr : '';
  const fb = b && b.formula ? b.formula.expr : '';
  return fa === fb;
}

function objectCellEquivalentForMerge(ca, cb) {
  if (ca === cb) return true;
  if (!ca || !cb) return false;
  if (ca.kind !== cb.kind || ca.typeName !== cb.typeName) return false;
  const fa = ca.fields;
  const fb = cb.fields;
  if (fa === fb) return true;
  if (!fa || !fb) return false;
  const ka = Object.keys(fa);
  const kb = Object.keys(fb);
  if (ka.length !== kb.length) return false;
  for (let i = 0; i < ka.length; i++) {
    const k = ka[i];
    if (!(k in fb)) return false;
    if (!valueEquivalentForMerge(fa[k], fb[k])) return false;
  }
  return true;
}

function formulaHasSym(f) {
  if (!f || !f.sorts) return false;
  for (const _ in f.sorts) return true;
  return false;
}

function hasFormulaRec(v) {
  if (!v) return false;
  if (formulaHasSym(v.formula)) return true;
  if (v.kind === V.DISJUNCT && Array.isArray(v.variants)) {
    for (let i = 0; i < v.variants.length; i++) {
      if (v.variants[i] && formulaHasSym(v.variants[i].formula)) return true;
    }
  }
  return false;
}

function hasObjectRefRec(v) {
  if (!v) return false;
  if (v.kind === V.OBJECT) return true;
  if (v.kind === V.DISJUNCT && Array.isArray(v.variants)) {
    for (let i = 0; i < v.variants.length; i++) {
      if (v.variants[i] && v.variants[i].kind === V.OBJECT) return true;
    }
  }
  return false;
}

function hasClosureRec(v) {
  if (!v) return false;
  if (v.kind === V.CLOSURE) return true;
  if (v.kind === V.DISJUNCT && Array.isArray(v.variants)) {
    for (let i = 0; i < v.variants.length; i++) {
      if (v.variants[i] && v.variants[i].kind === V.CLOSURE) return true;
    }
  }
  return false;
}

// tryMergeVariantStates(existing, incoming, liveRegs) — determine whether
// `incoming` can be folded into `existing` at a join block with ZERO
// correlation loss, and if so return `{ regs, heap, changed }`; else null.
//
// Two exact, cap-free cases:
//   1. 0 live differences (same values + formulas on all liveRegs and all
//      shared/DOM heap cells; only dead registers or unreachable one-sided
//      fresh heap allocations differ): ALWAYS merge (paths disjoin cleanly).
//   2. Exactly 1 live difference (1 live register OR 1 mutated field of 1
//      heap cell, e.g. `a = x.p || {}`, `if (el) flag = true`): merge iff
//      both variants have the exact same path condition, neither side carries
//      a symbolic formula, and the two sides are not distinct ObjectRefs or
//      distinct Closures (preserving discriminated-union and callee correlation).
//      Because Cartesian product `{a, b} × {w}` has zero spurious cross-terms,
//      this collapses `2^N` independent `x = a || fallback` chains to `O(N)`
//      while keeping every B4 cross-variable correlation 100% intact.
function labelsEqual(a, b) {
  const la = a && a.labels;
  const lb = b && b.labels;
  const sa = la ? la.size : 0;
  const sb = lb ? lb.size : 0;
  if (sa !== sb) return false;
  if (sa === 0) return true;
  for (const x of la) if (!lb.has(x)) return false;
  return true;
}

function normPathKeyForMerge(p) {
  if (!p || !p.expr) return '';
  const ast = p.ast;
  if (ast && ast.op === 'or' && Array.isArray(ast.args) && ast.args.length === 2) {
    const a = ast.args[0], b = ast.args[1];
    if (!_smtModule) _smtModule = require('./smt.js');
    const eq = _smtModule.astEquals;
    if (eq && ((a && a.op === 'not' && a.args && a.args.length === 1 && eq(a.args[0], b)) ||
               (b && b.op === 'not' && b.args && b.args.length === 1 && eq(b.args[0], a)))) {
      return '';
    }
  }
  return p.expr;
}

function tryMergeVariantStates(existing, incoming, liveRegs, keepDeadRegs, noMergeRegs, ctrlRegs, ctrlProps) {
  let diffReg = null;   // { key, va, vb }
  let diffField = null; // { cellKey, field, va, vb, ca }
  let extraDiffRegs = null;
  let extraDiffFields = null;
  let totalDiffs = 0;
  let freshIncomingHeapKeys = null;
  const pcA = normPathKeyForMerge(existing.path);
  const pcB = normPathKeyForMerge(incoming.path);
  const canMultiMerge = !!(ctrlRegs && pcA === pcB);
  const canJoinNonRelational = (va, vb) =>
    !hasFormulaRec(va) && !hasFormulaRec(vb) &&
    !(hasObjectRefRec(va) && hasObjectRefRec(vb)) &&
    !(hasClosureRec(va) && hasClosureRec(vb)) &&
    labelsEqual(va, vb);

  // Iterate ONLY `liveRegs` (typically 3–15 registers) instead of diffing
  // hundreds of dead registers in the persistent trie — bails immediately
  // whenever a 2nd diff involves a control-relevant, formula-carrying,
  // distinct-object/closure, or taint-differing register.
  if (existing.regs !== incoming.regs && liveRegs && liveRegs.size > 0) {
    const ta = overlayToTrie(existing.regs);
    const tb = overlayToTrie(incoming.regs);
    if (ta !== tb) {
      for (const k of liveRegs) {
        const va = trieGet(ta, k) || bottom();
        const vb = trieGet(tb, k) || bottom();
        if (va === vb) continue;
        if (!valueEquivalentForMerge(va, vb)) {
          totalDiffs++;
          if (totalDiffs === 1) {
            diffReg = { key: k, va, vb };
          } else {
            if (!canMultiMerge) return null;
            if (totalDiffs === 2 && diffReg) {
              if ((noMergeRegs && noMergeRegs.has(diffReg.key)) ||
                  ctrlRegs.has(diffReg.key) ||
                  !canJoinNonRelational(diffReg.va, diffReg.vb)) {
                return null;
              }
            }
            if ((noMergeRegs && noMergeRegs.has(k)) ||
                ctrlRegs.has(k) ||
                !canJoinNonRelational(va, vb)) {
              return null;
            }
            if (!extraDiffRegs) extraDiffRegs = [];
            extraDiffRegs.push({ key: k, va, vb });
          }
        }
      }
    }
  }

  // Early-exit check on path/formula/obj/closure BEFORE touching heap if
  // we already found 1 reg diff!
  if (totalDiffs === 1) {
    if (noMergeRegs && diffReg && noMergeRegs.has(diffReg.key)) return null;
    if (pcA !== pcB) return null;
    if (hasFormulaRec(diffReg.va) || hasFormulaRec(diffReg.vb)) return null;
    if (hasObjectRefRec(diffReg.va) && hasObjectRefRec(diffReg.vb)) return null;
    if (hasClosureRec(diffReg.va) && hasClosureRec(diffReg.vb)) return null;
  }

  const recordFieldDiff = (entry) => {
    totalDiffs++;
    if (totalDiffs === 1) {
      diffField = entry;
      return true;
    }
    if (!canMultiMerge) return false;
    if (totalDiffs === 2) {
      if (diffReg) {
        if ((noMergeRegs && noMergeRegs.has(diffReg.key)) ||
            ctrlRegs.has(diffReg.key) ||
            !canJoinNonRelational(diffReg.va, diffReg.vb)) {
          return false;
        }
      } else if (diffField && !diffField.isWholeArray) {
        if ((ctrlProps && ctrlProps.has(diffField.field)) ||
            !canJoinNonRelational(diffField.va, diffField.vb)) {
          return false;
        }
      }
    }
    if (!entry.isWholeArray) {
      if ((ctrlProps && ctrlProps.has(entry.field)) ||
          !canJoinNonRelational(entry.va, entry.vb)) {
        return false;
      }
    }
    if (!extraDiffFields) extraDiffFields = [];
    extraDiffFields.push(entry);
    return true;
  };

  if (existing.heap !== incoming.heap) {
    const ha = overlayToTrie(existing.heap);
    const hb = overlayToTrie(incoming.heap);
    if (ha !== hb) {
      const ok = trieForEachDiff(ha, hb, (k, ca, cb) => {
        if (ca === cb) return true;
        const isDom = typeof k === 'string' && k.startsWith('dom:');
        if (!isDom && (!ca || !cb)) {
          if (!ca && cb) {
            if (!freshIncomingHeapKeys) freshIncomingHeapKeys = [];
            freshIncomingHeapKeys.push(k);
          }
          return true;
        }
        if (isDom || !ca || !cb || ca.kind !== cb.kind || ca.typeName !== cb.typeName || ca.proto !== cb.proto) {
          return false;
        }
        const fa = ca.fields || Object.create(null);
        const fb = cb.fields || Object.create(null);
        if (fa === fb) return true;
        // An Array cell mutated by `push(...)` inside an `if` branch changes
        // multiple element indices + `length` simultaneously. Because it is
        // a single logical collection variable (no tagged-union correlation
        // across named object properties), treat a formula-free Array cell
        // difference as 1 logical diff (merged via joinObject).
        if (ca.kind === 'Array') {
          let anyDiff = false;
          let labelsOk = true;
          const seenA = new Set();
          for (const f in fa) {
            seenA.add(f);
            const va = fa[f] || bottom();
            const vb = fb[f] || bottom();
            if (va === vb) continue;
            if (!valueEquivalentForMerge(va, vb)) {
              if (hasFormulaRec(va) || hasFormulaRec(vb)) return false;
              if (hasObjectRefRec(va) && hasObjectRefRec(vb)) return false;
              if (hasClosureRec(va) && hasClosureRec(vb)) return false;
              if (!labelsEqual(va, vb)) labelsOk = false;
              anyDiff = true;
            }
          }
          for (const f in fb) {
            if (seenA.has(f)) continue;
            const vb = fb[f] || bottom();
            if (!valueEquivalentForMerge(bottom(), vb)) {
              if (hasFormulaRec(vb)) return false;
              if (!labelsEqual(bottom(), vb)) labelsOk = false;
              anyDiff = true;
            }
          }
          if (anyDiff) {
            if (totalDiffs >= 1 && !labelsOk) return false;
            return recordFieldDiff({ cellKey: k, isWholeArray: true, ca, cb });
          }
          return true;
        }
        const seenF = new Set();
        for (const f in fa) {
          seenF.add(f);
          const va = fa[f] || bottom();
          const vb = fb[f] || bottom();
          if (va === vb) continue;
          if (!valueEquivalentForMerge(va, vb)) {
            if (!recordFieldDiff({ cellKey: k, field: f, va, vb, ca })) return false;
          }
        }
        for (const f in fb) {
          if (seenF.has(f)) continue;
          const va = bottom();
          const vb = fb[f] || bottom();
          if (!valueEquivalentForMerge(va, vb)) {
            if (!recordFieldDiff({ cellKey: k, field: f, va, vb, ca })) return false;
          }
        }
        return true;
      });
      if (!ok) return null;
    }
  }

  if (totalDiffs === 1 && diffField) {
    if (pcA !== pcB) return null;
    if (!diffField.isWholeArray) {
      if (hasFormulaRec(diffField.va) || hasFormulaRec(diffField.vb)) return null;
      if (hasObjectRefRec(diffField.va) && hasObjectRefRec(diffField.vb)) return null;
      if (hasClosureRec(diffField.va) && hasClosureRec(diffField.vb)) return null;
    }
  }

  // Build merged regs (differing live regs + optional dead reg joins)
  let regsOwn = null;
  let liveChanged = false;
  const applyRegMerge = (entry) => {
    const joined = join(entry.va, entry.vb);
    if (!leq(joined, entry.va)) {
      if (!regsOwn) regsOwn = new Map();
      regsOwn.set(entry.key, joined);
      liveChanged = true;
    }
  };
  if (diffReg) applyRegMerge(diffReg);
  if (extraDiffRegs) {
    for (let i = 0; i < extraDiffRegs.length; i++) applyRegMerge(extraDiffRegs[i]);
  }
  const deadMerge = keepDeadRegs
    ? mergeDeadRegs(existing, incoming, liveRegs, keepDeadRegs)
    : { regs: existing.regs, changed: false };
  let mergedRegs = deadMerge.changed ? deadMerge.regs : existing.regs;
  if (regsOwn) {
    mergedRegs = overlayMergeMap(mergedRegs, regsOwn);
  }

  // Build merged heap (differing fields/arrays + one-sided fresh cells)
  let heapOwn = null;
  const applyFieldMerge = (entry) => {
    if (entry.isWholeArray) {
      const nextCell = joinObject(entry.ca, entry.cb, existing.path, incoming.path, null, join);
      if (!objectCellLeq(nextCell, entry.ca)) {
        if (!heapOwn) heapOwn = new Map();
        heapOwn.set(entry.cellKey, nextCell);
        liveChanged = true;
      }
      return;
    }
    const joined = join(entry.va, entry.vb);
    if (!leq(joined, entry.va)) {
      if (!heapOwn) heapOwn = new Map();
      const baseCell = heapOwn.get(entry.cellKey) || entry.ca;
      const nf = Object.assign(Object.create(null), baseCell.fields || {});
      nf[entry.field] = joined;
      const nextCell = Object.freeze(Object.assign({}, baseCell, {
        fields: Object.freeze(nf),
      }));
      heapOwn.set(entry.cellKey, nextCell);
      liveChanged = true;
    }
  };
  if (diffField) applyFieldMerge(diffField);
  if (extraDiffFields) {
    for (let i = 0; i < extraDiffFields.length; i++) applyFieldMerge(extraDiffFields[i]);
  }
  if (freshIncomingHeapKeys) {
    if (!heapOwn) heapOwn = new Map();
    for (let i = 0; i < freshIncomingHeapKeys.length; i++) {
      const fk = freshIncomingHeapKeys[i];
      heapOwn.set(fk, overlayGet(incoming.heap, fk));
    }
    if (totalDiffs >= 1) liveChanged = true;
  }
  const mergedHeap = heapOwn ? overlayMergeMap(existing.heap, heapOwn) : existing.heap;

  return { regs: mergedRegs, heap: mergedHeap, changed: liveChanged, deadChanged: deadMerge.changed };
}

// mergeDeadRegs(existing, incoming, liveRegs) — pointwise-join any
// dead registers (not in `liveRegs`) that differ between `existing`
// and `incoming` so exit-state / `trace.mayBe` / `trace.bindings`
// projections retain values from all merged branches without spawning
// redundant variants.
function mergeDeadRegs(existing, incoming, liveRegs, deadFilter) {
  if (existing.regs === incoming.regs) {
    return { regs: existing.regs, changed: false };
  }
  let own = null;
  let changed = false;
  // When `deadFilter` is a Set (e.g. a named function's `_finalScope`
  // registers), iterate ONLY those named registers directly instead of
  // diffing hundreds of dead temporary SSA registers in the trie.
  if (deadFilter instanceof Set) {
    const ta = overlayToTrie(existing.regs);
    const tb = overlayToTrie(incoming.regs);
    if (ta === tb) return { regs: existing.regs, changed: false };
    for (const k of deadFilter) {
      if (liveRegs && liveRegs.has(k)) continue;
      const va = trieGet(ta, k);
      const vb = trieGet(tb, k);
      if (va === vb || !vb || vb.kind === V.BOTTOM) continue;
      if (!va || va.kind === V.BOTTOM) {
        if (!own) own = new Map();
        own.set(k, vb);
        changed = true;
      } else {
        const joined = join(va, vb);
        if (!leq(joined, va)) {
          if (!own) own = new Map();
          own.set(k, joined);
          changed = true;
        }
      }
    }
    if (!own) return { regs: existing.regs, changed: false };
    return { regs: overlayMergeMap(existing.regs, own), changed };
  }
  const delta = overlaysDelta(existing.regs, incoming.regs);
  for (const k of delta.keys) {
    if (liveRegs && liveRegs.has(k)) continue;
    const va = overlayGet(existing.regs, k);
    const vb = overlayGet(incoming.regs, k);
    if (!vb || vb.kind === V.BOTTOM) continue;
    if (!va || va.kind === V.BOTTOM) {
      if (!own) own = new Map();
      own.set(k, vb);
      changed = true;
    } else {
      const joined = join(va, vb);
      if (!leq(joined, va)) {
        if (!own) own = new Map();
        own.set(k, joined);
        changed = true;
      }
    }
  }
  if (!own) return { regs: existing.regs, changed: false };
  return { regs: overlayMergeMap(existing.regs, own), changed };
}

// valuePreservesSymFormula(a, b) — true iff every symbolic formula
// carried by `a` is preserved in `b` (so subsuming `a` by `b` never
// discards a precise SMT formula).
function valuePreservesSymFormula(a, b) {
  if (!hasFormulaRec(a)) return true;
  if (a.kind === V.DISJUNCT && Array.isArray(a.variants)) {
    for (let i = 0; i < a.variants.length; i++) {
      if (!valuePreservesSymFormula(a.variants[i], b)) return false;
    }
    return true;
  }
  if (!formulaHasSym(a.formula)) return true;
  if (!b) return false;
  if (b.kind === V.DISJUNCT && Array.isArray(b.variants)) {
    for (let i = 0; i < b.variants.length; i++) {
      const vb = b.variants[i];
      if (vb && vb.formula && vb.formula.expr === a.formula.expr) return true;
    }
    return false;
  }
  return !!(b.formula && b.formula.expr === a.formula.expr);
}

// liveStateSubsumes(bigger, smaller, liveRegs) — true iff `smaller ⊑ bigger`
// on every register in `liveRegs` and every heap cell, with identical path
// condition and full symbolic-formula preservation. When true, every concrete
// execution represented by `smaller` is already covered by `bigger` with zero
// loss of precision or correlation (e.g. a widened loop-exit state subsuming
// stale pre-widening 0-iter / 1-iter exit variants).
function liveStateSubsumes(bigger, smaller, liveRegs, db) {
  const pcA = smaller.path ? smaller.path.expr : '';
  const pcB = bigger.path ? bigger.path.expr : '';
  if (pcA !== pcB) return false;
  if (smaller.regs !== bigger.regs && liveRegs && liveRegs.size > 0) {
    const ta = overlayToTrie(smaller.regs);
    const tb = overlayToTrie(bigger.regs);
    if (ta !== tb) {
      for (const k of liveRegs) {
        const va = trieGet(ta, k) || bottom();
        const vb = trieGet(tb, k) || bottom();
        if (va === vb) continue;
        if (!leq(va, vb, db)) return false;
        if (!valuePreservesSymFormula(va, vb)) return false;
      }
    }
  }
  if (smaller.heap !== bigger.heap) {
    const ha = overlayToTrie(smaller.heap);
    const hb = overlayToTrie(bigger.heap);
    if (ha !== hb) {
      return trieForEachDiff(ha, hb, (k, ca, cb) => {
        if (!ca || ca === cb) return true;
        if (!cb) return false;
        if (ca.kind && cb.kind && ca.kind !== cb.kind) return false;
        if (cb.typeName && ca.typeName !== cb.typeName) return false;
        const fa = ca.fields;
        const fb = cb.fields;
        if (fa === fb) return true;
        for (const f in fa) {
          const va = fa[f] || bottom();
          const vb = (fb && fb[f]) || bottom();
          if (va === vb) continue;
          if (!leq(va, vb, db)) return false;
          if (!valuePreservesSymFormula(va, vb)) return false;
        }
        return true;
      });
    }
  }
  return true;
}

module.exports = {
  V,
  bottom, top, concrete, oneOf, interval, strPattern, objectRef, closure, boundMethod, keyList, opaque,
  canonicalTypeName,
  disjunct, disjunctMap, disjunctVariants, variantKey,
  join, widen, leq, equals, truthiness,
  withLabels, unionLabels, freezeLabels, EMPTY_LABELS,
  withSanitizedFor, mergeSanitizedFor, registerPositionalFacts,
  withFormula, withAssumptionIds, withDomCell, valueFormula,
  refineEq, refineNeq, refineNumericRange, refineByType, refineNotByType,
  refineInstanceof, refineNotInstanceof, typeChainIncludes,
  createState, createStateSharingHeap, withHeap, withPath, pushCallStack, callStackContains,
  setReg, getReg, joinStates, widenStates, gatherStates, gatherWidenStates,
  joinObject, joinPaths, widenPaths, stateLeq, stateEquals, tryMergeVariantStates, mergeDeadRegs, liveStateSubsumes,
  unfreezeState, freezeState,
  overlayGet, overlayHas, overlaySet, overlayMergeMap, overlayEntries, overlaySize, overlayFlatten, overlaysDelta,
  inferTypeName, canonKey, valueFingerprint,
};
