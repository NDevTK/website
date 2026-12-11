// generations.js — a mutable source read denotes "the value at this
// moment"; values an earlier job left behind are not that value.
//
// The whole-program fixpoint (src/index.js) walks each registered
// callback as a JOB against the state persisted by the module top level
// and by earlier callback walks. A per-invocation SMT symbol — the
// `data` / `origin` of the event a handler was invoked with, a
// `location.hash` read inside a handler — therefore shows up in two
// roles:
//
//   * CURRENT: the read happening in the job being walked;
//   * STORED:  a value some earlier invocation computed from "its" read
//     and left in a global, a closure cell or the heap.
//
// Identifying the two (one symbol per source for the whole page) makes
// "has it changed?" guards such as `if (location.hash !== last)` or
// `if (prev !== e.data)` unsatisfiable and silently refutes real flows.
//
// Design
// ------
//
//   * A per-invocation symbol `X` is registered here as CURRENT
//     (`markCurrent`). The persisted state only ever holds current
//     names, so the fixpoint over callbacks converges on a finite name
//     set.
//   * When a job STARTS (`enterJob`), every current-family symbol found
//     in a heap cell that some callback has written is renamed to an
//     INSTANCE `X@prev:<cell>.<field>`: "the value an earlier invocation
//     stored at that location". The job's own fresh reads keep the name
//     `X`, so they are independent of everything stored, and values
//     stored in different locations are independent of each other (they
//     may come from different invocations). Two reads of the same
//     location inside one job see the same instance, which is correct.
//   * When the job ENDS (`leaveJob`), instances are renamed back to their
//     base name in the exit state (cells the job did not touch are put
//     back identically), so a constraint a handler established on stored
//     state is still carried — over the stored value's symbol — into
//     whichever handler reads that state next. That is what keeps
//     cross-handler path-condition prerequisites working.
//
// Instance symbols get a `symbolTable` entry copied from their base
// (plus `generation: 'previous'`, `instanceOf`), and the parent / child
// links of symbolic object fields are mirrored, so a consumer that maps
// a Z3 witness back to deliveries treats them like any other symbol.
//
// Strictly iterative, catch-free.

'use strict';

const D = require('./domain.js');
const SMT = require('./smt.js');

const INSTANCE_MARK = '@prev:';

function gen(ctx) {
  if (!ctx._gen) {
    ctx._gen = {
      current: new Set(),        // base names of per-invocation symbols
      instances: new Map(),      // instance name -> base name
      cells: new Set(),          // heap cell ids some callback job wrote
      clean: new WeakSet(),      // cell objects known to hold no family symbol
      renamed: new WeakMap(),    // instantiated cell object -> original cell object
    };
  }
  return ctx._gen;
}

function markCurrent(ctx, name) {
  gen(ctx).current.add(name);
}

function isCurrent(ctx, name) {
  return !!(ctx._gen && ctx._gen.current.has(name));
}

function isInstance(ctx, name) {
  return !!(ctx._gen && ctx._gen.instances.has(name));
}

// Base (current) name of a family symbol, or null.
function baseOf(ctx, name) {
  const g = ctx._gen;
  if (!g) return null;
  if (g.current.has(name)) return name;
  const b = g.instances.get(name);
  return b === undefined ? null : b;
}

// Location suffix of an instance name, or null.
function locationOf(name) {
  const i = name.indexOf(INSTANCE_MARK);
  return i < 0 ? null : name.slice(i + INSTANCE_MARK.length);
}

// The instance of base symbol `base` stored at `loc`, registering its
// symbol-table entry (and those of its ancestors) on first use.
function instanceFor(ctx, base, loc) {
  const g = gen(ctx);
  const name = base + INSTANCE_MARK + loc;
  if (g.instances.has(name)) return name;
  // Register the whole ancestor chain iteratively (child first on the
  // stack, parents resolved before their children are finalised).
  const pending = [base];
  const order = [];
  const seen = new Set();
  const table = ctx._symbolTable || null;
  while (pending.length > 0) {
    const b = pending.pop();
    if (seen.has(b)) continue;
    seen.add(b);
    order.push(b);
    const meta = table ? table[b] : null;
    if (meta && meta.parent && g.current.has(meta.parent)) pending.push(meta.parent);
    if (meta) {
      // A virtual decoder root (split / regex / JSON) refers to its
      // source expression's symbols.
      for (const k in meta) {
        if (k.length > 11 && k.endsWith('SourceSorts') && meta[k]) {
          for (const s in meta[k]) if (g.current.has(s)) pending.push(s);
        }
      }
    }
  }
  for (let i = 0; i < order.length; i++) g.instances.set(order[i] + INSTANCE_MARK + loc, order[i]);
  if (table) {
    for (let i = order.length - 1; i >= 0; i--) {
      const b = order[i];
      const inst = b + INSTANCE_MARK + loc;
      const meta = table[b];
      if (!meta || table[inst]) continue;
      const copy = Object.assign({}, meta, { name: inst, generation: 'previous', instanceOf: b });
      if (meta.parent && g.current.has(meta.parent)) copy.parent = meta.parent + INSTANCE_MARK + loc;
      for (const k in meta) {
        if (!(k.length > 11 && k.endsWith('SourceSorts')) || !meta[k]) continue;
        const exprKey = k.slice(0, -'Sorts'.length) + 'Expr';
        const sorts = Object.create(null);
        let expr = typeof meta[exprKey] === 'string' ? meta[exprKey] : null;
        for (const s in meta[k]) {
          if (g.current.has(s)) {
            const to = s + INSTANCE_MARK + loc;
            sorts[to] = meta[k][s];
            if (expr !== null) expr = expr.split(SMT.mkSym(s, 'String').expr).join(SMT.mkSym(to, 'String').expr);
          } else {
            sorts[s] = meta[k][s];
          }
        }
        copy[k] = sorts;
        if (expr !== null) copy[exprKey] = expr;
      }
      table[inst] = copy;
      if (copy.parent && meta.prop != null) {
        if (!ctx._symChildren) ctx._symChildren = Object.create(null);
        if (!ctx._symChildren[copy.parent]) ctx._symChildren[copy.parent] = [];
        ctx._symChildren[copy.parent].push({ name: inst, prop: meta.prop });
      }
    }
  }
  return name;
}

// --- Value / cell rewriting ------------------------------------------------

// Apply `fmap(formula) -> formula` to every formula reachable inside an
// abstract Value (disjunct variants, closure captures, promise payloads).
// Returns the same object when nothing changed.
function mapValueFormulas(root, fmap) {
  if (!root || typeof root !== 'object') return root;
  const done = new Map();
  const stack = [root];
  while (stack.length > 0) {
    const v = stack[stack.length - 1];
    if (!v || typeof v !== 'object' || done.has(v)) { stack.pop(); continue; }
    const kids = [];
    if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      for (let i = 0; i < v.variants.length; i++) kids.push(v.variants[i]);
    }
    if (v.kind === D.V.CLOSURE && Array.isArray(v.captures)) {
      for (let i = 0; i < v.captures.length; i++) if (v.captures[i]) kids.push(v.captures[i].value);
    }
    if (v.resolutionValue) kids.push(v.resolutionValue);
    if (v.rejectionValue) kids.push(v.rejectionValue);
    let pending = false;
    for (let i = 0; i < kids.length; i++) {
      const k = kids[i];
      if (k && typeof k === 'object' && !done.has(k)) { stack.push(k); pending = true; }
    }
    if (pending) continue;
    stack.pop();
    const m = (k) => (k && typeof k === 'object' && done.has(k)) ? done.get(k) : k;
    let out = v;
    const nf = v.formula ? fmap(v.formula) : v.formula;
    if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      let changed = nf !== v.formula;
      const nv = v.variants.map((x) => { const y = m(x); if (y !== x) changed = true; return y; });
      if (changed) {
        out = D.disjunct(nv, v.provenance);
        if (nf) out = D.withFormula(out, nf);
      }
    } else {
      const patch = {};
      let changed = false;
      if (nf !== v.formula) { patch.formula = nf; changed = true; }
      if (v.kind === D.V.CLOSURE && Array.isArray(v.captures)) {
        let capChanged = false;
        const caps = v.captures.map((c) => {
          if (!c) return c;
          const y = m(c.value);
          if (y === c.value) return c;
          capChanged = true;
          return Object.freeze(Object.assign({}, c, { value: y }));
        });
        if (capChanged) { patch.captures = Object.freeze(caps); changed = true; }
      }
      if (v.resolutionValue) {
        const y = m(v.resolutionValue);
        if (y !== v.resolutionValue) { patch.resolutionValue = y; changed = true; }
      }
      if (v.rejectionValue) {
        const y = m(v.rejectionValue);
        if (y !== v.rejectionValue) { patch.rejectionValue = y; changed = true; }
      }
      if (changed) out = Object.freeze(Object.assign({}, v, patch));
    }
    done.set(v, out);
  }
  return done.has(root) ? done.get(root) : root;
}

// Rewrite every field of a heap cell; `fmapFor(field)` yields the formula
// map for that field. Returns the same cell when nothing changed.
function mapCell(cell, fmapFor) {
  if (!cell || !cell.fields) return cell;
  let nf = null;
  for (const k in cell.fields) {
    const v = cell.fields[k];
    if (!v || typeof v !== 'object') continue;
    const nv = mapValueFormulas(v, fmapFor(k));
    if (nv !== v) {
      if (!nf) nf = Object.assign(Object.create(null), cell.fields);
      nf[k] = nv;
    }
  }
  if (!nf) return cell;
  return Object.freeze(Object.assign({}, cell, { fields: Object.freeze(nf) }));
}

function toInstances(ctx, loc) {
  return (f) => {
    if (!f || !f.sorts) return f;
    let map = null;
    for (const k in f.sorts) {
      const b = baseOf(ctx, k);
      if (b === null) continue;
      const to = instanceFor(ctx, b, loc);
      if (to !== k) { if (!map) map = new Map(); map.set(k, to); }
    }
    return map ? SMT.renameSymbols(f, map) : f;
  };
}

function toBases(ctx) {
  const g = gen(ctx);
  return (f) => {
    if (!f || !f.sorts) return f;
    let map = null;
    for (const k in f.sorts) {
      const b = g.instances.get(k);
      if (b !== undefined) { if (!map) map = new Map(); map.set(k, b); }
    }
    return map ? SMT.renameSymbols(f, map) : f;
  };
}

// Job start: instantiate stored per-invocation symbols in `state`.
function enterJob(ctx, state) {
  const g = ctx._gen;
  if (!g || g.cells.size === 0 || g.current.size === 0 || !state || !state.heap) return state;
  let heap = state.heap;
  for (const id of g.cells) {
    const cell = D.overlayGet(heap, id);
    if (!cell || !cell.fields || g.clean.has(cell)) continue;
    const next = mapCell(cell, (field) => toInstances(ctx, String(id) + '.' + field));
    if (next === cell) { g.clean.add(cell); continue; }
    g.renamed.set(next, cell);
    heap = D.overlaySet(heap, id, next);
  }
  return heap === state.heap ? state : D.withHeap(state, heap);
}

// Job end: rename instances back to their base names in the job's exit
// state and remember which cells callback jobs write.
function leaveJob(ctx, entryState, exitState) {
  if (!exitState || !exitState.heap || !entryState || !entryState.heap) return exitState;
  const g = gen(ctx);
  const delta = D.overlaysDelta(entryState.heap, exitState.heap);
  const ids = new Set(g.cells);
  for (const id of delta.keys) { ids.add(id); g.cells.add(id); }
  if (g.instances.size === 0) return exitState;
  let heap = exitState.heap;
  const back = toBases(ctx);
  for (const id of ids) {
    const cell = D.overlayGet(heap, id);
    if (!cell || !cell.fields) continue;
    const original = g.renamed.get(cell);
    if (original) { heap = D.overlaySet(heap, id, original); continue; }
    const next = mapCell(cell, () => back);
    if (next !== cell) heap = D.overlaySet(heap, id, next);
  }
  let out = heap === exitState.heap ? exitState : D.withHeap(exitState, heap);
  if (out.path) {
    const np = back(out.path);
    if (np !== out.path) out = D.withPath(out, np);
  }
  return out;
}

// --- Jobs and source mutation ----------------------------------------------
//
// `ctx._jobKey`          key of the callback job being walked (null at the
//                         module top level)
// `ctx._jobInvalidated`  source labels the current job has (possibly)
//                         mutated so far: `location.hash = …`,
//                         `history.pushState`, `localStorage.setItem`, an
//                         opaque call for the labels the TypeDB lists
// `ctx._fnStack`         functions currently being walked
// `ctx._jobSensitiveFns` functions whose walk read a mutable source or
//                         invalidated one: their call summaries are valid
//                         for the job they were computed in only

// Called by the worklist when a job starts.
function beginJob(ctx, jobKey) {
  ctx._jobKey = jobKey;
  ctx._jobInvalidated = new Set();
  if (ctx._jobSensitiveFns) {
    for (const fn of ctx._jobSensitiveFns) {
      if (fn._summaryCache && fn._summaryCache.size > 0) fn._summaryCache.clear();
    }
  }
}

function markStackJobSensitive(ctx) {
  const stack = ctx._fnStack;
  if (!stack || stack.length === 0) return;
  if (!ctx._jobSensitiveFns) ctx._jobSensitiveFns = new Set();
  for (let i = 0; i < stack.length; i++) ctx._jobSensitiveFns.add(stack[i]);
}

// A read of a mutable (page-scoped) source happened.
function noteSourceRead(ctx) {
  markStackJobSensitive(ctx);
}

// The source carrying `label` may have been mutated at this point of the
// current job: later reads are no longer the value earlier reads saw.
function invalidateSource(ctx, label) {
  if (!label) return;
  if (!ctx._jobInvalidated) ctx._jobInvalidated = new Set();
  if (!ctx._jobInvalidated.has(label)) ctx._mutSeq = (ctx._mutSeq || 0) + 1;
  ctx._jobInvalidated.add(label);
  markStackJobSensitive(ctx);
}

// --- Versions of symbolic object fields -------------------------------------
//
// A field read of an opaque object (`d.k` for `d = JSON.parse(…)`,
// `ev.data.type`) is denoted by a child symbol of the object's symbol.
// That symbol means "the field's value", so a path condition
// `d.k == "a"` established before a write to `d.k` must not constrain a
// read made after it. The engine cannot track writes to opaque objects,
// so once the object denoted by a symbol MAY have been mutated — a
// property write / delete through it, passing it to a callee the engine
// cannot see into, a TypeDB-declared argument mutator — every later
// field read of that symbol gets a fresh symbol per read site (an
// SSA-style new version), independent of all earlier tests.
//
// Aliases. Once `d` is marked, two reads of `d.a` are two symbols that
// may still denote the same object. Every field symbol therefore belongs
// to an ALIAS GROUP named by its access path from the root symbol
// (`root::a::k`, read-site versions ignored); marking one member marks
// the whole group.
//
// Two counters record the events:
//   `ctx._mutSeq`   a symbol / source label was marked for the first
//                    time — the worklist stamps the state so code after
//                    the event is re-walked with the new versions;
//   `ctx._mutCount` an object that carries (or may alias one that
//                    carries) a value-level refinement (`refinedProps`)
//                    may have been written — refinements made before the
//                    event are dead (`refinementLive`).
function aliasGroupKey(ctx, name) {
  return (ctx._aliasGroupOf && ctx._aliasGroupOf.get(name)) || name;
}

// A field symbol `name` was allocated for `parentName.prop`.
function noteFieldSymbol(ctx, parentName, prop, name) {
  if (!ctx._aliasGroupOf) { ctx._aliasGroupOf = new Map(); ctx._aliasGroups = new Map(); }
  const key = aliasGroupKey(ctx, parentName) + '::' + prop;
  ctx._aliasGroupOf.set(name, key);
  let members = ctx._aliasGroups.get(key);
  if (!members) { members = new Set(); ctx._aliasGroups.set(key, members); }
  members.add(name);
  // A new version of a field whose group is already marked is marked too.
  if (ctx._mutatedGroups && ctx._mutatedGroups.has(key)) {
    if (!ctx._mutatedSyms) ctx._mutatedSyms = new Set();
    ctx._mutatedSyms.add(name);
  }
}

function markOpaqueMutated(ctx, value) {
  if (!value) return false;
  let any = false;
  let touchesRefinement = false;
  const variants = D.disjunctVariants(value);
  for (let i = 0; i < variants.length; i++) {
    const v = variants[i];
    if (!v || v.kind !== D.V.OPAQUE) continue;
    if (v.refinedProps) touchesRefinement = true;
    if (!v.formula || !v.formula.sorts) {
      if (ctx._refinedUnnamed) touchesRefinement = true;
      continue;
    }
    if (!ctx._mutatedSyms) ctx._mutatedSyms = new Set();
    for (const s in v.formula.sorts) {
      const group = aliasGroupKey(ctx, s);
      if (ctx._refinedGroups && ctx._refinedGroups.has(group)) touchesRefinement = true;
      if (!ctx._mutatedSyms.has(s)) { ctx._mutatedSyms.add(s); any = true; }
      const members = ctx._aliasGroups && ctx._aliasGroups.get(group);
      if (members) {
        if (!ctx._mutatedGroups) ctx._mutatedGroups = new Set();
        ctx._mutatedGroups.add(group);
        for (const m of members) {
          if (!ctx._mutatedSyms.has(m)) { ctx._mutatedSyms.add(m); any = true; }
        }
      }
    }
  }
  // Only a NEWLY marked symbol is a re-walk event: afterwards its reads
  // are per-site anyway.
  if (any) ctx._mutSeq = (ctx._mutSeq || 0) + 1;
  if (touchesRefinement) ctx._mutCount = (ctx._mutCount || 0) + 1;
  return any;
}

// The branch refinement attached the field map `map` to the opaque
// object value `recv`.
function noteRefinement(ctx, recv, map) {
  if (!ctx) return;
  if (!ctx._refinementEpoch) ctx._refinementEpoch = new WeakMap();
  ctx._refinementEpoch.set(map, ctx._mutCount || 0);
  ctx._hasRefinements = true;
  if (recv && recv.formula && recv.formula.sorts) {
    if (!ctx._refinedGroups) ctx._refinedGroups = new Set();
    for (const s in recv.formula.sorts) ctx._refinedGroups.add(aliasGroupKey(ctx, s));
  } else {
    ctx._refinedUnnamed = true;
  }
}

// A field map is live while no object it may describe has been written
// since it was made — wherever the value carrying it has travelled
// (register, callee parameter, heap cell).
function refinementLive(ctx, map) {
  if (!map) return false;
  if (!ctx || !ctx._refinementEpoch || !ctx._refinementEpoch.has(map)) return true;
  return ctx._refinementEpoch.get(map) === (ctx._mutCount || 0);
}

function isMutatedSym(ctx, name) {
  return !!(ctx._mutatedSyms && ctx._mutatedSyms.has(name));
}

module.exports = {
  INSTANCE_MARK,
  beginJob, noteSourceRead, invalidateSource, markOpaqueMutated, isMutatedSym,
  noteFieldSymbol, noteRefinement, refinementLive,
  markCurrent, isCurrent, isInstance, baseOf, locationOf, instanceFor,
  mapValueFormulas, enterJob, leaveJob,
};
