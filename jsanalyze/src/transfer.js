// transfer.js — transfer functions per IR instruction kind
//
// A transfer function takes an incoming State and an IR instruction
// and returns the outgoing State. Transfer functions are pure — no
// side effects beyond raising Assumptions via the supplied tracker.
//
// Every instruction kind in OP has exactly one transfer function here.
// Unknown kinds throw — the IR builder is responsible for never
// producing them.

'use strict';

const { OP } = require('./ir.js');
const D = require('./domain.js');
const { REASONS } = require('./assumptions.js');
const TDB = require('./typedb.js');
const SMT = require('./smt.js');
const {
  formulaOf, isStringLikeValue, nullishness,
  computeBinOp, computeIntervalBinOp, buildBinOpFormula, evalJsBinOp,
  resolveJsSliceIndex, applySmtCallOp,
} = require('./transfer/operators.js');
const { createSelectors } = require('./transfer/selectors.js');
const { createBuiltins } = require('./transfer/builtins.js');
const { createConstruct } = require('./transfer/construct.js');

// --- Prototype-safe TypeDB helpers --------------------------------------
function hasOwn(obj, key) {
  return obj != null && Object.prototype.hasOwnProperty.call(obj, key);
}

function dbRoot(db, name) {
  return (db && db.roots && typeof name === 'string' && hasOwn(db.roots, name))
    ? db.roots[name]
    : null;
}

function dbType(db, name) {
  return (db && db.types && typeof name === 'string' && hasOwn(db.types, name))
    ? db.types[name]
    : null;
}

function dbEvent(db, name) {
  return (db && db.eventMap && typeof name === 'string' && hasOwn(db.eventMap, name))
    ? db.eventMap[name]
    : null;
}

function mergeLabelSets(a, b) {
  const la = a || D.EMPTY_LABELS;
  const lb = b || D.EMPTY_LABELS;
  if (la.size === 0) return lb;
  if (lb.size === 0) return la;
  if (la === lb) return la;
  const out = new Set(la);
  for (const x of lb) out.add(x);
  return Object.freeze(out);
}

// Iteratively unwrap `async` function Promise wrappers when code
// accesses properties or invokes an awaited value (since `await`
// passes through at the AST level). Preserves Promise wrappers
// when calling Promise methods (`then`, `catch`, `finally`).
function unwrapPromiseVariant(v) {
  let cur = v;
  const seen = new Set();
  while (cur && !seen.has(cur)) {
    if (cur.resolutionValue) {
      seen.add(cur);
      cur = cur.resolutionValue;
      continue;
    }
    if (cur._promiseBox && cur._promiseBox.value) {
      seen.add(cur);
      cur = cur._promiseBox.value;
      continue;
    }
    if (cur.kind === D.V.OPAQUE && cur.typeName === 'Promise' && cur.innerType) {
      let unwrapped = D.opaque(
        cur.assumptionIds || [], cur.innerType,
        cur.provenance && cur.provenance[0], cur.labels
      );
      if (cur.formula) unwrapped = D.withFormula(unwrapped, cur.formula);
      if (cur.sanitizedFor && cur.labels && cur.labels.size > 0) {
        unwrapped = D.withSanitizedFor(unwrapped, cur.sanitizedFor);
      }
      if (cur.jsonDecoded) {
        unwrapped = Object.freeze(Object.assign({}, unwrapped, { jsonDecoded: true }));
      }
      return unwrapped;
    }
    break;
  }
  return cur;
}

function unwrapPromiseValue(val) {
  if (!val || val.kind === D.V.BOTTOM) return val;
  if (val.kind === D.V.DISJUNCT) {
    let changed = false;
    const out = val.variants.map(v => {
      const u = unwrapPromiseVariant(v);
      if (u !== v) changed = true;
      return u;
    });
    return changed ? D.disjunct(out, val.provenance) : val;
  }
  return unwrapPromiseVariant(val);
}

const ERROR_CTORS = new Set([
  'Error', 'TypeError', 'RangeError', 'SyntaxError',
  'ReferenceError', 'URIError', 'EvalError', 'AggregateError',
]);




// Collect taint labels and assumption chains reachable from a
// list of Values through heap objects and DOM cells (cycle-safe).
function collectReachableHeapTaint(state, values) {
  let labels = D.EMPTY_LABELS;
  const chainSet = new Set();
  const chainIds = [];
  const visitedCells = new Set();
  const work = [];
  for (const v of values) {
    if (v) work.push(v);
  }
  while (work.length > 0) {
    const cur = work.pop();
    if (!cur || cur.kind === D.V.BOTTOM) continue;
    if (cur.kind === D.V.DISJUNCT) {
      for (const variant of cur.variants) work.push(variant);
      continue;
    }
    if (cur.labels && cur.labels.size > 0) {
      labels = mergeLabelSets(labels, cur.labels);
    }
    if (cur.assumptionIds) {
      for (const id of cur.assumptionIds) {
        if (!chainSet.has(id)) { chainSet.add(id); chainIds.push(id); }
      }
    }
    if (cur.resolutionValue) {
      work.push(cur.resolutionValue);
    }
    if (cur.kind === D.V.OBJECT && cur.objId && !visitedCells.has(cur.objId)) {
      visitedCells.add(cur.objId);
      const cell = D.overlayGet(state.heap, cur.objId);
      if (cell && cell.fields) {
        for (const k in cell.fields) {
          if (k === 'length' && cell.kind === 'Array') continue;
          const fv = cell.fields[k];
          if (fv) work.push(fv);
        }
      }
    } else if (cur.kind === D.V.OPAQUE && cur.domCell && !visitedCells.has(cur.domCell)) {
      visitedCells.add(cur.domCell);
      const cell = D.overlayGet(state.heap, cur.domCell);
      if (cell && cell.fields) {
        for (const k in cell.fields) {
          const fv = cell.fields[k];
          if (fv) work.push(fv);
        }
      }
    }
  }
  return { labels, chainIds };
}

// Unified TypeDB call/construct descriptor resolution. Handles:
//   1. Direct method call (`obj.method(args)` via instr.methodName)
//   2. Computed / aliased method (`window["eval"](x)`, `var w = document.write; w(x)`)
//   3. Typed callable global or alias (`var e = eval; e(x)`, `(0, eval)(x)`)
//   4. Bare global identifier fallback (`eval(x)`) when not shadowed by a user Closure
function resolveCallDescriptor(db, instr, callee, thisValue, isConstruct) {
  if (!db) return null;
  if (!isConstruct && instr && instr.methodName && thisValue && thisValue.typeName) {
    const desc = TDB.lookupMethod(db, thisValue.typeName, instr.methodName);
    if (desc) {
      return { desc, prop: instr.methodName, targetType: thisValue.typeName };
    }
  }
  if (callee && callee.boundMethod) {
    const bm = callee.boundMethod;
    const desc = TDB.lookupMethod(db, bm.ownerType, bm.methodName);
    if (desc) {
      return { desc, prop: bm.methodName, targetType: bm.ownerType };
    }
  }
  if (callee && callee.kind !== D.V.CLOSURE && callee.typeName) {
    const td = dbType(db, callee.typeName);
    if (td) {
      const desc = isConstruct ? (td.construct || td.call) : (td.call || td.construct);
      if (desc) {
        return {
          desc,
          prop: (instr && (instr.methodName || instr.calleeName)) || callee.typeName,
          targetType: callee.typeName,
        };
      }
    }
  }
  if (instr && instr.calleeName && (!callee || (callee.kind !== D.V.CLOSURE && callee.globalName === instr.calleeName))) {
    const rootType = dbRoot(db, instr.calleeName);
    if (rootType) {
      const td = dbType(db, rootType);
      const desc = td && (isConstruct ? (td.construct || td.call) : (td.call || td.construct));
      if (desc) {
        return { desc, prop: instr.calleeName, targetType: rootType };
      }
    }
  }
  return null;
}

// Lazy require for worklist.analyseFunction. We can't require it
// at module-load time because worklist.js requires transfer.js,
// creating a circular dependency. The first call resolves it.
let _analyseFunction = null;
function getAnalyseFunction() {
  if (!_analyseFunction) {
    _analyseFunction = require('./worklist.js').analyseFunction;
  }
  return _analyseFunction;
}

// Allocate (or look up) an SMT symbolic name for a source read.
// The name is tagged with the source label so a consumer that
// inspects the formula can tell which source it represents.
//
// Uses ctx.nextSymId for global uniqueness across the analysis
// and ctx._symCache as a memoization map keyed by
// `loc.pos + ':' + discriminator + ':' + label`. The
// discriminator distinguishes multiple source reads at the
// same source position (e.g. the IR builder records both
// `GetGlobal location` and the immediately following
// `GetProp .hash` at the same MemberExpression start position
// — without a discriminator they'd share a sym, which would
// make `location.hash` and `location.search` indistinguishable
// to the SMT layer).
//
// Two reads of the SAME source at the SAME logical address
// (e.g. two reads of `location.hash` in the same program)
// SHOULD share a sym — that's what makes path-condition
// correlation work. So the discriminator captures the address,
// not the call site.
// Labels whose default scope is per-invocation, not per-page.
// Used only by the formulaForValue fallback path where we don't
// have the source descriptor on hand (value-formula was lost
// in a lattice merge). Sources declared with sourceScope='call'
// in the TypeDB are handled through the normal path.
const EPHEMERAL_SOURCE_LABELS = new Set([
  'postMessage', 'file', 'dragdrop', 'clipboard',
]);

// allocSourceSym — mint or retrieve an SMT symbol for a taint
// source read.
//
// Two source kinds, distinguished by `scope`:
//
//   'page'  — stable across the page lifetime. A second read of
//             `location.hash` in a later statement should
//             observe the SAME value (the URL doesn't change
//             mid-handler). Two such reads share the same
//             symbol so Z3 can correlate them in path
//             conditions. Key: `label + ':' + discriminator`.
//
//   'call'  — ephemeral, tied to a specific invocation. Two
//             message handlers both reading `event.data` get
//             DIFFERENT payloads because each postMessage
//             delivery is a separate event. Keying only by
//             typeName+propName would unsoundly force the two
//             symbols to be equal. Solution: include the source
//             location in the key so each syntactic read site
//             gets its own symbol. Two reads at the SAME site
//             (e.g. `event.data` accessed twice in the same
//             handler body) still share a symbol — that
//             correlation is within one invocation.
//
// Scope is carried by the TypeDB source descriptor's
// `sourceScope` field and defaulted to `'page'` when absent.
// recordSymbol — note in `ctx._symbolTable` where an SMT symbol
// came from: which taint source, which delivery mechanism, and
// which handler was executing when it was minted.
//
// Consumers need this because a Z3 witness is a flat map of
// symbol names, and a witness can name symbols the flow's own
// sources do NOT cover. A guard on cross-handler state (see
// domain.gatherStates) puts another handler's input into the
// path condition, so the solved model tells the attacker to
// deliver TWO messages — but only the symbol table says which
// mechanism delivers which one. Recording it here keeps exploit
// shaping in the consumer (D11.1) while the engine supplies the
// facts.
function recordSymbol(ctx, name, meta) {
  if (!ctx || !name) return;
  if (!ctx._symbolTable) ctx._symbolTable = Object.create(null);
  if (ctx._symbolTable[name]) return;
  ctx._symbolTable[name] = Object.assign({
    name,
    fnId: ctx._currentFnId != null ? ctx._currentFnId : null,
    handlerContext: ctx._currentHandlerContext || null,
  }, meta || {});
}

function allocSourceSym(ctx, label, loc, discriminator, sort, scope, meta) {
  if (!ctx._symCache) ctx._symCache = new Map();
  const disc = discriminator || '';
  const s = sort || 'Int';
  // Per-call scope keys on the CONTAINING FUNCTION ID (set by
  // worklist.analyseFunction). Two reads of `event.data` at
  // different positions inside ONE handler body share a sym
  // (they observe the same MessageEvent per invocation). Two
  // reads in two DIFFERENT handlers get distinct syms because
  // the runtime delivers independent events to each. When we
  // have no function context (e.g. a synthetic read outside
  // any walk), fall back to the page-scoped key so the
  // allocation still behaves soundly.
  let key;
  if (scope === 'call' && ctx._currentFnId != null) {
    key = label + ':' + disc + '@fn:' + ctx._currentFnId;
  } else {
    key = label + ':' + disc;
  }
  let entry = ctx._symCache.get(key);
  if (entry) return SMT.mkSym(entry.name, entry.sort);
  if (ctx.nextSymId == null) ctx.nextSymId = 1;
  const name = (disc || label) + '_' + (ctx.nextSymId++);
  ctx._symCache.set(key, { name, sort: s });
  recordSymbol(ctx, name, Object.assign({
    label, discriminator: disc || label, scope: scope || 'page',
    location: loc,
  }, meta || {}));
  return SMT.mkSym(name, s);
}

// --- DOM as a state channel ----------------------------------------------
//
// The DOM is shared mutable state between handlers, exactly like
// a module global — `el.dataset.token = x` in one handler and
// `eval(el.dataset.token)` in another is a real flow. Modelling
// every element as an unwritable Opaque made that flow invisible:
// the write raised `heap-escape` and the read came back as a
// content-free `dom-state` value.
//
// An element's CONTENT is genuinely unknowable, but its IDENTITY
// usually is not: `document.getElementById("out")` denotes the
// same element on every evaluation. So each element reached
// through an access path the TypeDB marks with `domIdentity`
// gets a stable heap cell keyed by that path. Writes land in the
// cell; reads consult it first and fall back to the opaque
// `dom-state` read for anything analyzed code did not write.
//
// Cell keys are strings in their own namespace (`dom:` prefix)
// so they cannot collide with the numeric object ids
// `applyAlloc` mints.
//
// What this does NOT claim: that the analyzed program is the
// only writer. A key the program never wrote still reads back
// opaque with the `dom-state` label, which is the same answer as
// before. Tracking only ADDS the writes we can prove.
const DOM_CELL_PREFIX = 'dom:';

// domCellKey — build the cell key for a `domIdentity` descriptor.
// Returns null when the identity cannot be pinned down (e.g. a
// computed selector), which leaves the element untracked.
function domCellKey(kind, typeName, memberName, argStrings, receiverCell) {
  if (!kind) return null;
  if (kind === 'singleton') {
    return DOM_CELL_PREFIX + typeName + '.' + memberName;
  }
  if (kind === 'derived') {
    if (!receiverCell) return null;
    return receiverCell + '.' + memberName;
  }
  if (typeof kind === 'string' && kind.indexOf('arg:') === 0) {
    const idx = Number(kind.slice(4));
    if (Number.isNaN(idx)) return null;
    const key = argStrings && argStrings[idx];
    if (typeof key !== 'string') return null;
    const prefix = receiverCell ? (receiverCell + '.') : DOM_CELL_PREFIX;
    return prefix + memberName + '(' + key + ')';
  }
  return null;
}

// --- Accessor properties (get / set) --------------------------------------
//
// The parser stores `get v() {…}` / `set v(x) {…}` on the object
// (or the class instance) under the mangled keys `__get_v__` /
// `__set_v__`, so the accessor body survives as a closure in the
// heap. Nothing ever invoked it, though: a getter is only ever
// called through a property READ, and property reads went
// straight to the field table.
//
// The consequence was total silence. `o.v` returned `undefined`
// instead of whatever the getter computes, so taint through an
// accessor vanished — and worse, a sink written INSIDE a getter
// body was never walked at all, because the engine only walks
// functions it sees called. `get v() { el.innerHTML = untrusted }`
// produced no finding and no assumption.
//
// So a property read now looks for the accessor first and calls
// it, and a property write calls the setter with the assigned
// value. Both go through `invokeAccessor`, which is the ordinary
// interprocedural walk minus the parts that only make sense for
// a syntactic call site (spread/rest expansion, the summary
// cache, TypeDB descriptor resolution).
const GETTER_PREFIX = '__get_';
const SETTER_PREFIX = '__set_';
const ACCESSOR_SUFFIX = '__';

// Find all accessor closures for `prop` on a receiver (supporting
// multi-variant Disjunct accessors). An own data property of the
// same name wins: a class that assigns `this.v = …` in its
// constructor has shadowed the prototype accessor, which is what
// JS does too.
function accessorClosures(state, obj, prefix, prop) {
  if (!obj || obj.kind !== D.V.OBJECT || !prop) return [];
  const cell = D.overlayGet(state.heap, obj.objId);
  if (!cell || !cell.fields) return [];
  if (cell.fields[prop] !== undefined) return [];
  const fn = cell.fields[prefix + prop + ACCESSOR_SUFFIX];
  if (!fn) return [];
  if (fn.kind === D.V.CLOSURE && fn.functionId) return [fn];
  if (fn.kind === D.V.DISJUNCT) {
    const out = [];
    for (const v of fn.variants) {
      if (v && v.kind === D.V.CLOSURE && v.functionId) out.push(v);
    }
    return out;
  }
  return [];
}

// invokeAccessor — walk an accessor body and return its value.
//
// Returns `{ state, value }`: the state carries any heap writes
// the accessor performed (a setter's whole purpose), and `value`
// is the join of the closure's return registers.
//
// Recursion is guarded the same way ordinary calls are — a
// getter that reads its own property would otherwise walk
// forever. On a guarded re-entry we return an opaque value that
// keeps the receiver's labels, which is the sound answer.
async function invokeAccessor(ctx, state, closureValue, thisValue, args, loc) {
  const fn = ctx.module.functions.find(f => f.id === closureValue.functionId);
  if (!fn || !fn.cfg) return { state, value: null };

  let init = D.createStateSharingHeap(state);
  if (ctx.currentPath) init = D.withPath(init, ctx.currentPath);

  // Captures, resolved against the caller's live state first so
  // the accessor sees current values, then the definition-time
  // snapshot for closures that have escaped their defining
  // frame.
  for (const c of closureValue.captures || []) {
    if (!c || c.innerReg == null) continue;
    let val = null;
    if (c.outerReg != null) {
      const live = D.getReg(state, c.outerReg);
      if (live && live.kind !== D.V.BOTTOM) val = live;
    }
    if (!val && c.value && c.value.kind !== D.V.BOTTOM) val = c.value;
    if (val) init = D.setReg(init, c.innerReg, val);
  }

  const params = fn.params || [];
  for (let i = 0; i < params.length; i++) {
    const v = args[i] || D.concrete(undefined, undefined, loc);
    init = D.setReg(init, params[i], v);
  }

  const frame = { funcId: fn.id, argsFp: 'accessor' };
  if (D.callStackContains(init, frame)) {
    const a = ctx.assumptions.raise(
      REASONS.UNIMPLEMENTED,
      'recursive accessor invocation on `' + (fn.name || fn.id) +
        '` — result conservatively inherits the receiver\'s labels',
      loc
    );
    return {
      state,
      value: D.opaque([a.id], null, loc, thisValue && thisValue.labels),
    };
  }
  init = D.pushCallStack(init, frame);

  const savedPath = ctx.currentPath;
  const savedBlockId = ctx.currentBlockId;
  const savedThis = ctx._currentThisValue;
  let result = null;
  if (thisValue) ctx._currentThisValue = thisValue;
  try {
    const analyse = getAnalyseFunction();
    result = await analyse(ctx.module, fn, init, ctx);
  } finally {
    ctx.currentPath = savedPath;
    ctx.currentBlockId = savedBlockId;
    ctx._currentThisValue = savedThis;
  }

  let outState = state;
  if (result && result.exitState) {
    const exitHeap = result.exitState.heap;
    if (!isEmptyOverlayOver(exitHeap, state.heap)) {
      outState = D.withHeap(state, exitHeap);
    }
  }

  let value = null;
  if (fn.returns && fn.returns.length > 0 && result && result.exitState) {
    for (const retReg of fn.returns) {
      const v = D.getReg(result.exitState, retReg);
      if (v) value = value ? D.join(value, v) : v;
    }
  }
  return { state: outState, value };
}

// iteratedElementType — the type a typed iterable yields when
// indexed or iterated, declared as `iteratesType` on the
// TypeDB's type descriptor (NodeList → HTMLElement,
// HTMLCollection → HTMLElement, FileList → File). Returns null
// for anything that doesn't declare one, which leaves the read
// untyped exactly as before.
function iteratedElementType(ctx, typeName) {
  const desc = dbType(ctx.typeDB, typeName);
  return (desc && desc.iteratesType) || null;
}

function iteratedElementTypeForValue(ctx, v) {
  if (!v) return null;
  if (v.innerType && dbType(ctx.typeDB, v.innerType)) return v.innerType;
  return v.typeName ? iteratedElementType(ctx, v.typeName) : null;
}

// domStateField — resolve the cell field a `domStateRead` /
// `domStateWrite` descriptor addresses, e.g. `attr:data-token`
// for `setAttribute("data-token", v)`. Returns null when the key
// argument isn't a compile-time string, which leaves the access
// untracked.
function domStateField(accessor, argStrings) {
  if (!accessor) return null;
  const name = argStrings && argStrings[accessor.nameArg];
  if (typeof name !== 'string') return null;
  return (accessor.prefix || '') + name;
}

// Read a field previously written into a DOM cell by analyzed
// code. Returns null when the cell or the field is absent, which
// sends the caller to its normal opaque-read path.
function domCellRead(state, cellId, field) {
  if (!cellId) return null;
  const cell = D.overlayGet(state.heap, cellId);
  if (!cell || !cell.fields) return null;
  const v = cell.fields[field];
  return v || null;
}

// Map a TypeDB readType string to the SMT sort used for the
// symbolic variable that represents the value. Anything other
// than `String` falls back to Int — Z3 can still solve
// arithmetic / comparison constraints on Int-sorted syms even
// when the underlying JS value is e.g. a number-like opaque.
function readTypeToSort(readType) {
  if (readType === 'String') return 'String';
  return 'Int';
}




// Map a TypeDB source label (from DB descriptors like
// `source: 'url'`) to the assumption reason code that explains
// why the value is opaque. This keeps the taint vocabulary (the
// labels attached to values) separate from the justification
// vocabulary (why the analyzer can't see the value).
//
// The mapping follows from docs/ASSUMPTIONS.md:
//
//   url / referrer / postMessage / window.name → attacker-input
//     (an attacker crafts the URL / source page / message and
//     delivers it; the user doesn't type the URL)
//
//   cookie / storage → persistent-state
//     (same-origin script writes to cookies / localStorage /
//     sessionStorage / IndexedDB; the analyzer doesn't know
//     what's there)
//
//   network → network
//     (bytes from fetch / XHR / WebSocket response)
//
//   file / dragdrop / clipboard → ui-interaction
//     (user actively drops a file, pastes data, picks a file
//     — active user cooperation)
//
// Unknown labels fall through to opaque-call with the label
// carried verbatim in the assumption details.
function sourceLabelToReason(label) {
  switch (label) {
    case 'url':
    case 'referrer':
    case 'postMessage':
    case 'window.name':
      return REASONS.ATTACKER_INPUT;
    case 'cookie':
    case 'storage':
      return REASONS.PERSISTENT_STATE;
    case 'network':
      return REASONS.NETWORK;
    case 'file':
    case 'dragdrop':
    case 'clipboard':
      return REASONS.UI_INTERACTION;
    default:
      return REASONS.OPAQUE_CALL;
  }
}

// --- TaintFlow emission ---------------------------------------------------
//
// When a transfer function detects a tainted value reaching a
// sink, it calls `emitTaintFlow` to record the flow into
// `ctx.taintFlows`. The flow carries:
//
//   - A unique id (assigned from ctx.nextFlowId).
//   - The source labels carried by the tainted value, each
//     paired with a best-effort location. Label locations come
//     from the value's `provenance` field; if absent, the sink
//     location is used as a fallback.
//   - The sink kind, prop name, severity, and location.
//   - The list of assumption ids the value accumulated on its
//     path from source to sink. Consumers use this to audit the
//     trust floor for each finding.
//
// B3: when a flow fires, the worklist exposes the current
// block's accumulated path via `ctx.currentPath`. We attach
// BOTH the block-level path AND the value's own formula (built
// up by computeBinOp / source reads) so the Z3 refutation layer
// has the full SMT context needed to refute the flow:
//
//   refutable iff
//     (path ∧ valueFormula ∧ <sink-shape-predicate>) is unsat
//
// The `pathConditions` array is the legacy shape (a list of
// human-readable strings) and is left empty for now. The
// machine-readable formulas live on `pathFormula` (current
// block) and `valueFormula` (the value at the sink).
// Extract a usable SMT formula from a Value, including DISJUNCT values created
// by destructuring defaults (`const { x = "ok" } = ...`) or fallback operators
// (`h || "default"`, `h ?? ""`), where one tainted branch carries an exact
// formula and untainted defaults carry concrete fallback literals.
function extractValueFormula(value) {
  if (!value) return null;
  if (value.formula) return value.formula;
  if (value.kind === D.V.DISJUNCT && Array.isArray(value.variants)) {
    let found = null;
    for (const v of value.variants) {
      if (!v || !v.labels || v.labels.size === 0) continue;
      if (!v.formula) return null;
      if (!found) {
        found = v.formula;
      } else if (found.expr !== v.formula.expr) {
        return null;
      }
    }
    return found;
  }
  return null;
}

function emitTaintFlow(ctx, sinkInfo, sinkLoc, value, targetType) {
  if (!ctx.taintFlows) return;
  if (ctx.taintEnabled === false) return;
  if (!value || !value.labels || value.labels.size === 0) return;
  if (value.sanitizedFor && sinkInfo) {
    if (sinkInfo.type && value.sanitizedFor.has(sinkInfo.type)) return;
    if (sinkInfo.exploit && value.sanitizedFor.has('exploit:' + sinkInfo.exploit)) return;
  }

  // Dedup/merge key: one flow per (sinkLoc, sinkType, sinkProp,
  // targetType, labels). If the same sink is reached again under
  // a different path condition (e.g. first under a restricted/
  // refuted guard and later unconditionally), disjoin the new
  // pathFormula into the existing flow so an earlier restricted
  // call can never lock out a later reachable flow.
  if (!ctx._emittedFlowsByKey) ctx._emittedFlowsByKey = new Map();
  const labelsList = [];
  for (const l of value.labels) labelsList.push(l);
  labelsList.sort();
  const sinkKey = (sinkLoc ? sinkLoc.file + ':' + sinkLoc.pos : '?') +
    '|' + (sinkInfo.type || '') + '|' + (sinkInfo.prop || '') +
    '|' + (targetType || '') + '|' + labelsList.join(',');
  // For Blob/File object URLs flowing directly to navigation / iframe / script /
  // worker sinks, the attacker-controlled payload is the Blob's CONTENT formula
  // (not the `blob:` URL string formula), and the exploit shape matches the
  // Blob MIME / sink destination.
  const blobInfo = value && value.blobInfo ? value.blobInfo : null;
  let effectiveExploit = sinkInfo.exploit || null;
  let valueFormula = extractValueFormula(value);
  if (blobInfo) {
    const isNavOrUrl = effectiveExploit === 'url-javascript-scheme' ||
      sinkInfo.type === 'navigation' || sinkInfo.type === 'url';
    if (effectiveExploit === 'url-script') {
      effectiveExploit = 'js-expression';
      valueFormula = blobInfo.contentFormula || null;
    } else if (blobInfo.kind === 'html' && isNavOrUrl) {
      effectiveExploit = 'html-document-write';
      valueFormula = blobInfo.contentFormula || null;
    } else if (blobInfo.kind === 'svg-xml' && isNavOrUrl) {
      effectiveExploit = 'svg-xml';
      valueFormula = blobInfo.contentFormula || null;
    } else if (blobInfo.kind === 'unknown' && isNavOrUrl) {
      effectiveExploit = 'html-document-write';
      valueFormula = blobInfo.contentFormula || null;
    }
  }
  // Extract per-label deliveries (and optional queryParam) for this value.
  // Prefer exact metadata recorded on symbols in `valueFormula` and on
  // `value.assumptionIds` (NOT `ctx._stateAssumptionIds`, which belong to
  // control-flow guards) so reading `location.hash` later in the file never
  // clobbers an earlier `location.search` flow whose formula was widened.
  const deliveriesByLabel = Object.create(null);
  function addLabelDelivery(lbl, deliv, queryParam) {
    if (!lbl || !deliv) return;
    if (!deliveriesByLabel[lbl]) deliveriesByLabel[lbl] = [];
    const qp = queryParam || null;
    if (!deliveriesByLabel[lbl].some(e => e.delivery === deliv && e.queryParam === qp)) {
      deliveriesByLabel[lbl].push({ delivery: deliv, queryParam: qp });
    }
  }
  if (valueFormula && valueFormula.sorts && ctx._symbolTable) {
    for (const symName in valueFormula.sorts) {
      if (symName === '__conflict') continue;
      const meta = ctx._symbolTable[symName];
      if (meta && meta.label && meta.delivery) {
        addLabelDelivery(meta.label, meta.delivery, meta.queryParam || null);
      }
    }
  }
  if (value.assumptionIds && ctx._deliveryByAssumptionId) {
    for (let i = 0; i < value.assumptionIds.length; i++) {
      const rec = ctx._deliveryByAssumptionId[value.assumptionIds[i]];
      if (rec && rec.label && rec.delivery) {
        addLabelDelivery(rec.label, rec.delivery, rec.queryParam || null);
      }
    }
  }

  const existingFlow = ctx._emittedFlowsByKey.get(sinkKey);
  if (existingFlow) {
    const newPath = ctx.currentPath || null;
    existingFlow.pathFormula = D.joinPaths(existingFlow.pathFormula, newPath);
    if (!existingFlow.valueFormula && valueFormula) {
      existingFlow.valueFormula = valueFormula;
    }
    const idSet = new Set(existingFlow.assumptionIds || []);
    if (value.assumptionIds) for (const id of value.assumptionIds) idSet.add(id);
    if (ctx._stateAssumptionIds) for (const id of ctx._stateAssumptionIds) idSet.add(id);
    existingFlow.assumptionIds = Array.from(idSet);
    // Merge any newly discovered specific deliveries for existing labels.
    if (existingFlow.source) {
      const seenSrc = new Set();
      for (const s of existingFlow.source) {
        seenSrc.add(s.label + '|' + (s.delivery || '') + '|' + (s.queryParam || ''));
      }
      const provNow = (value.provenance && value.provenance.length > 0)
        ? value.provenance
        : [sinkLoc];
      for (const label of value.labels) {
        const delivs = deliveriesByLabel[label];
        if (!delivs || delivs.length === 0) continue;
        for (const d of delivs) {
          const k = label + '|' + d.delivery + '|' + (d.queryParam || '');
          if (seenSrc.has(k)) continue;
          // Upgrade an existing null-delivery placeholder for this label first.
          const placeholder = existingFlow.source.find(s => s.label === label && !s.delivery);
          if (placeholder) {
            placeholder.delivery = d.delivery;
            if (d.queryParam) placeholder.queryParam = d.queryParam;
            seenSrc.add(k);
          } else {
            seenSrc.add(k);
            const srcEntry = {
              label,
              location: provNow[provNow.length - 1] || sinkLoc,
              delivery: d.delivery,
              handlerContext: ctx._currentHandlerContext || null,
            };
            if (d.queryParam) srcEntry.queryParam = d.queryParam;
            existingFlow.source.push(srcEntry);
          }
        }
      }
    }
    return;
  }

  const prov = (value.provenance && value.provenance.length > 0)
    ? value.provenance
    : [sinkLoc];
  const sources = [];
  for (const label of value.labels) {
    const delivs = deliveriesByLabel[label];
    if (delivs && delivs.length > 0) {
      for (const d of delivs) {
        const srcEntry = {
          label,
          location: prov[prov.length - 1] || sinkLoc,
          delivery: d.delivery,
          handlerContext: ctx._currentHandlerContext || null,
        };
        if (d.queryParam) srcEntry.queryParam = d.queryParam;
        sources.push(srcEntry);
      }
    } else {
      sources.push({
        label,
        location: prov[prov.length - 1] || sinkLoc,
        delivery: sourceDeliveryForLabel(ctx, label),
        handlerContext: ctx._currentHandlerContext || null,
      });
    }
  }
  const valueIds = value.assumptionIds ? value.assumptionIds.slice() : [];
  const blockIds = (ctx._stateAssumptionIds &&
                    ctx._stateAssumptionIds.length)
    ? ctx._stateAssumptionIds
    : [];
  const flowIds = valueIds.slice();
  if (blockIds.length > 0) {
    const seen = new Set(flowIds);
    for (const id of blockIds) {
      if (!seen.has(id)) { seen.add(id); flowIds.push(id); }
    }
  }
  const tagName = resolveTagFromType(ctx, targetType);
  const flow = {
    id: ctx.nextFlowId++,
    source: sources,
    sink: {
      kind: sinkInfo.type,
      prop: sinkInfo.prop,
      targetType: targetType || null,
      elementTag: tagName,
      location: sinkLoc,
      exploit: effectiveExploit,
      fnId: ctx._currentFnId != null ? ctx._currentFnId : null,
    },
    severity: sinkInfo.severity,
    pathConditions: [],            // legacy human-readable list — unused in B3
    pathFormula: ctx.currentPath || null,  // SMT formula for the block's reachability
    valueFormula: valueFormula || null,    // SMT formula for the value at the sink
    assumptionIds: flowIds,
  };
  ctx._emittedFlowsByKey.set(sinkKey, flow);
  ctx.taintFlows.push(flow);
}

// recordSourceDelivery — called at every source read
// (GetProp / GetGlobal / resolveCallReturnViaDB / URLSearchParams.get)
// with the SPECIFIC descriptor's delivery code, optional assumption id,
// and optional query parameter name.
function recordSourceDelivery(ctx, label, delivery, assumptionId, queryParam) {
  if (!ctx || !label || !delivery) return;
  if (!ctx._deliveryByLabel) ctx._deliveryByLabel = Object.create(null);
  ctx._deliveryByLabel[label] = delivery;
  if (assumptionId != null) {
    if (!ctx._deliveryByAssumptionId) ctx._deliveryByAssumptionId = Object.create(null);
    ctx._deliveryByAssumptionId[assumptionId] = {
      label,
      delivery,
      queryParam: queryParam || null,
    };
  }
}

// sourceDeliveryForLabel — retrieve the delivery recorded at
// the most recent source read for this label during the
// current analysis. Returns null when no read carried a
// declared delivery — the reproducer will fall back to a
// placeholder comment.
function sourceDeliveryForLabel(ctx, label) {
  if (!ctx || !label || !ctx._deliveryByLabel) return null;
  return ctx._deliveryByLabel[label] || null;
}

// allocChildSym — symbolic model for opaque-object field reads.
//
// Given a parent sym name (e.g. `MessageEvent.data_1`), a
// property name (`action`), and the parent's scope, return a
// fresh flat SMT symbol that represents the field. The parent-
// child relationship is recorded on ctx so the PoC consumer
// can reconstruct the object shape from the Z3 witness (a
// witness with children `ev.data_1.action = "run"` and
// `ev.data_1.payload = "alert(1)"` rebuilds as the object
// `{action: "run", payload: "alert(1)"}`).
//
// Scope propagates through: a field of a 'call'-scoped source
// is itself 'call'-scoped. The compound discriminator keeps
// MessageEvent.data.action distinct from
// MessageEvent.data.payload across sites.
function allocChildSym(ctx, fullName, parentName, prop, scope, meta) {
  if (!ctx._symCache) ctx._symCache = new Map();
  const key = 'child:' + parentName + '::' + prop +
    (scope === 'call' ? ':call' : '');
  let entry = ctx._symCache.get(key);
  if (entry) return SMT.mkSym(entry.name, entry.sort);
  if (ctx.nextSymId == null) ctx.nextSymId = 1;
  const name = fullName + '_' + (ctx.nextSymId++);
  const sort = 'String';
  ctx._symCache.set(key, { name, sort });
  recordSymChild(ctx, parentName, name, prop);
  const parentMeta = (ctx._symbolTable && ctx._symbolTable[parentName]) || null;
  recordSymbol(ctx, name, Object.assign({
    label:      parentMeta ? parentMeta.label : null,
    delivery:   parentMeta ? parentMeta.delivery : null,
    discriminator: parentMeta ? parentMeta.discriminator : null,
    storageKey: parentMeta ? (parentMeta.storageKey || null) : null,
    queryParam: parentMeta ? (parentMeta.queryParam || null) : null,
    cookieKey:  parentMeta ? (parentMeta.cookieKey || null) : null,
    jsonEncoded: !!(parentMeta && parentMeta.jsonEncoded),
    scope:      scope || 'page',
    parent:     parentName,
    prop,
    location:   parentMeta ? parentMeta.location : null,
  }, meta || {}));
  return SMT.mkSym(name, sort);
}

// recordSymChild — stash the (parent → [{name, prop}]) map on
// ctx so it can be projected onto the trace and consumed by
// the taint-report's reproducer builder. This is the wiring
// that lets a flat Z3 witness be regrouped into the nested
// object the attacker must deliver.
function recordSymChild(ctx, parentName, childName, prop) {
  if (!ctx._symChildren) ctx._symChildren = Object.create(null);
  if (!ctx._symChildren[parentName]) ctx._symChildren[parentName] = [];
  const list = ctx._symChildren[parentName];
  // Dedup per (parent, prop) — two reads of the same field at
  // the same program point produce one child entry.
  for (const c of list) {
    if (c.prop === prop && c.name === childName) return;
  }
  list.push({ name: childName, prop });
}

// parentScopeFromSym — recover the scope of a sym previously
// allocated by allocSourceSym so child-sym allocation inherits
// it. Scope is stored implicitly in the cache entry via the
// key shape (see allocSourceSym). We scan the cache entries
// to find a match; `_symCache` is small so the O(n) cost is
// fine per-read.
function parentScopeFromSym(ctx, symName) {
  if (!ctx._symCache) return 'page';
  for (const [key, entry] of ctx._symCache) {
    if (entry.name === symName) {
      // 'page' keys are `label:disc`; 'call' keys are
      // `label:disc@fn:<id>`.
      if (key.indexOf('@fn:') >= 0) return 'call';
      return 'page';
    }
  }
  return 'page';
}

// resolveTagFromType — reverse the TypeDB's tagMap from
// `IDL-interface-name → tagName` so taint flows can surface
// `<iframe>` as well as `HTMLIFrameElement`. Cached on the
// TypeDB object so the lookup is O(1) per flow.
function resolveTagFromType(ctx, typeName) {
  if (!typeName || !ctx.typeDB || !ctx.typeDB.tagMap) return null;
  if (!ctx.typeDB._tagByType) {
    const rev = Object.create(null);
    for (const tag in ctx.typeDB.tagMap) {
      if (!hasOwn(ctx.typeDB.tagMap, tag)) continue;
      rev[ctx.typeDB.tagMap[tag]] = tag;
    }
    ctx.typeDB._tagByType = rev;
  }
  return ctx.typeDB._tagByType[typeName] || null;
}

// Look up the source location for an instruction, falling back to
// a safe placeholder if the source map doesn't have an entry (tests
// and synthetic instructions may lack locations). AssumptionTracker
// requires a non-null location.
function instrLoc(ctx, instr) {
  const mapped = ctx.module.sourceMap && ctx.module.sourceMap.get(instr._id);
  if (mapped) return mapped;
  return {
    file: ctx.module.name || '<synthetic>',
    line: 0,
    col: 0,
    pos: 0,
  };
}

// --- Apply a single non-terminator instruction --------------------------
//
// Returns `Promise<State>`. The function is `async` because
// CALL and NEW walk user functions via `analyseFunction`, which
// is itself async to support Z3 as Layer 5 of the branch
// cascade (D6). Synchronous ops still return a State directly
// from their own helper; the `async` wrapper at this boundary
// auto-wraps those returns in a resolved Promise.
//
// Callers MUST await. Tests that construct a state manually and
// apply one or more instructions do so via:
//
//   state = await applyInstruction(ctx, state, instr);
//
// `ctx` carries the module, assumption tracker, and heap-
// allocation counter.
async function applyInstruction(ctx, state, instr) {
  switch (instr.op) {
    case OP.CONST: return applyConst(ctx, state, instr);
    case OP.BIN_OP: return applyBinOp(ctx, state, instr);
    case OP.UN_OP: return applyUnOp(ctx, state, instr);
    case OP.GET_GLOBAL: return applyGetGlobal(ctx, state, instr);
    case OP.GET_PROP: return await applyGetProp(ctx, state, instr);
    case OP.GET_INDEX: return await applyGetIndex(ctx, state, instr);
    case OP.GET_THIS: return applyGetThis(ctx, state, instr);
    case OP.GET_ARGS: return applyGetArgs(ctx, state, instr);
    case OP.SET_PROP: return await applySetProp(ctx, state, instr);
    case OP.SET_INDEX: return await applySetIndex(ctx, state, instr);
    case OP.SET_GLOBAL: return await applySetGlobal(ctx, state, instr);
    case OP.DELETE_PROP: return applyDeleteProp(ctx, state, instr);
    case OP.DELETE_INDEX: return applyDeleteIndex(ctx, state, instr);
    case OP.ALLOC: return applyAlloc(ctx, state, instr);
    case OP.FUNC: return applyFunc(ctx, state, instr);
    case OP.CALL: return await applyCall(ctx, state, instr);
    case OP.NEW: return await applyNew(ctx, state, instr);
    case OP.CAST: return applyCast(ctx, state, instr);
    case OP.YIELD: return applyYield(ctx, state, instr);
    case OP.PHI: return state;  // phi is resolved at block-entry join time
    case OP.OPAQUE: return applyOpaqueInstr(ctx, state, instr);
    default:
      throw new Error('transfer: unknown op ' + instr.op);
  }
}

function applyYield(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const yielded = D.getReg(state, instr.value);
  if (ctx._currentGeneratorYields && yielded && yielded.kind !== D.V.BOTTOM) {
    const bag = ctx._currentGeneratorYields;
    if (instr.delegate) {
      const variants = D.disjunctVariants(unwrapPromiseValue(yielded));
      for (const v of variants) {
        if (v && v.kind === D.V.OBJECT && v.objId) {
          const cell = D.overlayGet(state.heap, v.objId);
          if (isArrayCell(v, cell)) {
            const info = inspectArrayCell(cell);
            if (info.exactLen !== null) {
              for (let i = 0; i < info.exactLen; i++) {
                bag.items.push(hasOwn(info.fields, String(i))
                  ? info.fields[String(i)]
                  : D.concrete(undefined, undefined, loc));
              }
            } else {
              bag.exact = false;
              if (info.joinedElems) bag.items.push(info.joinedElems);
            }
          } else if (isSetCell(v, cell) || isGeneratorCell(v, cell)) {
            const se = collectSetElements(cell);
            if (!se.exact) bag.exact = false;
            for (const it of se.items) bag.items.push(it);
          } else if (isMapCell(v, cell)) {
            const me = collectMapEntries(cell, loc);
            if (me.hasDynamic) bag.exact = false;
            for (const ent of me.entries) {
              bag.items.push(ent.val);
            }
            if (me.joinedVals && me.entries.length === 0) bag.items.push(me.joinedVals);
          } else {
            bag.exact = false;
            const reached = collectReachableHeapTaint(state, [v]);
            bag.items.push(D.opaque(reached.chainIds, null, loc, reached.labels));
          }
        } else if (v && v.kind === D.V.CONCRETE && typeof v.value === 'string') {
          for (let i = 0; i < v.value.length; i++) {
            let ch = D.concrete(v.value[i], 'string', loc, v.labels);
            if (v.assumptionIds) ch = D.withAssumptionIds(ch, v.assumptionIds);
            bag.items.push(ch);
          }
        } else if (v) {
          bag.exact = false;
          const reached = collectReachableHeapTaint(state, [v]);
          bag.items.push(D.opaque(reached.chainIds, null, loc, reached.labels));
        }
      }
    } else {
      bag.items.push(yielded);
    }
  }
  const a = ctx.assumptions.raise(
    REASONS.UNIMPLEMENTED,
    'value of a `yield` expression is supplied by the generator\'s consumer via next(), which is not modelled',
    loc
  );
  return D.setReg(state, instr.dest, D.opaque([a.id], null, loc));
}

// --- Const --------------------------------------------------------------

function applyConst(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  // Concrete literals get an SMT formula immediately so any
  // downstream expression involving this register has a complete
  // symbolic representation. Booleans / numbers / strings all
  // fold to mkConst.
  const v = D.concrete(instr.value, undefined, loc);
  const withForm = D.withFormula(v, SMT.mkConst(instr.value));
  return D.setReg(state, instr.dest, withForm);
}

// --- BinOp --------------------------------------------------------------

const OBJECT_PROTO_KEYS = [
  'constructor', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable',
  'toLocaleString', 'toString', 'valueOf', '__proto__',
  '__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__',
];

function extractExactOwnObjectKeys(state, objVal) {
  if (!objVal || objVal.kind !== D.V.OBJECT || !objVal.objId || !state.heap) return null;
  const variants = D.disjunctVariants(objVal);
  if (variants.length !== 1) return null;
  const cell = D.overlayGet(state.heap, objVal.objId);
  if (!cell || !cell.fields) return null;
  if (cell.kind !== 'object' && cell.kind !== 'Object' && cell.kind !== 'Array') return null;
  const fields = cell.fields;
  if (fields.__any__ || fields.__widened__ || fields.__urlParamsBacked__) return null;
  const keys = [];
  for (const k in fields) {
    if (k === 'length' && cell.kind === 'Array') continue;
    if (k.startsWith('__') && k.endsWith('__')) continue;
    keys.push(k);
  }
  return { keys, nullProto: !!cell.nullProto };
}

function evalObjectHasKey(state, objVal, keyVal, includeProto, loc) {
  const info = extractExactOwnObjectKeys(state, objVal);
  if (!info) return null;
  const allKeys = (includeProto && !info.nullProto)
    ? info.keys.concat(OBJECT_PROTO_KEYS)
    : info.keys;
  const kv = unwrapPromiseValue(keyVal);
  if (kv && kv.kind === D.V.CONCRETE && kv.value != null &&
      (typeof kv.value === 'string' || typeof kv.value === 'number' || typeof kv.value === 'boolean')) {
    const ks = String(kv.value);
    const has = allKeys.indexOf(ks) !== -1;
    let out = D.concrete(has, 'boolean', loc);
    out = D.withFormula(out, SMT.mkConst(has));
    return out;
  }
  const keyF = extractValueFormula(kv);
  if (keyF && !keyF.incompatible) {
    if (allKeys.length === 0) {
      return D.withFormula(D.concrete(false, 'boolean', loc), SMT.mkConst(false));
    }
    let disj = null;
    for (let i = 0; i < allKeys.length; i++) {
      const eqF = SMT.mkCmp('===', keyF, SMT.mkConst(allKeys[i]));
      if (!eqF || eqF.incompatible) { disj = null; break; }
      disj = disj ? SMT.mkOr(disj, eqF) : eqF;
    }
    if (disj && !disj.incompatible) {
      return D.withFormula(D.opaque([], 'Bool', loc), disj);
    }
  }
  return null;
}

function applyBinOp(ctx, state, instr) {
  const left = D.getReg(state, instr.left);
  const right = D.getReg(state, instr.right);
  const loc = instrLoc(ctx, instr);
  if (instr.operator === 'in') {
    const inRes = evalObjectHasKey(state, right, left, true, loc);
    if (inRes) return D.setReg(state, instr.dest, inRes);
  }
  const result = computeBinOp(instr.operator, left, right, loc);
  return D.setReg(state, instr.dest, result);
}




// --- UnOp ---------------------------------------------------------------

function applyUnOp(ctx, state, instr) {
  const operand = D.getReg(state, instr.operand);
  const loc = instrLoc(ctx, instr);
  const op = instr.operator;
  const opLabels = (operand && operand.labels) || D.EMPTY_LABELS;
  const opIds = (operand && operand.assumptionIds) ? operand.assumptionIds.slice() : [];
  const opSan = (op === '~' && opLabels.size > 0)
    ? Object.freeze(new Set(['html', 'code', 'url', 'navigation', 'css', 'text']))
    : ((operand && operand.sanitizedFor) || null);
  const preserveTaint = (op !== 'void' && op !== 'typeof');

  const attachUnOpMeta = (val) => {
    let out = val;
    if (preserveTaint && opLabels.size > 0) {
      if (!out.labels || out.labels.size === 0) out = D.withLabels(out, opLabels);
      if (opSan) out = D.withSanitizedFor(out, opSan);
    }
    if (opIds.length > 0) out = D.withAssumptionIds(out, opIds);
    return out;
  };

  if (op === 'void') {
    return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
  }
  if (operand && operand.kind === D.V.CONCRETE) {
    const v = operand.value;
    let r;
    switch (op) {
      case '-':      r = -v; break;
      case '+':
        // Unary `+` on a BigInt throws TypeError in JS.
        if (typeof v === 'bigint') {
          return D.setReg(state, instr.dest, attachUnOpMeta(D.top(loc, preserveTaint ? opLabels : D.EMPTY_LABELS, opIds)));
        }
        r = +v;
        break;
      case '!':      r = !v; break;
      case '~':      r = ~v; break;
      case 'typeof': r = typeof v; break;
      default:
        return D.setReg(state, instr.dest, attachUnOpMeta(D.top(loc, preserveTaint ? opLabels : D.EMPTY_LABELS, opIds)));
    }
    return D.setReg(state, instr.dest, attachUnOpMeta(D.concrete(r, undefined, loc, preserveTaint ? opLabels : D.EMPTY_LABELS)));
  }
  if (op === 'typeof' && operand) {
    if (operand.kind === D.V.OBJECT) {
      const t = (operand.typeName && operand.typeName.startsWith('class:')) ? 'function' : 'object';
      return D.setReg(state, instr.dest, D.concrete(t, undefined, loc));
    }
    if (operand.kind === D.V.CLOSURE || operand.boundCall || operand.boundMethod) {
      return D.setReg(state, instr.dest, D.concrete('function', undefined, loc));
    }
    if (operand.kind === D.V.INTERVAL)    return D.setReg(state, instr.dest, D.concrete('number', undefined, loc));
    if (operand.kind === D.V.STR_PATTERN) return D.setReg(state, instr.dest, D.concrete('string', undefined, loc));
  }
  if (operand && operand.kind === D.V.OPAQUE) {
    const chainIds = opIds.slice();
    // Formula preservation: translate '-', '+', '!' to SMT
    // primitives when the operand has a formula. Other unary ops
    // (~ / typeof / void) don't have clean SMT mappings and drop
    // the formula — we announce via unsolvable-math when that
    // matters.
    let resultFormula = null;
    const operandFormula = formulaForValue(ctx, operand, loc);
    if (operandFormula) {
      if (op === '!') {
        resultFormula = SMT.mkNot(operandFormula);
      } else if (op === '-') {
        resultFormula = SMT.mkArith('-', SMT.mkConst(0), operandFormula);
      } else if (op === '+') {
        const sort = SMT._internals.sortOf(operandFormula);
        if (sort === 'Int') resultFormula = operandFormula;
      } else {
        const a = ctx.assumptions.raise(
          REASONS.UNSOLVABLE_MATH,
          'unary `' + op + '` on symbolic value ' +
          'not translated to SMT; formula dropped',
          loc,
          { chain: chainIds.length > 0 ? chainIds : undefined }
        );
        chainIds.push(a.id);
      }
    }
    const resType = (op === '!') ? 'Bool'
      : (op === 'typeof') ? 'String'
      : (op === '-' || op === '+' || op === '~') ? 'Number'
      : null;
    let v = D.opaque(chainIds, resType, loc, preserveTaint ? opLabels : D.EMPTY_LABELS);
    if (preserveTaint && opSan && v.labels && v.labels.size > 0) {
      v = D.withSanitizedFor(v, opSan);
    }
    return D.setReg(state, instr.dest,
      resultFormula ? D.withFormula(v, resultFormula) : v);
  }
  return D.setReg(state, instr.dest,
    attachUnOpMeta(D.top(loc, preserveTaint ? opLabels : D.EMPTY_LABELS, opIds.length > 0 ? opIds : null)));
}

// --- GetGlobal ----------------------------------------------------------
//
// Resolve a bare identifier against the TypeDB. There are three
// outcomes:
//
//   1. Identifier is a known root (e.g. `location`, `document`,
//      `window`). Emit an Opaque value typed to the root's
//      declared type. If the type carries a `selfSource` (like
//      `localStorage` → `storage`), attach the label and raise
//      the corresponding source assumption.
//
//   2. Identifier is not a root but has a global scope entry in
//      the DB (rare; most are handled by their enclosing type).
//      Same as (1).
//
//   3. Identifier is unknown. Raise an `opaque-call` assumption
//      and return a typeless opaque value.
//
// Source detection on the root itself is important: bare
// `localStorage` carries the `storage` label without any
// further property access, matching the legacy engine.

function applyGetGlobal(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  if (instr.name === 'undefined') {
    return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
  }
  if (instr.name === 'NaN') {
    return D.setReg(state, instr.dest, D.concrete(NaN, 'number', loc));
  }
  if (instr.name === 'Infinity') {
    return D.setReg(state, instr.dest, D.concrete(Infinity, 'number', loc));
  }
  const db = ctx.typeDB;
  const typeName = dbRoot(db, instr.name);
  if (typeName) {
    // Check if the root type carries a selfSource — reading the
    // bare binding already produces a labeled value (e.g.
    // `localStorage` has selfSource: 'storage').
    const typeDesc = dbType(db, typeName);
    const selfSource = typeDesc && typeDesc.selfSource;
    if (selfSource) {
      const reason = sourceLabelToReason(selfSource);
      const assumption = ctx.assumptions.raise(
        reason,
        'read from `' + instr.name + '` (TypeDB source: ' + selfSource + ')',
        loc,
        { affects: instr.name }
      );
      // B2: allocate a fresh SMT symbol for this source read so
      // downstream branches and sinks can refer to it. Two
      // reads of the same global (e.g. two bare `localStorage`
      // reads) share the same sym — which is what makes
      // correlation work across multiple read sites. The bare
      // global is the host object itself (Location, Storage,
      // …); when used in a sink context the consumer typically
      // calls toString on it, but the value at the IR level is
      // not a String yet. Default to Int sort here and let
      // sort upgrades occur naturally on the first comparison.
      // Global roots (e.g. `localStorage`) are page-scoped by
      // default — two bare reads observe the same object.
      const scope = typeDesc && typeDesc.sourceScope ? typeDesc.sourceScope : 'page';
      const sym = allocSourceSym(ctx, selfSource, loc, instr.name, undefined, scope,
        { delivery: (typeDesc && typeDesc.delivery) || null,
          typeName, prop: null });
      // Record the delivery declared on the type itself
      // (e.g. selfSource 'storage' → delivery 'localStorage').
      if (typeDesc && typeDesc.delivery) {
        recordSourceDelivery(ctx, selfSource, typeDesc.delivery, assumption.id);
      }
      const v = D.opaque([assumption.id], typeName, loc, [selfSource]);
      return D.setReg(state, instr.dest, D.withFormula(v, sym));
    }
    // Non-source root (e.g. `document`, `window`): return an
    // opaque value with the TypeDB type but no taint label. The
    // type is enough to let subsequent property reads resolve
    // through the TypeDB and pick up their own source labels.
    return D.setReg(state, instr.dest,
      D.opaque([], typeName, loc));
  }
  // Browser global environment is `Window` (which extends `EventTarget`):
  // bare calls to Window methods like `addEventListener`, `postMessage`,
  // `open`, `requestAnimationFrame`, and `queueMicrotask` resolve to the
  // corresponding TypeDB method descriptor.
  if (db && dbType(db, 'Window')) {
    const winMethod = TDB.lookupMethod(db, 'Window', instr.name);
    if (winMethod) {
      const v = Object.freeze(Object.assign({},
        D.opaque([], 'Function', loc),
        { boundMethod: { ownerType: 'Window', methodName: instr.name } }
      ));
      return D.setReg(state, instr.dest, v);
    }
  }
  // Truly unknown identifier. Tag `globalName` so built-in JS
  // namespaces (Object, Array, JSON, Promise) can still be
  // recognised at call sites without polluting TypeDB roots or
  // overriding user-shadowed local bindings.
  const assumption = ctx.assumptions.raise(
    REASONS.OPAQUE_CALL,
    'global identifier `' + instr.name + '` is not in the TypeDB',
    loc,
    { affects: instr.name }
  );
  const v = Object.freeze(Object.assign({}, D.opaque([assumption.id], null, loc), {
    globalName: instr.name,
  }));
  return D.setReg(state, instr.dest, v);
}

function applyGetThis(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  // If the engine is currently walking a constructor / method
  // body that was entered with an explicit `this` value (see
  // applyNew / applyCall), return that. Otherwise `this` at
  // the top level resolves to the module-level this binding,
  // which in script mode is the global — we model that as an
  // opaque with a soundness assumption.
  if (ctx._currentThisValue) {
    return D.setReg(state, instr.dest, ctx._currentThisValue);
  }
  const a = ctx.assumptions.raise(
    REASONS.UNIMPLEMENTED,
    'this-binding resolution outside constructor / method context',
    loc
  );
  return D.setReg(state, instr.dest, D.opaque([a.id], null, loc));
}

function applyGetArgs(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  if (ctx._currentEffectiveArgs) {
    const res = allocArrayFromValues(
      ctx, state, instr, 'args',
      ctx._currentEffectiveArgs, ctx._currentEffectiveArgs.length, loc
    );
    return D.setReg(res.state, instr.dest, res.ref);
  }
  const a = ctx.assumptions.raise(
    REASONS.UNIMPLEMENTED,
    'arguments object not yet modeled',
    loc
  );
  return D.setReg(state, instr.dest, D.opaque([a.id], null, loc));
}

function deletePropFromObjectCell(state, objVal, propName, weak, loc) {
  if (!objVal || objVal.kind !== D.V.OBJECT || objVal.objId == null) return state;
  const cell = D.overlayGet(state.heap, objVal.objId);
  if (!cell || !cell.fields || !Object.prototype.hasOwnProperty.call(cell.fields, propName)) {
    return state;
  }
  const nextFields = Object.assign(Object.create(null), cell.fields);
  if (weak) {
    nextFields[propName] = D.join(cell.fields[propName], D.concrete(undefined, undefined, loc));
  } else {
    delete nextFields[propName];
  }
  const nextCell = Object.freeze(Object.assign({}, cell, {
    fields: Object.freeze(nextFields),
  }));
  return replaceHeapCell(state, objVal.objId, nextCell, false);
}

function applyDeleteProp(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const obj = D.getReg(state, instr.object);
  if (!obj) return state;
  const variants = D.disjunctVariants(obj);
  const weak = variants.length > 1;
  let nextState = state;
  for (const v of variants) {
    if (v && v.kind === D.V.OBJECT) {
      nextState = deletePropFromObjectCell(nextState, v, instr.propName, weak, loc);
    }
  }
  return nextState;
}

function applyDeleteIndex(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const obj = D.getReg(state, instr.object);
  const key = D.getReg(state, instr.key);
  if (!obj || !key) return state;
  let propNames = null;
  if (key.kind === D.V.CONCRETE) {
    propNames = [String(key.value)];
  } else if (key.kind === D.V.ONE_OF && key.values && key.values.length > 0) {
    propNames = key.values.map(v => String(v));
  } else {
    return state;
  }
  const variants = D.disjunctVariants(obj);
  const weak = variants.length > 1 || propNames.length > 1;
  let nextState = state;
  for (const v of variants) {
    if (v && v.kind === D.V.OBJECT) {
      for (const pn of propNames) {
        nextState = deletePropFromObjectCell(nextState, v, pn, weak, loc);
      }
    }
  }
  return nextState;
}

// --- GetProp / GetIndex -------------------------------------------------
//
// applyGetProp dispatches per-receiver-variant. When the receiver
// is a Disjunct (e.g. `el = cond ? createElement('a') : createElement('iframe')`)
// each variant has its own typeName and looks up its own
// PropDescriptor. The result is rebuilt as a Disjunct so the
// per-path type information survives the property read — a
// downstream `el.src = ...` write sees both the iframe variant
// (sink) and the anchor variant (no `src` property).

const PROMISE_METHODS = new Set(['then', 'catch', 'finally']);

async function applyGetProp(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  let obj = D.getReg(state, instr.object);
  if (!obj) {
    return D.setReg(state, instr.dest, D.top(loc));
  }
  // `super.method`: walk the parent class object's `__parent__` chain
  // looking for `__proto_<propName>`, falling back to `this.<propName>`
  // for properties assigned onto `this` inside an ancestor constructor.
  if (instr.superProp) {
    const protoKey = '__proto_' + instr.propName;
    let cur = obj;
    const seen = new Set();
    while (cur && cur.kind === D.V.OBJECT && !seen.has(cur.objId)) {
      seen.add(cur.objId);
      const cell = D.overlayGet(state.heap, cur.objId);
      if (cell && cell.fields && cell.fields[protoKey] !== undefined) {
        return D.setReg(state, instr.dest, cell.fields[protoKey]);
      }
      cur = (cell && cell.fields && cell.fields.__parent__) || null;
    }
    if (instr.superFallbackThis != null) {
      obj = D.getReg(state, instr.superFallbackThis);
      if (!obj) return D.setReg(state, instr.dest, D.top(loc));
    }
  }
  if (!PROMISE_METHODS.has(instr.propName)) {
    obj = unwrapPromiseValue(obj);
  }
  // Accessor / Proxy path: only taken when some receiver variant
  // has a getter for this name or is a Proxy cell, so the plain
  // data-property path below is bit-for-bit what it always was.
  const rawVariants = D.disjunctVariants(obj);
  const nonNullishVariants = (obj && obj.kind === D.V.DISJUNCT)
    ? rawVariants.filter(v => !(v && v.kind === D.V.CONCRETE && (v.value === null || v.value === undefined)))
    : rawVariants;
  const variants = nonNullishVariants.length > 0 ? nonNullishVariants : rawVariants;
  let hasSpecial = false;
  for (const v of variants) {
    if (accessorClosures(state, v, GETTER_PREFIX, instr.propName).length > 0) {
      hasSpecial = true;
      break;
    }
    if (v && v.kind === D.V.OBJECT && v.objId) {
      const vc = D.overlayGet(state.heap, v.objId);
      if (vc && vc.kind === 'Proxy') {
        hasSpecial = true;
        break;
      }
    }
  }
  if (hasSpecial) {
    let joined = null;
    let newState = state;
    for (const variant of variants) {
      const vc = (variant && variant.kind === D.V.OBJECT && variant.objId)
        ? D.overlayGet(newState.heap, variant.objId)
        : null;
      if (vc && vc.kind === 'Proxy' && vc.fields) {
        const pTarget = vc.fields.__proxyTarget__;
        const pHandler = vc.fields.__proxyHandler__;
        const getTrap = getProxyTrap(newState, pHandler, 'get');
        if (getTrap) {
          const r = await invokeCalleeValue(
            ctx, newState, instr, getTrap, pHandler,
            [pTarget, D.concrete(instr.propName, 'string', loc), variant], loc
          );
          newState = r.state;
          if (r.value && r.value.kind !== D.V.BOTTOM) {
            joined = joined ? D.join(joined, r.value) : r.value;
          }
        } else if (pTarget) {
          for (const tv of D.disjunctVariants(pTarget)) {
            const tGetters = accessorClosures(newState, tv, GETTER_PREFIX, instr.propName);
            if (tGetters.length > 0) {
              for (const g of tGetters) {
                const r = await invokeAccessor(ctx, newState, g, tv, [], loc);
                newState = r.state;
                const v = r.value || D.concrete(undefined, undefined, loc);
                if (v && v.kind !== D.V.BOTTOM) joined = joined ? D.join(joined, v) : v;
              }
            } else {
              const v = propLookupForVariant(ctx, newState, tv, instr, loc);
              if (v && v.kind !== D.V.BOTTOM) joined = joined ? D.join(joined, v) : v;
            }
          }
        }
        continue;
      }
      const getters = accessorClosures(newState, variant, GETTER_PREFIX, instr.propName);
      if (getters.length > 0) {
        for (const getter of getters) {
          const r = await invokeAccessor(ctx, newState, getter, variant, [], loc);
          newState = r.state;
          const v = r.value || D.concrete(undefined, undefined, loc);
          if (v && v.kind !== D.V.BOTTOM) {
            joined = joined ? D.join(joined, v) : v;
          }
        }
      } else {
        const v = propLookupForVariant(ctx, newState, variant, instr, loc);
        if (v && v.kind !== D.V.BOTTOM) {
          joined = joined ? D.join(joined, v) : v;
        }
      }
    }
    return D.setReg(newState, instr.dest, joined || D.bottom());
  }
  if (obj && obj.kind === D.V.DISJUNCT && variants.length !== rawVariants.length) {
    let joined = null;
    for (const variant of variants) {
      const v = propLookupForVariant(ctx, state, variant, instr, loc);
      if (v && v.kind !== D.V.BOTTOM) joined = joined ? D.join(joined, v) : v;
    }
    return D.setReg(state, instr.dest, joined || D.bottom());
  }
  const result = D.disjunctMap(obj, (variant) =>
    propLookupForVariant(ctx, state, variant, instr, loc));
  return D.setReg(state, instr.dest, result);
}

function getProxyTrap(state, handlerVal, trapName) {
  if (!handlerVal || handlerVal.kind !== D.V.OBJECT || !handlerVal.objId) return null;
  const hc = D.overlayGet(state.heap, handlerVal.objId);
  if (!hc || !hc.fields) return null;
  const trap = hc.fields[trapName];
  return (trap && trap.kind !== D.V.BOTTOM &&
    !(trap.kind === D.V.CONCRETE && trap.value == null)) ? trap : null;
}

// Resolve a single (non-disjunct) receiver variant against a
// property name. Returns a Value. Extracted so applyGetProp can
// fan out over Disjuncts via disjunctMap.
function propLookupForVariant(ctx, state, obj, instr, loc) {
  if (obj.kind === D.V.OBJECT) {
    const cell = D.overlayGet(state.heap, obj.objId);
    if (cell && cell.fields && cell.fields[instr.propName] !== undefined) {
      return cell.fields[instr.propName];
    }
    // If the heap object carries a known non-plain TypeDB type
    // (e.g. a host instance subclass), consult the TypeDB before
    // falling back to `undefined`.
    const db = ctx.typeDB;
    if (db && obj.typeName && obj.typeName !== 'Object' && obj.typeName !== 'Array' &&
        dbType(db, obj.typeName)) {
      const desc = TDB.lookupProp(db, obj.typeName, instr.propName);
      if (desc) {
        return propLookupForVariant(ctx, state,
          D.opaque(obj.assumptionIds || [], obj.typeName, loc, obj.labels), instr, loc);
      }
      const mdesc = TDB.lookupMethod(db, obj.typeName, instr.propName);
      if (mdesc) {
        return Object.freeze(Object.assign({},
          D.opaque(obj.assumptionIds || [], 'Function', loc, obj.labels),
          { boundMethod: { ownerType: obj.typeName, methodName: instr.propName } }
        ));
      }
    }
    if (cell && cell.fields && cell.fields.__urlParamsBacked__ &&
        typeof instr.propName === 'string' && instr.propName.length > 0 &&
        !instr.propName.startsWith('__')) {
      const paramName = instr.propName;
      const chainIds = obj.assumptionIds ? obj.assumptionIds.slice() : [];
      const assumption = ctx.assumptions.raise(
        REASONS.ATTACKER_INPUT,
        'Object.fromEntries(URLSearchParams).' + paramName + ' reads attacker-controlled query parameter',
        loc,
        { affects: paramName, chain: chainIds.length > 0 ? chainIds : undefined }
      );
      chainIds.push(assumption.id);
      recordSourceDelivery(ctx, 'url', 'location-search', assumption.id, paramName);
      const sym = allocSourceSym(
        ctx, 'url', loc, 'URLSearchParams.get:' + paramName, 'String', 'page',
        { delivery: 'location-search', queryParam: paramName, typeName: 'URLSearchParams', prop: 'get' }
      );
      return D.withFormula(D.opaque(chainIds, 'String', loc, ['url']), sym);
    }
    if (cell && cell.fields && cell.fields.__opaqueSource__ &&
        typeof instr.propName === 'string' && instr.propName.length > 0 &&
        !(instr.propName.startsWith('__') && instr.propName.endsWith('__'))) {
      const omitVal = cell.fields.__restOmit__;
      if (omitVal && omitVal.kind === D.V.CONCRETE && typeof omitVal.value === 'string' &&
          omitVal.value.indexOf('\0' + instr.propName + '\0') !== -1) {
        return D.concrete(undefined, undefined, loc);
      }
      return propLookupForVariant(ctx, state, cell.fields.__opaqueSource__, instr, loc);
    }
    if (obj.labels && obj.labels.size > 0) {
      return D.opaque(obj.assumptionIds || [], null, loc, obj.labels);
    }
    return D.concrete(undefined, undefined, loc);
  }
  if (obj.kind === D.V.OPAQUE) {
    const db = ctx.typeDB;
    // DOM state channel: a value analyzed code wrote through
    // this same access path wins over the opaque read. The
    // stored value carries its own labels and formula, so taint
    // and symbolic reasoning flow through the DOM unbroken.
    const tracked = domCellRead(state, obj.domCell, instr.propName);
    if (tracked) return tracked;
    if (obj.refinedProps && hasOwn(obj.refinedProps, instr.propName)) {
      return obj.refinedProps[instr.propName];
    }
    if (db && obj.typeName) {
      const desc = TDB.lookupProp(db, obj.typeName, instr.propName);
      if (desc) {
        // A sub-object of a tracked element (`el.dataset`) is
        // itself tracked, keyed by the receiver's cell plus the
        // property name.
        const derivedCell = desc.domIdentity
          ? domCellKey(desc.domIdentity, obj.typeName, instr.propName,
              null, obj.domCell)
          : null;
        if (derivedCell) {
          return D.withDomCell(
            D.opaque(obj.assumptionIds || [], desc.readType || null, loc,
              obj.labels),
            derivedCell);
        }
        const resultType = desc.readType || null;
        const existingLabels = obj.labels || D.EMPTY_LABELS;
        let resultLabels = existingLabels;
        const chainIds = obj.assumptionIds ? obj.assumptionIds.slice() : [];
        let resultFormula = null;
        if (desc.source && !(obj.sameOriginTrusted && desc.source === 'postMessage')) {
          const reason = sourceLabelToReason(desc.source);
          const assumption = ctx.assumptions.raise(
            reason,
            'read `' + instr.propName + '` from ' + obj.typeName +
              ' (TypeDB source: ' + desc.source + ')',
            loc,
            {
              affects: instr.propName,
              chain: chainIds.length > 0 ? chainIds : undefined,
            }
          );
          const merged = new Set(existingLabels);
          merged.add(desc.source);
          resultLabels = Object.freeze(merged);
          chainIds.push(assumption.id);
          // Allocate an SMT symbol for this source read. The
          // discriminator combines the receiver type and prop
          // name; `location.hash` and `location.search` get
          // distinct syms. Scope decides whether two reads of
          // THE SAME property share a sym:
          //
          //   'page' (default): YES — `location.hash` is a
          //     stable per-page value, so correlation is sound.
          //   'call':           NO — `MessageEvent.data` is
          //     per-invocation, so each syntactic read site
          //     gets its own sym (two message handlers reading
          //     event.data must be independent in Z3 — they
          //     receive different postMessages).
          //
          // The source scope can be declared on the type itself
          // (`sourceScope` on the type descriptor) or on the
          // property descriptor. Property-level overrides the
          // type-level default.
          const typeDesc = dbType(db, obj.typeName);
          const scope = (desc.sourceScope != null ? desc.sourceScope :
            (typeDesc && typeDesc.sourceScope != null ? typeDesc.sourceScope : 'page'));
          resultFormula = allocSourceSym(ctx, desc.source, loc,
            obj.typeName + '.' + instr.propName,
            readTypeToSort(desc.readType), scope,
            { delivery: desc.delivery || null,
              typeName: obj.typeName, prop: instr.propName });
          // Record the delivery declared on this specific
          // descriptor so flow emission can attribute the
          // correct delivery mechanism to the source. For
          // Location.hash this is 'location-fragment'; for
          // MessageEvent.data it is 'postMessage:data'.
          if (desc.delivery) {
            recordSourceDelivery(ctx, desc.source, desc.delivery, assumption.id);
          }
        }
        // Derived-formula propagation for non-source props (e.g.
        // `.length` on a String). When the prop descriptor names
        // an `smtOp` AND the receiver carries a formula, build a
        // formula for the read's result so `str.length > N` style
        // path conditions stay symbolic. When the op is
        // unmodelled and the receiver had a formula, raise
        // unsolvable-math so the precision drop is visible.
        if (!resultFormula && desc.smtOp) {
          const recvFormula = formulaForValue(ctx, obj, loc);
          if (recvFormula) {
            const derived = applySmtCallOp(desc.smtOp, recvFormula, []);
            if (derived) {
              resultFormula = derived;
            } else {
              const opLabel = desc.smtOp.indexOf('unmodelled:') === 0
                ? desc.smtOp.slice('unmodelled:'.length)
                : desc.smtOp;
              const a = ctx.assumptions.raise(
                REASONS.UNSOLVABLE_MATH,
                'SMT model for property `' + instr.propName +
                '` (op: ' + opLabel + ') not yet implemented; ' +
                'downstream PoC synthesis loses precision here',
                loc,
                { chain: chainIds.length > 0 ? chainIds : undefined }
              );
              chainIds.push(a.id);
            }
          }
        }
        let v = D.opaque(chainIds, resultType, loc, resultLabels);
        if (desc.innerType) {
          v = Object.freeze(Object.assign({}, v, { innerType: desc.innerType }));
        }
        if (!desc.source && obj.sanitizedFor && v.labels && v.labels.size > 0) {
          v = D.withSanitizedFor(v, obj.sanitizedFor);
        }
        return resultFormula ? D.withFormula(v, resultFormula) : v;
      }
      // Method lookup: preserve the resolved (ownerType, methodName)
      // on the returned value so computed calls (`window["eval"](h)`,
      // `document["write"](h)`) and detached aliases (`var w = document.write; w(h)`)
      // still resolve to their TypeDB method descriptor at call time.
      const mdesc = TDB.lookupMethod(db, obj.typeName, instr.propName);
      if (mdesc) {
        return Object.freeze(Object.assign({},
          D.opaque(obj.assumptionIds || [], 'Function', loc, obj.labels),
          { boundMethod: { ownerType: obj.typeName, methodName: instr.propName } }
        ));
      }
      if (obj.typeName === 'HTMLCollection' && instr.propName !== 'length' &&
          instr.propName !== 'constructor' && instr.propName !== 'toString' &&
          !instr.propName.startsWith('__')) {
        const elemType = iteratedElementTypeForValue(ctx, obj);
        if (elemType) {
          return D.opaque(obj.assumptionIds || [], elemType, loc, obj.labels);
        }
      }
    }
    // No TypeDB info. If the receiver has a source formula AND
    // a source label, model this as a symbolic object-field
    // read: mint a CHILD SMT symbol representing the specific
    // property. Path conditions like `ev.data.action === 'run'`
    // and exploits like `ev.data.payload === 'alert(1)'` become
    // directly solvable; Z3's witness supplies each field's
    // value, and the PoC consumer reconstructs the object
    // shape from the parent-child relation recorded on ctx.
    //
    // This is the right model for opaque attacker-controlled
    // objects (postMessage payloads, storage values, network
    // responses). The parent sym's scope (page vs call) is
    // inherited by the child — two message handlers' children
    // of `ev.data.foo` stay independent.
    //
    // When the receiver has a formula but NO source label
    // (e.g. a typed-object value that happens to carry an SMT
    // sym from some other op), we fall back to the
    // unsolvable-math announcement — we don't know enough to
    // reason about its shape.
    const chainIds = obj.assumptionIds ? obj.assumptionIds.slice() : [];
    if (obj.formula && obj.formula.symName &&
        obj.labels && obj.labels.size > 0) {
      const parentName = obj.formula.symName;
      const scope = parentScopeFromSym(ctx, parentName);
      const childName = parentName + '.' + instr.propName;
      const childMeta = obj.jsonDecoded ? { jsonEncoded: true } : undefined;
      const childSym = allocChildSym(ctx, childName, parentName, instr.propName, scope, childMeta);
      let v = D.opaque(chainIds, null, loc, obj.labels);
      if (obj.jsonDecoded) {
        v = Object.freeze(Object.assign({}, v, { jsonDecoded: true }));
      }
      return D.withFormula(v, childSym);
    }
    if (obj.formula) {
      const a = ctx.assumptions.raise(
        REASONS.UNSOLVABLE_MATH,
        'property `' + instr.propName + '` on ' +
        (obj.typeName || 'opaque') + ' not in TypeDB; ' +
        'receiver formula cannot be propagated',
        loc,
        { chain: chainIds.length > 0 ? chainIds : undefined }
      );
      chainIds.push(a.id);
    }
    return D.opaque(chainIds, null, loc, obj.labels);
  }
  // Property access on a primitive: model autoboxing via the
  // TypeDB's wrapper type when available.
  if (obj.kind === D.V.CONCRETE) {
    if (typeof obj.value === 'string' && instr.propName === 'length') {
      return D.concrete(obj.value.length, 'number', loc, obj.labels);
    }
    const db = ctx.typeDB;
    const wrapperType = primitiveWrapperType(obj.value);
    if (db && wrapperType) {
      const desc = TDB.lookupProp(db, wrapperType, instr.propName);
      if (desc) {
        return D.opaque(obj.assumptionIds || [], desc.readType || null, loc,
          obj.labels);
      }
      const mdesc = TDB.lookupMethod(db, wrapperType, instr.propName);
      if (mdesc) {
        return Object.freeze(Object.assign({},
          D.opaque(obj.assumptionIds || [], 'Function', loc, obj.labels),
          { boundMethod: { ownerType: wrapperType, methodName: instr.propName } }
        ));
      }
    }
    // Unknown property on a primitive: standard JS returns
    // undefined (and throws on null/undefined receiver, which we
    // don't model yet).
    return D.concrete(undefined, undefined, loc);
  }
  // OneOf / Interval / StrPattern / Closure / Top: opaque result.
  const a = ctx.assumptions.raise(
    REASONS.UNIMPLEMENTED,
    'property access on ' + obj.kind + ' value not yet modeled',
    loc,
    { affects: instr.propName }
  );
  return D.opaque([a.id], null, loc, obj.labels);
}

// Map a JS primitive value to its TypeDB wrapper type. Returns
// null for null/undefined (no wrapper) or unmodeled types.
function primitiveWrapperType(v) {
  if (v === null || v === undefined) return null;
  switch (typeof v) {
    case 'string':  return 'String';
    case 'number':  return 'Number';
    case 'boolean': return 'Boolean';
    default: return null;
  }
}

// Helper for applyGetIndex: largest integer key present in a
// heap-cell fields map, or null if none. Used by the Interval
// narrowing path to decide whether the interval's upper bound
// escapes the cell and the `undefined`-on-out-of-bounds join
// should be added.
function highestNumericKey(fields) {
  let hi = null;
  for (const k in fields) {
    const n = Number(k);
    if (!Number.isFinite(n) || !Number.isInteger(n)) continue;
    if (hi === null || n > hi) hi = n;
  }
  return hi;
}

// applyGetIndex — `obj[key]`. Fans out over Disjunct receivers
// the same way applyGetProp does, then joins the per-variant
// results.
//
// The fan-out is not cosmetic. An imprecise read over an array
// joins EVERY field, and an array cell holds `length` alongside
// its elements — so `arr[k]` with an unknown key yields
// Disjunct(element, number). Without fanning out, a second read
// on that value (`arr[j][k]`, or any nested container walked by
// a for-of) hit the "unresolved target" fallback and dropped the
// taint entirely.
async function applyGetIndex(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  let obj = D.getReg(state, instr.object);
  const key = D.getReg(state, instr.key);
  const keyIsPromiseMethod = key && key.kind === D.V.CONCRETE &&
    typeof key.value === 'string' && PROMISE_METHODS.has(key.value);
  if (obj && !keyIsPromiseMethod) {
    obj = unwrapPromiseValue(obj);
  }
  if (obj && obj.kind === D.V.DISJUNCT) {
    const nonNullish = obj.variants.filter(
      v => !(v && v.kind === D.V.CONCRETE && (v.value === null || v.value === undefined))
    );
    const iterVariants = nonNullish.length > 0 ? nonNullish : obj.variants;
    let joined = null;
    let newState = state;
    for (const variant of iterVariants) {
      newState = await indexLookupForVariant(ctx, newState, variant, instr, loc);
      const v = D.getReg(newState, instr.dest);
      if (v && v.kind !== D.V.BOTTOM) {
        joined = joined ? D.join(joined, v) : v;
      }
    }
    return D.setReg(newState, instr.dest, joined || D.bottom());
  }
  return await indexLookupForVariant(ctx, state, obj, instr, loc);
}

// Resolve a computed index read against a single (non-disjunct)
// receiver. Writes the result into `instr.dest` and returns the
// new state, so the caller can join across variants.
async function indexLookupForVariant(ctx, state, obj, instr, loc) {
  const key = D.getReg(state, instr.key);

  // Proxy computed index access (`proxy[k]`): invoke `handler.get` trap if
  // present, otherwise forward to `__proxyTarget__`.
  if (obj && obj.kind === D.V.OBJECT && obj.objId) {
    const pCell = D.overlayGet(state.heap, obj.objId);
    if (pCell && pCell.kind === 'Proxy' && pCell.fields) {
      const pTarget = pCell.fields.__proxyTarget__;
      const pHandler = pCell.fields.__proxyHandler__;
      const getTrap = getProxyTrap(state, pHandler, 'get');
      if (getTrap) {
        const r = await invokeCalleeValue(
          ctx, state, instr, getTrap, pHandler,
          [pTarget, key || D.concrete(undefined, undefined, loc), obj], loc
        );
        return D.setReg(r.state, instr.dest, r.value);
      }
      if (pTarget) {
        return await indexLookupForVariant(ctx, state, pTarget, instr, loc);
      }
    }
  }

  // Case 1: concrete heap object, concrete scalar key.
  // Honour getters before falling back to direct field lookup.
  if (obj && obj.kind === D.V.OBJECT && key && key.kind === D.V.CONCRETE) {
    const keyStr = String(key.value);
    const getters = accessorClosures(state, obj, GETTER_PREFIX, keyStr);
    if (getters.length > 0) {
      let joined = null;
      let newState = state;
      for (const getter of getters) {
        const r = await invokeAccessor(ctx, newState, getter, obj, [], loc);
        newState = r.state;
        const v = r.value || D.concrete(undefined, undefined, loc);
        if (v && v.kind !== D.V.BOTTOM) {
          joined = joined ? D.join(joined, v) : v;
        }
      }
      return D.setReg(newState, instr.dest, joined || D.concrete(undefined, undefined, loc));
    }
    const cell = D.overlayGet(state.heap, obj.objId);
    if (cell && cell.fields && cell.fields[keyStr] !== undefined) {
      return D.setReg(state, instr.dest, cell.fields[keyStr]);
    }
    if (cell && cell.fields && cell.fields.__urlParamsBacked__) {
      const v = propLookupForVariant(ctx, state, obj, {
        object: instr.object, propName: keyStr, dest: instr.dest,
      }, loc);
      return D.setReg(state, instr.dest, v);
    }
    if (obj.labels && obj.labels.size > 0) {
      return D.setReg(state, instr.dest, D.opaque(obj.assumptionIds || [], null, loc, obj.labels));
    }
    return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
  }

  // Concrete string indexed by concrete integer (`"abc"[0]`) or property.
  if (obj && obj.kind === D.V.CONCRETE && key && key.kind === D.V.CONCRETE) {
    if (typeof obj.value === 'string') {
      const idx = Number(key.value);
      if (Number.isInteger(idx) && idx >= 0 && idx < obj.value.length && String(idx) === String(key.value)) {
        return D.setReg(state, instr.dest, D.concrete(obj.value[idx], 'string', loc, obj.labels));
      }
    }
    const v = propLookupForVariant(ctx, state, obj, {
      object: instr.object, propName: String(key.value), dest: instr.dest,
    }, loc);
    return D.setReg(state, instr.dest, v);
  }

  // Cases 2-4: concrete heap object, NARROWABLE non-concrete
  // key. We use the key's may-be lattice to enumerate only
  // the fields the read can actually pick. When the
  // enumeration covers a finite set of keys, the result is
  // the join of ONLY those fields — no assumption needed,
  // the read is precise with respect to the lattice. We
  // only fall back to "join every field + raise
  // imprecise-index" when the key is truly opaque.
  //
  // Supported narrowing:
  //
  //   * Case 2  key: OneOf [v1, v2, …] (primitive values) →
  //             look up each value as a string key.
  //   * Case 3  key: Interval(lo, hi) → look up each integer
  //             in [lo, hi] clipped to field existence.
  //   * Case 4  key: StrPattern (future) — currently falls
  //             through to the opaque fallback.
  //
  // Cases 2 and 3 DO NOT raise any assumption. They are as
  // precise as the lattice allows and produce the exact set
  // of values the read can return.
  if (obj && obj.kind === D.V.OBJECT) {
    const cell = D.overlayGet(state.heap, obj.objId);
    if (cell && cell.fields) {
      const lookup = (keyStr) => {
        const f = cell.fields[keyStr];
        if (f) return f;
        return D.concrete(undefined, undefined, loc);
      };

      // Case 2: OneOf key.
      if (key && key.kind === D.V.ONE_OF && Array.isArray(key.values)) {
        let joined = null;
        let newState = state;
        for (const kv of key.values) {
          const ks = String(kv);
          const getters = accessorClosures(newState, obj, GETTER_PREFIX, ks);
          if (getters.length > 0) {
            for (const getter of getters) {
              const r = await invokeAccessor(ctx, newState, getter, obj, [], loc);
              newState = r.state;
              const v = r.value || D.concrete(undefined, undefined, loc);
              joined = joined ? D.join(joined, v) : v;
            }
          } else {
            const v = lookup(ks);
            joined = joined ? D.join(joined, v) : v;
          }
        }
        if (joined) return D.setReg(newState, instr.dest, joined);
      }

      // Case 3: Interval key. We iterate the CELL's existing
      // numeric-named fields, not the interval indices —
      // that way the cost is bounded by heap structure (the
      // number of fields the cell actually holds) rather
      // than by a magic cap on interval width, and an
      // Interval(0, +Infinity) on a 3-element array does
      // the right thing: it picks up fields 0/1/2 and unions
      // `undefined` when bounds extend outside the populated range.
      if (key && key.kind === D.V.INTERVAL &&
          typeof key.lo === 'number' && typeof key.hi === 'number') {
        let joined = null;
        let sawAny = false;
        let inRangeCount = 0;
        for (const k in cell.fields) {
          const n = Number(k);
          if (!Number.isFinite(n) || !Number.isInteger(n) || String(n) !== k) continue;
          if (n < key.lo || n > key.hi) continue;
          const fv = cell.fields[k];
          if (!fv) continue;
          joined = joined ? D.join(joined, fv) : fv;
          sawAny = true;
          inRangeCount++;
        }
        const maxFieldKey = highestNumericKey(cell.fields);
        const rangeSpansMissing =
          maxFieldKey === null ||
          key.lo < 0 ||
          key.hi > maxFieldKey ||
          (Number.isFinite(key.lo) && Number.isFinite(key.hi) &&
            (Math.floor(key.hi) - Math.ceil(key.lo) + 1) > inRangeCount);
        if (rangeSpansMissing) {
          const undef = D.concrete(undefined, undefined, loc);
          joined = joined ? D.join(joined, undef) : undef;
          sawAny = true;
        }
        if (sawAny) return D.setReg(state, instr.dest, joined);
      }

      // Case 5 (fallback): key is Opaque / Top / StrPattern /
      // an unbounded Interval. Handle Set and Map iteration
      // cleanly, and otherwise join every data field as a sound
      // over-approximation.
      if (cell.kind === 'Set' || cell.kind === 'Generator') {
        const elems = collectSetElements(cell);
        if (elems.joined) {
          return D.setReg(state, instr.dest, elems.joined);
        }
        return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
      }
      if (cell.kind === 'Map' || cell.kind === 'WeakMap') {
        const info = collectMapEntries(cell, loc);
        if (info.joinedVals) {
          const pair = allocArrayFromValues(
            ctx, state, instr, 'me',
            [info.joinedKeys || D.opaque([], null, loc), info.joinedVals], 2, loc
          );
          return D.setReg(pair.state, instr.dest, pair.ref);
        }
        return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
      }
      if (cell.kind === 'URLSearchParams' || cell.kind === 'FormData' || cell.kind === 'Headers') {
        const keyPrefix = cell.kind === 'URLSearchParams' ? 'p:'
          : (cell.kind === 'FormData' ? 'f:' : 'h:');
        const fallbackLabel = cell.kind === 'URLSearchParams' ? 'url'
          : (cell.kind === 'FormData' ? 'postMessage' : 'network');
        let joinedK = null;
        let joinedV = null;
        for (const k in cell.fields) {
          if (k === '__ownerUrl__' || k === '__tainted__') continue;
          if (k === '__any__') {
            const fv = cell.fields[k];
            joinedK = joinedK ? D.join(joinedK, D.opaque([], 'String', loc)) : D.opaque([], 'String', loc);
            joinedV = joinedV ? D.join(joinedV, fv) : fv;
          } else if (k.startsWith(keyPrefix)) {
            const kv = D.concrete(k.slice(keyPrefix.length), 'string', loc);
            const fv = cell.fields[k];
            joinedK = joinedK ? D.join(joinedK, kv) : kv;
            joinedV = joinedV ? D.join(joinedV, fv) : fv;
          }
        }
        if (cell.fields && cell.fields.__tainted__) {
          const taintedVal = D.opaque(obj.assumptionIds || [], 'String', loc,
            mergeLabelSets(obj.labels, Object.freeze(new Set([fallbackLabel]))));
          joinedK = joinedK ? D.join(joinedK, taintedVal) : taintedVal;
          joinedV = joinedV ? D.join(joinedV, taintedVal) : taintedVal;
        }
        if (joinedV) {
          const pair = allocArrayFromValues(
            ctx, state, instr, 'pe',
            [joinedK || D.opaque([], 'String', loc), joinedV], 2, loc
          );
          return D.setReg(pair.state, instr.dest, pair.ref);
        }
        return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
      }
      const isArrayCell = cell.kind === 'Array' || obj.typeName === 'Array';
      let joined = null;
      for (const k in cell.fields) {
        if (isArrayCell && k === 'length') continue;
        if (k === '__urlParamsBacked__') continue;
        const fv = cell.fields[k];
        if (!fv) continue;
        joined = joined ? D.join(joined, fv) : fv;
      }
      if (cell.fields.__urlParamsBacked__) {
        const upv = D.opaque(obj.assumptionIds || [], 'String', loc, ['url']);
        joined = joined ? D.join(joined, upv) : upv;
      }
      if (joined) {
        if (isArrayCell || cell.kind === 'Object' || cell.kind === 'object') {
          joined = D.join(joined, D.concrete(undefined, undefined, loc));
        }
        const a = ctx.assumptions.raise(
          REASONS.UNIMPLEMENTED,
          'imprecise-index: computed index read with opaque key, joining every field as a sound over-approximation',
          loc
        );
        const withIds = D.withAssumptionIds(joined, [a.id]);
        return D.setReg(state, instr.dest, withIds);
      }
      // Empty array / object cell with no data fields: reading an
      // arbitrary index yields `undefined` (or inherits object labels).
      if (isArrayCell && !(obj.labels && obj.labels.size > 0)) {
        return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
      }
    }
  }

  if (obj && obj.kind === D.V.OPAQUE) {
    const elemType = (obj.innerType && dbType(ctx.typeDB, obj.innerType))
      ? obj.innerType
      : iteratedElementType(ctx, obj.typeName);
    // Concrete key on an Opaque receiver: numeric indexing on a typed
    // iterable (`NodeList[0]`, `HTMLCollection[0]`, `FileList[0]`)
    // yields `iteratesType`; named property access (`document["cookie"]`,
    // `window["eval"]`, `el.dataset["token"]`) routes through
    // propLookupForVariant identically to dotted access.
    if (key && key.kind === D.V.CONCRETE) {
      const keyStr = String(key.value);
      if (elemType && /^\d+$/.test(keyStr)) {
        return D.setReg(state, instr.dest,
          D.opaque(obj.assumptionIds, elemType, loc, obj.labels));
      }
      const v = propLookupForVariant(ctx, state, obj, {
        object: instr.object, propName: keyStr, dest: instr.dest,
      }, loc);
      return D.setReg(state, instr.dest, v);
    }
    if (key && key.kind === D.V.ONE_OF && Array.isArray(key.values) && key.values.length > 0) {
      let joined = null;
      for (const kv of key.values) {
        const keyStr = String(kv);
        const v = (elemType && /^\d+$/.test(keyStr))
          ? D.opaque(obj.assumptionIds, elemType, loc, obj.labels)
          : propLookupForVariant(ctx, state, obj, {
              object: instr.object, propName: keyStr, dest: instr.dest,
            }, loc);
        if (v && v.kind !== D.V.BOTTOM) {
          joined = joined ? D.join(joined, v) : v;
        }
      }
      if (joined) return D.setReg(state, instr.dest, joined);
    }
    // Pair-iterable Web APIs (`for (const [k, v] of params/fd/headers)`):
    // synthesize a 2-element `[key, val]` array carrying the collection's
    // source labels so array destructuring receives tainted keys & values.
    if (obj.typeName === 'URLSearchParams' || obj.typeName === 'FormData' || obj.typeName === 'Headers') {
      const srcLabel = obj.typeName === 'URLSearchParams' ? 'url'
        : (obj.typeName === 'FormData' ? 'postMessage' : 'network');
      const pairLabels = mergeLabelSets(obj.labels, Object.freeze(new Set([srcLabel])));
      const chainIds = obj.assumptionIds ? obj.assumptionIds.slice() : [];
      if (obj.typeName === 'URLSearchParams') {
        const a = ctx.assumptions.raise(
          sourceLabelToReason('url'),
          'iterating URLSearchParams yields attacker-controlled query entries',
          loc,
          { chain: chainIds.length > 0 ? chainIds : undefined }
        );
        chainIds.push(a.id);
        recordSourceDelivery(ctx, 'url', 'location-search', a.id);
      }
      const kVal = D.opaque(chainIds, 'String', loc, pairLabels);
      const vVal = D.opaque(chainIds, 'String', loc, pairLabels);
      const pair = allocArrayFromValues(ctx, state, instr, 'pe', [kVal, vVal], 2, loc);
      return D.setReg(pair.state, instr.dest, pair.ref);
    }
    // Opaque receiver with non-concrete key: preserve its label set,
    // mint JSON array element `[0]` when iterating a JSON-decoded array
    // (`for (const x of JSON.parse(h))`), and consult `iteratesType`
    // for typed iterables (NodeList, HTMLCollection, FileList).
    if (obj.jsonDecoded && obj.formula && obj.formula.symName &&
        obj.labels && obj.labels.size > 0) {
      const elem = propLookupForVariant(ctx, state, obj, {
        object: instr.object, propName: '0', dest: instr.dest,
      }, loc);
      return D.setReg(state, instr.dest, elem);
    }
    return D.setReg(state, instr.dest,
      D.opaque(obj.assumptionIds, elemType, loc, obj.labels));
  }

  // Computed index whose target object or key couldn't be
  // narrowed to a concrete value. Preserve any labels on the
  // receiver so taint is never silently dropped.
  const a = ctx.assumptions.raise(
    REASONS.UNIMPLEMENTED,
    'computed index access with unresolved target or key — may-be lattice did not narrow the dispatch',
    loc
  );
  const chainIds = [a.id];
  if (obj && obj.assumptionIds) {
    for (const id of obj.assumptionIds) chainIds.push(id);
  }
  return D.setReg(state, instr.dest,
    D.opaque(chainIds, null, loc, obj && obj.labels));
}

// --- SetProp / SetIndex / SetGlobal -------------------------------------

function channelKeyForTarget(state, targetVal) {
  if (!state || !state.heap || !targetVal || targetVal.kind !== D.V.OBJECT || !targetVal.objId) {
    return null;
  }
  const cell = D.overlayGet(state.heap, targetVal.objId);
  if (!cell) return null;
  if (cell.kind === 'MessagePort') {
    return { key: 'port:' + targetVal.objId, isBroadcast: false, ownerObjId: targetVal.objId };
  }
  if (cell.kind === 'BroadcastChannel' && cell.fields && cell.fields.__channelName__) {
    const cn = cell.fields.__channelName__;
    if (cn && cn.kind === D.V.CONCRETE && typeof cn.value === 'string') {
      return { key: 'bc:' + cn.value, isBroadcast: true, ownerObjId: targetVal.objId };
    }
  }
  return null;
}

async function registerChannelListener(ctx, state, chanInfo, cb, loc, instr, thisValue) {
  if (!chanInfo || !cb || cb.kind !== D.V.CLOSURE || !cb.functionId) return state;
  if (!ctx._channelListeners) ctx._channelListeners = new Map();
  let list = ctx._channelListeners.get(chanInfo.key);
  if (!list) { list = []; ctx._channelListeners.set(chanInfo.key, list); }
  if (!list.some(item => item.cb.functionId === cb.functionId && item.ownerObjId === chanInfo.ownerObjId)) {
    list.push({ cb, loc, instr: instr || null, thisValue: thisValue || null, ownerObjId: chanInfo.ownerObjId });
  }
  if (ctx._channelMessages && ctx._channelMessages.has(chanInfo.key)) {
    if (!ctx._channelFired) ctx._channelFired = new Set();
    const msgs = ctx._channelMessages.get(chanInfo.key);
    for (let mi = 0; mi < msgs.length; mi++) {
      const msg = msgs[mi];
      if (chanInfo.isBroadcast && msg.senderObjId === chanInfo.ownerObjId) continue;
      const fireKey = chanInfo.key + ':' + cb.functionId + ':' + msg.fp;
      if (ctx._channelFired.has(fireKey)) continue;
      ctx._channelFired.add(fireKey);
      const r = await invokeCalleeValue(
        ctx, state, instr || { _id: 'ch_ev' }, cb,
        thisValue || D.concrete(undefined, undefined, loc),
        [msg.evRef], loc
      );
      state = r.state;
    }
  }
  return state;
}

// Register `on*` event handler assignments (e.g. `window.onmessage = fn`,
// `el.onclick = fn`, `onmessage = fn`) on the callback fixpoint queue.
// Returns true if at least one closure handler was registered.
async function maybeRegisterOnEventHandler(ctx, state, targetTypeName, propName, val, loc, targetVal) {
  if (typeof propName !== 'string' || propName.length <= 2 || !propName.startsWith('on')) {
    return false;
  }
  const closures = [];
  for (const vv of D.disjunctVariants(val)) {
    if (vv && vv.kind === D.V.CLOSURE && vv.functionId) closures.push(vv);
  }
  if (closures.length === 0) return false;
  const db = ctx.typeDB;
  const evName = propName.slice(2).toLowerCase();
  const mapped = dbEvent(db, evName);
  const firstParamType = (mapped && dbType(db, mapped)) ? mapped : null;
  const handlerContext = {
    event: evName,
    registrationSite: loc,
    calleeName: (targetTypeName ? targetTypeName + '.' : '') + propName,
  };
  const chanInfo = evName === 'message' ? channelKeyForTarget(state, targetVal) : null;
  for (const cl of closures) {
    if (chanInfo) {
      await registerChannelListener(ctx, state, chanInfo, cl, loc, null, targetVal);
    }
    await walkCallback(ctx, state, cl, loc, firstParamType, handlerContext, null);
  }
  return true;
}

// Shared property-write engine used by both `applySetProp` and
// `applySetIndex` (when the index key is concrete or OneOf).
async function writePropCore(ctx, state, obj, propName, val, loc, forceWeak) {
  obj = unwrapPromiseValue(obj);
  const variants = D.disjunctVariants(obj);
  const useWeak = !!forceWeak || variants.length > 1;

  // Setter path: `o.v = x` where `v` is an accessor runs the
  // setter body with `x` bound to its parameter, so a sink
  // inside the setter fires and any `this.…` the setter writes
  // lands in the heap. Track which variants ran a setter so we
  // do NOT fall through to `writeHeapField` and shadow the setter
  // with a fake data property on subsequent writes.
  const handledBySetter = new Set();
  for (const variant of variants) {
    const setters = accessorClosures(state, variant, SETTER_PREFIX, propName);
    if (setters.length === 0) continue;
    handledBySetter.add(variant);
    for (const setter of setters) {
      const r = await invokeAccessor(ctx, state, setter, variant, [val], loc);
      state = r.state;
    }
  }
  // D11.1 completeness gate: any syntactic innerHTML /
  // outerHTML / insertAdjacentHTML write the walker actually
  // executed — regardless of whether the receiver resolved
  // to a DOM type — lands in `ctx.walkedHtmlSites`.
  if (ctx.walkedHtmlSites &&
      (propName === 'innerHTML' ||
       propName === 'outerHTML')) {
    ctx.walkedHtmlSites.push({
      kind:    propName,
      pos:     loc.pos,
      endPos:  loc.endPos,
      file:    loc.file,
    });
  }
  // Sink classification & trace observations: iterate over every
  // receiver variant so a Disjunct of element types fires once
  // per variant that has a sink descriptor for this property name.
  let registeredOnHandler = false;
  for (const variant of variants) {
    maybeEmitSinkFlowForWrite(ctx, variant, propName, val, loc);
    maybeRecordInnerHtmlAssignment(ctx, variant, propName, val, loc);
    recordDomMutationForWrite(ctx, variant, propName, val, loc);
    recordStringLiteralSetProp(ctx, variant, propName, val, loc);
    if (variant && (variant.kind === D.V.OPAQUE ||
        (variant.typeName && isDomMutationType(ctx, variant.typeName)))) {
      if (await maybeRegisterOnEventHandler(ctx, state, variant.typeName, propName, val, loc, variant)) {
        registeredOnHandler = true;
      }
    }
  }
  // Heap write: fan out over object-ref / domCell variants.
  // Single variant uses strong update; multi-variant Disjuncts
  // (or OneOf index keys) use weak update (`D.join(old, val)`)
  // so writing `"safe"` through an aliased pointer never wipes
  // existing taint on the other aliases.
  let newState = state;
  for (const variant of variants) {
    if (handledBySetter.has(variant)) continue;
    if (variant && variant.kind === D.V.OBJECT) {
      const cell = D.overlayGet(newState.heap, variant.objId);
      if (cell && cell.kind === 'Proxy' && cell.fields) {
        const pTarget = cell.fields.__proxyTarget__;
        const pHandler = cell.fields.__proxyHandler__;
        const setTrap = getProxyTrap(newState, pHandler, 'set');
        if (setTrap) {
          const r = await invokeCalleeValue(
            ctx, newState, { _id: 'proxy_set' }, setTrap, pHandler,
            [pTarget, D.concrete(propName, 'string', loc), val, variant], loc
          );
          newState = r.state;
        } else if (pTarget) {
          newState = await writePropCore(ctx, newState, pTarget, propName, val, loc, useWeak);
        }
        continue;
      }
      const oldVal = (cell && cell.fields) ? cell.fields[propName] : undefined;
      const writeVal = (useWeak && oldVal !== undefined) ? D.join(oldVal, val) : val;
      newState = writeHeapField(newState, variant.objId, propName, writeVal);
      // Maintain `.length` (and invalidate any cached split-source metadata)
      // when writing an integer index or `length` to an Array cell.
      if (cell && (cell.kind === 'Array' || variant.typeName === 'Array')) {
        if (cell.fields && (cell.fields.__splitSource__ || cell.fields.__splitSep__)) {
          const curCell = D.overlayGet(newState.heap, variant.objId);
          if (curCell && curCell.fields) {
            const nf = Object.assign(Object.create(null), curCell.fields);
            delete nf.__splitSource__;
            delete nf.__splitSep__;
            newState = writeHeapCell(newState, variant.objId, Object.freeze(Object.assign({}, curCell, {
              fields: Object.freeze(nf),
            })));
          }
        }
        const idx = Number(propName);
        if (Number.isInteger(idx) && idx >= 0 && String(idx) === propName) {
          const oldLen = cell.fields && cell.fields.length;
          if (oldLen && oldLen.kind === D.V.CONCRETE && typeof oldLen.value === 'number' &&
              idx + 1 > oldLen.value) {
            const nextLen = D.concrete(idx + 1, 'number', loc);
            newState = writeHeapField(newState, variant.objId, 'length',
              useWeak ? D.join(oldLen, nextLen) : nextLen);
          }
        }
      }
      // Maintain `.href` when mutating a URL component (hash/search/pathname/etc.).
      if (cell && (cell.kind === 'URL' || variant.typeName === 'URL') &&
          propName !== 'href' && propName !== 'searchParams') {
        const prevHref = (cell.fields && cell.fields.href) || D.opaque([], 'String', loc);
        const mergedLabels = mergeLabelSets(prevHref.labels, val && val.labels);
        const mergedIds = (prevHref.assumptionIds || []).concat((val && val.assumptionIds) || []);
        const nextHref = D.opaque(mergedIds, 'String', loc, mergedLabels);
        newState = writeHeapField(newState, variant.objId, 'href', nextHref);
      }
    } else if (variant && variant.kind === D.V.OPAQUE) {
      if (variant.domCell) {
        const cell = D.overlayGet(newState.heap, variant.domCell);
        const oldVal = (cell && cell.fields) ? cell.fields[propName] : undefined;
        const writeVal = (useWeak && oldVal !== undefined) ? D.join(oldVal, val) : val;
        newState = writeHeapField(newState, variant.domCell, propName, writeVal);
        // HTML5 text-node serialization (`el.textContent = s; return el.innerHTML`):
        // escapes `&`, `<`, `>` ONLY — does NOT escape `"` or `'`, so using this
        // idiom inside an HTML body is inert (`unsolvable`) while using it inside
        // an HTML attribute (`<img title="${esc(s)}">`) remains exploitable XSS!
        if ((propName === 'textContent' || propName === 'innerText') && val && val.kind !== D.V.BOTTOM) {
          let htmlEscVal = null;
          const vLabels = val.labels || D.EMPTY_LABELS;
          const vChain = val.assumptionIds ? val.assumptionIds.slice() : [];
          if (val.kind === D.V.CONCRETE && typeof val.value === 'string') {
            const escStr = val.value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
            htmlEscVal = D.concrete(escStr, 'string', loc, vLabels);
            if (vChain.length > 0) htmlEscVal = D.withAssumptionIds(htmlEscVal, vChain);
          } else {
            htmlEscVal = D.opaque(vChain, 'String', loc, vLabels);
            const vf = formulaForValue(ctx, val, loc);
            if (vf && vf.expr && vf.stringResult) {
              let ef = SMT.mkReplaceAll(vf, SMT.mkConst('&'), SMT.mkConst('&amp;'));
              if (ef && !ef.incompatible) ef = SMT.mkReplaceAll(ef, SMT.mkConst('<'), SMT.mkConst('&lt;'));
              if (ef && !ef.incompatible) ef = SMT.mkReplaceAll(ef, SMT.mkConst('>'), SMT.mkConst('&gt;'));
              if (ef && !ef.incompatible) htmlEscVal = D.withFormula(htmlEscVal, ef);
            }
          }
          if (val.sanitizedFor && vLabels.size > 0) {
            htmlEscVal = D.withSanitizedFor(htmlEscVal, val.sanitizedFor);
          }
          const escSet = new Set(val.htmlEscaped || []);
          escSet.add('<');
          escSet.add('>');
          htmlEscVal = Object.freeze(Object.assign({}, htmlEscVal, { htmlEscaped: Object.freeze(escSet) }));
          const oldIh = (cell && cell.fields) ? cell.fields.innerHTML : undefined;
          const nextIh = (useWeak && oldIh !== undefined) ? D.join(oldIh, htmlEscVal) : htmlEscVal;
          newState = writeHeapField(newState, variant.domCell, 'innerHTML', nextIh);
        }
      } else if (!registeredOnHandler) {
        ctx.assumptions.raise(
          REASONS.HEAP_ESCAPE,
          'property write on opaque object — mutation not tracked',
          loc,
          { affects: propName, chain: variant.assumptionIds }
        );
      }
    }
  }
  return newState;
}

async function applySetProp(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const obj = D.getReg(state, instr.object);
  const val = D.getReg(state, instr.value);
  return await writePropCore(ctx, state, obj, instr.propName, val, loc, false);
}

// --- Sink classification helpers -----------------------------------------
//
// Called by applySetProp and applySetIndex to detect
// tainted-value-reaches-sink patterns. Does nothing if:
//   - The receiver has no TypeDB type (we don't know what it is).
//   - The property isn't a sink on the receiver's type chain.
//   - The value has no taint labels.
// Otherwise emits a TaintFlow via emitTaintFlow.
function maybeEmitSinkFlowForWrite(ctx, obj, propName, val, loc) {
  if (!ctx.typeDB || !obj || !obj.typeName) return;
  if (val && (val._promiseBox || val.resolutionValue)) {
    val = unwrapPromiseValue(val);
  }
  if (!val || !val.labels || val.labels.size === 0) return;
  const sinkInfo = TDB.classifySinkByTypeViaDB(ctx.typeDB, obj.typeName, propName);
  if (!sinkInfo) return;
  emitTaintFlow(ctx, sinkInfo, loc, val, obj.typeName);
}

// --- Wave 12b: trace-enrichment recorders -------------------------------
//
// Every observation the consumers need flows into a
// dedicated trace field. Consumers read these arrays via the
// query.* functions. Records are generic and consumer-
// agnostic: a single record can serve multiple consumers.

// recordCallSite — push one CallInfo record per call instr.
// Shape (matches docs/API.md §CallInfo):
//
//   {
//     callee: { text, typeName, methodName, calleeName },
//     args: Value[],
//     thisArg: Value | null,
//     site: Location,
//     reachability: 'reachable' | 'unknown',
//     pathFormula: Formula | null,
//   }
//
// `callee.text` is a best-effort display string built from
// the IR's calleeName / methodName hints. `callee.typeName`
// is set when the receiver has a TypeDB type, so consumers
// can filter by receiver type without re-classifying.
// snapshotCallArg — resolve heap fields on ObjectRef call arguments (with
// cycle protection via `seenObjIds`) so trace consumers like fetch-trace can
// inspect `init.method`, `init.headers`, and `init.body` off `trace.calls`.
function snapshotCallArg(state, val, seenObjIds) {
  if (!state || !state.heap || !val) return val;
  if (val.kind === D.V.OBJECT && val.objId != null) {
    if (seenObjIds.has(val.objId)) return val;
    const cell = D.overlayGet(state.heap, val.objId);
    if (!cell || !cell.fields) return val;
    seenObjIds.add(val.objId);
    const props = Object.create(null);
    let entries = null;
    const pairPrefix = cell.kind === 'Headers' ? 'h:'
      : (cell.kind === 'FormData' ? 'f:'
        : (cell.kind === 'URLSearchParams' ? 'p:' : null));
    if (pairPrefix) entries = [];
    for (const k in cell.fields) {
      if (k.startsWith('__proto_') || k === '__parent__' || k === '__ownerUrl__' ||
          k === '__tainted__' || k === '__proxyTarget__' || k === '__proxyHandler__' ||
          k === '__any__' || k === '__keys__' || k === '__peerPort__' || k === '__channelName__' ||
          k === '__urlParamsBacked__' || k === '__opaqueSource__' || k === '__restOmit__' ||
          k === '__splitSource__' || k === '__splitSep__' || k === '__blobContent__' ||
          k === '__blobMimeKnown__') continue;
      const snappedVal = snapshotCallArg(state, cell.fields[k], seenObjIds);
      if (pairPrefix && k.startsWith(pairPrefix)) {
        const cleanKey = k.slice(pairPrefix.length);
        entries.push(Object.freeze({ key: cleanKey, value: snappedVal }));
      } else {
        props[k] = snappedVal;
      }
    }
    seenObjIds.delete(val.objId);
    const extra = { props: Object.freeze(props) };
    if (entries) extra.entries = Object.freeze(entries);
    return Object.freeze(Object.assign({}, val, extra));
  }
  if (val.kind === D.V.DISJUNCT && Array.isArray(val.variants)) {
    let changed = false;
    const next = val.variants.map(v => {
      const s = snapshotCallArg(state, v, seenObjIds);
      if (s !== v) changed = true;
      return s;
    });
    if (!changed) return val;
    return Object.freeze(Object.assign({}, val, { variants: Object.freeze(next) }));
  }
  return val;
}

function recordCallSite(ctx, instr, callee, thisValue, argValues, loc, state, isConstruct) {
  if (!ctx.calls) return;
  const effMethod = instr.methodName || (callee && callee.boundMethod && callee.boundMethod.methodName) || null;
  const effType = (thisValue && thisValue.typeName) ||
    (callee && callee.boundMethod && callee.boundMethod.ownerType) || null;
  const text = effMethod
    ? (effType ? effType + '.' + effMethod : effMethod)
    : (instr.calleeName || '<anonymous>');
  const snappedArgs = state && state.heap
    ? argValues.map(a => snapshotCallArg(state, a, new Set()))
    : argValues.slice();

  // TypeDB-driven API classification (single source of truth for all consumers —
  // eliminates bare string name-matching FPs on shadowed globals or plain objects).
  const calleeVariants = callee ? D.disjunctVariants(callee) : [null];
  const thisVariants = thisValue ? D.disjunctVariants(thisValue) : [null];
  const allUserClosures = calleeVariants.length > 0 &&
    calleeVariants.every(cv => cv && cv.kind === D.V.CLOSURE);
  let resolvedMeta = null;
  if (!allUserClosures && ctx.typeDB) {
    let targetType = null;
    let prop = null;
    let effect = null;
    for (const cv of calleeVariants) {
      if (cv && cv.kind === D.V.CLOSURE) continue;
      for (const tv of thisVariants) {
        const res = resolveCallDescriptor(ctx.typeDB, instr, cv, tv, !!isConstruct);
        if (res && res.desc) {
          if (!targetType) targetType = res.targetType || null;
          if (!prop) prop = res.prop || null;
          if (!effect && res.desc.effect) effect = res.desc.effect;
          continue;
        }
        // Sound fallback for untyped opaque/top receivers (e.g. HTML id globals or
        // unannotated DOM element parameters like `a.setAttribute("href", tainted)`):
        // ONLY when the receiver is truly unknown (`Opaque(typeName:null)` or `Top`)
        // — NEVER for plain JS Objects, primitives, or user Closures!
        if (!isConstruct && instr && instr.methodName && tv &&
            ((tv.kind === D.V.OPAQUE && !tv.typeName) || tv.kind === D.V.TOP)) {
          const domOwners = (instr.methodName === 'createContextualFragment')
            ? ['Range']
            : ((instr.methodName === 'setAttribute' || instr.methodName === 'setAttributeNS' ||
                instr.methodName === 'insertAdjacentHTML' || instr.methodName === 'setHTMLUnsafe')
              ? ['Element']
              : null);
          if (domOwners) {
            for (const owner of domOwners) {
              const d = TDB.lookupMethod(ctx.typeDB, owner, instr.methodName);
              if (d) {
                if (!targetType) targetType = owner;
                if (!prop) prop = instr.methodName;
                if (!effect && d.effect) effect = d.effect;
                break;
              }
            }
          }
        }
      }
    }
    if (targetType || effect) {
      resolvedMeta = Object.freeze({
        isUserClosure: false,
        targetType,
        prop,
        effect: effect || null,
      });
    }
  }
  if (!resolvedMeta) {
    resolvedMeta = Object.freeze({
      isUserClosure: allUserClosures,
      targetType: null,
      prop: null,
      effect: null,
    });
  }

  ctx.calls.push({
    callee: {
      text,
      typeName: effType,
      methodName: effMethod,
      calleeName: instr.calleeName || null,
      // Expose the callee's Value so consumers can inspect its
      // labels/assumptionIds without a second lookup.
      value: callee || null,
    },
    resolved: resolvedMeta,
    isConstruct: !!isConstruct,
    args: snappedArgs,
    thisArg: thisValue || null,
    site: loc,
    reachability: 'reachable',    // if we're in transfer, the instr is reachable
    pathFormula: ctx.currentPath || null,
  });
}

// recordDomMutation — push one DomMutation record for every
// call that mutates a DOM-typed receiver. The TypeDB's type
// chain is the authority: if `thisValue.typeName` is in the
// Element / Node / HTMLCollection / NodeList / CSSStyleDeclaration
// / DOMTokenList / NamedNodeMap chain, the call is a DOM
// mutation observation and goes into trace.domMutations.
//
// Shape (DomMutation):
//
//   {
//     kind: string,           -- method name (e.g. 'setAttribute')
//     category: 'method',
//     targetType: string,     -- receiver's typeName
//     target: Value,          -- receiver value
//     args: Value[],          -- arguments
//     site: Location,
//     pathFormula: Formula | null,
//   }
//
// SetProp observations (property assignments like `el.innerHTML = s`)
// use the parallel `recordDomMutationForWrite` helper called
// from applySetProp.
function recordDomMutation(ctx, instr, thisValue, argValues, loc) {
  if (!ctx.domMutations) return;
  if (!thisValue || !thisValue.typeName) return;
  if (!instr.methodName) return;
  if (!isDomMutationType(ctx, thisValue.typeName)) return;
  ctx.domMutations.push({
    kind: instr.methodName,
    category: 'method',
    targetType: thisValue.typeName,
    target: thisValue,
    args: argValues.slice(),
    site: loc,
    pathFormula: ctx.currentPath || null,
  });
}

// recordDomMutationForWrite — SetProp analogue of
// recordDomMutation. Fired from applySetProp. Skips properties
// already covered by the innerHtmlAssignments channel
// (innerHTML, outerHTML, insertAdjacentHTML) so consumers
// don't have to dedupe.
function recordDomMutationForWrite(ctx, obj, propName, val, loc) {
  if (!ctx.domMutations) return;
  if (!obj || !obj.typeName) return;
  if (!isDomMutationType(ctx, obj.typeName)) return;
  if (propName === 'innerHTML' || propName === 'outerHTML') return;
  ctx.domMutations.push({
    kind: propName,
    category: 'property-set',
    targetType: obj.typeName,
    target: obj,
    args: [val],
    site: loc,
    pathFormula: ctx.currentPath || null,
  });
}

// True iff the given TypeDB type name is in the DOM chain.
// We walk the TypeDB's `extends` links from the given type up
// to the root; any ancestor in the set below qualifies. The
// check is cached per-type on the TypeDB object to avoid
// walking the chain every time.
const DOM_ROOT_TYPES = new Set([
  'Element', 'Node', 'HTMLElement',
  'CSSStyleDeclaration', 'DOMTokenList', 'NamedNodeMap',
  'HTMLCollection', 'NodeList',
  'EventTarget',       // addEventListener / removeEventListener
]);

function isDomMutationType(ctx, typeName) {
  if (!typeName) return false;
  if (!ctx.typeDB || !ctx.typeDB.types) return false;
  if (!ctx._domTypeCache) ctx._domTypeCache = new Map();
  const cached = ctx._domTypeCache.get(typeName);
  if (cached !== undefined) return cached;
  let t = typeName;
  const visited = new Set();
  while (t && !visited.has(t)) {
    visited.add(t);
    if (DOM_ROOT_TYPES.has(t)) {
      ctx._domTypeCache.set(typeName, true);
      return true;
    }
    const desc = dbType(ctx.typeDB, t);
    if (!desc) break;
    t = desc.extends || null;
  }
  ctx._domTypeCache.set(typeName, false);
  return false;
}

// recordStringLiteralArgs — push a LiteralObservation for
// every concrete-string argument of a recorded call. The
// context is built from the callee description so consumers
// can filter to a specific API (e.g. "every concrete string
// passed as the first arg of fetch").
//
// Shape (LiteralObservation):
//
//   {
//     value: string,
//     context: string,          -- e.g. 'fetch/0', 'Element.setAttribute/1'
//     site: Location,
//     sinkKind: string | null,  -- from sink classification, if any
//   }
function recordStringLiteralArgs(ctx, instr, callee, thisValue, argValues, loc) {
  if (!ctx.stringLiterals) return;
  const base = instr.methodName
    ? (thisValue && thisValue.typeName
        ? thisValue.typeName + '.' + instr.methodName
        : instr.methodName)
    : (instr.calleeName || '<anonymous>');
  for (let i = 0; i < argValues.length; i++) {
    const a = argValues[i];
    if (!a || a.kind !== D.V.CONCRETE || typeof a.value !== 'string') continue;
    ctx.stringLiterals.push({
      value: a.value,
      context: base + '/' + i,
      site: loc,
      sinkKind: null,
    });
  }
}

// recordStringLiteralSetProp — SetProp analogue: if `val` is
// a concrete string, record it with context `<type>.<prop>`.
function recordStringLiteralSetProp(ctx, obj, propName, val, loc) {
  if (!ctx.stringLiterals) return;
  if (!val || val.kind !== D.V.CONCRETE || typeof val.value !== 'string') return;
  const typeName = obj && obj.typeName ? obj.typeName : '<anonymous>';
  ctx.stringLiterals.push({
    value: val.value,
    context: typeName + '.' + propName,
    site: loc,
    sinkKind: null,
  });
}

// walkCallbackArgs — interprocedural walk of callback
// arguments to registration APIs (addEventListener, setTimeout,
// setInterval, requestAnimationFrame, queueMicrotask, etc.).
//
// The TypeDB's method descriptor declares `callbackArgs: [N, ...]`
// listing argument indices that receive a function value the
// runtime will invoke later.
async function walkCallbackArgs(ctx, state, instr, thisValue, argValues, loc, callee) {
  const db = ctx.typeDB;
  if (!db) return;
  const thisVariants = thisValue ? D.disjunctVariants(thisValue) : [null];
  for (const tv of thisVariants) {
    const resolved = resolveCallDescriptor(db, instr, callee, tv, false);
    const desc = resolved && resolved.desc;
    if (!desc || !Array.isArray(desc.callbackArgs) || desc.callbackArgs.length === 0) continue;

    // Infer the typeName of the callback's first parameter
    // when the descriptor declares `callbackEventNameArg`.
    let firstParamType = null;
    let eventName = null;
    if (typeof desc.callbackEventNameArg === 'number' && db.eventMap) {
      const evNameVal = argValues[desc.callbackEventNameArg];
      if (evNameVal && evNameVal.kind === D.V.CONCRETE &&
          typeof evNameVal.value === 'string') {
        eventName = evNameVal.value;
        const mapped = dbEvent(db, eventName);
        if (mapped && dbType(db, mapped)) {
          firstParamType = mapped;
        }
      }
    }

    const handlerContext = eventName
      ? { event: eventName, registrationSite: loc, calleeName: resolved.prop || instr.methodName || instr.calleeName || null }
      : null;

    // Promise resolution (`p.then(cb)`).
    let firstParamValue = null;
    if (desc.callbackResolvesReceiver && tv) {
      if (tv.resolutionValue) {
        firstParamValue = tv.resolutionValue;
        if (!firstParamType && firstParamValue.typeName) {
          firstParamType = firstParamValue.typeName;
        }
      }
      const inner = firstParamValue ? null : (tv.innerType || null);
      if (inner && dbType(db, inner)) {
        firstParamType = inner;
        firstParamValue = D.opaque(tv.assumptionIds || [], inner, loc,
          tv.labels);
        if (tv.formula) firstParamValue = D.withFormula(firstParamValue, tv.formula);
        if (tv.sanitizedFor && tv.labels && tv.labels.size > 0) {
          firstParamValue = D.withSanitizedFor(firstParamValue, tv.sanitizedFor);
        }
        if (tv.jsonDecoded) {
          firstParamValue = Object.freeze(Object.assign({}, firstParamValue, { jsonDecoded: true }));
        }
      } else if (!firstParamValue && tv.kind !== D.V.BOTTOM) {
        firstParamValue = tv;
        if (!firstParamType && tv.typeName) firstParamType = tv.typeName;
      }
    }

    // Headers / URLSearchParams / FormData `.forEach((value, key) => ...)`:
    // supply the collection's tainted (or stored heap) value parameter.
    let skipEmptyLiveForEach = false;
    if (!firstParamValue && tv &&
        (tv.typeName === 'Headers' || tv.typeName === 'URLSearchParams' || tv.typeName === 'FormData')) {
      firstParamType = 'String';
      const srcLabel = tv.typeName === 'URLSearchParams' ? 'url'
        : (tv.typeName === 'FormData' ? 'postMessage' : 'network');
      const keyPrefix = tv.typeName === 'URLSearchParams' ? 'p:'
        : (tv.typeName === 'FormData' ? 'f:' : 'h:');
      if (tv.kind === D.V.OBJECT && tv.objId) {
        const spCell = D.overlayGet(state.heap, tv.objId);
        let joinedV = null;
        if (spCell && spCell.fields) {
          for (const k in spCell.fields) {
            if (k !== '__any__' && !k.startsWith(keyPrefix)) continue;
            const fv = spCell.fields[k];
            if (fv) joinedV = joinedV ? D.join(joinedV, fv) : fv;
          }
          if (spCell.fields.__tainted__) {
            const uv = D.opaque(tv.assumptionIds || [], 'String', loc,
              mergeLabelSets(tv.labels, Object.freeze(new Set([srcLabel]))));
            joinedV = joinedV ? D.join(joinedV, uv) : uv;
          }
        }
        if (joinedV) {
          firstParamValue = joinedV;
        } else if (spCell && spCell.fields && !spCell.fields.__tainted__) {
          skipEmptyLiveForEach = true;
        }
      }
      if (!firstParamValue && !skipEmptyLiveForEach) {
        const chainIds = tv.assumptionIds ? tv.assumptionIds.slice() : [];
        if (tv.typeName === 'URLSearchParams') {
          const a = ctx.assumptions.raise(
            sourceLabelToReason('url'),
            'URLSearchParams.forEach yields attacker-controlled query values',
            loc,
            { chain: chainIds.length > 0 ? chainIds : undefined }
          );
          chainIds.push(a.id);
          recordSourceDelivery(ctx, 'url', 'location-search', a.id);
        }
        firstParamValue = D.opaque(chainIds, 'String', loc,
          mergeLabelSets(tv.labels, Object.freeze(new Set([srcLabel]))));
      }
    }
    if (skipEmptyLiveForEach) continue;

    const extraCbArgs = (typeof desc.callbackExtraArgsFrom === 'number' &&
      argValues.length > desc.callbackExtraArgsFrom)
      ? argValues.slice(desc.callbackExtraArgsFrom)
      : null;

    const msgChanInfo = eventName === 'message' ? channelKeyForTarget(state, tv) : null;
    for (const idx of desc.callbackArgs) {
      if (typeof idx !== 'number') continue;
      const cbValue = argValues[idx];
      if (!cbValue) continue;
      let cbParamType = firstParamType;
      let cbParamVal = firstParamValue;
      if (desc.callbackRejectArg === idx) {
        cbParamVal = (tv && tv.rejectionValue) ? tv.rejectionValue : null;
        cbParamType = (cbParamVal && cbParamVal.typeName) ? cbParamVal.typeName : null;
      }
      // Typed iterable callback (`NodeList.forEach(el => ...)`):
      // prefer the receiver's selector-narrowed `innerType` before
      // falling back to generic `iteratesType` (e.g. `HTMLElement`).
      if (!cbParamType && desc.args && desc.args[idx] &&
          desc.args[idx].usesReceiverIteratesType && tv) {
        const iterType = iteratedElementTypeForValue(ctx, tv);
        if (iterType) cbParamType = iterType;
      }
      for (const v of D.disjunctVariants(cbValue)) {
        if (v && v.kind === D.V.CLOSURE && v.functionId) {
          if (msgChanInfo) {
            await registerChannelListener(ctx, state, msgChanInfo, v, loc, instr, tv);
          }
          if (eventName) {
            if (!ctx._customEventListeners) ctx._customEventListeners = new Map();
            let list = ctx._customEventListeners.get(eventName);
            if (!list) { list = []; ctx._customEventListeners.set(eventName, list); }
            if (!list.some(item => item.cb.functionId === v.functionId && item.loc === loc)) {
              list.push({ cb: v, loc, instr, thisValue: tv || null });
            }
            if (!cbParamVal && ctx._dispatchedEvents && ctx._dispatchedEvents.has(eventName)) {
              cbParamVal = ctx._dispatchedEvents.get(eventName);
              if (!cbParamType && cbParamVal && cbParamVal.typeName) {
                cbParamType = cbParamVal.typeName;
              }
            }
          }
          await walkCallback(ctx, state, v, loc, cbParamType, handlerContext, cbParamVal, extraCbArgs);
        }
      }
    }
  }
}

// walkCallback — REGISTRATION ONLY (post-fixpoint redesign).
//
// Records the callback on `ctx._registeredCallbacks` so the
// whole-program fixpoint driver (src/index.js) can re-walk it
// against the accumulated post-top heap.
// Resolve a single closure capture entry against the live caller
// state (preferring exact call-site `liveBindings[slotKey]`, then
// live enclosing call-stack `_liveSlots[slotKey]`, then creation-time
// snapshot `c.value`, and finally direct `c.outerReg` for legacy
// closures without a `slotKey`).
function resolveCaptureValue(ctx, state, instr, c) {
  if (!c || c.innerReg == null) return null;
  if (c.slotKey) {
    if (instr && instr.liveBindings && instr.liveBindings[c.slotKey] != null) {
      const live = D.getReg(state, instr.liveBindings[c.slotKey]);
      if (live && live.kind !== D.V.BOTTOM) return live;
    }
    if (ctx._liveSlots && ctx._liveSlots[c.slotKey] != null) {
      const ancestorVal = ctx._liveSlots[c.slotKey];
      if (ancestorVal && ancestorVal.kind !== D.V.BOTTOM) return ancestorVal;
    }
    if (c.value && c.value.kind !== D.V.BOTTOM) return c.value;
    if (c.outerReg != null) {
      const live = D.getReg(state, c.outerReg);
      if (live && live.kind !== D.V.BOTTOM) return live;
    }
    return null;
  }
  if (c.outerReg != null) {
    const live = D.getReg(state, c.outerReg);
    if (live && live.kind !== D.V.BOTTOM) return live;
  }
  if (c.value && c.value.kind !== D.V.BOTTOM) return c.value;
  return null;
}

// Build merged live-slot values map for a call site so nested
// helper calls inside a closure's defining function still observe
// the defining function's live mutated bindings.
function buildMergedLiveSlots(ctx, state, instr) {
  const prev = ctx._liveSlots || null;
  if (!instr || !instr.liveBindings) return prev;
  const merged = prev ? Object.assign(Object.create(null), prev) : Object.create(null);
  for (const slotKey in instr.liveBindings) {
    const reg = instr.liveBindings[slotKey];
    const v = D.getReg(state, reg);
    if (v && v.kind !== D.V.BOTTOM) merged[slotKey] = v;
  }
  return merged;
}

async function walkCallback(ctx, state, closureValue, loc, firstParamType, handlerContext,
                            firstParamValue, extraArgs) {
  const calleeFn = ctx.module.functions.find(f => f.id === closureValue.functionId);
  if (!calleeFn || !calleeFn.cfg) return;

  // Snapshot captures (preferring live slot value at registration
  // time, falling back to the closure's applyFunc-time snapshot).
  const closureCaptures = closureValue.captures || [];
  const resolvedCaptures = [];
  for (const c of closureCaptures) {
    if (!c || c.innerReg == null) continue;
    const val = resolveCaptureValue(ctx, state, ctx._currentCallInstr || null, c);
    if (val) resolvedCaptures.push({ innerReg: c.innerReg, value: val });
  }

  if (!ctx._registeredCallbacks) ctx._registeredCallbacks = [];
  const capFp = resolvedCaptures.length > 0
    ? resolvedCaptures.map(rc => rc.innerReg + '=' + D.valueFingerprint(rc.value)).join(',')
    : '';
  const extraFp = (extraArgs && extraArgs.length > 0)
    ? '|x=' + extraArgs.map(D.valueFingerprint).join(',')
    : '';
  const paramFp = (firstParamType || '') + '|' +
    (firstParamValue ? D.valueFingerprint(firstParamValue) : '') + extraFp;
  const evKey = (handlerContext && handlerContext.event) || '';
  const key = (calleeFn.id || 0) + '@' +
    (loc && loc.file ? loc.file : '') + ':' +
    (loc && loc.pos != null ? loc.pos : 0) +
    '|e=' + evKey + '|c=' + capFp + '|p=' + paramFp;
  if (!ctx._registeredCallbackKeys) ctx._registeredCallbackKeys = new Set();
  if (ctx._registeredCallbackKeys.has(key)) return;
  ctx._registeredCallbackKeys.add(key);

  ctx._registeredCallbacks.push({
    fn: calleeFn,
    resolvedCaptures,
    rawCaptures: closureCaptures,
    firstParamType,
    firstParamValue: firstParamValue || null,
    extraArgs: extraArgs || null,
    handlerContext,
    registrationLoc: loc,
    registrationPath: ctx.currentPath || null,
  });
}

function buildCallbackInitState(ctx, cb, persistedState) {
  let init = D.createStateSharingHeap(persistedState);
  for (const rc of cb.resolvedCaptures) {
    init = D.setReg(init, rc.innerReg, rc.value);
  }
  // For module-top-level captured variables initialized or updated
  // after callback registration (e.g. `addEventListener('click', fn);
  // const s = location.hash; function fn() { innerHTML = s; }`),
  // pick up the post-top register value from `persistedState`.
  if (cb.rawCaptures && cb.rawCaptures.length > 0 && persistedState) {
    for (const c of cb.rawCaptures) {
      if (!c || c.innerReg == null) continue;
      if (c.isTopSlot && c.finalOuterReg != null) {
        const postTopVal = D.getReg(persistedState, c.finalOuterReg);
        if (postTopVal && postTopVal.kind !== D.V.BOTTOM) {
          init = D.setReg(init, c.innerReg, postTopVal);
        }
      }
    }
  }
  const params = cb.fn.params || [];
  if (!ctx._calledParamAssumptions) ctx._calledParamAssumptions = new Set();
  for (let pi = 0; pi < params.length; pi++) {
    const paramReg = params[pi];
    if (cb.extraArgs && pi < cb.extraArgs.length && cb.extraArgs[pi]) {
      init = D.setReg(init, paramReg, cb.extraArgs[pi]);
      continue;
    }
    const typeName = (pi === 0 && cb.firstParamType) ? cb.firstParamType : null;
    const paramKey = cb.fn.id + ':' + paramReg;
    let aId;
    if (!ctx._calledParamAssumptions.has(paramKey)) {
      const a = ctx.assumptions.raise(
        REASONS.UI_INTERACTION,
        'callback argument is supplied by the runtime — walking with an Opaque placeholder' +
          (typeName ? ' typed as ' + typeName : ''),
        cb.registrationLoc
      );
      aId = a.id;
      ctx._calledParamAssumptions.add(paramKey);
      ctx._calledParamAssumptionIds = ctx._calledParamAssumptionIds || Object.create(null);
      ctx._calledParamAssumptionIds[paramKey] = aId;
    } else {
      aId = (ctx._calledParamAssumptionIds && ctx._calledParamAssumptionIds[paramKey]) || null;
    }
    // A known resolution value (see walkCallbackArgs) replaces
    // the opaque placeholder for the first parameter, so taint
    // carried by the promise reaches the handler body.
    if (pi === 0 && cb.firstParamValue) {
      init = D.setReg(init, paramReg, cb.firstParamValue);
      continue;
    }
    init = D.setReg(init, paramReg,
      D.opaque(aId != null ? [aId] : [], typeName, cb.registrationLoc));
  }
  if (cb.registrationPath) init = D.withPath(init, cb.registrationPath);
  return init;
}

// walkRegisteredCallback — walks one registered callback against
// a supplied persisted state, returning the callback's exit
// state (or null when recursion-guarded). Used by the fixpoint
// driver to iterate callbacks with the growing persisted heap.
async function walkRegisteredCallback(ctx, cb, persistedState) {
  if (!cb.fn || !cb.fn.cfg) return null;
  let init = buildCallbackInitState(ctx, cb, persistedState);
  const fp = buildArgsFingerprint(cb.fn, init, cb.fn.captures || [], null);
  const frame = { funcId: cb.fn.id, argsFp: fp, callSiteId: 'cb:' + cb.fn.id };
  if (D.callStackContains(init, frame)) return null;
  init = D.pushCallStack(init, frame);

  const savedPath = ctx.currentPath;
  const savedBlockId = ctx.currentBlockId;
  const savedThis = ctx._currentThisValue;
  const savedHandlerCtx = ctx._currentHandlerContext;
  ctx._currentThisValue = null;
  ctx._currentHandlerContext = cb.handlerContext || null;
  try {
    const analyse = getAnalyseFunction();
    const result = await analyse(ctx.module, cb.fn, init, ctx);
    return result;
  } finally {
    ctx.currentPath = savedPath;
    ctx.currentBlockId = savedBlockId;
    ctx._currentThisValue = savedThis;
    ctx._currentHandlerContext = savedHandlerCtx;
  }
}

// Wave 12 / Phase E: record innerHTML-family assignments so the
// DOM-conversion consumer can iterate them post-walk. Records
// every write to a property the TypeDB classifies as an 'html'
// sink — regardless of whether the value is tainted — because
// the consumer rewrites even concrete assignments into
// createElement/appendChild trees.
//
// Shape (InnerHtmlAssignment):
//   {
//     kind: 'innerHTML' | 'outerHTML' | 'insertAdjacentHTML',
//     targetType: string,          -- receiver's typeName
//     value: Value,                -- the value written
//     location: Location,          -- where the assignment sits
//     labels: string[],            -- taint labels on value
//   }
//
// `kind` is the property name. Consumers that need to
// distinguish innerHTML from outerHTML check this field.
function maybeRecordInnerHtmlAssignment(ctx, obj, propName, val, loc) {
  if (!ctx.innerHtmlAssignments) return;
  if (!ctx.typeDB || !obj || !obj.typeName) return;
  const sinkInfo = TDB.classifySinkByTypeViaDB(ctx.typeDB, obj.typeName, propName);
  if (!sinkInfo || sinkInfo.type !== 'html') return;
  const labels = val && val.labels
    ? Array.from(val.labels).sort()
    : [];
  ctx.innerHtmlAssignments.push({
    kind: propName,
    targetType: obj.typeName,
    value: val,
    location: loc,
    labels,
  });
}

async function applySetIndex(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const obj = unwrapPromiseValue(D.getReg(state, instr.object));
  const key = D.getReg(state, instr.key);
  const val = D.getReg(state, instr.value);
  if (key && key.kind === D.V.CONCRETE) {
    return await writePropCore(ctx, state, obj, String(key.value), val, loc, false);
  }
  if (key && key.kind === D.V.ONE_OF && Array.isArray(key.values) && key.values.length > 0) {
    let cur = state;
    for (const kv of key.values) {
      cur = await writePropCore(ctx, cur, obj, String(kv), val, loc, true);
    }
    return cur;
  }
  // Unresolved / interval / opaque key: raise assumption and
  // conservatively perform a weak write onto reachable heap
  // cells so taint written via `arr[idx] = h` is never dropped.
  ctx.assumptions.raise(
    REASONS.UNIMPLEMENTED,
    'computed index write with unresolved target or key — may-be lattice did not narrow the dispatch',
    loc
  );
  let cur = state;
  for (const variant of D.disjunctVariants(obj)) {
    if (!variant || variant.kind !== D.V.OBJECT) continue;
    const cell = D.overlayGet(cur.heap, variant.objId);
    if (!cell || !cell.fields) continue;
    const isArr = cell.kind === 'Array' || variant.typeName === 'Array';
    let wroteAny = false;
    if (key && key.kind === D.V.INTERVAL) {
      for (const k in cell.fields) {
        const n = Number(k);
        if (!Number.isFinite(n) || !Number.isInteger(n) || String(n) !== k) continue;
        if (n < key.lo || n > key.hi) continue;
        cur = writeHeapField(cur, variant.objId, k, D.join(cell.fields[k], val));
        wroteAny = true;
      }
      if (!wroteAny) {
        const slot = Number.isFinite(key.lo) && key.lo >= 0 ? String(Math.floor(key.lo)) : '0';
        const prev = cell.fields[slot];
        cur = writeHeapField(cur, variant.objId, slot, prev ? D.join(prev, val) : val);
      }
    } else {
      for (const k in cell.fields) {
        if (isArr && k === 'length') continue;
        cur = writeHeapField(cur, variant.objId, k, D.join(cell.fields[k], val));
        wroteAny = true;
      }
      if (!wroteAny) {
        const slot = isArr ? '0' : '__computed_write__';
        cur = writeHeapField(cur, variant.objId, slot, val);
      }
    }
  }
  return cur;
}

async function applySetGlobal(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const val = D.getReg(state, instr.value);
  const db = ctx.typeDB;
  if (db) {
    const sinkInfo = TDB.classifySinkByTypeViaDB(db, 'Window', instr.name);
    if (sinkInfo && val && val.labels && val.labels.size > 0) {
      emitTaintFlow(ctx, sinkInfo, loc, val, 'Window');
    }
    recordStringLiteralSetProp(ctx, { typeName: 'Window' }, instr.name, val, loc);
  }
  await maybeRegisterOnEventHandler(ctx, state, 'Window', instr.name, val, loc);
  return state;
}

function writeHeapField(state, objId, field, value) {
  const cell = D.overlayGet(state.heap, objId);
  const oldFields = (cell && cell.fields) || Object.create(null);
  const newFields = Object.create(null);
  for (const k in oldFields) newFields[k] = oldFields[k];
  newFields[field] = value;
  const newCell = Object.freeze({
    kind: (cell && cell.kind) || 'object',
    fields: Object.freeze(newFields),
    typeName: (cell && cell.typeName) || null,
    origin: (cell && cell.origin) || null,
  });
  if (!state._frozen) {
    state.heap.own.set(objId, newCell);
    state.heap._ver = (state.heap._ver || 0) + 1;
    return state;
  }
  const newHeap = { own: new Map([[objId, newCell]]), parent: state.heap };
  return Object.freeze({
    regs: state.regs,
    heap: newHeap,
    path: state.path || null,
    effects: state.effects,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: true,
  });
}

// --- Alloc / Func / New / Call / Cast -----------------------------------

function mergeOpaqueSourceIntoFields(ctx, state, fields, opaqueVal, loc, srcOmitVal) {
  const srcOmitStr = (srcOmitVal && srcOmitVal.kind === D.V.CONCRETE && typeof srcOmitVal.value === 'string')
    ? srcOmitVal.value
    : null;
  for (const k in fields) {
    if (k.startsWith('__') && k.endsWith('__')) continue;
    if (srcOmitStr && srcOmitStr.indexOf('\0' + k + '\0') !== -1) continue;
    const overVal = propLookupForVariant(ctx, state, opaqueVal, { propName: k }, loc);
    fields[k] = fields[k] !== undefined ? D.join(fields[k], overVal) : overVal;
  }
  const hadOpaque = !!fields.__opaqueSource__;
  if (!hadOpaque) {
    if (srcOmitStr) {
      fields.__restOmit__ = srcOmitVal;
    } else {
      delete fields.__restOmit__;
    }
  } else if (fields.__restOmit__) {
    if (srcOmitStr) {
      const prevOmit = fields.__restOmit__;
      if (prevOmit && prevOmit.kind === D.V.CONCRETE && typeof prevOmit.value === 'string') {
        const kept = [];
        for (const ok of prevOmit.value.split('\0')) {
          if (ok && srcOmitStr.indexOf('\0' + ok + '\0') !== -1) kept.push(ok);
        }
        if (kept.length > 0) {
          fields.__restOmit__ = D.concrete('\0' + kept.join('\0') + '\0', 'string', loc);
        } else {
          delete fields.__restOmit__;
        }
      } else {
        delete fields.__restOmit__;
      }
    } else {
      delete fields.__restOmit__;
    }
  }
  fields.__opaqueSource__ = hadOpaque
    ? D.join(fields.__opaqueSource__, opaqueVal)
    : opaqueVal;
  fields.__any__ = fields.__any__
    ? D.join(fields.__any__, opaqueVal)
    : opaqueVal;
}

function applyObjectSpreadIntoFields(ctx, state, fields, srcVal, metaOut, loc) {
  const unwrapped = unwrapPromiseValue(srcVal);
  const variants = D.disjunctVariants(unwrapped);
  const weak = variants.length > 1;
  for (const sv of variants) {
    if (!sv || sv.kind === D.V.BOTTOM) continue;
    if (sv.kind === D.V.OBJECT) {
      const srcCell = D.overlayGet(state.heap, sv.objId);
      if (srcCell && srcCell.fields) {
        const isArr = srcCell.kind === 'Array' || sv.typeName === 'Array';
        for (const k in srcCell.fields) {
          // Only skip non-enumerable Array `.length` and internal opaque markers (handled below).
          if (isArr && k === 'length') continue;
          if (k === '__opaqueSource__' || k === '__any__' || k === '__restOmit__') continue;
          const v = srcCell.fields[k];
          fields[k] = (weak && fields[k] !== undefined) ? D.join(fields[k], v) : v;
        }
        if (srcCell.fields.__opaqueSource__) {
          mergeOpaqueSourceIntoFields(ctx, state, fields, srcCell.fields.__opaqueSource__, loc, srcCell.fields.__restOmit__);
        }
      }
      if (sv.labels && sv.labels.size > 0) {
        metaOut.labels = mergeLabelSets(metaOut.labels, sv.labels);
      }
      if (sv.assumptionIds) {
        for (const id of sv.assumptionIds) metaOut.ids.push(id);
      }
    } else if (sv.kind === D.V.OPAQUE || sv.kind === D.V.TOP) {
      mergeOpaqueSourceIntoFields(ctx, state, fields, sv, loc);
      if (sv.labels && sv.labels.size > 0) {
        metaOut.labels = mergeLabelSets(metaOut.labels, sv.labels);
      }
      if (sv.assumptionIds) {
        for (const id of sv.assumptionIds) metaOut.ids.push(id);
      }
    }
  }
}

function collectWebPairEntries(ctx, state, val, loc) {
  if (!val) return null;
  let kind = null;
  let cell = null;
  if (val.kind === D.V.OBJECT && val.objId) {
    cell = D.overlayGet(state.heap, val.objId);
    if (cell && (cell.kind === 'URLSearchParams' || cell.kind === 'FormData' || cell.kind === 'Headers')) {
      kind = cell.kind;
    }
  } else if (val.kind === D.V.OPAQUE &&
      (val.typeName === 'URLSearchParams' || val.typeName === 'FormData' || val.typeName === 'Headers')) {
    kind = val.typeName;
  }
  if (!kind) return null;
  const prefix = kind === 'URLSearchParams' ? 'p:' : (kind === 'FormData' ? 'f:' : 'h:');
  const fallbackLabel = kind === 'URLSearchParams' ? 'url'
    : (kind === 'FormData' ? 'postMessage' : 'network');
  const entries = [];
  let hasTainted = !cell;
  if (cell && cell.fields) {
    for (const k in cell.fields) {
      if (k === '__tainted__') { hasTainted = true; continue; }
      if (k === '__any__') {
        entries.push({ key: D.opaque([], 'String', loc), val: cell.fields[k] });
        continue;
      }
      if (k.startsWith(prefix)) {
        entries.push({ key: D.concrete(k.slice(prefix.length), 'string', loc), val: cell.fields[k] });
      }
    }
  }
  const chainIds = val.assumptionIds ? val.assumptionIds.slice() : [];
  const taintedLabels = mergeLabelSets(val.labels, Object.freeze(new Set([fallbackLabel])));
  if (hasTainted && kind === 'URLSearchParams') {
    const a = ctx.assumptions.raise(
      sourceLabelToReason('url'),
      'iterating URLSearchParams yields attacker-controlled query entries',
      loc,
      { chain: chainIds.length > 0 ? chainIds : undefined }
    );
    chainIds.push(a.id);
    recordSourceDelivery(ctx, 'url', 'location-search', a.id);
  }
  return { kind, entries, hasTainted, fallbackLabel, chainIds, taintedLabels };
}

function applyAlloc(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const objId = siteObjId(ctx, state, instr, 'a');
  const fields = Object.create(null);
  const allocMeta = { labels: D.EMPTY_LABELS, ids: [] };

  if (instr.entries && instr.kind === 'Object') {
    // Exact source-order evaluation of `{ a: "safe", ...evil, [k]: v }`:
    // later spreads overwrite earlier static keys, and later static/
    // computed keys overwrite earlier spreads, matching JS semantics.
    let computedIdx = 0;
    for (const entry of instr.entries) {
      if (entry.kind === 'prop') {
        fields[entry.key] = D.getReg(state, entry.valReg);
      } else if (entry.kind === 'computed') {
        const keyVal = D.getReg(state, entry.keyReg);
        const valVal = D.getReg(state, entry.valReg);
        const keyName = (keyVal && keyVal.kind === D.V.CONCRETE)
          ? String(keyVal.value)
          : ('__computed_' + (computedIdx++) + '__');
        fields[keyName] = valVal;
      } else if (entry.kind === 'spread') {
        applyObjectSpreadIntoFields(ctx, state, fields, D.getReg(state, entry.reg), allocMeta, loc);
      }
    }
  } else {
    if (instr.fields) {
      for (const [key, reg] of instr.fields) {
        fields[key] = D.getReg(state, reg);
      }
    }
    // Object spread fallback (for manually constructed IR without `entries`):
    // apply spreads and conservatively join any overlapping static keys.
    if (instr.spreads && instr.kind === 'Object') {
      const staticFields = Object.create(null);
      for (const k in fields) staticFields[k] = fields[k];
      for (const k in fields) delete fields[k];
      for (const srcReg of instr.spreads) {
        applyObjectSpreadIntoFields(ctx, state, fields, D.getReg(state, srcReg), allocMeta, loc);
      }
      for (const k in staticFields) {
        fields[k] = fields[k] !== undefined ? D.join(fields[k], staticFields[k]) : staticFields[k];
      }
    }
    // Computed keys fallback (when `entries` is absent).
    if (instr.computed && instr.kind === 'Object') {
      for (let ci = 0; ci < instr.computed.length; ci++) {
        const pair = instr.computed[ci];
        const keyVal = D.getReg(state, pair.keyReg);
        const valVal = D.getReg(state, pair.valReg);
        let keyName = null;
        if (keyVal && keyVal.kind === D.V.CONCRETE) {
          keyName = String(keyVal.value);
        }
        if (keyName == null) keyName = '__computed_' + ci + '__';
        fields[keyName] = valVal;
      }
    }
  }

  // Object rest destructuring: copy all own fields from the
  // source that are NOT in the restOmit set, and preserve any
  // opaque/JSON-decoded source (excluding omitted keys).
  if (instr.restSource && instr.kind === 'Object') {
    const src = unwrapPromiseValue(D.getReg(state, instr.restSource));
    const omit = new Set(instr.restOmit || []);
    const variants = D.disjunctVariants(src);
    const weak = variants.length > 1;
    let hasOpaqueRest = false;
    for (const sv of variants) {
      if (sv && sv.kind === D.V.OBJECT) {
        const srcCell = D.overlayGet(state.heap, sv.objId);
        if (srcCell && srcCell.fields) {
          const isArr = srcCell.kind === 'Array' || sv.typeName === 'Array';
          for (const k in srcCell.fields) {
            if (omit.has(k) || (isArr && k === 'length')) continue;
            if (k === '__opaqueSource__' || k === '__any__' || k === '__restOmit__') continue;
            const v = srcCell.fields[k];
            fields[k] = (weak && fields[k] !== undefined) ? D.join(fields[k], v) : v;
          }
          if (srcCell.fields.__opaqueSource__) {
            hasOpaqueRest = true;
            mergeOpaqueSourceIntoFields(ctx, state, fields, srcCell.fields.__opaqueSource__, loc);
            const prevOmit = srcCell.fields.__restOmit__;
            if (prevOmit && prevOmit.kind === D.V.CONCRETE && typeof prevOmit.value === 'string') {
              for (const ok of prevOmit.value.split('\0')) {
                if (ok) omit.add(ok);
              }
            }
          }
        }
      } else if (sv && (sv.kind === D.V.OPAQUE || sv.kind === D.V.TOP)) {
        hasOpaqueRest = true;
        mergeOpaqueSourceIntoFields(ctx, state, fields, sv, loc);
      }
      if (sv && sv.labels && sv.labels.size > 0) {
        allocMeta.labels = mergeLabelSets(allocMeta.labels, sv.labels);
      }
      if (sv && sv.assumptionIds) {
        for (const id of sv.assumptionIds) allocMeta.ids.push(id);
      }
    }
    if (hasOpaqueRest && omit.size > 0) {
      fields.__restOmit__ = D.concrete('\0' + Array.from(omit).join('\0') + '\0', 'string', loc);
    }
  }

  // Array rest destructuring: copy src[restSliceFrom..length]
  // into the new array with indices starting at 0.
  if (instr.restSource && instr.kind === 'Array' && instr.restSliceFrom != null) {
    const src = unwrapPromiseValue(D.getReg(state, instr.restSource));
    const variants = D.disjunctVariants(src);
    let outIdx = 0;
    let sawObject = false;
    for (const sv of variants) {
      if (sv && sv.kind === D.V.OBJECT) {
        sawObject = true;
        const srcCell = D.overlayGet(state.heap, sv.objId);
        if (srcCell && srcCell.fields) {
          let srcLen = 0;
          const lenVal = srcCell.fields.length;
          if (lenVal && lenVal.kind === D.V.CONCRETE && typeof lenVal.value === 'number') {
            srcLen = lenVal.value;
          } else {
            const hi = highestNumericKey(srcCell.fields);
            if (hi !== null) srcLen = hi + 1;
          }
          let curIdx = 0;
          for (let j = instr.restSliceFrom; j < srcLen; j++) {
            const e = srcCell.fields[String(j)];
            if (e) {
              fields[String(curIdx)] = fields[String(curIdx)] !== undefined
                ? D.join(fields[String(curIdx)], e)
                : e;
            }
            curIdx++;
          }
          if (curIdx > outIdx) outIdx = curIdx;
        }
      } else if (sv && (sv.kind === D.V.OPAQUE || sv.kind === D.V.TOP)) {
        const elemType = iteratedElementTypeForValue(ctx, sv);
        const elemVal = D.opaque(sv.assumptionIds || [], elemType, loc, sv.labels);
        fields['0'] = fields['0'] !== undefined ? D.join(fields['0'], elemVal) : elemVal;
        if (outIdx < 1) outIdx = 1;
        if (sv.labels && sv.labels.size > 0) {
          allocMeta.labels = mergeLabelSets(allocMeta.labels, sv.labels);
        }
      }
    }
    if (sawObject || outIdx > 0) {
      fields.length = D.concrete(outIdx, 'number', loc);
    }
  }

  // Array spread: rebuild the element sequence in source-position
  // order so static elements after a spread (`[...["x", "y"], h]`)
  // shift cleanly to their runtime indices instead of being
  // overwritten by the spread's elements.
  if (instr.spreads && instr.kind === 'Array') {
    const spreadByPos = new Map();
    for (const sp of instr.spreads) spreadByPos.set(sp.position, sp.reg);
    let nominalLen = 0;
    if (fields.length && fields.length.kind === D.V.CONCRETE && typeof fields.length.value === 'number') {
      nominalLen = fields.length.value;
    } else {
      const hi = highestNumericKey(fields);
      if (hi !== null) nominalLen = hi + 1;
      for (const sp of instr.spreads) {
        if (sp.position + 1 > nominalLen) nominalLen = sp.position + 1;
      }
    }
    const rebuilt = Object.create(null);
    let outIdx = 0;
    for (let pos = 0; pos < nominalLen; pos++) {
      if (!spreadByPos.has(pos)) {
        const existing = fields[String(pos)];
        if (existing !== undefined) rebuilt[String(outIdx)] = existing;
        outIdx++;
        continue;
      }
      const srcVal = unwrapPromiseValue(D.getReg(state, spreadByPos.get(pos)));
      const srcVariants = D.disjunctVariants(srcVal);
      const webSingle = srcVariants.length === 1 ? collectWebPairEntries(ctx, state, srcVariants[0], loc) : null;
      if (webSingle) {
        for (let k = 0; k < webSingle.entries.length; k++) {
          const pair = allocArrayFromValues(
            ctx, state, instr, 'ws' + k, [webSingle.entries[k].key, webSingle.entries[k].val], 2, loc
          );
          state = pair.state;
          rebuilt[String(outIdx)] = pair.ref;
          outIdx++;
        }
        if (webSingle.hasTainted) {
          const tv = D.opaque(webSingle.chainIds, 'String', loc, webSingle.taintedLabels);
          const pair = allocArrayFromValues(ctx, state, instr, 'wst', [tv, tv], 2, loc);
          state = pair.state;
          rebuilt[String(outIdx)] = pair.ref;
          outIdx++;
        }
      } else if (srcVariants.length === 1 && srcVariants[0].kind === D.V.OBJECT) {
        const srcCell = D.overlayGet(state.heap, srcVariants[0].objId);
        if (srcCell && (srcCell.kind === 'Set' || srcCell.kind === 'Generator')) {
          const se = collectSetElements(srcCell);
          for (let k = 0; k < se.items.length; k++) {
            rebuilt[String(outIdx)] = se.items[k];
            outIdx++;
          }
        } else if (srcCell && srcCell.kind === 'Map') {
          const me = collectMapEntries(srcCell, loc);
          for (let k = 0; k < me.entries.length; k++) {
            const pair = allocArrayFromValues(
              ctx, state, instr, 'ms' + k, [me.entries[k].key, me.entries[k].val], 2, loc
            );
            state = pair.state;
            rebuilt[String(outIdx)] = pair.ref;
            outIdx++;
          }
        } else if (srcCell && srcCell.fields) {
          let sLen = 0;
          const lenVal = srcCell.fields.length;
          if (lenVal && lenVal.kind === D.V.CONCRETE && typeof lenVal.value === 'number') {
            sLen = lenVal.value;
          } else {
            const hi = highestNumericKey(srcCell.fields);
            if (hi !== null) sLen = hi + 1;
          }
          for (let k = 0; k < sLen; k++) {
            const e = srcCell.fields[String(k)];
            if (e !== undefined) rebuilt[String(outIdx)] = e;
            outIdx++;
          }
        }
      } else {
        // Multi-variant Disjunct or Opaque/Top spread source: join
        // all reachable elements / labels so taint is never dropped.
        let joinedElem = null;
        for (const sv of srcVariants) {
          const wv = collectWebPairEntries(ctx, state, sv, loc);
          if (wv) {
            let jk = null;
            let jv = null;
            for (const ent of wv.entries) {
              jk = jk ? D.join(jk, ent.key) : ent.key;
              jv = jv ? D.join(jv, ent.val) : ent.val;
            }
            if (wv.hasTainted) {
              const tv = D.opaque(wv.chainIds, 'String', loc, wv.taintedLabels);
              jk = jk ? D.join(jk, tv) : tv;
              jv = jv ? D.join(jv, tv) : tv;
            }
            if (jv) {
              const pair = allocArrayFromValues(ctx, state, instr, 'wsm', [jk || jv, jv], 2, loc);
              state = pair.state;
              joinedElem = joinedElem ? D.join(joinedElem, pair.ref) : pair.ref;
            }
          } else if (sv.kind === D.V.OBJECT) {
            const srcCell = D.overlayGet(state.heap, sv.objId);
            if (srcCell && srcCell.fields) {
              for (const k in srcCell.fields) {
                if (k === 'length') continue;
                const e = srcCell.fields[k];
                if (e) joinedElem = joinedElem ? D.join(joinedElem, e) : e;
              }
            }
          } else if (sv.kind === D.V.OPAQUE || sv.kind === D.V.TOP) {
            const elemType = iteratedElementTypeForValue(ctx, sv);
            const e = D.opaque(sv.assumptionIds || [], elemType, loc, sv.labels);
            joinedElem = joinedElem ? D.join(joinedElem, e) : e;
          } else if (sv.kind === D.V.CONCRETE && typeof sv.value === 'string') {
            for (let ci = 0; ci < sv.value.length; ci++) {
              const ch = D.concrete(sv.value[ci], 'string', loc, sv.labels);
              joinedElem = joinedElem ? D.join(joinedElem, ch) : ch;
            }
          }
        }
        if (joinedElem) {
          rebuilt[String(outIdx)] = joinedElem;
          outIdx++;
        }
      }
    }
    for (const k in fields) delete fields[k];
    for (const k in rebuilt) fields[k] = rebuilt[k];
    fields.length = D.concrete(outIdx, 'number', loc);
  }
  // For class objects (kind='Class'), the typeName is the class
  // name so instances created via `new ClassName(...)` can
  // resolve their method lookups through the TypeDB (when the
  // consumer provides one) and so applyNew can surface the
  // class name on the allocated instance.
  const cellTypeName = instr.kind === 'Class'
    ? (instr.className || null)
    : null;
  const cell = Object.freeze({
    kind: instr.kind || 'object',
    fields: Object.freeze(fields),
    typeName: cellTypeName,
    origin: loc,
  });
  const existingCell = D.overlayGet(state.heap, objId);
  const finalCell = existingCell ? D.joinObject(existingCell, cell, null, null, null, D.join) : cell;
  const refTypeName = instr.kind === 'Class' ? 'class:' + (instr.className || 'anon')
    : (instr.kind || null);
  let ref = D.objectRef(objId, refTypeName, loc, allocMeta.labels);
  if (allocMeta.ids.length > 0) ref = D.withAssumptionIds(ref, allocMeta.ids);
  if (!state._frozen) {
    state.heap.own.set(objId, finalCell);
    state.heap._ver = (state.heap._ver || 0) + 1;
    return D.setReg(state, instr.dest, ref);
  }
  const newHeap = { own: new Map([[objId, finalCell]]), parent: state.heap };
  const newState = Object.freeze({
    regs: state.regs,
    heap: newHeap,
    path: state.path || null,
    effects: state.effects,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: true,
  });
  return D.setReg(newState, instr.dest, ref);
}

function applyFunc(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const captureEntries = [];
  if (instr.captures && instr.captures.length > 0) {
    for (const c of instr.captures) {
      const outerVal = D.getReg(state, c.outerReg);
      captureEntries.push({
        innerReg: c.innerReg,
        outerReg: c.outerReg,
        slotKey: c.slotKey || null,
        finalOuterReg: c.finalOuterReg || c.outerReg || null,
        isTopSlot: !!c.isTopSlot,
        value: outerVal || null,
      });
    }
  }
  return D.setReg(state, instr.dest,
    D.closure(instr.functionId, captureEntries, loc));
}

function buildArgsFingerprint(calleeFn, calleeInit, closureCaptures, thisValue) {
  const parts = [];
  if (calleeFn.params) {
    parts.push('p=');
    for (const paramReg of calleeFn.params) {
      const v = D.getReg(calleeInit, paramReg);
      parts.push(D.valueFingerprint(v));
      parts.push(',');
    }
  }
  if (closureCaptures && closureCaptures.length > 0) {
    parts.push('|c=');
    for (const c of closureCaptures) {
      if (!c) continue;
      const v = c.innerReg != null ? D.getReg(calleeInit, c.innerReg) : null;
      parts.push(D.valueFingerprint(v));
      parts.push(',');
    }
  }
  if (thisValue) {
    parts.push('|t=');
    parts.push(D.valueFingerprint(thisValue));
  }
  parts.push('|h=');
  parts.push(heapIdentityTag(calleeInit.heap));
  return parts.join('');
}

// Assign a stable, process-unique id + in-place mutation epoch to
// each heap overlay object. Unfrozen intra-block mutations bump
// `o._ver`, so a heap write between two calls in the same basic
// block always invalidates the summary cache key.
const _heapIdMap = new WeakMap();
let _nextHeapId = 1;
function heapIdentityTag(heap) {
  if (!heap) return '0';
  let o = heap;
  while (o && o.own && o.own.size === 0 && o.parent) o = o.parent;
  if (!o) return '0';
  let id = _heapIdMap.get(o);
  if (id == null) {
    id = _nextHeapId++;
    _heapIdMap.set(o, id);
  }
  return id + ':' + (o._ver || 0);
}

// True iff `candidate` is an empty overlay chain over `base` —
// i.e. every overlay above `base` has an empty `own` map. This
// means `candidate` adds no new writes to `base` and can be
// replaced by `base` directly without loss of information.
function isEmptyOverlayOver(candidate, base) {
  let o = candidate;
  while (o && o !== base) {
    if (o.own && o.own.size > 0) return false;
    o = o.parent;
  }
  return o === base;
}

// Lexical-scope-safe fallback lookup for hoisted or free-reference
// user functions. Walks from `ctx._currentFnId` up its `parentId`
// chain to `module.top`, preventing nested functions inside
// unrelated scopes from hijacking globals or sibling calls.
function resolveUserFunctionByName(ctx, name) {
  if (!name || !ctx || !ctx.module || !ctx.module.functions) return null;
  const fns = ctx.module.functions;
  const topId = ctx.module.top ? ctx.module.top.id : null;
  const ancestors = [];
  const seen = new Set();
  let curId = ctx._currentFnId != null ? ctx._currentFnId : topId;
  while (curId != null && !seen.has(curId)) {
    seen.add(curId);
    ancestors.push(curId);
    const curFn = fns.find(f => f.id === curId);
    curId = (curFn && curFn.parentId != null) ? curFn.parentId : null;
  }
  if (topId != null && !seen.has(topId)) ancestors.push(topId);
  for (const parentId of ancestors) {
    for (const f of fns) {
      if (f.name === name && f.parentId === parentId) return f;
    }
  }
  for (const f of fns) {
    if (f.name === name && f.parentId == null && f !== ctx.module.top) return f;
  }
  return null;
}

// Unwrap chained `.bind()` wrappers (`f.bind(a, 1).bind(b, 2)(3)`).
// Outermost bind's `thisArg` wins (JS spec) and bound args prepend
// from innermost to outermost.
function unwrapBoundCall(callee, thisValue, args) {
  if (!callee || !callee.boundCall) {
    return { callee, thisValue, args };
  }
  let cur = callee;
  let boundThis = thisValue;
  let effectiveArgs = args;
  const seen = new Set();
  while (cur && cur.boundCall && !seen.has(cur.boundCall)) {
    seen.add(cur.boundCall);
    const bc = cur.boundCall;
    if (bc.args && bc.args.length > 0) {
      effectiveArgs = bc.args.concat(effectiveArgs);
    }
    boundThis = bc.thisArg;
    cur = bc.target;
  }
  return { callee: cur, thisValue: boundThis, args: effectiveArgs };
}

function wrapPromiseValue(val, loc, rejVal) {
  if (!val && rejVal) {
    const wrapped = D.opaque(rejVal.assumptionIds || [], 'Promise', loc);
    return Object.freeze(Object.assign({}, wrapped, { rejectionValue: rejVal }));
  }
  const v = val || D.concrete(undefined, undefined, loc);
  if (v.typeName === 'Promise' && (v.resolutionValue || v.rejectionValue || v.innerType)) {
    if (rejVal) {
      const nextRej = v.rejectionValue ? D.join(v.rejectionValue, rejVal) : rejVal;
      return Object.freeze(Object.assign({}, v, { rejectionValue: nextRej }));
    }
    return v;
  }
  let wrapped = D.opaque(v.assumptionIds || [], 'Promise', loc, v.labels);
  if (v.formula) wrapped = D.withFormula(wrapped, v.formula);
  if (v.sanitizedFor && v.labels && v.labels.size > 0) {
    wrapped = D.withSanitizedFor(wrapped, v.sanitizedFor);
  }
  const extra = { resolutionValue: v };
  if (rejVal) extra.rejectionValue = rejVal;
  return Object.freeze(Object.assign({}, wrapped, extra));
}

function replaceHeapCell(state, objId, cell, weak) {
  if (weak) return writeHeapCell(state, objId, cell);
  if (!state._frozen) {
    state.heap.own.set(objId, cell);
    state.heap._ver = (state.heap._ver || 0) + 1;
    return state;
  }
  const newHeap = { own: new Map([[objId, cell]]), parent: state.heap };
  return Object.freeze({
    regs: state.regs,
    heap: newHeap,
    path: state.path || null,
    effects: state.effects,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _frozen: true,
  });
}




// Walk a resolved user function with the given `thisValue` and
// expanded `effectiveArgs`, returning `{ state, value }`.
async function invokeUserFunction(ctx, state, instr, calleeVariant, calleeFn, thisValue, effectiveArgs, loc) {
  let calleeInit = D.createStateSharingHeap(state);
  // Interprocedural path-sensitivity (Phase D / Wave 11):
  // seed the callee's initial `path` with the caller's
  // current `path`. As the callee branches, every split
  // refines this by conjoining the local branch formula, so
  // any sink fired anywhere inside the callee carries the
  // FULL path from the outermost function entry down to the
  // sink — including all caller-side branches. Without this
  // seeding, the callee analyses under an empty `path` and
  // the Z3 refutation layer cannot use caller-side
  // constraints to prove infeasibility.
  const callerPath = ctx.currentPath || null;
  if (callerPath) {
    calleeInit = D.withPath(calleeInit, callerPath);
  }
  // Closure captures: bind each captured register in the
  // callee's init state. We prefer the caller's CURRENT
  // state over the applyFunc-time snapshot:
  //
  //   * If the caller's state has a value for the capture's
  //     outerReg, use it. This gives correct semantics when
  //     the outer variable was reassigned between closure
  //     creation and the current call (the closure sees the
  //     latest value, matching JS live-environment
  //     semantics).
  //
  //   * Otherwise, fall back to the applyFunc-time snapshot.
  //     This is what ESCAPED closures need: the closure was
  //     returned from an outer function whose state is no
  //     longer available, so the snapshot is the only record
  //     of the captured value.
  //
  // The fixup pass at IR build time ensures outerReg is
  // the register the declaring function bound LAST for the
  // name — so when we check caller state, we check the
  // latest register.
  const closureCaptures = (calleeVariant && calleeVariant.captures) || [];
  for (const c of closureCaptures) {
    if (!c || c.innerReg == null) continue;
    const val = resolveCaptureValue(ctx, state, instr, c);
    if (val) {
      calleeInit = D.setReg(calleeInit, c.innerReg, val);
    }
  }
  // Named FunctionExpression self-reference register.
  if (calleeFn.selfReg != null && calleeVariant) {
    calleeInit = D.setReg(calleeInit, calleeFn.selfReg, calleeVariant);
  }
  // Lexical `this` register (captured by nested arrow functions).
  if (calleeFn.thisReg != null) {
    calleeInit = D.setReg(calleeInit, calleeFn.thisReg, thisValue || D.opaque([], null, loc));
  }
  const restIdx = calleeFn.restParamIndex != null ? calleeFn.restParamIndex : -1;
  const normalParamCount = restIdx >= 0 ? restIdx : calleeFn.params.length;
  for (let i = 0; i < normalParamCount && i < calleeFn.params.length; i++) {
    const paramReg = calleeFn.params[i];
    const argValue = effectiveArgs[i] || D.concrete(undefined, undefined, loc);
    calleeInit = D.setReg(calleeInit, paramReg, argValue);
  }
  if (restIdx >= 0 && restIdx < calleeFn.params.length) {
    // Collect the remaining args into a fresh Array object.
    const restParamReg = calleeFn.params[restIdx];
    const tailArgs = effectiveArgs.slice(restIdx);
    const restObj = allocRestArray(ctx, state, instr, tailArgs, loc);
    calleeInit = writeHeapCell(calleeInit, restObj.objId, restObj.cell);
    calleeInit = D.setReg(calleeInit, restParamReg, restObj.ref);
  }

  const mergedLiveSlots = buildMergedLiveSlots(ctx, state, instr);
  let liveSlotsKey = '';
  if (mergedLiveSlots) {
    const ks = Object.keys(mergedLiveSlots).sort();
    if (ks.length > 0) {
      liveSlotsKey = ks.map(k => k + '=' + D.valueFingerprint(mergedLiveSlots[k])).join(',');
    }
  }

  const argsFingerprint = buildArgsFingerprint(calleeFn, calleeInit, closureCaptures, thisValue);
  const recursionFrame = { funcId: calleeFn.id, argsFp: argsFingerprint, callSiteId: instr._id };
  if (D.callStackContains(state, recursionFrame)) {
    const a = ctx.assumptions.raise(
      REASONS.UNIMPLEMENTED,
      'recursive call to `' + (calleeFn.name || calleeFn.id) +
        '` with the same argument fingerprint already on the call stack — return value conservatively inherits all argument labels',
      loc
    );
    const reached = collectReachableHeapTaint(state, thisValue ? [thisValue, ...effectiveArgs] : effectiveArgs);
    const recChain = [a.id, ...reached.chainIds];
    return { state, value: D.opaque(recChain, null, loc, reached.labels) };
  }

  // --- C3 (D7): state-correlated function summary cache ---
  const cacheAllowed = !calleeFn.isGenerator &&
    (ctx.accept == null || ctx.accept.has(REASONS.SUMMARY_REUSED));
  if (!calleeFn._summaryCache) calleeFn._summaryCache = new Map();
  const pathKey = ctx.currentPath ? ctx.currentPath.expr : '';
  const handlerKey = ctx._currentHandlerContext ? (ctx._currentHandlerContext.event || '') : '';
  const cacheKey = 'b=' + calleeFn.id + '|a=' + argsFingerprint + '|p=' + pathKey + '|e=' + handlerKey + '|s=' + liveSlotsKey;
  let calleeResult = cacheAllowed
    ? (calleeFn._summaryCache.get(cacheKey) || null)
    : null;
  let cacheHit = !!calleeResult;
  if (cacheHit) {
    ctx.assumptions.raise(
      REASONS.SUMMARY_REUSED,
      'call to `' + (calleeFn.name || calleeFn.id) + '` replayed from summary cache instead of walking fresh',
      loc
    );
  }

  calleeInit = D.pushCallStack(calleeInit, recursionFrame);

  const savedPath = ctx.currentPath;
  const savedBlockId = ctx.currentBlockId;
  const savedThis = ctx._currentThisValue;
  const savedLiveSlots = ctx._liveSlots;
  const savedEffArgs = ctx._currentEffectiveArgs;
  const savedGenYields = ctx._currentGeneratorYields;
  const genYieldBag = calleeFn.isGenerator ? { items: [], exact: true } : null;
  if (!cacheHit) {
    ctx._currentThisValue = thisValue || null;
    ctx._liveSlots = mergedLiveSlots;
    ctx._currentEffectiveArgs = effectiveArgs;
    if (calleeFn.isGenerator) ctx._currentGeneratorYields = genYieldBag;
    const flowsBefore = ctx.taintFlows ? ctx.taintFlows.length : 0;
    const cbsBefore = ctx._registeredCallbacks ? ctx._registeredCallbacks.length : 0;
    try {
      const analyse = getAnalyseFunction();
      calleeResult = await analyse(ctx.module, calleeFn, calleeInit, ctx);
    } finally {
      ctx.currentPath = savedPath;
      ctx.currentBlockId = savedBlockId;
      ctx._currentThisValue = savedThis;
      ctx._liveSlots = savedLiveSlots;
      ctx._currentEffectiveArgs = savedEffArgs;
      ctx._currentGeneratorYields = savedGenYields;
    }
    const flowsAfter = ctx.taintFlows ? ctx.taintFlows.length : 0;
    const cbsAfter = ctx._registeredCallbacks ? ctx._registeredCallbacks.length : 0;
    if (cacheAllowed && calleeResult && calleeResult.exitState &&
        isEmptyOverlayOver(calleeResult.exitState.heap, state.heap) &&
        (!calleeResult.thrownHeap || isEmptyOverlayOver(calleeResult.thrownHeap, state.heap)) &&
        flowsAfter === flowsBefore && cbsAfter === cbsBefore) {
      calleeFn._summaryCache.set(cacheKey, {
        exitState: calleeResult.exitState,
        thrownValue: calleeResult.thrownValue || null,
        thrownHeap: null,
      });
    }
  }
  // Adopt the callee's heap writes so method-body side
  // effects on `this` are visible to the caller. We only
  // replace the heap if the callee actually wrote something
  // — if the callee's exit heap is an empty overlay whose
  // parent is the caller's original heap, there are no new
  // writes and we keep the caller's heap reference unchanged
  // (critical for the C3 cache: the next call with the same
  // inputs needs the same heap identity to hit the cache).
  if (calleeResult && calleeResult.exitState) {
    const calleeExitHeap = calleeResult.exitState.heap;
    if (!isEmptyOverlayOver(calleeExitHeap, state.heap)) {
      state = D.withHeap(state, calleeExitHeap);
    }
  }
  if (calleeResult && calleeResult.thrownHeap &&
      !isEmptyOverlayOver(calleeResult.thrownHeap, state.heap)) {
    const mergedHeap = D.joinStates(
      D.withHeap(D.createState(), state.heap),
      D.withHeap(D.createState(), calleeResult.thrownHeap)
    ).heap;
    state = D.withHeap(state, mergedHeap);
  }

  // Generator functions return an iterable Generator object carrying all
  // yielded (and `yield*`-delegated) values.
  if (calleeFn.isGenerator) {
    const genId = siteObjId(ctx, state, instr, 'gen');
    const gFields = Object.create(null);
    const items = genYieldBag ? genYieldBag.items : [];
    for (let i = 0; i < items.length; i++) {
      gFields[String(i)] = items[i];
    }
    if (genYieldBag && !genYieldBag.exact) {
      gFields.__widened__ = D.concrete(true, 'boolean', loc);
    }
    const genCell = Object.freeze({
      kind: 'Generator',
      fields: Object.freeze(gFields),
      typeName: 'Generator',
      origin: loc,
    });
    state = writeHeapCell(state, genId, genCell);
    return { state, value: D.objectRef(genId, 'Generator', loc) };
  }

  // Pull the return value from the callee's exit state.
  // `fn.returns` is the list of registers that flow into
  // explicit `return` statements; their values from the
  // exit state are joined to produce the call's result.
  // If the function has no explicit returns (only the
  // implicit `return undefined`), fn.returns may be empty
  // or contain the synthesized undef register — either way,
  // we fall back to `undefined`.
  let returnValue = (calleeResult && calleeResult.returnValue) || null;
  if (!returnValue && calleeFn.returns && calleeFn.returns.length > 0 && calleeResult.exitState) {
    for (const retReg of calleeFn.returns) {
      const v = D.getReg(calleeResult.exitState, retReg);
      if (v) {
        returnValue = returnValue ? D.join(returnValue, v) : v;
      }
    }
  }
  const thrownValue = (calleeResult && calleeResult.thrownValue) || null;
  // An async function returns a Promise: `resolutionValue` carries what
  // the body returned and `rejectionValue` carries any uncaught `throw`.
  // A synchronous function propagates its uncaught `thrownValue` into
  // `__pendingThrown__` so an enclosing try/catch handler binds it.
  if (calleeFn.isAsync && (returnValue || thrownValue)) {
    returnValue = wrapPromiseValue(returnValue, loc, thrownValue);
  } else if (!calleeFn.isAsync && thrownValue && thrownValue.kind !== D.V.BOTTOM) {
    const prevThrown = D.getReg(state, '__pendingThrown__');
    const nextThrown = (prevThrown && prevThrown.kind !== D.V.BOTTOM)
      ? D.join(prevThrown, thrownValue)
      : thrownValue;
    state = D.setReg(state, '__pendingThrown__', nextThrown);
  }
  if (!returnValue) {
    returnValue = D.concrete(undefined, undefined, loc);
  }
  return { state, value: returnValue };
}

// Invoke a dynamic callee Value (used by Function.prototype.call/apply,
// Array higher-order methods, Promise.then chaining, and Disjunct
// callee fan-out). Returns `{ state, value }`.
async function invokeCalleeValue(ctx, state, instr, calleeVal, thisVal, args, loc) {
  const unwrapped = unwrapPromiseValue(calleeVal);
  if (!unwrapped || unwrapped.kind === D.V.BOTTOM) {
    return { state, value: D.concrete(undefined, undefined, loc) };
  }
  if (unwrapped.kind === D.V.DISJUNCT) {
    let outState = null;
    let outVal = null;
    for (const variant of unwrapped.variants) {
      const r = await invokeCalleeValue(ctx, state, instr, variant, thisVal, args, loc);
      outState = outState ? D.joinStates(outState, r.state) : r.state;
      outVal = outVal ? D.join(outVal, r.value) : r.value;
    }
    return {
      state: outState || state,
      value: outVal || D.concrete(undefined, undefined, loc),
    };
  }
  const bound = unwrapBoundCall(unwrapped, thisVal, args);
  const effCallee = bound.callee;
  const effThis = bound.thisValue;
  const effArgs = bound.args;
  if (effCallee && effCallee._promiseResolveToken && ctx._promiseResolveBoxes) {
    const box = ctx._promiseResolveBoxes.get(effCallee._promiseResolveToken);
    if (box) {
      const rv = effArgs[0] || D.concrete(undefined, undefined, loc);
      box.value = box.value ? D.join(box.value, rv) : rv;
    }
    return { state, value: D.concrete(undefined, undefined, loc) };
  }
  if (effCallee && effCallee._promiseRejectToken && ctx._promiseResolveBoxes) {
    const box = ctx._promiseResolveBoxes.get(effCallee._promiseRejectToken);
    if (box) {
      const rj = effArgs[0] || D.concrete(undefined, undefined, loc);
      box.rejected = box.rejected ? D.join(box.rejected, rj) : rj;
    }
    return { state, value: D.concrete(undefined, undefined, loc) };
  }
  const syntheticInstr = {
    _id: instr._id,
    calleeName: null,
    methodName: null,
    args: [],
    spreadAt: null,
  };
  maybeEmitSinkFlowForCall(ctx, syntheticInstr, effThis, effArgs, loc, effCallee, false);

  if (effCallee && effCallee.kind === D.V.CLOSURE && effCallee.functionId) {
    const fn = ctx.module.functions.find(f => f.id === effCallee.functionId);
    if (fn && fn.cfg) {
      return await invokeUserFunction(ctx, state, instr, effCallee, fn, effThis, effArgs, loc);
    }
  }
  const tdbRes = resolveCallReturnViaDB(ctx, state, syntheticInstr, effThis, effArgs, loc, effCallee, false);
  if (tdbRes) {
    const nextState = applyCallWrites(ctx, state, effThis, effArgs, tdbRes.desc, loc);
    return { state: nextState, value: tdbRes.value };
  }
  const reached = collectReachableHeapTaint(state, effThis ? [effThis, ...effArgs] : effArgs);
  return { state, value: D.opaque(reached.chainIds, null, loc, reached.labels) };
}




async function applyCall(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  let callee = unwrapPromiseValue(D.getReg(state, instr.callee));
  const rawArgValues = instr.args.map(r => D.getReg(state, r));
  let effectiveArgs = expandSpreadArgs(state, rawArgValues, instr.spreadAt, loc);
  const isPromiseMethod = !!(instr.methodName && PROMISE_METHODS.has(instr.methodName));
  let thisValue = instr.thisArg ? D.getReg(state, instr.thisArg) : null;
  if (thisValue && !isPromiseMethod) {
    thisValue = unwrapPromiseValue(thisValue);
  }

  // Unwrap `.bind()` wrappers for single-variant callees so sink
  // classification, callbacks, and user calls see bound args/this.
  if (callee && callee.boundCall) {
    const bound = unwrapBoundCall(callee, thisValue, effectiveArgs);
    callee = bound.callee;
    thisValue = bound.thisValue;
    effectiveArgs = bound.args;
  }

  // Synthetic `resolve(val)` / `reject(err)` tokens created by
  // `new Promise(executor)` or `Promise.withResolvers()`.
  if (callee && callee._promiseResolveToken && ctx._promiseResolveBoxes) {
    const box = ctx._promiseResolveBoxes.get(callee._promiseResolveToken);
    if (box) {
      const rv = effectiveArgs[0] || D.concrete(undefined, undefined, loc);
      box.value = box.value ? D.join(box.value, rv) : rv;
      if (box.onFulfilled && box.onFulfilled.length > 0) {
        const vfp = D.valueFingerprint(box.value);
        for (let wi = 0; wi < box.onFulfilled.length; wi++) {
          const w = box.onFulfilled[wi];
          const fireKey = 'F:' + wi + ':' + vfp;
          if (box.fired.has(fireKey)) continue;
          box.fired.add(fireKey);
          const r = await invokeCalleeValue(
            ctx, state, w.instr || instr, w.cb,
            D.concrete(undefined, undefined, w.loc || loc), [box.value], w.loc || loc
          );
          state = r.state;
        }
      }
    }
    return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
  }
  if (callee && callee._promiseRejectToken && ctx._promiseResolveBoxes) {
    const box = ctx._promiseResolveBoxes.get(callee._promiseRejectToken);
    if (box) {
      const rj = effectiveArgs[0] || D.concrete(undefined, undefined, loc);
      box.rejected = box.rejected ? D.join(box.rejected, rj) : rj;
      if (box.onRejected && box.onRejected.length > 0) {
        const vfp = D.valueFingerprint(box.rejected);
        for (let wi = 0; wi < box.onRejected.length; wi++) {
          const w = box.onRejected[wi];
          const fireKey = 'R:' + wi + ':' + vfp;
          if (box.fired.has(fireKey)) continue;
          box.fired.add(fireKey);
          const r = await invokeCalleeValue(
            ctx, state, w.instr || instr, w.cb,
            D.concrete(undefined, undefined, w.loc || loc), [box.rejected], w.loc || loc
          );
          state = r.state;
        }
      }
    }
    return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
  }

  // Bare Error(...) / TypeError(...) / AggregateError(...) calls without `new`.
  if (callee && callee.globalName && ERROR_CTORS.has(callee.globalName)) {
    const errRes = buildErrorObject(ctx, state, instr, callee.globalName, effectiveArgs, loc);
    return D.setReg(errRes.state, instr.dest, errRes.value);
  }

  // Wave 12b: record every call site on the trace. Consumers
  // (fetch-trace, csp-derive, dom-convert) filter this array
  // via query.calls to find what they care about. The record
  // shape is generic, not consumer-specific.
  recordCallSite(ctx, instr, callee, thisValue, effectiveArgs, loc, state);
  // DOM mutation recording: if the call is a method on a
  // DOM-typed receiver, treat it as a DOM mutation observation.
  // This covers setAttribute / appendChild / replaceChildren /
  // insertBefore / removeChild / style.setProperty /
  // classList.add / addEventListener / etc. — every consumer
  // that wants to rewrite or inventory DOM calls reads from
  // trace.domMutations.
  recordDomMutation(ctx, instr, thisValue, effectiveArgs, loc);
  // String-literal argument recording: if any argument is a
  // concrete string, record it on trace.stringLiterals with
  // the call's context (callee name + arg index). CSP-derive
  // reads this to find concrete origins for script-src /
  // img-src / connect-src / frame-src; fetch-trace reads it
  // to find hardcoded endpoint URLs.
  recordStringLiteralArgs(ctx, instr, callee, thisValue, effectiveArgs, loc);

  // Wave 12c7: interprocedural callback walking. Some APIs
  // take a function argument that the runtime invokes later
  // (addEventListener, setTimeout, setInterval, Promise.then,
  // MutationObserver, etc.). Without walking the callback
  // body, sinks inside it are invisible to the engine — the
  // dom-convert consumer can't rewrite a `document.write`
  // inside an `addEventListener('message', ...)` handler,
  // and csp-derive can't see `fetch()` inside a setTimeout
  // callback.
  //
  // The TypeDB declares which args are callbacks via
  // `callbackArgs: [N, ...]`. We look up the descriptor the
  // same way maybeEmitSinkFlowForCall does, then for each
  // callback index resolve the arg to a Closure Value and
  // walk its body with a synthetic initial state. Sinks fired
  // inside land in ctx.taintFlows / ctx.calls / etc. just
  // like any other walked function.
  const savedCallInstr = ctx._currentCallInstr;
  ctx._currentCallInstr = instr;
  try {
    await walkCallbackArgs(ctx, state, instr, thisValue, effectiveArgs, loc, callee);
  } finally {
    ctx._currentCallInstr = savedCallInstr;
  }

  // --- Sink classification for the call site ---
  //
  // Fans out across both Disjunct receivers (`(anchor|iframe).method()`)
  // and Disjunct callees (`[eval, safeFn][i](x)`).
  if (thisValue && thisValue.kind === D.V.DISJUNCT) {
    for (const thisVariant of thisValue.variants) {
      maybeEmitSinkFlowForCall(ctx, instr, thisVariant, effectiveArgs, loc, callee, false);
    }
  } else {
    maybeEmitSinkFlowForCall(ctx, instr, thisValue, effectiveArgs, loc, callee, false);
  }

  if (ctx.onCall) {
    // If the consumer's onCall hook throws, the exception
    // propagates — it is a visible consumer bug, not a silent
    // precision issue. Analyses that want fault tolerance
    // should handle errors inside their own hook.
    const result = ctx.onCall(
      callee, effectiveArgs, thisValue, state, loc, instr
    );
    if (result) return D.setReg(result.state || state, instr.dest, result.value);
  }

  // --- Builtin JS methods & statics ---
  const builtinRes = await applyBuiltinMethodCall(
    ctx, state, instr, thisValue, effectiveArgs, loc, callee
  );
  if (builtinRes) {
    return D.setReg(builtinRes.state, instr.dest, builtinRes.value);
  }

  // --- Disjunct callee fan-out (`[f1, f2][i](x)`, `(c ? f1 : f2)(x)`) ---
  if (callee && callee.kind === D.V.DISJUNCT) {
    const r = await invokeCalleeValue(ctx, state, instr, callee, thisValue, effectiveArgs, loc);
    return D.setReg(r.state, instr.dest, r.value);
  }

  // --- Phase C1: walk user function calls ---
  //
  // If the callee resolves to a Closure pointing to a user
  // function in this module, walk that function with the
  // caller's argument values bound to its params. The callee's
  // exit state's return value becomes this call's result.
  //
  // Cycle detection: per D7, the callee's initial state
  // carries a `callStack` list of `(funcId, argsFp)` frames.
  // `D.callStackContains(state, frame)` checks whether this
  // exact (body, args) pair is already on the chain — if so
  // we fall through to the recursion fallback below. Different
  // arg fingerprints for the same body proceed (state-level
  // check, not a ctx-level Set).
  //
  // Sinks fired inside the callee already get appended to
  // ctx.taintFlows because the callee shares ctx with the
  // caller. The callee's per-block path conditions are local
  // to its analysis run; the caller's pathCond at the call
  // site is restored by the worklist's prevPathCond stash
  // when this applyCall returns.
  let calleeFn = null;
  if (callee && callee.kind === D.V.CLOSURE && callee.functionId) {
    calleeFn = ctx.module.functions.find(f => f.id === callee.functionId);
  } else if (
    instr.calleeName &&
    (!callee || callee.kind === D.V.BOTTOM ||
     (callee.kind === D.V.OPAQUE && !callee.typeName && !callee.boundMethod))
  ) {
    // Hoisted-forward-reference or untyped free-reference case:
    // resolve strictly along the lexical ancestor chain so a
    // nested function inside an unrelated scope can never
    // hijack a typed TypeDB global or sibling call.
    calleeFn = resolveUserFunctionByName(ctx, instr.calleeName);
  }
  if (calleeFn && calleeFn.cfg) {
    const r = await invokeUserFunction(ctx, state, instr, callee, calleeFn, thisValue, effectiveArgs, loc);
    return D.setReg(r.state, instr.dest, r.value);
  }

  // --- TypeDB return-type resolution (G3) ---
  //
  // Before falling through to a typeless opaque, see if the
  // TypeDB can tell us the return type and source/label
  // semantics of this call. The IR attached `methodName` /
  // `calleeName` hints at lowering time; we use those to find
  // the descriptor and then `resolveReturnType` to compute the
  // return type (handling the dynamic `{ fromArg, map, default }`
  // form for createElement-style APIs).
  //
  // Three flow paths from the receiver and arguments:
  //
  //   1. The descriptor has `source: 'X'` — the return value
  //      itself is a labeled source (e.g. `decodeURIComponent`
  //      doesn't have this but `crypto.randomUUID` could).
  //      Raise the matching assumption and tag the return.
  //
  //   2. The descriptor has `preservesLabelsFromReceiver: true`
  //      — the return inherits all labels from the receiver
  //      (e.g. `String.prototype.slice` preserves taint).
  //
  //   3. The descriptor has `preservesLabelsFromArg: N` — the
  //      return inherits labels from a specific argument
  //      (e.g. `decodeURIComponent(arg0)` preserves arg0's
  //      labels).
  //
  // The default behaviour (no `preserves*` field) is to NOT
  // inherit argument or receiver labels. This is the standard
  // "function call narrows taint" semantics — pure functions
  // like `parseInt` don't propagate labels even though their
  // arg is tainted. The TypeDB's `sanitizer: true` flag (handled
  // in G5) makes this explicit.
  // Fan out TypeDB resolution across receiver variants. For a
  // Disjunct receiver, each variant has its own typeName and
  // may resolve to a different method descriptor (different
  // return type, different source label, different
  // preservesLabelsFrom* flags). The per-variant return values
  // are combined back into a Disjunct so the per-path type
  // information survives the call.
  let tdbResult = null;
  let tdbDesc = null;
  if (thisValue && thisValue.kind === D.V.DISJUNCT) {
    const perVariantResults = [];
    const perVariantDescs = [];
    for (const thisVariant of thisValue.variants) {
      const r = resolveCallReturnViaDB(ctx, state, instr, thisVariant, effectiveArgs, loc, callee, false);
      if (r) {
        perVariantResults.push(r.value);
        perVariantDescs.push(r.desc);
      }
    }
    if (perVariantResults.length > 0) {
      tdbResult = perVariantResults.length === 1
        ? perVariantResults[0]
        : D.disjunct(perVariantResults, loc);
      // Writes from disjunct variants: apply each variant's
      // writes to the state. Soundness over-approximates — a
      // variant whose runtime path isn't actually taken still
      // contributes its writes. This matches how the engine
      // handles other per-variant effects.
      for (const d of perVariantDescs) {
        state = applyCallWrites(ctx, state, thisValue, effectiveArgs, d, loc);
      }
    }
  } else {
    const r = resolveCallReturnViaDB(ctx, state, instr, thisValue, effectiveArgs, loc, callee, false);
    if (r) {
      tdbResult = r.value;
      tdbDesc = r.desc;
    }
  }
  if (tdbResult) {
    if (tdbDesc) {
      state = applyCallWrites(ctx, state, thisValue, effectiveArgs, tdbDesc, loc);
    }
    return D.setReg(state, instr.dest, tdbResult);
  }
  // Fallback: truly unresolved callee. We don't know what the
  // function does, so the conservative SOUND behavior is to
  // assume any argument's (and reachable heap field's) labels
  // could flow to the return value AND any argument's assumption
  // chain could carry forward. A user function that wraps a
  // tainted input and returns it would otherwise silently
  // launder the taint — which is the opposite of sound.
  //
  // This is over-approximation: pure functions (which most
  // wrappers AREN'T) get reported with spurious labels. The
  // fix is interprocedural analysis (Phase C): once we walk
  // the callee's body and compute its actual return-label
  // semantics, the over-approximation is replaced with the
  // true answer.
  //
  // The receiver's labels (this) are also carried over since
  // method calls on a tainted receiver can produce a tainted
  // result through any path the method takes.
  const reached = collectReachableHeapTaint(
    state, thisValue ? [thisValue, ...effectiveArgs] : effectiveArgs
  );
  const conservativeLabels = reached.labels;
  const conservativeChain = reached.chainIds.slice();
  const a = ctx.assumptions.raise(
    REASONS.OPAQUE_CALL,
    'call to unresolved or unanalysed callee — return value conservatively inherits all argument labels',
    loc,
    { chain: conservativeChain.length > 0 ? conservativeChain : undefined }
  );
  conservativeChain.push(a.id);
  return D.setReg(state, instr.dest,
    D.opaque(conservativeChain, null, loc, conservativeLabels));
}




// --- Resolve a call's return value via the TypeDB ------------------------
//
// Returns a Value (the typed return) or null if the callee
// cannot be resolved. The Value is an Opaque tagged with the
// return type name, any propagated labels, and (when the TypeDB
// descriptor carries an `smtOp` the engine can translate) an
// SMT formula derived from the receiver and argument formulas.
function resolveCallReturnViaDB(ctx, state, instr, thisValue, argValues, loc, callee, isConstruct) {
  const db = ctx.typeDB;
  if (!db) return null;

  // Resolve the descriptor — same logic as the sink classifier.
  const resolved = resolveCallDescriptor(db, instr, callee, thisValue, !!isConstruct);
  if (!resolved) return null;
  const desc = resolved.desc;

  // Compute the return type. Concrete-string args feed
  // dynamic `fromArg` mappings so `createElement('iframe')`
  // returns `HTMLIFrameElement` not the default `HTMLElement`.
  const argStrings = argValues.map(v => {
    if (v && v.kind === D.V.CONCRETE && typeof v.value === 'string') return v.value;
    return null;
  });
  let returnType = TDB.resolveReturnType(desc, argStrings);

  // Selector, HTML-schema, & tag-name narrowing for DOM queries:
  //   - `querySelector("a")` / `querySelector("#preview")` / `el.closest("form")`
  //   - `getElementById("preview")` / `getElementById("avatar")` via project HTML index
  //   - `querySelectorAll("iframe")` / `getElementsByClassName("nav")` / `getElementsByName("login")`
  //   - `getElementsByTagName("script")` -> `HTMLCollection` with `innerType: 'HTMLScriptElement'`
  //   - `nodeList.item(0)` -> receiver's `innerType`
  const callName = resolved.prop || instr.methodName || instr.calleeName || '';
  const domIdx = ctx.htmlDomIndex || null;
  let multiReturnTypes = null;
  let inferredInnerTypes = null;
  if ((callName === 'querySelector' || callName === 'closest') &&
      returnType === 'HTMLElement' && argStrings[0]) {
    const selTypes = resolveSelectorElementTypes(db, argStrings[0], domIdx);
    if (selTypes.length === 1) {
      returnType = selTypes[0];
    } else if (selTypes.length > 1) {
      multiReturnTypes = selTypes;
    }
  } else if (callName === 'getElementById' && returnType === 'HTMLElement' &&
      argStrings[0] && domIdx && domIdx.byId) {
    const tagSet = domIdx.byId.get(argStrings[0]);
    const idTypes = resolveDomIndexTagSet(db, tagSet);
    if (idTypes.length === 1) returnType = idTypes[0];
    else if (idTypes.length > 1) multiReturnTypes = idTypes;
  } else if (callName === 'querySelectorAll' && returnType === 'NodeList' && argStrings[0]) {
    const selTypes = resolveSelectorElementTypes(db, argStrings[0], domIdx);
    if (selTypes.length > 0) inferredInnerTypes = selTypes;
  } else if (callName === 'getElementsByClassName' && returnType === 'HTMLCollection' &&
      argStrings[0] && domIdx && domIdx.byClass) {
    const classes = argStrings[0].trim().split(/\s+/).filter(Boolean);
    const sets = [];
    for (const cls of classes) {
      const ts = domIdx.byClass.get(cls);
      if (ts && ts.size > 0) sets.push(ts);
    }
    if (sets.length > 0) {
      const clsTypes = resolveDomIndexTagSet(db, intersectTagSets(sets));
      if (clsTypes.some(t => t !== 'HTMLElement')) inferredInnerTypes = clsTypes;
    }
  } else if (callName === 'getElementsByName' && returnType === 'NodeList' &&
      argStrings[0] && domIdx && domIdx.byName) {
    const tagSet = domIdx.byName.get(argStrings[0]);
    const nameTypes = resolveDomIndexTagSet(db, tagSet);
    if (nameTypes.some(t => t !== 'HTMLElement')) inferredInnerTypes = nameTypes;
  } else if ((callName === 'getElementsByTagName' || callName === 'getElementsByTagNameNS') &&
      returnType === 'HTMLCollection') {
    const tagArg = callName === 'getElementsByTagNameNS' ? argStrings[1] : argStrings[0];
    const tagType = tagArg && db.tagMap ? db.tagMap[tagArg.toLowerCase()] : null;
    if (tagType && dbType(db, tagType)) inferredInnerTypes = [tagType];
  } else if ((callName === 'item' || callName === 'namedItem') && returnType === 'HTMLElement' && thisValue) {
    const itemTypes = [];
    const seenItem = new Set();
    for (const tv of D.disjunctVariants(thisValue)) {
      const it = iteratedElementTypeForValue(ctx, tv);
      if (it && !seenItem.has(it)) {
        seenItem.add(it);
        itemTypes.push(it);
      }
    }
    if (itemTypes.length === 1) returnType = itemTypes[0];
    else if (itemTypes.length > 1) multiReturnTypes = itemTypes;
  }

  // Named DOM-state accessor (`el.getAttribute("data-x")`): when
  // analyzed code wrote that key through the matching writer, the
  // call returns what was written — labels, formula and all —
  // rather than an opaque `dom-state` read. For Disjunct
  // receivers, join across ALL variants so taint from a later
  // variant is never dropped.
  let trackedDomAcc = null;
  let hasUntrackedDom = false;
  if (desc.domStateRead && thisValue) {
    const field = domStateField(desc.domStateRead, argStrings);
    if (field) {
      const variants = D.disjunctVariants(thisValue);
      for (const variant of variants) {
        const tracked = domCellRead(state, variant.domCell, field);
        if (tracked) {
          trackedDomAcc = trackedDomAcc ? D.join(trackedDomAcc, tracked) : tracked;
        } else {
          hasUntrackedDom = true;
        }
      }
      if (trackedDomAcc && !hasUntrackedDom) {
        return { value: trackedDomAcc, desc: desc, chainIds: [] };
      }
    }
  }

  // Compute the labels and context-scoped `sanitizedFor` set that
  // propagate to the return value.
  // Default: no propagation (function call narrows taint).
  // `sanitizer: true` with `sanitizes: [...]` keeps the input's
  // labels but marks them sanitized ONLY for the listed sink
  // kinds (e.g. DOMPurify.sanitize neutralises 'html' but NOT
  // 'code' or 'navigation'); `sanitizes: 'all'` (or omitted)
  // clears all labels (numeric / boolean casts).
  let resultLabels = D.EMPTY_LABELS;
  let resultSanitizedFor = null;
  const chainIds = [];

  if (desc.sanitizer === true) {
    if (Array.isArray(desc.sanitizes) && desc.sanitizes.length > 0) {
      for (const arg of argValues) {
        if (arg && arg.labels && arg.labels.size > 0) {
          resultLabels = mergeLabelSets(resultLabels, arg.labels);
        }
        if (arg && arg.assumptionIds) {
          for (const id of arg.assumptionIds) chainIds.push(id);
        }
      }
      if (thisValue && thisValue.labels && thisValue.labels.size > 0) {
        resultLabels = mergeLabelSets(resultLabels, thisValue.labels);
      }
      if (thisValue && thisValue.assumptionIds) {
        for (const id of thisValue.assumptionIds) chainIds.push(id);
      }
      if (resultLabels.size > 0) {
        resultSanitizedFor = desc.sanitizes;
      }
    }
  } else {
    const sanContributors = [];
    if (desc.preservesLabelsFromReceiver === true && thisValue) {
      if (thisValue.labels && thisValue.labels.size > 0) {
        resultLabels = mergeLabelSets(resultLabels, thisValue.labels);
      }
      if (thisValue.assumptionIds) {
        for (const id of thisValue.assumptionIds) chainIds.push(id);
      }
      sanContributors.push(thisValue);
    }
    if (desc.preservesLabelsFromArgs === true) {
      for (const arg of argValues) {
        if (!arg) continue;
        if (arg.labels && arg.labels.size > 0) {
          resultLabels = mergeLabelSets(resultLabels, arg.labels);
        }
        if (arg.assumptionIds) {
          for (const id of arg.assumptionIds) chainIds.push(id);
        }
        sanContributors.push(arg);
      }
    }
    if (typeof desc.preservesLabelsFromArg === 'number') {
      const arg = argValues[desc.preservesLabelsFromArg];
      if (arg && (arg.kind === D.V.OBJECT || arg.kind === D.V.DISJUNCT)) {
        const reached = collectReachableHeapTaint(state, [arg]);
        if (reached.labels.size > 0) {
          resultLabels = mergeLabelSets(resultLabels, reached.labels);
        }
        for (const id of reached.chainIds) chainIds.push(id);
      } else {
        if (arg && arg.labels && arg.labels.size > 0) {
          resultLabels = mergeLabelSets(resultLabels, arg.labels);
        }
        if (arg && arg.assumptionIds) {
          for (const id of arg.assumptionIds) chainIds.push(id);
        }
      }
      // Note: decoders (`decodeURIComponent`, `decodeURI`, `atob`)
      // intentionally drop `sanitizedFor` because decoding undoes
      // prior escaping.
    } else if (sanContributors.length > 0 && resultLabels.size > 0) {
      // Intersect `sanitizedFor` across all tainted contributors so
      // `"safe-".concat(encodeURIComponent(h))` stays safe for html
      // while `encodeURIComponent(h).replace("a", rawHash)` drops it.
      let carrier = null;
      for (const c of sanContributors) {
        if (!c || !c.labels || c.labels.size === 0) continue;
        if (!carrier) {
          carrier = c;
        } else {
          const mergedSan = D.mergeSanitizedFor(carrier, c);
          carrier = mergedSan
            ? D.withSanitizedFor(D.opaque([], null, loc, resultLabels), mergedSan)
            : D.opaque([], null, loc, resultLabels);
        }
      }
      if (carrier && carrier.sanitizedFor && carrier.sanitizedFor.size > 0) {
        resultSanitizedFor = carrier.sanitizedFor;
      }
    }
  }

  let sourceSym = null;
  if (desc.source) {
    const reason = sourceLabelToReason(desc.source);
    const srcCallName = resolved.prop || instr.methodName || instr.calleeName || '<call>';
    const assumption = ctx.assumptions.raise(
      reason,
      'call result of `' + srcCallName + '` carries source label `' + desc.source + '`',
      loc,
      { chain: chainIds.length > 0 ? chainIds : undefined }
    );
    chainIds.push(assumption.id);
    resultLabels = mergeLabelSets(resultLabels, Object.freeze(new Set([desc.source])));
    if (desc.delivery) {
      recordSourceDelivery(ctx, desc.source, desc.delivery, assumption.id);
    }
    const keyArg0 = argStrings && argStrings[0] ? ':' + argStrings[0] : '';
    const disc = (resolved.targetType ? resolved.targetType + '.' : '') + srcCallName + keyArg0;
    const scope = desc.sourceScope != null
      ? desc.sourceScope
      : (EPHEMERAL_SOURCE_LABELS.has(desc.source) ? 'call' : 'page');
    const symMeta = {
      delivery: desc.delivery || null,
      typeName: resolved.targetType || null,
      prop: srcCallName,
    };
    if ((desc.delivery === 'localStorage' || desc.delivery === 'sessionStorage') &&
        argStrings && argStrings[0]) {
      symMeta.storageKey = argStrings[0];
    }
    if (desc.jsonDecoded) {
      symMeta.jsonEncoded = true;
    }
    sourceSym = allocSourceSym(
      ctx, desc.source, loc, disc,
      readTypeToSort(returnType), scope, symMeta
    );
    // Fresh untrusted source is never pre-sanitized.
    resultSanitizedFor = null;
  }

  let result = D.opaque(chainIds, returnType, loc, resultLabels);
  if (resultSanitizedFor && resultLabels.size > 0) {
    result = D.withSanitizedFor(result, resultSanitizedFor);
  }
  if (sourceSym && !desc.smtOp) {
    result = D.withFormula(result, sourceSym);
  }

  // Parametric containers: remember the declared `innerType`
  // (Promise<Response>, Array<T>) on the value so `.then(cb)`
  // can type the callback's parameter. Without it the promise
  // is just an opaque tagged `Promise` and its payload type is
  // lost at the first call boundary.
  if (desc.innerType || desc.jsonDecoded) {
    const extra = {};
    if (desc.innerType) extra.innerType = desc.innerType;
    if (desc.jsonDecoded) extra.jsonDecoded = true;
    result = Object.freeze(Object.assign({}, result, extra));
  }

  // DOM identity: a query whose arguments pin down which element
  // it returns (`getElementById("out")`) yields a value tagged
  // with that element's stable cell, so writes through it are
  // visible to later reads through the same path.
  if (desc.domIdentity) {
    const cell = domCellKey(desc.domIdentity,
      (thisValue && thisValue.typeName) || resolved.targetType || instr.calleeName || '',
      resolved.prop || instr.methodName || instr.calleeName || '',
      argStrings,
      thisValue && thisValue.domCell);
    if (cell) result = D.withDomCell(result, cell);
  } else if ((instr.methodName === 'createElement' || instr.methodName === 'createElementNS') &&
      thisValue && (thisValue.typeName === 'Document' || thisValue.typeName === 'HTMLDocument' || thisValue.typeName === 'XMLDocument')) {
    result = D.withDomCell(result, 'cel:' + siteObjId(ctx, state, instr, 'cel'));
  }

  // SMT formula propagation. When the TypeDB descriptor names an
  // `smtOp` the engine can translate AND the receiver / args
  // carry formulas, derive the return formula and attach it so
  // downstream path-condition composition and PoC synthesis have
  // a symbolic expression to solve against. When the op is
  // unmodelled but there WAS an upstream formula, raise
  // `unsolvable-math` so the precision drop is visible to
  // consumers (D13 — no silent imprecision). Receiver-formula
  // fallback: if no formula is on thisValue but the value is
  // Opaque with an attacker source label, synthesise one here
  // via allocSourceSym so symbolic source propagation survives
  // a lattice-level loss of formula.
  if (desc.smtOp) {
    const recvFormula = formulaForValue(ctx, thisValue, loc);
    const argFormulas = argValues.map(v => formulaForValue(ctx, v, loc));
    const upstreamHadFormula =
      !!recvFormula || argFormulas.some(f => !!f);
    if (upstreamHadFormula) {
      const derived = applySmtCallOp(desc.smtOp, recvFormula, argFormulas);
      if (derived) {
        result = D.withFormula(result, derived);
      } else {
        const smtCallName = resolved.prop || instr.methodName || instr.calleeName || '<call>';
        const opLabel = desc.smtOp.indexOf('unmodelled:') === 0
          ? desc.smtOp.slice('unmodelled:'.length)
          : desc.smtOp;
        const a = ctx.assumptions.raise(
          REASONS.UNSOLVABLE_MATH,
          'SMT model for `' + smtCallName + '` (op: ' + opLabel + ') ' +
          'not yet implemented; downstream PoC synthesis on this ' +
          'value will fall back to the demo payload for its sink kind',
          loc,
          { chain: chainIds.length > 0 ? chainIds : undefined }
        );
        chainIds.push(a.id);
        // Preserve innerType, domCell, and sanitizedFor on `result`.
        result = D.withAssumptionIds(result, [a.id]);
      }
    }
  }

  // Fan out comma-separated selector types (`querySelector("a, iframe")`
  // or `querySelectorAll("a, iframe")`) into a Disjunct of typed Opaques
  // so downstream sinks on every matching element type are detected.
  if (multiReturnTypes && multiReturnTypes.length > 1) {
    result = D.disjunct(
      multiReturnTypes.map(tn => Object.freeze(Object.assign({}, result, { typeName: tn }))),
      loc
    );
  } else if (inferredInnerTypes && inferredInnerTypes.length === 1 && !result.innerType) {
    result = Object.freeze(Object.assign({}, result, { innerType: inferredInnerTypes[0] }));
  } else if (inferredInnerTypes && inferredInnerTypes.length > 1 && !result.innerType) {
    result = D.disjunct(
      inferredInnerTypes.map(it => Object.freeze(Object.assign({}, result, { innerType: it }))),
      loc
    );
  }

  if (trackedDomAcc && hasUntrackedDom) {
    result = D.join(trackedDomAcc, result);
  }

  return { value: result, desc: desc, chainIds: chainIds };
}

// applyCallWrites — apply a TypeDB method descriptor's `writes`
// array to the caller state. Each entry describes a heap
// mutation the opaque method performs:
//
//   writes: [{
//     target: 'self' | 'arg:N',   // receiver or N'th argument
//     field:  string,              // property name written
//     source?: string,             // label to attach (optional)
//     taintFromArg?: number,       // copy labels from arg N
//   }]
//
// Without write-effect modelling, mutations through opaque
// methods (Array.push, Object.assign, user-declared wrappers
// in consumer TypeDBs) are invisible and get a `heap-escape`
// assumption at read time. With writes, the TypeDB author can
// declare "this method writes this field" and the engine
// updates the target heap cell to reflect the labels that
// flowed in.
function applyCallWrites(ctx, state, thisValue, argValues, desc, loc) {
  if (!desc) return state;
  // Named DOM-state writer (`el.setAttribute("data-x", v)`).
  // Stores the written value under the accessor's field so the
  // matching reader hands it back with its taint intact.
  if (desc.domStateWrite && thisValue) {
    const argStrings = argValues.map(v =>
      (v && v.kind === D.V.CONCRETE && typeof v.value === 'string') ? v.value : null);
    const field = domStateField(desc.domStateWrite, argStrings);
    const written = argValues[desc.domStateWrite.valueArg];
    if (field && written) {
      const variants = D.disjunctVariants(thisValue);
      const weak = variants.length > 1;
      for (const variant of variants) {
        if (variant.domCell) {
          const prev = weak ? domCellRead(state, variant.domCell, field) : null;
          const nextVal = prev ? D.join(prev, written) : written;
          state = writeHeapField(state, variant.domCell, field, nextVal);
        }
      }
    }
  }
  if (!desc.writes || desc.writes.length === 0) return state;
  for (const w of desc.writes) {
    // Resolve target Value: 'self' → thisValue, 'arg:N' → argValues[N].
    let targetValue = null;
    if (w.target === 'self') {
      targetValue = thisValue;
    } else if (typeof w.target === 'string' && w.target.indexOf('arg:') === 0) {
      const idx = Number(w.target.slice(4));
      if (!Number.isNaN(idx)) targetValue = argValues[idx];
    }
    if (!targetValue || targetValue.kind === D.V.BOTTOM) continue;
    // Collect labels to apply. Start empty; add `source` if given,
    // add labels from `taintFromArg`.
    let labels = D.EMPTY_LABELS;
    const chainIds = [];
    if (w.source) {
      labels = Object.freeze(new Set([w.source]));
    }
    if (typeof w.taintFromArg === 'number') {
      const src = argValues[w.taintFromArg];
      if (src && src.labels && src.labels.size > 0) {
        labels = mergeLabelSets(labels, src.labels);
      }
      if (src && src.assumptionIds) {
        for (const id of src.assumptionIds) chainIds.push(id);
      }
    }
    const newVal = D.opaque(chainIds, null, loc, labels);
    const targetVariants = D.disjunctVariants(targetValue);
    const weak = targetVariants.length > 1;
    for (const tv of targetVariants) {
      if (!tv || tv.kind !== D.V.OBJECT || !tv.objId) continue;
      if (weak) {
        const cell = D.overlayGet(state.heap, tv.objId);
        const prev = cell && cell.fields && hasOwn(cell.fields, w.field) ? cell.fields[w.field] : null;
        state = writeHeapField(state, tv.objId, w.field, prev ? D.join(prev, newVal) : newVal);
      } else {
        state = writeHeapField(state, tv.objId, w.field, newVal);
      }
    }
  }
  return state;
}

// formulaForValue — coerce a Value to its SMT formula. Uses the
// value's attached `formula` when present, otherwise the
// concrete-literal folding via `formulaOf`. A special case:
// Opaque values with an attacker source label but no formula
// (can happen when a lattice merge lost the formula) get a
// fresh sym reallocated so symbolic propagation keeps working.
function formulaForValue(ctx, value, loc) {
  if (!value) return null;
  const directF = extractValueFormula(value);
  if (directF) return directF;
  const concrete = formulaOf(value);
  if (concrete) return concrete;
  if (value.kind === D.V.OPAQUE && value.labels && value.labels.size > 0) {
    for (const lab of value.labels) {
      const reason = sourceLabelToReason(lab);
      if (reason) {
        // Fix-up allocation for values whose formula was lost
        // in a lattice merge. Scope lookup: some source labels
        // are inherently per-invocation (postMessage, file
        // pick, dragdrop, clipboard). For those, use 'call' so
        // each recovery site gets its own sym — otherwise we'd
        // recreate the cross-handler correlation bug at the
        // fallback path.
        const scope = EPHEMERAL_SOURCE_LABELS.has(lab) ? 'call' : 'page';
        return allocSourceSym(ctx, lab, loc, lab, 'String', scope,
          { delivery: sourceDeliveryForLabel(ctx, lab) });
      }
    }
  }
  return null;
}

// Extract all concrete string candidates from a Value (CONCRETE, ONE_OF,
// or DISJUNCT of those) for conditional call-arg sink matching
// (`setAttribute(name, value)`).
function extractStringCandidates(val) {
  const out = [];
  if (!val || val.kind === D.V.BOTTOM) return out;
  for (const v of D.disjunctVariants(val)) {
    if (!v) continue;
    if (v.kind === D.V.CONCRETE && typeof v.value === 'string') {
      out.push(v.value);
    } else if (v.kind === D.V.ONE_OF && Array.isArray(v.values)) {
      for (const s of v.values) {
        if (typeof s === 'string') out.push(s);
      }
    }
  }
  return out;
}

// --- Sink classification for call sites ----------------------------------
//
// Resolve a call to a TypeDB sink descriptor using the IR's
// `methodName` / `calleeName` hints and callee value metadata
// (`boundMethod`, typed callable alias, Disjunct variants), then
// emit a TaintFlow for each argument whose sink position carries
// taint. Supports call-level `desc.sink`, positional `desc.args[i].sink`,
// conditional `desc.args[i].sinkIfArgEquals` (`setAttribute`), and
// variadic `desc.restSink` (`document.write`, `new Function`).
function maybeEmitSinkFlowForCall(ctx, instr, thisValue, argValues, loc, callee, isConstruct) {
  const db = ctx.typeDB;
  if (!db) return;
  if (argValues && argValues.some(a => a && (a._promiseBox || a.resolutionValue))) {
    argValues = argValues.map(a => (a && (a._promiseBox || a.resolutionValue)) ? unwrapPromiseValue(a) : a);
  }

  const calleeVariants = callee ? D.disjunctVariants(callee) : [null];
  for (const cv of calleeVariants) {
    const resolved = resolveCallDescriptor(db, instr, cv, thisValue, !!isConstruct);
    if (!resolved) continue;
    const desc = resolved.desc;
    const sinkProp = resolved.prop;
    const targetType = resolved.targetType;

    // Method-level / call-level sink: every argument contributes
    // to the sink. Report once per tainted argument.
    if (desc.sink) {
      const severity = desc.severity || TDB.defaultSinkSeverity(desc.sink);
      if (severity !== 'safe') {
        const sinkInfo = {
          type: desc.sink, severity, prop: sinkProp,
          exploit: desc.exploit || null,
        };
        for (const arg of argValues) {
          if (arg && arg.labels && arg.labels.size > 0) {
            emitTaintFlow(ctx, sinkInfo, loc, arg, targetType);
          }
        }
      }
    }
    // Per-argument sinks: check each descriptor's `args[i].sink`
    // and conditional `args[i].sinkIfArgEquals` (`setAttribute`).
    const coveredIndices = new Set();
    if (desc.args && Array.isArray(desc.args)) {
      for (let i = 0; i < desc.args.length && i < argValues.length; i++) {
        const argDesc = desc.args[i];
        if (!argDesc) continue;
        if (argDesc.sink) {
          coveredIndices.add(i);
          const severity = argDesc.severity || TDB.defaultSinkSeverity(argDesc.sink);
          if (severity !== 'safe') {
            const arg = argValues[i];
            if (arg && arg.labels && arg.labels.size > 0) {
              let effExploit = argDesc.exploit || null;
              if ((sinkProp === 'parseFromString' || sinkProp === 'DOMParser.parseFromString') &&
                  targetType === 'DOMParser' && i === 0 && argValues[1] &&
                  argValues[1].kind === D.V.CONCRETE && typeof argValues[1].value === 'string') {
                const mimeCls = classifyBlobMime(argValues[1].value);
                if (mimeCls === 'svg-xml') effExploit = 'svg-xml';
              }
              const sinkInfo = {
                type: argDesc.sink,
                severity,
                prop: sinkProp + '.arg' + i,
                exploit: effExploit,
              };
              emitTaintFlow(ctx, sinkInfo, loc, arg, targetType);
            }
          }
        }
        if (argDesc.sinkIfArgEquals) {
          const rule = argDesc.sinkIfArgEquals;
          const targetArg = argValues[rule.arg];
          if (targetArg && targetArg.labels && targetArg.labels.size > 0) {
            const attrCandidates = extractStringCandidates(argValues[i]);
            for (const attrName of attrCandidates) {
              const lower = attrName.toLowerCase();
              const isGenericAttrTable = !rule.values || rule.values === db.attrSinks;
              if (isGenericAttrTable && targetType &&
                  targetType !== 'Element' && targetType !== 'HTMLElement' &&
                  targetType !== 'SVGElement' && targetType !== 'Node' &&
                  !lower.startsWith('on') && lower !== 'srcdoc' && lower !== 'formaction') {
                const elemProp = TDB.lookupProp(db, targetType, lower);
                if (elemProp && !elemProp.sink) continue;
              }
              let attrSink = null;
              if (rule.values && hasOwn(rule.values, lower)) {
                const entry = rule.values[lower];
                if (entry && entry.sink) {
                  attrSink = {
                    type: entry.sink,
                    severity: entry.severity || TDB.defaultSinkSeverity(entry.sink),
                    exploit: entry.exploit || null,
                  };
                }
              }
              if (!attrSink && isGenericAttrTable) {
                attrSink = TDB.classifyAttrSinkViaDB(db, attrName);
              }
              if (attrSink && attrSink.severity !== 'safe') {
                emitTaintFlow(ctx, {
                  type: attrSink.type,
                  severity: attrSink.severity,
                  prop: sinkProp + '(' + attrName + ')',
                  exploit: attrSink.exploit || null,
                }, loc, targetArg, targetType);
              }
            }
          }
        }
      }
    }
    // Variadic rest sink (`document.write(a, b, ...)`, `new Function("a", "b", body)`):
    // applies to every argument index not already covered by a positional `args[i].sink`.
    if (desc.restSink && desc.restSink.sink) {
      const severity = desc.restSink.severity || TDB.defaultSinkSeverity(desc.restSink.sink);
      if (severity !== 'safe') {
        for (let i = 0; i < argValues.length; i++) {
          if (coveredIndices.has(i)) continue;
          const arg = argValues[i];
          if (!arg || !arg.labels || arg.labels.size === 0) continue;
          emitTaintFlow(ctx, {
            type: desc.restSink.sink,
            severity,
            prop: sinkProp + '.arg' + i,
            exploit: desc.restSink.exploit || null,
          }, loc, arg, targetType);
        }
      }
    }
  }
}




function applyCast(ctx, state, instr) {
  const src = D.getReg(state, instr.source);
  return D.setReg(state, instr.dest, src);
}

function applyOpaqueInstr(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  if (instr.isCatchParam) {
    const pending = D.getReg(state, '__pendingThrown__');
    state = D.setReg(state, '__pendingThrown__', D.bottom());
    if (instr.catchClearOnly) return state;
    if (pending && pending.kind !== D.V.BOTTOM) {
      if (instr.catchFallbackReg != null) {
        const fb = D.getReg(state, instr.catchFallbackReg);
        const joined = (fb && fb.kind !== D.V.BOTTOM) ? D.join(fb, pending) : pending;
        return D.setReg(state, instr.dest, joined);
      }
      return D.setReg(state, instr.dest, pending);
    }
    if (instr.catchFallbackReg != null) {
      return D.setReg(state, instr.dest, D.getReg(state, instr.catchFallbackReg));
    }
  }
  const a = ctx.assumptions.raise(
    instr.reason || REASONS.UNIMPLEMENTED,
    instr.details || 'opaque value introduced by IR builder',
    loc,
    { affects: instr.affects }
  );
  return D.setReg(state, instr.dest, D.opaque([a.id], null, loc));
}

// --- Site-keyed object id allocator -------------------------------------
//
// Per ABSTRACT-DOMAIN.md, ObjIds are stable per allocation site +
// finite call-site chain rather than monotonically incremented per
// execution. Repeated iterations of a loop or whole-program callback
// fixpoint reuse the same ObjId so the heap domain has finite height
// while distinct call sites to a factory function still get distinct
// ObjIds.
function siteObjId(ctx, state, instr, tag) {
  const site = (instr && instr._id != null)
    ? ('i' + instr._id)
    : ('u' + (++ctx.nextObjId));
  let cs = '';
  if (state && state.callStack && state.callStack.length > 0) {
    const parts = [];
    for (let i = 0; i < state.callStack.length; i++) {
      const fr = state.callStack[i];
      parts.push(fr.callSiteId != null ? ('c' + fr.callSiteId) : fr.funcId);
    }
    cs = '@' + parts.join('/');
  }
  return 'O:' + (tag || 'a') + ':' + site + cs;
}

function nextObjId(ctx) {
  ctx.nextObjId = (ctx.nextObjId || 0) + 1;
  return 'O' + ctx.nextObjId;
}

const {
  parseSimpleCaptureRegex, classifyBlobMime, buildConcreteRegExpValue,
  splitTopLevelSelectorList, rightmostCompoundSelector,
  resolveDomIndexTagSet, intersectTagSets, resolveSelectorElementTypes,
} = createSelectors({ dbType, unwrapPromiseValue });

// Lazy forwarders so builtins and construct can call each other with zero circular require.
let _constructApi = null;
let _builtinsApi = null;
function applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc) {
  return _constructApi.applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc);
}
function applyNew(ctx, state, instr) {
  return _constructApi.applyNew(ctx, state, instr);
}
function buildErrorObject(ctx, state, instr, ctorName, args, loc) {
  return _constructApi.buildErrorObject(ctx, state, instr, ctorName, args, loc);
}
function expandSpreadArgs(state, argValues, spreadAt, loc) {
  return _constructApi.expandSpreadArgs(state, argValues, spreadAt, loc);
}
function allocRestArray(ctx, state, instr, values, loc) {
  return _constructApi.allocRestArray(ctx, state, instr, values, loc);
}
function writeHeapCell(state, objId, cell) {
  return _constructApi.writeHeapCell(state, objId, cell);
}
function initHeapCell(state, objId, typeName) {
  return _constructApi.initHeapCell(state, objId, typeName);
}
function ctorTypeName(ctx, ctorValue, instr) {
  return _constructApi.ctorTypeName(ctx, ctorValue, instr);
}

_builtinsApi = createBuiltins({
  ERROR_CTORS, GETTER_PREFIX, SETTER_PREFIX, ACCESSOR_SUFFIX, PROMISE_METHODS,
  hasOwn, dbType, mergeLabelSets, unwrapPromiseValue, wrapPromiseValue,
  collectReachableHeapTaint, allocSourceSym, allocChildSym, recordSourceDelivery,
  extractValueFormula, formulaForValue, extractStringCandidates, isStringLikeValue,
  iteratedElementType, iteratedElementTypeForValue,
  parseSimpleCaptureRegex, classifyBlobMime, buildConcreteRegExpValue,
  evalObjectHasKey, deletePropFromObjectCell, propLookupForVariant,
  writePropCore, writeHeapField, replaceHeapCell, writeHeapCell,
  mergeOpaqueSourceIntoFields, collectWebPairEntries,
  invokeCalleeValue, resolveCallReturnViaDB, applyCallWrites,
  expandSpreadArgs, applyConstructCore, siteObjId,
});

const {
  isArrayCell, isMapCell, isSetCell, isGeneratorCell,
  mapKeyForValue, collectSetElements, collectMapEntries,
  inspectArrayCell, allocArrayFromValues, isCallableValue,
  applyBuiltinOnVariant, deepCloneValue, serializeConcreteHeapJson,
  isSafeBaseUrlArg, constructLiveUrl,
  applyBuiltinGlobalCall, applyBuiltinMethodCall,
} = _builtinsApi;

_constructApi = createConstruct({
  ERROR_CTORS, hasOwn, mergeLabelSets, unwrapPromiseValue, wrapPromiseValue,
  collectReachableHeapTaint, extractValueFormula, instrLoc,
  getAnalyseFunction, buildArgsFingerprint, resolveUserFunctionByName,
  resolveCaptureValue, buildMergedLiveSlots,
  recordCallSite, recordStringLiteralArgs, maybeEmitSinkFlowForCall,
  resolveCallReturnViaDB, applyCallWrites, invokeCalleeValue,
  buildConcreteRegExpValue, constructLiveUrl,
  isArrayCell, isSetCell, isGeneratorCell, mapKeyForValue,
  collectSetElements, inspectArrayCell, allocArrayFromValues,
  siteObjId,
});

module.exports = {
  applyInstruction,
  computeBinOp,
  evalJsBinOp,
  walkRegisteredCallback,
};
