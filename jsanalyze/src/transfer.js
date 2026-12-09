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

function buildErrorObject(ctx, state, instr, ctorName, args, loc) {
  const isAgg = ctorName === 'AggregateError';
  const errorsArg = isAgg ? args[0] : null;
  const msgArg = isAgg ? args[1] : args[0];
  const optArg = isAgg ? args[2] : args[1];

  const fields = Object.create(null);
  fields.name = D.concrete(ctorName, 'string', loc);
  if (msgArg && msgArg.kind !== D.V.BOTTOM &&
      !(msgArg.kind === D.V.CONCRETE && msgArg.value === undefined)) {
    if (msgArg.kind === D.V.CONCRETE) {
      let mv = D.concrete(String(msgArg.value), 'string', loc, msgArg.labels);
      if (msgArg.assumptionIds) mv = D.withAssumptionIds(mv, msgArg.assumptionIds);
      if (msgArg.sanitizedFor) mv = D.withSanitizedFor(mv, msgArg.sanitizedFor);
      if (msgArg.formula) mv = D.withFormula(mv, msgArg.formula);
      fields.message = mv;
    } else {
      fields.message = msgArg;
    }
  } else {
    fields.message = D.concrete('', 'string', loc);
  }
  fields.stack = D.opaque([], 'String', loc);
  if (isAgg && errorsArg) {
    fields.errors = errorsArg;
  }
  if (optArg && optArg.kind !== D.V.BOTTOM) {
    let causeVal = null;
    for (const ov of D.disjunctVariants(unwrapPromiseValue(optArg))) {
      if (ov && ov.kind === D.V.OBJECT && ov.objId) {
        const oc = D.overlayGet(state.heap, ov.objId);
        if (oc && oc.fields && oc.fields.cause !== undefined) {
          causeVal = causeVal ? D.join(causeVal, oc.fields.cause) : oc.fields.cause;
        }
      }
    }
    if (causeVal) fields.cause = causeVal;
  }

  const objId = siteObjId(ctx, state, instr, 'err');
  const cell = Object.freeze({
    kind: 'Object',
    fields: Object.freeze(fields),
    typeName: ctorName,
    origin: loc,
  });
  state = writeHeapCell(state, objId, cell);
  let ref = D.objectRef(objId, ctorName, loc);
  const reached = collectReachableHeapTaint(state, args);
  if (reached.labels.size > 0) {
    ref = D.withLabels(ref, reached.labels);
    if (reached.chainIds.length > 0) ref = D.withAssumptionIds(ref, reached.chainIds);
  }
  return { state, value: ref };
}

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

function computeBinOp(op, a, b, loc) {
  // Taint labels propagate through every binary operation. The
  // result inherits the union of both operands' label sets,
  // regardless of whether the value itself folded to a concrete.
  // This is critical for soundness: `"<a>" + location.hash`
  // must produce a string-valued result that still carries the
  // `url` label.
  const labels = D.unionLabels(a, b);
  let mergedSan = D.mergeSanitizedFor(a, b);
  // HTML-metachar escaping (`<>"'`) neutralizes HTML body/text/quoted-attr
  // breakout, NOT URL-scheme attributes (`<iframe src="`, `<a href="`,
  // `<object data="`, etc.) or `<script>` bodies. When an untainted HTML
  // prefix places a tainted operand directly at the start of an active URL
  // attribute or `<script>` body, strip `'html'` from `mergedSan` unless the
  // operand is ALSO sanitized for `'url'` (or `'code'` for `<script>`).
  if (op === '+' && mergedSan && mergedSan.has('html') &&
      a && a.kind === D.V.CONCRETE && typeof a.value === 'string' &&
      b && b.labels && b.labels.size > 0) {
    const aStr = a.value;
    const isUrlAttrSlot = /(?:<(?:iframe|frame|embed)\b[^>]*\bsrc|<object\b[^>]*\bdata|<a\b[^>]*\bhref|<form\b[^>]*\baction)\s*=\s*["']?$/i.test(aStr);
    const isScriptBodySlot = /<script\b[^>]*>$/i.test(aStr);
    const isEventHandlerAttrSlot = /<[a-z][a-z0-9-]*\b[^>]*\bon[a-z]+\s*=\s*(?:"[^"]*|'[^']*)$/i.test(aStr);
    if ((isUrlAttrSlot && (!b.sanitizedFor || !b.sanitizedFor.has('url'))) ||
        ((isScriptBodySlot || isEventHandlerAttrSlot) && (!b.sanitizedFor || !b.sanitizedFor.has('code')))) {
      const nextSan = new Set(mergedSan);
      nextSan.delete('html');
      mergedSan = nextSan.size > 0 ? nextSan : null;
    }
  }

  const BITWISE_INT_OPS = op === '|' || op === '&' || op === '^' ||
    op === '<<' || op === '>>' || op === '>>>';
  if (BITWISE_INT_OPS && labels && labels.size > 0) {
    // 32-bit bitwise integer coercion (`x | 0`, `x >>> 0`, `x & 0xff`) always
    // yields a finite integer (or BigInt), which can never carry HTML/JS/URL
    // injection syntax.
    mergedSan = Object.freeze(new Set(['html', 'code', 'url', 'navigation', 'css', 'text']));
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
    if (out && out.labels && out.labels.size > 0 && mergedSan) {
      out = D.withSanitizedFor(out, mergedSan);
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
        return attach(D.opaque(chainIds, plusIsString ? 'String' : (isBoolCmp ? 'Bool' : undefined), loc, labels));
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
        return attach(D.opaque(chainIds, plusIsString ? 'String' : (isBoolCmp ? 'Bool' : undefined), loc, labels));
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
  // Opaque on either side propagates with merged chain + labels
  // (tagging string concatenation with `'String'` and comparisons
  // with `'Bool'` so short-circuit `&&` / `||` merge Phis narrow
  // accurately on Layer 2).
  if ((a && a.kind === D.V.OPAQUE) || (b && b.kind === D.V.OPAQUE)) {
    return attach(D.opaque(chainIds, plusIsString ? 'String' : (isBoolCmp ? 'Bool' : null), loc, labels));
  }
  // Operands are of kinds we don't know how to combine for this
  // operator (e.g. Interval + StrPattern). Result is Top with
  // the merged labels and assumption chain.
  if (plusIsString) {
    return attach(D.opaque(chainIds, 'String', loc, labels));
  }
  if (isBoolCmp) {
    return attach(D.opaque(chainIds, 'Bool', loc, labels));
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
  // Arithmetic and bitwise ops throw if exactly one operand is
  // a BigInt and the other is not.
  const aIsBig = typeof a === 'bigint';
  const bIsBig = typeof b === 'bigint';
  const mixedBigint = aIsBig !== bIsBig;
  const arithLike = op === '+' || op === '-' || op === '*' || op === '/'
    || op === '%' || op === '**' || op === '&' || op === '|' || op === '^'
    || op === '<<' || op === '>>' || op === '>>>';
  if (arithLike && mixedBigint) return undefined;
  // `+` on BigInt + string also throws; `+` on number + string is
  // concatenation which is fine. Only the BigInt-string case is
  // dangerous.
  if (op === '+' && ((aIsBig && typeof b === 'string') || (bIsBig && typeof a === 'string'))) {
    return undefined;
  }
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
      // Negative BigInt exponents throw.
      if (bIsBig && b < 0n) return undefined;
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
      // BigInt shifts can throw on negative shifts too.
      if (aIsBig && b < 0n) return undefined;
      return a << b;
    case '>>':
      if (aIsBig && b < 0n) return undefined;
      return a >> b;
    case '>>>':
      // BigInt doesn't support unsigned right shift — throws.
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
    let network = null;
    let csp = null;
    let domConvert = null;
    for (const cv of calleeVariants) {
      if (cv && cv.kind === D.V.CLOSURE) continue;
      for (const tv of thisVariants) {
        const res = resolveCallDescriptor(ctx.typeDB, instr, cv, tv, !!isConstruct);
        if (res && res.desc) {
          if (!targetType) targetType = res.targetType || null;
          if (!prop) prop = res.prop || null;
          if (!network && res.desc.network) network = res.desc.network;
          if (!csp && res.desc.csp) csp = res.desc.csp;
          if (!domConvert && res.desc.domConvert) domConvert = res.desc.domConvert;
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
                if (!csp && d.csp) csp = d.csp;
                if (!domConvert && d.domConvert) domConvert = d.domConvert;
                break;
              }
            }
          }
        }
      }
    }
    if (targetType || network || csp || domConvert) {
      resolvedMeta = Object.freeze({
        isUserClosure: false,
        targetType,
        prop,
        network: network || null,
        csp: csp || null,
        domConvert: domConvert || null,
      });
    }
  }
  if (!resolvedMeta) {
    resolvedMeta = Object.freeze({
      isUserClosure: allUserClosures,
      targetType: null,
      prop: null,
      network: null,
      csp: null,
      domConvert: null,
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

function isArrayCell(tv, cell) {
  return !!(cell && (cell.kind === 'Array' || cell.typeName === 'Array' || (tv && tv.typeName === 'Array')));
}

function isMapCell(tv, cell) {
  return !!(cell && (cell.kind === 'Map' || cell.kind === 'WeakMap' ||
    cell.typeName === 'Map' || cell.typeName === 'WeakMap' ||
    (tv && (tv.typeName === 'Map' || tv.typeName === 'WeakMap'))));
}

function isSetCell(tv, cell) {
  return !!(cell && (cell.kind === 'Set' || cell.typeName === 'Set' || (tv && tv.typeName === 'Set')));
}

function isGeneratorCell(tv, cell) {
  return !!(cell && (cell.kind === 'Generator' || cell.typeName === 'Generator' || (tv && tv.typeName === 'Generator')));
}

function mapKeyForValue(keyVal) {
  if (!keyVal) return null;
  if (keyVal.kind === D.V.CONCRETE) {
    return 'k:' + (typeof keyVal.value) + ':' + String(keyVal.value);
  }
  if (keyVal.kind === D.V.OBJECT && keyVal.objId) {
    return 'o:' + keyVal.objId;
  }
  return null;
}

function collectSetElements(cell) {
  const fields = (cell && cell.fields) || Object.create(null);
  const items = [];
  let joined = null;
  const numKeys = [];
  for (const k in fields) {
    if (k === 'size' || k === '__widened__') continue;
    if (/^\d+$/.test(k)) numKeys.push(Number(k));
  }
  numKeys.sort((a, b) => a - b);
  for (let i = 0; i < numKeys.length; i++) {
    const v = fields[String(numKeys[i])];
    if (!v) continue;
    items.push(v);
    joined = joined ? D.join(joined, v) : v;
  }
  if (fields.__any__) {
    items.push(fields.__any__);
    joined = joined ? D.join(joined, fields.__any__) : fields.__any__;
  }
  const exact = !fields.__any__ && !fields.__widened__;
  return { items, joined, exact };
}

function collectMapEntries(cell, loc) {
  const fields = (cell && cell.fields) || Object.create(null);
  const entries = [];
  let joinedVals = null;
  let joinedKeys = fields.__keys__ || null;
  for (const k in fields) {
    if (k === 'size' || k === '__keys__' || k === '__any__') continue;
    const v = fields[k];
    if (!v) continue;
    let keyVal = null;
    if (k.startsWith('k:string:')) {
      keyVal = D.concrete(k.slice('k:string:'.length), 'string', loc);
    } else if (k.startsWith('k:number:')) {
      keyVal = D.concrete(Number(k.slice('k:number:'.length)), 'number', loc);
    } else if (k.startsWith('k:boolean:')) {
      keyVal = D.concrete(k.slice('k:boolean:'.length) === 'true', 'boolean', loc);
    } else {
      keyVal = joinedKeys || D.opaque([], null, loc);
    }
    entries.push({ key: keyVal, val: v, slot: k });
    joinedVals = joinedVals ? D.join(joinedVals, v) : v;
    joinedKeys = joinedKeys ? D.join(joinedKeys, keyVal) : keyVal;
  }
  if (fields.__any__) {
    const anyKey = fields.__keys__ || D.opaque([], null, loc);
    entries.push({ key: anyKey, val: fields.__any__, slot: '__any__' });
    joinedVals = joinedVals ? D.join(joinedVals, fields.__any__) : fields.__any__;
  }
  return { entries, joinedVals, joinedKeys, hasDynamic: !!fields.__any__ };
}

function inspectArrayCell(cell) {
  const fields = (cell && cell.fields) || Object.create(null);
  const lenVal = fields.length;
  let exactLen = null;
  if (lenVal && lenVal.kind === D.V.CONCRETE &&
      typeof lenVal.value === 'number' &&
      Number.isInteger(lenVal.value) && lenVal.value >= 0) {
    exactLen = lenVal.value;
  }
  const numKeys = [];
  const elemVals = [];
  let joinedElems = null;
  for (const k in fields) {
    if (k === 'length' || k === '__splitSource__' || k === '__splitSep__') continue;
    const v = fields[k];
    if (!v) continue;
    if (/^\d+$/.test(k)) numKeys.push(Number(k));
    elemVals.push(v);
    joinedElems = joinedElems ? D.join(joinedElems, v) : v;
  }
  numKeys.sort((a, b) => a - b);
  return { fields, exactLen, numKeys, elemVals, joinedElems };
}

function allocArrayFromValues(ctx, state, instr, tag, values, exactLen, loc) {
  const objId = siteObjId(ctx, state, instr, tag);
  const fields = Object.create(null);
  for (let i = 0; i < values.length; i++) {
    if (values[i] !== undefined) fields[String(i)] = values[i];
  }
  fields.length = exactLen != null
    ? D.concrete(exactLen, 'number', loc)
    : D.interval(0, Infinity, loc, undefined, true);
  const cell = Object.freeze({
    kind: 'Array',
    fields: Object.freeze(fields),
    typeName: 'Array',
    origin: loc,
  });
  const nextState = writeHeapCell(state, objId, cell);
  return { state: nextState, ref: D.objectRef(objId, 'Array', loc) };
}

function isCallableValue(ctx, v) {
  if (!v || v.kind === D.V.BOTTOM) return false;
  if (v.kind === D.V.CLOSURE || v.boundCall || v.boundMethod) return true;
  if (v.typeName && ctx.typeDB) {
    const td = dbType(ctx.typeDB, v.typeName);
    if (td && (td.call || td.construct)) return true;
  }
  return false;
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

// Builtin models for core JS methods & statics (Function.prototype.call/apply/bind,
// Array instance & static methods, Object statics, JSON.stringify/parse, Promise
// statics & `.then/.catch/.finally` value chaining). Returns `{ state, value }`
// when handled or `null` to fall through to TypeDB / OPAQUE_CALL.
async function applyBuiltinOnVariant(ctx, state, instr, tv, effectiveArgs, loc, weak) {
  const m = instr.methodName;
  if (!m || !tv || tv.kind === D.V.BOTTOM) return null;

  // --- 1. Function.prototype.call / apply / bind ---
  if ((m === 'call' || m === 'apply' || m === 'bind') && isCallableValue(ctx, tv)) {
    const boundThis = effectiveArgs.length > 0 ? effectiveArgs[0] : D.concrete(undefined, undefined, loc);
    if (m === 'bind') {
      const boundArgs = effectiveArgs.slice(1);
      const boundVal = Object.freeze(Object.assign(
        {},
        D.opaque(tv.assumptionIds || [], tv.typeName || null, loc, tv.labels),
        {
          boundCall: Object.freeze({
            target: tv,
            thisArg: boundThis,
            args: Object.freeze(boundArgs),
          }),
        }
      ));
      return { state, value: boundVal };
    }
    let callArgs;
    if (m === 'call') {
      callArgs = effectiveArgs.slice(1);
    } else {
      const arrArg = effectiveArgs[1];
      if (!arrArg || (arrArg.kind === D.V.CONCRETE && arrArg.value == null)) {
        callArgs = [];
      } else {
        callArgs = expandSpreadArgs(state, [arrArg], [0], loc);
      }
    }
    return await invokeCalleeValue(ctx, state, instr, tv, boundThis, callArgs, loc);
  }

  // --- 2. Promise.prototype.then / catch / finally value chaining ---
  if (PROMISE_METHODS.has(m) && tv.typeName === 'Promise') {
    const db = ctx.typeDB;
    const box = tv._promiseBox || null;
    const curRes = (box && box.value)
      ? (tv.resolutionValue ? D.join(tv.resolutionValue, box.value) : box.value)
      : tv.resolutionValue;
    const curRej = (box && box.rejected)
      ? (tv.rejectionValue ? D.join(tv.rejectionValue, box.rejected) : box.rejected)
      : tv.rejectionValue;
    let resolvedParam = null;
    if (curRes) {
      resolvedParam = curRes;
    } else if (tv.innerType) {
      const validType = db && dbType(db, tv.innerType) ? tv.innerType : null;
      resolvedParam = D.opaque(tv.assumptionIds || [], validType, loc, tv.labels);
      if (tv.formula) resolvedParam = D.withFormula(resolvedParam, tv.formula);
      if (tv.sanitizedFor && tv.labels && tv.labels.size > 0) {
        resolvedParam = D.withSanitizedFor(resolvedParam, tv.sanitizedFor);
      }
      if (tv.jsonDecoded) {
        resolvedParam = Object.freeze(Object.assign({}, resolvedParam, { jsonDecoded: true }));
      }
    } else if (!curRej) {
      resolvedParam = D.opaque(tv.assumptionIds || [], null, loc, tv.labels);
      if (tv.formula) resolvedParam = D.withFormula(resolvedParam, tv.formula);
      if (tv.sanitizedFor) resolvedParam = D.withSanitizedFor(resolvedParam, tv.sanitizedFor);
    }
    const rejectedParam = curRej || D.opaque([], null, loc);
    if (m === 'finally') {
      return { state, value: tv };
    }
    if (m === 'then') {
      const onFulfilled = effectiveArgs[0];
      const onRejected = effectiveArgs[1];
      const hasFulfillArg = !!(onFulfilled && !(onFulfilled.kind === D.V.CONCRETE && onFulfilled.value == null));
      const hasRejectArg = !!(onRejected && !(onRejected.kind === D.V.CONCRETE && onRejected.value == null));
      if (!hasFulfillArg && !hasRejectArg) {
        return { state, value: tv };
      }
      if (box) {
        if (hasFulfillArg && !box.onFulfilled.some(w => w.cb === onFulfilled)) {
          box.onFulfilled.push({ cb: onFulfilled, loc, instr });
        }
        if (hasRejectArg && !box.onRejected.some(w => w.cb === onRejected)) {
          box.onRejected.push({ cb: onRejected, loc, instr });
        }
      }
      let outVal = null;
      if (hasFulfillArg && resolvedParam) {
        const hasUserCb = D.disjunctVariants(onFulfilled).some(v =>
          v && (v.kind === D.V.CLOSURE || v.boundCall || v.boundMethod));
        if (hasUserCb) {
          const res = await invokeCalleeValue(
            ctx, state, instr, onFulfilled, D.concrete(undefined, undefined, loc),
            [resolvedParam], loc
          );
          outVal = wrapPromiseValue(res.value, loc, !hasRejectArg ? curRej : null);
        } else {
          const reached = collectReachableHeapTaint(state, [resolvedParam, onFulfilled]);
          outVal = D.opaque(reached.chainIds, 'Promise', loc, reached.labels);
          if (!hasRejectArg && curRej) {
            outVal = Object.freeze(Object.assign({}, outVal, { rejectionValue: curRej }));
          }
        }
      } else if (!hasFulfillArg && curRes) {
        outVal = wrapPromiseValue(curRes, loc);
      }
      if (hasRejectArg) {
        const hasRejCb = D.disjunctVariants(onRejected).some(v =>
          v && (v.kind === D.V.CLOSURE || v.boundCall || v.boundMethod));
        if (hasRejCb) {
          const rjRes = await invokeCalleeValue(
            ctx, state, instr, onRejected, D.concrete(undefined, undefined, loc),
            [rejectedParam], loc
          );
          const wrappedRj = wrapPromiseValue(rjRes.value, loc);
          outVal = outVal ? D.join(outVal, wrappedRj) : wrappedRj;
        } else if (curRej) {
          const reached = collectReachableHeapTaint(state, [rejectedParam, onRejected]);
          const w = D.opaque(reached.chainIds, 'Promise', loc, reached.labels);
          outVal = outVal ? D.join(outVal, w) : w;
        }
      }
      return { state, value: outVal || tv };
    }
    if (m === 'catch') {
      const onRejected = effectiveArgs[0];
      if (box && onRejected && !(onRejected.kind === D.V.CONCRETE && onRejected.value == null) &&
          !box.onRejected.some(w => w.cb === onRejected)) {
        box.onRejected.push({ cb: onRejected, loc, instr });
      }
      const hasUserCb = onRejected && D.disjunctVariants(onRejected).some(v =>
        v && (v.kind === D.V.CLOSURE || v.boundCall || v.boundMethod));
      if (hasUserCb) {
        const res = await invokeCalleeValue(
          ctx, state, instr, onRejected, D.concrete(undefined, undefined, loc),
          [rejectedParam], loc
        );
        const caughtVal = wrapPromiseValue(res.value, loc);
        if (curRes) {
          return { state, value: D.join(wrapPromiseValue(curRes, loc), caughtVal) };
        }
        return { state, value: caughtVal };
      }
      return { state, value: tv };
    }
  }

  // --- 3. Array / WeakRef / Error instance methods ---
  if (tv.kind === D.V.OBJECT && tv.objId) {
    const cell = D.overlayGet(state.heap, tv.objId);
    if (cell && cell.kind === 'Blob' && cell.fields) {
      if (m === 'text') {
        const contentVal = cell.fields.__blobContent__ || D.concrete('', 'string', loc);
        return { state, value: wrapPromiseValue(contentVal, loc) };
      }
      if (m === 'slice') {
        const startArg = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
        const endArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
        const typeArg = effectiveArgs.length >= 3 ? unwrapPromiseValue(effectiveArgs[2]) : null;
        let nextContent = cell.fields.__blobContent__ || D.concrete('', 'string', loc);
        if (nextContent.kind === D.V.CONCRETE && typeof nextContent.value === 'string' &&
            (!startArg || (startArg.kind === D.V.CONCRETE && (startArg.value === undefined || typeof startArg.value === 'number'))) &&
            (!endArg || (endArg.kind === D.V.CONCRETE && (endArg.value === undefined || typeof endArg.value === 'number')))) {
          const s = startArg && typeof startArg.value === 'number' ? startArg.value : 0;
          const e = endArg && typeof endArg.value === 'number' ? endArg.value : undefined;
          let sliced = D.concrete(nextContent.value.slice(s, e), 'string', loc, nextContent.labels);
          if (nextContent.assumptionIds) sliced = D.withAssumptionIds(sliced, nextContent.assumptionIds);
          if (nextContent.sanitizedFor) sliced = D.withSanitizedFor(sliced, nextContent.sanitizedFor);
          nextContent = sliced;
        } else if (nextContent.formula && nextContent.formula.stringResult && (startArg || endArg)) {
          const sNum = (!startArg || (startArg.kind === D.V.CONCRETE && startArg.value === undefined))
            ? 0
            : (startArg.kind === D.V.CONCRETE && typeof startArg.value === 'number' && startArg.value >= 0
                ? Math.trunc(startArg.value) : null);
          const eNum = (!endArg || (endArg.kind === D.V.CONCRETE && endArg.value === undefined))
            ? undefined
            : (endArg.kind === D.V.CONCRETE && typeof endArg.value === 'number' && endArg.value >= 0
                ? Math.trunc(endArg.value) : null);
          let nextF = null;
          if (sNum !== null && eNum !== null) {
            if (eNum === undefined) {
              const lenF = SMT.mkLength(nextContent.formula);
              if (lenF && !lenF.incompatible) {
                nextF = sNum === 0
                  ? nextContent.formula
                  : SMT.mkSubstr(nextContent.formula, SMT.mkConst(sNum), SMT.mkArith('-', lenF, SMT.mkConst(sNum)));
              }
            } else {
              nextF = SMT.mkSubstr(nextContent.formula, SMT.mkConst(sNum), SMT.mkConst(Math.max(0, eNum - sNum)));
            }
          }
          let sliced = D.opaque(nextContent.assumptionIds || [], 'String', loc, nextContent.labels);
          if (nextF && !nextF.incompatible) sliced = D.withFormula(sliced, nextF);
          if (nextContent.sanitizedFor) sliced = D.withSanitizedFor(sliced, nextContent.sanitizedFor);
          nextContent = sliced;
        }
        let nextType = cell.fields.type || D.concrete('', 'string', loc);
        let nextMimeKnown = cell.fields.__blobMimeKnown__ || D.concrete(true, 'boolean', loc);
        if (typeArg && !(typeArg.kind === D.V.CONCRETE && typeArg.value === undefined)) {
          if (typeArg.kind === D.V.CONCRETE) {
            nextType = D.concrete(String(typeArg.value == null ? '' : typeArg.value).toLowerCase(), 'string', loc);
            nextMimeKnown = D.concrete(true, 'boolean', loc);
          } else {
            nextType = D.opaque([], 'String', loc);
            nextMimeKnown = D.concrete(false, 'boolean', loc);
          }
        }
        const sliceId = siteObjId(ctx, state, instr, 'bsl');
        const nf = Object.create(null);
        nf.type = nextType;
        nf.__blobContent__ = nextContent;
        nf.__blobMimeKnown__ = nextMimeKnown;
        state = writeHeapCell(state, sliceId, Object.freeze({
          kind: 'Blob',
          fields: Object.freeze(nf),
          typeName: 'Blob',
          origin: loc,
        }));
        let ref = D.objectRef(sliceId, 'Blob', loc);
        if (nextContent.labels && nextContent.labels.size > 0) ref = D.withLabels(ref, nextContent.labels);
        if (nextContent.assumptionIds && nextContent.assumptionIds.length > 0) {
          ref = D.withAssumptionIds(ref, nextContent.assumptionIds);
        }
        return { state, value: ref };
      }
    }
    if (cell && cell.kind === 'WeakRef' && m === 'deref') {
      return {
        state,
        value: (cell.fields && cell.fields.__weakTarget__) || D.concrete(undefined, undefined, loc),
      };
    }
    if (cell && tv.typeName && ERROR_CTORS.has(tv.typeName) && m === 'toString') {
      const nameVal = (cell.fields && cell.fields.name) || D.concrete(tv.typeName, 'string', loc);
      const msgVal = (cell.fields && cell.fields.message) || D.concrete('', 'string', loc);
      const nameStr = (nameVal.kind === D.V.CONCRETE && typeof nameVal.value === 'string') ? nameVal.value : tv.typeName;
      if (msgVal.kind === D.V.CONCRETE && typeof msgVal.value === 'string') {
        const txt = msgVal.value ? (nameStr + ': ' + msgVal.value) : nameStr;
        let out = D.concrete(txt, 'string', loc, msgVal.labels);
        if (msgVal.assumptionIds) out = D.withAssumptionIds(out, msgVal.assumptionIds);
        if (msgVal.sanitizedFor) out = D.withSanitizedFor(out, msgVal.sanitizedFor);
        return { state, value: out };
      }
      let out = D.opaque(msgVal.assumptionIds || [], 'String', loc, msgVal.labels);
      if (msgVal.sanitizedFor) out = D.withSanitizedFor(out, msgVal.sanitizedFor);
      const msgF = formulaForValue(ctx, msgVal, loc);
      if (msgF) {
        const cf = SMT.mkConcat(SMT.mkConst(nameStr + ': '), msgF);
        if (cf) out = D.withFormula(out, cf);
      }
      return { state, value: out };
    }
    if (isArrayCell(tv, cell)) {
      const info = inspectArrayCell(cell);
      switch (m) {
        case 'push': {
          const nf = Object.create(null);
          for (const k in info.fields) {
            if (k === '__splitSource__' || k === '__splitSep__') continue;
            nf[k] = info.fields[k];
          }
          let retLen;
          if (info.exactLen !== null && !weak) {
            for (let i = 0; i < effectiveArgs.length; i++) {
              nf[String(info.exactLen + i)] = effectiveArgs[i];
            }
            retLen = D.concrete(info.exactLen + effectiveArgs.length, 'number', loc);
          } else {
            let acc = nf['0'] || null;
            for (let i = 0; i < effectiveArgs.length; i++) {
              acc = acc ? D.join(acc, effectiveArgs[i]) : effectiveArgs[i];
            }
            if (acc) nf['0'] = acc;
            retLen = D.interval(0, Infinity, loc, undefined, true);
          }
          nf.length = retLen;
          const newCell = Object.freeze({
            kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
          });
          return { state: replaceHeapCell(state, tv.objId, newCell, weak), value: retLen };
        }
        case 'pop': {
          if (info.exactLen !== null) {
            if (info.exactLen === 0) {
              return { state, value: D.concrete(undefined, undefined, loc) };
            }
            const lastKey = String(info.exactLen - 1);
            const popped = hasOwn(info.fields, lastKey)
              ? info.fields[lastKey]
              : D.concrete(undefined, undefined, loc);
            const nf = Object.create(null);
            for (const k in info.fields) {
              if (k !== lastKey && k !== '__splitSource__' && k !== '__splitSep__') nf[k] = info.fields[k];
            }
            nf.length = D.concrete(info.exactLen - 1, 'number', loc);
            const newCell = Object.freeze({
              kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
            });
            return { state: replaceHeapCell(state, tv.objId, newCell, weak), value: popped };
          }
          const popped = info.joinedElems
            ? D.join(info.joinedElems, D.concrete(undefined, undefined, loc))
            : D.concrete(undefined, undefined, loc);
          return { state, value: popped };
        }
        case 'shift': {
          if (info.exactLen !== null) {
            if (info.exactLen === 0) {
              return { state, value: D.concrete(undefined, undefined, loc) };
            }
            const shifted = hasOwn(info.fields, '0')
              ? info.fields['0']
              : D.concrete(undefined, undefined, loc);
            const nf = Object.create(null);
            for (const k in info.fields) {
              if (k === 'length' || k === '0' || k === '__splitSource__' || k === '__splitSep__') continue;
              if (/^\d+$/.test(k)) {
                const idx = parseInt(k, 10);
                nf[String(idx - 1)] = info.fields[k];
              } else {
                nf[k] = info.fields[k];
              }
            }
            nf.length = D.concrete(info.exactLen - 1, 'number', loc);
            const newCell = Object.freeze({
              kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
            });
            return { state: replaceHeapCell(state, tv.objId, newCell, weak), value: shifted };
          }
          const shifted = info.joinedElems
            ? D.join(info.joinedElems, D.concrete(undefined, undefined, loc))
            : D.concrete(undefined, undefined, loc);
          return { state, value: shifted };
        }
        case 'unshift': {
          const nf = Object.create(null);
          const kShift = effectiveArgs.length;
          let retLen;
          if (info.exactLen !== null && !weak) {
            for (const k in info.fields) {
              if (k === 'length' || k === '__splitSource__' || k === '__splitSep__') continue;
              if (/^\d+$/.test(k)) {
                nf[String(parseInt(k, 10) + kShift)] = info.fields[k];
              } else {
                nf[k] = info.fields[k];
              }
            }
            for (let i = 0; i < kShift; i++) nf[String(i)] = effectiveArgs[i];
            retLen = D.concrete(info.exactLen + kShift, 'number', loc);
          } else {
            for (const k in info.fields) {
              if (k === '__splitSource__' || k === '__splitSep__') continue;
              nf[k] = info.fields[k];
            }
            let acc = nf['0'] || null;
            for (let i = 0; i < kShift; i++) {
              acc = acc ? D.join(acc, effectiveArgs[i]) : effectiveArgs[i];
            }
            if (acc) nf['0'] = acc;
            retLen = D.interval(0, Infinity, loc, undefined, true);
          }
          nf.length = retLen;
          const newCell = Object.freeze({
            kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
          });
          return { state: replaceHeapCell(state, tv.objId, newCell, weak), value: retLen };
        }
        case 'join':
        case 'toString': {
          let sepVal = m === 'toString'
            ? D.concrete(',', 'string', loc)
            : (effectiveArgs[0] !== undefined ? effectiveArgs[0] : D.concrete(',', 'string', loc));
          if (sepVal.kind === D.V.CONCRETE && sepVal.value === undefined) {
            sepVal = D.concrete(',', 'string', loc);
          }
          if (info.exactLen === 0) {
            return { state, value: D.concrete('', 'string', loc) };
          }
          // Idiomatic JS `str.split(needle).join(repl)` is mathematically identical
          // to `str.replaceAll(needle, repl)` (with literal replacement — no `$`
          // special patterns). When the array came directly from `.split(needle)`
          // and has not been mutated, fold directly to `SMT.mkReplaceAll` and
          // track HTML-metachar escaping just like `replaceAll`.
          const splitSrc = info.fields.__splitSource__;
          const splitSep = info.fields.__splitSep__;
          if (splitSrc && splitSep && splitSep.kind === D.V.CONCRETE &&
              typeof splitSep.value === 'string' && splitSep.value.length > 0 &&
              sepVal.kind === D.V.CONCRETE && (!sepVal.labels || sepVal.labels.size === 0)) {
            const needle = splitSep.value;
            const replStr = sepVal.value == null ? 'null' : String(sepVal.value);
            const HTML_META_CHARS = ['<', '>', '"', "'"];
            const srcLabels = splitSrc.labels || D.EMPTY_LABELS;
            const srcChain = splitSrc.assumptionIds ? splitSrc.assumptionIds.slice() : [];
            let outVal = D.opaque(srcChain, 'String', loc, srcLabels);
            const srcF = formulaForValue(ctx, splitSrc, loc);
            if (srcF && srcF.expr && srcF.stringResult) {
              const repF = SMT.mkReplaceAll(srcF, SMT.mkConst(needle), SMT.mkConst(replStr));
              if (repF && !repF.incompatible) outVal = D.withFormula(outVal, repF);
            }
            const escaped = new Set(splitSrc.htmlEscaped || []);
            for (const mc of HTML_META_CHARS) {
              if (replStr.indexOf(mc) !== -1) escaped.delete(mc);
            }
            if (needle.length === 1 && HTML_META_CHARS.indexOf(needle) !== -1 &&
                replStr.indexOf(needle) === -1) {
              escaped.add(needle);
            }
            if (splitSrc.sanitizedFor && srcLabels.size > 0) {
              outVal = D.withSanitizedFor(outVal, splitSrc.sanitizedFor);
            }
            if (escaped.size > 0) {
              if (HTML_META_CHARS.every(mc => escaped.has(mc)) && srcLabels.size > 0) {
                const mergedSan = new Set(outVal.sanitizedFor || []);
                mergedSan.add('html');
                outVal = D.withSanitizedFor(outVal, mergedSan);
              }
              outVal = Object.freeze(Object.assign({}, outVal, { htmlEscaped: Object.freeze(escaped) }));
            }
            return { state, value: outVal };
          }
          let labels = sepVal.labels || D.EMPTY_LABELS;
          const chainIds = sepVal.assumptionIds ? sepVal.assumptionIds.slice() : [];
          let sanCarrier = sepVal;
          for (const ev of info.elemVals) {
            if (ev && ev.labels && ev.labels.size > 0) {
              labels = mergeLabelSets(labels, ev.labels);
            }
            if (ev && ev.assumptionIds) {
              for (const id of ev.assumptionIds) chainIds.push(id);
            }
            if (ev && ev.labels && ev.labels.size > 0) {
              const mergedSan = D.mergeSanitizedFor(sanCarrier, ev);
              sanCarrier = mergedSan
                ? D.withSanitizedFor(D.opaque([], 'String', loc, labels), mergedSan)
                : D.opaque([], 'String', loc, labels);
            }
          }
          const finalSan = (sanCarrier && sanCarrier.sanitizedFor && labels.size > 0)
            ? sanCarrier.sanitizedFor
            : null;
          // Exact concrete fold when length and every element + separator are concrete.
          if (info.exactLen !== null && sepVal.kind === D.V.CONCRETE &&
              info.numKeys.length === info.exactLen) {
            let allConcrete = true;
            const parts = [];
            for (let i = 0; i < info.exactLen; i++) {
              const ev = info.fields[String(i)];
              if (!ev || ev.kind !== D.V.CONCRETE) { allConcrete = false; break; }
              parts.push(ev.value == null ? '' : String(ev.value));
            }
            if (allConcrete) {
              let out = D.concrete(parts.join(String(sepVal.value)), 'string', loc, labels);
              if (chainIds.length > 0) out = D.withAssumptionIds(out, chainIds);
              if (finalSan) out = D.withSanitizedFor(out, finalSan);
              return { state, value: out };
            }
          }
          // Symbolic formula concat when length is exact and separator is concrete.
          let formula = null;
          if (info.exactLen !== null && sepVal.kind === D.V.CONCRETE &&
              info.numKeys.length === info.exactLen) {
            const sepStr = String(sepVal.value);
            const sepF = sepStr.length > 0 ? SMT.mkConst(sepStr) : null;
            let curF = null;
            let allFormulas = true;
            for (let i = 0; i < info.exactLen; i++) {
              const ev = info.fields[String(i)];
              let ef = extractValueFormula(ev);
              if (!ef && ev && ev.kind === D.V.CONCRETE) {
                ef = SMT.mkConst(ev.value == null ? '' : String(ev.value));
              }
              if (!ef || !ef.stringResult) { allFormulas = false; break; }
              if (i > 0 && sepF) curF = SMT.mkConcat(curF, sepF);
              curF = curF ? SMT.mkConcat(curF, ef) : ef;
            }
            if (allFormulas && curF) formula = curF;
          } else if (info.exactLen === null && info.elemVals.length === 1 &&
              sepVal.kind === D.V.CONCRETE && (!sepVal.labels || sepVal.labels.size === 0)) {
            const ef = extractValueFormula(info.elemVals[0]);
            if (ef && ef.stringResult) formula = ef;
          }
          let out = D.opaque(chainIds, 'String', loc, labels);
          if (formula) out = D.withFormula(out, formula);
          if (finalSan) out = D.withSanitizedFor(out, finalSan);
          return { state, value: out };
        }
        case 'concat': {
          let exact = info.exactLen !== null;
          const outElems = [];
          if (exact) {
            for (let i = 0; i < info.exactLen; i++) {
              outElems.push(hasOwn(info.fields, String(i))
                ? info.fields[String(i)]
                : D.concrete(undefined, undefined, loc));
            }
          } else if (info.joinedElems) {
            outElems.push(info.joinedElems);
          }
          for (const arg of effectiveArgs) {
            if (arg && arg.kind === D.V.OBJECT && arg.objId) {
              const ac = D.overlayGet(state.heap, arg.objId);
              if (isArrayCell(arg, ac)) {
                const ai = inspectArrayCell(ac);
                if (exact && ai.exactLen !== null) {
                  for (let i = 0; i < ai.exactLen; i++) {
                    outElems.push(hasOwn(ai.fields, String(i))
                      ? ai.fields[String(i)]
                      : D.concrete(undefined, undefined, loc));
                  }
                } else {
                  exact = false;
                  if (ai.joinedElems) outElems.push(ai.joinedElems);
                }
                continue;
              }
            }
            if (exact) {
              outElems.push(arg);
            } else {
              outElems.push(arg);
            }
          }
          if (!exact) {
            let joined = null;
            for (const v of outElems) joined = joined ? D.join(joined, v) : v;
            const res = allocArrayFromValues(ctx, state, instr, 'ac', joined ? [joined] : [], null, loc);
            return { state: res.state, value: res.ref };
          }
          const res = allocArrayFromValues(ctx, state, instr, 'ac', outElems, outElems.length, loc);
          return { state: res.state, value: res.ref };
        }
        case 'slice': {
          const sArg = effectiveArgs[0];
          const eArg = effectiveArgs[1];
          const sOk = !sArg || (sArg.kind === D.V.CONCRETE && (sArg.value === undefined || typeof sArg.value === 'number'));
          const eOk = !eArg || (eArg.kind === D.V.CONCRETE && (eArg.value === undefined || typeof eArg.value === 'number'));
          if (info.exactLen !== null && sOk && eOk) {
            const len = info.exactLen;
            let s = (!sArg || sArg.value === undefined) ? 0 : Math.trunc(sArg.value);
            let e = (!eArg || eArg.value === undefined) ? len : Math.trunc(eArg.value);
            if (s < 0) s = Math.max(len + s, 0);
            else if (s > len) s = len;
            if (e < 0) e = Math.max(len + e, 0);
            else if (e > len) e = len;
            const outElems = [];
            for (let i = s; i < e; i++) {
              outElems.push(hasOwn(info.fields, String(i))
                ? info.fields[String(i)]
                : D.concrete(undefined, undefined, loc));
            }
            const res = allocArrayFromValues(ctx, state, instr, 'as', outElems, outElems.length, loc);
            return { state: res.state, value: res.ref };
          }
          const res = allocArrayFromValues(
            ctx, state, instr, 'as', info.joinedElems ? [info.joinedElems] : [], null, loc
          );
          return { state: res.state, value: res.ref };
        }
        case 'at': {
          const idxArg = unwrapPromiseValue(effectiveArgs[0]);
          if (info.exactLen !== null && idxArg && idxArg.kind === D.V.CONCRETE && typeof idxArg.value === 'number') {
            let idx = Math.trunc(idxArg.value);
            if (idx < 0) idx = info.exactLen + idx;
            if (idx < 0 || idx >= info.exactLen) {
              return { state, value: D.concrete(undefined, undefined, loc) };
            }
            const ev = hasOwn(info.fields, String(idx))
              ? info.fields[String(idx)]
              : D.concrete(undefined, undefined, loc);
            return { state, value: ev };
          }
          const resVal = info.joinedElems
            ? D.join(info.joinedElems, D.concrete(undefined, undefined, loc))
            : D.concrete(undefined, undefined, loc);
          return { state, value: resVal };
        }
        case 'reverse': {
          if (info.exactLen !== null && !weak) {
            const nf = Object.create(null);
            for (const k in info.fields) {
              if (!/^\d+$/.test(k)) nf[k] = info.fields[k];
            }
            for (let i = 0; i < info.exactLen; i++) {
              const rev = info.exactLen - 1 - i;
              if (hasOwn(info.fields, String(i))) nf[String(rev)] = info.fields[String(i)];
            }
            nf.length = D.concrete(info.exactLen, 'number', loc);
            const newCell = Object.freeze({
              kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
            });
            state = replaceHeapCell(state, tv.objId, newCell, false);
          }
          return { state, value: tv };
        }
        case 'toReversed': {
          if (info.exactLen !== null) {
            const revElems = [];
            for (let i = info.exactLen - 1; i >= 0; i--) {
              revElems.push(hasOwn(info.fields, String(i))
                ? info.fields[String(i)]
                : D.concrete(undefined, undefined, loc));
            }
            const res = allocArrayFromValues(ctx, state, instr, 'tr', revElems, revElems.length, loc);
            return { state: res.state, value: res.ref };
          }
          const res = allocArrayFromValues(
            ctx, state, instr, 'tr', info.joinedElems ? [info.joinedElems] : [], null, loc
          );
          return { state: res.state, value: res.ref };
        }
        case 'with': {
          const idxArg = unwrapPromiseValue(effectiveArgs[0]);
          const valArg = effectiveArgs[1] !== undefined
            ? effectiveArgs[1]
            : D.concrete(undefined, undefined, loc);
          if (info.exactLen !== null && idxArg && idxArg.kind === D.V.CONCRETE && typeof idxArg.value === 'number') {
            let idx = Math.trunc(idxArg.value);
            if (idx < 0) idx = info.exactLen + idx;
            const outElems = [];
            for (let i = 0; i < info.exactLen; i++) {
              if (i === idx) {
                outElems.push(valArg);
              } else {
                outElems.push(hasOwn(info.fields, String(i))
                  ? info.fields[String(i)]
                  : D.concrete(undefined, undefined, loc));
              }
            }
            const res = allocArrayFromValues(ctx, state, instr, 'aw', outElems, outElems.length, loc);
            return { state: res.state, value: res.ref };
          }
          const joined = info.joinedElems ? D.join(info.joinedElems, valArg) : valArg;
          const res = allocArrayFromValues(ctx, state, instr, 'aw', [joined], null, loc);
          return { state: res.state, value: res.ref };
        }
        case 'toSorted': {
          if (info.exactLen !== null && info.exactLen <= 1) {
            const single = info.exactLen === 1
              ? [hasOwn(info.fields, '0') ? info.fields['0'] : D.concrete(undefined, undefined, loc)]
              : [];
            const res = allocArrayFromValues(ctx, state, instr, 'ts', single, single.length, loc);
            return { state: res.state, value: res.ref };
          }
          const res = allocArrayFromValues(
            ctx, state, instr, 'ts', info.joinedElems ? [info.joinedElems] : [], info.exactLen, loc
          );
          return { state: res.state, value: res.ref };
        }
        case 'toSpliced': {
          const sArg = unwrapPromiseValue(effectiveArgs[0]);
          const dArg = unwrapPromiseValue(effectiveArgs[1]);
          const items = effectiveArgs.slice(2);
          const sOk = sArg && sArg.kind === D.V.CONCRETE && typeof sArg.value === 'number';
          const dOk = effectiveArgs.length < 2 || (dArg && dArg.kind === D.V.CONCRETE && typeof dArg.value === 'number');
          if (info.exactLen !== null && sOk && dOk) {
            const len = info.exactLen;
            let s = Math.trunc(sArg.value);
            if (s < 0) s = Math.max(len + s, 0);
            else if (s > len) s = len;
            const del = effectiveArgs.length < 2 ? (len - s) : Math.max(0, Math.min(Math.trunc(dArg.value), len - s));
            const cur = [];
            for (let i = 0; i < len; i++) {
              cur.push(hasOwn(info.fields, String(i)) ? info.fields[String(i)] : D.concrete(undefined, undefined, loc));
            }
            cur.splice(s, del, ...items);
            const res = allocArrayFromValues(ctx, state, instr, 'tsp', cur, cur.length, loc);
            return { state: res.state, value: res.ref };
          }
          let joined = info.joinedElems || null;
          for (const it of items) joined = joined ? D.join(joined, it) : it;
          const res = allocArrayFromValues(ctx, state, instr, 'tsp', joined ? [joined] : [], null, loc);
          return { state: res.state, value: res.ref };
        }
        case 'splice': {
          const sArg = effectiveArgs[0];
          const dArg = effectiveArgs[1];
          const items = effectiveArgs.slice(2);
          const sOk = sArg && sArg.kind === D.V.CONCRETE && typeof sArg.value === 'number';
          const dOk = effectiveArgs.length < 2 || (dArg && dArg.kind === D.V.CONCRETE && typeof dArg.value === 'number');
          if (info.exactLen !== null && sOk && dOk && !weak) {
            const len = info.exactLen;
            let s = Math.trunc(sArg.value);
            if (s < 0) s = Math.max(len + s, 0);
            else if (s > len) s = len;
            let del = effectiveArgs.length < 2 ? (len - s) : Math.max(0, Math.min(Math.trunc(dArg.value), len - s));
            const cur = [];
            for (let i = 0; i < len; i++) {
              cur.push(hasOwn(info.fields, String(i)) ? info.fields[String(i)] : D.concrete(undefined, undefined, loc));
            }
            const removed = cur.splice(s, del, ...items);
            const nf = Object.create(null);
            for (const k in info.fields) {
              if (!/^\d+$/.test(k)) nf[k] = info.fields[k];
            }
            for (let i = 0; i < cur.length; i++) nf[String(i)] = cur[i];
            nf.length = D.concrete(cur.length, 'number', loc);
            const newCell = Object.freeze({
              kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
            });
            state = replaceHeapCell(state, tv.objId, newCell, false);
            const res = allocArrayFromValues(ctx, state, instr, 'sp', removed, removed.length, loc);
            return { state: res.state, value: res.ref };
          }
          const nf = Object.create(null);
          for (const k in info.fields) nf[k] = info.fields[k];
          let acc = nf['0'] || null;
          for (const it of items) acc = acc ? D.join(acc, it) : it;
          if (acc) nf['0'] = acc;
          nf.length = D.interval(0, Infinity, loc, undefined, true);
          const newCell = Object.freeze({
            kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
          });
          state = replaceHeapCell(state, tv.objId, newCell, weak);
          const res = allocArrayFromValues(
            ctx, state, instr, 'sp', info.joinedElems ? [info.joinedElems] : [], null, loc
          );
          return { state: res.state, value: res.ref };
        }
        case 'flat': {
          const depthArg = effectiveArgs[0];
          const depth = (depthArg && depthArg.kind === D.V.CONCRETE && typeof depthArg.value === 'number')
            ? Math.max(0, Math.trunc(depthArg.value))
            : 1;
          let exact = info.exactLen !== null;
          const outElems = [];
          const visited = new Set([tv.objId]);
          const flatten = (vals, d) => {
            for (const v of vals) {
              if (d > 0 && v && v.kind === D.V.OBJECT && v.objId && !visited.has(v.objId)) {
                const subCell = D.overlayGet(state.heap, v.objId);
                if (isArrayCell(v, subCell)) {
                  visited.add(v.objId);
                  const si = inspectArrayCell(subCell);
                  if (si.exactLen !== null) {
                    const subVals = [];
                    for (let i = 0; i < si.exactLen; i++) {
                      subVals.push(hasOwn(si.fields, String(i)) ? si.fields[String(i)] : D.concrete(undefined, undefined, loc));
                    }
                    flatten(subVals, d - 1);
                  } else {
                    exact = false;
                    if (si.joinedElems) outElems.push(si.joinedElems);
                  }
                  visited.delete(v.objId);
                  continue;
                }
              }
              outElems.push(v);
            }
          };
          if (exact) {
            const topVals = [];
            for (let i = 0; i < info.exactLen; i++) {
              topVals.push(hasOwn(info.fields, String(i)) ? info.fields[String(i)] : D.concrete(undefined, undefined, loc));
            }
            flatten(topVals, depth);
          } else if (info.joinedElems) {
            flatten([info.joinedElems], depth);
          }
          if (!exact) {
            let joined = null;
            for (const v of outElems) joined = joined ? D.join(joined, v) : v;
            const res = allocArrayFromValues(ctx, state, instr, 'af', joined ? [joined] : [], null, loc);
            return { state: res.state, value: res.ref };
          }
          const res = allocArrayFromValues(ctx, state, instr, 'af', outElems, outElems.length, loc);
          return { state: res.state, value: res.ref };
        }
        case 'fill': {
          const fillVal = effectiveArgs[0] || D.concrete(undefined, undefined, loc);
          const nf = Object.create(null);
          for (const k in info.fields) {
            if (k === '__splitSource__' || k === '__splitSep__') continue;
            nf[k] = info.fields[k];
          }
          if (!weak && info.exactLen !== null) {
            const len = info.exactLen;
            const sArg = effectiveArgs[1];
            const eArg = effectiveArgs[2];
            const sOk = sArg == null || (sArg.kind === D.V.CONCRETE && (sArg.value === undefined || typeof sArg.value === 'number'));
            const eOk = eArg == null || (eArg.kind === D.V.CONCRETE && (eArg.value === undefined || typeof eArg.value === 'number'));
            if (sOk && eOk) {
              let s = (sArg && typeof sArg.value === 'number') ? Math.trunc(sArg.value) : 0;
              let e = (eArg && typeof eArg.value === 'number') ? Math.trunc(eArg.value) : len;
              if (s < 0) s = Math.max(len + s, 0); else if (s > len) s = len;
              if (e < 0) e = Math.max(len + e, 0); else if (e > len) e = len;
              for (let i = s; i < e; i++) nf[String(i)] = fillVal;
            } else {
              for (let i = 0; i < len; i++) {
                const prev = hasOwn(nf, String(i)) ? nf[String(i)] : D.concrete(undefined, undefined, loc);
                nf[String(i)] = D.join(prev, fillVal);
              }
            }
          } else {
            for (const k of info.numKeys) {
              nf[String(k)] = D.join(nf[String(k)], fillVal);
            }
            if (info.numKeys.length === 0) {
              nf['0'] = nf['0'] ? D.join(nf['0'], fillVal) : fillVal;
            }
          }
          const newCell = Object.freeze({
            kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
          });
          state = replaceHeapCell(state, tv.objId, newCell, weak);
          return { state, value: tv };
        }
        case 'sort': {
          const cmp = effectiveArgs[0];
          if (cmp && cmp.kind !== D.V.BOTTOM && info.joinedElems) {
            const r = await invokeCalleeValue(
              ctx, state, instr, cmp, D.concrete(undefined, undefined, loc),
              [info.joinedElems, info.joinedElems], loc
            );
            state = r.state;
          }
          if (info.joinedElems) {
            const nf = Object.create(null);
            for (const k in info.fields) {
              if (k === '__splitSource__' || k === '__splitSep__') continue;
              nf[k] = info.fields[k];
            }
            for (const k of info.numKeys) nf[String(k)] = info.joinedElems;
            const newCell = Object.freeze({
              kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
            });
            state = replaceHeapCell(state, tv.objId, newCell, weak);
          }
          return { state, value: tv };
        }
        case 'copyWithin': {
          const nf = Object.create(null);
          for (const k in info.fields) {
            if (k === '__splitSource__' || k === '__splitSep__') continue;
            nf[k] = info.fields[k];
          }
          const tArg = effectiveArgs[0];
          const sArg = effectiveArgs[1];
          const eArg = effectiveArgs[2];
          if (info.exactLen !== null &&
              tArg && tArg.kind === D.V.CONCRETE && typeof tArg.value === 'number' &&
              (!sArg || (sArg.kind === D.V.CONCRETE && typeof sArg.value === 'number')) &&
              (!eArg || (eArg.kind === D.V.CONCRETE && (typeof eArg.value === 'number' || eArg.value === undefined)))) {
            const len = info.exactLen;
            let to = Math.trunc(tArg.value);
            let from = sArg ? Math.trunc(sArg.value) : 0;
            let fin = (eArg && typeof eArg.value === 'number') ? Math.trunc(eArg.value) : len;
            to = to < 0 ? Math.max(len + to, 0) : Math.min(to, len);
            from = from < 0 ? Math.max(len + from, 0) : Math.min(from, len);
            fin = fin < 0 ? Math.max(len + fin, 0) : Math.min(fin, len);
            const count = Math.min(fin - from, len - to);
            const snap = [];
            for (let i = 0; i < count; i++) {
              snap.push(hasOwn(info.fields, String(from + i))
                ? info.fields[String(from + i)]
                : D.concrete(undefined, undefined, loc));
            }
            for (let i = 0; i < count; i++) {
              const dstKey = String(to + i);
              nf[dstKey] = weak && hasOwn(nf, dstKey) ? D.join(nf[dstKey], snap[i]) : snap[i];
            }
          } else if (info.joinedElems) {
            for (const k of info.numKeys) {
              nf[String(k)] = D.join(nf[String(k)], info.joinedElems);
            }
          }
          const newCell = Object.freeze({
            kind: 'Array', fields: Object.freeze(nf), typeName: 'Array', origin: cell.origin,
          });
          state = replaceHeapCell(state, tv.objId, newCell, weak);
          return { state, value: tv };
        }
        case 'forEach':
        case 'map':
        case 'flatMap':
        case 'filter':
        case 'find':
        case 'findLast':
        case 'findIndex':
        case 'findLastIndex':
        case 'some':
        case 'every': {
          const cb = effectiveArgs[0];
          const cbThis = effectiveArgs[1] || D.concrete(undefined, undefined, loc);
          if (!cb || cb.kind === D.V.BOTTOM) {
            return { state, value: D.concrete(undefined, undefined, loc) };
          }
          const isReverseFind = m === 'findLast' || m === 'findLastIndex';
          if (info.exactLen !== null) {
            const mapped = [];
            const flatMapped = [];
            let flatExact = true;
            const filtered = [];
            let filterExact = true;
            let foundVal = null;
            let foundDefinite = false;
            let boolAllTrue = true;
            let boolAnyTrue = false;
            let boolUnknown = false;
            const step = isReverseFind ? -1 : 1;
            const iStart = isReverseFind ? info.exactLen - 1 : 0;
            const iEnd = isReverseFind ? -1 : info.exactLen;
            for (let i = iStart; i !== iEnd; i += step) {
              if (!hasOwn(info.fields, String(i))) continue;
              const elem = info.fields[String(i)];
              const r = await invokeCalleeValue(
                ctx, state, instr, cb, cbThis,
                [elem, D.concrete(i, 'number', loc), tv], loc
              );
              state = r.state;
              if (m === 'map') {
                mapped[i] = r.value;
              } else if (m === 'flatMap') {
                const rv = r.value;
                if (rv && rv.kind === D.V.OBJECT && rv.objId) {
                  const subCell = D.overlayGet(state.heap, rv.objId);
                  if (subCell && isArrayCell(rv, subCell)) {
                    const subInfo = inspectArrayCell(subCell);
                    if (subInfo.exactLen !== null) {
                      for (let si = 0; si < subInfo.exactLen; si++) {
                        if (hasOwn(subInfo.fields, String(si))) flatMapped.push(subInfo.fields[String(si)]);
                      }
                    } else {
                      flatExact = false;
                      if (subInfo.joinedElems) flatMapped.push(subInfo.joinedElems);
                    }
                  } else {
                    flatMapped.push(rv);
                  }
                } else {
                  flatMapped.push(rv);
                }
              } else if (m === 'filter') {
                const t = D.truthiness(r.value);
                if (t === true) filtered.push(elem);
                else if (t === null) { filterExact = false; filtered.push(elem); }
              } else if ((m === 'find' || m === 'findLast' || m === 'findIndex' || m === 'findLastIndex') && !foundDefinite) {
                const candidate = (m === 'findIndex' || m === 'findLastIndex')
                  ? D.concrete(i, 'number', loc)
                  : elem;
                const t = D.truthiness(r.value);
                if (t === true) {
                  foundVal = foundVal ? D.join(foundVal, candidate) : candidate;
                  foundDefinite = true;
                } else if (t === null) {
                  foundVal = foundVal ? D.join(foundVal, candidate) : candidate;
                }
              } else if (m === 'some' || m === 'every') {
                const t = D.truthiness(r.value);
                if (t === true) boolAnyTrue = true;
                else if (t === false) boolAllTrue = false;
                else boolUnknown = true;
              }
            }
            if (m === 'forEach') return { state, value: D.concrete(undefined, undefined, loc) };
            if (m === 'map') {
              const res = allocArrayFromValues(ctx, state, instr, 'am', mapped, info.exactLen, loc);
              return { state: res.state, value: res.ref };
            }
            if (m === 'flatMap') {
              if (flatExact) {
                const res = allocArrayFromValues(ctx, state, instr, 'afm', flatMapped, flatMapped.length, loc);
                return { state: res.state, value: res.ref };
              }
              let joined = null;
              for (const v of flatMapped) joined = joined ? D.join(joined, v) : v;
              const res = allocArrayFromValues(ctx, state, instr, 'afm', joined ? [joined] : [], null, loc);
              return { state: res.state, value: res.ref };
            }
            if (m === 'filter') {
              if (filterExact) {
                const res = allocArrayFromValues(ctx, state, instr, 'afl', filtered, filtered.length, loc);
                return { state: res.state, value: res.ref };
              }
              let joined = null;
              for (const v of filtered) joined = joined ? D.join(joined, v) : v;
              const res = allocArrayFromValues(ctx, state, instr, 'afl', joined ? [joined] : [], null, loc);
              return { state: res.state, value: res.ref };
            }
            if (m === 'find' || m === 'findLast') {
              const out = foundDefinite
                ? foundVal
                : (foundVal ? D.join(foundVal, D.concrete(undefined, undefined, loc)) : D.concrete(undefined, undefined, loc));
              return { state, value: out };
            }
            if (m === 'findIndex' || m === 'findLastIndex') {
              const out = foundDefinite
                ? foundVal
                : (foundVal ? D.join(foundVal, D.concrete(-1, 'number', loc)) : D.concrete(-1, 'number', loc));
              return { state, value: out };
            }
            if (m === 'some') {
              if (boolAnyTrue) return { state, value: D.concrete(true, 'boolean', loc) };
              if (!boolUnknown) return { state, value: D.concrete(false, 'boolean', loc) };
              return { state, value: D.opaque([], 'Bool', loc) };
            }
            if (m === 'every') {
              if (!boolAllTrue) return { state, value: D.concrete(false, 'boolean', loc) };
              if (!boolUnknown) return { state, value: D.concrete(true, 'boolean', loc) };
              return { state, value: D.opaque([], 'Bool', loc) };
            }
          }
          // Imprecise-length array: invoke callback once on joined elements.
          if (info.joinedElems) {
            const r = await invokeCalleeValue(
              ctx, state, instr, cb, cbThis,
              [info.joinedElems, D.interval(0, Infinity, loc, undefined, true), tv], loc
            );
            state = r.state;
            if (m === 'forEach') return { state, value: D.concrete(undefined, undefined, loc) };
            if (m === 'map') {
              const res = allocArrayFromValues(ctx, state, instr, 'am', [r.value], null, loc);
              return { state: res.state, value: res.ref };
            }
            if (m === 'flatMap') {
              let flatVal = r.value;
              if (flatVal && flatVal.kind === D.V.OBJECT && flatVal.objId) {
                const subCell = D.overlayGet(state.heap, flatVal.objId);
                if (subCell && isArrayCell(flatVal, subCell)) {
                  flatVal = inspectArrayCell(subCell).joinedElems || D.concrete(undefined, undefined, loc);
                }
              }
              const res = allocArrayFromValues(ctx, state, instr, 'afm', [flatVal], null, loc);
              return { state: res.state, value: res.ref };
            }
            if (m === 'filter') {
              const res = allocArrayFromValues(ctx, state, instr, 'afl', [info.joinedElems], null, loc);
              return { state: res.state, value: res.ref };
            }
            if (m === 'find' || m === 'findLast') {
              return { state, value: D.join(info.joinedElems, D.concrete(undefined, undefined, loc)) };
            }
            if (m === 'findIndex' || m === 'findLastIndex') {
              return { state, value: D.interval(-1, Infinity, loc, undefined, true) };
            }
            return { state, value: D.opaque([], 'Bool', loc) };
          }
          if (m === 'map' || m === 'flatMap' || m === 'filter') {
            const res = allocArrayFromValues(ctx, state, instr, 'am', [], 0, loc);
            return { state: res.state, value: res.ref };
          }
          if (m === 'findIndex' || m === 'findLastIndex') return { state, value: D.concrete(-1, 'number', loc) };
          if (m === 'some') return { state, value: D.concrete(false, 'boolean', loc) };
          if (m === 'every') return { state, value: D.concrete(true, 'boolean', loc) };
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        case 'reduce':
        case 'reduceRight': {
          const cb = effectiveArgs[0];
          const hasInit = effectiveArgs.length >= 2;
          if (!cb || cb.kind === D.V.BOTTOM) {
            return { state, value: hasInit ? effectiveArgs[1] : D.concrete(undefined, undefined, loc) };
          }
          if (info.exactLen !== null) {
            const isRight = m === 'reduceRight';
            const step = isRight ? -1 : 1;
            let acc = hasInit ? effectiveArgs[1] : null;
            let startIdx = isRight ? info.exactLen - 1 : 0;
            const endIdx = isRight ? -1 : info.exactLen;
            if (!hasInit) {
              while (startIdx !== endIdx && !hasOwn(info.fields, String(startIdx))) startIdx += step;
              if (startIdx === endIdx) {
                return { state, value: D.concrete(undefined, undefined, loc) };
              }
              acc = info.fields[String(startIdx)];
              startIdx += step;
            }
            for (let i = startIdx; i !== endIdx; i += step) {
              if (!hasOwn(info.fields, String(i))) continue;
              const r = await invokeCalleeValue(
                ctx, state, instr, cb, D.concrete(undefined, undefined, loc),
                [acc, info.fields[String(i)], D.concrete(i, 'number', loc), tv], loc
              );
              state = r.state;
              acc = r.value;
            }
            return { state, value: acc || D.concrete(undefined, undefined, loc) };
          }
          if (info.joinedElems) {
            const acc0 = hasInit ? effectiveArgs[1] : info.joinedElems;
            const r1 = await invokeCalleeValue(
              ctx, state, instr, cb, D.concrete(undefined, undefined, loc),
              [acc0, info.joinedElems, D.interval(0, Infinity, loc, undefined, true), tv], loc
            );
            state = r1.state;
            let acc = D.join(acc0, r1.value);
            if (!D.leq(acc, acc0)) {
              const r2 = await invokeCalleeValue(
                ctx, state, instr, cb, D.concrete(undefined, undefined, loc),
                [acc, info.joinedElems, D.interval(0, Infinity, loc, undefined, true), tv], loc
              );
              state = r2.state;
              acc = D.widen(acc, r2.value);
            }
            return { state, value: acc };
          }
          return { state, value: hasInit ? effectiveArgs[1] : D.concrete(undefined, undefined, loc) };
        }
        case 'includes':
        case 'indexOf': {
          const searchVal = unwrapPromiseValue(effectiveArgs[0]);
          const fromArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
          const hasValidFrom = !fromArg ||
            (fromArg.kind === D.V.CONCRETE && (fromArg.value === undefined || typeof fromArg.value === 'number'));
          if (info.exactLen !== null && hasValidFrom) {
            const len = info.exactLen;
            let start = (fromArg && typeof fromArg.value === 'number') ? Math.trunc(fromArg.value) : 0;
            if (start < 0) start = Math.max(len + start, 0);
            const elems = [];
            let allConcretePrim = true;
            for (let i = start; i < len; i++) {
              const ev = hasOwn(info.fields, String(i))
                ? info.fields[String(i)]
                : D.concrete(undefined, undefined, loc);
              elems.push({ idx: i, val: ev });
              if (!ev || ev.kind !== D.V.CONCRETE || (typeof ev.value === 'object' && ev.value !== null)) {
                allConcretePrim = false;
              }
            }
            if (allConcretePrim) {
              if (searchVal && searchVal.kind === D.V.CONCRETE) {
                const sv = searchVal.value;
                let foundIdx = -1;
                for (let ei = 0; ei < elems.length; ei++) {
                  const ev = elems[ei].val.value;
                  const eq = (m === 'includes')
                    ? (sv === ev || (Number.isNaN(sv) && Number.isNaN(ev)))
                    : (sv === ev);
                  if (eq) { foundIdx = elems[ei].idx; break; }
                }
                return {
                  state,
                  value: m === 'includes'
                    ? D.concrete(foundIdx >= 0, 'boolean', loc)
                    : D.concrete(foundIdx, 'number', loc),
                };
              }
              const argF = searchVal ? formulaForValue(ctx, searchVal, loc) : null;
              if (argF && argF.expr && !argF.incompatible) {
                if (m === 'includes') {
                  let disj = null;
                  for (let ei = 0; ei < elems.length; ei++) {
                    const cf = SMT.mkConst(elems[ei].val.value);
                    const eqF = SMT.mkCmp('===', argF, cf);
                    if (!eqF || eqF.incompatible) { disj = null; break; }
                    disj = disj ? SMT.mkOr(disj, eqF) : eqF;
                  }
                  if (elems.length === 0) {
                    return { state, value: D.concrete(false, 'boolean', loc) };
                  }
                  if (disj && !disj.incompatible) {
                    return { state, value: D.withFormula(D.opaque([], 'Bool', loc), disj) };
                  }
                } else {
                  if (elems.length === 0) {
                    return { state, value: D.concrete(-1, 'number', loc) };
                  }
                  let iteF = SMT.mkConst(-1);
                  for (let ei = elems.length - 1; ei >= 0; ei--) {
                    const cf = SMT.mkConst(elems[ei].val.value);
                    const eqF = SMT.mkCmp('===', argF, cf);
                    if (!eqF || eqF.incompatible) { iteF = null; break; }
                    iteF = SMT.mkIte(eqF, SMT.mkConst(elems[ei].idx), iteF);
                    if (!iteF || iteF.incompatible) { iteF = null; break; }
                  }
                  if (iteF && !iteF.incompatible) {
                    return {
                      state,
                      value: D.withFormula(D.interval(-1, Math.max(-1, len - 1), loc, undefined, true), iteF),
                    };
                  }
                }
              }
            }
          }
          return {
            state,
            value: m === 'includes'
              ? D.opaque([], 'Bool', loc)
              : D.interval(-1, Infinity, loc, undefined, true),
          };
        }
        default:
          break;
      }
    }
  }

  // --- 4. Object static methods ---
  if (tv.globalName === 'Object') {
    switch (m) {
      case 'assign': {
        const target = unwrapPromiseValue(effectiveArgs[0]);
        if (!target || target.kind === D.V.BOTTOM) {
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        const targetVariants = D.disjunctVariants(target);
        const targetWeak = targetVariants.length > 1;
        for (let si = 1; si < effectiveArgs.length; si++) {
          const src = unwrapPromiseValue(effectiveArgs[si]);
          if (!src || src.kind === D.V.BOTTOM) continue;
          const srcVariants = D.disjunctVariants(src);
          const srcWeak = targetWeak || srcVariants.length > 1;
          for (const sv of srcVariants) {
            if (sv && sv.kind === D.V.OBJECT && sv.objId) {
              const sc = D.overlayGet(state.heap, sv.objId);
              if (sc && sc.fields) {
                for (const k in sc.fields) {
                  if (k === 'length' && sc.kind === 'Array') continue;
                  if (k === '__opaqueSource__' || k === '__any__' || k === '__restOmit__') continue;
                  const fv = sc.fields[k];
                  for (const tgt of targetVariants) {
                    state = await writePropCore(ctx, state, tgt, k, fv, loc, srcWeak);
                  }
                }
                if (sc.fields.__opaqueSource__) {
                  for (const tgt of targetVariants) {
                    if (tgt && tgt.kind === D.V.OBJECT && tgt.objId) {
                      const tc = D.overlayGet(state.heap, tgt.objId);
                      if (tc && tc.fields) {
                        const nf = Object.assign(Object.create(null), tc.fields);
                        mergeOpaqueSourceIntoFields(ctx, state, nf, sc.fields.__opaqueSource__, loc, sc.fields.__restOmit__);
                        state = replaceHeapCell(state, tgt.objId, Object.freeze(Object.assign({}, tc, { fields: Object.freeze(nf) })), srcWeak);
                      }
                    }
                  }
                }
              }
            } else if (sv && (sv.kind === D.V.OPAQUE || sv.kind === D.V.TOP)) {
              for (const tgt of targetVariants) {
                if (tgt && tgt.kind === D.V.OBJECT && tgt.objId) {
                  const tc = D.overlayGet(state.heap, tgt.objId);
                  if (tc && tc.fields) {
                    const nf = Object.assign(Object.create(null), tc.fields);
                    mergeOpaqueSourceIntoFields(ctx, state, nf, sv, loc);
                    state = replaceHeapCell(state, tgt.objId, Object.freeze(Object.assign({}, tc, { fields: Object.freeze(nf) })), srcWeak);
                  }
                }
              }
            }
          }
        }
        return { state, value: target };
      }
      case 'keys':
      case 'values':
      case 'entries': {
        const arg = unwrapPromiseValue(effectiveArgs[0]);
        if (!arg || arg.kind === D.V.BOTTOM) {
          const res = allocArrayFromValues(ctx, state, instr, 'ov', [], 0, loc);
          return { state: res.state, value: res.ref };
        }
        const variants = D.disjunctVariants(arg);
        if (variants.length === 1 && variants[0].kind === D.V.OBJECT && variants[0].objId) {
          const c = D.overlayGet(state.heap, variants[0].objId);
          if (c && c.fields) {
            const items = [];
            let pairIdx = 0;
            for (const k in c.fields) {
              if (k === 'length' && c.kind === 'Array') continue;
              if (m === 'keys') {
                items.push(D.concrete(k, 'string', loc));
              } else if (m === 'values') {
                items.push(c.fields[k]);
              } else {
                const pair = allocArrayFromValues(
                  ctx, state, instr, 'oe' + (pairIdx++),
                  [D.concrete(k, 'string', loc), c.fields[k]], 2, loc
                );
                state = pair.state;
                items.push(pair.ref);
              }
            }
            const res = allocArrayFromValues(ctx, state, instr, 'ov', items, items.length, loc);
            return { state: res.state, value: res.ref };
          }
        }
        const reached = collectReachableHeapTaint(state, [arg]);
        let elemVal;
        if (m === 'keys') {
          elemVal = D.opaque(reached.chainIds, 'String', loc, reached.labels);
        } else if (m === 'values') {
          elemVal = D.opaque(reached.chainIds, null, loc, reached.labels);
        } else {
          const pair = allocArrayFromValues(
            ctx, state, instr, 'oe',
            [D.opaque(reached.chainIds, 'String', loc, reached.labels),
             D.opaque(reached.chainIds, null, loc, reached.labels)],
            2, loc
          );
          state = pair.state;
          elemVal = pair.ref;
        }
        const res = allocArrayFromValues(ctx, state, instr, 'ov', [elemVal], null, loc);
        return { state: res.state, value: res.ref };
      }
      case 'fromEntries': {
        const arg = unwrapPromiseValue(effectiveArgs[0]);
        const objId = siteObjId(ctx, state, instr, 'of');
        const fields = Object.create(null);
        let objLabels = D.EMPTY_LABELS;
        let objChainIds = [];
        const web = collectWebPairEntries(ctx, state, arg, loc);
        if (web) {
          for (const ent of web.entries) {
            if (ent.key && ent.key.kind === D.V.CONCRETE && ent.key.value != null) {
              const ks = String(ent.key.value);
              fields[ks] = fields[ks] ? D.join(fields[ks], ent.val) : ent.val;
            } else if (ent.val && ent.val.labels && ent.val.labels.size > 0) {
              objLabels = mergeLabelSets(objLabels, ent.val.labels);
            }
          }
          if (web.hasTainted) {
            if (web.chainIds.length > 0) objChainIds = web.chainIds;
            if (web.kind === 'URLSearchParams') {
              fields.__urlParamsBacked__ = D.concrete(true, 'boolean', loc);
            } else {
              objLabels = mergeLabelSets(objLabels, web.taintedLabels);
            }
          }
        } else if (arg && arg.kind === D.V.OBJECT && arg.objId) {
          const c = D.overlayGet(state.heap, arg.objId);
          if (isMapCell(arg, c)) {
            const me = collectMapEntries(c, loc);
            for (const ent of me.entries) {
              if (ent.key && ent.key.kind === D.V.CONCRETE && ent.key.value != null) {
                const ks = String(ent.key.value);
                fields[ks] = fields[ks] ? D.join(fields[ks], ent.val) : ent.val;
              } else if (ent.val && ent.val.labels && ent.val.labels.size > 0) {
                objLabels = mergeLabelSets(objLabels, ent.val.labels);
              }
            }
            if (me.hasDynamic && me.joinedVals && me.joinedVals.labels && me.joinedVals.labels.size > 0) {
              objLabels = mergeLabelSets(objLabels, me.joinedVals.labels);
            }
          } else if (c && c.fields) {
            for (const k in c.fields) {
              if (k === 'length' && c.kind === 'Array') continue;
              if (k === '__widened__' && c.kind === 'Generator') continue;
              const entry = c.fields[k];
              if (entry && entry.kind === D.V.OBJECT && entry.objId) {
                const ec = D.overlayGet(state.heap, entry.objId);
                if (ec && ec.fields) {
                  const ek = ec.fields['0'];
                  const ev = ec.fields['1'] || D.concrete(undefined, undefined, loc);
                  if (ek && ek.kind === D.V.CONCRETE && ek.value != null) {
                    const ks = String(ek.value);
                    fields[ks] = fields[ks] ? D.join(fields[ks], ev) : ev;
                  } else if (ev && ev.labels && ev.labels.size > 0) {
                    objLabels = mergeLabelSets(objLabels, ev.labels);
                  }
                }
              }
            }
          }
        } else if (arg) {
          const reached = collectReachableHeapTaint(state, [arg]);
          objLabels = reached.labels;
          if (objLabels.size > 0) {
            return { state, value: D.opaque(reached.chainIds, 'Object', loc, objLabels) };
          }
        }
        const cell = Object.freeze({
          kind: 'object', fields: Object.freeze(fields), typeName: null, origin: loc,
        });
        state = writeHeapCell(state, objId, cell);
        let ref = D.objectRef(objId, null, loc);
        if (objLabels.size > 0) ref = D.withLabels(ref, objLabels);
        if (objChainIds.length > 0) ref = D.withAssumptionIds(ref, objChainIds);
        return { state, value: ref };
      }
      case 'hasOwn': {
        const objArg = unwrapPromiseValue(effectiveArgs[0]);
        const keyArg = unwrapPromiseValue(effectiveArgs[1]);
        const resVal = evalObjectHasKey(state, objArg, keyArg, false, loc);
        return { state, value: resVal || D.opaque([], 'Bool', loc) };
      }
      case 'create': {
        const proto = unwrapPromiseValue(effectiveArgs[0]);
        const objId = siteObjId(ctx, state, instr, 'oc');
        const fields = Object.create(null);
        const isNullProto = !!(proto && proto.kind === D.V.CONCRETE && proto.value === null);
        if (proto && proto.kind === D.V.OBJECT && proto.objId) {
          const pc = D.overlayGet(state.heap, proto.objId);
          if (pc && pc.fields) {
            for (const k in pc.fields) fields[k] = pc.fields[k];
          }
        }
        const cell = Object.freeze({
          kind: 'object',
          fields: Object.freeze(fields),
          typeName: null,
          origin: loc,
          nullProto: isNullProto,
        });
        state = writeHeapCell(state, objId, cell);
        return { state, value: D.objectRef(objId, null, loc) };
      }
      case 'defineProperty': {
        const target = unwrapPromiseValue(effectiveArgs[0]);
        const keyVal = unwrapPromiseValue(effectiveArgs[1]);
        const descVal = unwrapPromiseValue(effectiveArgs[2]);
        if (!target || target.kind === D.V.BOTTOM) {
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        const keyCands = extractStringCandidates(keyVal);
        let propVal = null;
        let getterFn = null;
        let setterFn = null;
        if (descVal && descVal.kind === D.V.OBJECT && descVal.objId) {
          const dc = D.overlayGet(state.heap, descVal.objId);
          if (dc && dc.fields) {
            if (hasOwn(dc.fields, 'value')) propVal = dc.fields.value;
            if (hasOwn(dc.fields, 'get')) getterFn = dc.fields.get;
            if (hasOwn(dc.fields, 'set')) setterFn = dc.fields.set;
          }
        }
        const targetVariants = D.disjunctVariants(target);
        const w = targetVariants.length > 1 || keyCands.length > 1;
        for (const ks of keyCands) {
          for (const tgt of targetVariants) {
            if (propVal) {
              state = await writePropCore(ctx, state, tgt, ks, propVal, loc, w);
            }
            if ((getterFn || setterFn) && tgt && tgt.kind === D.V.OBJECT && tgt.objId) {
              const tc = D.overlayGet(state.heap, tgt.objId);
              if (tc && tc.fields) {
                const nf = Object.assign(Object.create(null), tc.fields);
                if (!w) delete nf[ks];
                if (getterFn) nf[GETTER_PREFIX + ks + ACCESSOR_SUFFIX] = getterFn;
                if (setterFn) nf[SETTER_PREFIX + ks + ACCESSOR_SUFFIX] = setterFn;
                const nc = Object.freeze(Object.assign({}, tc, { fields: Object.freeze(nf) }));
                state = replaceHeapCell(state, tgt.objId, nc, w);
              }
            }
          }
        }
        return { state, value: target };
      }
      case 'defineProperties': {
        const target = unwrapPromiseValue(effectiveArgs[0]);
        const propsObj = unwrapPromiseValue(effectiveArgs[1]);
        if (!target || target.kind === D.V.BOTTOM) {
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        if (propsObj && propsObj.kind === D.V.OBJECT && propsObj.objId) {
          const pc = D.overlayGet(state.heap, propsObj.objId);
          if (pc && pc.fields) {
            const targetVariants = D.disjunctVariants(target);
            const w = targetVariants.length > 1;
            for (const ks in pc.fields) {
              if (ks.startsWith('__')) continue;
              const descVal = unwrapPromiseValue(pc.fields[ks]);
              let propVal = null;
              let getterFn = null;
              let setterFn = null;
              if (descVal && descVal.kind === D.V.OBJECT && descVal.objId) {
                const dc = D.overlayGet(state.heap, descVal.objId);
                if (dc && dc.fields) {
                  if (hasOwn(dc.fields, 'value')) propVal = dc.fields.value;
                  if (hasOwn(dc.fields, 'get')) getterFn = dc.fields.get;
                  if (hasOwn(dc.fields, 'set')) setterFn = dc.fields.set;
                }
              }
              for (const tgt of targetVariants) {
                if (propVal) {
                  state = await writePropCore(ctx, state, tgt, ks, propVal, loc, w);
                }
                if ((getterFn || setterFn) && tgt && tgt.kind === D.V.OBJECT && tgt.objId) {
                  const tc = D.overlayGet(state.heap, tgt.objId);
                  if (tc && tc.fields) {
                    const nf = Object.assign(Object.create(null), tc.fields);
                    if (!w) delete nf[ks];
                    if (getterFn) nf[GETTER_PREFIX + ks + ACCESSOR_SUFFIX] = getterFn;
                    if (setterFn) nf[SETTER_PREFIX + ks + ACCESSOR_SUFFIX] = setterFn;
                    const nc = Object.freeze(Object.assign({}, tc, { fields: Object.freeze(nf) }));
                    state = replaceHeapCell(state, tgt.objId, nc, w);
                  }
                }
              }
            }
          }
        }
        return { state, value: target };
      }
      case 'groupBy': {
        const itemsArg = unwrapPromiseValue(effectiveArgs[0]);
        const cb = effectiveArgs[1];
        const objId = siteObjId(ctx, state, instr, 'ogb');
        const fields = Object.create(null);
        const groupBuckets = new Map();
        const addBucket = (kStr, elem) => {
          let arr = groupBuckets.get(kStr);
          if (!arr) { arr = []; groupBuckets.set(kStr, arr); }
          arr.push(elem);
        };
        let dynamicElems = null;
        if (itemsArg && itemsArg.kind === D.V.OBJECT && itemsArg.objId) {
          const ic = D.overlayGet(state.heap, itemsArg.objId);
          if (ic && isArrayCell(itemsArg, ic)) {
            const info = inspectArrayCell(ic);
            if (info.exactLen !== null) {
              for (let i = 0; i < info.exactLen; i++) {
                if (!hasOwn(info.fields, String(i))) continue;
                const elem = info.fields[String(i)];
                if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
                  const r = await invokeCalleeValue(ctx, state, instr, cb, D.concrete(undefined, undefined, loc), [elem, D.concrete(i, 'number', loc)], loc);
                  state = r.state;
                  const kc = extractStringCandidates(r.value);
                  if (kc.length === 1) addBucket(kc[0], elem);
                  else dynamicElems = dynamicElems ? D.join(dynamicElems, elem) : elem;
                } else {
                  dynamicElems = dynamicElems ? D.join(dynamicElems, elem) : elem;
                }
              }
            } else if (info.joinedElems) {
              if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
                const r = await invokeCalleeValue(ctx, state, instr, cb, D.concrete(undefined, undefined, loc), [info.joinedElems, D.interval(0, Infinity, loc, undefined, true)], loc);
                state = r.state;
                const kc = extractStringCandidates(r.value);
                if (kc.length === 1) addBucket(kc[0], info.joinedElems);
                else dynamicElems = info.joinedElems;
              } else {
                dynamicElems = info.joinedElems;
              }
            }
          }
        } else if (itemsArg && (itemsArg.kind === D.V.OPAQUE || itemsArg.kind === D.V.TOP)) {
          const elem = (itemsArg.formula && itemsArg.formula.symName && itemsArg.labels && itemsArg.labels.size > 0)
            ? propLookupForVariant(ctx, state, itemsArg, { propName: '0' }, loc)
            : D.opaque(itemsArg.assumptionIds || [], null, loc, itemsArg.labels);
          if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
            const r = await invokeCalleeValue(ctx, state, instr, cb, D.concrete(undefined, undefined, loc), [elem, D.interval(0, Infinity, loc, undefined, true)], loc);
            state = r.state;
            const kc = extractStringCandidates(r.value);
            if (kc.length === 1) addBucket(kc[0], elem);
            else dynamicElems = elem;
          } else {
            dynamicElems = elem;
          }
        }
        let bIdx = 0;
        for (const [kStr, elems] of groupBuckets.entries()) {
          const arr = allocArrayFromValues(ctx, state, instr, 'ogba' + (bIdx++), elems, dynamicElems ? null : elems.length, loc);
          state = arr.state;
          fields[kStr] = arr.ref;
        }
        if (dynamicElems) {
          const dArr = allocArrayFromValues(ctx, state, instr, 'ogbd', [dynamicElems], null, loc);
          state = dArr.state;
          fields.__any__ = dArr.ref;
        }
        state = writeHeapCell(state, objId, Object.freeze({
          kind: 'Object', fields: Object.freeze(fields), typeName: null, origin: loc,
        }));
        const reached = collectReachableHeapTaint(state, itemsArg ? [itemsArg] : []);
        let ref = D.objectRef(objId, null, loc);
        if (reached.labels.size > 0) ref = D.withLabels(ref, reached.labels);
        if (reached.chainIds.length > 0) ref = D.withAssumptionIds(ref, reached.chainIds);
        return { state, value: ref };
      }
      default:
        break;
    }
  }

  // --- 4a2. Map.groupBy (ES2024) & Proxy.revocable ---
  if (tv.globalName === 'Map' && m === 'groupBy') {
    const itemsArg = unwrapPromiseValue(effectiveArgs[0]);
    const cb = effectiveArgs[1];
    const mapId = siteObjId(ctx, state, instr, 'mgb');
    const fields = Object.create(null);
    const groupBuckets = new Map();
    let dynamicElems = null;
    const addBucket = (slotKey, kVal, elem) => {
      let b = groupBuckets.get(slotKey);
      if (!b) { b = { kVal, elems: [] }; groupBuckets.set(slotKey, b); }
      b.elems.push(elem);
    };
    const processElem = async (elem, idxVal) => {
      if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
        const r = await invokeCalleeValue(ctx, state, instr, cb, D.concrete(undefined, undefined, loc), [elem, idxVal], loc);
        state = r.state;
        const slot = mapKeyForValue(r.value);
        if (slot) addBucket(slot, r.value, elem);
        else dynamicElems = dynamicElems ? D.join(dynamicElems, elem) : elem;
      } else {
        dynamicElems = dynamicElems ? D.join(dynamicElems, elem) : elem;
      }
    };
    if (itemsArg && itemsArg.kind === D.V.OBJECT && itemsArg.objId) {
      const ic = D.overlayGet(state.heap, itemsArg.objId);
      if (ic && isArrayCell(itemsArg, ic)) {
        const info = inspectArrayCell(ic);
        if (info.exactLen !== null) {
          for (let i = 0; i < info.exactLen; i++) {
            if (!hasOwn(info.fields, String(i))) continue;
            await processElem(info.fields[String(i)], D.concrete(i, 'number', loc));
          }
        } else if (info.joinedElems) {
          await processElem(info.joinedElems, D.interval(0, Infinity, loc, undefined, true));
        }
      }
    } else if (itemsArg && (itemsArg.kind === D.V.OPAQUE || itemsArg.kind === D.V.TOP)) {
      const elem = (itemsArg.formula && itemsArg.formula.symName && itemsArg.labels && itemsArg.labels.size > 0)
        ? propLookupForVariant(ctx, state, itemsArg, { propName: '0' }, loc)
        : D.opaque(itemsArg.assumptionIds || [], null, loc, itemsArg.labels);
      await processElem(elem, D.interval(0, Infinity, loc, undefined, true));
    }
    let bIdx = 0;
    let joinedKeys = null;
    for (const [slot, b] of groupBuckets.entries()) {
      const arr = allocArrayFromValues(ctx, state, instr, 'mgba' + (bIdx++), b.elems, dynamicElems ? null : b.elems.length, loc);
      state = arr.state;
      fields[slot] = arr.ref;
      joinedKeys = joinedKeys ? D.join(joinedKeys, b.kVal) : b.kVal;
    }
    if (joinedKeys) fields.__keys__ = joinedKeys;
    if (dynamicElems) {
      const dArr = allocArrayFromValues(ctx, state, instr, 'mgbd', [dynamicElems], null, loc);
      state = dArr.state;
      fields.__any__ = dArr.ref;
    }
    fields.size = dynamicElems
      ? D.interval(groupBuckets.size, Infinity, loc, undefined, true)
      : D.concrete(groupBuckets.size, 'number', loc);
    state = writeHeapCell(state, mapId, Object.freeze({
      kind: 'Map', fields: Object.freeze(fields), typeName: 'Map', origin: loc,
    }));
    return { state, value: D.objectRef(mapId, 'Map', loc) };
  }

  if (tv.globalName === 'Proxy' && m === 'revocable') {
    const pTarget = unwrapPromiseValue(effectiveArgs[0]) || D.concrete(undefined, undefined, loc);
    const pHandler = unwrapPromiseValue(effectiveArgs[1]) || D.concrete(undefined, undefined, loc);
    const proxyId = siteObjId(ctx, state, instr, 'prxp');
    const pFields = Object.create(null);
    pFields.__proxyTarget__ = pTarget;
    pFields.__proxyHandler__ = pHandler;
    state = writeHeapCell(state, proxyId, Object.freeze({
      kind: 'Proxy', fields: Object.freeze(pFields), typeName: pTarget.typeName || null, origin: loc,
    }));
    let proxyRef = D.objectRef(proxyId, pTarget.typeName || null, loc);
    if (pTarget.labels && pTarget.labels.size > 0) proxyRef = D.withLabels(proxyRef, pTarget.labels);
    if (pTarget.assumptionIds && pTarget.assumptionIds.length > 0) proxyRef = D.withAssumptionIds(proxyRef, pTarget.assumptionIds);
    const wrapId = siteObjId(ctx, state, instr, 'prxr');
    const wFields = Object.create(null);
    wFields.proxy = proxyRef;
    wFields.revoke = D.opaque([], 'Function', loc);
    state = writeHeapCell(state, wrapId, Object.freeze({
      kind: 'Object', fields: Object.freeze(wFields), typeName: null, origin: loc,
    }));
    return { state, value: D.objectRef(wrapId, null, loc) };
  }

  // --- 4b. Reflect static methods ---
  if (tv.globalName === 'Reflect') {
    if (m === 'get') {
      const target = unwrapPromiseValue(effectiveArgs[0]);
      const keyVal = unwrapPromiseValue(effectiveArgs[1]);
      if (!target || target.kind === D.V.BOTTOM) {
        return { state, value: D.concrete(undefined, undefined, loc) };
      }
      const keyCands = extractStringCandidates(keyVal);
      if (keyCands.length > 0) {
        let joined = null;
        for (const ks of keyCands) {
          for (const tgt of D.disjunctVariants(target)) {
            const v = propLookupForVariant(ctx, state, tgt, { propName: ks }, loc);
            joined = joined ? D.join(joined, v) : v;
          }
        }
        return { state, value: joined || D.concrete(undefined, undefined, loc) };
      }
      const reached = collectReachableHeapTaint(state, [target]);
      return { state, value: D.opaque(reached.chainIds, null, loc, reached.labels) };
    }
    if (m === 'set') {
      const target = unwrapPromiseValue(effectiveArgs[0]);
      const keyVal = unwrapPromiseValue(effectiveArgs[1]);
      const val = effectiveArgs[2] || D.concrete(undefined, undefined, loc);
      const keyCands = extractStringCandidates(keyVal);
      if (target && target.kind !== D.V.BOTTOM && keyCands.length > 0) {
        const targetVariants = D.disjunctVariants(target);
        const w = targetVariants.length > 1 || keyCands.length > 1;
        for (const ks of keyCands) {
          for (const tgt of targetVariants) {
            state = await writePropCore(ctx, state, tgt, ks, val, loc, w);
          }
        }
      }
      return { state, value: D.opaque([], 'Bool', loc) };
    }
    if (m === 'apply') {
      const fnVal = effectiveArgs[0];
      const thisArg = effectiveArgs[1] || D.concrete(undefined, undefined, loc);
      const arrArg = effectiveArgs[2];
      const callArgs = arrArg ? expandSpreadArgs(state, [arrArg], [0], loc) : [];
      return await invokeCalleeValue(ctx, state, instr, fnVal, thisArg, callArgs, loc);
    }
    if (m === 'construct') {
      const ctorVal = unwrapPromiseValue(effectiveArgs[0]);
      const arrArg = effectiveArgs[1];
      const callArgs = arrArg ? expandSpreadArgs(state, [arrArg], [0], loc) : [];
      const nextState = await applyConstructCore(ctx, state, instr, ctorVal, callArgs, loc);
      return { state: nextState, value: D.getReg(nextState, instr.dest) };
    }
    if (m === 'deleteProperty') {
      const target = unwrapPromiseValue(effectiveArgs[0]);
      const keyVal = unwrapPromiseValue(effectiveArgs[1]);
      const keyCands = extractStringCandidates(keyVal);
      if (target && target.kind === D.V.OBJECT && target.objId && keyCands.length === 1) {
        state = deletePropFromObjectCell(state, target.objId, keyCands[0], false, loc);
      }
      return { state, value: D.opaque([], 'Bool', loc) };
    }
  }

  // --- 4b1. Object.prototype.hasOwnProperty (`obj.hasOwnProperty(k)`) ---
  if (m === 'hasOwnProperty' && effectiveArgs.length >= 1) {
    const resVal = evalObjectHasKey(state, tv, effectiveArgs[0], false, loc);
    if (resVal) return { state, value: resVal };
  }

  // --- 4b2. EventTarget.dispatchEvent(ev) ---
  if (m === 'dispatchEvent' && effectiveArgs.length >= 1) {
    const evArg = unwrapPromiseValue(effectiveArgs[0]);
    for (const evVar of D.disjunctVariants(evArg)) {
      let evType = null;
      let detailFp = '';
      if (evVar && evVar.kind === D.V.OBJECT && evVar.objId) {
        const ec = D.overlayGet(state.heap, evVar.objId);
        const typeField = ec && ec.fields && ec.fields.type;
        if (typeField && typeField.kind === D.V.CONCRETE && typeof typeField.value === 'string') {
          evType = typeField.value;
        }
        if (ec && ec.fields && ec.fields.detail) {
          detailFp = ':' + D.valueFingerprint(ec.fields.detail);
        }
      }
      if (!evType) continue;
      if (!ctx._dispatchedEvents) ctx._dispatchedEvents = new Map();
      const prevEv = ctx._dispatchedEvents.get(evType);
      ctx._dispatchedEvents.set(evType, prevEv ? D.join(prevEv, evVar) : evVar);
      if (ctx._customEventListeners && ctx._customEventListeners.has(evType)) {
        if (!ctx._dispatchedFired) ctx._dispatchedFired = new Set();
        const listeners = ctx._customEventListeners.get(evType);
        const evFp = D.valueFingerprint(evVar) + detailFp;
        for (let li = 0; li < listeners.length; li++) {
          const item = listeners[li];
          const fireKey = evType + ':' + item.cb.functionId + ':' + evFp;
          if (ctx._dispatchedFired.has(fireKey)) continue;
          ctx._dispatchedFired.add(fireKey);
          const r = await invokeCalleeValue(
            ctx, state, item.instr || instr, item.cb,
            item.thisValue || tv || D.concrete(undefined, undefined, loc),
            [evVar], item.loc || loc
          );
          state = r.state;
        }
      }
    }
    return { state, value: D.opaque([], 'Bool', loc) };
  }

  // --- 4b3. MessagePort / BroadcastChannel postMessage(payload) ---
  if (m === 'postMessage' && effectiveArgs.length >= 1 && tv.kind === D.V.OBJECT && tv.objId) {
    const chCell = D.overlayGet(state.heap, tv.objId);
    let targetChanKey = null;
    let isBroadcast = false;
    if (chCell && chCell.kind === 'MessagePort' && chCell.fields && chCell.fields.__peerPort__) {
      const peer = chCell.fields.__peerPort__;
      if (peer.kind === D.V.CONCRETE && typeof peer.value === 'string') {
        targetChanKey = 'port:' + peer.value;
      }
    } else if (chCell && chCell.kind === 'BroadcastChannel' && chCell.fields && chCell.fields.__channelName__) {
      const cn = chCell.fields.__channelName__;
      if (cn.kind === D.V.CONCRETE && typeof cn.value === 'string') {
        targetChanKey = 'bc:' + cn.value;
        isBroadcast = true;
      }
    }
    if (targetChanKey) {
      const payload = unwrapPromiseValue(effectiveArgs[0]) || D.concrete(undefined, undefined, loc);
      const evId = siteObjId(ctx, state, instr, 'mev');
      const evFields = Object.create(null);
      evFields.type = D.concrete('message', 'string', loc);
      evFields.data = payload;
      const evCell = Object.freeze({
        kind: 'Event',
        fields: Object.freeze(evFields),
        typeName: 'MessageEvent',
        origin: loc,
      });
      state = writeHeapCell(state, evId, evCell);
      let evRef = D.objectRef(evId, 'MessageEvent', loc);
      const reached = collectReachableHeapTaint(state, [payload]);
      if (reached.labels.size > 0) {
        evRef = D.withLabels(evRef, reached.labels);
        if (reached.chainIds.length > 0) evRef = D.withAssumptionIds(evRef, reached.chainIds);
      }
      const fp = D.valueFingerprint(payload);
      if (!ctx._channelMessages) ctx._channelMessages = new Map();
      let msgList = ctx._channelMessages.get(targetChanKey);
      if (!msgList) { msgList = []; ctx._channelMessages.set(targetChanKey, msgList); }
      if (!msgList.some(entry => entry.senderObjId === tv.objId && entry.fp === fp)) {
        msgList.push({ evRef, senderObjId: tv.objId, fp });
      }
      if (ctx._channelListeners && ctx._channelListeners.has(targetChanKey)) {
        if (!ctx._channelFired) ctx._channelFired = new Set();
        const listeners = ctx._channelListeners.get(targetChanKey);
        for (let li = 0; li < listeners.length; li++) {
          const item = listeners[li];
          if (isBroadcast && item.ownerObjId === tv.objId) continue;
          const fireKey = targetChanKey + ':' + item.cb.functionId + ':' + fp;
          if (ctx._channelFired.has(fireKey)) continue;
          ctx._channelFired.add(fireKey);
          const r = await invokeCalleeValue(
            ctx, state, item.instr || instr, item.cb,
            item.thisValue || D.concrete(undefined, undefined, loc),
            [evRef], item.loc || loc
          );
          state = r.state;
        }
      }
      return { state, value: D.concrete(undefined, undefined, loc) };
    }
  }

  // --- 4c. Map / WeakMap instance methods ---
  if (tv.kind === D.V.OBJECT && tv.objId) {
    const mCell = D.overlayGet(state.heap, tv.objId);
    if (isMapCell(tv, mCell)) {
      const fields = (mCell && mCell.fields) || Object.create(null);
      switch (m) {
        case 'set': {
          const keyVal = unwrapPromiseValue(effectiveArgs[0]);
          const val = effectiveArgs[1] || D.concrete(undefined, undefined, loc);
          const nf = Object.assign(Object.create(null), fields);
          const slot = mapKeyForValue(keyVal);
          if (slot) {
            nf[slot] = (weak && nf[slot]) ? D.join(nf[slot], val) : val;
          } else {
            nf.__any__ = nf.__any__ ? D.join(nf.__any__, val) : val;
          }
          if (keyVal) {
            nf.__keys__ = nf.__keys__ ? D.join(nf.__keys__, keyVal) : keyVal;
          }
          const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) }));
          state = replaceHeapCell(state, tv.objId, nc, weak);
          return { state, value: tv };
        }
        case 'get': {
          const keyVal = unwrapPromiseValue(effectiveArgs[0]);
          const slot = mapKeyForValue(keyVal);
          const undef = D.concrete(undefined, undefined, loc);
          if (slot) {
            if (hasOwn(fields, slot)) {
              const exact = fields[slot];
              const res = fields.__any__ ? D.join(exact, fields.__any__) : exact;
              return { state, value: res };
            }
            if (fields.__any__) {
              return { state, value: D.join(fields.__any__, undef) };
            }
            return { state, value: undef };
          }
          const info = collectMapEntries(mCell, loc);
          if (info.joinedVals) {
            return { state, value: D.join(info.joinedVals, undef) };
          }
          return { state, value: undef };
        }
        case 'has': {
          const keyVal = unwrapPromiseValue(effectiveArgs[0]);
          const slot = mapKeyForValue(keyVal);
          if (slot && !fields.__any__) {
            return { state, value: D.concrete(hasOwn(fields, slot), 'boolean', loc) };
          }
          if (!fields.__any__) {
            const argF = keyVal ? formulaForValue(ctx, keyVal, loc) : null;
            if (argF && argF.expr && !argF.incompatible) {
              const info = collectMapEntries(mCell, loc);
              const allConcreteKeys = info.entries.every(e =>
                e.key && e.key.kind === D.V.CONCRETE && (typeof e.key.value !== 'object' || e.key.value === null)
              );
              if (allConcreteKeys) {
                if (info.entries.length === 0) {
                  return { state, value: D.concrete(false, 'boolean', loc) };
                }
                let disj = null;
                for (let ei = 0; ei < info.entries.length; ei++) {
                  const eqF = SMT.mkCmp('===', argF, SMT.mkConst(info.entries[ei].key.value));
                  if (!eqF || eqF.incompatible) { disj = null; break; }
                  disj = disj ? SMT.mkOr(disj, eqF) : eqF;
                }
                if (disj && !disj.incompatible) {
                  return { state, value: D.withFormula(D.opaque([], 'Bool', loc), disj) };
                }
              }
            }
          }
          return { state, value: D.opaque([], 'Bool', loc) };
        }
        case 'delete': {
          const keyVal = unwrapPromiseValue(effectiveArgs[0]);
          const slot = mapKeyForValue(keyVal);
          if (!weak && slot && hasOwn(fields, slot)) {
            const nf = Object.assign(Object.create(null), fields);
            delete nf[slot];
            const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) }));
            state = replaceHeapCell(state, tv.objId, nc, false);
          }
          return { state, value: D.opaque([], 'Bool', loc) };
        }
        case 'clear': {
          if (!weak) {
            const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(Object.create(null)) }));
            state = replaceHeapCell(state, tv.objId, nc, false);
          }
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        case 'values':
        case 'keys':
        case 'entries': {
          const info = collectMapEntries(mCell, loc);
          const out = [];
          for (let i = 0; i < info.entries.length; i++) {
            const e = info.entries[i];
            if (m === 'values') out.push(e.val);
            else if (m === 'keys') out.push(e.key);
            else {
              const pair = allocArrayFromValues(ctx, state, instr, 'me' + i, [e.key, e.val], 2, loc);
              state = pair.state;
              out.push(pair.ref);
            }
          }
          const res = allocArrayFromValues(ctx, state, instr, 'mv', out, info.hasDynamic ? null : out.length, loc);
          return { state: res.state, value: res.ref };
        }
        case 'forEach': {
          const cb = effectiveArgs[0];
          const cbThis = effectiveArgs[1] || D.concrete(undefined, undefined, loc);
          if (cb && cb.kind !== D.V.BOTTOM) {
            const info = collectMapEntries(mCell, loc);
            for (let i = 0; i < info.entries.length; i++) {
              const e = info.entries[i];
              const r = await invokeCalleeValue(ctx, state, instr, cb, cbThis, [e.val, e.key, tv], loc);
              state = r.state;
            }
          }
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        default:
          break;
      }
    }

    // --- 4d. Set instance methods ---
    if (isSetCell(tv, mCell)) {
      const fields = (mCell && mCell.fields) || Object.create(null);
      switch (m) {
        case 'add': {
          const val = effectiveArgs[0] || D.concrete(undefined, undefined, loc);
          const nf = Object.assign(Object.create(null), fields);
          const se = collectSetElements(mCell);
          if (!weak && se.exact) {
            nf[String(se.items.length)] = val;
            nf.size = D.concrete(se.items.length + 1, 'number', loc);
          } else {
            nf.__any__ = nf.__any__ ? D.join(nf.__any__, val) : val;
            nf.__widened__ = D.concrete(true, 'boolean', loc);
            nf.size = D.interval(0, Infinity, loc, undefined, true);
          }
          const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) }));
          state = replaceHeapCell(state, tv.objId, nc, weak);
          return { state, value: tv };
        }
        case 'has': {
          const arg = unwrapPromiseValue(effectiveArgs[0]);
          const se = collectSetElements(mCell);
          const allConcretePrim = se.exact && se.items.every(it =>
            it && it.kind === D.V.CONCRETE && (typeof it.value !== 'object' || it.value === null)
          );
          if (allConcretePrim) {
            if (arg && arg.kind === D.V.CONCRETE) {
              const av = arg.value;
              const found = se.items.some(it =>
                it.value === av || (Number.isNaN(it.value) && Number.isNaN(av))
              );
              return { state, value: D.concrete(found, 'boolean', loc) };
            }
            const argF = arg ? formulaForValue(ctx, arg, loc) : null;
            if (argF && argF.expr && !argF.incompatible) {
              if (se.items.length === 0) {
                return { state, value: D.concrete(false, 'boolean', loc) };
              }
              let disj = null;
              for (let si = 0; si < se.items.length; si++) {
                const eqF = SMT.mkCmp('===', argF, SMT.mkConst(se.items[si].value));
                if (!eqF || eqF.incompatible) { disj = null; break; }
                disj = disj ? SMT.mkOr(disj, eqF) : eqF;
              }
              if (disj && !disj.incompatible) {
                return { state, value: D.withFormula(D.opaque([], 'Bool', loc), disj) };
              }
            }
          }
          return { state, value: D.opaque([], 'Bool', loc) };
        }
        case 'delete':
          return { state, value: D.opaque([], 'Bool', loc) };
        case 'clear': {
          if (!weak) {
            const nf = Object.create(null);
            nf.size = D.concrete(0, 'number', loc);
            const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) }));
            state = replaceHeapCell(state, tv.objId, nc, false);
          }
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        case 'values':
        case 'keys':
        case 'entries': {
          const se = collectSetElements(mCell);
          const out = [];
          for (let i = 0; i < se.items.length; i++) {
            if (m === 'entries') {
              const pair = allocArrayFromValues(ctx, state, instr, 'se' + i, [se.items[i], se.items[i]], 2, loc);
              state = pair.state;
              out.push(pair.ref);
            } else {
              out.push(se.items[i]);
            }
          }
          const res = allocArrayFromValues(ctx, state, instr, 'sv', out, se.exact ? out.length : null, loc);
          return { state: res.state, value: res.ref };
        }
        case 'forEach': {
          const cb = effectiveArgs[0];
          const cbThis = effectiveArgs[1] || D.concrete(undefined, undefined, loc);
          if (cb && cb.kind !== D.V.BOTTOM) {
            const se = collectSetElements(mCell);
            for (let i = 0; i < se.items.length; i++) {
              const r = await invokeCalleeValue(ctx, state, instr, cb, cbThis, [se.items[i], se.items[i], tv], loc);
              state = r.state;
            }
          }
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        case 'union':
        case 'intersection':
        case 'difference':
        case 'symmetricDifference':
        case 'isSubsetOf':
        case 'isSupersetOf':
        case 'isDisjointFrom': {
          const other = unwrapPromiseValue(effectiveArgs[0]);
          const seA = collectSetElements(mCell);
          const otherCell = (other && other.kind === D.V.OBJECT && other.objId)
            ? D.overlayGet(state.heap, other.objId)
            : null;
          const seB = (otherCell && isSetCell(other, otherCell)) ? collectSetElements(otherCell) : null;
          const isExactConcreteSet = (se) => !!(se && se.exact && se.items.every(it =>
            it && it.kind === D.V.CONCRETE && (!it.labels || it.labels.size === 0)));
          const concreteKeys = (se) => {
            const s = new Set();
            for (const it of se.items) s.add((typeof it.value) + ':' + String(it.value));
            return s;
          };
          const concreteKey = (it) => (typeof it.value) + ':' + String(it.value);
          const allocSet = (items, exact, tag) => {
            const sid = siteObjId(ctx, state, instr, tag);
            const sf = Object.create(null);
            if (exact) {
              for (let i = 0; i < items.length; i++) sf[String(i)] = items[i];
              sf.size = D.concrete(items.length, 'number', loc);
            } else {
              let joined = null;
              for (const it of items) joined = joined ? D.join(joined, it) : it;
              if (joined) sf.__any__ = joined;
              sf.__widened__ = D.concrete(true, 'boolean', loc);
              sf.size = D.interval(0, Infinity, loc, undefined, true);
            }
            const sc = Object.freeze({ kind: 'Set', fields: Object.freeze(sf), typeName: 'Set', origin: loc });
            state = writeHeapCell(state, sid, sc);
            return D.objectRef(sid, 'Set', loc);
          };
          if (m === 'isSubsetOf' || m === 'isSupersetOf' || m === 'isDisjointFrom') {
            if (isExactConcreteSet(seA) && isExactConcreteSet(seB)) {
              const kA = concreteKeys(seA);
              const kB = concreteKeys(seB);
              let ans = true;
              if (m === 'isSubsetOf') {
                for (const k of kA) { if (!kB.has(k)) { ans = false; break; } }
              } else if (m === 'isSupersetOf') {
                for (const k of kB) { if (!kA.has(k)) { ans = false; break; } }
              } else {
                for (const k of kA) { if (kB.has(k)) { ans = false; break; } }
              }
              return { state, value: D.concrete(ans, 'boolean', loc) };
            }
            return { state, value: D.opaque([], 'Bool', loc) };
          }
          if (m === 'intersection') {
            if (isExactConcreteSet(seA) && isExactConcreteSet(seB)) {
              const kB = concreteKeys(seB);
              const kept = seA.items.filter(it => kB.has(concreteKey(it)));
              return { state, value: allocSet(kept, true, 'seti') };
            }
            if (isExactConcreteSet(seB)) {
              return { state, value: allocSet(seB.items, true, 'seti') };
            }
            if (isExactConcreteSet(seA)) {
              return { state, value: allocSet(seA.items, true, 'seti') };
            }
            const combined = seB ? seA.items.concat(seB.items) : seA.items.slice();
            return { state, value: allocSet(combined, false, 'seti') };
          }
          if (m === 'difference') {
            if (seB && isExactConcreteSet(seB)) {
              const kB = concreteKeys(seB);
              const kept = seA.items.filter(it =>
                !(it && it.kind === D.V.CONCRETE && (!it.labels || it.labels.size === 0) && kB.has(concreteKey(it))));
              return { state, value: allocSet(kept, seA.exact, 'setd') };
            }
            return { state, value: allocSet(seA.items, seA.exact, 'setd') };
          }
          if (m === 'union' || m === 'symmetricDifference') {
            if (m === 'symmetricDifference' && isExactConcreteSet(seA) && isExactConcreteSet(seB)) {
              const kA = concreteKeys(seA);
              const kB = concreteKeys(seB);
              const symItems = seA.items.filter(it => !kB.has(concreteKey(it)))
                .concat(seB.items.filter(it => !kA.has(concreteKey(it))));
              return { state, value: allocSet(symItems, true, 'sets') };
            }
            if (seB) {
              const exact = seA.exact && seB.exact;
              return { state, value: allocSet(seA.items.concat(seB.items), exact, 'setu') };
            }
            const reached = collectReachableHeapTaint(state, other ? [other] : []);
            const fallback = seA.items.slice();
            if (reached.labels.size > 0) fallback.push(D.opaque(reached.chainIds, null, loc, reached.labels));
            return { state, value: allocSet(fallback, false, 'setu') };
          }
          break;
        }
        default:
          break;
      }
    }

    // --- 4d2. Generator instance methods (`next()`) ---
    if (isGeneratorCell(tv, mCell) && m === 'next') {
      const se = collectSetElements(mCell);
      const resId = siteObjId(ctx, state, instr, 'gn');
      const resFields = Object.freeze({
        value: se.joined || D.concrete(undefined, undefined, loc),
        done: D.opaque([], 'Bool', loc),
      });
      const resCell = Object.freeze({
        kind: 'object', fields: resFields, typeName: null, origin: loc,
      });
      state = writeHeapCell(state, resId, resCell);
      return { state, value: D.objectRef(resId, null, loc) };
    }

    // --- 4d3. Live URL instance methods (`toString()`, `toJSON()`) ---
    if (mCell && (mCell.kind === 'URL' || tv.typeName === 'URL') && (m === 'toString' || m === 'toJSON')) {
      const hrefVal = (mCell.fields && mCell.fields.href) || D.opaque(tv.assumptionIds || [], 'String', loc, tv.labels);
      return { state, value: hrefVal };
    }

    // --- 4d3b. Live TrustedTypePolicy instance methods (`createHTML`, `createScript`, `createScriptURL`) ---
    if (mCell && (mCell.kind === 'TrustedTypePolicy' || tv.typeName === 'TrustedTypePolicy') &&
        (m === 'createHTML' || m === 'createScript' || m === 'createScriptURL')) {
      const cbKey = '__' + m + '__';
      const cb = mCell.fields && mCell.fields[cbKey];
      if (cb && isCallableValue(ctx, cb)) {
        const r = await invokeCalleeValue(ctx, state, instr, cb, tv, effectiveArgs, loc);
        return { state: r.state, value: r.value };
      }
      if (mCell.fields && mCell.fields.__hasRules__) {
        return { state, value: D.concrete(undefined, undefined, loc) };
      }
    }

    // --- 4d4. Live URLSearchParams instance mutations (`set`, `append`, `delete`, `toString`) ---
    if (mCell && (mCell.kind === 'URLSearchParams' || tv.typeName === 'URLSearchParams')) {
      if (m === 'set' || m === 'append') {
        const keyArg = unwrapPromiseValue(effectiveArgs[0]);
        const valArg = effectiveArgs[1] || D.concrete('', 'string', loc);
        const nf = Object.assign(Object.create(null), mCell.fields || Object.create(null));
        const slot = (keyArg && keyArg.kind === D.V.CONCRETE && keyArg.value != null)
          ? 'p:' + String(keyArg.value)
          : '__any__';
        if (m === 'set' && !weak && slot !== '__any__') {
          nf[slot] = valArg;
        } else if (m === 'append' && slot !== '__any__' && !hasOwn(nf, slot) && nf.__tainted__) {
          const priorTaint = D.opaque(tv.assumptionIds || [], 'String', loc,
            mergeLabelSets(tv.labels, Object.freeze(new Set(['url']))));
          nf[slot] = D.join(priorTaint, valArg);
        } else {
          nf[slot] = nf[slot] ? D.join(nf[slot], valArg) : valArg;
        }
        if (valArg && valArg.labels && valArg.labels.size > 0) {
          nf.__any__ = nf.__any__ ? D.join(nf.__any__, valArg) : valArg;
        }
        const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) }));
        state = replaceHeapCell(state, tv.objId, nc, weak);
        // Propagate taint from `u.searchParams.set/append(...)` back to the owning `URL` object.
        const ownerIdVal = nf.__ownerUrl__;
        if (ownerIdVal && ownerIdVal.kind === D.V.CONCRETE && typeof ownerIdVal.value === 'string') {
          const ownerCell = D.overlayGet(state.heap, ownerIdVal.value);
          if (ownerCell && ownerCell.fields) {
            const prevHref = ownerCell.fields.href || D.opaque([], 'String', loc);
            const prevSearch = ownerCell.fields.search || D.opaque([], 'String', loc);
            const reached = collectReachableHeapTaint(state, [prevHref, keyArg, valArg]);
            const nextHref = D.opaque(reached.chainIds, 'String', loc, reached.labels);
            const searchReached = collectReachableHeapTaint(state, [prevSearch, keyArg, valArg]);
            const nextSearch = D.opaque(searchReached.chainIds, 'String', loc, searchReached.labels);
            state = writeHeapField(state, ownerIdVal.value, 'href', nextHref);
            state = writeHeapField(state, ownerIdVal.value, 'search', nextSearch);
          }
        }
        return { state, value: D.concrete(undefined, undefined, loc) };
      }
      if (m === 'delete') {
        const keyArg = unwrapPromiseValue(effectiveArgs[0]);
        if (!weak && keyArg && keyArg.kind === D.V.CONCRETE && keyArg.value != null) {
          const slot = 'p:' + String(keyArg.value);
          if (mCell.fields && hasOwn(mCell.fields, slot)) {
            const nf = Object.assign(Object.create(null), mCell.fields);
            delete nf[slot];
            const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) }));
            state = replaceHeapCell(state, tv.objId, nc, false);
          }
        }
        return { state, value: D.concrete(undefined, undefined, loc) };
      }
      if (m === 'has') {
        const keyArg = unwrapPromiseValue(effectiveArgs[0]);
        if (keyArg && keyArg.kind === D.V.CONCRETE && keyArg.value != null) {
          const slot = 'p:' + String(keyArg.value);
          if (mCell.fields && hasOwn(mCell.fields, slot)) {
            return { state, value: D.concrete(true, 'boolean', loc) };
          }
          if (!mCell.fields || (!mCell.fields.__tainted__ && !mCell.fields.__any__)) {
            return { state, value: D.concrete(false, 'boolean', loc) };
          }
        }
        return { state, value: D.opaque([], 'Bool', loc) };
      }
      if (m === 'toString') {
        const fields = mCell.fields || Object.create(null);
        if (!fields.__tainted__ && !fields.__any__ && typeof URLSearchParams === 'function') {
          let allConcrete = true;
          const sp = new URLSearchParams();
          for (const k in fields) {
            if (!k.startsWith('p:')) continue;
            const fv = fields[k];
            if (fv && fv.kind === D.V.CONCRETE && fv.value !== undefined) {
              sp.append(k.slice(2), String(fv.value));
            } else {
              allConcrete = false;
              break;
            }
          }
          if (allConcrete) {
            const reachedC = collectReachableHeapTaint(state, [tv]);
            return { state, value: D.concrete(sp.toString(), 'string', loc, reachedC.labels) };
          }
        }
        const vals = [tv];
        if (mCell.fields) {
          for (const k in mCell.fields) {
            if (k === '__ownerUrl__') continue;
            vals.push(mCell.fields[k]);
          }
        }
        const reached = collectReachableHeapTaint(state, vals);
        if (mCell.fields && mCell.fields.__tainted__) {
          const labels = mergeLabelSets(reached.labels, Object.freeze(new Set(['url'])));
          return { state, value: D.opaque(reached.chainIds, 'String', loc, labels) };
        }
        return { state, value: D.opaque(reached.chainIds, 'String', loc, reached.labels) };
      }
    }

    // --- 4d5. Live Headers & FormData instance methods ---
    if (mCell && (mCell.kind === 'Headers' || mCell.kind === 'FormData')) {
      const isHeaders = mCell.kind === 'Headers';
      const prefix = isHeaders ? 'h:' : 'f:';
      const fallbackLabel = isHeaders ? 'network' : 'postMessage';
      const fields = mCell.fields || Object.create(null);
      const findSlot = (rawName) => {
        const direct = prefix + rawName;
        if (hasOwn(fields, direct)) return direct;
        if (!isHeaders) return null;
        const lower = rawName.toLowerCase();
        for (const k in fields) {
          if (k.startsWith('h:') && k.slice(2).toLowerCase() === lower) return k;
        }
        return null;
      };
      if (m === 'set' || m === 'append') {
        const keyArg = unwrapPromiseValue(effectiveArgs[0]);
        const valArg = effectiveArgs[1] || D.concrete('', 'string', loc);
        const nf = Object.assign(Object.create(null), fields);
        if (keyArg && keyArg.kind === D.V.CONCRETE && keyArg.value != null) {
          const rawKey = String(keyArg.value);
          const existing = findSlot(rawKey);
          const slot = existing || (prefix + rawKey);
          if (m === 'set' && !weak) {
            if (existing && existing !== prefix + rawKey) delete nf[existing];
            nf[prefix + rawKey] = valArg;
          } else if (m === 'append' && isHeaders && !weak && existing &&
              nf[existing] && nf[existing].kind === D.V.CONCRETE && typeof nf[existing].value === 'string' &&
              valArg && valArg.kind === D.V.CONCRETE && typeof valArg.value === 'string') {
            nf[existing] = D.concrete(nf[existing].value + ', ' + valArg.value, 'string', loc);
          } else {
            nf[slot] = nf[slot] ? D.join(nf[slot], valArg) : valArg;
          }
        } else {
          nf.__any__ = nf.__any__ ? D.join(nf.__any__, valArg) : valArg;
        }
        const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) }));
        state = replaceHeapCell(state, tv.objId, nc, weak);
        return { state, value: D.concrete(undefined, undefined, loc) };
      }
      if (m === 'delete') {
        const keyArg = unwrapPromiseValue(effectiveArgs[0]);
        if (!weak && keyArg && keyArg.kind === D.V.CONCRETE && keyArg.value != null) {
          const existing = findSlot(String(keyArg.value));
          if (existing) {
            const nf = Object.assign(Object.create(null), fields);
            delete nf[existing];
            const nc = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) }));
            state = replaceHeapCell(state, tv.objId, nc, false);
          }
        }
        return { state, value: D.concrete(undefined, undefined, loc) };
      }
      if (m === 'has') {
        const keyArg = unwrapPromiseValue(effectiveArgs[0]);
        if (keyArg && keyArg.kind === D.V.CONCRETE && keyArg.value != null) {
          const existing = findSlot(String(keyArg.value));
          if (existing) return { state, value: D.concrete(true, 'boolean', loc) };
          if (!fields.__tainted__ && !fields.__any__) {
            return { state, value: D.concrete(false, 'boolean', loc) };
          }
        }
        return { state, value: D.opaque([], 'Bool', loc) };
      }
      if (m === 'get' || (!isHeaders && m === 'getAll')) {
        const keyArg = unwrapPromiseValue(effectiveArgs[0]);
        let res = null;
        if (keyArg && keyArg.kind === D.V.CONCRETE && keyArg.value != null) {
          const existing = findSlot(String(keyArg.value));
          if (existing) res = fields[existing];
          if (fields.__any__) res = res ? D.join(res, fields.__any__) : fields.__any__;
        } else {
          for (const k in fields) {
            if (k !== '__any__' && !k.startsWith(prefix)) continue;
            res = res ? D.join(res, fields[k]) : fields[k];
          }
        }
        if (fields.__tainted__) {
          const fallback = D.opaque(tv.assumptionIds || [], 'String', loc,
            mergeLabelSets(tv.labels, Object.freeze(new Set([fallbackLabel]))));
          res = res ? D.join(res, fallback) : fallback;
        }
        if (m === 'getAll') {
          const elems = res ? [res] : [];
          const arr = allocArrayFromValues(ctx, state, instr, 'fdga', elems, elems.length, loc);
          return { state: arr.state, value: arr.ref };
        }
        return { state, value: res || D.concrete(null, 'null', loc) };
      }
      if (m === 'keys' || m === 'values' || m === 'entries') {
        const items = [];
        for (const k in fields) {
          if (!k.startsWith(prefix)) continue;
          const kVal = D.concrete(k.slice(prefix.length), 'string', loc);
          const vVal = fields[k];
          if (m === 'keys') items.push(kVal);
          else if (m === 'values') items.push(vVal);
          else {
            const pair = allocArrayFromValues(ctx, state, instr, 'hfe', [kVal, vVal], 2, loc);
            state = pair.state;
            items.push(pair.ref);
          }
        }
        if (fields.__any__) {
          const anyK = D.opaque([], 'String', loc);
          const anyV = fields.__any__;
          if (m === 'keys') items.push(anyK);
          else if (m === 'values') items.push(anyV);
          else {
            const pair = allocArrayFromValues(ctx, state, instr, 'hfe', [anyK, anyV], 2, loc);
            state = pair.state;
            items.push(pair.ref);
          }
        }
        if (fields.__tainted__) {
          const tvVal = D.opaque(tv.assumptionIds || [], 'String', loc,
            mergeLabelSets(tv.labels, Object.freeze(new Set([fallbackLabel]))));
          if (m === 'keys' || m === 'values') items.push(tvVal);
          else {
            const pair = allocArrayFromValues(ctx, state, instr, 'hfe', [tvVal, tvVal], 2, loc);
            state = pair.state;
            items.push(pair.ref);
          }
        }
        const arr = allocArrayFromValues(ctx, state, instr, 'hfi', items, items.length, loc);
        return { state: arr.state, value: arr.ref };
      }
    }
  }

  // --- 4e0. Synchronous `forEach` on URLSearchParams / Headers / FormData ---
  // In JS, `.forEach(cb)` runs synchronously, so any closure-captured outer
  // variable mutated inside `cb` (e.g. `p.forEach(v => { h += v; })`) must
  // propagate back into the caller's heap state immediately.
  if (m === 'forEach' &&
      (tv.typeName === 'URLSearchParams' || tv.typeName === 'Headers' || tv.typeName === 'FormData')) {
    const cb = effectiveArgs[0];
    const cbThis = effectiveArgs[1] || D.concrete(undefined, undefined, loc);
    if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
      const pairInfo = collectWebPairEntries(ctx, state, tv, loc);
      if (pairInfo) {
        for (let i = 0; i < pairInfo.entries.length; i++) {
          const e = pairInfo.entries[i];
          const r = await invokeCalleeValue(ctx, state, instr, cb, cbThis, [e.val, e.key, tv], loc);
          state = r.state;
        }
        if (pairInfo.hasTainted) {
          const tvVal = D.opaque(pairInfo.chainIds, 'String', loc, pairInfo.taintedLabels);
          const tvKey = D.opaque(pairInfo.chainIds, 'String', loc, pairInfo.taintedLabels);
          const r = await invokeCalleeValue(ctx, state, instr, cb, cbThis, [tvVal, tvKey, tv], loc);
          state = r.state;
        }
        return { state, value: D.concrete(undefined, undefined, loc) };
      }
    }
  }

  // --- 4e. URLSearchParams.prototype.get(name) / getAll(name) named query-param model ---
  if (tv.typeName === 'URLSearchParams' && (m === 'get' || m === 'getAll')) {
    const keyArg = unwrapPromiseValue(effectiveArgs[0]);
    if (keyArg && keyArg.kind === D.V.CONCRETE && typeof keyArg.value === 'string' && keyArg.value.length > 0) {
      const paramName = keyArg.value;
      let storedVal = null;
      let isFromSafeHeap = false;
      if (tv.kind === D.V.OBJECT && tv.objId) {
        const spCell = D.overlayGet(state.heap, tv.objId);
        if (spCell && spCell.fields) {
          storedVal = spCell.fields['p:' + paramName] || null;
          if (!spCell.fields.__tainted__) {
            isFromSafeHeap = true;
          }
        }
      }
      if (storedVal) {
        if (m === 'getAll') {
          const arr = allocArrayFromValues(ctx, state, instr, 'spga', [storedVal], 1, loc);
          return { state: arr.state, value: arr.ref };
        }
        return { state, value: storedVal };
      }
      if (isFromSafeHeap) {
        if (m === 'getAll') {
          const arr = allocArrayFromValues(ctx, state, instr, 'spga', [], 0, loc);
          return { state: arr.state, value: arr.ref };
        }
        return { state, value: D.concrete(null, 'null', loc) };
      }
      const chainIds = tv.assumptionIds ? tv.assumptionIds.slice() : [];
      const assumption = ctx.assumptions.raise(
        REASONS.ATTACKER_INPUT,
        'URLSearchParams.' + m + '(' + JSON.stringify(paramName) + ') reads attacker-controlled query parameter',
        loc,
        { affects: paramName, chain: chainIds.length > 0 ? chainIds : undefined }
      );
      chainIds.push(assumption.id);
      const deliv = 'location-search';
      recordSourceDelivery(ctx, 'url', deliv, assumption.id, paramName);
      const sym = allocSourceSym(
        ctx, 'url', loc, 'URLSearchParams.' + m + ':' + paramName, 'String', 'page',
        { delivery: deliv, queryParam: paramName, typeName: 'URLSearchParams', prop: m }
      );
      const out = D.withFormula(D.opaque(chainIds, 'String', loc, ['url']), sym);
      if (m === 'getAll') {
        const arr = allocArrayFromValues(ctx, state, instr, 'spga', [out], null, loc);
        return { state: arr.state, value: arr.ref };
      }
      return { state, value: out };
    }
  }

  // --- 5. JSON static methods ---
  if (tv.globalName === 'JSON') {
    if (m === 'stringify') {
      const arg = unwrapPromiseValue(effectiveArgs[0]);
      const replacerArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      const spaceArg = effectiveArgs.length >= 3 ? unwrapPromiseValue(effectiveArgs[2]) : null;
      const hasCustomReplacer = !!(replacerArg && !(replacerArg.kind === D.V.CONCRETE &&
        (replacerArg.value === null || replacerArg.value === undefined)));
      const hasSpace = !!(spaceArg && !(spaceArg.kind === D.V.CONCRETE &&
        (spaceArg.value === null || spaceArg.value === undefined)));
      const reached = collectReachableHeapTaint(state, arg ? [arg] : []);
      if (!hasCustomReplacer && !hasSpace && arg && arg.kind === D.V.CONCRETE &&
          (typeof arg.value === 'string' || typeof arg.value === 'number' ||
           typeof arg.value === 'boolean' || arg.value === null)) {
        let out = D.concrete(JSON.stringify(arg.value), 'string', loc, reached.labels);
        if (reached.chainIds.length > 0) out = D.withAssumptionIds(out, reached.chainIds);
        return { state, value: out };
      }
      // Concrete folding for acyclic plain Object / Array graphs with concrete
      // primitive values (so `fetch(url, { body: JSON.stringify({ user: "alice" }) })`
      // exposes its exact JSON body to fetch-trace / Copy cURL and constant checks fold).
      if (!hasCustomReplacer && !hasSpace && arg && arg.kind === D.V.OBJECT && arg.objId) {
        const concreteJson = serializeConcreteHeapJson(state, arg);
        if (concreteJson !== null) {
          let out = D.concrete(concreteJson, 'string', loc, reached.labels);
          if (reached.chainIds.length > 0) out = D.withAssumptionIds(out, reached.chainIds);
          return { state, value: out };
        }
      }
      // Exact SMT modeling for `JSON.stringify(str)` when the operand is a known
      // string and no custom replacer is given: JSON wraps the string in `"..."`
      // and escapes `\`, `"`, `\n`, `\r` via `(js.jsonStringifyInner X)`.
      // Represented as `(str.++ "\"" (js.jsonStringifyInner X) "\"")` so the
      // JS/HTML context oracles see the surrounding quotes and the two-step
      // decoder solver uses a lightweight exact regex automaton (zero nested
      // `str.replace_all` overhead in Z3).
      let out = D.opaque(reached.chainIds, 'String', loc, reached.labels);
      if (!hasCustomReplacer && arg && isStringLikeValue(arg)) {
        const argF = formulaForValue(ctx, arg, loc);
        if (argF && argF.expr && argF.stringResult) {
          const innerF = {
            expr: '(js.jsonStringifyInner ' + argF.expr + ')',
            sorts: argF.sorts || Object.create(null),
            isBool: false,
            stringResult: true,
          };
          const quoted = SMT.mkConcat(SMT.mkConst('"'), SMT.mkConcat(innerF, SMT.mkConst('"')));
          if (quoted && !quoted.incompatible) out = D.withFormula(out, quoted);
        }
      }
      return { state, value: out };
    }
    if (m === 'parse') {
      const arg = unwrapPromiseValue(effectiveArgs[0]);
      const reached = collectReachableHeapTaint(state, arg ? [arg] : []);
      // JSON.parse unpacks strings, so do NOT carry sanitizedFor.
      // When parsing a bare symbolic attacker string (e.g. `JSON.parse(ev.data)`),
      // attach its parent formula + `jsonDecoded: true` so downstream field
      // accesses (`d.type === "run"`, `eval(d.code)`) allocate JSON-encoded
      // child symbols and Z3 synthesizes a real JSON string payload!
      // When parsing a derived formula (e.g. `JSON.parse(location.hash.slice(1))`
      // or `JSON.parse(atob(location.hash.slice(1)))`), allocate a virtual
      // `__json_<id>` root recording `jsonSourceExpr` so taint-report solves
      // field constraints first and then solves `(= jsonSourceExpr jsonStr)`.
      let out = D.opaque(reached.chainIds, 'Object', loc, reached.labels);
      if (arg && arg.formula && arg.labels && arg.labels.size > 0) {
        const argSymMeta = (arg.formula.symName && ctx._symbolTable)
          ? ctx._symbolTable[arg.formula.symName]
          : null;
        const isVirtualChild = !!(argSymMeta && argSymMeta.parent && ctx._symbolTable &&
          ctx._symbolTable[argSymMeta.parent] &&
          (ctx._symbolTable[argSymMeta.parent].splitRoot ||
           ctx._symbolTable[argSymMeta.parent].jsonRoot ||
           ctx._symbolTable[argSymMeta.parent].regexRoot));
        if (arg.formula.symName && !isVirtualChild) {
          out = Object.freeze(Object.assign({}, D.withFormula(out, arg.formula), { jsonDecoded: true }));
        } else if (arg.formula.expr) {
          const jsonRootName = '__json_' + instr._id;
          const firstLabel = Array.from(arg.labels)[0] || 'url';
          if (!ctx._symbolTable) ctx._symbolTable = Object.create(null);
          ctx._symbolTable[jsonRootName] = {
            name: jsonRootName,
            label: firstLabel,
            delivery: null,
            jsonRoot: true,
            jsonSourceExpr: arg.formula.expr,
            jsonSourceSorts: arg.formula.sorts || Object.create(null),
            fnId: ctx.currentFn ? ctx.currentFn.id : null,
          };
          const rootSym = SMT.mkSym(jsonRootName, 'String');
          out = Object.freeze(Object.assign({}, D.withFormula(out, rootSym), { jsonDecoded: true }));
        }
      }
      return { state, value: out };
    }
  }

  // --- 5b. Math.* and Number.* static numeric methods (concrete folding; TypeDB handles sanitization) ---
  if ((tv.globalName === 'Math' || tv.typeName === 'GlobalMath') && typeof Math[m] === 'function' && m !== 'random') {
    const allNum = effectiveArgs.every(a => {
      const u = unwrapPromiseValue(a);
      return u && u.kind === D.V.CONCRETE && (typeof u.value === 'number' || typeof u.value === 'string' || typeof u.value === 'boolean');
    });
    if (allNum && effectiveArgs.length > 0) {
      const numArgs = effectiveArgs.map(a => Number(unwrapPromiseValue(a).value));
      const res = Math[m].apply(Math, numArgs);
      return { state, value: D.withFormula(D.concrete(res, 'number', loc), SMT.mkConst(res)) };
    }
  }
  if ((tv.globalName === 'Number' || tv.typeName === 'GlobalNumber') && typeof Number[m] === 'function') {
    const allPrim = effectiveArgs.every(a => {
      const u = unwrapPromiseValue(a);
      return u && u.kind === D.V.CONCRETE && (typeof u.value === 'number' || typeof u.value === 'string' || typeof u.value === 'boolean');
    });
    if (allPrim && effectiveArgs.length > 0) {
      const rawArgs = effectiveArgs.map(a => unwrapPromiseValue(a).value);
      const res = Number[m].apply(Number, rawArgs);
      const typeTag = typeof res === 'boolean' ? 'boolean' : 'number';
      return { state, value: D.withFormula(D.concrete(res, typeTag, loc), SMT.mkConst(res)) };
    }
  }

  // --- 6. Array static methods ---
  if (tv.globalName === 'Array') {
    if (m === 'of') {
      const res = allocArrayFromValues(ctx, state, instr, 'ao', effectiveArgs, effectiveArgs.length, loc);
      return { state: res.state, value: res.ref };
    }
    if (m === 'isArray') {
      const arg = unwrapPromiseValue(effectiveArgs[0]);
      if (!arg || arg.kind === D.V.BOTTOM) return { state, value: D.concrete(false, 'boolean', loc) };
      if (arg.kind === D.V.OBJECT && arg.objId) {
        const c = D.overlayGet(state.heap, arg.objId);
        return { state, value: D.concrete(isArrayCell(arg, c), 'boolean', loc) };
      }
      if (arg.kind === D.V.CONCRETE || arg.kind === D.V.INTERVAL || arg.kind === D.V.CLOSURE) {
        return { state, value: D.concrete(false, 'boolean', loc) };
      }
      return { state, value: D.opaque([], 'Bool', loc) };
    }
    if (m === 'from') {
      const iter = unwrapPromiseValue(effectiveArgs[0]);
      const mapFn = effectiveArgs[1];
      const mapThis = effectiveArgs[2] || D.concrete(undefined, undefined, loc);
      let elems = [];
      let exact = true;
      const web = collectWebPairEntries(ctx, state, iter, loc);
      if (web) {
        exact = !web.hasTainted;
        for (let i = 0; i < web.entries.length; i++) {
          const pair = allocArrayFromValues(
            ctx, state, instr, 'afw' + i,
            [web.entries[i].key, web.entries[i].val], 2, loc
          );
          state = pair.state;
          elems.push(pair.ref);
        }
        if (web.hasTainted) {
          const kVal = D.opaque(web.chainIds, 'String', loc, web.taintedLabels);
          const vVal = D.opaque(web.chainIds, 'String', loc, web.taintedLabels);
          const pair = allocArrayFromValues(ctx, state, instr, 'afwt', [kVal, vVal], 2, loc);
          state = pair.state;
          elems.push(pair.ref);
        }
      } else if (iter && iter.kind === D.V.OBJECT && iter.objId) {
        const c = D.overlayGet(state.heap, iter.objId);
        if (isArrayCell(iter, c)) {
          const info = inspectArrayCell(c);
          if (info.exactLen !== null) {
            for (let i = 0; i < info.exactLen; i++) {
              elems.push(hasOwn(info.fields, String(i)) ? info.fields[String(i)] : D.concrete(undefined, undefined, loc));
            }
          } else {
            exact = false;
            if (info.joinedElems) elems.push(info.joinedElems);
          }
        } else if (isSetCell(iter, c) || isGeneratorCell(iter, c)) {
          const se = collectSetElements(c);
          exact = se.exact;
          elems = se.items.slice();
        } else if (isMapCell(iter, c)) {
          const me = collectMapEntries(c, loc);
          exact = !me.hasDynamic;
          for (let i = 0; i < me.entries.length; i++) {
            const pair = allocArrayFromValues(ctx, state, instr, 'afm' + i, [me.entries[i].key, me.entries[i].val], 2, loc);
            state = pair.state;
            elems.push(pair.ref);
          }
        } else {
          exact = false;
          const reached = collectReachableHeapTaint(state, [iter]);
          elems.push(D.opaque(reached.chainIds, null, loc, reached.labels));
        }
      } else if (iter && iter.kind === D.V.CONCRETE && typeof iter.value === 'string') {
        for (let i = 0; i < iter.value.length; i++) {
          let ch = D.concrete(iter.value[i], 'string', loc, iter.labels);
          if (iter.assumptionIds) ch = D.withAssumptionIds(ch, iter.assumptionIds);
          elems.push(ch);
        }
      } else if (iter) {
        exact = false;
        let joined = null;
        for (const iv of D.disjunctVariants(iter)) {
          const iterType = iteratedElementTypeForValue(ctx, iv);
          const reached = collectReachableHeapTaint(state, [iv]);
          const e = D.opaque(reached.chainIds, iterType, loc, reached.labels);
          joined = joined ? D.join(joined, e) : e;
        }
        if (joined) elems.push(joined);
      }
      if (mapFn && mapFn.kind !== D.V.BOTTOM && !(mapFn.kind === D.V.CONCRETE && mapFn.value == null)) {
        const mapped = [];
        for (let i = 0; i < elems.length; i++) {
          const idxVal = exact ? D.concrete(i, 'number', loc) : D.interval(0, Infinity, loc, undefined, true);
          const r = await invokeCalleeValue(ctx, state, instr, mapFn, mapThis, [elems[i], idxVal], loc);
          state = r.state;
          mapped.push(r.value);
        }
        elems = mapped;
      }
      const res = allocArrayFromValues(ctx, state, instr, 'af', elems, exact ? elems.length : null, loc);
      return { state: res.state, value: res.ref };
    }
  }

  // --- 7. Promise static methods ---
  if (tv.globalName === 'Promise') {
    if (m === 'resolve') {
      return { state, value: wrapPromiseValue(effectiveArgs[0], loc) };
    }
    if (m === 'reject') {
      return {
        state,
        value: wrapPromiseValue(null, loc, effectiveArgs[0] || D.concrete(undefined, undefined, loc)),
      };
    }
    if (m === 'try') {
      const fnArg = effectiveArgs[0];
      const fnArgs = effectiveArgs.slice(1);
      if (!fnArg || fnArg.kind === D.V.BOTTOM) {
        return { state, value: wrapPromiseValue(D.concrete(undefined, undefined, loc), loc) };
      }
      const prevThrown = D.getReg(state, '__pendingThrown__');
      let callState = D.setReg(state, '__pendingThrown__', D.bottom());
      const res = await invokeCalleeValue(
        ctx, callState, instr, fnArg, D.concrete(undefined, undefined, loc), fnArgs, loc
      );
      const thrown = D.getReg(res.state, '__pendingThrown__');
      const nextState = D.setReg(res.state, '__pendingThrown__', prevThrown);
      const hasThrown = !!(thrown && thrown.kind !== D.V.BOTTOM);
      const retVal = res.value;
      const hasRet = !!(retVal && retVal.kind !== D.V.BOTTOM);
      if (hasThrown && !hasRet) {
        return { state: nextState, value: wrapPromiseValue(null, loc, thrown) };
      }
      if (!hasThrown && retVal && retVal.typeName === 'Promise') {
        return { state: nextState, value: retVal };
      }
      return {
        state: nextState,
        value: wrapPromiseValue(hasRet ? retVal : null, loc, hasThrown ? thrown : null),
      };
    }
    if (m === 'withResolvers') {
      if (!ctx._promiseResolveBoxes) ctx._promiseResolveBoxes = new Map();
      const token = 'pwr_' + instr._id + '_' + ctx._promiseResolveBoxes.size;
      const box = {
        value: null,
        rejected: null,
        onFulfilled: [],
        onRejected: [],
        fired: new Set(),
      };
      ctx._promiseResolveBoxes.set(token, box);
      const resolveFn = Object.freeze(Object.assign({},
        D.opaque([], 'Function', loc),
        { _promiseResolveToken: token }
      ));
      const rejectFn = Object.freeze(Object.assign({},
        D.opaque([], 'Function', loc),
        { _promiseRejectToken: token }
      ));
      const promVal = Object.freeze(Object.assign({},
        D.opaque([], 'Promise', loc),
        { _promiseBox: box }
      ));
      const resId = siteObjId(ctx, state, instr, 'pwr');
      const resCell = Object.freeze({
        kind: 'Object',
        fields: Object.freeze({
          promise: promVal,
          resolve: resolveFn,
          reject: rejectFn,
        }),
        typeName: null,
        origin: loc,
      });
      state = writeHeapCell(state, resId, resCell);
      return { state, value: D.objectRef(resId, null, loc) };
    }
    if (m === 'all' || m === 'allSettled' || m === 'race' || m === 'any') {
      const iter = unwrapPromiseValue(effectiveArgs[0]);
      if (iter && iter.kind === D.V.OBJECT && iter.objId) {
        const c = D.overlayGet(state.heap, iter.objId);
        if (isArrayCell(iter, c)) {
          const info = inspectArrayCell(c);
          if (m === 'race' || m === 'any') {
            let joined = null;
            for (const ev of info.elemVals) {
              const u = unwrapPromiseValue(ev);
              joined = joined ? D.join(joined, u) : u;
            }
            return { state, value: wrapPromiseValue(joined || D.concrete(undefined, undefined, loc), loc) };
          }
          const wrapSettled = (rawElem, idx) => {
            if (m !== 'allSettled') return unwrapPromiseValue(rawElem);
            const resolvedV = unwrapPromiseValue(rawElem);
            const rejectedV = rawElem && rawElem.rejectionValue ? rawElem.rejectionValue : null;
            const sf = Object.create(null);
            if (rejectedV && (!rawElem || !rawElem.resolutionValue)) {
              sf.status = D.concrete('rejected', 'string', loc);
              sf.reason = rejectedV;
            } else {
              sf.status = D.concrete('fulfilled', 'string', loc);
              sf.value = resolvedV;
              if (rejectedV) sf.reason = rejectedV;
            }
            const sid = siteObjId(ctx, state, instr, 'ps' + idx);
            const scell = Object.freeze({
              kind: 'Object',
              fields: Object.freeze(sf),
              typeName: null,
              origin: loc,
            });
            state = writeHeapCell(state, sid, scell);
            return D.objectRef(sid, null, loc);
          };
          const outElems = [];
          const exact = info.exactLen !== null;
          if (exact) {
            for (let i = 0; i < info.exactLen; i++) {
              const raw = hasOwn(info.fields, String(i)) ? info.fields[String(i)] : D.concrete(undefined, undefined, loc);
              outElems.push(wrapSettled(raw, i));
            }
          } else if (info.joinedElems) {
            outElems.push(wrapSettled(info.joinedElems, 0));
          }
          const arr = allocArrayFromValues(ctx, state, instr, 'pa', outElems, exact ? outElems.length : null, loc);
          state = arr.state;
          const reached = collectReachableHeapTaint(state, outElems);
          let p = D.opaque(reached.chainIds, 'Promise', loc, reached.labels);
          p = Object.freeze(Object.assign({}, p, { resolutionValue: arr.ref }));
          return { state, value: p };
        }
      }
      const reached = collectReachableHeapTaint(state, iter ? [iter] : []);
      return { state, value: D.opaque(reached.chainIds, 'Promise', loc, reached.labels) };
    }
  }

  // --- 7b. TrustedTypePolicyFactory (`trustedTypes.createPolicy`, `isHTML`/`isScript`/`isScriptURL`) ---
  if (tv.typeName === 'TrustedTypePolicyFactory' || tv.globalName === 'trustedTypes') {
    if (m === 'createPolicy') {
      const nameArg = unwrapPromiseValue(effectiveArgs[0]);
      const rulesArg = unwrapPromiseValue(effectiveArgs[1]);
      const polId = siteObjId(ctx, state, instr, 'ttp');
      const polFields = Object.create(null);
      polFields.name = nameArg || D.concrete('', 'string', loc);
      if (rulesArg && rulesArg.kind === D.V.OBJECT && rulesArg.objId) {
        const rCell = D.overlayGet(state.heap, rulesArg.objId);
        if (rCell && rCell.fields) {
          polFields.__hasRules__ = D.concrete(true, 'boolean', loc);
          for (const k of ['createHTML', 'createScript', 'createScriptURL']) {
            if (hasOwn(rCell.fields, k) && rCell.fields[k]) {
              polFields['__' + k + '__'] = rCell.fields[k];
            }
          }
        }
      }
      const polCell = Object.freeze({
        kind: 'TrustedTypePolicy',
        fields: Object.freeze(polFields),
        typeName: 'TrustedTypePolicy',
        origin: loc,
      });
      state = writeHeapCell(state, polId, polCell);
      return { state, value: D.objectRef(polId, 'TrustedTypePolicy', loc) };
    }
    if (m === 'isHTML' || m === 'isScript' || m === 'isScriptURL') {
      const arg = unwrapPromiseValue(effectiveArgs[0]);
      const expected = m === 'isHTML' ? 'TrustedHTML'
        : (m === 'isScript' ? 'TrustedScript' : 'TrustedScriptURL');
      if (arg && arg.typeName === expected) {
        return { state, value: D.concrete(true, 'boolean', loc) };
      }
      if (arg && arg.kind === D.V.CONCRETE && arg.typeName !== expected) {
        return { state, value: D.concrete(false, 'boolean', loc) };
      }
      return { state, value: D.opaque([], 'Bool', loc) };
    }
  }

  // --- 7. URL static methods (`URL.parse`, `URL.canParse`, `URL.createObjectURL`) ---
  if (tv.typeName === 'GlobalURLCtor' || tv.globalName === 'URL') {
    if (m === 'createObjectURL') {
      const blobArg = unwrapPromiseValue(effectiveArgs[0]);
      const blobUrlSym = SMT.mkSym('__blob_url_' + instr._id, 'String');
      const blobUrlFormula = SMT.mkConcat(SMT.mkConst('blob:'), blobUrlSym);
      if (blobArg && blobArg.kind === D.V.OBJECT && blobArg.objId) {
        const bCell = D.overlayGet(state.heap, blobArg.objId);
        if (bCell && bCell.kind === 'Blob' && bCell.fields) {
          const contentVal = bCell.fields.__blobContent__;
          const mimeVal = bCell.fields.type;
          const mimeKnown = bCell.fields.__blobMimeKnown__;
          if (!contentVal || !contentVal.labels || contentVal.labels.size === 0) {
            return { state, value: D.withFormula(D.opaque([], 'String', loc), blobUrlFormula) };
          }
          const mimeCls = (mimeKnown && mimeKnown.kind === D.V.CONCRETE && mimeKnown.value === true &&
              mimeVal && mimeVal.kind === D.V.CONCRETE && typeof mimeVal.value === 'string')
            ? classifyBlobMime(mimeVal.value)
            : 'unknown';
          const contentFormula = contentVal.formula || null;
          let out = D.withFormula(
            D.opaque(contentVal.assumptionIds || [], 'String', loc, contentVal.labels),
            blobUrlFormula
          );
          if (mimeCls === 'inert-all') {
            return {
              state,
              value: D.withSanitizedFor(out, ['html', 'url', 'navigation', 'code']),
            };
          }
          if (mimeCls === 'inert-non-script' || mimeCls === 'script') {
            // Navigating to or embedding `text/plain`, `application/json`, or
            // `text/javascript` blob URLs does not execute JS, but `<script src>`,
            // `importScripts`, and `new Worker` DO execute JS from them.
            out = D.withSanitizedFor(out, ['html', 'navigation', 'exploit:url-javascript-scheme']);
            return {
              state,
              value: Object.freeze(Object.assign({}, out, {
                blobInfo: Object.freeze({ kind: mimeCls, contentFormula }),
              })),
            };
          }
          return {
            state,
            value: Object.freeze(Object.assign({}, out, {
              blobInfo: Object.freeze({ kind: mimeCls, contentFormula }),
            })),
          };
        }
      }
      if (blobArg && blobArg.labels && blobArg.labels.size > 0) {
        const out = D.withFormula(
          D.opaque(blobArg.assumptionIds || [], 'String', loc, blobArg.labels),
          blobUrlFormula
        );
        return {
          state,
          value: Object.freeze(Object.assign({}, out, {
            blobInfo: Object.freeze({ kind: 'unknown', contentFormula: blobArg.formula || null }),
          })),
        };
      }
      return { state, value: D.withFormula(D.opaque([], 'String', loc), blobUrlFormula) };
    }
    if (m === 'parse') {
      const urlArg = unwrapPromiseValue(effectiveArgs[0]);
      const baseArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      return constructLiveUrl(ctx, state, instr, urlArg, baseArg, loc, true);
    }
    if (m === 'canParse') {
      const urlArg = unwrapPromiseValue(effectiveArgs[0]);
      const baseArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      if (urlArg && urlArg.kind === D.V.CONCRETE && typeof urlArg.value === 'string' &&
          (!baseArg || (baseArg.kind === D.V.CONCRETE && typeof baseArg.value === 'string')) &&
          typeof URL === 'function' && typeof URL.canParse === 'function') {
        const ok = baseArg ? URL.canParse(urlArg.value, baseArg.value) : URL.canParse(urlArg.value);
        return { state, value: D.concrete(ok, 'boolean', loc) };
      }
      return { state, value: D.opaque([], 'Bool', loc) };
    }
  }

  // --- 8. Concrete String.prototype methods ---
  if (tv.kind === D.V.CONCRETE && typeof tv.value === 'string') {
    const wrapConcStr = (strVal, extraLabels, extraIds, dropSan) => {
      const mergedLabels = extraLabels ? mergeLabelSets(tv.labels, extraLabels) : tv.labels;
      let out = D.concrete(strVal, 'string', loc, mergedLabels);
      const ids = tv.assumptionIds ? tv.assumptionIds.slice() : [];
      if (extraIds) for (const id of extraIds) ids.push(id);
      if (ids.length > 0) out = D.withAssumptionIds(out, ids);
      if (!dropSan && tv.sanitizedFor && mergedLabels && mergedLabels.size > 0) {
        out = D.withSanitizedFor(out, tv.sanitizedFor);
      }
      return out;
    };
    if (m === 'trim' || m === 'trimStart' || m === 'trimEnd' ||
        m === 'trimLeft' || m === 'trimRight' ||
        m === 'toLowerCase' || m === 'toUpperCase') {
      const resStr = tv.value[m]();
      return { state, value: wrapConcStr(resStr) };
    }
    if (m === 'slice' || m === 'substring' || m === 'substr') {
      const a0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
      const a1 = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      const ok0 = !a0 || (a0.kind === D.V.CONCRETE && (a0.value === undefined || typeof a0.value === 'number'));
      const ok1 = !a1 || (a1.kind === D.V.CONCRETE && (a1.value === undefined || typeof a1.value === 'number'));
      if (ok0 && ok1) {
        const s0 = a0 && typeof a0.value === 'number' ? a0.value : undefined;
        const s1 = a1 && typeof a1.value === 'number' ? a1.value : undefined;
        const resStr = s1 !== undefined ? tv.value[m](s0, s1) : (s0 !== undefined ? tv.value[m](s0) : tv.value[m]());
        return { state, value: wrapConcStr(resStr) };
      }
    }
    if (m === 'charAt' || m === 'charCodeAt' || m === 'codePointAt') {
      const a0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
      if (!a0 || (a0.kind === D.V.CONCRETE && (a0.value === undefined || typeof a0.value === 'number'))) {
        const idx = a0 && typeof a0.value === 'number' ? a0.value : 0;
        const res = tv.value[m](idx);
        if (m === 'charAt') return { state, value: wrapConcStr(res) };
        return { state, value: D.concrete(res, res === undefined ? undefined : 'number', loc) };
      }
    }
    if (m === 'includes' || m === 'startsWith' || m === 'endsWith' ||
        m === 'indexOf' || m === 'lastIndexOf') {
      const a0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
      const a1 = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      const ok0 = a0 && a0.kind === D.V.CONCRETE && typeof a0.value === 'string';
      const ok1 = !a1 || (a1.kind === D.V.CONCRETE && (a1.value === undefined || typeof a1.value === 'number'));
      if (ok0 && ok1) {
        const pos = a1 && typeof a1.value === 'number' ? a1.value : undefined;
        const res = pos !== undefined ? tv.value[m](a0.value, pos) : tv.value[m](a0.value);
        return { state, value: D.concrete(res, typeof res === 'boolean' ? 'boolean' : 'number', loc) };
      }
    }
    if (m === 'concat') {
      let allConc = true;
      let acc = tv.value;
      let extraLabels = null;
      const extraIds = [];
      let dropSan = false;
      for (const a of effectiveArgs) {
        const u = unwrapPromiseValue(a);
        if (!u || u.kind !== D.V.CONCRETE) { allConc = false; break; }
        acc += String(u.value);
        if (u.labels && u.labels.size > 0) {
          extraLabels = extraLabels ? mergeLabelSets(extraLabels, u.labels) : u.labels;
          dropSan = true;
        }
        if (u.assumptionIds) for (const id of u.assumptionIds) extraIds.push(id);
      }
      if (allConc) {
        return { state, value: wrapConcStr(acc, extraLabels, extraIds, dropSan) };
      }
    }
    if (m === 'at') {
      const idxArg = unwrapPromiseValue(effectiveArgs[0]);
      const idx = (idxArg && idxArg.kind === D.V.CONCRETE && typeof idxArg.value === 'number')
        ? Math.trunc(idxArg.value)
        : (effectiveArgs.length === 0 ? 0 : null);
      if (idx !== null) {
        const realIdx = idx < 0 ? tv.value.length + idx : idx;
        if (realIdx < 0 || realIdx >= tv.value.length) {
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        let ch = D.concrete(tv.value[realIdx], 'string', loc, tv.labels);
        if (tv.assumptionIds) ch = D.withAssumptionIds(ch, tv.assumptionIds);
        if (tv.sanitizedFor) ch = D.withSanitizedFor(ch, tv.sanitizedFor);
        return { state, value: ch };
      }
    }
    if (m === 'padStart' || m === 'padEnd') {
      const lenArg = unwrapPromiseValue(effectiveArgs[0]);
      const padArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      if (lenArg && lenArg.kind === D.V.CONCRETE && typeof lenArg.value === 'number' &&
          Number.isFinite(lenArg.value) && lenArg.value >= 0 && lenArg.value <= 4096 &&
          (!padArg || padArg.kind === D.V.CONCRETE)) {
        const padStr = (padArg && padArg.value !== undefined) ? String(padArg.value) : ' ';
        const padded = m === 'padStart'
          ? tv.value.padStart(lenArg.value, padStr)
          : tv.value.padEnd(lenArg.value, padStr);
        const labels = padArg ? D.unionLabels(tv, padArg) : tv.labels;
        let out = D.concrete(padded, 'string', loc, labels);
        if (tv.assumptionIds) out = D.withAssumptionIds(out, tv.assumptionIds);
        if (tv.sanitizedFor && (!padArg || !padArg.labels || padArg.labels.size === 0)) {
          out = D.withSanitizedFor(out, tv.sanitizedFor);
        }
        return { state, value: out };
      }
    }
    if (m === 'repeat') {
      const cntArg = unwrapPromiseValue(effectiveArgs[0]);
      if (cntArg && cntArg.kind === D.V.CONCRETE && typeof cntArg.value === 'number' &&
          Number.isFinite(cntArg.value) && cntArg.value >= 0 &&
          Math.trunc(cntArg.value) * tv.value.length <= 4096) {
        let out = D.concrete(tv.value.repeat(Math.trunc(cntArg.value)), 'string', loc, tv.labels);
        if (tv.assumptionIds) out = D.withAssumptionIds(out, tv.assumptionIds);
        if (tv.sanitizedFor) out = D.withSanitizedFor(out, tv.sanitizedFor);
        return { state, value: out };
      }
    }
  }

  // --- 9. String.prototype.split(sep, limit?) ---
  if (m === 'split' && (
      (tv.kind === D.V.CONCRETE && typeof tv.value === 'string') ||
      tv.typeName === 'String')) {
    const sepArg = unwrapPromiseValue(effectiveArgs[0]);
    const limArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
    const sepRe = (sepArg && sepArg.kind === D.V.CONCRETE && sepArg.value)
      ? (sepArg.value instanceof RegExp
          ? sepArg.value
          : (sepArg.value.value instanceof RegExp ? sepArg.value.value : null))
      : null;
    if (tv.kind === D.V.CONCRETE && typeof tv.value === 'string' &&
        sepArg && sepArg.kind === D.V.CONCRETE &&
        (typeof sepArg.value === 'string' || sepRe) &&
        (!limArg || (limArg.kind === D.V.CONCRETE && typeof limArg.value === 'number'))) {
      const lim = limArg ? Math.max(0, Math.trunc(limArg.value)) : undefined;
      const realSep = sepRe || sepArg.value;
      const parts = lim !== undefined ? tv.value.split(realSep, lim) : tv.value.split(realSep);
      const elems = parts.map(p => {
        let cv = D.concrete(p, 'string', loc, tv.labels);
        if (tv.assumptionIds && tv.assumptionIds.length > 0) cv = D.withAssumptionIds(cv, tv.assumptionIds);
        if (tv.sanitizedFor) cv = D.withSanitizedFor(cv, tv.sanitizedFor);
        return cv;
      });
      const res = allocArrayFromValues(ctx, state, instr, 'spl', elems, elems.length, loc);
      return { state: res.state, value: res.ref };
    }
    if (sepArg && sepArg.kind === D.V.CONCRETE && typeof sepArg.value === 'string' &&
        sepArg.value.length > 0 && tv.formula && tv.formula.expr &&
        tv.labels && tv.labels.size > 0) {
      const splitRootName = '__split_' + instr._id;
      const firstLabel = Array.from(tv.labels)[0] || 'url';
      if (!ctx._symbolTable) ctx._symbolTable = Object.create(null);
      ctx._symbolTable[splitRootName] = {
        name: splitRootName,
        label: firstLabel,
        delivery: null,
        splitRoot: true,
        splitSep: sepArg.value,
        splitSourceExpr: tv.formula.expr,
        splitSourceSorts: tv.formula.sorts || Object.create(null),
        fnId: ctx.currentFn ? ctx.currentFn.id : null,
      };
      const elems = [];
      for (let i = 0; i < 6; i++) {
        const childSym = allocChildSym(
          ctx, splitRootName + '.' + i, splitRootName, String(i), 'page',
          { splitIndex: i, splitSep: sepArg.value }
        );
        let ev = D.withFormula(D.opaque(tv.assumptionIds || [], 'String', loc, tv.labels), childSym);
        if (tv.sanitizedFor) ev = D.withSanitizedFor(ev, tv.sanitizedFor);
        elems.push(ev);
      }
      const res = allocArrayFromValues(ctx, state, instr, 'spl', elems, null, loc);
      state = res.state;
      // Record unmutated split provenance (when no `limit` arg is present) so
      // `str.split(needle).join(repl)` folds soundly to `SMT.mkReplaceAll`.
      if (!limArg || (limArg.kind === D.V.CONCRETE && limArg.value === undefined)) {
        const sc = D.overlayGet(state.heap, res.ref.objId);
        if (sc && sc.fields) {
          const nf = Object.assign(Object.create(null), sc.fields);
          nf.__splitSource__ = tv;
          nf.__splitSep__ = sepArg;
          state = writeHeapCell(state, res.ref.objId, Object.freeze(Object.assign({}, sc, {
            fields: Object.freeze(nf),
          })));
        }
      }
      return { state, value: res.ref };
    }
  }

  // --- 9b. String.prototype.replace / replaceAll: global literal regexes -> SMT str.replace_all + sound HTML escaper tracking ---
  if ((m === 'replace' || m === 'replaceAll') &&
      (tv.typeName === 'String' || (tv.kind === D.V.CONCRETE && typeof tv.value === 'string'))) {
    const HTML_META_CHARS = ['<', '>', '"', "'"];
    const patArg = unwrapPromiseValue(effectiveArgs[0]);
    const replArg = unwrapPromiseValue(effectiveArgs[1]);
    const parseRegexInfo = (v) => {
      if (!v || v.kind !== D.V.CONCRETE || !v.value) return null;
      if (v.value instanceof RegExp) return { pattern: v.value.source, flags: v.value.flags };
      if (typeof v.value.pattern === 'string') {
        return { pattern: v.value.pattern, flags: typeof v.value.flags === 'string' ? v.value.flags : '' };
      }
      if (v.value.value instanceof RegExp) return { pattern: v.value.value.source, flags: v.value.value.flags };
      return null;
    };
    const extractExactRegexLiteral = (pattern) => {
      if (typeof pattern !== 'string' || pattern.length === 0) return null;
      let out = '';
      for (let i = 0; i < pattern.length; i++) {
        const ch = pattern[i];
        if (ch === '\\') {
          if (i + 1 >= pattern.length) return null;
          const nx = pattern[++i];
          if ('dDwWsSbBpPk0123456789c'.indexOf(nx) !== -1) return null;
          if (nx === 'n') { out += '\n'; continue; }
          if (nx === 'r') { out += '\r'; continue; }
          if (nx === 't') { out += '\t'; continue; }
          if (nx === 'x') {
            if (i + 2 >= pattern.length) return null;
            const h1 = hexNibble(pattern.charCodeAt(i + 1));
            const h2 = hexNibble(pattern.charCodeAt(i + 2));
            if (h1 < 0 || h2 < 0) return null;
            out += String.fromCharCode((h1 << 4) | h2);
            i += 2;
            continue;
          }
          if (nx === 'u') {
            if (i + 4 >= pattern.length) return null;
            let code = 0;
            for (let k = 1; k <= 4; k++) {
              const nib = hexNibble(pattern.charCodeAt(i + k));
              if (nib < 0) return null;
              code = (code << 4) | nib;
            }
            out += String.fromCharCode(code);
            i += 4;
            continue;
          }
          out += nx;
          continue;
        }
        if ('^$*+?.()|[]{}'.indexOf(ch) !== -1) return null;
        out += ch;
      }
      return out;
    };
    const extractSimpleCharClass = (pattern) => {
      if (typeof pattern !== 'string' || pattern.length < 3 ||
          pattern[0] !== '[' || pattern[pattern.length - 1] !== ']' ||
          pattern[1] === '^') return null;
      const chars = new Set();
      for (let i = 1; i < pattern.length - 1; i++) {
        const ch = pattern[i];
        if (ch === '\\') {
          if (i + 1 >= pattern.length - 1) return null;
          const nx = pattern[++i];
          if ('dDwWsSbBpPk0123456789cu'.indexOf(nx) !== -1) return null;
          chars.add(nx);
          continue;
        }
        if (ch === '[' || ch === ']') return null;
        if (ch === '-' && i > 1 && i < pattern.length - 2) return null;
        chars.add(ch);
      }
      return chars.size > 0 ? chars : null;
    };
    const isSafeHtmlReplStr = (s) =>
      typeof s === 'string' &&
      s.indexOf('<') === -1 && s.indexOf('>') === -1 &&
      s.indexOf('"') === -1 && s.indexOf("'") === -1;

    const reInfo = parseRegexInfo(patArg);
    const isGlobalReplace = (m === 'replaceAll' && patArg && patArg.kind === D.V.CONCRETE && typeof patArg.value === 'string') ||
      (reInfo && reInfo.flags.indexOf('g') !== -1);
    const isCaseSensitiveOrAsciiPunct = !reInfo || reInfo.flags.indexOf('i') === -1;

    if (isGlobalReplace && replArg && replArg.kind !== D.V.BOTTOM) {
      const literalNeedle = (m === 'replaceAll' && patArg.kind === D.V.CONCRETE && typeof patArg.value === 'string')
        ? patArg.value
        : (reInfo ? extractExactRegexLiteral(reInfo.pattern) : null);
      const classChars = (reInfo && literalNeedle === null)
        ? extractSimpleCharClass(reInfo.pattern)
        : null;
      const replIsConcreteSafeStr = replArg.kind === D.V.CONCRETE &&
        typeof replArg.value === 'string' &&
        replArg.value.indexOf('$') === -1 &&
        (!replArg.labels || replArg.labels.size === 0);

      // Branch A: global single literal (`s.replace(/</g, "&lt;")` or `s.replaceAll("<", "&lt;")`).
      if (literalNeedle !== null && literalNeedle.length > 0 &&
          (isCaseSensitiveOrAsciiPunct || literalNeedle.toLowerCase() === literalNeedle.toUpperCase()) &&
          replIsConcreteSafeStr) {
        const replStr = replArg.value;
        const labels = tv.labels || D.EMPTY_LABELS;
        const chainIds = tv.assumptionIds ? tv.assumptionIds.slice() : [];
        let outVal = null;
        if (tv.kind === D.V.CONCRETE && typeof tv.value === 'string') {
          outVal = D.concrete(tv.value.split(literalNeedle).join(replStr), 'string', loc, labels);
          if (chainIds.length > 0) outVal = D.withAssumptionIds(outVal, chainIds);
        } else {
          outVal = D.opaque(chainIds, 'String', loc, labels);
          const recvF = formulaForValue(ctx, tv, loc);
          if (recvF && recvF.expr && recvF.stringResult) {
            const repF = SMT.mkReplaceAll(recvF, SMT.mkConst(literalNeedle), SMT.mkConst(replStr));
            if (repF && !repF.incompatible) outVal = D.withFormula(outVal, repF);
          }
        }
        const escaped = new Set(tv.htmlEscaped || []);
        for (const mc of HTML_META_CHARS) {
          if (replStr.indexOf(mc) !== -1) escaped.delete(mc);
        }
        if (literalNeedle.length === 1 && HTML_META_CHARS.indexOf(literalNeedle) !== -1 &&
            replStr.indexOf(literalNeedle) === -1) {
          escaped.add(literalNeedle);
        }
        if (tv.sanitizedFor && labels.size > 0) {
          outVal = D.withSanitizedFor(outVal, tv.sanitizedFor);
        }
        if (escaped.size > 0) {
          const allFour = HTML_META_CHARS.every(mc => escaped.has(mc));
          if (allFour && labels.size > 0) {
            const mergedSan = new Set(outVal.sanitizedFor || []);
            mergedSan.add('html');
            outVal = D.withSanitizedFor(outVal, mergedSan);
          }
          outVal = Object.freeze(Object.assign({}, outVal, { htmlEscaped: Object.freeze(escaped) }));
        }
        return { state, value: outVal };
      }

      // Branch B: global character-class HTML escaper (`s.replace(/[<>&"']/g, c => map[c])` or safe string).
      if (classChars && HTML_META_CHARS.some(mc => classChars.has(mc))) {
        const coveredNow = [];
        let replTaint = D.EMPTY_LABELS;
        let allSafe = false;
        const replByChar = new Map();
        let allCharsConcrete = true;
        if (replIsConcreteSafeStr && isSafeHtmlReplStr(replArg.value)) {
          allSafe = true;
          for (const ch of classChars) {
            replByChar.set(ch, replArg.value);
            if (HTML_META_CHARS.indexOf(ch) !== -1) coveredNow.push(ch);
          }
        } else if (replArg.kind === D.V.CLOSURE) {
          allSafe = true;
          let curState = state;
          for (const ch of classChars) {
            const isHtmlMeta = HTML_META_CHARS.indexOf(ch) !== -1;
            const r = await invokeCalleeValue(
              ctx, curState, instr, replArg, D.concrete(undefined, undefined, loc),
              [D.concrete(ch, 'string', loc)], loc
            );
            curState = r.state;
            const rv = r.value;
            if (!rv || rv.kind === D.V.BOTTOM) {
              allCharsConcrete = false;
              if (isHtmlMeta) { allSafe = false; break; }
              continue;
            }
            if (rv.labels && rv.labels.size > 0) {
              replTaint = mergeLabelSets(replTaint, rv.labels);
              allCharsConcrete = false;
              if (isHtmlMeta) { allSafe = false; break; }
              continue;
            }
            const variants = D.disjunctVariants(rv);
            const allConcreteStr = variants.length > 0 && variants.every(v =>
              v && v.kind === D.V.CONCRETE && typeof v.value === 'string'
            );
            if (allConcreteStr && variants.every(v => v.value === variants[0].value) &&
                variants[0].value.indexOf('$') === -1) {
              replByChar.set(ch, variants[0].value);
            } else {
              allCharsConcrete = false;
            }
            if (isHtmlMeta) {
              const charSafe = allConcreteStr && variants.every(v => isSafeHtmlReplStr(v.value));
              if (!charSafe) { allSafe = false; break; }
              coveredNow.push(ch);
            }
          }
          state = curState;
        }
        if (allSafe && coveredNow.length > 0) {
          const labels = mergeLabelSets(tv.labels || D.EMPTY_LABELS, replTaint);
          const chainIds = tv.assumptionIds ? tv.assumptionIds.slice() : [];
          let outVal = null;
          if (allCharsConcrete && replByChar.size === classChars.size &&
              tv.kind === D.V.CONCRETE && typeof tv.value === 'string') {
            let replaced = '';
            for (let si = 0; si < tv.value.length; si++) {
              const ch = tv.value[si];
              replaced += replByChar.has(ch) ? replByChar.get(ch) : ch;
            }
            outVal = D.concrete(replaced, 'string', loc, labels);
            if (chainIds.length > 0) outVal = D.withAssumptionIds(outVal, chainIds);
          } else {
            outVal = D.opaque(chainIds, 'String', loc, labels);
            // Attach an exact sequential `str.replace_all` chain when all class
            // chars have concrete replacements forming a DAG (e.g. `&` before
            // `< > " '` so entity ampersands are never double-escaped).
            if (allCharsConcrete && replByChar.size === classChars.size &&
                replTaint.size === 0 && isCaseSensitiveOrAsciiPunct) {
              const recvF = formulaForValue(ctx, tv, loc);
              if (recvF && recvF.expr && recvF.stringResult) {
                const chars = Array.from(classChars);
                const inDeg = new Map();
                const adj = new Map();
                for (const c of chars) { inDeg.set(c, 0); adj.set(c, []); }
                for (const b of chars) {
                  const rb = replByChar.get(b);
                  for (const a of chars) {
                    if (a !== b && rb.indexOf(a) !== -1) {
                      adj.get(a).push(b);
                      inDeg.set(b, inDeg.get(b) + 1);
                    }
                  }
                }
                const queue = [];
                for (const c of chars) if (inDeg.get(c) === 0) queue.push(c);
                const topo = [];
                for (let qi = 0; qi < queue.length; qi++) {
                  const u = queue[qi];
                  topo.push(u);
                  for (const v of adj.get(u)) {
                    const nd = inDeg.get(v) - 1;
                    inDeg.set(v, nd);
                    if (nd === 0) queue.push(v);
                  }
                }
                if (topo.length === chars.length) {
                  let curF = recvF;
                  for (const ch of topo) {
                    const nextF = SMT.mkReplaceAll(curF, SMT.mkConst(ch), SMT.mkConst(replByChar.get(ch)));
                    if (!nextF || nextF.incompatible) { curF = null; break; }
                    curF = nextF;
                  }
                  if (curF) outVal = D.withFormula(outVal, curF);
                }
              }
            }
          }
          const escaped = new Set(tv.htmlEscaped || []);
          for (const mc of coveredNow) escaped.add(mc);
          if (tv.sanitizedFor && labels.size > 0) {
            outVal = D.withSanitizedFor(outVal, tv.sanitizedFor);
          }
          const allFour = HTML_META_CHARS.every(mc => escaped.has(mc));
          if (allFour && labels.size > 0 && replTaint.size === 0) {
            const mergedSan = new Set(outVal.sanitizedFor || []);
            mergedSan.add('html');
            outVal = D.withSanitizedFor(outVal, mergedSan);
          }
          outVal = Object.freeze(Object.assign({}, outVal, { htmlEscaped: Object.freeze(escaped) }));
          return { state, value: outVal };
        }
      }
    }

    // Fallback when replacement argument is a callback function (`str.replace(pat, fn)` /
    // `str.replaceAll(pat, fn)`): invoke `fn` synchronously so sinks / outer-variable
    // mutations inside `fn` are walked and taint returned by `fn` propagates to the result.
    if (replArg && replArg.kind !== D.V.BOTTOM && isCallableValue(ctx, replArg)) {
      const matchArg = D.opaque(tv.assumptionIds || [], 'String', loc, tv.labels);
      const r = await invokeCalleeValue(
        ctx, state, instr, replArg, D.concrete(undefined, undefined, loc),
        [matchArg, matchArg, D.interval(0, Infinity, loc, undefined, true), tv], loc
      );
      state = r.state;
      const rv = r.value;
      let outLabels = tv.labels || D.EMPTY_LABELS;
      const outChain = tv.assumptionIds ? tv.assumptionIds.slice() : [];
      if (rv && rv.labels && rv.labels.size > 0) outLabels = mergeLabelSets(outLabels, rv.labels);
      if (rv && rv.assumptionIds) {
        for (const id of rv.assumptionIds) outChain.push(id);
      }
      let outVal = D.opaque(outChain, 'String', loc, outLabels);
      const mergedSan = rv ? D.mergeSanitizedFor(tv, rv) : null;
      if (mergedSan && outLabels.size > 0) outVal = D.withSanitizedFor(outVal, mergedSan);
      return { state, value: outVal };
    }
  }

  // --- 9c. RegExp.prototype.test(str): concrete eval + sound SMT string-theory predicates ---
  if (m === 'test' && tv && tv.kind === D.V.CONCRETE && tv.value) {
    let rePat = null;
    let reFlags = '';
    let reObj = null;
    if (tv.value instanceof RegExp) {
      reObj = tv.value;
      rePat = reObj.source;
      reFlags = reObj.flags;
    } else if (typeof tv.value.pattern === 'string') {
      rePat = tv.value.pattern;
      reFlags = typeof tv.value.flags === 'string' ? tv.value.flags : '';
      if (tv.value.value instanceof RegExp) reObj = tv.value.value;
    }
    if (rePat !== null) {
      const strArg = unwrapPromiseValue(effectiveArgs[0]);
      if (strArg && strArg.kind === D.V.CONCRETE && typeof strArg.value === 'string' &&
          reObj && reFlags.indexOf('g') === -1 && reFlags.indexOf('y') === -1) {
        return { state, value: D.concrete(reObj.test(strArg.value), 'boolean', loc, strArg.labels) };
      }
      const strF = strArg ? formulaForValue(ctx, strArg, loc) : null;
      if (strF && strF.expr && strF.stringResult &&
          reFlags.indexOf('m') === -1 && reFlags.indexOf('y') === -1) {
        const ci = reFlags.indexOf('i') !== -1;
        const targetF = ci
          ? { expr: '(js.toLowerCase ' + strF.expr + ')', sorts: strF.sorts || Object.create(null), isBool: false, stringResult: true }
          : strF;

        const expandLiteralAlts = (pat) => {
          if (typeof pat !== 'string' || pat.length === 0) return null;
          // Split top-level `|` branches outside `(...)`.
          const splitTop = (s) => {
            const parts = [];
            let depth = 0;
            let start = 0;
            for (let i = 0; i < s.length; i++) {
              const c = s[i];
              if (c === '\\') { i++; continue; }
              if (c === '(') depth++;
              else if (c === ')') { depth--; if (depth < 0) return null; }
              else if (c === '|' && depth === 0) {
                parts.push(s.slice(start, i));
                start = i + 1;
              }
            }
            if (depth !== 0) return null;
            parts.push(s.slice(start));
            return parts;
          };
          const expandSeq = (s) => {
            let acc = [''];
            let i = 0;
            while (i < s.length) {
              if (acc.length > 8) return null;
              const c = s[i];
              if (c === '(') {
                let depth = 1;
                let j = i + 1;
                while (j < s.length && depth > 0) {
                  if (s[j] === '\\') { j += 2; continue; }
                  if (s[j] === '(') depth++;
                  else if (s[j] === ')') depth--;
                  j++;
                }
                if (depth !== 0) return null;
                let inner = s.slice(i + 1, j - 1);
                if (inner.startsWith('?:')) inner = inner.slice(2);
                else if (inner.startsWith('?')) return null; // lookahead/lookbehind unsupported
                const subAlts = expandAlts(inner);
                if (!subAlts) return null;
                const isOpt = j < s.length && s[j] === '?';
                if (isOpt) j++;
                const nextAcc = [];
                for (const a of acc) {
                  for (const sub of subAlts) nextAcc.push(a + sub);
                  if (isOpt) nextAcc.push(a);
                }
                if (nextAcc.length > 8) return null;
                acc = nextAcc;
                i = j;
                continue;
              }
              let ch = null;
              let nextIdx = i + 1;
              if (c === '\\') {
                if (i + 1 >= s.length) return null;
                const nx = s[i + 1];
                if ('dDwWsSbBpPk0123456789c'.indexOf(nx) !== -1) return null;
                if (nx === 'n') { ch = '\n'; nextIdx = i + 2; }
                else if (nx === 'r') { ch = '\r'; nextIdx = i + 2; }
                else if (nx === 't') { ch = '\t'; nextIdx = i + 2; }
                else if (nx === 'x') {
                  if (i + 3 >= s.length) return null;
                  const h1 = hexNibble(s.charCodeAt(i + 2));
                  const h2 = hexNibble(s.charCodeAt(i + 3));
                  if (h1 < 0 || h2 < 0) return null;
                  ch = String.fromCharCode((h1 << 4) | h2);
                  nextIdx = i + 4;
                } else {
                  ch = nx;
                  nextIdx = i + 2;
                }
              } else if ('^$*+?.()|[]{}'.indexOf(c) !== -1) {
                return null;
              } else {
                ch = c;
              }
              const isOpt = nextIdx < s.length && s[nextIdx] === '?';
              if (isOpt) nextIdx++;
              const nextAcc = [];
              for (const a of acc) {
                if (isOpt) nextAcc.push(a);
                nextAcc.push(a + ch);
              }
              if (nextAcc.length > 8) return null;
              acc = nextAcc;
              i = nextIdx;
            }
            return acc;
          };
          const expandAlts = (s) => {
            const branches = splitTop(s);
            if (!branches) return null;
            const out = [];
            for (const br of branches) {
              const vals = expandSeq(br);
              if (!vals) return null;
              for (const v of vals) {
                if (out.length >= 8) return null;
                out.push(v);
              }
            }
            return out;
          };
          const res = expandAlts(pat);
          if (!res || res.length === 0) return null;
          return ci ? res.map(x => x.toLowerCase()) : res;
        };

        const mkOrList = (items) => {
          let acc = null;
          for (const it of items) {
            if (!it || it.incompatible) return null;
            acc = acc ? SMT.mkOr(acc, it) : it;
          }
          return acc;
        };

        let predF = null;
        // 1. Anchored negated character class `/^[^<>]+$/` or `/^[^<>]*$/`
        const negMatch = rePat.match(/^\^\[\^([^\[\]]+)\]([*+])\$$/);
        if (negMatch) {
          const rawChars = negMatch[1];
          const isPlus = negMatch[2] === '+';
          const forb = [];
          let ok = true;
          for (let i = 0; i < rawChars.length; i++) {
            let ch = rawChars[i];
            if (ch === '\\') {
              if (i + 1 >= rawChars.length) { ok = false; break; }
              const nx = rawChars[++i];
              if ('dDwWsSbBpPk0123456789cu'.indexOf(nx) !== -1) { ok = false; break; }
              ch = nx;
            } else if (ch === '-' && i > 0 && i < rawChars.length - 1) {
              ok = false; break;
            }
            forb.push(ch);
            if (ci && ch.toLowerCase() !== ch.toUpperCase()) {
              forb.push(ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase());
            }
          }
          if (ok && forb.length > 0) {
            let acc = isPlus ? SMT.mkCmp('>', SMT.mkLength(strF), SMT.mkConst(0)) : null;
            const seenF = new Set();
            for (const ch of forb) {
              if (seenF.has(ch)) continue;
              seenF.add(ch);
              const nc = SMT.mkNot(SMT.mkContains(strF, SMT.mkConst(ch)));
              if (!nc || nc.incompatible) { acc = null; break; }
              acc = acc ? SMT.mkAnd(acc, nc) : nc;
            }
            predF = acc;
          }
        }
        // 2. Fully anchored literal(s) `/^(?:a|b)$/`
        if (!predF && rePat.startsWith('^') && rePat.endsWith('$') && rePat.length >= 3) {
          const alts = expandLiteralAlts(rePat.slice(1, -1));
          if (alts) {
            predF = mkOrList(alts.map(a => SMT.mkCmp('===', targetF, SMT.mkConst(a))));
          }
        }
        // 3. Anchored prefix `/^https?:\/\//i` or `/^http:\/\/|^https:\/\//i`
        if (!predF && rePat.startsWith('^') && !rePat.endsWith('$')) {
          const topParts = rePat.split('|');
          const allPref = topParts.every(p => p.startsWith('^') && !p.endsWith('$'));
          let alts = null;
          if (allPref && topParts.length > 1) {
            alts = [];
            for (const p of topParts) {
              const sub = expandLiteralAlts(p.slice(1));
              if (!sub) { alts = null; break; }
              for (const s of sub) alts.push(s);
            }
          } else {
            alts = expandLiteralAlts(rePat.slice(1));
          }
          if (alts && alts.length > 0) {
            predF = mkOrList(alts.map(a => SMT.mkPrefixOf(SMT.mkConst(a), targetF)));
          }
        }
        // 4. Anchored suffix `/\.html$/`
        if (!predF && !rePat.startsWith('^') && rePat.endsWith('$') && rePat.length >= 2) {
          const alts = expandLiteralAlts(rePat.slice(0, -1));
          if (alts) {
            predF = mkOrList(alts.map(a => SMT.mkSuffixOf(SMT.mkConst(a), targetF)));
          }
        }
        // 5. Unanchored literal or alternation `/https:\/\//`, `/<|>/`
        if (!predF && rePat.indexOf('^') === -1 && rePat.indexOf('$') === -1) {
          const alts = expandLiteralAlts(rePat);
          if (alts) {
            predF = mkOrList(alts.map(a => SMT.mkContains(targetF, SMT.mkConst(a))));
          }
        }
        if (predF && !predF.incompatible) {
          return {
            state,
            value: D.withFormula(D.opaque(strArg.assumptionIds || [], 'Bool', loc), predF),
          };
        }
      }
    }
  }

  // --- 9d. String.raw(template, ...substitutions) tagged template builtin ---
  if (tv.globalName === 'String' && m === 'raw') {
    const tplArg = unwrapPromiseValue(effectiveArgs[0]);
    if (tplArg && tplArg.kind === D.V.OBJECT && tplArg.objId) {
      const tplCell = D.overlayGet(state.heap, tplArg.objId);
      let rawCell = tplCell;
      if (tplCell && tplCell.fields && tplCell.fields.raw &&
          tplCell.fields.raw.kind === D.V.OBJECT && tplCell.fields.raw.objId) {
        rawCell = D.overlayGet(state.heap, tplCell.fields.raw.objId) || tplCell;
      }
      if (rawCell && rawCell.fields) {
        const info = inspectArrayCell(rawCell);
        if (info.exactLen !== null && info.numKeys.length === info.exactLen) {
          const seq = [];
          for (let i = 0; i < info.exactLen; i++) {
            seq.push(info.fields[String(i)] || D.concrete('', 'string', loc));
            if (i + 1 < info.exactLen && i + 1 < effectiveArgs.length) {
              seq.push(unwrapPromiseValue(effectiveArgs[i + 1]) || D.concrete('', 'string', loc));
            }
          }
          let labels = D.EMPTY_LABELS;
          const chainIds = [];
          let sanCarrier = null;
          let allConcrete = true;
          const concreteParts = [];
          let curF = null;
          let allFormulas = true;
          for (const item of seq) {
            if (item && item.labels && item.labels.size > 0) {
              labels = mergeLabelSets(labels, item.labels);
              if (!sanCarrier) sanCarrier = item;
              else {
                const ms = D.mergeSanitizedFor(sanCarrier, item);
                sanCarrier = ms
                  ? D.withSanitizedFor(D.opaque([], 'String', loc, labels), ms)
                  : D.opaque([], 'String', loc, labels);
              }
            }
            if (item && item.assumptionIds) {
              for (const id of item.assumptionIds) chainIds.push(id);
            }
            if (item && item.kind === D.V.CONCRETE) {
              const s = item.value == null ? '' : String(item.value);
              concreteParts.push(s);
              if (allFormulas) {
                const sf = SMT.mkConst(s);
                curF = curF ? SMT.mkConcat(curF, sf) : sf;
              }
            } else {
              allConcrete = false;
              const ef = extractValueFormula(item);
              if (ef && ef.stringResult) {
                curF = curF ? SMT.mkConcat(curF, ef) : ef;
              } else {
                allFormulas = false;
              }
            }
          }
          if (allConcrete) {
            let out = D.concrete(concreteParts.join(''), 'string', loc, labels);
            if (chainIds.length > 0) out = D.withAssumptionIds(out, chainIds);
            if (sanCarrier && sanCarrier.sanitizedFor && labels.size > 0) {
              out = D.withSanitizedFor(out, sanCarrier.sanitizedFor);
            }
            return { state, value: out };
          }
          let out = D.opaque(chainIds, 'String', loc, labels);
          if (allFormulas && curF) out = D.withFormula(out, curF);
          if (sanCarrier && sanCarrier.sanitizedFor && labels.size > 0) {
            out = D.withSanitizedFor(out, sanCarrier.sanitizedFor);
          }
          return { state, value: out };
        }
      }
    }
  }

  // --- 10. RegExp.prototype.exec / String.prototype.match:
  //     (a) Exact cookie-name extraction from `document.cookie`,
  //     (b) Concrete folding for constant string + RegExp,
  //     (c) Symbolic capture-group virtual decoder (`__re_<id>`) with sound
  //         character-class sanitization and named `.groups` support. ---
  const regexInfoOf = (v) => {
    if (!v || v.kind !== D.V.CONCRETE || !v.value) return null;
    if (v.value instanceof RegExp) {
      return { pattern: v.value.source, flags: v.value.flags, reObj: v.value };
    }
    if (typeof v.value.pattern === 'string') {
      return {
        pattern: v.value.pattern,
        flags: typeof v.value.flags === 'string' ? v.value.flags : '',
        reObj: v.value.value instanceof RegExp ? v.value.value : null,
      };
    }
    if (v.value.value instanceof RegExp) {
      return { pattern: v.value.value.source, flags: v.value.value.flags, reObj: v.value.value };
    }
    return null;
  };
  const tvReInfo = m === 'exec' ? regexInfoOf(tv) : null;
  if (((m === 'match' || m === 'matchAll') && (tv.typeName === 'String' || (tv.kind === D.V.CONCRETE && typeof tv.value === 'string'))) ||
      (m === 'exec' && tvReInfo !== null)) {
    const strVal = (m === 'match' || m === 'matchAll') ? tv : unwrapPromiseValue(effectiveArgs[0]);
    const reInfo = (m === 'match' || m === 'matchAll') ? regexInfoOf(unwrapPromiseValue(effectiveArgs[0])) : tvReInfo;
    const rePattern = reInfo ? reInfo.pattern : null;
    const reFlags = reInfo ? reInfo.flags : '';
    const isMatchAll = m === 'matchAll';
    // (a) Cookie-name extraction (kept first for exact cookie delivery).
    if (!isMatchAll && strVal && strVal.labels && strVal.labels.has('cookie') && rePattern !== null) {
      const keyMatch = rePattern.match(/(?:^|\)\s*|\[\^;\]\*|\\b|\s|;)([A-Za-z0-9_.-]+)=\(/);
      if (keyMatch && keyMatch[1]) {
        const cookieKey = keyMatch[1];
        const chainIds = strVal.assumptionIds ? strVal.assumptionIds.slice() : [];
        const capSym = allocSourceSym(
          ctx, 'cookie', loc, 'Document.cookie:' + cookieKey, 'String', 'page',
          { delivery: 'cookie', cookieKey, typeName: 'Document', prop: 'cookie' }
        );
        const capVal = D.withFormula(D.opaque(chainIds, 'String', loc, strVal.labels), capSym);
        const fullVal = D.opaque(chainIds, 'String', loc, strVal.labels);
        const arr = allocArrayFromValues(ctx, state, instr, 'cm', [fullVal, capVal], 2, loc);
        state = arr.state;
        const namedMatch = rePattern.match(/\(\?<([A-Za-z_$][A-Za-z0-9_$]*)>/);
        if (namedMatch && namedMatch[1]) {
          const gId = siteObjId(ctx, state, instr, 'cmg');
          const gFields = Object.create(null);
          gFields[namedMatch[1]] = capVal;
          state = writeHeapCell(state, gId, Object.freeze({
            kind: 'Object', fields: Object.freeze(gFields), typeName: null, origin: loc,
          }));
          state = writeHeapField(state, arr.ref.objId, 'groups', D.objectRef(gId, null, loc));
        }
        return { state, value: arr.ref };
      }
    }
    // (b) Concrete folding when string & RegExp are both concrete (skip stateful g/y exec).
    if (isMatchAll && strVal && strVal.kind === D.V.CONCRETE && typeof strVal.value === 'string' &&
        reInfo && reInfo.reObj instanceof RegExp && reInfo.reObj.global) {
      const reCopy = new RegExp(reInfo.reObj.source, reInfo.reObj.flags);
      const matches = Array.from(strVal.value.matchAll(reCopy));
      const matchRefs = [];
      for (let mi = 0; mi < matches.length; mi++) {
        const resMatch = matches[mi];
        const elems = [];
        for (let i = 0; i < resMatch.length; i++) {
          let ev = resMatch[i] === undefined
            ? D.concrete(undefined, 'undefined', loc)
            : D.concrete(resMatch[i], 'string', loc, strVal.labels);
          if (strVal.assumptionIds && strVal.assumptionIds.length > 0 && resMatch[i] !== undefined) {
            ev = D.withAssumptionIds(ev, strVal.assumptionIds);
          }
          if (strVal.sanitizedFor && resMatch[i] !== undefined) {
            ev = D.withSanitizedFor(ev, strVal.sanitizedFor);
          }
          elems.push(ev);
        }
        const arr = allocArrayFromValues(ctx, state, instr, 'rma' + mi, elems, elems.length, loc);
        state = arr.state;
        if (resMatch.groups && typeof resMatch.groups === 'object') {
          const gId = siteObjId(ctx, state, instr, 'rmag' + mi);
          const gFields = Object.create(null);
          for (const gk of Object.keys(resMatch.groups)) {
            const gv = resMatch.groups[gk];
            let ev = gv === undefined
              ? D.concrete(undefined, 'undefined', loc)
              : D.concrete(gv, 'string', loc, strVal.labels);
            if (strVal.sanitizedFor && gv !== undefined) ev = D.withSanitizedFor(ev, strVal.sanitizedFor);
            gFields[gk] = ev;
          }
          state = writeHeapCell(state, gId, Object.freeze({
            kind: 'Object', fields: Object.freeze(gFields), typeName: null, origin: loc,
          }));
          state = writeHeapField(state, arr.ref.objId, 'groups', D.objectRef(gId, null, loc));
        }
        matchRefs.push(arr.ref);
      }
      const outerArr = allocArrayFromValues(ctx, state, instr, 'rmall', matchRefs, matchRefs.length, loc);
      return { state: outerArr.state, value: outerArr.ref };
    }
    if (!isMatchAll && strVal && strVal.kind === D.V.CONCRETE && typeof strVal.value === 'string' &&
        reInfo && reInfo.reObj instanceof RegExp &&
        !(m === 'exec' && (reInfo.reObj.global || reInfo.reObj.sticky))) {
      const prevIdx = reInfo.reObj.lastIndex;
      reInfo.reObj.lastIndex = 0;
      const resMatch = m === 'match' ? strVal.value.match(reInfo.reObj) : reInfo.reObj.exec(strVal.value);
      reInfo.reObj.lastIndex = prevIdx;
      if (resMatch === null) {
        return { state, value: D.concrete(null, 'null', loc, strVal.labels) };
      }
      const elems = [];
      for (let i = 0; i < resMatch.length; i++) {
        let ev = resMatch[i] === undefined
          ? D.concrete(undefined, 'undefined', loc)
          : D.concrete(resMatch[i], 'string', loc, strVal.labels);
        if (strVal.assumptionIds && strVal.assumptionIds.length > 0 && resMatch[i] !== undefined) {
          ev = D.withAssumptionIds(ev, strVal.assumptionIds);
        }
        if (strVal.sanitizedFor && resMatch[i] !== undefined) {
          ev = D.withSanitizedFor(ev, strVal.sanitizedFor);
        }
        elems.push(ev);
      }
      const arr = allocArrayFromValues(ctx, state, instr, 'rm', elems, elems.length, loc);
      state = arr.state;
      if (resMatch.groups && typeof resMatch.groups === 'object') {
        const gId = siteObjId(ctx, state, instr, 'rmg');
        const gFields = Object.create(null);
        for (const gk of Object.keys(resMatch.groups)) {
          const gv = resMatch.groups[gk];
          let ev = gv === undefined
            ? D.concrete(undefined, 'undefined', loc)
            : D.concrete(gv, 'string', loc, strVal.labels);
          if (strVal.sanitizedFor && gv !== undefined) ev = D.withSanitizedFor(ev, strVal.sanitizedFor);
          gFields[gk] = ev;
        }
        state = writeHeapCell(state, gId, Object.freeze({
          kind: 'Object', fields: Object.freeze(gFields), typeName: null, origin: loc,
        }));
        state = writeHeapField(state, arr.ref.objId, 'groups', D.objectRef(gId, null, loc));
      }
      return { state, value: arr.ref };
    }
    // (c) Symbolic capture-group virtual decoder (`__re_<id>`).
    if (strVal && strVal.formula && strVal.formula.expr &&
        strVal.labels && strVal.labels.size > 0 &&
        rePattern !== null &&
        (m === 'exec' || isMatchAll || reFlags.indexOf('g') === -1)) {
      const parsedRe = parseSimpleCaptureRegex(rePattern, reFlags);
      if (parsedRe && parsedRe.captureCount >= 1) {
        const reRootName = '__re_' + instr._id;
        const firstLabel = Array.from(strVal.labels)[0] || 'url';
        if (!ctx._symbolTable) ctx._symbolTable = Object.create(null);
        ctx._symbolTable[reRootName] = {
          name: reRootName,
          label: firstLabel,
          delivery: null,
          regexRoot: true,
          rePattern,
          reFlags,
          reAnchoredStart: parsedRe.anchoredStart,
          reAnchoredEnd: parsedRe.anchoredEnd,
          reSegments: parsedRe.segments,
          reSourceExpr: strVal.formula.expr,
          reSourceSorts: strVal.formula.sorts || Object.create(null),
          fnId: ctx.currentFn ? ctx.currentFn.id : null,
        };
        const chainIds = strVal.assumptionIds ? strVal.assumptionIds.slice() : [];
        const elems = new Array(parsedRe.captureCount + 1);
        const capSyms = Object.create(null);
        const namedVals = Object.create(null);
        let hasNamed = false;
        let allExactForFull = true;
        let fullF = null;
        for (let si = 0; si < parsedRe.segments.length; si++) {
          const seg = parsedRe.segments[si];
          if (seg.kind === 'lit') {
            if (allExactForFull && seg.value.length > 0) {
              const lf = SMT.mkConst(seg.value);
              fullF = fullF ? SMT.mkConcat(fullF, lf) : lf;
            }
          } else if (seg.kind === 'noncap') {
            allExactForFull = false;
          } else if (seg.kind === 'cap') {
            // If this capture group is followed immediately by a literal delimiter
            // and is unconstrained/greedy, forbid that literal delimiter inside
            // the capture to prevent greedy spillover during PoC reconstruction.
            let forbidLits = null;
            if (si + 1 < parsedRe.segments.length && parsedRe.segments[si + 1].kind === 'lit') {
              const nextLit = parsedRe.segments[si + 1].value;
              if (nextLit.length > 0) {
                const alreadyBlocked = seg.forbidChars && seg.forbidChars.some(ch => nextLit.indexOf(ch) !== -1);
                if (!alreadyBlocked && !seg.allowedLits) {
                  forbidLits = [nextLit];
                }
              }
            }
            const childSym = allocChildSym(
              ctx, reRootName + '.' + seg.index, reRootName, String(seg.index), 'page',
              {
                reGroupIndex: seg.index,
                reForbidChars: seg.forbidChars && seg.forbidChars.length > 0 ? seg.forbidChars : null,
                reForbidLits: forbidLits,
                reMinLen: seg.minLen,
                reMaxLen: seg.maxLen,
                reAllowedLits: seg.allowedLits || null,
              }
            );
            capSyms[seg.index] = childSym;
            let cv = D.withFormula(D.opaque(chainIds, 'String', loc, strVal.labels), childSym);
            if (strVal.sanitizedFor || (seg.sanitizedFor && seg.sanitizedFor.length > 0)) {
              const sanSet = new Set(strVal.sanitizedFor || []);
              if (seg.sanitizedFor) {
                for (let k = 0; k < seg.sanitizedFor.length; k++) sanSet.add(seg.sanitizedFor[k]);
              }
              cv = D.withSanitizedFor(cv, sanSet);
            }
            elems[seg.index] = cv;
            if (seg.name) {
              namedVals[seg.name] = cv;
              hasNamed = true;
            }
            if (allExactForFull) {
              fullF = fullF ? SMT.mkConcat(fullF, childSym) : childSym;
            }
          }
        }
        let fullVal = D.opaque(chainIds, 'String', loc, strVal.labels);
        if (allExactForFull && fullF) fullVal = D.withFormula(fullVal, fullF);
        if (strVal.sanitizedFor) fullVal = D.withSanitizedFor(fullVal, strVal.sanitizedFor);
        elems[0] = fullVal;
        const arr = allocArrayFromValues(ctx, state, instr, 're', elems, elems.length, loc);
        state = arr.state;
        if (hasNamed) {
          const gId = siteObjId(ctx, state, instr, 'reg');
          state = writeHeapCell(state, gId, Object.freeze({
            kind: 'Object', fields: Object.freeze(namedVals), typeName: null, origin: loc,
          }));
          state = writeHeapField(state, arr.ref.objId, 'groups', D.objectRef(gId, null, loc));
        }
        if (isMatchAll) {
          const iterArr = allocArrayFromValues(ctx, state, instr, 'remall', [arr.ref], null, loc);
          return { state: iterArr.state, value: iterArr.ref };
        }
        return { state, value: D.join(arr.ref, D.concrete(null, 'null', loc)) };
      }
    }
  }

  // --- 10. Opaque / JSON-decoded array iteration methods (`forEach`, `map`, `filter`,
  //     `flatMap`, `find`, `findLast`, `findIndex`, `findLastIndex`, `some`, `every`,
  //     `reduce`, `reduceRight`) ---
  // When an array comes from `JSON.parse(h)`, `ev.data.items`, `response.json()`, or
  // an opaque parameter, walking its synchronous callback preserves:
  //   (a) sinks directly inside the callback (`items.forEach(x => el.innerHTML += x.name)`),
  //   (b) outer closure-boxed mutations (`items.forEach(x => { html += x.name; })`),
  //   (c) JSON-encoded array-element child symbols (`[0].name`) for exact JSON array PoCs,
  //   (d) sanitizer precision (`items.map(x => Number(x.id)).join(",")` yields 0 flows).
  if ((tv.kind === D.V.OPAQUE || tv.kind === D.V.TOP) &&
      (m === 'forEach' || m === 'map' || m === 'flatMap' || m === 'filter' ||
       m === 'find' || m === 'findLast' || m === 'findIndex' || m === 'findLastIndex' ||
       m === 'some' || m === 'every' || m === 'reduce' || m === 'reduceRight')) {
    const dbMethod = (ctx.typeDB && tv.typeName) ? TDB.lookupMethod(ctx.typeDB, tv.typeName, m) : null;
    const hasDedicatedCb = !!(dbMethod && Array.isArray(dbMethod.callbackArgs) && dbMethod.callbackArgs.length > 0);
    const cb = effectiveArgs[0];
    if (!hasDedicatedCb && cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
      let elem;
      if (tv.formula && tv.formula.symName && tv.labels && tv.labels.size > 0) {
        elem = propLookupForVariant(ctx, state, tv, {
          object: instr.thisArg, propName: '0', dest: instr.dest,
        }, loc);
      } else {
        const elemType = (tv.innerType && dbType(ctx.typeDB, tv.innerType))
          ? tv.innerType
          : iteratedElementType(ctx, tv.typeName);
        elem = D.opaque(tv.assumptionIds || [], elemType, loc, tv.labels);
        if (tv.sanitizedFor && tv.labels && tv.labels.size > 0) {
          elem = D.withSanitizedFor(elem, tv.sanitizedFor);
        }
        if (tv.jsonDecoded) {
          elem = Object.freeze(Object.assign({}, elem, { jsonDecoded: true }));
        }
      }
      const idxVal = D.interval(0, Infinity, loc, undefined, true);
      if (m === 'reduce' || m === 'reduceRight') {
        const hasInit = effectiveArgs.length >= 2;
        const acc0 = hasInit ? effectiveArgs[1] : elem;
        const r1 = await invokeCalleeValue(
          ctx, state, instr, cb, D.concrete(undefined, undefined, loc),
          [acc0, elem, idxVal, tv], loc
        );
        state = r1.state;
        let acc = D.join(acc0, r1.value);
        if (!D.leq(acc, acc0)) {
          const r2 = await invokeCalleeValue(
            ctx, state, instr, cb, D.concrete(undefined, undefined, loc),
            [acc, elem, idxVal, tv], loc
          );
          state = r2.state;
          acc = D.widen(acc, r2.value);
        }
        if (!acc.formula && r1.value && r1.value.formula &&
            r1.value.labels && r1.value.labels.size > 0) {
          acc = D.withFormula(acc, r1.value.formula);
        }
        return { state, value: acc };
      }
      const cbThis = effectiveArgs[1] || D.concrete(undefined, undefined, loc);
      const r = await invokeCalleeValue(ctx, state, instr, cb, cbThis, [elem, idxVal, tv], loc);
      state = r.state;
      if (m === 'forEach') return { state, value: D.concrete(undefined, undefined, loc) };
      if (m === 'map') {
        const res = allocArrayFromValues(ctx, state, instr, 'oam', [r.value], null, loc);
        return { state: res.state, value: res.ref };
      }
      if (m === 'flatMap') {
        let flatVal = r.value;
        if (flatVal && flatVal.kind === D.V.OBJECT && flatVal.objId) {
          const subCell = D.overlayGet(state.heap, flatVal.objId);
          if (subCell && isArrayCell(flatVal, subCell)) {
            flatVal = inspectArrayCell(subCell).joinedElems || D.concrete(undefined, undefined, loc);
          }
        }
        const res = allocArrayFromValues(ctx, state, instr, 'oafm', [flatVal], null, loc);
        return { state: res.state, value: res.ref };
      }
      if (m === 'filter') {
        const res = allocArrayFromValues(ctx, state, instr, 'oafl', [elem], null, loc);
        return { state: res.state, value: res.ref };
      }
      if (m === 'find' || m === 'findLast') {
        return { state, value: D.join(elem, D.concrete(undefined, undefined, loc)) };
      }
      if (m === 'findIndex' || m === 'findLastIndex') {
        return { state, value: D.interval(-1, Infinity, loc, undefined, true) };
      }
      return { state, value: D.opaque([], 'Bool', loc) };
    }
  }

  return null;
}

// Parse simple linear capture-group regexes (e.g. `/user=([a-z0-9_]+)&bio=(.+)/`,
// `/[?&]q=([^&]+)/`, `/(?<role>admin|guest):(?<msg>.+)/`) into alternating
// literal / noncap / capture segments without using `new RegExp` or `try/catch`.
// Returns `null` conservatively for lookarounds, backreferences, nested groups,
// or top-level alternations.
function parseSimpleCaptureRegex(pattern, flags) {
  if (typeof pattern !== 'string' || pattern.length === 0) return null;
  flags = typeof flags === 'string' ? flags : '';
  const dotAll = flags.indexOf('s') !== -1;
  let start = 0;
  let end = pattern.length;
  let anchoredStart = false;
  let anchoredEnd = false;
  if (pattern[0] === '^') { anchoredStart = true; start = 1; }
  // Check trailing unescaped `$`.
  if (end > start && pattern[end - 1] === '$') {
    let bs = 0;
    for (let k = end - 2; k >= start && pattern[k] === '\\'; k--) bs++;
    if (bs % 2 === 0) { anchoredEnd = true; end--; }
  }
  const HTML_META = ['<', '>', '"', "'"];
  const URL_META = [':', '/', '\\', '\t', '\n', '\r'];

  const decodeEsc = (ch) => {
    if (ch === 'n') return '\n';
    if (ch === 'r') return '\r';
    if (ch === 't') return '\t';
    if (ch === 'f') return '\f';
    if (ch === 'v') return '\v';
    return ch;
  };

  // Parse a quantifier at `pos` inside `src` (up to `limit`), returning
  // `{ minLen, maxLen, nextPos }`.
  const readQuant = (src, pos, limit) => {
    if (pos >= limit) return { minLen: 1, maxLen: 1, nextPos: pos, hasQuant: false };
    const ch = src[pos];
    if (ch === '*' || ch === '+' || ch === '?') {
      let next = pos + 1;
      if (next < limit && src[next] === '?') next++; // lazy modifier
      return {
        minLen: ch === '+' ? 1 : 0,
        maxLen: ch === '?' ? 1 : null,
        nextPos: next,
        hasQuant: true,
      };
    }
    if (ch === '{') {
      const m = src.slice(pos, limit).match(/^\{(\d+)(?:,(\d*))?\}\??/);
      if (m) {
        const minLen = parseInt(m[1], 10);
        const maxLen = m[2] === undefined ? minLen : (m[2] === '' ? null : parseInt(m[2], 10));
        if (maxLen !== null && maxLen < minLen) return null;
        return { minLen, maxLen, nextPos: pos + m[0].length, hasQuant: true };
      }
    }
    return { minLen: 1, maxLen: 1, nextPos: pos, hasQuant: false };
  };

  // Parse a bracketed character class `[...]` (inner text without `[` and `]`).
  const parseCharClass = (inner) => {
    if (!inner) return null;
    if (inner === '\\s\\S' || inner === '\\S\\s') {
      return { negated: false, forbidChars: [], sampleChar: 'a', sanitizedFor: null };
    }
    if (inner[0] === '^') {
      const excluded = new Set();
      for (let k = 1; k < inner.length; k++) {
        let ch = inner[k];
        if (ch === '\\') {
          if (k + 1 >= inner.length) return null;
          const nx = inner[++k];
          if (nx === 's') { excluded.add(' '); excluded.add('\t'); excluded.add('\n'); excluded.add('\r'); continue; }
          if ('dDwWSbBpPk0123456789cu'.indexOf(nx) !== -1) return null;
          ch = decodeEsc(nx);
        } else if (ch === '[' || ch === ']') {
          return null;
        } else if (ch === '-' && k > 1 && k < inner.length - 1) {
          return null;
        }
        excluded.add(ch);
      }
      const candidates = ['a', 'x', '1', '_', 'z'];
      let sampleChar = null;
      for (let c = 0; c < candidates.length; c++) {
        if (!excluded.has(candidates[c])) { sampleChar = candidates[c]; break; }
      }
      if (!sampleChar) {
        for (let code = 33; code <= 126; code++) {
          const ch = String.fromCharCode(code);
          if (!excluded.has(ch)) { sampleChar = ch; break; }
        }
      }
      if (!sampleChar) return null;
      const san = HTML_META.every(mc => excluded.has(mc)) ? ['html'] : null;
      return { negated: true, forbidChars: Array.from(excluded), sampleChar, sanitizedFor: san };
    }
    // Positive character class `[...]`.
    let hasHtmlMeta = false;
    let hasUrlMeta = false;
    let nonDigit = false;
    let sampleChar = null;
    const markChar = (ch) => {
      if (HTML_META.indexOf(ch) !== -1) hasHtmlMeta = true;
      if (URL_META.indexOf(ch) !== -1) hasUrlMeta = true;
      if (ch < '0' || ch > '9') nonDigit = true;
      if (sampleChar === null) sampleChar = ch;
    };
    let k = 0;
    while (k < inner.length) {
      let ch = inner[k];
      if (ch === '\\') {
        if (k + 1 >= inner.length) return null;
        const nx = inner[++k];
        if (nx === 'd') { markChar('1'); k++; continue; }
        if (nx === 'w') { nonDigit = true; markChar('a'); k++; continue; }
        if (nx === 's') { hasUrlMeta = true; nonDigit = true; markChar(' '); k++; continue; }
        if ('DWSbBpPk0123456789cu'.indexOf(nx) !== -1) return null;
        ch = decodeEsc(nx);
      } else if (ch === '[' || ch === ']') {
        return null;
      }
      if (k + 2 < inner.length && inner[k + 1] === '-') {
        let endCh = inner[k + 2];
        let step = 3;
        if (endCh === '\\') {
          if (k + 3 >= inner.length) return null;
          endCh = decodeEsc(inner[k + 3]);
          step = 4;
        }
        const lo = ch.charCodeAt(0);
        const hi = endCh.charCodeAt(0);
        if (hi < lo || hi > 127) return null;
        for (let code = lo; code <= hi; code++) markChar(String.fromCharCode(code));
        k += step;
        continue;
      }
      markChar(ch);
      k++;
    }
    if (sampleChar === null) return null;
    const san = [];
    if (!hasHtmlMeta) san.push('html');
    if (!hasUrlMeta) { san.push('url'); san.push('navigation'); }
    if (!nonDigit) san.push('code');
    return { negated: false, forbidChars: [], sampleChar, sanitizedFor: san.length > 0 ? san : null };
  };

  // Parse a pure literal string or literal alternation `a|b|c` (used for capture
  // groups like `(admin|guest)` or non-capturing `(?:^|&)`).
  const parseLiteralAlts = (src) => {
    const parts = [];
    let cur = '';
    for (let k = 0; k < src.length; k++) {
      const ch = src[k];
      if (ch === '|') { parts.push(cur); cur = ''; continue; }
      if (ch === '\\') {
        if (k + 1 >= src.length) return null;
        const nx = src[++k];
        if ('dDwWsSbBpPk0123456789cux'.indexOf(nx) !== -1) return null;
        cur += decodeEsc(nx);
        continue;
      }
      if ('^$.*+?()[]{}'.indexOf(ch) !== -1) return null;
      cur += ch;
    }
    parts.push(cur);
    return parts.length > 0 ? parts : null;
  };

  // Analyze the interior of a single capturing group `(...)`.
  const analyzeCaptureBody = (body) => {
    if (!body) return null;
    // Check finite literal / literal alternation `(admin|guest)`.
    const lits = parseLiteralAlts(body);
    if (lits && lits.length >= 1) {
      const hasHtml = lits.some(s => /[<>"']/.test(s));
      const hasUrl = lits.some(s => /[:/\\\t\n\r]/.test(s));
      const allDigits = lits.every(s => /^\d+$/.test(s));
      const san = [];
      if (!hasHtml) san.push('html');
      if (!hasUrl) { san.push('url'); san.push('navigation'); }
      if (allDigits) san.push('code');
      return {
        minLen: 0,
        maxLen: null,
        forbidChars: [],
        defaultSample: lits[0],
        allowedLits: lits,
        sanitizedFor: san.length > 0 ? san : null,
      };
    }
    // Single atom + optional quantifier.
    let atomEnd = 0;
    let atomInfo = null;
    if (body[0] === '.') {
      atomEnd = 1;
      atomInfo = { forbidChars: dotAll ? [] : ['\n', '\r'], sampleChar: 'a', sanitizedFor: null };
    } else if (body[0] === '\\' && body.length >= 2) {
      const nx = body[1];
      atomEnd = 2;
      if (nx === 'd') atomInfo = { forbidChars: [], sampleChar: '1', sanitizedFor: ['html', 'url', 'navigation', 'code'] };
      else if (nx === 'w') atomInfo = { forbidChars: [], sampleChar: 'a', sanitizedFor: ['html', 'url', 'navigation'] };
      else if (nx === 'S') atomInfo = { forbidChars: [' ', '\t', '\n', '\r'], sampleChar: 'a', sanitizedFor: null };
      else if (nx === 's') atomInfo = { forbidChars: [], sampleChar: ' ', sanitizedFor: ['html'] };
      else return null;
    } else if (body[0] === '[') {
      let close = -1;
      for (let k = 1; k < body.length; k++) {
        if (body[k] === '\\') { k++; continue; }
        if (body[k] === ']') { close = k; break; }
      }
      if (close < 0) return null;
      atomInfo = parseCharClass(body.slice(1, close));
      if (!atomInfo) return null;
      atomEnd = close + 1;
    } else {
      return null;
    }
    const q = readQuant(body, atomEnd, body.length);
    if (!q || q.nextPos !== body.length) return null;
    const rep = Math.max(1, q.minLen);
    return {
      minLen: q.minLen,
      maxLen: q.maxLen,
      forbidChars: atomInfo.forbidChars,
      defaultSample: q.maxLen === 0 ? '' : atomInfo.sampleChar.repeat(rep),
      allowedLits: null,
      sanitizedFor: atomInfo.sanitizedFor,
    };
  };

  const segments = [];
  const pushLit = (s) => {
    if (!s) return;
    if (segments.length > 0 && segments[segments.length - 1].kind === 'lit') {
      segments[segments.length - 1].value += s;
    } else {
      segments.push({ kind: 'lit', value: s });
    }
  };

  let capIndex = 0;
  let i = start;
  while (i < end) {
    const ch = pattern[i];
    if (ch === '|' || ch === '^' || ch === '$' || ch === ')') return null;

    if (ch === '(') {
      // Find matching `)` (disallowing nested groups).
      let isNonCap = false;
      let groupName = null;
      let bodyStart = i + 1;
      if (pattern.startsWith('(?:', i)) {
        isNonCap = true;
        bodyStart = i + 3;
      } else if (pattern.startsWith('(?<', i) && !pattern.startsWith('(?<=', i) && !pattern.startsWith('(?<!', i)) {
        const gt = pattern.indexOf('>', i + 3);
        if (gt < 0 || gt >= end) return null;
        const nm = pattern.slice(i + 3, gt);
        if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(nm)) return null;
        groupName = nm;
        bodyStart = gt + 1;
      } else if (i + 1 < end && pattern[i + 1] === '?') {
        return null; // lookahead / inline flags
      }
      let inClass = false;
      let close = -1;
      for (let k = bodyStart; k < end; k++) {
        const c = pattern[k];
        if (c === '\\') { k++; continue; }
        if (inClass) { if (c === ']') inClass = false; continue; }
        if (c === '[') { inClass = true; continue; }
        if (c === '(') return null; // nested group
        if (c === ')') { close = k; break; }
      }
      if (close < 0) return null;
      const body = pattern.slice(bodyStart, close);
      const q = readQuant(pattern, close + 1, end);
      if (!q) return null;

      if (isNonCap) {
        if (q.minLen === 0) {
          segments.push({ kind: 'noncap', sample: '' });
          i = q.nextPos;
          continue;
        }
        // Check alternatives like `(?:^|&)` or `(?:^|;\s*)` or `(?:foo|bar)`.
        const alts = body.split('|');
        let sample = null;
        if (alts.indexOf('^') !== -1) {
          sample = '';
        } else {
          const parsedAlts = parseLiteralAlts(body);
          if (parsedAlts && parsedAlts.length > 0) sample = parsedAlts[0].repeat(Math.max(1, q.minLen));
        }
        if (sample === null) return null;
        segments.push({ kind: 'noncap', sample });
        i = q.nextPos;
        continue;
      }

      // Capturing group cannot have a quantifier after `)`.
      if (q.hasQuant) return null;
      const spec = analyzeCaptureBody(body);
      if (!spec) return null;
      capIndex++;
      segments.push({
        kind: 'cap',
        index: capIndex,
        name: groupName,
        minLen: spec.minLen,
        maxLen: spec.maxLen,
        forbidChars: spec.forbidChars,
        defaultSample: spec.defaultSample,
        allowedLits: spec.allowedLits,
        sanitizedFor: spec.sanitizedFor,
      });
      i = close + 1;
      continue;
    }

    if (ch === '[') {
      let close = -1;
      for (let k = i + 1; k < end; k++) {
        if (pattern[k] === '\\') { k++; continue; }
        if (pattern[k] === ']') { close = k; break; }
      }
      if (close < 0) return null;
      const cc = parseCharClass(pattern.slice(i + 1, close));
      if (!cc) return null;
      const q = readQuant(pattern, close + 1, end);
      if (!q) return null;
      const sample = q.minLen === 0 ? '' : cc.sampleChar.repeat(q.minLen);
      segments.push({ kind: 'noncap', sample });
      i = q.nextPos;
      continue;
    }

    if (ch === '\\') {
      if (i + 1 >= end) return null;
      const nx = pattern[i + 1];
      if (nx === 'b') { i += 2; continue; }
      const q = readQuant(pattern, i + 2, end);
      if (!q) return null;
      if (nx === 's' || nx === 'd' || nx === 'w' || nx === 'S') {
        const sc = nx === 'd' ? '1' : (nx === 's' ? ' ' : 'a');
        segments.push({ kind: 'noncap', sample: q.minLen === 0 ? '' : sc.repeat(q.minLen) });
        i = q.nextPos;
        continue;
      }
      if ('DWBpPk0123456789cux'.indexOf(nx) !== -1) return null;
      const litCh = decodeEsc(nx);
      if (q.hasQuant) {
        segments.push({ kind: 'noncap', sample: q.minLen === 0 ? '' : litCh.repeat(q.minLen) });
      } else {
        pushLit(litCh);
      }
      i = q.nextPos;
      continue;
    }

    if (ch === '.') {
      const q = readQuant(pattern, i + 1, end);
      if (!q) return null;
      segments.push({ kind: 'noncap', sample: q.minLen === 0 ? '' : 'a'.repeat(q.minLen) });
      i = q.nextPos;
      continue;
    }

    if (ch === '*' || ch === '+' || ch === '?' || ch === '{') return null;

    const q = readQuant(pattern, i + 1, end);
    if (!q) return null;
    if (q.hasQuant) {
      segments.push({ kind: 'noncap', sample: q.minLen === 0 ? '' : ch.repeat(q.minLen) });
    } else {
      pushLit(ch);
    }
    i = q.nextPos;
  }

  if (capIndex === 0) return null;
  return { segments, captureCount: capIndex, anchoredStart, anchoredEnd, pattern, flags };
}

function classifyBlobMime(rawMime) {
  const base = String(rawMime || '').split(';')[0].trim().toLowerCase();
  if (!base) return 'unknown';
  if (base === 'text/html') {
    return 'html';
  }
  if (base === 'application/xhtml+xml' || base === 'image/svg+xml' ||
      base === 'text/xml' || base === 'application/xml') {
    return 'svg-xml';
  }
  if (base === 'text/javascript' || base === 'application/javascript' ||
      base === 'application/x-javascript' || base === 'text/ecmascript' ||
      base === 'application/ecmascript') {
    return 'script';
  }
  // Per Fetch/HTML spec ("should response to request be blocked due to its MIME type"),
  // `audio/*`, `video/*`, raster `image/*`, `font/*`, and `text/csv` are blocked even
  // for `<script src>`.
  if (base === 'text/csv' ||
      base === 'image/png' || base === 'image/jpeg' || base === 'image/gif' ||
      base === 'image/webp' || base === 'image/bmp' || base === 'image/x-icon' ||
      base === 'image/avif' ||
      base.startsWith('audio/') || base.startsWith('video/') || base.startsWith('font/')) {
    return 'inert-all';
  }
  // Navigating to / embedding `text/plain`, `application/json`, `application/octet-stream`,
  // `text/markdown`, `text/tab-separated-values`, `application/zip` does not execute JS,
  // but `<script src="blob:...">` DOES execute them (blob URLs have no `nosniff` header).
  if (base === 'text/plain' || base === 'text/tab-separated-values' ||
      base === 'text/markdown' || base === 'application/json' ||
      base === 'application/octet-stream' || base === 'application/zip') {
    return 'inert-non-script';
  }
  return 'unknown';
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function decodeBase64Strict(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.replace(/[\t\n\f\r ]+/g, '');
  if (cleaned.length % 4 === 1) return null;
  const padNeeded = (4 - (cleaned.length % 4)) % 4;
  const padded = cleaned + '='.repeat(padNeeded);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(padded)) return null;
  let out = '';
  for (let i = 0; i < padded.length; i += 4) {
    const c0 = B64_ALPHABET.indexOf(padded[i]);
    const c1 = B64_ALPHABET.indexOf(padded[i + 1]);
    const isP2 = padded[i + 2] === '=';
    const isP3 = padded[i + 3] === '=';
    const c2 = isP2 ? 0 : B64_ALPHABET.indexOf(padded[i + 2]);
    const c3 = isP3 ? 0 : B64_ALPHABET.indexOf(padded[i + 3]);
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) return null;
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out += String.fromCharCode((triple >> 16) & 0xff);
    if (!isP2) out += String.fromCharCode((triple >> 8) & 0xff);
    if (!isP3) out += String.fromCharCode(triple & 0xff);
  }
  return out;
}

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
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += B64_ALPHABET[(triple >> 18) & 63];
    out += B64_ALPHABET[(triple >> 12) & 63];
    out += has1 ? B64_ALPHABET[(triple >> 6) & 63] : '=';
    out += has2 ? B64_ALPHABET[triple & 63] : '=';
  }
  return out;
}

function deepCloneValue(ctx, state, instr, val, loc, cloneMap) {
  if (!val || val.kind === D.V.BOTTOM) return { state, value: val };
  if (val.kind === D.V.DISJUNCT && Array.isArray(val.variants)) {
    let acc = null;
    for (const v of val.variants) {
      const r = deepCloneValue(ctx, state, instr, v, loc, cloneMap);
      state = r.state;
      acc = acc ? D.join(acc, r.value) : r.value;
    }
    return { state, value: acc || D.bottom() };
  }
  if (val.kind !== D.V.OBJECT || !val.objId) {
    return { state, value: val };
  }
  if (cloneMap.has(val.objId)) {
    return { state, value: cloneMap.get(val.objId) };
  }
  const origCell = D.overlayGet(state.heap, val.objId);
  if (!origCell) return { state, value: val };
  const newId = siteObjId(ctx, state, instr, 'sc_' + cloneMap.size);
  let newRef = D.objectRef(newId, val.typeName || origCell.typeName || null, loc);
  if (val.labels && val.labels.size > 0) newRef = D.withLabels(newRef, val.labels);
  if (val.assumptionIds && val.assumptionIds.length > 0) newRef = D.withAssumptionIds(newRef, val.assumptionIds);
  cloneMap.set(val.objId, newRef);
  const newFields = Object.create(null);
  if (origCell.fields) {
    for (const k in origCell.fields) {
      const r = deepCloneValue(ctx, state, instr, origCell.fields[k], loc, cloneMap);
      state = r.state;
      newFields[k] = r.value;
    }
  }
  const newCell = Object.freeze(Object.assign({}, origCell, {
    fields: Object.freeze(newFields),
    origin: loc,
  }));
  state = writeHeapCell(state, newId, newCell);
  return { state, value: newRef };
}

// Strictly iterative concrete JSON serializer for acyclic plain Object / Array
// heap cells containing only concrete primitives. Returns `null` if any field is
// non-concrete, opaque, dynamic, cyclic, or exceeds bounds.
function serializeConcreteHeapJson(state, rootVal) {
  if (!state || !state.heap || !rootVal) return null;
  const active = new Set();
  const stack = [{ kind: 'val', val: rootVal, depth: 0 }];
  const out = [];
  let nodes = 0;

  while (stack.length > 0) {
    const item = stack.pop();
    if (item.kind === 'emit') {
      out.push(item.text);
      continue;
    }
    if (item.kind === 'leave') {
      active.delete(item.objId);
      out.push(item.text);
      continue;
    }
    if (++nodes > 256 || item.depth > 16) return null;
    const v = unwrapPromiseValue(item.val);
    if (!v) return null;
    if (v.kind === D.V.CONCRETE) {
      if (v.value === undefined) {
        out.push('null');
        continue;
      }
      if (typeof v.value === 'string' || typeof v.value === 'number' ||
          typeof v.value === 'boolean' || v.value === null) {
        out.push(JSON.stringify(v.value));
        continue;
      }
      return null;
    }
    if (v.kind !== D.V.OBJECT || !v.objId) return null;
    if (active.has(v.objId)) return null;
    const cell = D.overlayGet(state.heap, v.objId);
    if (!cell || !cell.fields) return null;
    if (cell.fields.__opaqueSource__ || cell.fields.__any__ || cell.fields.__urlParamsBacked__) {
      return null;
    }
    if (isArrayCell(v, cell)) {
      const info = inspectArrayCell(cell);
      if (info.exactLen === null || info.numKeys.length !== info.exactLen) return null;
      active.add(v.objId);
      out.push('[');
      stack.push({ kind: 'leave', objId: v.objId, text: ']' });
      for (let i = info.exactLen - 1; i >= 0; i--) {
        const ev = info.fields[String(i)];
        stack.push({ kind: 'val', val: ev || D.concrete(null, 'null', null), depth: item.depth + 1 });
        if (i > 0) stack.push({ kind: 'emit', text: ',' });
      }
      continue;
    }
    if (cell.kind !== 'Object' && cell.kind !== 'object') return null;
    const keys = [];
    for (const k in cell.fields) {
      if (k.startsWith('__') && k.endsWith('__')) continue;
      if (k.startsWith(GETTER_PREFIX) || k.startsWith(SETTER_PREFIX)) return null;
      const fv = unwrapPromiseValue(cell.fields[k]);
      if (!fv) return null;
      if (fv.kind === D.V.CONCRETE && fv.value === undefined) continue;
      keys.push({ k, fv });
    }
    active.add(v.objId);
    out.push('{');
    stack.push({ kind: 'leave', objId: v.objId, text: '}' });
    for (let i = keys.length - 1; i >= 0; i--) {
      stack.push({ kind: 'val', val: keys[i].fv, depth: item.depth + 1 });
      stack.push({ kind: 'emit', text: JSON.stringify(keys[i].k) + ':' });
      if (i > 0) stack.push({ kind: 'emit', text: ',' });
    }
  }
  return out.join('');
}

// Extract the leading static string literal prefix from an SMT-LIB `(str.++ ...)`
// or quoted literal expression (strictly iterative).
function extractFormulaStaticPrefix(expr) {
  if (typeof expr !== 'string' || !expr) return '';
  let cur = expr.trim();
  let prefix = '';
  let guard = 0;
  while (cur && ++guard < 64) {
    if (cur[0] === '"') {
      let i = 1;
      let lit = '';
      while (i < cur.length) {
        if (cur[i] === '"') {
          if (i + 1 < cur.length && cur[i + 1] === '"') { lit += '"'; i += 2; continue; }
          return prefix + lit;
        }
        lit += cur[i++];
      }
      return prefix;
    }
    if (!cur.startsWith('(str.++ ')) return prefix;
    // Read the first argument of `(str.++ A B)`
    let i = 8;
    while (i < cur.length && cur[i] === ' ') i++;
    if (i >= cur.length) return prefix;
    if (cur[i] === '"') {
      let j = i + 1;
      let lit = '';
      while (j < cur.length) {
        if (cur[j] === '"') {
          if (j + 1 < cur.length && cur[j + 1] === '"') { lit += '"'; j += 2; continue; }
          j++;
          break;
        }
        lit += cur[j++];
      }
      prefix += lit;
      while (j < cur.length && cur[j] === ' ') j++;
      if (j < cur.length && cur[j] !== ')') {
        // Extract second arg up to matching ')'
        const rest = cur.slice(j, cur.length - 1).trim();
        cur = rest;
        continue;
      }
      return prefix;
    }
    if (cur[i] === '(') {
      let depth = 0;
      let inStr = false;
      let j = i;
      while (j < cur.length) {
        const ch = cur[j];
        if (inStr) {
          if (ch === '"') {
            if (j + 1 < cur.length && cur[j + 1] === '"') { j += 2; continue; }
            inStr = false;
          }
          j++;
          continue;
        }
        if (ch === '"') { inStr = true; j++; continue; }
        if (ch === '(') depth++;
        else if (ch === ')') { depth--; if (depth === 0) { j++; break; } }
        j++;
      }
      cur = cur.slice(i, j).trim();
      continue;
    }
    return prefix;
  }
  return prefix;
}

function isSafeBaseUrlArg(ctx, baseArg) {
  if (!baseArg) return false;
  if (baseArg.kind === D.V.CONCRETE && typeof baseArg.value === 'string') {
    return /^https?:\/\//i.test(baseArg.value.trim());
  }
  if (baseArg.sanitizedFor && (baseArg.sanitizedFor.has('url') || baseArg.sanitizedFor.has('navigation'))) {
    return true;
  }
  if (baseArg.formula && baseArg.formula.symName && ctx && ctx._symbolTable) {
    const meta = ctx._symbolTable[baseArg.formula.symName];
    if (meta && ((meta.typeName === 'Location' && (meta.prop === 'origin' || meta.prop === 'href')) ||
        (meta.typeName === 'Window' && meta.prop === 'origin'))) {
      return true;
    }
  }
  return false;
}

function buildConcreteRegExpValue(patArg, flagsArg, loc) {
  const p = unwrapPromiseValue(patArg);
  const f = flagsArg !== undefined ? unwrapPromiseValue(flagsArg) : null;
  let patStr = null;
  let flagStr = '';
  if (!p || (p.kind === D.V.CONCRETE && p.value === undefined)) {
    patStr = '(?:)';
  } else if (p.kind === D.V.CONCRETE && typeof p.value === 'string') {
    patStr = p.value;
  } else if (p.kind === D.V.CONCRETE && p.value) {
    if (p.value instanceof RegExp) {
      patStr = p.value.source;
      flagStr = p.value.flags;
    } else if (typeof p.value.pattern === 'string') {
      patStr = p.value.pattern;
      flagStr = typeof p.value.flags === 'string' ? p.value.flags : '';
    }
  }
  if (patStr === null) return null;
  if (f && !(f.kind === D.V.CONCRETE && f.value === undefined)) {
    if (f.kind !== D.V.CONCRETE || typeof f.value !== 'string') return null;
    flagStr = f.value;
  }
  if (!/^[dgimsuvy]*$/.test(flagStr)) return null;
  const seenFlags = new Set();
  for (let i = 0; i < flagStr.length; i++) {
    if (seenFlags.has(flagStr[i])) return null;
    seenFlags.add(flagStr[i]);
  }
  const labels = f ? D.unionLabels(p, f) : (p ? p.labels : D.EMPTY_LABELS);
  return D.concrete(Object.freeze({ pattern: patStr, flags: flagStr }), 'RegExp', loc, labels);
}

function constructLiveUrl(ctx, state, instr, urlArg, baseArg, loc, isParse) {
  const reached = collectReachableHeapTaint(state, baseArg ? [urlArg, baseArg] : [urlArg]);
  const isInputTainted = reached.labels.size > 0;
  const isConcreteUrl = !isInputTainted &&
    urlArg && urlArg.kind === D.V.CONCRETE && typeof urlArg.value === 'string' &&
    (!baseArg || (baseArg.kind === D.V.CONCRETE && typeof baseArg.value === 'string'));

  let parsedUrl = null;
  let resolvedHref = isConcreteUrl ? urlArg.value : null;
  if (isConcreteUrl && typeof URL === 'function' && typeof URL.canParse === 'function') {
    const baseStr = baseArg ? baseArg.value : undefined;
    if (URL.canParse(urlArg.value, baseStr)) {
      parsedUrl = baseStr !== undefined
        ? new URL(urlArg.value, baseStr)
        : new URL(urlArg.value);
      resolvedHref = parsedUrl.href;
    } else if (isParse) {
      return { state, value: D.concrete(null, 'null', loc) };
    }
  }

  const urlId = siteObjId(ctx, state, instr, 'nurl');
  const spId = siteObjId(ctx, state, instr, 'nusp');
  const spFields = Object.create(null);
  spFields.__ownerUrl__ = D.concrete(urlId, 'string', loc);
  if (isConcreteUrl && parsedUrl && parsedUrl.searchParams) {
    for (const [pk, pv] of parsedUrl.searchParams) {
      const slot = 'p:' + pk;
      if (!hasOwn(spFields, slot)) {
        spFields[slot] = D.concrete(pv, 'string', loc);
      }
    }
  }
  if (isInputTainted || !isConcreteUrl) {
    spFields.__tainted__ = D.concrete(true, 'boolean', loc);
  }
  const spCell = Object.freeze({
    kind: 'URLSearchParams',
    fields: Object.freeze(spFields),
    typeName: 'URLSearchParams',
    origin: loc,
  });
  state = writeHeapCell(state, spId, spCell);
  let spRef = D.objectRef(spId, 'URLSearchParams', loc);
  if (isInputTainted) {
    spRef = D.withLabels(spRef, reached.labels);
    if (reached.chainIds.length > 0) spRef = D.withAssumptionIds(spRef, reached.chainIds);
  }

  const urlFields = Object.create(null);
  urlFields.searchParams = spRef;
  if (isConcreteUrl) {
    urlFields.href = D.concrete(resolvedHref, 'string', loc);
    if (parsedUrl) {
      urlFields.origin = D.concrete(parsedUrl.origin, 'string', loc);
      urlFields.protocol = D.concrete(parsedUrl.protocol, 'string', loc);
      urlFields.host = D.concrete(parsedUrl.host, 'string', loc);
      urlFields.hostname = D.concrete(parsedUrl.hostname, 'string', loc);
      urlFields.pathname = D.concrete(parsedUrl.pathname, 'string', loc);
      urlFields.search = D.concrete(parsedUrl.search, 'string', loc);
      urlFields.hash = D.concrete(parsedUrl.hash, 'string', loc);
    }
  } else {
    const urlLabels = isInputTainted
      ? reached.labels
      : Object.freeze(new Set(['url']));
    const rawF = urlArg ? formulaForValue(ctx, urlArg, loc) : null;
    let hrefVal = D.opaque(reached.chainIds, 'String', loc, urlLabels);
    let protoVal = D.opaque(reached.chainIds, 'String', loc, urlLabels);
    let originVal = D.opaque(reached.chainIds, 'String', loc, urlLabels);
    let hostnameVal = D.opaque(reached.chainIds, 'String', loc, urlLabels);
    let hostVal = D.opaque(reached.chainIds, 'String', loc, urlLabels);
    if (rawF && rawF.expr && rawF.stringResult) {
      hrefVal = D.withFormula(hrefVal, rawF);
      protoVal = D.withFormula(protoVal, {
        expr: '(js.urlProtocol ' + rawF.expr + ')',
        sorts: rawF.sorts || Object.create(null),
        isBool: false,
        stringResult: true,
      });
      originVal = D.withFormula(originVal, {
        expr: '(js.urlOrigin ' + rawF.expr + ')',
        sorts: rawF.sorts || Object.create(null),
        isBool: false,
        stringResult: true,
      });
      hostnameVal = D.withFormula(hostnameVal, {
        expr: '(js.urlHostname ' + rawF.expr + ')',
        sorts: rawF.sorts || Object.create(null),
        isBool: false,
        stringResult: true,
      });
      hostVal = D.withFormula(hostVal, {
        expr: '(js.urlHost ' + rawF.expr + ')',
        sorts: rawF.sorts || Object.create(null),
        isBool: false,
        stringResult: true,
      });
    }
    // Relative-path / http(s)-prefix URL scheme soundness:
    //   - `new URL('/items/' + x, location.origin)` (prefix `/[^/\\]` or `[?#]`
    //     with a safe `http:`/`https:` base) is guaranteed to inherit the base's
    //     `http:`/`https:` scheme and cannot ever produce `javascript:`/`data:`.
    //   - `new URL('https://...' + x)` is already `http:`/`https:`.
    const staticPref = rawF && rawF.expr ? extractFormulaStaticPrefix(rawF.expr) : '';
    const safePrefixScheme = /^https?:\/\//i.test(staticPref) ||
      ((/^\/[^/\\]/.test(staticPref) || /^[?#]/.test(staticPref)) && isSafeBaseUrlArg(ctx, baseArg));
    if (safePrefixScheme && urlLabels && urlLabels.size > 0) {
      hrefVal = D.withSanitizedFor(hrefVal, ['url', 'navigation']);
      protoVal = D.withSanitizedFor(protoVal, ['url', 'navigation']);
    }
    urlFields.href = hrefVal;
    urlFields.protocol = protoVal;
    urlFields.origin = originVal;
    urlFields.hostname = hostnameVal;
    urlFields.host = hostVal;
    urlFields.search = D.opaque(reached.chainIds, 'String', loc, urlLabels);
    urlFields.hash = D.opaque(reached.chainIds, 'String', loc, urlLabels);
    urlFields.pathname = D.opaque(reached.chainIds, 'String', loc, urlLabels);
  }
  const urlCell = Object.freeze({
    kind: 'URL',
    fields: Object.freeze(urlFields),
    typeName: 'URL',
    origin: loc,
  });
  state = writeHeapCell(state, urlId, urlCell);
  let urlRef = D.objectRef(urlId, 'URL', loc);
  if (isInputTainted) {
    urlRef = D.withLabels(urlRef, reached.labels);
    if (reached.chainIds.length > 0) urlRef = D.withAssumptionIds(urlRef, reached.chainIds);
    if (urlFields.href && urlFields.href.sanitizedFor && urlFields.href.sanitizedFor.has('url')) {
      urlRef = D.withSanitizedFor(urlRef, ['url', 'navigation']);
    }
  }
  return { state, value: urlRef };
}

const URI_RESERVED_DECODE = ';/?:@&=+$,#';

function hexNibble(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function hexByteAt(s, pos) {
  if (pos + 2 >= s.length || s.charCodeAt(pos) !== 37) return -1;
  const hi = hexNibble(s.charCodeAt(pos + 1));
  const lo = hexNibble(s.charCodeAt(pos + 2));
  return (hi < 0 || lo < 0) ? -1 : ((hi << 4) | lo);
}

// Pure-JS ECMA-262 Decode(string, reservedSet) implementation without throwing.
// Returns the decoded string or null if `raw` contains an invalid % escape or
// malformed UTF-8 sequence.
function decodeUriSafe(raw, isComponent) {
  if (typeof raw !== 'string') return null;
  let out = '';
  let i = 0;
  while (i < raw.length) {
    if (raw.charCodeAt(i) !== 37) {
      out += raw[i++];
      continue;
    }
    const b0 = hexByteAt(raw, i);
    if (b0 < 0) return null;
    if (b0 < 0x80) {
      const ch = String.fromCharCode(b0);
      out += (!isComponent && URI_RESERVED_DECODE.indexOf(ch) !== -1)
        ? raw.slice(i, i + 3)
        : ch;
      i += 3;
    } else if (b0 >= 0xC2 && b0 <= 0xDF) {
      const b1 = hexByteAt(raw, i + 3);
      if (b1 < 0 || (b1 & 0xC0) !== 0x80) return null;
      out += String.fromCodePoint(((b0 & 0x1F) << 6) | (b1 & 0x3F));
      i += 6;
    } else if (b0 >= 0xE0 && b0 <= 0xEF) {
      const b1 = hexByteAt(raw, i + 3);
      const b2 = hexByteAt(raw, i + 6);
      if (b1 < 0 || b2 < 0 || (b1 & 0xC0) !== 0x80 || (b2 & 0xC0) !== 0x80) return null;
      if ((b0 === 0xE0 && b1 < 0xA0) || (b0 === 0xED && b1 >= 0xA0)) return null;
      out += String.fromCodePoint(((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F));
      i += 9;
    } else if (b0 >= 0xF0 && b0 <= 0xF4) {
      const b1 = hexByteAt(raw, i + 3);
      const b2 = hexByteAt(raw, i + 6);
      const b3 = hexByteAt(raw, i + 9);
      if (b1 < 0 || b2 < 0 || b3 < 0 ||
          (b1 & 0xC0) !== 0x80 || (b2 & 0xC0) !== 0x80 || (b3 & 0xC0) !== 0x80) return null;
      if ((b0 === 0xF0 && b1 < 0x90) || (b0 === 0xF4 && b1 >= 0x90)) return null;
      out += String.fromCodePoint(
        ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)
      );
      i += 12;
    } else {
      return null;
    }
  }
  return out;
}

function applyBuiltinGlobalCall(ctx, state, instr, callee, thisValue, effectiveArgs, loc) {
  if (callee && callee.kind === D.V.CLOSURE) return null;
  const isWinThis = !thisValue ||
    thisValue.typeName === 'Window' ||
    thisValue.globalName === 'window' ||
    thisValue.globalName === 'self' ||
    thisValue.globalName === 'globalThis';
  const gName = (callee && callee.globalName) || (!thisValue ? instr.calleeName : null);
  const mName = thisValue && isWinThis ? instr.methodName : null;
  const effectiveName = gName || mName;

  if (effectiveName === 'String' && isWinThis) {
    if (effectiveArgs.length === 0) {
      return { state, value: D.concrete('', 'string', loc) };
    }
    const arg = unwrapPromiseValue(effectiveArgs[0]);
    if (!arg || arg.kind === D.V.BOTTOM) {
      return { state, value: D.opaque([], 'String', loc) };
    }
    if (arg.kind === D.V.CONCRETE) {
      let out = D.concrete(String(arg.value), 'string', loc, arg.labels);
      if (arg.assumptionIds && arg.assumptionIds.length > 0) out = D.withAssumptionIds(out, arg.assumptionIds);
      if (arg.sanitizedFor && arg.labels && arg.labels.size > 0) out = D.withSanitizedFor(out, arg.sanitizedFor);
      return { state, value: out };
    }
    const reached = collectReachableHeapTaint(state, [arg]);
    let out = D.opaque(reached.chainIds, 'String', loc, reached.labels);
    const argF = extractValueFormula(arg);
    if (argF && argF.expr && argF.stringResult) {
      out = D.withFormula(out, argF);
    }
    if (arg.sanitizedFor && reached.labels.size > 0) {
      out = D.withSanitizedFor(out, arg.sanitizedFor);
    }
    return { state, value: out };
  }

  if (effectiveName === 'structuredClone' && isWinThis) {
    const arg = unwrapPromiseValue(effectiveArgs[0]);
    return deepCloneValue(ctx, state, instr, arg || D.concrete(undefined, undefined, loc), loc, new Map());
  }

  if ((callee && callee.typeName === 'GlobalAtob') || (effectiveName === 'atob' && isWinThis)) {
    const arg = unwrapPromiseValue(effectiveArgs[0]);
    if (!arg || arg.kind === D.V.BOTTOM) {
      return { state, value: D.opaque([], 'String', loc) };
    }
    if (arg.kind === D.V.CONCRETE && typeof arg.value === 'string') {
      const decoded = decodeBase64Strict(arg.value);
      if (decoded !== null) {
        let out = D.concrete(decoded, 'string', loc, arg.labels);
        if (arg.assumptionIds && arg.assumptionIds.length > 0) {
          out = D.withAssumptionIds(out, arg.assumptionIds);
        }
        return { state, value: out };
      }
    }
    const reached = collectReachableHeapTaint(state, [arg]);
    let out = D.opaque(reached.chainIds, 'String', loc, reached.labels);
    const argF = formulaForValue(ctx, arg, loc);
    if (argF && argF.expr && argF.stringResult) {
      out = D.withFormula(out, {
        expr: '(js.atob ' + argF.expr + ')',
        sorts: argF.sorts || Object.create(null),
        isBool: false,
        stringResult: true,
      });
    }
    return { state, value: out };
  }

  if ((callee && callee.typeName === 'GlobalDecodeURIComponent') ||
      (callee && callee.typeName === 'GlobalDecodeURI') ||
      ((effectiveName === 'decodeURIComponent' || effectiveName === 'decodeURI') && isWinThis)) {
    const isComponent = (callee && callee.typeName === 'GlobalDecodeURIComponent') ||
      effectiveName === 'decodeURIComponent';
    const opName = isComponent ? 'decodeURIComponent' : 'decodeURI';
    const arg = unwrapPromiseValue(effectiveArgs[0]);
    if (!arg || arg.kind === D.V.BOTTOM) {
      return { state, value: D.opaque([], 'String', loc) };
    }
    if (arg.kind === D.V.CONCRETE && typeof arg.value === 'string') {
      const decoded = decodeUriSafe(arg.value, isComponent);
      if (decoded !== null) {
        let out = D.concrete(decoded, 'string', loc, arg.labels);
        if (arg.assumptionIds && arg.assumptionIds.length > 0) {
          out = D.withAssumptionIds(out, arg.assumptionIds);
        }
        return { state, value: out };
      }
    }
    const reached = collectReachableHeapTaint(state, [arg]);
    let out = D.opaque(reached.chainIds, 'String', loc, reached.labels);
    const argF = formulaForValue(ctx, arg, loc);
    if (argF && argF.expr && argF.stringResult) {
      out = D.withFormula(out, {
        expr: '(js.' + opName + ' ' + argF.expr + ')',
        sorts: argF.sorts || Object.create(null),
        isBool: false,
        stringResult: true,
      });
    }
    return { state, value: out };
  }

  if ((callee && callee.typeName === 'GlobalEncodeURIComponent') ||
      (callee && callee.typeName === 'GlobalEncodeURI') ||
      ((effectiveName === 'encodeURIComponent' || effectiveName === 'encodeURI') && isWinThis)) {
    const isComponent = (callee && callee.typeName === 'GlobalEncodeURIComponent') ||
      effectiveName === 'encodeURIComponent';
    const opName = isComponent ? 'encodeURIComponent' : 'encodeURI';
    const sanList = isComponent ? ['html', 'url', 'navigation'] : ['html'];
    const arg = unwrapPromiseValue(effectiveArgs[0]);
    if (!arg || arg.kind === D.V.BOTTOM) {
      return { state, value: D.opaque([], 'String', loc) };
    }
    // Concrete folding (guard against lone UTF-16 surrogates without try/catch — D13).
    if (arg.kind === D.V.CONCRETE && typeof arg.value === 'string' && !/[\uD800-\uDFFF]/.test(arg.value)) {
      const encoded = isComponent ? encodeURIComponent(arg.value) : encodeURI(arg.value);
      let out = D.concrete(encoded, 'string', loc, arg.labels);
      if (arg.assumptionIds && arg.assumptionIds.length > 0) {
        out = D.withAssumptionIds(out, arg.assumptionIds);
      }
      if (arg.labels && arg.labels.size > 0) {
        out = D.withSanitizedFor(out, sanList);
      }
      return { state, value: out };
    }
    const reached = collectReachableHeapTaint(state, [arg]);
    let out = D.opaque(reached.chainIds, 'String', loc, reached.labels);
    if (reached.labels && reached.labels.size > 0) {
      const mergedSan = new Set(arg.sanitizedFor || []);
      for (let i = 0; i < sanList.length; i++) mergedSan.add(sanList[i]);
      out = D.withSanitizedFor(out, mergedSan);
    }
    const argF = formulaForValue(ctx, arg, loc);
    if (argF && argF.expr && argF.stringResult) {
      out = D.withFormula(out, {
        expr: '(js.' + opName + ' ' + argF.expr + ')',
        sorts: argF.sorts || Object.create(null),
        isBool: false,
        stringResult: true,
      });
    }
    return { state, value: out };
  }

  if ((callee && callee.typeName === 'GlobalBtoa') || (effectiveName === 'btoa' && isWinThis)) {
    const arg = unwrapPromiseValue(effectiveArgs[0]);
    if (arg && arg.kind === D.V.CONCRETE && typeof arg.value === 'string') {
      const encoded = encodeBase64Latin1(arg.value);
      if (encoded !== null) {
        let out = D.concrete(encoded, 'string', loc, arg.labels);
        if (arg.assumptionIds && arg.assumptionIds.length > 0) {
          out = D.withAssumptionIds(out, arg.assumptionIds);
        }
        out = D.withSanitizedFor(out, ['html']);
        return { state, value: out };
      }
    }
    return null;
  }

  if (effectiveName === 'RegExp' && isWinThis) {
    const reVal = buildConcreteRegExpValue(effectiveArgs[0], effectiveArgs[1], loc);
    if (reVal) return { state, value: reVal };
    return null;
  }

  return null;
}

async function applyBuiltinMethodCall(ctx, state, instr, thisValue, effectiveArgs, loc, callee) {
  const globalRes = applyBuiltinGlobalCall(ctx, state, instr, callee, thisValue, effectiveArgs, loc);
  if (globalRes) return globalRes;
  if (!instr.methodName || !thisValue) return null;
  // User-assigned closure property overrides builtin prototype methods.
  if (callee && callee.kind === D.V.CLOSURE) return null;
  const variants = D.disjunctVariants(thisValue);
  if (variants.length === 1) {
    return await applyBuiltinOnVariant(ctx, state, instr, variants[0], effectiveArgs, loc, false);
  }
  let anyHandled = false;
  let outState = null;
  let outVal = null;
  for (const tv of variants) {
    const r = await applyBuiltinOnVariant(ctx, state, instr, tv, effectiveArgs, loc, true);
    if (r) {
      anyHandled = true;
      outState = outState ? D.joinStates(outState, r.state) : r.state;
      outVal = outVal ? D.join(outVal, r.value) : r.value;
    } else {
      const tdbRes = resolveCallReturnViaDB(ctx, state, instr, tv, effectiveArgs, loc, callee, false);
      if (tdbRes) {
        const s2 = applyCallWrites(ctx, state, tv, effectiveArgs, tdbRes.desc, loc);
        outState = outState ? D.joinStates(outState, s2) : s2;
        outVal = outVal ? D.join(outVal, tdbRes.value) : tdbRes.value;
      } else {
        outState = outState ? D.joinStates(outState, state) : state;
        const reached = collectReachableHeapTaint(state, [tv, ...effectiveArgs]);
        const v2 = D.opaque(reached.chainIds, null, loc, reached.labels);
        outVal = outVal ? D.join(outVal, v2) : v2;
      }
    }
  }
  if (!anyHandled) return null;
  return { state: outState || state, value: outVal || D.concrete(undefined, undefined, loc) };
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
      if (!recv || !recv.expr || !recv.stringResult) return null;
      const fnName = op === 'jsToLowerCase' ? 'js.toLowerCase'
        : (op === 'jsToUpperCase' ? 'js.toUpperCase'
          : (op === 'jsTrim' ? 'js.trim'
            : (op === 'jsTrimStart' ? 'js.trimStart' : 'js.trimEnd')));
      return {
        expr: '(' + fnName + ' ' + recv.expr + ')',
        sorts: recv.sorts || Object.create(null),
        isBool: false,
        stringResult: true,
      };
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

// Split a CSS selector list on top-level commas (outside brackets,
// parentheses, and quoted attribute values).
function splitTopLevelSelectorList(sel) {
  const parts = [];
  let start = 0;
  let paren = 0;
  let bracket = 0;
  let quote = null;
  for (let i = 0; i < sel.length; i++) {
    const ch = sel[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\'' || ch === '"') { quote = ch; continue; }
    if (ch === '[') { bracket++; continue; }
    if (ch === ']' && bracket > 0) { bracket--; continue; }
    if (ch === '(') { paren++; continue; }
    if (ch === ')' && paren > 0) { paren--; continue; }
    if (ch === ',' && paren === 0 && bracket === 0) {
      parts.push(sel.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(sel.slice(start).trim());
  return parts;
}

// Extract the rightmost compound selector of a single complex
// selector (everything after the last top-level combinator:
// whitespace, '>', '+', or '~').
function rightmostCompoundSelector(branch) {
  let lastBreak = -1;
  let paren = 0;
  let bracket = 0;
  let quote = null;
  for (let i = 0; i < branch.length; i++) {
    const ch = branch[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\'' || ch === '"') { quote = ch; continue; }
    if (ch === '[') { bracket++; continue; }
    if (ch === ']' && bracket > 0) { bracket--; continue; }
    if (ch === '(') { paren++; continue; }
    if (ch === ')' && paren > 0) { paren--; continue; }
    if (paren === 0 && bracket === 0 &&
        (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' ||
         ch === '>' || ch === '+' || ch === '~')) {
      lastBreak = i;
    }
  }
  return branch.slice(lastBreak + 1).trim();
}

// Resolve a static CSS selector string to the TypeDB element type
function resolveDomIndexTagSet(db, tagSet) {
  if (!db || !db.tagMap || !tagSet || tagSet.size === 0) return [];
  const types = [];
  const seen = new Set();
  for (const tag of tagSet) {
    const mapped = db.tagMap[tag];
    const t = (mapped && dbType(db, mapped)) ? mapped : 'HTMLElement';
    if (!seen.has(t)) {
      seen.add(t);
      types.push(t);
    }
  }
  return types;
}

function intersectTagSets(sets) {
  if (!sets || sets.length === 0) return null;
  let cur = new Set(sets[0]);
  for (let i = 1; i < sets.length; i++) {
    const next = new Set();
    for (const t of cur) {
      if (sets[i].has(t)) next.add(t);
    }
    cur = next;
  }
  return cur;
}

// Resolve a CSS selector to the concrete DOM element TypeDB type
// names it can match (e.g. "a.btn" -> ["HTMLAnchorElement"],
// "#main > iframe.embed" -> ["HTMLIFrameElement"],
// "a, iframe" -> ["HTMLAnchorElement", "HTMLIFrameElement"]).
// When no explicit tag is written in a compound selector (e.g.
// "#preview", ".sandbox", "[name='login']"), consults the project's
// `htmlDomIndex` extracted from `.html` files. Returns an empty array
// when the selector gives no narrower type than generic HTMLElement.
function resolveSelectorElementTypes(db, selector, htmlDomIndex) {
  if (!db || !db.tagMap || typeof selector !== 'string') return [];
  const queue = splitTopLevelSelectorList(selector);
  const visited = new Set();
  const specific = [];
  const seenTypes = new Set();
  let hasGeneric = false;
  for (let qi = 0; qi < queue.length; qi++) {
    const raw = queue[qi];
    if (!raw || visited.has(raw)) continue;
    visited.add(raw);
    const compound = rightmostCompoundSelector(raw);
    if (!compound) continue;
    // Unwrap top-level `:is(...)` / `:where(...)` compound selectors.
    const isWhere = /^:(?:is|where)\(([\s\S]+)\)$/.exec(compound);
    if (isWhere && isWhere[1].length < raw.length) {
      const innerParts = splitTopLevelSelectorList(isWhere[1]);
      for (const ip of innerParts) {
        if (ip && !visited.has(ip)) queue.push(ip);
      }
      continue;
    }
    // Optional XML namespace prefix (`svg|a`, `*|a`) followed by tag.
    const m = /^(?:(?:[a-zA-Z0-9_-]+|\*)?\|)?([a-zA-Z][a-zA-Z0-9-]*)/.exec(compound);
    if (m) {
      const mapped = db.tagMap[m[1].toLowerCase()];
      if (mapped && dbType(db, mapped)) {
        if (!seenTypes.has(mapped)) {
          seenTypes.add(mapped);
          specific.push(mapped);
        }
        continue;
      }
    }
    // Cross-file HTML DOM schema resolution for tagless selectors
    // (`#id`, `.class`, `[name="..."]`).
    if (htmlDomIndex) {
      const candidateSets = [];
      const idMatches = compound.match(/#([a-zA-Z0-9_-]+)/g);
      if (idMatches) {
        for (const tok of idMatches) {
          const ts = htmlDomIndex.byId && htmlDomIndex.byId.get(tok.slice(1));
          if (ts && ts.size > 0) candidateSets.push(ts);
        }
      }
      const clsMatches = compound.match(/\.([a-zA-Z0-9_-]+)/g);
      if (clsMatches) {
        for (const tok of clsMatches) {
          const ts = htmlDomIndex.byClass && htmlDomIndex.byClass.get(tok.slice(1));
          if (ts && ts.size > 0) candidateSets.push(ts);
        }
      }
      const nameAttr = /\[\s*name\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s\]]+))\s*\]/i.exec(compound);
      if (nameAttr) {
        const nv = nameAttr[1] || nameAttr[2] || nameAttr[3];
        const ts = nv && htmlDomIndex.byName && htmlDomIndex.byName.get(nv);
        if (ts && ts.size > 0) candidateSets.push(ts);
      }
      if (candidateSets.length > 0) {
        const intersected = intersectTagSets(candidateSets);
        const resolved = resolveDomIndexTagSet(db, intersected);
        const hasConcrete = resolved.some(t => t !== 'HTMLElement');
        if (hasConcrete) {
          for (const t of resolved) {
            if (!seenTypes.has(t)) {
              seenTypes.add(t);
              specific.push(t);
            }
          }
          continue;
        }
      }
    }
    hasGeneric = true;
  }
  if (specific.length === 0) return [];
  if (hasGeneric && !seenTypes.has('HTMLElement') && dbType(db, 'HTMLElement')) {
    specific.push('HTMLElement');
  }
  return specific;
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

async function applyNew(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const ctorValue = unwrapPromiseValue(D.getReg(state, instr.ctor));
  const rawArgValues = instr.args.map(r => D.getReg(state, r));
  const effectiveArgs = expandSpreadArgs(state, rawArgValues, instr.spreadAt, loc);
  return await applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc);
}

async function applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc) {
  // Wave 12b: record every `new X(...)` as a call site too.
  // Consumers (fetch-trace, csp-derive) filter trace.calls
  // by callee name — `new WebSocket(...)`, `new Function(...)`,
  // etc. need to appear there alongside plain calls.
  // Synthesize a minimal instr shape so recordCallSite
  // produces a consistent record: the ctor's name goes into
  // `calleeName` (matching the legacy engine's flat-callable
  // view).
  const newInstr = {
    _id: instr._id,
    calleeName: (instr.op === OP.NEW && instr.calleeName) ? instr.calleeName : (ctorValue && ctorValue.globalName) || null,
    methodName: null,
    thisArg: null,
    args: instr.args,
    spreadAt: instr.spreadAt,
  };
  recordCallSite(ctx, newInstr, ctorValue, null, effectiveArgs, loc, state, true);
  recordStringLiteralArgs(ctx, newInstr, ctorValue, null, effectiveArgs, loc);

  // Classify constructor sinks (`new Function("a", h)`, `new Worker(h)`, etc.).
  maybeEmitSinkFlowForCall(ctx, newInstr, null, effectiveArgs, loc, ctorValue, true);

  // Builtin `new Array(...)`.
  if (ctorValue && ctorValue.globalName === 'Array') {
    if (effectiveArgs.length === 1 &&
        effectiveArgs[0] && effectiveArgs[0].kind === D.V.CONCRETE &&
        typeof effectiveArgs[0].value === 'number' &&
        Number.isInteger(effectiveArgs[0].value) && effectiveArgs[0].value >= 0) {
      const res = allocArrayFromValues(ctx, state, instr, 'na', [], effectiveArgs[0].value, loc);
      return D.setReg(res.state, instr.dest, res.ref);
    }
    const res = allocArrayFromValues(ctx, state, instr, 'na', effectiveArgs, effectiveArgs.length, loc);
    return D.setReg(res.state, instr.dest, res.ref);
  }

  // Builtin `new Map(entries?)` / `new WeakMap(entries?)`.
  if (ctorValue && (ctorValue.globalName === 'Map' || ctorValue.globalName === 'WeakMap')) {
    const kind = ctorValue.globalName;
    const objId = siteObjId(ctx, state, instr, kind === 'Map' ? 'nm' : 'nwm');
    const fields = Object.create(null);
    const initArg = unwrapPromiseValue(effectiveArgs[0]);
    if (initArg && initArg.kind === D.V.OBJECT && initArg.objId) {
      const ic = D.overlayGet(state.heap, initArg.objId);
      if (ic && ic.kind === 'Map') {
        Object.assign(fields, ic.fields);
      } else if (ic && ic.fields) {
        for (const k in ic.fields) {
          if (k === 'length' && ic.kind === 'Array') continue;
          const entry = ic.fields[k];
          if (entry && entry.kind === D.V.OBJECT && entry.objId) {
            const ec = D.overlayGet(state.heap, entry.objId);
            if (ec && ec.fields) {
              const ek = ec.fields['0'];
              const ev = ec.fields['1'] || D.concrete(undefined, undefined, loc);
              const slot = mapKeyForValue(ek);
              if (slot) fields[slot] = fields[slot] ? D.join(fields[slot], ev) : ev;
              else fields.__any__ = fields.__any__ ? D.join(fields.__any__, ev) : ev;
              if (ek) fields.__keys__ = fields.__keys__ ? D.join(fields.__keys__, ek) : ek;
            }
          }
        }
      }
    } else if (initArg && initArg.kind !== D.V.BOTTOM && !(initArg.kind === D.V.CONCRETE && initArg.value == null)) {
      const reached = collectReachableHeapTaint(state, [initArg]);
      if (reached.labels.size > 0) {
        fields.__any__ = D.opaque(reached.chainIds, null, loc, reached.labels);
      }
    }
    const cell = Object.freeze({
      kind, fields: Object.freeze(fields), typeName: kind, origin: loc,
    });
    state = writeHeapCell(state, objId, cell);
    return D.setReg(state, instr.dest, D.objectRef(objId, kind, loc));
  }

  // Builtin `new RegExp(pattern, flags?)` — fold concrete patterns/flags into a
  // concrete RegExp lattice value so `.test()`, `.exec()`, `.match()`, `.matchAll()`,
  // `.replace()`, and anchored validation/protocol guards work identically to literals.
  if (ctorValue && ctorValue.globalName === 'RegExp') {
    const reVal = buildConcreteRegExpValue(effectiveArgs[0], effectiveArgs[1], loc);
    if (reVal) return D.setReg(state, instr.dest, reVal);
  }

  // Builtin `new Set(iterable?)`.
  if (ctorValue && ctorValue.globalName === 'Set') {
    const objId = siteObjId(ctx, state, instr, 'ns');
    const fields = Object.create(null);
    const initArg = unwrapPromiseValue(effectiveArgs[0]);
    let exact = true;
    let count = 0;
    if (initArg && initArg.kind === D.V.OBJECT && initArg.objId) {
      const ic = D.overlayGet(state.heap, initArg.objId);
      if (isArrayCell(initArg, ic)) {
        const info = inspectArrayCell(ic);
        if (info.exactLen !== null) {
          for (let i = 0; i < info.exactLen; i++) {
            fields[String(count++)] = hasOwn(info.fields, String(i))
              ? info.fields[String(i)]
              : D.concrete(undefined, undefined, loc);
          }
        } else {
          exact = false;
          if (info.joinedElems) fields.__any__ = info.joinedElems;
        }
      } else if (isSetCell(initArg, ic) || isGeneratorCell(initArg, ic)) {
        const se = collectSetElements(ic);
        exact = se.exact;
        for (let i = 0; i < se.items.length; i++) fields[String(count++)] = se.items[i];
      } else {
        exact = false;
        const reached = collectReachableHeapTaint(state, [initArg]);
        if (reached.labels.size > 0) {
          fields.__any__ = D.opaque(reached.chainIds, null, loc, reached.labels);
        }
      }
    } else if (initArg && initArg.kind === D.V.CONCRETE && typeof initArg.value === 'string') {
      for (let i = 0; i < initArg.value.length; i++) {
        let ch = D.concrete(initArg.value[i], 'string', loc, initArg.labels);
        if (initArg.assumptionIds) ch = D.withAssumptionIds(ch, initArg.assumptionIds);
        fields[String(count++)] = ch;
      }
    } else if (initArg && initArg.kind !== D.V.BOTTOM && !(initArg.kind === D.V.CONCRETE && initArg.value == null)) {
      exact = false;
      const reached = collectReachableHeapTaint(state, [initArg]);
      if (reached.labels.size > 0) {
        fields.__any__ = D.opaque(reached.chainIds, null, loc, reached.labels);
      }
    }
    if (!exact) fields.__widened__ = D.concrete(true, 'boolean', loc);
    fields.size = exact
      ? D.concrete(count, 'number', loc)
      : D.interval(0, Infinity, loc, undefined, true);
    const cell = Object.freeze({
      kind: 'Set', fields: Object.freeze(fields), typeName: 'Set', origin: loc,
    });
    state = writeHeapCell(state, objId, cell);
    return D.setReg(state, instr.dest, D.objectRef(objId, 'Set', loc));
  }

  // Builtin `new Promise((resolve, reject) => ...)`.
  if (ctorValue && ctorValue.globalName === 'Promise') {
    const execFn = effectiveArgs[0];
    if (!ctx._promiseResolveBoxes) ctx._promiseResolveBoxes = new Map();
    const token = 'pr_' + instr._id + '_' + ctx._promiseResolveBoxes.size;
    const box = { value: null, rejected: null };
    ctx._promiseResolveBoxes.set(token, box);
    const resolveFn = Object.freeze(Object.assign({},
      D.opaque([], 'Function', loc),
      { _promiseResolveToken: token }
    ));
    const rejectFn = Object.freeze(Object.assign({},
      D.opaque([], 'Function', loc),
      { _promiseRejectToken: token }
    ));
    if (execFn && execFn.kind !== D.V.BOTTOM) {
      const r = await invokeCalleeValue(
        ctx, state, instr, execFn,
        D.concrete(undefined, undefined, loc),
        [resolveFn, rejectFn], loc
      );
      state = r.state;
    }
    if (box.value || box.rejected) {
      return D.setReg(state, instr.dest, wrapPromiseValue(box.value, loc, box.rejected));
    }
    return D.setReg(state, instr.dest, wrapPromiseValue(D.opaque([], null, loc), loc));
  }

  // Builtin `new Blob(parts, options?)` / `new File(parts, name, options?)` —
  // track MIME type and concatenated content formula so `URL.createObjectURL(blob)`
  // suppresses false positives on inert downloads (`text/plain`, `text/csv`,
  // `application/json`, raster images) and synthesizes real HTML/JS payloads for
  // active `text/html` / `image/svg+xml` / `text/javascript` Blob XSS.
  if (ctorValue && (
      ctorValue.typeName === 'GlobalBlobCtor' || ctorValue.globalName === 'Blob' ||
      ctorValue.typeName === 'GlobalFileCtor' || ctorValue.globalName === 'File')) {
    const isFile = ctorValue.typeName === 'GlobalFileCtor' || ctorValue.globalName === 'File';
    const partsArg = unwrapPromiseValue(effectiveArgs[0]);
    const nameArg = isFile ? unwrapPromiseValue(effectiveArgs[1]) : null;
    const optsArg = unwrapPromiseValue(effectiveArgs[isFile ? 2 : 1]);
    let mimeStr = '';
    let mimeKnown = true;
    if (optsArg && !(optsArg.kind === D.V.CONCRETE && optsArg.value == null)) {
      if (optsArg.kind === D.V.OBJECT && optsArg.objId) {
        const oc = D.overlayGet(state.heap, optsArg.objId);
        if (oc && oc.fields && oc.fields.type !== undefined) {
          const tvType = unwrapPromiseValue(oc.fields.type);
          if (tvType && tvType.kind === D.V.CONCRETE && tvType.value != null) {
            mimeStr = String(tvType.value);
          } else if (tvType && tvType.kind === D.V.CONCRETE && tvType.value === undefined) {
            mimeStr = '';
          } else {
            mimeKnown = false;
          }
        }
      } else {
        mimeKnown = false;
      }
    }
    let contentVal = D.concrete('', 'string', loc);
    if (partsArg) {
      let builtFromArray = false;
      if (partsArg.kind === D.V.OBJECT && partsArg.objId) {
        const pc = D.overlayGet(state.heap, partsArg.objId);
        if (pc && isArrayCell(partsArg, pc)) {
          const info = inspectArrayCell(pc);
          if (info.exactLen !== null && info.numKeys.length === info.exactLen) {
            let labels = D.EMPTY_LABELS;
            const chainIds = [];
            let curF = null;
            let allFormulas = true;
            let allConcrete = true;
            const cParts = [];
            for (let i = 0; i < info.exactLen; i++) {
              let ev = unwrapPromiseValue(info.fields[String(i)]);
              if (!ev) continue;
              if (ev.kind === D.V.OBJECT && ev.objId) {
                const subBlob = D.overlayGet(state.heap, ev.objId);
                if (subBlob && subBlob.kind === 'Blob' && subBlob.fields && subBlob.fields.__blobContent__) {
                  ev = subBlob.fields.__blobContent__;
                }
              }
              if (ev.labels && ev.labels.size > 0) labels = mergeLabelSets(labels, ev.labels);
              if (ev.assumptionIds) {
                for (const id of ev.assumptionIds) chainIds.push(id);
              }
              if (ev.kind === D.V.CONCRETE) {
                const s = String(ev.value);
                cParts.push(s);
                if (allFormulas) {
                  const sf = SMT.mkConst(s);
                  curF = curF ? SMT.mkConcat(curF, sf) : sf;
                }
              } else {
                allConcrete = false;
                const ef = extractValueFormula(ev);
                if (ef && ef.stringResult) {
                  curF = curF ? SMT.mkConcat(curF, ef) : ef;
                } else {
                  allFormulas = false;
                }
              }
            }
            if (allConcrete) {
              contentVal = D.concrete(cParts.join(''), 'string', loc, labels);
              if (chainIds.length > 0) contentVal = D.withAssumptionIds(contentVal, chainIds);
            } else {
              contentVal = D.opaque(chainIds, 'String', loc, labels);
              if (allFormulas && curF) contentVal = D.withFormula(contentVal, curF);
            }
            builtFromArray = true;
          }
        }
      }
      if (!builtFromArray) {
        const reached = collectReachableHeapTaint(state, [partsArg]);
        contentVal = D.opaque(reached.chainIds, 'String', loc, reached.labels);
      }
    }
    const blobId = siteObjId(ctx, state, instr, isFile ? 'nfile' : 'nblob');
    const bFields = Object.create(null);
    bFields.type = mimeKnown ? D.concrete(mimeStr.toLowerCase(), 'string', loc) : D.opaque([], 'String', loc);
    bFields.__blobContent__ = contentVal;
    bFields.__blobMimeKnown__ = D.concrete(mimeKnown, 'boolean', loc);
    if (isFile && nameArg) bFields.name = nameArg;
    state = writeHeapCell(state, blobId, Object.freeze({
      kind: 'Blob',
      fields: Object.freeze(bFields),
      typeName: isFile ? 'File' : 'Blob',
      origin: loc,
    }));
    let ref = D.objectRef(blobId, isFile ? 'File' : 'Blob', loc);
    if (contentVal.labels && contentVal.labels.size > 0) ref = D.withLabels(ref, contentVal.labels);
    if (contentVal.assumptionIds && contentVal.assumptionIds.length > 0) {
      ref = D.withAssumptionIds(ref, contentVal.assumptionIds);
    }
    return D.setReg(state, instr.dest, ref);
  }

  // Builtin `new URL(input, base?)` — live URL cell linked to its `searchParams`
  // cell so `u.searchParams.set('q', tainted)` propagates taint back to `u.href`,
  // `u.search`, and `u.toString()` without introducing false positives on safe URLs.
  if (ctorValue && (ctorValue.typeName === 'GlobalURLCtor' || ctorValue.globalName === 'URL')) {
    const urlArg = unwrapPromiseValue(effectiveArgs[0]);
    const baseArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
    const built = constructLiveUrl(ctx, state, instr, urlArg, baseArg, loc, false);
    return D.setReg(built.state, instr.dest, built.value);
  }

  // Builtin `new Request(input, init?)` — live Request cell storing `url`,
  // `method`, `headers`, and `body` so `req.url` works in JS and `fetch(req)`
  // resolves exact origins and metadata in fetch-trace and csp-derive.
  if (ctorValue && (ctorValue.typeName === 'GlobalRequestCtor' || ctorValue.globalName === 'Request')) {
    const inputArg = unwrapPromiseValue(effectiveArgs[0]);
    const initArg = unwrapPromiseValue(effectiveArgs[1]);
    const reqId = siteObjId(ctx, state, instr, 'nreq');
    const reqFields = Object.create(null);
    let baseCell = null;
    if (inputArg && inputArg.kind === D.V.OBJECT && inputArg.objId) {
      const c = D.overlayGet(state.heap, inputArg.objId);
      if (c && (c.kind === 'Request' || inputArg.typeName === 'Request')) {
        baseCell = c;
      }
    }
    reqFields.url = baseCell && baseCell.fields && baseCell.fields.url
      ? baseCell.fields.url
      : (inputArg || D.opaque([], 'String', loc));
    reqFields.method = (baseCell && baseCell.fields && baseCell.fields.method)
      || D.concrete('GET', 'string', loc);
    if (baseCell && baseCell.fields && baseCell.fields.headers) {
      reqFields.headers = baseCell.fields.headers;
    }
    if (baseCell && baseCell.fields && baseCell.fields.body) {
      reqFields.body = baseCell.fields.body;
    }
    if (initArg && initArg.kind === D.V.OBJECT && initArg.objId) {
      const ic = D.overlayGet(state.heap, initArg.objId);
      if (ic && ic.fields) {
        if (ic.fields.method !== undefined) reqFields.method = ic.fields.method;
        if (ic.fields.headers !== undefined) reqFields.headers = ic.fields.headers;
        if (ic.fields.body !== undefined) reqFields.body = ic.fields.body;
      }
    }
    const reqCell = Object.freeze({
      kind: 'Request',
      fields: Object.freeze(reqFields),
      typeName: 'Request',
      origin: loc,
    });
    state = writeHeapCell(state, reqId, reqCell);
    const reached = collectReachableHeapTaint(state, initArg ? [inputArg, initArg] : [inputArg]);
    let reqRef = D.objectRef(reqId, 'Request', loc);
    if (reached.labels.size > 0) {
      reqRef = D.withLabels(reqRef, reached.labels);
      if (reached.chainIds.length > 0) reqRef = D.withAssumptionIds(reqRef, reached.chainIds);
    }
    return D.setReg(state, instr.dest, reqRef);
  }

  // Builtin `new Proxy(target, handler)` — live Proxy cell forwarding
  // property/index reads and writes through `handler.get`/`handler.set` traps
  // or directly to `target`.
  if (ctorValue && ctorValue.globalName === 'Proxy') {
    const pTarget = unwrapPromiseValue(effectiveArgs[0]) || D.concrete(undefined, undefined, loc);
    const pHandler = unwrapPromiseValue(effectiveArgs[1]) || D.concrete(undefined, undefined, loc);
    const proxyId = siteObjId(ctx, state, instr, 'pxy');
    const pFields = Object.freeze({
      __proxyTarget__: pTarget,
      __proxyHandler__: pHandler,
    });
    const pType = (pTarget && pTarget.typeName) || null;
    const pCell = Object.freeze({
      kind: 'Proxy',
      fields: pFields,
      typeName: pType,
      origin: loc,
    });
    state = writeHeapCell(state, proxyId, pCell);
    let pRef = D.objectRef(proxyId, pType, loc);
    if (pTarget && pTarget.labels && pTarget.labels.size > 0) {
      pRef = D.withLabels(pRef, pTarget.labels);
      if (pTarget.assumptionIds) pRef = D.withAssumptionIds(pRef, pTarget.assumptionIds);
    }
    return D.setReg(state, instr.dest, pRef);
  }

  // Builtin `new Error(msg, { cause })` / `TypeError` / `AggregateError`.
  if (ctorValue && ctorValue.globalName && ERROR_CTORS.has(ctorValue.globalName)) {
    const errRes = buildErrorObject(ctx, state, instr, ctorValue.globalName, effectiveArgs, loc);
    return D.setReg(errRes.state, instr.dest, errRes.value);
  }

  // Builtin `new WeakRef(target)` — live cell exposing `deref() -> target`.
  if (ctorValue && ctorValue.globalName === 'WeakRef') {
    const target = unwrapPromiseValue(effectiveArgs[0]) || D.concrete(undefined, undefined, loc);
    const refId = siteObjId(ctx, state, instr, 'wref');
    const wCell = Object.freeze({
      kind: 'WeakRef',
      fields: Object.freeze({ __weakTarget__: target }),
      typeName: 'WeakRef',
      origin: loc,
    });
    state = writeHeapCell(state, refId, wCell);
    let wRef = D.objectRef(refId, 'WeakRef', loc);
    const reached = collectReachableHeapTaint(state, [target]);
    if (reached.labels.size > 0) {
      wRef = D.withLabels(wRef, reached.labels);
      if (reached.chainIds.length > 0) wRef = D.withAssumptionIds(wRef, reached.chainIds);
    }
    return D.setReg(state, instr.dest, wRef);
  }

  // Builtin `new CustomEvent(type, { detail })` / `new Event(type)`.
  if (ctorValue && (ctorValue.globalName === 'CustomEvent' || ctorValue.globalName === 'Event')) {
    const evCtorName = ctorValue.globalName;
    const typeArg = unwrapPromiseValue(effectiveArgs[0]) || D.concrete('', 'string', loc);
    const initArg = unwrapPromiseValue(effectiveArgs[1]);
    const evFields = Object.create(null);
    evFields.type = typeArg;
    if (evCtorName === 'CustomEvent') {
      let detailVal = null;
      if (initArg && initArg.kind !== D.V.BOTTOM) {
        for (const iv of D.disjunctVariants(initArg)) {
          if (iv && iv.kind === D.V.OBJECT && iv.objId) {
            const ic = D.overlayGet(state.heap, iv.objId);
            if (ic && ic.fields && ic.fields.detail !== undefined) {
              detailVal = detailVal ? D.join(detailVal, ic.fields.detail) : ic.fields.detail;
            }
          }
        }
      }
      evFields.detail = detailVal || D.concrete(null, 'null', loc);
    }
    const evId = siteObjId(ctx, state, instr, 'cev');
    const evCell = Object.freeze({
      kind: 'Event',
      fields: Object.freeze(evFields),
      typeName: evCtorName,
      origin: loc,
    });
    state = writeHeapCell(state, evId, evCell);
    let evRef = D.objectRef(evId, evCtorName, loc);
    const reached = collectReachableHeapTaint(state, effectiveArgs);
    if (reached.labels.size > 0) {
      evRef = D.withLabels(evRef, reached.labels);
      if (reached.chainIds.length > 0) evRef = D.withAssumptionIds(evRef, reached.chainIds);
    }
    return D.setReg(state, instr.dest, evRef);
  }

  // Builtin `new Headers(init?)` — live case-insensitive header store.
  if (ctorValue && (ctorValue.typeName === 'GlobalHeadersCtor' || ctorValue.globalName === 'Headers')) {
    const initArg = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
    const hId = siteObjId(ctx, state, instr, 'nhdr');
    const hFields = Object.create(null);
    let initTainted = false;
    if (initArg && initArg.kind !== D.V.BOTTOM &&
        !(initArg.kind === D.V.CONCRETE && (initArg.value === undefined || initArg.value === null))) {
      for (const iv of D.disjunctVariants(initArg)) {
        if (iv && iv.kind === D.V.OBJECT && iv.objId) {
          const ic = D.overlayGet(state.heap, iv.objId);
          if (ic && ic.kind === 'Headers' && ic.fields) {
            for (const k in ic.fields) {
              if (k === '__tainted__') { initTainted = true; continue; }
              if (k === '__any__' || k.startsWith('h:')) {
                hFields[k] = hFields[k] ? D.join(hFields[k], ic.fields[k]) : ic.fields[k];
              }
            }
          } else if (ic && (ic.kind === 'Array' || iv.typeName === 'Array') && ic.fields) {
            for (const idx in ic.fields) {
              if (!/^\d+$/.test(idx)) continue;
              const entry = ic.fields[idx];
              if (entry && entry.kind === D.V.OBJECT && entry.objId) {
                const ec = D.overlayGet(state.heap, entry.objId);
                const kVal = ec && ec.fields && ec.fields['0'];
                const vVal = (ec && ec.fields && ec.fields['1']) || D.concrete('', 'string', loc);
                if (kVal && kVal.kind === D.V.CONCRETE && kVal.value != null) {
                  const slot = 'h:' + String(kVal.value);
                  hFields[slot] = hFields[slot] ? D.join(hFields[slot], vVal) : vVal;
                } else {
                  hFields.__any__ = hFields.__any__ ? D.join(hFields.__any__, vVal) : vVal;
                }
              }
            }
          } else if (ic && ic.fields) {
            for (const k in ic.fields) {
              if (k.startsWith('__')) continue;
              const slot = 'h:' + k;
              hFields[slot] = hFields[slot] ? D.join(hFields[slot], ic.fields[k]) : ic.fields[k];
            }
          } else {
            initTainted = true;
          }
        } else {
          initTainted = true;
        }
      }
    }
    if (initTainted) {
      hFields.__tainted__ = D.concrete(true, 'boolean', loc);
    }
    const hCell = Object.freeze({
      kind: 'Headers',
      fields: Object.freeze(hFields),
      typeName: 'Headers',
      origin: loc,
    });
    state = writeHeapCell(state, hId, hCell);
    let hRef = D.objectRef(hId, 'Headers', loc);
    const reached = collectReachableHeapTaint(state, effectiveArgs);
    if (reached.labels.size > 0) {
      hRef = D.withLabels(hRef, reached.labels);
      if (reached.chainIds.length > 0) hRef = D.withAssumptionIds(hRef, reached.chainIds);
    }
    return D.setReg(state, instr.dest, hRef);
  }

  // Builtin `new FormData(form?)` — empty safe store for 0-arg `new FormData()`,
  // form-tainted store when initialized from a DOM `<form>` element.
  if (ctorValue && (ctorValue.typeName === 'GlobalFormDataCtor' || ctorValue.globalName === 'FormData')) {
    const formArg = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
    const fdId = siteObjId(ctx, state, instr, 'nfd');
    const fdFields = Object.create(null);
    const hasFormArg = !!(formArg && formArg.kind !== D.V.BOTTOM &&
      !(formArg.kind === D.V.CONCRETE && (formArg.value === undefined || formArg.value === null)));
    if (hasFormArg) {
      fdFields.__tainted__ = D.concrete(true, 'boolean', loc);
    }
    const fdCell = Object.freeze({
      kind: 'FormData',
      fields: Object.freeze(fdFields),
      typeName: 'FormData',
      origin: loc,
    });
    state = writeHeapCell(state, fdId, fdCell);
    let fdRef = D.objectRef(fdId, 'FormData', loc);
    if (hasFormArg) {
      const reached = collectReachableHeapTaint(state, [formArg]);
      const labels = mergeLabelSets(reached.labels, Object.freeze(new Set(['postMessage'])));
      fdRef = D.withLabels(fdRef, labels);
      if (reached.chainIds.length > 0) fdRef = D.withAssumptionIds(fdRef, reached.chainIds);
    }
    return D.setReg(state, instr.dest, fdRef);
  }

  // Builtin `new URLSearchParams(init?)` — live heap cell supporting exact
  // concrete string / object / pair-array initialization and `.set()`/`.delete()`
  // overrides alongside tainted `location.search` query-param attribution.
  if (ctorValue && (ctorValue.typeName === 'GlobalURLSearchParamsCtor' || ctorValue.globalName === 'URLSearchParams')) {
    const initArg = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
    const spId = siteObjId(ctx, state, instr, 'nusp');
    const spFields = Object.create(null);
    let initTainted = false;
    if (initArg && initArg.kind !== D.V.BOTTOM &&
        !(initArg.kind === D.V.CONCRETE && (initArg.value === undefined || initArg.value === null))) {
      if (initArg.kind === D.V.CONCRETE && typeof initArg.value === 'string') {
        const parsedSp = new URLSearchParams(initArg.value);
        for (const pair of parsedSp) {
          const slot = 'p:' + pair[0];
          let v = D.concrete(pair[1], 'string', loc, initArg.labels);
          if (initArg.assumptionIds && initArg.assumptionIds.length > 0) {
            v = D.withAssumptionIds(v, initArg.assumptionIds);
          }
          spFields[slot] = spFields[slot] ? D.join(spFields[slot], v) : v;
        }
      } else if (initArg.kind === D.V.OBJECT && initArg.objId) {
        const ic = D.overlayGet(state.heap, initArg.objId);
        if (ic && ic.kind === 'URLSearchParams' && ic.fields) {
          for (const k in ic.fields) {
            if (k === '__ownerUrl__') continue;
            if (k === '__tainted__') { initTainted = true; continue; }
            spFields[k] = ic.fields[k];
          }
        } else if (ic && isArrayCell(initArg, ic)) {
          const info = inspectArrayCell(ic);
          for (const k in info.fields) {
            if (k === 'length') continue;
            const entry = info.fields[k];
            if (entry && entry.kind === D.V.OBJECT && entry.objId) {
              const ec = D.overlayGet(state.heap, entry.objId);
              if (ec && ec.fields) {
                const kVal = ec.fields['0'];
                const vVal = ec.fields['1'] || D.concrete('', 'string', loc);
                if (kVal && kVal.kind === D.V.CONCRETE && kVal.value != null) {
                  const slot = 'p:' + String(kVal.value);
                  spFields[slot] = spFields[slot] ? D.join(spFields[slot], vVal) : vVal;
                } else {
                  spFields.__any__ = spFields.__any__ ? D.join(spFields.__any__, vVal) : vVal;
                }
              }
            }
          }
        } else if (ic && ic.fields) {
          for (const k in ic.fields) {
            if (k.startsWith('__')) continue;
            const slot = 'p:' + k;
            spFields[slot] = spFields[slot] ? D.join(spFields[slot], ic.fields[k]) : ic.fields[k];
          }
        } else {
          initTainted = true;
        }
      } else {
        initTainted = true;
      }
    }
    if (initTainted) {
      spFields.__tainted__ = D.concrete(true, 'boolean', loc);
    }
    const spCell = Object.freeze({
      kind: 'URLSearchParams',
      fields: Object.freeze(spFields),
      typeName: 'URLSearchParams',
      origin: loc,
    });
    state = writeHeapCell(state, spId, spCell);
    let spRef = D.objectRef(spId, 'URLSearchParams', loc);
    const reached = collectReachableHeapTaint(state, effectiveArgs);
    if (reached.labels.size > 0) {
      spRef = D.withLabels(spRef, reached.labels);
      if (reached.chainIds.length > 0) spRef = D.withAssumptionIds(spRef, reached.chainIds);
    }
    return D.setReg(state, instr.dest, spRef);
  }

  // Builtin `new XMLHttpRequest()` — unique live cell so `open`,
  // `setRequestHeader`, and `send` correlate per-instance via `thisArg.objId`.
  if (ctorValue && (ctorValue.typeName === 'GlobalXMLHttpRequestCtor' || ctorValue.globalName === 'XMLHttpRequest')) {
    const xhrId = siteObjId(ctx, state, instr, 'nxhr');
    const xhrCell = Object.freeze({
      kind: 'XMLHttpRequest',
      fields: Object.freeze(Object.create(null)),
      typeName: 'XMLHttpRequest',
      origin: loc,
    });
    state = writeHeapCell(state, xhrId, xhrCell);
    const xhrRef = D.withLabels(
      D.objectRef(xhrId, 'XMLHttpRequest', loc),
      Object.freeze(new Set(['network']))
    );
    return D.setReg(state, instr.dest, xhrRef);
  }

  // Builtin `new MessageChannel()` — allocates linked `port1` and `port2` cells
  // so `port1.postMessage(x)` delivers directly to `port2.onmessage` / listeners.
  if (ctorValue && (ctorValue.typeName === 'GlobalMessageChannelCtor' || ctorValue.globalName === 'MessageChannel')) {
    const mcId = siteObjId(ctx, state, instr, 'nmc');
    const p1Id = siteObjId(ctx, state, instr, 'mp1');
    const p2Id = siteObjId(ctx, state, instr, 'mp2');
    const p1Cell = Object.freeze({
      kind: 'MessagePort',
      fields: Object.freeze({ __peerPort__: D.concrete(p2Id, 'string', loc) }),
      typeName: 'MessagePort',
      origin: loc,
    });
    const p2Cell = Object.freeze({
      kind: 'MessagePort',
      fields: Object.freeze({ __peerPort__: D.concrete(p1Id, 'string', loc) }),
      typeName: 'MessagePort',
      origin: loc,
    });
    state = writeHeapCell(state, p1Id, p1Cell);
    state = writeHeapCell(state, p2Id, p2Cell);
    const mcCell = Object.freeze({
      kind: 'MessageChannel',
      fields: Object.freeze({
        port1: D.objectRef(p1Id, 'MessagePort', loc),
        port2: D.objectRef(p2Id, 'MessagePort', loc),
      }),
      typeName: 'MessageChannel',
      origin: loc,
    });
    state = writeHeapCell(state, mcId, mcCell);
    return D.setReg(state, instr.dest, D.objectRef(mcId, 'MessageChannel', loc));
  }

  // Builtin `new BroadcastChannel(name)` — live cell keyed by channel name so
  // `tx.postMessage(x)` delivers to peer `BroadcastChannel(name)` instances.
  if (ctorValue && (ctorValue.typeName === 'GlobalBroadcastChannelCtor' || ctorValue.globalName === 'BroadcastChannel')) {
    const nameArg = unwrapPromiseValue(effectiveArgs[0]) || D.concrete('', 'string', loc);
    const bcId = siteObjId(ctx, state, instr, 'nbc');
    const bcFields = Object.create(null);
    bcFields.name = nameArg;
    bcFields.__channelName__ = nameArg;
    const bcCell = Object.freeze({
      kind: 'BroadcastChannel',
      fields: Object.freeze(bcFields),
      typeName: 'BroadcastChannel',
      origin: loc,
    });
    state = writeHeapCell(state, bcId, bcCell);
    return D.setReg(state, instr.dest, D.objectRef(bcId, 'BroadcastChannel', loc));
  }

  // Class objects: when a class is lowered via ClassDeclaration,
  // the class name is bound to a heap-allocated object with a
  // `__ctor__` field pointing at the real constructor closure.
  // If extends is present, the class object also has a
  // `__parent__` field pointing at the parent class object.
  //
  // When the ctor value is a class ObjectRef, we collect the
  // ctor chain by walking __parent__ from root to leaf so the
  // parent's constructor body runs before the child's (matching
  // JS's `super()` semantics: the parent initialises its
  // instance fields first, then the child overrides/adds its
  // own).
  let classTypeName = null;
  let classChainCells = null;  // class cells ordered root-first
  let ctorChain = null;        // ctors to invoke ordered root-first
  if (ctorValue && ctorValue.kind === D.V.OBJECT) {
    const cell = D.overlayGet(state.heap, ctorValue.objId);
    if (cell && cell.fields && cell.fields.__ctor__) {
      if (ctorValue.typeName && ctorValue.typeName.startsWith('class:')) {
        classTypeName = ctorValue.typeName.slice('class:'.length);
      }
      classChainCells = [];
      let cur = ctorValue;
      const seen = new Set();
      while (cur && cur.kind === D.V.OBJECT && !seen.has(cur.objId)) {
        seen.add(cur.objId);
        const c = D.overlayGet(state.heap, cur.objId);
        if (!c || !c.fields || !c.fields.__ctor__) break;
        classChainCells.unshift(c);
        cur = c.fields.__parent__ || null;
      }
      // Build ctorChain walking leaf-to-root, stopping as soon as a
      // constructor contains an explicit `super(...)` call (which will
      // invoke its parent constructor directly with the exact args).
      ctorChain = [];
      for (let i = classChainCells.length - 1; i >= 0; i--) {
        const cv = classChainCells[i].fields.__ctor__;
        ctorChain.unshift(cv);
        const cfn = (cv && cv.kind === D.V.CLOSURE && cv.functionId)
          ? ctx.module.functions.find(f => f.id === cv.functionId)
          : null;
        if (cfn && cfn.hasExplicitSuper) break;
      }
      ctorValue = cell.fields.__ctor__;
    }
  }

  const chainEntries = [];
  if (ctorChain) {
    for (const cv of ctorChain) {
      let fn = null;
      if (cv && cv.kind === D.V.CLOSURE && cv.functionId) {
        fn = ctx.module.functions.find(f => f.id === cv.functionId);
      }
      if (fn && fn.cfg) chainEntries.push({ fn, closure: cv });
    }
  } else {
    let calleeFn = null;
    if (ctorValue && ctorValue.kind === D.V.CLOSURE && ctorValue.functionId) {
      calleeFn = ctx.module.functions.find(f => f.id === ctorValue.functionId);
    } else if (
      instr.calleeName &&
      (!ctorValue || ctorValue.kind === D.V.BOTTOM ||
       (ctorValue.kind === D.V.OPAQUE && !ctorValue.typeName && !ctorValue.boundMethod))
    ) {
      calleeFn = resolveUserFunctionByName(ctx, instr.calleeName);
    }
    if (calleeFn && calleeFn.cfg) chainEntries.push({ fn: calleeFn, closure: ctorValue });
  }

  if (chainEntries.length === 0) {
    const ctorVariants = ctorValue ? D.disjunctVariants(ctorValue) : [null];
    const tdbValues = [];
    let tdbState = state;
    for (const cv of ctorVariants) {
      const r = resolveCallReturnViaDB(ctx, tdbState, newInstr, null, effectiveArgs, loc, cv, true);
      if (r) {
        tdbState = applyCallWrites(ctx, tdbState, null, effectiveArgs, r.desc, loc);
        tdbValues.push(r.value);
      }
    }
    if (tdbValues.length > 0) {
      const outVal = tdbValues.length === 1 ? tdbValues[0] : D.disjunct(tdbValues, loc);
      return D.setReg(tdbState, instr.dest, outVal);
    }
  }

  const typeName = classTypeName || ctorTypeName(ctx, ctorValue, instr);
  const objId = siteObjId(ctx, state, instr, 'n');
  const thisRef = D.objectRef(objId, typeName, loc);
  let newState = initHeapCell(state, objId, typeName);

  // Install prototype methods (`__proto_<name>`) from the inheritance
  // chain in root-to-leaf order onto the new instance so methods are
  // available inside constructors and subclasses override parents.
  if (classChainCells && classChainCells.length > 0) {
    const instCell = D.overlayGet(newState.heap, objId);
    if (instCell) {
      let protoFields = null;
      for (const clsCell of classChainCells) {
        if (!clsCell || !clsCell.fields) continue;
        for (const k in clsCell.fields) {
          if (k.startsWith('__proto_')) {
            if (!protoFields) protoFields = Object.assign(Object.create(null), instCell.fields);
            protoFields[k.slice('__proto_'.length)] = clsCell.fields[k];
          }
        }
      }
      if (protoFields) {
        const updatedCell = Object.freeze(Object.assign({}, instCell, {
          fields: Object.freeze(protoFields),
        }));
        newState = writeHeapCell(newState, objId, updatedCell);
      }
    }
  }

  const mergedLiveSlots = buildMergedLiveSlots(ctx, state, instr);

  let lastExitState = null;
  let lastFn = null;
  for (const entry of chainEntries) {
    const fn = entry.fn;
    const closure = entry.closure;
    let calleeInit = D.createStateSharingHeap(newState);
    const closureCaptures = (closure && closure.captures) || fn.captures || [];
    for (const cap of closureCaptures) {
      if (!cap || cap.innerReg == null) continue;
      const val = resolveCaptureValue(ctx, state, instr, cap);
      if (val) {
        calleeInit = D.setReg(calleeInit, cap.innerReg, val);
      }
    }
    if (fn.selfReg != null && closure) {
      calleeInit = D.setReg(calleeInit, fn.selfReg, closure);
    }
    if (fn.thisReg != null) {
      calleeInit = D.setReg(calleeInit, fn.thisReg, thisRef);
    }
    const restIdx = fn.restParamIndex != null ? fn.restParamIndex : -1;
    const normalParamCount = restIdx >= 0 ? restIdx : fn.params.length;
    for (let i = 0; i < normalParamCount && i < fn.params.length; i++) {
      const paramReg = fn.params[i];
      const argValue = effectiveArgs[i] || D.concrete(undefined, undefined, loc);
      calleeInit = D.setReg(calleeInit, paramReg, argValue);
    }
    if (restIdx >= 0 && restIdx < fn.params.length) {
      const restParamReg = fn.params[restIdx];
      const tailArgs = effectiveArgs.slice(restIdx);
      const restObj = allocRestArray(ctx, newState, instr, tailArgs, loc);
      calleeInit = writeHeapCell(calleeInit, restObj.objId, restObj.cell);
      calleeInit = D.setReg(calleeInit, restParamReg, restObj.ref);
    }
    // Compute fingerprint AFTER binding params and captures into calleeInit!
    const ctorArgsFp = buildArgsFingerprint(fn, calleeInit, closureCaptures, thisRef);
    const ctorFrame = { funcId: fn.id, argsFp: ctorArgsFp, callSiteId: instr._id };
    if (D.callStackContains(newState, ctorFrame)) continue;
    const ctorCallerPath = ctx.currentPath || null;
    if (ctorCallerPath) calleeInit = D.withPath(calleeInit, ctorCallerPath);
    calleeInit = D.pushCallStack(calleeInit, ctorFrame);

    const savedPath = ctx.currentPath;
    const savedBlockId = ctx.currentBlockId;
    const savedThis = ctx._currentThisValue;
    const savedLiveSlots = ctx._liveSlots;
    const savedEffArgs = ctx._currentEffectiveArgs;
    ctx._currentThisValue = thisRef;
    ctx._liveSlots = mergedLiveSlots;
    ctx._currentEffectiveArgs = effectiveArgs;
    let calleeResult;
    try {
      const analyse = getAnalyseFunction();
      calleeResult = await analyse(ctx.module, fn, calleeInit, ctx);
    } finally {
      ctx.currentPath = savedPath;
      ctx.currentBlockId = savedBlockId;
      ctx._currentThisValue = savedThis;
      ctx._liveSlots = savedLiveSlots;
      ctx._currentEffectiveArgs = savedEffArgs;
    }
    if (calleeResult && calleeResult.exitState) {
      newState = D.withHeap(newState, calleeResult.exitState.heap);
      lastExitState = calleeResult.exitState;
      lastFn = fn;
    }
  }

  // JS `new` semantics: if the constructor explicitly returns a
  // non-primitive object / closure, that return value replaces `this`.
  let resultVal = thisRef;
  if (lastFn && lastExitState && lastFn.returns && lastFn.returns.length > 0) {
    let nonPrimRet = null;
    let hasPrimRet = false;
    for (const retReg of lastFn.returns) {
      const v = D.getReg(lastExitState, retReg);
      if (!v || v.kind === D.V.BOTTOM) continue;
      for (const variant of D.disjunctVariants(v)) {
        if (!variant || variant.kind === D.V.BOTTOM) continue;
        if (variant.kind === D.V.OBJECT || variant.kind === D.V.CLOSURE) {
          nonPrimRet = nonPrimRet ? D.join(nonPrimRet, variant) : variant;
        } else {
          hasPrimRet = true;
        }
      }
    }
    if (nonPrimRet) {
      resultVal = hasPrimRet ? D.join(thisRef, nonPrimRet) : nonPrimRet;
    }
  }
  return D.setReg(newState, instr.dest, resultVal);
}

// expandSpreadArgs — expand SpreadElement positions in a call's
// argument list into positional arguments.
function expandSpreadArgs(state, argValues, spreadAt, loc) {
  if (!spreadAt || spreadAt.length === 0) return argValues;
  const out = [];
  const spreadSet = new Set(spreadAt);
  for (let i = 0; i < argValues.length; i++) {
    if (!spreadSet.has(i)) {
      out.push(argValues[i]);
      continue;
    }
    const src = unwrapPromiseValue(argValues[i]);
    if (src && src.kind === D.V.CONCRETE && typeof src.value === 'string') {
      for (let j = 0; j < src.value.length; j++) {
        let ch = D.concrete(src.value[j], 'string', loc, src.labels);
        if (src.assumptionIds) ch = D.withAssumptionIds(ch, src.assumptionIds);
        if (src.sanitizedFor) ch = D.withSanitizedFor(ch, src.sanitizedFor);
        out.push(ch);
      }
      continue;
    }
    if (src && src.kind === D.V.OBJECT) {
      const cell = D.overlayGet(state.heap, src.objId);
      if (cell && (cell.kind === 'Set' || cell.kind === 'Generator')) {
        const se = collectSetElements(cell);
        for (let j = 0; j < se.items.length; j++) out.push(se.items[j]);
        continue;
      }
      if (cell && cell.fields) {
        const info = inspectArrayCell(cell);
        if (info.exactLen !== null) {
          for (let j = 0; j < info.exactLen; j++) {
            const elem = hasOwn(info.fields, String(j)) ? info.fields[String(j)] : null;
            out.push(elem || D.concrete(undefined, undefined, loc));
          }
          continue;
        }
        if (info.joinedElems) {
          out.push(info.joinedElems);
          continue;
        }
      }
    }
    if (src && src.kind === D.V.DISJUNCT) {
      const cells = [];
      let sharedLen = null;
      let allExact = true;
      for (const v of src.variants) {
        if (!v || v.kind !== D.V.OBJECT || !v.objId) { allExact = false; break; }
        const c = D.overlayGet(state.heap, v.objId);
        if (!c || !c.fields) { allExact = false; break; }
        const info = inspectArrayCell(c);
        if (info.exactLen === null) { allExact = false; break; }
        if (sharedLen === null) sharedLen = info.exactLen;
        else if (sharedLen !== info.exactLen) { allExact = false; break; }
        cells.push(info);
      }
      if (allExact && sharedLen !== null && cells.length > 0) {
        for (let j = 0; j < sharedLen; j++) {
          let joined = null;
          for (const ci of cells) {
            const elem = hasOwn(ci.fields, String(j)) ? ci.fields[String(j)] : D.concrete(undefined, undefined, loc);
            joined = joined ? D.join(joined, elem) : elem;
          }
          out.push(joined || D.concrete(undefined, undefined, loc));
        }
        continue;
      }
    }
    const reached = collectReachableHeapTaint(state, src ? [src] : []);
    out.push(D.opaque(reached.chainIds, null, loc, reached.labels));
  }
  return out;
}

// allocRestArray — create an Array-shaped heap cell keyed by call site.
function allocRestArray(ctx, state, instr, values, loc) {
  const objId = siteObjId(ctx, state, instr, 'r');
  const fields = Object.create(null);
  for (let i = 0; i < values.length; i++) {
    fields[String(i)] = values[i];
  }
  fields.length = D.concrete(values.length, 'number', loc);
  const cell = Object.freeze({
    kind: 'Array',
    fields: Object.freeze(fields),
    typeName: 'Array',
    origin: loc,
  });
  const ref = D.objectRef(objId, 'Array', loc);
  return { objId, cell, ref };
}

function writeHeapCell(state, objId, cell) {
  const existing = D.overlayGet(state.heap, objId);
  const finalCell = existing ? D.joinObject(existing, cell, null, null, null, D.join) : cell;
  if (!state._frozen) {
    state.heap.own.set(objId, finalCell);
    state.heap._ver = (state.heap._ver || 0) + 1;
    return state;
  }
  const newHeap = { own: new Map([[objId, finalCell]]), parent: state.heap };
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

function initHeapCell(state, objId, typeName) {
  const existing = D.overlayGet(state.heap, objId);
  if (existing) return state;
  const emptyCell = Object.freeze({
    kind: 'object',
    fields: Object.freeze(Object.create(null)),
    typeName: typeName || null,
    origin: null,
  });
  if (!state._frozen) {
    state.heap.own.set(objId, emptyCell);
    state.heap._ver = (state.heap._ver || 0) + 1;
    return state;
  }
  const newHeap = { own: new Map([[objId, emptyCell]]), parent: state.heap };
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

// Recover a TypeDB type name for a `new Ctor(args)` call. First
// try the IR's `calleeName` hint (bare-identifier ctors like
// `new Foo(...)`). Fall back to the ctor value's typeName.
function ctorTypeName(ctx, ctorValue, instr) {
  if (instr.calleeName) return instr.calleeName;
  if (ctorValue && ctorValue.typeName) return ctorValue.typeName;
  return null;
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

module.exports = {
  applyInstruction,
  computeBinOp,
  evalJsBinOp,
  walkRegisteredCallback,
};
