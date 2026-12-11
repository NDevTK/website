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
const TF = require('./taint-facts.js');
const GEN = require('./generations.js');
const {
  formulaOf, isStringLikeValue, nullishness,
  computeBinOp, computeIntervalBinOp, buildBinOpFormula, evalJsBinOp, binOpThrowInfo,
  resolveJsSliceIndex, applySmtCallOp,
} = require('./transfer/operators.js');
const { createSelectors } = require('./transfer/selectors.js');
const { createBuiltins } = require('./transfer/builtins.js');
const { createConstruct } = require('./transfer/construct.js');
const { createSinks } = require('./transfer/sinks.js');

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
    // A promise can carry a value known at creation (`resolutionValue`)
    // and one delivered through its resolver functions (`_promiseBox`,
    // see "Promise boxes" below); what it resolves to is their join.
    const boxed = cur._promiseBox ? cur._promiseBox.value : null;
    if (cur.resolutionValue || boxed) {
      seen.add(cur);
      cur = (cur.resolutionValue && boxed)
        ? D.join(cur.resolutionValue, boxed)
        : (cur.resolutionValue || boxed);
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




// --- Accessor properties (get / set) --------------------------------------
//
// The IR stores `get v() {…}` / `set v(x) {…}` on the object (or
// the class instance) under the reserved field keys defined by
// `ACCESSOR_KEYS` in ir.js (`accessorFieldKey('get', 'v')`), so the
// accessor body survives as a closure in the heap. Those keys cannot
// be spelled as an identifier-named property, so a user property
// never shadows or impersonates an accessor.
// Nothing ever invoked it, though: a getter is only ever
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
const { GETTER_PREFIX, SETTER_PREFIX, ACCESSOR_SUFFIX } = require('./ir.js').ACCESSOR_KEYS;

// Find all accessor closures for `prop` on a receiver (supporting
// multi-variant Disjunct accessors). An own data property of the
// same name wins: a class that assigns `this.v = …` in its
// constructor has shadowed the prototype accessor, which is what
// JS does too.
//
// The accessor may live on the object itself or anywhere up its
// prototype chain (`Object.defineProperty(Ctor.prototype, 'v',
// { get })`, the shape every compiled class has): the first object
// along the chain that defines `prop` — as data or as an accessor —
// decides.
function accessorClosures(state, obj, prefix, prop) {
  if (!obj || obj.kind !== D.V.OBJECT || !prop) return [];
  const key = prefix + prop + ACCESSOR_SUFFIX;
  const closuresOf = (fn) => {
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
  };
  const ownCell = D.overlayGet(state.heap, obj.objId);
  if (!ownCell) return [];
  const seen = new Set();
  let curId = obj.objId;
  let cell = ownCell;
  while (cell && !seen.has(curId)) {
    seen.add(curId);
    if (cell.fields) {
      if (cell.fields[prop] !== undefined) return [];
      if (cell.fields[key] !== undefined) return closuresOf(cell.fields[key]);
    }
    if (typeof cell.proto !== 'string') break;
    curId = cell.proto;
    cell = D.overlayGet(state.heap, curId);
  }
  // Instance of a user class: its classes' prototype objects.
  const protoCells = classPrototypeCells(state, ownCell);
  for (let i = 0; i < protoCells.length; i++) {
    const pf = protoCells[i].fields;
    if (!pf) continue;
    if (pf[prop] !== undefined) return [];
    if (pf[key] !== undefined) return closuresOf(pf[key]);
  }
  return [];
}

// --- Class prototype objects ----------------------------------------------
//
// A class's methods live on the class cell (`__proto_<name>` fields,
// copied onto each instance at construction). `C.prototype` is a
// separate heap object, `<classObjId>:proto`, that holds whatever
// code adds to the prototype afterwards — `C.prototype.m = f`,
// `Object.defineProperty(C.prototype, …)` — and is consulted by
// every instance of `C` and of its subclasses.
const CLASS_PROTO_SUFFIX = ':proto';

// The materialised prototype cells of an instance's classes, most
// derived first. Empty for anything that is not a class instance.
function classPrototypeCells(state, instCell) {
  const out = [];
  if (!instCell || !Array.isArray(instCell.classChain)) return out;
  for (let i = instCell.classChain.length - 1; i >= 0; i--) {
    const pc = D.overlayGet(state.heap, instCell.classChain[i] + CLASS_PROTO_SUFFIX);
    if (pc) out.push(pc);
  }
  return out;
}

// A member declared in the class body, read through `C.prototype`.
function classBodyMember(state, protoObjId, prop) {
  if (typeof protoObjId !== 'string' || !protoObjId.endsWith(CLASS_PROTO_SUFFIX)) return undefined;
  let cls = D.overlayGet(state.heap, protoObjId.slice(0, -CLASS_PROTO_SUFFIX.length));
  const seen = new Set();
  while (cls && cls.kind === 'Class' && cls.fields && !seen.has(cls)) {
    seen.add(cls);
    const v = cls.fields['__proto_' + prop];
    if (v !== undefined) return v;
    const parent = cls.fields.__parent__;
    cls = (parent && parent.kind === D.V.OBJECT && parent.objId)
      ? D.overlayGet(state.heap, parent.objId)
      : null;
  }
  return undefined;
}

// invokeAccessor — run an accessor body and return its value.
//
// Returns `{ state, value }`: the state carries any heap writes the
// accessor performed (a setter's whole purpose) and, like any call,
// whatever it threw (`__pendingThrown__`, a definite throw aborts
// the instruction so an enclosing `catch` sees it).
//
// An accessor call is an ordinary function call that happens to have
// no call syntax, so it goes through `invokeUserFunction`: captured
// variables resolve through the same live-binding path explicit
// calls use (the property-access instruction being applied carries
// `liveBindings` just like a `Call`), `arguments` is the argument
// list, recursion is guarded, and the summary cache applies.
async function invokeAccessor(ctx, state, closureValue, thisValue, args, loc) {
  const fn = closureValue && closureValue.functionId
    ? ctx.module.functions.find(f => f.id === closureValue.functionId)
    : null;
  if (!fn || !fn.cfg) return { state, value: null };
  return await invokeUserFunction(
    ctx, state, implicitCallInstr(ctx, 'acc:' + fn.id), closureValue, fn,
    thisValue || null, args || [], loc
  );
}

// The call-site record for a call the source does not spell out (an
// accessor, a coercion method, an iterator step): it happens AT the
// instruction currently being applied, so it shares that
// instruction's identity and its view of the live captured slots.
function implicitCallInstr(ctx, tag) {
  const cur = ctx._currentInstr || null;
  return {
    _id: (cur && cur._id != null ? cur._id : 'x') + ':' + tag,
    calleeName: null,
    methodName: null,
    args: [],
    spreadAt: null,
    liveBindings: (cur && cur.liveBindings) || null,
  };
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
  // The instruction being applied, for calls it makes implicitly
  // (accessors, coercions, iterator steps): see implicitCallInstr.
  const outerInstr = ctx._currentInstr;
  ctx._currentInstr = instr;
  const out = await applyInstructionByOp(ctx, state, instr);
  ctx._currentInstr = outerInstr;
  return out;
}

async function applyInstructionByOp(ctx, state, instr) {
  switch (instr.op) {
    case OP.CONST: return applyConst(ctx, state, instr);
    case OP.BIN_OP: return await applyBinOp(ctx, state, instr);
    case OP.UN_OP: return await applyUnOp(ctx, state, instr);
    case OP.GET_GLOBAL: return applyGetGlobal(ctx, state, instr);
    case OP.GET_PROP: return await applyGetProp(ctx, state, instr);
    case OP.GET_INDEX: return await applyGetIndex(ctx, state, instr);
    case OP.GET_THIS: return applyGetThis(ctx, state, instr);
    case OP.GET_ARGS: return applyGetArgs(ctx, state, instr);
    case OP.SET_PROP: return await applySetProp(ctx, state, instr);
    case OP.SET_INDEX: return await applySetIndex(ctx, state, instr);
    case OP.SET_GLOBAL: return await applySetGlobal(ctx, state, instr);
    case OP.DELETE_PROP: return await applyDeleteProp(ctx, state, instr);
    case OP.DELETE_INDEX: return await applyDeleteIndex(ctx, state, instr);
    case OP.ALLOC: return await applyAlloc(ctx, state, instr);
    case OP.FUNC: return applyFunc(ctx, state, instr);
    case OP.CALL: return await applyCall(ctx, state, instr);
    case OP.NEW: return await applyNew(ctx, state, instr);
    case OP.CAST: return await applyCast(ctx, state, instr);
    case OP.YIELD: return await applyYield(ctx, state, instr);
    case OP.PHI: return state;  // phi is resolved at block-entry join time
    case OP.OPAQUE: return applyOpaqueInstr(ctx, state, instr);
    default:
      throw new Error('transfer: unknown op ' + instr.op);
  }
}

async function applyYield(ctx, state, instr) {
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
            const custom = await materializeCustomIterable(ctx, state, instr, v, false, loc);
            if (custom) {
              state = custom.state;
              if (!custom.exact) bag.exact = false;
              for (const it of custom.items) bag.items.push(it);
            } else {
              bag.exact = false;
              const reached = collectReachableHeapTaint(state, [v]);
              bag.items.push(D.opaque(reached.chainIds, null, loc, reached.labels));
            }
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
  if (ctx._currentGeneratorThrowArg && ctx._currentGeneratorThrowArg.kind !== D.V.BOTTOM) {
    const prevT = D.getReg(state, '__pendingThrown__');
    const nextT = (prevT && prevT.kind !== D.V.BOTTOM)
      ? D.join(prevT, ctx._currentGeneratorThrowArg)
      : ctx._currentGeneratorThrowArg;
    state = D.setReg(state, '__pendingThrown__', nextT);
  }
  if (ctx._currentGeneratorNextArg && ctx._currentGeneratorNextArg.kind !== D.V.BOTTOM) {
    return D.setReg(state, instr.dest, ctx._currentGeneratorNextArg);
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
  if (!objVal || !state.heap) return null;
  const variants = D.disjunctVariants(objVal);
  if (variants.length !== 1) return null;
  const v = variants[0];
  if (v.kind === D.V.CONCRETE) {
    if (v.value === null || v.value === undefined ||
        typeof v.value === 'boolean' || typeof v.value === 'number' || typeof v.value === 'bigint') {
      return { keys: [], nullProto: false, isArray: false };
    }
    if (typeof v.value === 'string') {
      const sk = [];
      for (let i = 0; i < v.value.length; i++) sk.push(String(i));
      return { keys: sk, nullProto: false, isArray: true };
    }
    return null;
  }
  if (v.kind === D.V.INTERVAL ||
      (v.kind === D.V.OPAQUE && (v.typeName === 'Boolean' || v.typeName === 'Number'))) {
    return { keys: [], nullProto: false, isArray: false };
  }
  let cellId = null;
  if (v.kind === D.V.OBJECT && v.objId) cellId = v.objId;
  else if ((v.kind === D.V.CLOSURE || v.boundCall) && v.fnCell) cellId = v.fnCell;
  else return null;
  const cell = D.overlayGet(state.heap, cellId);
  if (!cell || !cell.fields) {
    return v.kind === D.V.CLOSURE ? { keys: [], nullProto: false, isArray: false, proto: undefined } : null;
  }
  if (v.kind === D.V.OBJECT && cell.kind !== 'object' && cell.kind !== 'Object' && cell.kind !== 'Array') return null;
  const fields = cell.fields;
  if (fields.__any__ || fields.__widened__ || fields.__urlParamsBacked__) return null;
  const keys = [];
  for (const k in fields) {
    if (k === 'length' && cell.kind === 'Array') continue;
    if (k.startsWith('__') && k.endsWith('__')) continue;
    if (isInternalFieldKey(k)) continue;
    if (cell.nonEnum && cell.nonEnum.has(k)) continue;
    keys.push(k);
  }
  const isNullProto = cell.proto === null || !!cell.nullProto;
  return { keys, nullProto: isNullProto, isArray: cell.kind === 'Array', proto: cell.proto };
}

// forInKeys — what `for (k in o)` enumerates: the object's own
// enumerable keys, then those of each object on its prototype chain
// (`Object.create(proto)`, `F.prototype.x = …`), each name once.
// Returns null when any link of the chain is not exactly known.
function forInKeys(state, v) {
  const own = extractExactOwnObjectKeys(state, v);
  if (!own) return null;
  if (own.nullProto || typeof own.proto !== 'string') return own;
  const keys = own.keys.slice();
  const seenKeys = new Set(keys);
  const seenCells = new Set();
  let protoId = own.proto;
  while (typeof protoId === 'string' && !protoId.startsWith('builtin:') && !seenCells.has(protoId)) {
    seenCells.add(protoId);
    const pc = D.overlayGet(state.heap, protoId);
    if (!pc) break;
    const inherited = extractExactOwnObjectKeys(state, D.objectRef(protoId, 'Object', null));
    if (!inherited) return null;
    for (const k of inherited.keys) {
      if (!seenKeys.has(k)) { seenKeys.add(k); keys.push(k); }
    }
    if (inherited.nullProto) break;
    protoId = inherited.proto;
  }
  return { keys, nullProto: false, isArray: own.isArray, proto: own.proto };
}

// Method name under which `x[Symbol.iterator]` of a built-in iterable
// is dispatched to the built-in models. Not a valid identifier, so it
// cannot collide with a real method.
const DEFAULT_ITERATOR_METHOD = '@@iterator';

const INTERNAL_FIELD_KEYS = new Set([
  '__opaqueSource__', '__any__', '__restOmit__', '__keys__',
  '__ctor__', '__parent__', '__urlParamsBacked__', '__tainted__',
  '__peerPort__', '__channelName__', '__weakTarget__', '__ownerUrl__',
  '__widened__', '__proxyTarget__', '__proxyHandler__',
  '__genCursor__', '__genReturn__', '__genThrown__', '__revoked__',
]);

// What a generator's body throws reaches whoever consumes it.
function raiseGeneratorThrow(state, cell) {
  const t = cell && cell.fields ? cell.fields.__genThrown__ : null;
  if (!t || t.kind === D.V.BOTTOM) return state;
  const prev = D.getReg(state, '__pendingThrown__');
  return D.setReg(state, '__pendingThrown__', (prev && prev.kind !== D.V.BOTTOM) ? D.join(prev, t) : t);
}

function isInternalFieldKey(k) {
  if (typeof k !== 'string' || k.length < 4 || k.charCodeAt(0) !== 95 || k.charCodeAt(1) !== 95) {
    return false;
  }
  if (INTERNAL_FIELD_KEYS.has(k)) return true;
  if (k.startsWith('__proto_') || k.startsWith(GETTER_PREFIX) ||
      k.startsWith(SETTER_PREFIX) || k.startsWith('__computed_') ||
      k.startsWith('__sym:') || k.startsWith('__priv_')) {
    return true;
  }
  return false;
}

function getCapturedSlotKeySet(ctx) {
  if (!ctx || !ctx.module) return null;
  if (ctx.module._capturedSlotKeys) return ctx.module._capturedSlotKeys;
  const set = new Set();
  const fns = ctx.module.functions || [];
  for (let i = 0; i < fns.length; i++) {
    const f = fns[i];
    if (!f || !Array.isArray(f.captures)) continue;
    for (let j = 0; j < f.captures.length; j++) {
      const c = f.captures[j];
      if (c && c.slotKey) set.add(c.slotKey);
    }
  }
  ctx.module._capturedSlotKeys = set;
  return set;
}

function siteContextSuffix(state, includeRoot) {
  let cs = '';
  if (!state || !state.callStack || state.callStack.length === 0) return cs;
  const top = state.callStack[state.callStack.length - 1];
  const topCs = (top && top.callSiteId != null && !String(top.callSiteId).startsWith('cb:'))
    ? top.callSiteId : null;
  if (topCs != null) cs = '@c' + topCs;
  if (!includeRoot) return cs;
  let inCallback = false;
  let rootCs = null;
  for (let i = 0; i < state.callStack.length; i++) {
    const f = state.callStack[i];
    if (!f || f.callSiteId == null) continue;
    if (String(f.callSiteId).startsWith('cb:')) {
      inCallback = true;
      break;
    }
    if (rootCs == null && !f.isRecursive) rootCs = f.callSiteId;
  }
  if (!inCallback && rootCs != null && rootCs !== topCs) {
    cs += '@r' + rootCs;
  }
  return cs;
}

function currentEnvCellId(state, fnId) {
  return 'env:' + fnId + siteContextSuffix(state, true);
}

function collectProtoChainKeys(state, startProto) {
  if (!startProto || !state || !state.heap) return { keys: [], endsAtNull: startProto === null };
  const keys = [];
  const seenKey = new Set();
  const visited = new Set();
  let curId = startProto;
  while (typeof curId === 'string' && !visited.has(curId)) {
    visited.add(curId);
    const c = D.overlayGet(state.heap, curId);
    if (!c) break;
    if (c.fields) {
      if (c.fields.__any__ || c.fields.__widened__) return null;
      for (const k in c.fields) {
        if (isInternalFieldKey(k)) continue;
        if (!seenKey.has(k)) { seenKey.add(k); keys.push(k); }
      }
    }
    if (c.proto === null || c.nullProto) return { keys, endsAtNull: true };
    curId = c.proto;
  }
  return { keys, endsAtNull: false };
}

// Membership of `ks` beyond the enumerable own keys already checked:
// true / false when decidable, null when the engine cannot tell.
function inheritedOrHiddenMember(state, db, objVal, info, ks) {
  const v = D.disjunctVariants(objVal)[0];
  if (!v) return null;
  const cellId = (v.kind === D.V.OBJECT && v.objId) ? v.objId
    : (((v.kind === D.V.CLOSURE || v.boundCall) && v.fnCell) ? v.fnCell : null);
  const cell = cellId ? D.overlayGet(state.heap, cellId) : null;
  if (cell && cell.fields && !isInternalFieldKey(ks)) {
    if (hasOwn(cell.fields, ks)) return true;
    if (hasOwn(cell.fields, GETTER_PREFIX + ks + ACCESSOR_SUFFIX) ||
        hasOwn(cell.fields, SETTER_PREFIX + ks + ACCESSOR_SUFFIX)) {
      return true;
    }
  }
  if (info.nullProto) return false;
  const isFn = v.kind === D.V.CLOSURE || !!v.boundCall;
  if (isFn && ks === 'prototype') return true;
  const builtinType = isFn ? 'Function' : (info.isArray ? 'Array' : 'Object');
  const chain = builtinProtoChain(db, builtinType);
  for (let i = 0; i < chain.length; i++) {
    const pc = D.overlayGet(state.heap, builtinProtoId(chain[i]));
    if (pc && pc.fields && pc.fields[ks] !== undefined) return true;
  }
  if (db && (TDB.lookupProp(db, builtinType, ks) || TDB.lookupMethod(db, builtinType, ks))) return true;
  if (ks === 'constructor') return true;
  // Object.prototype and Function.prototype are closed sets; so are
  // the index / length slots of a fully tracked array.
  if (builtinType !== 'Array') return false;
  const idx = Number(ks);
  if (ks === 'length' || (Number.isInteger(idx) && idx >= 0 && String(idx) === ks)) return false;
  return null;
}

function evalObjectHasKey(state, objVal, keyVal, includeProto, loc, db) {
  const kv0 = unwrapPromiseValue(keyVal);
  const obj0 = unwrapPromiseValue(objVal);
  // Own-property check (`Object.prototype.hasOwnProperty` / `Object.hasOwn`)
  // on JS primitive values: numbers/booleans have zero own properties; strings
  // only have `'length'` and in-bounds integer indices `'0'..length-1`.
  if (!includeProto && obj0 && kv0 && kv0.kind === D.V.CONCRETE && kv0.value != null &&
      (typeof kv0.value === 'string' || typeof kv0.value === 'number' || typeof kv0.value === 'boolean')) {
    const ks0 = String(kv0.value);
    if (obj0.kind === D.V.CONCRETE) {
      if (typeof obj0.value === 'string') {
        const idx = Number(ks0);
        const has = ks0 === 'length' ||
          (Number.isInteger(idx) && idx >= 0 && idx < obj0.value.length && String(idx) === ks0);
        return D.withFormula(D.concrete(has, 'boolean', loc), SMT.mkConst(has));
      }
      if (typeof obj0.value === 'number' || typeof obj0.value === 'boolean' || typeof obj0.value === 'bigint') {
        return D.withFormula(D.concrete(false, 'boolean', loc), SMT.mkConst(false));
      }
    } else if (obj0.kind === D.V.INTERVAL ||
        (obj0.kind === D.V.OPAQUE && (obj0.typeName === 'Number' || obj0.typeName === 'Boolean'))) {
      return D.withFormula(D.concrete(false, 'boolean', loc), SMT.mkConst(false));
    } else if (obj0.kind === D.V.STR_PATTERN || (obj0.kind === D.V.OPAQUE && obj0.typeName === 'String')) {
      const idx = Number(ks0);
      const isIndex = Number.isInteger(idx) && idx >= 0 && String(idx) === ks0;
      if (ks0 === 'length') {
        return D.withFormula(D.concrete(true, 'boolean', loc), SMT.mkConst(true));
      }
      if (!isIndex) {
        return D.withFormula(D.concrete(false, 'boolean', loc), SMT.mkConst(false));
      }
    }
  }
  // TypeDB host object property check (e.g. `"withCredentials" in xhr`,
  // `"addEventListener" in window`).
  if (includeProto && db && obj0 && obj0.kind === D.V.OPAQUE && obj0.typeName) {
    if (kv0 && kv0.kind === D.V.CONCRETE && typeof kv0.value === 'string') {
      const ks0 = kv0.value;
      if (obj0.domCell) {
        const tracked = domCellRead(state, obj0.domCell, ks0);
        if (tracked) return D.withFormula(D.concrete(true, 'boolean', loc), SMT.mkConst(true));
      }
      if (TDB.lookupProp(db, obj0.typeName, ks0) || TDB.lookupMethod(db, obj0.typeName, ks0)) {
        return D.withFormula(D.concrete(true, 'boolean', loc), SMT.mkConst(true));
      }
    }
  }
  const info = extractExactOwnObjectKeys(state, obj0);
  if (!info) return null;
  const ownKeys = info.isArray ? info.keys.concat(['length']) : info.keys;
  let allKeys = ownKeys;
  if (includeProto && !info.nullProto) {
    let endsAtNull = false;
    let protoKeys = [];
    if (typeof info.proto === 'string') {
      const pInfo = collectProtoChainKeys(state, info.proto);
      if (!pInfo) return null;
      protoKeys = pInfo.keys;
      endsAtNull = pInfo.endsAtNull;
    }
    allKeys = endsAtNull
      ? ownKeys.concat(protoKeys)
      : ownKeys.concat(protoKeys, OBJECT_PROTO_KEYS);
  }
  const kv = unwrapPromiseValue(keyVal);
  if (kv && kv.kind === D.V.OPAQUE && kv.typeName === 'Symbol' &&
      !info.isArray && !info.proto) {
    return D.withFormula(D.concrete(false, 'boolean', loc), SMT.mkConst(false));
  }
  if (kv && kv.kind === D.V.CONCRETE && kv.value != null &&
      (typeof kv.value === 'string' || typeof kv.value === 'number' || typeof kv.value === 'boolean')) {
    const ks = String(kv.value);
    let has = allKeys.indexOf(ks) !== -1;
    if (!has && includeProto) {
      // `allKeys` lists enumerable own keys plus Object.prototype. An
      // `in` test also sees non-enumerable own properties, accessors,
      // and whatever the receiver's built-in prototype provides — and
      // for Array.prototype the engine's list is not exhaustive, so an
      // unlisted name is "unknown", never "absent".
      const more = inheritedOrHiddenMember(state, db, obj0, info, ks);
      if (more === null) return null;
      has = more;
    }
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
      return D.withFormula(D.opaque([], 'Boolean', loc), disj);
    }
  }
  return null;
}

function serializeUrlSearchParamsValue(state, val, loc) {
  if (!val || val.kind !== D.V.OBJECT || !val.objId) return null;
  const cell = D.overlayGet(state.heap, val.objId);
  if (!cell || cell.kind !== 'URLSearchParams' || !cell.fields) return null;
  const fields = cell.fields;
  const entries = [];
  let allLabels = val.labels || D.EMPTY_LABELS;
  const idSet = new Set(val.assumptionIds || []);
  for (const k in fields) {
    if (!k.startsWith('p:')) continue;
    const v = fields[k];
    entries.push({ key: k.slice(2), val: v });
    if (v && v.labels && v.labels.size > 0) allLabels = mergeLabelSets(allLabels, v.labels);
    if (v && v.assumptionIds) for (const id of v.assumptionIds) idSet.add(id);
  }
  const hasDyn = !!(fields.__any__ || fields.__tainted__);
  if (fields.__any__) {
    if (fields.__any__.labels && fields.__any__.labels.size > 0) {
      allLabels = mergeLabelSets(allLabels, fields.__any__.labels);
    }
    if (fields.__any__.assumptionIds) for (const id of fields.__any__.assumptionIds) idSet.add(id);
  }
  if (fields.__tainted__) {
    allLabels = mergeLabelSets(allLabels, Object.freeze(new Set(['url'])));
  }
  const ids = Array.from(idSet);
  if (!hasDyn && entries.length === 0) {
    return D.concrete('', 'string', loc, allLabels);
  }
  if (!hasDyn) {
    const allConcrete = entries.every(e =>
      e.val && e.val.kind === D.V.CONCRETE &&
      (typeof e.val.value === 'string' || typeof e.val.value === 'number' || typeof e.val.value === 'boolean')
    );
    if (allConcrete) {
      const sp = new URLSearchParams();
      for (const e of entries) sp.append(e.key, String(e.val.value));
      let out = D.concrete(sp.toString(), 'string', loc, allLabels);
      if (ids.length > 0) out = D.withAssumptionIds(out, ids);
      return out;
    }
    // Build maximal static prefix up to the first symbolic value and static
    // suffix after the last symbolic value so query keys (`q=<*>`) and exact
    // origins survive string concatenation (`url + '?' + new URLSearchParams(...)`).
    let firstDyn = -1;
    let lastDyn = -1;
    for (let i = 0; i < entries.length; i++) {
      const ev = entries[i].val;
      const isConc = !!(ev && ev.kind === D.V.CONCRETE &&
        (typeof ev.value === 'string' || typeof ev.value === 'number' || typeof ev.value === 'boolean'));
      if (!isConc) {
        if (firstDyn < 0) firstDyn = i;
        lastDyn = i;
      }
    }
    const encKey = (k) => new URLSearchParams([[k, '']]).toString(); // yields `enc(k)=`
    const preParts = [];
    for (let i = 0; i < firstDyn; i++) {
      preParts.push(new URLSearchParams([[entries[i].key, String(entries[i].val.value)]]).toString());
    }
    const prefix = (preParts.length > 0 ? preParts.join('&') + '&' : '') + encKey(entries[firstDyn].key);
    const sufParts = [];
    for (let i = lastDyn + 1; i < entries.length; i++) {
      sufParts.push(new URLSearchParams([[entries[i].key, String(entries[i].val.value)]]).toString());
    }
    const suffix = sufParts.length > 0 ? '&' + sufParts.join('&') : '';
    let out = D.opaque(ids, 'String', loc, allLabels);
    if (prefix || suffix) {
      out = Object.freeze(Object.assign({}, out, {
        strPattern: Object.freeze({ prefix, suffix }),
      }));
    }
    return out;
  }
  return D.opaque(ids, 'String', loc, allLabels);
}

function evalProtoInstanceof(state, objVal, ctorVal, loc) {
  if (!state || !state.heap || !objVal || !ctorVal) return null;
  const ctorVars = D.disjunctVariants(unwrapPromiseValue(ctorVal));
  const objVars = D.disjunctVariants(unwrapPromiseValue(objVal));
  if (ctorVars.length === 0 || objVars.length === 0) return null;
  // Collect target `.prototype` objIds for Closure constructors AND Class objIds for ES6 classes.
  const targetProtos = new Set();
  const targetClasses = new Set();
  for (let ci = 0; ci < ctorVars.length; ci++) {
    const cv = ctorVars[ci];
    if (cv && cv.kind === D.V.CLOSURE && cv.fnCell) {
      const fnCell = D.overlayGet(state.heap, cv.fnCell);
      const customP = fnCell && fnCell.fields && fnCell.fields.prototype;
      const pid = (customP && customP.kind === D.V.OBJECT && customP.objId)
        ? customP.objId
        : (cv.fnCell + ':proto');
      targetProtos.add(pid);
    } else if (cv && cv.kind === D.V.OBJECT && cv.objId) {
      const clsCell = D.overlayGet(state.heap, cv.objId);
      if (clsCell && clsCell.fields && clsCell.fields.__ctor__) {
        targetClasses.add(cv.objId);
        continue;
      }
      return null;
    } else {
      return null;
    }
  }
  if (targetProtos.size === 0 && targetClasses.size === 0) return null;
  let acc = null;
  for (let oi = 0; oi < objVars.length; oi++) {
    const ov = objVars[oi];
    if (!ov || ov.kind === D.V.BOTTOM) continue;
    if (ov.kind === D.V.CONCRETE || ov.kind === D.V.ONE_OF ||
        ov.kind === D.V.INTERVAL || ov.kind === D.V.STR_PATTERN) {
      acc = acc ? D.join(acc, D.concrete(false, 'boolean', loc)) : D.concrete(false, 'boolean', loc);
      continue;
    }
    if (ov.kind === D.V.OBJECT && ov.objId) {
      const cell = D.overlayGet(state.heap, ov.objId);
      if (!cell) return null;
      let matched = false;
      if (targetClasses.size > 0 && Array.isArray(cell.classChain)) {
        for (let k = 0; k < cell.classChain.length; k++) {
          if (targetClasses.has(cell.classChain[k])) { matched = true; break; }
        }
      }
      if (!matched && targetProtos.size > 0) {
        let cur = cell.proto;
        const seen = new Set();
        while (typeof cur === 'string' && !seen.has(cur)) {
          seen.add(cur);
          if (targetProtos.has(cur)) { matched = true; break; }
          const pc = D.overlayGet(state.heap, cur);
          if (!pc) break;
          cur = pc.proto;
        }
      }
      const r = D.concrete(matched, 'boolean', loc);
      acc = acc ? D.join(acc, r) : r;
      continue;
    }
    return null;
  }
  return acc;
}

const GUARANTEED_NON_NULL_TYPES = new Set([
  'Window', 'Document', 'Location', 'Navigator', 'History', 'Console', 'Performance',
  'Crypto', 'Math', 'JSON', 'Reflect', 'String', 'Number', 'Boolean', 'BigInt', 'Symbol',
  'Array', 'Object', 'Function', 'Map', 'Set', 'RegExp', 'Date', 'URL', 'URLSearchParams',
  'Headers', 'Request', 'Response', 'FormData', 'Promise', 'Error',
]);

function isGuaranteedNonNullOpaqueType(typeName) {
  if (!typeName) return false;
  return GUARANTEED_NON_NULL_TYPES.has(typeName) || typeName.startsWith('Global');
}

function markMayThrow(state) {
  return D.setReg(state, '__mayThrow__', D.concrete(true, 'boolean', null));
}

function markDefiniteThrow(ctx, state, errVal, loc) {
  const ev = errVal || D.opaque([], 'Error', loc);
  const prev = D.getReg(state, '__pendingThrown__');
  const next = (prev && prev.kind !== D.V.BOTTOM) ? D.join(prev, ev) : ev;
  state = D.setReg(state, '__pendingThrown__', next);
  state = D.setReg(state, '__definiteThrow__', D.concrete(true, 'boolean', loc));
  ctx._instrThrew = true;
  return state;
}

// Classify nullishness of a member-access receiver for runtime TypeError checks:
// returns 'definite' (always null/undefined), 'may' (nullable opaque/disjunct/top), or null.
function receiverNullishThrowKind(val) {
  if (!val || val.kind === D.V.BOTTOM) return null;
  if (val.kind === D.V.CONCRETE) {
    return (val.value === null || val.value === undefined) ? 'definite' : null;
  }
  if (val.kind === D.V.TOP) return 'may';
  if (val.kind === D.V.OPAQUE) {
    if (isGuaranteedNonNullOpaqueType(val.typeName)) return null;
    return 'may';
  }
  if (val.kind === D.V.ONE_OF && Array.isArray(val.values)) {
    let anyNull = false;
    let allNull = val.values.length > 0;
    for (const v of val.values) {
      if (v === null || v === undefined) anyNull = true;
      else allNull = false;
    }
    if (allNull) return 'definite';
    if (anyNull) return 'may';
    return null;
  }
  if (val.kind === D.V.DISJUNCT && Array.isArray(val.variants)) {
    let anyNull = false;
    let allDef = val.variants.length > 0;
    for (const v of val.variants) {
      const k = receiverNullishThrowKind(v);
      if (k) anyNull = true;
      if (k !== 'definite') allDef = false;
    }
    if (allDef) return 'definite';
    if (anyNull) return 'may';
    return null;
  }
  return null;
}

// ECMA-262 §7.1.1 ToPrimitive(input, preferredType):
//   1. If `input[Symbol.toPrimitive]` is a user callable, invoke it with `hint`.
//   2. Otherwise try user-defined `toString` / `valueOf` in hint order
//      (`['toString','valueOf']` for `'string'`, `['valueOf','toString']` for `'number'|'default'`).
//   3. Built-in fast paths (`URLSearchParams`, `URL`, `Array`, `Error`).
// Zero overhead for non-Object values (immediate return).
async function coerceObjectToPrimitive(ctx, state, instr, val, hint, loc) {
  if (!val || val.kind === D.V.BOTTOM) return { state, value: val };
  if (val.kind === D.V.DISJUNCT && Array.isArray(val.variants)) {
    let anyObj = false;
    for (let i = 0; i < val.variants.length; i++) {
      if (val.variants[i] && val.variants[i].kind === D.V.OBJECT) { anyObj = true; break; }
    }
    if (!anyObj) return { state, value: val };
    let joined = null;
    let curSt = state;
    for (let i = 0; i < val.variants.length; i++) {
      const r = await coerceObjectToPrimitive(ctx, curSt, instr, val.variants[i], hint, loc);
      curSt = r.state;
      if (r.value && r.value.kind !== D.V.BOTTOM) {
        joined = joined ? D.join(joined, r.value) : r.value;
      }
    }
    return { state: curSt, value: joined || val };
  }
  if (val.kind !== D.V.OBJECT || !val.objId) return { state, value: val };
  const cell = D.overlayGet(state.heap, val.objId);
  if (!cell) return { state, value: val };
  if (!ctx._inToPrimitive) ctx._inToPrimitive = new Set();
  const guardKey = val.objId + ':' + hint;
  if (ctx._inToPrimitive.has(guardKey)) return { state, value: val };
  ctx._inToPrimitive.add(guardKey);
  try {
    // 1. Custom `obj[Symbol.toPrimitive](hint)`
    const symFn = propLookupForVariant(ctx, state, val, { propName: '__sym:toPrimitive' }, loc);
    if (symFn && D.disjunctVariants(symFn).some(v => v && (v.kind === D.V.CLOSURE || v.boundCall))) {
      const r = await invokeCalleeValue(
        ctx, state, instr, symFn, val, [D.concrete(hint || 'default', 'string', loc)], loc
      );
      return { state: r.state, value: r.value };
    }
    // 2. Built-in live objects with well-known string coercion
    if (hint !== 'number') {
      if (cell.kind === 'URLSearchParams' || val.typeName === 'URLSearchParams') {
        const ser = serializeUrlSearchParamsValue(state, val, loc);
        if (ser) return { state, value: ser };
      }
      if ((cell.kind === 'URL' || val.typeName === 'URL') && cell.fields && cell.fields.href) {
        return { state, value: cell.fields.href };
      }
      if (val.typeName && ERROR_CTORS.has(val.typeName) && cell.fields) {
        const nm = cell.fields.name && cell.fields.name.kind === D.V.CONCRETE
          ? String(cell.fields.name.value) : val.typeName;
        const mv = cell.fields.message;
        if (mv && mv.kind === D.V.CONCRETE && typeof mv.value === 'string') {
          const s = mv.value ? (nm + ': ' + mv.value) : nm;
          return { state, value: D.withFormula(D.concrete(s, 'string', loc, mv.labels), SMT.mkConst(s)) };
        }
        if (mv && mv.kind === D.V.OPAQUE) {
          return { state, value: D.opaque(mv.assumptionIds || [], 'String', loc, mv.labels) };
        }
      }
    }
    // 3. OrdinaryToPrimitive: try user-defined `toString` / `valueOf` in spec order
    const order = hint === 'string' ? ['toString', 'valueOf'] : ['valueOf', 'toString'];
    for (let oi = 0; oi < order.length; oi++) {
      const mName = order[oi];
      const fnVal = propLookupForVariant(ctx, state, val, { propName: mName }, loc);
      const userClosures = fnVal
        ? D.disjunctVariants(fnVal).filter(v => v && (v.kind === D.V.CLOSURE || v.boundCall))
        : [];
      if (userClosures.length > 0) {
        const callTarget = userClosures.length === 1 ? userClosures[0] : D.disjunct(userClosures, loc);
        const r = await invokeCalleeValue(ctx, state, instr, callTarget, val, [], loc);
        state = r.state;
        const rv = r.value;
        if (rv && rv.kind !== D.V.OBJECT) {
          return { state, value: rv };
        }
      }
    }
    // 4. Built-in Array default coercion (`[a, b] -> "a,b"`)
    if (isArrayCell(val, cell)) {
      const info = inspectArrayCell(cell);
      if (info.exactLen !== null) {
        let allConc = true;
        const parts = [];
        let labels = val.labels || D.EMPTY_LABELS;
        let ids = val.assumptionIds ? val.assumptionIds.slice() : [];
        for (let i = 0; i < info.exactLen; i++) {
          const ev = hasOwn(info.fields, String(i)) ? unwrapPromiseValue(info.fields[String(i)]) : D.concrete(undefined, undefined, loc);
          if (ev && ev.labels && ev.labels.size > 0) labels = mergeLabelSets(labels, ev.labels);
          if (ev && ev.assumptionIds) for (const id of ev.assumptionIds) ids.push(id);
          if (ev && ev.kind === D.V.CONCRETE) {
            parts.push(ev.value == null ? '' : String(ev.value));
          } else {
            allConc = false;
          }
        }
        if (allConc) {
          const joinedStr = parts.join(',');
          let out = D.withFormula(D.concrete(joinedStr, 'string', loc, labels), SMT.mkConst(joinedStr));
          if (ids.length > 0) out = D.withAssumptionIds(out, ids);
          return { state, value: out };
        }
        if (info.exactLen === 1 && hasOwn(info.fields, '0')) {
          return { state, value: info.fields['0'] };
        }
        return { state, value: D.opaque(ids, 'String', loc, labels) };
      }
    }
    return { state, value: val };
  } finally {
    ctx._inToPrimitive.delete(guardKey);
  }
}

// Program-derived threshold widening + state-fingerprint cycle detection for
// user-defined `[Symbol.iterator]` / `[Symbol.asyncIterator]` objects (zero magic caps).
async function materializeCustomIterable(ctx, state, instr, srcVal, isAsyncIter, loc) {
  if (!srcVal || srcVal.kind !== D.V.OBJECT || !srcVal.objId) return null;
  const iterSym = isAsyncIter ? '__sym:asyncIterator' : '__sym:iterator';
  let iterMethod = propLookupForVariant(ctx, state, srcVal, { propName: iterSym }, loc);
  let usingAsync = !!isAsyncIter;
  if ((!iterMethod || iterMethod.kind === D.V.BOTTOM ||
       (iterMethod.kind === D.V.CONCRETE && iterMethod.value == null)) && isAsyncIter) {
    iterMethod = propLookupForVariant(ctx, state, srcVal, { propName: '__sym:iterator' }, loc);
    usingAsync = false;
  }
  if (!iterMethod || iterMethod.kind === D.V.BOTTOM ||
      (iterMethod.kind === D.V.CONCRETE && iterMethod.value == null)) {
    return null;
  }
  const hasCallable = D.disjunctVariants(iterMethod).some(v =>
    v && (v.kind === D.V.CLOSURE || v.boundCall));
  if (!hasCallable) return null;
  if (!ctx._inCustomIter) ctx._inCustomIter = new Set();
  const guardKey = srcVal.objId + ':' + (isAsyncIter ? 'a' : 's');
  if (ctx._inCustomIter.has(guardKey)) return null;
  ctx._inCustomIter.add(guardKey);
  try {
    const itRes = await invokeCalleeValue(ctx, state, instr, iterMethod, srcVal, [], loc);
    state = itRes.state;
    const iterObj = unwrapPromiseValue(itRes.value);
    if (!iterObj || iterObj.kind !== D.V.OBJECT || !iterObj.objId) return null;
    const iterCell = D.overlayGet(state.heap, iterObj.objId);
    if (iterCell && iterCell.kind === 'Generator') {
      const se = collectSetElements(iterCell);
      return { state, items: se.items.slice(), exact: se.exact };
    }
    const nextMethod = propLookupForVariant(ctx, state, iterObj, { propName: 'next' }, loc);
    const nextClosures = nextMethod
      ? D.disjunctVariants(nextMethod).filter(v => v && (v.kind === D.V.CLOSURE || v.boundCall))
      : [];
    if (nextClosures.length === 0) return null;

    // Derive finite numeric threshold bounds solely from constants appearing in
    // `next()`'s IR, the iterator's initial fields, and referenced array lengths.
    let minThresh = 0;
    let maxThresh = 0;
    const observeBound = (n) => {
      if (typeof n === 'number' && Number.isFinite(n)) {
        if (n < minThresh) minThresh = n;
        if (n > maxThresh) maxThresh = n;
      }
    };
    for (let ci = 0; ci < nextClosures.length; ci++) {
      const nc = nextClosures[ci];
      const fn = nc.functionId ? ctx.module.functions.find(f => f.id === nc.functionId) : null;
      if (fn && fn.cfg) {
        for (const [, blk] of fn.cfg.blocks) {
          for (const ins of blk.instructions) {
            if (ins.op === OP.CONST && typeof ins.value === 'number') observeBound(ins.value);
          }
        }
      }
      if (nc.captures) {
        for (const cap of nc.captures) {
          if (!cap || !cap.envCellId) continue;
          const ec = D.overlayGet(state.heap, cap.envCellId);
          const ev = ec && ec.fields ? ec.fields[cap.slotKey] : null;
          if (ev && ev.kind === D.V.CONCRETE && typeof ev.value === 'number') observeBound(ev.value);
          if (ev && ev.kind === D.V.OBJECT && ev.objId) {
            const cc = D.overlayGet(state.heap, ev.objId);
            if (cc && cc.kind === 'ClosureCell' && cc.fields && cc.fields.v) {
              const cv = cc.fields.v;
              if (cv.kind === D.V.CONCRETE && typeof cv.value === 'number') observeBound(cv.value);
              if (cv.kind === D.V.OBJECT && cv.objId) {
                const tc = D.overlayGet(state.heap, cv.objId);
                if (tc && tc.fields && tc.fields.length && tc.fields.length.kind === D.V.CONCRETE) {
                  observeBound(tc.fields.length.value);
                }
              }
            } else if (cc && cc.fields && cc.fields.length && cc.fields.length.kind === D.V.CONCRETE) {
              observeBound(cc.fields.length.value);
            }
          }
        }
      }
    }
    const collectCellBounds = (objRef) => {
      if (!objRef || objRef.kind !== D.V.OBJECT || !objRef.objId) return;
      const c = D.overlayGet(state.heap, objRef.objId);
      if (!c || !c.fields) return;
      for (const k in c.fields) {
        const fv = c.fields[k];
        if (fv && fv.kind === D.V.CONCRETE && typeof fv.value === 'number') observeBound(fv.value);
        if (fv && fv.kind === D.V.OBJECT && fv.objId) {
          const fc = D.overlayGet(state.heap, fv.objId);
          if (fc && fc.fields && fc.fields.length && fc.fields.length.kind === D.V.CONCRETE) {
            observeBound(fc.fields.length.value);
          }
        }
      }
    };
    collectCellBounds(srcVal);
    collectCellBounds(iterObj);

    const snapshotIterState = (st) => {
      const parts = [];
      let outOfBounds = false;
      const checkVal = (v) => {
        if (v && v.kind === D.V.CONCRETE && typeof v.value === 'number' &&
            (v.value > maxThresh + 1 || v.value < minThresh - 1)) {
          outOfBounds = true;
        }
      };
      const ic = D.overlayGet(st.heap, iterObj.objId);
      if (ic && ic.fields) {
        const ks = Object.keys(ic.fields).sort();
        for (let i = 0; i < ks.length; i++) {
          const fv = ic.fields[ks[i]];
          checkVal(fv);
          parts.push('i:' + ks[i] + '=' + (fv ? D.valueFingerprint(fv, true) : ''));
        }
      }
      for (let ci = 0; ci < nextClosures.length; ci++) {
        const nc = nextClosures[ci];
        if (!nc.captures) continue;
        for (const cap of nc.captures) {
          if (!cap || !cap.envCellId) continue;
          const ec = D.overlayGet(st.heap, cap.envCellId);
          const ev = ec && ec.fields ? ec.fields[cap.slotKey] : null;
          if (ev && ev.kind === D.V.OBJECT && ev.objId) {
            const cc = D.overlayGet(st.heap, ev.objId);
            if (cc && cc.kind === 'ClosureCell' && cc.fields && cc.fields.v) {
              checkVal(cc.fields.v);
              parts.push('c:' + cap.slotKey + '=' + D.valueFingerprint(cc.fields.v, true));
            }
          }
        }
      }
      return { sig: parts.join('|'), outOfBounds };
    };

    const items = [];
    let exact = true;
    const seenStepSigs = new Set();
    while (true) {
      const snap = snapshotIterState(state);
      if (seenStepSigs.has(snap.sig) || snap.outOfBounds) {
        exact = false;
        break;
      }
      seenStepSigs.add(snap.sig);
      const stepCall = await invokeCalleeValue(ctx, state, instr, nextMethod, iterObj, [], loc);
      state = stepCall.state;
      let stepObj = stepCall.value;
      if (usingAsync && stepObj && stepObj.rejectionValue) {
        const prevT = D.getReg(state, '__pendingThrown__');
        state = D.setReg(state, '__pendingThrown__',
          (prevT && prevT.kind !== D.V.BOTTOM) ? D.join(prevT, stepObj.rejectionValue) : stepObj.rejectionValue);
      }
      stepObj = unwrapPromiseValue(stepObj);
      if (!stepObj || stepObj.kind !== D.V.OBJECT || !stepObj.objId) {
        exact = false;
        break;
      }
      const doneVal = propLookupForVariant(ctx, state, stepObj, { propName: 'done' }, loc);
      let valVal = propLookupForVariant(ctx, state, stepObj, { propName: 'value' }, loc);
      const doneTruth = D.truthiness(doneVal);
      if (doneTruth === true) {
        break;
      }
      if (usingAsync && valVal && valVal.rejectionValue) {
        const prevT = D.getReg(state, '__pendingThrown__');
        state = D.setReg(state, '__pendingThrown__',
          (prevT && prevT.kind !== D.V.BOTTOM) ? D.join(prevT, valVal.rejectionValue) : valVal.rejectionValue);
      }
      if (usingAsync) valVal = unwrapPromiseValue(valVal);
      if (doneTruth === false) {
        items.push(valVal);
        continue;
      }
      if (valVal && valVal.kind !== D.V.BOTTOM) items.push(valVal);
      exact = false;
      break;
    }
    return { state, items, exact };
  } finally {
    ctx._inCustomIter.delete(guardKey);
  }
}

async function applyBinOp(ctx, state, instr) {
  let left = D.getReg(state, instr.left);
  let right = D.getReg(state, instr.right);
  const loc = instrLoc(ctx, instr);
  const op = instr.operator;
  // A Concrete can hold a non-primitive (a regex literal): `k in /re/`
  // is a legal property test, not the TypeError `k in "str"` is.
  const rhsIsConcreteObject = op === 'in' && right && right.kind === D.V.CONCRETE &&
    right.value !== null && typeof right.value === 'object';
  const throwInfo = rhsIsConcreteObject ? null : binOpThrowInfo(op, left, right);
  if (throwInfo) {
    if (throwInfo.kind === 'definite') {
      state = markDefiniteThrow(ctx, state, D.opaque([], throwInfo.errorType, loc), loc);
      return D.setReg(state, instr.dest, D.bottom());
    }
    state = markMayThrow(state);
  }
  if (op === 'in') {
    if (instr.isWithCheck && right && (right.kind === D.V.OPAQUE || right.kind === D.V.TOP)) {
      return D.setReg(state, instr.dest, D.concrete(false, 'boolean', loc));
    }
    if (!instr.isPrivateIn && right && right.kind === D.V.OBJECT && right.objId) {
      const rCell = D.overlayGet(state.heap, right.objId);
      if (rCell && rCell.kind === 'Proxy' && rCell.fields) {
        if (rCell.fields.__revoked__ && rCell.fields.__revoked__.kind === D.V.CONCRETE && rCell.fields.__revoked__.value === true) {
          state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
          return D.setReg(state, instr.dest, D.bottom());
        }
        const pTarget = rCell.fields.__proxyTarget__;
        const pHandler = rCell.fields.__proxyHandler__;
        const hasTrap = getProxyTrap(state, pHandler, 'has');
        if (hasTrap) {
          const r = await invokeCalleeValue(ctx, state, instr, hasTrap, pHandler, [pTarget, left], loc);
          state = r.state;
          const tr = D.truthiness(r.value);
          const outB = tr !== null
            ? D.withFormula(D.concrete(tr, 'boolean', loc), SMT.mkConst(tr))
            : D.opaque(r.value && r.value.assumptionIds ? r.value.assumptionIds : [], 'Boolean', loc, r.value && r.value.labels);
          return D.setReg(state, instr.dest, outB);
        }
        if (pTarget) right = pTarget;
      }
    }
    if (instr.isPrivateIn && left && left.kind === D.V.CONCRETE && typeof left.value === 'string') {
      // ES2022 `#priv in obj`: checks own private field/method/accessor directly on heap cell.
      const privKey = left.value;
      const rVars = D.disjunctVariants(unwrapPromiseValue(right));
      let acc = null;
      let allKnown = rVars.length > 0;
      for (const rv of rVars) {
        if (rv && rv.kind === D.V.OBJECT && rv.objId) {
          const cell = D.overlayGet(state.heap, rv.objId);
          if (cell && cell.fields) {
            const has = hasOwn(cell.fields, privKey) ||
              hasOwn(cell.fields, GETTER_PREFIX + privKey + ACCESSOR_SUFFIX) ||
              hasOwn(cell.fields, SETTER_PREFIX + privKey + ACCESSOR_SUFFIX);
            const bVal = D.withFormula(D.concrete(has, 'boolean', loc), SMT.mkConst(has));
            acc = acc ? D.join(acc, bVal) : bVal;
            continue;
          }
        }
        allKnown = false;
        break;
      }
      if (allKnown && acc) return D.setReg(state, instr.dest, acc);
    }
    const inRes = evalObjectHasKey(state, right, left, !instr.isPrivateIn, loc, ctx.typeDB);
    if (inRes) return D.setReg(state, instr.dest, inRes);
  }
  if (op === 'instanceof') {
    const ioRes = evalProtoInstanceof(state, left, right, loc);
    if (ioRes) return D.setReg(state, instr.dest, ioRes);
  }
  // ECMA-262 implicit ToPrimitive coercions on Object operands:
  if (op === '+') {
    const hint = instr.isTemplateConcat ? 'string' : 'default';
    if (left && (left.kind === D.V.OBJECT || left.kind === D.V.DISJUNCT)) {
      const lr = await coerceObjectToPrimitive(ctx, state, instr, left, hint, loc);
      state = lr.state; left = lr.value;
    }
    if (right && (right.kind === D.V.OBJECT || right.kind === D.V.DISJUNCT)) {
      const rr = await coerceObjectToPrimitive(ctx, state, instr, right, hint, loc);
      state = rr.state; right = rr.value;
    }
  } else if (op === '-' || op === '*' || op === '/' || op === '%' || op === '**' ||
             op === '&' || op === '|' || op === '^' || op === '<<' || op === '>>' || op === '>>>' ||
             op === '<' || op === '<=' || op === '>' || op === '>=') {
    if (left && (left.kind === D.V.OBJECT || left.kind === D.V.DISJUNCT)) {
      const lr = await coerceObjectToPrimitive(ctx, state, instr, left, 'number', loc);
      state = lr.state; left = lr.value;
    }
    if (right && (right.kind === D.V.OBJECT || right.kind === D.V.DISJUNCT)) {
      const rr = await coerceObjectToPrimitive(ctx, state, instr, right, 'number', loc);
      state = rr.state; right = rr.value;
    }
  } else if (op === '==' || op === '!=') {
    const lIsObj = left && left.kind === D.V.OBJECT;
    const rIsObj = right && right.kind === D.V.OBJECT;
    if (lIsObj && !rIsObj && right && right.kind === D.V.CONCRETE && right.value != null) {
      const lr = await coerceObjectToPrimitive(ctx, state, instr, left, 'default', loc);
      state = lr.state; left = lr.value;
    } else if (rIsObj && !lIsObj && left && left.kind === D.V.CONCRETE && left.value != null) {
      const rr = await coerceObjectToPrimitive(ctx, state, instr, right, 'default', loc);
      state = rr.state; right = rr.value;
    }
  }
  const result = computeBinOp(op, left, right, loc, ctx.typeDB);
  return D.setReg(state, instr.dest, result);
}




// --- UnOp ---------------------------------------------------------------

async function applyUnOp(ctx, state, instr) {
  let operand = D.getReg(state, instr.operand);
  const loc = instrLoc(ctx, instr);
  const op = instr.operator;
  if ((op === '+' || op === '-' || op === '~') &&
      operand && (operand.kind === D.V.OBJECT || operand.kind === D.V.DISJUNCT)) {
    const cr = await coerceObjectToPrimitive(ctx, state, instr, operand, 'number', loc);
    state = cr.state;
    operand = cr.value;
  }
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
          state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
          return D.setReg(state, instr.dest, D.bottom());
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
  if (op === '!' && operand) {
    const tr = D.truthiness(operand);
    if (tr !== null) {
      return D.setReg(state, instr.dest, attachUnOpMeta(D.concrete(!tr, 'boolean', loc, preserveTaint ? opLabels : D.EMPTY_LABELS)));
    }
  }
  if (op === 'typeof' && operand) {
    const typeofSingle = (v) => {
      if (!v) return null;
      if (v.kind === D.V.CONCRETE) return D.concrete(typeof v.value, undefined, loc);
      if (v.kind === D.V.ONE_OF && Array.isArray(v.values) && v.values.length > 0) {
        let acc = null;
        for (let i = 0; i < v.values.length; i++) {
          const t = D.concrete(typeof v.values[i], undefined, loc);
          acc = acc ? D.join(acc, t) : t;
        }
        return acc;
      }
      if (v.kind === D.V.OBJECT) {
        if (v.objId) {
          const oc = D.overlayGet(state.heap, v.objId);
          if (oc && oc.kind === 'Proxy' && oc.fields && oc.fields.__proxyTarget__) {
            return typeofSingle(oc.fields.__proxyTarget__);
          }
        }
        const t = (v.typeName && v.typeName.startsWith('class:')) ? 'function' : 'object';
        return D.concrete(t, undefined, loc);
      }
      if (v.kind === D.V.KEY_LIST) return D.concrete('object', undefined, loc);
      if (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall) {
        return D.concrete('function', undefined, loc);
      }
      if (v.kind === D.V.INTERVAL)    return D.concrete('number', undefined, loc);
      if (v.kind === D.V.STR_PATTERN) return D.concrete('string', undefined, loc);
      if (v.kind === D.V.OPAQUE && v.typeName) {
        const tn = v.typeName;
        if (tn === 'String') return D.concrete('string', undefined, loc);
        if (tn === 'Boolean') return D.concrete('boolean', undefined, loc);
        if (tn === 'Number') return D.concrete('number', undefined, loc);
        if (tn === 'Function') return D.concrete('function', undefined, loc);
        if (tn === 'Symbol') return D.concrete('symbol', undefined, loc);
        if (tn === 'BigInt') return D.concrete('bigint', undefined, loc);
        if (ctx.typeDB && dbType(ctx.typeDB, tn)) {
          const td = dbType(ctx.typeDB, tn);
          const t = (td && (td.call || td.construct)) ? 'function' : 'object';
          return D.concrete(t, undefined, loc);
        }
      }
      return null;
    };
    const vars = D.disjunctVariants(operand);
    let typeofAcc = null;
    let allResolved = vars.length > 0;
    for (let i = 0; i < vars.length; i++) {
      const tv = typeofSingle(vars[i]);
      if (!tv) { allResolved = false; break; }
      typeofAcc = typeofAcc ? D.join(typeofAcc, tv) : tv;
    }
    if (allResolved && typeofAcc) {
      return D.setReg(state, instr.dest, typeofAcc);
    }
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
    const resType = (op === '!') ? 'Boolean'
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
  if (op === '!') {
    return D.setReg(state, instr.dest,
      attachUnOpMeta(D.opaque(opIds, 'Boolean', loc, preserveTaint ? opLabels : D.EMPTY_LABELS)));
  }
  if (op === 'typeof') {
    return D.setReg(state, instr.dest,
      attachUnOpMeta(D.opaque(opIds, 'String', loc, D.EMPTY_LABELS)));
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
  if (instr.isImportMeta) {
    const metaId = siteObjId(ctx, state, instr, 'imeta');
    const urlStr = instr.moduleFile || '';
    const metaFields = Object.freeze({
      url: D.withFormula(D.concrete(urlStr, 'string', loc), SMT.mkConst(urlStr)),
    });
    const metaCell = Object.freeze({
      kind: 'Object', fields: metaFields, typeName: 'ImportMeta', origin: loc,
    });
    state = writeHeapCell(state, metaId, metaCell);
    return D.setReg(state, instr.dest, D.objectRef(metaId, 'ImportMeta', loc));
  }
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
    // opaque value with the TypeDB type but no taint label. Attach
    // the shared global heap cell `'dom:global:window'` to the
    // same-frame global aliases (`window`, `self`, `globalThis`) so
    // UMD exports (`window.$ = jQuery`) and implicit globals share
    // state across scripts just like in a browser.
    const rootVal = D.opaque([], typeName, loc);
    if (typeName === 'Window' &&
        (instr.name === 'window' || instr.name === 'self' || instr.name === 'globalThis')) {
      return D.setReg(state, instr.dest, D.withDomCell(rootVal, 'dom:global:window'));
    }
    return D.setReg(state, instr.dest, rootVal);
  }
  // Check user-assigned global properties stored on the live global
  // window cell (e.g. `window.$ = jQuery`, `globalThis.App = ...`,
  // or sloppy-mode implicit globals `state = 0`).
  const globalStored = domCellRead(state, 'dom:global:window', instr.name);
  if (globalStored) {
    return D.setReg(state, instr.dest, globalStored);
  }
  // Browser global environment is `Window` (which extends `EventTarget`):
  // bare calls to Window methods like `addEventListener`, `postMessage`,
  // `open`, `requestAnimationFrame`, and `queueMicrotask` resolve to the
  // corresponding TypeDB method descriptor.
  if (db && dbType(db, 'Window')) {
    const winMethod = TDB.lookupMethod(db, 'Window', instr.name);
    if (winMethod) {
      return D.setReg(state, instr.dest, D.boundMethod('Window', instr.name, loc));
    }
  }
  // A bare global the TypeDB names as the page's own origin (`origin`,
  // i.e. `window.origin`) is that Window property read.
  const selfOrigins = db && db.originChecks && db.originChecks.selfOrigin;
  if (Array.isArray(selfOrigins) &&
      selfOrigins.some(s => s.type === 'Window' && s.prop === instr.name)) {
    const winProp = propLookupForVariant(ctx, state, D.opaque([], 'Window', loc),
      Object.assign({}, instr, { propName: instr.name }), loc);
    if (winProp) return D.setReg(state, instr.dest, winProp);
  }
  // Truly unknown identifier (or standard JS builtin under a minimal custom TypeDB).
  // Reading an undeclared global may throw ReferenceError at runtime.
  state = markMayThrow(state);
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
  if (instr.isNewTarget) {
    return D.setReg(state, instr.dest, ctx._currentNewTarget || D.concrete(undefined, undefined, loc));
  }
  // If the engine is currently walking a constructor / method
  // body that was entered with an explicit `this` value (see
  // applyNew / applyCall), return that. Otherwise `this` at
  // the top level resolves to the module-level this binding,
  // which in script mode is the global — we model that as an
  // opaque with a soundness assumption.
  if (ctx._currentThisValue) {
    return D.setReg(state, instr.dest, ctx._currentThisValue);
  }
  // Top-level / unbound `this` in browser script mode resolves to `window`.
  return D.setReg(state, instr.dest,
    D.withDomCell(D.opaque([], 'Window', loc), 'dom:global:window'));
}

function markEscapedObjIds(ctx, val) {
  if (!val || !ctx || typeof val !== 'object') return;
  if (val.kind === D.V.OBJECT && val.objId) {
    if (!ctx._escapedObjIds) ctx._escapedObjIds = new Set();
    ctx._escapedObjIds.add(val.objId);
    return;
  }
  if (val.kind === D.V.DISJUNCT && Array.isArray(val.variants)) {
    for (let i = 0; i < val.variants.length; i++) {
      const v = val.variants[i];
      if (v && v.kind === D.V.OBJECT && v.objId) {
        if (!ctx._escapedObjIds) ctx._escapedObjIds = new Set();
        ctx._escapedObjIds.add(v.objId);
      }
    }
  }
}

function stateRegsMentionObjId(state, objId) {
  if (!state || !state.regs) return false;
  for (const [, v] of D.overlayEntries(state.regs)) {
    if (!v) continue;
    if (v.kind === D.V.OBJECT && v.objId === objId) return true;
    if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      for (let i = 0; i < v.variants.length; i++) {
        if (v.variants[i] && v.variants[i].kind === D.V.OBJECT && v.variants[i].objId === objId) return true;
      }
    }
  }
  return false;
}

function markEscapedArgsValue(ctx, val) {
  if (!val || !ctx) return;
  markEscapedObjIds(ctx, val);
  if (val.kind === D.V.OBJECT && val.objId && val.objId.startsWith('O:args:')) {
    if (!ctx._escapedArgsIds) ctx._escapedArgsIds = new Set();
    ctx._escapedArgsIds.add(val.objId);
    return;
  }
  if (val.kind === D.V.DISJUNCT && Array.isArray(val.variants)) {
    for (let i = 0; i < val.variants.length; i++) {
      const v = val.variants[i];
      if (v && v.kind === D.V.OBJECT && v.objId && v.objId.startsWith('O:args:')) {
        if (!ctx._escapedArgsIds) ctx._escapedArgsIds = new Set();
        ctx._escapedArgsIds.add(v.objId);
      }
    }
  }
}

function applyGetArgs(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  if (ctx._currentEffectiveArgs) {
    const objId = siteObjId(ctx, state, instr, 'args');
    const isActive = !!(ctx._activeArgsCount && ctx._activeArgsCount.get(objId) > 0);
    const isEscaped = !!(ctx._escapedArgsIds && ctx._escapedArgsIds.has(objId));
    if (!isActive && !isEscaped) {
      const fields = Object.create(null);
      for (let i = 0; i < ctx._currentEffectiveArgs.length; i++) {
        fields[String(i)] = ctx._currentEffectiveArgs[i];
      }
      fields.length = D.concrete(ctx._currentEffectiveArgs.length, 'number', loc);
      const cell = Object.freeze({
        kind: 'Array',
        fields: Object.freeze(fields),
        typeName: 'Array',
        origin: loc,
      });
      if (!ctx._activeArgsCount) ctx._activeArgsCount = new Map();
      if (!ctx._frameArgsIds) ctx._frameArgsIds = [];
      if (ctx._frameArgsIds.indexOf(objId) === -1) {
        ctx._frameArgsIds.push(objId);
        ctx._activeArgsCount.set(objId, (ctx._activeArgsCount.get(objId) || 0) + 1);
      }
      const nextState = replaceHeapCell(state, objId, cell, false);
      return D.setReg(nextState, instr.dest, D.objectRef(objId, 'Array', loc));
    }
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
  if (!cell || !cell.fields) return state;
  if (cell.frozen || cell.sealed) return state;
  if (!Object.prototype.hasOwnProperty.call(cell.fields, propName)) {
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

async function deletePropWithProxy(ctx, state, instr, objVal, propName, weak, loc) {
  if (!objVal || objVal.kind !== D.V.OBJECT || !objVal.objId) return state;
  const cell = D.overlayGet(state.heap, objVal.objId);
  if (cell && cell.kind === 'Proxy' && cell.fields) {
    if (cell.fields.__revoked__ && cell.fields.__revoked__.kind === D.V.CONCRETE && cell.fields.__revoked__.value === true) {
      return markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
    }
    const pTarget = cell.fields.__proxyTarget__;
    const pHandler = cell.fields.__proxyHandler__;
    const delTrap = getProxyTrap(state, pHandler, 'deleteProperty');
    if (delTrap) {
      const r = await invokeCalleeValue(
        ctx, state, instr, delTrap, pHandler,
        [pTarget, D.concrete(propName, 'string', loc)], loc
      );
      return r.state;
    }
    if (pTarget) return await deletePropWithProxy(ctx, state, instr, pTarget, propName, weak, loc);
    return state;
  }
  return deletePropFromObjectCell(state, objVal, propName, weak, loc);
}

async function applyDeleteProp(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const obj = D.getReg(state, instr.object);
  if (!obj) return state;
  const nullThrow = receiverNullishThrowKind(obj);
  if (nullThrow === 'definite') {
    return markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
  }
  if (nullThrow === 'may') state = markMayThrow(state);
  const variants = D.disjunctVariants(obj);
  const weak = variants.length > 1;
  let nextState = state;
  for (const v of variants) {
    if (v && v.kind === D.V.OBJECT) {
      nextState = await deletePropWithProxy(ctx, nextState, instr, v, instr.propName, weak, loc);
    }
  }
  return nextState;
}

async function applyDeleteIndex(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const obj = D.getReg(state, instr.object);
  let key = D.getReg(state, instr.key);
  if (!obj || !key) return state;
  const nullThrow = receiverNullishThrowKind(obj);
  if (nullThrow === 'definite') {
    return markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
  }
  if (nullThrow === 'may') state = markMayThrow(state);
  if (key.kind === D.V.OBJECT && key.objId) {
    const kr = await coerceObjectToPrimitive(ctx, state, instr, key, 'string', loc);
    state = kr.state;
    if (kr.value) key = kr.value;
  }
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
        nextState = await deletePropWithProxy(ctx, nextState, instr, v, pn, weak, loc);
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
  // `super.method` (both class `extends` and object-literal `{ __proto__, m() { super.x } }`):
  if (instr.superProp) {
    if (instr.superIsProtoObj) {
      // Object-literal `super.prop`: read directly from the prototype object `obj`,
      // invoking any inherited getter with `this = superFallbackThis`.
      const thisVal = instr.superFallbackThis != null ? D.getReg(state, instr.superFallbackThis) : obj;
      const gClosures = accessorClosures(state, obj, GETTER_PREFIX, instr.propName);
      if (gClosures.length > 0) {
        let joined = null;
        let curSt = state;
        for (const fnVal of gClosures) {
          const r = await invokeAccessor(ctx, curSt, fnVal, thisVal, [], loc);
          curSt = r.state;
          joined = joined ? D.join(joined, r.value) : r.value;
        }
        return D.setReg(curSt, instr.dest, joined || D.concrete(undefined, undefined, loc));
      }
      const v = propLookupForVariant(ctx, state, obj, instr, loc);
      return D.setReg(state, instr.dest, v);
    }
    const protoKey = '__proto_' + instr.propName;
    const protoGetterKey = '__proto_' + GETTER_PREFIX + instr.propName + ACCESSOR_SUFFIX;
    let cur = obj;
    const seen = new Set();
    while (cur && cur.kind === D.V.OBJECT && !seen.has(cur.objId)) {
      seen.add(cur.objId);
      const cell = D.overlayGet(state.heap, cur.objId);
      if (cell && cell.fields) {
        if (cell.fields[protoGetterKey] !== undefined) {
          const thisVal = instr.superFallbackThis != null ? D.getReg(state, instr.superFallbackThis) : obj;
          const r = await invokeAccessor(ctx, state, cell.fields[protoGetterKey], thisVal, [], loc);
          return D.setReg(r.state, instr.dest, r.value);
        }
        if (cell.fields[protoKey] !== undefined) {
          return D.setReg(state, instr.dest, cell.fields[protoKey]);
        }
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
  const nullThrow = receiverNullishThrowKind(obj);
  if (nullThrow === 'definite') {
    state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
    return D.setReg(state, instr.dest, D.bottom());
  }
  if (nullThrow === 'may') state = markMayThrow(state);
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
        if (vc.fields.__revoked__ && vc.fields.__revoked__.kind === D.V.CONCRETE && vc.fields.__revoked__.value === true) {
          newState = markDefiniteThrow(ctx, newState, D.opaque([], 'TypeError', loc), loc);
          return D.setReg(newState, instr.dest, D.bottom());
        }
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
// Strictly iterative, cycle-safe prototype chain field lookup on heap cells.
// Returns `{ found: true, value }` when an own property is found on an ancestor
// prototype cell, `{ found: false, endsAtNull: true }` when the chain ends at
// `null` (`Object.create(null)`), or `{ found: false, endsAtNull: false }` when
// it reaches the standard built-in prototype (`Object.prototype` / `Array.prototype`).
function lookupInProtoChain(state, startProto, propName) {
  if (startProto === null) return { found: false, endsAtNull: true };
  if (typeof startProto !== 'string' || !state || !state.heap) {
    return { found: false, endsAtNull: false };
  }
  const visited = new Set();
  let curId = startProto;
  while (typeof curId === 'string' && !visited.has(curId)) {
    visited.add(curId);
    const c = D.overlayGet(state.heap, curId);
    if (!c) break;
    if (c.fields && c.fields[propName] !== undefined) {
      return { found: true, value: c.fields[propName] };
    }
    if (c.proto === null || c.nullProto) {
      return { found: false, endsAtNull: true };
    }
    curId = c.proto;
  }
  return { found: false, endsAtNull: false };
}

function propLookupForVariant(ctx, state, obj, instr, loc) {
  // `super(…)` reads the parent's constructor through the internal
  // `__ctor__` slot. A built-in parent (`class E extends Error`) is its
  // own constructor.
  if (instr.propName === '__ctor__' && obj.kind !== D.V.OBJECT && TDB.builtinNameOf(ctx.typeDB, obj)) {
    return obj;
  }
  if (obj.kind === D.V.KEY_LIST) {
    if (instr.propName === 'length') {
      return D.concrete(obj.keys.length, 'number', loc);
    }
    const idx = Number(instr.propName);
    if (Number.isInteger(idx) && idx >= 0 && idx < obj.keys.length && String(idx) === instr.propName) {
      return D.concrete(obj.keys[idx], 'string', loc);
    }
    return D.concrete(undefined, undefined, loc);
  }
  if (obj.kind === D.V.BOUND_METHOD) {
    const db = ctx.typeDB;
    const userFn = lookupUserBuiltinProto(ctx, state, 'Function', instr.propName);
    if (userFn !== undefined) return userFn;
    if (db && TDB.lookupMethod(db, 'Function', instr.propName)) {
      return D.boundMethod('Function', instr.propName, loc);
    }
    return functionMemberFallback(ctx, obj, instr.propName, loc);
  }
  if (obj.kind === D.V.OBJECT) {
    const cell = D.overlayGet(state.heap, obj.objId);
    if (instr.propName === '__proto__' && cell && !hasOwn(cell.fields, '__proto__')) {
      if (cell.proto === null || cell.nullProto) return D.concrete(null, 'null', loc);
      if (typeof cell.proto === 'string') return D.objectRef(cell.proto, 'Object', loc);
      return D.objectRef('builtin:Object.prototype', 'Object', loc);
    }
    // A member added to a class's prototype object after the class was
    // declared overrides the class-body method copied onto instances.
    const protoCells = classPrototypeCells(state, cell);
    if (protoCells.length > 0 && !(cell.fields && cell.fields[instr.propName] !== undefined &&
        !(cell.nonEnum && cell.nonEnum.has(instr.propName)))) {
      for (let pi = 0; pi < protoCells.length; pi++) {
        const pf = protoCells[pi].fields;
        if (pf && pf[instr.propName] !== undefined) return pf[instr.propName];
      }
    }
    if (cell && cell.fields && cell.fields[instr.propName] !== undefined) {
      return cell.fields[instr.propName];
    }
    // `C.prototype` of a class, and class-body members read through it.
    if (cell && cell.kind === 'Class' && instr.propName === 'prototype') {
      return D.objectRef(obj.objId + CLASS_PROTO_SUFFIX, 'Object', loc);
    }
    const viaClassBody = classBodyMember(state, obj.objId, instr.propName);
    if (viaClassBody !== undefined) return viaClassBody;
    // Walk live `cell.proto` prototype chain (`Object.create(p)`, `new UserCtor()`,
    // `Object.setPrototypeOf(o, p)`) before built-in prototype methods.
    // `builtin:Object.prototype` has `proto: null` (top of the prototype chain),
    // yet its own built-in `Object.prototype.*` methods still resolve via TypeDB.
    let endsAtNullProto = !!(cell && (cell.proto === null || cell.nullProto) && obj.objId !== 'builtin:Object.prototype');
    if (cell && !endsAtNullProto && typeof cell.proto === 'string') {
      const protoHit = lookupInProtoChain(state, cell.proto, instr.propName);
      if (protoHit.found) return protoHit.value;
      if (protoHit.endsAtNull) endsAtNullProto = true;
    }
    // The built-in type whose prototype this object inherits from.
    const db = ctx.typeDB;
    const isClassCell = !!(cell && cell.kind === 'Class');
    const builtinType = isClassCell ? 'Function'
      : ((cell && cell.builtinBase) ? cell.builtinBase
        : (((cell && cell.kind === 'Array') || obj.typeName === 'Array') ? 'Array'
          : ((obj.typeName && dbType(db, obj.typeName)) ? obj.typeName
            : ((cell && cell.kind && cell.kind !== 'object' && dbType(db, cell.kind)) ? cell.kind : 'Object'))));
    if (!endsAtNullProto) {
      const userDef = lookupUserBuiltinProto(ctx, state, builtinType, instr.propName);
      if (userDef !== undefined) return userDef;
    }
    // Static members a class inherits from a built-in parent
    // (`class Q extends Array {}; Q.from(x)`, `class P extends Promise {}; P.resolve(v)`).
    if (isClassCell && !isInternalFieldKey(instr.propName)) {
      const seenCls = new Set([obj.objId]);
      let parent = cell.fields ? cell.fields.__parent__ : null;
      while (parent && parent.kind === D.V.OBJECT && parent.objId && !seenCls.has(parent.objId)) {
        seenCls.add(parent.objId);
        const pc = D.overlayGet(state.heap, parent.objId);
        parent = (pc && pc.fields) ? pc.fields.__parent__ : null;
      }
      if (parent && parent.kind !== D.V.OBJECT && parent.kind !== D.V.BOTTOM &&
          TDB.builtinNameOf(db, parent)) {
        const inherited = propLookupForVariant(ctx, state, parent, instr, loc);
        if (inherited && !inherited.unknownMemberOf &&
            !(inherited.kind === D.V.CONCRETE && inherited.value === undefined)) {
          return inherited;
        }
      }
    }
    // `x[Symbol.iterator]` of a built-in iterable: its default iterator
    // factory (see `handleDefaultIterators`).
    if (instr.propName === '__sym:iterator' && !endsAtNullProto && cell &&
        (cell.kind === 'Array' || cell.kind === 'Arguments' || cell.kind === 'TypedArray' ||
         cell.kind === 'Map' || cell.kind === 'Set' || cell.kind === 'Generator' ||
         cell.kind === 'Iterator' || builtinType === 'Array')) {
      return D.boundMethod(builtinType === 'Object' ? 'Array' : builtinType, DEFAULT_ITERATOR_METHOD,
        loc, obj.labels, obj.assumptionIds);
    }
    // If the heap object carries a known non-plain TypeDB type
    // (e.g. a host instance subclass), consult the TypeDB before
    // falling back to `undefined`.
    if (db && obj.typeName && obj.typeName !== 'Object' && obj.typeName !== 'Array' &&
        dbType(db, obj.typeName)) {
      const desc = TDB.lookupProp(db, obj.typeName, instr.propName);
      if (desc) {
        return propLookupForVariant(ctx, state,
          D.opaque(obj.assumptionIds || [], obj.typeName, loc, obj.labels), instr, loc);
      }
      const mdesc = TDB.lookupMethod(db, obj.typeName, instr.propName);
      if (mdesc) {
        return D.boundMethod(obj.typeName, instr.propName, loc, obj.labels, obj.assumptionIds);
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
    if (cell && cell.fields && cell.fields.__any__ &&
        (cell.kind === 'Array' || cell.kind === 'TypedArray') && /^\d+$/.test(instr.propName)) {
      return cell.fields.__any__;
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
    // Standard prototype method lookup via TypeDB (`Object.prototype.*`,
    // `Array.prototype.*` inheriting from `Object` via `extends`), skipped
    // for null-prototype objects (`Object.create(null)`).
    if (!endsAtNullProto && db) {
      const isArr = !!((cell && cell.kind === 'Array') || obj.typeName === 'Array');
      if (isArr && TDB.lookupMethod(db, 'Array', instr.propName)) {
        const owner = (dbType(db, 'Array') && dbType(db, 'Array').methods &&
          hasOwn(dbType(db, 'Array').methods, instr.propName)) ? 'Array' : 'Object';
        return D.boundMethod(owner, instr.propName, loc, obj.labels, obj.assumptionIds);
      }
      if (TDB.lookupMethod(db, 'Object', instr.propName)) {
        return D.boundMethod('Object', instr.propName, loc, obj.labels, obj.assumptionIds);
      }
      // Members of the built-in base the object inherits from
      // (`class Q extends Array`, class constructors → Function).
      if (builtinType !== 'Object' && builtinType !== 'Array' && builtinType !== obj.typeName) {
        const bdesc = TDB.lookupProp(db, builtinType, instr.propName);
        if (bdesc) {
          return D.opaque(obj.assumptionIds || [], bdesc.readType || null, loc, obj.labels);
        }
        if (TDB.lookupMethod(db, builtinType, instr.propName)) {
          return D.boundMethod(builtinType, instr.propName, loc, obj.labels, obj.assumptionIds);
        }
      }
    }
    if (obj.labels && obj.labels.size > 0) {
      return D.opaque(obj.assumptionIds || [], null, loc, obj.labels);
    }
    if (endsAtNullProto) return D.concrete(undefined, undefined, loc);
    if (instr.propName === 'constructor') {
      // Instance of a user class: the class object itself.
      if (cell && Array.isArray(cell.classChain) && cell.classChain.length > 0) {
        const clsId = cell.classChain[cell.classChain.length - 1];
        const clsCell = D.overlayGet(state.heap, clsId);
        return D.objectRef(clsId, 'class:' + ((clsCell && clsCell.typeName) || 'anon'), loc);
      }
      // Instance of a user constructor function (`cell.proto` is its
      // prototype object): not tracked back to the closure.
      const userMade = !!(cell && typeof cell.proto === 'string' && !cell.proto.startsWith('builtin:'));
      const ctorVal = userMade ? null : builtinCtorValue(ctx, builtinType, loc);
      if (ctorVal) return ctorVal;
      return unknownBuiltinMember(obj, builtinType, instr.propName, loc);
    }
    // Engine-internal keys and symbol slots are tracked exactly.
    if (isInternalFieldKey(instr.propName) || instr.propName.startsWith('__sym:') ||
        instr.propName.startsWith('__proto_')) {
      return D.concrete(undefined, undefined, loc);
    }
    // An element index of an array / typed array. When the array's
    // length is exact, a missing index is a hole. When it is not (the
    // array was built in a loop, filtered by an undecidable predicate,
    // widened), the elements are only known as a set: any index may
    // hold any of them.
    if (cell && (cell.kind === 'Array' || cell.kind === 'TypedArray') && /^\d+$/.test(instr.propName)) {
      const lenV = cell.fields ? cell.fields.length : null;
      const exactLen = !!(lenV && lenV.kind === D.V.CONCRETE && typeof lenV.value === 'number');
      if (cell.fields && (!exactLen || cell.fields.__widened__)) {
        let any = cell.fields.__any__ || null;
        for (const k in cell.fields) {
          if (/^\d+$/.test(k)) any = any ? D.join(any, cell.fields[k]) : cell.fields[k];
        }
        if (any) return D.join(any, D.concrete(undefined, undefined, loc));
      }
      return D.concrete(undefined, undefined, loc);
    }
    // No cell at all: an object the engine never saw initialised
    // (an empty prototype object, a lazily created function cell).
    if (!cell) return D.concrete(undefined, undefined, loc);
    if (isClassCell || isClosedShapeCell(ctx, state, obj, cell)) {
      return D.concrete(undefined, undefined, loc);
    }
    // A built-in instance (Map, Date, Error, DOM object …) or an
    // object with a built-in base: the name has no model, which is
    // not the same as the property being absent.
    return unknownBuiltinMember(obj, builtinType, instr.propName, loc);
  }
  if (obj.kind === D.V.OPAQUE) {
    const db = ctx.typeDB;
    if (obj.boundCall && obj.fnCell) {
      const fnHeapCell = D.overlayGet(state.heap, obj.fnCell);
      if (fnHeapCell && fnHeapCell.fields && fnHeapCell.fields[instr.propName] !== undefined) {
        return fnHeapCell.fields[instr.propName];
      }
    }
    // DOM state channel: a value analyzed code wrote through
    // this same access path wins over the opaque read. The
    // stored value carries its own labels and formula, so taint
    // and symbolic reasoning flow through the DOM unbroken.
    const tracked = domCellRead(state, obj.domCell, instr.propName);
    if (tracked) return tracked;
    const aliasGap = globalVarAliasGap(ctx, obj, instr.propName, loc, false);
    if (aliasGap) return D.opaque([aliasGap.id], null, loc, obj.labels);
    if (obj.refinedProps && hasOwn(obj.refinedProps, instr.propName) &&
        GEN.refinementLive(ctx, obj.refinedProps)) {
      return obj.refinedProps[instr.propName];
    }
    const viaDom = domStateFallbackRead(ctx, state, obj, instr.propName, loc);
    if (viaDom) return viaDom;
    if (db && obj.typeName) {
      if (instr.propName === 'prototype') {
        // `X.prototype` of a built-in constructor is a real heap object
        // analysed code can extend (`String.prototype.fmt = …`).
        const instType = builtinInstanceTypeOfCtor(db, obj);
        if (instType) {
          ctx._builtinProtoTouched = true;
          return D.objectRef(builtinProtoId(instType), instType, loc);
        }
      }
      const userDef = lookupUserBuiltinProto(ctx, state, obj.typeName, instr.propName);
      if (userDef !== undefined) return userDef;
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
        if (desc.source) {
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
              typeName: obj.typeName, prop: instr.propName,
              receiverIds: obj.assumptionIds || null });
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
        if (resultType === 'Symbol' && TDB.builtinNameOf(db, obj) === 'Symbol') {
          v = Object.freeze(Object.assign({}, v, { symbolName: instr.propName }));
        }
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
        const td = dbType(db, obj.typeName);
        const nsName = (td && typeof td.builtinName === 'string') ? td.builtinName : null;
        return D.boundMethod(obj.typeName, instr.propName, loc, obj.labels, obj.assumptionIds, nsName);
      }
      // Callable TypeDB globals (`Object`, `Array`, `String`, `XMLHttpRequest`, etc.)
      // inherit `Function.prototype` methods (`call`, `apply`, `bind`, `toString`).
      const tdCallable = dbType(db, obj.typeName);
      if (tdCallable && (tdCallable.call || tdCallable.construct) && TDB.lookupMethod(db, 'Function', instr.propName)) {
        return D.boundMethod('Function', instr.propName, loc);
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
  const primType = primitiveTypeOfValue(obj);
  if (primType) {
    if (obj.kind === D.V.CONCRETE && typeof obj.value === 'string') {
      if (instr.propName === 'length') {
        return D.concrete(obj.value.length, 'number', loc, obj.labels);
      }
      const idx = Number(instr.propName);
      if (Number.isInteger(idx) && idx >= 0 && String(idx) === instr.propName) {
        return idx < obj.value.length
          ? D.concrete(obj.value[idx], 'string', loc, obj.labels)
          : D.concrete(undefined, undefined, loc);
      }
    }
    if (obj.kind === D.V.CONCRETE && primType === 'RegExp') {
      const reProp = concreteRegExpProp(obj, instr.propName, loc);
      if (reProp) return reProp;
    }
    const userDef = lookupUserBuiltinProto(ctx, state, primType, instr.propName);
    if (userDef !== undefined) return userDef;
    const db = ctx.typeDB;
    if (db) {
      const desc = TDB.lookupProp(db, primType, instr.propName);
      if (desc) {
        return D.opaque(obj.assumptionIds || [], desc.readType || null, loc,
          obj.labels);
      }
      const mdesc = TDB.lookupMethod(db, primType, instr.propName);
      if (mdesc) {
        return D.boundMethod(primType, instr.propName, loc, obj.labels, obj.assumptionIds);
      }
    }
    if (instr.propName === 'constructor') {
      const ctorVal = builtinCtorValue(ctx, primType, loc);
      if (ctorVal) return ctorVal;
    }
    // A string iterates over its code points.
    if (instr.propName === '__sym:iterator' && primType === 'String') {
      return D.boundMethod('String', DEFAULT_ITERATOR_METHOD, loc, obj.labels, obj.assumptionIds);
    }
    // Other engine-internal keys (symbol slots, accessor slots) are
    // never members of a primitive wrapper prototype.
    if (isInternalFieldKey(instr.propName) || instr.propName.startsWith('__sym:')) {
      return D.concrete(undefined, undefined, loc);
    }
    // No model for this name on a built-in prototype: NOT `undefined`.
    return unknownBuiltinMember(obj, primType, instr.propName, loc);
  }
  if (obj.kind === D.V.CONCRETE) {
    // `null` / `undefined` receivers never get here (applyGetProp
    // raises the TypeError); any other concrete has a wrapper type.
    return D.concrete(undefined, undefined, loc);
  }
  // Function-as-object own property lookup (`fn.prop`, `jQuery.ajax`,
  // `fn.prototype`, etc.) via the closure's lazy heap cell `fnCell`.
  if (obj.kind === D.V.CLOSURE && obj.fnCell) {
    const fnHeapCell = D.overlayGet(state.heap, obj.fnCell);
    if (fnHeapCell && fnHeapCell.fields && fnHeapCell.fields[instr.propName] !== undefined) {
      return fnHeapCell.fields[instr.propName];
    }
    if (instr.propName === 'prototype') {
      // Every non-arrow JS function has an own `.prototype` object.
      const protoId = obj.fnCell + ':proto';
      return D.objectRef(protoId, 'Object', loc);
    }
    const userFn = lookupUserBuiltinProto(ctx, state, 'Function', instr.propName);
    if (userFn !== undefined) return userFn;
    const db = ctx.typeDB;
    if (db && TDB.lookupMethod(db, 'Function', instr.propName)) {
      return D.boundMethod('Function', instr.propName, loc);
    }
    return functionMemberFallback(ctx, obj, instr.propName, loc);
  }
  // Mixed OneOf / Top: opaque result.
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
    case 'bigint':  return 'BigInt';
    case 'symbol':  return 'Symbol';
    case 'object':
      // Concrete regex literal / `new RegExp("…")` (see buildConcreteRegExpValue).
      if (v instanceof RegExp || typeof v.pattern === 'string' || v.value instanceof RegExp) return 'RegExp';
      return null;
    default: return null;
  }
}

// Wrapper type of a primitive-valued abstract Value of any lattice
// kind (Concrete, Interval, StrPattern, single-typed OneOf), or null.
function primitiveTypeOfValue(v) {
  if (!v) return null;
  if (v.kind === D.V.CONCRETE) return primitiveWrapperType(v.value);
  if (v.kind === D.V.INTERVAL) return 'Number';
  if (v.kind === D.V.STR_PATTERN) return 'String';
  if (v.kind === D.V.ONE_OF && Array.isArray(v.values) && v.values.length > 0) {
    let t = null;
    for (let i = 0; i < v.values.length; i++) {
      const wt = primitiveWrapperType(v.values[i]);
      if (!wt) return null;
      if (t === null) t = wt;
      else if (t !== wt) return null;
    }
    return t;
  }
  return null;
}

// Exact accessor properties of a concrete RegExp value.
function concreteRegExpProp(obj, propName, loc) {
  const rv = obj.value;
  const src = rv instanceof RegExp ? rv.source
    : (rv && rv.value instanceof RegExp ? rv.value.source : rv.pattern);
  const flags = rv instanceof RegExp ? rv.flags
    : (rv && rv.value instanceof RegExp ? rv.value.flags : (rv.flags || ''));
  if (typeof src !== 'string') return null;
  const mk = (val, type) => {
    let out = D.concrete(val, type, loc, obj.labels);
    if (obj.assumptionIds && obj.assumptionIds.length > 0) out = D.withAssumptionIds(out, obj.assumptionIds);
    return out;
  };
  switch (propName) {
    case 'source':      return mk(src, 'string');
    case 'flags':       return mk(flags, 'string');
    case 'global':      return mk(flags.indexOf('g') !== -1, 'boolean');
    case 'ignoreCase':  return mk(flags.indexOf('i') !== -1, 'boolean');
    case 'multiline':   return mk(flags.indexOf('m') !== -1, 'boolean');
    case 'dotAll':      return mk(flags.indexOf('s') !== -1, 'boolean');
    case 'unicode':     return mk(flags.indexOf('u') !== -1, 'boolean');
    case 'unicodeSets': return mk(flags.indexOf('v') !== -1, 'boolean');
    case 'sticky':      return mk(flags.indexOf('y') !== -1, 'boolean');
    case 'hasIndices':  return mk(flags.indexOf('d') !== -1, 'boolean');
    default: return null;
  }
}

// The constructor global of a built-in instance type (`"".constructor`
// is `String`), resolved through the TypeDB roots.
function builtinCtorValue(ctx, instanceType, loc) {
  const db = ctx.typeDB;
  const rootType = dbRoot(db, instanceType);
  if (rootType && dbType(db, rootType)) return D.opaque([], rootType, loc);
  return null;
}

// Members every function object has beyond its own properties and
// the TypeDB's `Function` methods. `Function.prototype` is a closed,
// spec-frozen set, so an unknown name here really is `undefined`.
function functionMemberFallback(ctx, obj, propName, loc) {
  const db = ctx.typeDB;
  if (db) {
    const desc = TDB.lookupProp(db, 'Function', propName);
    if (desc) return D.opaque(obj.assumptionIds || [], desc.readType || null, loc, obj.labels);
  }
  if (propName === 'constructor') {
    const ctorVal = builtinCtorValue(ctx, 'Function', loc);
    if (ctorVal) return ctorVal;
  }
  return D.concrete(undefined, undefined, loc);
}

// --- Built-in prototypes: user extensions and unmodelled members ------------
//
// The TypeDB is the engine's knowledge of what built-in prototypes
// contain, and that knowledge is partial by construction: the
// platform grows, and nobody lists every member. So a name the
// TypeDB does not know on a BUILT-IN receiver (a primitive, an
// Array, a Map, a DOM node …) is not evidence that the property is
// absent. Treating it as `undefined` made `(1.5).toFixed(2)` a
// TypeError and silently discarded the rest of the program.
//
// The rule, applied by `propLookupForVariant`:
//
//   1. A property analysed code installed on the built-in prototype
//      (`Array.prototype.last = function () {…}`) is found first.
//   2. A TypeDB descriptor is used when there is one.
//   3. Otherwise the result is an Opaque "unknown built-in member"
//      that keeps the receiver's labels. Calling it is an ordinary
//      unresolved call (`opaque-call`, soundness) whose result keeps
//      receiver and argument labels.
//
// Only objects whose whole shape the engine tracks — plain user
// objects and closures, whose only built-in ancestors are
// `Object.prototype` / `Function.prototype` — answer `undefined`
// for a name nobody defined.

function builtinProtoId(typeName) {
  return 'builtin:' + typeName + '.prototype';
}

// Instance type → the chain of built-in prototypes it inherits from:
// the type itself, its TypeDB `extends` ancestors, then `Object`.
function builtinProtoChain(db, typeName) {
  const chain = [];
  const seen = new Set();
  let cur = typeName;
  while (typeof cur === 'string' && cur && !seen.has(cur)) {
    seen.add(cur);
    chain.push(cur);
    const td = dbType(db, cur);
    cur = (td && typeof td.extends === 'string') ? td.extends : null;
  }
  if (!seen.has('Object')) chain.push('Object');
  return chain;
}

// `X.prototype` for a TypeDB constructor / interface global: the
// instance type is what `new X()` returns, else the declared
// `builtinName`.
function builtinInstanceTypeOfCtor(db, ctorVal) {
  if (!db || !ctorVal || !ctorVal.typeName) return null;
  const td = dbType(db, ctorVal.typeName);
  if (!td) return null;
  if (td.construct && typeof td.construct.returnType === 'string') return td.construct.returnType;
  if (td.call && typeof td.call.returnType === 'string' && typeof td.builtinName === 'string') {
    return td.call.returnType;
  }
  if (typeof td.builtinName === 'string' && (td.construct || td.call)) return td.builtinName;
  return null;
}

// A property that analysed code defined on a built-in prototype the
// receiver inherits from. Returns the stored Value or undefined.
// Gated on `ctx._builtinProtoTouched`, which is set the first time
// the program evaluates any `X.prototype` of a built-in.
function lookupUserBuiltinProto(ctx, state, typeName, propName) {
  if (!ctx || !ctx._builtinProtoTouched || !typeName || !state || !state.heap) return undefined;
  const chain = builtinProtoChain(ctx.typeDB, typeName);
  for (let i = 0; i < chain.length; i++) {
    const cell = D.overlayGet(state.heap, builtinProtoId(chain[i]));
    if (cell && cell.fields && cell.fields[propName] !== undefined) return cell.fields[propName];
  }
  return undefined;
}

// Opaque stand-in for a member of a built-in the TypeDB has no
// descriptor for. Keeps the receiver's labels so a derived value
// (`re.source`, `n.toFixed(2)`) stays tainted.
function unknownBuiltinMember(obj, ownerType, propName, loc) {
  return Object.freeze(Object.assign(
    {},
    D.opaque(obj.assumptionIds || [], null, loc, obj.labels),
    { unknownMemberOf: ownerType || null, unknownMemberName: propName }
  ));
}

// Does the engine know the complete shape of this heap object? True
// for plain objects, class instances and class constructors whose
// prototype chain it tracks cell by cell; false as soon as a
// built-in other than Object.prototype / Function.prototype, or a
// value it cannot see into, is involved.
function isClosedShapeCell(ctx, state, obj, cell) {
  if (!cell || !cell.fields) return false;
  if (cell.kind !== 'Object' && cell.kind !== 'object') return false;
  // A TypeDB type name other than Object means a built-in instance
  // (Error, Event, …); user constructor / class names are not in the DB.
  if (obj.typeName && obj.typeName !== 'Object' && dbType(ctx.typeDB, obj.typeName)) return false;
  if (cell.typeName && cell.typeName !== 'Object' && cell.typeName !== obj.typeName &&
      dbType(ctx.typeDB, cell.typeName)) {
    return false;
  }
  if (cell.fields.__opaqueSource__ || cell.fields.__any__ || cell.fields.__urlParamsBacked__) return false;
  if (cell.builtinBase) return false;
  if (obj.labels && obj.labels.size > 0) return false;
  const seen = new Set();
  let cur = cell.proto;
  while (typeof cur === 'string' && !seen.has(cur)) {
    seen.add(cur);
    if (cur.startsWith('builtin:')) {
      return cur === 'builtin:Object.prototype' || cur === 'builtin:Function.prototype';
    }
    const pc = D.overlayGet(state.heap, cur);
    if (!pc) return true;
    if (pc.builtinBase || (pc.fields && (pc.fields.__opaqueSource__ || pc.fields.__any__))) return false;
    cur = pc.proto;
  }
  return true;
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
  let key = D.getReg(state, instr.key);
  if (key && key.kind === D.V.OBJECT && key.objId) {
    const kr = await coerceObjectToPrimitive(ctx, state, instr, key, 'string', loc);
    state = kr.state;
    if (kr.value && kr.value !== key) key = kr.value;
  }
  if (instr.superProp && key) {
    const keyCands = (key.kind === D.V.OPAQUE && key.typeName === 'Symbol')
      ? ['__sym:' + (key.symbolName || 'any')]
      : extractStringCandidates(key);
    if (keyCands.length > 0) {
      let joined = null;
      let curSt = state;
      for (const ks of keyCands) {
        const subInstr = {
          op: OP.GET_PROP,
          dest: instr.dest,
          object: instr.object,
          propName: ks,
          superProp: true,
          superFallbackThis: instr.superFallbackThis,
          superIsProtoObj: instr.superIsProtoObj,
          _id: instr._id,
        };
        curSt = await applyGetProp(ctx, curSt, subInstr);
        const v = D.getReg(curSt, instr.dest);
        if (v && v.kind !== D.V.BOTTOM) joined = joined ? D.join(joined, v) : v;
      }
      return D.setReg(curSt, instr.dest, joined || D.concrete(undefined, undefined, loc));
    }
  }
  const keyIsPromiseMethod = key && key.kind === D.V.CONCRETE &&
    typeof key.value === 'string' && PROMISE_METHODS.has(key.value);
  if (obj && !keyIsPromiseMethod) {
    obj = unwrapPromiseValue(obj);
  }
  const nullThrow = receiverNullishThrowKind(obj);
  if (nullThrow === 'definite') {
    state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
    return D.setReg(state, instr.dest, D.bottom());
  }
  if (nullThrow === 'may') state = markMayThrow(state);
  if (obj && obj.kind === D.V.DISJUNCT) {
    const nonNullish = obj.variants.filter(
      v => !(v && v.kind === D.V.CONCRETE && (v.value === null || v.value === undefined))
    );
    const iterVariants = nonNullish.length > 0 ? nonNullish : obj.variants;
    let joined = null;
    let newState = state;
    for (const variant of iterVariants) {
      newState = await indexLookupForVariant(ctx, newState, variant, instr, loc, key);
      const v = D.getReg(newState, instr.dest);
      if (v && v.kind !== D.V.BOTTOM) {
        joined = joined ? D.join(joined, v) : v;
      }
    }
    return D.setReg(newState, instr.dest, joined || D.bottom());
  }
  return await indexLookupForVariant(ctx, state, obj, instr, loc, key);
}

// Resolve a computed index read against a single (non-disjunct)
// receiver. Writes the result into `instr.dest` and returns the
// new state, so the caller can join across variants.
async function indexLookupForVariant(ctx, state, obj, instr, loc, resolvedKey) {
  const key = resolvedKey !== undefined ? resolvedKey : D.getReg(state, instr.key);

  // First-class immutable for-in key list (`CAST('forInKeys', obj)`).
  if (obj && obj.kind === D.V.KEY_LIST) {
    const kl = obj.keys;
    if (key && key.kind === D.V.CONCRETE) {
      const idx = Number(key.value);
      if (Number.isInteger(idx) && idx >= 0 && idx < kl.length) {
        return D.setReg(state, instr.dest, D.concrete(kl[idx], 'string', loc));
      }
      return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
    }
    if (kl.length === 0) {
      return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
    }
    if (kl.length === 1) {
      return D.setReg(state, instr.dest, D.concrete(kl[0], 'string', loc));
    }
    return D.setReg(state, instr.dest, D.oneOf(kl, 'string', loc));
  }

  // Proxy computed index access (`proxy[k]`): invoke `handler.get` trap if
  // present, otherwise forward to `__proxyTarget__`.
  if (obj && obj.kind === D.V.OBJECT && obj.objId) {
    const pCell = D.overlayGet(state.heap, obj.objId);
    if (pCell && pCell.kind === 'Proxy' && pCell.fields) {
      if (pCell.fields.__revoked__ && pCell.fields.__revoked__.kind === D.V.CONCRETE && pCell.fields.__revoked__.value === true) {
        state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
        return D.setReg(state, instr.dest, D.bottom());
      }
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
        return await indexLookupForVariant(ctx, state, pTarget, instr, loc, key);
      }
    }
  }

  // Case 1: concrete heap object, concrete scalar key (or well-known Symbol key).
  // Honour getters before falling back to direct field lookup.
  if (obj && obj.kind === D.V.OBJECT && key &&
      (key.kind === D.V.CONCRETE || (key.kind === D.V.OPAQUE && key.typeName === 'Symbol'))) {
    const keyStr = key.kind === D.V.CONCRETE
      ? String(key.value)
      : ('__sym:' + (key.symbolName || 'any'));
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
    const v = propLookupForVariant(ctx, state, obj, {
      object: instr.object, propName: keyStr, dest: instr.dest,
    }, loc);
    return D.setReg(state, instr.dest, v);
  }

  // Case 1b: Closure or bound-function own-property computed lookup (`fn[k]`).
  if (obj && (obj.kind === D.V.CLOSURE || obj.boundCall) && obj.fnCell && key && key.kind === D.V.CONCRETE) {
    const keyStr = String(key.value);
    const cell = D.overlayGet(state.heap, obj.fnCell);
    if (cell && cell.fields && cell.fields[keyStr] !== undefined) {
      return D.setReg(state, instr.dest, cell.fields[keyStr]);
    }
    if (keyStr === 'prototype') {
      return D.setReg(state, instr.dest, D.objectRef(obj.fnCell + ':proto', 'Object', loc));
    }
    // `fn["call"]`, `fn["length"]`, … resolve exactly like the dotted form.
    const v = propLookupForVariant(ctx, state, obj, {
      object: instr.object, propName: keyStr, dest: instr.dest,
    }, loc);
    return D.setReg(state, instr.dest, v);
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
      const lookup = (keyStr) => propLookupForVariant(ctx, state, obj, {
        object: instr.object, propName: keyStr, dest: instr.dest,
      }, loc);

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
        if (k !== '__opaqueSource__' && k !== '__any__' && isInternalFieldKey(k)) continue;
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
      // Empty array / plain object cell with no data fields and no custom
      // prototype: reading an arbitrary index yields `undefined` (matching
      // the non-empty case above where known fields union with `undefined`).
      if ((isArrayCell || ((cell.kind === 'Object' || cell.kind === 'object') && !cell.proto)) &&
          !(obj.labels && obj.labels.size > 0)) {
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

// --- Callable resolution ---------------------------------------------------
//
// Every place the platform accepts "a function to call later"
// (event listeners, `on*` handlers, timers, observers, promise
// reactions, callbacks handed to unanalysed code) goes through
// `resolveCallableTargets`, so they all agree on what counts as
// callable:
//
//   * a closure;
//   * a `.bind()` result — unwrapped to its target with the bound
//     `this` and the bound leading arguments;
//   * an EventListener object (`{ handleEvent(e) {…} }`) where the
//     API takes one — the method, with the object as `this`;
//   * a promise resolver / rejecter (`setTimeout(resolve, 10)`);
//   * a Disjunct of the above — each variant.
//
// Each target is `{ closure | native, thisValue, boundArgs, hasBoundThis }`.
// `unknown` is true when some variant may be a function the engine
// cannot see into (an untyped Opaque, a value from unanalysed
// code): the caller reports that the callback body is unanalysed.
function resolveCallableTargets(ctx, state, value, loc, opts) {
  const targets = [];
  let unknown = false;
  const acceptListenerObject = !!(opts && opts.listenerObject);
  const seenObjs = new Set();
  const work = [{ v: value, thisValue: null, boundArgs: [], hasBoundThis: false }];
  while (work.length > 0) {
    const item = work.pop();
    let v = item.v;
    if (!v || v.kind === D.V.BOTTOM) continue;
    if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      for (let i = v.variants.length - 1; i >= 0; i--) {
        work.push({ v: v.variants[i], thisValue: item.thisValue, boundArgs: item.boundArgs, hasBoundThis: item.hasBoundThis });
      }
      continue;
    }
    let thisValue = item.thisValue;
    let boundArgs = item.boundArgs;
    let hasBoundThis = item.hasBoundThis;
    if (v.boundCall) {
      const b = unwrapBoundCall(v, null, []);
      // A bound function ignores the `this` it is called with.
      thisValue = b.thisValue;
      hasBoundThis = true;
      boundArgs = (b.args || []).concat(boundArgs);
      v = b.callee;
      if (!v) continue;
      if (v.kind === D.V.DISJUNCT) {
        work.push({ v, thisValue, boundArgs, hasBoundThis });
        continue;
      }
    }
    if (v.kind === D.V.CLOSURE && v.functionId) {
      targets.push({ closure: v, native: null, thisValue, boundArgs, hasBoundThis });
      continue;
    }
    if (v._promiseResolveToken || v._promiseRejectToken) {
      targets.push({ closure: null, native: v, thisValue, boundArgs, hasBoundThis });
      continue;
    }
    if (v.kind === D.V.BOUND_METHOD) continue;          // native method: nothing to walk
    if (v.kind === D.V.CONCRETE || v.kind === D.V.ONE_OF || v.kind === D.V.INTERVAL ||
        v.kind === D.V.STR_PATTERN || v.kind === D.V.KEY_LIST) {
      continue;                                          // not a function
    }
    if (v.kind === D.V.OBJECT && v.objId) {
      const cell = D.overlayGet(state.heap, v.objId);
      if (cell && cell.kind === 'Proxy' && cell.fields && cell.fields.__proxyTarget__) {
        if (!seenObjs.has(v.objId)) {
          seenObjs.add(v.objId);
          work.push({ v: cell.fields.__proxyTarget__, thisValue, boundArgs, hasBoundThis });
        }
        continue;
      }
      if (acceptListenerObject && !seenObjs.has(v.objId)) {
        seenObjs.add(v.objId);
        const he = propLookupForVariant(ctx, state, v, { propName: 'handleEvent' }, loc);
        if (he && he.kind !== D.V.BOTTOM && !(he.kind === D.V.CONCRETE && he.value == null)) {
          work.push({ v: he, thisValue: v, boundArgs: [], hasBoundThis: true });
        }
      }
      continue;
    }
    if (v.kind === D.V.OPAQUE) {
      // A typed platform value that is not a function type is not callable.
      const td = v.typeName ? dbType(ctx.typeDB, v.typeName) : null;
      if (td && !td.call && !td.construct) continue;
      if (td && (td.call || td.construct)) continue;    // native callable: nothing to walk
      if (v.typeName && v.typeName !== 'Function' && v.typeName !== 'Object') continue;
      unknown = true;
      continue;
    }
    if (v.kind === D.V.TOP) unknown = true;
  }
  return { targets, unknown };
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
  // `el.onclick = f` calls `f` with `this` = `el`. Bound functions
  // and promise resolvers are callable handlers too; an EventListener
  // object is NOT (an `on*` property ignores non-callables).
  const resolvedCb = resolveCallableTargets(ctx, state, val, loc, { listenerObject: false });
  if (resolvedCb.targets.length === 0) {
    if (resolvedCb.unknown && targetTypeName && isDomMutationType(ctx, targetTypeName)) {
      ctx.assumptions.raise(
        REASONS.OPAQUE_CALL,
        'handler assigned to `' + targetTypeName + '.' + propName +
          '` is not a function the analysis can resolve — its body is not analysed',
        loc
      );
    }
    return false;
  }
  const db = ctx.typeDB;
  const evName = propName.slice(2).toLowerCase();
  const mapped = dbEvent(db, evName);
  let firstParamType = (mapped && dbType(db, mapped)) ? mapped : null;
  if (!firstParamType && targetTypeName) {
    firstParamType = defaultEventTypeFor(db, targetTypeName, evName);
  }
  const handlerContext = {
    event: evName,
    registrationSite: loc,
    calleeName: (targetTypeName ? targetTypeName + '.' : '') + propName,
  };
  const chanInfo = evName === 'message' ? channelKeyForTarget(state, targetVal) : null;
  // The global object's handlers (`window.onmessage = f`, bare
  // `onmessage = f`) run with `this` = window, which is the default.
  const targetIsGlobal = !!(targetVal && targetVal.domCell === 'dom:global:window');
  const platformThis = (targetVal && !targetIsGlobal) ? targetVal : null;
  for (const target of resolvedCb.targets) {
    const callOpts = {
      native: target.native,
      thisValue: target.hasBoundThis ? target.thisValue : platformThis,
      boundArgs: target.boundArgs,
      eventTarget: targetVal || null,
    };
    if (chanInfo && target.closure) {
      await registerChannelListener(ctx, state, chanInfo, target.closure, loc, null, callOpts.thisValue || targetVal);
    }
    await walkCallback(ctx, state, target.closure, loc, firstParamType, handlerContext, null, null, false, callOpts);
  }
  return true;
}

// Shared property-write engine used by both `applySetProp` and
// `applySetIndex` (when the index key is concrete or OneOf).
// --- Sinks take strings ------------------------------------------------------
//
// A DOM sink stringifies what it is given: `el.innerHTML = obj` runs
// `obj.toString()`, `el.innerHTML = [a, b]` joins the array,
// `a.href = new URL(u)` uses its `href`. The value that reaches the
// sink — and that sink classification must look at — is the result of
// that conversion (ECMA-262 ToString → ToPrimitive, hint "string"),
// user `toString` / `valueOf` / `Symbol.toPrimitive` included.
async function coerceForStringSink(ctx, state, val, loc) {
  if (!val || !D.disjunctVariants(val).some(v => v && v.kind === D.V.OBJECT && v.objId)) {
    return { state, value: val };
  }
  const r = await coerceObjectToPrimitive(ctx, state, implicitCallInstr(ctx, 'tostr'), val, 'string', loc);
  return { state: r.state, value: (r.value && r.value.kind !== D.V.BOTTOM) ? r.value : val };
}

// Arguments of a call that the callee's TypeDB descriptor marks as
// sinks, converted as the callee will convert them.
async function coerceSinkArgs(ctx, state, instr, callee, thisValue, args, loc) {
  if (!ctx.typeDB || !args || args.length === 0) return { state, args };
  if (!args.some(a => a && D.disjunctVariants(a).some(v => v && v.kind === D.V.OBJECT && v.objId))) {
    return { state, args };
  }
  let out = null;
  for (const tv of (thisValue ? D.disjunctVariants(thisValue) : [null])) {
    const resolved = resolveCallDescriptor(ctx.typeDB, instr, callee, tv, false);
    const desc = resolved && resolved.desc;
    if (!desc || (desc.effect && desc.effect.kind === 'code-eval' && desc.effect.form === 'eval')) continue;
    // `setAttribute(name, value)`-style writers stringify the value too
    // (whether it is a sink depends on the attribute name).
    const stateValueArg = desc.domStateWrite ? desc.domStateWrite.valueArg : -1;
    for (let i = 0; i < args.length; i++) {
      const ad = (Array.isArray(desc.args) && desc.args[i]) ? desc.args[i] : (desc.restSink || null);
      if (i !== stateValueArg && (!ad || !ad.sink)) continue;
      const r = await coerceForStringSink(ctx, state, (out || args)[i], loc);
      state = r.state;
      if (r.value !== (out || args)[i]) {
        if (!out) out = args.slice();
        out[i] = r.value;
      }
    }
  }
  return { state, args: out || args };
}

async function writePropCore(ctx, state, obj, propName, val, loc, forceWeak) {
  markEscapedArgsValue(ctx, val);
  obj = unwrapPromiseValue(obj);
  const variants = D.disjunctVariants(obj);
  const useWeak = !!forceWeak || variants.length > 1;
  // A host object's sink property receives the string form of the value.
  if (typeof propName === 'string' && ctx.typeDB && TDB.propIsEverASink(ctx.typeDB, propName) &&
      variants.some(v => v && v.kind === D.V.OPAQUE && v.typeName)) {
    const coerced = await coerceForStringSink(ctx, state, val, loc);
    state = coerced.state;
    val = coerced.value;
  }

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
  // Tainted DOM state is also pooled, for reads that reach it by
  // another route (see "DOM state reached by another route").
  for (const variant of variants) {
    if (isDomStateHolder(ctx, variant)) {
      state = domPoolWrite(ctx, state, domPoolKindOfProp(variant, propName, false), val);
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
        if (cell.fields.__revoked__ && cell.fields.__revoked__.kind === D.V.CONCRETE && cell.fields.__revoked__.value === true) {
          return markDefiniteThrow(ctx, newState, D.opaque([], 'TypeError', loc), loc);
        }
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
      // Honour Object.freeze / writable:false / Object.preventExtensions on own writes.
      if (cell && !isInternalFieldKey(propName)) {
        const isExistingOwn = !!(cell.fields && hasOwn(cell.fields, propName));
        if (cell.frozen ||
            (cell.nonWritable && cell.nonWritable.has(propName)) ||
            (cell.nonExtensible && !isExistingOwn)) {
          newState = markMayThrow(newState);
          continue;
        }
      }
      const oldVal = (cell && cell.fields) ? cell.fields[propName] : undefined;
      const writeVal = (useWeak && oldVal !== undefined) ? D.join(oldVal, val) : val;
      newState = writeHeapField(newState, variant.objId, propName, writeVal);
      if (propName === '__parent__' && cell && cell.kind === 'Class' &&
          writeVal && writeVal.kind === D.V.OBJECT && writeVal.objId) {
        const clsNow = D.overlayGet(newState.heap, variant.objId);
        if (clsNow) {
          newState = writeHeapCell(newState, variant.objId, Object.freeze(Object.assign({}, clsNow, {
            proto: writeVal.objId,
          })));
        }
      }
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
        // `arr.length = n` truncates: elements at index >= n cease to
        // exist. Unknown `n` (or a weak update) makes every affected
        // element "maybe gone" rather than leaving it definitely there.
        if (propName === 'length') {
          const curCell = D.overlayGet(newState.heap, variant.objId);
          const nv = unwrapPromiseValue(val);
          const exactN = (nv && nv.kind === D.V.CONCRETE && typeof nv.value === 'number' &&
            Number.isInteger(nv.value) && nv.value >= 0) ? nv.value : null;
          if (curCell && curCell.fields) {
            let nf = null;
            for (const k in curCell.fields) {
              const n = Number(k);
              if (!Number.isInteger(n) || n < 0 || String(n) !== k) continue;
              if (exactN !== null && n < exactN) continue;
              if (!nf) nf = Object.assign(Object.create(null), curCell.fields);
              if (exactN !== null && !useWeak) delete nf[k];
              else nf[k] = D.join(curCell.fields[k], D.concrete(undefined, undefined, loc));
            }
            if (nf) {
              newState = replaceHeapCell(newState, variant.objId, Object.freeze(Object.assign({}, curCell, {
                fields: Object.freeze(nf),
              })), false);
            }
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
    } else if (variant && (variant.kind === D.V.CLOSURE || variant.boundCall) && variant.fnCell) {
      const cell = D.overlayGet(newState.heap, variant.fnCell);
      const oldVal = (cell && cell.fields) ? cell.fields[propName] : undefined;
      const writeVal = (useWeak && oldVal !== undefined) ? D.join(oldVal, val) : val;
      newState = writeHeapField(newState, variant.fnCell, propName, writeVal);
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
          if (vLabels.size > 0) {
            htmlEscVal = D.withSanitizedFor(htmlEscVal, TF.textSerializationFacts(TF.factsOfValue(val)));
          }
          const oldIh = (cell && cell.fields) ? cell.fields.innerHTML : undefined;
          const nextIh = (useWeak && oldIh !== undefined) ? D.join(oldIh, htmlEscVal) : htmlEscVal;
          newState = writeHeapField(newState, variant.domCell, 'innerHTML', nextIh);
        }
      } else if (!registeredOnHandler) {
        const he = ctx.assumptions.raise(
          REASONS.HEAP_ESCAPE,
          'property write on opaque object — mutation not tracked',
          loc,
          { affects: propName, chain: variant.assumptionIds }
        );
        // Tainted data stored on an object of unknown origin (not a
        // platform type the TypeDB describes) has left the analysed code.
        if (!variant.typeName || !dbType(ctx.typeDB, variant.typeName)) {
          recordTaintEscape(ctx, newState, loc, {
            value: val, role: 'property', argIndex: null,
            callee: (variant.globalName || '<expr>') + '.' + propName,
            reason: REASONS.HEAP_ESCAPE, assumptionId: he.id,
          });
        }
      }
    }
  }
  return newState;
}

async function applySetProp(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const obj = D.getReg(state, instr.object);
  const val = D.getReg(state, instr.value);
  const nullThrow = receiverNullishThrowKind(obj);
  if (nullThrow === 'definite') {
    return markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
  }
  if (nullThrow === 'may') state = markMayThrow(state);
  for (const ov of D.disjunctVariants(obj)) globalVarAliasGap(ctx, ov, instr.propName, loc, true);
  return await writePropCore(ctx, state, obj, instr.propName, val, loc, false);
}

// A top-level `var` / function declaration IS a property of the global
// object. The spellings the IR can see (`window.g`, `self.g`,
// `globalThis["g"]`, top-level `this.g`) are lowered as the variable
// itself (see global-alias.js). One that reaches the engine as a
// property access went through a route it could not: an alias
// (`var w = window; w.g`), a shadowed name. The variable and the
// property are then tracked separately, which can miss a flow — say so.
function globalVarAliasGap(ctx, obj, propName, loc, isWrite) {
  const names = ctx.module && ctx.module._globalVarNames;
  if (!names || !obj || obj.domCell !== 'dom:global:window' || typeof propName !== 'string') return null;
  if (!names.has(propName)) return null;
  return ctx.assumptions.raise(
    REASONS.UNIMPLEMENTED,
    'top-level variable `' + propName + '` is ' + (isWrite ? 'written' : 'read') +
      ' as a property of the global object through an alias — the property and the variable are tracked separately',
    loc
  );
}




// --- Wave 12b: trace-enrichment recorders -------------------------------
//
// Every observation the consumers need flows into a
// dedicated trace field. Consumers read these arrays via the
// query.* functions. Records are generic and consumer-
// agnostic: a single record can serve multiple consumers.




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
        // Definitely-fulfilled Promise (e.g. `Promise.resolve(x)`) cannot reject.
        if (tv && tv.typeName === 'Promise' && tv.resolutionValue && !tv.rejectionValue && !tv._promiseBox) {
          continue;
        }
        cbParamVal = (tv && tv.rejectionValue) ? tv.rejectionValue : null;
        cbParamType = (cbParamVal && cbParamVal.typeName) ? cbParamVal.typeName : null;
      } else if (tv && tv.typeName === 'Promise' && tv.rejectionValue && !tv.resolutionValue && !tv._promiseBox &&
                 instr.methodName === 'then' && idx === 0) {
        // Definitely-rejected Promise (e.g. `Promise.reject(e)`) cannot fulfill.
        continue;
      }
      // Typed iterable callback (`NodeList.forEach(el => ...)`):
      // prefer the receiver's selector-narrowed `innerType` before
      // falling back to generic `iteratesType` (e.g. `HTMLElement`).
      if (!cbParamType && desc.args && desc.args[idx] &&
          desc.args[idx].usesReceiverIteratesType && tv) {
        const iterType = iteratedElementTypeForValue(ctx, tv);
        if (iterType) cbParamType = iterType;
      }
      // An event listener runs with `this` = the EventTarget it was
      // added to (`event.currentTarget`); every other callback API
      // calls with `this` undefined (the global object in sloppy code).
      const isListenerApi = typeof desc.callbackEventNameArg === 'number';
      const platformThis = isListenerApi ? (tv || null) : null;
      // An untyped target (`es.addEventListener('update', …)` on an
      // EventSource) still delivers its type's default event.
      if (isListenerApi && !cbParamType && tv && tv.typeName) {
        const dflt = defaultEventTypeFor(db, tv.typeName, eventName);
        if (dflt) cbParamType = dflt;
      }
      const resolvedCb = resolveCallableTargets(ctx, state, cbValue, loc, { listenerObject: isListenerApi });
      if (resolvedCb.unknown) {
        ctx.assumptions.raise(
          REASONS.OPAQUE_CALL,
          'callback passed to `' + (resolved.prop || instr.methodName || instr.calleeName || 'call') +
            '` is not a function the analysis can resolve — its body is not analysed',
          loc
        );
      }
      for (const target of resolvedCb.targets) {
        const v = target.closure;
        const callOpts = {
          native: target.native,
          thisValue: target.hasBoundThis ? target.thisValue : platformThis,
          boundArgs: target.boundArgs,
          eventTarget: isListenerApi ? (tv || null) : null,
        };
        // A reaction on a boxed promise reads its argument from the box
        // every time it is walked, and its result settles the promise
        // `.then()` returned.
        if (tv && tv._promiseBox && (instr.methodName === 'then' || instr.methodName === 'catch')) {
          callOpts.promiseBox = tv._promiseBox;
          callOpts.promiseReject = desc.callbackRejectArg === idx;
          callOpts.derivedBox = derivedPromiseBox(ctx, tv._promiseBox, instr);
        }
        if (!v) {
          // Promise resolver used directly as the callback.
          await walkCallback(ctx, state, null, loc, cbParamType, handlerContext, cbParamVal, extraCbArgs, false, callOpts);
          continue;
        }
        {
          if (msgChanInfo) {
            await registerChannelListener(ctx, state, msgChanInfo, v, loc, instr, callOpts.thisValue || tv);
          }
          if (eventName) {
            if (!ctx._customEventListeners) ctx._customEventListeners = new Map();
            let list = ctx._customEventListeners.get(eventName);
            if (!list) { list = []; ctx._customEventListeners.set(eventName, list); }
            if (!list.some(item => item.cb.functionId === v.functionId && item.loc === loc)) {
              list.push({ cb: v, loc, instr, thisValue: callOpts.thisValue || tv || null });
            }
            if (!cbParamVal && ctx._dispatchedEvents && ctx._dispatchedEvents.has(eventName)) {
              cbParamVal = ctx._dispatchedEvents.get(eventName);
              if (!cbParamType && cbParamVal && cbParamVal.typeName) {
                cbParamType = cbParamVal.typeName;
              }
            }
          }
          // For `Promise.prototype.then/catch`, `builtins/core.js` already walks
          // settled callbacks synchronously and hooks pending deferred boxes via
          // `box.onFulfilled`/`box.onRejected`. Skip redundant post-top
          // re-registration when any continuation passed to this `.then(a, u)`
          // is already active on the call stack (mutually-recursive async step
          // pairs like `_asyncToGenerator`'s `Promise.resolve(s).then(a, u)`).
          if (tv && tv.typeName === 'Promise' &&
              (instr.methodName === 'then' || instr.methodName === 'catch') &&
              state.callStack && state.callStack.length > 0) {
            let anyCbOnStack = false;
            for (const cidx of desc.callbackArgs) {
              if (typeof cidx !== 'number' || !argValues[cidx]) continue;
              for (const cv of D.disjunctVariants(argValues[cidx])) {
                if (cv && cv.kind === D.V.CLOSURE && cv.functionId &&
                    state.callStack.some(f => f.funcId === cv.functionId)) {
                  anyCbOnStack = true;
                  break;
                }
              }
              if (anyCbOnStack) break;
            }
            if (anyCbOnStack) continue;
          }
          await walkCallback(ctx, state, v, loc, cbParamType, handlerContext, cbParamVal, extraCbArgs, false, callOpts);
        }
      }
    }
  }
}

// Event type a target delivers for an event name the global
// `eventMap` does not classify, declared on the target's type as
// `eventTypes: { '*': 'MessageEvent', open: 'Event', … }`.
function defaultEventTypeFor(db, typeName, eventName) {
  const seen = new Set();
  let cur = typeName;
  while (typeof cur === 'string' && cur && !seen.has(cur)) {
    seen.add(cur);
    const td = dbType(db, cur);
    if (!td) return null;
    if (td.eventTypes) {
      const et = (eventName != null && hasOwn(td.eventTypes, eventName))
        ? td.eventTypes[eventName]
        : (hasOwn(td.eventTypes, '*') ? td.eventTypes['*'] : null);
      if (et && dbType(db, et)) return et;
      if (et) return null;
    }
    cur = td.extends || null;
  }
  return null;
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
    // Escaped closure reading a hoisted or reassigned outer lexical binding
    // (e.g. UMD/IIFE factory `var e = {}; e = function() { new e.Req(); }; e.Req = R; return e;`):
    // consult the persisted lexical environment cell on the heap once the
    // declaring function has exited.
    const isMutatedOrHoisted = !c.value || c.value.kind === D.V.BOTTOM ||
      (c.finalOuterReg != null && c.finalOuterReg !== c.outerReg);
    if (isMutatedOrHoisted && c.envCellId && state && state.heap) {
      const ec = D.overlayGet(state.heap, c.envCellId);
      if (ec && ec.fields && ec.fields[c.slotKey] && ec.fields[c.slotKey].kind !== D.V.BOTTOM) {
        return ec.fields[c.slotKey];
      }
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
  let curFn = null;
  if (ctx && ctx.module && ctx._currentFnId) {
    if (!ctx.module._fnById) {
      const m = new Map();
      for (const f of ctx.module.functions || []) m.set(f.id, f);
      if (ctx.module.top) m.set(ctx.module.top.id, ctx.module.top);
      ctx.module._fnById = m;
    }
    curFn = ctx.module._fnById.get(ctx._currentFnId) || null;
  }
  const hasFinalSlots = !!(curFn && curFn._finalSlotRegs);
  const hasLiveBindings = !!(instr && instr.liveBindings);
  if (!hasLiveBindings && !hasFinalSlots) return prev;
  const merged = prev ? Object.assign(Object.create(null), prev) : Object.create(null);
  // Include captured slots from exited lexical blocks or earlier ES module
  // frames within the active function (e.g. an ES module's `const p = () => b()`
  // called later from an importing module after `module_exit` popped `b`'s frame).
  if (hasFinalSlots) {
    const capturedKeys = getCapturedSlotKeySet(ctx);
    for (const sk in curFn._finalSlotRegs) {
      if (capturedKeys && !capturedKeys.has(sk)) continue;
      if (hasLiveBindings && instr.liveBindings[sk] != null) continue;
      const v = D.getReg(state, curFn._finalSlotRegs[sk]);
      if (v && v.kind !== D.V.BOTTOM) merged[sk] = v;
    }
  }
  if (hasLiveBindings) {
    for (const slotKey in instr.liveBindings) {
      const reg = instr.liveBindings[slotKey];
      const v = D.getReg(state, reg);
      if (v && v.kind !== D.V.BOTTOM) merged[slotKey] = v;
    }
  }
  return merged;
}

// registerCallable — the single registration entry point. Resolves
// `value` to its callable targets and queues each for the
// whole-program fixpoint with the platform's calling convention:
//
//   spec.thisValue     the `this` the platform supplies (the
//                      EventTarget for a listener); a bound
//                      function's own `this` takes precedence and
//                      arrow functions ignore both.
//   spec.eventTarget   the object the event is dispatched on, used
//                      to type `event.currentTarget` (and `target`
//                      when the target cannot have descendants).
//   spec.listenerObject accept `{ handleEvent }` objects.
//
// Returns the number of targets registered. A callable the engine
// cannot resolve raises a soundness assumption: its body, and any
// sink in it, is not analysed.
async function registerCallable(ctx, state, value, loc, spec) {
  const res = resolveCallableTargets(ctx, state, value, loc, { listenerObject: !!spec.listenerObject });
  for (const t of res.targets) {
    await walkCallback(
      ctx, state, t.closure, loc, spec.firstParamType || null, spec.handlerContext || null,
      spec.firstParamValue || null, spec.extraArgs || null, !!spec.opaqueFallback,
      {
        native: t.native,
        thisValue: t.hasBoundThis ? t.thisValue : (spec.thisValue || null),
        boundArgs: t.boundArgs,
        eventTarget: spec.eventTarget || null,
      }
    );
  }
  if (res.unknown && !spec.silentUnknown) {
    ctx.assumptions.raise(
      REASONS.OPAQUE_CALL,
      'callback registered with `' + (spec.calleeLabel || 'a platform API') +
        '` is not a function the analysis can resolve — its body is not analysed',
      loc
    );
  }
  return res.targets.length;
}

// --- Entry points ------------------------------------------------------------
//
// A function the analysed code never calls can still run: an
// `export`ed binding is called by whoever imports the module, and a
// function stored on the global object (`window.render = r`) by any
// other script on the page. Those are entry points. Each is queued
// for the whole-program fixpoint like a registered callback and
// walked with UNKNOWN arguments — opaque, untainted placeholders.
//
// Unknown, not attacker-controlled: an entry point's caller is other
// trusted code, so `export function show(el, h) { el.innerHTML = h }`
// alone is not a finding; a source read inside the function, or
// state the program itself tainted, is.
//
// A class is entered through an instance: the constructor runs once
// with unknown arguments and every prototype method is queued with
// that instance as `this` (static methods with the class). A plain
// object's function-valued properties are queued with the object as
// `this`. `registerEntryPoints` returns the state after any
// construction it performed.
async function registerEntryPoints(ctx, state, entries) {
  for (const entry of entries) {
    const value = entryPointValue(state, entry.value);
    if (!value) continue;
    for (const v of D.disjunctVariants(unwrapPromiseValue(value))) {
      if (!v) continue;
      if (v.kind === D.V.CLOSURE || v.boundCall) {
        await registerEntryCallable(ctx, state, v, entry.name, null, entry.onlyIfUncalled);
        continue;
      }
      if (v.kind !== D.V.OBJECT || !v.objId) continue;
      const cell = D.overlayGet(state.heap, v.objId);
      if (!cell || !cell.fields) continue;
      if (cell.kind === 'Class' || cell.fields.__ctor__) {
        state = await registerEntryClass(ctx, state, v, cell, entry.name, entry.onlyIfUncalled);
        continue;
      }
      if (cell.kind !== 'Object' && cell.kind !== 'object') continue;
      for (const k in cell.fields) {
        if (isInternalFieldKey(k)) continue;
        const fv = entryPointValue(state, cell.fields[k]);
        if (fv) await registerEntryCallable(ctx, state, fv, entry.name + '.' + k, v, entry.onlyIfUncalled);
      }
    }
  }
  return state;
}

// A binding assigned from a nested function is held in a ClosureCell.
function entryPointValue(state, v) {
  if (!v || v.kind === D.V.BOTTOM) return null;
  if (v.kind === D.V.OBJECT && v.typeName === 'ClosureCell' && v.objId) {
    const cc = D.overlayGet(state.heap, v.objId);
    return (cc && cc.fields && cc.fields.v && cc.fields.v.kind !== D.V.BOTTOM) ? cc.fields.v : null;
  }
  return v;
}

function entryPointLoc(ctx, closure) {
  const fn = closure && closure.functionId
    ? ctx.module.functions.find(f => f.id === closure.functionId)
    : null;
  return (fn && (fn.location || fn.loc)) ||
    (closure && closure.provenance && closure.provenance[0]) ||
    { file: ctx.module.name, line: 0, col: 0, pos: 0 };
}

async function registerEntryCallable(ctx, state, value, name, thisValue, onlyIfUncalled) {
  const res = resolveCallableTargets(ctx, state, value, null, { listenerObject: false });
  for (const t of res.targets) {
    if (!t.closure) continue;
    await walkCallback(ctx, state, t.closure, entryPointLoc(ctx, t.closure), null, null, null, null, true, {
      thisValue: t.hasBoundThis ? t.thisValue : (thisValue || null),
      boundArgs: t.boundArgs,
      entryPoint: name,
      onlyIfUncalled: !!onlyIfUncalled,
    });
  }
}

async function registerEntryClass(ctx, state, classRef, classCell, name, onlyIfUncalled) {
  if (!ctx._entryClassesDone) ctx._entryClassesDone = new Set();
  if (ctx._entryClassesDone.has(classRef.objId)) return state;
  ctx._entryClassesDone.add(classRef.objId);
  // Construct one instance with unknown arguments.
  const ctorVal = classCell.fields.__ctor__;
  const ctorFn = (ctorVal && ctorVal.kind === D.V.CLOSURE && ctorVal.functionId)
    ? ctx.module.functions.find(f => f.id === ctorVal.functionId)
    : null;
  // Published on the global object and already instantiated by the
  // analysed code: its callers are visible.
  if (onlyIfUncalled && ctorFn && ctx._invokedFns && ctx._invokedFns.has(ctorFn.id)) return state;
  const loc = entryPointLoc(ctx, ctorVal) || { file: ctx.module.name, line: 0, col: 0, pos: 0 };
  const nParams = (ctorFn && ctorFn.params) ? ctorFn.params.length : 0;
  const args = [];
  for (let i = 0; i < nParams; i++) args.push(D.opaque([], null, loc));
  const destReg = '%entry:' + name;
  const synthInstr = {
    op: OP.NEW, _id: 'entry:' + classRef.objId, dest: destReg, ctor: null, args: [], spreadAt: null,
    calleeName: null,
  };
  const savedPath = ctx.currentPath;
  ctx.currentPath = null;
  let working = D.unfreezeState(D.freezeState(state));
  const savedThrew = ctx._instrThrew;
  working = await applyConstructCore(ctx, working, synthInstr, classRef, args, loc);
  ctx._instrThrew = savedThrew;
  ctx.currentPath = savedPath;
  const instance = D.getReg(working, destReg);
  working = clearThrowRegs(D.setReg(working, destReg, D.bottom()));
  state = D.freezeState(working);
  const thisForMethods = (instance && instance.kind !== D.V.BOTTOM) ? instance : null;
  // Prototype methods (own and inherited) with the instance as `this`.
  const seen = new Set();
  let cls = classCell;
  while (cls && cls.fields && !seen.has(cls)) {
    seen.add(cls);
    for (const k in cls.fields) {
      if (!k.startsWith('__proto_')) continue;
      const mv = cls.fields[k];
      if (mv) await registerEntryCallable(ctx, state, mv, name + '.prototype.' + k.slice('__proto_'.length), thisForMethods, onlyIfUncalled);
    }
    const parent = cls.fields.__parent__;
    cls = (parent && parent.kind === D.V.OBJECT && parent.objId) ? D.overlayGet(state.heap, parent.objId) : null;
  }
  // Static methods with the class as `this`.
  for (const k in classCell.fields) {
    if (isInternalFieldKey(k)) continue;
    const sv = classCell.fields[k];
    if (sv && (sv.kind === D.V.CLOSURE || sv.boundCall)) {
      await registerEntryCallable(ctx, state, sv, name + '.' + k, classRef, onlyIfUncalled);
    }
  }
  return state;
}

function clearThrowRegs(state) {
  let out = state;
  for (const r of ['__pendingThrown__', '__definiteThrow__', '__mayThrow__']) {
    const v = D.getReg(out, r);
    if (v && v.kind !== D.V.BOTTOM) out = D.setReg(out, r, D.bottom());
  }
  return out;
}

async function walkCallback(ctx, state, closureValue, loc, firstParamType, handlerContext,
                            firstParamValue, extraArgs, opaqueFallback, callOpts) {
  const nativeCallee = (callOpts && callOpts.native) || null;
  const calleeFn = closureValue
    ? ctx.module.functions.find(f => f.id === closureValue.functionId)
    : null;
  if (!nativeCallee && (!calleeFn || !calleeFn.cfg)) return;
  const cbThis = (callOpts && callOpts.thisValue) || null;
  const boundArgs = (callOpts && callOpts.boundArgs && callOpts.boundArgs.length > 0)
    ? callOpts.boundArgs.slice() : null;
  const eventTarget = (callOpts && callOpts.eventTarget) || null;
  const promiseBox = (callOpts && callOpts.promiseBox) || null;
  const promiseReject = !!(callOpts && callOpts.promiseReject);
  const derivedBox = (callOpts && callOpts.derivedBox) || null;

  // Snapshot captures (preferring live slot value at registration
  // time, falling back to the closure's applyFunc-time snapshot).
  const closureCaptures = (closureValue && closureValue.captures) || [];
  const resolvedCaptures = [];
  for (const c of closureCaptures) {
    if (!c || c.innerReg == null) continue;
    const val = resolveCaptureValue(ctx, state, ctx._currentCallInstr || null, c);
    if (val) resolvedCaptures.push({ innerReg: c.innerReg, value: val });
  }

  if (!ctx._registeredCallbacks) ctx._registeredCallbacks = [];
  if (!ctx._registeredCallbackBySite) ctx._registeredCallbackBySite = new Map();
  const capFp = resolvedCaptures.length > 0
    ? resolvedCaptures.map(rc => rc.innerReg + '=' + D.valueFingerprint(rc.value)).join(',')
    : '';
  const extraFp = (extraArgs && extraArgs.length > 0)
    ? '|x=' + extraArgs.map(D.valueFingerprint).join(',')
    : '';
  const bindFp = (cbThis ? '|t=' + D.valueFingerprint(cbThis) : '') +
    (boundArgs ? '|b=' + boundArgs.map(D.valueFingerprint).join(',') : '') +
    (promiseBox ? '|pb=' + (promiseReject ? 'R:' : 'F:') + promiseBox.key : '');
  const paramFp = (firstParamType || '') + '|' +
    (firstParamValue ? D.valueFingerprint(firstParamValue) : '') + extraFp + bindFp;
  const evKey = (handlerContext && handlerContext.event) || '';
  const pathKey = ctx.currentPath ? ctx.currentPath.expr : '';
  const calleeKey = calleeFn
    ? (calleeFn.id || 0)
    : ('native:' + (nativeCallee._promiseResolveToken || nativeCallee._promiseRejectToken || ''));
  const key = calleeKey + '@' +
    (loc && loc.file ? loc.file : '') + ':' +
    (loc && loc.pos != null ? loc.pos : 0) +
    '|e=' + evKey + '|p=' + pathKey + '|c=' + capFp + '|a=' + paramFp;
  if (!ctx._registeredCallbackKeys) ctx._registeredCallbackKeys = new Set();
  if (ctx._registeredCallbackKeys.has(key)) return;
  ctx._registeredCallbackKeys.add(key);

  // Merge re-registrations of the exact same `(fn, site, event, firstParamType,
  // path, taintSig)` in place (joining captures/args) rather than appending
  // redundant copies that differ only in untainted assumption chains or
  // iteration-specific sibling values. Because `taintSig` includes every
  // taint label and symbolic formula expression across captures/args, clean
  // vs tainted registrations and distinct symbolic witnesses always stay
  // completely separate.
  const collectTaintSig = (v, lbls, forms) => {
    if (!v) return;
    if (v.labels && v.labels.size > 0) {
      for (const l of v.labels) lbls.add(l);
    }
    if (v.formula && v.formula.sorts) {
      for (const _ in v.formula.sorts) { forms.add(v.formula.expr); break; }
    }
    if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      for (let i = 0; i < v.variants.length; i++) collectTaintSig(v.variants[i], lbls, forms);
    }
  };
  const sigLbls = new Set();
  const sigForms = new Set();
  collectTaintSig(firstParamValue, sigLbls, sigForms);
  if (extraArgs) {
    for (let i = 0; i < extraArgs.length; i++) collectTaintSig(extraArgs[i], sigLbls, sigForms);
  }
  for (let i = 0; i < resolvedCaptures.length; i++) {
    collectTaintSig(resolvedCaptures[i].value, sigLbls, sigForms);
  }
  const taintSig = (sigLbls.size > 0 ? 'L[' + Array.from(sigLbls).sort().join(',') + ']' : '') +
    (sigForms.size > 0 ? 'F[' + Array.from(sigForms).sort().join('|') + ']' : '');
  if (cbThis) collectTaintSig(cbThis, sigLbls, sigForms);
  if (boundArgs) {
    for (let i = 0; i < boundArgs.length; i++) collectTaintSig(boundArgs[i], sigLbls, sigForms);
  }
  const taintSig2 = (sigLbls.size > 0 ? 'L[' + Array.from(sigLbls).sort().join(',') + ']' : '') +
    (sigForms.size > 0 ? 'F[' + Array.from(sigForms).sort().join('|') + ']' : '');
  const siteKey = calleeKey + '@' +
    (loc && loc.file ? loc.file : '') + ':' +
    (loc && loc.pos != null ? loc.pos : 0) +
    '|e=' + evKey + '|t=' + (firstParamType || '') + '|ts=' + (cbThis || boundArgs ? taintSig2 : taintSig) +
    '|bn=' + (boundArgs ? boundArgs.length : 0) +
    (promiseBox ? '|pb=' + (promiseReject ? 'R:' : 'F:') + promiseBox.key : '');
  const prev = ctx._registeredCallbackBySite.get(siteKey);
  if (prev) {
    if (cbThis) prev.thisValue = prev.thisValue ? D.join(prev.thisValue, cbThis) : cbThis;
    if (eventTarget) prev.eventTarget = prev.eventTarget ? D.join(prev.eventTarget, eventTarget) : eventTarget;
    if (boundArgs && prev.boundArgs) {
      for (let i = 0; i < boundArgs.length; i++) {
        prev.boundArgs[i] = prev.boundArgs[i] ? D.join(prev.boundArgs[i], boundArgs[i]) : boundArgs[i];
      }
    }
    prev.registrationPath = D.joinPaths(prev.registrationPath, ctx.currentPath || null);
    const byReg = new Map();
    for (let i = 0; i < prev.resolvedCaptures.length; i++) {
      byReg.set(prev.resolvedCaptures[i].innerReg, prev.resolvedCaptures[i]);
    }
    for (let i = 0; i < resolvedCaptures.length; i++) {
      const rc = resolvedCaptures[i];
      const ex = byReg.get(rc.innerReg);
      if (ex) ex.value = D.join(ex.value, rc.value);
      else { prev.resolvedCaptures.push(rc); byReg.set(rc.innerReg, rc); }
    }
    if (firstParamValue) {
      prev.firstParamValue = prev.firstParamValue
        ? D.join(prev.firstParamValue, firstParamValue)
        : firstParamValue;
    }
    if (extraArgs && extraArgs.length > 0) {
      if (!prev.extraArgs) prev.extraArgs = extraArgs.slice();
      else {
        for (let i = 0; i < extraArgs.length; i++) {
          prev.extraArgs[i] = prev.extraArgs[i]
            ? D.join(prev.extraArgs[i], extraArgs[i])
            : extraArgs[i];
        }
      }
    }
    return;
  }
  const entry = {
    fn: calleeFn,
    resolvedCaptures,
    rawCaptures: closureCaptures,
    firstParamType,
    firstParamValue: firstParamValue || null,
    extraArgs: extraArgs || null,
    handlerContext,
    registrationLoc: loc,
    registrationPath: ctx.currentPath || null,
    opaqueFallback: !!opaqueFallback,
    native: nativeCallee,
    thisValue: cbThis,
    boundArgs,
    eventTarget,
    promiseBox,
    promiseReject,
    derivedBox,
    entryPoint: (callOpts && callOpts.entryPoint) || null,
    onlyIfUncalled: !!(callOpts && callOpts.onlyIfUncalled),
  };
  ctx._registeredCallbackBySite.set(siteKey, entry);
  ctx._registeredCallbacks.push(entry);
}

// The Event object a listener receives, as far as the registration
// tells us: `currentTarget` is the object the listener sits on. For
// a target that cannot have descendants (XHR, WebSocket, FileReader,
// a Worker, `window` …) the event is dispatched AT it, so `target`
// and `srcElement` are the same object. A DOM Node may receive an
// event bubbling up from a descendant, so those stay unknown.
function refineEventParam(ctx, evVal, cb) {
  const tgt = cb.eventTarget;
  if (!tgt || !evVal || evVal.kind !== D.V.OPAQUE) return evVal;
  const props = Object.assign(Object.create(null), evVal.refinedProps || null);
  if (!hasOwn(props, 'currentTarget')) props.currentTarget = tgt;
  let canBubbleFromDescendant = false;
  for (const tv of D.disjunctVariants(tgt)) {
    const tn = tv && tv.typeName;
    if (!tn || D.typeChainIncludes(ctx.typeDB, tn, 'Node') || tn === 'Window') {
      canBubbleFromDescendant = true;
      break;
    }
  }
  if (!canBubbleFromDescendant) {
    if (!hasOwn(props, 'target')) props.target = tgt;
    if (!hasOwn(props, 'srcElement')) props.srcElement = tgt;
  }
  return Object.freeze(Object.assign({}, evVal, { refinedProps: Object.freeze(props) }));
}

function buildCallbackInitState(ctx, cb, persistedState) {
  let init = D.createStateSharingHeap(persistedState);
  for (const rc of cb.resolvedCaptures) {
    init = D.setReg(init, rc.innerReg, rc.value);
  }
  // For module-top-level or persisted-env captured variables initialized or
  // updated after callback registration (e.g. `addEventListener('click', fn);
  // const s = location.hash; function fn() { innerHTML = s; }`),
  // pick up the live post-initialization value from `persistedState`.
  if (cb.rawCaptures && cb.rawCaptures.length > 0 && persistedState) {
    for (const c of cb.rawCaptures) {
      if (!c || c.innerReg == null) continue;
      if (c.isTopSlot && c.finalOuterReg != null) {
        const postTopVal = D.getReg(persistedState, c.finalOuterReg);
        if (postTopVal && postTopVal.kind !== D.V.BOTTOM) {
          init = D.setReg(init, c.innerReg, postTopVal);
          continue;
        }
      }
      const isMutatedOrHoisted = !c.value || c.value.kind === D.V.BOTTOM ||
        (c.finalOuterReg != null && c.finalOuterReg !== c.outerReg);
      if (isMutatedOrHoisted && c.slotKey && c.envCellId && persistedState.heap) {
        const ec = D.overlayGet(persistedState.heap, c.envCellId);
        if (ec && ec.fields && ec.fields[c.slotKey] && ec.fields[c.slotKey].kind !== D.V.BOTTOM) {
          init = D.setReg(init, c.innerReg, ec.fields[c.slotKey]);
        }
      }
    }
  }
  // Lexical `this` register: nested arrow functions read the
  // handler's `this` through it.
  if (cb.fn.thisReg != null) {
    init = D.setReg(init, cb.fn.thisReg, cb.thisValue ||
      D.withDomCell(D.opaque([], 'Window', cb.registrationLoc), 'dom:global:window'));
  }
  const params = cb.fn.params || [];
  const nBound = cb.boundArgs ? cb.boundArgs.length : 0;
  if (!ctx._calledParamAssumptions) ctx._calledParamAssumptions = new Set();
  for (let ppi = 0; ppi < params.length; ppi++) {
    const paramReg = params[ppi];
    // Arguments fixed by `.bind(thisArg, a, b)` come first; the
    // runtime-supplied ones (event, timer args) follow.
    if (ppi < nBound) {
      init = D.setReg(init, paramReg, cb.boundArgs[ppi] || D.concrete(undefined, undefined, cb.registrationLoc));
      continue;
    }
    const pi = ppi - nBound;
    if (cb.extraArgs && pi < cb.extraArgs.length && cb.extraArgs[pi]) {
      init = D.setReg(init, paramReg, cb.extraArgs[pi]);
      continue;
    }
    const typeName = (pi === 0 && cb.firstParamType) ? cb.firstParamType : null;
    const paramKey = cb.fn.id + ':' + paramReg;
    let aId;
    if (!ctx._calledParamAssumptions.has(paramKey)) {
      // An entry point's caller is code outside the analysis: what it
      // passes is unknown, and walking with an untainted placeholder
      // can miss a flow that depends on it — a soundness assumption.
      const a = cb.entryPoint
        ? ctx.assumptions.raise(
          REASONS.EXTERNAL_MODULE,
          'parameter of entry point `' + cb.entryPoint + '` is supplied by a caller outside the analysed code — ' +
            'walked with an unknown, untainted placeholder; a flow that depends on what the caller passes is not reported',
          cb.registrationLoc,
          { severity: 'soundness' }
        )
        : ctx.assumptions.raise(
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
    const p0 = pi === 0 ? callbackFirstArg(cb) : null;
    if (p0) {
      init = D.setReg(init, paramReg, p0);
      continue;
    }
    let pv = D.opaque(aId != null ? [aId] : [], typeName, cb.registrationLoc);
    if (pi === 0 && cb.handlerContext && cb.handlerContext.event) pv = refineEventParam(ctx, pv, cb);
    init = D.setReg(init, paramReg, pv);
  }
  if (cb.registrationPath) init = D.withPath(init, cb.registrationPath);
  return init;
}

// First runtime-supplied argument of a registered callback when it
// is known: the value recorded at registration, joined — for a
// promise reaction — with whatever the promise's box holds NOW, so
// a resolution that happened after registration is seen on the next
// fixpoint pass.
function callbackFirstArg(cb) {
  let p0 = cb.firstParamValue || null;
  if (cb.promiseBox) {
    const bv = cb.promiseReject ? cb.promiseBox.rejected : cb.promiseBox.value;
    if (bv) {
      // A registration-time value that is the still-pending promise
      // itself says nothing beyond what the box now says.
      p0 = (p0 && !p0._promiseBox) ? D.join(p0, bv) : bv;
    }
  }
  return p0;
}

// The runtime-supplied argument list of a registered callback, for
// targets that are not closures (promise resolvers).
function callbackRuntimeArgs(ctx, cb) {
  const out = cb.boundArgs ? cb.boundArgs.slice() : [];
  if (cb.extraArgs && cb.extraArgs.length > 0) {
    for (let i = 0; i < cb.extraArgs.length; i++) {
      out.push(cb.extraArgs[i] || D.concrete(undefined, undefined, cb.registrationLoc));
    }
    return out;
  }
  const p0 = callbackFirstArg(cb);
  if (p0) {
    out.push(p0);
  } else {
    let pv = D.opaque([], cb.firstParamType || null, cb.registrationLoc);
    if (cb.handlerContext && cb.handlerContext.event) pv = refineEventParam(ctx, pv, cb);
    out.push(pv);
  }
  return out;
}

// walkRegisteredCallback — walks one registered callback against
// a supplied persisted state, returning the callback's exit
// state (or null when recursion-guarded). Used by the fixpoint
// driver to iterate callbacks with the growing persisted heap.
async function walkRegisteredCallback(ctx, cb, persistedState) {
  if (cb.native) {
    // A native callable registered as a callback (a promise resolver
    // handed to a timer or used as an event handler): "calling" it
    // settles its promise with the runtime-supplied argument.
    let st = D.createStateSharingHeap(persistedState);
    if (cb.registrationPath) st = D.withPath(st, cb.registrationPath);
    const savedPathN = ctx.currentPath;
    const savedHandlerCtxN = ctx._currentHandlerContext;
    ctx.currentPath = cb.registrationPath || null;
    ctx._currentHandlerContext = cb.handlerContext || null;
    try {
      const r = await invokeCalleeValue(
        ctx, st, { _id: 'cbn' }, cb.native,
        cb.thisValue || D.concrete(undefined, undefined, cb.registrationLoc),
        callbackRuntimeArgs(ctx, cb), cb.registrationLoc
      );
      const end = D.freezeState(r.state);
      return { exitState: end, exitVariants: [end], thrownStates: [] };
    } finally {
      ctx.currentPath = savedPathN;
      ctx._currentHandlerContext = savedHandlerCtxN;
    }
  }
  if (!cb.fn || !cb.fn.cfg) return null;
  let init = buildCallbackInitState(ctx, cb, persistedState);
  const cbThis = cb.fn.isArrow ? null : (cb.thisValue || null);
  const fp = buildArgsFingerprint(cb.fn, init, cb.fn.captures || [], cbThis);
  const frame = { funcId: cb.fn.id, argsFp: fp, callSiteId: 'cb:' + cb.fn.id };
  if (D.callStackContains(init, frame)) return null;
  init = D.pushCallStack(init, frame);

  const savedPath = ctx.currentPath;
  const savedBlockId = ctx.currentBlockId;
  const savedThis = ctx._currentThisValue;
  const savedHandlerCtx = ctx._currentHandlerContext;
  ctx._currentThisValue = cbThis;
  ctx._currentHandlerContext = cb.handlerContext || null;
  // `arguments` inside the callback: the values bound to its
  // parameters, then any further runtime-supplied arguments.
  const savedEffArgs = ctx._currentEffectiveArgs;
  const savedFrameArgsIds = ctx._frameArgsIds;
  const runtimeArgs = callbackRuntimeArgs(ctx, cb);
  const cbParams = cb.fn.params || [];
  const restAt = cb.fn.restParamIndex != null ? cb.fn.restParamIndex : -1;
  const effArgs = [];
  for (let ai = 0; ai < Math.max(runtimeArgs.length, restAt >= 0 ? 0 : cbParams.length); ai++) {
    const pv = (ai < cbParams.length && ai !== restAt && (restAt < 0 || ai < restAt))
      ? D.getReg(init, cbParams[ai])
      : null;
    effArgs.push((pv && pv.kind !== D.V.BOTTOM) ? pv : (runtimeArgs[ai] || D.concrete(undefined, undefined, cb.registrationLoc)));
  }
  ctx._currentEffectiveArgs = effArgs;
  ctx._frameArgsIds = null;
  try {
    const analyse = getAnalyseFunction();
    const result = await analyse(ctx.module, cb.fn, init, ctx);
    // A promise reaction's outcome settles the promise that `then` /
    // `catch` returned: its return value fulfils it, an uncaught
    // throw rejects it. (An async reaction's own Promise is adopted.)
    if (cb.derivedBox && result) {
      let st = D.freezeState(result.exitState || init);
      let rv = result.returnValue || null;
      const tv = result.thrownValue || null;
      if (cb.fn.isAsync && (rv || tv)) {
        rv = wrapPromiseValue(result.alwaysThrows ? null : rv, cb.registrationLoc, tv);
      }
      if (rv && rv.kind !== D.V.BOTTOM && !(result.alwaysThrows && !cb.fn.isAsync)) {
        st = await settlePromiseBox(ctx, st, { _id: 'cbr' }, cb.derivedBox, false, rv, cb.registrationLoc);
      }
      if (!cb.fn.isAsync && tv && tv.kind !== D.V.BOTTOM) {
        st = await settlePromiseBox(ctx, st, { _id: 'cbr' }, cb.derivedBox, true, tv, cb.registrationLoc);
      }
    }
    return result;
  } finally {
    if (ctx._frameArgsIds && ctx._activeArgsCount) {
      for (let ai = 0; ai < ctx._frameArgsIds.length; ai++) {
        const aid = ctx._frameArgsIds[ai];
        const prevCount = ctx._activeArgsCount.get(aid) || 0;
        if (prevCount <= 1) ctx._activeArgsCount.delete(aid);
        else ctx._activeArgsCount.set(aid, prevCount - 1);
      }
    }
    ctx.currentPath = savedPath;
    ctx.currentBlockId = savedBlockId;
    ctx._currentThisValue = savedThis;
    ctx._currentHandlerContext = savedHandlerCtx;
    ctx._currentEffectiveArgs = savedEffArgs;
    ctx._frameArgsIds = savedFrameArgsIds;
  }
}




async function applySetIndex(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const obj = unwrapPromiseValue(D.getReg(state, instr.object));
  let key = D.getReg(state, instr.key);
  const val = D.getReg(state, instr.value);
  if (key && key.kind === D.V.OBJECT && key.objId) {
    const kr = await coerceObjectToPrimitive(ctx, state, instr, key, 'string', loc);
    state = kr.state;
    if (kr.value && kr.value !== key) key = kr.value;
  }
  const nullThrow = receiverNullishThrowKind(obj);
  if (nullThrow === 'definite') {
    return markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
  }
  if (nullThrow === 'may') state = markMayThrow(state);
  markEscapedArgsValue(ctx, val);
  if (instr.isProtoMethod || instr.accessorKind) {
    const rawKeys = (key && key.kind === D.V.OPAQUE && key.typeName === 'Symbol')
      ? ['__sym:' + (key.symbolName || 'any')]
      : extractStringCandidates(key);
    if (rawKeys.length > 0) {
      const weak = rawKeys.length > 1;
      for (let ki = 0; ki < rawKeys.length; ki++) {
        let propK = rawKeys[ki];
        if (instr.accessorKind === 'get') propK = GETTER_PREFIX + propK + ACCESSOR_SUFFIX;
        else if (instr.accessorKind === 'set') propK = SETTER_PREFIX + propK + ACCESSOR_SUFFIX;
        if (instr.isProtoMethod) propK = '__proto_' + propK;
        state = await writePropCore(ctx, state, obj, propK, val, loc, weak);
      }
      return state;
    }
  }
  if (key && key.kind === D.V.CONCRETE) {
    return await writePropCore(ctx, state, obj, String(key.value), val, loc, false);
  }
  if (key && key.kind === D.V.ONE_OF && Array.isArray(key.values) && key.values.length > 0) {
    // Fast batch write when receiver is a single plain heap object or closure
    // without setters/Proxy (avoids O(|fields| * |keys|) repeated cell copies).
    const variants = D.disjunctVariants(obj);
    if (variants.length === 1 && variants[0]) {
      const v0 = variants[0];
      const cellId = (v0.kind === D.V.OBJECT && v0.objId)
        ? v0.objId
        : (((v0.kind === D.V.CLOSURE || v0.boundCall) && v0.fnCell) ? v0.fnCell : null);
      if (cellId) {
        const cell = D.overlayGet(state.heap, cellId);
        if (!cell || (cell.kind !== 'Proxy' && cell.kind !== 'Array' && cell.kind !== 'URL')) {
          const oldFields = (cell && cell.fields) || Object.create(null);
          let hasSetter = false;
          for (let ki = 0; ki < key.values.length; ki++) {
            if (oldFields[SETTER_PREFIX + String(key.values[ki])] !== undefined) {
              hasSetter = true; break;
            }
          }
          if (!hasSetter) {
            const nf = Object.assign(Object.create(null), oldFields);
            for (let ki = 0; ki < key.values.length; ki++) {
              const ks = String(key.values[ki]);
              nf[ks] = nf[ks] !== undefined ? D.join(nf[ks], val) : val;
            }
            const nextObj = {
              kind: (cell && cell.kind) || 'object',
              fields: Object.freeze(nf),
              typeName: (cell && cell.typeName) || null,
              origin: (cell && cell.origin) || null,
            };
            if (cell && cell.proto !== undefined) nextObj.proto = cell.proto;
            if (cell && cell.nullProto) nextObj.nullProto = true;
            const nextCell = Object.freeze(nextObj);
            return replaceHeapCell(state, cellId, nextCell, false);
          }
        }
      }
    }
    let cur = state;
    for (const kv of key.values) {
      cur = await writePropCore(ctx, cur, obj, String(kv), val, loc, true);
    }
    return cur;
  }
  // Symbol property writes (`obj[Symbol.iterator] = fn`, `obj[Symbol.toStringTag] = "Tag"`):
  // per ECMA-262, Symbol keys occupy a disjoint key space and can NEVER
  // overwrite string or array-index properties on `obj`.
  if (key && key.kind === D.V.OPAQUE && key.typeName === 'Symbol') {
    const symSlot = '__sym:' + (key.symbolName || 'any');
    const objVars = D.disjunctVariants(obj);
    const weak = objVars.length > 1 || !key.symbolName;
    let cur = state;
    for (const v of objVars) {
      if (!v || v.kind !== D.V.OBJECT || !v.objId) continue;
      const cell = D.overlayGet(cur.heap, v.objId);
      const prev = cell && cell.fields ? cell.fields[symSlot] : undefined;
      const writeV = (weak && prev !== undefined) ? D.join(prev, val) : val;
      cur = writeHeapField(cur, v.objId, symSlot, writeV);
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
  markEscapedObjIds(ctx, val);
  state = markMayThrow(state);
  state = writeHeapField(state, 'dom:global:window', instr.name, val);
  return state;
}

function writeHeapField(state, objId, field, value) {
  const cell = D.overlayGet(state.heap, objId);
  const oldFields = (cell && cell.fields) || Object.create(null);
  const newFields = Object.create(null);
  for (const k in oldFields) newFields[k] = oldFields[k];
  newFields[field] = value;
  const newObj = {
    kind: (cell && cell.kind) || 'object',
    fields: Object.freeze(newFields),
    typeName: (cell && cell.typeName) || null,
    origin: (cell && cell.origin) || null,
  };
  if (cell && cell.proto !== undefined) newObj.proto = cell.proto;
  if (cell && cell.nullProto) newObj.nullProto = true;
  if (cell && cell.classChain) newObj.classChain = cell.classChain;
  if (cell && cell.builtinBase) newObj.builtinBase = cell.builtinBase;
  if (cell && cell.nonEnum) newObj.nonEnum = cell.nonEnum;
  if (cell && cell.nonWritable) newObj.nonWritable = cell.nonWritable;
  if (cell && cell.frozen) newObj.frozen = true;
  if (cell && cell.sealed) newObj.sealed = true;
  if (cell && cell.nonExtensible) newObj.nonExtensible = true;
  const newCell = Object.freeze(newObj);
  if (!state._frozen) {
    state.heap.own.set(objId, newCell);
    state.heap._ver = (state.heap._ver || 0) + 1;
    return state;
  }
  const newHeap = D.overlaySet(state.heap, objId, newCell);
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

// --- DOM state reached by another route -------------------------------------
//
// A value written into the DOM through one access path and read back
// through THE SAME path round-trips exactly (the element's `domCell`).
// The DOM, though, is one shared structure, and the same state is
// reachable by other routes:
//
//   * the same element through another query — `querySelector("#id")`
//     and `getElementById("id")` (same cell, see `canonicalDomCell`);
//   * the same state through its other face — a reflected attribute
//     and its property (`setAttribute("title", v)` / `el.title`,
//     `data-foo-bar` / `dataset.fooBar`);
//   * an element whose identity the engine cannot relate to the one
//     written (`querySelectorAll("div")[0]`, `el.parentNode`), or an
//     ancestor whose text CONTAINS what was written into a descendant
//     (`document.body.textContent`).
//
// The first two are resolved exactly. For the third the engine keeps a
// pool — one heap cell, a field per kind of state — of every TAINTED
// value analysed code wrote into the DOM. A read that misses the exact
// cell and could be observing such a write returns the pooled value's
// labels and raises `dom-state`: the element read may be, or contain,
// the element written. Reads of state nothing tainted was written to
// are unaffected.
const DOM_POOL_CELL = 'dom:pool';
const DOM_TEXT_WRITE_PROPS = new Set([
  'textContent', 'innerText', 'outerText', 'innerHTML', 'outerHTML', 'nodeValue', 'data', 'text',
]);
// Reads that return the element's TEXT (markup is serialised escaped
// by `innerHTML` / `outerHTML`, so those do not hand the text back raw).
const DOM_TEXT_READ_PROPS = new Set(['textContent', 'innerText', 'outerText', 'nodeValue', 'data', 'text']);
const DOM_ATTR_OF_PROP = { className: 'class', htmlFor: 'for', httpEquiv: 'http-equiv', acceptCharset: 'accept-charset' };
const DOM_PROP_OF_ATTR = { 'class': 'className', 'for': 'htmlFor', 'http-equiv': 'httpEquiv', 'accept-charset': 'acceptCharset' };

function domAttrOfProp(prop) {
  return hasOwn(DOM_ATTR_OF_PROP, prop) ? DOM_ATTR_OF_PROP[prop] : prop.toLowerCase();
}
function domPropOfAttr(attr) {
  const a = attr.toLowerCase();
  return hasOwn(DOM_PROP_OF_ATTR, a) ? DOM_PROP_OF_ATTR[a] : a;
}
function datasetKeyOfAttr(attr) {
  const a = attr.toLowerCase();
  if (!a.startsWith('data-') || a.length <= 5) return null;
  const parts = a.slice(5).split('-');
  let out = parts[0];
  for (let i = 1; i < parts.length; i++) out += parts[i].charAt(0).toUpperCase() + parts[i].slice(1);
  return out;
}
function attrOfDatasetKey(key) {
  let out = 'data-';
  for (let i = 0; i < key.length; i++) {
    const ch = key.charAt(i);
    out += (ch >= 'A' && ch <= 'Z') ? '-' + ch.toLowerCase() : ch;
  }
  return out;
}

const DOM_NODE_ROOT_TYPES = new Set([
  'Node', 'Element', 'HTMLElement', 'SVGElement', 'Document', 'DocumentFragment', 'ShadowRoot',
  'CharacterData', 'Text', 'Attr',
]);

// A DOM node (or an element's `dataset`): the things whose state is
// part of the document. Events, windows, storage are not.
function isDomStateHolder(ctx, v) {
  if (!v || v.kind !== D.V.OPAQUE || !v.typeName) return false;
  if (v.typeName === 'DOMStringMap') return true;
  if (!ctx._domNodeTypeCache) ctx._domNodeTypeCache = new Map();
  const cached = ctx._domNodeTypeCache.get(v.typeName);
  if (cached !== undefined) return cached;
  let t = v.typeName;
  let isNode = false;
  const visited = new Set();
  while (t && !visited.has(t)) {
    visited.add(t);
    if (DOM_NODE_ROOT_TYPES.has(t)) { isNode = true; break; }
    const desc = dbType(ctx.typeDB, t);
    t = desc ? (desc.extends || null) : null;
  }
  ctx._domNodeTypeCache.set(v.typeName, isNode);
  return isNode;
}

// Pool kind of a property write / read on `obj`, or null.
function domPoolKindOfProp(obj, propName, forRead) {
  if (typeof propName !== 'string' || propName.length === 0) return null;
  if (obj.typeName === 'DOMStringMap') return 'attr:' + attrOfDatasetKey(propName);
  if (forRead ? DOM_TEXT_READ_PROPS.has(propName) : DOM_TEXT_WRITE_PROPS.has(propName)) return 'text';
  if (DOM_TEXT_WRITE_PROPS.has(propName)) return null;
  return 'attr:' + domAttrOfProp(propName);
}

function domPoolWrite(ctx, state, kind, val) {
  if (!kind || !val || !val.labels || val.labels.size === 0) return state;
  const prev = domCellRead(state, DOM_POOL_CELL, kind);
  return writeHeapField(state, DOM_POOL_CELL, kind, prev ? D.join(prev, val) : val);
}

// Is `cellId` an identity no OTHER access path can denote — a created
// element, an element looked up by id, `document.body`?
function isExactDomIdentity(cellId) {
  if (typeof cellId !== 'string') return false;
  const base = cellId.endsWith('.dataset') ? cellId.slice(0, -'.dataset'.length) : cellId;
  if (base.startsWith('cel:')) return true;
  if (base.indexOf('(') < 0) return true;                 // singleton
  return /^dom:[A-Za-z]*\.?getElementById\([^()]*\)$/.test(base);
}

function domPoolRead(ctx, state, obj, kind, loc) {
  if (!kind) return null;
  const cellId = obj.domCell || null;
  if (cellId && cellId.startsWith('cel:')) return null;   // holds only what was put into it
  if (kind !== 'text' && isExactDomIdentity(cellId)) return null;
  const pooled = domCellRead(state, DOM_POOL_CELL, kind);
  if (!pooled || !pooled.labels || pooled.labels.size === 0) return null;
  const a = ctx.assumptions.raise(
    REASONS.DOM_STATE,
    kind === 'text'
      ? 'text read from the DOM after analysed code wrote tainted content into it through another access path — ' +
        'the node read may be, or contain, the node written'
      : 'DOM state `' + kind.slice('attr:'.length) + '` read after analysed code wrote a tainted value to it ' +
        'through another access path — the element read may be the element written',
    loc
  );
  const ids = (pooled.assumptionIds || []).concat([a.id]);
  return D.opaque(ids, 'String', loc, pooled.labels);
}

// A property read on a DOM object that missed its own cell: the other
// face of the same state, then the pool.
function domStateFallbackRead(ctx, state, obj, propName, loc) {
  if (!isDomStateHolder(ctx, obj) || typeof propName !== 'string') return null;
  if (obj.domCell) {
    if (obj.typeName === 'DOMStringMap' && obj.domCell.endsWith('.dataset')) {
      const viaAttr = domCellRead(state, obj.domCell.slice(0, -'.dataset'.length), 'attr:' + attrOfDatasetKey(propName));
      if (viaAttr) return viaAttr;
    } else if (!DOM_TEXT_WRITE_PROPS.has(propName)) {
      const viaAttr = domCellRead(state, obj.domCell, 'attr:' + domAttrOfProp(propName));
      if (viaAttr) return viaAttr;
    }
  }
  return domPoolRead(ctx, state, obj, domPoolKindOfProp(obj, propName, true), loc);
}

// `getAttribute(name)` that missed `attr:name`: the reflecting
// property / `dataset` entry on the same element, then the pool.
function domAttrFallbackRead(ctx, state, obj, attrName, loc) {
  if (!obj || typeof attrName !== 'string') return null;
  if (obj.domCell) {
    const viaProp = domCellRead(state, obj.domCell, domPropOfAttr(attrName));
    if (viaProp) return viaProp;
    const dsKey = datasetKeyOfAttr(attrName);
    if (dsKey) {
      const viaDataset = domCellRead(state, obj.domCell + '.dataset', dsKey);
      if (viaDataset) return viaDataset;
    }
  }
  if (!isDomStateHolder(ctx, obj)) return null;
  return domPoolRead(ctx, state, obj, 'attr:' + attrName.toLowerCase(), loc);
}

// `querySelector("#id")` on the document denotes the element
// `getElementById("id")` does.
function canonicalDomCell(cell, methodName, argStrings, receiverCell) {
  if (!cell || receiverCell || methodName !== 'querySelector') return cell;
  const sel = argStrings && argStrings[0];
  const m = typeof sel === 'string' ? /^\s*#([A-Za-z_][\w-]*)\s*$/.exec(sel) : null;
  if (!m) return cell;
  const at = cell.lastIndexOf('querySelector(');
  return at < 0 ? cell : cell.slice(0, at) + 'getElementById(' + m[1] + ')';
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

// Name of the property an accessor field key stands for, or null.
function accessorPropName(k, prefix) {
  return (typeof k === 'string' && k.startsWith(prefix) && k.endsWith(ACCESSOR_SUFFIX) &&
      k.length > prefix.length + ACCESSOR_SUFFIX.length)
    ? k.slice(prefix.length, k.length - ACCESSOR_SUFFIX.length)
    : null;
}

// enumerableOwnEntries — the own enumerable string-keyed properties of
// a heap object as `[key, value]` pairs in property order, the way
// `{...o}`, `Object.assign`, `Object.keys/values/entries` and JSON
// serialisation observe them: a data property contributes its value,
// an ACCESSOR property contributes what its getter returns (the
// getter runs, with the object as `this`, so sinks inside it fire and
// its result — tainted or not — is what gets copied). A setter-only
// property reads as `undefined`.
//
// Returns `{ state, entries: [{ key, value }] }`.
async function enumerableOwnEntries(ctx, state, objVal, cell, loc, opts) {
  const entries = [];
  if (!cell || !cell.fields) return { state, entries };
  const isArr = cell.kind === 'Array' || (objVal && objVal.typeName === 'Array');
  const includeNonEnum = !!(opts && opts.includeNonEnumerable);
  const seen = new Set();

  for (const k in cell.fields) {
    if (isArr && k === 'length' && !includeNonEnum) continue;
    const gName = accessorPropName(k, GETTER_PREFIX);
    const sName = gName === null ? accessorPropName(k, SETTER_PREFIX) : null;
    const name = gName !== null ? gName : (sName !== null ? sName : k);
    if (gName === null && sName === null && isInternalFieldKey(k)) continue;
    if (isInternalFieldKey(name) || seen.has(name)) continue;
    // Non-enumerable: `defineProperty` records the property name, class
    // members inherited onto an instance cell record the field key.
    if (!includeNonEnum && cell.nonEnum && (cell.nonEnum.has(name) || cell.nonEnum.has(k))) continue;
    if (gName !== null) {
      seen.add(name);
      if (opts && opts.keysOnly) { entries.push({ key: name, value: null }); continue; }
      let joined = null;
      for (const g of accessorClosures(state, objVal, GETTER_PREFIX, name)) {
        const r = await invokeAccessor(ctx, state, g, objVal, [], loc);
        state = r.state;
        const v = r.value || D.concrete(undefined, undefined, loc);
        if (v.kind !== D.V.BOTTOM) joined = joined ? D.join(joined, v) : v;
      }
      entries.push({ key: name, value: joined || D.concrete(undefined, undefined, loc) });
      continue;
    }
    if (sName !== null) {
      // Reported once, by the getter if there is one.
      if (cell.fields[GETTER_PREFIX + name + ACCESSOR_SUFFIX] !== undefined) continue;
      seen.add(name);
      entries.push({ key: name, value: D.concrete(undefined, undefined, loc) });
      continue;
    }
    seen.add(name);
    entries.push({ key: name, value: cell.fields[k] });
  }
  return { state, entries };
}

async function applyObjectSpreadIntoFields(ctx, state, fields, srcVal, metaOut, loc) {
  const unwrapped = unwrapPromiseValue(srcVal);
  const variants = D.disjunctVariants(unwrapped);
  const weak = variants.length > 1;
  for (const sv of variants) {
    if (!sv || sv.kind === D.V.BOTTOM) continue;
    if (sv.kind === D.V.OBJECT) {
      const srcCell = D.overlayGet(state.heap, sv.objId);
      if (srcCell && srcCell.fields) {
        // Enumerable own properties; accessors are READ (their getters
        // run) and land in the copy as plain data properties.
        const own = await enumerableOwnEntries(ctx, state, sv, srcCell, loc);
        state = own.state;
        for (const ent of own.entries) {
          const k = ent.key;
          fields[k] = (weak && fields[k] !== undefined) ? D.join(fields[k], ent.value) : ent.value;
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
  return state;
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

async function applyAlloc(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  const objId = siteObjId(ctx, state, instr, instr.kind === 'ClosureCell' ? 'cc' : 'a');
  const fields = Object.create(null);
  const allocMeta = { labels: D.EMPTY_LABELS, ids: [], proto: undefined, nullProto: false };

  if (instr.entries && instr.kind === 'Object') {
    // Exact source-order evaluation of `{ a: "safe", ...evil, [k]: v }`:
    // later spreads overwrite earlier static keys, and later static/
    // computed keys overwrite earlier spreads, matching JS semantics.
    let computedIdx = 0;
    for (const entry of instr.entries) {
      if (entry.kind === 'prop') {
        const vv = D.getReg(state, entry.valReg);
        markEscapedArgsValue(ctx, vv);
        if (entry.key === '__proto__') {
          const pv = unwrapPromiseValue(vv);
          if (pv && pv.kind === D.V.CONCRETE && pv.value === null) {
            allocMeta.proto = null;
            allocMeta.nullProto = true;
          } else if (pv && pv.kind === D.V.OBJECT && pv.objId) {
            allocMeta.proto = pv.objId;
            allocMeta.nullProto = false;
          } else {
            fields[entry.key] = vv;
          }
          continue;
        }
        fields[entry.key] = vv;
      } else if (entry.kind === 'computed') {
        const keyVal = D.getReg(state, entry.keyReg);
        const valVal = D.getReg(state, entry.valReg);
        markEscapedArgsValue(ctx, valVal);
        const wrapAcc = (k) => entry.accessorKind === 'get'
          ? (GETTER_PREFIX + k + ACCESSOR_SUFFIX)
          : (entry.accessorKind === 'set' ? (SETTER_PREFIX + k + ACCESSOR_SUFFIX) : k);
        if (keyVal && keyVal.kind === D.V.CONCRETE) {
          fields[wrapAcc(String(keyVal.value))] = valVal;
        } else if (keyVal && keyVal.kind === D.V.OPAQUE && keyVal.typeName === 'Symbol') {
          fields[wrapAcc('__sym:' + (keyVal.symbolName || 'any'))] = valVal;
        } else if (keyVal && keyVal.kind === D.V.ONE_OF && Array.isArray(keyVal.values)) {
          for (let ki = 0; ki < keyVal.values.length; ki++) {
            const ks = wrapAcc(String(keyVal.values[ki]));
            fields[ks] = fields[ks] !== undefined ? D.join(fields[ks], valVal) : valVal;
          }
        } else {
          fields[wrapAcc('__computed_' + (computedIdx++) + '__')] = valVal;
        }
      } else if (entry.kind === 'spread') {
        state = await applyObjectSpreadIntoFields(ctx, state, fields, D.getReg(state, entry.reg), allocMeta, loc);
      }
    }
  } else {
    if (instr.fields) {
      for (const [key, reg] of instr.fields) {
        const fv = D.getReg(state, reg);
        markEscapedObjIds(ctx, fv);
        fields[key] = fv;
      }
    }
    // Object spread fallback (for manually constructed IR without `entries`):
    // apply spreads and conservatively join any overlapping static keys.
    if (instr.spreads && instr.kind === 'Object') {
      const staticFields = Object.create(null);
      for (const k in fields) staticFields[k] = fields[k];
      for (const k in fields) delete fields[k];
      for (const srcReg of instr.spreads) {
        state = await applyObjectSpreadIntoFields(ctx, state, fields, D.getReg(state, srcReg), allocMeta, loc);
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
        if (srcCell && (srcCell.kind === 'Set' || srcCell.kind === 'Generator' || srcCell.kind === 'Iterator')) {
          state = raiseGeneratorThrow(state, srcCell);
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
          const customIt = (srcCell.kind !== 'Array' && srcCell.kind !== 'Arguments' && srcVariants[0].typeName !== 'Array')
            ? await materializeCustomIterable(ctx, state, instr, srcVariants[0], false, loc)
            : null;
          if (customIt) {
            state = customIt.state;
            for (let k = 0; k < customIt.items.length; k++) {
              rebuilt[String(outIdx)] = customIt.items[k];
              outIdx++;
            }
          } else {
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
  if (instr.templateRaw && Array.isArray(instr.templateRaw) && instr.kind === 'Array') {
    const rawVals = instr.templateRaw.map(s => D.withFormula(D.concrete(s, 'string', loc), SMT.mkConst(s)));
    const rawArr = allocArrayFromValues(ctx, state, instr, 'traw', rawVals, rawVals.length, loc);
    state = rawArr.state;
    fields.raw = rawArr.ref;
  }
  const cellTypeName = instr.kind === 'Class'
    ? (instr.className || null)
    : null;
  const cellObj = {
    kind: instr.kind || 'object',
    fields: Object.freeze(fields),
    typeName: cellTypeName,
    origin: loc,
  };
  if (allocMeta.proto !== undefined) cellObj.proto = allocMeta.proto;
  if (allocMeta.nullProto) cellObj.nullProto = true;
  const cell = Object.freeze(cellObj);
  const existingCell = D.overlayGet(state.heap, objId);
  const canStrongOverwrite = !existingCell ||
    (!(ctx._escapedObjIds && ctx._escapedObjIds.has(objId)) &&
     !stateRegsMentionObjId(state, objId));
  const finalCell = canStrongOverwrite
    ? cell
    : D.joinObject(existingCell, cell, null, null, null, D.join);
  const refTypeName = instr.kind === 'Class' ? 'class:' + (instr.className || 'anon')
    : (instr.kind || null);
  let ref = D.objectRef(objId, refTypeName, loc, allocMeta.labels);
  if (allocMeta.ids.length > 0) ref = D.withAssumptionIds(ref, allocMeta.ids);
  if (!state._frozen) {
    state.heap.own.set(objId, finalCell);
    state.heap._ver = (state.heap._ver || 0) + 1;
    return D.setReg(state, instr.dest, ref);
  }
  const newHeap = D.overlaySet(state.heap, objId, finalCell);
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
      markEscapedArgsValue(ctx, outerVal);
      let envCellId = null;
      if (c.slotKey) {
        const colonIdx = c.slotKey.indexOf(':');
        const declFnId = colonIdx > 0 ? c.slotKey.slice(0, colonIdx) : null;
        if (declFnId) {
          if (declFnId === ctx._currentFnId) {
            envCellId = currentEnvCellId(state, declFnId);
          } else if (ctx._envCells && ctx._envCells[declFnId]) {
            envCellId = ctx._envCells[declFnId];
          }
        }
      }
      captureEntries.push({
        innerReg: c.innerReg,
        outerReg: c.outerReg,
        slotKey: c.slotKey || null,
        finalOuterReg: c.finalOuterReg || c.outerReg || null,
        isTopSlot: !!c.isTopSlot,
        envCellId,
        value: outerVal || null,
      });
    }
  }
  // Key the function object's heap cell on `instr.functionId` (plus call-site
  // context) so a hoisted `FunctionDeclaration`'s entry hoist and its lexical
  // capture-refresh `OP.FUNC` refer to the exact same function cell and
  // `.prototype` object within a given activation.
  const fnCell = siteObjId(ctx, state, { _id: instr.functionId }, 'fn');
  return D.setReg(state, instr.dest,
    D.closure(instr.functionId, captureEntries, loc, undefined, fnCell));
}

function buildArgsFingerprint(calleeFn, calleeInit, closureCaptures, thisValue, includeHeap, effectiveArgs, ignoreAssumptions) {
  const parts = [];
  const paramCount = calleeFn.params ? calleeFn.params.length : 0;
  if (calleeFn.params) {
    parts.push('p=');
    for (const paramReg of calleeFn.params) {
      const v = D.getReg(calleeInit, paramReg);
      parts.push(D.valueFingerprint(v, ignoreAssumptions));
      parts.push(',');
    }
  }
  if (effectiveArgs && effectiveArgs.length > paramCount) {
    parts.push('|ea=');
    for (let i = paramCount; i < effectiveArgs.length; i++) {
      parts.push(D.valueFingerprint(effectiveArgs[i], ignoreAssumptions));
      parts.push(',');
    }
  }
  if (closureCaptures && closureCaptures.length > 0) {
    parts.push('|c=');
    for (const c of closureCaptures) {
      if (!c) continue;
      const v = c.innerReg != null ? D.getReg(calleeInit, c.innerReg) : null;
      parts.push(D.valueFingerprint(v, ignoreAssumptions));
      parts.push(',');
    }
  }
  if (thisValue) {
    parts.push('|t=');
    parts.push(D.valueFingerprint(thisValue, ignoreAssumptions));
  }
  if (includeHeap) {
    parts.push('|h=');
    parts.push(heapIdentityTag(calleeInit.heap));
  }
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
  if (heap._trie !== undefined) {
    if (heap._mutable && heap.own && heap.own.size > 0) {
      let id = _heapIdMap.get(heap);
      if (id == null) { id = _nextHeapId++; _heapIdMap.set(heap, id); }
      return 'm' + id + ':' + (heap._ver || 0);
    }
    const keyObj = heap._trie || heap;
    let id = _heapIdMap.get(keyObj);
    if (id == null) { id = _nextHeapId++; _heapIdMap.set(keyObj, id); }
    return id + ':0';
  }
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

// True iff `candidate` adds no writes over `base` —
// i.e. same persistent trie root (and empty mutable overlays).
function isEmptyOverlayOver(candidate, base) {
  if (candidate === base) return true;
  if (!candidate || !base) return false;
  if (candidate._trie !== undefined && base._trie !== undefined) {
    return candidate._trie === base._trie &&
      (!candidate.own || candidate.own.size === 0) &&
      (!base.own || base.own.size === 0);
  }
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

// --- Promise boxes -----------------------------------------------------------
//
// A promise created by `new Promise(executor)` (or
// `Promise.withResolvers()`, or `.then()` on such a promise) is
// settled by calling its resolver functions — and those are
// first-class values: stored, passed to `setTimeout`, called from an
// XHR `onload` three callbacks later. The value the promise resolves
// to is therefore not known where the promise is created.
//
// Each such promise owns a BOX, keyed by its allocation site so that
// re-walking the site (loop, callback fixpoint) finds the same box.
// The box holds the JOIN of every value any call of its resolve /
// reject function has passed, wherever that call happened. That is a
// flow-insensitive summary, sound because it only grows. The promise
// value and both resolver values point at the box, and reads of the
// promise (`await`, `.then` reactions, property access through
// `unwrapPromiseValue`) consult it at the time of the read.
//
// Late resolution is handled by the whole-program fixpoint:
//   * a `.then` / `.catch` reaction is a registered callback whose
//     parameter is read from the box each time it is walked;
//   * the callback's return value settles the DERIVED promise's box,
//     so chains propagate;
//   * `ctx._promiseEpoch` counts box growth, and the driver keeps
//     iterating while it changes (and re-walks the top level when a
//     top-level `await` read a box that later grew).
function promiseBoxFor(ctx, key) {
  if (!ctx._promiseResolveBoxes) ctx._promiseResolveBoxes = new Map();
  let box = ctx._promiseResolveBoxes.get(key);
  if (!box) {
    box = {
      key,
      value: null,
      rejected: null,
      onFulfilled: [],
      onRejected: [],
      fired: new Set(),
      passFulfil: [],     // boxes that adopt this box's fulfilment unchanged
      passReject: [],     // boxes that adopt this box's rejection unchanged
    };
    ctx._promiseResolveBoxes.set(key, box);
  }
  return box;
}

function promiseResolverValues(box, loc) {
  const resolveFn = Object.freeze(Object.assign({},
    D.opaque([], 'Function', loc),
    { _promiseResolveToken: box.key, entityId: 'pres:' + box.key }
  ));
  const rejectFn = Object.freeze(Object.assign({},
    D.opaque([], 'Function', loc),
    { _promiseRejectToken: box.key, entityId: 'prej:' + box.key }
  ));
  return { resolveFn, rejectFn };
}

// Attach `box` to a promise value (each variant of a Disjunct).
function withPromiseBox(val, box, loc) {
  const attach = (v) => {
    const base = (v && v.kind === D.V.OPAQUE && v.typeName === 'Promise')
      ? v
      : wrapPromiseValue(v, loc);
    return Object.freeze(Object.assign({}, base, { _promiseBox: box, entityId: 'pbox:' + box.key }));
  };
  if (!val || val.kind === D.V.BOTTOM) return attach(D.opaque([], 'Promise', loc));
  if (val.kind === D.V.DISJUNCT && Array.isArray(val.variants)) {
    let acc = null;
    for (const v of val.variants) {
      const a = attach(v);
      acc = acc ? D.join(acc, a) : a;
    }
    return acc;
  }
  return attach(val);
}

// The box a `then` / `catch` call on a boxed promise
// settles: one per (parent box, call site).
function derivedPromiseBox(ctx, parentBox, instr) {
  return promiseBoxFor(ctx, 'then:' + parentBox.key + '@' + (instr && instr._id != null ? instr._id : '?'));
}

function linkPromisePassThrough(ctx, from, to, kind) {
  const list = kind === 'reject' ? from.passReject : from.passFulfil;
  if (from === to || list.indexOf(to) !== -1) return;
  list.push(to);
}

// The user-defined `then` method of a heap object (a "thenable"), or
// null. Promises of the engine's own are not heap objects.
function userThenOf(ctx, state, v, loc) {
  if (!v || v.kind !== D.V.OBJECT || !v.objId) return null;
  const cell = D.overlayGet(state.heap, v.objId);
  if (!cell || !cell.fields) return null;
  const thenVal = propLookupForVariant(ctx, state, v, { propName: 'then' }, loc);
  if (!thenVal) return null;
  const callables = D.disjunctVariants(thenVal).filter(x => x && (x.kind === D.V.CLOSURE || x.boundCall));
  if (callables.length === 0) return null;
  return callables.length === 1 ? callables[0] : D.disjunct(callables, loc);
}

// A promise resolved with `value` where `value` is, or may be, a user
// thenable (`Promise.resolve(th)`, `return th` from an async
// function): the promise adopts the thenable — its `then` is called
// with the promise's resolving functions. Returns `{ state, value }`
// with a boxed promise, or null when no variant of `value` is a
// thenable and the ordinary representation applies.
async function promiseResolvedWith(ctx, state, instr, value, loc, tag) {
  if (!value || value.kind === D.V.BOTTOM) return null;
  if (!D.disjunctVariants(value).some(v => userThenOf(ctx, state, v, loc))) return null;
  const box = promiseBoxFor(ctx, siteObjId(ctx, state, instr, tag || 'thn'));
  state = await settlePromiseBox(ctx, state, instr, box, false, value, loc);
  return { state, value: withPromiseBox(null, box, loc) };
}

// settlePromiseBox — record that `box` may be resolved (or rejected)
// with `val`, then run whatever is already waiting on it. Returns
// the state after any reactions it ran. Resolving with a promise
// adopts that promise's own outcome.
async function settlePromiseBox(ctx, state, instr, box, isReject, val, loc) {
  const work = [{ box, isReject, val }];
  const linked = new Set();
  while (work.length > 0) {
    const item = work.pop();
    const b = item.box;
    let v = item.val || D.concrete(undefined, undefined, loc);
    if (!item.isReject) {
      // Adoption: `resolve(otherPromise)`.
      const pvs = D.disjunctVariants(v);
      let plain = null;
      let adopted = false;
      for (const pv of pvs) {
        if (pv && pv.kind === D.V.OPAQUE && pv.typeName === 'Promise' &&
            (pv.resolutionValue || pv.rejectionValue || pv._promiseBox || pv.innerType)) {
          adopted = true;
          if (pv.resolutionValue) work.push({ box: b, isReject: false, val: pv.resolutionValue });
          if (pv.rejectionValue) work.push({ box: b, isReject: true, val: pv.rejectionValue });
          if (pv._promiseBox && pv._promiseBox !== b) {
            const src = pv._promiseBox;
            linkPromisePassThrough(ctx, src, b, 'fulfil');
            linkPromisePassThrough(ctx, src, b, 'reject');
            if (src.value) work.push({ box: b, isReject: false, val: src.value });
            if (src.rejected) work.push({ box: b, isReject: true, val: src.rejected });
          }
          if (!pv.resolutionValue && !pv._promiseBox && pv.innerType) {
            work.push({ box: b, isReject: false, val: unwrapPromiseVariant(pv) });
          }
        } else if (pv && userThenOf(ctx, state, pv, loc)) {
          // Adoption of a user thenable: `resolve({ then(res, rej) {…} })`
          // calls its `then` with this promise's resolving functions.
          adopted = true;
          const thenKey = b.key + '|' + pv.objId;
          if (!linked.has(thenKey)) {
            linked.add(thenKey);
            const fns = promiseResolverValues(b, loc);
            const tr = await invokeCalleeValue(ctx, state, instr, userThenOf(ctx, state, pv, loc), pv,
              [fns.resolveFn, fns.rejectFn], loc);
            state = tr.state;
          }
        } else if (pv) {
          plain = plain ? D.join(plain, pv) : pv;
        }
      }
      if (adopted) {
        if (!plain) continue;
        v = plain;
      }
    }
    const slot = item.isReject ? 'rejected' : 'value';
    const prev = b[slot];
    const next = prev ? D.join(prev, v) : v;
    if (!prev || D.valueFingerprint(next) !== D.valueFingerprint(prev)) {
      b[slot] = next;
      ctx._promiseEpoch = (ctx._promiseEpoch || 0) + 1;
    }
    // Reactions registered before this settlement run now, in the
    // settling job's state (their own walk as registered callbacks
    // covers the rest).
    const waiters = item.isReject ? b.onRejected : b.onFulfilled;
    if (waiters && waiters.length > 0) {
      const vfp = D.valueFingerprint(b[slot]);
      for (let wi = 0; wi < waiters.length; wi++) {
        const w = waiters[wi];
        const fireKey = (item.isReject ? 'R:' : 'F:') + wi + ':' + vfp;
        if (b.fired.has(fireKey)) continue;
        b.fired.add(fireKey);
        const r = await invokeCalleeValue(
          ctx, state, w.instr || instr, w.cb,
          D.concrete(undefined, undefined, w.loc || loc), [b[slot]], w.loc || loc
        );
        state = r.state;
      }
    }
    const pass = item.isReject ? b.passReject : b.passFulfil;
    for (let pi = 0; pi < pass.length; pi++) {
      const lk = b.key + '>' + pass[pi].key + ':' + slot + ':' + D.valueFingerprint(b[slot]);
      if (linked.has(lk)) continue;
      linked.add(lk);
      work.push({ box: pass[pi], isReject: item.isReject, val: b[slot] });
    }
  }
  return state;
}

// An `await` (which cannot be re-run on its own) read `box`. Remember
// what it saw while the top-level job was being walked, so the driver
// can tell whether a later settlement made that read stale.
function promiseBoxFingerprint(box) {
  return (box.value ? D.valueFingerprint(box.value) : '-') + '/' +
    (box.rejected ? D.valueFingerprint(box.rejected) : '-');
}

function noteAwaitRead(ctx, box) {
  if (!ctx._inTopLevelWalk) return;
  if (!ctx._awaitReads) ctx._awaitReads = new Map();
  ctx._awaitReads.set(box, promiseBoxFingerprint(box));
}

// True when some promise box awaited during the top-level walk has
// since been settled with more than that `await` saw.
function hasStaleAwaitReads(ctx) {
  if (!ctx._awaitReads) return false;
  for (const [box, fp] of ctx._awaitReads) {
    if (promiseBoxFingerprint(box) !== fp) return true;
  }
  return false;
}

// Values the promise boxes keep alive (heap GC roots for the driver).
function promiseBoxRoots(ctx) {
  const out = [];
  if (!ctx._promiseResolveBoxes) return out;
  for (const box of ctx._promiseResolveBoxes.values()) {
    if (box.value) out.push(box.value);
    if (box.rejected) out.push(box.rejected);
    for (const w of box.onFulfilled) if (w.cb) out.push(w.cb);
    for (const w of box.onRejected) if (w.cb) out.push(w.cb);
  }
  return out;
}

function replaceHeapCell(state, objId, cell, weak) {
  if (weak) return writeHeapCell(state, objId, cell);
  if (!state._frozen) {
    state.heap.own.set(objId, cell);
    state.heap._ver = (state.heap._ver || 0) + 1;
    return state;
  }
  const newHeap = D.overlaySet(state.heap, objId, cell);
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
  // Lexical `this` and `new.target` registers (captured by nested arrow functions).
  if (calleeFn.thisReg != null) {
    calleeInit = D.setReg(calleeInit, calleeFn.thisReg, thisValue || D.opaque([], null, loc));
  }
  const isSuperCtorCall = !!(instr && instr.isSuperCtorCall);
  const callNewTarget = isSuperCtorCall
    ? (ctx._currentNewTarget || D.concrete(undefined, undefined, loc))
    : D.concrete(undefined, undefined, loc);
  if (calleeFn.newTargetReg != null) {
    calleeInit = D.setReg(calleeInit, calleeFn.newTargetReg, callNewTarget);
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

  // Interprocedural call-stack back-edge widening (the exact dual of loop-header
  // widening): when `calleeFn.id` is already active on `state.callStack` as a
  // recursive frame (or at the exact same call site `instr._id`), widen incoming
  // parameters/args against that ancestor frame so recursive functions with
  // monotonically growing indices (`walk(arr, i + 1)`) or multi-site mutual
  // recursion (`merge@A -> merge@B -> merge@A`) converge in finite lattice
  // height with zero magic depth caps.
  let anySameFnFrame = null;
  let prevRecFrame = null;
  if (state.callStack && state.callStack.length > 0) {
    for (let si = state.callStack.length - 1; si >= 0; si--) {
      const f = state.callStack[si];
      if (f.funcId !== calleeFn.id) continue;
      if (!anySameFnFrame) anySameFnFrame = f;
      if (f.isRecursive || (instr && instr._id != null && f.callSiteId === instr._id)) {
        prevRecFrame = f;
        break;
      }
    }
  }
  const isRecursive = anySameFnFrame !== null;
  let effArgsForCall = effectiveArgs;
  if (prevRecFrame && prevRecFrame.argVals) {
    const prevArgs = prevRecFrame.argVals;
    const maxLen = Math.max(prevArgs.length, effectiveArgs ? effectiveArgs.length : 0);
    const widenedArgs = [];
    let didWidenAny = false;
    const isScalarWideningCandidate = (v) => !!(v && (
      v.kind === D.V.INTERVAL ||
      (v.kind === D.V.CONCRETE && typeof v.value === 'number') ||
      (v.kind === D.V.ONE_OF && (v.typeName === 'number' || v.typeName === 'string'))
    ));
    for (let ai = 0; ai < maxLen; ai++) {
      const pa = prevArgs[ai] || D.concrete(undefined, undefined, loc);
      const ca = (effectiveArgs && effectiveArgs[ai]) || D.concrete(undefined, undefined, loc);
      // Only widen scalar numeric/string induction arguments (`walk(arr, i + 1)`
      // or `build(s + 'x')`) across recursive call-stack back-edges; never
      // widen distinct `ObjectRef`s together, or a higher-order helper
      // (`forEach(childObj, cb)` nested inside `forEach(parentObj, cb)`) would
      // inherit `parentObj` and re-traverse the parent forever!
      if (isScalarWideningCandidate(pa) && isScalarWideningCandidate(ca) && !D.equals(pa, ca)) {
        widenedArgs.push(D.widen(pa, ca, ctx.typeDB));
        didWidenAny = true;
      } else {
        widenedArgs.push(ca);
      }
    }
    if (didWidenAny) {
      effArgsForCall = widenedArgs;
      const restIdxW = calleeFn.restParamIndex != null ? calleeFn.restParamIndex : -1;
      const normCountW = restIdxW >= 0 ? restIdxW : (calleeFn.params ? calleeFn.params.length : 0);
      for (let pi = 0; pi < normCountW && calleeFn.params && pi < calleeFn.params.length; pi++) {
        calleeInit = D.setReg(calleeInit, calleeFn.params[pi], widenedArgs[pi] || D.concrete(undefined, undefined, loc));
      }
    }
  }

  const argsFingerprint = buildArgsFingerprint(calleeFn, calleeInit, closureCaptures, thisValue, false, effArgsForCall);
  const recFp = buildArgsFingerprint(calleeFn, calleeInit, closureCaptures, thisValue, false, effArgsForCall, true);
  const recParamsFp = buildArgsFingerprint(calleeFn, calleeInit, null, thisValue, false, effArgsForCall, true);
  let hasOpaqueArg = false;
  const concParts = [];
  const inspectArgForRec = (v) => {
    if (!v) return;
    if (v.kind === D.V.OPAQUE || v.kind === D.V.TOP) {
      hasOpaqueArg = true;
    } else if (v.kind === D.V.CONCRETE) {
      concParts.push(typeof v.value + ':' + String(v.value));
    } else if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      for (let vi = 0; vi < v.variants.length; vi++) {
        const vv = v.variants[vi];
        if (vv && (vv.kind === D.V.OPAQUE || vv.kind === D.V.TOP)) hasOpaqueArg = true;
      }
    }
  };
  if (effArgsForCall) {
    for (let ai = 0; ai < effArgsForCall.length; ai++) inspectArgForRec(effArgsForCall[ai]);
  }
  const baseObjSite = (objId) => {
    if (typeof objId !== 'string') return null;
    const m = /^O:[^:]+:(i\d+|u\d+)/.exec(objId);
    return m ? m[1] : null;
  };
  let objCtx = null;
  if (thisValue && thisValue.kind === D.V.OBJECT && thisValue.objId) {
    objCtx = baseObjSite(thisValue.objId);
  }
  if (!objCtx && effArgsForCall && effArgsForCall.length > 0) {
    for (let ai = effArgsForCall.length - 1; ai >= 0; ai--) {
      const av = effArgsForCall[ai];
      if (av && av.kind === D.V.OBJECT && av.objId) {
        objCtx = baseObjSite(av.objId);
        if (objCtx) break;
      } else if (av && av.kind === D.V.DISJUNCT && Array.isArray(av.variants)) {
        for (let vi = 0; vi < av.variants.length; vi++) {
          const vv = av.variants[vi];
          if (vv && vv.kind === D.V.OBJECT && vv.objId) {
            objCtx = baseObjSite(vv.objId);
            if (objCtx) break;
          }
        }
        if (objCtx) break;
      }
    }
  }
  const argObjIds = new Set();
  const argObjSites = new Set();
  const argScalars = new Set();
  const collectArgIdentity = (v) => {
    if (!v) return;
    if (v.kind === D.V.OBJECT && v.objId) {
      argObjIds.add(v.objId);
      const bs = baseObjSite(v.objId);
      if (bs) argObjSites.add(bs);
    } else if (v.kind === D.V.CONCRETE && v.value !== undefined && v.value !== null) {
      argScalars.add(typeof v.value + ':' + String(v.value));
    } else if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      for (let vi = 0; vi < v.variants.length; vi++) {
        const vv = v.variants[vi];
        if (vv && vv.kind === D.V.OBJECT && vv.objId) {
          argObjIds.add(vv.objId);
          const bs = baseObjSite(vv.objId);
          if (bs) argObjSites.add(bs);
        } else if (vv && vv.kind === D.V.CONCRETE && vv.value !== undefined && vv.value !== null) {
          argScalars.add(typeof vv.value + ':' + String(vv.value));
        }
      }
    }
  };
  if (effArgsForCall) {
    for (let ai = 0; ai < effArgsForCall.length; ai++) collectArgIdentity(effArgsForCall[ai]);
  }
  const recursionFrame = {
    funcId: calleeFn.id,
    argsFp: argsFingerprint,
    recFp,
    recParamsFp,
    isRecursive,
    widenedRec: prevRecFrame !== null,
    callSiteId: instr._id,
    objCtx,
    hasOpaqueArg,
    concreteArgsKey: concParts.join(','),
    argObjIds,
    argObjSites,
    argScalars,
    argVals: effArgsForCall ? effArgsForCall.slice() : [],
    thisVal: thisValue || null,
  };
  if (D.callStackContains(state, recursionFrame)) {
    const a = ctx.assumptions.raise(
      REASONS.UNIMPLEMENTED,
      'recursive call to `' + (calleeFn.name || calleeFn.id) +
        '` with the same argument fingerprint already on the call stack — return value conservatively inherits all argument labels',
      loc
    );
    const reached = collectReachableHeapTaint(state, thisValue ? [thisValue, ...effArgsForCall] : effArgsForCall);
    const recChain = [a.id, ...reached.chainIds];
    state = markMayThrow(state);
    return { state, value: D.opaque(recChain, null, loc, reached.labels) };
  }
  effectiveArgs = effArgsForCall;

  // --- C3 (D7): state-correlated function summary cache ---
  const cacheAllowed = !calleeFn.isGenerator &&
    (ctx.accept == null || ctx.accept.has(REASONS.SUMMARY_REUSED));
  if (!calleeFn._summaryCache) calleeFn._summaryCache = new Map();
  // Detect whether this call can possibly read from the caller's heap:
  // if no param, capture, `this`, or liveSlot holds an ObjectRef/domCell,
  // and the function body never accesses global DOM/storage roots, its
  // result is heap-independent and can cache across arbitrary heap tags.
  if (calleeFn._readsGlobalHeap === undefined) {
    let readsGlobal = false;
    let usesThis = false;
    const GLOBAL_HEAP_ROOTS = new Set([
      'document', 'window', 'self', 'globalThis', 'localStorage', 'sessionStorage',
    ]);
    for (const [, blk] of calleeFn.cfg.blocks) {
      for (const ins of blk.instructions) {
        if (ins.op === OP.GET_THIS) usesThis = true;
        if (ins.op === OP.SET_GLOBAL ||
            (ins.op === OP.GET_GLOBAL && GLOBAL_HEAP_ROOTS.has(ins.name))) {
          readsGlobal = true;
        }
      }
    }
    calleeFn._readsGlobalHeap = readsGlobal;
    calleeFn._usesThis = usesThis;
  }
  const valueHasHeapHandle = (v) => {
    if (!v) return false;
    if (v.kind === D.V.OBJECT || v.domCell) return true;
    if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      for (let i = 0; i < v.variants.length; i++) {
        const vv = v.variants[i];
        if (vv && (vv.kind === D.V.OBJECT || vv.domCell)) return true;
      }
    }
    return false;
  };
  let heapIndependentInputs = !calleeFn._readsGlobalHeap &&
    (!calleeFn._usesThis || !valueHasHeapHandle(thisValue));
  if (heapIndependentInputs && calleeFn.params) {
    for (let i = 0; i < calleeFn.params.length; i++) {
      if (valueHasHeapHandle(D.getReg(calleeInit, calleeFn.params[i]))) {
        heapIndependentInputs = false;
        break;
      }
    }
  }
  if (heapIndependentInputs && effectiveArgs) {
    for (let i = 0; i < effectiveArgs.length; i++) {
      if (valueHasHeapHandle(effectiveArgs[i])) {
        heapIndependentInputs = false;
        break;
      }
    }
  }
  if (heapIndependentInputs && closureCaptures) {
    for (let i = 0; i < closureCaptures.length; i++) {
      const c = closureCaptures[i];
      if (c && c.innerReg != null && valueHasHeapHandle(D.getReg(calleeInit, c.innerReg))) {
        heapIndependentInputs = false;
        break;
      }
    }
  }
  const pathKey = ctx.currentPath ? ctx.currentPath.expr : '';
  const heapTag = heapIdentityTag(calleeInit.heap);
  const needsLiveSlots = !!(closureCaptures && closureCaptures.length > 0) || calleeFn._hasNestedClosureCall;
  if (calleeFn._hasNestedClosureCall === undefined) {
    let hasNested = false;
    for (const [, blk] of calleeFn.cfg.blocks) {
      for (const ins of blk.instructions) {
        if (ins.op === OP.FUNC || (ins.op === OP.CALL && !ins.thisArg) || ins.op === OP.NEW) {
          // Could invoke a closure that reads enclosing `_liveSlots`.
          if (ins.op === OP.FUNC) { hasNested = true; break; }
          if (ins.op === OP.CALL && ins.calleeName &&
              ins.calleeName !== 'String' && ins.calleeName !== 'Number' &&
              ins.calleeName !== 'Boolean' && ins.calleeName !== 'Array' &&
              ins.calleeName !== 'Object' && ins.calleeName !== 'RegExp' &&
              ins.calleeName !== 'parseInt' && ins.calleeName !== 'parseFloat' &&
              ins.calleeName !== 'isNaN' && ins.calleeName !== 'isFinite' &&
              ins.calleeName !== 'encodeURIComponent' && ins.calleeName !== 'decodeURIComponent') {
            hasNested = true; break;
          }
        }
      }
      if (hasNested) break;
    }
    calleeFn._hasNestedClosureCall = hasNested;
  }
  const effLiveSlotsKey = (closureCaptures && closureCaptures.length > 0) || calleeFn._hasNestedClosureCall
    ? liveSlotsKey : '';
  const pureArgsFp = (heapIndependentInputs && !calleeFn._usesThis && thisValue)
    ? buildArgsFingerprint(calleeFn, calleeInit, closureCaptures, null, false, effectiveArgs)
    : argsFingerprint;
  // Promise boxes are state the heap tag does not cover: a summary
  // computed before a box was settled must not be replayed after.
  const boxEpochKey = (ctx._promiseResolveBoxes && ctx._promiseResolveBoxes.size > 0)
    ? '|pe=' + (ctx._promiseEpoch || 0)
    : '';
  const pureCacheKey = heapIndependentInputs
    ? ('b=' + calleeFn.id + '|a=' + pureArgsFp + '|p=' + pathKey + '|s=' + effLiveSlotsKey + boxEpochKey)
    : null;
  const baseCacheKey = 'b=' + calleeFn.id + '|a=' + argsFingerprint + '|h=' + heapTag + '|p=' + pathKey + '|s=' + effLiveSlotsKey + boxEpochKey;
  const siteCacheKey = baseCacheKey + '|cs=' + instr._id;
  let calleeResult = cacheAllowed
    ? ((pureCacheKey && calleeFn._summaryCache.get(pureCacheKey)) ||
       calleeFn._summaryCache.get(baseCacheKey) ||
       calleeFn._summaryCache.get(siteCacheKey) || null)
    : null;
  let cacheHit = !!calleeResult;
  if (cacheHit) {
    ctx.assumptions.raise(
      REASONS.SUMMARY_REUSED,
      'call to `' + (calleeFn.name || calleeFn.id) + '` replayed from summary cache instead of walking fresh',
      loc
    );
  }

  if ((!calleeFn.params || calleeFn.params.length === 0) &&
      (!effectiveArgs || effectiveArgs.length === 0)) {
    if (!ctx._syncInvokedZeroArgFns) ctx._syncInvokedZeroArgFns = new Set();
    ctx._syncInvokedZeroArgFns.add(calleeFn.id);
  }
  // Functions the analysed code itself calls (see entry points: a
  // function published on the global object is an entry point only
  // while nothing analysed calls it).
  if (!ctx._invokedFns) ctx._invokedFns = new Set();
  ctx._invokedFns.add(calleeFn.id);
  calleeInit = D.pushCallStack(calleeInit, recursionFrame);

  const savedPath = ctx.currentPath;
  const savedBlockId = ctx.currentBlockId;
  const savedThis = ctx._currentThisValue;
  const savedNewTarget = ctx._currentNewTarget;
  const savedLiveSlots = ctx._liveSlots;
  const savedEnvCells = ctx._envCells;
  const savedEffArgs = ctx._currentEffectiveArgs;
  const savedFrameArgsIds = ctx._frameArgsIds;
  const savedGenYields = ctx._currentGeneratorYields;
  const calleeEnvCellId = currentEnvCellId(calleeInit, calleeFn.id);
  const nextEnvCells = Object.assign(Object.create(null), savedEnvCells || null);
  if (closureCaptures && closureCaptures.length > 0) {
    for (let ci = 0; ci < closureCaptures.length; ci++) {
      const cap = closureCaptures[ci];
      if (cap && cap.slotKey && cap.envCellId) {
        const colonIdx = cap.slotKey.indexOf(':');
        if (colonIdx > 0) nextEnvCells[cap.slotKey.slice(0, colonIdx)] = cap.envCellId;
      }
    }
  }
  nextEnvCells[calleeFn.id] = calleeEnvCellId;
  const genYieldBag = calleeFn.isGenerator ? { items: [], exact: true } : null;
  if (!cacheHit) {
    // An arrow function has no `this` of its own: one that reads
    // `this` directly (rather than through its host's lexical
    // register) sits at the top level, where `this` is the global.
    ctx._currentThisValue = calleeFn.isArrow ? null : (thisValue || null);
    ctx._currentNewTarget = callNewTarget;
    ctx._liveSlots = mergedLiveSlots;
    ctx._envCells = nextEnvCells;
    ctx._currentEffectiveArgs = effectiveArgs;
    ctx._frameArgsIds = null;
    if (calleeFn.isGenerator) ctx._currentGeneratorYields = genYieldBag;
    const flowsBefore = ctx.taintFlows ? ctx.taintFlows.length : 0;
    try {
      const analyse = getAnalyseFunction();
      calleeResult = await analyse(ctx.module, calleeFn, calleeInit, ctx);
    } finally {
      if (ctx._frameArgsIds && ctx._activeArgsCount) {
        for (let ai = 0; ai < ctx._frameArgsIds.length; ai++) {
          const aid = ctx._frameArgsIds[ai];
          const prev = ctx._activeArgsCount.get(aid) || 0;
          if (prev <= 1) ctx._activeArgsCount.delete(aid);
          else ctx._activeArgsCount.set(aid, prev - 1);
        }
      }
      ctx.currentPath = savedPath;
      ctx.currentBlockId = savedBlockId;
      ctx._currentThisValue = savedThis;
      ctx._currentNewTarget = savedNewTarget;
      ctx._liveSlots = savedLiveSlots;
      ctx._envCells = savedEnvCells;
      ctx._currentEffectiveArgs = savedEffArgs;
      ctx._frameArgsIds = savedFrameArgsIds;
      ctx._currentGeneratorYields = savedGenYields;
    }
    const flowsAfter = ctx.taintFlows ? ctx.taintFlows.length : 0;
    let freshEnvSnapshot = null;
    if (calleeResult && calleeResult.exitState && calleeFn._finalSlotRegs) {
      const capturedKeys = getCapturedSlotKeySet(ctx);
      for (const sk in calleeFn._finalSlotRegs) {
        if (capturedKeys && !capturedKeys.has(sk)) continue;
        const v = D.getReg(calleeResult.exitState, calleeFn._finalSlotRegs[sk]);
        if (v && v.kind !== D.V.BOTTOM) {
          if (!freshEnvSnapshot) freshEnvSnapshot = Object.create(null);
          freshEnvSnapshot[sk] = v;
        }
      }
    }
    if (cacheAllowed && calleeResult && calleeResult.exitState && flowsAfter === flowsBefore) {
      const heapClean = isEmptyOverlayOver(calleeResult.exitState.heap, state.heap) &&
        (!calleeResult.thrownHeap || isEmptyOverlayOver(calleeResult.thrownHeap, state.heap));
      // Cross-call-site caching is alias-safe whenever the callee does not
      // return an ObjectRef to a freshly allocated heap cell (factory
      // functions like `makeObj()` still cache per-call-site via siteCacheKey).
      const rv = calleeResult.returnValue;
      const returnsObjRef = !!(rv && (rv.kind === D.V.OBJECT ||
        (rv.kind === D.V.DISJUNCT && rv.variants && rv.variants.some(v => v && v.kind === D.V.OBJECT))));
      const storeKey = (pureCacheKey && heapClean && !returnsObjRef)
        ? pureCacheKey
        : ((heapClean || !returnsObjRef) ? baseCacheKey : siteCacheKey);
      const thrownClean = !calleeResult.thrownHeap || isEmptyOverlayOver(calleeResult.thrownHeap, state.heap);
      calleeFn._summaryCache.set(storeKey, {
        exitHeap: heapClean ? null : calleeResult.exitState.heap,
        envSnapshot: freshEnvSnapshot,
        returnValue: calleeResult.returnValue,
        thrownValue: calleeResult.thrownValue || null,
        thrownHeap: thrownClean ? null : calleeResult.thrownHeap,
        alwaysThrows: !!calleeResult.alwaysThrows,
        mayThrow: !!calleeResult.mayThrow,
        heapClean,
      });
    }
    if (calleeResult) {
      calleeResult = Object.assign({}, calleeResult, {
        exitHeap: calleeResult.exitState ? calleeResult.exitState.heap : null,
        envSnapshot: freshEnvSnapshot,
      });
    }
  }
  // Adopt the callee's heap writes so method-body side
  // effects on `this` are visible to the caller. We only
  // replace the heap if the callee actually wrote something
  // — if the callee's exit heap is an empty overlay whose
  // parent is the caller's original heap (or a heapClean
  // pure cache hit), there are no new writes and we keep
  // the caller's heap reference unchanged.
  const preCallHeap = state.heap;
  if (calleeResult && !calleeResult.heapClean) {
    const calleeExitHeap = calleeResult.exitHeap || (calleeResult.exitState && calleeResult.exitState.heap) || null;
    if (calleeExitHeap && !isEmptyOverlayOver(calleeExitHeap, state.heap)) {
      state = D.withHeap(state, calleeExitHeap);
    }
  }
  // Persist final values of any lexical slots in `calleeFn` that are captured
  // by inner closures, so closures that escape `calleeFn` (UMD/IIFE factories,
  // hoisted functions capturing later declarations, or reassigned bindings)
  // observe the live post-initialization lexical environment on `state.heap`.
  if (calleeResult && calleeResult.envSnapshot) {
    const existingEnv = D.overlayGet(state.heap, calleeEnvCellId);
    const envFields = existingEnv && existingEnv.fields
      ? Object.assign(Object.create(null), existingEnv.fields)
      : Object.create(null);
    for (const sk in calleeResult.envSnapshot) {
      const v = calleeResult.envSnapshot[sk];
      envFields[sk] = envFields[sk] ? D.join(envFields[sk], v) : v;
    }
    const envCell = Object.freeze({
      kind: 'Env',
      fields: Object.freeze(envFields),
      typeName: null,
      origin: loc,
    });
    state = writeHeapCell(state, calleeEnvCellId, envCell);
  }
  // Merge only cells/fields that were actually created or modified along the
  // callee's throw path (relative to `preCallHeap`) so thrown error objects
  // and pre-throw mutations stay visible to enclosing `catch` blocks without
  // reverting strong updates performed along the callee's normal return path.
  if (calleeResult && calleeResult.thrownHeap &&
      !isEmptyOverlayOver(calleeResult.thrownHeap, preCallHeap)) {
    const tDelta = D.overlaysDelta(calleeResult.thrownHeap, preCallHeap);
    let nextHeap = state.heap;
    for (const k of tDelta.keys) {
      const tc = D.overlayGet(calleeResult.thrownHeap, k);
      if (!tc) continue;
      const pc = D.overlayGet(preCallHeap, k);
      if (tc === pc) continue;
      const sc = D.overlayGet(nextHeap, k);
      if (!pc || !sc) {
        const merged = sc ? D.joinObject(sc, tc) : tc;
        if (merged !== sc) nextHeap = D.overlaySet(nextHeap, k, merged);
        continue;
      }
      if (!tc.fields) continue;
      let nf = null;
      for (const f in tc.fields) {
        const tv = tc.fields[f];
        const pv = pc.fields ? pc.fields[f] : undefined;
        if (tv === pv || (tv && pv && D.equals(tv, pv))) continue;
        const sv = sc.fields ? sc.fields[f] : undefined;
        const jv = (sv && tv) ? D.join(sv, tv) : (tv || sv);
        if (jv !== sv) {
          if (!nf) nf = Object.assign(Object.create(null), sc.fields || null);
          nf[f] = jv;
        }
      }
      if (nf) {
        const updated = Object.freeze(Object.assign({}, sc, { fields: Object.freeze(nf) }));
        nextHeap = D.overlaySet(nextHeap, k, updated);
      }
    }
    if (nextHeap !== state.heap) state = D.withHeap(state, nextHeap);
  }

  // Generator functions return an iterable Generator object carrying all
  // yielded (and `yield*`-delegated) values, its exact step cursor, and its
  // return value; `ctx._generatorMeta` retains invocation context so two-way
  // `gen.next(arg)` / `gen.throw(err)` can re-walk with consumer-supplied values.
  if (calleeFn.isGenerator) {
    let genRet = (calleeResult && calleeResult.returnValue) || null;
    if (!genRet && calleeFn.returns && calleeFn.returns.length > 0 && calleeResult && calleeResult.exitState) {
      for (const retReg of calleeFn.returns) {
        const v = D.getReg(calleeResult.exitState, retReg);
        if (v) genRet = genRet ? D.join(genRet, v) : v;
      }
    }
    const genId = siteObjId(ctx, state, instr, 'gen');
    const gFields = Object.create(null);
    const items = genYieldBag ? genYieldBag.items : [];
    for (let i = 0; i < items.length; i++) {
      gFields[String(i)] = items[i];
    }
    gFields.__genCursor__ = D.concrete(0, 'number', loc);
    if (genRet && genRet.kind !== D.V.BOTTOM) gFields.__genReturn__ = genRet;
    // The body runs when the generator is CONSUMED, so what it throws
    // surfaces at `next()` / `for…of` / spread, not at this call.
    const genThrown = calleeResult && calleeResult.thrownValue;
    if (genThrown && genThrown.kind !== D.V.BOTTOM) gFields.__genThrown__ = genThrown;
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
    if (!ctx._generatorMeta) ctx._generatorMeta = new Map();
    ctx._generatorMeta.set(genId, {
      callee: calleeVariant,
      calleeFn,
      thisValue: thisValue || D.concrete(undefined, undefined, loc),
      args: effectiveArgs ? effectiveArgs.slice() : [],
      nextArg: null,
      throwArg: null,
      loc,
    });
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
  const alwaysThrows = !!(calleeResult && calleeResult.alwaysThrows);
  const calleeMayThrow = !!(calleeResult && calleeResult.mayThrow);
  // An async function returns a Promise: `resolutionValue` carries what
  // the body returned and `rejectionValue` carries any uncaught `throw`.
  // A synchronous function propagates its uncaught `thrownValue` into
  // `__pendingThrown__` so an enclosing try/catch handler binds it.
  if (calleeFn.isAsync && (returnValue || thrownValue)) {
    const adopted = (!alwaysThrows && !thrownValue)
      ? await promiseResolvedWith(ctx, state, instr, returnValue, loc, 'athn')
      : null;
    if (adopted) {
      state = adopted.state;
      returnValue = adopted.value;
    } else {
      returnValue = wrapPromiseValue(alwaysThrows ? null : returnValue, loc, thrownValue);
    }
  } else if (!calleeFn.isAsync && alwaysThrows && thrownValue && thrownValue.kind !== D.V.BOTTOM) {
    state = markDefiniteThrow(ctx, state, thrownValue, loc);
  } else if (!calleeFn.isAsync && thrownValue && thrownValue.kind !== D.V.BOTTOM) {
    const prevThrown = D.getReg(state, '__pendingThrown__');
    const nextThrown = (prevThrown && prevThrown.kind !== D.V.BOTTOM)
      ? D.join(prevThrown, thrownValue)
      : thrownValue;
    state = D.setReg(state, '__pendingThrown__', nextThrown);
  } else if (!calleeFn.isAsync && calleeMayThrow) {
    state = markMayThrow(state);
  }
  if (!returnValue) {
    returnValue = D.concrete(undefined, undefined, loc);
  }
  markEscapedArgsValue(ctx, returnValue);
  if (thrownValue) markEscapedObjIds(ctx, thrownValue);
  return { state, value: returnValue };
}

// Invoke a dynamic callee Value (used by Function.prototype.call/apply,
// Array higher-order methods, Promise.then chaining, and Disjunct
// callee fan-out). Returns `{ state, value }`.
function objectToStringTagSingle(state, val, db) {
  const target = unwrapPromiseValue(val);
  if (!target || (target.kind === D.V.CONCRETE && target.value === undefined)) return 'Undefined';
  if (target.kind === D.V.CONCRETE && target.value === null) return 'Null';
  if (target.kind === D.V.CONCRETE) {
    if (target.value instanceof RegExp ||
        (typeof target.value === 'object' && target.value && typeof target.value.pattern === 'string')) {
      return 'RegExp';
    }
    const tv = typeof target.value;
    if (tv === 'string') return 'String';
    if (tv === 'number') return 'Number';
    if (tv === 'boolean') return 'Boolean';
    return null;
  }
  if (target.kind === D.V.ONE_OF) {
    if (target.typeName === 'string') return 'String';
    if (target.typeName === 'number') return 'Number';
    if (target.typeName === 'boolean') return 'Boolean';
    return null;
  }
  if (target.kind === D.V.INTERVAL) return 'Number';
  if (target.kind === D.V.STR_PATTERN) return 'String';
  if (target.kind === D.V.CLOSURE || target.kind === D.V.BOUND_METHOD || target.boundCall) return 'Function';
  if (target.kind === D.V.KEY_LIST) return 'Array';
  if (target.kind === D.V.OBJECT && target.objId) {
    const c = D.overlayGet(state.heap, target.objId);
    if (c && (c.kind === 'Array' || target.typeName === 'Array')) return 'Array';
    if (c && (c.kind === 'RegExp' || target.typeName === 'RegExp')) return 'RegExp';
    if (c && (c.kind === 'Map' || c.kind === 'Set' || c.kind === 'Date' || c.kind === 'Error')) return c.kind;
    return 'Object';
  }
  if (target.kind === D.V.OPAQUE && target.typeName) {
    if (target.typeName === 'String') return 'String';
    if (target.typeName === 'Boolean') return 'Boolean';
    if (target.typeName === 'Number') return 'Number';
    if (target.typeName === 'Function') return 'Function';
    if (target.typeName === 'Document') return 'HTMLDocument';
    if (db && dbType(db, target.typeName)) {
      const td = dbType(db, target.typeName);
      if (td && (td.call || td.construct)) return 'Function';
      if (td && td.builtinName) return td.builtinName;
      return target.typeName;
    }
  }
  return null;
}

function objectToStringTag(state, val, db) {
  const target = unwrapPromiseValue(val);
  if (target && target.kind === D.V.DISJUNCT && Array.isArray(target.variants) && target.variants.length > 0) {
    let common = null;
    for (let i = 0; i < target.variants.length; i++) {
      const t = objectToStringTagSingle(state, target.variants[i], db);
      if (!t) return null;
      if (common === null) common = t;
      else if (common !== t) return null;
    }
    return common;
  }
  return objectToStringTagSingle(state, target, db);
}

async function dispatchBuiltinBoundMethod(ctx, state, instr, effCallee, effThis, effArgs, loc) {
  if (!effCallee || effCallee.kind !== D.V.BOUND_METHOD) return null;
  if (effCallee.namespaceName && effCallee.methodName) {
    const nsRecv = D.opaque([], effCallee.ownerType, loc);
    const nsInstr = {
      _id: instr._id,
      calleeName: null,
      methodName: effCallee.methodName,
      args: [],
      spreadAt: null,
    };
    const res = await applyBuiltinMethodCall(ctx, state, nsInstr, nsRecv, effArgs, loc, effCallee);
    if (res) return res;
    return null;
  }
  if (effCallee.ownerType === 'Function' && effCallee.methodName === 'toString') {
    const target = unwrapPromiseValue(effThis);
    const bn = TDB.builtinNameOf(ctx.typeDB, target);
    if (bn) {
      return { state, value: D.concrete('function ' + bn + '() { [native code] }', 'string', loc) };
    }
    if (target && target.kind === D.V.BOUND_METHOD && target.methodName) {
      return { state, value: D.concrete('function ' + target.methodName + '() { [native code] }', 'string', loc) };
    }
    return { state, value: D.opaque([], 'String', loc) };
  }
  if (effCallee.ownerType === 'Object' && effCallee.methodName === 'toString') {
    const vars = D.disjunctVariants(unwrapPromiseValue(effThis));
    let acc = null;
    let allKnown = vars.length > 0;
    for (let i = 0; i < vars.length; i++) {
      const tag = objectToStringTag(state, vars[i], ctx.typeDB);
      if (!tag) { allKnown = false; break; }
      const v = D.concrete('[object ' + tag + ']', 'string', loc);
      acc = acc ? D.join(acc, v) : v;
    }
    if (allKnown && acc) {
      return { state, value: acc };
    }
    return { state, value: D.opaque([], 'String', loc) };
  }
  // `Object.prototype.valueOf` returns its receiver unchanged.
  if (effCallee.ownerType === 'Object' && effCallee.methodName === 'valueOf' && effThis) {
    const recv = unwrapPromiseValue(effThis);
    if (recv && recv.kind !== D.V.BOTTOM &&
        !(recv.kind === D.V.CONCRETE && (recv.value === null || recv.value === undefined))) {
      return { state, value: recv };
    }
  }
  if (effCallee.ownerType === 'Object' && effCallee.methodName === 'hasOwnProperty') {
    const res = evalObjectHasKey(state, effThis, effArgs[0], false, loc, ctx.typeDB);
    if (res) return { state, value: res };
    return { state, value: D.opaque([], 'Boolean', loc) };
  }
  // Any other detached prototype method (`Array.prototype.slice.call(x)`,
  // `String.prototype.trim.call(s)`, `Number.prototype.toFixed.call(n, 2)`):
  // run the receiver-typed built-in model with the explicit `this`.
  if (effThis && effCallee.methodName && effCallee.ownerType !== 'Function') {
    const detachedInstr = {
      _id: instr._id,
      calleeName: null,
      methodName: effCallee.methodName,
      args: [],
      spreadAt: null,
    };
    // An Array method borrowed for an array-LIKE object
    // (`[].slice.call({0: x, length: 1})`) reads `length` and the
    // index properties: run the Array model on that view.
    if (effCallee.ownerType === 'Array') {
      const view = arrayLikeView(ctx, state, detachedInstr, effThis, loc);
      if (view) {
        const vRes = await applyBuiltinMethodCall(ctx, view.state, detachedInstr, view.value, effArgs, loc, effCallee);
        if (vRes) return vRes;
      }
    }
    const bmRes = await applyBuiltinMethodCall(ctx, state, detachedInstr, effThis, effArgs, loc, effCallee);
    if (bmRes) return bmRes;
  }
  return null;
}

// arrayLikeView — the Array an Array.prototype method sees when its
// receiver is a plain object with a `length` and index properties.
// Returns `{ state, value }` (a fresh Array holding the indexed
// elements; exact when `length` is a known integer, otherwise a
// widened one), or null when the receiver is not such an object —
// real arrays, `arguments` and typed collections keep their own models.
function arrayLikeView(ctx, state, instr, recv, loc) {
  const v = unwrapPromiseValue(recv);
  // A host list (`NodeList`, `HTMLCollection`, `FileList`): unknown
  // length, elements of the type the TypeDB says it iterates.
  if (v && v.kind === D.V.OPAQUE && v.typeName && v.typeName !== 'Array') {
    const elemType = iteratedElementTypeForValue(ctx, v);
    if (!elemType) return null;
    const elem = D.opaque(v.assumptionIds || [], elemType, loc, v.labels);
    const hostRes = allocArrayFromValues(ctx, state, instr, 'alv', [elem], null, loc);
    return { state: hostRes.state, value: hostRes.ref };
  }
  if (!v || v.kind !== D.V.OBJECT || !v.objId) return null;
  const cell = D.overlayGet(state.heap, v.objId);
  if (!cell || !cell.fields || (cell.kind !== 'Object' && cell.kind !== 'object')) return null;
  if (isArrayCell(v, cell) || cell.fields.length === undefined) return null;
  const lenV = cell.fields.length;
  const exact = (lenV.kind === D.V.CONCRETE && typeof lenV.value === 'number' &&
    Number.isInteger(lenV.value) && lenV.value >= 0) ? lenV.value : null;
  const items = [];
  if (exact !== null) {
    for (let i = 0; i < exact; i++) {
      const fv = cell.fields[String(i)];
      items.push(fv !== undefined ? fv : D.concrete(undefined, undefined, loc));
    }
  } else {
    let joined = null;
    for (const k in cell.fields) {
      if (!/^\d+$/.test(k)) continue;
      joined = joined ? D.join(joined, cell.fields[k]) : cell.fields[k];
    }
    const dyn = cell.fields.__any__ || cell.fields.__opaqueSource__ || null;
    if (dyn) joined = joined ? D.join(joined, dyn) : dyn;
    if (joined) items.push(joined);
  }
  const res = allocArrayFromValues(ctx, state, instr, 'alv', items, exact, loc);
  return { state: res.state, value: res.ref };
}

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
  if (effCallee && effCallee._proxyRevokeTarget) {
    state = writeHeapField(state, effCallee._proxyRevokeTarget, '__revoked__', D.concrete(true, 'boolean', loc));
    return { state, value: D.concrete(undefined, undefined, loc) };
  }
  if (effCallee && effCallee.kind === D.V.OBJECT && effCallee.objId) {
    const pCell = D.overlayGet(state.heap, effCallee.objId);
    if (pCell && pCell.kind === 'Proxy' && pCell.fields) {
      if (pCell.fields.__revoked__ && pCell.fields.__revoked__.kind === D.V.CONCRETE && pCell.fields.__revoked__.value === true) {
        state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
        return { state, value: D.bottom() };
      }
      const pTarget = pCell.fields.__proxyTarget__;
      const pHandler = pCell.fields.__proxyHandler__;
      const applyTrap = getProxyTrap(state, pHandler, 'apply');
      if (applyTrap) {
        const argArr = allocArrayFromValues(ctx, state, instr, 'pa', effArgs, effArgs.length, loc);
        return await invokeCalleeValue(
          ctx, argArr.state, instr, applyTrap, pHandler,
          [pTarget, effThis || D.concrete(undefined, undefined, loc), argArr.ref], loc
        );
      }
      if (pTarget) {
        return await invokeCalleeValue(ctx, state, instr, pTarget, effThis, effArgs, loc);
      }
    }
  }
  if (effCallee && (effCallee._promiseResolveToken || effCallee._promiseRejectToken) && ctx._promiseResolveBoxes) {
    const isReject = !effCallee._promiseResolveToken;
    const box = ctx._promiseResolveBoxes.get(effCallee._promiseResolveToken || effCallee._promiseRejectToken);
    if (box) {
      state = await settlePromiseBox(ctx, state, instr, box, isReject,
        effArgs[0] || D.concrete(undefined, undefined, loc), loc);
    }
    return { state, value: D.concrete(undefined, undefined, loc) };
  }
  const syntheticInstr = {
    _id: instr._id,
    calleeName: null,
    methodName: (effCallee && effCallee.kind === D.V.BOUND_METHOD) ? effCallee.methodName : null,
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
  // Detached Object.prototype.toString / hasOwnProperty, Function.prototype.toString,
  // Array.prototype.*, and TypeDB static namespace methods (`Object.getPrototypeOf`, `Array.isArray`, ...).
  if (effCallee && effCallee.kind === D.V.BOUND_METHOD) {
    const bmRes = await dispatchBuiltinBoundMethod(ctx, state, syntheticInstr, effCallee, effThis, effArgs, loc);
    if (bmRes) return bmRes;
  }
  const tdbRes = resolveCallReturnViaDB(ctx, state, syntheticInstr, effThis, effArgs, loc, effCallee, false);
  if (tdbRes) {
    // A TypeDB-described method reached indirectly
    // (`[].forEach.call(nodeList, fn)`, `el.addEventListener.call(el, …)`)
    // invokes / registers its callback arguments just as a direct call does.
    if (effCallee && effCallee.kind === D.V.BOUND_METHOD && syntheticInstr.methodName) {
      await walkCallbackArgs(ctx, state, syntheticInstr, effThis, effArgs, loc, effCallee);
    }
    const nextState = applyCallWrites(ctx, state, effThis, effArgs, tdbRes.desc, loc);
    return { state: nextState, value: tdbRes.value };
  }
  const reached = collectReachableHeapTaint(state, effThis ? [effThis, ...effArgs] : effArgs);
  // A callee value the analysis cannot see into, invoked indirectly
  // (`f.call(x, v)`, a stored callback): same contract as a direct
  // unresolved call.
  const chain = reached.chainIds.slice();
  const isUnknownCallable = !!(effCallee && (effCallee.kind === D.V.TOP ||
    (effCallee.kind === D.V.OPAQUE && !effCallee.unknownMemberOf &&
     (!effCallee.typeName || effCallee.typeName === 'Function' || effCallee.typeName === 'Object'))));
  if (isUnknownCallable) {
    const a = ctx.assumptions.raise(
      REASONS.OPAQUE_CALL,
      'indirect call to an unresolved or unanalysed callee — return value conservatively inherits all argument labels',
      loc,
      { chain: chain.length > 0 ? chain : undefined }
    );
    chain.push(a.id);
    recordCallTaintEscapes(ctx, state, syntheticInstr, loc, effCallee, effThis, effArgs,
      unresolvedCalleeReason(ctx, effCallee), a.id);
  }
  return { state, value: D.opaque(chain, null, loc, reached.labels) };
}




// --- Taint escapes ---------------------------------------------------------
//
// A tainted value handed to code the analysis cannot see — an
// unresolved callee, a function from a module that was not provided,
// a property of an object of unknown origin — has LEFT the analysed
// program. Whether it reaches a sink there is unknowable, so it is
// neither a finding nor nothing: it is recorded as a first-class
// `TaintEscape` on the trace (`trace.taintEscapes`), tied to the
// soundness assumption raised at the same site.
//
// One record per (site, role, argument index); later arrivals at the
// same site merge their sources and disjoin their path.
function describeCallee(instr, callee, thisValue) {
  if (instr && instr.calleeName) return instr.calleeName;
  const m = (instr && instr.methodName) || (callee && callee.unknownMemberName) || null;
  if (m) {
    const recv = thisValue
      ? (thisValue.globalName || thisValue.typeName || null)
      : null;
    return (recv ? recv : '<expr>') + '.' + m;
  }
  if (callee && callee.globalName) return callee.globalName;
  return '<expr>';
}

function recordTaintEscape(ctx, state, loc, spec) {
  if (ctx.taintEnabled === false || !ctx.taintEscapes) return;
  const raw = spec.value;
  if (!raw || raw.kind === D.V.BOTTOM) return;
  // The value itself, or — for a container — an Opaque summarising
  // every label reachable through it.
  let carrier = unwrapPromiseValue(raw);
  if (!carrier.labels || carrier.labels.size === 0 ||
      carrier.kind === D.V.OBJECT || carrier.kind === D.V.DISJUNCT) {
    const reached = collectReachableHeapTaint(state, [raw]);
    if (reached.labels.size === 0) return;
    carrier = D.opaque(reached.chainIds, null,
      (raw.provenance && raw.provenance.length > 0) ? raw.provenance : loc, reached.labels);
  }
  // Reuse the flow recorder for source attribution (label, location,
  // delivery, handler context) without emitting a flow.
  const shim = Object.create(ctx);
  shim.taintFlows = [];
  shim._emittedFlowsByKey = new Map();
  shim.nextFlowId = 0;
  shim.taintEnabled = true;
  emitTaintFlow(shim, { type: 'escape', prop: spec.callee, severity: 'info', exploit: null }, loc, carrier, null);
  const proto = shim.taintFlows[0];
  if (!proto) return;
  const key = (loc && loc.file ? loc.file : '') + ':' + (loc && loc.pos != null ? loc.pos : -1) +
    '|' + spec.role + '|' + (spec.argIndex != null ? spec.argIndex : '');
  if (!ctx._taintEscapesByKey) ctx._taintEscapesByKey = new Map();
  const prev = ctx._taintEscapesByKey.get(key);
  if (prev) {
    const seen = new Set(prev.source.map(s => s.label + '|' + (s.delivery || '') + '|' + (s.queryParam || '')));
    for (const s of proto.source) {
      const k = s.label + '|' + (s.delivery || '') + '|' + (s.queryParam || '');
      if (!seen.has(k)) { seen.add(k); prev.source.push(s); }
    }
    prev.pathFormula = D.joinPaths(prev.pathFormula, proto.pathFormula);
    const ids = new Set(prev.assumptionIds);
    for (const id of proto.assumptionIds) ids.add(id);
    if (spec.assumptionId != null) ids.add(spec.assumptionId);
    prev.assumptionIds = Array.from(ids);
    return;
  }
  const ids = proto.assumptionIds.slice();
  if (spec.assumptionId != null && ids.indexOf(spec.assumptionId) === -1) ids.push(spec.assumptionId);
  const rec = {
    id: ctx.taintEscapes.length + 1,
    source: proto.source,
    callee: spec.callee,
    role: spec.role,
    argIndex: spec.argIndex != null ? spec.argIndex : null,
    site: loc,
    reason: spec.reason,
    assumptionId: spec.assumptionId != null ? spec.assumptionId : null,
    assumptionIds: ids,
    pathFormula: proto.pathFormula,
  };
  ctx._taintEscapesByKey.set(key, rec);
  ctx.taintEscapes.push(rec);
}

// Record every tainted argument (and a tainted object receiver) of a
// call whose callee is outside the analysed code.
function recordCallTaintEscapes(ctx, state, instr, loc, callee, thisValue, args, reason, assumptionId) {
  if (ctx.taintEnabled === false || !ctx.taintEscapes) return;
  const name = describeCallee(instr, callee, thisValue);
  for (let i = 0; i < args.length; i++) {
    recordTaintEscape(ctx, state, loc, {
      value: args[i], role: 'argument', argIndex: i, callee: name, reason, assumptionId,
    });
  }
  // `this`: only a heap object the unknown function can read from.
  const recv = thisValue ? unwrapPromiseValue(thisValue) : null;
  if (recv && D.disjunctVariants(recv).some(v => v && v.kind === D.V.OBJECT)) {
    recordTaintEscape(ctx, state, loc, {
      value: recv, role: 'receiver', argIndex: null, callee: name, reason, assumptionId,
    });
  }
}

// Which assumption explains why `callee` is not analysable?
// `external-module` when the callee value was bound by an import the
// driver could not resolve (the import statement's site is in
// `ctx.externalImportSites`); `opaque-call` otherwise.
function unresolvedCalleeReason(ctx, callee) {
  if (callee && callee.assumptionIds && ctx.assumptions && typeof ctx.assumptions.recordOf === 'function') {
    for (let i = 0; i < callee.assumptionIds.length; i++) {
      const a = ctx.assumptions.recordOf(callee.assumptionIds[i]);
      if (!a) continue;
      if (a.reason === REASONS.EXTERNAL_MODULE) return REASONS.EXTERNAL_MODULE;
      if (ctx.externalImportSites && a.location &&
          ctx.externalImportSites.has(a.location.file + ':' + a.location.pos)) {
        return REASONS.EXTERNAL_MODULE;
      }
    }
  }
  return REASONS.OPAQUE_CALL;
}

// Is `callee` precisely known to be a non-function at this call?
//
// A concrete non-function value qualifies when it did not come out
// of missing knowledge: a bare call (`var f; f()`), or a method
// call on a receiver whose every property the engine tracks (plain
// user object, class instance, function). A method call on a
// built-in receiver never qualifies — `propLookupForVariant` does
// not hand out `undefined` for those, and this check keeps it that
// way for any other path a concrete callee might arrive by.
function isDefinitelyNotCallable(ctx, state, instr, callee, thisValue) {
  if (!callee || callee.kind !== D.V.CONCRETE) return false;
  if (!instr.methodName || !thisValue) return true;
  const variants = D.disjunctVariants(thisValue);
  if (variants.length === 0) return false;
  for (let i = 0; i < variants.length; i++) {
    const tv = variants[i];
    if (!tv) return false;
    if (tv.kind === D.V.CLOSURE || tv.kind === D.V.BOUND_METHOD) continue;
    if (tv.kind === D.V.KEY_LIST) continue;
    if (tv.kind !== D.V.OBJECT || !tv.objId) return false;
    const cell = D.overlayGet(state.heap, tv.objId);
    if (!cell) continue;
    if (cell.kind === 'Class' || cell.proto === null || cell.nullProto) continue;
    if (cell.fields && hasOwn(cell.fields, instr.methodName)) continue;
    if (!isClosedShapeCell(ctx, state, tv, cell)) return false;
  }
  return true;
}

// --- Code from data ------------------------------------------------------------
//
// `eval(s)`, `new Function(…, s)` and `setTimeout(s, n)` run the code
// in the string `s`. Where `s` is a string literal the code was
// inlined before lowering (inline-code.js) and no such call reaches
// the engine. A call that DOES reach it therefore runs code the
// analysis has not seen — the string is computed, concatenated, read
// from somewhere, or the evaluator was reached through an alias — and
// whatever that code does (sinks, writes to analysed state) is
// missing from the result. That is the `code-from-data` soundness
// assumption. It is independent of the code-injection FINDING, which
// is emitted when the string carries taint.
function codeEvaluatorOf(ctx, callee) {
  if (!callee) return null;
  if (callee.kind === D.V.BOUND_METHOD && callee.ownerType === 'Window') {
    if (callee.methodName === 'eval') return 'eval';
    if (callee.methodName === 'setTimeout' || callee.methodName === 'setInterval') return 'timer';
    return null;
  }
  if (callee.kind !== D.V.OPAQUE || !callee.typeName) return null;
  if (callee.typeName === 'GlobalEval') return 'eval';
  if (callee.typeName === 'GlobalSetTimeout' || callee.typeName === 'GlobalSetInterval') return 'timer';
  return (callee.typeName === 'GlobalFunctionCtor' || TDB.builtinNameOf(ctx.typeDB, callee) === 'Function')
    ? 'Function'
    : null;
}

function noteCodeFromData(ctx, callee, args, loc) {
  const kind = codeEvaluatorOf(ctx, callee);
  if (!kind || !args || args.length === 0) return null;
  // The literal at this call was inlined beside it: nothing unseen runs.
  const inlinedSites = ctx.module && ctx.module._inlinedCodeSites;
  if (inlinedSites && loc && inlinedSites.has((loc.file || '') + ':' + (loc.pos || 0))) return null;
  const code = unwrapPromiseValue(kind === 'Function' ? args[args.length - 1] : args[0]);
  if (!code || code.kind === D.V.BOTTOM) return null;
  const variants = D.disjunctVariants(code);
  let sawString = false;
  let allConcrete = true;
  for (const v of variants) {
    if (!v) continue;
    if (v.kind === D.V.CONCRETE) {
      if (typeof v.value === 'string') sawString = true;
      continue;
    }
    // A timer's first argument is normally a function; only a value
    // known to be a string is code. `eval` / `Function` evaluate
    // whatever string they are given.
    if (kind === 'timer') {
      if (v.kind === D.V.OPAQUE && (v.typeName === 'String' || v.strPattern)) { sawString = true; allConcrete = false; }
      continue;
    }
    if (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD) continue;
    sawString = true;
    allConcrete = false;
  }
  if (!sawString) return null;
  const what = kind === 'eval' ? '`eval`' : (kind === 'Function' ? 'the `Function` constructor' : 'a string timer');
  return ctx.assumptions.raise(
    REASONS.CODE_FROM_DATA,
    allConcrete
      ? what + ' runs a code string that is known but not written as a literal at the call ' +
        '(computed, or reached through an alias) — that code is not analysed'
      : what + ' runs a code string built at run time — the code it runs is not analysed',
    loc
  );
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

  if (callee && callee._proxyRevokeTarget) {
    state = writeHeapField(state, callee._proxyRevokeTarget, '__revoked__', D.concrete(true, 'boolean', loc));
    return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
  }
  noteCodeFromData(ctx, callee, effectiveArgs, loc);
  // `super(args)` in a class whose parent is a built-in
  // (`class HttpError extends Error`): the built-in constructor
  // initialises `this` with exactly these arguments.
  if (instr.isSuperCtorCall && callee && callee.kind !== D.V.CLOSURE && callee.kind !== D.V.OBJECT &&
      thisValue && thisValue.kind === D.V.OBJECT && TDB.builtinNameOf(ctx.typeDB, callee)) {
    state = await _constructApi.adoptBuiltinInstance(ctx, state, instr, thisValue, callee, effectiveArgs, loc);
    return D.setReg(state, instr.dest, thisValue);
  }
  if (callee && callee.kind === D.V.OBJECT && callee.objId) {
    const pCell = D.overlayGet(state.heap, callee.objId);
    if (pCell && pCell.kind === 'Proxy' && pCell.fields) {
      if (pCell.fields.__revoked__ && pCell.fields.__revoked__.kind === D.V.CONCRETE && pCell.fields.__revoked__.value === true) {
        state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
        return D.setReg(state, instr.dest, D.bottom());
      }
      const pTarget = pCell.fields.__proxyTarget__;
      const pHandler = pCell.fields.__proxyHandler__;
      const applyTrap = getProxyTrap(state, pHandler, 'apply');
      if (applyTrap) {
        const argArr = allocArrayFromValues(ctx, state, instr, 'pa', effectiveArgs, effectiveArgs.length, loc);
        const r = await invokeCalleeValue(
          ctx, argArr.state, instr, applyTrap, pHandler,
          [pTarget, thisValue || D.concrete(undefined, undefined, loc), argArr.ref], loc
        );
        return D.setReg(r.state, instr.dest, r.value);
      }
      if (pTarget) {
        const r = await invokeCalleeValue(ctx, state, instr, pTarget, thisValue, effectiveArgs, loc);
        return D.setReg(r.state, instr.dest, r.value);
      }
    }
  }

  // Synthetic `resolve(val)` / `reject(err)` tokens created by
  // `new Promise(executor)` or `Promise.withResolvers()`.
  if (callee && (callee._promiseResolveToken || callee._promiseRejectToken) && ctx._promiseResolveBoxes) {
    const isReject = !callee._promiseResolveToken;
    const box = ctx._promiseResolveBoxes.get(callee._promiseResolveToken || callee._promiseRejectToken);
    if (box) {
      state = await settlePromiseBox(ctx, state, instr, box, isReject,
        effectiveArgs[0] || D.concrete(undefined, undefined, loc), loc);
    }
    return D.setReg(state, instr.dest, D.concrete(undefined, undefined, loc));
  }

  // Bare Error(...) / TypeError(...) / AggregateError(...) calls without `new`.
  const bareErrName = TDB.builtinNameOf(ctx.typeDB, callee);
  if (bareErrName && ERROR_CTORS.has(bareErrName)) {
    const errRes = buildErrorObject(ctx, state, instr, bareErrName, effectiveArgs, loc);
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
  if (instr.methodName === 'push' || instr.methodName === 'unshift' ||
      instr.methodName === 'splice' || instr.methodName === 'set' ||
      instr.methodName === 'add' || instr.methodName === 'append' ||
      instr.methodName === 'fill' || instr.methodName === 'with') {
    for (let ai = 0; ai < effectiveArgs.length; ai++) markEscapedObjIds(ctx, effectiveArgs[ai]);
  }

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
  {
    const coercedArgs = await coerceSinkArgs(ctx, state, instr, callee, thisValue, effectiveArgs, loc);
    state = coercedArgs.state;
    effectiveArgs = coercedArgs.args;
  }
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
    if (builtinRes.threw) {
      const nextSt = markDefiniteThrow(
        ctx, builtinRes.state, builtinRes.thrownValue || D.opaque([], 'TypeError', loc), loc
      );
      return D.setReg(nextSt, instr.dest, D.bottom());
    }
    let nextSt = builtinRes.state;
    if (builtinRes.mayThrow) nextSt = markMayThrow(nextSt);
    return D.setReg(nextSt, instr.dest, builtinRes.value);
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
  if (callee && callee.kind === D.V.BOUND_METHOD) {
    const bmRes = await dispatchBuiltinBoundMethod(ctx, state, instr, callee, thisValue, effectiveArgs, loc);
    if (bmRes) {
      if (bmRes.threw) {
        const nextSt = markDefiniteThrow(
          ctx, bmRes.state, bmRes.thrownValue || D.opaque([], 'TypeError', loc), loc
        );
        return D.setReg(nextSt, instr.dest, D.bottom());
      }
      let nextSt = bmRes.state;
      if (bmRes.mayThrow) nextSt = markMayThrow(nextSt);
      return D.setReg(nextSt, instr.dest, bmRes.value);
    }
  }

  let calleeFn = null;
  if (callee && callee.kind === D.V.CLOSURE && callee.functionId) {
    calleeFn = ctx.module.functions.find(f => f.id === callee.functionId);
  } else if (
    instr.calleeName &&
    (!callee || callee.kind === D.V.BOTTOM ||
     (callee.kind === D.V.OPAQUE && !callee.typeName))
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
    state = markMayThrow(state);
    return D.setReg(state, instr.dest, tdbResult);
  }
  // Calling a value that is KNOWN not to be a function is a TypeError.
  // "Known" is the operative word: a callee the engine merely has no
  // model for falls through to the unresolved-call fallback below.
  if (isDefinitelyNotCallable(ctx, state, instr, callee, thisValue)) {
    state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
    return D.setReg(state, instr.dest, D.bottom());
  }
  // Fallback: truly unresolved callee. We don't know what the
  // function does, so the conservative SOUND behavior is to
  // assume:
  //   1. Any Closure passed as an argument to an unknown external/library
  //      function (e.g. AMD `require(['mod'], fn)`, `define([...], fn)`,
  //      `$(fn)`, `onReady(fn)`) may be invoked — walk it with unlabelled
  //      opaque parameters so sinks, handlers, and calls inside are seen.
  //   2. Any argument's (and reachable heap field's) labels could flow to
  //      the return value AND any argument's assumption chain could carry
  //      forward.
  for (let ai = 0; ai < effectiveArgs.length; ai++) {
    const av = effectiveArgs[ai];
    if (!av) continue;
    const cbTargets = resolveCallableTargets(ctx, state, av, loc, { listenerObject: false }).targets;
    for (const target of cbTargets) {
      await walkCallback(ctx, state, target.closure, loc, null, null, null, null, true, {
        native: target.native,
        thisValue: target.hasBoundThis ? target.thisValue : null,
        boundArgs: target.boundArgs,
      });
    }
  }
  const reached = collectReachableHeapTaint(
    state, thisValue ? [thisValue, ...effectiveArgs] : effectiveArgs
  );
  const conservativeLabels = reached.labels;
  const conservativeChain = reached.chainIds.slice();
  const unmodelledOwner = (callee && callee.unknownMemberOf) ||
    (instr.methodName && thisValue ? primitiveTypeOfValue(thisValue) : null);
  const a = ctx.assumptions.raise(
    REASONS.OPAQUE_CALL,
    unmodelledOwner
      ? 'call to `' + unmodelledOwner + '.prototype.' + (instr.methodName || callee.unknownMemberName || '?') +
        '`, a built-in member with no model — return value conservatively inherits receiver and argument labels'
      : 'call to unresolved or unanalysed callee — return value conservatively inherits all argument labels',
    loc,
    { chain: conservativeChain.length > 0 ? conservativeChain : undefined }
  );
  conservativeChain.push(a.id);
  // Tainted data handed to code outside the analysis is recorded as a
  // taint escape. A built-in member that merely lacks a model is not
  // "outside": its result keeps the taint and the flow continues.
  if (!unmodelledOwner) {
    recordCallTaintEscapes(ctx, state, instr, loc, callee, thisValue, effectiveArgs,
      unresolvedCalleeReason(ctx, callee), a.id);
  }
  state = markMayThrow(state);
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
        let tracked = domCellRead(state, variant.domCell, field);
        // The same state through its other face (the reflecting
        // property, `dataset`) or through another access path.
        if (!tracked && field.startsWith('attr:')) {
          tracked = domAttrFallbackRead(ctx, state, variant, field.slice('attr:'.length), loc);
        }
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
      // Facts survive a call only as far as the TypeDB method descriptor
      // declares (`facts: 'identity' | 'case' | 'substring'`); the
      // default is to drop them.
      if (carrier && carrier.sanitizedFor && carrier.sanitizedFor.size > 0) {
        resultSanitizedFor = TF.propagate(desc.facts || null, TF.factsOfValue(carrier));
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
    const canonCell = canonicalDomCell(cell, resolved.prop || instr.methodName || instr.calleeName || '',
      argStrings, thisValue && thisValue.domCell);
    if (canonCell) result = D.withDomCell(result, canonCell);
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
      if (field.startsWith('attr:')) state = domPoolWrite(ctx, state, field.toLowerCase(), written);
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







async function applyCast(ctx, state, instr) {
  const rawSrc = D.getReg(state, instr.source);
  if (instr.castKind === 'await') {
    const loc = instrLoc(ctx, instr);
    if (!rawSrc || rawSrc.kind === D.V.BOTTOM) {
      return D.setReg(state, instr.dest, D.bottom());
    }
    const variants = D.disjunctVariants(rawSrc);
    let resolvedJoined = null;
    let rejectedJoined = null;
    let allDefinitelyRejected = variants.length > 0;
    let anyOpaquePromise = false;
    for (const v of variants) {
      if (!v || v.kind === D.V.BOTTOM) continue;
      let rej = v.rejectionValue || null;
      let res = v.resolutionValue || null;
      let pendingBox = v._promiseBox || null;
      // Thenable: `await obj` calls `obj.then(resolve, reject)`.
      if (!pendingBox && v.kind === D.V.OBJECT && v.objId) {
        const thenFn = propLookupForVariant(ctx, state, v, { propName: 'then' }, loc);
        if (thenFn && resolveCallableTargets(ctx, state, thenFn, loc, null).targets.length > 0) {
          const tbox = promiseBoxFor(ctx, siteObjId(ctx, state, instr, 'thenable'));
          const fns = promiseResolverValues(tbox, loc);
          const tr = await invokeCalleeValue(ctx, state, instr, thenFn, v, [fns.resolveFn, fns.rejectFn], loc);
          state = tr.state;
          pendingBox = tbox;
        }
      }
      if (pendingBox) {
        // Whatever the promise's resolver functions have delivered so
        // far; the driver re-walks this code if more arrives later.
        if (pendingBox.rejected) rej = rej ? D.join(rej, pendingBox.rejected) : pendingBox.rejected;
        if (pendingBox.value) res = res ? D.join(res, pendingBox.value) : pendingBox.value;
        noteAwaitRead(ctx, pendingBox);
        allDefinitelyRejected = false;
        if (pendingBox !== v._promiseBox) {
          // Thenable object: the await yields only what it resolved with.
          if (rej && rej.kind !== D.V.BOTTOM) rejectedJoined = rejectedJoined ? D.join(rejectedJoined, rej) : rej;
          if (res && res.kind !== D.V.BOTTOM) resolvedJoined = resolvedJoined ? D.join(resolvedJoined, res) : res;
          else anyOpaquePromise = true;
          continue;
        }
      }
      if (rej && rej.kind !== D.V.BOTTOM) {
        rejectedJoined = rejectedJoined ? D.join(rejectedJoined, rej) : rej;
      }
      if (res && res.kind !== D.V.BOTTOM) {
        resolvedJoined = resolvedJoined ? D.join(resolvedJoined, res) : res;
        allDefinitelyRejected = false;
      } else if (rej && rej.kind !== D.V.BOTTOM && !pendingBox) {
        // Definitely-rejected Promise variant: does not fulfill.
      } else if (v.kind === D.V.OPAQUE && v.typeName === 'Promise') {
        anyOpaquePromise = true;
        allDefinitelyRejected = false;
        const unwrapped = unwrapPromiseValue(v);
        resolvedJoined = resolvedJoined ? D.join(resolvedJoined, unwrapped) : unwrapped;
      } else {
        allDefinitelyRejected = false;
        resolvedJoined = resolvedJoined ? D.join(resolvedJoined, v) : v;
      }
    }
    if (allDefinitelyRejected && rejectedJoined) {
      state = markDefiniteThrow(ctx, state, rejectedJoined, loc);
      return D.setReg(state, instr.dest, D.bottom());
    }
    if (rejectedJoined) {
      const prev = D.getReg(state, '__pendingThrown__');
      const next = (prev && prev.kind !== D.V.BOTTOM) ? D.join(prev, rejectedJoined) : rejectedJoined;
      state = D.setReg(state, '__pendingThrown__', next);
    } else if (anyOpaquePromise) {
      state = markMayThrow(state);
    }
    return D.setReg(state, instr.dest, resolvedJoined || D.concrete(undefined, undefined, loc));
  }
  if (instr.castKind === 'withScope') {
    const loc = instrLoc(ctx, instr);
    const s = unwrapPromiseValue(rawSrc);
    if (!s || s.kind === D.V.BOTTOM) return D.setReg(state, instr.dest, D.bottom());
    const nullThrow = receiverNullishThrowKind(s);
    if (nullThrow === 'definite') {
      state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
      return D.setReg(state, instr.dest, D.bottom());
    }
    if (nullThrow === 'may') state = markMayThrow(state);
    if (s.kind === D.V.OPAQUE || s.kind === D.V.TOP) {
      ctx.assumptions.raise(
        REASONS.UNIMPLEMENTED,
        'with statement — dynamic scope object is opaque; identifier lookups explore both with-object properties and enclosing scope',
        loc
      );
    }
    return D.setReg(state, instr.dest, s);
  }
  const src = unwrapPromiseValue(rawSrc);
  if (instr.castKind === 'forOfItems') {
    const loc = instrLoc(ctx, instr);
    const isForAwait = !!instr.forAwait;
    const unwrapForAwaitItems = (st, arrItems) => {
      if (!isForAwait) return { state: st, items: arrItems };
      const out = [];
      let curSt = st;
      for (let i = 0; i < arrItems.length; i++) {
        const it = arrItems[i];
        if (it && it.rejectionValue && it.rejectionValue.kind !== D.V.BOTTOM) {
          const prevT = D.getReg(curSt, '__pendingThrown__');
          curSt = D.setReg(curSt, '__pendingThrown__',
            (prevT && prevT.kind !== D.V.BOTTOM) ? D.join(prevT, it.rejectionValue) : it.rejectionValue);
        }
        out.push(unwrapPromiseValue(it));
      }
      return { state: curSt, items: out };
    };
    if (!src || src.kind === D.V.BOTTOM) {
      return D.setReg(state, instr.dest, D.bottom());
    }
    if (src.kind === D.V.CONCRETE && typeof src.value === 'string') {
      const chars = Array.from(src.value).map(ch =>
        D.concrete(ch, 'string', loc, src.labels)
      );
      const res = allocArrayFromValues(ctx, state, instr, 'fof', chars, chars.length, loc);
      return D.setReg(res.state, instr.dest, res.ref);
    }
    if (src.kind === D.V.OBJECT && src.objId) {
      const cell = D.overlayGet(state.heap, src.objId);
      if (cell && cell.fields) {
        if ((cell.kind === 'Array' || cell.kind === 'Arguments' || src.typeName === 'Array') &&
            !cell.fields.__widened__) {
          const lenV = cell.fields.length;
          if (lenV && lenV.kind === D.V.CONCRETE && typeof lenV.value === 'number' &&
              Number.isInteger(lenV.value) && lenV.value >= 0) {
            let allMat = true;
            const arrItems = [];
            for (let ki = 0; ki < lenV.value; ki++) {
              if (!hasOwn(cell.fields, String(ki))) { allMat = false; break; }
              arrItems.push(cell.fields[String(ki)]);
            }
            if (allMat) {
              if (!isForAwait) return D.setReg(state, instr.dest, src);
              const uw = unwrapForAwaitItems(state, arrItems);
              const res = allocArrayFromValues(ctx, uw.state, instr, 'fofa', uw.items, uw.items.length, loc);
              return D.setReg(res.state, instr.dest, res.ref);
            }
          }
        }
        if (cell.kind === 'Generator') state = raiseGeneratorThrow(state, cell);
        if (cell.kind === 'Set' || cell.kind === 'Generator' || cell.kind === 'Iterator') {
          const elems = collectSetElements(cell);
          if (elems.exact) {
            const uw = unwrapForAwaitItems(state, elems.items);
            const res = allocArrayFromValues(ctx, uw.state, instr, 'fof', uw.items, uw.items.length, loc);
            return D.setReg(res.state, instr.dest, res.ref);
          }
        }
        if (cell.kind === 'Map' && !cell.fields.__widened__) {
          const info = collectMapEntries(cell, loc);
          if (!info.hasDynamic) {
            const pairs = [];
            let curState = state;
            for (let pi = 0; pi < info.entries.length; pi++) {
              const ent = info.entries[pi];
              const pairRes = allocArrayFromValues(
                ctx, curState, instr, 'fofp' + pi, [ent.key, ent.val], 2, loc
              );
              curState = pairRes.state;
              pairs.push(pairRes.ref);
            }
            const res = allocArrayFromValues(ctx, curState, instr, 'fof', pairs, pairs.length, loc);
            return D.setReg(res.state, instr.dest, res.ref);
          }
        }
        if ((cell.kind === 'URLSearchParams' || cell.kind === 'FormData' || cell.kind === 'Headers') &&
            !cell.fields.__any__ && !cell.fields.__tainted__ && !cell.fields.__widened__) {
          const keyPrefix = cell.kind === 'URLSearchParams' ? 'p:'
            : (cell.kind === 'FormData' ? 'f:' : 'h:');
          const pairs = [];
          let curState = state;
          let pairIdx = 0;
          for (const k in cell.fields) {
            if (!k.startsWith(keyPrefix)) continue;
            const kv = D.concrete(k.slice(keyPrefix.length), 'string', loc);
            const vv = cell.fields[k];
            const pairRes = allocArrayFromValues(
              ctx, curState, instr, 'fofp' + (pairIdx++), [kv, vv], 2, loc
            );
            curState = pairRes.state;
            pairs.push(pairRes.ref);
          }
          const res = allocArrayFromValues(ctx, curState, instr, 'fof', pairs, pairs.length, loc);
          return D.setReg(res.state, instr.dest, res.ref);
        }
        // User-defined custom iterable (`[Symbol.iterator]` / `[Symbol.asyncIterator]`):
        const customIt = await materializeCustomIterable(ctx, state, instr, src, isForAwait, loc);
        if (customIt) {
          state = customIt.state;
          if (customIt.exact) {
            const uw = unwrapForAwaitItems(state, customIt.items);
            const res = allocArrayFromValues(ctx, uw.state, instr, 'fofc', uw.items, uw.items.length, loc);
            return D.setReg(res.state, instr.dest, res.ref);
          }
          let jCustom = null;
          for (let ci = 0; ci < customIt.items.length; ci++) {
            jCustom = jCustom ? D.join(jCustom, customIt.items[ci]) : customIt.items[ci];
          }
          const a = ctx.assumptions.raise(
            REASONS.UNIMPLEMENTED,
            'for-of iterates a dynamic or unbounded custom iterable — over-approximated trip count',
            loc
          );
          const dynId = siteObjId(ctx, state, instr, 'fofd');
          const itemVal = jCustom
            ? D.withAssumptionIds(jCustom, [a.id])
            : D.opaque([a.id, ...(src.assumptionIds || [])], null, loc, src.labels);
          const dynCell = Object.freeze({
            kind: 'Array',
            fields: Object.freeze({
              '0': itemVal,
              __any__: itemVal,
              __widened__: true,
              length: D.opaque([a.id], 'Number', loc),
            }),
            typeName: 'Array',
            origin: loc,
          });
          state = replaceHeapCell(state, dynId, dynCell, false);
          return D.setReg(state, instr.dest, D.objectRef(dynId, 'Array', loc, src.labels));
        }
      }
      // Non-materialized / dynamic collection (`Set`/`Map`/`URLSearchParams`/
      // `FormData`/`Headers`/`Generator`/widened `Array`): synthesize a widened
      // Array cell whose `.length` is `Opaque('Number')` and whose element is
      // the conservative joined item / `[key, val]` pair so the loop runs
      // soundly without losing taint or element shape.
      let joinedItem = null;
      let curState = state;
      if (cell && cell.fields) {
        if (cell.kind === 'Set' || cell.kind === 'Generator') {
          const elems = collectSetElements(cell);
          joinedItem = elems.joined || D.opaque(src.assumptionIds || [], null, loc, src.labels);
        } else if (cell.kind === 'Map' || cell.kind === 'WeakMap') {
          const info = collectMapEntries(cell, loc);
          if (info.joinedVals) {
            const pair = allocArrayFromValues(
              ctx, curState, instr, 'fofm',
              [info.joinedKeys || D.opaque([], null, loc), info.joinedVals], 2, loc
            );
            curState = pair.state;
            joinedItem = pair.ref;
          }
        } else if (cell.kind === 'URLSearchParams' || cell.kind === 'FormData' || cell.kind === 'Headers') {
          const keyPrefix = cell.kind === 'URLSearchParams' ? 'p:'
            : (cell.kind === 'FormData' ? 'f:' : 'h:');
          const fallbackLabel = cell.kind === 'URLSearchParams' ? 'url'
            : (cell.kind === 'FormData' ? 'postMessage' : 'network');
          let jK = null, jV = null;
          for (const k in cell.fields) {
            if (k === '__ownerUrl__' || k === '__tainted__') continue;
            if (k === '__any__') {
              jK = jK ? D.join(jK, D.opaque([], 'String', loc)) : D.opaque([], 'String', loc);
              jV = jV ? D.join(jV, cell.fields[k]) : cell.fields[k];
            } else if (k.startsWith(keyPrefix)) {
              const kv = D.concrete(k.slice(keyPrefix.length), 'string', loc);
              jK = jK ? D.join(jK, kv) : kv;
              jV = jV ? D.join(jV, cell.fields[k]) : cell.fields[k];
            }
          }
          if (cell.fields.__tainted__) {
            const tv = D.opaque(src.assumptionIds || [], 'String', loc,
              mergeLabelSets(src.labels, Object.freeze(new Set([fallbackLabel]))));
            jK = jK ? D.join(jK, tv) : tv;
            jV = jV ? D.join(jV, tv) : tv;
          }
          if (jV) {
            const pair = allocArrayFromValues(
              ctx, curState, instr, 'fofw',
              [jK || D.opaque([], 'String', loc), jV], 2, loc
            );
            curState = pair.state;
            joinedItem = pair.ref;
          }
        } else {
          for (const k in cell.fields) {
            if (k === 'length' || (k !== '__opaqueSource__' && k !== '__any__' && isInternalFieldKey(k))) continue;
            const fv = cell.fields[k];
            if (fv) joinedItem = joinedItem ? D.join(joinedItem, fv) : fv;
          }
        }
      }
      const a = ctx.assumptions.raise(
        REASONS.UNIMPLEMENTED,
        'for-of iterates a dynamic or widened collection — over-approximated trip count and element',
        loc
      );
      const dynId = siteObjId(ctx, curState, instr, 'fofd');
      const itemVal = joinedItem
        ? D.withAssumptionIds(joinedItem, [a.id])
        : D.opaque([a.id, ...(src.assumptionIds || [])], null, loc, src.labels);
      const dynCell = Object.freeze({
        kind: 'Array',
        fields: Object.freeze({
          '0': itemVal,
          __any__: itemVal,
          __widened__: true,
          length: D.opaque([a.id], 'Number', loc),
        }),
        typeName: 'Array',
        origin: loc,
      });
      curState = replaceHeapCell(curState, dynId, dynCell, false);
      return D.setReg(curState, instr.dest, D.objectRef(dynId, 'Array', loc, src.labels));
    }
    // Opaque pair-iterables (`URLSearchParams`, `FormData`, `Headers`) and
    // typed iterables (`NodeList`, `HTMLCollection`, `Opaque('Array', innerType)`):
    if (src.kind === D.V.OPAQUE &&
        (src.typeName === 'URLSearchParams' || src.typeName === 'FormData' || src.typeName === 'Headers')) {
      const srcLabel = src.typeName === 'URLSearchParams' ? 'url'
        : (src.typeName === 'FormData' ? 'postMessage' : 'network');
      const pairLabels = mergeLabelSets(src.labels, Object.freeze(new Set([srcLabel])));
      const chainIds = src.assumptionIds ? src.assumptionIds.slice() : [];
      if (src.typeName === 'URLSearchParams') {
        const a = ctx.assumptions.raise(
          sourceLabelToReason('url'),
          'iterating URLSearchParams yields attacker-controlled query entries',
          loc
        );
        chainIds.push(a.id);
        recordSourceDelivery(ctx, 'url', 'location-search', a.id);
      }
      const elem = D.opaque(chainIds, 'String', loc, pairLabels);
      const pair = allocArrayFromValues(ctx, state, instr, 'fofo', [elem, elem], 2, loc);
      const dynId = siteObjId(ctx, pair.state, instr, 'fofd');
      const dynCell = Object.freeze({
        kind: 'Array',
        fields: Object.freeze({
          '0': pair.ref,
          __any__: pair.ref,
          __widened__: true,
          length: D.opaque(chainIds, 'Number', loc),
        }),
        typeName: 'Array',
        origin: loc,
      });
      const nextState = replaceHeapCell(pair.state, dynId, dynCell, false);
      return D.setReg(nextState, instr.dest, D.objectRef(dynId, 'Array', loc, pairLabels));
    }
    const a = ctx.assumptions.raise(
      REASONS.UNIMPLEMENTED,
      'for-of iterates an opaque or non-array iterable — over-approximated trip count and element',
      loc
    );
    const elemType = (src.kind === D.V.OPAQUE && src.innerType && dbType(ctx.typeDB, src.innerType))
      ? src.innerType
      : (src.kind === D.V.OPAQUE ? iteratedElementType(ctx, src.typeName) : null);
    let out = D.opaque([a.id, ...(src.assumptionIds || [])], 'Array', loc, src.labels);
    if (elemType) out = Object.freeze(Object.assign({}, out, { innerType: elemType }));
    return D.setReg(state, instr.dest, out);
  }
  if (instr.castKind === 'forInKeys') {
    const loc = instrLoc(ctx, instr);
    const info = forInKeys(state, src);
    if (info) {
      return D.setReg(state, instr.dest, D.keyList(info.keys, info.isArray, loc));
    }
    const a = ctx.assumptions.raise(
      REASONS.UNIMPLEMENTED,
      'for-in enumerates property names of an opaque or dynamic object',
      loc
    );
    return D.setReg(state, instr.dest, D.opaque([a.id], null, loc, src && src.labels));
  }
  return D.setReg(state, instr.dest, src);
}

function applyOpaqueInstr(ctx, state, instr) {
  const loc = instrLoc(ctx, instr);
  if (instr.isTryThrowCheck) {
    const def = D.getReg(state, '__definiteThrow__');
    if (def && def.kind === D.V.CONCRETE && def.value === true) {
      state = D.setReg(state, '__definiteThrow__', D.bottom());
      return D.setReg(state, instr.dest, D.concrete(true, 'boolean', loc));
    }
    const pending = D.getReg(state, '__pendingThrown__');
    const may = D.getReg(state, '__mayThrow__');
    if ((pending && pending.kind !== D.V.BOTTOM) ||
        (may && may.kind === D.V.CONCRETE && may.value === true)) {
      return D.setReg(state, instr.dest, D.opaque([], 'Boolean', loc));
    }
    return D.setReg(state, instr.dest, D.concrete(false, 'boolean', loc));
  }
  if (instr.isFinallyThrowCheck) {
    const def = D.getReg(state, '__definiteThrow__');
    if (def && def.kind === D.V.CONCRETE && def.value === true) {
      return D.setReg(state, instr.dest, D.concrete(true, 'boolean', loc));
    }
    return D.setReg(state, instr.dest, D.concrete(false, 'boolean', loc));
  }
  if (instr.isFinallySaveThrow) {
    const pending = D.getReg(state, '__pendingThrown__');
    return D.setReg(state, instr.dest, pending || D.bottom());
  }
  if (instr.isFinallySaveDef) {
    const def = D.getReg(state, '__definiteThrow__');
    state = D.setReg(state, '__definiteThrow__', D.bottom());
    return D.setReg(state, instr.dest,
      (def && def.kind === D.V.CONCRETE && def.value === true)
        ? D.concrete(true, 'boolean', loc)
        : D.concrete(false, 'boolean', loc));
  }
  if (instr.isPostFinallyThrowCheck) {
    const savedDef = instr.savedDefReg != null ? D.getReg(state, instr.savedDefReg) : null;
    const savedThrow = instr.savedThrowReg != null ? D.getReg(state, instr.savedThrowReg) : null;
    const curDef = D.getReg(state, '__definiteThrow__');
    const isDef = (savedDef && savedDef.kind === D.V.CONCRETE && savedDef.value === true) ||
      (curDef && curDef.kind === D.V.CONCRETE && curDef.value === true);
    if (isDef) {
      if (savedThrow && savedThrow.kind !== D.V.BOTTOM) {
        const curPending = D.getReg(state, '__pendingThrown__');
        const nextP = (curPending && curPending.kind !== D.V.BOTTOM)
          ? D.join(curPending, savedThrow)
          : savedThrow;
        state = D.setReg(state, '__pendingThrown__', nextP);
      }
      state = D.setReg(state, '__definiteThrow__', D.concrete(true, 'boolean', loc));
      return D.setReg(state, instr.dest, D.concrete(true, 'boolean', loc));
    }
    if (instr.toOuterCatch) {
      const pending = D.getReg(state, '__pendingThrown__');
      const may = D.getReg(state, '__mayThrow__');
      if ((pending && pending.kind !== D.V.BOTTOM) ||
          (may && may.kind === D.V.CONCRETE && may.value === true)) {
        return D.setReg(state, instr.dest, D.opaque([], 'Boolean', loc));
      }
    }
    return D.setReg(state, instr.dest, D.concrete(false, 'boolean', loc));
  }
  if (instr.isRethrowValue) {
    const pending = D.getReg(state, '__pendingThrown__');
    const savedThrow = instr.savedThrowReg != null ? D.getReg(state, instr.savedThrowReg) : null;
    const val = (pending && pending.kind !== D.V.BOTTOM)
      ? pending
      : ((savedThrow && savedThrow.kind !== D.V.BOTTOM) ? savedThrow : D.opaque([], 'Error', loc));
    return D.setReg(state, instr.dest, val);
  }
  if (instr.isCatchParam) {
    const pending = D.getReg(state, '__pendingThrown__');
    state = D.setReg(state, '__pendingThrown__', D.bottom());
    state = D.setReg(state, '__definiteThrow__', D.bottom());
    state = D.setReg(state, '__mayThrow__', D.bottom());
    if (instr.catchClearOnly) return state;
    const rawFb = instr.catchFallbackReg != null ? D.getReg(state, instr.catchFallbackReg) : null;
    // Strip the zero-assumption implicit-error sentinel placed on implicit Phi edges.
    let fb = null;
    if (rawFb && rawFb.kind !== D.V.BOTTOM) {
      if (rawFb.kind === D.V.CONCRETE && rawFb.value === '__JSANALYZE_IMPLICIT_ERR__') {
        fb = null;
      } else if (rawFb.kind === D.V.DISJUNCT && Array.isArray(rawFb.variants)) {
        const kept = rawFb.variants.filter(
          v => !(v && v.kind === D.V.CONCRETE && v.value === '__JSANALYZE_IMPLICIT_ERR__')
        );
        fb = kept.length === 0 ? null : (kept.length === 1 ? kept[0] : D.disjunct(kept, loc));
      } else {
        fb = rawFb;
      }
    }
    if (pending && pending.kind !== D.V.BOTTOM) {
      const joined = fb ? D.join(fb, pending) : pending;
      return D.setReg(state, instr.dest, joined);
    }
    if (fb) {
      return D.setReg(state, instr.dest, fb);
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

// --- Site-keyed object id allocator (1-CFA) -----------------------------
//
// Per ABSTRACT-DOMAIN.md, ObjIds are stable per allocation site +
// immediate call site (1-CFA) rather than monotonically incremented per
// execution or unboundedly suffixed with the full call stack. Repeated
// iterations of a loop or whole-program callback fixpoint reuse the same
// ObjId (finite heap height), distinct direct call sites to a factory
// function (`makeObj()` at line 10 vs line 20) still get distinct ObjIds,
// and calling a shared UI/helper function (`renderTaint()`) from 40
// different event handlers does not mint 40 redundant copies of every
// internal allocation and registered callback.
function siteObjId(ctx, state, instr, tag) {
  const site = (instr && instr._id != null)
    ? ('i' + instr._id)
    : ('u' + (++ctx.nextObjId));
  const includeRoot = (tag !== 'fn' && tag !== 'args');
  return 'O:' + (tag || 'a') + ':' + site + siteContextSuffix(state, includeRoot);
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

const {
  EPHEMERAL_SOURCE_LABELS,
  DOM_CELL_PREFIX,
  DOM_ROOT_TYPES,
  recordSymbol,
  allocSourceSym,
  allocChildSym,
  recordSymChild,
  parentScopeFromSym,
  recordSourceDelivery,
  sourceDeliveryForLabel,
  resolveTagFromType,
  instrLoc,
  domCellKey,
  domStateField,
  domCellRead,
  readTypeToSort,
  sourceLabelToReason,
  extractValueFormula,
  emitTaintFlow,
  maybeEmitSinkFlowForWrite,
  maybeEmitSinkFlowForCall,
  resolveCallDescriptor,
  snapshotCallArg,
  recordCallSite,
  recordDomMutation,
  recordDomMutationForWrite,
  isDomMutationType,
  recordStringLiteralArgs,
  recordStringLiteralSetProp,
  maybeRecordInnerHtmlAssignment,
} = createSinks({ hasOwn, dbRoot, dbType, unwrapPromiseValue, extractStringCandidates, classifyBlobMime });

// Lazy forwarders so builtins and construct can call each other with zero circular require.
let _constructApi = null;
let _builtinsApi = null;
function applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc, newTargetVal) {
  return _constructApi.applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc, newTargetVal);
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
  DEFAULT_ITERATOR_METHOD,
  ERROR_CTORS, GETTER_PREFIX, SETTER_PREFIX, ACCESSOR_SUFFIX, PROMISE_METHODS,
  hasOwn, dbType, mergeLabelSets, unwrapPromiseValue, wrapPromiseValue,
  collectReachableHeapTaint, allocSourceSym, allocChildSym, recordSourceDelivery,
  extractValueFormula, formulaForValue, extractStringCandidates, isStringLikeValue,
  iteratedElementType, iteratedElementTypeForValue,
  parseSimpleCaptureRegex, classifyBlobMime, buildConcreteRegExpValue,
  evalObjectHasKey, deletePropFromObjectCell, propLookupForVariant,
  writePropCore, writeHeapField, replaceHeapCell, writeHeapCell,
  mergeOpaqueSourceIntoFields, collectWebPairEntries, enumerableOwnEntries, raiseGeneratorThrow,
  invokeCalleeValue, resolveCallReturnViaDB, applyCallWrites,
  expandSpreadArgs, applyConstructCore, siteObjId, serializeUrlSearchParamsValue,
  isInternalFieldKey, markEscapedObjIds, stateRegsMentionObjId,
  coerceObjectToPrimitive, materializeCustomIterable, invokeUserFunction,
  getProxyTrap, markMayThrow, markDefiniteThrow, emitTaintFlow,
  promiseBoxFor, promiseResolverValues, withPromiseBox, settlePromiseBox,
  derivedPromiseBox, linkPromisePassThrough, resolveCallableTargets, promiseResolvedWith,
  lookupUserBuiltinProto, builtinProtoId,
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
  siteObjId, markMayThrow, markDefiniteThrow, getProxyTrap,
  promiseBoxFor, promiseResolverValues, withPromiseBox, settlePromiseBox,
  recordCallTaintEscapes, unresolvedCalleeReason, replaceHeapCell, noteCodeFromData,
});

module.exports = {
  applyInstruction,
  computeBinOp,
  evalJsBinOp,
  walkRegisteredCallback,
  hasStaleAwaitReads,
  promiseBoxRoots,
  registerEntryPoints,
};
