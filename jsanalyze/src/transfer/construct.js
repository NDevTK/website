// transfer/construct.js — `new` / constructor transfer semantics & Web-API
// constructors (URL, URLSearchParams, Headers, FormData, Blob, File, Request,
// RegExp, Map, Set, Error, Proxy, DOMParser, user classes/constructors).
// Wired via dependency injection from src/transfer.js (zero circular requires).

'use strict';

const { OP } = require('../ir.js');
const D = require('../domain.js');
const SMT = require('../smt.js');
const TDB = require('../typedb.js');
const { REASONS } = require('../assumptions.js');

function createConstruct(deps) {
  const {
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
  } = deps;

  const TYPED_ARRAY_BPE = Object.freeze({
    Int8Array: 1, Uint8Array: 1, Uint8ClampedArray: 1,
    Int16Array: 2, Uint16Array: 2,
    Int32Array: 4, Uint32Array: 4, Float32Array: 4,
    Float64Array: 8, BigInt64Array: 8, BigUint64Array: 8,
  });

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

  async function applyNew(ctx, state, instr) {
    const loc = instrLoc(ctx, instr);
    const ctorValue = unwrapPromiseValue(D.getReg(state, instr.ctor));
    const rawArgValues = instr.args.map(r => D.getReg(state, r));
    const effectiveArgs = expandSpreadArgs(state, rawArgValues, instr.spreadAt, loc);
    return await applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc);
  }

  async function applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc, newTargetVal) {
    const origCtorValue = ctorValue;
    const effectiveNewTarget = newTargetVal || origCtorValue;
    // Wave 12b: record every `new X(...)` as a call site too.
    // Consumers (fetch-trace, csp-derive) filter trace.calls
    // by callee name — `new WebSocket(...)`, `new Function(...)`,
    // etc. need to appear there alongside plain calls.
    // Synthesize a minimal instr shape so recordCallSite
    // produces a consistent record: the ctor's name goes into
    // `calleeName` (matching the legacy engine's flat-callable
    // view).
    const ctorBuiltin = TDB.builtinNameOf(ctx.typeDB, ctorValue);
    const newInstr = {
      _id: instr._id,
      calleeName: (instr.op === OP.NEW && instr.calleeName) ? instr.calleeName : ctorBuiltin,
      methodName: null,
      thisArg: null,
      args: instr.args,
      spreadAt: instr.spreadAt,
    };
    recordCallSite(ctx, newInstr, ctorValue, null, effectiveArgs, loc, state, true);
    recordStringLiteralArgs(ctx, newInstr, ctorValue, null, effectiveArgs, loc);
    // `new Function(…, body)` with a body that was not a literal.
    noteCodeFromData(ctx, ctorValue, effectiveArgs, loc);
  
    // Classify constructor sinks (`new Function("a", h)`, `new Worker(h)`, etc.).
    maybeEmitSinkFlowForCall(ctx, newInstr, null, effectiveArgs, loc, ctorValue, true);
  
    // Proxy `construct` trap (`new proxy(...args)`):
    if (ctorValue && ctorValue.kind === D.V.OBJECT && ctorValue.objId) {
      const pCell = D.overlayGet(state.heap, ctorValue.objId);
      if (pCell && pCell.kind === 'Proxy' && pCell.fields) {
        if (pCell.fields.__revoked__ && pCell.fields.__revoked__.kind === D.V.CONCRETE && pCell.fields.__revoked__.value === true) {
          state = markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
          return D.setReg(state, instr.dest, D.bottom());
        }
        const pTarget = pCell.fields.__proxyTarget__;
        const pHandler = pCell.fields.__proxyHandler__;
        const ctorTrap = getProxyTrap(state, pHandler, 'construct');
        if (ctorTrap) {
          const argArr = allocArrayFromValues(ctx, state, instr, 'pc', effectiveArgs, effectiveArgs.length, loc);
          const r = await invokeCalleeValue(
            ctx, argArr.state, instr, ctorTrap, pHandler,
            [pTarget, argArr.ref, effectiveNewTarget], loc
          );
          return D.setReg(r.state, instr.dest, r.value);
        }
        if (pTarget) {
          return await applyConstructCore(ctx, state, instr, pTarget, effectiveArgs, loc, effectiveNewTarget);
        }
      }
    }

    // Builtin `new ArrayBuffer(byteLength)` / `new SharedArrayBuffer(byteLength)`.
    if (ctorBuiltin === 'ArrayBuffer' || ctorBuiltin === 'SharedArrayBuffer') {
      const lenArg = unwrapPromiseValue(effectiveArgs[0]);
      const byteLenVal = (lenArg && lenArg.kind === D.V.CONCRETE && typeof lenArg.value === 'number' && lenArg.value >= 0)
        ? D.withFormula(D.concrete(Math.trunc(lenArg.value), 'number', loc), SMT.mkConst(Math.trunc(lenArg.value)))
        : D.opaque([], 'Number', loc);
      const abId = siteObjId(ctx, state, instr, 'ab');
      const abCell = Object.freeze({
        kind: 'ArrayBuffer',
        fields: Object.freeze({ byteLength: byteLenVal }),
        typeName: ctorBuiltin,
        origin: loc,
      });
      state = writeHeapCell(state, abId, abCell);
      return D.setReg(state, instr.dest, D.objectRef(abId, ctorBuiltin, loc));
    }

    // Builtin TypedArrays (`new Uint8Array(...)`, `new Int32Array(...)`, etc.).
    if (ctorBuiltin && hasOwn(TYPED_ARRAY_BPE, ctorBuiltin)) {
      const bpe = TYPED_ARRAY_BPE[ctorBuiltin];
      const arg0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
      const taId = siteObjId(ctx, state, instr, 'ta');
      const fields = Object.create(null);
      fields.BYTES_PER_ELEMENT = D.concrete(bpe, 'number', loc);
      let elemLen = null;
      let bufRef = null;
      let byteOffset = D.concrete(0, 'number', loc);
      let taLabels = D.EMPTY_LABELS;
      let taIds = [];
      if (!arg0 || (arg0.kind === D.V.CONCRETE && arg0.value === undefined)) {
        elemLen = 0;
      } else if (arg0.kind === D.V.CONCRETE && typeof arg0.value === 'number' &&
                 Number.isInteger(arg0.value) && arg0.value >= 0) {
        elemLen = arg0.value;
        fields.__any__ = D.concrete(0, 'number', loc);
      } else if (arg0.kind === D.V.OBJECT && arg0.objId) {
        const ac = D.overlayGet(state.heap, arg0.objId);
        if (ac && (ac.kind === 'ArrayBuffer' || arg0.typeName === 'ArrayBuffer' || arg0.typeName === 'SharedArrayBuffer')) {
          bufRef = arg0;
          const offArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
          const lenArg = effectiveArgs.length >= 3 ? unwrapPromiseValue(effectiveArgs[2]) : null;
          const offNum = (offArg && offArg.kind === D.V.CONCRETE && typeof offArg.value === 'number') ? Math.trunc(offArg.value) : 0;
          byteOffset = D.concrete(offNum, 'number', loc);
          if (lenArg && lenArg.kind === D.V.CONCRETE && typeof lenArg.value === 'number') {
            elemLen = Math.trunc(lenArg.value);
          } else if (ac.fields && ac.fields.byteLength && ac.fields.byteLength.kind === D.V.CONCRETE && typeof ac.fields.byteLength.value === 'number') {
            elemLen = Math.max(0, Math.floor((ac.fields.byteLength.value - offNum) / bpe));
          }
          if (ac.fields && ac.fields.__any__) fields.__any__ = ac.fields.__any__;
        } else if (ac && (isArrayCell(arg0, ac) || ac.kind === 'TypedArray')) {
          const info = inspectArrayCell(ac);
          if (info.exactLen !== null) {
            elemLen = info.exactLen;
            for (let i = 0; i < info.exactLen; i++) {
              const ev = hasOwn(info.fields, String(i)) ? unwrapPromiseValue(info.fields[String(i)]) : D.concrete(0, 'number', loc);
              fields[String(i)] = (ev && ev.kind === D.V.CONCRETE && typeof ev.value === 'number')
                ? ev
                : (ev && ev.kind === D.V.CONCRETE ? D.concrete(Number(ev.value) || 0, 'number', loc, ev.labels) : (ev || D.concrete(0, 'number', loc)));
            }
          } else if (info.joinedElems) {
            fields.__any__ = info.joinedElems;
          }
          if (arg0.labels && arg0.labels.size > 0) taLabels = mergeLabelSets(taLabels, arg0.labels);
        }
      } else if (arg0.labels && arg0.labels.size > 0) {
        taLabels = mergeLabelSets(taLabels, arg0.labels);
        if (arg0.assumptionIds) taIds = arg0.assumptionIds.slice();
        fields.__any__ = D.opaque(taIds, 'Number', loc, taLabels);
      }
      const lenVal = elemLen !== null
        ? D.withFormula(D.concrete(elemLen, 'number', loc), SMT.mkConst(elemLen))
        : D.opaque([], 'Number', loc);
      const byteLenVal = elemLen !== null
        ? D.withFormula(D.concrete(elemLen * bpe, 'number', loc), SMT.mkConst(elemLen * bpe))
        : D.opaque([], 'Number', loc);
      if (!bufRef) {
        const abId = siteObjId(ctx, state, instr, 'tab');
        state = writeHeapCell(state, abId, Object.freeze({
          kind: 'ArrayBuffer',
          fields: Object.freeze({ byteLength: byteLenVal }),
          typeName: 'ArrayBuffer',
          origin: loc,
        }));
        bufRef = D.objectRef(abId, 'ArrayBuffer', loc, taLabels);
      }
      fields.length = lenVal;
      fields.byteLength = byteLenVal;
      fields.byteOffset = byteOffset;
      fields.buffer = bufRef;
      const taCell = Object.freeze({
        kind: 'TypedArray',
        fields: Object.freeze(fields),
        typeName: ctorBuiltin,
        origin: loc,
      });
      state = writeHeapCell(state, taId, taCell);
      let taRef = D.objectRef(taId, ctorBuiltin, loc, taLabels);
      if (taIds.length > 0) taRef = D.withAssumptionIds(taRef, taIds);
      return D.setReg(state, instr.dest, taRef);
    }

    // Builtin `new DataView(buffer, byteOffset?, byteLength?)`.
    if (ctorBuiltin === 'DataView') {
      const bufArg = unwrapPromiseValue(effectiveArgs[0]);
      const offArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      const lenArg = effectiveArgs.length >= 3 ? unwrapPromiseValue(effectiveArgs[2]) : null;
      const offNum = (offArg && offArg.kind === D.V.CONCRETE && typeof offArg.value === 'number') ? Math.trunc(offArg.value) : 0;
      let byteLenVal = D.opaque([], 'Number', loc);
      if (lenArg && lenArg.kind === D.V.CONCRETE && typeof lenArg.value === 'number') {
        byteLenVal = D.concrete(Math.trunc(lenArg.value), 'number', loc);
      } else if (bufArg && bufArg.kind === D.V.OBJECT && bufArg.objId) {
        const bc = D.overlayGet(state.heap, bufArg.objId);
        if (bc && bc.fields && bc.fields.byteLength && bc.fields.byteLength.kind === D.V.CONCRETE) {
          byteLenVal = D.concrete(Math.max(0, bc.fields.byteLength.value - offNum), 'number', loc);
        }
      }
      const dvId = siteObjId(ctx, state, instr, 'dv');
      const dvCell = Object.freeze({
        kind: 'DataView',
        fields: Object.freeze({
          buffer: bufArg || D.opaque([], 'ArrayBuffer', loc),
          byteOffset: D.concrete(offNum, 'number', loc),
          byteLength: byteLenVal,
        }),
        typeName: 'DataView',
        origin: loc,
      });
      state = writeHeapCell(state, dvId, dvCell);
      return D.setReg(state, instr.dest, D.objectRef(dvId, 'DataView', loc, bufArg && bufArg.labels));
    }

    // Builtin `new Array(...)`.
    if (ctorBuiltin === 'Array') {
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
    if (ctorBuiltin === 'Map' || ctorBuiltin === 'WeakMap') {
      const kind = ctorBuiltin;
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
    if (ctorBuiltin === 'RegExp') {
      const reVal = buildConcreteRegExpValue(effectiveArgs[0], effectiveArgs[1], loc);
      if (reVal) return D.setReg(state, instr.dest, reVal);
    }
  
    // Builtin `new Set(iterable?)`.
    if (ctorBuiltin === 'Set') {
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
    if (ctorBuiltin === 'Promise') {
      const execFn = effectiveArgs[0];
      // One box per allocation site (see "Promise boxes" in transfer.js):
      // the resolver functions are first-class and may be called long
      // after the executor returns, from any callback.
      const box = promiseBoxFor(ctx, siteObjId(ctx, state, instr, 'prom'));
      const { resolveFn, rejectFn } = promiseResolverValues(box, loc);
      if (execFn && execFn.kind !== D.V.BOTTOM) {
        const prevThrown = D.getReg(state, '__pendingThrown__');
        const prevDef = D.getReg(state, '__definiteThrow__');
        const prevMay = D.getReg(state, '__mayThrow__');
        const prevFlag = ctx._instrThrew;
        let callSt = D.setReg(state, '__pendingThrown__', D.bottom());
        callSt = D.setReg(callSt, '__definiteThrow__', D.bottom());
        callSt = D.setReg(callSt, '__mayThrow__', D.bottom());
        ctx._instrThrew = false;
        const r = await invokeCalleeValue(
          ctx, callSt, instr, execFn,
          D.concrete(undefined, undefined, loc),
          [resolveFn, rejectFn], loc
        );
        const thrown = D.getReg(r.state, '__pendingThrown__');
        ctx._instrThrew = prevFlag;
        state = D.setReg(D.setReg(D.setReg(r.state, '__pendingThrown__', prevThrown), '__definiteThrow__', prevDef), '__mayThrow__', prevMay);
        if (thrown && thrown.kind !== D.V.BOTTOM && !box.value) {
          // An executor that throws rejects the promise.
          state = await settlePromiseBox(ctx, state, instr, box, true, thrown, loc);
        }
      }
      // The promise value points at the box, so a resolution that
      // happens later (timer, XHR handler, stored resolver) is seen by
      // every read of the promise. What is already known is also kept
      // on the value itself for the purely synchronous case.
      const known = (box.value || box.rejected)
        ? wrapPromiseValue(box.value, loc, box.rejected)
        : D.opaque([], 'Promise', loc);
      return D.setReg(state, instr.dest, withPromiseBox(known, box, loc));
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
      let mimeVal = D.concrete('', 'string', loc);
      let mimeKnown = true;
      if (optsArg && !(optsArg.kind === D.V.CONCRETE && optsArg.value == null)) {
        if (optsArg.kind === D.V.OBJECT && optsArg.objId) {
          const oc = D.overlayGet(state.heap, optsArg.objId);
          if (oc && oc.fields && oc.fields.type !== undefined) {
            const tvType = unwrapPromiseValue(oc.fields.type);
            if (tvType && tvType.kind === D.V.CONCRETE && tvType.value != null) {
              mimeVal = D.concrete(String(tvType.value).toLowerCase(), 'string', loc);
            } else if (tvType && tvType.kind === D.V.CONCRETE && tvType.value === undefined) {
              mimeVal = D.concrete('', 'string', loc);
            } else if (tvType && tvType.kind === D.V.ONE_OF && Array.isArray(tvType.values) && tvType.values.length > 0) {
              const norms = tvType.values.map(v => v == null ? '' : String(v).toLowerCase());
              mimeVal = D.oneOf(norms, 'string', loc);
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
      bFields.type = mimeKnown ? mimeVal : D.opaque([], 'String', loc);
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
      let baseUrl = null, baseMethod = null, baseHeaders = null, baseBody = null;
      const inputVars = inputArg ? D.disjunctVariants(inputArg) : [];
      for (let vi = 0; vi < inputVars.length; vi++) {
        const iv = inputVars[vi];
        let uv = iv;
        if (iv && iv.kind === D.V.OBJECT && iv.objId) {
          const c = D.overlayGet(state.heap, iv.objId);
          if (c && c.fields && (c.kind === 'Request' || iv.typeName === 'Request')) {
            uv = c.fields.url || D.opaque([], 'String', loc);
            if (c.fields.method) baseMethod = baseMethod ? D.join(baseMethod, c.fields.method) : c.fields.method;
            if (c.fields.headers) baseHeaders = baseHeaders ? D.join(baseHeaders, c.fields.headers) : c.fields.headers;
            if (c.fields.body) baseBody = baseBody ? D.join(baseBody, c.fields.body) : c.fields.body;
          } else if (c && c.fields && (c.kind === 'URL' || iv.typeName === 'URL') && c.fields.href) {
            uv = c.fields.href;
          }
        }
        if (uv && uv.kind !== D.V.BOTTOM) baseUrl = baseUrl ? D.join(baseUrl, uv) : uv;
      }
      reqFields.url = baseUrl || D.opaque([], 'String', loc);
      reqFields.method = baseMethod || D.concrete('GET', 'string', loc);
      if (baseHeaders) reqFields.headers = baseHeaders;
      if (baseBody) reqFields.body = baseBody;
      const isDefVal = (v) => !!(v && v.kind !== D.V.BOTTOM &&
        !(v.kind === D.V.CONCRETE && v.value === undefined));
      if (initArg && initArg.kind === D.V.OBJECT && initArg.objId) {
        const ic = D.overlayGet(state.heap, initArg.objId);
        if (ic && ic.fields) {
          if (isDefVal(ic.fields.method)) reqFields.method = ic.fields.method;
          if (isDefVal(ic.fields.headers)) reqFields.headers = ic.fields.headers;
          if (isDefVal(ic.fields.body)) reqFields.body = ic.fields.body;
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
    if (ctorBuiltin === 'Proxy') {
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
    if (ctorBuiltin && ERROR_CTORS.has(ctorBuiltin)) {
      const errRes = buildErrorObject(ctx, state, instr, ctorBuiltin, effectiveArgs, loc);
      return D.setReg(errRes.state, instr.dest, errRes.value);
    }
  
    // Builtin `new WeakRef(target)` — live cell exposing `deref() -> target`.
    if (ctorBuiltin === 'WeakRef') {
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
    if (ctorBuiltin === 'CustomEvent' || ctorBuiltin === 'Event') {
      const evCtorName = ctorBuiltin;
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
      const initVars = initArg ? D.disjunctVariants(initArg) : [];
      for (let ivi = 0; ivi < initVars.length; ivi++) {
        const iv = initVars[ivi];
        if (!iv || iv.kind === D.V.BOTTOM ||
            (iv.kind === D.V.CONCRETE && (iv.value === undefined || iv.value === null))) {
          continue;
        }
        if (iv.kind === D.V.CONCRETE && typeof iv.value === 'string') {
          const parsedSp = new URLSearchParams(iv.value);
          for (const pair of parsedSp) {
            const slot = 'p:' + pair[0];
            let v = D.concrete(pair[1], 'string', loc, iv.labels);
            if (iv.assumptionIds && iv.assumptionIds.length > 0) {
              v = D.withAssumptionIds(v, iv.assumptionIds);
            }
            spFields[slot] = spFields[slot] ? D.join(spFields[slot], v) : v;
          }
        } else if (iv.kind === D.V.OBJECT && iv.objId) {
          const ic = D.overlayGet(state.heap, iv.objId);
          if (ic && ic.kind === 'URLSearchParams' && ic.fields) {
            for (const k in ic.fields) {
              if (k === '__ownerUrl__') continue;
              if (k === '__tainted__') { initTainted = true; continue; }
              spFields[k] = spFields[k] ? D.join(spFields[k], ic.fields[k]) : ic.fields[k];
            }
          } else if (ic && isArrayCell(iv, ic)) {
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
    let classChainIds = null;    // class objIds ordered root-first (for `instanceof`)
    let ctorChain = null;        // ctors to invoke ordered root-first
    let builtinBaseCtor = null;  // built-in the chain's root class extends (`class Q extends Array`)
    let chainHasExplicitSuper = false;
    if (ctorValue && ctorValue.kind === D.V.OBJECT) {
      const cell = D.overlayGet(state.heap, ctorValue.objId);
      if (cell && cell.fields && cell.fields.__ctor__) {
        if (ctorValue.typeName && ctorValue.typeName.startsWith('class:')) {
          classTypeName = ctorValue.typeName.slice('class:'.length);
        }
        classChainCells = [];
        classChainIds = [];
        let cur = ctorValue;
        const seen = new Set();
        while (cur && cur.kind === D.V.OBJECT && !seen.has(cur.objId)) {
          seen.add(cur.objId);
          const c = D.overlayGet(state.heap, cur.objId);
          if (!c || !c.fields || !c.fields.__ctor__) break;
          classChainCells.unshift(c);
          classChainIds.unshift(cur.objId);
          cur = c.fields.__parent__ || null;
        }
        if (cur && cur.kind !== D.V.BOTTOM && !(cur.kind === D.V.CONCRETE && cur.value == null) &&
            TDB.builtinNameOf(ctx.typeDB, cur)) {
          builtinBaseCtor = cur;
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
          if (cfn && cfn.hasExplicitSuper) { chainHasExplicitSuper = true; break; }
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
         (ctorValue.kind === D.V.OPAQUE && !ctorValue.typeName))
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
  
    let typeName = classTypeName || ctorTypeName(ctx, ctorValue, instr);
    // Avoid colliding a user constructor's inferred name (e.g. `new lib.Request()`)
    // with a built-in Web API TypeDB interface (`Request`, `Response`, `Event`).
    if (chainEntries.length > 0 && !classTypeName && typeName &&
        ctx.typeDB && ctx.typeDB.types && hasOwn(ctx.typeDB.types, typeName)) {
      typeName = 'Object';
    }
    const objId = siteObjId(ctx, state, instr, 'n');
    let thisRef = D.objectRef(objId, typeName, loc);
    // `new X(tainted)` where X is not analysable: the arguments have
    // left the analysed code. The instance keeps their labels, and the
    // hand-off is recorded as a taint escape.
    if (chainEntries.length === 0 && !classTypeName &&
        (!ctorValue || ctorValue.kind === D.V.TOP || ctorValue.kind === D.V.BOTTOM ||
         (ctorValue.kind === D.V.OPAQUE && (!ctorValue.typeName || !hasOwn(ctx.typeDB.types || {}, ctorValue.typeName))))) {
      const reachedArgs = collectReachableHeapTaint(state, effectiveArgs);
      if (reachedArgs.labels.size > 0) {
        const a = ctx.assumptions.raise(
          REASONS.OPAQUE_CALL,
          'construction with an unresolved or unanalysed constructor — the instance conservatively inherits all argument labels',
          loc,
          { chain: reachedArgs.chainIds.length > 0 ? reachedArgs.chainIds : undefined }
        );
        recordCallTaintEscapes(ctx, state, newInstr, loc, ctorValue, null, effectiveArgs,
          unresolvedCalleeReason(ctx, ctorValue), a.id);
        thisRef = D.withAssumptionIds(D.withLabels(thisRef, reachedArgs.labels), reachedArgs.chainIds.concat([a.id]));
      }
    }
    let newState = initHeapCell(state, objId, typeName);

    // Link `[[Prototype]]` (`cell.proto`) on instances of user constructors
    // (`new Foo()` -> `Foo.prototype`, honoring reassigned `Foo.prototype = p`).
    if (ctorValue && ctorValue.kind === D.V.CLOSURE && ctorValue.fnCell) {
      const fnCell = D.overlayGet(newState.heap, ctorValue.fnCell);
      const customProto = fnCell && fnCell.fields && fnCell.fields.prototype;
      const protoId = (customProto && customProto.kind === D.V.OBJECT && customProto.objId)
        ? customProto.objId
        : (ctorValue.fnCell + ':proto');
      const instCell0 = D.overlayGet(newState.heap, objId);
      if (instCell0 && instCell0.proto === undefined) {
        newState = writeHeapCell(newState, objId, Object.freeze(Object.assign({}, instCell0, {
          proto: protoId,
        })));
      }
    }
  
    // Install prototype methods (`__proto_<name>`) from the inheritance
    // chain in root-to-leaf order onto the new instance so methods are
    // available inside constructors and subclasses override parents.
    if (classChainCells && classChainCells.length > 0) {
      const instCell = D.overlayGet(newState.heap, objId);
      if (instCell) {
        let protoFields = null;
        let protoNonEnum = null;
        for (const clsCell of classChainCells) {
          if (!clsCell || !clsCell.fields) continue;
          for (const k in clsCell.fields) {
            if (k.startsWith('__proto_')) {
              const mName = k.slice('__proto_'.length);
              if (!protoFields) protoFields = Object.assign(Object.create(null), instCell.fields);
              protoFields[mName] = clsCell.fields[k];
              if (!protoNonEnum) protoNonEnum = new Set(instCell.nonEnum || []);
              protoNonEnum.add(mName);
            }
          }
        }
        if (protoFields || (classChainIds && classChainIds.length > 0)) {
          const extra = {};
          if (protoFields) extra.fields = Object.freeze(protoFields);
          if (protoNonEnum && protoNonEnum.size > 0) extra.nonEnum = Object.freeze(protoNonEnum);
          if (classChainIds && classChainIds.length > 0) extra.classChain = Object.freeze(classChainIds);
          const updatedCell = Object.freeze(Object.assign({}, instCell, extra));
          newState = writeHeapCell(newState, objId, updatedCell);
        }
      }
    }
  
    // The chain ends in a built-in and no constructor calls `super(…)`
    // itself: the implicit constructors forward the `new` arguments to
    // it. (An explicit `super(…)` reaches the built-in from applyCall.)
    if (builtinBaseCtor && !chainHasExplicitSuper) {
      newState = await adoptBuiltinInstance(ctx, newState, instr, thisRef, builtinBaseCtor, effectiveArgs, loc);
    }

    const mergedLiveSlots = buildMergedLiveSlots(ctx, state, instr);
  
    let lastExitState = null;
    let lastFn = null;
    for (const entry of chainEntries) {
      const fn = entry.fn;
      const closure = entry.closure;
      if (!ctx._invokedFns) ctx._invokedFns = new Set();
      ctx._invokedFns.add(fn.id);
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
      if (fn.newTargetReg != null) {
        calleeInit = D.setReg(calleeInit, fn.newTargetReg, effectiveNewTarget || D.concrete(undefined, undefined, loc));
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
      const savedNewTarget = ctx._currentNewTarget;
      const savedLiveSlots = ctx._liveSlots;
      const savedEffArgs = ctx._currentEffectiveArgs;
      ctx._currentThisValue = thisRef;
      ctx._currentNewTarget = effectiveNewTarget || D.concrete(undefined, undefined, loc);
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
        ctx._currentNewTarget = savedNewTarget;
        ctx._liveSlots = savedLiveSlots;
        ctx._currentEffectiveArgs = savedEffArgs;
      }
      if (calleeResult && calleeResult.exitState) {
        newState = D.withHeap(newState, calleeResult.exitState.heap);
        lastExitState = calleeResult.exitState;
        lastFn = fn;
      }
      if (calleeResult && calleeResult.thrownValue && calleeResult.thrownValue.kind !== D.V.BOTTOM) {
        if (calleeResult.thrownHeap) {
          newState = D.withHeap(newState, calleeResult.thrownHeap);
        }
        if (calleeResult.alwaysThrows) {
          newState = markDefiniteThrow(ctx, newState, calleeResult.thrownValue, loc);
          return D.setReg(newState, instr.dest, D.bottom());
        }
        const prevT = D.getReg(newState, '__pendingThrown__');
        const nextT = (prevT && prevT.kind !== D.V.BOTTOM)
          ? D.join(prevT, calleeResult.thrownValue)
          : calleeResult.thrownValue;
        newState = D.setReg(newState, '__pendingThrown__', nextT);
      } else if (calleeResult && calleeResult.mayThrow) {
        newState = markMayThrow(newState);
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
    const newHeap = D.overlaySet(state.heap, objId, finalCell);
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
    const newHeap = D.overlaySet(state.heap, objId, emptyCell);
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

  // adoptBuiltinInstance — make `thisRef` (an instance of a user class
  // whose chain ends in a built-in: `class Q extends Array`,
  // `class HttpError extends Error`) BE that built-in: construct the
  // built-in with `args` exactly as `new Base(...args)` would, then
  // give the instance its cell kind and fields — `length` and elements
  // of an Array, the entries of a Map, an Error's `message` — under
  // the class members already installed on it. The cell records
  // `builtinBase` so member lookup falls through to the built-in's
  // methods. Called once per construction: from `new` when every
  // constructor in the chain is implicit, from the root class's
  // `super(…)` call otherwise.
  async function adoptBuiltinInstance(ctx, state, instr, thisRef, builtinCtor, args, loc) {
    if (!thisRef || thisRef.kind !== D.V.OBJECT || !thisRef.objId) return state;
    const baseName = TDB.builtinNameOf(ctx.typeDB, builtinCtor);
    if (!baseName) return state;
    const tmpReg = '%builtinBase:' + thisRef.objId;
    const synth = {
      op: OP.NEW, _id: String(instr && instr._id) + ':bb', dest: tmpReg, ctor: null, args: [],
      spreadAt: null, calleeName: null,
    };
    let st = await applyConstructCore(ctx, state, synth, builtinCtor, args || [], loc);
    const base = D.getReg(st, tmpReg);
    st = D.setReg(st, tmpReg, D.bottom());
    const thisCell = D.overlayGet(st.heap, thisRef.objId);
    if (!thisCell) return st;
    let merged = null;
    if (base && base.kind === D.V.OBJECT && base.objId && base.objId !== thisRef.objId) {
      const bc = D.overlayGet(st.heap, base.objId);
      if (bc && bc.fields) {
        const fields = Object.assign(Object.create(null), bc.fields, thisCell.fields);
        merged = Object.assign({}, bc, { fields: Object.freeze(fields), builtinBase: baseName });
        for (const k of ['nonEnum', 'classChain', 'proto']) {
          if (thisCell[k] !== undefined) merged[k] = thisCell[k];
        }
      }
    }
    if (!merged) merged = Object.assign({}, thisCell, { builtinBase: baseName });
    return replaceHeapCell(st, thisRef.objId, Object.freeze(merged), false);
  }

  return {
    buildErrorObject,
    applyNew,
    applyConstructCore,
    adoptBuiltinInstance,
    expandSpreadArgs,
    allocRestArray,
    writeHeapCell,
    initHeapCell,
    ctorTypeName,
  };
}

module.exports = { createConstruct };
