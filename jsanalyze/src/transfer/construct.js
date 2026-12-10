// transfer/construct.js — `new` / constructor transfer semantics & Web-API
// constructors (URL, URLSearchParams, Headers, FormData, Blob, File, Request,
// RegExp, Map, Set, Error, Proxy, DOMParser, user classes/constructors).
// Wired via dependency injection from src/transfer.js (zero circular requires).

'use strict';

const { OP } = require('../ir.js');
const D = require('../domain.js');
const SMT = require('../smt.js');
const TDB = require('../typedb.js');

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
    siteObjId,
  } = deps;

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

  async function applyConstructCore(ctx, state, instr, ctorValue, effectiveArgs, loc) {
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
  
    // Classify constructor sinks (`new Function("a", h)`, `new Worker(h)`, etc.).
    maybeEmitSinkFlowForCall(ctx, newInstr, null, effectiveArgs, loc, ctorValue, true);
  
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
    const thisRef = D.objectRef(objId, typeName, loc);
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

  return {
    buildErrorObject,
    applyNew,
    applyConstructCore,
    expandSpreadArgs,
    allocRestArray,
    writeHeapCell,
    initHeapCell,
    ctorTypeName,
  };
}

module.exports = { createConstruct };
