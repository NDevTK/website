// transfer/builtins/core.js — Function, Promise, JSON, Math, Number & global builtins
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const D = require('../../domain.js');
const SMT = require('../../smt.js');
const TDB = require('../../typedb.js');

function createCoreBuiltins(deps) {
  const {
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
    hexNibble, decodeBase64Strict, encodeBase64Latin1, decodeUriSafe,
  } = deps;
  const {
    isArrayCell, isMapCell, isSetCell, isGeneratorCell,
    mapKeyForValue, collectSetElements, collectMapEntries,
    inspectArrayCell, allocArrayFromValues,
    constructLiveUrl,
  } = deps.shared;

function isCallableValue(ctx, v) {
    if (!v || v.kind === D.V.BOTTOM) return false;
    if (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall) return true;
    if (v.typeName && ctx.typeDB) {
      const td = dbType(ctx.typeDB, v.typeName);
      if (td && (td.call || td.construct)) return true;
    }
    return false;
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

function applyBuiltinGlobalCall(ctx, state, instr, callee, thisValue, effectiveArgs, loc) {
    if (callee && callee.kind === D.V.CLOSURE) return null;
    const isWinThis = !thisValue ||
      (thisValue.kind === D.V.CONCRETE && thisValue.value === undefined) ||
      thisValue.typeName === 'Window' ||
      thisValue.globalName === 'window' ||
      thisValue.globalName === 'self' ||
      thisValue.globalName === 'globalThis';
    const gName = TDB.builtinNameOf(ctx.typeDB, callee) || (!thisValue ? instr.calleeName : null);
    const mName = thisValue && isWinThis ? instr.methodName : null;
    const effectiveName = gName || mName;

    if (effectiveName === 'Boolean' && isWinThis) {
      if (effectiveArgs.length === 0) {
        return { state, value: D.concrete(false, 'boolean', loc) };
      }
      const arg = unwrapPromiseValue(effectiveArgs[0]);
      if (!arg || arg.kind === D.V.BOTTOM) {
        return { state, value: D.opaque([], 'Boolean', loc) };
      }
      const tr = D.truthiness(arg);
      if (tr !== null) {
        let out = D.concrete(tr, 'boolean', loc, arg.labels);
        if (arg.assumptionIds && arg.assumptionIds.length > 0) out = D.withAssumptionIds(out, arg.assumptionIds);
        return { state, value: out };
      }
      return { state, value: D.opaque(arg.assumptionIds || [], 'Boolean', loc, arg.labels) };
    }
  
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
      if (argF && argF.stringResult) {
        out = D.withFormula(out, SMT.mkApp('js.atob', [argF], { stringResult: true }));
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
      if (argF && argF.stringResult) {
        out = D.withFormula(out, SMT.mkApp('js.' + opName, [argF], { stringResult: true }));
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
      if (argF && argF.stringResult) {
        out = D.withFormula(out, SMT.mkApp('js.' + opName, [argF], { stringResult: true }));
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

    // `fetch("data:...")` on a static, untainted literal `data:` URL performs
    // no network I/O and returns hardcoded page data rather than attacker-
    // controlled network bytes. Tainted `data:` URLs fall through to normal
    // taint-propagating TypeDB handling.
    if ((callee && callee.typeName === 'GlobalFetch') || (effectiveName === 'fetch' && isWinThis)) {
      const urlArg = unwrapPromiseValue(effectiveArgs[0]);
      if (urlArg && urlArg.kind === D.V.CONCRETE && typeof urlArg.value === 'string' &&
          /^data:/i.test(urlArg.value.trim()) && (!urlArg.labels || urlArg.labels.size === 0)) {
        const staticResp = Object.freeze(Object.assign(
          {},
          D.opaque([], 'Response', loc),
          { staticDataUrl: true }
        ));
        return { state, value: wrapPromiseValue(staticResp, loc) };
      }
      return null;
    }

    return null;
  }

  async function handleFunctionAndPromise(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    // --- 1. Function.prototype.call / apply / bind ---
    if ((m === 'call' || m === 'apply' || m === 'bind') && isCallableValue(ctx, tv)) {
      const boundThis = effectiveArgs.length > 0 ? effectiveArgs[0] : D.concrete(undefined, undefined, loc);
      if (m === 'bind') {
        const boundArgs = effectiveArgs.slice(1);
        const fnCell = siteObjId(ctx, state, instr, 'bfn');
        const boundVal = Object.freeze(Object.assign(
          {},
          D.opaque(tv.assumptionIds || [], 'Function', loc, tv.labels),
          {
            fnCell,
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
            v && (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall));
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
            v && (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall));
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
          v && (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall));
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
    return null;
  }

  async function handleStatics(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    const tvBuiltin = TDB.builtinNameOf(ctx.typeDB, tv);
    // --- 5. JSON static methods ---
    if (tvBuiltin === 'JSON') {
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
          if (argF && argF.stringResult) {
            const innerF = SMT.mkApp('js.jsonStringifyInner', [argF], { stringResult: true });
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
    if ((tvBuiltin === 'Math' || tv.typeName === 'GlobalMath') && typeof Math[m] === 'function' && m !== 'random') {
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

    if ((tvBuiltin === 'Number' || tv.typeName === 'GlobalNumber') && typeof Number[m] === 'function') {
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

    // --- 7. Promise static methods ---
    if (tvBuiltin === 'Promise') {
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
    return null;
  }

  return {
    isCallableValue,
    deepCloneValue,
    serializeConcreteHeapJson,
    applyBuiltinGlobalCall,
    handleFunctionAndPromise,
    handleStatics,
  };
}

module.exports = { createCoreBuiltins };
