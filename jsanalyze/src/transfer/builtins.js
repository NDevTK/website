// transfer/builtins.js — JavaScript & Web-API builtin global/method transfer
// models (String, Array, Object, Map, Set, RegExp, URL, URLSearchParams,
// Headers, FormData, Blob, DOMParser, JSON, Promise, Storage, Proxy, etc.).
// Wired via dependency injection from src/transfer.js (zero circular requires).

'use strict';

const { REASONS } = require('../assumptions.js');
const D = require('../domain.js');
const SMT = require('../smt.js');
const TDB = require('../typedb.js');

function hexNibble(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function decodeBase64Strict(raw) { return SMT.decodeBase64Latin1(raw); }
function encodeBase64Latin1(raw) { return SMT.encodeBase64Latin1(raw); }
function decodeUriSafe(raw, isComponent) { return SMT.decodePercentUtf8(raw, !isComponent); }

function createBuiltins(deps) {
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
  } = deps;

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
      const staticPref = rawF && rawF.expr ? SMT.extractStaticPrefix(rawF.expr) : '';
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

  return {
    isArrayCell,
    isMapCell,
    isSetCell,
    isGeneratorCell,
    mapKeyForValue,
    collectSetElements,
    collectMapEntries,
    inspectArrayCell,
    allocArrayFromValues,
    isCallableValue,
    applyBuiltinOnVariant,
    deepCloneValue,
    serializeConcreteHeapJson,
    isSafeBaseUrlArg,
    constructLiveUrl,
    applyBuiltinGlobalCall,
    applyBuiltinMethodCall,
  };
}

module.exports = { createBuiltins };
