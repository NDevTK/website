// transfer/builtins/array.js — Array, Blob, WeakRef, Error & opaque-array iteration builtins
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const D = require('../../domain.js');
const SMT = require('../../smt.js');
const TDB = require('../../typedb.js');
const TF = require('../../taint-facts.js');

function createArrayBuiltins(deps) {
  const {
    ERROR_CTORS, GETTER_PREFIX, SETTER_PREFIX, ACCESSOR_SUFFIX, PROMISE_METHODS,
    hasOwn, dbType, mergeLabelSets, unwrapPromiseValue, wrapPromiseValue,
    collectReachableHeapTaint, allocSourceSym, allocChildSym, recordSourceDelivery,
    extractValueFormula, formulaForValue, extractStringCandidates, isStringLikeValue,
    iteratedElementType, iteratedElementTypeForValue,
    parseSimpleCaptureRegex, classifyBlobMime, buildConcreteRegExpValue,
    evalObjectHasKey, deletePropFromObjectCell, propLookupForVariant,
    writePropCore, writeHeapField, replaceHeapCell, writeHeapCell,
    mergeOpaqueSourceIntoFields, collectWebPairEntries, raiseGeneratorThrow, coerceObjectToPrimitive,
    invokeCalleeValue, resolveCallReturnViaDB, applyCallWrites,
    expandSpreadArgs, applyConstructCore, siteObjId, markEscapedObjIds, stateRegsMentionObjId,
    materializeCustomIterable,
    hexNibble, decodeBase64Strict, encodeBase64Latin1, decodeUriSafe,
  } = deps;
  const {
    isMapCell, isSetCell, isGeneratorCell,
    collectSetElements, collectMapEntries,
    isCallableValue,
  } = deps.shared;

function isArrayCell(tv, cell) {
    return !!(cell && (cell.kind === 'Array' || cell.typeName === 'Array' || (tv && tv.typeName === 'Array')));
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
      if (values[i] !== undefined) {
        if (markEscapedObjIds) markEscapedObjIds(ctx, values[i]);
        fields[String(i)] = values[i];
      }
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
    const existing = D.overlayGet(state.heap, objId);
    const canStrong = !existing ||
      (!(ctx._escapedObjIds && ctx._escapedObjIds.has(objId)) &&
       !(stateRegsMentionObjId && stateRegsMentionObjId(state, objId)));
    const nextState = canStrong
      ? replaceHeapCell(state, objId, cell, false)
      : writeHeapCell(state, objId, cell);
    return { state: nextState, ref: D.objectRef(objId, 'Array', loc) };
  }

  async function handleInstances(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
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
            sliced = D.withSanitizedFor(sliced, TF.propagate('substring', TF.factsOfValue(nextContent)));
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
            sliced = D.withSanitizedFor(sliced, TF.propagate('substring', TF.factsOfValue(nextContent)));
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
      if (cell && cell.kind === 'ArrayBuffer' && m === 'slice') {
        const curLen = (cell.fields && cell.fields.byteLength && cell.fields.byteLength.kind === D.V.CONCRETE && typeof cell.fields.byteLength.value === 'number')
          ? cell.fields.byteLength.value : null;
        let outLen = D.opaque([], 'Number', loc);
        if (curLen !== null) {
          const b0 = effectiveArgs[0] ? unwrapPromiseValue(effectiveArgs[0]) : D.concrete(0, 'number', loc);
          const b1 = effectiveArgs[1] ? unwrapPromiseValue(effectiveArgs[1]) : D.concrete(curLen, 'number', loc);
          if (b0 && b0.kind === D.V.CONCRETE && typeof b0.value === 'number' &&
              b1 && b1.kind === D.V.CONCRETE && typeof b1.value === 'number') {
            const s = b0.value < 0 ? Math.max(curLen + Math.trunc(b0.value), 0) : Math.min(Math.trunc(b0.value), curLen);
            const e = b1.value < 0 ? Math.max(curLen + Math.trunc(b1.value), 0) : Math.min(Math.trunc(b1.value), curLen);
            outLen = D.concrete(Math.max(e - s, 0), 'number', loc);
          }
        }
        const abId = siteObjId(ctx, state, instr, 'abs');
        state = writeHeapCell(state, abId, Object.freeze({
          kind: 'ArrayBuffer', fields: Object.freeze({ byteLength: outLen }), typeName: 'ArrayBuffer', origin: loc,
        }));
        return { state, value: D.objectRef(abId, 'ArrayBuffer', loc, tv.labels) };
      }

      if (cell && cell.kind === 'TypedArray') {
        const bpe = (cell.fields && cell.fields.BYTES_PER_ELEMENT && cell.fields.BYTES_PER_ELEMENT.kind === D.V.CONCRETE)
          ? cell.fields.BYTES_PER_ELEMENT.value : 1;
        if (m === 'set') {
          const src = unwrapPromiseValue(effectiveArgs[0]);
          const offVal = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : D.concrete(0, 'number', loc);
          const off = (offVal && offVal.kind === D.V.CONCRETE && typeof offVal.value === 'number') ? Math.trunc(offVal.value) : null;
          const nf = Object.assign(Object.create(null), cell.fields);
          if (src && src.kind === D.V.OBJECT && src.objId && off !== null && off >= 0) {
            const sc = D.overlayGet(state.heap, src.objId);
            if (sc && sc.fields) {
              const sInfo = inspectArrayCell(sc);
              if (sInfo.exactLen !== null) {
                for (let i = 0; i < sInfo.exactLen; i++) {
                  const ev = hasOwn(sInfo.fields, String(i)) ? sInfo.fields[String(i)] : D.concrete(0, 'number', loc);
                  nf[String(off + i)] = weak && nf[String(off + i)] ? D.join(nf[String(off + i)], ev) : ev;
                }
              } else if (sInfo.joinedElems) {
                nf.__any__ = nf.__any__ ? D.join(nf.__any__, sInfo.joinedElems) : sInfo.joinedElems;
              }
            }
          } else if (src) {
            const reached = collectReachableHeapTaint(state, [src]);
            const ov = D.opaque(reached.chainIds, 'Number', loc, reached.labels);
            nf.__any__ = nf.__any__ ? D.join(nf.__any__, ov) : ov;
          }
          state = replaceHeapCell(state, tv.objId, Object.freeze(Object.assign({}, cell, { fields: Object.freeze(nf) })), weak);
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        if (m === 'subarray' || m === 'slice') {
          const curLen = (cell.fields && cell.fields.length && cell.fields.length.kind === D.V.CONCRETE && typeof cell.fields.length.value === 'number')
            ? cell.fields.length.value : null;
          const nf = Object.create(null);
          nf.BYTES_PER_ELEMENT = D.concrete(bpe, 'number', loc);
          let outLen = null;
          if (curLen !== null) {
            const b0 = effectiveArgs[0] ? unwrapPromiseValue(effectiveArgs[0]) : D.concrete(0, 'number', loc);
            const b1 = effectiveArgs[1] ? unwrapPromiseValue(effectiveArgs[1]) : D.concrete(curLen, 'number', loc);
            if (b0 && b0.kind === D.V.CONCRETE && typeof b0.value === 'number' &&
                b1 && b1.kind === D.V.CONCRETE && typeof b1.value === 'number') {
              const s = b0.value < 0 ? Math.max(curLen + Math.trunc(b0.value), 0) : Math.min(Math.trunc(b0.value), curLen);
              const e = b1.value < 0 ? Math.max(curLen + Math.trunc(b1.value), 0) : Math.min(Math.trunc(b1.value), curLen);
              outLen = Math.max(e - s, 0);
              for (let i = 0; i < outLen; i++) {
                const k = String(s + i);
                nf[String(i)] = hasOwn(cell.fields, k) ? cell.fields[k] : (cell.fields.__any__ || D.concrete(0, 'number', loc));
              }
            }
          }
          if (outLen === null && cell.fields.__any__) nf.__any__ = cell.fields.__any__;
          nf.length = outLen !== null ? D.concrete(outLen, 'number', loc) : D.opaque([], 'Number', loc);
          nf.byteLength = outLen !== null ? D.concrete(outLen * bpe, 'number', loc) : D.opaque([], 'Number', loc);
          nf.byteOffset = D.concrete(0, 'number', loc);
          if (cell.fields.buffer) nf.buffer = cell.fields.buffer;
          const subId = siteObjId(ctx, state, instr, 'tas');
          state = writeHeapCell(state, subId, Object.freeze({
            kind: 'TypedArray', fields: Object.freeze(nf), typeName: tv.typeName || 'Uint8Array', origin: loc,
          }));
          return { state, value: D.objectRef(subId, tv.typeName || 'Uint8Array', loc, tv.labels) };
        }
        if (m === 'fill') {
          const fillVal = unwrapPromiseValue(effectiveArgs[0]) || D.concrete(0, 'number', loc);
          const nf = Object.assign(Object.create(null), cell.fields);
          for (const k in nf) {
            if (/^\d+$/.test(k)) nf[k] = weak ? D.join(nf[k], fillVal) : fillVal;
          }
          nf.__any__ = fillVal;
          state = replaceHeapCell(state, tv.objId, Object.freeze(Object.assign({}, cell, { fields: Object.freeze(nf) })), weak);
          return { state, value: tv };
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
            // `join` stringifies each element: an object element
            // contributes what its `toString` / `Symbol.toPrimitive`
            // returns (user code, run here). Join the converted array.
            if (info.exactLen !== null) {
              let changed = false;
              const items = [];
              for (let i = 0; i < info.exactLen; i++) {
                let ev = hasOwn(info.fields, String(i)) ? info.fields[String(i)] : undefined;
                if (ev && D.disjunctVariants(ev).some(x => x && x.kind === D.V.OBJECT && x.objId)) {
                  const cr = await coerceObjectToPrimitive(ctx, state, instr, ev, 'string', loc);
                  state = cr.state;
                  if (cr.value && cr.value.kind !== D.V.BOTTOM && cr.value !== ev) {
                    ev = cr.value;
                    changed = true;
                  }
                }
                items.push(ev);
              }
              if (changed) {
                const conv = allocArrayFromValues(ctx, state, instr, 'jcv', items, info.exactLen, loc);
                return await handleInstances(ctx, conv.state, instr, conv.ref, effectiveArgs, loc, weak, m);
              }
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
              const srcLabels = splitSrc.labels || D.EMPTY_LABELS;
              const srcChain = splitSrc.assumptionIds ? splitSrc.assumptionIds.slice() : [];
              let outVal = D.opaque(srcChain, 'String', loc, srcLabels);
              const srcF = formulaForValue(ctx, splitSrc, loc);
              if (srcF && srcF.expr && srcF.stringResult) {
                const repF = SMT.mkReplaceAll(srcF, SMT.mkConst(needle), SMT.mkConst(replStr));
                if (repF && !repF.incompatible) outVal = D.withFormula(outVal, repF);
              }
              if (srcLabels.size > 0) {
                outVal = D.withSanitizedFor(outVal, TF.replaceFacts(
                  TF.factsOfValue(splitSrc), needle.length === 1 ? needle : null, [replStr], true
                ));
              }
              return { state, value: outVal };
            }
            let labels = sepVal.labels || D.EMPTY_LABELS;
            const chainIds = sepVal.assumptionIds ? sepVal.assumptionIds.slice() : [];
            for (const ev of info.elemVals) {
              if (ev && ev.labels && ev.labels.size > 0) {
                labels = mergeLabelSets(labels, ev.labels);
              }
              if (ev && ev.assumptionIds) {
                for (const id of ev.assumptionIds) chainIds.push(id);
              }
            }
            // Sanitizer facts of the joined string (src/taint-facts.js): an
            // exact array is a concatenation in program order; otherwise the
            // number of pieces (and separators) is attacker-influenced.
            let finalSan = null;
            {
              const exactJoin = info.exactLen !== null && info.numKeys.length === info.exactLen;
              const joinParts = [];
              if (exactJoin) {
                for (let ji = 0; ji < info.exactLen; ji++) {
                  joinParts.push(info.fields[String(ji)] || D.concrete('', 'string', loc));
                }
              } else {
                for (const ev of info.elemVals) if (ev) joinParts.push(ev);
              }
              finalSan = TF.joinFacts(ctx.typeDB, joinParts, sepVal, exactJoin);
            }
            // Single-element `[x].join(sep)` (or 0-or-1 element `[x].filter(pred).join(sep)`)
            // never inserts `sep`; map `x == null ? "" : String(x)` pointwise over
            // `Disjunct` variants so `strPattern`, concrete strings, formulas, and
            // taint labels on each variant survive (e.g. `["q=" + dyn | "q"].join("&")`).
            const isZeroOrOneLen = info.exactLen === null && info.numKeys.length === 1 &&
              hasOwn(info.fields, '0') && info.fields.length &&
              info.fields.length.kind === D.V.ONE_OF &&
              Array.isArray(info.fields.length.values) &&
              info.fields.length.values.every(n => n === 0 || n === 1);
            if (((info.exactLen === 1 && info.numKeys.length === 1) || isZeroOrOneLen) &&
                hasOwn(info.fields, '0')) {
              const ev0 = info.fields['0'];
              const vars0 = D.disjunctVariants(ev0);
              if (vars0.length > 0 && vars0.every(v =>
                  v && (v.kind === D.V.CONCRETE ||
                    (v.kind === D.V.OPAQUE && v.typeName === 'String')))) {
                let acc0 = isZeroOrOneLen ? D.concrete('', 'string', loc) : null;
                for (let vi = 0; vi < vars0.length; vi++) {
                  const v = vars0[vi];
                  let sv;
                  if (v.kind === D.V.CONCRETE) {
                    sv = D.concrete(v.value == null ? '' : String(v.value), 'string', loc, v.labels);
                    if (v.assumptionIds && v.assumptionIds.length > 0) sv = D.withAssumptionIds(sv, v.assumptionIds);
                    if (v.sanitizedFor && v.labels && v.labels.size > 0) sv = D.withSanitizedFor(sv, v.sanitizedFor);
                  } else {
                    sv = v;
                  }
                  acc0 = acc0 ? D.join(acc0, sv) : sv;
                }
                if (acc0) return { state, value: acc0 };
              }
            }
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
                if (finalSan && labels.size > 0) out = D.withSanitizedFor(out, finalSan);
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
            // Preserve static prefix/suffix across exact-length `arr.join(sep)`
            // so `["q=" + dyn].join("&")` and `["https://host", dyn].join("/")`
            // retain exact query keys and origins.
            if (info.exactLen !== null && sepVal.kind === D.V.CONCRETE &&
                info.numKeys.length === info.exactLen) {
              const sepStr = String(sepVal.value);
              let pre = '';
              for (let i = 0; i < info.exactLen; i++) {
                const ev = info.fields[String(i)];
                if (ev && ev.kind === D.V.CONCRETE) {
                  pre += (i > 0 ? sepStr : '') + (ev.value == null ? '' : String(ev.value));
                } else {
                  if (ev && ev.strPattern && ev.strPattern.prefix) {
                    pre += (i > 0 ? sepStr : '') + ev.strPattern.prefix;
                  } else if (i > 0) {
                    pre += sepStr;
                  }
                  break;
                }
              }
              let suf = '';
              for (let i = info.exactLen - 1; i >= 0; i--) {
                const ev = info.fields[String(i)];
                if (ev && ev.kind === D.V.CONCRETE) {
                  suf = (ev.value == null ? '' : String(ev.value)) + (i < info.exactLen - 1 ? sepStr : '') + suf;
                } else {
                  if (ev && ev.strPattern && ev.strPattern.suffix) {
                    suf = ev.strPattern.suffix + (i < info.exactLen - 1 ? sepStr : '') + suf;
                  } else if (i < info.exactLen - 1) {
                    suf = sepStr + suf;
                  }
                  break;
                }
              }
              if (pre || suf) {
                out = Object.freeze(Object.assign({}, out, {
                  strPattern: Object.freeze({ prefix: pre, suffix: suf }),
                }));
              }
            }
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
              const srcBaseM = tv.objId ? /^O:[^:]+:(i\d+|u\d+)/.exec(tv.objId) : null;
              const sliceTag = srcBaseM ? ('as_' + srcBaseM[1]) : 'as';
              const res = allocArrayFromValues(ctx, state, instr, sliceTag, outElems, outElems.length, loc);
              return { state: res.state, value: res.ref };
            }
            const srcBaseM2 = tv.objId ? /^O:[^:]+:(i\d+|u\d+)/.exec(tv.objId) : null;
            const sliceTag2 = srcBaseM2 ? ('as_' + srcBaseM2[1]) : 'as';
            const res = allocArrayFromValues(
              ctx, state, instr, sliceTag2, info.joinedElems ? [info.joinedElems] : [], null, loc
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
                if (filtered.length === 1) {
                  const res = allocArrayFromValues(ctx, state, instr, 'afl', [filtered[0]], null, loc);
                  const ac = D.overlayGet(res.state.heap, res.ref.objId);
                  if (ac && ac.fields) {
                    const nf = Object.assign(Object.create(null), ac.fields);
                    nf.length = D.oneOf([0, 1], 'number', loc);
                    const nextState = replaceHeapCell(res.state, res.ref.objId, Object.freeze(Object.assign({}, ac, {
                      fields: Object.freeze(nf),
                    })), false);
                    return { state: nextState, value: res.ref };
                  }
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
                return { state, value: D.opaque([], 'Boolean', loc) };
              }
              if (m === 'every') {
                if (!boolAllTrue) return { state, value: D.concrete(false, 'boolean', loc) };
                if (!boolUnknown) return { state, value: D.concrete(true, 'boolean', loc) };
                return { state, value: D.opaque([], 'Boolean', loc) };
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
              return { state, value: D.opaque([], 'Boolean', loc) };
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
                      return { state, value: D.withFormula(D.opaque([], 'Boolean', loc), disj) };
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
                ? D.opaque([], 'Boolean', loc)
                : D.interval(-1, Infinity, loc, undefined, true),
            };
          }
          default:
            break;
        }
      }
    }
    return null;
  }

  async function handleStatics(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    const tvBuiltin = TDB.builtinNameOf(ctx.typeDB, tv);
    if (tvBuiltin === 'ArrayBuffer' && m === 'isView') {
      const arg = unwrapPromiseValue(effectiveArgs[0]);
      if (!arg || arg.kind === D.V.BOTTOM) return { state, value: D.concrete(false, 'boolean', loc) };
      const vars = D.disjunctVariants(arg);
      let acc = null;
      for (const v of vars) {
        let res = null;
        if (v.kind === D.V.OBJECT && v.objId) {
          const c = D.overlayGet(state.heap, v.objId);
          res = !!(c && (c.kind === 'TypedArray' || c.kind === 'DataView'));
        } else if (v.kind === D.V.CONCRETE || v.kind === D.V.CLOSURE || v.kind === D.V.INTERVAL || v.kind === D.V.STR_PATTERN) {
          res = false;
        } else if (v.kind === D.V.OPAQUE && (v.typeName === 'Uint8Array' || v.typeName === 'DataView')) {
          res = true;
        }
        const bv = res !== null ? D.withFormula(D.concrete(res, 'boolean', loc), SMT.mkConst(res)) : D.opaque([], 'Boolean', loc);
        acc = acc ? D.join(acc, bv) : bv;
      }
      return { state, value: acc || D.opaque([], 'Boolean', loc) };
    }
    // --- 6. Array static methods ---
    if (tvBuiltin === 'Array') {
      if (m === 'of') {
        const res = allocArrayFromValues(ctx, state, instr, 'ao', effectiveArgs, effectiveArgs.length, loc);
        return { state: res.state, value: res.ref };
      }
      if (m === 'isArray') {
        const arg = unwrapPromiseValue(effectiveArgs[0]);
        if (!arg || arg.kind === D.V.BOTTOM) return { state, value: D.concrete(false, 'boolean', loc) };
        const isArrayVariant = (v) => {
          if (!v || v.kind === D.V.BOTTOM) return D.concrete(false, 'boolean', loc);
          if (v.kind === D.V.KEY_LIST) return D.concrete(true, 'boolean', loc);
          if (v.kind === D.V.OBJECT && v.objId) {
            const c = D.overlayGet(state.heap, v.objId);
            return D.concrete(isArrayCell(v, c), 'boolean', loc);
          }
          if (v.kind === D.V.CONCRETE || v.kind === D.V.ONE_OF ||
              v.kind === D.V.INTERVAL || v.kind === D.V.STR_PATTERN ||
              v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall) {
            return D.concrete(false, 'boolean', loc);
          }
          if (v.kind === D.V.OPAQUE && v.typeName && v.typeName !== 'Array' && v.typeName !== 'Object') {
            if (v.typeName === 'String' || v.typeName === 'Boolean' ||
                v.typeName === 'Number' || v.typeName === 'Function' ||
                (ctx.typeDB && dbType(ctx.typeDB, v.typeName))) {
              return D.concrete(false, 'boolean', loc);
            }
          }
          return D.opaque([], 'Boolean', loc);
        };
        const vars = D.disjunctVariants(arg);
        let acc = null;
        for (let i = 0; i < vars.length; i++) {
          const r = isArrayVariant(vars[i]);
          acc = acc ? D.join(acc, r) : r;
        }
        return { state, value: acc || D.opaque([], 'Boolean', loc) };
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
            state = raiseGeneratorThrow(state, c);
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
            const customIt = await materializeCustomIterable(ctx, state, instr, iter, false, loc);
            if (customIt) {
              state = customIt.state;
              exact = customIt.exact;
              elems = customIt.items.slice();
            } else {
              exact = false;
              const reached = collectReachableHeapTaint(state, [iter]);
              elems.push(D.opaque(reached.chainIds, null, loc, reached.labels));
            }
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
    return null;
  }

  async function handleOpaqueIter(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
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
          if (tv.labels && tv.labels.size > 0) {
            elem = D.withSanitizedFor(elem, TF.propagate('substring', TF.factsOfValue(tv)));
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
        return { state, value: D.opaque([], 'Boolean', loc) };
      }
    }
    return null;
  }

  return {
    isArrayCell,
    inspectArrayCell,
    allocArrayFromValues,
    handleInstances,
    handleStatics,
    handleOpaqueIter,
  };
}

module.exports = { createArrayBuiltins };
