// transfer/builtins/object.js — Object, Reflect, Proxy.revocable & hasOwnProperty builtins
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const D = require('../../domain.js');
const SMT = require('../../smt.js');
const TDB = require('../../typedb.js');

function createObjectBuiltins(deps) {
  const {
    ERROR_CTORS, GETTER_PREFIX, SETTER_PREFIX, ACCESSOR_SUFFIX, PROMISE_METHODS,
    hasOwn, dbType, mergeLabelSets, unwrapPromiseValue, wrapPromiseValue,
    collectReachableHeapTaint, allocSourceSym, allocChildSym, recordSourceDelivery,
    extractValueFormula, formulaForValue, extractStringCandidates, isStringLikeValue,
    iteratedElementType, iteratedElementTypeForValue,
    parseSimpleCaptureRegex, classifyBlobMime, buildConcreteRegExpValue,
    evalObjectHasKey, deletePropFromObjectCell, propLookupForVariant,
    writePropCore, writeHeapField, replaceHeapCell, writeHeapCell,
    mergeOpaqueSourceIntoFields, collectWebPairEntries, enumerableOwnEntries,
    invokeCalleeValue, resolveCallReturnViaDB, applyCallWrites,
    expandSpreadArgs, applyConstructCore, siteObjId, isInternalFieldKey,
    getProxyTrap, markMayThrow, markDefiniteThrow,
    hexNibble, decodeBase64Strict, encodeBase64Latin1, decodeUriSafe,
  } = deps;
  const {
    isArrayCell, isMapCell, isSetCell, isGeneratorCell,
    collectSetElements, collectMapEntries,
    inspectArrayCell, allocArrayFromValues, isCallableValue,
  } = deps.shared;

  // Install a property descriptor onto `target` per ECMA-262 §10.1.6.3:
  // tracks `value`/`get`/`set`, `enumerable` (defaults `false` on new own
  // properties), `writable` (defaults `false` on new data properties), and
  // forwards through `Proxy.defineProperty` traps.
  async function definePropertyOnTarget(ctx, state, instr, tgt, ks, descVal, loc, w) {
    if (!tgt) return state;
    // A function object's own properties live in its `fnCell`
    // (`Object.defineProperty(Ctor, 'create', …)` — static members).
    if ((tgt.kind === D.V.CLOSURE || tgt.boundCall) && tgt.fnCell) {
      tgt = D.objectRef(tgt.fnCell, 'Object', loc);
    }
    if (tgt.kind !== D.V.OBJECT || !tgt.objId) return state;
    // A prototype object nothing has written to yet (`F.prototype`,
    // `C.prototype`) has no heap cell: defining a property creates it.
    const tc0 = D.overlayGet(state.heap, tgt.objId) || Object.freeze({
      kind: 'object',
      fields: Object.freeze(Object.create(null)),
      typeName: null,
      origin: loc,
    });
    if (typeof tgt.objId === 'string' && tgt.objId.startsWith('builtin:')) ctx._builtinProtoTouched = true;
    if (tc0.kind === 'Proxy' && tc0.fields) {
      if (tc0.fields.__revoked__ && tc0.fields.__revoked__.kind === D.V.CONCRETE && tc0.fields.__revoked__.value === true) {
        return markDefiniteThrow(ctx, state, D.opaque([], 'TypeError', loc), loc);
      }
      const pTarget = tc0.fields.__proxyTarget__;
      const pHandler = tc0.fields.__proxyHandler__;
      const dpTrap = getProxyTrap(state, pHandler, 'defineProperty');
      if (dpTrap) {
        const r = await invokeCalleeValue(
          ctx, state, instr, dpTrap, pHandler,
          [pTarget, D.concrete(ks, 'string', loc), descVal || D.concrete(undefined, undefined, loc)], loc
        );
        return r.state;
      }
      if (pTarget) return await definePropertyOnTarget(ctx, state, instr, pTarget, ks, descVal, loc, w);
      return state;
    }
    const existingOwn = !!(tc0.fields && (hasOwn(tc0.fields, ks) ||
      hasOwn(tc0.fields, GETTER_PREFIX + ks + ACCESSOR_SUFFIX) ||
      hasOwn(tc0.fields, SETTER_PREFIX + ks + ACCESSOR_SUFFIX)));
    if (tc0.frozen || (tc0.nonExtensible && !existingOwn)) {
      return markMayThrow(state);
    }
    let hasValue = false;
    let propVal = null;
    let getterFn = null;
    let setterFn = null;
    let hasEnum = false;
    let enumTruth = null;
    let hasWritable = false;
    let writableTruth = null;
    if (descVal && descVal.kind === D.V.OBJECT && descVal.objId) {
      const dc = D.overlayGet(state.heap, descVal.objId);
      if (dc && dc.fields) {
        if (hasOwn(dc.fields, 'value')) { hasValue = true; propVal = dc.fields.value; }
        if (hasOwn(dc.fields, 'get')) getterFn = dc.fields.get;
        if (hasOwn(dc.fields, 'set')) setterFn = dc.fields.set;
        if (hasOwn(dc.fields, 'enumerable')) { hasEnum = true; enumTruth = D.truthiness(dc.fields.enumerable); }
        if (hasOwn(dc.fields, 'writable')) { hasWritable = true; writableTruth = D.truthiness(dc.fields.writable); }
      }
    }
    const isAccessor = !!(getterFn || setterFn);
    const nf = Object.assign(Object.create(null), tc0.fields || null);
    const descResolved = !!(descVal && descVal.kind === D.V.OBJECT && descVal.objId &&
      D.overlayGet(state.heap, descVal.objId));
    if (!descResolved && descVal && descVal.kind !== D.V.CONCRETE && descVal.kind !== D.V.BOTTOM) {
      // A descriptor the analysis cannot see into may define anything:
      // the property becomes an unknown value carrying whatever taint
      // the descriptor can reach, and the gap is recorded.
      const reached = collectReachableHeapTaint(state, [descVal]);
      const a = ctx.assumptions.raise(
        REASONS.UNIMPLEMENTED,
        'property `' + ks + '` defined from a descriptor object the analysis cannot resolve — ' +
          'its value / accessors are unknown',
        loc,
        { affects: ks, chain: reached.chainIds.length > 0 ? reached.chainIds : undefined }
      );
      const unk = D.opaque(reached.chainIds.concat([a.id]), null, loc, reached.labels);
      nf[ks] = nf[ks] !== undefined ? D.join(nf[ks], unk) : unk;
    } else if (isAccessor) {
      if (!w) delete nf[ks];
      if (getterFn) nf[GETTER_PREFIX + ks + ACCESSOR_SUFFIX] = getterFn;
      if (setterFn) nf[SETTER_PREFIX + ks + ACCESSOR_SUFFIX] = setterFn;
    } else if (hasValue) {
      nf[ks] = (w && nf[ks] !== undefined) ? D.join(nf[ks], propVal) : propVal;
      if (!w) {
        delete nf[GETTER_PREFIX + ks + ACCESSOR_SUFFIX];
        delete nf[SETTER_PREFIX + ks + ACCESSOR_SUFFIX];
      }
    } else if (!existingOwn) {
      nf[ks] = D.concrete(undefined, undefined, loc);
    }
    let nextNonEnum = tc0.nonEnum ? new Set(tc0.nonEnum) : null;
    const finalEnum = hasEnum ? enumTruth : (existingOwn ? null : false);
    if (finalEnum === false) {
      if (!nextNonEnum) nextNonEnum = new Set();
      nextNonEnum.add(ks);
    } else if (finalEnum === true && nextNonEnum) {
      nextNonEnum.delete(ks);
    }
    let nextNonWritable = tc0.nonWritable ? new Set(tc0.nonWritable) : null;
    if (!isAccessor) {
      const finalWritable = hasWritable ? writableTruth : (existingOwn ? null : false);
      if (finalWritable === false) {
        if (!nextNonWritable) nextNonWritable = new Set();
        nextNonWritable.add(ks);
      } else if (finalWritable === true && nextNonWritable) {
        nextNonWritable.delete(ks);
      }
    }
    const nextObj = Object.assign({}, tc0, { fields: Object.freeze(nf) });
    if (nextNonEnum && nextNonEnum.size > 0) nextObj.nonEnum = Object.freeze(nextNonEnum);
    else delete nextObj.nonEnum;
    if (nextNonWritable && nextNonWritable.size > 0) nextObj.nonWritable = Object.freeze(nextNonWritable);
    else delete nextObj.nonWritable;
    return replaceHeapCell(state, tgt.objId, Object.freeze(nextObj), w);
  }

  function buildDescriptorObj(ctx, state, instr, cell, ks, tag, loc) {
    if (!cell || !cell.fields) return { state, value: D.concrete(undefined, undefined, loc) };
    const gKey = GETTER_PREFIX + ks + ACCESSOR_SUFFIX;
    const sKey = SETTER_PREFIX + ks + ACCESSOR_SUFFIX;
    const hasGet = hasOwn(cell.fields, gKey);
    const hasSet = hasOwn(cell.fields, sKey);
    const hasVal = hasOwn(cell.fields, ks);
    if (!hasVal && !hasGet && !hasSet) {
      return { state, value: D.concrete(undefined, undefined, loc) };
    }
    const isEnum = !(cell.nonEnum && cell.nonEnum.has(ks)) && !(cell.kind === 'Array' && ks === 'length');
    const isConfig = !cell.frozen && !cell.sealed;
    const dId = siteObjId(ctx, state, instr, tag);
    const df = Object.create(null);
    if (hasGet || hasSet) {
      df.get = hasGet ? cell.fields[gKey] : D.concrete(undefined, undefined, loc);
      df.set = hasSet ? cell.fields[sKey] : D.concrete(undefined, undefined, loc);
    } else {
      const isWrit = !cell.frozen && !(cell.nonWritable && cell.nonWritable.has(ks));
      df.value = cell.fields[ks];
      df.writable = D.withFormula(D.concrete(isWrit, 'boolean', loc), SMT.mkConst(isWrit));
    }
    df.enumerable = D.withFormula(D.concrete(isEnum, 'boolean', loc), SMT.mkConst(isEnum));
    df.configurable = D.withFormula(D.concrete(isConfig, 'boolean', loc), SMT.mkConst(isConfig));
    const dCell = Object.freeze({
      kind: 'Object', fields: Object.freeze(df), typeName: 'Object', origin: loc,
    });
    state = replaceHeapCell(state, dId, dCell, false);
    return { state, value: D.objectRef(dId, 'Object', loc) };
  }

  async function handle(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    const tvBuiltin = TDB.builtinNameOf(ctx.typeDB, tv);
    // --- 4. Object static methods ---
    if (tvBuiltin === 'Object') {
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
                  // [[Get]] on the source (getters run), [[Set]] on the target.
                  const own = await enumerableOwnEntries(ctx, state, sv, sc, loc);
                  state = own.state;
                  for (const ent of own.entries) {
                    for (const tgt of targetVariants) {
                      state = await writePropCore(ctx, state, tgt, ent.key, ent.value, loc, srcWeak);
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
        case 'getOwnPropertyNames':
        case 'values':
        case 'entries': {
          const isKeyListOp = (m === 'keys' || m === 'getOwnPropertyNames');
          const arg = unwrapPromiseValue(effectiveArgs[0]);
          if (!arg || arg.kind === D.V.BOTTOM) {
            const res = allocArrayFromValues(ctx, state, instr, 'ov', [], 0, loc);
            return { state: res.state, value: res.ref };
          }
          // Proxy `ownKeys` trap dispatch (single-variant Proxy receiver):
          if (arg.kind === D.V.OBJECT && arg.objId) {
            const pc = D.overlayGet(state.heap, arg.objId);
            if (pc && pc.kind === 'Proxy' && pc.fields) {
              if (pc.fields.__revoked__ && pc.fields.__revoked__.kind === D.V.CONCRETE && pc.fields.__revoked__.value === true) {
                return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
              }
              const pTarget = pc.fields.__proxyTarget__;
              const pHandler = pc.fields.__proxyHandler__;
              const ownKeysTrap = getProxyTrap(state, pHandler, 'ownKeys');
              if (ownKeysTrap && isKeyListOp) {
                const r = await invokeCalleeValue(ctx, state, instr, ownKeysTrap, pHandler, [pTarget], loc);
                return { state: r.state, value: r.value };
              }
              if (pTarget && pTarget !== arg) {
                return await handle(ctx, state, instr, tv, [pTarget], loc, weak, m);
              }
            }
          }
          const variants = D.disjunctVariants(arg);
          // Collect all concrete heap cells when every variant is a concrete
          // ObjectRef / Closure cell on the heap (handles both single objects
          // and multi-variant Disjuncts of concrete objects without smearing
          // per-key values into Opaque).
          const resolvedCells = [];
          const resolvedVals = [];
          let allHeapCells = variants.length > 0;
          for (let vi = 0; vi < variants.length; vi++) {
            const vv = variants[vi];
            const cid = (vv && vv.kind === D.V.OBJECT && vv.objId)
              ? vv.objId
              : ((vv && vv.kind === D.V.CLOSURE && vv.fnCell) ? vv.fnCell : null);
            const cell = cid ? D.overlayGet(state.heap, cid) : null;
            if (cell && cell.fields) {
              resolvedCells.push(cell);
              resolvedVals.push(vv);
            } else {
              allHeapCells = false;
              break;
            }
          }
          if (allHeapCells) {
            const keyOrder = [];
            const valByKey = new Map();
            let dynSrc = null;
            for (let ci = 0; ci < resolvedCells.length; ci++) {
              const c = resolvedCells[ci];
              // Accessor properties are keys too; `values` / `entries`
              // read them (the getter runs), the key lists do not.
              const own = await enumerableOwnEntries(ctx, state, resolvedVals[ci], c, loc, {
                includeNonEnumerable: m === 'getOwnPropertyNames',
                keysOnly: isKeyListOp,
              });
              state = own.state;
              for (const ent of own.entries) {
                const k = ent.key;
                if (!valByKey.has(k)) {
                  keyOrder.push(k);
                  valByKey.set(k, ent.value);
                } else if (!isKeyListOp) {
                  valByKey.set(k, D.join(valByKey.get(k), ent.value));
                }
              }
              const ds = c.fields.__opaqueSource__ || c.fields.__any__ || null;
              if (ds && ds.labels && ds.labels.size > 0) {
                dynSrc = dynSrc ? D.join(dynSrc, ds) : ds;
              }
            }
            const firstCid = (variants[0] && variants[0].kind === D.V.OBJECT && variants[0].objId)
              ? variants[0].objId
              : ((variants[0] && variants[0].kind === D.V.CLOSURE && variants[0].fnCell) ? variants[0].fnCell : null);
            const srcBaseM = firstCid ? /^O:[^:]+:(i\d+|u\d+)/.exec(firstCid) : null;
            const srcTagSuf = srcBaseM ? ('_' + srcBaseM[1]) : '';
            const items = [];
            let pairIdx = 0;
            for (let ki = 0; ki < keyOrder.length; ki++) {
              const k = keyOrder[ki];
              const fv = valByKey.get(k);
              if (isKeyListOp) {
                items.push(D.concrete(k, 'string', loc));
              } else if (m === 'values') {
                items.push(fv);
              } else {
                const pair = allocArrayFromValues(
                  ctx, state, instr, 'oe' + (pairIdx++) + srcTagSuf,
                  [D.concrete(k, 'string', loc), fv], 2, loc
                );
                state = pair.state;
                items.push(pair.ref);
              }
            }
            if (dynSrc) {
              const dynKey = D.opaque(dynSrc.assumptionIds || [], 'String', loc, dynSrc.labels);
              if (isKeyListOp) {
                items.push(dynKey);
              } else if (m === 'values') {
                items.push(dynSrc);
              } else {
                const pair = allocArrayFromValues(
                  ctx, state, instr, 'oe' + (pairIdx++) + srcTagSuf,
                  [dynKey, dynSrc], 2, loc
                );
                state = pair.state;
                items.push(pair.ref);
              }
            }
            const ovTag = 'ov' + srcTagSuf;
            const res = allocArrayFromValues(ctx, state, instr, ovTag, items, items.length, loc);
            return { state: res.state, value: res.ref };
          }
          const reached = collectReachableHeapTaint(state, [arg]);
          let elemVal;
          if (isKeyListOp) {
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
          const resVal = evalObjectHasKey(state, objArg, keyArg, false, loc, ctx.typeDB);
          return { state, value: resVal || D.opaque([], 'Boolean', loc) };
        }
        case 'getPrototypeOf': {
          ctx._builtinProtoTouched = true;
          const arg = unwrapPromiseValue(effectiveArgs[0]);
          if (arg && arg.kind === D.V.OBJECT && arg.objId) {
            const pc = D.overlayGet(state.heap, arg.objId);
            if (pc && pc.kind === 'Proxy' && pc.fields) {
              if (pc.fields.__revoked__ && pc.fields.__revoked__.kind === D.V.CONCRETE && pc.fields.__revoked__.value === true) {
                return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
              }
              const pTarget = pc.fields.__proxyTarget__;
              const pHandler = pc.fields.__proxyHandler__;
              const gpTrap = getProxyTrap(state, pHandler, 'getPrototypeOf');
              if (gpTrap) {
                const r = await invokeCalleeValue(ctx, state, instr, gpTrap, pHandler, [pTarget], loc);
                return { state: r.state, value: r.value };
              }
              if (pTarget && pTarget !== arg) {
                return await handle(ctx, state, instr, tv, [pTarget], loc, weak, m);
              }
            }
          }
          const getProtoSingle = (v) => {
            if (v && v.kind === D.V.CONCRETE) {
              if (v.value === null || v.value === undefined) return D.bottom();
              if (typeof v.value === 'string') return D.objectRef('builtin:String.prototype', 'String', loc);
              if (typeof v.value === 'number') return D.objectRef('builtin:Number.prototype', 'Number', loc);
              if (typeof v.value === 'boolean') return D.objectRef('builtin:Boolean.prototype', 'Boolean', loc);
            }
            if (v && v.kind === D.V.CLOSURE) {
              return D.objectRef('builtin:Function.prototype', 'Function', loc);
            }
            if (v && v.kind === D.V.ONE_OF) {
              if (v.typeName === 'string') return D.objectRef('builtin:String.prototype', 'String', loc);
              if (v.typeName === 'number') return D.objectRef('builtin:Number.prototype', 'Number', loc);
              if (v.typeName === 'boolean') return D.objectRef('builtin:Boolean.prototype', 'Boolean', loc);
            }
            if (v && v.kind === D.V.INTERVAL) return D.objectRef('builtin:Number.prototype', 'Number', loc);
            if (v && v.kind === D.V.STR_PATTERN) return D.objectRef('builtin:String.prototype', 'String', loc);
            if (v && v.kind === D.V.OPAQUE) {
              if (v.typeName === 'String') return D.objectRef('builtin:String.prototype', 'String', loc);
              if (v.typeName === 'Number') return D.objectRef('builtin:Number.prototype', 'Number', loc);
              if (v.typeName === 'Boolean') return D.objectRef('builtin:Boolean.prototype', 'Boolean', loc);
              if (v.typeName === 'Function') return D.objectRef('builtin:Function.prototype', 'Function', loc);
            }
            if (v && v.kind === D.V.OBJECT && v.objId) {
              if (v.objId === 'builtin:Object.prototype') {
                return D.concrete(null, 'null', loc);
              }
              if (v.objId === 'builtin:Array.prototype' || v.objId === 'builtin:Function.prototype' ||
                  v.objId === 'builtin:String.prototype' || v.objId === 'builtin:Number.prototype' ||
                  v.objId === 'builtin:Boolean.prototype') {
                return D.objectRef('builtin:Object.prototype', 'Object', loc);
              }
              const c = D.overlayGet(state.heap, v.objId);
              if (c && (c.proto === null || c.nullProto)) {
                return D.concrete(null, 'null', loc);
              }
              if (c && typeof c.proto === 'string') {
                return D.objectRef(c.proto, 'Object', loc);
              }
              if (c && (c.kind === 'Array' || v.typeName === 'Array')) {
                const protoId = 'builtin:Array.prototype';
                if (!D.overlayGet(state.heap, protoId)) {
                  const pf = Object.create(null);
                  pf.constructor = D.opaque([], 'GlobalArrayCtor', loc);
                  state = writeHeapCell(state, protoId, Object.freeze({
                    kind: 'Object', fields: Object.freeze(pf), typeName: 'Array', origin: null,
                    proto: 'builtin:Object.prototype',
                  }));
                }
                return D.objectRef(protoId, 'Array', loc);
              }
              if (c && (c.kind === 'Object' || c.kind === 'object')) {
                const protoId = 'builtin:Object.prototype';
                if (!D.overlayGet(state.heap, protoId)) {
                  const pf = Object.create(null);
                  pf.constructor = D.opaque([], 'GlobalObjectCtor', loc);
                  state = writeHeapCell(state, protoId, Object.freeze({
                    kind: 'Object', fields: Object.freeze(pf), typeName: 'Object', origin: null,
                    proto: null, nullProto: true,
                  }));
                }
                return D.objectRef(protoId, 'Object', loc);
              }
            }
            return D.opaque([], 'Object', loc);
          };
          const vars = D.disjunctVariants(arg);
          let acc = null;
          for (let i = 0; i < vars.length; i++) {
            const p = getProtoSingle(vars[i]);
            acc = acc ? D.join(acc, p) : p;
          }
          if (acc && acc.kind === D.V.BOTTOM) {
            return { state, value: D.bottom(), threw: true };
          }
          return { state, value: acc || D.opaque([], 'Object', loc) };
        }
        case 'setPrototypeOf': {
          const target = unwrapPromiseValue(effectiveArgs[0]);
          const proto = unwrapPromiseValue(effectiveArgs[1]);
          if (target && target.kind === D.V.OBJECT && target.objId) {
            const tc = D.overlayGet(state.heap, target.objId);
            if (tc && tc.kind === 'Proxy' && tc.fields) {
              if (tc.fields.__revoked__ && tc.fields.__revoked__.kind === D.V.CONCRETE && tc.fields.__revoked__.value === true) {
                return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
              }
              const pTarget = tc.fields.__proxyTarget__;
              const pHandler = tc.fields.__proxyHandler__;
              const spTrap = getProxyTrap(state, pHandler, 'setPrototypeOf');
              if (spTrap) {
                const r = await invokeCalleeValue(ctx, state, instr, spTrap, pHandler, [pTarget, proto], loc);
                return { state: r.state, value: target };
              }
              if (pTarget && pTarget !== target) {
                const fr = await handle(ctx, state, instr, tv, [pTarget, proto], loc, weak, m);
                return { state: fr.state, value: target };
              }
            }
            if (tc && tc.nonExtensible) {
              return { state: markMayThrow(state), value: target };
            }
            if (tc) {
              const isNullP = !!(proto && proto.kind === D.V.CONCRETE && proto.value === null);
              const nextProto = isNullP
                ? null
                : ((proto && proto.kind === D.V.OBJECT && proto.objId) ? proto.objId : undefined);
              const nextCell = Object.freeze(Object.assign({}, tc, {
                proto: nextProto,
                nullProto: isNullP,
              }));
              state = replaceHeapCell(state, target.objId, nextCell, false);
            }
            return { state, value: target };
          }
          return { state, value: target || D.opaque([], 'Object', loc) };
        }
        case 'create': {
          const proto = unwrapPromiseValue(effectiveArgs[0]);
          const propsArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
          const objId = siteObjId(ctx, state, instr, 'oc');
          const fields = Object.create(null);
          const isNullProto = !!(proto && proto.kind === D.V.CONCRETE && proto.value === null);
          const protoId = isNullProto
            ? null
            : ((proto && proto.kind === D.V.OBJECT && proto.objId) ? proto.objId : undefined);
          const cellObj = {
            kind: 'object',
            fields: Object.freeze(fields),
            typeName: 'Object',
            origin: loc,
          };
          if (protoId !== undefined) cellObj.proto = protoId;
          if (isNullProto) cellObj.nullProto = true;
          state = writeHeapCell(state, objId, Object.freeze(cellObj));
          const createdRef = D.objectRef(objId, 'Object', loc);
          if (propsArg && propsArg.kind === D.V.OBJECT && propsArg.objId) {
            const pc = D.overlayGet(state.heap, propsArg.objId);
            if (pc && pc.fields) {
              for (const ks in pc.fields) {
                if (isInternalFieldKey(ks)) continue;
                if (pc.nonEnum && pc.nonEnum.has(ks)) continue;
                state = await definePropertyOnTarget(ctx, state, instr, createdRef, ks, unwrapPromiseValue(pc.fields[ks]), loc, false);
              }
            }
          }
          return { state, value: createdRef };
        }
        case 'freeze':
        case 'seal':
        case 'preventExtensions': {
          const target = unwrapPromiseValue(effectiveArgs[0]);
          if (!target || target.kind === D.V.BOTTOM) {
            return { state, value: D.concrete(undefined, undefined, loc) };
          }
          for (const tgt of D.disjunctVariants(target)) {
            if (tgt && tgt.kind === D.V.OBJECT && tgt.objId) {
              const tc = D.overlayGet(state.heap, tgt.objId);
              if (tc) {
                const extra = { nonExtensible: true };
                if (m === 'seal' || m === 'freeze') extra.sealed = true;
                if (m === 'freeze') extra.frozen = true;
                state = replaceHeapCell(state, tgt.objId, Object.freeze(Object.assign({}, tc, extra)), false);
              }
            }
          }
          return { state, value: target };
        }
        case 'isFrozen':
        case 'isSealed':
        case 'isExtensible': {
          const arg = unwrapPromiseValue(effectiveArgs[0]);
          if (!arg || arg.kind === D.V.BOTTOM) return { state, value: D.opaque([], 'Boolean', loc) };
          const vars = D.disjunctVariants(arg);
          let acc = null;
          for (const v of vars) {
            let b = null;
            if (v.kind === D.V.CONCRETE || v.kind === D.V.INTERVAL || v.kind === D.V.STR_PATTERN) {
              b = m !== 'isExtensible';
            } else if (v.kind === D.V.OBJECT && v.objId) {
              const c = D.overlayGet(state.heap, v.objId);
              if (c) {
                if (m === 'isFrozen') b = !!c.frozen;
                else if (m === 'isSealed') b = !!(c.sealed || c.frozen);
                else b = !(c.nonExtensible || c.sealed || c.frozen);
              }
            }
            const bv = b !== null
              ? D.withFormula(D.concrete(b, 'boolean', loc), SMT.mkConst(b))
              : D.opaque([], 'Boolean', loc);
            acc = acc ? D.join(acc, bv) : bv;
          }
          return { state, value: acc || D.opaque([], 'Boolean', loc) };
        }
        case 'getOwnPropertySymbols': {
          const arg = unwrapPromiseValue(effectiveArgs[0]);
          if (arg && arg.kind === D.V.OBJECT && arg.objId) {
            const c = D.overlayGet(state.heap, arg.objId);
            if (c && c.fields) {
              const syms = [];
              for (const k in c.fields) {
                if (k.startsWith('__sym:')) {
                  const symName = k.slice('__sym:'.length);
                  syms.push(Object.freeze(Object.assign({}, D.opaque([], 'Symbol', loc), { symbolName: symName })));
                }
              }
              const res = allocArrayFromValues(ctx, state, instr, 'osym', syms, syms.length, loc);
              return { state: res.state, value: res.ref };
            }
          }
          const res = allocArrayFromValues(ctx, state, instr, 'osym', [], null, loc);
          return { state: res.state, value: res.ref };
        }
        case 'getOwnPropertyDescriptor': {
          const arg = unwrapPromiseValue(effectiveArgs[0]);
          const keyVal = unwrapPromiseValue(effectiveArgs[1]);
          const keyCands = (keyVal && keyVal.kind === D.V.OPAQUE && keyVal.typeName === 'Symbol')
            ? ['__sym:' + (keyVal.symbolName || 'any')]
            : extractStringCandidates(keyVal);
          if (arg && arg.kind === D.V.OBJECT && arg.objId && keyCands.length === 1) {
            const c = D.overlayGet(state.heap, arg.objId);
            if (c && c.kind === 'Proxy' && c.fields) {
              if (c.fields.__revoked__ && c.fields.__revoked__.kind === D.V.CONCRETE && c.fields.__revoked__.value === true) {
                return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
              }
              const pTarget = c.fields.__proxyTarget__;
              const pHandler = c.fields.__proxyHandler__;
              const gopdTrap = getProxyTrap(state, pHandler, 'getOwnPropertyDescriptor');
              if (gopdTrap) {
                const r = await invokeCalleeValue(
                  ctx, state, instr, gopdTrap, pHandler,
                  [pTarget, keyVal || D.concrete(keyCands[0], 'string', loc)], loc
                );
                return { state: r.state, value: r.value };
              }
              if (pTarget && pTarget !== arg) {
                return await handle(ctx, state, instr, tv, [pTarget, keyVal], loc, weak, m);
              }
            }
            if (c && c.fields) {
              return buildDescriptorObj(ctx, state, instr, c, keyCands[0], 'gopd', loc);
            }
          }
          return { state, value: D.opaque([], 'Object', loc) };
        }
        case 'getOwnPropertyDescriptors': {
          const arg = unwrapPromiseValue(effectiveArgs[0]);
          const variants = arg ? D.disjunctVariants(arg) : [];
          const cid = (variants.length === 1 && variants[0].kind === D.V.OBJECT && variants[0].objId)
            ? variants[0].objId
            : ((variants.length === 1 && variants[0].kind === D.V.CLOSURE && variants[0].fnCell)
              ? variants[0].fnCell : null);
          if (cid) {
            const c = D.overlayGet(state.heap, cid);
            if (c && c.fields) {
              const outFields = Object.create(null);
              let dIdx = 0;
              const seenKeys = new Set();
              for (const k in c.fields) {
                let realKey = null;
                if (k.startsWith(GETTER_PREFIX) && k.endsWith(ACCESSOR_SUFFIX)) {
                  realKey = k.slice(GETTER_PREFIX.length, -ACCESSOR_SUFFIX.length);
                } else if (k.startsWith(SETTER_PREFIX) && k.endsWith(ACCESSOR_SUFFIX)) {
                  realKey = k.slice(SETTER_PREFIX.length, -ACCESSOR_SUFFIX.length);
                } else if (!isInternalFieldKey(k)) {
                  realKey = k;
                }
                if (!realKey || seenKeys.has(realKey)) continue;
                seenKeys.add(realKey);
                const bd = buildDescriptorObj(ctx, state, instr, c, realKey, 'gpd' + (dIdx++), loc);
                state = bd.state;
                outFields[realKey] = bd.value;
              }
              const resId = siteObjId(ctx, state, instr, 'gpds');
              const resCell = Object.freeze({
                kind: 'Object',
                fields: Object.freeze(outFields),
                typeName: 'Object',
                origin: loc,
              });
              state = replaceHeapCell(state, resId, resCell, false);
              return { state, value: D.objectRef(resId, 'Object', loc) };
            }
          }
          return { state, value: D.opaque([], 'Object', loc) };
        }
        case 'defineProperty': {
          const target = unwrapPromiseValue(effectiveArgs[0]);
          const keyVal = unwrapPromiseValue(effectiveArgs[1]);
          const descVal = unwrapPromiseValue(effectiveArgs[2]);
          if (!target || target.kind === D.V.BOTTOM) {
            return { state, value: D.concrete(undefined, undefined, loc) };
          }
          if (target.kind === D.V.CONCRETE && (target.value === null || typeof target.value !== 'object')) {
            return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
          }
          const keyCands = (keyVal && keyVal.kind === D.V.OPAQUE && keyVal.typeName === 'Symbol')
            ? ['__sym:' + (keyVal.symbolName || 'any')]
            : extractStringCandidates(keyVal);
          const targetVariants = D.disjunctVariants(target);
          const w = targetVariants.length > 1 || keyCands.length > 1;
          for (const ks of keyCands) {
            for (const tgt of targetVariants) {
              state = await definePropertyOnTarget(ctx, state, instr, tgt, ks, descVal, loc, w);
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
          if (target.kind === D.V.CONCRETE && (target.value === null || typeof target.value !== 'object')) {
            return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
          }
          if (propsObj && propsObj.kind === D.V.OBJECT && propsObj.objId) {
            const pc = D.overlayGet(state.heap, propsObj.objId);
            if (pc && pc.fields) {
              const targetVariants = D.disjunctVariants(target);
              const w = targetVariants.length > 1;
              for (const ks in pc.fields) {
                if (isInternalFieldKey(ks)) continue;
                if (pc.nonEnum && pc.nonEnum.has(ks)) continue;
                const descVal = unwrapPromiseValue(pc.fields[ks]);
                for (const tgt of targetVariants) {
                  state = await definePropertyOnTarget(ctx, state, instr, tgt, ks, descVal, loc, w);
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

    if (tvBuiltin === 'Proxy' && m === 'revocable') {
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
      wFields.revoke = Object.freeze(Object.assign({}, D.opaque([], 'Function', loc), {
        _proxyRevokeTarget: proxyId,
      }));
      state = writeHeapCell(state, wrapId, Object.freeze({
        kind: 'Object', fields: Object.freeze(wFields), typeName: null, origin: loc,
      }));
      return { state, value: D.objectRef(wrapId, null, loc) };
    }

    // --- 4b. Reflect static methods ---
    if (tvBuiltin === 'Reflect') {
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
              if (tgt && tgt.kind === D.V.OBJECT && tgt.objId) {
                const tc = D.overlayGet(state.heap, tgt.objId);
                if (tc && tc.kind === 'Proxy' && tc.fields) {
                  if (tc.fields.__revoked__ && tc.fields.__revoked__.kind === D.V.CONCRETE && tc.fields.__revoked__.value === true) {
                    return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
                  }
                  const pTarget = tc.fields.__proxyTarget__;
                  const pHandler = tc.fields.__proxyHandler__;
                  const getTrap = getProxyTrap(state, pHandler, 'get');
                  if (getTrap) {
                    const receiver = effectiveArgs.length >= 3 ? effectiveArgs[2] : tgt;
                    const r = await invokeCalleeValue(ctx, state, instr, getTrap, pHandler,
                      [pTarget, D.concrete(ks, 'string', loc), receiver], loc);
                    state = r.state;
                    joined = joined ? D.join(joined, r.value) : r.value;
                    continue;
                  }
                  if (pTarget) {
                    const pv = propLookupForVariant(ctx, state, pTarget, { propName: ks }, loc);
                    joined = joined ? D.join(joined, pv) : pv;
                    continue;
                  }
                }
              }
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
        return { state, value: D.opaque([], 'Boolean', loc) };
      }
      if (m === 'has') {
        const target = unwrapPromiseValue(effectiveArgs[0]);
        const keyVal = unwrapPromiseValue(effectiveArgs[1]);
        if (target && target.kind === D.V.OBJECT && target.objId) {
          const tc = D.overlayGet(state.heap, target.objId);
          if (tc && tc.kind === 'Proxy' && tc.fields) {
            if (tc.fields.__revoked__ && tc.fields.__revoked__.kind === D.V.CONCRETE && tc.fields.__revoked__.value === true) {
              return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
            }
            const pTarget = tc.fields.__proxyTarget__;
            const pHandler = tc.fields.__proxyHandler__;
            const hasTrap = getProxyTrap(state, pHandler, 'has');
            if (hasTrap) {
              const r = await invokeCalleeValue(ctx, state, instr, hasTrap, pHandler, [pTarget, keyVal], loc);
              const tr = D.truthiness(r.value);
              return {
                state: r.state,
                value: tr !== null ? D.withFormula(D.concrete(tr, 'boolean', loc), SMT.mkConst(tr)) : D.opaque([], 'Boolean', loc),
              };
            }
            if (pTarget) {
              const hr = evalObjectHasKey(state, pTarget, keyVal, true, loc, ctx.typeDB);
              if (hr) return { state, value: hr };
            }
          }
        }
        const hr = evalObjectHasKey(state, target, keyVal, true, loc, ctx.typeDB);
        return { state, value: hr || D.opaque([], 'Boolean', loc) };
      }
      if (m === 'ownKeys') {
        const target = unwrapPromiseValue(effectiveArgs[0]);
        if (target && target.kind === D.V.OBJECT && target.objId) {
          const tc = D.overlayGet(state.heap, target.objId);
          if (tc && tc.kind === 'Proxy' && tc.fields) {
            if (tc.fields.__revoked__ && tc.fields.__revoked__.kind === D.V.CONCRETE && tc.fields.__revoked__.value === true) {
              return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
            }
            const pTarget = tc.fields.__proxyTarget__;
            const pHandler = tc.fields.__proxyHandler__;
            const okTrap = getProxyTrap(state, pHandler, 'ownKeys');
            if (okTrap) {
              const r = await invokeCalleeValue(ctx, state, instr, okTrap, pHandler, [pTarget], loc);
              return { state: r.state, value: r.value };
            }
            if (pTarget && pTarget !== target) {
              return await handle(ctx, state, instr, tv, [pTarget], loc, weak, 'ownKeys');
            }
          }
          if (tc && tc.fields) {
            const items = [];
            for (const k in tc.fields) {
              if (k.startsWith('__sym:')) {
                items.push(Object.freeze(Object.assign({}, D.opaque([], 'Symbol', loc), { symbolName: k.slice('__sym:'.length) })));
              } else if (!isInternalFieldKey(k)) {
                items.push(D.concrete(k, 'string', loc));
              }
            }
            const res = allocArrayFromValues(ctx, state, instr, 'rok', items, items.length, loc);
            return { state: res.state, value: res.ref };
          }
        }
        const res = allocArrayFromValues(ctx, state, instr, 'rok', [], null, loc);
        return { state: res.state, value: res.ref };
      }
      if (m === 'defineProperty') {
        const target = unwrapPromiseValue(effectiveArgs[0]);
        const keyVal = unwrapPromiseValue(effectiveArgs[1]);
        const descVal = unwrapPromiseValue(effectiveArgs[2]);
        const keyCands = (keyVal && keyVal.kind === D.V.OPAQUE && keyVal.typeName === 'Symbol')
          ? ['__sym:' + (keyVal.symbolName || 'any')]
          : extractStringCandidates(keyVal);
        if (target && target.kind === D.V.OBJECT && keyCands.length > 0) {
          for (const ks of keyCands) {
            state = await definePropertyOnTarget(ctx, state, instr, target, ks, descVal, loc, keyCands.length > 1);
          }
          return { state, value: D.concrete(true, 'boolean', loc) };
        }
        return { state, value: D.opaque([], 'Boolean', loc) };
      }
      if (m === 'getOwnPropertyDescriptor') {
        return await handle(ctx, state, instr, D.opaque([], 'GlobalObjectCtor', loc), effectiveArgs, loc, weak, 'getOwnPropertyDescriptor');
      }
      if (m === 'getPrototypeOf') {
        return await handle(ctx, state, instr, D.opaque([], 'GlobalObjectCtor', loc), effectiveArgs, loc, weak, 'getPrototypeOf');
      }
      if (m === 'setPrototypeOf') {
        const r = await handle(ctx, state, instr, D.opaque([], 'GlobalObjectCtor', loc), effectiveArgs, loc, weak, 'setPrototypeOf');
        return { state: r.state, value: D.concrete(true, 'boolean', loc) };
      }
      if (m === 'isExtensible') {
        return await handle(ctx, state, instr, D.opaque([], 'GlobalObjectCtor', loc), effectiveArgs, loc, weak, 'isExtensible');
      }
      if (m === 'preventExtensions') {
        const r = await handle(ctx, state, instr, D.opaque([], 'GlobalObjectCtor', loc), effectiveArgs, loc, weak, 'preventExtensions');
        return { state: r.state, value: D.concrete(true, 'boolean', loc) };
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
        const newTargetVal = effectiveArgs.length >= 3 ? unwrapPromiseValue(effectiveArgs[2]) : null;
        const callArgs = arrArg ? expandSpreadArgs(state, [arrArg], [0], loc) : [];
        const nextState = await applyConstructCore(ctx, state, instr, ctorVal, callArgs, loc, newTargetVal);
        return { state: nextState, value: D.getReg(nextState, instr.dest) };
      }
      if (m === 'deleteProperty') {
        const target = unwrapPromiseValue(effectiveArgs[0]);
        const keyVal = unwrapPromiseValue(effectiveArgs[1]);
        const keyCands = extractStringCandidates(keyVal);
        if (target && target.kind === D.V.OBJECT && target.objId && keyCands.length === 1) {
          const tc = D.overlayGet(state.heap, target.objId);
          if (tc && tc.kind === 'Proxy' && tc.fields) {
            if (tc.fields.__revoked__ && tc.fields.__revoked__.kind === D.V.CONCRETE && tc.fields.__revoked__.value === true) {
              return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
            }
            const pTarget = tc.fields.__proxyTarget__;
            const pHandler = tc.fields.__proxyHandler__;
            const delTrap = getProxyTrap(state, pHandler, 'deleteProperty');
            if (delTrap) {
              const r = await invokeCalleeValue(ctx, state, instr, delTrap, pHandler, [pTarget, D.concrete(keyCands[0], 'string', loc)], loc);
              return { state: r.state, value: r.value };
            }
            if (pTarget && pTarget.kind === D.V.OBJECT) {
              state = deletePropFromObjectCell(state, pTarget, keyCands[0], false, loc);
              return { state, value: D.concrete(true, 'boolean', loc) };
            }
          }
          state = deletePropFromObjectCell(state, target, keyCands[0], false, loc);
          const afterCell = D.overlayGet(state.heap, target.objId);
          const ok = !(afterCell && (afterCell.frozen || afterCell.sealed) && afterCell.fields && hasOwn(afterCell.fields, keyCands[0]));
          return { state, value: D.concrete(ok, 'boolean', loc) };
        }
        return { state, value: D.opaque([], 'Boolean', loc) };
      }
    }

    // --- 4b1. Object.prototype.hasOwnProperty (`obj.hasOwnProperty(k)`) ---
    if (m === 'hasOwnProperty' && effectiveArgs.length >= 1) {
      const resVal = evalObjectHasKey(state, tv, effectiveArgs[0], false, loc);
      if (resVal) return { state, value: resVal };
    }
    return null;
  }

  return { handle };
}

module.exports = { createObjectBuiltins };
