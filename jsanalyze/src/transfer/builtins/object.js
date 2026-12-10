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
    mergeOpaqueSourceIntoFields, collectWebPairEntries,
    invokeCalleeValue, resolveCallReturnViaDB, applyCallWrites,
    expandSpreadArgs, applyConstructCore, siteObjId,
    hexNibble, decodeBase64Strict, encodeBase64Latin1, decodeUriSafe,
  } = deps;
  const {
    isArrayCell, isMapCell, isSetCell, isGeneratorCell,
    collectSetElements, collectMapEntries,
    inspectArrayCell, allocArrayFromValues, isCallableValue,
  } = deps.shared;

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
          const resVal = evalObjectHasKey(state, objArg, keyArg, false, loc, ctx.typeDB);
          return { state, value: resVal || D.opaque([], 'Boolean', loc) };
        }
        case 'getPrototypeOf': {
          const arg = unwrapPromiseValue(effectiveArgs[0]);
          if (arg && arg.kind === D.V.OBJECT && arg.objId) {
            const c = D.overlayGet(state.heap, arg.objId);
            if (c && (c.proto === null || c.nullProto)) {
              return { state, value: D.concrete(null, 'null', loc) };
            }
            if (c && typeof c.proto === 'string') {
              return { state, value: D.objectRef(c.proto, 'Object', loc) };
            }
            if (c && (c.kind === 'Array' || arg.typeName === 'Array')) {
              const protoId = 'builtin:Array.prototype';
              if (!D.overlayGet(state.heap, protoId)) {
                const pf = Object.create(null);
                pf.constructor = D.opaque([], 'GlobalArrayCtor', loc);
                state = writeHeapCell(state, protoId, Object.freeze({
                  kind: 'Object', fields: Object.freeze(pf), typeName: 'Object', origin: null,
                  proto: 'builtin:Object.prototype',
                }));
              }
              return { state, value: D.objectRef(protoId, 'Object', loc) };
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
              return { state, value: D.objectRef(protoId, 'Object', loc) };
            }
          }
          return { state, value: D.opaque([], 'Object', loc) };
        }
        case 'setPrototypeOf': {
          const target = unwrapPromiseValue(effectiveArgs[0]);
          const proto = unwrapPromiseValue(effectiveArgs[1]);
          if (target && target.kind === D.V.OBJECT && target.objId) {
            const tc = D.overlayGet(state.heap, target.objId);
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
          return { state, value: D.objectRef(objId, 'Object', loc) };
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
      wFields.revoke = D.opaque([], 'Function', loc);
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
