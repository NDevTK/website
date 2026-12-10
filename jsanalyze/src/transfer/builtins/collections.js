// transfer/builtins/collections.js — Map, WeakMap, Set, WeakSet & Generator builtins
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const D = require('../../domain.js');
const SMT = require('../../smt.js');
const TDB = require('../../typedb.js');

function createCollectionBuiltins(deps) {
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
    isArrayCell, inspectArrayCell, allocArrayFromValues, isCallableValue,
  } = deps.shared;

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

  async function handleGroupBy(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    // --- 4a2. Map.groupBy (ES2024) & Proxy.revocable ---
    if (TDB.builtinNameOf(ctx.typeDB, tv) === 'Map' && m === 'groupBy') {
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
    return null;
  }

  async function handleInstances(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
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
                    return { state, value: D.withFormula(D.opaque([], 'Boolean', loc), disj) };
                  }
                }
              }
            }
            return { state, value: D.opaque([], 'Boolean', loc) };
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
            return { state, value: D.opaque([], 'Boolean', loc) };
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
                  return { state, value: D.withFormula(D.opaque([], 'Boolean', loc), disj) };
                }
              }
            }
            return { state, value: D.opaque([], 'Boolean', loc) };
          }
          case 'delete':
            return { state, value: D.opaque([], 'Boolean', loc) };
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
              return { state, value: D.opaque([], 'Boolean', loc) };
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
          done: D.opaque([], 'Boolean', loc),
        });
        const resCell = Object.freeze({
          kind: 'object', fields: resFields, typeName: null, origin: loc,
        });
        state = writeHeapCell(state, resId, resCell);
        return { state, value: D.objectRef(resId, null, loc) };
      }
    }
    return null;
  }

  return {
    isMapCell,
    isSetCell,
    isGeneratorCell,
    mapKeyForValue,
    collectSetElements,
    collectMapEntries,
    handleGroupBy,
    handleInstances,
  };
}

module.exports = { createCollectionBuiltins };
