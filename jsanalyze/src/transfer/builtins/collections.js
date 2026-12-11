// transfer/builtins/collections.js — Map, WeakMap, Set, WeakSet & Generator builtins
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const D = require('../../domain.js');
const SMT = require('../../smt.js');
const TDB = require('../../typedb.js');

function createCollectionBuiltins(deps) {
  const {
    DEFAULT_ITERATOR_METHOD,
    ERROR_CTORS, GETTER_PREFIX, SETTER_PREFIX, ACCESSOR_SUFFIX, PROMISE_METHODS,
    hasOwn, dbType, mergeLabelSets, unwrapPromiseValue, wrapPromiseValue,
    collectReachableHeapTaint, allocSourceSym, allocChildSym, recordSourceDelivery,
    extractValueFormula, formulaForValue, extractStringCandidates, isStringLikeValue,
    iteratedElementType, iteratedElementTypeForValue,
    parseSimpleCaptureRegex, classifyBlobMime, buildConcreteRegExpValue,
    evalObjectHasKey, deletePropFromObjectCell, propLookupForVariant,
    writePropCore, writeHeapField, replaceHeapCell, writeHeapCell,
    mergeOpaqueSourceIntoFields, collectWebPairEntries, raiseGeneratorThrow,
    invokeCalleeValue, resolveCallReturnViaDB, applyCallWrites,
    expandSpreadArgs, applyConstructCore, siteObjId,
    invokeUserFunction, materializeCustomIterable,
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
    return !!(cell && (cell.kind === 'Generator' || cell.kind === 'Iterator' ||
      cell.typeName === 'Generator' || cell.typeName === 'Iterator' ||
      (tv && (tv.typeName === 'Generator' || tv.typeName === 'Iterator'))));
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

  // The sequence an iterable yields, as far as the heap shows it:
  // `{ state, items, exact }`. `exact` is false when the elements are
  // only known as a join (widened array, opaque source).
  async function collectIterableItems(ctx, state, instr, srcArg, loc) {
      const items = [];
      let exact = true;
      if (srcArg && srcArg.kind === D.V.CONCRETE && typeof srcArg.value === 'string') {
        for (const ch of Array.from(srcArg.value)) items.push(D.concrete(ch, 'string', loc, srcArg.labels));
      } else if (srcArg && srcArg.kind === D.V.OBJECT && srcArg.objId) {
        const sc = D.overlayGet(state.heap, srcArg.objId);
        if (sc && isArrayCell(srcArg, sc)) {
          const info = inspectArrayCell(sc);
          if (info.exactLen !== null && !info.fields.__widened__) {
            for (let i = 0; i < info.exactLen; i++) {
              items.push(hasOwn(info.fields, String(i)) ? info.fields[String(i)] : D.concrete(undefined, undefined, loc));
            }
          } else {
            exact = false;
            if (info.joinedElems) items.push(info.joinedElems);
          }
        } else if (sc && (isSetCell(srcArg, sc) || isGeneratorCell(srcArg, sc))) {
          const se = collectSetElements(sc);
          exact = se.exact;
          for (const it of se.items) items.push(it);
        } else if (sc && isMapCell(srcArg, sc)) {
          const me = collectMapEntries(sc, loc);
          exact = !me.hasDynamic;
          for (let i = 0; i < me.entries.length; i++) {
            const pair = allocArrayFromValues(ctx, state, instr, 'ifm' + i, [me.entries[i].key, me.entries[i].val], 2, loc);
            state = pair.state;
            items.push(pair.ref);
          }
        } else {
          const customIt = await materializeCustomIterable(ctx, state, instr, srcArg, false, loc);
          if (customIt) {
            state = customIt.state;
            exact = customIt.exact;
            for (const it of customIt.items) items.push(it);
          } else {
            exact = false;
            const reached = collectReachableHeapTaint(state, [srcArg]);
            items.push(D.opaque(reached.chainIds, null, loc, reached.labels));
          }
        }
      } else if (srcArg && srcArg.kind !== D.V.BOTTOM) {
        exact = false;
        const reached = collectReachableHeapTaint(state, [srcArg]);
        items.push(D.opaque(reached.chainIds, srcArg.typeName === 'String' ? 'String' : null, loc, reached.labels));
      }
      return { state, items, exact };
  }

  function allocIteratorCell(ctx, state, instr, tag, items, exact, loc) {
      const itId = siteObjId(ctx, state, instr, tag);
      const itFields = Object.create(null);
      for (let i = 0; i < items.length; i++) itFields[String(i)] = items[i];
      itFields.__genCursor__ = D.concrete(0, 'number', loc);
      if (!exact) itFields.__widened__ = D.concrete(true, 'boolean', loc);
      state = writeHeapCell(state, itId, Object.freeze({
        kind: 'Iterator', fields: Object.freeze(itFields), typeName: 'Iterator', origin: loc,
      }));
      return { state, value: D.objectRef(itId, 'Iterator', loc) };
  }

  // --- 4a1. Default iterators ---
  // `x[Symbol.iterator]()` of a built-in iterable, and the Array
  // iterator factories `values()` / `keys()` / `entries()`: an Iterator
  // over the elements the heap shows, stepped by `next()` like a
  // generator object.
  async function handleDefaultIterators(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    const isDefault = m === DEFAULT_ITERATOR_METHOD;
    if (!isDefault && m !== 'values' && m !== 'keys' && m !== 'entries') return null;
    const cell = (tv.kind === D.V.OBJECT && tv.objId) ? D.overlayGet(state.heap, tv.objId) : null;
    if (isDefault && cell && isGeneratorCell(tv, cell)) return { state, value: tv };
    const isArr = !!(cell && isArrayCell(tv, cell));
    if (!isDefault && !isArr) return null;
    const col = await collectIterableItems(ctx, state, instr, tv, loc);
    state = col.state;
    let items = col.items;
    if (isArr && (m === 'keys' || m === 'entries')) {
      const out = [];
      for (let i = 0; i < items.length; i++) {
        const idx = col.exact ? D.concrete(i, 'number', loc) : D.interval(0, Infinity, loc, undefined, true);
        if (m === 'keys') { out.push(idx); continue; }
        const pair = allocArrayFromValues(ctx, state, instr, 'aie' + i, [idx, items[i]], 2, loc);
        state = pair.state;
        out.push(pair.ref);
      }
      items = out;
    }
    return allocIteratorCell(ctx, state, instr, 'dit', items, col.exact, loc);
  }

  async function handleGroupBy(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    // --- 4a2. Map.groupBy (ES2024) & Iterator.from (ES2025) ---
    const colBuiltin = TDB.builtinNameOf(ctx.typeDB, tv);
    if (colBuiltin === 'Iterator' && m === 'from') {
      const col = await collectIterableItems(ctx, state, instr, unwrapPromiseValue(effectiveArgs[0]), loc);
      return allocIteratorCell(ctx, col.state, instr, 'itf', col.items, col.exact, loc);
    }
    if (colBuiltin === 'Map' && m === 'groupBy') {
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
      let mCell = D.overlayGet(state.heap, tv.objId);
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

      // --- 4d2. Generator instance methods (`next(arg)`, `return(val)`, `throw(err)`) ---
      if (isGeneratorCell(tv, mCell) && (m === 'next' || m === 'return' || m === 'throw')) {
        const fields = (mCell && mCell.fields) || Object.create(null);
        const meta = ctx._generatorMeta && tv.objId ? ctx._generatorMeta.get(tv.objId) : null;
        if (m === 'next' && effectiveArgs.length > 0 && meta) {
          const passedArg = effectiveArgs[0];
          const isRealArg = !!(passedArg && passedArg.kind !== D.V.BOTTOM &&
            !(passedArg.kind === D.V.CONCRETE && passedArg.value === undefined));
          if (isRealArg) {
            const nextJoined = meta.nextArg ? D.join(meta.nextArg, passedArg) : passedArg;
            if (!meta.nextArg || !D.leq(nextJoined, meta.nextArg, ctx.typeDB)) {
              meta.nextArg = nextJoined;
              const savedNextArg = ctx._currentGeneratorNextArg;
              ctx._currentGeneratorNextArg = nextJoined;
              try {
                const reRes = await invokeUserFunction(
                  ctx, state, instr, meta.callee, meta.calleeFn, meta.thisValue, meta.args, meta.loc
                );
                state = reRes.state;
                if (reRes.value && reRes.value.kind === D.V.OBJECT && reRes.value.objId) {
                  const updatedGen = D.overlayGet(state.heap, reRes.value.objId);
                  if (updatedGen && updatedGen.fields) {
                    const mergedFields = Object.assign(Object.create(null), updatedGen.fields);
                    if (fields.__genCursor__) mergedFields.__genCursor__ = fields.__genCursor__;
                    mCell = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(mergedFields) }));
                    state = replaceHeapCell(state, tv.objId, mCell, weak);
                  }
                }
              } finally {
                ctx._currentGeneratorNextArg = savedNextArg;
              }
            }
          }
        }
        if (m === 'throw') {
          const errArg = effectiveArgs[0] || D.concrete(undefined, undefined, loc);
          if (meta) {
            const savedThrowArg = ctx._currentGeneratorThrowArg;
            ctx._currentGeneratorThrowArg = errArg;
            try {
              const reRes = await invokeUserFunction(
                ctx, state, instr, meta.callee, meta.calleeFn, meta.thisValue, meta.args, meta.loc
              );
              state = reRes.state;
              if (reRes.value && reRes.value.kind === D.V.OBJECT && reRes.value.objId) {
                const updatedGen = D.overlayGet(state.heap, reRes.value.objId);
                if (updatedGen && updatedGen.fields) {
                  const mergedFields = Object.assign(Object.create(null), updatedGen.fields);
                  if (fields.__genCursor__) mergedFields.__genCursor__ = fields.__genCursor__;
                  mCell = Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(mergedFields) }));
                  state = replaceHeapCell(state, tv.objId, mCell, weak);
                }
              }
            } finally {
              ctx._currentGeneratorThrowArg = savedThrowArg;
            }
          }
        }
        const curFields = (mCell && mCell.fields) || Object.create(null);
        const se = collectSetElements(mCell);
        if (m === 'return') {
          const retArg = effectiveArgs[0] || D.concrete(undefined, undefined, loc);
          const nf = Object.assign(Object.create(null), curFields);
          nf.__genCursor__ = D.concrete(se.items.length + 1, 'number', loc);
          state = replaceHeapCell(state, tv.objId,
            Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) })), weak);
          const resId = siteObjId(ctx, state, instr, 'gnr');
          const resCell = Object.freeze({
            kind: 'object',
            fields: Object.freeze({ value: retArg, done: D.concrete(true, 'boolean', loc) }),
            typeName: null, origin: loc,
          });
          state = writeHeapCell(state, resId, resCell);
          return { state, value: D.objectRef(resId, null, loc) };
        }
        const cursorVal = curFields.__genCursor__;
        // A step may run the part of the body that throws — any step up
        // to the one that finishes the generator (where in the body the
        // throw sits relative to the yields is not tracked).
        if (m === 'next' && curFields.__genThrown__ &&
            !(se.exact && cursorVal && cursorVal.kind === D.V.CONCRETE &&
              typeof cursorVal.value === 'number' && cursorVal.value > se.items.length)) {
          state = raiseGeneratorThrow(state, mCell);
        }
        const resId = siteObjId(ctx, state, instr, 'gn');
        if (se.exact && cursorVal && cursorVal.kind === D.V.CONCRETE &&
            typeof cursorVal.value === 'number' && Number.isInteger(cursorVal.value)) {
          const idx = cursorVal.value;
          const nf = Object.assign(Object.create(null), curFields);
          nf.__genCursor__ = D.concrete(idx + 1, 'number', loc);
          state = replaceHeapCell(state, tv.objId,
            Object.freeze(Object.assign({}, mCell, { fields: Object.freeze(nf) })), weak);
          const isDone = idx >= se.items.length;
          const stepVal = !isDone
            ? se.items[idx]
            : ((idx === se.items.length && curFields.__genReturn__) || D.concrete(undefined, undefined, loc));
          const resCell = Object.freeze({
            kind: 'object',
            fields: Object.freeze({
              value: stepVal,
              done: D.withFormula(D.concrete(isDone, 'boolean', loc), SMT.mkConst(isDone)),
            }),
            typeName: null, origin: loc,
          });
          state = writeHeapCell(state, resId, resCell);
          return { state, value: D.objectRef(resId, null, loc) };
        }
        const resFields = Object.freeze({
          value: se.joined || curFields.__genReturn__ || D.concrete(undefined, undefined, loc),
          done: D.opaque([], 'Boolean', loc),
        });
        const resCell = Object.freeze({
          kind: 'object', fields: resFields, typeName: null, origin: loc,
        });
        state = writeHeapCell(state, resId, resCell);
        return { state, value: D.objectRef(resId, null, loc) };
      }

      // --- 4d3. ES2025 Iterator.prototype helper methods ---
      if (isGeneratorCell(tv, mCell) &&
          (m === 'map' || m === 'filter' || m === 'take' || m === 'drop' ||
           m === 'flatMap' || m === 'toArray' || m === 'forEach' ||
           m === 'reduce' || m === 'some' || m === 'every' || m === 'find')) {
        const curFields = (mCell && mCell.fields) || Object.create(null);
        const se = collectSetElements(mCell);
        const curCursor = (curFields.__genCursor__ && curFields.__genCursor__.kind === D.V.CONCRETE &&
          typeof curFields.__genCursor__.value === 'number') ? curFields.__genCursor__.value : 0;
        const remaining = se.exact ? se.items.slice(curCursor) : se.items.slice();
        const allocIter = (vals, isExact, tag) => {
          const id = siteObjId(ctx, state, instr, tag);
          const f = Object.create(null);
          for (let i = 0; i < vals.length; i++) f[String(i)] = vals[i];
          f.__genCursor__ = D.concrete(0, 'number', loc);
          if (!isExact) f.__widened__ = D.concrete(true, 'boolean', loc);
          state = writeHeapCell(state, id, Object.freeze({
            kind: 'Iterator', fields: Object.freeze(f), typeName: 'Iterator', origin: loc,
          }));
          return { state, value: D.objectRef(id, 'Iterator', loc) };
        };
        if (m === 'toArray') {
          const res = allocArrayFromValues(ctx, state, instr, 'ita', remaining, se.exact ? remaining.length : null, loc);
          return { state: res.state, value: res.ref };
        }
        if (m === 'take' || m === 'drop') {
          const nArg = unwrapPromiseValue(effectiveArgs[0]);
          const nVal = (nArg && nArg.kind === D.V.CONCRETE && typeof nArg.value === 'number' && nArg.value >= 0)
            ? Math.trunc(nArg.value) : null;
          if (se.exact && nVal !== null) {
            const sliced = m === 'take' ? remaining.slice(0, nVal) : remaining.slice(nVal);
            return allocIter(sliced, true, 'its');
          }
          return allocIter(remaining, false, 'its');
        }
        const cb = effectiveArgs[0];
        if (m === 'map' || m === 'filter' || m === 'flatMap') {
          const outItems = [];
          let outExact = se.exact;
          for (let i = 0; i < remaining.length; i++) {
            const item = remaining[i];
            if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
              const stepInstr = { _id: instr._id + '_it' + i };
              const r = await invokeCalleeValue(ctx, state, stepInstr, cb, D.concrete(undefined, undefined, loc),
                [item, D.concrete(i, 'number', loc)], loc);
              state = r.state;
              if (m === 'map') {
                outItems.push(r.value);
              } else if (m === 'filter') {
                const tr = D.truthiness(r.value);
                if (tr === true) outItems.push(item);
                else if (tr === null) { outItems.push(item); outExact = false; }
              } else {
                const rv = unwrapPromiseValue(r.value);
                if (rv && rv.kind === D.V.OBJECT && rv.objId) {
                  const rc = D.overlayGet(state.heap, rv.objId);
                  if (rc && isArrayCell(rv, rc)) {
                    const ri = inspectArrayCell(rc);
                    if (ri.exactLen !== null) {
                      for (let j = 0; j < ri.exactLen; j++) {
                        outItems.push(hasOwn(ri.fields, String(j)) ? ri.fields[String(j)] : D.concrete(undefined, undefined, loc));
                      }
                    } else { outExact = false; if (ri.joinedElems) outItems.push(ri.joinedElems); }
                  } else if (rc && (isSetCell(rv, rc) || isGeneratorCell(rv, rc))) {
                    const rse = collectSetElements(rc);
                    if (!rse.exact) outExact = false;
                    for (const x of rse.items) outItems.push(x);
                  } else {
                    const ci = await materializeCustomIterable(ctx, state, instr, rv, false, loc);
                    if (ci) {
                      state = ci.state;
                      if (!ci.exact) outExact = false;
                      for (const x of ci.items) outItems.push(x);
                    } else {
                      outExact = false; outItems.push(rv);
                    }
                  }
                } else {
                  outExact = false;
                  if (rv && rv.kind !== D.V.BOTTOM) outItems.push(rv);
                }
              }
            } else {
              outExact = false;
              outItems.push(item);
            }
          }
          return allocIter(outItems, outExact, 'ith');
        }
        if (m === 'forEach') {
          if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
            for (let i = 0; i < remaining.length; i++) {
              const r = await invokeCalleeValue(ctx, state, instr, cb, D.concrete(undefined, undefined, loc),
                [remaining[i], D.concrete(i, 'number', loc)], loc);
              state = r.state;
            }
          }
          return { state, value: D.concrete(undefined, undefined, loc) };
        }
        if (m === 'reduce') {
          let acc = effectiveArgs.length >= 2 ? effectiveArgs[1] : (remaining.length > 0 ? remaining[0] : D.concrete(undefined, undefined, loc));
          const startIdx = effectiveArgs.length >= 2 ? 0 : 1;
          if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
            for (let i = startIdx; i < remaining.length; i++) {
              const r = await invokeCalleeValue(ctx, state, instr, cb, D.concrete(undefined, undefined, loc),
                [acc, remaining[i], D.concrete(i, 'number', loc)], loc);
              state = r.state;
              acc = se.exact ? r.value : D.join(acc, r.value);
            }
          }
          return { state, value: acc };
        }
        if (m === 'some' || m === 'every' || m === 'find') {
          let found = null;
          let definiteHit = false;
          let anyUnknown = !se.exact;
          if (cb && cb.kind !== D.V.BOTTOM && isCallableValue(ctx, cb)) {
            for (let i = 0; i < remaining.length; i++) {
              const r = await invokeCalleeValue(ctx, state, instr, cb, D.concrete(undefined, undefined, loc),
                [remaining[i], D.concrete(i, 'number', loc)], loc);
              state = r.state;
              const tr = D.truthiness(r.value);
              if (m === 'find') {
                if (tr === true) { found = found ? D.join(found, remaining[i]) : remaining[i]; definiteHit = true; break; }
                if (tr === null) { found = found ? D.join(found, remaining[i]) : remaining[i]; anyUnknown = true; }
              } else if (m === 'some') {
                if (tr === true) return { state, value: D.withFormula(D.concrete(true, 'boolean', loc), SMT.mkConst(true)) };
                if (tr === null) anyUnknown = true;
              } else if (m === 'every') {
                if (tr === false) return { state, value: D.withFormula(D.concrete(false, 'boolean', loc), SMT.mkConst(false)) };
                if (tr === null) anyUnknown = true;
              }
            }
          }
          if (m === 'find') {
            if (definiteHit) return { state, value: found };
            const undef = D.concrete(undefined, undefined, loc);
            return { state, value: found ? D.join(found, undef) : undef };
          }
          if (anyUnknown) return { state, value: D.opaque([], 'Boolean', loc) };
          const defBool = m === 'every';
          return { state, value: D.withFormula(D.concrete(defBool, 'boolean', loc), SMT.mkConst(defBool)) };
        }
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
    handleDefaultIterators,
    handleGroupBy,
    handleInstances,
  };
}

module.exports = { createCollectionBuiltins };
