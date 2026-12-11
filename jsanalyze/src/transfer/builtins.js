// transfer/builtins.js — Modular dispatcher for JS & Web-API builtins.
// Composes focused domain handler modules under `src/transfer/builtins/`
// with exact dispatch ordering and zero circular requires.

'use strict';

const D = require('../domain.js');
const SMT = require('../smt.js');
const { createCoreBuiltins } = require('./builtins/core.js');
const { createArrayBuiltins } = require('./builtins/array.js');
const { createObjectBuiltins } = require('./builtins/object.js');
const { createCollectionBuiltins } = require('./builtins/collections.js');
const { createWebBuiltins } = require('./builtins/web.js');
const { createStringRegexpBuiltins } = require('./builtins/string-regexp.js');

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
    unwrapPromiseValue, resolveCallReturnViaDB, applyCallWrites, collectReachableHeapTaint,
  } = deps;
  const shared = Object.create(null);
  const fullDeps = Object.assign({}, deps, {
    hexNibble,
    decodeBase64Strict,
    encodeBase64Latin1,
    decodeUriSafe,
    shared,
  });

  // Forward-bind shared cross-domain helpers through `shared` so each
  // domain module can invoke helpers from siblings without circular requires.
  let _array = null;
  let _collections = null;
  let _core = null;
  let _web = null;

  shared.isArrayCell = (tv, cell) => _array.isArrayCell(tv, cell);
  shared.inspectArrayCell = (cell) => _array.inspectArrayCell(cell);
  shared.allocArrayFromValues = (ctx, state, instr, tag, values, exactLen, loc) =>
    _array.allocArrayFromValues(ctx, state, instr, tag, values, exactLen, loc);
  shared.isMapCell = (tv, cell) => _collections.isMapCell(tv, cell);
  shared.isSetCell = (tv, cell) => _collections.isSetCell(tv, cell);
  shared.isGeneratorCell = (tv, cell) => _collections.isGeneratorCell(tv, cell);
  shared.mapKeyForValue = (k) => _collections.mapKeyForValue(k);
  shared.collectSetElements = (c) => _collections.collectSetElements(c);
  shared.collectMapEntries = (c, loc) => _collections.collectMapEntries(c, loc);
  shared.isCallableValue = (ctx, v) => _core.isCallableValue(ctx, v);
  shared.constructLiveUrl = (ctx, state, instr, urlArg, baseArg, loc, isParse) =>
    _web.constructLiveUrl(ctx, state, instr, urlArg, baseArg, loc, isParse);

  _core = createCoreBuiltins(fullDeps);
  _array = createArrayBuiltins(fullDeps);
  const _object = createObjectBuiltins(fullDeps);
  _collections = createCollectionBuiltins(fullDeps);
  _web = createWebBuiltins(fullDeps);
  const _stringRegexp = createStringRegexpBuiltins(fullDeps);

  const handlers = [
    _core.handleFunctionAndPromise,
    _array.handleInstances,
    _object.handle,
    _collections.handleDefaultIterators,
    _collections.handleGroupBy,
    _web.handleMessaging,
    _collections.handleInstances,
    _web.handleInstances,
    _core.handleStatics,
    _array.handleStatics,
    _web.handleStatics,
    _core.handlePrimitives,
    _stringRegexp.handle,
    _array.handleOpaqueIter,
  ];

  async function applyBuiltinOnVariant(ctx, state, instr, tv, effectiveArgs, loc, weak) {
    const m = instr.methodName;
    if (!m || !tv || tv.kind === D.V.BOTTOM) return null;
    for (let i = 0; i < handlers.length; i++) {
      const res = await handlers[i](ctx, state, instr, tv, effectiveArgs, loc, weak, m);
      if (res) return res;
    }
    return null;
  }

  const applyBuiltinGlobalCall = _core.applyBuiltinGlobalCall;

  async function applyBuiltinMethodCall(ctx, state, instr, thisValue, effectiveArgs, loc, callee) {
    const globalRes = await applyBuiltinGlobalCall(ctx, state, instr, callee, thisValue, effectiveArgs, loc);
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
    isArrayCell: _array.isArrayCell,
    isMapCell: _collections.isMapCell,
    isSetCell: _collections.isSetCell,
    isGeneratorCell: _collections.isGeneratorCell,
    mapKeyForValue: _collections.mapKeyForValue,
    collectSetElements: _collections.collectSetElements,
    collectMapEntries: _collections.collectMapEntries,
    inspectArrayCell: _array.inspectArrayCell,
    allocArrayFromValues: _array.allocArrayFromValues,
    isCallableValue: _core.isCallableValue,
    applyBuiltinOnVariant,
    deepCloneValue: _core.deepCloneValue,
    serializeConcreteHeapJson: _core.serializeConcreteHeapJson,
    isSafeBaseUrlArg: _web.isSafeBaseUrlArg,
    constructLiveUrl: _web.constructLiveUrl,
    applyBuiltinGlobalCall: _core.applyBuiltinGlobalCall,
    applyBuiltinMethodCall,
  };
}

module.exports = { createBuiltins };
