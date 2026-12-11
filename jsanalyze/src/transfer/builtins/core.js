// transfer/builtins/core.js — Function, Promise, JSON, Math, Number & global builtins
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const { resolveRelativeModulePath } = require('../../ir.js');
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
    coerceObjectToPrimitive, emitTaintFlow,
    hexNibble, decodeBase64Strict, encodeBase64Latin1, decodeUriSafe,
    promiseBoxFor, promiseResolverValues, withPromiseBox,
    derivedPromiseBox, linkPromisePassThrough, enumerableOwnEntries, promiseResolvedWith,
  } = deps;

  // --- User code run by JSON ---------------------------------------------------
  //
  // `JSON.parse(text, reviver)` calls `reviver(key, value)` for every
  // value it produced and uses what it returns; `JSON.stringify(value,
  // replacer)` calls `value.toJSON(key)` and `replacer(key, value)` and
  // serialises what they return. All three are user functions: their
  // bodies are walked (sinks fire, captured variables are written, a
  // `throw` propagates to the caller) and their results are part of
  // the output.

  function callableOrNull(ctx, v) {
    const u = unwrapPromiseValue(v);
    return (u && u.kind !== D.V.BOTTOM && (u.kind === D.V.CLOSURE || u.boundCall || isCallableValue(ctx, u))) ? u : null;
  }

  // Runs the reviver over the parsed value. A concrete structure is
  // not replayed entry by entry: the reviver is walked once with a key
  // and a value that stand for any of them (carrying the text's
  // labels), and the result is `parsed` joined with what it returned.
  async function applyJsonReviver(ctx, state, instr, reviver, parsed, textArg, loc) {
    const reached = collectReachableHeapTaint(state, textArg ? [textArg] : []);
    const key = D.opaque(reached.chainIds, 'String', loc, reached.labels);
    let anyValue = D.opaque(reached.chainIds, null, loc, reached.labels);
    if (parsed && parsed.jsonDecoded) anyValue = Object.freeze(Object.assign({}, anyValue, { jsonDecoded: true }));
    const holder = D.opaque(reached.chainIds, 'Object', loc, reached.labels);
    const r = await invokeCalleeValue(ctx, state, instr, reviver, holder, [key, anyValue], loc);
    const got = collectReachableHeapTaint(r.state, r.value ? [r.value] : []);
    const labels = mergeLabelSets(reached.labels, got.labels);
    const ids = reached.chainIds.concat(got.chainIds.filter(id => reached.chainIds.indexOf(id) < 0));
    // What the caller receives is whatever the reviver built: the
    // parsed shape is no longer known, its taint and the reviver's are.
    return { state: r.state, value: D.opaque(ids, null, loc, labels) };
  }

  // Runs `toJSON` and the replacer for `value` and its own properties.
  // Returns `{ state, ran, labels, chainIds }` — `ran` false when
  // neither exists, in which case the ordinary model applies.
  async function applyJsonStringifyHooks(ctx, state, instr, value, replacer, loc) {
    let ran = false;
    let labels = D.EMPTY_LABELS;
    const chainIds = [];
    const absorb = (st, v) => {
      const got = collectReachableHeapTaint(st, v ? [v] : []);
      labels = mergeLabelSets(labels, got.labels);
      for (const id of got.chainIds) if (chainIds.indexOf(id) < 0) chainIds.push(id);
    };
    // `isRoot`: the root's own properties are visited one by one below,
    // so the root object itself contributes nothing; a property value
    // contributes everything reachable from what the hooks returned.
    const visit = async (holder, keyVal, v, isRoot) => {
      let cur = v;
      if (cur && cur.kind === D.V.OBJECT && cur.objId) {
        const toJson = callableOrNull(ctx, propLookupForVariant(ctx, state, cur, { propName: 'toJSON' }, loc));
        if (toJson) {
          ran = true;
          const r = await invokeCalleeValue(ctx, state, instr, toJson, cur, [keyVal], loc);
          state = r.state;
          cur = r.value || D.concrete(undefined, undefined, loc);
        }
      }
      if (replacer) {
        ran = true;
        const r = await invokeCalleeValue(ctx, state, instr, replacer, holder, [keyVal, cur], loc);
        state = r.state;
        cur = r.value || D.concrete(undefined, undefined, loc);
      }
      const walkable = isRoot && cur && cur.kind === D.V.OBJECT && cur.objId &&
        D.overlayGet(state.heap, cur.objId);
      if (!walkable) absorb(state, cur);
      return cur;
    };
    const top = await visit(D.opaque([], 'Object', loc), D.concrete('', 'string', loc), value, true);
    for (const tv of D.disjunctVariants(top)) {
      if (!tv || tv.kind !== D.V.OBJECT || !tv.objId) continue;
      const cell = D.overlayGet(state.heap, tv.objId);
      if (!cell || !cell.fields) continue;
      const own = await enumerableOwnEntries(ctx, state, tv, cell, loc);
      state = own.state;
      for (const ent of own.entries) {
        await visit(tv, D.concrete(ent.key, 'string', loc), ent.value, false);
      }
      const dyn = cell.fields.__opaqueSource__ || cell.fields.__any__ || null;
      if (dyn) absorb(state, dyn);
    }
    return { state, ran, labels, chainIds };
  }

  // Queue a reaction on a promise box, once per (call site, callback).
  function addBoxWaiter(list, cb, loc, instr) {
    const key = (instr && instr._id != null ? instr._id : '?') + '|' + D.valueFingerprint(cb);
    for (let i = 0; i < list.length; i++) {
      if (list[i].key === key) { list[i].cb = cb; return; }
    }
    list.push({ key, cb, loc, instr });
  }

  // The promise that `then` / `catch` on a boxed promise returns:
  // `known` (what the synchronous evaluation already produced, if
  // anything) plus a box of its own that later reactions settle.
  // `passFulfil` / `passReject`: the parent's outcome of that kind
  // has no handler here and becomes this promise's outcome.
  function derivedPromise(ctx, parentBox, instr, known, loc, passFulfil, passReject) {
    const dbox = derivedPromiseBox(ctx, parentBox, instr);
    const adopt = (slot, val) => {
      if (!val) return;
      const prev = dbox[slot];
      const next = prev ? D.join(prev, val) : val;
      if (!prev || D.valueFingerprint(next) !== D.valueFingerprint(prev)) {
        dbox[slot] = next;
        ctx._promiseEpoch = (ctx._promiseEpoch || 0) + 1;
      }
    };
    if (passFulfil) {
      linkPromisePassThrough(ctx, parentBox, dbox, 'fulfil');
      adopt('value', parentBox.value);
    }
    if (passReject) {
      linkPromisePassThrough(ctx, parentBox, dbox, 'reject');
      adopt('rejected', parentBox.rejected);
    }
    return withPromiseBox(known, dbox, loc);
  }

  // A value `then` / `catch` / `finally` can call: a user
  // function, a bound function, a native method, or a promise
  // resolver (`p.then(resolve)`).
  function isReactionCallable(v) {
    return !!(v && (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall ||
      v._promiseResolveToken || v._promiseRejectToken));
  }
  const {
    isArrayCell, isMapCell, isSetCell, isGeneratorCell,
    mapKeyForValue, collectSetElements, collectMapEntries,
    inspectArrayCell, allocArrayFromValues,
    constructLiveUrl,
  } = deps.shared;

function isCallableValue(ctx, v) {
    if (!v || v.kind === D.V.BOTTOM) return false;
    if (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall) return true;
    if (v._promiseResolveToken || v._promiseRejectToken) return true;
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

  // Strictly iterative, catch-free RFC 8259 / ECMA-262 JSON parser.
  // Returns `{ ok: true, value }` or `{ ok: false }`.
  function parseJsonSafe(str) {
    if (typeof str !== 'string') return { ok: false };
    const len = str.length;
    let pos = 0;
    const skipWs = () => {
      while (pos < len) {
        const c = str.charCodeAt(pos);
        if (c === 32 || c === 9 || c === 10 || c === 13) pos++;
        else break;
      }
    };
    const readString = () => {
      if (str.charCodeAt(pos) !== 34) return null; // '"'
      pos++;
      let res = '';
      while (pos < len) {
        const c = str.charCodeAt(pos++);
        if (c === 34) return { ok: true, value: res };
        if (c < 0x20) return null; // unescaped control char
        if (c === 92) { // '\\'
          if (pos >= len) return null;
          const esc = str.charCodeAt(pos++);
          if (esc === 34) res += '"';
          else if (esc === 92) res += '\\';
          else if (esc === 47) res += '/';
          else if (esc === 98) res += '\b';
          else if (esc === 102) res += '\f';
          else if (esc === 110) res += '\n';
          else if (esc === 114) res += '\r';
          else if (esc === 116) res += '\t';
          else if (esc === 117) { // \uXXXX
            if (pos + 4 > len) return null;
            const hex = str.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) return null;
            pos += 4;
            res += String.fromCharCode(parseInt(hex, 16));
          } else {
            return null;
          }
        } else {
          res += String.fromCharCode(c);
        }
      }
      return null;
    };
    const readNumber = () => {
      const start = pos;
      if (str.charCodeAt(pos) === 45) pos++; // '-'
      if (pos >= len) return null;
      if (str.charCodeAt(pos) === 48) {
        pos++;
      } else if (str.charCodeAt(pos) >= 49 && str.charCodeAt(pos) <= 57) {
        pos++;
        while (pos < len && str.charCodeAt(pos) >= 48 && str.charCodeAt(pos) <= 57) pos++;
      } else {
        return null;
      }
      if (pos < len && str.charCodeAt(pos) === 46) { // '.'
        pos++;
        if (pos >= len || str.charCodeAt(pos) < 48 || str.charCodeAt(pos) > 57) return null;
        while (pos < len && str.charCodeAt(pos) >= 48 && str.charCodeAt(pos) <= 57) pos++;
      }
      if (pos < len && (str.charCodeAt(pos) === 101 || str.charCodeAt(pos) === 69)) {
        pos++;
        if (pos < len && (str.charCodeAt(pos) === 43 || str.charCodeAt(pos) === 45)) pos++;
        if (pos >= len || str.charCodeAt(pos) < 48 || str.charCodeAt(pos) > 57) return null;
        while (pos < len && str.charCodeAt(pos) >= 48 && str.charCodeAt(pos) <= 57) pos++;
      }
      return { ok: true, value: Number(str.slice(start, pos)) };
    };

    const stack = [];
    let rootDone = false;
    let rootValue = undefined;
    const deliver = (val) => {
      if (stack.length === 0) {
        rootValue = val;
        rootDone = true;
        return;
      }
      const top = stack[stack.length - 1];
      if (top.kind === 'array') {
        top.arr.push(val);
        top.expect = 'comma_or_end';
      } else {
        top.obj[top.curKey] = val;
        top.curKey = null;
        top.expect = 'comma_or_end';
      }
    };

    while (true) {
      skipWs();
      if (stack.length > 0) {
        const top = stack[stack.length - 1];
        if (top.expect === 'comma_or_end') {
          if (pos >= len) return { ok: false };
          const ch = str.charCodeAt(pos);
          if (top.kind === 'array' && ch === 93) { // ']'
            pos++;
            stack.pop();
            deliver(top.arr);
            continue;
          }
          if (top.kind === 'object' && ch === 125) { // '}'
            pos++;
            stack.pop();
            deliver(top.obj);
            continue;
          }
          if (ch === 44) { // ','
            pos++;
            top.expect = top.kind === 'array' ? 'value' : 'key';
            continue;
          }
          return { ok: false };
        }
        if (top.kind === 'object' && top.expect === 'key_or_end') {
          if (pos < len && str.charCodeAt(pos) === 125) {
            pos++;
            stack.pop();
            deliver(top.obj);
            continue;
          }
          top.expect = 'key';
        }
        if (top.kind === 'object' && top.expect === 'key') {
          const ks = readString();
          if (!ks) return { ok: false };
          skipWs();
          if (pos >= len || str.charCodeAt(pos) !== 58) return { ok: false }; // ':'
          pos++;
          top.curKey = ks.value;
          top.expect = 'value';
          continue;
        }
        if (top.kind === 'array' && top.expect === 'value_or_end') {
          if (pos < len && str.charCodeAt(pos) === 93) {
            pos++;
            stack.pop();
            deliver(top.arr);
            continue;
          }
          top.expect = 'value';
        }
      } else if (rootDone) {
        break;
      }

      if (pos >= len) return { ok: false };
      const ch = str.charCodeAt(pos);
      if (ch === 123) { // '{'
        pos++;
        stack.push({ kind: 'object', obj: Object.create(null), curKey: null, expect: 'key_or_end' });
        continue;
      }
      if (ch === 91) { // '['
        pos++;
        stack.push({ kind: 'array', arr: [], expect: 'value_or_end' });
        continue;
      }
      if (ch === 34) { // '"'
        const s = readString();
        if (!s) return { ok: false };
        deliver(s.value);
        continue;
      }
      if (ch === 116 && str.slice(pos, pos + 4) === 'true') {
        pos += 4;
        deliver(true);
        continue;
      }
      if (ch === 102 && str.slice(pos, pos + 5) === 'false') {
        pos += 5;
        deliver(false);
        continue;
      }
      if (ch === 110 && str.slice(pos, pos + 4) === 'null') {
        pos += 4;
        deliver(null);
        continue;
      }
      if (ch === 45 || (ch >= 48 && ch <= 57)) {
        const n = readNumber();
        if (!n) return { ok: false };
        deliver(n.value);
        continue;
      }
      return { ok: false };
    }
    skipWs();
    if (pos !== len || !rootDone) return { ok: false };
    return { ok: true, value: rootValue };
  }

  // Strictly iterative materialization of a parsed concrete JSON value into
  // abstract Values and heap cells, preserving taint labels & assumptionIds.
  function materializeJsonValue(ctx, state, instr, root, labels, assumptionIds, loc) {
    let seq = 0;
    const attachMeta = (v) => {
      let out = v;
      if (labels && labels.size > 0) out = D.withLabels(out, labels);
      if (assumptionIds && assumptionIds.length > 0) out = D.withAssumptionIds(out, assumptionIds);
      return out;
    };
    const toLeaf = (val) => {
      if (val === null) return attachMeta(D.concrete(null, 'null', loc));
      if (typeof val === 'string') return attachMeta(D.withFormula(D.concrete(val, 'string', loc), SMT.mkConst(val)));
      if (typeof val === 'number') return attachMeta(D.withFormula(D.concrete(val, 'number', loc), SMT.mkConst(val)));
      if (typeof val === 'boolean') return attachMeta(D.withFormula(D.concrete(val, 'boolean', loc), SMT.mkConst(val)));
      return attachMeta(D.concrete(undefined, undefined, loc));
    };
    if (root === null || typeof root !== 'object') {
      return { state, value: toLeaf(root) };
    }
    const allocShell = (jsVal) => {
      const id = siteObjId(ctx, state, instr, 'jp_' + (seq++));
      const isArr = Array.isArray(jsVal);
      const ref = attachMeta(D.objectRef(id, isArr ? 'Array' : 'Object', loc));
      return { id, isArr, ref };
    };
    const rootShell = allocShell(root);
    const work = [{ jsVal: root, id: rootShell.id, isArr: rootShell.isArr }];
    while (work.length > 0) {
      const item = work.pop();
      const fields = Object.create(null);
      if (item.isArr) {
        fields.length = D.concrete(item.jsVal.length, 'number', loc);
        for (let i = 0; i < item.jsVal.length; i++) {
          const el = item.jsVal[i];
          if (el !== null && typeof el === 'object') {
            const sh = allocShell(el);
            fields[String(i)] = sh.ref;
            work.push({ jsVal: el, id: sh.id, isArr: sh.isArr });
          } else {
            fields[String(i)] = toLeaf(el);
          }
        }
        state = writeHeapCell(state, item.id, Object.freeze({
          kind: 'Array', fields: Object.freeze(fields), typeName: 'Array', origin: loc,
        }));
      } else {
        for (const k in item.jsVal) {
          const el = item.jsVal[k];
          if (el !== null && typeof el === 'object') {
            const sh = allocShell(el);
            fields[k] = sh.ref;
            work.push({ jsVal: el, id: sh.id, isArr: sh.isArr });
          } else {
            fields[k] = toLeaf(el);
          }
        }
        state = writeHeapCell(state, item.id, Object.freeze({
          kind: 'Object', fields: Object.freeze(fields), typeName: 'Object', origin: loc,
        }));
      }
    }
    return { state, value: rootShell.ref };
  }

async function applyBuiltinGlobalCall(ctx, state, instr, callee, thisValue, effectiveArgs, loc) {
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

    if (effectiveName === 'import' && isWinThis) {
      const specArg = unwrapPromiseValue(effectiveArgs[0]);
      if (specArg && specArg.kind === D.V.CONCRETE && typeof specArg.value === 'string' &&
          ctx.module && ctx.module._moduleExports && ctx.module._projectFileSet) {
        const curFile = (loc && loc.file) || ctx.module.name || '';
        const targetFile = resolveRelativeModulePath(curFile, specArg.value, ctx.module._projectFileSet);
        const depExports = targetFile ? ctx.module._moduleExports.get(targetFile) : null;
        if (depExports) {
          const nsId = siteObjId(ctx, state, instr, 'dimp');
          const nsFields = Object.create(null);
          const topState = ctx._liveTopState || null;
          for (const expName in depExports) {
            const reg = depExports[expName];
            let ev = D.getReg(state, reg);
            if ((!ev || ev.kind === D.V.BOTTOM) && topState) {
              ev = D.getReg(topState, reg);
            }
            if (ev && ev.kind === D.V.OBJECT && ev.typeName === 'ClosureCell' && ev.objId) {
              const cc = D.overlayGet(state.heap, ev.objId) || (topState && D.overlayGet(topState.heap, ev.objId));
              if (cc && cc.fields && cc.fields.v !== undefined) ev = cc.fields.v;
            }
            nsFields[expName] = (ev && ev.kind !== D.V.BOTTOM) ? ev : D.opaque([], null, loc);
          }
          state = writeHeapCell(state, nsId, Object.freeze({
            kind: 'Object', fields: Object.freeze(nsFields), typeName: 'Module', origin: loc,
          }));
          return { state, value: wrapPromiseValue(D.objectRef(nsId, 'Module', loc), loc) };
        }
      }
      const reached = collectReachableHeapTaint(state, specArg ? [specArg] : []);
      return { state, value: D.opaque(reached.chainIds, 'Promise', loc, reached.labels), mayThrow: true };
    }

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
      let arg = unwrapPromiseValue(effectiveArgs[0]);
      if (!arg || arg.kind === D.V.BOTTOM) {
        return { state, value: D.opaque([], 'String', loc) };
      }
      if (arg.kind === D.V.OBJECT || arg.kind === D.V.DISJUNCT) {
        const cr = await coerceObjectToPrimitive(ctx, state, instr, arg, 'string', loc);
        state = cr.state;
        if (cr.value) arg = cr.value;
      }
      if (arg.kind === D.V.CONCRETE) {
        let out = D.withFormula(D.concrete(String(arg.value), 'string', loc, arg.labels), SMT.mkConst(String(arg.value)));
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

    if (effectiveName === 'Number' && isWinThis) {
      if (effectiveArgs.length === 0) {
        return { state, value: D.withFormula(D.concrete(0, 'number', loc), SMT.mkConst(0)) };
      }
      let arg = unwrapPromiseValue(effectiveArgs[0]);
      if (!arg || arg.kind === D.V.BOTTOM) {
        return { state, value: D.opaque([], 'Number', loc) };
      }
      if (arg.kind === D.V.OBJECT || arg.kind === D.V.DISJUNCT) {
        const cr = await coerceObjectToPrimitive(ctx, state, instr, arg, 'number', loc);
        state = cr.state;
        if (cr.value) arg = cr.value;
      }
      if (arg.kind === D.V.CONCRETE && typeof arg.value !== 'symbol') {
        const n = Number(arg.value);
        return { state, value: D.withFormula(D.concrete(n, 'number', loc), SMT.mkConst(n)) };
      }
      if (arg.kind === D.V.INTERVAL) {
        return { state, value: arg };
      }
      return { state, value: D.opaque([], 'Number', loc) };
    }

    if ((effectiveName === 'parseInt' || effectiveName === 'parseFloat' ||
         effectiveName === 'isNaN' || effectiveName === 'isFinite') && isWinThis) {
      let arg0 = unwrapPromiseValue(effectiveArgs[0]);
      if (arg0 && (arg0.kind === D.V.OBJECT || arg0.kind === D.V.DISJUNCT)) {
        const hint = (effectiveName === 'parseInt' || effectiveName === 'parseFloat') ? 'string' : 'number';
        const cr = await coerceObjectToPrimitive(ctx, state, instr, arg0, hint, loc);
        state = cr.state;
        if (cr.value) arg0 = cr.value;
      }
      if (effectiveName === 'parseInt') {
        const radArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
        if (arg0 && arg0.kind === D.V.CONCRETE && typeof arg0.value !== 'symbol' &&
            (!radArg || (radArg.kind === D.V.CONCRETE && typeof radArg.value !== 'symbol'))) {
          const n = radArg ? parseInt(String(arg0.value), Number(radArg.value)) : parseInt(String(arg0.value));
          return { state, value: D.withFormula(D.concrete(n, 'number', loc), SMT.mkConst(n)) };
        }
        return { state, value: D.opaque([], 'Number', loc) };
      }
      if (effectiveName === 'parseFloat') {
        if (arg0 && arg0.kind === D.V.CONCRETE && typeof arg0.value !== 'symbol') {
          const n = parseFloat(String(arg0.value));
          return { state, value: D.withFormula(D.concrete(n, 'number', loc), SMT.mkConst(n)) };
        }
        return { state, value: D.opaque([], 'Number', loc) };
      }
      if (effectiveName === 'isNaN') {
        if (arg0 && arg0.kind === D.V.CONCRETE && typeof arg0.value !== 'symbol') {
          const b = isNaN(arg0.value);
          return { state, value: D.withFormula(D.concrete(b, 'boolean', loc), SMT.mkConst(b)) };
        }
        if (arg0 && arg0.kind === D.V.INTERVAL) {
          return { state, value: D.withFormula(D.concrete(false, 'boolean', loc), SMT.mkConst(false)) };
        }
        return { state, value: D.opaque([], 'Boolean', loc) };
      }
      if (effectiveName === 'isFinite') {
        if (arg0 && arg0.kind === D.V.CONCRETE && typeof arg0.value !== 'symbol') {
          const b = isFinite(arg0.value);
          return { state, value: D.withFormula(D.concrete(b, 'boolean', loc), SMT.mkConst(b)) };
        }
        if (arg0 && arg0.kind === D.V.INTERVAL && Number.isFinite(arg0.lo) && Number.isFinite(arg0.hi)) {
          return { state, value: D.withFormula(D.concrete(true, 'boolean', loc), SMT.mkConst(true)) };
        }
        return { state, value: D.opaque([], 'Boolean', loc) };
      }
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
        return { state, threw: true, thrownValue: D.opaque([], 'DOMException', loc) };
      }
      const reached = collectReachableHeapTaint(state, [arg]);
      let out = D.opaque(reached.chainIds, 'String', loc, reached.labels);
      const argF = formulaForValue(ctx, arg, loc);
      if (argF && argF.stringResult) {
        out = D.withFormula(out, SMT.mkApp('js.atob', [argF], { stringResult: true }));
      }
      return { state, value: out, mayThrow: true };
    }
  
    if ((callee && callee.typeName === 'GlobalDecodeURIComponent') ||
        (callee && callee.typeName === 'GlobalDecodeURI') ||
        ((effectiveName === 'decodeURIComponent' || effectiveName === 'decodeURI') && isWinThis)) {
      const isComponent = (callee && callee.typeName === 'GlobalDecodeURIComponent') ||
        effectiveName === 'decodeURIComponent';
      const opName = isComponent ? 'decodeURIComponent' : 'decodeURI';
      const arg = unwrapPromiseValue(effectiveArgs[0]);
      if (!arg || arg.kind === D.V.BOTTOM) {
        return { state, value: D.opaque([], 'String', loc), mayThrow: true };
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
        return { state, threw: true, thrownValue: D.opaque([], 'URIError', loc) };
      }
      const reached = collectReachableHeapTaint(state, [arg]);
      let out = D.opaque(reached.chainIds, 'String', loc, reached.labels);
      const argF = formulaForValue(ctx, arg, loc);
      if (argF && argF.stringResult) {
        out = D.withFormula(out, SMT.mkApp('js.' + opName, [argF], { stringResult: true }));
      }
      return { state, value: out, mayThrow: true };
    }
  
    if ((callee && callee.typeName === 'GlobalEncodeURIComponent') ||
        (callee && callee.typeName === 'GlobalEncodeURI') ||
        ((effectiveName === 'encodeURIComponent' || effectiveName === 'encodeURI') && isWinThis)) {
      const isComponent = (callee && callee.typeName === 'GlobalEncodeURIComponent') ||
        effectiveName === 'encodeURIComponent';
      const opName = isComponent ? 'encodeURIComponent' : 'encodeURI';
      // Fact bundles of the encoders' output alphabets (src/taint-facts.js).
      const sanList = isComponent ? ['@encodeURIComponent'] : ['@encodeURI'];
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
        out = D.withSanitizedFor(out, sanList);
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
          out = D.withSanitizedFor(out, ['@base64']);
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
            // One specific function object: never blended with another
            // bound function when values are joined (see domain.join).
            entityId: 'bfn:' + fnCell,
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
        const onFinally = effectiveArgs[0];
        if (onFinally && !(onFinally.kind === D.V.CONCRETE && onFinally.value == null)) {
          const hasFinCb = D.disjunctVariants(onFinally).some(v =>
            isReactionCallable(v));
          if (hasFinCb) {
            const prevT = D.getReg(state, '__pendingThrown__');
            const prevD = D.getReg(state, '__definiteThrow__');
            const prevM = D.getReg(state, '__mayThrow__');
            const prevFlag = ctx._instrThrew;
            let callSt = D.setReg(state, '__pendingThrown__', D.bottom());
            callSt = D.setReg(callSt, '__definiteThrow__', D.bottom());
            callSt = D.setReg(callSt, '__mayThrow__', D.bottom());
            ctx._instrThrew = false;
            const res = await invokeCalleeValue(
              ctx, callSt, instr, onFinally, D.concrete(undefined, undefined, loc), [], loc
            );
            const thrown = D.getReg(res.state, '__pendingThrown__');
            const defThrew = ctx._instrThrew || (D.getReg(res.state, '__definiteThrow__') &&
              D.getReg(res.state, '__definiteThrow__').kind === D.V.CONCRETE &&
              D.getReg(res.state, '__definiteThrow__').value === true);
            ctx._instrThrew = prevFlag;
            let nextSt = D.setReg(res.state, '__pendingThrown__', prevT);
            nextSt = D.setReg(nextSt, '__definiteThrow__', prevD);
            nextSt = D.setReg(nextSt, '__mayThrow__', prevM);
            if (thrown && thrown.kind !== D.V.BOTTOM) {
              return { state: nextSt, value: defThrew ? wrapPromiseValue(null, loc, thrown) : wrapPromiseValue(curRes, loc, curRej ? D.join(curRej, thrown) : thrown) };
            }
            return { state: nextSt, value: tv };
          }
        }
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
          if (hasFulfillArg) addBoxWaiter(box.onFulfilled, onFulfilled, loc, instr);
          if (hasRejectArg) addBoxWaiter(box.onRejected, onRejected, loc, instr);
        }
        let outVal = null;
        if (hasFulfillArg && resolvedParam) {
          const hasUserCb = D.disjunctVariants(onFulfilled).some(v =>
            isReactionCallable(v));
          if (hasUserCb) {
            const prevT = D.getReg(state, '__pendingThrown__');
            const prevD = D.getReg(state, '__definiteThrow__');
            const prevM = D.getReg(state, '__mayThrow__');
            const prevFlag = ctx._instrThrew;
            let callSt = D.setReg(state, '__pendingThrown__', D.bottom());
            callSt = D.setReg(callSt, '__definiteThrow__', D.bottom());
            callSt = D.setReg(callSt, '__mayThrow__', D.bottom());
            ctx._instrThrew = false;
            const res = await invokeCalleeValue(
              ctx, callSt, instr, onFulfilled, D.concrete(undefined, undefined, loc),
              [resolvedParam], loc
            );
            const thrown = D.getReg(res.state, '__pendingThrown__');
            const defThrew = ctx._instrThrew || (D.getReg(res.state, '__definiteThrow__') &&
              D.getReg(res.state, '__definiteThrow__').kind === D.V.CONCRETE &&
              D.getReg(res.state, '__definiteThrow__').value === true);
            ctx._instrThrew = prevFlag;
            const hasThrown = !!(thrown && thrown.kind !== D.V.BOTTOM);
            const passthroughRej = !hasRejectArg ? curRej : null;
            const combinedRej = (hasThrown && passthroughRej)
              ? D.join(passthroughRej, thrown)
              : (hasThrown ? thrown : passthroughRej);
            outVal = wrapPromiseValue(defThrew ? null : res.value, loc, combinedRej);
            state = D.setReg(D.setReg(D.setReg(res.state, '__pendingThrown__', prevT), '__definiteThrow__', prevD), '__mayThrow__', prevM);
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
        const canReject = !!(curRej || !curRes || box);
        if (hasRejectArg && canReject) {
          const hasRejCb = D.disjunctVariants(onRejected).some(v =>
            isReactionCallable(v));
          if (hasRejCb) {
            const prevT = D.getReg(state, '__pendingThrown__');
            const prevD = D.getReg(state, '__definiteThrow__');
            const prevM = D.getReg(state, '__mayThrow__');
            const prevFlag = ctx._instrThrew;
            let callSt = D.setReg(state, '__pendingThrown__', D.bottom());
            callSt = D.setReg(callSt, '__definiteThrow__', D.bottom());
            callSt = D.setReg(callSt, '__mayThrow__', D.bottom());
            ctx._instrThrew = false;
            const rjRes = await invokeCalleeValue(
              ctx, callSt, instr, onRejected, D.concrete(undefined, undefined, loc),
              [rejectedParam], loc
            );
            const thrown = D.getReg(rjRes.state, '__pendingThrown__');
            const defThrew = ctx._instrThrew || (D.getReg(rjRes.state, '__definiteThrow__') &&
              D.getReg(rjRes.state, '__definiteThrow__').kind === D.V.CONCRETE &&
              D.getReg(rjRes.state, '__definiteThrow__').value === true);
            ctx._instrThrew = prevFlag;
            const hasThrown = !!(thrown && thrown.kind !== D.V.BOTTOM);
            const wrappedRj = wrapPromiseValue(defThrew ? null : rjRes.value, loc, hasThrown ? thrown : null);
            outVal = outVal ? D.join(outVal, wrappedRj) : wrappedRj;
            state = D.setReg(D.setReg(D.setReg(rjRes.state, '__pendingThrown__', prevT), '__definiteThrow__', prevD), '__mayThrow__', prevM);
          } else if (curRej) {
            const reached = collectReachableHeapTaint(state, [rejectedParam, onRejected]);
            const w = D.opaque(reached.chainIds, 'Promise', loc, reached.labels);
            outVal = outVal ? D.join(outVal, w) : w;
          }
        }
        if (box) {
          // The promise `.then()` returns has its own box: the reactions
          // settle it when they run (now, or later from the fixpoint),
          // and an outcome with no handler passes through unchanged.
          return {
            state,
            value: derivedPromise(ctx, box, instr, outVal, loc, !hasFulfillArg, !hasRejectArg),
          };
        }
        return { state, value: outVal || tv };
      }
      if (m === 'catch') {
        const onRejected = effectiveArgs[0];
        const hasCatchArg = !!(onRejected && !(onRejected.kind === D.V.CONCRETE && onRejected.value == null));
        if (box && hasCatchArg) addBoxWaiter(box.onRejected, onRejected, loc, instr);
        const canReject = !!(curRej || !curRes || box);
        const hasUserCb = canReject && onRejected && D.disjunctVariants(onRejected).some(v =>
          v && (v.kind === D.V.CLOSURE || v.kind === D.V.BOUND_METHOD || v.boundCall));
        if (hasUserCb) {
          const prevT = D.getReg(state, '__pendingThrown__');
          const prevD = D.getReg(state, '__definiteThrow__');
          const prevM = D.getReg(state, '__mayThrow__');
          const prevFlag = ctx._instrThrew;
          let callSt = D.setReg(state, '__pendingThrown__', D.bottom());
          callSt = D.setReg(callSt, '__definiteThrow__', D.bottom());
          callSt = D.setReg(callSt, '__mayThrow__', D.bottom());
          ctx._instrThrew = false;
          const res = await invokeCalleeValue(
            ctx, callSt, instr, onRejected, D.concrete(undefined, undefined, loc),
            [rejectedParam], loc
          );
          const thrown = D.getReg(res.state, '__pendingThrown__');
          const defThrew = ctx._instrThrew || (D.getReg(res.state, '__definiteThrow__') &&
            D.getReg(res.state, '__definiteThrow__').kind === D.V.CONCRETE &&
            D.getReg(res.state, '__definiteThrow__').value === true);
          ctx._instrThrew = prevFlag;
          const hasThrown = !!(thrown && thrown.kind !== D.V.BOTTOM);
          const caughtVal = wrapPromiseValue(defThrew ? null : res.value, loc, hasThrown ? thrown : null);
          const nextSt = D.setReg(D.setReg(D.setReg(res.state, '__pendingThrown__', prevT), '__definiteThrow__', prevD), '__mayThrow__', prevM);
          const caughtOut = curRes ? D.join(wrapPromiseValue(curRes, loc), caughtVal) : caughtVal;
          if (box) {
            return { state: nextSt, value: derivedPromise(ctx, box, instr, caughtOut, loc, true, false) };
          }
          return { state: nextSt, value: caughtOut };
        }
        if (box && hasCatchArg) {
          return {
            state,
            value: derivedPromise(ctx, box, instr, curRes ? wrapPromiseValue(curRes, loc) : null, loc, true, false),
          };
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
        // `toJSON` methods and a replacer function are user code: run
        // them; the text is built from what they return.
        if (arg && arg.kind !== D.V.BOTTOM) {
          const hooks = await applyJsonStringifyHooks(ctx, state, instr, arg, callableOrNull(ctx, replacerArg), loc);
          state = hooks.state;
          if (hooks.ran) {
            return { state, value: D.opaque(hooks.chainIds, 'String', loc, hooks.labels) };
          }
        }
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
        const reviver = effectiveArgs.length >= 2 ? callableOrNull(ctx, effectiveArgs[1]) : null;
        if (reviver) {
          // Parse as usual, then let the reviver see (and replace) the values.
          const plain = await handleStatics(ctx, state, instr, tv, [effectiveArgs[0]], loc, weak, m);
          if (!plain || plain.threw) return plain;
          const revived = await applyJsonReviver(ctx, plain.state, instr, reviver, plain.value, arg, loc);
          return { state: revived.state, value: revived.value, mayThrow: !!plain.mayThrow };
        }
        const reached = collectReachableHeapTaint(state, arg ? [arg] : []);
        if (arg && arg.kind === D.V.CONCRETE && typeof arg.value === 'string') {
          const parsed = parseJsonSafe(arg.value);
          if (!parsed.ok) {
            return { state, threw: true, thrownValue: D.opaque([], 'SyntaxError', loc) };
          }
          const built = materializeJsonValue(ctx, state, instr, parsed.value, arg.labels, arg.assumptionIds, loc, 0);
          return { state: built.state, value: built.value };
        }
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
        return { state, value: out, mayThrow: true };
      }
    }

    // --- 5b. Math.*, Number.*, and RegExp.escape static methods ---
    if ((tvBuiltin === 'RegExp' || tv.typeName === 'GlobalRegExp') && m === 'escape') {
      const arg = unwrapPromiseValue(effectiveArgs[0]);
      if (arg && arg.kind === D.V.CONCRETE && typeof arg.value === 'string') {
        const esc = typeof RegExp.escape === 'function'
          ? RegExp.escape(arg.value)
          : arg.value.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&');
        let out = D.withFormula(D.concrete(esc, 'string', loc, arg.labels), SMT.mkConst(esc));
        if (arg.assumptionIds && arg.assumptionIds.length > 0) out = D.withAssumptionIds(out, arg.assumptionIds);
        return { state, value: out };
      }
      if (arg && arg.kind === D.V.CONCRETE && typeof arg.value !== 'string') {
        return { state, threw: true, thrownValue: D.opaque([], 'TypeError', loc) };
      }
      const reached = collectReachableHeapTaint(state, arg ? [arg] : []);
      return { state, value: D.opaque(reached.chainIds, 'String', loc, reached.labels) };
    }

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
      // Interval folding for monotone/bounding Math.* functions (`floor`, `ceil`, `round`, `trunc`, `abs`, `min`, `max`).
      const a0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
      if (a0 && a0.kind === D.V.INTERVAL) {
        if (m === 'floor' || m === 'ceil' || m === 'round' || m === 'trunc') {
          const lo = Number.isFinite(a0.lo) ? Math[m](a0.lo) : a0.lo;
          const hi = Number.isFinite(a0.hi) ? Math[m](a0.hi) : a0.hi;
          if (lo === hi && Number.isFinite(lo)) {
            return { state, value: D.withFormula(D.concrete(lo, 'number', loc), SMT.mkConst(lo)) };
          }
          return { state, value: D.interval(lo, hi, loc, true) };
        }
        if (m === 'abs') {
          const lo = (a0.lo <= 0 && a0.hi >= 0) ? 0 : Math.min(Math.abs(a0.lo), Math.abs(a0.hi));
          const hi = Math.max(Math.abs(a0.lo), Math.abs(a0.hi));
          return { state, value: D.interval(lo, hi, loc, a0.isInt !== false) };
        }
      }
      if ((m === 'min' || m === 'max') && effectiveArgs.length >= 2) {
        const bounds = [];
        let allBound = true;
        let allInt = true;
        for (let i = 0; i < effectiveArgs.length; i++) {
          const u = unwrapPromiseValue(effectiveArgs[i]);
          if (u && u.kind === D.V.CONCRETE && typeof u.value === 'number' && !Number.isNaN(u.value)) {
            bounds.push({ lo: u.value, hi: u.value });
            if (!Number.isInteger(u.value)) allInt = false;
          } else if (u && u.kind === D.V.INTERVAL) {
            bounds.push({ lo: u.lo, hi: u.hi });
            if (u.isInt === false) allInt = false;
          } else {
            allBound = false;
            break;
          }
        }
        if (allBound && bounds.length >= 2) {
          const lo = m === 'min'
            ? Math.min(...bounds.map(b => b.lo))
            : Math.max(...bounds.map(b => b.lo));
          const hi = m === 'min'
            ? Math.min(...bounds.map(b => b.hi))
            : Math.max(...bounds.map(b => b.hi));
          if (lo === hi && Number.isFinite(lo)) {
            return { state, value: D.withFormula(D.concrete(lo, 'number', loc), SMT.mkConst(lo)) };
          }
          return { state, value: D.interval(lo, hi, loc, allInt) };
        }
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
        const adopted = await promiseResolvedWith(ctx, state, instr, effectiveArgs[0], loc, 'prthn');
        if (adopted) return adopted;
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
        const prevDef = D.getReg(state, '__definiteThrow__');
        const prevMay = D.getReg(state, '__mayThrow__');
        const prevFlag = ctx._instrThrew;
        let callState = D.setReg(state, '__pendingThrown__', D.bottom());
        callState = D.setReg(callState, '__definiteThrow__', D.bottom());
        callState = D.setReg(callState, '__mayThrow__', D.bottom());
        ctx._instrThrew = false;
        const res = await invokeCalleeValue(
          ctx, callState, instr, fnArg, D.concrete(undefined, undefined, loc), fnArgs, loc
        );
        const thrown = D.getReg(res.state, '__pendingThrown__');
        const defThrew = ctx._instrThrew || (D.getReg(res.state, '__definiteThrow__') &&
          D.getReg(res.state, '__definiteThrow__').kind === D.V.CONCRETE &&
          D.getReg(res.state, '__definiteThrow__').value === true);
        ctx._instrThrew = prevFlag;
        let nextState = D.setReg(res.state, '__pendingThrown__', prevThrown);
        nextState = D.setReg(nextState, '__definiteThrow__', prevDef);
        nextState = D.setReg(nextState, '__mayThrow__', prevMay);
        const hasThrown = !!(thrown && thrown.kind !== D.V.BOTTOM);
        const retVal = res.value;
        const hasRet = !defThrew && !!(retVal && retVal.kind !== D.V.BOTTOM);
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
        const resId = siteObjId(ctx, state, instr, 'pwr');
        const box = promiseBoxFor(ctx, resId);
        const { resolveFn, rejectFn } = promiseResolverValues(box, loc);
        const promVal = withPromiseBox(D.opaque([], 'Promise', loc), box, loc);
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

  // --- Primitive wrapper prototypes: Number / Boolean / BigInt / String ---
  //
  // Exact folding for pure, locale-independent methods on concrete
  // primitives. Anything this does not decide falls through to the
  // TypeDB descriptor (a typed Opaque that keeps the receiver's
  // labels), so declining here is always sound. Arguments are
  // range-checked up front because these natives throw RangeError
  // and the engine is catch-free.
  const HTML_WRAPPER_METHODS = new Set([
    'anchor', 'big', 'blink', 'bold', 'fixed', 'fontcolor', 'fontsize',
    'italics', 'link', 'small', 'strike', 'sub', 'sup',
  ]);

  function handlePrimitives(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    if (!tv) return null;
    const derive = (val, typeTag, extra) => {
      let labels = tv.labels;
      const ids = tv.assumptionIds ? tv.assumptionIds.slice() : [];
      let mixed = false;
      if (extra) {
        for (let i = 0; i < extra.length; i++) {
          const e = extra[i];
          if (!e) continue;
          if (e.labels && e.labels.size > 0) { labels = mergeLabelSets(labels, e.labels); mixed = true; }
          if (e.assumptionIds) for (const id of e.assumptionIds) ids.push(id);
        }
      }
      let out = D.concrete(val, typeTag, loc, labels);
      if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
        out = D.withFormula(out, SMT.mkConst(val));
      }
      if (ids.length > 0) out = D.withAssumptionIds(out, ids);
      if (!mixed && tv.sanitizedFor && labels && labels.size > 0) out = D.withSanitizedFor(out, tv.sanitizedFor);
      return { state, value: out };
    };
    const args = effectiveArgs.map(a => unwrapPromiseValue(a));
    const isAbsent = (a) => !a || (a.kind === D.V.CONCRETE && a.value === undefined);
    const intIn = (a, lo, hi) => !!(a && a.kind === D.V.CONCRETE && typeof a.value === 'number' &&
      Number.isInteger(a.value) && a.value >= lo && a.value <= hi);

    // `valueOf` of any primitive-valued abstract value is the value itself.
    if (m === 'valueOf' && (tv.kind === D.V.INTERVAL || tv.kind === D.V.STR_PATTERN || tv.kind === D.V.ONE_OF)) {
      return { state, value: tv };
    }
    if (tv.kind !== D.V.CONCRETE) return null;
    const v = tv.value;

    if (typeof v === 'number') {
      if (m === 'valueOf') return { state, value: tv };
      if (m === 'toString' && (isAbsent(args[0]) || intIn(args[0], 2, 36))) {
        return derive(isAbsent(args[0]) ? v.toString() : v.toString(args[0].value), 'string');
      }
      if (m === 'toFixed' && (isAbsent(args[0]) || intIn(args[0], 0, 100))) {
        return derive(isAbsent(args[0]) ? v.toFixed() : v.toFixed(args[0].value), 'string');
      }
      if (m === 'toExponential' && (isAbsent(args[0]) || intIn(args[0], 0, 100))) {
        return derive(isAbsent(args[0]) ? v.toExponential() : v.toExponential(args[0].value), 'string');
      }
      if (m === 'toPrecision' && (isAbsent(args[0]) || intIn(args[0], 1, 100))) {
        return derive(isAbsent(args[0]) ? v.toPrecision() : v.toPrecision(args[0].value), 'string');
      }
      return null;
    }
    if (typeof v === 'boolean') {
      if (m === 'valueOf') return { state, value: tv };
      if (m === 'toString') return derive(String(v), 'string');
      return null;
    }
    if (typeof v === 'bigint') {
      if (m === 'valueOf') return { state, value: tv };
      if (m === 'toString' && (isAbsent(args[0]) || intIn(args[0], 2, 36))) {
        return derive(isAbsent(args[0]) ? v.toString() : v.toString(args[0].value), 'string');
      }
      return null;
    }
    if (typeof v === 'string') {
      if (m === 'valueOf' || m === 'toString') return { state, value: tv };
      if (m === 'isWellFormed' && typeof v.isWellFormed === 'function') {
        return derive(v.isWellFormed(), 'boolean');
      }
      if (m === 'toWellFormed' && typeof v.toWellFormed === 'function') {
        return derive(v.toWellFormed(), 'string');
      }
      if (HTML_WRAPPER_METHODS.has(m) && typeof v[m] === 'function') {
        const allConc = args.every(a => a && a.kind === D.V.CONCRETE &&
          (typeof a.value === 'string' || typeof a.value === 'number' || a.value === undefined));
        if (allConc && args.length <= 1) {
          const res = args.length === 1 && args[0].value !== undefined ? v[m](args[0].value) : v[m]();
          return derive(res, 'string', args);
        }
      }
      return null;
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
    handlePrimitives,
  };
}

module.exports = { createCoreBuiltins };
