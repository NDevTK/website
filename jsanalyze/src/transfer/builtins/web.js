// transfer/builtins/web.js — DOM & Web-API builtin models (URL, Headers, FormData, DOMParser, TrustedTypes, Channels)
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const D = require('../../domain.js');
const SMT = require('../../smt.js');
const TDB = require('../../typedb.js');

function createWebBuiltins(deps) {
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
    expandSpreadArgs, applyConstructCore, siteObjId, serializeUrlSearchParamsValue,
    hexNibble, decodeBase64Strict, encodeBase64Latin1, decodeUriSafe,
  } = deps;
  const {
    allocArrayFromValues, isCallableValue,
  } = deps.shared;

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
      if (rawF && rawF.stringResult) {
        hrefVal = D.withFormula(hrefVal, rawF);
        protoVal = D.withFormula(protoVal, SMT.mkApp('js.urlProtocol', [rawF], { stringResult: true }));
        originVal = D.withFormula(originVal, SMT.mkApp('js.urlOrigin', [rawF], { stringResult: true }));
        hostnameVal = D.withFormula(hostnameVal, SMT.mkApp('js.urlHostname', [rawF], { stringResult: true }));
        hostVal = D.withFormula(hostVal, SMT.mkApp('js.urlHost', [rawF], { stringResult: true }));
      }
      // Relative-path / http(s)-prefix URL scheme soundness:
      //   - `new URL('/items/' + x, location.origin)` (prefix `/[^/\\]` or `[?#]`
      //     with a safe `http:`/`https:` base) is guaranteed to inherit the base's
      //     `http:`/`https:` scheme and cannot ever produce `javascript:`/`data:`.
      //   - `new URL('https://...' + x)` is already `http:`/`https:`.
      const staticPref = rawF ? SMT.extractStaticPrefix(rawF) : '';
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

  async function handleMessaging(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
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
      return { state, value: D.opaque([], 'Boolean', loc) };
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
    return null;
  }

  async function handleInstances(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    // --- 4a0. Static `data:` URL Response body readers (no network taint) ---
    if (tv.typeName === 'Response' && tv.staticDataUrl) {
      if (m === 'blob' || m === 'text' || m === 'json' || m === 'arrayBuffer' || m === 'formData') {
        const inner = m === 'blob' ? 'Blob'
          : (m === 'text' ? 'String'
            : (m === 'json' ? 'Object'
              : (m === 'formData' ? 'FormData' : 'ArrayBuffer')));
        return { state, value: wrapPromiseValue(D.opaque([], inner, loc), loc) };
      }
      if (m === 'clone') {
        return { state, value: tv };
      }
    }

    if (tv.kind === D.V.OBJECT && tv.objId) {
      const mCell = D.overlayGet(state.heap, tv.objId);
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
          return { state, value: D.opaque([], 'Boolean', loc) };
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
          return { state, value: D.opaque([], 'Boolean', loc) };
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
        if (m === 'toString' && mCell.kind === 'URLSearchParams' && serializeUrlSearchParamsValue) {
          const ser = serializeUrlSearchParamsValue(state, tv, loc);
          if (ser) return { state, value: ser };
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
    return null;
  }

  async function handleStatics(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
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
        return { state, value: D.opaque([], 'Boolean', loc) };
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
            let mimeCls = 'unknown';
            if (mimeKnown && mimeKnown.kind === D.V.CONCRETE && mimeKnown.value === true && mimeVal) {
              if (mimeVal.kind === D.V.CONCRETE && typeof mimeVal.value === 'string') {
                mimeCls = classifyBlobMime(mimeVal.value);
              } else if (mimeVal.kind === D.V.ONE_OF && Array.isArray(mimeVal.values) && mimeVal.values.length > 0) {
                let acc = null;
                for (let mi = 0; mi < mimeVal.values.length; mi++) {
                  const v = mimeVal.values[mi];
                  if (typeof v !== 'string') { acc = 'unknown'; break; }
                  const c = classifyBlobMime(v);
                  if (!acc || acc === c) { acc = c; continue; }
                  if ((acc === 'inert-all' && c === 'inert-non-script') ||
                      (acc === 'inert-non-script' && c === 'inert-all')) {
                    acc = 'inert-non-script';
                  } else if ((acc === 'inert-all' || acc === 'inert-non-script') && c === 'script') {
                    acc = 'script';
                  } else if (acc === 'script' && (c === 'inert-all' || c === 'inert-non-script')) {
                    acc = 'script';
                  } else if (c === 'html' || acc === 'html') {
                    acc = 'html';
                  } else if (c === 'svg-xml' || acc === 'svg-xml') {
                    acc = 'svg-xml';
                  } else {
                    acc = 'unknown';
                  }
                }
                mimeCls = acc || 'unknown';
              }
            }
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
        return { state, value: D.opaque([], 'Boolean', loc) };
      }
    }
    return null;
  }

  return {
    isSafeBaseUrlArg,
    constructLiveUrl,
    handleMessaging,
    handleInstances,
    handleStatics,
  };
}

module.exports = { createWebBuiltins };
