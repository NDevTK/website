// fetch-trace.js — fetch/XHR call-site discovery consumer
// (Wave 12 / Phase E, D11)
//
// Walks a completed trace and extracts every fetch / XHR /
// Beacon / WebSocket / EventSource call site, resolving:
//
//   * URL (concrete string, OneOf union of strings, or
//     tainted opaque)
//   * HTTP method (default GET)
//   * Headers object (when passable as a concrete literal)
//   * Body shape (when the body is a concrete string or
//     FormData / Blob constructor call)
//   * Query-parameter keys, when the URL contains a `?`
//
// The point of this consumer is "discovers APIs that haven't
// been called yet, including URLs, methods, headers, body
// structure, and query params." — the bundle is analyzed
// interprocedurally, so call sites inside functions that
// haven't been reached from the top-level still surface
// (because trace.calls is populated unconditionally during
// the walk).
//
// Public API:
//
//   const ft = require('jsanalyze/consumers/fetch-trace');
//   const sites = await ft.trace(input, options?);
//     // returns Array<FetchCallSite>
//
//   type FetchCallSite = {
//     api: 'fetch' | 'XMLHttpRequest' | 'Beacon' | 'WebSocket' |
//          'EventSource' | 'Request';
//     url: string | null;           // concrete URL if known
//     urlValue: Value;              // raw Value from the trace
//     method: string;               // 'GET' / 'POST' / …
//     headers: Record<string, string> | null;
//     body: string | null;          // concrete body if known
//     bodyValue: Value | null;      // raw Value
//     queryKeys: string[];          // parsed from URL when known
//     site: Location;
//     // Reachability from the function entry — 'reachable' for
//     // every call the engine walked (which is all of them,
//     // interprocedurally).
//     reachable: boolean;
//     // Taint labels on the URL Value (for consumers that
//     // want to filter out call sites whose URL is built
//     // from attacker input).
//     urlLabels: string[];
//   };
//
// Design notes
// ------------
//
//   * Everything comes from trace.calls — no walker reach-in.
//   * Inter-proc tracing is free because the engine walks
//     user functions via applyCall. A `fetch()` inside an
//     event handler that the top-level never triggers still
//     gets analyzed and shows up in trace.calls.
//   * `options.accept` is passed through to the analyser so
//     consumers can reject performance shortcuts (e.g.
//     reject 'summary-reused' for full context sensitivity
//     on fetch-building helpers that get called from many
//     sites).

'use strict';

const { analyze, query, defaultTypeDB: TDB, smt: SMT } = require('../src/index.js');

// Read the TypeDB-resolved semantic effect attached to `CallInfo.resolved`
// by the engine. Never matches bare function/method names (so shadowed local
// functions like `function fetch()` or `function Request()` produce zero FPs).
function matchFetchApi(callInfo) {
  const eff = callInfo && callInfo.resolved && callInfo.resolved.effect;
  if (!eff || eff.kind !== 'network-request' || eff.xhrOp) return null;
  return {
    api: eff.transport,
    urlArgIdx: eff.urlArg,
    initArgIdx: eff.initArg,
    methodArgIdx: eff.methodArg,
    bodyArgIdx: eff.bodyArg,
  };
}

async function trace(input, options) {
  options = options || {};
  const t = options.trace || await analyze(input, {
    typeDB: options.typeDB || TDB,
    accept: options.accept,
    watchers: options.watchers,
    smtTimeoutMs: options.smtTimeoutMs,
    contextUrl: options.contextUrl,
    fetchExternal: options.fetchExternal,
    loadExternal: options.loadExternal,
  });

  // Correlate XMLHttpRequest.setRequestHeader and XMLHttpRequest.send calls
  // to their owning XHR instance via `thisArg.objId`.
  const networkCalls = query.effects(t, 'network-request');
  const xhrHeadersByObjId = new Map();
  const xhrBodyByObjId = new Map();
  for (const c of networkCalls) {
    const eff = c.resolved && c.resolved.effect;
    if (!eff || eff.transport !== 'XMLHttpRequest' || !eff.xhrOp) continue;
    const objId = c.thisArg && c.thisArg.kind === 'object' ? c.thisArg.objId : null;
    if (!objId) continue;
    if (eff.xhrOp === 'setRequestHeader') {
      const k = concreteString(c.args && c.args[0]);
      const v = concreteString(c.args && c.args[1]);
      if (k != null && v != null) {
        let map = xhrHeadersByObjId.get(objId);
        if (!map) { map = Object.create(null); xhrHeadersByObjId.set(objId, map); }
        map[k] = v;
      }
    } else if (eff.xhrOp === 'send') {
      if (c.args && c.args.length > 0 && c.args[0] &&
          !(c.args[0].kind === 'concrete' && (c.args[0].value === null || c.args[0].value === undefined))) {
        xhrBodyByObjId.set(objId, c.args[0]);
      }
    }
  }

  const out = [];
  for (const c of networkCalls) {
    const desc = matchFetchApi(c);
    if (!desc) continue;

    const rawUrlArg = c.args[desc.urlArgIdx] || null;
    // Unwrap Request / URL objects (including Disjuncts of Request objects from
    // shared `fetch(req)` helpers) to extract their underlying URL and method.
    const rawVars = rawUrlArg
      ? (rawUrlArg.kind === 'disjunct' && Array.isArray(rawUrlArg.variants) ? rawUrlArg.variants : [rawUrlArg])
      : [];
    const isReqObj = rawVars.some(rv => rv && rv.kind === 'object' && rv.typeName === 'Request');
    let urlValue = rawUrlArg;
    const reqMethods = [];
    let anyUnwrapped = false;
    const unwrappedUrls = [];
    for (let vi = 0; vi < rawVars.length; vi++) {
      const rv = rawVars[vi];
      if (!rv) continue;
      if (rv.kind === 'object' && rv.typeName === 'Request') {
        anyUnwrapped = true;
        const u = readInitFieldRaw(rv, 'url');
        if (u) unwrappedUrls.push(u);
        const rm = readInitField(rv, 'method');
        if (rm && typeof rm === 'string') {
          for (const part of rm.split(' | ')) {
            const up = part.trim().toUpperCase();
            if (up && reqMethods.indexOf(up) === -1) reqMethods.push(up);
          }
        }
      } else if (rv.kind === 'object' && rv.typeName === 'URL') {
        anyUnwrapped = true;
        const u = readInitFieldRaw(rv, 'href');
        if (u) unwrappedUrls.push(u);
      } else {
        unwrappedUrls.push(rv);
      }
    }
    if (anyUnwrapped && unwrappedUrls.length > 0) {
      urlValue = unwrappedUrls.length === 1
        ? unwrappedUrls[0]
        : { kind: 'disjunct', variants: unwrappedUrls, labels: valueLabels(rawUrlArg) };
    }
    const url = concreteString(urlValue);
    const urlPattern = url != null ? null : extractUrlPattern(urlValue);
    const queryKeys = extractQueryKeysForValue(url, urlValue);
    const urlLabels = valueLabels(urlValue);

    let method = reqMethods.length > 0 ? reqMethods.sort().join(' | ') : 'GET';
    if (desc.methodArgIdx != null) {
      const m = extractMethodString(c.args[desc.methodArgIdx]);
      if (m) method = m;
    } else if (desc.initArgIdx != null) {
      const init = c.args[desc.initArgIdx];
      const initVars = init
        ? (init.kind === 'disjunct' && Array.isArray(init.variants) ? init.variants : [init])
        : [];
      const mSet = new Set();
      let anyDefaultGet = false;
      for (let vi = 0; vi < initVars.length; vi++) {
        const iv = initVars[vi];
        const rawM = readInitFieldRaw(iv, 'method');
        const m = extractMethodString(rawM);
        if (m) {
          for (const part of m.split(' | ')) mSet.add(part);
          // If the method value itself includes an `undefined` variant, that arm defaults to GET.
          if (rawM && rawM.kind === 'disjunct' && Array.isArray(rawM.variants) &&
              rawM.variants.some(v => v && v.kind === 'concrete' && v.value === undefined)) {
            anyDefaultGet = true;
          }
        } else if (iv && (iv.kind === 'object' || (iv.kind === 'concrete' && iv.value === undefined))) {
          anyDefaultGet = true;
        }
      }
      if (mSet.size > 0) {
        if (anyDefaultGet && reqMethods.length === 0) mSet.add('GET');
        method = Array.from(mSet).sort().join(' | ');
      }
    }
    if (desc.api === 'Beacon') method = 'POST';

    let headers = isReqObj ? canonicalizeHeaders(readInitFieldRaw(rawUrlArg, 'headers')) : null;
    if (desc.initArgIdx != null) {
      const init = c.args[desc.initArgIdx];
      const h = readInitFieldRaw(init, 'headers');
      const parsed = canonicalizeHeaders(h);
      if (parsed) headers = parsed;
    } else if (desc.api === 'XMLHttpRequest' && c.thisArg && c.thisArg.kind === 'object' && c.thisArg.objId) {
      const xhrHdrs = xhrHeadersByObjId.get(c.thisArg.objId);
      if (xhrHdrs && Object.keys(xhrHdrs).length > 0) {
        headers = Object.assign({}, xhrHdrs);
      }
    }

    let bodyValue = isReqObj ? readInitFieldRaw(rawUrlArg, 'body') : null;
    if (desc.initArgIdx != null) {
      const init = c.args[desc.initArgIdx];
      const initBody = readInitFieldRaw(init, 'body');
      if (initBody != null) bodyValue = initBody;
    } else if (desc.bodyArgIdx != null) {
      bodyValue = c.args[desc.bodyArgIdx] || null;
    } else if (desc.api === 'XMLHttpRequest' && c.thisArg && c.thisArg.kind === 'object' && c.thisArg.objId) {
      const xhrBody = xhrBodyByObjId.get(c.thisArg.objId);
      if (xhrBody != null) bodyValue = xhrBody;
    }
    const bodyFields = canonicalizeFormData(bodyValue);
    const body = concreteString(bodyValue);

    out.push({
      api: desc.api,
      url,
      urlPattern,
      urlValue,
      method,
      headers,
      body,
      bodyFields,
      bodyValue,
      queryKeys,
      site: c.site,
      reachable: c.reachability !== 'unreachable',
      urlLabels,
    });
  }

  return out;
}

function concreteString(v) {
  if (!v) return null;
  if (v.kind === 'concrete' && typeof v.value === 'string') return v.value;
  if (v.kind === 'oneOf' && Array.isArray(v.values) && v.values.length === 1 &&
      typeof v.values[0] === 'string') {
    return v.values[0];
  }
  return null;
}

function extractMethodString(v) {
  if (!v) return null;
  const single = concreteString(v);
  if (single) return single.toUpperCase();
  const seen = new Set();
  const stack = [v];
  const methods = [];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur) continue;
    if (cur.kind === 'concrete' && typeof cur.value === 'string') {
      const m = cur.value.toUpperCase();
      if (!seen.has(m)) { seen.add(m); methods.push(m); }
    } else if (cur.kind === 'oneOf' && Array.isArray(cur.values)) {
      for (const x of cur.values) {
        if (typeof x === 'string') {
          const m = x.toUpperCase();
          if (!seen.has(m)) { seen.add(m); methods.push(m); }
        }
      }
    } else if (cur.kind === 'disjunct' && Array.isArray(cur.variants)) {
      for (let i = cur.variants.length - 1; i >= 0; i--) stack.push(cur.variants[i]);
    }
  }
  if (methods.length === 0) return null;
  methods.sort();
  return methods.join(' | ');
}

function extractUrlPattern(v) {
  if (!v) return null;
  if (v.kind === 'disjunct' && Array.isArray(v.variants) && v.variants.length > 0) {
    const parts = [];
    const seen = new Set();
    for (const variant of v.variants) {
      const c = concreteString(variant);
      const p = c != null ? c : extractUrlPattern(variant);
      if (p && !seen.has(p)) {
        seen.add(p);
        parts.push(p);
      }
    }
    if (parts.length > 0) return parts.join(' | ');
  }
  if (v.kind === 'strPattern') {
    const pre = typeof v.prefix === 'string' ? v.prefix : '';
    const suf = typeof v.suffix === 'string' ? v.suffix : '';
    if (!pre && !suf) return null;
    return pre + '<*>' + suf;
  }
  if (v.strPattern && typeof v.strPattern === 'object') {
    const pre = typeof v.strPattern.prefix === 'string' ? v.strPattern.prefix : '';
    const suf = typeof v.strPattern.suffix === 'string' ? v.strPattern.suffix : '';
    if (pre || suf) return pre + '<*>' + suf;
  }
  if (v.kind === 'oneOf' && Array.isArray(v.values)) {
    const strs = v.values.filter(x => typeof x === 'string');
    if (strs.length > 0) return strs.join(' | ');
  }
  if (v.formula && typeof v.formula.expr === 'string') {
    return SMT.extractConcatPattern(v.formula.expr);
  }
  return null;
}

function valueLabels(v) {
  if (!v || !v.labels) return [];
  if (v.labels instanceof Set) return Array.from(v.labels).sort();
  if (Array.isArray(v.labels)) return v.labels.slice().sort();
  return [];
}

function safeDecodeURIComponent(s) {
  try {
    return decodeURIComponent(s);
  } catch (_) {
    return s;
  }
}

function extractQueryKeys(url) {
  if (!url || typeof url !== 'string') return [];
  const qIdx = url.indexOf('?');
  if (qIdx < 0) return [];
  const query = url.slice(qIdx + 1).split('#')[0];
  const keys = new Set();
  for (const pair of query.split('&')) {
    const eq = pair.indexOf('=');
    const key = eq >= 0 ? pair.slice(0, eq) : pair;
    if (key && key.indexOf('<*>') < 0) keys.add(safeDecodeURIComponent(key));
  }
  return Array.from(keys).sort();
}

function extractQueryKeysForValue(url, urlValue) {
  if (url) return extractQueryKeys(url);
  if (!urlValue) return [];
  if (urlValue.kind === 'disjunct' && Array.isArray(urlValue.variants)) {
    const all = new Set();
    for (const v of urlValue.variants) {
      const vc = concreteString(v);
      for (const k of extractQueryKeysForValue(vc, v)) all.add(k);
    }
    return Array.from(all).sort();
  }
  if (urlValue.kind === 'strPattern') {
    const pat = (urlValue.prefix || '') + '<*>' + (urlValue.suffix || '');
    return extractQueryKeys(pat);
  }
  if (urlValue.strPattern && typeof urlValue.strPattern === 'object') {
    const pat = (urlValue.strPattern.prefix || '') + '<*>' + (urlValue.strPattern.suffix || '');
    return extractQueryKeys(pat);
  }
  if (urlValue.kind === 'oneOf' && Array.isArray(urlValue.values)) {
    const all = new Set();
    for (const s of urlValue.values) {
      if (typeof s === 'string') {
        for (const k of extractQueryKeys(s)) all.add(k);
      }
    }
    return Array.from(all).sort();
  }
  if (urlValue.formula && typeof urlValue.formula.expr === 'string') {
    const pat = SMT.extractConcatPattern(urlValue.formula.expr);
    if (pat) return extractQueryKeys(pat);
  }
  return [];
}

function readInitField(initValue, fieldName) {
  const raw = readInitFieldRaw(initValue, fieldName);
  return concreteString(raw) || (raw && raw.kind === 'concrete' ? raw.value : null);
}

function readInitFieldRaw(initValue, fieldName) {
  if (!initValue) return null;
  if (initValue.kind === 'disjunct' && Array.isArray(initValue.variants)) {
    const found = [];
    for (const v of initValue.variants) {
      const f = readInitFieldRaw(v, fieldName);
      if (f) found.push(f);
    }
    if (found.length === 0) return null;
    if (found.length === 1) return found[0];
    return { kind: 'disjunct', variants: found };
  }
  if (initValue.kind !== 'object') return null;
  const props = initValue.props || initValue.fields || null;
  if (!props) return null;
  return props[fieldName] || null;
}

function canonicalizeHeaders(headersValue) {
  if (!headersValue) return null;
  if (headersValue.kind === 'disjunct' && Array.isArray(headersValue.variants)) {
    const merged = {};
    for (const v of headersValue.variants) {
      const sub = canonicalizeHeaders(v);
      if (sub) {
        for (const k in sub) {
          if (!Object.prototype.hasOwnProperty.call(merged, k)) merged[k] = sub[k];
          else if (merged[k] !== sub[k] && merged[k].indexOf(sub[k]) < 0) merged[k] += ' | ' + sub[k];
        }
      }
    }
    return Object.keys(merged).length > 0 ? merged : null;
  }
  if (headersValue.kind !== 'object') return null;
  const out = {};
  if (headersValue.typeName === 'Headers' && Array.isArray(headersValue.entries)) {
    for (const ent of headersValue.entries) {
      const concrete = concreteString(ent.value);
      if (concrete != null) out[ent.key] = concrete;
    }
    return Object.keys(out).length > 0 ? out : null;
  }
  const props = headersValue.props || headersValue.fields || null;
  if (!props) return null;
  if (headersValue.typeName === 'Array') {
    // Array of `[name, value]` tuples.
    for (const idx in props) {
      if (!/^\d+$/.test(idx)) continue;
      const entry = props[idx];
      if (!entry || entry.kind !== 'object') continue;
      const ep = entry.props || entry.fields || null;
      if (!ep) continue;
      const k = concreteString(ep['0']);
      const v = concreteString(ep['1']);
      if (k != null && v != null) out[k] = v;
    }
  } else {
    for (const k in props) {
      if (k === 'length' || k.startsWith('__')) continue;
      const v = props[k];
      const concrete = concreteString(v);
      if (concrete != null) out[k] = concrete;
    }
  }
  return Object.keys(out).length > 0 ? out : null;
}

function canonicalizeFormData(bodyValue) {
  if (!bodyValue || bodyValue.kind !== 'object' || bodyValue.typeName !== 'FormData') return null;
  if (!Array.isArray(bodyValue.entries)) return null;
  const out = {};
  for (const ent of bodyValue.entries) {
    const v = ent.value;
    const concrete = concreteString(v);
    if (concrete != null) {
      out[ent.key] = concrete;
    } else if (v && v.labels && (v.labels.size > 0 || (Array.isArray(v.labels) && v.labels.length > 0))) {
      out[ent.key] = '<tainted:' + valueLabels(v).join(',') + '>';
    } else {
      out[ent.key] = '<dynamic>';
    }
  }
  return Object.keys(out).length > 0 ? out : null;
}

module.exports = {
  trace,
};
