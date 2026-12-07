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

const { analyze } = require('../src/index.js');
const TDB = require('../src/default-typedb.js');

// Match a CallInfo record to its network API descriptor while qualifying
// ambiguous method names (`open`, `sendBeacon`) by receiver type so
// `window.open`, `indexedDB.open`, `caches.open`, and arbitrary `obj.open`
// are NEVER misclassified as XMLHttpRequest.
function matchFetchApi(callee) {
  if (!callee) return null;
  const text = callee.text || '';
  const typeName = callee.typeName || null;
  const methodName = callee.methodName || null;
  const calleeName = callee.calleeName || null;

  if (text === 'fetch' || text === 'Window.fetch' ||
      (calleeName === 'fetch' && (!typeName || typeName === 'Window' || typeName === 'GlobalFetch')) ||
      (methodName === 'fetch' && typeName === 'Window')) {
    return { api: 'fetch', urlArgIdx: 0, initArgIdx: 1 };
  }
  if (text === 'Request' || text === 'Window.Request' ||
      (calleeName === 'Request' && (!typeName || typeName === 'Window' || typeName === 'GlobalRequestCtor'))) {
    return { api: 'Request', urlArgIdx: 0, initArgIdx: 1 };
  }
  if (text === 'XMLHttpRequest.open' ||
      (methodName === 'open' && typeName === 'XMLHttpRequest')) {
    return { api: 'XMLHttpRequest', urlArgIdx: 1, methodArgIdx: 0 };
  }
  if (text === 'Navigator.sendBeacon' || text === 'navigator.sendBeacon' ||
      (methodName === 'sendBeacon' && typeName === 'Navigator')) {
    return { api: 'Beacon', urlArgIdx: 0, bodyArgIdx: 1 };
  }
  if (text === 'WebSocket' || text === 'Window.WebSocket' ||
      (calleeName === 'WebSocket' && (!typeName || typeName === 'Window' || typeName === 'GlobalWebSocketCtor'))) {
    return { api: 'WebSocket', urlArgIdx: 0 };
  }
  if (text === 'EventSource' || text === 'Window.EventSource' ||
      (calleeName === 'EventSource' && (!typeName || typeName === 'Window' || typeName === 'GlobalEventSourceCtor'))) {
    return { api: 'EventSource', urlArgIdx: 0 };
  }
  return null;
}

async function trace(input, options) {
  options = options || {};
  const t = options.trace || await analyze(input, {
    typeDB: options.typeDB || TDB,
    accept: options.accept,
    watchers: options.watchers,
    smtTimeoutMs: options.smtTimeoutMs,
  });

  const out = [];
  for (const c of t.calls || []) {
    const desc = matchFetchApi(c.callee);
    if (!desc) continue;

    const rawUrlArg = c.args[desc.urlArgIdx] || null;
    const isReqObj = !!(rawUrlArg && rawUrlArg.kind === 'object' && rawUrlArg.typeName === 'Request');
    let urlValue = isReqObj
      ? (readInitFieldRaw(rawUrlArg, 'url') || rawUrlArg)
      : rawUrlArg;
    if (urlValue && urlValue.kind === 'object' && urlValue.typeName === 'URL') {
      urlValue = readInitFieldRaw(urlValue, 'href') || urlValue;
    }
    const url = concreteString(urlValue);
    const queryKeys = extractQueryKeys(url);
    const urlLabels = valueLabels(urlValue);

    let method = 'GET';
    if (isReqObj) {
      const rm = readInitField(rawUrlArg, 'method');
      if (rm && typeof rm === 'string') method = rm.toUpperCase();
    }
    if (desc.methodArgIdx != null) {
      const m = concreteString(c.args[desc.methodArgIdx]);
      if (m) method = m.toUpperCase();
    } else if (desc.initArgIdx != null) {
      const init = c.args[desc.initArgIdx];
      const m = readInitField(init, 'method');
      if (m && typeof m === 'string') method = m.toUpperCase();
    }
    if (desc.api === 'Beacon') method = 'POST';

    let headers = isReqObj ? canonicalizeHeaders(readInitFieldRaw(rawUrlArg, 'headers')) : null;
    if (desc.initArgIdx != null) {
      const init = c.args[desc.initArgIdx];
      const h = readInitFieldRaw(init, 'headers');
      const parsed = canonicalizeHeaders(h);
      if (parsed) headers = parsed;
    }

    let bodyValue = isReqObj ? readInitFieldRaw(rawUrlArg, 'body') : null;
    if (desc.initArgIdx != null) {
      const init = c.args[desc.initArgIdx];
      const initBody = readInitFieldRaw(init, 'body');
      if (initBody != null) bodyValue = initBody;
    } else if (desc.bodyArgIdx != null) {
      bodyValue = c.args[desc.bodyArgIdx] || null;
    }
    const body = concreteString(bodyValue);

    out.push({
      api: desc.api,
      url,
      urlValue,
      method,
      headers,
      body,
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
    if (key) keys.add(safeDecodeURIComponent(key));
  }
  return Array.from(keys).sort();
}

function readInitField(initValue, fieldName) {
  const raw = readInitFieldRaw(initValue, fieldName);
  return concreteString(raw) || (raw && raw.kind === 'concrete' ? raw.value : null);
}

function readInitFieldRaw(initValue, fieldName) {
  if (!initValue) return null;
  if (initValue.kind === 'disjunct' && Array.isArray(initValue.variants)) {
    for (const v of initValue.variants) {
      const found = readInitFieldRaw(v, fieldName);
      if (found) return found;
    }
    return null;
  }
  if (initValue.kind !== 'object') return null;
  const props = initValue.props || initValue.fields || null;
  if (!props) return null;
  return props[fieldName] || null;
}

function canonicalizeHeaders(headersValue) {
  if (!headersValue || headersValue.kind !== 'object') return null;
  const props = headersValue.props || headersValue.fields || null;
  if (!props) return null;
  const out = {};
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
      if (k === 'length') continue;
      const v = props[k];
      const concrete = concreteString(v);
      if (concrete != null) out[k] = concrete;
    }
  }
  return Object.keys(out).length > 0 ? out : null;
}

module.exports = {
  trace,
};
