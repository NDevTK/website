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

  // Correlate XMLHttpRequest.setRequestHeader and XMLHttpRequest.send calls
  // to their owning XHR instance via `thisArg.objId`.
  const xhrHeadersByObjId = new Map();
  const xhrBodyByObjId = new Map();
  for (const c of t.calls || []) {
    const callee = c.callee || {};
    const objId = c.thisArg && c.thisArg.kind === 'object' ? c.thisArg.objId : null;
    if (!objId) continue;
    const isXhr = callee.typeName === 'XMLHttpRequest' ||
      (callee.text && callee.text.startsWith('XMLHttpRequest.'));
    if (!isXhr) continue;
    if (callee.methodName === 'setRequestHeader' || callee.text === 'XMLHttpRequest.setRequestHeader') {
      const k = concreteString(c.args && c.args[0]);
      const v = concreteString(c.args && c.args[1]);
      if (k != null && v != null) {
        let map = xhrHeadersByObjId.get(objId);
        if (!map) { map = Object.create(null); xhrHeadersByObjId.set(objId, map); }
        map[k] = v;
      }
    } else if (callee.methodName === 'send' || callee.text === 'XMLHttpRequest.send') {
      if (c.args && c.args.length > 0 && c.args[0] &&
          !(c.args[0].kind === 'concrete' && (c.args[0].value === null || c.args[0].value === undefined))) {
        xhrBodyByObjId.set(objId, c.args[0]);
      }
    }
  }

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
    const urlPattern = url != null ? null : extractUrlPattern(urlValue);
    const queryKeys = extractQueryKeysForValue(url, urlValue);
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

function parseSmtStrConcatPattern(expr) {
  if (typeof expr !== 'string' || !expr) return null;
  let pos = 0;
  const n = expr.length;
  function skipWs() {
    while (pos < n && (expr[pos] === ' ' || expr[pos] === '\t' || expr[pos] === '\n' || expr[pos] === '\r')) pos++;
  }
  function parseNode() {
    skipWs();
    if (pos >= n) return null;
    if (expr[pos] === '"') {
      pos++;
      let out = '';
      while (pos < n) {
        if (expr[pos] === '"') {
          if (pos + 1 < n && expr[pos + 1] === '"') {
            out += '"';
            pos += 2;
          } else {
            pos++;
            break;
          }
        } else {
          out += expr[pos++];
        }
      }
      return { kind: 'str', value: out };
    }
    if (expr[pos] === '|') {
      pos++;
      const start = pos;
      while (pos < n && expr[pos] !== '|') pos++;
      const sym = expr.slice(start, pos);
      if (pos < n) pos++;
      return { kind: 'sym', value: sym };
    }
    if (expr[pos] === '(') {
      pos++;
      const items = [];
      while (pos < n) {
        skipWs();
        if (pos >= n || expr[pos] === ')') {
          if (pos < n) pos++;
          break;
        }
        const child = parseNode();
        if (child) items.push(child);
      }
      return { kind: 'list', items };
    }
    const start = pos;
    while (pos < n && expr[pos] !== ' ' && expr[pos] !== '\t' && expr[pos] !== '\n' &&
           expr[pos] !== '\r' && expr[pos] !== '(' && expr[pos] !== ')') {
      pos++;
    }
    return { kind: 'sym', value: expr.slice(start, pos) };
  }
  const ast = parseNode();
  if (!ast) return null;
  const parts = [];
  let hasLiteral = false;
  function flatten(node) {
    if (!node) return;
    if (node.kind === 'str') {
      if (node.value.length > 0) hasLiteral = true;
      parts.push(node.value);
      return;
    }
    if (node.kind === 'list' && node.items.length >= 2 &&
        node.items[0].kind === 'sym' && node.items[0].value === 'str.++') {
      for (let i = 1; i < node.items.length; i++) flatten(node.items[i]);
      return;
    }
    if (parts.length === 0 || parts[parts.length - 1] !== '<*>') {
      parts.push('<*>');
    }
  }
  flatten(ast);
  return hasLiteral ? parts.join('') : null;
}

function extractUrlPattern(v) {
  if (!v) return null;
  if (v.kind === 'strPattern') {
    const pre = typeof v.prefix === 'string' ? v.prefix : '';
    const suf = typeof v.suffix === 'string' ? v.suffix : '';
    if (!pre && !suf) return null;
    return pre + '<*>' + suf;
  }
  if (v.kind === 'oneOf' && Array.isArray(v.values)) {
    const strs = v.values.filter(x => typeof x === 'string');
    if (strs.length > 0) return strs.join(' | ');
  }
  if (v.formula && typeof v.formula.expr === 'string') {
    return parseSmtStrConcatPattern(v.formula.expr);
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
  if (urlValue.kind === 'strPattern') {
    const pat = (urlValue.prefix || '') + '<*>' + (urlValue.suffix || '');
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
    const pat = parseSmtStrConcatPattern(urlValue.formula.expr);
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
  } else if (headersValue.typeName === 'Headers') {
    for (const k in props) {
      if (!k.startsWith('h:')) continue;
      const concrete = concreteString(props[k]);
      if (concrete != null) out[k.slice(2)] = concrete;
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
  const props = bodyValue.props || bodyValue.fields || null;
  if (!props) return null;
  const out = {};
  for (const k in props) {
    if (!k.startsWith('f:')) continue;
    const v = props[k];
    const concrete = concreteString(v);
    if (concrete != null) {
      out[k.slice(2)] = concrete;
    } else if (v && v.labels && (v.labels.size > 0 || (Array.isArray(v.labels) && v.labels.length > 0))) {
      out[k.slice(2)] = '<tainted:' + valueLabels(v).join(',') + '>';
    } else {
      out[k.slice(2)] = '<dynamic>';
    }
  }
  return Object.keys(out).length > 0 ? out : null;
}

module.exports = {
  trace,
};
