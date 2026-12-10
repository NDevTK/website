// external.js — opt-in external script / ES module resolution and fetching.
//
// Core invariant: `analyze()` NEVER performs network I/O by default.
// Unresolved `<script src="...">` tags and static ES `import` / `export ... from`
// specifiers are recorded in `trace.htmlResources.scripts` and raise a
// `REASONS.EXTERNAL_MODULE` soundness assumption.
//
// Callers may opt into fetching external scripts via:
//   * `options.fetchExternal`:
//       - `true`  → fetch `http:` / `https:` URLs using `globalThis.fetch`
//       - `{ baseUrl?, allowOrigins?, fetch?, timeoutMs?, headers?, credentials? }`
//           * `baseUrl`:      base URL for resolving relative `/app.js` / `./app.js`
//                             (defaults to `options.contextUrl` when provided)
//           * `allowOrigins`: `'same-origin'` (relative to `baseUrl`/`contextUrl`)
//                             or `string[]` of allowed origins (e.g. `['https://cdn.example']`)
//           * `fetch`:        custom fetch implementation (defaults to `globalThis.fetch`)
//           * `timeoutMs`:    per-request abort timeout in ms (default `10000`, `0` disables)
//           * `headers`:      optional request headers object
//           * `credentials`:  optional Fetch credentials mode (`'omit' | 'same-origin' | 'include'`)
//   * `options.loadExternal(specifier, info)`:
//       - custom async/sync loader returning `string`, `{ source, url? }`, or `null`
//
// Strictly catch-free (Promise `.then(onOk, onErr)` at the I/O boundary) so
// engine invariants in `no-caps.test.js` hold without exception. Every failed
// or disallowed fetch surfaces as `{ status: 'fetch-failed' | 'external', error }`
// and raises `REASONS.EXTERNAL_MODULE`.

'use strict';

const HTTP_URL_RE = /^https?:\/\/[^\s"'<>]+$/i;
const PROTO_REL_RE = /^\/\/[^\s"'<>]+$/;
const ANY_SCHEME_RE = /^[a-z][a-z0-9+.-]*:/i;

function safeParseUrl(raw, base) {
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  if (!s) return null;
  if (typeof URL === 'undefined') return null;
  if (typeof URL.canParse === 'function') {
    if (base != null) {
      return URL.canParse(s, base) ? new URL(s, base) : null;
    }
    return URL.canParse(s) ? new URL(s) : null;
  }
  // Fallback for runtimes without `URL.canParse`: only invoke `new URL`
  // on well-formed http(s) URLs.
  if (base != null && HTTP_URL_RE.test(String(base)) && !/\s/.test(s)) {
    return new URL(s, base);
  }
  if (HTTP_URL_RE.test(s)) {
    return new URL(s);
  }
  return null;
}

function isHttpUrl(s) {
  return typeof s === 'string' && HTTP_URL_RE.test(s.trim());
}

// Resolve a `<script src>` or ES module specifier to an absolute http(s) URL
// when possible, given the referencing file (`fromFile`) and optional `baseUrl`.
// Per the HTML / ES module specs:
//   * HTML `<script src="app.js">` treats bare relative paths as URLs relative
//     to `baseUrl`.
//   * ES `import` / `export ... from` ONLY treats `./`, `../`, `/`, `//`, and
//     `http(s)://` as URLs — bare package specifiers like `'react'` or
//     `'my-ui-kit'` are NOT resolved against `baseUrl`.
function resolveExternalUrl(specifier, fromFile, baseUrl, kind) {
  if (typeof specifier !== 'string') return null;
  const raw = specifier.trim();
  if (!raw) return null;

  if (HTTP_URL_RE.test(raw)) {
    const u = safeParseUrl(raw);
    return u && (u.protocol === 'http:' || u.protocol === 'https:') ? u.href : null;
  }
  if (PROTO_REL_RE.test(raw)) {
    const baseObj = safeParseUrl(isHttpUrl(fromFile) ? fromFile : baseUrl);
    const scheme = baseObj ? baseObj.protocol : 'https:';
    const u = safeParseUrl(scheme + raw);
    return u && (u.protocol === 'http:' || u.protocol === 'https:') ? u.href : null;
  }
  // Reject non-http(s) explicit schemes (javascript:, data:, file:, blob:, etc.).
  if (ANY_SCHEME_RE.test(raw)) return null;

  // Bare ES module specifiers (`"react"`, `"lodash/get"`) are package names,
  // not relative URLs — do not resolve them against `baseUrl`.
  if (kind === 'es-import' &&
      !raw.startsWith('./') && !raw.startsWith('../') && !raw.startsWith('/')) {
    return null;
  }

  // Relative / root-relative path: resolve against remote `fromFile` first,
  // then against explicit `baseUrl`.
  const effectiveBase = isHttpUrl(fromFile) ? fromFile : baseUrl;
  if (effectiveBase) {
    const u = safeParseUrl(raw, effectiveBase);
    return u && (u.protocol === 'http:' || u.protocol === 'https:') ? u.href : null;
  }
  return null;
}

function normalizeAllowedOrigins(allowOrigins, baseUrl) {
  if (!allowOrigins) return null;
  if (allowOrigins === 'same-origin') {
    const baseObj = safeParseUrl(baseUrl);
    return baseObj ? new Set([baseObj.origin]) : new Set();
  }
  if (Array.isArray(allowOrigins)) {
    const out = new Set();
    for (let i = 0; i < allowOrigins.length; i++) {
      const u = safeParseUrl(allowOrigins[i]);
      if (u) out.add(u.origin);
    }
    return out;
  }
  return null;
}

function createExternalLoader(options) {
  const opts = options || {};
  const loadExternal = typeof opts.loadExternal === 'function' ? opts.loadExternal : null;
  const fetchCfg = opts.fetchExternal;
  const fetchEnabled = !!(fetchCfg && fetchCfg !== false);
  const fetchObj = (fetchCfg && typeof fetchCfg === 'object') ? fetchCfg : {};

  const baseUrl = fetchObj.baseUrl || opts.contextUrl || null;
  const allowOrigins = normalizeAllowedOrigins(fetchObj.allowOrigins, baseUrl);
  const timeoutMs = fetchObj.timeoutMs != null ? Number(fetchObj.timeoutMs) : 10000;
  const headers = fetchObj.headers || undefined;
  const credentials = fetchObj.credentials !== undefined ? fetchObj.credentials : 'omit';
  const fetchImpl = typeof fetchObj.fetch === 'function'
    ? fetchObj.fetch
    : (typeof globalThis !== 'undefined' && typeof globalThis.fetch === 'function'
      ? globalThis.fetch.bind(globalThis)
      : null);

  const enabled = !!(loadExternal || fetchEnabled);
  const cache = new Map();

  function fetchUrl(url) {
    if (cache.has(url)) return cache.get(url);

    const parsed = safeParseUrl(url);
    if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) {
      const res = Promise.resolve({
        status: 'fetch-failed',
        resolvedUrl: url,
        source: null,
        error: 'disallowed URL protocol',
      });
      cache.set(url, res);
      return res;
    }
    if (allowOrigins && !allowOrigins.has(parsed.origin)) {
      const res = Promise.resolve({
        status: 'external',
        resolvedUrl: parsed.href,
        source: null,
        error: 'origin ' + parsed.origin + ' not in allowOrigins',
      });
      cache.set(url, res);
      return res;
    }
    if (!fetchImpl) {
      const res = Promise.resolve({
        status: 'fetch-failed',
        resolvedUrl: parsed.href,
        source: null,
        error: 'fetch() is not available in this runtime',
      });
      cache.set(url, res);
      return res;
    }

    let controller = null;
    let timer = null;
    const init = { method: 'GET' };
    if (headers) init.headers = headers;
    if (credentials) init.credentials = credentials;
    if (timeoutMs > 0 && Number.isFinite(timeoutMs) &&
        typeof AbortController !== 'undefined' && typeof setTimeout === 'function') {
      controller = new AbortController();
      init.signal = controller.signal;
      timer = setTimeout(() => { controller.abort(); }, timeoutMs);
    }

    const cleanup = () => {
      if (timer != null && typeof clearTimeout === 'function') {
        clearTimeout(timer);
        timer = null;
      }
    };

    const p = Promise.resolve().then(() => fetchImpl(parsed.href, init)).then(
      (resp) => {
        if (!resp || !resp.ok) {
          cleanup();
          const code = resp && resp.status != null ? ('HTTP ' + resp.status) : 'invalid fetch response';
          return { status: 'fetch-failed', resolvedUrl: parsed.href, source: null, error: code };
        }
        const ct = resp.headers && typeof resp.headers.get === 'function'
          ? resp.headers.get('content-type')
          : null;
        if (ct && /\btext\/html\b/i.test(ct)) {
          cleanup();
          return {
            status: 'fetch-failed',
            resolvedUrl: parsed.href,
            source: null,
            error: 'unexpected text/html response (likely error/SPA fallback page)',
          };
        }
        return Promise.resolve(resp.text()).then(
          (text) => {
            cleanup();
            return {
              status: 'fetched',
              resolvedUrl: (resp.url && isHttpUrl(resp.url)) ? resp.url : parsed.href,
              source: typeof text === 'string' ? text : String(text || ''),
              error: null,
            };
          },
          (err) => {
            cleanup();
            return {
              status: 'fetch-failed',
              resolvedUrl: parsed.href,
              source: null,
              error: err && err.message ? err.message : String(err),
            };
          }
        );
      },
      (err) => {
        cleanup();
        return {
          status: 'fetch-failed',
          resolvedUrl: parsed.href,
          source: null,
          error: err && err.message ? err.message : String(err),
        };
      }
    );

    cache.set(url, p);
    return p;
  }

  async function resolveAndLoad(specifier, meta) {
    const kind = (meta && meta.kind) || 'html-script';
    const resolvedUrl = resolveExternalUrl(specifier, meta && meta.fromFile, baseUrl, kind);
    if (!enabled) {
      return { status: 'external', resolvedUrl, source: null, error: null };
    }

    if (loadExternal) {
      const customKey = 'custom:' + (resolvedUrl || specifier) + '@' + ((meta && meta.fromFile) || '');
      if (cache.has(customKey)) return cache.get(customKey);
      const customInfo = Object.freeze({
        fromFile: (meta && meta.fromFile) || null,
        kind: (meta && meta.kind) || 'html-script',
        isModule: !!(meta && meta.isModule),
        resolvedUrl,
        integrity: (meta && meta.integrity) || null,
        crossorigin: (meta && meta.crossorigin) || null,
      });
      const cp = Promise.resolve().then(() => loadExternal(specifier, customInfo)).then(
        (val) => {
          if (typeof val === 'string') {
            return { status: 'fetched', resolvedUrl: resolvedUrl || specifier, source: val, error: null };
          }
          if (val && typeof val === 'object' && typeof val.source === 'string') {
            return { status: 'fetched', resolvedUrl: val.url || resolvedUrl || specifier, source: val.source, error: null };
          }
          return null;
        },
        (err) => ({
          status: 'fetch-failed',
          resolvedUrl: resolvedUrl || specifier,
          source: null,
          error: err && err.message ? err.message : String(err),
        })
      );
      const customOutcome = await cp;
      if (customOutcome) {
        cache.set(customKey, Promise.resolve(customOutcome));
        return customOutcome;
      }
    }

    if (fetchEnabled) {
      if (!resolvedUrl) {
        return {
          status: 'external',
          resolvedUrl: null,
          source: null,
          error: 'cannot resolve relative external script without baseUrl/contextUrl',
        };
      }
      return await fetchUrl(resolvedUrl);
    }

    return { status: 'external', resolvedUrl, source: null, error: null };
  }

  return {
    enabled,
    fetchEnabled,
    baseUrl,
    resolveAndLoad,
  };
}

module.exports = {
  safeParseUrl,
  isHttpUrl,
  resolveExternalUrl,
  createExternalLoader,
};
