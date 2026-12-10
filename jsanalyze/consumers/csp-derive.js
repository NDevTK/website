// csp-derive.js — Content-Security-Policy derivation consumer
// (Wave 12 / Phase E, D11)
//
// Walks a completed trace and derives a minimal CSP from the
// native DOM APIs the analyzed bundle actually uses. Every
// directive's source list is the union of:
//
//   * Concrete URL origins passed to a network-capable API
//     (fetch / XHR / WebSocket / Beacon / Worker / etc.) or
//     assigned to a url-sink property (script.src, img.src,
//     iframe.src, link.href).
//   * Concrete `<script src>` / `<img src>` / `<iframe src>`
//     strings the engine found via trace.stringLiterals and
//     trace.domMutations.
//   * `'self'` as the default same-origin allowance.
//
// The consumer also checks for inline-script / inline-style
// risks (innerHtmlAssignments, inline script blocks) and
// flags `'unsafe-inline'` / `'unsafe-eval'` when the code
// actually needs them. Flagging is advisory — the consumer
// emits the directive values so callers can decide policy.
//
// Public API:
//
//   const csp = require('jsanalyze/consumers/csp-derive');
//   const policy = await csp.derive(input, options?);
//     // returns {
//     //   'script-src':  ["'self'", 'https://cdn.example.com', ...],
//     //   'connect-src': ["'self'", 'https://api.example.com', ...],
//     //   'frame-src':   [...],
//     //   'worker-src':  [...],
//     //   'img-src':     ["'self'", ...],
//     //   'style-src':   ["'self'", ...],
//     //   'report-unsafe-inline': boolean,
//     //   'report-unsafe-eval':   boolean,
//     //   meta: { sources: {...} },
//     //   partial:  boolean,
//     //   warnings: trace.warnings,
//     // }
//
// Design notes
// ------------
//
//   * One analyze() call per derive(), many queries over the
//     result. The trace is the stable multi-consumer contract
//     — every observation this consumer needs already exists
//     on the trace (calls, stringLiterals, domMutations,
//     innerHtmlAssignments, taintFlows).
//
//   * No coupling to engine internals. Uses the public
//     `analyze` + `query` API only.
//
//   * Consumer picks its own accept set: csp-derive
//     tolerates every reason because the derived policy is
//     already a union (over-approximation of the bundle's
//     actual needs).

'use strict';

const { analyze, query, defaultTypeDB: TDB, smt: SMT } = require('../src/index.js');

function isDefinitelyCallableValue(v) {
  if (!v) return false;
  if (v.kind === 'closure') return true;
  if (v.kind === 'boundMethod' || v.boundCall) return true;
  if (v.typeName === 'Function') return true;
  if (v.kind === 'disjunct' && Array.isArray(v.variants) && v.variants.length > 0) {
    return v.variants.every(isDefinitelyCallableValue);
  }
  return false;
}

function extractCssImports(cssText) {
  const imports = [];
  // Strip CSS block comments before scanning @import / url().
  const stripped = String(cssText || '').replace(/\/\*[\s\S]*?\*\//g, '');
  const re = /@import\s+(?:url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]+))\s*\)|"([^"]*)"|'([^']*)')/gi;
  let m;
  while ((m = re.exec(stripped)) !== null) {
    const u = m[1] || m[2] || m[3] || m[4] || m[5];
    if (u) imports.push(u.trim());
  }
  return imports;
}

function extractCssUrls(cssText) {
  const urls = [];
  // Strip CSS block comments and @import directives so @import url(...) isn't misclassified as img-src.
  const stripped = String(cssText || '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/@import\s+(?:url\([^)]*\)|"[^"]*"|'[^']*')[^;]*;?/gi, '');
  const re = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]+))\s*\)/gi;
  let m;
  while ((m = re.exec(stripped)) !== null) {
    const u = m[1] || m[2] || m[3];
    if (u) urls.push(u.trim());
  }
  return urls;
}

async function derive(input, options) {
  options = options || {};
  const trace = options.trace || await analyze(input, {
    typeDB: options.typeDB || TDB,
    accept: options.accept,
    watchers: options.watchers,
    smtTimeoutMs: options.smtTimeoutMs,
    contextUrl: options.contextUrl,
    fetchExternal: options.fetchExternal,
    loadExternal: options.loadExternal,
  });

  const defaultSrc = new Set(["'self'"]);
  const scriptSrc  = new Set();
  const connectSrc = new Set();
  const frameSrc   = new Set();
  const workerSrc  = new Set();
  const imgSrc     = new Set();
  const styleSrc   = new Set();
  const mediaSrc   = new Set();
  const fontSrc    = new Set();
  const objectSrc  = new Set();
  const baseUri    = new Set(["'self'"]);
  const formAction = new Set(["'self'"]);
  const trustedTypes = new Set();

  const sources = {
    'default-src': [],
    'script-src':  [],
    'connect-src': [],
    'frame-src':   [],
    'worker-src':  [],
    'img-src':     [],
    'style-src':   [],
    'media-src':   [],
    'font-src':    [],
    'object-src':  [],
    'base-uri':    [],
    'form-action': [],
    'trusted-types': [],
  };

  let needsUnsafeInline = (trace.innerHtmlAssignments || []).length > 0;
  let needsUnsafeEval = false;

  function addStaticOrigin(rawUrl, set, list, site) {
    const origin = originOf(rawUrl);
    if (origin) {
      set.add(origin);
      list.push({ origin, site, source: 'html' });
    }
  }

  function routeElementUrl(targetType, attrName, val, site) {
    const t = targetType || '';
    const attr = String(attrName || '').toLowerCase();
    if (attr === 'src') {
      if (/Script/i.test(t)) addOrigins(val, scriptSrc, sources['script-src'], site);
      else if (/Iframe|Frame/i.test(t)) addOrigins(val, frameSrc, sources['frame-src'], site);
      else if (/Img|Image/i.test(t)) addOrigins(val, imgSrc, sources['img-src'], site);
      else if (/Video|Audio|Media|Source|Track/i.test(t)) addOrigins(val, mediaSrc, sources['media-src'], site);
      else if (/Embed/i.test(t)) addOrigins(val, objectSrc, sources['object-src'], site);
      return;
    }
    if (attr === 'href') {
      if (/Link/i.test(t)) addOrigins(val, styleSrc, sources['style-src'], site);
      else if (/Base/i.test(t)) addOrigins(val, baseUri, sources['base-uri'], site);
      return;
    }
    if (attr === 'data' && /Object/i.test(t)) {
      addOrigins(val, objectSrc, sources['object-src'], site);
      return;
    }
    if ((attr === 'action' || attr === 'formaction') && /Form|Input|Button/i.test(t)) {
      addOrigins(val, formAction, sources['form-action'], site);
      return;
    }
    if (attr === 'poster' && /Video/i.test(t)) {
      addOrigins(val, imgSrc, sources['img-src'], site);
      return;
    }
    if (attr === 'srcdoc' && /Iframe|Frame/i.test(t)) {
      needsUnsafeInline = true;
    }
  }

  const directiveSets = {
    'script-src': scriptSrc,
    'connect-src': connectSrc,
    'worker-src': workerSrc,
    'frame-src': frameSrc,
    'img-src': imgSrc,
    'style-src': styleSrc,
    'font-src': fontSrc,
    'media-src': mediaSrc,
    'object-src': objectSrc,
  };

  // --- 1. Call sites: purely semantic-effect driven via `query.effects(trace)` ---
  for (const c of query.effects(trace)) {
    const eff = c.resolved && c.resolved.effect;
    if (!eff) continue;

    if (eff.kind === 'network-request' && !eff.xhrOp && typeof eff.urlArg === 'number') {
      const arg = c.args && c.args[eff.urlArg];
      if (arg && arg.kind === 'object' && arg.typeName === 'Request') {
        const props = arg.props || arg.fields || null;
        addOrigins(props && props.url ? props.url : arg, connectSrc, sources['connect-src'], c.site);
      } else if (arg && arg.kind === 'disjunct' && Array.isArray(arg.variants)) {
        for (const v of arg.variants) {
          if (v && v.kind === 'object' && v.typeName === 'Request') {
            const props = v.props || v.fields || null;
            addOrigins(props && props.url ? props.url : v, connectSrc, sources['connect-src'], c.site);
          } else {
            addOrigins(v, connectSrc, sources['connect-src'], c.site);
          }
        }
      } else {
        addOrigins(arg, connectSrc, sources['connect-src'], c.site);
      }
      continue;
    }

    if (eff.kind === 'resource-load') {
      const dir = eff.resourceType === 'script' ? 'script-src'
        : eff.resourceType === 'worker' ? 'worker-src'
        : null;
      const targetSet = dir ? directiveSets[dir] : null;
      const targetSources = dir ? sources[dir] : null;
      if (targetSet && targetSources) {
        if (eff.allArgs) {
          for (const sArg of c.args || []) addOrigins(sArg, targetSet, targetSources, c.site);
        } else if (typeof eff.urlArg === 'number') {
          addOrigins(c.args && c.args[eff.urlArg], targetSet, targetSources, c.site);
        }
      }
      continue;
    }

    if (eff.kind === 'html-write') {
      if (eff.inlineHtml) needsUnsafeInline = true;
      continue;
    }

    if (eff.kind === 'trusted-types-policy' && typeof eff.nameArg === 'number') {
      const nameArg = c.args && c.args[eff.nameArg];
      if (nameArg && nameArg.kind === 'concrete' && typeof nameArg.value === 'string' && nameArg.value.trim()) {
        const pname = nameArg.value.trim();
        trustedTypes.add(pname);
        sources['trusted-types'].push({ origin: pname, site: c.site, source: 'trusted-types' });
      }
      continue;
    }

    if (eff.kind === 'css-rule-write') {
      // Constructable Stylesheets (`CSSStyleSheet.replaceSync` / `insertRule`)
      // do not require `'unsafe-inline'` under CSP3 `style-src 'self'`, though
      // `url(...)` and `@import` rules inside them still govern resource origins.
      if (typeof eff.cssTextArg === 'number') {
        const cssArg = c.args && c.args[eff.cssTextArg];
        if (cssArg && cssArg.kind === 'concrete' && typeof cssArg.value === 'string') {
          addCssTextOrigins(cssArg.value, c.site, 'css-api');
        }
      }
      continue;
    }

    if (eff.kind === 'code-eval') {
      if (eff.form === 'eval' || eff.form === 'function-ctor') {
        needsUnsafeEval = true;
      } else if (eff.form === 'timer' && typeof eff.codeArg === 'number') {
        const arg0 = c.args && c.args[eff.codeArg];
        if (arg0 && !isDefinitelyCallableValue(arg0)) {
          if ((arg0.kind === 'concrete' && typeof arg0.value === 'string') ||
              arg0.kind === 'strPattern' ||
              arg0.kind === 'oneOf' ||
              arg0.kind === 'opaque' ||
              arg0.kind === 'top') {
            needsUnsafeEval = true;
          }
        }
      }
    }
  }

  function addCssTextOrigins(cssText, site, sourceLabel) {
    const srcTag = sourceLabel || 'css';
    for (const imp of extractCssImports(cssText)) {
      const origin = originOf(imp);
      if (origin) {
        styleSrc.add(origin);
        sources['style-src'].push({ origin, site, source: srcTag });
      }
    }
    for (const u of extractCssUrls(cssText)) {
      const origin = originOf(u);
      if (!origin) continue;
      if (/\.(woff2?|ttf|otf|eot)(?:[?#]|$)/i.test(u)) {
        fontSrc.add(origin);
        sources['font-src'].push({ origin, site, source: srcTag });
      } else {
        imgSrc.add(origin);
        sources['img-src'].push({ origin, site, source: srcTag });
      }
    }
  }

  // --- 2. DOM property writes & setAttribute/setAttributeNS calls via trace.domMutations
  for (const m of trace.domMutations || []) {
    const t = m.targetType || '';
    if (m.category === 'property-set') {
      const prop = m.kind;
      const val = m.args && m.args[0];
      if (prop === 'src' || prop === 'href' || prop === 'data' ||
          prop === 'action' || prop === 'formaction' || prop === 'poster' || prop === 'srcdoc') {
        routeElementUrl(t, prop, val, m.site);
      } else if ((prop === 'textContent' || prop === 'text' || prop === 'innerText') &&
                 (/Script|Style/i.test(t))) {
        needsUnsafeInline = true;
      }
      continue;
    }
    if (m.category === 'method' && (m.kind === 'setAttribute' || m.kind === 'setAttributeNS')) {
      const attrArg = m.kind === 'setAttributeNS' ? (m.args && m.args[1]) : (m.args && m.args[0]);
      const valArg = m.kind === 'setAttributeNS' ? (m.args && m.args[2]) : (m.args && m.args[1]);
      if (attrArg && attrArg.kind === 'concrete' && typeof attrArg.value === 'string') {
        const attrName = attrArg.value.toLowerCase();
        if (attrName.length > 2 && attrName.slice(0, 2) === 'on') {
          needsUnsafeInline = true;
        } else if (attrName === 'style') {
          needsUnsafeInline = true;
        } else {
          routeElementUrl(t, attrName, valArg, m.site);
        }
      }
    }
  }

  // --- 3. Static HTML & CSS resources pre-extracted on trace.htmlResources ---
  const allDirectiveSets = Object.assign({
    'base-uri': baseUri,
    'form-action': formAction,
  }, directiveSets);
  const hr = trace.htmlResources || null;
  if (hr) {
    if (hr.hasInlineScript || hr.hasInlineStyle || hr.hasInlineHandler ||
        hr.hasJavascriptUrl || hr.hasSrcdoc) {
      needsUnsafeInline = true;
    }
    for (const d of hr.directives || []) {
      const targetSet = allDirectiveSets[d.directive];
      const targetList = sources[d.directive];
      if (targetSet && targetList) {
        addStaticOrigin(d.url, targetSet, targetList, d.site);
      }
    }
    for (const c of hr.cssTexts || []) {
      if (c.source === 'html-inline-style') {
        for (const u of extractCssUrls(c.css)) {
          addStaticOrigin(u, imgSrc, sources['img-src'], c.site);
        }
      } else {
        addCssTextOrigins(c.css, c.site, c.source || 'css');
      }
    }
  }

  // --- 4. Defaults ---------------------------------------------------
  scriptSrc.add("'self'");
  connectSrc.add("'self'");
  imgSrc.add("'self'");
  styleSrc.add("'self'");
  mediaSrc.add("'self'");
  fontSrc.add("'self'");
  if (objectSrc.size === 0) objectSrc.add("'none'");

  const policy = {
    schemaVersion: '1',
    'default-src': Array.from(defaultSrc).sort(),
    'script-src':  Array.from(scriptSrc).sort(),
    'connect-src': Array.from(connectSrc).sort(),
    'frame-src':   Array.from(frameSrc).sort(),
    'worker-src':  Array.from(workerSrc).sort(),
    'img-src':     Array.from(imgSrc).sort(),
    'style-src':   Array.from(styleSrc).sort(),
    'media-src':   Array.from(mediaSrc).sort(),
    'font-src':    Array.from(fontSrc).sort(),
    'object-src':  Array.from(objectSrc).sort(),
    'base-uri':    Array.from(baseUri).sort(),
    'form-action': Array.from(formAction).sort(),
    'report-unsafe-inline': needsUnsafeInline,
    'report-unsafe-eval':   needsUnsafeEval,
    meta: { sources },
    partial:  trace.partial,
    warnings: trace.warnings,
  };
  if (trustedTypes.size > 0) {
    policy['trusted-types'] = Array.from(trustedTypes).sort();
  }
  return policy;
}

function addOrigins(value, set, sources, site) {
  if (!value) return;
  if (value.kind === 'concrete' && typeof value.value === 'string') {
    const origin = originOf(value.value);
    if (origin) {
      set.add(origin);
      sources.push({ origin, site, source: 'concrete' });
    }
    return;
  }
  if (value.kind === 'oneOf' && Array.isArray(value.values)) {
    for (const v of value.values) {
      if (typeof v === 'string') {
        const origin = originOf(v);
        if (origin) {
          set.add(origin);
          sources.push({ origin, site, source: 'oneOf' });
        }
      }
    }
    return;
  }
  if (value.kind === 'strPattern' && value.prefix) {
    const origin = originOf(value.prefix);
    if (origin) {
      set.add(origin);
      sources.push({ origin, site, source: 'strPattern.prefix' });
    }
    return;
  }
  if (value.kind === 'opaque') {
    if (value.strPattern && typeof value.strPattern.prefix === 'string' && value.strPattern.prefix) {
      const locked = extractLockedOriginFromPrefix(value.strPattern.prefix);
      if (locked) {
        if (locked !== "'self'") {
          set.add(locked);
          sources.push({ origin: locked, site, source: 'strPattern.prefix' });
        }
        return;
      }
    }
    if (value.formula && typeof value.formula.expr === 'string') {
      const locked = extractLockedOriginFromFormula(value.formula.expr);
      if (locked) {
        if (locked !== "'self'") {
          set.add(locked);
          sources.push({ origin: locked, site, source: 'formula.prefix' });
        }
        return;
      }
    }
    set.add('*');
    sources.push({ origin: '*', site, source: 'opaque', labels: Array.from(value.labels || []) });
    return;
  }
  if (value.kind === 'object') {
    const props = value.props || value.fields || null;
    if (value.typeName === 'URL' && props && props.href) {
      addOrigins(props.href, set, sources, site);
      return;
    }
    if (value.typeName === 'Request' && props && props.url) {
      addOrigins(props.url, set, sources, site);
      return;
    }
    return;
  }
  if (value.kind === 'disjunct' && Array.isArray(value.variants)) {
    for (const v of value.variants) addOrigins(v, set, sources, site);
    return;
  }
}

function extractLockedOriginFromPrefix(prefix) {
  const trimmed = String(prefix || '').replace(/[\t\n\r]+/g, '').trim();
  if (!trimmed) return null;
  if (/^(?:data|blob|filesystem|mediastream):/i.test(trimmed)) {
    return originOf(trimmed);
  }
  if (/^(?:https?|wss?|ftp):\/\/[^/?#\\@]+[/?#]/i.test(trimmed)) {
    return originOf(trimmed);
  }
  if (trimmed.length >= 2 && trimmed[0] === '/' && trimmed[1] !== '/' && trimmed[1] !== '\\') {
    return "'self'";
  }
  return null;
}

// Extract the leading concrete string prefix from an SMT-LIB formula via the
// engine's canonical `SMT.extractStaticPrefix`. If that static prefix already
// locks the URL's origin (complete authority followed by `/`, `?`, or `#`,
// or a non-protocol-relative path starting with `/x` where `x` is neither
// `/` nor `\`, or `data:`/`blob:`), return the locked origin (`'self'` for
// same-origin paths); otherwise return null so the caller falls back to `*`.
function extractLockedOriginFromFormula(expr) {
  return extractLockedOriginFromPrefix(SMT.extractStaticPrefix(expr));
}

// originOf(url) → 'https://example.com' | 'data:' | 'blob:' | ... | null.
// Rejects non-network/dangerous schemes (`javascript:`, `vbscript:`, `about:`,
// `mailto:`, `tel:`), handles case-insensitive special schemes (`DATA:`,
// `BLOB:`), and resolves protocol-relative URLs (`//cdn.example.com/...`).
function originOf(url) {
  if (typeof url !== 'string') return null;
  const trimmed = url.replace(/[\t\n\r]+/g, '').trim();
  if (!trimmed) return null;
  const lower = trimmed.toLowerCase();

  // Explicitly reject non-origin/dangerous schemes BEFORE any URL or regex parse.
  if (lower.startsWith('javascript:') ||
      lower.startsWith('vbscript:') ||
      lower.startsWith('about:') ||
      lower.startsWith('mailto:') ||
      lower.startsWith('tel:')) {
    return null;
  }

  // Case-insensitive CSP scheme-sources.
  if (lower.startsWith('data:')) return 'data:';
  if (lower.startsWith('blob:')) return 'blob:';
  if (lower.startsWith('filesystem:')) return 'filesystem:';
  if (lower.startsWith('mediastream:')) return 'mediastream:';

  // Protocol-relative URL (`//cdn.example.com/lib.js`).
  let candidate = trimmed;
  if (trimmed.startsWith('//')) {
    if (trimmed.length <= 2 || trimmed[2] === '/') return null;
    candidate = 'https:' + trimmed;
  }

  const schemeIdx = candidate.indexOf(':');
  if (schemeIdx < 0) return null;   // relative path → 'self'

  // Only allow network schemes (`http:`, `https:`, `ws:`, `wss:`, `ftp:`).
  const scheme = candidate.slice(0, schemeIdx).toLowerCase();
  if (scheme !== 'http' && scheme !== 'https' && scheme !== 'ws' &&
      scheme !== 'wss' && scheme !== 'ftp') {
    return null;
  }

  if (typeof URL === 'function') {
    // eslint-disable-next-line no-undef
    const u = tryParseUrl(candidate);
    if (u && u.origin && u.origin !== 'null') {
      return u.origin;
    }
  }
  const m = candidate.match(/^((?:https?|wss?|ftp):\/\/[^/?#]+)/i);
  return m ? m[1] : null;
}

function tryParseUrl(url) {
  try { return new URL(url); } catch (_) { return null; }
}

const CSP_DIRECTIVE_ORDER = [
  'default-src', 'script-src', 'style-src', 'img-src', 'connect-src',
  'frame-src', 'worker-src', 'font-src', 'media-src', 'object-src',
  'base-uri', 'form-action', 'frame-ancestors', 'trusted-types',
];

function format(policy) {
  if (!policy || typeof policy !== 'object') return '';
  const parts = [];
  for (const dir of CSP_DIRECTIVE_ORDER) {
    const vals = policy[dir];
    if (Array.isArray(vals) && vals.length > 0) {
      parts.push(dir + ' ' + vals.join(' '));
    }
  }
  return parts.join('; ');
}

module.exports = {
  derive,
  format,
  originOf,
};
