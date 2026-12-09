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

const { analyze } = require('../src/index.js');
const TDB = require('../src/default-typedb.js');
const HTML = require('../src/html.js');

const JS_SCRIPT_TYPES = new Set([
  '',
  'module',
  'text/javascript',
  'application/javascript',
  'application/ecmascript',
  'text/ecmascript',
  'application/x-javascript',
  'application/x-ecmascript',
]);

function isJsScriptAttrs(attrs) {
  const typeAttr = (attrs || []).find(a => a.name === 'type');
  if (!typeAttr) return true;
  const mime = String(typeAttr.value || '').split(';')[0].trim().toLowerCase();
  return JS_SCRIPT_TYPES.has(mime);
}

// Match a CallInfo record to its connect-src / worker-src URL argument index,
// qualifying `open` and `register` strictly by receiver type so `window.open`,
// `indexedDB.open`, `caches.open`, and arbitrary `app.register` never inject
// bogus `*` wildcards into CSP directives.
function matchConnectUrlArgIdx(callee) {
  if (!callee) return -1;
  const text = callee.text || '';
  const typeName = callee.typeName || null;
  const methodName = callee.methodName || null;
  const calleeName = callee.calleeName || null;
  if (text === 'fetch' || text === 'Window.fetch' ||
      (calleeName === 'fetch' && (!typeName || typeName === 'Window' || typeName === 'GlobalFetch')) ||
      (methodName === 'fetch' && typeName === 'Window')) return 0;
  if (text === 'Request' || text === 'Window.Request' ||
      (calleeName === 'Request' && (!typeName || typeName === 'Window' || typeName === 'GlobalRequestCtor'))) return 0;
  if (text === 'Navigator.sendBeacon' || text === 'navigator.sendBeacon' ||
      (methodName === 'sendBeacon' && typeName === 'Navigator')) return 0;
  if (text === 'WebSocket' || text === 'Window.WebSocket' ||
      (calleeName === 'WebSocket' && (!typeName || typeName === 'Window' || typeName === 'GlobalWebSocketCtor'))) return 0;
  if (text === 'EventSource' || text === 'Window.EventSource' ||
      (calleeName === 'EventSource' && (!typeName || typeName === 'Window' || typeName === 'GlobalEventSourceCtor'))) return 0;
  if (text === 'XMLHttpRequest.open' ||
      (methodName === 'open' && typeName === 'XMLHttpRequest')) return 1;
  return -1;
}

function matchWorkerUrlArgIdx(callee) {
  if (!callee) return -1;
  const text = callee.text || '';
  const typeName = callee.typeName || null;
  const methodName = callee.methodName || null;
  const calleeName = callee.calleeName || null;
  if (text === 'Worker' || text === 'Window.Worker' ||
      (calleeName === 'Worker' && (!typeName || typeName === 'Window' || typeName === 'GlobalWorkerCtor'))) return 0;
  if (text === 'SharedWorker' || text === 'Window.SharedWorker' ||
      (calleeName === 'SharedWorker' && (!typeName || typeName === 'Window' || typeName === 'GlobalSharedWorkerCtor'))) return 0;
  if (text === 'ServiceWorkerContainer.register' ||
      (methodName === 'register' && typeName === 'ServiceWorkerContainer')) return 0;
  return -1;
}

function isDynamicImportCall(callee) {
  if (!callee) return false;
  return callee.text === 'import' || (callee.calleeName === 'import' && !callee.typeName);
}

function isDefinitelyCallableValue(v) {
  if (!v) return false;
  if (v.kind === 'closure') return true;
  if (v.boundCall || v.boundMethod) return true;
  if (v.typeName === 'Function') return true;
  if (v.kind === 'disjunct' && Array.isArray(v.variants) && v.variants.length > 0) {
    return v.variants.every(isDefinitelyCallableValue);
  }
  return false;
}

function collectHtmlInputFiles(input) {
  const out = [];
  if (typeof input === 'string') {
    if (/^\s*<(!doctype|html|head|body|script|style|iframe|img|link|div|form|base|object|embed|audio|video)/i.test(input)) {
      out.push({ file: '<input>.html', content: input });
    }
    return out;
  }
  if (input && typeof input === 'object') {
    for (const name of Object.keys(input)) {
      if (/\.html?$/i.test(name) && typeof input[name] === 'string') {
        out.push({ file: name, content: input[name] });
      }
    }
  }
  return out;
}

function collectCssInputFiles(input) {
  const out = [];
  if (input && typeof input === 'object') {
    for (const name of Object.keys(input)) {
      if (/\.css$/i.test(name) && typeof input[name] === 'string') {
        out.push({ file: name, content: input[name] });
      }
    }
  }
  return out;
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

  // --- 1. Call sites: network / worker / eval / import / doc.write / insertAdjacentHTML
  for (const c of trace.calls || []) {
    const callee = c.callee || {};
    const text = callee.text || '';
    const methodName = callee.methodName || null;
    const calleeName = callee.calleeName || null;
    const typeName = callee.typeName || null;

    const connectIdx = matchConnectUrlArgIdx(callee);
    if (connectIdx >= 0) {
      const arg = c.args[connectIdx];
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

    const workerIdx = matchWorkerUrlArgIdx(callee);
    if (workerIdx >= 0) {
      addOrigins(c.args[workerIdx], workerSrc, sources['worker-src'], c.site);
      continue;
    }

    if (isDynamicImportCall(callee)) {
      addOrigins(c.args[0], scriptSrc, sources['script-src'], c.site);
      continue;
    }

    if (text === 'importScripts' || text === 'Window.importScripts' ||
        calleeName === 'importScripts' ||
        (methodName === 'importScripts' && (!typeName || typeName === 'Window'))) {
      for (const sArg of c.args || []) {
        addOrigins(sArg, scriptSrc, sources['script-src'], c.site);
      }
      continue;
    }

    if (text === 'Document.write' || text === 'Document.writeln' ||
        text === 'document.write' || text === 'document.writeln' ||
        methodName === 'insertAdjacentHTML' ||
        methodName === 'setHTMLUnsafe') {
      needsUnsafeInline = true;
    }

    if (typeName === 'TrustedTypePolicyFactory' && methodName === 'createPolicy') {
      const nameArg = c.args && c.args[0];
      if (nameArg && nameArg.kind === 'concrete' && typeof nameArg.value === 'string' && nameArg.value.trim()) {
        const pname = nameArg.value.trim();
        trustedTypes.add(pname);
        sources['trusted-types'].push({ origin: pname, site: c.site, source: 'trusted-types' });
      }
      continue;
    }

    if (typeName === 'CSSStyleSheet' &&
        (methodName === 'insertRule' || methodName === 'replace' || methodName === 'replaceSync')) {
      needsUnsafeInline = true;
      const cssArg = c.args && c.args[0];
      if (cssArg && cssArg.kind === 'concrete' && typeof cssArg.value === 'string') {
        addCssTextOrigins(cssArg.value, c.site, 'css-api');
      }
    }

    // unsafe-eval detection: eval, window.eval, indirect (0, eval),
    // Function, and setTimeout/setInterval when arg0 is a string OR
    // a non-callable opaque/dynamic value.
    const calleeValType = callee.value && callee.value.typeName;
    const isEval = text === 'eval' || text === 'Window.eval' ||
      calleeValType === 'GlobalEval' ||
      (calleeName === 'eval' && (!typeName || typeName === 'Window' || typeName === 'GlobalEval')) ||
      (methodName === 'eval' && typeName === 'Window');
    const isFuncCtor = text === 'Function' || text === 'Window.Function' ||
      calleeValType === 'GlobalFunctionCtor' ||
      (calleeName === 'Function' && (!typeName || typeName === 'Window' || typeName === 'GlobalFunctionCtor')) ||
      (methodName === 'Function' && typeName === 'Window');
    if (isEval || isFuncCtor) {
      needsUnsafeEval = true;
    } else if (text === 'setTimeout' || text === 'setInterval' ||
               text === 'Window.setTimeout' || text === 'Window.setInterval' ||
               calleeValType === 'GlobalSetTimeout' || calleeValType === 'GlobalSetInterval' ||
               ((calleeName === 'setTimeout' || calleeName === 'setInterval' ||
                 methodName === 'setTimeout' || methodName === 'setInterval') &&
                (!typeName || typeName === 'Window' || typeName === 'GlobalSetTimeout' || typeName === 'GlobalSetInterval'))) {
      const arg0 = c.args[0];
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
      } else if (prop === 'cssText' || /CSSStyleDeclaration/i.test(t)) {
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

  // --- 3. Static HTML markup inspection (scripts, iframes, imgs, links, forms, handlers, srcdoc)
  const htmlQueue = collectHtmlInputFiles(input).map(hf => ({ file: hf.file, content: hf.content, depth: 0 }));
  for (let qi = 0; qi < htmlQueue.length; qi++) {
    const hf = htmlQueue[qi];
    const tokens = HTML.tokenize(hf.content);
    for (let ti = 0; ti < tokens.length; ti++) {
      const tok = tokens[ti];
      if (tok.type !== 'start' && tok.type !== 'self') continue;
      const site = { file: hf.file, pos: tok.start, endPos: tok.end, line: 0, col: 0 };
      const attrs = Object.create(null);
      for (const a of tok.attrs || []) {
        if (!(a.name in attrs)) attrs[a.name] = a.value;
        if (a.name.length > 2 && a.name.slice(0, 2) === 'on') {
          needsUnsafeInline = true;
        } else if (a.name === 'style') {
          needsUnsafeInline = true;
          for (const u of extractCssUrls(a.value)) {
            addStaticOrigin(u, imgSrc, sources['img-src'], site);
          }
        } else if ((a.name === 'href' || a.name === 'action' || a.name === 'formaction') &&
                   /^\s*javascript:/i.test(String(a.value || '').replace(/[\t\n\r]+/g, ''))) {
          needsUnsafeInline = true;
        }
      }

      if (tok.tagName === 'script') {
        if (attrs.src) {
          addStaticOrigin(attrs.src, scriptSrc, sources['script-src'], site);
        } else if (tok.type === 'start' && isJsScriptAttrs(tok.attrs)) {
          // Check if non-empty inline script body exists.
          let body = '';
          for (let k = ti + 1; k < tokens.length; k++) {
            if (tokens[k].type === 'end' && tokens[k].tagName === 'script') break;
            if (tokens[k].type === 'text') body += tokens[k].value;
          }
          if (body.trim().length > 0) needsUnsafeInline = true;
        }
      } else if (tok.tagName === 'style') {
        let body = '';
        for (let k = ti + 1; k < tokens.length; k++) {
          if (tokens[k].type === 'end' && tokens[k].tagName === 'style') break;
          if (tokens[k].type === 'text') body += tokens[k].value;
        }
        if (body.trim().length > 0) {
          needsUnsafeInline = true;
          addCssTextOrigins(body, site, 'html-style');
        }
      } else if (tok.tagName === 'link' && attrs.href) {
        const rel = String(attrs.rel || '').toLowerCase();
        const asAttr = String(attrs.as || '').toLowerCase();
        if (asAttr === 'font') {
          addStaticOrigin(attrs.href, fontSrc, sources['font-src'], site);
        } else if (rel.indexOf('stylesheet') >= 0 || asAttr === 'style') {
          addStaticOrigin(attrs.href, styleSrc, sources['style-src'], site);
        } else if (rel.indexOf('icon') >= 0 || asAttr === 'image') {
          addStaticOrigin(attrs.href, imgSrc, sources['img-src'], site);
        } else if (asAttr === 'script') {
          addStaticOrigin(attrs.href, scriptSrc, sources['script-src'], site);
        }
      } else if (tok.tagName === 'img') {
        if (attrs.src) addStaticOrigin(attrs.src, imgSrc, sources['img-src'], site);
        if (attrs.srcset) {
          for (const cand of attrs.srcset.split(',')) {
            const urlPart = cand.trim().split(/\s+/)[0];
            if (urlPart) addStaticOrigin(urlPart, imgSrc, sources['img-src'], site);
          }
        }
      } else if (tok.tagName === 'iframe' || tok.tagName === 'frame') {
        if (attrs.src) addStaticOrigin(attrs.src, frameSrc, sources['frame-src'], site);
        if ('srcdoc' in attrs) {
          needsUnsafeInline = true;
          if (attrs.srcdoc && hf.depth < 3) {
            htmlQueue.push({ file: hf.file, content: String(attrs.srcdoc), depth: hf.depth + 1 });
          }
        }
      } else if (tok.tagName === 'object' && attrs.data) {
        addStaticOrigin(attrs.data, objectSrc, sources['object-src'], site);
      } else if (tok.tagName === 'embed' && attrs.src) {
        addStaticOrigin(attrs.src, objectSrc, sources['object-src'], site);
      } else if (tok.tagName === 'form' && attrs.action) {
        addStaticOrigin(attrs.action, formAction, sources['form-action'], site);
      } else if ((tok.tagName === 'button' || tok.tagName === 'input') && attrs.formaction) {
        addStaticOrigin(attrs.formaction, formAction, sources['form-action'], site);
      } else if (tok.tagName === 'base' && attrs.href) {
        addStaticOrigin(attrs.href, baseUri, sources['base-uri'], site);
      } else if (tok.tagName === 'audio' || tok.tagName === 'video' || tok.tagName === 'source' || tok.tagName === 'track') {
        if (attrs.src) addStaticOrigin(attrs.src, mediaSrc, sources['media-src'], site);
        if (attrs.poster) addStaticOrigin(attrs.poster, imgSrc, sources['img-src'], site);
      }
    }
  }

  // --- 3b. External .css stylesheet files in multi-file project inputs ---
  for (const cf of collectCssInputFiles(input)) {
    const site = { file: cf.file, pos: 0, endPos: cf.content.length, line: 1, col: 0 };
    addCssTextOrigins(cf.content, site, 'css-file');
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

// Extract the leading concrete string prefix from an SMT-LIB `(str.++ ...)`
// formula before the first symbolic operand. If that static prefix already
// locks the URL's origin (complete authority followed by `/`, `?`, or `#`,
// or a non-protocol-relative path starting with `/x` where `x` is neither
// `/` nor `\`, or `data:`/`blob:`), return the locked origin (`'self'` for
// same-origin paths); otherwise return null so the caller falls back to `*`.
function extractLockedOriginFromFormula(expr) {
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
          if (pos + 1 < n && expr[pos + 1] === '"') { out += '"'; pos += 2; }
          else { pos++; break; }
        } else {
          out += expr[pos++];
        }
      }
      return { kind: 'str', value: out };
    }
    if (expr[pos] === '|') {
      pos++;
      while (pos < n && expr[pos] !== '|') pos++;
      if (pos < n) pos++;
      return { kind: 'sym' };
    }
    if (expr[pos] === '(') {
      pos++;
      const items = [];
      while (pos < n) {
        skipWs();
        if (pos >= n || expr[pos] === ')') { if (pos < n) pos++; break; }
        const child = parseNode();
        if (child) items.push(child);
      }
      return { kind: 'list', items };
    }
    const start = pos;
    while (pos < n && expr[pos] !== ' ' && expr[pos] !== '\t' && expr[pos] !== '\n' &&
           expr[pos] !== '\r' && expr[pos] !== '(' && expr[pos] !== ')') pos++;
    return { kind: 'sym', value: expr.slice(start, pos) };
  }
  const ast = parseNode();
  if (!ast) return null;
  let prefix = '';
  let stopped = false;
  function collectPrefix(node) {
    if (stopped || !node) return;
    if (node.kind === 'str') {
      prefix += node.value;
      return;
    }
    if (node.kind === 'list' && node.items.length >= 2 &&
        node.items[0].kind === 'sym' && node.items[0].value === 'str.++') {
      for (let i = 1; i < node.items.length; i++) {
        collectPrefix(node.items[i]);
        if (stopped) return;
      }
      return;
    }
    stopped = true;
  }
  collectPrefix(ast);
  const trimmed = prefix.replace(/[\t\n\r]+/g, '').trim();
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
