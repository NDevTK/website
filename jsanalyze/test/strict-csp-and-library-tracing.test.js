// strict-csp-and-library-tracing.test.js — Regression tests for:
//   1. Native interprocedural tracing through real third-party library patterns
//      (UMD window exports, function own properties, recursive arguments-based
//      deep extend, Object.prototype.toString / hasOwnProperty / getPrototypeOf,
//      exact for-in property copying, ajaxSetup/ajaxTransport -> XMLHttpRequest.open)
//      with ZERO library-specific pattern matching.
//   2. Strict-CSP DOM conversion (`script-src 'self'; style-src 'self';
//      require-trusted-types-for 'script'`):
//        * inline & dynamic `style` attributes in innerHTML/templates → style.setProperty / style.cssText
//        * direct JS `el.setAttribute('style', ...)` / `setAttributeNS` (including uncalled helpers)
//        * `<style>` inside innerHTML/templates & `document.createElement('style')` → CSSStyleSheet
//        * empty `<style></style>` removal & CSS custom-property case preservation (`--myVar`)
//   3. External scripts & transitive ES modules MUST NOT skip DOM conversion
//      when opted in via `fetchExternal` / `loadExternal` / pre-fetched `trace`.

'use strict';

const { analyze, DEFAULT_ACCEPT, defaultTypeDB } = require('../src/index.js');
const D = require('../src/domain.js');
const domConvert = require('../consumers/dom-convert.js');
const cspDerive = require('../consumers/csp-derive.js');
const fetchTrace = require('../consumers/fetch-trace.js');
const { assert, assertEqual } = require('./run.js');

function makeMockFetch(table) {
  const calls = [];
  const fn = async (url) => {
    calls.push(url);
    if (Object.prototype.hasOwnProperty.call(table, url)) {
      const entry = table[url];
      const text = typeof entry === 'string' ? entry : entry.body;
      const ct = (typeof entry === 'object' && entry.contentType) || 'application/javascript; charset=utf-8';
      return {
        ok: true,
        status: 200,
        url,
        headers: { get: (h) => String(h).toLowerCase() === 'content-type' ? ct : null },
        text: async () => text,
      };
    }
    return {
      ok: false,
      status: 404,
      url,
      headers: { get: () => 'text/plain' },
      text: async () => 'not found',
    };
  };
  fn.calls = calls;
  return fn;
}

// Self-contained jQuery-style UMD AJAX library exercising every general JS
// mechanism used by real jQuery 3.7.1: UMD `window.$ = jq`, `Closure.fnCell`
// own properties (`jq.extend`, `jq.ajax`, `jq.get`), `arguments` indexing,
// `({}).toString.call`, `({}).hasOwnProperty.call`, `Object.getPrototypeOf`,
// `Function.prototype.toString.call(Object)`, `Array.isArray`, exact `for-in`
// copying, `flatOptions`, `ajaxTransport`, and `new window.XMLHttpRequest()`.
const JQUERY_STYLE_LIB = `
(function (global, factory) {
  "use strict";
  factory(global);
})(typeof window !== "undefined" ? window : this, function (ie) {
  "use strict";
  var class2type = {};
  var getProto = Object.getPrototypeOf;
  var toString = class2type.toString;
  var hasOwn = class2type.hasOwnProperty;
  var fnToString = hasOwn.toString;
  var ObjectFunctionString = fnToString.call(Object);
  var jq = function (sel) { return { sel: sel }; };
  jq.extend = function () {
    var options, name, src, copy, copyIsArray, clone;
    var target = arguments[0] || {};
    var i = 1;
    var length = arguments.length;
    var deep = false;
    if (typeof target === "boolean") {
      deep = target;
      target = arguments[i] || {};
      i++;
    }
    if (i === length) {
      target = this;
      i--;
    }
    for (; i < length; i++) {
      if ((options = arguments[i]) != null) {
        for (name in options) {
          copy = options[name];
          if (name === "__proto__" || target === copy) continue;
          if (deep && copy && (jq.isPlainObject(copy) || (copyIsArray = Array.isArray(copy)))) {
            src = target[name];
            clone = copyIsArray && !Array.isArray(src) ? [] : (copyIsArray || jq.isPlainObject(src) ? src : {});
            copyIsArray = false;
            target[name] = jq.extend(deep, clone, copy);
          } else if (copy !== undefined) {
            target[name] = copy;
          }
        }
      }
    }
    return target;
  };
  jq.extend({
    isPlainObject: function (obj) {
      var proto, Ctor;
      if (!obj || toString.call(obj) !== "[object Object]") return false;
      proto = getProto(obj);
      if (!proto) return true;
      Ctor = hasOwn.call(proto, "constructor") && proto.constructor;
      return typeof Ctor === "function" && fnToString.call(Ctor) === ObjectFunctionString;
    },
    isArray: Array.isArray,
    each: function (arr, cb) {
      for (var idx = 0; idx < arr.length; idx++) {
        if (cb.call(arr[idx], idx, arr[idx]) === false) break;
      }
    },
  });
  var transports = {};
  function ajaxExtend(target, src) {
    var key, deep, flatOptions = jq.ajaxSettings.flatOptions || {};
    for (key in src) {
      if (src[key] !== undefined) {
        (flatOptions[key] ? target : (deep || (deep = {})))[key] = src[key];
      }
    }
    if (deep) jq.extend(true, target, deep);
    return target;
  }
  jq.extend({
    ajaxSettings: {
      url: location.href,
      type: "GET",
      isLocal: /^(?:about|app|file):$/.test(location.protocol),
      async: true,
      accepts: { "*": "*/*", json: "application/json" },
      converters: { "* text": String, "text json": JSON.parse },
      flatOptions: { url: true, context: true },
      xhr: function () { return new ie.XMLHttpRequest(); },
    },
    ajaxSetup: function (target, settings) {
      return settings ? ajaxExtend(ajaxExtend(target, jq.ajaxSettings), settings) : ajaxExtend(jq.ajaxSettings, target);
    },
    ajaxTransport: function (fn) {
      (transports["*"] = transports["*"] || []).push(fn);
    },
    ajax: function (url, options) {
      if (typeof url === "object") { options = url; url = undefined; }
      options = options || {};
      var s = jq.ajaxSetup({}, options);
      s.url = ((url || s.url || location.href) + "").replace(/^\\/\\//, location.protocol + "//");
      s.type = (options.method || options.type || s.method || s.type).toUpperCase();
      s.url = s.url.replace(/#.*$/, "");
      var list = transports["*"] || [];
      var tr = list[0](s);
      if (tr) tr.send({}, function () {});
    },
  });
  var testXhr = jq.ajaxSettings.xhr();
  var supportsCors = !!testXhr && "withCredentials" in testXhr;
  jq.ajaxTransport(function (s) {
    if (supportsCors) {
      return {
        send: function (headers, complete) {
          var xhr = s.xhr();
          xhr.open(s.type, s.url, s.async);
          xhr.send(s.data || null);
        },
      };
    }
  });
  jq.each(["get", "post"], function (_, method) {
    jq[method] = function (u, data) {
      return jq.ajax(jq.extend({ url: u, type: method, data: data }, jq.isPlainObject(u) && u));
    };
  });
  ie.jQuery = ie.$ = jq;
});
`;

const tests = [
  {
    name: 'native library tracing: external UMD jQuery-style library natively traces XHR URLs, methods, query keys, and tight CSP connect-src',
    async fn() {
      const cdnUrl = 'https://cdn.example.com/jq-lib.js';
      const mockFetch = makeMockFetch({ [cdnUrl]: JQUERY_STYLE_LIB });
      const files = {
        'index.html': [
          '<!doctype html><html><body>',
          '<script src="' + cdnUrl + '"></script>',
          '<script>',
          '  var q = location.hash.slice(1);',
          '  $.ajax({ url: "https://api.example.com/search?q=" + encodeURIComponent(q), method: "POST" });',
          '  $.get("https://cdn.example.org/items.json");',
          '</script>',
          '</body></html>',
        ].join('\n'),
      };
      const fastAccept = new Set(DEFAULT_ACCEPT);
      fastAccept.add('smt-skipped');

      const trace = await analyze(files, {
        accept: fastAccept,
        fetchExternal: { fetch: mockFetch },
      });
      assertEqual(mockFetch.calls.length, 1, 'external library fetched once');

      const fetches = await fetchTrace.trace(files, { trace, accept: fastAccept });
      const xhrReqs = fetches.filter(f => f.api === 'XMLHttpRequest');
      assert(xhrReqs.length >= 1, 'XMLHttpRequest learned natively through external library');
      const req = xhrReqs[0];
      assertEqual(req.method, 'GET | POST', 'exact HTTP methods learned through library: ' + req.method);
      assert(req.urlPattern && req.urlPattern.includes('https://cdn.example.org/items.json'),
        'concrete $.get URL preserved: ' + req.urlPattern);
      assert(req.urlPattern && req.urlPattern.includes('https://api.example.com/search?q=<*>'),
        'dynamic $.ajax URL pattern preserved: ' + req.urlPattern);
      assert(req.queryKeys.includes('q'), 'query key `q` extracted: ' + JSON.stringify(req.queryKeys));
      assert(req.urlLabels.includes('url'), 'taint label `url` propagated to XHR.open: ' + JSON.stringify(req.urlLabels));

      const csp = await cspDerive.derive(files, { trace, accept: fastAccept });
      assert(csp['connect-src'].includes('https://api.example.com'),
        'connect-src locks dynamic origin https://api.example.com: ' + JSON.stringify(csp['connect-src']));
      assert(csp['connect-src'].includes('https://cdn.example.org'),
        'connect-src includes concrete origin https://cdn.example.org: ' + JSON.stringify(csp['connect-src']));
      assert(!csp['connect-src'].includes('*'),
        'connect-src must NOT widen to *: ' + JSON.stringify(csp['connect-src']));
      assert(csp['script-src'].includes('https://cdn.example.com'),
        'script-src records external library origin: ' + JSON.stringify(csp['script-src']));
    },
  },

  {
    name: 'strict-CSP dom-convert: static & dynamic style attrs in innerHTML and direct JS setAttribute("style") avoid style-src-attr',
    async fn() {
      const files = {
        'index.html': [
          '<!doctype html><html><head>',
          '<style>.a { color: blue; }</style>',
          '<style>   </style>',
          '</head><body>',
          '<div id="s" style="color: red; --myAccent: green; font-weight: 700 !important"></div>',
          '<script src="app.js"></script>',
          '</body></html>',
        ].join('\n'),
        'app.js': [
          'var box = document.getElementById("s");',
          'box.innerHTML = \'<div style="color: green; --myVar: #fff; font-weight: bold !important">hi</div>\';',
          'var w = 42;',
          'box.innerHTML = `<p style="width: ${w}px">dyn</p>`;',
          'box.setAttribute("style", "background: yellow; margin: 4px !important");',
          'box.setAttribute("style", "opacity: " + w);',
          'box.setAttributeNS(null, "style", "padding: 8px");',
          'function uncalledHelper(el) { el.setAttribute("style", "display: none"); }',
          'var fake = { setAttribute: function () {} };',
          'fake.setAttribute("style", "keep-non-dom");',
        ].join('\n'),
      };
      const out = await domConvert.convertProject(files);
      const htmlOut = out['index.html'];
      const handlersOut = out['index.handlers.js'];
      const appOut = out['app.js'];

      assert(!/<style\b/i.test(htmlOut), 'HTML must contain zero <style> tags (including empty ones): ' + htmlOut);
      assert(handlersOut && handlersOut.includes("'--myAccent'"),
        'CSS custom property case preserved in handlers.js: ' + handlersOut);
      assert(!/box\.setAttribute(?:NS)?\(\s*(?:null\s*,\s*)?["']style["']/i.test(appOut),
        'direct DOM setAttribute("style") must be converted: ' + appOut);
      assert(!/el\.setAttribute\(\s*["']style["']/i.test(appOut),
        'uncalled helper setAttribute("style") must be converted: ' + appOut);
      assert(!/\.setAttribute\(\s*["']style["']/i.test(appOut.replace(/fake\.setAttribute\("style", "keep-non-dom"\);/, '')),
        'no emitted DOM setAttribute("style") allowed anywhere in app.js: ' + appOut);
      assert(appOut.includes('style.setProperty("--myVar", "#fff")'),
        'innerHTML static style attr preserves custom property case via setProperty: ' + appOut);
      assert(appOut.includes('style.setProperty("font-weight", "bold", "important")'),
        'innerHTML static style attr preserves !important: ' + appOut);
      assert(/__jsaStyle\(__n\d+, /.test(appOut),
        'dynamic style attr in template is applied declaration by declaration (style.setProperty helper): ' + appOut);
      assert(appOut.includes('fake.setAttribute("style", "keep-non-dom")'),
        'plain non-DOM object setAttribute must stay untouched: ' + appOut);

      const merged = Object.assign({}, files, out);
      const csp = await cspDerive.derive(merged);
      assertEqual(csp['report-unsafe-inline'], false, 'converted project must not require unsafe-inline');
      assertEqual(csp['report-unsafe-eval'], false, 'converted project must not require unsafe-eval');
      assertEqual(csp['script-src'].join(' '), "'self'");
      assertEqual(csp['style-src'].join(' '), "'self'");
    },
  },

  {
    name: 'strict-CSP dom-convert: <style> inside innerHTML/templates and document.createElement("style") convert to Constructable Stylesheets',
    async fn() {
      const files = {
        'index.html': '<!doctype html><html><body><div id="a"></div><script src="app.js"></script></body></html>',
        'app.js': [
          'var a = document.getElementById("a");',
          'a.innerHTML = "<style>.one { color: red; }</style><span class=\\"one\\">A</span>";',
          'var col = "blue";',
          'a.innerHTML = `<style>.two { color: ${col}; }</style><b class="two">B</b>`;',
          'var s = document.createElement("style");',
          's.textContent = ".three { padding: 6px; }";',
          'document.head.appendChild(s);',
          'var complex = document.createElement("style");',
          'complex.id = "keep-me";',
          'complex.textContent = ".four {}";',
          'document.head.appendChild(complex);',
        ].join('\n'),
      };
      const out = await domConvert.convertProject(files);
      const appOut = out['app.js'];

      assert(!appOut.includes('innerHTML'), 'innerHTML fully converted: ' + appOut);
      assert(!appOut.includes('var s = document.createElement("style")'),
        'self-contained createElement("style") converted to CSSStyleSheet: ' + appOut);
      assert(appOut.includes('var s = new CSSStyleSheet()'),
        'createElement("style") replaced with new CSSStyleSheet(): ' + appOut);
      assert(appOut.includes('s.replaceSync('),
        's.textContent replaced with s.replaceSync(...): ' + appOut);
      assert(appOut.includes('adoptedStyleSheets'),
        'CSSStyleSheet adopted via adoptedStyleSheets: ' + appOut);
      assert(appOut.includes('var complex = document.createElement("style")'),
        'complex <style> with .id access must remain untouched: ' + appOut);
    },
  },

  {
    name: 'external scripts conversion: offline by default, and opt-in fetchExternal vendors + DOM-converts external classic scripts and transitive ES modules',
    async fn() {
      const cdnBase = 'https://cdn.example.com';
      const mockFetch = makeMockFetch({
        [cdnBase + '/widget.js']: [
          'document.getElementById("w").innerHTML = \'<div style="color: teal"><style>.w { margin: 2px; }</style>ext</div>\';',
          'document.getElementById("w").setAttribute("style", "padding: 5px");',
          'var st = document.createElement("style");',
          'st.textContent = ".w2 { color: navy; }";',
          'document.head.appendChild(st);',
          'document.getElementById("lnk").setAttribute("onclick", "alert(1)");',
        ].join('\n'),
        [cdnBase + '/esm/entry.mjs']: [
          'import { paint } from "./dep.mjs";',
          'paint(document.getElementById("m"));',
        ].join('\n'),
        [cdnBase + '/esm/dep.mjs']: [
          'export function paint(el) {',
          '  el.innerHTML = \'<span style="font-weight: bold">M</span>\';',
          '  el.setAttribute("style", "display: block");',
          '}',
        ].join('\n'),
      });
      const files = {
        'sub/index.html': [
          '<!doctype html><html><body>',
          '<div id="w"></div><div id="m"></div><a id="lnk">x</a>',
          '<script src="' + cdnBase + '/widget.js" integrity="sha384-abc" crossorigin="anonymous"></script>',
          '<script type="module" src="' + cdnBase + '/esm/entry.mjs"></script>',
          '</body></html>',
        ].join('\n'),
      };

      // 1. Offline by default: zero fetches, external URLs left untouched.
      const offlineOut = await domConvert.convertProject(files);
      assertEqual(mockFetch.calls.length, 0, 'convertProject must be offline by default');
      assert(!Object.keys(offlineOut).some(k => k.startsWith('external/')),
        'no vendored external files when fetchExternal is not opted in');

      // 2. Opt-in fetchExternal: external classic script + transitive ES module
      //    are vendored locally, HTML <script src> rewritten to relative local path
      //    with integrity/crossorigin stripped, and ALL vendored scripts DOM-converted!
      const fastAccept = new Set(DEFAULT_ACCEPT);
      fastAccept.add('smt-skipped');
      const out = await domConvert.convertProject(files, {
        fetchExternal: { fetch: mockFetch },
        accept: fastAccept,
      });
      assertEqual(mockFetch.calls.length, 3, 'fetched widget.js, entry.mjs, and transitive dep.mjs');

      const htmlOut = out['sub/index.html'];
      assert(htmlOut.includes('src="../external/cdn.example.com/widget.js"'),
        'subdirectory HTML rewrites external classic script to ../external/...: ' + htmlOut);
      assert(!htmlOut.includes('integrity='), 'stale SRI integrity attribute stripped: ' + htmlOut);
      assert(!htmlOut.includes('crossorigin='), 'stale crossorigin attribute stripped: ' + htmlOut);
      assert(htmlOut.includes('src="../external/cdn.example.com/esm/entry.mjs"'),
        'subdirectory HTML rewrites external ES module to ../external/...: ' + htmlOut);

      const widgetOut = out['external/cdn.example.com/widget.js'];
      assert(widgetOut, 'widget.js vendored locally');
      assert(!widgetOut.includes('innerHTML'), 'external widget.js innerHTML was converted: ' + widgetOut);
      assert(!widgetOut.includes('setAttribute("style"'), 'external widget.js setAttribute("style") was converted: ' + widgetOut);
      assert(widgetOut.includes('new CSSStyleSheet()'), 'external widget.js <style> converted to CSSStyleSheet: ' + widgetOut);
      assert(widgetOut.includes('[blocked: unsafe setAttribute event handler]'),
        'external widget.js setAttribute("onclick") was blocked: ' + widgetOut);

      const entryOut = out['external/cdn.example.com/esm/entry.mjs'];
      assert(entryOut && entryOut.includes('"./dep.mjs"'),
        'external ES module import rewritten to local relative path: ' + entryOut);

      const depOut = out['external/cdn.example.com/esm/dep.mjs'];
      assert(depOut, 'transitive ES module dep.mjs vendored locally');
      assert(!depOut.includes('innerHTML'), 'transitive dep.mjs innerHTML was converted: ' + depOut);
      assert(!depOut.includes('setAttribute("style"'), 'transitive dep.mjs setAttribute("style") was converted: ' + depOut);

      // Resulting converted project derives a strict self-only CSP!
      const merged = Object.assign({}, files, out);
      const csp = await cspDerive.derive(merged, { accept: fastAccept });
      assertEqual(csp['script-src'].join(' '), "'self'", 'strict self-only script-src after vendoring: ' + JSON.stringify(csp['script-src']));
      assertEqual(csp['style-src'].join(' '), "'self'", 'strict self-only style-src after conversion: ' + JSON.stringify(csp['style-src']));
      assertEqual(csp['report-unsafe-inline'], false, 'no unsafe-inline required after conversion');
    },
  },

  {
    name: 'external scripts conversion: convertProject reuses pre-fetched external scripts from options.trace without re-fetching',
    async fn() {
      const cdnUrl = 'https://cdn.example.com/pre.js';
      const mockFetch = makeMockFetch({
        [cdnUrl]: 'document.getElementById("out").innerHTML = "<b style=\\"color:red\\">Pre</b>";',
      });
      const files = {
        'index.html': '<!doctype html><html><body><div id="out"></div><script src="' + cdnUrl + '"></script></body></html>',
      };
      const fastAccept = new Set(DEFAULT_ACCEPT);
      fastAccept.add('smt-skipped');
      const trace = await analyze(files, {
        fetchExternal: { fetch: mockFetch },
        accept: fastAccept,
      });
      assertEqual(mockFetch.calls.length, 1, 'analyze fetched once');

      // Pass ONLY `trace` (no fetchExternal) to convertProject — must reuse pre-fetched script!
      const out = await domConvert.convertProject(files, { trace, accept: fastAccept });
      assertEqual(mockFetch.calls.length, 1, 'convertProject reused pre-fetched trace source without extra fetch');
      assert(out['index.html'] && out['index.html'].includes('src="external/cdn.example.com/pre.js"'),
        'HTML rewritten to vendored local path: ' + out['index.html']);
      const preOut = out['external/cdn.example.com/pre.js'];
      assert(preOut && !preOut.includes('innerHTML') && preOut.includes('style.setProperty("color", "red")'),
        'pre-fetched external script converted cleanly: ' + preOut);
    },
  },

  {
    name: 'type-driven (not name-matched): aliased Document/tag/attr variables convert while shadowed plain `document` object is left untouched',
    async fn() {
      const files = {
        'index.html': '<!doctype html><html><body><div id="b"></div><script src="app.js"></script></body></html>',
        'app.js': [
          // 1. Aliased Document, variable tag name, aliased head, variable attr name — ZERO literal 'document'/'style' names at the call sites!
          'var d = document;',
          'var tag = "style";',
          'var s = d.createElement(tag);',
          's.appendChild(d.createTextNode(".aliased { color: green; }"));',
          'var h = d.head;',
          'h.appendChild(s);',
          'var attrName = "style";',
          'var box = d.getElementById("b");',
          'box.setAttribute(attrName, "color: purple");',
          // 2. Shadowed plain JS object named `document` — MUST NOT be rewritten!
          '(function () {',
          '  var document = {',
          '    createElement: function () { return { textContent: "" }; },',
          '    head: { appendChild: function () {} },',
          '  };',
          '  var fakeStyle = document.createElement("style");',
          '  fakeStyle.textContent = "plain-obj-data";',
          '  document.head.appendChild(fakeStyle);',
          '})();',
        ].join('\n'),
      };
      const out = await domConvert.convertProject(files);
      const appOut = out['app.js'];

      assert(appOut.includes('var s = new CSSStyleSheet()'),
        'aliased d.createElement(tag) must convert via TypeDB HTMLStyleElement: ' + appOut);
      assert(appOut.includes('s.replaceSync(String(".aliased { color: green; }"))'),
        'aliased d.createTextNode(...) must convert via TypeDB dom-text-create: ' + appOut);
      assert(appOut.includes('adoptedStyleSheets'),
        'aliased h.appendChild(s) must adopt CSSStyleSheet: ' + appOut);
      assert(!appOut.includes('box.setAttribute(attrName'),
        'variable attrName="style" on Element.setAttribute must convert via TypeDB: ' + appOut);
      assert(appOut.includes('__e.style.setProperty("color","purple")'),
        'box.setAttribute(attrName, ...) rewritten to setProperty: ' + appOut);
      assert(appOut.includes('var fakeStyle = document.createElement("style")') &&
             appOut.includes('fakeStyle.textContent = "plain-obj-data"'),
        'shadowed plain JS `document` must NOT be corrupted by name matching: ' + appOut);
    },
  },

  {
    name: 'type system P1+P2: canonical types, TypeDB JS builtins, and first-class BOUND_METHOD / KEY_LIST lattice kinds',
    async fn() {
      // Canonical normalization: Bool -> Boolean, Int -> Number
      assertEqual(D.opaque([], 'Bool').typeName, 'Boolean');
      assertEqual(D.opaque([], 'Int').typeName, 'Number');
      assertEqual(D.opaque([], 'boolean').typeName, 'Boolean');
      assertEqual(D.opaque([], 'string').typeName, 'String');

      // First-class BOUND_METHOD and KEY_LIST lattice laws
      const bm1 = D.boundMethod('Object', 'toString');
      const bm2 = D.boundMethod('Object', 'toString');
      const bm3 = D.boundMethod('Array', 'slice');
      assertEqual(bm1.kind, D.V.BOUND_METHOD);
      assertEqual(bm1.typeName, 'Function');
      assertEqual(D.truthiness(bm1), true);
      assertEqual(D.leq(bm1, bm2), true);
      assertEqual(D.leq(bm1, bm3), false);
      assertEqual(D.join(bm1, bm2).kind, D.V.BOUND_METHOD);
      assertEqual(D.join(bm1, bm3).kind, D.V.DISJUNCT);

      const kl1 = D.keyList(['a', 'b'], false);
      const kl2 = D.keyList(['a', 'b'], false);
      const kl3 = D.keyList(['c'], false);
      assertEqual(kl1.kind, D.V.KEY_LIST);
      assertEqual(D.leq(kl1, kl2), true);
      assertEqual(D.leq(kl1, D.opaque([], 'Array')), true);
      assertEqual(D.join(kl1, kl3).kind, D.V.OPAQUE);
      assertEqual(D.join(kl1, kl3).typeName, 'Array');

      // TypeDB JS builtins resolve without opaque-call assumptions and with exact typeof
      const code = [
        'var tMath = typeof Math;',
        'var tJson = typeof JSON;',
        'var tRefl = typeof Reflect;',
        'var tObj = typeof Object;',
        'var tArr = typeof Array;',
        'var tStr = typeof String;',
        'var m1 = ({}).toString;',
        'var m2 = Array.isArray;',
      ].join('\n');
      const tr = await analyze(code);
      const opaques = tr.assumptions.filter(a => a.reason === 'opaque-call');
      assertEqual(opaques.length, 0, 'standard JS globals must resolve in TypeDB without opaque-call: ' + JSON.stringify(opaques));
      assertEqual(tr.mayBe.tMath.value, 'object', 'typeof Math === "object"');
      assertEqual(tr.mayBe.tJson.value, 'object', 'typeof JSON === "object"');
      assertEqual(tr.mayBe.tRefl.value, 'object', 'typeof Reflect === "object"');
      assertEqual(tr.mayBe.tObj.value, 'function', 'typeof Object === "function"');
      assertEqual(tr.mayBe.tArr.value, 'function', 'typeof Array === "function"');
      assertEqual(tr.mayBe.tStr.value, 'function', 'typeof String === "function"');
      assertEqual(tr.mayBe.m1.kind, D.V.BOUND_METHOD, '({}).toString is first-class BOUND_METHOD');
      assertEqual(tr.mayBe.m2.kind, D.V.BOUND_METHOD, 'Array.isArray is first-class BOUND_METHOD');
    },
  },

  {
    name: 'type system P3: real heap cell.proto chains (Object.create live mutations, Object.create(null), Object.setPrototypeOf, Ctor.prototype)',
    async fn() {
      // 1. Live Object.create(proto) link + hasOwn vs `in` + getPrototypeOf
      const t1 = await analyze([
        'var proto = { inherited: "ok" };',
        'var child = Object.create(proto);',
        'proto.late = location.hash;',
        'var hasOwnLate = Object.hasOwn(child, "late");',
        'var inLate = "late" in child;',
        'var sameProto = Object.getPrototypeOf(child) === proto;',
        'eval(child.late);',
      ].join('\n'));
      assertEqual(t1.mayBe.hasOwnLate.value, false, 'inherited property is NOT an own property');
      assertEqual(t1.mayBe.inLate.value, true, 'inherited property IS found by `in`');
      assertEqual(t1.taintFlows.length, 1, 'live mutation on proto flows through cell.proto to child.late -> eval');

      // 2. Object.create(null) has null prototype (no Object.prototype inheritance)
      const t2 = await analyze([
        'var dict = Object.create(null);',
        'var p = Object.getPrototypeOf(dict);',
        'var ts = dict.toString;',
        'var hasTs = "toString" in dict;',
      ].join('\n'));
      assertEqual(t2.mayBe.p.value, null, 'Object.getPrototypeOf(Object.create(null)) === null');
      assertEqual(t2.mayBe.ts.value, undefined, 'Object.create(null).toString === undefined');
      assertEqual(t2.mayBe.hasTs.value, false, '"toString" in Object.create(null) === false');

      // 3. Object.setPrototypeOf updates cell.proto live
      const t3 = await analyze([
        'var base = { secret: location.hash };',
        'var o = {};',
        'Object.setPrototypeOf(o, base);',
        'eval(o.secret);',
      ].join('\n'));
      assertEqual(t3.taintFlows.length, 1, 'Object.setPrototypeOf propagates taint through live cell.proto');

      // 4. User constructor Ctor.prototype inheritance via cell.proto
      const t4 = await analyze([
        'function Widget() {}',
        'Widget.prototype.render = function (html) { document.body.innerHTML = html; };',
        'var w = new Widget();',
        'w.render(location.hash);',
      ].join('\n'));
      assertEqual(t4.taintFlows.length, 1, 'new Widget().render() resolves via Widget.prototype cell.proto');
    },
  },

  {
    name: 'type system P4: TypeDB subtype leq and typeLUB widening collapse multi-subtype DOM loops to HTMLElement',
    async fn() {
      // Subtype ordering in leq(a, b, db)
      assertEqual(D.leq(D.opaque([], 'HTMLAnchorElement'), D.opaque([], 'HTMLElement'), defaultTypeDB), true);
      assertEqual(D.leq(D.opaque([], 'HTMLAnchorElement'), D.opaque([], 'Element'), defaultTypeDB), true);
      assertEqual(D.leq(D.opaque([], 'HTMLElement'), D.opaque([], 'HTMLAnchorElement'), defaultTypeDB), false);

      // Direct subtype widening collapses to supertype
      const wDirect = D.widen(D.opaque([], 'HTMLAnchorElement'), D.opaque([], 'HTMLElement'), defaultTypeDB);
      assertEqual(wDirect.kind, D.V.OPAQUE);
      assertEqual(wDirect.typeName, 'HTMLElement');

      // 3+ distinct subtypes growing in a loop widen to their TypeDB LUB (HTMLElement)
      const prev = D.disjunct([D.opaque([], 'HTMLAnchorElement'), D.opaque([], 'HTMLIFrameElement')]);
      const next = D.opaque([], 'HTMLScriptElement');
      const wLub = D.widen(prev, next, defaultTypeDB);
      assertEqual(wLub.kind, D.V.OPAQUE, '3+ distinct DOM subtypes widen to single LUB Opaque');
      assertEqual(wLub.typeName, 'HTMLElement', 'LUB of Anchor|IFrame|Script is HTMLElement');

      // End-to-end loop: creating multiple tag types still retains HTMLElement so innerHTML sink fires
      const tr = await analyze([
        'var tags = ["a", "iframe", "script", "form"];',
        'var el = document.createElement("a");',
        'for (var i = 0; i < tags.length; i++) {',
        '  el = document.createElement(tags[i]);',
        '}',
        'el.innerHTML = location.hash;',
      ].join('\n'));
      assert(tr.taintFlows.length >= 1, 'widened loop element retains HTMLElement type and catches innerHTML sink');
    },
  },

  {
    name: 'type system P5: uncalled-function TypeDB pass resolves aliased DOM and rejects shadowed plain objects inside uncalled helpers',
    async fn() {
      const files = {
        'index.html': '<!doctype html><html><body><div id="x"></div><script src="app.js"></script></body></html>',
        'app.js': [
          'var topDoc = document;',
          'function uncalledAliasedStyle() {',
          '  var tag = "style";',
          '  var st = topDoc.createElement(tag);',
          '  st.textContent = ".u { color: red; }";',
          '  topDoc.head.appendChild(st);',
          '}',
          'function uncalledShadowedDoc() {',
          '  var document = {',
          '    createElement: function () { return { textContent: "" }; },',
          '    head: { appendChild: function () {} },',
          '  };',
          '  var fake = document.createElement("style");',
          '  fake.textContent = "not-css";',
          '  document.head.appendChild(fake);',
          '  var plain = { setAttribute: function () {} };',
          '  plain.setAttribute("style", "keep");',
          '}',
        ].join('\n'),
      };
      // Default analyze() must still produce 0 taint flows / 0 reachable calls for uncalled helpers
      const tr = await analyze(files);
      assertEqual(tr.taintFlows.length, 0, 'uncalled functions must not produce reachable taint flows');

      // dom-convert uses includeUncalledFunctions: true so TypeDB resolves BOTH helpers accurately
      const out = await domConvert.convertProject(files);
      const appOut = out['app.js'];
      assert(appOut.includes('var st = new CSSStyleSheet()'),
        'uncalled helper with aliased topDoc.createElement(tag) converted via TypeDB: ' + appOut);
      assert(appOut.includes('var fake = document.createElement("style")'),
        'uncalled helper with shadowed plain `document` left untouched: ' + appOut);
      assert(appOut.includes('plain.setAttribute("style", "keep")'),
        'uncalled helper with plain non-DOM setAttribute left untouched: ' + appOut);
    },
  },

  {
    name: 'general engine: hoisted constructor fnCell and persisted lexical envCellId for escaped closures',
    async fn() {
      // 1. Pre-declaration reference to hoisted constructor + post-declaration .prototype +
      //    escaped UMD export closure reading a later-assigned binding (`api.Req = Req`).
      const lib = [
        '(function (g) {',
        '  var api = {};',
        '  api = function (m, u) { return new api.Req(m, u); };',
        '  api.Req = Req;',
        '  function Req(m, u) { this.m = m; this.u = u; }',
        '  Req.prototype.send = function () {',
        '    var x = new g.XMLHttpRequest();',
        '    x.open(this.m, this.u);',
        '    x.send(null);',
        '  };',
        '  g.myClient = api;',
        '})(window);',
      ].join('\n');
      const files = {
        'index.html': '<!doctype html><html><body><script src="https://cdn.example.com/client.js"></script><script>myClient("POST", "https://api.example.com/v1?q=" + encodeURIComponent(location.hash.slice(1))).send();</script></body></html>',
      };
      const fastAccept = new Set(DEFAULT_ACCEPT);
      fastAccept.add('smt-skipped');
      const mockFetch = makeMockFetch({ 'https://cdn.example.com/client.js': lib });
      const tr = await analyze(files, { accept: fastAccept, fetchExternal: { fetch: mockFetch } });
      const fetches = await fetchTrace.trace(files, { trace: tr, accept: fastAccept });
      assertEqual(fetches.length, 1, 'hoisted constructor + escaped envCell traces XHR');
      assertEqual(fetches[0].method, 'POST');
      assert(fetches[0].urlPattern && fetches[0].urlPattern.includes('https://api.example.com/v1?q=<*>'),
        'URL pattern preserved: ' + fetches[0].urlPattern);
      assert(fetches[0].queryKeys.includes('q'), 'query key q extracted');

      // 2. Escaped event callback reading an outer local assigned AFTER callback registration.
      const tr2 = await analyze([
        'function wire() {',
        '  var btn = document.getElementById("go");',
        '  var out = document.getElementById("out");',
        '  var payload;',
        '  btn.addEventListener("click", function () { out.innerHTML = payload; });',
        '  payload = location.hash;',
        '}',
        'wire();',
      ].join('\n'));
      assert(tr2.taintFlows.length >= 1,
        'escaped callback observes post-registration outer binding via persisted envCellId');
    },
  },

  {
    name: 'general engine: URLSearchParams stringification, Array.join strPattern, and Concrete+Disjunct distribution',
    async fn() {
      const files = {
        'app.js': [
          'var q = location.hash.slice(1);',
          'var sp = new URLSearchParams({ q: q });',
          'fetch("https://api.example.com/search?" + sp);',
          'var parts = [];',
          'parts.push(encodeURI("k") + "=" + encodeURIComponent(q));',
          'fetch("https://cdn.example.org/items?" + parts.join("&"));',
        ].join('\n'),
      };
      const tr = await analyze(files);
      const fetches = await fetchTrace.trace(files, { trace: tr });
      assertEqual(fetches.length, 2, 'two fetch sites traced');
      assert(fetches[0].urlPattern && fetches[0].urlPattern.includes('https://api.example.com/search?q=<*>'),
        'URLSearchParams `+` preserves static query prefix: ' + fetches[0].urlPattern);
      assert(fetches[0].queryKeys.includes('q'), 'URLSearchParams query key q preserved');
      assert(fetches[0].urlLabels.includes('url'), 'URLSearchParams preserves taint label');
      assert(fetches[1].urlPattern && fetches[1].urlPattern.includes('https://cdn.example.org/items?k=<*>'),
        'Array.join preserves strPattern prefix: ' + fetches[1].urlPattern);
      assert(fetches[1].queryKeys.includes('k'), 'Array.join query key k preserved');
      const csp = await cspDerive.derive(files, { trace: tr });
      assert(csp['connect-src'].includes('https://api.example.com') &&
             csp['connect-src'].includes('https://cdn.example.org') &&
             !csp['connect-src'].includes('*'),
        'tight connect-src derived from URLSearchParams and Array.join: ' + JSON.stringify(csp['connect-src']));
    },
  },

  {
    name: 'general engine: Object.getOwnPropertyNames/Descriptors, builtin prototype identity, getPrototypeOf(null) throw, and Symbol key isolation',
    async fn() {
      const tr = await analyze([
        'function Foo() {}',
        'Foo.prototype.m = function () { return 42; };',
        'var plainIsObjProto = Object.getPrototypeOf({}) === Object.prototype;',
        'var fooIsObjProto = Object.getPrototypeOf(new Foo()) === Object.prototype;',
        'var src = { a: 1, b: 2 };',
        'var names = Object.getOwnPropertyNames(src);',
        'var descs = Object.getOwnPropertyDescriptors(src);',
        'var descVal = descs.a.value;',
        'var obj = { a: "safe" };',
        'obj[Symbol.toStringTag] = location.hash;',
        'var ks = Object.keys(obj);',
        'var hasSymKeyInKeys = ks.length;',
        'var caught = false;',
        'var afterNullProto = "untouched";',
        'try {',
        '  Object.getPrototypeOf(null);',
        '  afterNullProto = "reached";',
        '} catch (e) {',
        '  caught = true;',
        '}',
      ].join('\n'));
      assertEqual(tr.mayBe.plainIsObjProto.value, true, 'Object.getPrototypeOf({}) === Object.prototype');
      assertEqual(tr.mayBe.fooIsObjProto.value, false, 'Object.getPrototypeOf(new Foo()) !== Object.prototype');
      assertEqual(tr.mayBe.descVal.value, 1, 'Object.getOwnPropertyDescriptors(src).a.value === 1');
      assertEqual(tr.mayBe.hasSymKeyInKeys.value, 1, 'Symbol keys are excluded from Object.keys');
      assertEqual(tr.mayBe.afterNullProto.value, 'untouched', 'Object.getPrototypeOf(null) throws and halts block');
    },
  },

  {
    name: 'general engine: discriminated-union narrowing, x != null narrowing, and Disjunct truthiness filtering',
    async fn() {
      // 1. Discriminated union: `c.type === "normal"` narrows away the tainted `{ type: "throw" }` arm.
      const trSafe = await analyze([
        'var c = Math.random() > 0.5 ? { type: "normal", arg: "ok" } : { type: "throw", arg: location.hash };',
        'if (c.type === "normal") {',
        '  document.body.innerHTML = c.arg;',
        '}',
      ].join('\n'));
      assertEqual(trSafe.taintFlows.length, 0,
        'discriminated union narrowing proves c.arg is untainted when c.type === "normal"');

      const trUnsafe = await analyze([
        'var c = Math.random() > 0.5 ? { type: "normal", arg: "ok" } : { type: "throw", arg: location.hash };',
        'if (c.type === "throw") {',
        '  document.body.innerHTML = c.arg;',
        '}',
      ].join('\n'));
      assertEqual(trUnsafe.taintFlows.length, 1,
        'discriminated union preserves tainted arm when c.type === "throw"');

      // 2. `x != null` excludes both null and undefined; `if (s)` strips empty string.
      const trNarrow = await analyze([
        'var v = Math.random() > 0.5 ? "hello" : null;',
        'var nonNull = "";',
        'if (v != null) { nonNull = v; }',
        'var q = Math.random() > 0.5 ? "q=" + encodeURIComponent(location.hash.slice(1)) : "";',
        'if (q) { fetch("https://api.example.com/x?" + q); }',
      ].join('\n'));
      assertEqual(trNarrow.mayBe.nonNull.kind === D.V.ONE_OF || trNarrow.mayBe.nonNull.kind === D.V.CONCRETE, true);
      const fetches = await fetchTrace.trace(null, { trace: trNarrow });
      assertEqual(fetches.length, 1);
      assert(fetches[0].urlPattern && fetches[0].urlPattern.includes('https://api.example.com/x?q=<*>'),
        'Disjunct truthiness strips "" before fetch: ' + fetches[0].urlPattern);
      assert(fetches[0].queryKeys.includes('q'), 'query key q survives Disjunct truthiness filtering');
    },
  },

  {
    name: 'general engine: multi-call Promise+interceptor+prototype-descriptor HTTP wrapper stays disjoint across top-level calls',
    async fn() {
      // Exercises the exact general JS mechanisms used by axios/redaxios/wretch/superagent:
      // UMD export, Object.getOwnPropertyDescriptors prototype copy, Promise.resolve().then
      // interceptor chain, array count-down loop, and two independent top-level calls
      // (`http.get(...)` vs `http.post(...)`) flowing through a shared deep `_request` helper.
      const lib = [
        '(function (g) {',
        '  function Http(defaults) { this.defaults = defaults; this.interceptors = []; }',
        '  Http.prototype.request = function (cfg) {',
        '    var chain = [dispatch, undefined];',
        '    var p = Promise.resolve(cfg);',
        '    for (var i = 0; i < chain.length; i += 2) {',
        '      p = p.then(chain[i], chain[i + 1]);',
        '    }',
        '    return p;',
        '  };',
        '  function dispatch(cfg) {',
        '    var x = new g.XMLHttpRequest();',
        '    x.open((cfg.method || "get").toUpperCase(), cfg.url, true);',
        '    x.send(cfg.data || null);',
        '  }',
        '  ["get", "post", "put", "delete"].forEach(function (m) {',
        '    Http.prototype[m] = function (url, data) {',
        '      return this.request({ method: m, url: url, data: data });',
        '    };',
        '  });',
        '  function create(def) {',
        '    var inst = new Http(def);',
        '    var fn = Http.prototype.request.bind(inst);',
        '    var descs = Object.getOwnPropertyDescriptors(Http.prototype);',
        '    var names = Object.getOwnPropertyNames(descs);',
        '    for (var i = names.length - 1; i >= 0; i--) {',
        '      var k = names[i];',
        '      if (k !== "constructor" && typeof descs[k].value === "function") {',
        '        fn[k] = descs[k].value.bind(inst);',
        '      }',
        '    }',
        '    return fn;',
        '  }',
        '  g.http = create({});',
        '})(window);',
      ].join('\n');
      const files = {
        'index.html': [
          '<!doctype html><html><body>',
          '<script src="https://cdn.example.com/http.js"></script>',
          '<script>',
          '  http.get("https://api.example.com/search?q=" + encodeURIComponent(location.hash.slice(1)));',
          '  http.post("https://cdn.example.org/items.json", { ok: true });',
          '</script>',
          '</body></html>',
        ].join('\n'),
      };
      const fastAccept = new Set(DEFAULT_ACCEPT);
      fastAccept.add('smt-skipped');
      const mockFetch = makeMockFetch({ 'https://cdn.example.com/http.js': lib });
      const tr = await analyze(files, { accept: fastAccept, fetchExternal: { fetch: mockFetch } });
      const fetches = await fetchTrace.trace(files, { trace: tr, accept: fastAccept });
      const xhrs = fetches.filter(f => f.api === 'XMLHttpRequest');
      assert(xhrs.length >= 1, 'XHR discovered through Promise interceptor + prototype descriptor library');
      assertEqual(xhrs[0].method, 'GET | POST', 'independent top-level get/post keep exact methods: ' + xhrs[0].method);
      assert(xhrs[0].urlPattern && xhrs[0].urlPattern.includes('https://api.example.com/search?q=<*>'),
        'dynamic GET urlPattern preserved: ' + xhrs[0].urlPattern);
      assert(xhrs[0].urlPattern && xhrs[0].urlPattern.includes('https://cdn.example.org/items.json'),
        'concrete POST urlPattern preserved: ' + xhrs[0].urlPattern);
      assert(xhrs[0].queryKeys.includes('q'), 'query key q extracted');
      assert(xhrs[0].urlLabels.includes('url'), 'url taint propagated through Promise chain');
      const csp = await cspDerive.derive(files, { trace: tr, accept: fastAccept });
      assert(csp['connect-src'].includes('https://api.example.com') &&
             csp['connect-src'].includes('https://cdn.example.org') &&
             !csp['connect-src'].includes('*'),
        'tight connect-src derived: ' + JSON.stringify(csp['connect-src']));
    },
  },

  {
    name: 'general engine: widen collapses growing strPatterns to common prefix/suffix and folds same-base Opaques',
    async fn() {
      const sp1 = Object.freeze(Object.assign({}, D.opaque([], 'String'), {
        strPattern: Object.freeze({ prefix: 'https://api.example.com/a', suffix: '.json' }),
      }));
      const sp2 = Object.freeze(Object.assign({}, D.opaque([], 'String'), {
        strPattern: Object.freeze({ prefix: 'https://api.example.com/b', suffix: '.json' }),
      }));
      // D.join preserves both distinct strPatterns as a Disjunct.
      const j = D.join(sp1, sp2);
      assertEqual(j.kind, D.V.DISJUNCT, 'D.join preserves distinct strPatterns');
      // D.widen collapses them to longest common prefix/suffix for finite lattice height.
      const w = D.widen(sp1, sp2);
      assertEqual(w.kind, D.V.OPAQUE, 'D.widen collapses distinct strPatterns to single Opaque');
      assertEqual(w.strPattern.prefix, 'https://api.example.com/', 'longest common prefix preserved');
      assertEqual(w.strPattern.suffix, '.json', 'longest common suffix preserved');

      // Same-base Opaque variants with growing labels fold cleanly on widen.
      const d1 = D.disjunct([D.opaque([1], null, null, Object.freeze(new Set(['network']))), D.opaque([2], 'String')]);
      const d2 = D.opaque([3], null, null, Object.freeze(new Set(['network', 'url'])));
      const wOpq = D.widen(d1, d2);
      assertEqual(wOpq.kind, D.V.OPAQUE, 'untyped Opaque absorbs typed Opaque on widen');
      assert(wOpq.labels.has('network') && wOpq.labels.has('url'), 'union of taint labels preserved on widen');
    },
  },

  {
    name: 'general engine: exact for-of closures, nested for-of Object.entries, cross-ESM forward const capture, Request+URLSearchParams+replace strPattern',
    async fn() {
      const cdnBase = 'https://cdn.example.com';
      const clientMod = [
        'const methods = ["get", "post", "put"];',
        'const mergeAll = (...args) => deepMerge({}, ...args);',
        'const deepMerge = (...args) => {',
        '  let out = {};',
        '  for (const r of args) {',
        '    if (r && typeof r === "object") {',
        '      for (let [k, v] of Object.entries(r)) { out = { ...out, [k]: v }; }',
        '    }',
        '  }',
        '  return out;',
        '};',
        'function run(url, opts) {',
        '  const m = (opts.method || "get").toUpperCase();',
        '  const f = globalThis.fetch.bind(globalThis);',
        '  let req = new Request(url, { method: m });',
        '  if (opts.searchParams) {',
        '    const qs = "?" + new URLSearchParams(opts.searchParams).toString();',
        '    const nextUrl = req.url.replace(/(?:\\?.*?)?(?=#|$)/, qs);',
        '    req = new Request(new Request(nextUrl, { method: req.method }), { method: m });',
        '  }',
        '  return f(req);',
        '}',
        'const api = (u, o) => run(u, mergeAll(o));',
        'for (const m of methods) api[m] = (u, o) => run(u, mergeAll(o, { method: m }));',
        'export default api;',
      ].join('\n');
      const mockFetch = makeMockFetch({ [cdnBase + '/client.mjs']: clientMod });
      const files = {
        'index.html': [
          '<!doctype html><html><body>',
          '<script type="module">',
          '  import api from "' + cdnBase + '/client.mjs";',
          '  api.get("https://api.example.com/search", { searchParams: { q: location.hash.slice(1) } });',
          '  api.post("https://cdn.example.org/events", { ok: true });',
          '</script>',
          '</body></html>',
        ].join('\n'),
      };
      const tr = await analyze(files, { fetchExternal: { fetch: mockFetch } });
      const fetches = await fetchTrace.trace(files, { trace: tr });
      const fetchCalls = fetches.filter(f => f.api === 'fetch');
      assert(fetchCalls.length >= 1, 'bound globalThis.fetch reached through modern ESM client');
      assertEqual(fetchCalls[0].method, 'GET | POST', 'exact for-of + nested Object.entries preserves GET | POST: ' + fetchCalls[0].method);
      assert(fetchCalls[0].urlPattern && fetchCalls[0].urlPattern.includes('https://api.example.com/search?q=<*>'),
        'URLSearchParams.toString + concrete replace(re, strPattern) preserves query key: ' + fetchCalls[0].urlPattern);
      assert(fetchCalls[0].urlPattern && fetchCalls[0].urlPattern.includes('https://cdn.example.org/events'),
        'POST concrete URL preserved: ' + fetchCalls[0].urlPattern);
      assert(fetchCalls[0].queryKeys.includes('q'), 'query key q extracted');
      assert(fetchCalls[0].urlLabels.includes('url'), 'url taint propagated');
      const csp = await cspDerive.derive(files, { trace: tr });
      assert(csp['connect-src'].includes('https://api.example.com') &&
             csp['connect-src'].includes('https://cdn.example.org') &&
             !csp['connect-src'].includes('*'),
        'tight connect-src derived: ' + JSON.stringify(csp['connect-src']));
    },
  },

  {
    name: 'general engine: minified transitive ES imports (import{...}from"/..."), arr.filter(Boolean), strPattern.startsWith, and Error.captureStackTrace',
    async fn() {
      const cdnBase = 'https://cdn.example.com';
      const queryMod = [
        'export function withQuery(base, q) {',
        '  const s = Object.keys(q).filter(k => q[k] !== void 0).map(k => k + "=" + encodeURIComponent(q[k])).filter(Boolean).join("&");',
        '  const sep = s ? (s.startsWith("?") ? "" : "?") + s : "";',
        '  return base + sep;',
        '}',
      ].join('\n');
      // Minified esbuild-style `import{withQuery as P}from"/npm/query.mjs"` (no spaces around `{...}` or `from`)
      const fetchMod = [
        'import{withQuery as P}from"/npm/query.mjs";',
        'export function req(url, opts = {}) {',
        '  const finalUrl = opts.query ? P(url, opts.query) : url;',
        '  if (Error.captureStackTrace) Error.captureStackTrace({}, req);',
        '  return fetch(finalUrl, opts);',
        '}',
      ].join('\n');
      const mockFetch = makeMockFetch({
        [cdnBase + '/fetch.mjs']: fetchMod,
        [cdnBase + '/npm/query.mjs']: queryMod,
      });
      const files = {
        'index.html': [
          '<!doctype html><html><body>',
          '<script type="module">',
          '  import{req}from"' + cdnBase + '/fetch.mjs";',
          '  req("https://api.example.com/search", { query: { q: location.hash.slice(1) } });',
          '  req("https://cdn.example.org/events", { method: "POST" });',
          '</script>',
          '</body></html>',
        ].join('\n'),
      };
      const tr = await analyze(files, { fetchExternal: { fetch: mockFetch } });
      assertEqual(mockFetch.calls.length, 2, 'fetched both fetch.mjs and minified root-relative /npm/query.mjs');
      const fetches = await fetchTrace.trace(files, { trace: tr });
      assertEqual(fetches.length, 1, 'single fetch call site traced');
      assertEqual(fetches[0].method, 'GET | POST', 'omitted method arm defaults to GET alongside POST: ' + fetches[0].method);
      assert(fetches[0].urlPattern && fetches[0].urlPattern.includes('https://api.example.com/search?q=<*>'),
        'arr.filter(Boolean) + strPattern.startsWith preserves query prefix: ' + fetches[0].urlPattern);
      assert(fetches[0].urlPattern && fetches[0].urlPattern.includes('https://cdn.example.org/events'),
        'POST URL preserved: ' + fetches[0].urlPattern);
      assert(fetches[0].queryKeys.includes('q'), 'query key q extracted');
      const csp = await cspDerive.derive(files, { trace: tr });
      assert(csp['connect-src'].includes('https://api.example.com') &&
             csp['connect-src'].includes('https://cdn.example.org') &&
             !csp['connect-src'].includes('*'),
        'tight connect-src (Error.captureStackTrace did not invoke req with opaque args): ' + JSON.stringify(csp['connect-src']));
    },
  },

  {
    name: 'general engine: Map-backed event bus isolates tainted vs constant channels without false positives',
    async fn() {
      const tr = await analyze([
        'function createBus() {',
        '  var all = new Map();',
        '  return {',
        '    on: function (type, handler) {',
        '      var handlers = all.get(type);',
        '      if (handlers) handlers.push(handler);',
        '      else all.set(type, [handler]);',
        '    },',
        '    emit: function (type, evt) {',
        '      var handlers = all.get(type);',
        '      if (handlers) handlers.slice().map(function (h) { h(evt); });',
        '    },',
        '  };',
        '}',
        'var bus = createBus();',
        'bus.on("render", function (html) { document.getElementById("a").innerHTML = html; });',
        'bus.on("safe", function (txt) { document.getElementById("b").innerHTML = txt; });',
        'bus.emit("render", location.hash.slice(1));',
        'bus.emit("safe", "<b>ok</b>");',
      ].join('\n'));
      assertEqual(tr.taintFlows.length, 1, 'exact Map channel dispatch flags only the tainted channel');
      assertEqual(tr.taintFlows[0].sink.location.line, 16, 'taint flow pinpoints line 16 ("render"), not line 17 ("safe")');
    },
  },
];

module.exports = { tests };
