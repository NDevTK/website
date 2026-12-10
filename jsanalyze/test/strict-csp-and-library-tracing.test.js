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

const { analyze, DEFAULT_ACCEPT } = require('../src/index.js');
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
      assert(appOut.includes('style.cssText ='),
        'dynamic style attr in template uses style.cssText: ' + appOut);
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
];

module.exports = { tests };
