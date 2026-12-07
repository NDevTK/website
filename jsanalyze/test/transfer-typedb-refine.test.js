// transfer-typedb-refine.test.js — Milestone 3 regression suite
//
// Covers context-scoped sanitizers, missing DOM/global sinks, TypeDB
// constructors & prototype-safety/cycle guards, transfer soundness
// fixes (BigInt, getters/setters, weak updates, on* handlers,
// short-circuit values, Array/Object/JSON/Function/Promise builtins,
// OPAQUE_CALL heap taint, async/Promise chaining, Disjunct callees,
// nested-function hijacking, callback dedup, object/array spreads,
// receiver-scoped domCellKey), and branch refinement soundness.

'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const D = require('../src/domain.js');
const TDB = require('../src/typedb.js');
const DEFAULT_DB = require('../src/default-typedb.js');

async function flowCount(code) {
  const trace = await analyze(code);
  assertEqual(trace.warnings.length, 0,
    'expected 0 warnings, got: ' + JSON.stringify(trace.warnings));
  return trace.taintFlows.length;
}

const tests = [
  // =========================================================================
  // 1. Context-scoped sanitizers & decoders
  // =========================================================================
  {
    name: 'DOMPurify.sanitize blocks innerHTML but still fires on eval and location.href',
    fn: async () => {
      assertEqual(await flowCount(
        'document.body.innerHTML = DOMPurify.sanitize(location.hash);'
      ), 0, 'DOMPurify should sanitize html sink');
      assert(await flowCount(
        'eval(DOMPurify.sanitize(location.hash));'
      ) > 0, 'DOMPurify must NOT sanitize code sink');
      assert(await flowCount(
        'location.href = DOMPurify.sanitize(location.hash);'
      ) > 0, 'DOMPurify must NOT sanitize navigation sink');
      assert(await flowCount(
        'document.body.innerHTML = DOMPurify.sanitize(location.hash) + location.hash;'
      ) > 0, 'concatenating raw taint must drop sanitizedFor');
    },
  },
  {
    name: 'encodeURIComponent/encodeURI/btoa context-scoped sanitization',
    fn: async () => {
      assertEqual(await flowCount(
        'document.body.innerHTML = "safe-" + encodeURIComponent(location.hash);'
      ), 0, 'encodeURIComponent should sanitize html sink');
      assert(await flowCount(
        'eval(encodeURIComponent(location.hash));'
      ) > 0, 'encodeURIComponent must NOT sanitize eval');
      assert(await flowCount(
        'location.href = encodeURI(location.hash);'
      ) > 0, 'encodeURI must NOT sanitize javascript: navigation');
      assert(await flowCount(
        'var f = document.createElement("iframe"); f.src = "data:text/html;base64," + btoa(location.hash);'
      ) > 0, 'btoa must NOT sanitize iframe.src url sink');
    },
  },
  {
    name: 'decoders undo sanitization and do not taint clean literals',
    fn: async () => {
      assert(await flowCount(
        'document.body.innerHTML = decodeURIComponent(encodeURIComponent(location.hash));'
      ) > 0, 'decodeURIComponent(encodeURIComponent(h)) must fire on innerHTML');
      assertEqual(await flowCount(
        'document.body.innerHTML = atob("aGVsbG8=");'
      ), 0, 'atob on clean literal must produce 0 flows');
      assertEqual(await flowCount(
        'document.body.innerHTML = decodeURIComponent("hello");'
      ), 0, 'decodeURIComponent on clean literal must produce 0 flows');
      assertEqual(await flowCount(
        'document.body.innerHTML = navigator.name;'
      ), 0, 'navigator.name is NOT window.name');
    },
  },
  {
    name: 'String.concat/replace/padStart preserve argument taint and intersect sanitizedFor',
    fn: async () => {
      assert(await flowCount(
        'document.body.innerHTML = "a".concat(location.hash);'
      ) > 0, 'String.concat arg taint');
      assert(await flowCount(
        'document.body.innerHTML = "x".replace("x", location.hash);'
      ) > 0, 'String.replace arg taint');
      assert(await flowCount(
        'document.body.innerHTML = encodeURIComponent(location.hash).replace("a", location.hash);'
      ) > 0, 'String.replace with raw taint drops sanitizedFor');
      assertEqual(await flowCount(
        'document.body.innerHTML = "safe-".concat(encodeURIComponent(location.hash));'
      ), 0, 'clean.concat(sanitized) preserves sanitizedFor');
    },
  },

  // =========================================================================
  // 2. Missing DOM & global sinks
  // =========================================================================
  {
    name: 'setAttribute conditional sinks (onclick, href, src, srcdoc, OneOf)',
    fn: async () => {
      assert(await flowCount(
        'document.body.setAttribute("onclick", location.hash);'
      ) > 0, 'setAttribute onclick');
      assert(await flowCount(
        'var a = document.createElement("a"); a.setAttribute("href", location.hash);'
      ) > 0, 'setAttribute href');
      assert(await flowCount(
        'var s = document.createElement("script"); s.setAttribute("src", location.hash);'
      ) > 0, 'setAttribute src');
      assert(await flowCount(
        'var f = document.createElement("iframe"); f.setAttribute("srcdoc", location.hash);'
      ) > 0, 'setAttribute srcdoc');
      assertEqual(await flowCount(
        'document.body.setAttribute("data-safe", location.hash);'
      ), 0, 'setAttribute data-safe is not a sink');
      assert(await flowCount(
        'var attr = window.cond ? "href" : "title"; document.body.setAttribute(attr, location.hash);'
      ) > 0, 'setAttribute OneOf attr name');
    },
  },
  {
    name: 'variadic and constructor sinks: new Function, new Worker, document.write multi-arg',
    fn: async () => {
      assert(await flowCount(
        'new Function("a", "b", location.hash);'
      ) > 0, 'new Function restSink');
      assert(await flowCount(
        'new Worker(location.hash);'
      ) > 0, 'new Worker url sink');
      assert(await flowCount(
        'document.write("<div>", location.hash, "</div>");'
      ) > 0, 'document.write restSink arg1');
    },
  },
  {
    name: 'navigation & global sinks: window.location, document.location, bare location, window.eval',
    fn: async () => {
      assert(await flowCount('window.location = location.hash;') > 0, 'window.location = h');
      assert(await flowCount('document.location = location.hash;') > 0, 'document.location = h');
      assert(await flowCount('location = location.hash;') > 0, 'bare location = h');
      assert(await flowCount('window.eval(location.hash);') > 0, 'window.eval(h)');
    },
  },
  {
    name: 'case-insensitive createElement, Range, setHTMLUnsafe, parseHTMLUnsafe, DOMParser, serviceWorker',
    fn: async () => {
      assert(await flowCount(
        'var s = document.createElement("SCRIPT"); s.src = location.hash;'
      ) > 0, 'createElement("SCRIPT").src');
      assert(await flowCount(
        'document.createRange().createContextualFragment(location.hash);'
      ) > 0, 'Range.createContextualFragment');
      assert(await flowCount(
        'document.body.setHTMLUnsafe(location.hash);'
      ) > 0, 'Element.setHTMLUnsafe');
      assert(await flowCount(
        'Document.parseHTMLUnsafe ? document.parseHTMLUnsafe(location.hash) : document.parseHTMLUnsafe(location.hash);'
      ) > 0, 'Document.parseHTMLUnsafe');
      assert(await flowCount(
        'new DOMParser().parseFromString(location.hash, "text/html");'
      ) > 0, 'DOMParser.parseFromString');
      assert(await flowCount(
        'navigator.serviceWorker.register(location.hash);'
      ) > 0, 'navigator.serviceWorker.register');
    },
  },
  {
    name: 'computed property & aliased sink access: bracket innerHTML/cookie/eval, var e = eval, (0, eval)',
    fn: async () => {
      assert(await flowCount(
        'document.body["innerHTML"] = location.hash;'
      ) > 0, 'bracket innerHTML');
      assert(await flowCount(
        'document.body.innerHTML = document["cookie"];'
      ) > 0, 'bracket document["cookie"]');
      assert(await flowCount(
        'window["eval"](location.hash);'
      ) > 0, 'window["eval"](h)');
      assert(await flowCount(
        'var e = eval; e(location.hash);'
      ) > 0, 'var e = eval; e(h)');
      assert(await flowCount(
        '(0, eval)(location.hash);'
      ) > 0, '(0, eval)(h)');
      assert(await flowCount(
        'var w = document.write; w(location.hash);'
      ) > 0, 'var w = document.write; w(h)');
    },
  },

  // =========================================================================
  // 3. TypeDB constructors & prototype/cycle safety
  // =========================================================================
  {
    name: 'TypeDB constructors: new URL, new XMLHttpRequest, new FileReader, new URLSearchParams',
    fn: async () => {
      assert(await flowCount(
        'var u = new URL(location.href); document.body.innerHTML = u.hash;'
      ) > 0, 'new URL().hash');
      assert(await flowCount(
        'var xhr = new XMLHttpRequest(); xhr.onload = function() { document.body.innerHTML = xhr.responseText; };'
      ) > 0, 'new XMLHttpRequest().responseText in onload');
      assert(await flowCount(
        'var fr = new FileReader(); fr.onload = function() { document.body.innerHTML = fr.result; };'
      ) > 0, 'new FileReader().result in onload');
      assert(await flowCount(
        'var p = new URLSearchParams(location.search); document.body.innerHTML = p.get("q");'
      ) > 0, 'new URLSearchParams().get');
    },
  },
  {
    name: 'typedb.js prototype-key safety and extends cycle termination',
    fn: () => {
      assertEqual(TDB.lookupProp(DEFAULT_DB, 'HTMLElement', 'toString'), null);
      assertEqual(TDB.lookupMethod(DEFAULT_DB, 'HTMLElement', 'constructor'), null);
      assertEqual(TDB.classifySinkViaDB(DEFAULT_DB, 'HTMLElement', 'toString'), null);
      assertEqual(TDB.classifyAttrSinkViaDB(DEFAULT_DB, 'toString'), null);
      assertEqual(TDB.propIsEverASink(DEFAULT_DB, 'constructor'), false);
      assertEqual(TDB.isSanitizerCallViaDB(DEFAULT_DB, 'toString'), false);

      // Cyclic `extends` chain must terminate cleanly without hanging.
      const cyclicDB = {
        types: {
          A: { extends: 'B', props: { x: { readType: 'String' } } },
          B: { extends: 'A', props: {} },
        },
        roots: {},
      };
      assertEqual(TDB.lookupProp(cyclicDB, 'B', 'x').readType, 'String');
      assertEqual(TDB.lookupProp(cyclicDB, 'A', 'missing'), null);
      assertEqual(TDB.lookupMethod(cyclicDB, 'A', 'missing'), null);
      const lub = TDB.typeLUB(cyclicDB, 'A', 'B');
      assert(lub === 'A' || lub === 'B', 'cyclic typeLUB must terminate and return a cycle member');
    },
  },

  // =========================================================================
  // 4. Transfer soundness & core JS builtin models
  // =========================================================================
  {
    name: 'unary + on BigInt does not crash and unary + on taint preserves labels',
    fn: async () => {
      assertEqual(await flowCount('var x = +1n;'), 0, '+1n must not throw/warn');
      assert(await flowCount('document.body.innerHTML = +location.hash;') > 0,
        'unary + preserves taint labels');
    },
  },
  {
    name: 'setter does not shadow itself on subsequent writes',
    fn: async () => {
      const code = `
        var obj = {
          set html(v) { document.body.innerHTML = v; }
        };
        obj.html = "safe";
        obj.html = location.hash;
      `;
      assert(await flowCount(code) > 0, '2nd write through setter must still fire sink');
    },
  },
  {
    name: 'weak updates on Disjunct aliases preserve taint from earlier writes',
    fn: async () => {
      const code = `
        var a = { x: location.hash };
        var b = { x: "clean" };
        var p = window.cond ? a : b;
        p.x = "safe";
        document.body.innerHTML = a.x;
      `;
      assert(await flowCount(code) > 0, 'weak update through alias p must not kill a.x taint');
    },
  },
  {
    name: 'on* event handler assignment (window.onmessage and bare onmessage)',
    fn: async () => {
      assert(await flowCount(
        'window.onmessage = function(e) { document.body.innerHTML = e.data; };'
      ) > 0, 'window.onmessage');
      assert(await flowCount(
        'onmessage = function(e) { document.body.innerHTML = e.data; };'
      ) > 0, 'bare onmessage');
    },
  },
  {
    name: 'short-circuit || / && / ?? preserve operand values and DOM types',
    fn: async () => {
      assert(await flowCount(
        'var o = null || { html: location.hash }; document.body.innerHTML = o.html;'
      ) > 0, 'null || { html: h }');
      assert(await flowCount(
        'var el = document.getElementById("a") || document.body; el.innerHTML = location.hash;'
      ) > 0, '(el || document.body).innerHTML');
      assert(await flowCount(
        'var x = undefined ?? location.hash; document.body.innerHTML = x;'
      ) > 0, 'undefined ?? h');
      assert(await flowCount(
        'var x = 1 && location.hash; document.body.innerHTML = x;'
      ) > 0, '1 && h');
    },
  },
  {
    name: 'Array builtins: push, pop, shift, unshift, join, concat, slice, map, forEach, reduce',
    fn: async () => {
      assert(await flowCount(
        'var a = []; a.push(location.hash); document.body.innerHTML = a.join("");'
      ) > 0, 'Array.push + join');
      assert(await flowCount(
        'var a = ["x"]; var b = a.concat([location.hash]); document.body.innerHTML = b.slice(1)[0];'
      ) > 0, 'Array.concat + slice');
      assert(await flowCount(
        'var a = [location.hash]; var b = a.map(function(x) { return "<b>" + x; }); document.body.innerHTML = b[0];'
      ) > 0, 'Array.map');
      assert(await flowCount(
        '[location.hash].forEach(function(x) { document.body.innerHTML = x; });'
      ) > 0, 'Array.forEach');
      assert(await flowCount(
        'var s = ["a", location.hash].reduce(function(acc, x) { return acc + x; }, ""); document.body.innerHTML = s;'
      ) > 0, 'Array.reduce');
      assert(await flowCount(
        'var a = []; for (var i = 0; i < window.n; i++) { a.push(location.hash); } document.body.innerHTML = a.join(",");'
      ) > 0, 'Array.push in loop converges and preserves taint');
    },
  },
  {
    name: 'Object and JSON builtins: Object.assign/values/entries, JSON.stringify/parse',
    fn: async () => {
      assert(await flowCount(
        'var dst = {}; Object.assign(dst, { a: location.hash }); document.body.innerHTML = dst.a;'
      ) > 0, 'Object.assign to object');
      assert(await flowCount(
        'Object.assign(document.body, { innerHTML: location.hash });'
      ) > 0, 'Object.assign directly onto DOM sink');
      assert(await flowCount(
        'var vals = Object.values({ k: location.hash }); document.body.innerHTML = vals[0];'
      ) > 0, 'Object.values');
      assert(await flowCount(
        'var e = Object.entries({ k: location.hash }); document.body.innerHTML = e[0][1];'
      ) > 0, 'Object.entries');
      assert(await flowCount(
        'var s = JSON.stringify({ x: location.hash }); document.body.innerHTML = s;'
      ) > 0, 'JSON.stringify heap taint');
      assert(await flowCount(
        'var o = JSON.parse(location.hash); document.body.innerHTML = o.x;'
      ) > 0, 'JSON.parse preserves taint');
    },
  },
  {
    name: 'Function.prototype.call, apply, and bind (user functions and eval)',
    fn: async () => {
      assert(await flowCount(
        'function sink(x) { document.body.innerHTML = x; } sink.call(null, location.hash);'
      ) > 0, 'fn.call');
      assert(await flowCount(
        'function sink(x) { document.body.innerHTML = x; } sink.apply(null, [location.hash]);'
      ) > 0, 'fn.apply');
      assert(await flowCount(
        'function sink(x) { document.body.innerHTML = x; } var bound = sink.bind(null, location.hash); bound();'
      ) > 0, 'fn.bind');
      assert(await flowCount(
        'eval.call(null, location.hash);'
      ) > 0, 'eval.call');
      assert(await flowCount(
        'var run = eval.bind(null, location.hash); run();'
      ) > 0, 'eval.bind');
    },
  },
  {
    name: 'OPAQUE_CALL fallback collects reachable heap taint from object/array args',
    fn: async () => {
      assert(await flowCount(
        'var res = unknownExternal({ nested: [location.hash] }); document.body.innerHTML = res;'
      ) > 0, 'OPAQUE_CALL heap taint propagation');
    },
  },
  {
    name: 'async/await property access and Promise.then chaining',
    fn: async () => {
      assert(await flowCount(
        'async function getData() { return { html: location.hash }; } async function main() { var d = await getData(); document.body.innerHTML = d.html; } main();'
      ) > 0, '(await getData()).html');
      assert(await flowCount(
        'fetch("/api").then(function(r) { return r.text(); }).then(function(t) { document.body.innerHTML = t; });'
      ) > 0, 'fetch().then().then() chaining');
      assert(await flowCount(
        'Promise.resolve(location.hash).then(function(x) { return "<b>" + x; }).then(function(h) { document.body.innerHTML = h; });'
      ) > 0, 'Promise.resolve().then().then() chaining');
    },
  },
  {
    name: 'NodeList.forEach callback types element as HTMLElement',
    fn: async () => {
      assert(await flowCount(
        'document.querySelectorAll("div").forEach(function(el) { el.innerHTML = location.hash; });'
      ) > 0, 'NodeList.forEach');
    },
  },
  {
    name: 'Disjunct callee fan-out invokes all closure variants',
    fn: async () => {
      const code = `
        function safe(x) { return x; }
        function sink(x) { document.body.innerHTML = x; }
        var fn = [safe, sink][window.idx];
        fn(location.hash);
      `;
      assert(await flowCount(code) > 0, 'Disjunct callee fan-out');
    },
  },
  {
    name: 'nested function named like global does not hijack top-level TypeDB global',
    fn: async () => {
      const code = `
        function unused() {
          function decodeURIComponent(x) { return "clean"; }
        }
        document.body.innerHTML = decodeURIComponent(location.hash);
      `;
      assert(await flowCount(code) > 0, 'nested decodeURIComponent must not hijack global');
    },
  },
  {
    name: 'callback registration dedup distinguishes distinct call contexts',
    fn: async () => {
      const code = `
        function reg(val) {
          window.addEventListener("click", function() { document.body.innerHTML = val; });
        }
        reg("clean");
        reg(location.hash);
      `;
      assert(await flowCount(code) > 0, 'second reg(location.hash) must not be dropped by dedup');
    },
  },
  {
    name: 'object & array spread ordering and length preservation',
    fn: async () => {
      assert(await flowCount(
        'var evil = { a: location.hash }; var o = { a: "safe", ...evil }; document.body.innerHTML = o.a;'
      ) > 0, 'later spread overrides earlier key');
      assertEqual(await flowCount(
        'var evil = { a: location.hash }; var o = { ...evil, a: "safe" }; document.body.innerHTML = o.a;'
      ), 0, 'later explicit key overrides earlier spread');
      assert(await flowCount(
        'var arr = [...["x", "y"], location.hash]; document.body.innerHTML = arr[2];'
      ) > 0, 'array spread shifts subsequent indices');
      assert(await flowCount(
        'var o = { length: location.hash }; var c = { ...o }; document.body.innerHTML = c.length;'
      ) > 0, 'non-Array spread keeps length property');
    },
  },
  {
    name: 'domCellKey scopes arg:N identity by receiver domCell',
    fn: async () => {
      const code = `
        var a = document.getElementById("a");
        var b = document.getElementById("b");
        a.dataset.x = location.hash;
        b.dataset.x = "clean";
        document.body.innerHTML = a.dataset.x;
      `;
      assert(await flowCount(code) > 0, 'a.dataset and b.dataset must not collide');
    },
  },

  // =========================================================================
  // 5. Branch refinement soundness
  // =========================================================================
  {
    name: '0n is falsy, non-zero BigInt is truthy',
    fn: () => {
      assertEqual(D.truthiness(D.concrete(0n, 'bigint')), false);
      assertEqual(D.truthiness(D.concrete(1n, 'bigint')), true);
      assertEqual(D.truthiness(D.concrete(-1n, 'bigint')), true);
    },
  },
  {
    name: 'typeof on callable TypeDB globals and user classes returns function',
    fn: async () => {
      assert(await flowCount(
        'if (typeof fetch === "function") { document.body.innerHTML = location.hash; }'
      ) > 0, 'typeof fetch === "function" must not refute');
      assert(await flowCount(
        'class Foo {} if (typeof Foo === "function") { document.body.innerHTML = location.hash; }'
      ) > 0, 'typeof class === "function" must not refute');
    },
  },
  {
    name: 'instanceof narrows superclass to subclass and accepts Object / unknown classes',
    fn: async () => {
      assert(await flowCount(
        'var el = document.getElementById("x"); if (el instanceof HTMLAnchorElement) { el.href = location.hash; }'
      ) > 0, 'HTMLElement instanceof HTMLAnchorElement narrows to HTMLAnchorElement');
      assert(await flowCount(
        'var arr = [1]; if (arr instanceof Object) { document.body.innerHTML = location.hash; }'
      ) > 0, 'Array instanceof Object must not refute');
      assert(await flowCount(
        'class Box {} var b = new Box(); if (b instanceof Box) { document.body.innerHTML = location.hash; }'
      ) > 0, 'user class instanceof must not refute');
    },
  },
  {
    name: 'loose == / != does not unsoundly refute coerced matches',
    fn: async () => {
      assert(await flowCount(
        'var x = window.cond ? "1" : "2"; if (x == 1) { document.body.innerHTML = location.hash; }'
      ) > 0, '"1" == 1 must not be refuted');
      assert(await flowCount(
        'var x = window.cond ? null : "a"; if (x == undefined) { document.body.innerHTML = location.hash; }'
      ) > 0, 'null == undefined must not be refuted');
    },
  },
  {
    name: 'numeric range refinement handles floats, non-numeric coercion, and negated NaN/undefined',
    fn: () => {
      // Float literal on integer interval: i < 1.5 allows 1 (not 0.5!).
      const ivInt = D.interval(0, 10, null, undefined, true);
      const rFloat = D.refineNumericRange(ivInt, '<', 1.5, false);
      assertEqual(rFloat.kind, D.V.INTERVAL);
      assertEqual(rFloat.hi, 1.5);

      // Float-accumulated interval: x < 5 must NOT shrink hi to 4 (4.5 is valid!).
      const ivFloat = D.interval(0, 10, null, undefined, false);
      const rNonInt = D.refineNumericRange(ivFloat, '<', 5, false);
      assertEqual(rNonInt.kind, D.V.INTERVAL);
      assertEqual(rNonInt.hi, 5);

      // String coercion: "2" < 5 is true!
      const s2 = D.concrete('2', 'string');
      assertEqual(D.refineNumericRange(s2, '<', 5, false).kind, D.V.CONCRETE);

      // Negated comparison on undefined: !(undefined < 5) is true because undefined < 5 is false!
      const u = D.concrete(undefined, 'undefined');
      assertEqual(D.refineNumericRange(u, '>=', 5, true).kind, D.V.CONCRETE);
      // Direct comparison on undefined: undefined >= 5 is false -> Bottom!
      assertEqual(D.refineNumericRange(u, '>=', 5, false).kind, D.V.BOTTOM);
    },
  },
  {
    name: 'float loop x += 0.5 does not skip fractional step due to integer shrink',
    fn: async () => {
      const code = `
        var x = 0;
        while (x < 1.5) {
          if (x === 1) { document.body.innerHTML = location.hash; }
          x = x + 0.5;
        }
      `;
      assert(await flowCount(code) > 0, 'float loop reaches x === 1');
    },
  },
];

module.exports = { tests };
