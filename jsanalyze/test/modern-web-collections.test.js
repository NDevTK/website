// test/modern-web-collections.test.js — Milestone 8 regression tests for
// modern DOM/Web sinks, HTML inline event/javascript: URL analysis, and
// JS collections & reflection builtins (Map, WeakMap, Set, new Promise,
// Array.fill/sort/from, Object.defineProperty, Reflect).

'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');

const tests = [
  {
    name: 'M8: globalThis resolves to Window (eval, location, document sinks)',
    async fn() {
      const t1 = await analyze('globalThis.eval(location.hash);');
      assert(t1.taintFlows.length >= 1, 'globalThis.eval should emit taint flow');
      const t2 = await analyze('globalThis.location.href = location.hash.slice(1);');
      assert(t2.taintFlows.length >= 1, 'globalThis.location.href should emit taint flow');
      const t3 = await analyze('globalThis.document.body.innerHTML = location.hash;');
      assert(t3.taintFlows.length >= 1, 'globalThis.document.body.innerHTML should emit taint flow');
    },
  },

  {
    name: 'M8: modern DOM & Web sinks (ShadowRoot, Document.parseHTMLUnsafe, setAttributeNS, cssText, protocol, importScripts, import)',
    async fn() {
      const cases = [
        ['attachShadow().innerHTML', 'var sr = document.body.attachShadow({ mode: "open" }); sr.innerHTML = location.hash;'],
        ['el.shadowRoot.innerHTML', 'document.body.shadowRoot.innerHTML = location.hash;'],
        ['Document.parseHTMLUnsafe', 'Document.parseHTMLUnsafe(location.hash);'],
        ['setAttributeNS onclick', 'document.body.setAttributeNS(null, "onclick", location.hash);'],
        ['setAttributeNS href', 'document.body.setAttributeNS(null, "href", location.hash);'],
        ['style.cssText', 'document.body.style.cssText = location.hash;'],
        ['location.protocol', 'location.protocol = location.hash;'],
        ['anchor.protocol', 'var a = document.createElement("a"); a.protocol = location.hash;'],
        ['importScripts', 'importScripts("safe.js", location.hash);'],
        ['dynamic import()', 'import(location.hash);'],
      ];
      for (const [label, code] of cases) {
        const t = await analyze(code);
        assert(t.taintFlows.length >= 1, label + ' should emit a taint flow');
      }
    },
  },

  {
    name: 'M8: Blob + URL.createObjectURL and navigator.clipboard.readText taint propagation',
    async fn() {
      const tBlob = await analyze(
        'var b = new Blob([location.hash], { type: "text/html" });' +
        'var u = URL.createObjectURL(b);' +
        'location.href = u;'
      );
      assert(tBlob.taintFlows.length >= 1, 'Blob -> createObjectURL -> location.href should emit flow');

      const tCleanBlob = await analyze(
        'var b = new Blob(["hello"], { type: "text/plain" });' +
        'location.href = URL.createObjectURL(b);'
      );
      assertEqual(tCleanBlob.taintFlows.length, 0, 'clean Blob must not falsely taint createObjectURL');

      const tClip = await analyze(
        'navigator.clipboard.readText().then(function(txt) { document.body.innerHTML = txt; });'
      );
      assert(tClip.taintFlows.length >= 1, 'navigator.clipboard.readText().then -> innerHTML should emit flow');
    },
  },

  {
    name: 'M8: HTML inline on* handlers and javascript: URLs are analyzed with page script scope and remapped lines',
    async fn() {
      const t1 = await analyze({
        'page.html': '<div>\n  <button onclick="eval(location.hash)">Go</button>\n</div>',
      });
      assert(t1.taintFlows.length >= 1, 'inline onclick eval(location.hash) must be detected');
      assertEqual(t1.taintFlows[0].sink.location.file, 'page.html', 'location remapped to page.html');
      assertEqual(t1.taintFlows[0].sink.location.line, 2, 'inline handler line matches HTML line 2');

      const t2 = await analyze({
        'page.html': '<body onload="document.body.innerHTML = location.search"></body>',
      });
      assert(t2.taintFlows.length >= 1, 'inline onload innerHTML must be detected');

      const t3 = await analyze({
        'page.html': '<a href="  javascript:eval(location.hash)">Run</a>',
      });
      assert(t3.taintFlows.length >= 1, 'javascript: href URL must be detected');

      const t4 = await analyze({
        'page.html': '<button onclick="render(location.hash)">Go</button>\n<script>function render(x){ document.body.innerHTML = x; }</script>',
      });
      assert(t4.taintFlows.length >= 1, 'inline onclick calling function declared in later <script> must be detected');
    },
  },

  {
    name: 'M8: Map and WeakMap key-sensitive tracking, chaining, deletion, and iteration',
    async fn() {
      const tExact = await analyze(
        'var m = new Map();' +
        'm.set("safe", "<b>ok</b>").set("evil", location.hash);' +
        'document.body.innerHTML = m.get("safe");'
      );
      assertEqual(tExact.taintFlows.length, 0, 'Map.get("safe") must not inherit taint from key "evil"');

      const tEvil = await analyze(
        'var m = new Map([["a", location.hash]]);' +
        'document.body.innerHTML = m.get("a");'
      );
      assert(tEvil.taintFlows.length >= 1, 'new Map([[k, tainted]]).get(k) should propagate taint');

      const tForEach = await analyze(
        'var m = new Map(); m.set("k", location.hash);' +
        'm.forEach(function(v) { document.body.innerHTML = v; });'
      );
      assert(tForEach.taintFlows.length >= 1, 'Map.forEach should propagate values');

      const tForOf = await analyze(
        'var m = new Map(); m.set("k", location.hash);' +
        'for (var pair of m) { document.body.innerHTML = pair[1]; }'
      );
      assert(tForOf.taintFlows.length >= 1, 'for..of Map should propagate [k, v] pairs');

      const tDel = await analyze(
        'var m = new Map(); m.set("k", location.hash); m.delete("k");' +
        'document.body.innerHTML = m.get("k");'
      );
      assertEqual(tDel.taintFlows.length, 0, 'Map.delete removes concrete key taint');

      const tWeak = await analyze(
        'var wm = new WeakMap(); var k1 = {}; var k2 = {};' +
        'wm.set(k1, "ok"); wm.set(k2, location.hash);' +
        'document.body.innerHTML = wm.get(k1);'
      );
      assertEqual(tWeak.taintFlows.length, 0, 'WeakMap distinguishes distinct object keys');

      const tWeakHit = await analyze(
        'var wm = new WeakMap(); var k = {};' +
        'wm.set(k, location.hash);' +
        'document.body.innerHTML = wm.get(k);'
      );
      assert(tWeakHit.taintFlows.length >= 1, 'WeakMap.get(k) returns stored taint');
    },
  },

  {
    name: 'M8: Set constructor, add, forEach, spread, for..of, and Array.from(Set)',
    async fn() {
      const cases = [
        ['Set.forEach', 'var s = new Set([location.hash]); s.forEach(v => { document.body.innerHTML = v; });'],
        ['[...Set]', 'var s = new Set([location.hash]); document.body.innerHTML = [...s][0];'],
        ['fn(...Set)', 'function sink(x){ document.body.innerHTML = x; } var s = new Set(); s.add(location.hash); sink(...s);'],
        ['for..of Set', 'var s = new Set(); s.add(location.hash); for (var x of s) { document.body.innerHTML = x; }'],
        ['Array.from(Set)', 'var a = Array.from(new Set([location.hash])); document.body.innerHTML = a[0];'],
        ['Set.values()', 'var s = new Set([location.hash]); document.body.innerHTML = s.values()[0];'],
      ];
      for (const [label, code] of cases) {
        const t = await analyze(code);
        assert(t.taintFlows.length >= 1, label + ' should propagate taint');
      }
    },
  },

  {
    name: 'M8: new Promise(executor), Array.fill/sort, Object.defineProperty, and Reflect.get/set/apply',
    async fn() {
      const tProm = await analyze(
        'new Promise(function(resolve) { resolve(location.hash); })' +
        '.then(function(x) { document.body.innerHTML = x; });'
      );
      assert(tProm.taintFlows.length >= 1, 'new Promise(resolve => resolve(h)).then should propagate taint');

      const tFill = await analyze('var a = ["a", "b"]; a.fill(location.hash); document.body.innerHTML = a[1];');
      assert(tFill.taintFlows.length >= 1, 'Array.fill should propagate taint');

      const tSort = await analyze('var a = ["safe", location.hash]; a.sort(); document.body.innerHTML = a[0];');
      assert(tSort.taintFlows.length >= 1, 'Array.sort should soundly join elements across indices');

      const tDefProp = await analyze(
        'var o = {}; Object.defineProperty(o, "x", { value: location.hash }); document.body.innerHTML = o.x;'
      );
      assert(tDefProp.taintFlows.length >= 1, 'Object.defineProperty value should propagate taint');

      const tDefGet = await analyze(
        'var o = {}; Object.defineProperty(o, "x", { get: function() { return location.hash; } }); document.body.innerHTML = o.x;'
      );
      assert(tDefGet.taintFlows.length >= 1, 'Object.defineProperty getter should propagate taint');

      const tRefSet = await analyze('var o = {}; Reflect.set(o, "x", location.hash); document.body.innerHTML = o.x;');
      assert(tRefSet.taintFlows.length >= 1, 'Reflect.set should write property and propagate taint');

      const tRefGetSafe = await analyze('var o = { safe: "ok", evil: location.hash }; document.body.innerHTML = Reflect.get(o, "safe");');
      assertEqual(tRefGetSafe.taintFlows.length, 0, 'Reflect.get("safe") should not falsely inherit taint from "evil"');

      const tRefApply = await analyze('function s(x) { document.body.innerHTML = x; } Reflect.apply(s, null, [location.hash]);');
      assert(tRefApply.taintFlows.length >= 1, 'Reflect.apply should invoke function with unpacked args');
    },
  },
];

module.exports = { tests };
