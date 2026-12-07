// test/esm-proxy-storage.test.js — Milestone 12 regression tests for
// cross-file ES module linking (named, aliased, default, namespace, barrel
// re-exports, export *, inline <script type="module">, scope isolation),
// live Proxy (passthrough & get/set traps), sessionStorage PoC delivery,
// MessageChannel/MessagePort, Object.defineProperties, and Array.copyWithin.

'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze, query } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');

const tests = [
  {
    name: 'M12: ES module named, aliased, extensionless, and default exports link across files with Z3 PoCs',
    async fn() {
      // 1. Named import/export
      const r1 = await taintReport.analyze({
        'lib.js': 'export function sink(x) { eval(x); }',
        'main.js': 'import { sink } from "./lib.js"; sink(location.hash);',
      });
      assert(!r1.partial, 'named ESM analysis succeeds');
      assertEqual(r1.flows.length, 1, 'named ESM detects cross-file flow');
      assertEqual(r1.flows[0].sink.location.file, 'lib.js', 'sink attributed to lib.js');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised', 'named ESM synthesizes PoC');

      // 2. Aliased export/import + extensionless specifier
      const r2 = await taintReport.analyze({
        'util.js': 'const run = (v) => { document.body.innerHTML = v; }; export { run as render };',
        'app.js': 'import { render as show } from "./util"; show(location.search);',
      });
      assert(!r2.partial && r2.flows.length === 1, 'aliased extensionless ESM detects flow');
      assertEqual(r2.flows[0].sink.location.file, 'util.js');

      // 3. Anonymous default function export
      const r3 = await taintReport.analyze({
        'view.js': 'export default function(html) { document.body.innerHTML = html; }',
        'main.js': 'import render from "./view.js"; render(location.hash);',
      });
      assert(!r3.partial && r3.flows.length === 1, 'default anonymous function export detects flow');
      assertEqual(r3.flows[0].sink.location.file, 'view.js');

      // 4. Direct exported tainted variable
      const r4 = await taintReport.analyze({
        'src.js': 'export const tainted = location.hash;',
        'dst.js': 'import { tainted } from "./src.js"; eval(tainted);',
      });
      assert(!r4.partial && r4.flows.length === 1, 'exported tainted value propagates across modules');
      assertEqual(r4.flows[0].sink.location.file, 'dst.js');
    },
  },

  {
    name: 'M12: ES module namespace imports, barrel re-exports, export *, inline <script type=module>, and scope isolation',
    async fn() {
      // 1. Namespace import `import * as S`
      const r1 = await taintReport.analyze({
        'sinks.js': 'export function runCode(c) { eval(c); } export const safe = 1;',
        'main.js': 'import * as S from "./sinks.js"; S.runCode(location.hash);',
      });
      assert(!r1.partial && r1.flows.length === 1, 'namespace import calls exported method');
      assertEqual(r1.flows[0].sink.location.file, 'sinks.js');

      // 2. Multi-hop barrel re-exports (`export { a as b } from` + `export * from` + directory index.js)
      const r2 = await taintReport.analyze({
        'core/exec.js': 'export function go(x) { eval(x); }',
        'core/index.js': 'export { go as run } from "./exec.js";',
        'all.js': 'export * from "./core";',
        'main.js': 'import { run } from "./all.js"; run(location.hash);',
      });
      assert(!r2.partial && r2.flows.length === 1, 'barrel re-export chain resolves cleanly');
      assertEqual(r2.flows[0].sink.location.file, 'core/exec.js');

      // 3. Inline `<script type="module">` importing local module
      const r3 = await taintReport.analyze({
        'index.html': '<script type="module">import { sink } from "./mod.js"; sink(location.hash);</script>',
        'mod.js': 'export function sink(x) { document.body.innerHTML = x; }',
      });
      assert(!r3.partial && r3.flows.length === 1, 'inline <script type="module"> links local module');
      assertEqual(r3.flows[0].sink.location.file, 'mod.js');

      // 4. Isolated per-module scopes: top-level `const x` in a.js does not collide with b.js
      const r4 = await analyze({
        'a.js': 'const x = location.hash; export const safe = "ok";',
        'b.js': 'import { safe } from "./a.js"; const x = safe; eval(x);',
      });
      assertEqual(r4.taintFlows.length, 0, 'per-module scope isolation prevents false cross-module leaks');

      // 5. Unresolved external module import raises explicit soundness assumption
      const r5 = await analyze('import ext from "external-pkg"; eval(location.hash);');
      const unimpl = query.assumptions(r5, { reason: ['unimplemented'], severity: 'soundness' });
      assert(unimpl.length >= 1, 'external package import raises unimplemented soundness assumption');
      assertEqual(r5.taintFlows.length, 1, 'subsequent code after external import still analyzed');
    },
  },

  {
    name: 'M12: new Proxy tracks passthrough reads/writes and get/set traps',
    async fn() {
      const hitCases = [
        'var p = new Proxy({ a: location.hash }, {}); eval(p.a);',
        'var p = new Proxy({ a: location.hash }, {}); eval(p["a"]);',
        'var t = {}; var p = new Proxy(t, {}); p.a = location.hash; eval(t.a);',
        'var p = new Proxy({}, { get: function(t, k) { return location.hash; } }); eval(p.anything);',
        'var p = new Proxy({}, { get: function(t, k) { return location.hash; } }); eval(p["any"]);',
        'var p = new Proxy({}, { set: function(t, k, v) { eval(v); return true; } }); p.x = location.hash;',
      ];
      for (const code of hitCases) {
        const t = await analyze(code);
        assert(!t.partial, 'Proxy analysis succeeded: ' + code);
        assert(t.taintFlows.length >= 1, 'expected Proxy taint flow for: ' + code);
      }

      const clean = await analyze('var p = new Proxy({ safe: "ok", bad: location.hash }, {}); eval(p.safe);');
      assertEqual(clean.taintFlows.length, 0, 'Proxy passthrough keeps untainted property clean');
    },
  },

  {
    name: 'M12: sessionStorage.getItem synthesizes sessionStorage.setItem PoC (distinct from localStorage)',
    async fn() {
      const rep = await taintReport.analyze('var tok = sessionStorage.getItem("tok"); eval(tok);');
      assertEqual(rep.flows.length, 1, 'sessionStorage flow detected');
      const repro = rep.flows[0].poc && rep.flows[0].poc.reproducer;
      assert(repro && repro.includes('sessionStorage.setItem("tok"'),
        'expected sessionStorage.setItem("tok", ...) in PoC, got:\n' + repro);
      assert(!repro.includes('localStorage.setItem'),
        'sessionStorage PoC must NOT emit localStorage.setItem');
    },
  },

  {
    name: 'M12: MessageChannel/MessagePort onmessage, Object.defineProperties, and Array.prototype.copyWithin',
    async fn() {
      const tMc = await analyze(
        'var mc = new MessageChannel(); mc.port1.onmessage = function(ev) { eval(ev.data); };'
      );
      assert(tMc.taintFlows.length >= 1, 'MessageChannel.port1.onmessage detects postMessage flow');

      const tDp1 = await analyze(
        'var o = {}; Object.defineProperties(o, { x: { value: location.hash }, ok: { value: "safe" } }); eval(o.x);'
      );
      assert(tDp1.taintFlows.length >= 1, 'Object.defineProperties value propagates taint');

      const tDp2 = await analyze(
        'var o = {}; Object.defineProperties(o, { x: { get: function() { return location.hash; } } }); eval(o.x);'
      );
      assert(tDp2.taintFlows.length >= 1, 'Object.defineProperties getter propagates taint');

      const tDpClean = await analyze(
        'var o = {}; Object.defineProperties(o, { x: { value: location.hash }, ok: { value: "safe" } }); eval(o.ok);'
      );
      assertEqual(tDpClean.taintFlows.length, 0, 'Object.defineProperties keeps safe property clean');

      const tCw = await analyze(
        'var a = ["safe", location.hash]; a.copyWithin(0, 1); eval(a[0]);'
      );
      assert(tCw.taintFlows.length >= 1, 'Array.prototype.copyWithin copies tainted element to target index');
    },
  },
];

module.exports = { tests };
