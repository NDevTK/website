// termination-soundness.test.js — regression suite for termination
// (allocation-site ObjIds, loop path widening, heap-field widening),
// C3 summary cache soundness, lattice laws, flow-path disjunction,
// multi-script HTML, and public API/query contracts.

'use strict';

const { analyze, query, DEFAULT_ACCEPT } = require('../src/index.js');
const D = require('../src/domain.js');
const TDB = require('../src/default-typedb.js');
const { assert, assertEqual } = require('./run.js');

const tests = [
  // --- Termination regressions (all previously hung or crashed with OOM) ---
  {
    name: 'termination: object allocation inside loop converges',
    fn: async () => {
      const t = await analyze('while (window.c) { var o = {}; } document.body.innerHTML = location.hash;');
      assertEqual(t.partial, false);
      assertEqual(t.taintFlows.length, 1);
    },
  },
  {
    name: 'termination: array allocation inside registered callback converges',
    fn: async () => {
      const t = await analyze('setTimeout(function() { var a = []; document.body.innerHTML = location.hash; }, 0);');
      assertEqual(t.partial, false);
      assertEqual(t.taintFlows.length, 1);
    },
  },
  {
    name: 'termination: symbolic branch inside loop widens path without OOM/hang',
    fn: async () => {
      const t1 = await analyze(
        'var x = 0; for (var i = 0; i < 10; i++) { if (location.hash === "a") { x = 1; } } document.body.innerHTML = location.hash;'
      );
      assertEqual(t1.partial, false);
      assertEqual(t1.taintFlows.length, 1);

      const t2 = await analyze(
        'var h = location.hash; var i = 0; while (i < 5) { if (h === "x") { i = i + 1; } } document.body.innerHTML = h;'
      );
      assertEqual(t2.partial, false);
      assertEqual(t2.taintFlows.length, 1);
    },
  },
  {
    name: 'termination: heap field counter in callback fixpoint and while loop widens to fixpoint',
    fn: async () => {
      const t1 = await analyze(
        'var g = { step: 0 }; addEventListener("message", function() { g.step = g.step + 1; }); document.body.innerHTML = location.hash;'
      );
      assertEqual(t1.partial, false);
      assertEqual(t1.taintFlows.length, 1);

      const t2 = await analyze(
        'var o = { i: 0 }; while (o.i < 3) { o.i = o.i + 1; } document.body.innerHTML = location.hash;'
      );
      assertEqual(t2.partial, false);
      assertEqual(t2.taintFlows.length, 1);
    },
  },
  {
    name: 'termination: string accumulation inside loop widens to Top',
    fn: async () => {
      const t = await analyze(
        'var s = ""; while (window.c) { s = s + "a"; } document.body.innerHTML = location.hash;'
      );
      assertEqual(t.partial, false);
      assertEqual(t.taintFlows.length, 1);
    },
  },
  {
    name: 'widenPaths: outer if-guard survives inner loop widening',
    fn: async () => {
      const t = await analyze(
        'var h = location.hash; if (h === "admin") { for (var i = 0; i < 5; i++) { if (location.search === "x") {} } document.body.innerHTML = h; }'
      );
      assertEqual(t.partial, false);
      assertEqual(t.taintFlows.length, 1);
      assert(t.taintFlows[0].pathFormula && t.taintFlows[0].pathFormula.expr.includes('"admin"'),
        'outer guard must survive loop path widening');
    },
  },

  // --- C3 Summary cache soundness ---
  {
    name: 'summary cache: distinct object arguments do not collide on valueFingerprint',
    fn: async () => {
      const t = await analyze(
        'function getX(o) { return o.x; } ' +
        'var a = { x: "safe" }, b = { x: location.hash }; ' +
        'getX(a); document.body.innerHTML = getX(b);'
      );
      assertEqual(t.taintFlows.length, 1, 'second call with distinct tainted object must flow');
    },
  },
  {
    name: 'summary cache: in-place heap mutation invalidates cached summary in same block',
    fn: async () => {
      const t1 = await analyze(
        'var box = { val: "safe" }; ' +
        'function run() { eval(box.val); } ' +
        'run(); box.val = location.hash; run();'
      );
      assertEqual(t1.taintFlows.length, 1, 'heap mutation between calls must invalidate cache');

      const t2 = await analyze(
        'var box = { val: "safe" }; ' +
        'function getVal() { return box.val; } ' +
        'var a = getVal(); box.val = location.hash; var b = getVal(); ' +
        'document.body.innerHTML = b;'
      );
      assertEqual(t2.taintFlows.length, 1, 'pure getter must see mutated heap field');
    },
  },
  {
    name: 'summary cache: refuted first call does not suppress unconditional second call',
    fn: async () => {
      const t = await analyze(
        'function maybeSink(x) { if (x === "trigger") { document.body.innerHTML = x; } } ' +
        'var h = location.hash; ' +
        'if (h !== "trigger") { maybeSink(h); } ' +
        'maybeSink(h);'
      );
      assertEqual(t.taintFlows.length, 1, 'unconditional second call must still emit flow');
    },
  },
  {
    name: 'summary cache: factory allocating fresh objects does not alias across call sites',
    fn: async () => {
      const t = await analyze(
        'function make() { return { x: "safe" }; } ' +
        'var a = make(); var b = make(); ' +
        'a.x = location.hash; b.x = "clean"; ' +
        'document.body.innerHTML = a.x;'
      );
      assertEqual(t.taintFlows.length, 1, 'a and b must not share the same ObjId');
    },
  },

  // --- Lattice laws & stateLeq ---
  {
    name: 'domain: stateLeq compares heap field values and detects multi-step heap transitions',
    fn: async () => {
      const t = await analyze(
        'var g = { a: 0, b: 0 };' +
        'function setBIfA() { if (g.a === 1) g.b = 1; }' +
        'window.addEventListener("message", function() { setBIfA(); g.a = 1; });' +
        'window.addEventListener("click", function() { if (g.b === 1) document.body.innerHTML = location.hash; });'
      );
      assertEqual(t.taintFlows.length, 1, 'heap-only state machine must not terminate early');
    },
  },
  {
    name: 'domain: leq checks labels, ONE_OF <= INTERVAL, STR_PATTERN reflexivity, and disjunct preserves labels',
    fn: () => {
      const clean = D.concrete('a', 'string');
      const tainted = D.concrete('a', 'string', null, ['url']);
      assertEqual(D.leq(clean, tainted), true);
      assertEqual(D.leq(tainted, clean), false, 'tainted must not be <= clean');

      const oo = D.oneOf([1, 2], 'number');
      const iv = D.interval(0, 10);
      assertEqual(D.leq(oo, iv), true, 'OneOf([1,2]) <= Interval(0,10)');
      assertEqual(D.join(oo, iv).kind, D.V.INTERVAL, 'OneOf + Interval joins to Interval');

      const sp = D.strPattern({ prefix: 'http', suffix: '' });
      assertEqual(D.leq(sp, sp), true, 'STR_PATTERN must be reflexive');

      const d = D.disjunct([clean, tainted, D.concrete(1, 'number')]);
      assert(d.labels.has('url'), 'disjunct dedup must preserve second variant labels');

      const w = D.widen(D.top(), tainted);
      assert(w.labels.has('url'), 'widen(Top, tainted) must preserve labels');

      const nanJoin = D.join(D.concrete(NaN, 'number'), D.interval(0, 10));
      assertEqual(nanJoin.kind, D.V.DISJUNCT, 'NaN must not corrupt Interval into [NaN, NaN]');

      const mono = D.join(D.opaque([1], 'HTMLElement'), D.opaque([2], null));
      assertEqual(mono.typeName, null, 'join(Opaque(T), Opaque(null)) must be null');
    },
  },

  // --- Flow path disjunction & symbol-exact delivery ---
  {
    name: 'emitTaintFlow: earlier restricted path does not shadow later unconditional path',
    fn: async () => {
      const tr = require('../consumers/taint-report.js');
      const report = await tr.analyze(
        'function render(x) { document.body.innerHTML = x; } ' +
        'var h = location.hash; ' +
        'if (h === "safe") { render(h); } ' +
        'render(h);'
      );
      assertEqual(report.flows.length, 1);
      assertEqual(report.flows[0].poc && report.flows[0].poc.verdict, 'synthesised',
        'later unconditional call must allow PoC synthesis instead of being locked to h==="safe"');
    },
  },
  {
    name: 'emitTaintFlow: preserves exact symbol delivery when multiple url sources are read',
    fn: async () => {
      const t = await analyze(
        'var s = location.search; var h = location.hash; document.body.innerHTML = s;'
      );
      assertEqual(t.taintFlows.length, 1);
      assertEqual(t.taintFlows[0].source[0].delivery, 'location-search',
        'location.hash read later must not clobber location.search delivery');
    },
  },

  // --- Public API, multi-script HTML & Query contracts ---
  {
    name: 'api: options.accept supports Set (including DEFAULT_ACCEPT), taint:false, and empty project:[]',
    fn: async () => {
      const t1 = await analyze('document.body.innerHTML = location.hash;', { accept: DEFAULT_ACCEPT });
      assertEqual(t1.partial, false, 'DEFAULT_ACCEPT Set must be honored');
      assertEqual(t1.rejectedAssumptions.length, 0);

      const t2 = await analyze('document.body.innerHTML = location.hash;', { taint: false });
      assertEqual(t2.taintFlows.length, 0, 'taint:false must suppress taint flows');

      const t3 = await analyze({ 'a.js': 'var x = 1;' }, { project: [] });
      assertEqual(t3.partial, false, 'empty project array must not crash');
    },
  },
  {
    name: 'query: taintFlows({ source }) filters against f.source array',
    fn: async () => {
      const t = await analyze('document.body.innerHTML = location.hash; eval(document.cookie);');
      const urlFlows = query.taintFlows(t, { source: 'url' });
      const cookieFlows = query.taintFlows(t, { source: 'cookie' });
      assertEqual(urlFlows.length, 1, 'expected 1 url flow');
      assertEqual(cookieFlows.length, 1, 'expected 1 cookie flow');
    },
  },
  {
    name: 'html: multiple inline <script> blocks share globals and non-JS script types are skipped',
    fn: async () => {
      const html =
        '<script type="application/ld+json">{"@context": "https://schema.org"}</script>' +
        '<script type="text/template"><div>{{not js}}</div></script>' +
        '<script>var shared = location.hash;</script>' +
        '<script>document.body.innerHTML = shared;</script>';
      const t = await analyze({ 'page.html': html });
      assertEqual(t.partial, false, 'non-JS script tags must not cause parse errors');
      assertEqual(t.taintFlows.length, 1, 'inline scripts in same HTML page must share global scope');
      assertEqual(t.taintFlows[0].sink.location.file, 'page.html');
    },
  },
  {
    name: 'watchers: onFinding fires only for non-refuted flows',
    fn: async () => {
      const seen = [];
      const t = await analyze(
        'var h = location.hash; if (h === "a" && h === "b") { document.body.innerHTML = h; }',
        { watchers: { onFinding: f => seen.push(f) } }
      );
      assertEqual(t.taintFlows.length, 0);
      assertEqual(seen.length, 0, 'onFinding must not fire for Z3-refuted flows');
    },
  },
];

module.exports = { tests };
