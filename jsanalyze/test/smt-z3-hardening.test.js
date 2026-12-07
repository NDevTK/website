// smt-z3-hardening.test.js — regression suite for SMT sort safety,
// JS-vs-SMT semantics, Z3 concurrency, cache isolation, model decoding,
// and solver error recovery.

'use strict';

const S = require('../src/smt.js');
const Z3 = require('../src/z3.js');
const { analyze } = require('../src/index.js');
const { assert, assertEqual } = require('./run.js');

const tests = [
  {
    name: 'smt: toBool handles composite String formulas without comparing to 0',
    fn: async () => {
      const t = await analyze(
        'var s = location.hash.slice(1); if (s) { document.body.innerHTML = s; }'
      );
      assertEqual(t.partial, false, 'should not crash Z3');
      assertEqual(t.taintFlows.length, 1, 'should emit live flow');
    },
  },
  {
    name: 'smt: toBool treats "0", "false", "null", "undefined", "NaN" as JS-truthy',
    fn: async () => {
      for (const lit of ['"0"', '"false"', '"null"', '"undefined"', '"NaN"']) {
        const t = await analyze(
          'var h = location.hash; if (h === ' + lit + ') { if (h) { document.body.innerHTML = h; } }'
        );
        assertEqual(t.partial, false, 'no error on ' + lit);
        assertEqual(t.taintFlows.length, 1, lit + ' is truthy in JS and must reach sink');
      }
      // Empty string "" IS falsy in JS and should still be refuted.
      const tEmpty = await analyze(
        'var h = location.hash; if (h === "") { if (h) { document.body.innerHTML = h; } }'
      );
      assertEqual(tEmpty.taintFlows.length, 0, '"" is falsy in JS and must be refuted');
    },
  },
  {
    name: 'smt: null / undefined / RegExp / float / 1e21 / NaN never crash Z3 or falsely refute',
    fn: async () => {
      const cases = [
        'var h = location.hash; if (h === null) {} document.body.innerHTML = h;',
        'var h = location.hash; if (h !== undefined) { document.body.innerHTML = h; }',
        'var h = location.hash; var b = (h === "a"); if (b) { if (b !== null) { document.body.innerHTML = h; } }',
        'var h = location.hash; var r = h.replace(/foo/g, "bar"); document.body.innerHTML = r;',
        'var h = location.hash; if (h.length === 1e21) {} document.body.innerHTML = h;',
        'var h = location.hash; if (h.length === 1.5) {} document.body.innerHTML = h;',
        'var h = location.hash; if (h < "z") { document.body.innerHTML = h; }',
        'var h = location.hash; var s = h + 1; if (s === "x1") { document.body.innerHTML = s; }',
      ];
      for (const code of cases) {
        const t = await analyze(code);
        assertEqual(t.partial, false, 'must not crash on: ' + code);
        assertEqual(t.taintFlows.length, 1, 'must find flow on: ' + code);
      }
    },
  },
  {
    name: 'smt: logical || on strings preserves String sort via ite',
    fn: async () => {
      const t = await analyze(
        'var x = location.hash || "fallback"; if (x === "admin") { document.body.innerHTML = x; }'
      );
      assertEqual(t.partial, false, 'must not crash Z3 with Bool vs String');
      assertEqual(t.taintFlows.length, 1, 'flow must survive');
    },
  },
  {
    name: 'smt: JS negative/swapped slice, substring, startsWith(pos), replace($) stay sound',
    fn: async () => {
      const cases = [
        'var h = location.hash; if (h.slice(-3) === "xss") { document.body.innerHTML = h; }',
        'var h = location.hash; if (h.slice(0, -1) === "xss") { document.body.innerHTML = h; }',
        'var h = location.hash; if (h.substring(5, 2) === "xss") { document.body.innerHTML = h; }',
        'var h = location.hash; if (h.startsWith("#") && h.startsWith("xss", 1)) { document.body.innerHTML = h; }',
        'var h = location.hash; if (h.endsWith("ab", 2) && h === "abc") { document.body.innerHTML = h; }',
        'var h = location.hash; if (h.replace("a", "$$") === "$") { document.body.innerHTML = h; }',
        'var h = location.hash; if (h.indexOf("a", -5) === 0) { document.body.innerHTML = h; }',
      ];
      for (const code of cases) {
        const t = await analyze(code);
        assertEqual(t.partial, false, 'no error on: ' + code);
        assertEqual(t.taintFlows.length, 1, 'must not falsely refute: ' + code);
      }
    },
  },
  {
    name: 'smt: mkLength accepts composite string formulas',
    fn: () => {
      const x = S.mkSym('x', 'String');
      const sub = S.mkSubstr(x, S.mkConst(1), S.mkConst(3));
      const len = S.mkLength(sub);
      assert(len && !len.incompatible, 'composite string length must be compatible');
      assertEqual(len.expr, '(str.len (str.substr |x| 1 3))');
    },
  },
  {
    name: 'smt: mkIte upgrades bare Int sym to String without false incompatibility',
    fn: () => {
      const p = S.mkCmp('===', S.mkSym('k', 'String'), S.mkConst('a'));
      const x = S.mkSym('x'); // bare Int-default sym
      const ite = S.mkIte(p, x, S.mkConst('lit'));
      assert(!ite.incompatible, 'bare sym upgrade in mkIte must succeed');
      assertEqual(ite.sorts.x, 'String');
      assert(ite.stringResult, 'mkIte should mark stringResult');
    },
  },
  {
    name: 'smt: nested mergeSorts preserves __conflict',
    fn: () => {
      const a = S.mkCmp('<', S.mkSym('x'), S.mkConst(5));
      const b = S.mkCmp('===', S.mkSym('x', 'String'), S.mkConst('hi'));
      const m1 = S._internals.mergeSorts(a.sorts, b.sorts);
      assert(m1.__conflict, 'first merge flags conflict');
      const m2 = S._internals.mergeSorts(m1, S.mkSym('y', 'Int').sorts);
      assert(m2.__conflict, 'nested merge must preserve __conflict');
    },
  },
  {
    name: 'smt/z3: quoteString & astToJs round-trip quotes, \\u{41}, NUL, newlines, and Unicode',
    fn: async () => {
      const samples = [
        '"quoted"',
        '\\u{41}',
        '\\u0041',
        'line1\nline2',
        'nul\x00byte',
        'café 😀',
      ];
      for (const sample of samples) {
        const x = S.mkSym('rt_str', 'String');
        const eq = S.mkCmp('===', x, S.mkConst(sample));
        const model = await Z3.getModel(eq, 5000);
        assert(model, 'model expected for ' + JSON.stringify(sample));
        assertEqual(model.rt_str, sample, 'round-trip mismatch for ' + JSON.stringify(sample));
      }
    },
  },
  {
    name: 'smt/z3: quoteName is injective for | and \\ symbols and getModel restores original key',
    fn: async () => {
      assert(S._internals.quoteName('a|b') !== S._internals.quoteName('a_b'), 'must not alias | and _');
      const sym = S.mkSym('a|b\\c', 'String');
      const eq = S.mkCmp('===', sym, S.mkConst('ok'));
      const model = await Z3.getModel(eq, 5000);
      assert(model, 'model expected');
      assertEqual(model['a|b\\c'], 'ok', 'original symbol name preserved');
    },
  },
  {
    name: 'z3: astToJs parses rational strings and s-expressions',
    fn: () => {
      const { astToJs } = Z3._internals;
      assertEqual(astToJs({ asString: () => '3/2' }, 'Real'), 1.5);
      assertEqual(astToJs({ asString: () => '-3/2' }, 'Real'), -1.5);
      assertEqual(astToJs({ toString: () => '(/ 5 2)' }, 'Real'), 2.5);
      assertEqual(astToJs({ toString: () => '(- (/ 5 2))' }, 'Real'), -2.5);
      assertEqual(astToJs({ asString: () => '"hello"' }, 'String'), '"hello"');
    },
  },
  {
    name: 'z3: _satCache includes symbol sorts so Bool UNSAT never poisons Int SAT',
    fn: async () => {
      Z3.resetCache();
      // Pigeonhole on Bool: a != b && b != c && a != c is UNSAT for Bool, SAT for Int.
      const expr = '(and (not (= |p1| |p2|)) (not (= |p2| |p3|)) (not (= |p1| |p3|)))';
      const fBool = { expr, sorts: { p1: 'Bool', p2: 'Bool', p3: 'Bool' }, isBool: true };
      const fInt  = { expr, sorts: { p1: 'Int',  p2: 'Int',  p3: 'Int'  }, isBool: true };
      assertEqual(await Z3.checkPathSat(fBool, 5000), 'unsat');
      assertEqual(await Z3.checkPathSat(fInt, 5000), 'sat');
    },
  },
  {
    name: 'z3: checkPathSat & refuteTrace handle concrete false / falsy formulas',
    fn: async () => {
      assertEqual(await Z3.checkPathSat(S.mkConst(false)), 'unsat');
      assertEqual(await Z3.checkPathSat(S.mkConst(0)), 'unsat');
      assertEqual(await Z3.checkPathSat(S.mkConst('')), 'unsat');
      assertEqual(await Z3.checkPathSat(S.mkNot(S.mkConst(1))), 'unsat');
      const fakeTrace = {
        taintFlows: [{ id: 1, pathFormula: S.mkConst(false), sink: {} }],
      };
      await Z3.refuteTrace(fakeTrace, 5000);
      assertEqual(fakeTrace.taintFlows.length, 0, 'concrete false flow refuted');
      assertEqual(fakeTrace.refutedFlows.length, 1, 'moved to refutedFlows');
    },
  },
  {
    name: 'z3: concurrent Promise.all analyze() calls do not corrupt shared solver',
    fn: async () => {
      const results = await Promise.all([
        analyze('var h = location.hash; if (h === "a" && h === "b") { document.body.innerHTML = h; }'),
        analyze('var h = location.hash; if (h === "a") { document.body.innerHTML = h; }'),
        analyze('var h = location.hash; if (h === "b") { document.body.innerHTML = h; }'),
        analyze('var h = location.hash; if (h === "x" && h !== "x") { document.body.innerHTML = h; }'),
        analyze('var h = location.hash; if (h === "ok") { document.body.innerHTML = h; }'),
      ]);
      assertEqual(results[0].taintFlows.length, 0, 'contradictory #0 must be 0');
      assertEqual(results[1].taintFlows.length, 1, 'feasible #1 must be 1');
      assertEqual(results[2].taintFlows.length, 1, 'feasible #2 must be 1');
      assertEqual(results[3].taintFlows.length, 0, 'contradictory #3 must be 0');
      assertEqual(results[4].taintFlows.length, 1, 'feasible #4 must be 1');
      for (const r of results) assertEqual(r.partial, false, 'no partial errors');
    },
  },
  {
    name: 'z3: malformed SMT error recovers cleanly without poisoning subsequent analyze() calls',
    fn: async () => {
      let threw = false;
      try {
        await Z3.checkPathSat({
          expr: '(= |broken_sym| 1)',
          sorts: { broken_sym: 'String' },
          isBool: true,
        }, 5000);
      } catch (_) {
        threw = true;
      }
      assert(threw, 'intentionally malformed SMT should throw');
      // Next normal analyze() MUST succeed without resetCache()!
      const t = await analyze(
        'var h = location.hash; if (h === "go") { document.body.innerHTML = h; }'
      );
      assertEqual(t.partial, false, 'subsequent analyze() must not be poisoned');
      assertEqual(t.taintFlows.length, 1, 'subsequent analyze() must find flow');
    },
  },
];

module.exports = { tests };
