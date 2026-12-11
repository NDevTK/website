// parse-ir-hardening.test.js — Milestone 4 regression suite for
// parse.js and ir.js hardening: EOF termination, BINOP_PRECEDENCE
// prototype safety, ASI rules, ES module / grammar fixes, O(1)-stack
// iterative parsing & lowering, closure capture slots, hoisting,
// scoping, labels, switch/try/finally/loop Phis, short-circuit
// LogicalExpression, postfix update, delete, super, StaticBlock,
// arguments, and validateModule invariants.

'use strict';

const { analyze } = require('../src/index.js');
const TDB = require('../src/default-typedb.js');
const { parseModule } = require('../src/parse.js');
const { buildModule, buildProjectModule, validateModule, createModule, createFunction, createBlock, emit, OP } = require('../src/ir.js');
const { assert, assertEqual } = require('./run.js');

async function flowCount(code, opts) {
  const t = await analyze(code, Object.assign({ typeDB: TDB }, opts || {}));
  assertEqual(t.warnings.length, 0,
    'expected 0 warnings, got: ' + JSON.stringify(t.warnings));
  return t.taintFlows.length;
}

const tests = [
  // =========================================================================
  // 1. Parser EOF termination & prototype/literal safety
  // =========================================================================
  {
    name: 'parse: unterminated constructs terminate with error instead of hanging',
    fn: () => {
      const broken = [
        '[1',
        'class A {',
        'switch (x) {',
        '({ a: 1',
        'const [a, b',
        'function f(a, b',
        '`hello ${x',
      ];
      for (const src of broken) {
        let threw = false;
        try {
          parseModule(src, 'eof.js');
        } catch (e) {
          threw = true;
        }
        assert(threw, 'expected parse error for unterminated: ' + src);
      }
    },
  },
  {
    name: 'parse: BINOP_PRECEDENCE rejects Object.prototype keys and string operators',
    fn: async () => {
      assertEqual(await flowCount(
        'class A { x = 1\n constructor(y) { document.body.innerHTML = y; } }\n new A(location.hash);'
      ), 1);
      assertEqual(await flowCount(
        'var a = "+"\n document.body.innerHTML = location.hash;'
      ), 1);
      assertEqual(await flowCount(
        'var b = "="\n document.body.innerHTML = location.hash;'
      ), 1);
      assertEqual(await flowCount(
        'var x = 1\n function toString() { document.body.innerHTML = location.hash; }\n toString();'
      ), 1);
    },
  },

  // =========================================================================
  // 2. Parser [no LineTerminator here] ASI & import/export recovery
  // =========================================================================
  {
    name: 'parse: ASI on return, break, continue, postfix ++, yield, and async',
    fn: async () => {
      assertEqual(await flowCount(
        'function f() { if (false) return\n document.body.innerHTML = location.hash; } f();'
      ), 1);
      assertEqual(await flowCount(
        'for (var i = 0; i < 1; i++) { if (false) break\n document.body.innerHTML = location.hash; }'
      ), 1);
      assertEqual(await flowCount(
        'var x = 1, y = 1; x\n ++y; if (y === 2) document.body.innerHTML = location.hash;'
      ), 1);
      assertEqual(await flowCount(
        'function async(x) { document.body.innerHTML = x; }\n async\n (location.hash);'
      ), 1);
    },
  },
  {
    name: 'parse: export/import recovery preserves subsequent code and unwraps export decls',
    fn: async () => {
      assertEqual(await flowCount(
        'export function f() { return 1; }\n document.body.innerHTML = location.hash;'
      ), 1);
      assertEqual(await flowCount(
        'export const h = location.hash;\n document.body.innerHTML = h;'
      ), 1);
      assertEqual(await flowCount(
        'import x from "y";\n document.body.innerHTML = location.hash;'
      ), 1);
      const ast = parseModule('import x from "y";\n var a = 1;', 'm.js');
      assertEqual(ast.body[0].type, 'ImportDeclaration');
      assertEqual(ast.body[0].source.value, 'y');
      assertEqual(ast.body.length, 2);
      // Dynamic import(...) parses as a call expression, not skipped statement.
      const dynAst = parseModule('import("./mod.js");', 'd.js');
      assertEqual(dynAst.body[0].type, 'ExpressionStatement');
      assertEqual(dynAst.body[0].expression.type, 'CallExpression');
      assertEqual(dynAst.body[0].expression.callee.name, 'import');
    },
  },

  // =========================================================================
  // 3. Parser grammar fixes (yield, await, destructuring, BigInt, class, loc)
  // =========================================================================
  {
    name: 'parse: yield assignment precedence, non-async await(), and async await /re/',
    fn: async () => {
      assertEqual(await flowCount(
        'function* g() { yield document.body.innerHTML = location.hash; } g();'
      ), 1);
      assertEqual(await flowCount(
        'function await(x) { document.body.innerHTML = x; } await(location.hash);'
      ), 1);
      assertEqual(await flowCount(
        'async function f() { var re = await /foo/g; document.body.innerHTML = location.hash; } f();'
      ), 1);
    },
  },
  {
    name: 'parse: cover-initialized arrow defaults, computed destructuring, BigInt key, NewExpression loc',
    fn: async () => {
      assertEqual(await flowCount(
        'const f = ({ a = location.hash }) => { document.body.innerHTML = a; }; f({});'
      ), 1);
      assertEqual(await flowCount(
        'const k = "h"; const o = { h: location.hash }; const { [k]: v } = o; document.body.innerHTML = v;'
      ), 1);
      assertEqual(await flowCount(
        'const o = { 1n: location.hash }; document.body.innerHTML = o["1"];'
      ), 1);
      const ast = parseModule('new Foo(1);', 'newloc.js');
      const newExpr = ast.body[0].expression;
      assertEqual(newExpr.type, 'NewExpression');
      assert(newExpr.loc != null && newExpr.loc.start.line === 1,
        'NewExpression must carry a non-null loc');
    },
  },
  {
    name: 'parse: class static{}, static(), async/generator methods, computed fields, private/keyword getters',
    fn: async () => {
      assertEqual(await flowCount(
        'class A {\n' +
        '  static h;\n' +
        '  static { this.h = location.hash; }\n' +
        '  static() { return 1; }\n' +
        '  async m() { return 2; }\n' +
        '  async *g() { yield 3; }\n' +
        '  *gen() { yield 4; }\n' +
        '  get default() { return 5; }\n' +
        '  get #priv() { return 6; }\n' +
        '}\n' +
        'document.body.innerHTML = A.h;'
      ), 1);
      assertEqual(await flowCount(
        'const k = "p"; class B { [k] = location.hash; }\n' +
        'document.body.innerHTML = new B().p;'
      ), 1);
    },
  },
  {
    name: 'parse & ir: deeply nested expressions, arrows, patterns, switches, and ternaries are O(1) stack',
    fn: () => {
      const N = 2500;
      const parens = '('.repeat(N) + '1' + ')'.repeat(N) + ';';
      assert(buildModule(parens, 'parens.js') != null);

      const arrs = '['.repeat(N) + '1' + ']'.repeat(N) + ';';
      assert(buildModule(arrs, 'arrs.js') != null);

      const arrows = 'a => '.repeat(1500) + 'a;';
      assert(buildModule(arrows, 'arrows.js') != null);

      const tern = 'c ? '.repeat(1500) + '1' + ' : 0'.repeat(1500) + ';';
      assert(buildModule(tern, 'tern.js') != null);

      const pat = 'const ' + '['.repeat(1500) + 'x' + ']'.repeat(1500) + ' = a;';
      assert(buildModule(pat, 'pat.js') != null);

      let sw = '';
      for (let i = 0; i < 600; i++) sw += 'switch (x) { case 1: ';
      sw += 'var y = 1;';
      for (let i = 0; i < 600; i++) sw += ' }';
      assert(buildModule(sw, 'sw.js') != null);
    },
  },

  // =========================================================================
  // 4. IR crash fixes (assumptions, loop condition ternaries, switch-continue, stack isolation)
  // =========================================================================
  {
    name: 'ir: with, undeclared compound += and ++ do not crash and record IR assumptions',
    fn: async () => {
      const t1 = await analyze('with (obj) { document.body.innerHTML = location.hash; }', { typeDB: TDB });
      assertEqual(t1.partial, false);
      assertEqual(t1.taintFlows.length, 1);
      assert(t1.assumptions.some(a => /with statement/.test(a.details || '')),
        'expected IR with-statement assumption');

      const t2 = await analyze('out += location.hash; count++; document.body.innerHTML = out;', { typeDB: TDB });
      assertEqual(t2.partial, false);
      assertEqual(t2.taintFlows.length, 1);
      // `out += …` / `count++` READ the undeclared name first (a
      // ReferenceError unless the environment supplies the global);
      // they never create one. The recorded assumption is therefore the
      // unknown-global read, not an "implicit global creation".
      assert(t2.assumptions.some(a => /global identifier `out` is not in the TypeDB/.test(a.details || '')),
        'expected unknown-global read assumption for `out`');
      assert(t2.assumptions.some(a => /global identifier `count` is not in the TypeDB/.test(a.details || '')),
        'expected unknown-global read assumption for `count`');
      assert(!t2.assumptions.some(a => /implicit global creation/.test(a.details || '')),
        'compound assignment must not be reported as creating a global');
    },
  },
  {
    name: 'ir: ternary and logical expressions in while/for/do-while conditions build valid CFG',
    fn: async () => {
      assertEqual(await flowCount(
        'var x = ""; while (a ? b : c) { x = location.hash; } document.body.innerHTML = x;'
      ), 1);
      assertEqual(await flowCount(
        'var x = ""; for (var i = 0; a ? (i < 1) : (i < 2); i++) { x = location.hash; } document.body.innerHTML = x;'
      ), 1);
      assertEqual(await flowCount(
        'var x = ""; do { x = location.hash; } while (a ? b : c); document.body.innerHTML = x;'
      ), 1);
    },
  },
  {
    name: 'ir: continue inside switch inside loop targets enclosing loop without crashing',
    fn: async () => {
      assertEqual(await flowCount(
        'for (var i = 0; i < 2; i++) {\n' +
        '  switch (i) {\n' +
        '    case 0: continue;\n' +
        '    case 1: document.body.innerHTML = location.hash; break;\n' +
        '  }\n' +
        '}'
      ), 1);
    },
  },
  {
    name: 'ir: _catchStack and _loopStack do not leak across nested function boundaries',
    fn: () => {
      const m = buildModule(
        'try {\n' +
        '  for (var i = 0; i < 1; i++) {\n' +
        '    function inner() { throw new Error("inner"); }\n' +
        '    inner();\n' +
        '  }\n' +
        '} catch (e) {}',
        'isolate.js'
      );
      validateModule(m);
    },
  },

  // =========================================================================
  // 5. Labeled statements & labeled break / continue
  // =========================================================================
  {
    name: 'ir: labeled break and continue resolve target loop and labeled blocks',
    fn: async () => {
      // Labeled block break skips sink.
      assertEqual(await flowCount(
        'outer: { if (true) break outer; document.body.innerHTML = location.hash; }'
      ), 0);
      // Labeled block break merges value into exit Phi.
      assertEqual(await flowCount(
        'var x = "safe"; outer: { x = location.hash; break outer; x = "clean"; } document.body.innerHTML = x;'
      ), 1);
      // Labeled break out of nested loop carries assignment.
      assertEqual(await flowCount(
        'var h = "safe";\n' +
        'outer: for (var i = 0; i < 2; i++) {\n' +
        '  for (var j = 0; j < 2; j++) { h = location.hash; break outer; }\n' +
        '  h = "clean";\n' +
        '}\n' +
        'document.body.innerHTML = h;'
      ), 1);
      // Labeled continue skips rest of outer loop iteration.
      assertEqual(await flowCount(
        'outer: for (var i = 0; i < 2; i++) {\n' +
        '  for (var j = 0; j < 2; j++) { continue outer; }\n' +
        '  document.body.innerHTML = location.hash;\n' +
        '}'
      ), 0);
    },
  },

  // =========================================================================
  // 6. Hoisting & slot-based closure captures
  // =========================================================================
  {
    name: 'ir: hoisted FunctionDeclaration captures lexical const/let and works as forward callback',
    fn: async () => {
      assertEqual(await flowCount(
        'const secret = location.hash;\n' +
        'function leak() { document.body.innerHTML = secret; }\n' +
        'leak();'
      ), 1);
      assertEqual(await flowCount(
        'function leak() { document.body.innerHTML = secret; }\n' +
        'const secret = location.hash;\n' +
        'leak();'
      ), 1);
      assertEqual(await flowCount(
        '{ const secret = location.hash; function leak() { document.body.innerHTML = secret; } leak(); }'
      ), 1);
      assertEqual(await flowCount(
        'addEventListener("click", fn);\n' +
        'function fn() { document.body.innerHTML = location.hash; }'
      ), 1);
      assertEqual(await flowCount(
        'addEventListener("click", fn);\n' +
        'const s = location.hash;\n' +
        'function fn() { document.body.innerHTML = s; }'
      ), 1);
    },
  },
  {
    name: 'ir: closure capture slots preserve early return, pre-reassignment, shadowed let, and nested calls',
    fn: async () => {
      // Early-returned closure before reassignment.
      assertEqual(await flowCount(
        'function make(c) {\n' +
        '  var x = location.hash;\n' +
        '  if (c) return function() { return x; };\n' +
        '  x = "safe";\n' +
        '  return function() { return x; };\n' +
        '}\n' +
        'document.body.innerHTML = make(true)();'
      ), 1);
      assertEqual(await flowCount(
        'function make(c) {\n' +
        '  var x = location.hash;\n' +
        '  if (c) return function() { return x; };\n' +
        '  x = "safe";\n' +
        '  return function() { return x; };\n' +
        '}\n' +
        'document.body.innerHTML = make(false)();'
      ), 0);
      // Direct call before later reassignment.
      assertEqual(await flowCount(
        'var x = location.hash;\n' +
        'function f() { return x; }\n' +
        'document.body.innerHTML = f();\n' +
        'x = "safe";'
      ), 1);
      // Shadowed block-scoped `let` closure escaping its block.
      assertEqual(await flowCount(
        'function outer() {\n' +
        '  let x = "safe";\n' +
        '  let fn;\n' +
        '  { let x = location.hash; fn = function() { return x; }; }\n' +
        '  return fn();\n' +
        '}\n' +
        'document.body.innerHTML = outer();'
      ), 1);
      // Nested helper calling closure after outer mutation (liveSlots + C3 cache key).
      assertEqual(await flowCount(
        'function outer() {\n' +
        '  var x = "safe";\n' +
        '  function f() { return x; }\n' +
        '  function callF() { return f(); }\n' +
        '  var a = callF();\n' +
        '  x = location.hash;\n' +
        '  return callF();\n' +
        '}\n' +
        'document.body.innerHTML = outer();'
      ), 1);
    },
  },
  {
    name: 'ir: buildProjectModule cross-file closures capture declarations across files',
    fn: async () => {
      const t = await analyze({
        'a.js': 'function leak() { document.body.innerHTML = sharedSecret; }',
        'b.js': 'const sharedSecret = location.hash; leak();',
      }, { typeDB: TDB, project: ['a.js', 'b.js'] });
      assertEqual(t.warnings.length, 0);
      assertEqual(t.taintFlows.length, 1);
    },
  },

  // =========================================================================
  // 7. Scoping, named FunctionExpression, arrow this, super, arguments
  // =========================================================================
  {
    name: 'ir: bare var preserves param, for(let) isolates outer let, named FunctionExpression self-calls',
    fn: async () => {
      assertEqual(await flowCount(
        'function f(x) { var x; return x; }\n' +
        'document.body.innerHTML = f(location.hash);'
      ), 1);
      assertEqual(await flowCount(
        'let i = location.hash;\n' +
        'for (let i = 0; i < 2; i++) {}\n' +
        'document.body.innerHTML = i;'
      ), 1);
      assertEqual(await flowCount(
        'var f = function self(n) { if (n) return self(false); return location.hash; };\n' +
        'document.body.innerHTML = f(true);'
      ), 1);
    },
  },
  {
    name: 'ir: arrow functions capture lexical this (even in escaped callbacks)',
    fn: async () => {
      assertEqual(await flowCount(
        'class Box {\n' +
        '  constructor() { this.h = location.hash; }\n' +
        '  start() { setTimeout(() => { document.body.innerHTML = this.h; }, 0); }\n' +
        '}\n' +
        'new Box().start();'
      ), 1);
    },
  },
  {
    name: 'ir: super.method() invokes overridden parent method and super(arg) forwards args',
    fn: async () => {
      assertEqual(await flowCount(
        'class Base { render(x) { document.body.innerHTML = x; } }\n' +
        'class Child extends Base { render(x) { super.render(x); } }\n' +
        'new Child().render(location.hash);'
      ), 1);
      assertEqual(await flowCount(
        'class Base { constructor(x) { this.v = x; } }\n' +
        'class Child extends Base { constructor() { super(location.hash); } }\n' +
        'document.body.innerHTML = new Child().v;'
      ), 1);
    },
  },
  {
    name: 'ir: arguments object models positional call arguments',
    fn: async () => {
      assertEqual(await flowCount(
        'function f() { document.body.innerHTML = arguments[0]; }\n' +
        'f(location.hash);'
      ), 1);
    },
  },

  // =========================================================================
  // 8. CFG & Phi soundness (switch, try/catch/finally, loops)
  // =========================================================================
  {
    name: 'ir: switch restores scope between cases and merges exit Phis across all cases',
    fn: async () => {
      // Non-last case taint must survive into post-switch Phi.
      assertEqual(await flowCount(
        'var x = "safe";\n' +
        'switch (k) {\n' +
        '  case "b": x = location.hash; break;\n' +
        '  case "a": x = "clean"; break;\n' +
        '}\n' +
        'document.body.innerHTML = x;'
      ), 1);
      // Case 1 assignment must NOT bleed into case 2 after break.
      assertEqual(await flowCount(
        'var x = "safe";\n' +
        'switch ("b") {\n' +
        '  case "a": x = location.hash; break;\n' +
        '  case "b": document.body.innerHTML = x; break;\n' +
        '}'
      ), 0);
      // Fall-through merges direct entry and preceding case scope.
      assertEqual(await flowCount(
        'var x = "safe";\n' +
        'switch ("a") {\n' +
        '  case "a": x = location.hash;\n' +
        '  case "b": document.body.innerHTML = x; break;\n' +
        '}'
      ), 1);
    },
  },
  {
    name: 'ir: try/catch/finally preserves pre-throw assignments, catch reachability, and finally on abrupt exits',
    fn: async () => {
      // Catch reachable even when try returns, and sees pre-throw assignment.
      assertEqual(await flowCount(
        'function f() {\n' +
        '  var x = "safe";\n' +
        '  try { x = location.hash; maybeThrow(); return 1; }\n' +
        '  catch (e) { document.body.innerHTML = x; }\n' +
        '}\n' +
        'f();'
      ), 1);
      // Pre-try value reaches catch if try throws before overwriting it.
      assertEqual(await flowCount(
        'var x = location.hash;\n' +
        'try { maybeThrow(); x = "clean"; }\n' +
        'catch (e) { document.body.innerHTML = x; }'
      ), 1);
      // Finally runs on return.
      assertEqual(await flowCount(
        'function f() { try { return "ok"; } finally { document.body.innerHTML = location.hash; } }\n' +
        'f();'
      ), 1);
      // Unconditional throw + finally leaves post-try code unreachable.
      assertEqual(await flowCount(
        'try { throw new Error("boom"); } finally {}\n' +
        'document.body.innerHTML = location.hash;'
      ), 0);
      // Throw inside inner try/finally propagates to outer catch after running finally.
      assertEqual(await flowCount(
        'try { try { throw location.hash; } finally { var cleaned = 1; } }\n' +
        'catch (e) { document.body.innerHTML = e; }'
      ), 1);
    },
  },
  {
    name: 'ir: loop continue/break Phis and destructuring assignments inside loops',
    fn: async () => {
      assertEqual(await flowCount(
        'var h = "safe";\n' +
        'do {\n' +
        '  if (cond) { h = location.hash; continue; }\n' +
        '} while (false);\n' +
        'document.body.innerHTML = h;'
      ), 1);
      assertEqual(await flowCount(
        'var x = "safe";\n' +
        'for (var i = 0; i < 2; i++) {\n' +
        '  if (i === 0) { x = location.hash; continue; }\n' +
        '  document.body.innerHTML = x;\n' +
        '}'
      ), 1);
      assertEqual(await flowCount(
        'var x = "safe";\n' +
        'for (var i = 0; i < 2; i++) {\n' +
        '  ({ a: x } = { a: location.hash });\n' +
        '}\n' +
        'document.body.innerHTML = x;'
      ), 1);
    },
  },

  // =========================================================================
  // 9. Expressions: short-circuit &&/||/??, postfix i++, delete, validateModule
  // =========================================================================
  {
    name: 'ir: LogicalExpression short-circuits &&, ||, and ??',
    fn: async () => {
      assertEqual(await flowCount(
        'false && (document.body.innerHTML = location.hash);'
      ), 0);
      assertEqual(await flowCount(
        'true || (document.body.innerHTML = location.hash);'
      ), 0);
      assertEqual(await flowCount(
        '("safe") ?? (document.body.innerHTML = location.hash);'
      ), 0);
      assertEqual(await flowCount(
        'null ?? (document.body.innerHTML = location.hash);'
      ), 1);
      assertEqual(await flowCount(
        'var h = location.hash; if (h === "a" && h === "b") { document.body.innerHTML = h; }'
      ), 0);
    },
  },
  {
    name: 'ir: postfix i++ returns old value while updating variable',
    fn: async () => {
      assertEqual(await flowCount(
        'var i = 0; var prev = i++;\n' +
        'if (prev === 0 && i === 1) document.body.innerHTML = location.hash;'
      ), 1);
      assertEqual(await flowCount(
        'var i = 0; var prev = i++;\n' +
        'if (prev === 1) document.body.innerHTML = location.hash;'
      ), 0);
    },
  },
  {
    name: 'ir: delete obj.prop and delete obj[key] remove heap fields',
    fn: async () => {
      assertEqual(await flowCount(
        'var o = { a: location.hash, b: "ok" };\n' +
        'delete o.a;\n' +
        'document.body.innerHTML = o.a;'
      ), 0);
      assertEqual(await flowCount(
        'var o = { a: location.hash };\n' +
        'delete o["a"];\n' +
        'document.body.innerHTML = o.a;'
      ), 0);
    },
  },
  {
    name: 'ir: validateModule detects broken terminator target, PHI order, SSA double-write, and asymmetric edges',
    fn: () => {
      // 1. Invalid jump target
      const m1 = createModule('bad1.js');
      const fn1 = createFunction(m1, '<top>', []);
      m1.top = fn1;
      const b1 = createBlock(m1);
      fn1.cfg = { entry: b1.id, exit: b1.id, blocks: new Map([[b1.id, b1]]) };
      emit(m1, b1, { op: OP.JUMP, target: 'B999' }, null);
      let threw1 = false;
      try { validateModule(m1); } catch (e) { threw1 = /target B999/.test(e.message); }
      assert(threw1, 'expected validateModule to reject invalid target');

      // 2. PHI after non-PHI
      const m2 = createModule('bad2.js');
      const fn2 = createFunction(m2, '<top>', []);
      m2.top = fn2;
      const b2 = createBlock(m2);
      fn2.cfg = { entry: b2.id, exit: b2.id, blocks: new Map([[b2.id, b2]]) };
      emit(m2, b2, { op: OP.CONST, dest: '%r1', value: 1 }, null);
      emit(m2, b2, { op: OP.PHI, dest: '%r2', incoming: [] }, null);
      emit(m2, b2, { op: OP.RETURN, value: '%r2' }, null);
      let threw2 = false;
      try { validateModule(m2); } catch (e) { threw2 = /PHI after non-PHI/.test(e.message); }
      assert(threw2, 'expected validateModule to reject PHI after non-PHI');

      // 3. SSA double-write
      const m3 = createModule('bad3.js');
      const fn3 = createFunction(m3, '<top>', []);
      m3.top = fn3;
      const b3 = createBlock(m3);
      fn3.cfg = { entry: b3.id, exit: b3.id, blocks: new Map([[b3.id, b3]]) };
      emit(m3, b3, { op: OP.CONST, dest: '%r1', value: 1 }, null);
      emit(m3, b3, { op: OP.CONST, dest: '%r1', value: 2 }, null);
      emit(m3, b3, { op: OP.RETURN, value: '%r1' }, null);
      let threw3 = false;
      try { validateModule(m3); } catch (e) { threw3 = /SSA violation/.test(e.message); }
      assert(threw3, 'expected validateModule to reject SSA double-write');

      // 4. Asymmetric CFG edge
      const m4 = createModule('bad4.js');
      const fn4 = createFunction(m4, '<top>', []);
      m4.top = fn4;
      const b4a = createBlock(m4);
      const b4b = createBlock(m4);
      b4a.succs.push(b4b.id); // missing b4b.preds.push(b4a.id)
      fn4.cfg = { entry: b4a.id, exit: b4b.id, blocks: new Map([[b4a.id, b4a], [b4b.id, b4b]]) };
      emit(m4, b4a, { op: OP.JUMP, target: b4b.id }, null);
      emit(m4, b4b, { op: OP.UNREACHABLE }, null);
      let threw4 = false;
      try { validateModule(m4); } catch (e) { threw4 = /asymmetric edge/.test(e.message); }
      assert(threw4, 'expected validateModule to reject asymmetric edges');
    },
  },
];

module.exports = { tests };
