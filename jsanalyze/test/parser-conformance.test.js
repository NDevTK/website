// parser-conformance.test.js — regression suite for the lexer / parser
// conformance review (issues P1–P12).
//
// Two failure modes matter for a security analyser: valid JavaScript that
// is rejected or silently mis-parsed (the file is abandoned or analysed
// wrongly, and findings are lost), and invalid JavaScript that is accepted
// (a broken file looks like a clean scan). Every case here pins one of the
// two. Expected spans are the ones acorn reports for the same input.

'use strict';

const { parseModule, createTokenStream } = require('../src/parse.js');
const { analyze } = require('../src/index.js');
const { assert, assertEqual, assertDeepEqual } = require('./run.js');

const parse = (src, opts) => parseModule(src, 'conf.js', opts);
const stmtTypes = (src, opts) => parse(src, opts).body.map(s => s.type);
const firstExpr = (src) => {
  const s = parse(src).body[0];
  return s.type === 'ExpressionStatement' ? s.expression : s.declarations[0].init;
};
const span = (n) => [n.start, n.end];
const locEnd = (n) => n.loc.end.line + ':' + n.loc.end.column;

// Parses, expecting a positioned SyntaxError: `file: message (line:col)`.
function syntaxError(src, opts) {
  let err = null;
  try { parseModule(src, 'conf.js', opts); } catch (e) { err = e; }
  assert(err !== null, 'expected a syntax error for: ' + JSON.stringify(src));
  assert(err instanceof SyntaxError, 'expected a SyntaxError, got ' + err + ' for: ' + JSON.stringify(src));
  const m = /^conf\.js: [\s\S]+ \((\d+):(\d+)\)$/.exec(err.message);
  assert(m, 'error message must be `file: message (line:col)`, got: ' + err.message);
  assertEqual(err.loc.line, Number(m[1]), 'loc.line matches message for: ' + JSON.stringify(src));
  assertEqual(err.loc.column, Number(m[2]), 'loc.column matches message for: ' + JSON.stringify(src));
  assert(err.loc.column >= 0 && err.pos >= 0 && err.pos <= src.length, 'position in range: ' + err.message);
  assertEqual(err.file, 'conf.js');
  return err;
}
function rejectsAll(sources, opts) {
  for (const src of sources) syntaxError(src, opts);
}
function acceptsAll(sources, opts) {
  for (const src of sources) {
    let err = null;
    try { parseModule(src, 'conf.js', opts); } catch (e) { err = e; }
    assert(err === null, 'expected to parse: ' + JSON.stringify(src) + ' — ' + (err && err.message));
  }
}
// `a / b / c` parsed as two divisions (never as a RegExp literal `/ b /`).
function isDivisionChain(node) {
  return node.type === 'BinaryExpression' && node.operator === '/' &&
    node.left.type === 'BinaryExpression' && node.left.operator === '/';
}
function at(src, line, column) {
  const e = syntaxError(src);
  assertEqual(e.loc.line + ':' + e.loc.column, line + ':' + column, 'error position for ' + JSON.stringify(src) + ' (' + e.message + ')');
  return e;
}

const tests = [
  // =========================================================================
  // P1 — RegExp vs division is decided by grammar position
  // =========================================================================
  {
    name: 'P1: `/` after a keyword-named property is division',
    fn: () => {
      for (const kw of ['default', 'return', 'in', 'new', 'delete', 'typeof', 'case', 'void', 'throw',
        'instanceof', 'do', 'else', 'export', 'extends', 'if', 'while', 'for', 'with', 'this', 'class']) {
        const one = firstExpr('x = a.' + kw + ' / 2').right;
        assertEqual(one.type, 'BinaryExpression', '.' + kw + ' / 2');
        assertEqual(one.left.property.name, kw);
        assertDeepEqual(stmtTypes('x = a.' + kw + ' / 2 / 3'), ['ExpressionStatement']);
        assert(isDivisionChain(firstExpr('x = a.' + kw + ' / 2 / 3').right), '.' + kw + ' / 2 / 3 is two divisions');
        assert(isDivisionChain(firstExpr('x = a?.' + kw + ' / 2 / 3').right), '?.' + kw + ' / 2 / 3 is two divisions');
      }
    },
  },
  {
    name: 'P1: `/` after a call of a keyword-named method is division',
    fn: () => {
      for (const src of ['x = arr.with(0, 1) / 2 / 3', 'x = a.if(b) / 2 / 3', 'x = a.while(b) / 2 / 3', 'x = a.for(b) / 2 / 3']) {
        assertDeepEqual(stmtTypes(src), ['ExpressionStatement']);
        assert(isDivisionChain(firstExpr(src).right), src);
      }
    },
  },
  {
    name: 'P1: `/` after a `}` that closes an expression is division',
    fn: () => {
      assertEqual(firstExpr('x = {} / 2').right.type, 'BinaryExpression');
      assertEqual(firstExpr('var r = {valueOf(){return 4}} / 2').type, 'BinaryExpression');
      for (const src of ['x = function(){} / 2 / 3', 'x = class {} / 2 / 3', 'x = `${a}` / 2 / 3',
        'x = {a: 1} / 2 / 3', 'x = a++ / 2 / 3', 'x = (b) / 2 / 3', 'x = b[c] / 2 / 3', 'x = this / 2 / 3',
        'x = /r/g / 2 / 3', 'x = "s" / 2 / 3', 'x = 1 / 2 / 3', 'x = let / 2 / 3', 'x = async / 2 / 3', 'x = of / 2 / 3']) {
        assertDeepEqual(stmtTypes(src), ['ExpressionStatement'], src);
        assert(isDivisionChain(firstExpr(src).right), src);
      }
      // A substitution containing an object literal and division.
      const tpl = firstExpr('x = `a${ {} / 2 / 3 }b`').right;
      assert(isDivisionChain(tpl.expressions[0]), 'division inside template substitution');
    },
  },
  {
    name: 'P1: `/` where a statement or operand starts is a RegExp literal',
    fn: () => {
      const isRegexCall = (stmt) => {
        const e = stmt.expression;
        return e.type === 'CallExpression' && e.callee.object.type === 'Literal' &&
          typeof e.callee.object.value.pattern === 'string';
      };
      for (const [src, pick] of [
        ['if (a) /b/.test(c)', s => s.consequent],
        ['while (a) /b/.test(c)', s => s.body],
        ['for (;;) /b/.test(c)', s => s.body],
        ['with (a) /b/.test(c)', s => s.body],
        ['if (a) x; else /b/.test(c)', s => s.alternate],
        ['do /b/.test(c); while (a)', s => s.body],
      ]) {
        assert(isRegexCall(pick(parse(src).body[0])), src);
      }
      for (const src of ['{} /b/.test(c)', 'if (a) {} /b/.test(c)', 'function f(){} /b/.test(c)', 'class A {} /b/.test(c)', 'l: /b/.test(c)']) {
        const body = parse(src).body;
        const last = body[body.length - 1];
        assert(isRegexCall(last.type === 'LabeledStatement' ? last.body : last), src);
      }
      for (const src of ['x = /=/', 'f(/a/)', '[/a/]', 'x = !/a/', 'x = typeof /a/', 'x = a ? /b/ : /c/', 'x = y in /a/',
        'x = y instanceof /a/', 'x = a, /b/', 'x = () => /a/', 'x = `${/}/.source}`', 'x = a + /b/.source']) {
        acceptsAll([src]);
      }
      const y = parse('function* g(){ yield /a/ }').body[0].body.body[0].expression;
      assertEqual(y.argument.value.pattern, 'a');
      // …and after an operand across a line break it is still division.
      assert(isDivisionChain(parse('a\n/b/g').body[0].expression), 'a\\n/b/g');
      assertDeepEqual(stmtTypes('x = a++\n/b/g'), ['ExpressionStatement']);
    },
  },
  {
    name: 'P1: template `}` vs block `}` — nested templates, objects and functions in substitutions',
    fn: () => {
      for (const src of ['x = `${`${`a`}`}`', 'x = `${{a: `${b}`}}`', 'x = `${function(){ return `}` }}`', 'x = `${a} }`',
        'x = `$`', 'x = `$$ {}`', 'x = `\\${a}`', 'x = `\\``', 'x = `a${b}c${d}e`', 'x = ``']) {
        assertDeepEqual(stmtTypes(src), ['ExpressionStatement'], src);
      }
      const t = firstExpr('x = `a${b}c${d}e`').right;
      assertDeepEqual(t.quasis.map(q => q.value.cooked), ['a', 'c', 'e']);
      assertDeepEqual(t.quasis.map(q => q.tail), [false, false, true]);
    },
  },
  {
    name: 'P1: the module pre-scan reads the same tokens as the parser and never throws',
    fn: async () => {
      // A mis-lexed `/` used to swallow the rest of the line — including the import.
      const labels = (src) => {
        const ts = createTokenStream(src, 'scan.js');
        const out = [];
        for (let t = ts.getToken(); t.type.label !== 'eof'; t = ts.getToken()) out.push(t.type.label);
        return out.join(' ');
      };
      assertEqual(labels('x = {} / 2; import y from "./m.js"'), 'name = { } / num ; import name name string');
      assertEqual(labels('x = a.default / 2 / 3'), 'name = name . default / num / num');
      assertEqual(labels('x = /[/]/g'), 'name = regexp');
      assertEqual(labels('x = `a${b}c`'), 'name = ` template ${ name } template `');
      // Unparseable input: the stream ends at the error instead of throwing.
      const broken = createTokenStream('import a from "./m.js"; var = ;', 'scan.js');
      assert(broken.error instanceof SyntaxError, 'error is reported on the stream');
      assertEqual(createTokenStream('var s = "abc\n import', 'scan.js').getToken().type.label, 'var');
      assertEqual(createTokenStream('x = /(/; import "m"', 'scan.js').error, null, 'pattern validity is not the scanner\'s business');

      const t = await analyze({
        'a.js': 'export const scale = {valueOf(){ return 4 }} / 2;\nexport const h = location.hash;',
        'b.js': 'import { h } from "./a.js"; const half = h.default / 2 / 3; document.body.innerHTML = h;',
      });
      assertEqual(t.partial, false, 'no parse failure: ' + JSON.stringify(t.warnings.map(w => w.message)));
      assertEqual(t.taintFlows.length, 1, 'cross-module flow found');
      // A broken module is a partial trace, not an exception out of analyze().
      const bad = await analyze('import x from "./m.js"; var = ;');
      assertEqual(bad.partial, true);
    },
  },

  // =========================================================================
  // P2 — a block-bodied arrow function ends the expression
  // =========================================================================
  {
    name: 'P2: ASI applies after a block-bodied arrow function',
    fn: () => {
      assertDeepEqual(stmtTypes('var f = () => {}\n(function(){ g() })()'), ['VariableDeclaration', 'ExpressionStatement']);
      assertDeepEqual(stmtTypes('var f = () => {}\n[1].forEach(h)'), ['VariableDeclaration', 'ExpressionStatement']);
      assertDeepEqual(stmtTypes('const f = async () => {}\n(async () => {})()'), ['VariableDeclaration', 'ExpressionStatement']);
      assertDeepEqual(stmtTypes('x = () => {}\n`t`'), ['ExpressionStatement', 'ExpressionStatement']);
      assertDeepEqual(stmtTypes('x = a => {}\n/re/.test(y)'), ['ExpressionStatement', 'ExpressionStatement']);
      assertDeepEqual(stmtTypes('x = () => {}\n++y'), ['ExpressionStatement', 'ExpressionStatement']);
      const members = parse('class A { a = () => {}\n *g(){} }').body[0].body.body;
      assertDeepEqual(members.map(m => m.type), ['PropertyDefinition', 'MethodDefinition']);
      assertEqual(members[1].value.generator, true);
      // The arrow is the whole right-hand side.
      assertEqual(parse('var f = () => {}\n(g)()').body[0].declarations[0].init.type, 'ArrowFunctionExpression');
    },
  },
  {
    name: 'P2: nothing can be applied to an arrow function without parentheses',
    fn: () => {
      rejectsAll(['x = () => {} (1)', 'x = a => {}.b', 'x = a => {} + 1', 'x = a => {} = 1', 'x = y => {} ? 1 : 2',
        'x = a => {} `t`', 'x = a + b => c', 'x = !a => c', 'x = new a => c', 'x = a || b => c', 'x = typeof a => 1',
        'a => {} /x/g', 'x = (a, b)\n=> 1', 'x = a\n=> 1', 'x = async (a)\n=> 1', '()', '() + 1']);
      acceptsAll(['x = (a => {})(1)', 'x = a => ({}).b', 'x = a => b => c', 'x = a ? (b) => c : d', 'x = a ? b => c : d',
        'x = a ? b : c => d', 'x = a = b => c', 'f(a => b, c)', '[a => b]', '({a: b => c})', 'x = y => {}, 1',
        'x = () => {}\n, y = 1', 'x = a => b ? c : d']);
      // An expression-bodied arrow continues across the line break, as the grammar says.
      assertDeepEqual(stmtTypes('x = a => b\n(c)'), ['ExpressionStatement']);
      assertEqual(firstExpr('x = a => b\n(c)').right.body.type, 'CallExpression');
      // Ternary with arrow branches keeps its shape.
      const c = firstExpr('x = a ? b => c : d').right;
      assertEqual(c.type, 'ConditionalExpression');
      assertEqual(c.consequent.type, 'ArrowFunctionExpression');
      assertEqual(c.alternate.name, 'd');
    },
  },

  // =========================================================================
  // P3 — template escapes
  // =========================================================================
  {
    name: 'P3: invalid escapes are legal in tagged templates only',
    fn: () => {
      const call = firstExpr('var p = String.raw`C:\\users\\x`;');
      assertEqual(call.type, 'CallExpression');
      const strings = call.arguments[0];
      assertEqual(strings.elements[0].value, undefined, 'cooked value of an invalid escape is undefined');
      assertDeepEqual(strings._templateRaw, ['C:\\users\\x']);
      for (const src of ['x = t`\\u`', 'x = t`\\u{}`', 'x = t`\\x4`', 'x = t`\\1`', 'x = t`\\08`', 'x = t`\\u{110000}`',
        'x = t`a${b}\\xg${c}\\u00`', 'x = a.b`\\u`', 'x = a()`\\u`', 'x = a`\\u``\\x`']) {
        acceptsAll([src]);
      }
      const multi = firstExpr('x = t`ok${b}\\xg`').right.arguments[0];
      assertEqual(multi.elements[0].value, 'ok');
      assertEqual(multi.elements[1].value, undefined);
      assertDeepEqual(multi._templateRaw, ['ok', '\\xg']);
      // Untagged: still a syntax error, reported at the escape.
      at('x = `C:\\users`', 1, 7);
      rejectsAll(['x = `\\u`', 'x = `\\u{}`', 'x = `\\x4`', 'x = `\\1`', 'x = `\\08`', 'x = `a${b}\\u00`']);
      // Valid escapes are unchanged.
      assertEqual(firstExpr('x = `\\0\\n\\x41\\u0042\\u{43}`').right.quasis[0].value.cooked, '\0\nABC');
      assertEqual(firstExpr('x = "\\08"').right.value, '\x008', 'legacy string escapes are untouched');
    },
  },
  {
    name: 'P3: template raw and cooked values normalise CR / CRLF to LF',
    fn: () => {
      const q = firstExpr('x = `a\r\nb\rc\\\r\nd`').right.quasis[0];
      assertEqual(q.value.raw, 'a\nb\nc\\\nd');
      assertEqual(q.value.cooked, 'a\nb\ncd');
      const tagged = firstExpr('x = t`a\r\nb\\\r\nc`').right.arguments[0];
      assertDeepEqual(tagged._templateRaw, ['a\nb\\\nc']);
      // Line counting treats CRLF as one terminator.
      const after = parse('x = `a\r\nb`;\r\ny').body[1];
      assertEqual(after.loc.start.line, 3);
    },
  },

  // =========================================================================
  // P4 — contextual keywords
  // =========================================================================
  {
    name: 'P4: `get` / `set` followed by a line break still introduce an accessor',
    fn: () => {
      const obj = firstExpr('var o = { get\nx(){ return 1 }, set\nx(v){} }');
      assertDeepEqual(obj.properties.map(p => p.kind + ':' + p.key.name), ['get:x', 'set:x']);
      const cls = parse('class A { get\nx(){} static set\ny(v){} static\nz(){} }').body[0].body.body;
      assertDeepEqual(cls.map(m => m.type + ':' + m.kind + ':' + m.key.name + ':' + m.static),
        ['MethodDefinition:get:x:false', 'MethodDefinition:set:y:true', 'MethodDefinition:method:z:true']);
      // `async` DOES carry a line-break restriction.
      const asyncField = parse('class A { async\nx(){} }').body[0].body.body;
      assertDeepEqual(asyncField.map(m => m.type + ':' + m.key.name), ['PropertyDefinition:async', 'MethodDefinition:x']);
      assertEqual(asyncField[1].value.async, false);
      rejectsAll(['({ async\nx(){} })']);
    },
  },
  {
    name: 'P4: modifier words are ordinary names when no member name follows',
    fn: () => {
      const cls = parse('class A { get(){} set(){} static(){} async(){} get = 1; static = 2; async; set }').body[0].body.body;
      assertDeepEqual(cls.map(m => m.type === 'MethodDefinition' ? 'm:' + m.kind + ':' + m.key.name : 'f:' + m.key.name),
        ['m:method:get', 'm:method:set', 'm:method:static', 'm:method:async', 'f:get', 'f:static', 'f:async', 'f:set']);
      const obj = firstExpr('x = { get: 1, set: 2, async: 3, static: 4, get, set, async, get(){}, async(){} }').right;
      assertDeepEqual(obj.properties.map(p => p.kind + ':' + p.key.name + ':' + p.method),
        ['init:get:false', 'init:set:false', 'init:async:false', 'init:static:false', 'init:get:false', 'init:set:false',
          'init:async:false', 'init:get:true', 'init:async:true']);
      const acc = parse('class A { static get [k](){} get #p(){} set "q r"(v){} get 1(){} }').body[0].body.body;
      assertDeepEqual(acc.map(m => m.kind + ':' + m.static + ':' + m.computed), ['get:true:true', 'get:false:false', 'set:false:false', 'get:false:false']);
      assertEqual(acc[1].key.name, '#p');
      rejectsAll(['({ get a(x){} })', '({ set a(){} })', 'class A { get a(x){} }', 'class A { set a(){} }', 'class A { set a(...v){} }',
        '({ get a: 1 })', '({ async a: 1 })', '({ *a: 1 })', 'class A { get x }', 'class A { *x }', 'class A { async x }']);
    },
  },
  {
    name: 'P4: `yield` is an identifier outside generators and an operator inside',
    fn: () => {
      const body = parse('function yield(x){ return x } yield(1)').body;
      assertEqual(body[1].expression.type, 'CallExpression');
      assertEqual(body[1].expression.callee.name, 'yield');
      assertEqual(firstExpr('var yield = 1; ').value, 1);
      assertEqual(parse('var yield; x = yield * 2').body[1].expression.right.type, 'BinaryExpression');
      assertEqual(parse('function f(){ return yield\n(1) }').body[0].body.body[0].argument.type, 'CallExpression');
      rejectsAll(['yield 1', 'function f(){ yield x }']);
      const gen = (src) => parse('function* g(){ ' + src + ' }').body[0].body.body[0].expression;
      assertEqual(gen('yield(1)').type, 'YieldExpression');
      assertEqual(gen('yield').argument, null);
      assertEqual(gen('yield\n1').argument, null);
      assertEqual(gen('yield* a').delegate, true);
      assertEqual(gen('x = yield a ? b : c').right.argument.type, 'ConditionalExpression');
      assertEqual(gen('yield yield yield').argument.argument.type, 'YieldExpression');
      // Not a generator any more inside a nested function or arrow.
      acceptsAll(['function* g(){ function h(){ yield(1) } }', 'function* g(){ x = () => yield }']);
      rejectsAll(['function* g(){ a + yield }', 'function* g(){ yield ? 1 : 2 }', 'function* g(){ yield\n* 2 }', 'function* g(){ yield = 1 }']);
    },
  },
  {
    name: 'P4: `await` is an identifier in plain functions and an operator in async ones',
    fn: () => {
      const body = parse('function await(x){} await(1)').body;
      assertEqual(body[1].expression.type, 'CallExpression');
      assertEqual(parse('function f(){ return await(1) }').body[0].body.body[0].argument.type, 'CallExpression');
      assertEqual(parse('var await; x = await + 1').body[1].expression.right.type, 'BinaryExpression');
      rejectsAll(['function f(){ await x }', 'async function f(){ function g(){ await x } }', 'async function f(){ x = () => await 1 }',
        'async function f(){ await }', 'function f(){ for await (a of b); }', 'function f(){ await using x = y }']);
      const inAsync = (src) => parse('async function f(){ ' + src + ' }').body[0].body.body[0].expression;
      assertEqual(inAsync('await(1)').type, 'AwaitExpression');
      assertEqual(inAsync('await /re/').argument.value.pattern, 're');
      assertEqual(inAsync('await a.b()').argument.type, 'CallExpression');
      // Module goal: top-level await is always the operator.
      assertEqual(parse('await(1)', { sourceType: 'module' }).body[0].expression.type, 'AwaitExpression');
      // Script top level (routinely an ES module in disguise): operand on the same line.
      assertEqual(parse('await fetch(u)').body[0].expression.type, 'AwaitExpression');
      assertEqual(parse('x = await\ny').body.length, 2);
      assertEqual(parse('var await; for (await of xs);').body[1].left.name, 'await');
      acceptsAll(['async function f(){ for await (const a of b); await using r = g(); }', 'x = async function(){ await\nx }']);
    },
  },
  {
    name: 'P4: `async`, `let`, `of`, `static` and friends as plain identifiers',
    fn: () => {
      acceptsAll(['var yield, await, let, static, async, of, get, set, using;', 'async(x)', 'x = async', 'async\nx => 1',
        'var async; async\n(x)', 'async: for(;;) break async', 'yield: 1', 'await: 1', 'let\nfoo', 'let = 1', 'x = let + 1',
        'for (let in o);', 'for (async of => {};;) break;', 'a = of / 2', 'async = 1']);
      assertEqual(parse('async(x)').body[0].expression.type, 'CallExpression');
      assertEqual(parse('async (x) => 1').body[0].expression.type, 'ArrowFunctionExpression');
      assertEqual(parse('async x => 1').body[0].expression.async, true);
      assertDeepEqual(stmtTypes('async\nfunction f(){}'), ['ExpressionStatement', 'FunctionDeclaration']);
      assertEqual(parse('async function f(){}').body[0].async, true);
      assertDeepEqual(stmtTypes('let\n[a] = b'), ['VariableDeclaration']);
      rejectsAll(['async\n(x) => 1', 'if (1) let [a] = b', 'for (async of x);', 'async x', 'x = async y']);
    },
  },

  // =========================================================================
  // P5 — the for-init `in` restriction does not leak
  // =========================================================================
  {
    name: 'P5: `in` is an operator again inside every nested construct of a for-init',
    fn: () => {
      for (const src of [
        'for (x = a ? b in c : d; false;) {}',
        'for (var o = function(p = a in b){}; false;) {}',
        'for (var o = function(){ return a in b }; false;) {}',
        'for (var i = (a in b); false;);',
        'for (var i = [a in b]; false;);',
        'for (var i = {x: a in b}; false;);',
        'for (var i = {[a in b]: 1}; false;);',
        'for (var i = f(a in b); false;);',
        'for (var i = new F(a in b); false;);',
        'for (var i = `${a in b}`; false;);',
        'for (var i = a[b in c]; false;);',
        'for (var i = a?.[b in c]; false;);',
        'for (var i = () => { a in b }; false;);',
        'for (var {[a in b]: c} = d; false;);',
        'for (var [c = (a in b)] = d; false;);',
        'for (var {c = [a in b]} = d; false;);',
        'for (var i = class { [a in b](){} }; false;);',
        'for (var i = class { m(p = a in b){ return a in b } }; false;);',
        'for (var i = class { static { a in b } }; false;);',
        'for (var i = class extends (a in b) {}; false;);',
        'for (var i = (p = a in b) => 1; false;);',
        'for (var i = {m(p = a in b){}}; false;);',
        'for ((a in b);;) break;',
        'for (a in b in c);',
        'for (var a in b in c);',
        'for (;a in b;) break;',
      ]) {
        acceptsAll([src]);
      }
      const fields = parse('for (var o = class { x = a in b }; false;) {}').body[0].init.declarations[0].init.body.body;
      assertEqual(fields.length, 1);
      assertEqual(fields[0].value.operator, 'in');
      const cond = parse('for (x = a ? b in c : d; false;) {}').body[0].init.right;
      assertEqual(cond.consequent.operator, 'in');
    },
  },
  {
    name: 'P5: the restriction itself still holds where the grammar says so',
    fn: () => {
      assertDeepEqual(stmtTypes('for (a in b);'), ['ForInStatement']);
      assertDeepEqual(stmtTypes('for (var a in b);'), ['ForInStatement']);
      assertDeepEqual(stmtTypes('for (var a = 1 in b);'), ['ForInStatement'], 'Annex B initialiser');
      rejectsAll(['for (var i = a in b; false;);', 'for (i = a in b; false;);', 'for (var i = a ? b : c in d; false;);',
        'for (var i = () => a in b; false;);', 'for (let a = 1 in x);', 'for (var a = 1 of x);', 'for (var a, b in x);',
        'for ("a" in b;;);', 'for (a + b of x);', 'for (a, b of c);']);
    },
  },

  // =========================================================================
  // P6 — exact spans
  // =========================================================================
  {
    name: 'P6: classes, patterns and calls end at their closing bracket',
    fn: () => {
      const cls = parse('class A { m(){} }\nfoo()').body[0];
      assertDeepEqual(span(cls), [0, 17]);
      assertDeepEqual(span(cls.body), [8, 17]);
      assertDeepEqual(span(cls.body.body[0]), [10, 15]);
      assertDeepEqual(span(cls.body.body[0].value), [11, 15], 'a method value starts at its `(`');
      assertDeepEqual(span(firstExpr('x = class { a = 1; static b; }').right), [4, 30]);
      assertDeepEqual(span(parse('var {a, b} = c').body[0].declarations[0].id), [4, 10]);
      assertDeepEqual(span(parse('var [a, , b] = c').body[0].declarations[0].id), [4, 12]);
      assertDeepEqual(span(parse('function f({a}, [b]) {}').body[0].params[0]), [11, 14]);
      const call = parse('f(\n a,\n b\n)').body[0].expression;
      assertDeepEqual(span(call), [0, 11]);
      assertEqual(locEnd(call), '4:1');
      assertEqual(locEnd(parse('new F(\n1\n)').body[0].expression), '3:1');
      const prog = parse('\n  a;\n');
      assertDeepEqual(span(prog), [0, 6]);
      assertEqual(prog.loc.start.line + ':' + prog.loc.start.column + '-' + locEnd(prog), '1:0-3:0');
    },
  },
  {
    name: 'P6: statements include their label and terminating semicolon',
    fn: () => {
      const loop = parse('l: for (;;) { break l; }').body[0].body.body.body[0];
      assertDeepEqual(span(loop), [14, 22]);
      assertDeepEqual(span(loop.label), [20, 21]);
      const cont = parse('l: for (;;) { continue l }').body[0].body.body.body[0];
      assertDeepEqual(span(cont), [14, 24]);
      assertDeepEqual(span(cont.label), [23, 24]);
      const fnBody = (src) => parse(src).body[0].body.body[0];
      assertDeepEqual(span(fnBody('function f() { return }')), [15, 21]);
      assertDeepEqual(span(fnBody('function f() { return; }')), [15, 22]);
      assertDeepEqual(span(fnBody('function f() { return x; }')), [15, 24]);
      assertDeepEqual(span(fnBody('function f() { return x }')), [15, 23]);
      assertDeepEqual(span(fnBody('function f() { throw x; }')), [15, 23]);
      assertDeepEqual(span(parse('export default a;').body[0]), [0, 17]);
      assertDeepEqual(span(parse('do x; while (y);').body[0]), [0, 16]);
      assertDeepEqual(span(parse('var a = 1, b;').body[0]), [0, 13]);
      assertDeepEqual(span(parse('debugger;').body[0]), [0, 9]);
      assertDeepEqual(stmtTypes('a;;b'), ['ExpressionStatement', 'EmptyStatement', 'ExpressionStatement']);
    },
  },
  {
    name: 'P6: import / export nodes carry spans, and literals their source text',
    fn: () => {
      const imp = parse('import a from "m"').body[0];
      assertDeepEqual(span(imp), [0, 17]);
      assertDeepEqual(span(imp.source), [14, 17]);
      assertEqual(imp.source.raw, '"m"');
      assertEqual(imp.source.value, 'm');
      assertEqual(imp.source.loc.start.column, 14);
      assertDeepEqual(span(imp.specifiers[0]), [7, 8]);
      const named = parse("import d, { a, b as c } from 'm';").body[0];
      assertDeepEqual(named.specifiers.map(s => s.type + ':' + s.start + '-' + s.end),
        ['ImportDefaultSpecifier:7-8', 'ImportSpecifier:12-13', 'ImportSpecifier:15-21']);
      assertDeepEqual(span(named), [0, 33]);
      const ns = parse('import * as n from "m"').body[0].specifiers[0];
      assertDeepEqual([ns.type, ns.start, ns.end, ns.local.name], ['ImportNamespaceSpecifier', 7, 13, 'n']);
      const exp = parse('export { a, b as c } from "m";').body[0];
      assertDeepEqual(exp.specifiers.map(s => s.start + '-' + s.end + ':' + s.local.name + '>' + s.exported.name), ['9-10:a>a', '12-18:b>c']);
      assertDeepEqual(span(exp.source), [26, 29]);
      assertDeepEqual(span(parse('export * as ns from "m"').body[0].source), [20, 23]);
      const withAttrs = parse('import j from "./d.json" with { type: "json" };').body[0];
      assertEqual(withAttrs.attributes[0].value.value, 'json');
      assertDeepEqual(span(withAttrs), [0, 47]);
      assertEqual(firstExpr("x = 'a\\'b'").right.raw, "'a\\'b'");
      assertEqual(firstExpr('x = 0x1F').right.raw, '0x1F');
      assertEqual(firstExpr('x = /a\\/b/gi').right.raw, '/a\\/b/gi');
    },
  },
  {
    name: 'P6: parenthesised operands widen the parent, not the operand',
    fn: () => {
      const aw = parse('async function f(){ await (b) }').body[0].body.body[0].expression;
      assertDeepEqual(span(aw), [20, 29]);
      assertDeepEqual(span(aw.argument), [27, 28]);
      const nw = parse('x = new (A)').body[0].expression.right;
      assertDeepEqual(span(nw), [4, 11]);
      assertDeepEqual(span(parse('x = new (A)(1)').body[0].expression.right), [4, 14]);
      assertDeepEqual(span(parse('(a) + (b)').body[0].expression), [0, 9]);
      assertDeepEqual(span(parse('x = (a, b)').body[0].expression.right), [5, 9]);
      assertDeepEqual(span(parse('x = a => (b)').body[0].expression.right), [4, 12]);
      assertDeepEqual(span(parse('x = !(b)').body[0].expression.right), [4, 8]);
      assertDeepEqual(span(parse('x = (b)++').body[0].expression.right), [4, 9]);
      assertDeepEqual(span(parse('x = (f)(a)').body[0].expression.right), [4, 10]);
      assertDeepEqual(span(parse('x = (a).b').body[0].expression.right), [4, 9]);
      assertDeepEqual(span(parse('x = y ? (a) : (b)').body[0].expression.right), [4, 17]);
      assertDeepEqual(span(parse('x = [...(a)]').body[0].expression.right.elements[0]), [5, 11]);
      assertDeepEqual(span(parse('x = {k: (v)}').body[0].expression.right.properties[0]), [5, 11]);
      assertDeepEqual(span(parse('var a = (1);').body[0].declarations[0]), [4, 11]);
      assertDeepEqual(span(parse('(a);').body[0]), [0, 4]);
    },
  },
  {
    name: 'P6: members, accessors, templates and tagged templates',
    fn: () => {
      const cls = parse('class A { static get x(){} #p = 1; static { a } [k] = 2\n }').body[0].body.body;
      assertDeepEqual(cls.map(span), [[10, 26], [27, 34], [35, 47], [48, 55]]);
      assertDeepEqual(span(cls[0].key), [21, 22]);
      const obj = firstExpr('x = { get a(){}, async *b(){}, [c]: 1, d }').right;
      assertDeepEqual(obj.properties.map(span), [[6, 15], [17, 29], [31, 37], [39, 40]]);
      assertDeepEqual(span(obj.properties[1].value), [25, 29]);
      const tpl = firstExpr('x = `a${b}c`').right;
      assertDeepEqual(span(tpl), [4, 12]);
      assertDeepEqual(tpl.quasis.map(span), [[5, 6], [10, 11]]);
      const tagged = firstExpr('x = tag`a${b}c`').right;
      assertDeepEqual(span(tagged), [4, 15]);
      assertDeepEqual(span(tagged.arguments[0]), [7, 15]);
      assertDeepEqual(tagged.arguments[0].elements.map(span), [[8, 9], [13, 14]]);
      const multi = firstExpr('x = `a\nb${c}\n`').right;
      assertEqual(locEnd(multi), '3:1');
      assertEqual(multi.quasis[1].loc.start.line + ':' + multi.quasis[1].loc.start.column, '2:5');
      const arrow = firstExpr('x = async (a, b) => a').right;
      assertDeepEqual(span(arrow), [4, 21]);
      assertDeepEqual(span(firstExpr('x = function* f(a){}').right), [4, 20]);
      const sw = parse('switch (a) { case 1: b; default: }').body[0];
      assertDeepEqual(sw.cases.map(span), [[13, 23], [24, 32]]);
      const tr = parse('try {} catch (e) {} finally {}').body[0];
      assertDeepEqual([span(tr), span(tr.handler)], [[0, 30], [7, 19]]);
    },
  },

  // =========================================================================
  // P7 — no host recursion proportional to nesting depth
  // =========================================================================
  {
    name: 'P7: 50,000-deep nesting of function-like expressions parses',
    fn: () => {
      const N = 50000;
      const r = (s) => s.repeat(N);
      const shapes = {
        'arrow with block body': 'x = ' + r('() => {') + r('}'),
        'blocks in an arrow': 'x = () => ' + r('{') + r('}'),
        'expression-bodied arrows': 'x = ' + r('a => ') + '1',
        'function expressions': 'x = ' + r('function(){ return ') + '1' + r('}'),
        'IIFEs': r('(function(){') + r('})()'),
        'class methods': 'x = ' + r('class { m(){ return ') + '1' + r('}}'),
        'class heritage': 'x = ' + r('class extends ') + 'B' + r(' {}'),
        'object methods': 'x = ' + r('{m(){ return ') + '1' + r('}}'),
        'parameter defaults': r('function f(a = ') + '1' + r('){}'),
        'arrow parameter defaults': 'x = ' + r('(a = ') + '1' + r(') => 1'),
        'template substitutions': 'x = ' + r('`${') + '1' + r('}`'),
        'destructuring patterns': 'var ' + r('[') + 'a' + r(']') + ' = b',
        'assignment patterns': r('[') + 'a' + r(']') + ' = b',
        'arrow parameter patterns': '(' + r('[') + 'a' + r(']') + ') => 1',
        'async calls': r('async(') + 'a' + r(')'),
        'conditionals': 'x = ' + r('a ? b : ') + 'c',
        'if / else chain': r('if (a) b; else ') + 'c',
      };
      for (const name of Object.keys(shapes)) {
        let err = null;
        try { parseModule(shapes[name], 'deep.js'); } catch (e) { err = e; }
        assert(err === null, name + ': ' + (err && (err.message || String(err)).slice(0, 120)));
      }
    },
  },
  {
    name: 'P7: deep nesting keeps its structure',
    fn: () => {
      let node = parseModule('x = ' + '() => {'.repeat(3000) + '}'.repeat(3000), 'deep.js').body[0].expression.right;
      let depth = 0;
      while (node && node.type === 'ArrowFunctionExpression') {
        depth++;
        const first = node.body.body[0];
        node = first ? first.expression : null;
      }
      assertEqual(depth, 3000);
    },
  },

  // =========================================================================
  // P8 — HTML-like comments
  // =========================================================================
  {
    name: 'P8: `-->` is a comment at the start of the input and after a line break (scripts only)',
    fn: () => {
      for (const src of ['--> c\nx = 1', '/* c */ --> c\nx = 1', '  \t--> c\nx = 1', '/* a\n */ --> c\nx = 1', 'y\n--> c\nx = 1', 'y\n /* c */ /* d */ --> c\nx = 1']) {
        const body = parse(src).body;
        const last = body[body.length - 1].expression;
        assertEqual(body.length, src[0] === 'y' ? 2 : 1, src);
        assertEqual(last.type + ':' + last.left.name, 'AssignmentExpression:x', src);
      }
      // Not at the start of a line: `x-- > c`.
      const e = parse('x --> c').body[0].expression;
      assertEqual(e.type + e.operator, 'BinaryExpression>');
      assertEqual(e.left.type, 'UpdateExpression');
      assertDeepEqual(stmtTypes('<!-- c\nx = 1'), ['ExpressionStatement']);
      assertEqual(parse('a <!-- b\n').body[0].expression.type, 'Identifier');
      assertDeepEqual(stmtTypes('#!/usr/bin/env node\n--> c\nx'), ['ExpressionStatement']);
    },
  },
  {
    name: 'P8: module code has no HTML-like comments',
    fn: () => {
      const lt = parse('a<!--b', { sourceType: 'module' }).body[0].expression;
      assertEqual(lt.type + lt.operator, 'BinaryExpression<');
      assertEqual(lt.right.type + lt.right.operator, 'UnaryExpression!');
      assertEqual(lt.right.argument.type, 'UpdateExpression');
      const gt = parse('x --> c', { sourceType: 'module' }).body;
      assertEqual(gt.length, 1);
      assertEqual(gt[0].expression.operator, '>');
      // At the start of a line it is `--` applied to `> c`: an error, not a comment.
      syntaxError('--> c\nx = 1', { sourceType: 'module' });
      syntaxError('x\n--> c', { sourceType: 'module' });
    },
  },

  // =========================================================================
  // P9 — error locations and messages
  // =========================================================================
  {
    name: 'P9: every syntax error names the file and the exact position',
    fn: () => {
      assert(/Unexpected character `@`/.test(at('x = 1;\n\n\nvar y = async (a, @)', 4, 18).message));
      at('x = 1;\n\n\nvar y = async (a, b c) => 1', 4, 20);
      assert(/Unterminated comment/.test(at('a;\n\n  /* never\n\n\n closed', 3, 2).message));
      assert(/Unterminated template/.test(at('x = `abc\n\n\n', 1, 4).message));
      assert(/Unterminated string/.test(at('var s = "abc\n', 1, 8).message));
      assert(/Unterminated regular expression/.test(at('x = /abc\n/', 1, 4).message));
      at('a\r\n\r\n  = ;', 3, 4);
      at('a = 1;\rb = ;', 2, 4);
      at('a = 1;\u2028b = ;', 2, 4);
      at('var \\u0020x', 1, 4);
      at('x = "\\u{110000}"', 1, 5);
      at('x = 1_', 1, 5);
      at('x = 0b12', 1, 7);
      assert(/end of input/.test(at('function f() { g();', 1, 19).message));
      assert(/end of input/.test(at('x = (a,\n b', 2, 2).message));
    },
  },
  {
    name: 'P9: RegExp literal errors are positioned; flags are validated structurally',
    fn: () => {
      assert(/Invalid regular expression flag `z`/.test(at('/a/zz', 1, 3).message));
      assert(/Duplicate regular expression flag `g`/.test(at('x =\n /a/gig', 2, 6).message));
      at('/a/uv', 1, 3);
      assert(/Invalid regular expression/.test(at('x = 1;\n  /(/', 2, 2).message));
      // HTML handed to the JS parser fails at its first token, not inside a pseudo-RegExp.
      assert(/Unexpected token `<`/.test(at('<p>hi</p><script>var a</script>', 1, 0).message));
      const flags = firstExpr('x = /a/dgimsuy').right;
      assertEqual(flags.value.flags, 'dgimsuy');
      assertEqual(flags.value.pattern, 'a');
      assert(flags.value.value instanceof RegExp);
      assertDeepEqual(flags.regex, { pattern: 'a', flags: 'dgimsuy' });
      assertEqual(firstExpr('x = /[/\\]]+/ / 2').right.left.value.pattern, '[/\\]]+');
    },
  },

  // =========================================================================
  // P10 — linear time
  // =========================================================================
  {
    name: 'P10: nested `async(` and nested parentheses parse in linear time',
    fn: () => {
      const time = (src) => {
        const t0 = process.hrtime.bigint();
        parseModule(src, 'perf.js');
        return Number(process.hrtime.bigint() - t0) / 1e6;
      };
      const shapes = [
        n => 'async('.repeat(n) + 'a' + ')'.repeat(n),
        n => '('.repeat(n) + 'a' + ')'.repeat(n),
        n => '(a, '.repeat(n) + 'b' + ')'.repeat(n),
        n => 'async (a) => '.repeat(n) + 'b',
        n => 'x = ' + '(a) => '.repeat(n) + 'b',
        n => 'f(async () => '.repeat(n) + 'a' + ')'.repeat(n),
      ];
      for (const mk of shapes) {
        time(mk(2000));   // warm up
        // The quadratic scanner took ~10 s for 8000 levels; 64000 levels
        // took over ten minutes. Linear parsing takes milliseconds.
        const t = time(mk(64000));
        assert(t < 5000, 'expected linear time, took ' + t.toFixed(0) + ' ms for ' + mk(3).slice(0, 30));
      }
      assertEqual(parseModule('async(async(a))', 'perf.js').body[0].expression.arguments[0].type, 'CallExpression');
    },
  },

  // =========================================================================
  // P11 — invalid programs are rejected
  // =========================================================================
  {
    name: 'P11: the reviewed list of accepted-but-invalid programs is rejected',
    fn: () => {
      rejectsAll(['x = ;', 'f() }; g()', 'function f() { g();', '[a b]', '{a:1 b:2}', '({a:1 b:2})', 'var a = 1 var b = 2', '1 = 2',
        '-a ** b', 'a ?? b || c', '1.toString()', 'x = (1, 2) => 3', 'class A { 1 + 2 }', 'else x', 'case 1:',
        'this is not valid {{{']);
    },
  },
  {
    name: 'P11: statements need a terminator where ASI does not apply',
    fn: () => {
      rejectsAll(['a b', 'a 1', '1 a', 'a "b"', 'x = 1 y = 2', 'var a var b', 'a{}', 'if (a) b else c', 'do a while (b)',
        'return a b', 'throw a b', 'break l m', 'x = 1 debugger', 'var a = 1 function f(){}', 'a++ b', 'class A { x y }',
        'class A { x = 1 y = 2 }', 'import "m" x', 'export default a b', 'throw\nx', 'a ++ b']);
      acceptsAll(['a\nb', 'a;b', '{ a }', 'a\n++b', 'a++\nb', 'do x; while (y) z', 'do x\nwhile (y)\nz', 'if (a) b; else c',
        'if (a) {} else c', 'var a = 1\nvar b = 2', 'x = 1\ny = 2', '{}{}', 'class A { x\ny }', 'class A { x = 1\ny = 2; z }',
        'function f(){ return\na }', 'l: for (;;) { continue\nl }', 'a\n;', 'if (a) ; else ;']);
      assertDeepEqual(stmtTypes('a\n++b'), ['ExpressionStatement', 'ExpressionStatement']);
      assertEqual(parse('a\n++b').body[1].expression.prefix, true);
      assertEqual(parse('function f(){ return\na }').body[0].body.body[0].argument, null);
    },
  },
  {
    name: 'P11: unbalanced brackets and truncated constructs are rejected',
    fn: () => {
      rejectsAll(['[1', 'class A {', 'switch (x) {', '({ a: 1', 'const [a, b', 'function f(a, b', '`hello ${x', '`${a', 'x = (',
        'x = [', 'x = {', 'f(a', 'a[b', 'a.', 'a?.', 'if (', 'if (a', 'if (a)', 'while (a)', 'for (;;)', 'do', 'do a; while',
        'switch (a) { case', 'try', 'try {', 'try {}', 'try {} catch', 'try {} catch (e)', 'throw', 'throw;', 'with (a)',
        'a:', 'new', 'typeof', '!', 'a ?', 'a ? b', 'a ? b :', 'a +', 'a =', 'a,', 'a =>', '(a) =>', 'async function',
        'function', 'function f', 'function f()', 'class', 'x = class', 'var', 'var a,', 'var a =', '{', '}', ')', ']',
        'a)', 'a]', 'f(a))', '{ a } }', 'x = `${a`', 'x = "abc', '/* c', 'import', 'import x', 'import x from', 'import {',
        'export', 'export default', 'export {', 'export * from']);
    },
  },
  {
    name: 'P11: list separators are required',
    fn: () => {
      rejectsAll(['f(a b)', 'f(a,,b)', 'f(,)', '[a, b c]', '({a, , b})', '({ , })', 'x = {a b}', 'function f(a b){}',
        'function f(a,,b){}', 'function f(,){}', 'x = (a b) => 1', 'x = (a,,b) => 1', 'var [a b] = c', 'var {a b} = c',
        'a[b c]', 'a[]', 'new F(a b)', 'x = (a,)', '(,)', 'switch (a) { x }', 'import { a b } from "m"', 'export { a b }',
        'for (a b;;);', 'for (a;b);', 'x = a ? b c : d', 'class A { m(a b){} }']);
      acceptsAll(['f(a,)', '[a, , b,]', '[,]', '[,,]', '({a,})', 'function f(a,){}', 'x = (a,) => 1', 'var [a, , b] = c',
        'var {a,} = c', 'new F(a,)', 'import { a, } from "m"', 'export { a, }']);
      assertEqual(firstExpr('x = [,]').right.elements.length, 1);
      assertEqual(firstExpr('x = [a,,b,]').right.elements.length, 3);
    },
  },
  {
    name: 'P11: assignment and update targets are validated',
    fn: () => {
      rejectsAll(['1 = 2', '"a" = 1', 'a + b = c', '(a ? b : c) = d', '-a = 1', 'this = 1', 'true = 1', 'null++', '++a++',
        '++(a, b)', '(a, b) = 1', '(a = 1) = 2', 'a.b?.c = 1', 'a?.b++', '++a?.b', '(a?.b) = 1', '({a}) = b', '([a]) = b',
        '[(a = 1)] = b', '({a: 1} = c)', '({a() {}} = c)', '({get a(){}} = c)', '[...a, b] = c', '[...a,] = c',
        '({...a, b} = c)', '({...{a}} = c)', '[a + b] = c', '`a${b}` = 1', 'a`b` = 1', 'import.meta = 1', 'new.target = 1',
        'x => 1 = 2', 'f() ??= 1', 'f() ||= 1', 'f() &&= 1', 'for (1 of x);', 'for (a + b in x);', 'a = b + c = d', '0++', 'a++ = 1']);
      acceptsAll(['a = 1', 'a.b = 1', 'a[b] = 1', '(a) = 1', '(a.b) = 1', '(a.b)++', '++(a)', '[a, b] = c', '[a, ...b] = c',
        '[a = 1, [b], {c}] = d', '({a, b: c = 1, ...d} = e)', '({a: b.c, d: e[f]} = g)', '[(a), (b.c)] = d', '({a: (b)} = c)',
        '[...a.b] = c', '[...[a]] = c', '({...a.b} = c)', '(a?.b).c = 1', 'a = b = c', 'a += b -= c', 'a ? b : c = d',
        'a ? b = c : d', 'for (a.b of x);', 'for ([a, b] of x);', 'for ({a} in x);', 'for ((a) of x);',
        // Engines accept a call as a (run-time failing) target in sloppy code.
        'f() = 1', 'f() += 1', 'f()++', 'for (f() in x);', 'a.b ??= 1', 'a ||= b']);
    },
  },
  {
    name: 'P11: shorthand initialisers are only legal in patterns',
    fn: () => {
      rejectsAll(['({a = 1})', 'x = {a = 1}', 'f({a = 1})', '[{a = 1}]', '({a = 1} = b, {c = 1})', '({a = 1}).b', 'x = {a: {b = 1}}',
        '({a = 1}) + 1', 'x = [{a = 1}].length']);
      acceptsAll(['({a = 1} = b)', '({a = 1}) => a', '[{a = 1}] = b', '({a = 1}, b) => 1', 'f(({a = 1}) => 1)', '({a: {b = 1}} = c)',
        'async ({a = 1}) => a', 'for ({a = 1} of b);', '[{a = 1}, {b = 2}] = c']);
      at('x = 1;\nf({a = 1})', 2, 3);
    },
  },
  {
    name: 'P11: operator early errors — `**`, `??`, `new`, `super`, private names',
    fn: () => {
      rejectsAll(['-a ** b', '!a ** b', 'typeof a ** b', 'async function f(){ await a ** b }', 'a * -b ** c',
        'a ?? b || c', 'a || b ?? c', 'a && b ?? c', 'a ?? b && c', 'new -x', 'new !x', 'new typeof x', 'new a?.b()',
        'a?.b`c`', 'a?.`c`', 'x = super', 'super = 1', 'new.foo', 'import.foo', 'a++.b', 'a++()', 'a.1', 'a..b']);
      acceptsAll(['(-a) ** b', 'a ** -b', '-(a ** b)', '++a ** b', 'a++ ** b', 'a ** b ** c', '(a ?? b) || c', 'a ?? (b || c)',
        'a || b && c', 'a ?? b ?? c', 'new (a?.b)()', 'new a.b().c', 'new new a()()', 'new a`b`', '1..toString()',
        '1 .toString()', '1.5.toFixed()']);
      const pw = firstExpr('x = a ** b ** c').right;
      assertEqual(pw.right.operator, '**', '`**` is right-associative');
      const priv = (body) => 'class A { #x; #typeof; #void; #delete; f(o){ ' + body + ' } }';
      acceptsAll([priv('return #x in o'), priv('return #x in o in p'), priv('return a == #x in o'), priv('return (#x in o) + 1')]);
      acceptsAll(['class A { #x; m(){ return function(){ return () => o.#x + o?.#x } } }', 'x = class { static #p = 1; static { A.#p } }']);
      // Private names only exist inside a class body.
      rejectsAll(['#x in o', 'a.#x', 'a?.#x', 'function f(o){ return o.#x }', 'class A { #x } a.#x']);
      rejectsAll([priv('return #x'), priv('return 1 + #x in o'), priv('return !#x in o'), priv('return #x + 1'), priv('return a < #x in o'),
        priv('for (var i = #x in o;;);')]);
    },
  },
  {
    name: 'P11: declarations and bindings are validated',
    fn: () => {
      rejectsAll(['var = ;', 'var 1', 'var a.b', 'var (a)', 'let [a', 'const a;', 'var [a];', 'let {a};', 'for (const a;;);',
        'var {a: 1} = b', 'var [a.b] = c', 'var {a.b} = c', 'function (){}', 'class {}', 'function f(a.b){}', 'function f(1){}',
        'function f(...a, b){}', 'function f(...a,){}', 'x = (...a, b) => 1', 'x = (a.b) => 1', 'x = ([a.b]) => 1',
        'x = ({a: b.c}) => 1', 'x = ((a)) => 1', 'x = (a, (b)) => 1', '(a, ...b)', '(...a) + 1', 'try {} catch (a.b) {}',
        'try {} catch (a = 1) {}', 'if (0) const a = 1', 'if (0) class A {}', 'while (0) function f(){}', 'if (0) function* g(){}',
        'if (0) async function f(){}', '({ if })', '({ "a" })', '({ 1 })', '({ [a] })', '({ a.b })', 'var {if} = a']);
      acceptsAll(['var a', 'let a', 'var {a, b: [c, ...d], ...e} = f', 'for (const a of b);', 'for (let [a, b] in c);',
        'function f(a = 1, [b], {c}, ...d){}', 'x = (a = 1, [b], {c}, ...d) => 1', 'x = function(a, ...b){}',
        'try {} catch ([a, {b}]) {}', 'try {} catch {}', 'if (a) function f(){}', 'l: function f(){}', '({ if: 1, class: 2 })',
        'var {if: a, class: b} = c', 'x = function f(){}', 'x = class {}', 'export default function(){}', 'export default class {}',
        'using x = y;', '{ using x = y, z = w; }']);
    },
  },
  {
    name: 'P11: `break`, `continue`, labels and `return` are checked against their context',
    fn: () => {
      rejectsAll(['break', 'continue', 'x: break y', 'l: { continue l }', 'while (a) { function f(){ break } }',
        'l: for (;;) { function f(){ break l } }', 'l: l: ;', 'if (a) continue', 'switch (a) { case 1: continue }',
        'for (;;) { x = () => { break } }', 'class A { static { return } }', 'class A { static { break } }',
        'l: for (;;) class A { static { break l } }']);
      acceptsAll(['for (;;) break', 'while (a) continue', 'do { break } while (a)', 'switch (a) { case 1: break }', 'l: { break l }',
        'l: for (;;) { continue l }', 'l: m: for (;;) { continue l; }', 'a: { b: { break a } }', 'l: for (;;) { for (;;) continue l }',
        'for (;;) { switch (a) { default: continue } }', 'l: ; l: ;', 'function f(){ l: ; function g(){ l: ; } }',
        'return 42;', 'class A { static { x = () => { return } } }', 'for (;;) x = function(){ for (;;) break }']);
    },
  },
  {
    name: 'P11: malformed numbers, strings and identifiers are rejected',
    fn: () => {
      rejectsAll(['0b12', '0o8', '0xg', '1e', '1e+', '.e1', '1.5n', '1e3n', '01n', '09n', '1__0', '1_', '0_1', '.5_', '1._5', '1e_5',
        '0x_1', '1.2.3', '1.a', '3in x', '0x1g', '010.5', '"\\u00"', '"\\u{}"', '"\\x4"', '"\\u{110000}"', '"abc', "'abc\n'",
        'a\\b', 'var a\\u0020b', '@', '#', 'x = #', '\\', 'var \u00d7', 'x = 1 \u00a9 2']);
      acceptsAll(['0b11', '0o17', '0xfF', '1e3', '1E-3', '1.e3', '.5e1', '1n', '0n', '0x1fn', '0b1n', '09', '09.5', '08', '00', '017',
        '1_000', '1_0.5_5e1_0', '0x1_f', '1.', '1..a', '1 .a', '"\\x41\\u0042\\u{43}\\0\\8\\9\\1\\\n"', '"a\u2028b"',
        'a\\u0062c', '\\u0061', '\\u{61}', 'var \u00e9, \u4e2d\u6587, \ud835\udc9c, a\u200d', 'x\u00a0=\u20281\ufeff']);
      assertEqual(firstExpr('x = 017').right.value, 15);
      assertEqual(firstExpr('x = 09.5').right.value, 9.5);
      assertEqual(firstExpr('x = 1_0.5_5e1_0').right.value, 10.55e10);
      assertEqual(firstExpr('x = 0x1fn').right.value, 31n);
      assertEqual(firstExpr('x = 0xFFFFFFFFFFFFFFFFF').right.value, 0xFFFFFFFFFFFFFFFFF);
      assertEqual(parse('a\\u0062c').body[0].expression.name, 'abc');
    },
  },
  {
    name: 'P11: no placeholder nodes — unsupported or malformed syntax is an error',
    fn: () => {
      rejectsAll(['x = @dec class {}', 'import x', 'import x from', 'import { a as } from "b"', 'import * from "m"', 'import x, from "m"',
        'export a', 'export * as from "b"', 'export 1', 'export default', 'x = if', 'x = )', 'x = }', 'x = var', 'f(else)', 'x = case',
        'new.target.x = <div/>']);
      const seen = new Set();
      const stack = [parse('debugger; import a from "m"; export * from "n"; x = import("o"); y = import.meta; z = new.target;' +
        'label: for (const [k, v] of e) { if (k) continue label; else break; } class C extends D { static #p = 1; static { } }')];
      while (stack.length > 0) {
        const n = stack.pop();
        if (!n || typeof n !== 'object') continue;
        if (Array.isArray(n)) { for (const c of n) stack.push(c); continue; }
        if (typeof n.type === 'string') seen.add(n.type);
        for (const k of Object.keys(n)) if (k !== 'loc') stack.push(n[k]);
      }
      for (const t of seen) assert(!/^Unimplemented/.test(t), 'placeholder node produced: ' + t);
      assert(seen.has('DebuggerStatement'));
    },
  },
  {
    name: 'P11: `using` declarations',
    fn: () => {
      const forOf = parse('for (using x of y) {}').body[0];
      assertEqual(forOf.type + ':' + forOf.left.kind + ':' + forOf.left.declarations[0].id.name, 'ForOfStatement:using:x');
      assertEqual(parse('{ using x = y; }').body[0].body[0].kind, 'using');
      const au = parse('async function f(){ await using x = y; for await (await using z of w); }').body[0].body.body;
      assertEqual(au[0].kind, 'await using');
      assertEqual(au[1].left.kind, 'await using');
      assertEqual(au[1].await, true);
      // `using` stays an identifier where no binding follows on the same line.
      acceptsAll(['using = 1', 'using(x)', 'using.x', 'x = using', 'using\nx = 1', 'for (using of y);', 'for (using in y);', 'using in y']);
      rejectsAll(['{ using x; }', 'using {a} = b', 'for (using x;;);']);
    },
  },
  {
    name: 'P11: stricter parsing still accepts the shapes real bundles use',
    fn: () => {
      acceptsAll([
        '!function(){}(), function(){}()',
        'a = b ? c : d ? e : f, g = h',
        'for (var a = 1, b = 2; a < b; a++, b--) ;',
        'for (d in b = b || {}, a) c(d)',
        'do t % 2 && (r += n), t = f(t / 2); while (t)',
        'if (a) b(); else if (c) d(); else e()',
        'var a = function(){ return typeof b === "function" && /x/.test(b) }',
        'switch (a) { case 1: case 2: b(); break; default: c() }',
        'try { a() } catch (e) { b(e) } finally { c() }',
        'a = { default: 1, class: 2, delete: function(){}, new: 3, "x-y": 4, 5: 6 }',
        'class A { delete(t) {} new() {} class() {} static async *[Symbol.asyncIterator]() {} }',
        'a.b.c(d)(e)[f]`g`.h',
        'a?.b?.[c]?.(d)',
        'x = a => b => c => d',
        'x = async function*(){ for await (a of b) yield* c }',
        'label: { break label }',
        'var a = 1\n/foo/g.test(b)',
        'x = +a + ++b - -c - --d',
        'a = b\n(c || d).e()',
        'function f(){ return }',
        'throw new Error("x")',
        'void 0, typeof a, delete a.b',
        'if (a) function f(){}',
        'var let = 1, yield = 2, await = 3, async = 4, of = 5',
        'x = { __proto__: null, get a(){ return 1 }, set a(v){}, async b(){}, *c(){}, async *d(){}, [e]: 1, ...f }',
        'x = `a${`b${c}`}d`',
        'import a, { b as c } from "m"; export { a as default, c }; export * as ns from "n"; export function g(){}',
        '"use strict"; with_ = 1',
        'with (a) b',
        'return 1',
        'x = function(){ "use strict" }',
        'a\n<!-- b\n--> c\nd',
      ]);
    },
  },

  // =========================================================================
  // P12 — private names that spell operators
  // =========================================================================
  {
    name: 'P12: `#typeof`, `#void`, `#delete` are private names, not unary operators',
    fn: () => {
      for (const kw of ['typeof', 'void', 'delete', 'new', 'in', 'await', 'yield']) {
        const src = 'class A { #' + kw + '; static has(o){ return #' + kw + ' in o } get(){ return this.#' + kw + ' } }';
        const members = parse(src).body[0].body.body;
        const test = members[1].value.body.body[0].argument;
        assertEqual(test.type + ':' + test.operator, 'BinaryExpression:in');
        assertEqual(test.left.type + ':' + test.left.name, 'PrivateIdentifier:#' + kw);
        assertEqual(members[2].value.body.body[0].argument.property.name, '#' + kw);
      }
      // A string or identifier that merely spells an operator is never one.
      assertEqual(firstExpr('var a = "+"\n b').value, '+');
      assertDeepEqual(stmtTypes('var a = "="\n b'), ['VariableDeclaration', 'ExpressionStatement']);
      assertDeepEqual(stmtTypes('var x = 1\n function toString() {}\n toString();'), ['VariableDeclaration', 'FunctionDeclaration', 'ExpressionStatement']);
    },
  },
];

module.exports = { tests };
