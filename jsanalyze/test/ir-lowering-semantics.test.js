// ir-lowering-semantics.test.js â€” regression suite for the ASTâ†’IR lowering:
//
//   I1  function-declaration hoisting (entry-time instantiation, duplicates,
//       parameters, block-level functions and Annex B.3.3);
//   I2  ECMAScript evaluation order (compound / logical assignment, operands,
//       calls, literals, classes, destructuring, default initialisers);
//   I3  builder cost that follows program size (member/call chains, scope
//       snapshots, control-flow merges, call-site live-slot maps);
//   I4  mapped `arguments`, default parameters;
//   I5  structural accessors (no collision with ordinary property names);
//   I6  one classic script throwing does not end the scripts after it;
//   plus `with` scope resolution (nested writes, closures in the body).
//
// Every expected flow count in the tables was confirmed by running the
// snippet in V8 with a tainted `location.hash` and a recording
// `innerHTML` sink (1 = the tainted value reaches the sink, 0 = it does
// not). T is `location.hash`; the sink is `document.body.innerHTML = v`.
// Snippets that branch on an undeclared global (`k`) rely on the analysis
// exploring both outcomes.

'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze, query } = require('../src/index.js');
const { parseModule } = require('../src/parse.js');
const { buildModule, OP, ACCESSOR_KEYS, accessorFieldKey } = require('../src/ir.js');

// Analyse each `[label, input, expectedFlows]` row; `input` is a source
// string or a `{ filename: source }` project. Reports every row that
// disagrees, so one failure shows the whole picture.
async function expectFlows(rows) {
  const wrong = [];
  for (const [label, input, expected] of rows) {
    const trace = await analyze(input);
    const got = query.taintFlows(trace).length;
    if (trace.partial || trace.warnings.length > 0) {
      wrong.push(label + ': analysis was partial â€” ' + JSON.stringify(trace.warnings).slice(0, 200));
    } else if (got !== expected) {
      wrong.push(label + ': expected ' + expected + ' flow(s), got ' + got);
    }
  }
  assertEqual(wrong.length, 0, wrong.length + ' of ' + rows.length + ' case(s) wrong:\n    ' + wrong.join('\n    '));
}

function allInstrs(module, fnFilter) {
  const out = [];
  for (const fn of module.functions) {
    if (fnFilter && !fnFilter(fn)) continue;
    for (const [, block] of fn.cfg.blocks) {
      for (const instr of block.instructions) out.push(instr);
    }
  }
  return out;
}

function countBlocks(module) {
  let n = 0;
  for (const fn of module.functions) n += fn.cfg.blocks.size;
  return n;
}

// Wall-clock guard for a builder workload that used to be super-linear.
// The limits sit an order of magnitude above the linear cost and an
// order of magnitude below what the quadratic implementation needed.
function buildWithin(label, source, limitMs) {
  const start = process.hrtime.bigint();
  const module = buildModule(source, 'perf.js');
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert(ms < limitMs, label + ': buildModule took ' + Math.round(ms) + 'ms (limit ' + limitMs + 'ms)');
  return module;
}

const tests = [
  {
    name: 'I1: reaching a function declaration statement does not re-bind its name',
    // Declarations are instantiated once, at scope entry. A later runtime
    // assignment to the same name (var initialiser, plain assignment,
    // parameter write, write from a nested closure) must survive the
    // declaration statement.
    fn: () => expectFlows([
      ['var fn then decl', 'var f = function(){ return location.hash }; function f(){ return "s" } document.body.innerHTML = f();', 1],
      ['var v then decl', 'var v = location.hash; function v(){} document.body.innerHTML = v;', 1],
      ['reverse', 'var f = function(){return "s"}; function f(){ return location.hash }; document.body.innerHTML = f();', 0],
      ['in fn', 'function o(){ var f = function(){ return location.hash }; function f(){ return "s" } return f(); } document.body.innerHTML = o();', 1],
      ['in fn reverse', 'function o(){ var f = function(){ return "s" }; function f(){ return location.hash } return f(); } document.body.innerHTML = o();', 0],
      ['param', 'function o(p){ p = location.hash; function p(){} return p } document.body.innerHTML = o(1);', 1],
      ['dup between', 'function f(){ return location.hash; } document.body.innerHTML = f(); function f(){ return "s"; }', 0],
      ['var no init keeps fn', 'function f(){ return location.hash; } var f; document.body.innerHTML = f();', 1],
      ['var no init keeps fn 2', 'var f; function f(){ return location.hash; } document.body.innerHTML = f();', 1],
      ['assign then decl', 'f = function(){ return location.hash }; function f(){ return "s" } document.body.innerHTML = f();', 1],
      ['top fn reassigned in nested closure', 'function f(){ return "s" } (function(){ f = function(){ return location.hash } })(); document.body.innerHTML = f();', 1],
      ['top fn reassigned in nested closure before decl', '(function(){ f = function(){ return location.hash } })(); function f(){ return "s" } document.body.innerHTML = f();', 1],
      ['method named like fn', 'function f(){ return "s" } var o = { f(){ return location.hash } }; document.body.innerHTML = f();', 0],
    ]),
  },
  {
    name: 'I1: hoisting initialises functions at entry â€” parameters, duplicates, forward references',
    // The function wins over a same-named parameter at entry; of several
    // declarations of one name the last wins, even before any of them is
    // reached; forward references and callback registrations see the closure.
    fn: () => expectFlows([
      ['param decl wins at entry', 'function o(p){ return p(); function p(){ return location.hash } } document.body.innerHTML = o(function(){return "s"});', 1],
      ['param decl wins at entry safe', 'function o(p){ return p(); function p(){ return "s" } } document.body.innerHTML = o(function(){return location.hash});', 0],
      ['dup last wins', 'function f(){ return "s"; } function f(){ return location.hash; } document.body.innerHTML = f();', 1],
      ['dup last wins safe', 'function f(){ return location.hash; } function f(){ return "s"; } document.body.innerHTML = f();', 0],
      ['dup last wins before decls', 'document.body.innerHTML = f(); function f(){ return "s"; } function f(){ return location.hash; }', 1],
      ['dup last wins before decls safe', 'document.body.innerHTML = f(); function f(){ return location.hash; } function f(){ return "s"; }', 0],
      ['forward ref', 'document.body.innerHTML = f(); function f(){ return location.hash; }', 1],
      ['mutual recursion', 'function a(n){ return n ? b(n-1) : location.hash; } function b(n){ return a(n); } document.body.innerHTML = a(1);', 1],
      ['cb registered before decl', 'addEventListener("click", h); function h(){ document.body.innerHTML = location.hash; }', 1],
      ['named fn expr var shadows self', 'var r = (function g(){ var g = location.hash; return g })(); document.body.innerHTML = r;', 1],
      ['named fn expr decl shadows self', 'var r = (function g(){ function g(){ return location.hash } return g() })(); document.body.innerHTML = r;', 1],
      ['fn decl after return', 'function o(){ return f(); function f(){ return location.hash } } document.body.innerHTML = o();', 1],
      ['recursive decl', 'function f(n){ return n ? f(n - 1) : location.hash } document.body.innerHTML = f(2);', 1],
      ['decl used as ctor', 'function C(){ this.v = location.hash } var C2 = C; document.body.innerHTML = new C2().v;', 1],
      ['decl prototype method before', 'C.prototype.m = function(){ return location.hash }; function C(){} document.body.innerHTML = new C().m();', 1],
      ['decl prototype method after', 'function C(){} C.prototype.m = function(){ return location.hash }; document.body.innerHTML = new C().m();', 1],
      ['decl static prop before decl stmt', 'f.x = location.hash; function f(){} document.body.innerHTML = f.x;', 1],
      ['async decl hoisted', 'run(); async function run(){ document.body.innerHTML = location.hash; }', 1],
      ['generator decl hoisted', 'var it = g(); function* g(){ yield location.hash } document.body.innerHTML = it.next().value;', 1],
      ['class self name var shadow', 'var r = new (class A { m(){ var A = location.hash; return A } })().m(); document.body.innerHTML = r;', 1],
    ]),
  },
  {
    name: 'I1: hoisted closures observe outer bindings initialised after scope entry',
    // A closure created at entry must still see the live value of a captured
    // `var` / `let` at call time, whether called in place or after escaping.
    fn: () => expectFlows([
      ['closure capture later let', 'function f(){ return x; } let x = location.hash; document.body.innerHTML = f();', 1],
      ['closure capture later var', 'function f(){ return x; } var x = location.hash; document.body.innerHTML = f();', 1],
      ['closure capture later var call before', 'document.body.innerHTML = f(); function f(){ return x; } var x = location.hash;', 0],
      ['decl captures mutated', 'var x = "s"; function g(){ return x; } x = location.hash; document.body.innerHTML = g();', 1],
      ['fn decl closure sees later var (escaped)', 'function mk(){ function h(){ return x } var x = location.hash; return h } document.body.innerHTML = mk()();', 1],
      ['fn decl closure sees later let (escaped)', 'function mk(){ function h(){ return x } let x = location.hash; return h } document.body.innerHTML = mk()();', 1],
      ['fn decl escaped before init', 'function mk(){ var r = h(); function h(){ return x } var x = location.hash; return r } document.body.innerHTML = mk();', 0],
      ['fn decl captures param', 'function mk(p){ return h; function h(){ return p } } document.body.innerHTML = mk(location.hash)();', 1],
    ]),
  },
  {
    name: 'I1: block-level function declarations â€” block binding at block entry, Annex B.3.3 copy at the statement',
    // Sloppy mode: the function is a block-scoped binding initialised when
    // the block is entered, the var-scoped binding starts `undefined`, and
    // evaluating the declaration copies the block binding's CURRENT value
    // out. No var binding when a parameter or an enclosing let/const has
    // the name. Expectations confirmed against V8.
    fn: () => expectFlows([
      ['baseline', 'var v = location.hash; document.body.innerHTML = v;', 1],
      ['block fn visible after block', '{ function f(){ return location.hash; } } document.body.innerHTML = f();', 1],
      ['block fn hoisted within block', '{ document.body.innerHTML = f(); function f(){ return location.hash; } }', 1],
      ['block fn not visible before block (undefined call throws)', 'try { document.body.innerHTML = f(); } catch (e) {} { function f(){ return location.hash; } }', 0],
      ['block annexB copy at decl', 'var r; { r = f; f = function(){ return location.hash }; function f(){ return "s" } } document.body.innerHTML = f();', 1],
      ['block annexB copy at decl 2', '{ f = function(){ return "s" }; function f(){ return location.hash } } document.body.innerHTML = f();', 0],
      ['block annexB inner binding after decl', '{ function f(){ return "s" } f = function(){ return location.hash }; } document.body.innerHTML = f();', 0],
      ['block annexB inner binding after decl 2', '{ function f(){ return location.hash } f = function(){ return "s" }; } document.body.innerHTML = f();', 1],
      ['if block fn', 'if (true) { function f(){ return location.hash; } } document.body.innerHTML = f();', 1],
      ['if false block fn', 'if (false) { function f(){ return location.hash; } } try { document.body.innerHTML = f(); } catch (e) {}', 0],
      ['block fn + outer var', 'var f = function(){ return "s" }; { function f(){ return location.hash } } document.body.innerHTML = f();', 1],
      ['block fn + outer var 2', 'var f = function(){ return location.hash }; { function f(){ return "s" } } document.body.innerHTML = f();', 0],
      ['block fn + outer let (no annexB)', 'let f = function(){ return location.hash }; { function f(){ return "s" } } document.body.innerHTML = f();', 1],
      ['fn in fn block', 'function o(){ { function f(){ return location.hash; } } return f(); } document.body.innerHTML = o();', 1],
      ['switch case fn', 'switch (1) { case 1: function f(){ return location.hash; } } document.body.innerHTML = f();', 1],
      ['loop block fn per-iteration 2', 'var fs = []; for (let i = 0; i < 2; i++) { function f(){ return i === 1 ? location.hash : "s" } fs.push(f) } document.body.innerHTML = fs[1]();', 1],
      ['loop block fn annexB after loop', 'for (var i = 0; i < 2; i++) { function f(){ return location.hash } } document.body.innerHTML = f();', 1],
      ['loop block fn annexB assigned in loop', 'var r = "s"; for (var i = 0; i < 2; i++) { if (i === 1) r = f(); { function f(){ return location.hash } } } document.body.innerHTML = r;', 1],
      ['while block fn uses outer', 'var n = 0; var out = "s"; while (n < 1) { n++; function g(){ return location.hash } out = g(); } document.body.innerHTML = out;', 1],
      ['strict block fn usable in block', '"use strict"; { function f(){ return location.hash } document.body.innerHTML = f(); }', 1],
      ['labeled fn top', 'a: function f(){ return location.hash } document.body.innerHTML = f();', 1],
      ['labeled fn top forward', 'document.body.innerHTML = f(); a: function f(){ return location.hash }', 1],
      ['if fn no block', 'if (true) function f(){ return location.hash } document.body.innerHTML = f();', 1],
      ['if fn no block false', 'if (false) function f(){ return location.hash } try { document.body.innerHTML = f(); } catch (e) {}', 0],
      ['else fn no block', 'if (false) ; else function f(){ return location.hash } document.body.innerHTML = f();', 1],
      ['nested block fn shadow', 'function o(){ { function f(){ return "s" } { function f(){ return location.hash } } } return f() } document.body.innerHTML = o();', 1],
      ['top fn + block fn', 'function o(){ function f(){ return "s" } { function f(){ return location.hash } } return f() } document.body.innerHTML = o();', 1],
      ['top fn + block fn not entered', 'function o(c){ function f(){ return location.hash } if (c) { function f(){ return "s" } } return f() } document.body.innerHTML = o(false);', 1],
      ['top fn + block fn entered', 'function o(c){ function f(){ return location.hash } if (c) { function f(){ return "s" } } return f() } document.body.innerHTML = o(true);', 0],
      ['let top + block fn', 'function o(){ let f = function(){ return location.hash }; { function f(){ return "s" } } return f() } document.body.innerHTML = o();', 1],
      ['param + block fn', 'function o(f){ { function f(){ return "s" } } return f() } document.body.innerHTML = o(function(){ return location.hash });', 1],
      ['catch param + nested block fn', 'function o(){ try { throw 1 } catch (f) { { function f(){ return location.hash } } } return f() } document.body.innerHTML = o();', 1],
      ['switch fn hoisted in switch', 'switch (2) { case 1: function f(){ return location.hash } break; case 2: document.body.innerHTML = f(); }', 1],
      ['switch fn annexB not evaluated', 'switch (2) { case 1: function f(){ return location.hash } break; case 2: } try { document.body.innerHTML = f(); } catch (e) {}', 0],
      ['block fn captured by closure', 'var g; { function f(){ return location.hash } g = function(){ return f() } } document.body.innerHTML = g();', 1],
      ['block fn reassigned in nested closure', '{ function f(){ return "s" } (function(){ f = function(){ return location.hash } })(); document.body.innerHTML = f(); }', 1],
      ['block fn reassigned in nested closure outer', '{ function f(){ return "s" } (function(){ f = function(){ return location.hash } })(); } document.body.innerHTML = f();', 0],
      ['fn decl in try', 'try { function f(){ return location.hash } } catch (e) {} document.body.innerHTML = f();', 1],
      ['fn decl in finally', 'try { } finally { function f(){ return location.hash } } document.body.innerHTML = f();', 1],
      ['fn decl in finally w/ return', 'function o(){ try { return 1 } finally { function f(){ return location.hash } var r = f(); document.body.innerHTML = r; } } o();', 1],
    ]),
  },
  {
    name: 'I2: compound assignment reads its target before evaluating the right-hand side',
    // `a op= b`: evaluate the reference, GetValue, THEN the right-hand side.
    fn: () => expectFlows([
      ['cmp ident reset fn', 'var html = location.hash; function reset(){ html = ""; return "" } html += reset(); document.body.innerHTML = html;', 1],
      ['cmp ident taint fn', 'var html = "s"; function taint(){ html = location.hash; return "" } html += taint(); document.body.innerHTML = html;', 0],
      ['cmp ident inline keep', 'var y = location.hash; y += (y = "s", ""); document.body.innerHTML = y;', 1],
      ['cmp ident inline none', 'var y = "s"; y += (y = location.hash, ""); document.body.innerHTML = y;', 0],
      ['cmp ident control', 'var html = location.hash; function reset(){ html = ""; return "" } html = html + reset(); document.body.innerHTML = html;', 1],
      ['cmp ident in fn', 'function o(){ var h = location.hash; function reset(){ h = ""; return "" } h += reset(); return h; } document.body.innerHTML = o();', 1],
      ['cmp ident in fn none', 'function o(){ var h = "s"; function taint(){ h = location.hash; return "" } h += taint(); return h; } document.body.innerHTML = o();', 0],
      ['cmp ident rhs value', 'var h = "s"; h += location.hash; document.body.innerHTML = h;', 1],
      ['cmp global implicit', 'g = location.hash; function reset(){ g = ""; return "" } g += reset(); document.body.innerHTML = g;', 1],
      ['cmp member reset', 'var st = { h: location.hash }; function reset(){ st.h = ""; return "" } st.h += reset(); document.body.innerHTML = st.h;', 1],
      ['cmp member taint', 'var st = { h: "s" }; function taint(){ st.h = location.hash; return "" } st.h += taint(); document.body.innerHTML = st.h;', 0],
      ['cmp member obj captured', 'var a = { h: location.hash }, b = { h: "s" }; var o = a; o.h += (o = b, ""); document.body.innerHTML = a.h;', 1],
      ['cmp member obj captured 2', 'var a = { h: "s" }, b = { h: location.hash }; var o = a; o.h += (o = b, ""); document.body.innerHTML = a.h;', 0],
      ['cmp index reset', 'var o = { x: location.hash }; function reset(){ o.x = ""; return "" } o["x"] += reset(); document.body.innerHTML = o.x;', 1],
      ['cmp index taint', 'var o = { x: "s" }; function taint(){ o.x = location.hash; return "" } o["x"] += taint(); document.body.innerHTML = o.x;', 0],
      ['cmp index key order', 'var o = { a: location.hash, b: "s" }; var k = "a"; o[k] += (k = "b", ""); document.body.innerHTML = o.a;', 1],
      ['cmp index key order b', 'var o = { a: location.hash, b: "s" }; var k = "a"; o[k] += (k = "b", ""); document.body.innerHTML = o.b;', 0],
      ['with compound', 'var o = { h: location.hash }; with (o) { h += "x"; } document.body.innerHTML = o.h;', 1],
      ['with compound to obj', 'var o = { h: "s" }; var h = "s"; with (o) { h += location.hash; } document.body.innerHTML = o.h;', 1],
      ['with compound not outer', 'var o = { h: "s" }; var h = "s"; with (o) { h += location.hash; } document.body.innerHTML = h;', 0],
      ['with update', 'var o = { n: 1 }; var g = "s"; with (o) { n++; g = location.hash; } document.body.innerHTML = g;', 1],
      ['compound const-ish boxed', 'var h = "s"; function add(x){ h += x } add(location.hash); document.body.innerHTML = h;', 1],
    ]),
  },
  {
    name: 'I2: logical assignment evaluates and stores only when the old value does not decide the result',
    // `&&=` `||=` `??=` short-circuit: no right-hand side evaluation, no store.
    fn: () => expectFlows([
      ['logical ||= short-circuit', 'var x = "s"; var g = "s"; x ||= (g = location.hash); document.body.innerHTML = g;', 0],
      ['logical ||= evaluated', 'var x = ""; var g = "s"; x ||= (g = location.hash); document.body.innerHTML = g;', 1],
      ['logical ||= value', 'var x = ""; x ||= location.hash; document.body.innerHTML = x;', 1],
      ['logical ||= keeps', 'var x = "safe"; x ||= location.hash; document.body.innerHTML = x;', 0],
      ['logical &&= short-circuit', 'var x = ""; var g = "s"; x &&= (g = location.hash); document.body.innerHTML = g;', 0],
      ['logical &&= value', 'var x = "a"; x &&= location.hash; document.body.innerHTML = x;', 1],
      ['logical ??= short-circuit', 'var x = "s"; var g = "s"; x ??= (g = location.hash); document.body.innerHTML = g;', 0],
      ['logical ??= value', 'var x = null; x ??= location.hash; document.body.innerHTML = x;', 1],
      ['logical ??= keeps falsy', 'var x = ""; x ??= location.hash; document.body.innerHTML = x;', 0],
      ['logical member ||= sc', 'var o = { x: "s" }; var g = "s"; o.x ||= (g = location.hash); document.body.innerHTML = g;', 0],
      ['logical member ||= value', 'var o = { x: "" }; o.x ||= location.hash; document.body.innerHTML = o.x;', 1],
      ['logical member ??= keeps', 'var o = { x: "s" }; o.x ??= location.hash; document.body.innerHTML = o.x;', 0],
      ['logical index &&= value', 'var o = { x: "a" }; o["x"] &&= location.hash; document.body.innerHTML = o.x;', 1],
      ['logical index ||= sc', 'var o = { x: "s" }; var g = "s"; o["x"] ||= (g = location.hash); document.body.innerHTML = g;', 0],
      ['logical assign in closure', 'var h = ""; function set(x){ h ||= x } set(location.hash); document.body.innerHTML = h;', 1],
    ]),
  },
  {
    name: 'I2: binary operands, update expressions and assignment targets evaluate left to right',
    // Left operand value is captured before the right operand runs; a member
    // target's object and key are evaluated before the assigned value.
    fn: () => expectFlows([
      ['bin x + (x = T)', 'var x = "s"; var z = x + (x = location.hash, ""); document.body.innerHTML = z;', 0],
      ['bin (x = T) + x', 'var x = "s"; var z = (x = location.hash, "") + x; document.body.innerHTML = z;', 1],
      ['bin lhs captured', 'var y = location.hash; var z = y + (y = "s", ""); document.body.innerHTML = z;', 1],
      ['bin lhs via fn', 'var y = location.hash; function r(){ y = "s"; return "" } var z = y + r(); document.body.innerHTML = z;', 1],
      ['bin lhs via fn none', 'var y = "s"; function r(){ y = location.hash; return "" } var z = y + r(); document.body.innerHTML = z;', 0],
      ['bin rhs after fn', 'var y = "s"; function r(){ y = location.hash; return "" } var z = r() + y; document.body.innerHTML = z;', 1],
      ['bin lhs via fn in fn', 'function o(){ var y = location.hash; function r(){ y = "s"; return "" } return y + r(); } document.body.innerHTML = o();', 1],
      ['bin lhs via fn in fn none', 'function o(){ var y = "s"; function r(){ y = location.hash; return "" } return y + r(); } document.body.innerHTML = o();', 0],
      ['update o[k()]++ key once', 'var n = 0; var g = "s"; function k(){ n++; if (n > 1) g = location.hash; return "a" } var o = { a: 1 }; o[k()]++; document.body.innerHTML = g;', 0],
      ['update returns old', 'var i = 0; var a = ["s", location.hash]; document.body.innerHTML = a[i++];', 0],
      ['update prefix', 'var i = 0; var a = ["s", location.hash]; document.body.innerHTML = a[++i];', 1],
      ['a[i()] = v() order', 'var g = "s"; var a = {}; function i(){ g = "s2"; return "k" } function v(){ var r = g; g = location.hash; return r } a[i()] = v(); document.body.innerHTML = a.k;', 0],
      ['a[i()] = v() key before value', 'var k = "x"; var a = {}; function v(){ k = "y"; return location.hash } a[k] = v(); document.body.innerHTML = a.x;', 1],
      ['a[i()] = v() key before value none', 'var k = "x"; var a = {}; function v(){ k = "y"; return location.hash } a[k] = v(); document.body.innerHTML = a.y;', 0],
      ['assign target obj captured', 'var a = {}, b = {}; var o = a; o.x = (o = b, location.hash); document.body.innerHTML = a.x;', 1],
      ['assign target obj captured safe', 'var a = {}, b = {}; var o = a; o.x = (o = b, location.hash); document.body.innerHTML = b.x;', 0],
      ['assign target obj via fn', 'var a = {}, b = {}; var o = a; function sw(){ o = b; return location.hash } o.x = sw(); document.body.innerHTML = a.x;', 1],
      ['assign target obj via fn safe', 'var a = {}, b = {}; var o = a; function sw(){ o = b; return location.hash } o.x = sw(); document.body.innerHTML = b.x;', 0],
      ['x = f() where f assigns x', 'var x = "s"; function f(){ x = location.hash; return "c" } x = f(); document.body.innerHTML = x;', 0],
      ['x = f() where f assigns x (keep)', 'var x = "s"; function f(){ x = "c"; return location.hash } x = f(); document.body.innerHTML = x;', 1],
      ['in order', 'var x = "s"; var r = (x in {}) + (x = location.hash, ""); var y = x; document.body.innerHTML = y;', 1],
      ['comma order', 'var x = "s"; var r = (x = location.hash, x); document.body.innerHTML = r;', 1],
      ['comma order 2', 'var x = location.hash; var r = (x = "s", x); document.body.innerHTML = r;', 0],
      ['cond only one branch', 'var g = "s"; var r = true ? 1 : (g = location.hash); document.body.innerHTML = g;', 0],
      ['cond test first', 'var x = "s"; var r = (x = location.hash, true) ? x : "s"; document.body.innerHTML = r;', 1],
    ]),
  },
  {
    name: 'I2: callee, receiver and arguments evaluate in order (call, method call, new, spread, tagged template)',
    // The callee (and `this`) is fixed before any argument is evaluated;
    // arguments evaluate left to right.
    fn: () => expectFlows([
      ['call callee before args', 'var f = function(){ return location.hash; }; var r = f((f = function(){ return "s"; }, 1)); document.body.innerHTML = r;', 1],
      ['call callee before args safe', 'var f = function(){ return "s"; }; var r = f((f = function(){ return location.hash; }, 1)); document.body.innerHTML = r;', 0],
      ['method obj before args', 'var o = { m(){ return location.hash; } }; var r = o.m((o = { m(){ return "s"; } }, 1)); document.body.innerHTML = r;', 1],
      ['method fn before args', 'var o = { f(){ return location.hash } }; function g(){ o.f = function(){ return "s" }; return 1 } var r = o.f(g()); document.body.innerHTML = r;', 1],
      ['method fn before args safe', 'var o = { f(){ return "s" } }; function g(){ o.f = function(){ return location.hash }; return 1 } var r = o.f(g()); document.body.innerHTML = r;', 0],
      ['method obj reassigned by arg fn', 'var o = { f(){ return location.hash } }; function g(){ o = { f(){ return "s" } }; return 1 } var r = o.f(g()); document.body.innerHTML = r;', 1],
      ['method obj reassigned by arg fn safe', 'var o = { f(){ return "s" } }; function g(){ o = { f(){ return location.hash } }; return 1 } var r = o.f(g()); document.body.innerHTML = r;', 0],
      ['index method key before args', 'var k = "a"; var o = { a(){ return location.hash }, b(){ return "s" } }; var r = o[k]((k = "b", 1)); document.body.innerHTML = r;', 1],
      ['callee ident via fn args', 'var f = function(){ return location.hash }; function g(){ f = function(){ return "s" }; return 1 } var r = f(g()); document.body.innerHTML = r;', 1],
      ['callee ident via fn args safe', 'var f = function(){ return "s" }; function g(){ f = function(){ return location.hash }; return 1 } var r = f(g()); document.body.innerHTML = r;', 0],
      ['args left to right', 'var x = "s"; function f(a, b){ return a } var r = f(x, (x = location.hash)); document.body.innerHTML = r;', 0],
      ['args left to right 2', 'var x = "s"; function f(a, b){ return b } var r = f((x = location.hash, 1), x); document.body.innerHTML = r;', 1],
      ['args via fn', 'var x = "s"; function m(){ x = location.hash; return 1 } function f(a, b){ return a } var r = f(x, m()); document.body.innerHTML = r;', 0],
      ['args via fn 2', 'var x = "s"; function m(){ x = location.hash; return 1 } function f(a, b){ return b } var r = f(m(), x); document.body.innerHTML = r;', 1],
      ['new callee before args', 'var C = function(){ this.v = location.hash }; var r = new C((C = function(){ this.v = "s" }, 1)); document.body.innerHTML = r.v;', 1],
      ['new callee before args safe', 'var C = function(){ this.v = "s" }; var r = new C((C = function(){ this.v = location.hash }, 1)); document.body.innerHTML = r.v;', 0],
      ['new args order', 'var x = "s"; function C(a, b){ this.v = a } var r = new C(x, (x = location.hash)); document.body.innerHTML = r.v;', 0],
      ['spread args order', 'var x = "s"; function f(a, b){ return a } var r = f(...[x], ...[(x = location.hash)]); document.body.innerHTML = r;', 0],
      ['spread args order 2', 'var x = "s"; function f(a, b){ return b } var r = f(...[(x = location.hash, 1)], ...[x]); document.body.innerHTML = r;', 1],
      ['template order', 'var x = "s"; var r = `${x}${(x = location.hash, "")}`; document.body.innerHTML = r;', 0],
      ['template order 2', 'var x = "s"; var r = `${(x = location.hash, "")}${x}`; document.body.innerHTML = r;', 1],
      ['template via fn', 'var x = location.hash; function c(){ x = "s"; return "" } var r = `${x}${c()}`; document.body.innerHTML = r;', 1],
      ['template via fn none', 'var x = "s"; function c(){ x = location.hash; return "" } var r = `${x}${c()}`; document.body.innerHTML = r;', 0],
      ['tagged order', 'var x = "s"; function t(s, a, b){ return a } var r = t`${x}${(x = location.hash, "")}`; document.body.innerHTML = r;', 0],
      ['tagged tag before exprs', 'var t = function(s, a){ return location.hash }; var r = t`${(t = function(){ return "s" }, 1)}`; document.body.innerHTML = r;', 1],
      ['tagged tag before exprs safe', 'var t = function(s, a){ return "s" }; var r = t`${(t = function(){ return location.hash }, 1)}`; document.body.innerHTML = r;', 0],
      ['opt chain short-circuits args', 'var g = "s"; var o = null; o?.f((g = location.hash)); document.body.innerHTML = g;', 0],
      ['opt chain evaluates args', 'var g = "s"; var o = { f(){} }; o?.f((g = location.hash)); document.body.innerHTML = g;', 1],
      ['opt chain short-circuits rest', 'var g = "s"; var o = null; o?.a[(g = location.hash)]; document.body.innerHTML = g;', 0],
      ['opt call obj before args', 'var o = { m(){ return location.hash; } }; var r = o?.m((o = { m(){ return "s"; } }, 1)); document.body.innerHTML = r;', 1],
      ['super method call args order', 'var x = "s"; class B { m(a, b){ return a } } class A extends B { g(){ return super.m(x, (x = location.hash)) } } document.body.innerHTML = new A().g();', 0],
      ['super index key before args', 'var k = "a"; class B { a(){ return location.hash } b(){ return "s" } } class A extends B { g(){ return super[k]((k = "b", 1)) } } document.body.innerHTML = new A().g();', 1],
    ]),
  },
  {
    name: 'I2: delete, array and object literals evaluate their parts in source order',
    // Computed keys are evaluated before their values and after earlier
    // properties; later properties and spreads override earlier ones.
    fn: () => expectFlows([
      ['delete operand order', 'var k = "a"; var o = { a: location.hash, b: "s" }; delete o[k]; document.body.innerHTML = o.b;', 0],
      ['delete then read', 'var o = { a: location.hash }; delete o.a; document.body.innerHTML = o.a;', 0],
      ['delete obj before key', 'var a = { p: location.hash }, b = { p: "s" }; var o = a; delete o[(o = b, "p")]; document.body.innerHTML = a.p;', 0],
      ['delete obj before key 2', 'var a = { p: "s" }, b = { p: location.hash }; var o = a; delete o[(o = b, "p")]; document.body.innerHTML = b.p;', 1],
      ['array elem order', 'var x = "s"; var a = [x, (x = location.hash, 1)]; document.body.innerHTML = a[0];', 0],
      ['array elem order 2', 'var x = "s"; var a = [(x = location.hash, 1), x]; document.body.innerHTML = a[1];', 1],
      ['array via fn', 'var x = location.hash; function c(){ x = "s"; return 1 } var a = [x, c()]; document.body.innerHTML = a[0];', 1],
      ['array via fn none', 'var x = "s"; function c(){ x = location.hash; return 1 } var a = [x, c()]; document.body.innerHTML = a[0];', 0],
      ['object value order', 'var x = "s"; var o = { a: x, b: (x = location.hash, 1) }; document.body.innerHTML = o.a;', 0],
      ['object value order 2', 'var x = "s"; var o = { a: (x = location.hash, 1), b: x }; document.body.innerHTML = o.b;', 1],
      ['object computed key vs value', 'var k = "a"; var o = { [k]: (k = "b", location.hash) }; document.body.innerHTML = o.a;', 1],
      ['object computed key vs value safe', 'var k = "a"; var o = { [k]: (k = "b", location.hash) }; document.body.innerHTML = o.b;', 0],
      ['object computed key after prev value', 'var k = "a"; var o = { z: (k = "b", 1), [k]: location.hash }; document.body.innerHTML = o.b;', 1],
      ['object computed key after prev value safe', 'var k = "a"; var o = { z: (k = "b", 1), [k]: location.hash }; document.body.innerHTML = o.a;', 0],
      ['object via fn', 'var x = location.hash; function c(){ x = "s"; return 1 } var o = { a: x, b: c() }; document.body.innerHTML = o.a;', 1],
      ['object via fn none', 'var x = "s"; function c(){ x = location.hash; return 1 } var o = { a: x, b: c() }; document.body.innerHTML = o.a;', 0],
      ['object spread order', 'var s = { a: "s" }; var o = { ...s, a: location.hash }; document.body.innerHTML = o.a;', 1],
      ['object spread order 2', 'var s = { a: "s" }; var o = { a: location.hash, ...s }; document.body.innerHTML = o.a;', 0],
      ['array destructure default not evaluated', 'var g = "s"; var [a = (g = location.hash)] = [1]; document.body.innerHTML = g;', 0],
    ]),
  },
  {
    name: 'I2: class definition order â€” heritage, computed keys once at definition, methods before static initialisers',
    // Computed member keys (including instance field keys) are evaluated
    // once, in order, while the class is defined; static methods exist
    // before static field initialisers run; `super.x = v` stores on `this`.
    fn: () => expectFlows([
      ['class heritage before body', 'var B = class { m(){ return location.hash } }; class A extends B { static [(B = class { m(){ return "s" } }, "k")] = 1 } document.body.innerHTML = new A().m();', 1],
      ['class computed key order', 'var k = "a"; class A { [k](){ return location.hash } [(k = "b", "z")](){ return "s" } } document.body.innerHTML = new A().a();', 1],
      ['class computed keys before fields', 'var k = "a"; class A { [k] = location.hash; static s = (k = "b"); } document.body.innerHTML = new A().a;', 1],
      ['class field init at construct', 'var v = "s"; class A { f = v; } v = location.hash; document.body.innerHTML = new A().f;', 1],
      ['class field init at construct none', 'var v = location.hash; class A { f = v; } v = "s"; document.body.innerHTML = new A().f;', 0],
      ['class static field order', 'var x = "s"; class A { static a = x; static b = (x = location.hash); } document.body.innerHTML = A.a;', 0],
      ['class static field order 2', 'var x = "s"; class A { static a = (x = location.hash, 1); static b = x; } document.body.innerHTML = A.b;', 1],
      ['class field computed key evaluated once at def', 'var k = "a"; class A { [k] = location.hash; } k = "b"; document.body.innerHTML = new A().a;', 1],
      ['class field computed key evaluated once at def none', 'var k = "a"; class A { [k] = location.hash; } k = "b"; document.body.innerHTML = new A().b;', 0],
      ['super.x = v sets this', 'class B {} class A extends B { m(){ super.x = location.hash; return this.x } } document.body.innerHTML = new A().m();', 1],
      ['super.x += v', 'class B {} class A extends B { m(){ this.x = "a"; super.x += location.hash; return this.x } } document.body.innerHTML = new A().m();', 1],
      ['static method before static field', 'class A { static a = A.m(); static m(){ return location.hash } } document.body.innerHTML = A.a;', 1],
    ]),
  },
  {
    name: 'I2 / I4: default initialisers run only for `undefined`, in order, and see earlier parameters',
    // Parameter and destructuring defaults are evaluated only when the
    // incoming value is `undefined` (not `null`), so side effects of an
    // unused initialiser must not appear.
    fn: () => expectFlows([
      ['default param not evaluated', 'var g = "s"; function f(a = (g = location.hash)){} f(1); document.body.innerHTML = g;', 0],
      ['default param evaluated', 'var g = "s"; function f(a = (g = location.hash)){} f(); document.body.innerHTML = g;', 1],
      ['default param evaluated undefined', 'var g = "s"; function f(a = (g = location.hash)){} f(undefined); document.body.innerHTML = g;', 1],
      ['default param null not evaluated', 'function f(a = location.hash){ return a } document.body.innerHTML = f(null);', 0],
      ['default param value', 'function f(a = location.hash){ return a } document.body.innerHTML = f();', 1],
      ['default param value supplied', 'function f(a = location.hash){ return a } document.body.innerHTML = f("s");', 0],
      ['default param sees earlier param', 'function f(a, b = a){ return b } document.body.innerHTML = f(location.hash);', 1],
      ['default param order', 'var x = "s"; function f(a = (x = location.hash, 1), b = x){ return b } document.body.innerHTML = f();', 1],
      ['destructure default not evaluated', 'var g = "s"; var { a = (g = location.hash) } = { a: 1 }; document.body.innerHTML = g;', 0],
      ['destructure default evaluated', 'var g = "s"; var { a = (g = location.hash) } = {}; document.body.innerHTML = g;', 1],
      ['destructure default null not used', 'var { a = location.hash } = { a: null }; document.body.innerHTML = a;', 0],
      ['destructure assign default not evaluated', 'var g = "s"; var a; ({ a = (g = location.hash) } = { a: 1 }); document.body.innerHTML = g;', 0],
    ]),
  },
  {
    name: 'I2: destructuring assignment evaluates target references before reading the source',
    // A member target's object/key is evaluated before the property is read
    // from the source (which may run a getter); private names are mangled.
    fn: () => expectFlows([
      ['destructure assign target order', 'var o = {}; var k = "a"; [o[k], k] = [location.hash, "b"]; document.body.innerHTML = o.a;', 1],
      ['destructure assign target order none', 'var o = {}; var k = "a"; [o[k], k] = [location.hash, "b"]; document.body.innerHTML = o.b;', 0],
      ['destructure assign target order 2', 'var o = {}; var k = "a"; [k, o[k]] = ["b", location.hash]; document.body.innerHTML = o.b;', 1],
      ['destructure computed key order', 'var k = "a"; var src = { a: location.hash, b: "s" }; var { [k]: x, [(k = "b")]: y } = src; document.body.innerHTML = x;', 1],
      ['destructure obj target ref before get', 'var a = {}, b = {}; var o = a; var src = { get p(){ o = b; return location.hash } }; ({ p: o.x } = src); document.body.innerHTML = a.x;', 1],
      ['destructure obj target ref before get none', 'var a = {}, b = {}; var o = a; var src = { get p(){ o = b; return location.hash } }; ({ p: o.x } = src); document.body.innerHTML = b.x;', 0],
      ['destructure rhs before targets', 'var o = {}; var k = "a"; [o[k]] = [(k = "b", location.hash)]; document.body.innerHTML = o.b;', 1],
      ['private destructure target', 'class A { #p; m(o){ ({ a: this.#p } = o); return this.#p } } document.body.innerHTML = new A().m({ a: location.hash });', 1],
    ]),
  },
  {
    name: 'I2: identifier writes agree on resolution â€” undeclared targets, captures first seen in a branch, `using` after a merge',
    // Regressions for the shared store path and for scope merges: a capture
    // first materialised inside one branch keeps its boxed-ness after the
    // merge, and `using` resources survive a merge inside their block.
    fn: () => expectFlows([
      ['method reads reassigned captured var', 'var v = "s"; var o = { x(){ return v } }; v = location.hash; document.body.innerHTML = o.x();', 1],
      ['using disposed after if', 'var g = "s"; { using r = { [Symbol.dispose](){ g = location.hash } }; if (k) { g = "t"; } } document.body.innerHTML = g;', 1],
      ['undeclared compound', 'out += location.hash; document.body.innerHTML = out;', 1],
      ['undeclared update then use', 'cnt++; document.body.innerHTML = location.hash;', 1],
      ['capture in conditional arm then read (boxed)', 'var x = location.hash; function g(){ x = x; } function f(c){ var r = c ? x : 0; return x; } document.body.innerHTML = f(1);', 1],
      ['capture in if arm then read (boxed)', 'var x = location.hash; function g(){ x = x; } function f(c){ if (c) { x; } return x; } document.body.innerHTML = f(1);', 1],
    ]),
  },
  {
    name: 'I4: sloppy-mode `arguments` aliases the formal parameters it maps',
    // Simple parameter list, non-strict: `arguments[i]` and the i-th parameter
    // are one variable (both directions), also through an alias of the
    // object, a callee that receives it, a closure or an arrow function.
    // Only parameters that actually received an argument are mapped.
    fn: () => expectFlows([
      ['args write â†’ param', 'function f(a){ arguments[0] = location.hash; return a } document.body.innerHTML = f("s");', 1],
      ['args write â†’ param safe', 'function f(a){ arguments[0] = "s"; return a } document.body.innerHTML = f(location.hash);', 0],
      ['param write â†’ args', 'function f(a){ a = location.hash; return arguments[0] } document.body.innerHTML = f("s");', 1],
      ['param write â†’ args safe', 'function f(a){ a = "s"; return arguments[0] } document.body.innerHTML = f(location.hash);', 0],
      ['args strict no alias', 'function f(a){ "use strict"; arguments[0] = location.hash; return a } document.body.innerHTML = f("s");', 0],
      ['args strict no alias 2', 'function f(a){ "use strict"; a = location.hash; return arguments[0] } document.body.innerHTML = f("s");', 0],
      ['args non-simple no alias', 'function f(a, b = 1){ arguments[0] = location.hash; return a } document.body.innerHTML = f("s");', 0],
      ['args second param', 'function f(a, b){ arguments[1] = location.hash; return b } document.body.innerHTML = f("s", "s");', 1],
      ['args other param untouched', 'function f(a, b){ arguments[1] = location.hash; return a } document.body.innerHTML = f("s", "s");', 0],
      ['args via alias var', 'function f(a){ var args = arguments; args[0] = location.hash; return a } document.body.innerHTML = f("s");', 1],
      ['args escaped to callee', 'function w(x){ x[0] = location.hash } function f(a){ w(arguments); return a } document.body.innerHTML = f("s");', 1],
      ['args dynamic index', 'function f(a, b){ arguments[k] = location.hash; return a } document.body.innerHTML = f("s", "s");', 1],
      ['args two refs same object', 'function f(){ arguments[0] = location.hash; return arguments[0] } document.body.innerHTML = f("s");', 1],
      ['args two refs same object safe', 'function f(){ arguments[0] = "s"; return arguments[0] } document.body.innerHTML = f(location.hash);', 0],
      ['args read', 'function f(){ return arguments[0] } document.body.innerHTML = f(location.hash);', 1],
      ['args read index 1', 'function f(){ return arguments[1] } document.body.innerHTML = f("s", location.hash);', 1],
      ['args read index 0 safe', 'function f(){ return arguments[0] } document.body.innerHTML = f("s", location.hash);', 0],
      ['args length only keeps param', 'function f(a){ if (arguments.length > 5) return "s"; return a } document.body.innerHTML = f(location.hash);', 1],
      ['args apply forward', 'function g(x){ return x } function f(a){ return g.apply(null, arguments) } document.body.innerHTML = f(location.hash);', 1],
      ['args apply forward after param write', 'function g(x){ return x } function f(a){ a = location.hash; return g.apply(null, arguments) } document.body.innerHTML = f("s");', 1],
      ['args apply forward after param sanitize', 'function g(x){ return x } function f(a){ a = "s"; return g.apply(null, arguments) } document.body.innerHTML = f(location.hash);', 0],
      ['args slice', 'function f(a){ var r = Array.prototype.slice.call(arguments); return r[0] } document.body.innerHTML = f(location.hash);', 1],
      ['args in arrow', 'function f(a){ var g = () => arguments[0]; return g() } document.body.innerHTML = f(location.hash);', 1],
      ['args in arrow write', 'function f(a){ var g = () => { arguments[0] = location.hash }; g(); return a } document.body.innerHTML = f("s");', 1],
      ['args param captured by closure', 'function f(a){ arguments[0] = location.hash; return (function(){ return a })() } document.body.innerHTML = f("s");', 1],
      ['args param written in closure', 'function f(a){ (function(){ a = location.hash })(); return arguments[0] } document.body.innerHTML = f("s");', 1],
      ['args update expr', 'function f(a){ arguments[0] += location.hash; return a } document.body.innerHTML = f("s");', 1],
      ['args spread', 'function g(x){ return x } function f(a){ return g(...arguments) } document.body.innerHTML = f(location.hash);', 1],
      ['param named arguments', 'function f(arguments){ return arguments } document.body.innerHTML = f(location.hash);', 1],
      ['args default sees args', 'function f(a = arguments[1]){ return a } document.body.innerHTML = f(undefined, location.hash);', 1],
      ['args method', 'var o = { m(a){ arguments[0] = location.hash; return a } }; document.body.innerHTML = o.m("s");', 1],
      ['args fn expr', 'var f = function(a){ arguments[0] = location.hash; return a }; document.body.innerHTML = f("s");', 1],
      ['args fewer actual (unmapped, precision)', 'function f(a){ arguments[0] = location.hash; return a } document.body.innerHTML = f();', 0],
      ['args loop copy', 'function f(){ var out = []; for (var i = 0; i < arguments.length; i++) out.push(arguments[i]); return out[1] } document.body.innerHTML = f("s", location.hash);', 1],
      ['args callback handler', 'addEventListener("click", function(e){ document.body.innerHTML = location.hash; var n = arguments.length; });', 1],
      ['new: ctor args write', 'function C(v){ arguments[0] = location.hash; this.v = v } document.body.innerHTML = new C("s").v;', 1],
      ['mapped sanitize param', 'function f(a){ var x = arguments; a = "s"; return x[0] } document.body.innerHTML = f(location.hash);', 0],
    ]),
  },
  {
    name: 'I4: functions with a mapped arguments object keep caller-supplied parameter values',
    // Parameters stored through the arguments object must still carry the
    // values supplied by callbacks, constructors, call/apply/bind, recursion.
    fn: () => expectFlows([
      ['handler w/ args length', 'addEventListener("message", function(e){ var n = arguments.length; document.body.innerHTML = e.data; });', 1],
      ['handler w/ args element read', 'addEventListener("message", function(e){ var n = arguments[0]; document.body.innerHTML = e.data; });', 1],
      ['handler mapped (param assigned + read)', 'addEventListener("message", function(e){ e = e || window.event; var n = arguments[0]; document.body.innerHTML = e.data; });', 1],
      ['handler alias var', 'addEventListener("message", function(e){ var args = arguments; document.body.innerHTML = e.data; });', 1],
      ['then mapped', 'fetch(location.hash).then(function(r){ var a = arguments; return r.text() }).then(function(t){ var a = arguments; document.body.innerHTML = t; });', 1],
      ['timeout args', 'setTimeout(function(a){ var x = arguments; document.body.innerHTML = a; }, 0, location.hash);', 1],
      ['array map mapped', 'var r = [location.hash].map(function(v){ var a = arguments; return v }); document.body.innerHTML = r[0];', 1],
      ['array map args[0]', 'var r = [location.hash].map(function(v){ return arguments[0] }); document.body.innerHTML = r[0];', 1],
      ['setter mapped', 'var g = "s"; var o = { set x(v){ var a = arguments; g = v } }; o.x = location.hash; document.body.innerHTML = g;', 1],
      ['new: ctor mapped', 'function C(v){ var a = arguments; this.v = v } document.body.innerHTML = new C(location.hash).v;', 1],
      ['call/apply mapped', 'function f(v){ var a = arguments; return v } document.body.innerHTML = f.call(null, location.hash);', 1],
      ['bind mapped', 'function f(v){ var a = arguments; return v } var b = f.bind(null, location.hash); document.body.innerHTML = b();', 1],
      ['recursion mapped', 'function f(n, v){ var a = arguments; return n ? f(n - 1, v) : v } document.body.innerHTML = f(2, location.hash);', 1],
      ['mapped param refine', 'function f(v){ var a = arguments; if (typeof v !== "string") return "s"; return v } document.body.innerHTML = f(location.hash);', 1],
      ['mapped param closure later', 'function f(v){ var a = arguments; return function(){ return v } } document.body.innerHTML = f(location.hash)();', 1],
      ['mapped param loop', 'function f(v){ var a = arguments; var out = ""; for (var i = 0; i < 2; i++) out += v; return out } document.body.innerHTML = f(location.hash);', 1],
      ['mapped rest untouched', 'function f(a, b){ var x = arguments; b = "s"; return a } document.body.innerHTML = f(location.hash, 1);', 1],
    ]),
  },
  {
    name: 'I4: object spread copies data properties in order (baseline; accessor sources are an engine gap)',
    // Guards the behaviour that already holds for spread; invoking a source
    // getter during spread is not implemented by the engine (see report).
    fn: () => expectFlows([
      ['spread getter safe', 'var o = { get x(){ return "s" } }; var c = {...o}; document.body.innerHTML = c.x;', 0],
      ['spread getter snapshot', 'var v = "s"; var o = { get x(){ return v } }; var c = {...o}; v = location.hash; document.body.innerHTML = c.x;', 0],
      ['spread plain', 'var o = { x: location.hash }; var c = {...o}; document.body.innerHTML = c.x;', 1],
      ['spread setter not copied', 'var g = "s"; var o = { set x(v){ g = v } }; var c = {...o}; c.x = location.hash; document.body.innerHTML = g;', 0],
      ['class getter not spread (proto)', 'class A { get x(){ return location.hash } } var c = {...new A()}; document.body.innerHTML = c.x;', 0],
    ]),
  },
  {
    name: 'I5: accessors cannot collide with ordinary properties',
    // A property literally named `__get_x__` / `__set_x__` is an ordinary
    // property, and an accessor is not reachable under such a name.
    fn: () => expectFlows([
      ['collide __get_x__ fn', 'var o = { __get_x__: function(){ return location.hash } }; document.body.innerHTML = o.x;', 0],
      ['collide __set_x__ fn', 'var g = "s"; var o = { __set_x__: function(v){ g = v } }; o.x = location.hash; document.body.innerHTML = g;', 0],
      ['collide assigned later', 'var o = {}; o.__get_x__ = function(){ return location.hash }; document.body.innerHTML = o.x;', 0],
      ['collide class method', 'class A { __get_x__(){ return location.hash } } document.body.innerHTML = new A().x;', 0],
      ['collide class static', 'class A { static __get_x__(){ return location.hash } } document.body.innerHTML = A.x;', 0],
      ['__get_x__ still callable as method', 'var o = { __get_x__: function(){ return location.hash } }; document.body.innerHTML = o.__get_x__();', 1],
      ['getter not via mangled', 'var o = { get x(){ return location.hash } }; try { document.body.innerHTML = o.__get_x__(); } catch (e) {}', 0],
    ]),
  },
  {
    name: 'I5: accessor properties â€” object literals, classes, private, computed, definition order',
    // Getters/setters keep working under the structural representation; a
    // later data property replaces an earlier accessor and vice versa.
    fn: () => expectFlows([
      ['getter obj', 'var o = { get x(){ return location.hash } }; document.body.innerHTML = o.x;', 1],
      ['setter obj', 'var g = "s"; var o = { set x(v){ g = v } }; o.x = location.hash; document.body.innerHTML = g;', 1],
      ['getter string key', 'var o = { get "a b"(){ return location.hash } }; document.body.innerHTML = o["a b"];', 1],
      ['getter num key', 'var o = { get 1(){ return location.hash } }; document.body.innerHTML = o[1];', 1],
      ['getter keyword key', 'var o = { get default(){ return location.hash } }; document.body.innerHTML = o.default;', 1],
      ['getter computed key', 'var k = "x"; var o = { get [k](){ return location.hash } }; document.body.innerHTML = o.x;', 1],
      ['getter this', 'var o = { t: location.hash, get x(){ return this.t } }; document.body.innerHTML = o.x;', 1],
      ['getter + setter pair', 'var o = { _v: "s", get x(){ return this._v }, set x(v){ this._v = v } }; o.x = location.hash; document.body.innerHTML = o.x;', 1],
      ['data then getter (getter wins)', 'var o = { x: "s", get x(){ return location.hash } }; document.body.innerHTML = o.x;', 1],
      ['getter then data (data wins)', 'var o = { get x(){ return location.hash }, x: "s" }; document.body.innerHTML = o.x;', 0],
      ['class getter', 'class A { get x(){ return location.hash } } document.body.innerHTML = new A().x;', 1],
      ['class setter', 'var g = "s"; class A { set x(v){ g = v } } new A().x = location.hash; document.body.innerHTML = g;', 1],
      ['class static getter', 'class A { static get x(){ return location.hash } } document.body.innerHTML = A.x;', 1],
      ['class private getter', 'class A { get #p(){ return location.hash } m(){ return this.#p } } document.body.innerHTML = new A().m();', 1],
      ['class private setter', 'var g = "s"; class A { set #p(v){ g = v } m(v){ this.#p = v } } new A().m(location.hash); document.body.innerHTML = g;', 1],
      ['class computed getter', 'var k = "x"; class A { get [k](){ return location.hash } } document.body.innerHTML = new A().x;', 1],
      ['class getter inherited', 'class B { get x(){ return location.hash } } class A extends B {} document.body.innerHTML = new A().x;', 1],
      ['class getter keyword name', 'class A { get default(){ return location.hash } } document.body.innerHTML = new A().default;', 1],
      ['method named get', 'var o = { get(){ return location.hash } }; document.body.innerHTML = o.get();', 1],
      ['prop named get', 'var o = { get: location.hash }; document.body.innerHTML = o.get;', 1],
      ['class method named get/set', 'class A { get(){ return location.hash } set(v){} } document.body.innerHTML = new A().get();', 1],
      ['defineProperty getter', 'var o = {}; Object.defineProperty(o, "x", { get: function(){ return location.hash } }); document.body.innerHTML = o.x;', 1],
      ['getOwnPropertyDescriptor getter', 'var o = { get x(){ return location.hash } }; var d = Object.getOwnPropertyDescriptor(o, "x"); document.body.innerHTML = d.get();', 1],
      ['quoted reserved key', 'var o = { "__get:x__": function(){ return "s" } }; document.body.innerHTML = location.hash;', 1],
    ]),
  },
  {
    name: 'I6: an uncaught throw ends only the script that threw',
    // Classic scripts of one page are separate jobs: later scripts run with
    // the state reached at the throw (joined with normal completion).
    fn: () => expectFlows([
      ['html throw then sink', { 'index.html': '<script>throw new Error(\'x\');</script>\n<script>document.body.innerHTML = location.hash;</script>' }, 1],
      ['html throw in same script kills rest', { 'index.html': '<script>throw new Error(\'x\'); document.body.innerHTML = location.hash;</script>' }, 0],
      ['html callee throws then next script', { 'index.html': '<script>function boom(){ throw new Error("x") } boom(); document.body.innerHTML = "dead";</script>\n<script>document.body.innerHTML = location.hash;</script>' }, 1],
      ['html state before throw visible', { 'index.html': '<script>var v = location.hash; throw 1; v = "s";</script>\n<script>document.body.innerHTML = v;</script>' }, 1],
      ['html state after throw not applied', { 'index.html': '<script>var v = "s"; throw 1; v = location.hash;</script>\n<script>document.body.innerHTML = v;</script>' }, 0],
      ['html maybe throw joins', { 'index.html': '<script>var v = "s"; if (k) throw 1; v = location.hash;</script>\n<script>document.body.innerHTML = v;</script>' }, 1],
      ['html undefined call throws, next runs', { 'index.html': '<script>var v = location.hash; notDefinedFn(); v = "s";</script>\n<script>document.body.innerHTML = v;</script>' }, 1],
      ['html TypeError then next', { 'index.html': '<script>var o = null; o.x.y = 1; document.body.innerHTML = "dead";</script>\n<script>document.body.innerHTML = location.hash;</script>' }, 1],
      ['html 3 scripts middle throws', { 'index.html': '<script>var a = location.hash;</script>\n<script>throw 1;</script>\n<script>document.body.innerHTML = a;</script>' }, 1],
      ['html throw inside try in script', { 'index.html': '<script>try { throw 1 } catch (e) {} document.body.innerHTML = location.hash;</script>' }, 1],
      ['html return-less top-level finally', { 'index.html': '<script>try { throw 1 } finally { var z = location.hash }</script>\n<script>document.body.innerHTML = z;</script>' }, 1],
    ]),
  },
  {
    name: 'I6: scripts share the global scope but instantiate their own functions when they start',
    // A function of a later script is not callable while an earlier script
    // runs; a same-named function of the earlier script is the one called
    // there; afterwards the later declaration wins.
    fn: () => expectFlows([
      ['html baseline', { 'index.html': '<script>document.body.innerHTML = location.hash;</script>' }, 1],
      ['html fn from later script not callable yet', { 'index.html': '<script>try { document.body.innerHTML = late(); } catch (e) {}</script>\n<script>function late(){ return location.hash }</script>' }, 0],
      ['html fn from later script callable from handler', { 'index.html': '<script>addEventListener("click", function(){ document.body.innerHTML = late(); });</script>\n<script>function late(){ return location.hash }</script>' }, 1],
      ['html fn from earlier script', { 'index.html': '<script>function early(){ return location.hash }</script>\n<script>document.body.innerHTML = early();</script>' }, 1],
      ['html dup fn across scripts: first script sees its own', { 'index.html': '<script>function f(){ return location.hash } document.body.innerHTML = f();</script>\n<script>function f(){ return "s" }</script>' }, 1],
      ['html dup fn across scripts: first script sees its own (safe)', { 'index.html': '<script>function f(){ return "s" } document.body.innerHTML = f();</script>\n<script>function f(){ return location.hash }</script>' }, 0],
      ['html dup fn across scripts: later wins after', { 'index.html': '<script>function f(){ return "s" }</script>\n<script>function f(){ return location.hash }</script>\n<script>document.body.innerHTML = f();</script>' }, 1],
      ['html dup fn across scripts: later wins after (safe)', { 'index.html': '<script>function f(){ return location.hash }</script>\n<script>function f(){ return "s" }</script>\n<script>document.body.innerHTML = f();</script>' }, 0],
      ['html var across scripts', { 'index.html': '<script>var v = location.hash;</script>\n<script>document.body.innerHTML = v;</script>' }, 1],
      ['html let across scripts', { 'index.html': '<script>let v = location.hash;</script>\n<script>document.body.innerHTML = v;</script>' }, 1],
      ['html earlier fn closes over later var', { 'index.html': '<script>function show(){ document.body.innerHTML = late; }</script>\n<script>var late = location.hash; show();</script>' }, 1],
      ['files project order', { 'a.js': 'throw 1;', 'b.js': 'document.body.innerHTML = location.hash;' }, 1],
    ]),
  },
  {
    name: 'I6: single script â€” callbacks registered before a throw still run; exports resolve in module groups',
    fn: () => expectFlows([
      ['handler registered before definite throw', 'var v = location.hash; addEventListener("click", function(){ document.body.innerHTML = v; }); throw new Error("x");', 1],
      ['handler registered before callee throw', 'var v = location.hash; function boom(){ throw 1 } addEventListener("click", function(){ document.body.innerHTML = v; }); boom(); v = "s";', 1],
      ['handler sees state at throw', 'var v = location.hash; addEventListener("click", function(){ document.body.innerHTML = v; }); null.x; v = "s";', 1],
      ['handler after throw not registered', 'throw 1; addEventListener("click", function(){ document.body.innerHTML = location.hash; });', 0],
      ['timeout before throw', 'setTimeout(function(){ document.body.innerHTML = location.hash; }, 0); throw 1;', 1],
      ['sink after throw dead', 'throw 1; document.body.innerHTML = location.hash;', 0],
      ['no throw sanitized', 'var v = location.hash; v = "s"; addEventListener("click", function(){ document.body.innerHTML = v; });', 0],
      ['unknown call then sanitize, handler after', 'var v = location.hash; unknownFn(); v = "s"; addEventListener("click", function(){ document.body.innerHTML = v; });', 0],
      ['export fn param tainted?', 'export function render(x){ document.body.innerHTML = x; }', 0],
      ['non-exported fn not entry', 'function render(){ document.body.innerHTML = location.hash; }', 0],
      ['export fn in module group', { 'a.js': 'export function render(){ document.body.innerHTML = location.hash; }', 'b.js': 'import { render } from "./a.js"; render();' }, 1],
    ]),
  },
  {
    name: 'I2 audit: statements, loops, switch, generators and short-circuit operators keep source order',
    // Further order-sensitive constructs checked while auditing the lowering.
    fn: () => expectFlows([
      ['chained assign', 'var a, b; a = b = location.hash; document.body.innerHTML = a;', 1],
      ['chained member assign target first', 'var p = {}, q = {}; var o = p; o.x = o = q; document.body.innerHTML = typeof p.x === "object" ? location.hash : "s";', 1],
      ['switch disc before cases', 'var x = "s"; switch ((x = location.hash, 1)) { case 1: document.body.innerHTML = x; }', 1],
      ['switch case tests in order stop at match', 'var g = "s"; switch (1) { case 1: break; case (g = location.hash, 2): break; } document.body.innerHTML = g;', 0],
      ['switch case tests evaluated until match', 'var g = "s"; switch (2) { case (g = location.hash, 1): break; case 2: break; } document.body.innerHTML = g;', 1],
      ['for-of rhs once', 'var n = 0; var g = "s"; function it(){ n++; if (n > 1) g = location.hash; return [1, 2] } for (var v of it()) {} document.body.innerHTML = g;', 0],
      ['for-in member target', 'var o = {}; for (o.k in { a: 1 }) {} document.body.innerHTML = o.k === "a" ? location.hash : "s";', 1],
      ['for update after body', 'var x = "s"; var r = "s"; for (var i = 0; i < 1; i++, x = location.hash) { r = x; } document.body.innerHTML = r;', 0],
      ['for test before body', 'var x = "s"; var r = "s"; for (var i = 0; (x = location.hash, i < 1); i++) { r = x; } document.body.innerHTML = r;', 1],
      ['while cond each iteration', 'var n = 0; var x = "s"; while ((x = n ? location.hash : "s", n++ < 1)) {} document.body.innerHTML = x;', 1],
      ['do-while body first', 'var x = location.hash; var r; do { r = x; } while ((x = "s", false)); document.body.innerHTML = r;', 1],
      ['typeof undeclared no throw', 'var r = typeof nope === "undefined" ? location.hash : "s"; document.body.innerHTML = r;', 1],
      ['void evaluates operand', 'var g = "s"; void (g = location.hash); document.body.innerHTML = g;', 1],
      ['unary order', 'var x = "s"; var r = [x, -(x = location.hash, 1)]; document.body.innerHTML = r[0];', 0],
      ['exponent order', 'var x = "s"; var r = [x][0] + ((x = location.hash, 2) ** 2); document.body.innerHTML = r;', 0],
      ['instanceof order', 'var x = "s"; function C(){} var r = (x, {}) instanceof (x = location.hash, C); document.body.innerHTML = x;', 1],
      ['nullish not evaluated', 'var g = "s"; var r = 1 ?? (g = location.hash); document.body.innerHTML = g;', 0],
      ['or not evaluated', 'var g = "s"; var r = 1 || (g = location.hash); document.body.innerHTML = g;', 0],
      ['and evaluated', 'var g = "s"; var r = 1 && (g = location.hash); document.body.innerHTML = g;', 1],
      ['return value before finally', 'var x = location.hash; function f(){ try { return x } finally { x = "s" } } document.body.innerHTML = f();', 1],
      ['return value before finally 2', 'var x = "s"; function f(){ try { return x } finally { x = location.hash } } document.body.innerHTML = f();', 0],
      ['throw value order', 'var x = "s"; try { throw (x = location.hash, 1) } catch (e) {} document.body.innerHTML = x;', 1],
      ['yield order', 'var x = "s"; function* g(){ var a = [x, yield 1]; return a[0] } var it = g(); it.next(); x = location.hash; document.body.innerHTML = it.next().value;', 0],
      ['await order', 'var x = "s"; var out = "s"; async function f(){ var a = [x, await 1]; out = a[0] } f(); x = location.hash; setTimeout(function(){ document.body.innerHTML = out; }, 1);', 0],
      ['getter in assignment target order', 'var g = "s"; var o = { get a(){ g = "s2"; return {} } }; o.a.x = (g = location.hash); document.body.innerHTML = g;', 1],
      ['member call this captured', 'var a = { v: location.hash, m(){ return this.v } }, b = { v: "s", m(){ return this.v } }; var o = a; var r = o.m((o = b, 0)); document.body.innerHTML = r;', 1],
      ['new.target / new args member', 'var ns = { C: function(v){ this.v = v } }; var r = new ns.C((ns = null, location.hash)); document.body.innerHTML = r.v;', 1],
      ['template tag member this', 'var o = { v: location.hash, t(s){ return this.v } }; document.body.innerHTML = o.t`x`;', 1],
      ['spread array order', 'var x = "s"; var a = [...[x], ...[(x = location.hash, 1)]]; document.body.innerHTML = a[0];', 0],
      ['object method shorthand vs later prop', 'var o = { a(){ return "s" }, a: function(){ return location.hash } }; document.body.innerHTML = o.a();', 1],
      ['computed member assign order', 'var k = "a"; var o = {}; o[k] = (k = "b", location.hash); document.body.innerHTML = o.a;', 1],
      ['increment member returns old', 'var o = { n: 0 }; var a = [location.hash, "s"]; document.body.innerHTML = a[o.n++];', 1],
      ['increment member prefix', 'var o = { n: 0 }; var a = [location.hash, "s"]; document.body.innerHTML = a[++o.n];', 0],
      ['compound on call result member', 'var n = 0; var g = "s"; function mk(){ n++; if (n > 1) g = location.hash; return {} } mk().x += 1; document.body.innerHTML = g;', 0],
      ['logical assign member key once', 'var n = 0; var g = "s"; function k(){ n++; if (n > 1) g = location.hash; return "a" } var o = {}; o[k()] ||= 1; document.body.innerHTML = g;', 0],
    ]),
  },
  {
    name: 'with: nested scope objects are consulted innermost first for reads AND writes',
    // A write inside nested `with` statements goes to the first scope object
    // that has the property (not only the innermost one); a lexical binding
    // declared between two `with` statements hides the outer one.
    fn: () => expectFlows([
      ['with read', 'var o = { a: location.hash }; with (o) { document.body.innerHTML = a; }', 1],
      ['with miss â†’ outer', 'var a = location.hash; var o = { b: "s" }; with (o) { document.body.innerHTML = a; }', 1],
      ['with hit shadows outer', 'var a = location.hash; var o = { a: "s" }; with (o) { document.body.innerHTML = a; }', 0],
      ['with nested inner', 'var o1 = { a: "s" }; var o2 = { a: location.hash }; with (o1) { with (o2) { document.body.innerHTML = a; } }', 1],
      ['with nested outer', 'var o1 = { a: location.hash }; var o2 = { b: "s" }; with (o1) { with (o2) { document.body.innerHTML = a; } }', 1],
      ['with nested inner shadows', 'var o1 = { a: location.hash }; var o2 = { a: "s" }; with (o1) { with (o2) { document.body.innerHTML = a; } }', 0],
      ['with nested miss â†’ lexical', 'var a = location.hash; var o1 = { b: 1 }; var o2 = { c: 1 }; with (o1) { with (o2) { document.body.innerHTML = a; } }', 1],
      ['with nested write outer obj', 'var o1 = { a: "s" }; var o2 = { b: 1 }; with (o1) { with (o2) { a = location.hash; } } document.body.innerHTML = o1.a;', 1],
      ['with nested write inner obj', 'var o1 = { a: "s" }; var o2 = { a: "s" }; with (o1) { with (o2) { a = location.hash; } } document.body.innerHTML = o1.a;', 0],
      ['with nested write inner obj 2', 'var o1 = { a: "s" }; var o2 = { a: "s" }; with (o1) { with (o2) { a = location.hash; } } document.body.innerHTML = o2.a;', 1],
      ['with nested write lexical', 'var a = "s"; var o1 = { b: 1 }; var o2 = { c: 1 }; with (o1) { with (o2) { a = location.hash; } } document.body.innerHTML = a;', 1],
      ['with nested let between', 'var o1 = { x: location.hash }; var o2 = { y: 1 }; with (o1) { let x = "s"; with (o2) { document.body.innerHTML = x; } }', 0],
      ['with nested let between 2', 'var o1 = { x: "s" }; var o2 = { x: location.hash }; with (o1) { let x = "s"; with (o2) { document.body.innerHTML = x; } }', 1],
      ['with nested head uses outer', 'var o1 = { o2: { a: location.hash } }; with (o1) { with (o2) { document.body.innerHTML = a; } }', 1],
      ['with triple', 'var o1 = { a: location.hash }; var o2 = { b: 1 }; var o3 = { c: 1 }; with (o1) { with (o2) { with (o3) { document.body.innerHTML = a; } } }', 1],
      ['with triple shadow mid', 'var o1 = { a: location.hash }; var o2 = { a: "s" }; var o3 = { c: 1 }; with (o1) { with (o2) { with (o3) { document.body.innerHTML = a; } } }', 0],
      ['with nested fn call', 'var o1 = { f(){ return location.hash } }; var o2 = { g: 1 }; with (o1) { with (o2) { document.body.innerHTML = f(); } }', 1],
      ['with nested prop added later', 'var o1 = {}; var o2 = { b: 1 }; with (o1) { with (o2) { o1.a = location.hash; document.body.innerHTML = a; } }', 1],
      ['with nested closure', 'var o1 = { a: location.hash }; var o2 = { b: 1 }; var f; with (o1) { with (o2) { f = function(){ return a }; } } document.body.innerHTML = f();', 1],
      ['with compound nested', 'var o1 = { h: "s" }; var o2 = { z: 1 }; with (o1) { with (o2) { h += location.hash; } } document.body.innerHTML = o1.h;', 1],
    ]),
  },
  {
    name: 'with: functions created inside a with body resolve their free identifiers through it',
    // The scope object is captured by closures, arrows and event handlers
    // created in the body; names the function declares itself are not
    // affected, and neither are functions declared outside the statement.
    fn: () => expectFlows([
      ['closure reads with prop', 'var o = { a: location.hash }; var f; with (o) { f = function(){ return a }; } document.body.innerHTML = f();', 1],
      ['closure reads with prop (safe)', 'var a = location.hash; var o = { a: "s" }; var f; with (o) { f = function(){ return a }; } document.body.innerHTML = f();', 0],
      ['closure misses with â†’ outer var', 'var a = location.hash; var o = { b: 1 }; var f; with (o) { f = function(){ return a }; } document.body.innerHTML = f();', 1],
      ['closure local var shadows with', 'var o = { a: location.hash }; var f; with (o) { f = function(){ var a = "s"; return a }; } document.body.innerHTML = f();', 0],
      ['closure param shadows with', 'var o = { a: location.hash }; var f; with (o) { f = function(a){ return a }; } document.body.innerHTML = f("s");', 0],
      ['closure writes with prop', 'var o = { a: "s" }; with (o) { (function(){ a = location.hash })(); } document.body.innerHTML = o.a;', 1],
      ['closure writes with prop not outer', 'var a = "s"; var o = { a: "s" }; with (o) { (function(){ a = location.hash })(); } document.body.innerHTML = a;', 0],
      ['closure writes outer when missing', 'var a = "s"; var o = { b: 1 }; with (o) { (function(){ a = location.hash })(); } document.body.innerHTML = a;', 1],
      ['arrow in with', 'var o = { a: location.hash }; var f; with (o) { f = () => a; } document.body.innerHTML = f();', 1],
      ['nested closure two levels', 'var o = { a: location.hash }; var f; with (o) { f = function(){ return function(){ return a } }; } document.body.innerHTML = f()();', 1],
      ['closure with inside closure', 'var o = { a: location.hash }; function mk(){ var r; with (o) { r = function(){ return a }; } return r } document.body.innerHTML = mk()();', 1],
      ['closure own with + outer with', 'var o1 = { a: location.hash }; var o2 = { b: 1 }; var f; with (o1) { f = function(){ with (o2) { return a } }; } document.body.innerHTML = f();', 1],
      ['closure own with shadows outer with', 'var o1 = { a: location.hash }; var o2 = { a: "s" }; var f; with (o1) { f = function(){ with (o2) { return a } }; } document.body.innerHTML = f();', 0],
      ['let inside with shadows for closure', 'var o = { a: location.hash }; var f; with (o) { let a = "s"; f = function(){ return a }; } document.body.innerHTML = f();', 0],
      ['var outside with, closure, with has prop', 'function m(){ var a = "s"; var o = { a: location.hash }; var f; with (o) { f = function(){ return a }; } return f() } document.body.innerHTML = m();', 1],
      ['fn declared outside with not affected', 'var o = { a: location.hash }; var a = "s"; function f(){ return a } with (o) { document.body.innerHTML = f(); }', 0],
      ['method call via with', 'var o = { f(){ return location.hash } }; with (o) { document.body.innerHTML = f(); }', 1],
      ['with in loop closure', 'var os = [{ a: location.hash }]; var fs = []; for (var i = 0; i < 1; i++) { with (os[i]) { fs.push(function(){ return a }); } } document.body.innerHTML = fs[0]();', 1],
      ['with head closure not inside', 'var a = "s"; var o = { a: location.hash }; var g; with ((g = function(){ return a }, o)) { } document.body.innerHTML = g();', 0],
      ['handler in with', 'var o = { a: location.hash }; with (o) { addEventListener("click", function(){ document.body.innerHTML = a; }); }', 1],
      ['typeof in with', 'var o = { a: location.hash }; with (o) { document.body.innerHTML = typeof a === "string" ? a : "s"; }', 1],
      ['update in with', 'var o = { n: location.hash }; with (o) { n += "x"; } document.body.innerHTML = o.n;', 1],
    ]),
  },

  // =========================================================================
  // Structural checks on the IR itself
  // =========================================================================
  {
    name: 'I1: strict code (directive, class body, module syntax) gets no Annex B var binding for a block-level function',
    fn: () => {
      const readsGlobalF = (src) => allInstrs(buildModule(src, 'strict.js'), fn => fn.name === '<top>' || fn.name === 'o')
        .some(i => i.op === OP.GET_GLOBAL && i.name === 'f');
      // Sloppy: `f` after the block is the var-scoped binding.
      assertEqual(readsGlobalF('{ function f(){} } f;'), false);
      assertEqual(readsGlobalF('function o(){ { function f(){} } return f; }'), false);
      // Strict: the function is block-scoped only; `f` outside is a free name.
      assertEqual(readsGlobalF('"use strict"; { function f(){} } f;'), true);
      assertEqual(readsGlobalF('function o(){ "use strict"; { function f(){} } return f; }'), true);
      assertEqual(readsGlobalF('export var x = 1; { function f(){} } f;'), true);
      // A parenthesised string is not a directive.
      assertEqual(readsGlobalF('("use strict"); { function f(){} } f;'), false);
    },
  },
  {
    name: 'I1: a declaration statement adds no second binding write once its name was reassigned',
    fn: () => {
      // `function f(){}` alone: the entry closure plus one capture refresh
      // of the SAME function at the statement. After `var f = 1` the name
      // no longer holds the entry closure, so no refresh is emitted.
      const funcInstrsFor = (src) => allInstrs(buildModule(src, 'decl.js'), fn => fn.name === '<top>')
        .filter(i => i.op === OP.FUNC).length;
      assertEqual(funcInstrsFor('function f(){}'), 2);
      assertEqual(funcInstrsFor('var f = 1; function f(){}'), 1);
      assertEqual(funcInstrsFor('function f(){ return 1 } function f(){ return 2 }'), 3);
    },
  },
  {
    name: 'I4: parameters are bound through the arguments object only when the aliasing is observable',
    fn: () => {
      const info = (src) => {
        const m = buildModule(src, 'args.js');
        const f = m.functions.find(fn => fn.name === 'f');
        const getArgs = allInstrs(m, fn => fn === f).filter(i => i.op === OP.GET_ARGS).length;
        return { mapped: !!f.hasMappedArguments, getArgs };
      };
      // No reference: no arguments object at all.
      assertEqual(JSON.stringify(info('function f(a){ return a }')), '{"mapped":false,"getArgs":0}');
      // Read-only uses leave parameters as plain registers.
      assertEqual(info('function f(a){ return arguments.length + a }').mapped, false);
      assertEqual(info('function f(a){ return arguments[0] }').mapped, false);
      assertEqual(info('function f(a){ return g.apply(this, arguments) }').mapped, false);
      assertEqual(info('function f(a){ return [].slice.call(arguments, 1) }').mapped, false);
      assertEqual(info('function f(a){ return h(...arguments) }').mapped, false);
      // Stores through the object, escapes, or a parameter write that an
      // element read could observe: mapped.
      assertEqual(info('function f(a){ arguments[0] = 1; return a }').mapped, true);
      assertEqual(info('function f(a){ var x = arguments; return a }').mapped, true);
      assertEqual(info('function f(a){ h(arguments); return a }').mapped, true);
      assertEqual(info('function f(a){ a = 1; return g.apply(this, arguments) }').mapped, true);
      assertEqual(info('function f(a){ var r = () => { arguments[0] = 1 }; r(); return a }').mapped, true);
      assertEqual(info('function f(a){ [].push.call(arguments, 1); return a }').mapped, true);
      // Strict functions and non-simple parameter lists are never mapped.
      assertEqual(info('function f(a){ "use strict"; arguments[0] = 1; return a }').mapped, false);
      assertEqual(info('function f(a, b = 2){ arguments[0] = 1; return a }').mapped, false);
      assertEqual(info('function f(...a){ arguments[0] = 1; return a }').mapped, false);
      // Every reference denotes the ONE object created on entry.
      assertEqual(info('function f(a){ arguments[0] = 1; return arguments[0] + arguments.length }').getArgs, 1);
      assertEqual(info('function f(){ return [arguments[0], () => arguments[1]] }').getArgs, 1);
    },
  },
  {
    name: 'I5: accessors stay structural from the parser to the IR and use the reserved field key',
    fn: () => {
      // Parser: ESTree `kind` with the property's own name.
      const obj = parseModule('({ get x(){ return 1 }, set x(v){}, get "a b"(){ return 2 } });', 'acc.js')
        .body[0].expression;
      assertEqual(obj.properties.map(p => p.kind + ':' + p.key.name).join(','), 'get:x,set:x,get:a b');
      const cls = parseModule('class A { get x(){ return 1 } static set y(v){} get #p(){ return 2 } m(){} }', 'acc.js')
        .body[0];
      assertEqual(cls.body.body.map(m => m.kind + ':' + m.key.name).join(','), 'get:x,set:y,get:#p,method:m');

      // The reserved key cannot be an identifier-named property.
      assertEqual(accessorFieldKey('get', 'x'), ACCESSOR_KEYS.GETTER_PREFIX + 'x' + ACCESSOR_KEYS.ACCESSOR_SUFFIX);
      assertEqual(accessorFieldKey('set', 'x'), ACCESSOR_KEYS.SETTER_PREFIX + 'x' + ACCESSOR_KEYS.ACCESSOR_SUFFIX);
      for (const key of [accessorFieldKey('get', 'x'), accessorFieldKey('set', 'x')]) {
        assert(!/^[A-Za-z_$][\w$]*$/.test(key), 'accessor key must not be an identifier: ' + key);
      }

      // IR: the object literal stores the closures under those keys, and
      // a property spelled `__get_x__` is just that property.
      const fieldsOf = (src) => {
        const alloc = allInstrs(buildModule(src, 'acc.js')).find(i => i.op === OP.ALLOC && i.kind === 'Object');
        return Array.from(alloc.fields.keys()).join(',');
      };
      assertEqual(fieldsOf('var o = { get x(){ return 1 }, set x(v){} };'),
        accessorFieldKey('get', 'x') + ',' + accessorFieldKey('set', 'x'));
      assertEqual(fieldsOf('var o = { __get_x__: 1, __set_x__: 2 };'), '__get_x__,__set_x__');
      // Later definition of the other sort replaces the earlier one.
      assertEqual(fieldsOf('var o = { x: 1, get x(){ return 2 } };'), accessorFieldKey('get', 'x'));
      assertEqual(fieldsOf('var o = { get x(){ return 2 }, x: 1 };'), 'x');

      // Class members: prototype accessor, static accessor, private accessor.
      const setProps = allInstrs(buildModule(
        'class A { get x(){ return 1 } static set y(v){} get #p(){ return 2 } }', 'acc.js'
      )).filter(i => i.op === OP.SET_PROP).map(i => i.propName);
      assert(setProps.includes('__proto_' + accessorFieldKey('get', 'x')), 'prototype getter key: ' + setProps);
      assert(setProps.includes(accessorFieldKey('set', 'y')), 'static setter key: ' + setProps);
      assert(setProps.some(p => p.startsWith('__proto_' + ACCESSOR_KEYS.GETTER_PREFIX + '__priv_') && p.endsWith('#p' + ACCESSOR_KEYS.ACCESSOR_SUFFIX)),
        'private getter key: ' + setProps);

      // A quoted key inside the reserved namespace is surfaced, not silently merged.
      const collide = buildModule('var o = { ' + JSON.stringify(accessorFieldKey('get', 'x')) + ': function(){} };', 'acc.js');
      assert(collide.assumptions.some(a => /reserved for accessor/.test(a.details)),
        'expected an assumption for a quoted key in the accessor namespace');
      assertEqual(buildModule('var o = { get x(){ return 1 } };', 'acc.js').assumptions.length, 0);
    },
  },

  // =========================================================================
  // I3: builder cost follows program size
  // =========================================================================
  {
    name: 'I3: long member / call / index / tagged-template chains lower in linear time',
    fn: () => {
      const N = 30000;
      const member = buildWithin('member chain', 'var a = {}; a' + '.b'.repeat(N) + ';', 3000);
      assertEqual(allInstrs(member).filter(i => i.op === OP.GET_PROP).length, N);
      const calls = buildWithin('call chain', 'function f(){} f' + '()'.repeat(N) + ';', 3000);
      assertEqual(allInstrs(calls).filter(i => i.op === OP.CALL).length, N);
      const index = buildWithin('index chain', 'var a = []; a' + '[0]'.repeat(N) + ';', 3000);
      assertEqual(allInstrs(index).filter(i => i.op === OP.GET_INDEX).length, N);
      const tagged = buildWithin('tagged template chain', 'function t(){ return t; } t' + '`x`'.repeat(N) + ';', 3000);
      assertEqual(allInstrs(tagged).filter(i => i.op === OP.CALL).length, N);
      // An optional link anywhere still turns the whole chain into one optional chain.
      const opt = buildModule('var a = {}; a.b.c?.d.e;', 'chain.js');
      assertEqual(allInstrs(opt).filter(i => i.op === OP.PHI).length, 1);
    },
  },
  {
    name: 'I3: many top-level bindings with calls, closures and branches build in linear time',
    fn: () => {
      // Each of these took > 100 s when every call / closure / branch
      // copied the whole scope.
      let src = '';
      for (let i = 0; i < 20000; i++) src += 'var v' + i + ' = f(' + i + ');\n';
      buildWithin('var declarations with calls', src, 4000);

      src = '';
      for (let i = 0; i < 20000; i++) src += 'function f' + i + '(a){ return a + ' + i + '; }\n';
      assertEqual(buildWithin('function declarations', src, 4000).functions.length, 20001);

      src = 'function f0(){ return 1; }\n';
      for (let i = 1; i < 10000; i++) src += 'function f' + i + '(a){ return f' + (i - 1) + '(a); }\n';
      buildWithin('function declarations calling the previous one', src, 4000);

      src = '';
      for (let i = 0; i < 10000; i++) src += 'var v' + i + ' = 0; if (a) { v' + i + ' = 1; }\n';
      const ifs = buildWithin('sequential ifs over many variables', src, 4000);
      // One phi per `if`: only the variable the branch assigned is merged.
      assertEqual(allInstrs(ifs).filter(i => i.op === OP.PHI).length, 10000);

      src = 'switch (x) {';
      for (let i = 0; i < 20000; i++) src += 'case ' + i + ': y(' + i + '); break;';
      buildWithin('switch with many arms', src + '}', 4000);
    },
  },
  {
    name: 'I3: deeply nested statements build without per-level scope copies',
    fn: () => {
      const N = 2500;
      const nest = (open, inner, close) => open.repeat(N) + inner + close.repeat(N);
      // (try/finally, try/catch and switch needed 10â€“30 s at depth 4000,
      // nested ifs 25 s at depth 5000.)
      assertEqual(countBlocks(buildWithin('nested if', nest('if(a){', 'x();', '}'), 3000)), 2 * N + 1);
      buildWithin('nested while', nest('while(a){', 'x();', '}'), 3000);
      buildWithin('nested try/finally', nest('try{', 'x();', '}finally{}'), 3000);
      buildWithin('nested try/catch', nest('try{', 'x();', '}catch(e){}'), 3000);
      buildWithin('nested switch', nest('switch(x){case 1:', 'y();', '}'), 3000);
      let forLet = '';
      for (let i = 0; i < 1000; i++) forLet += 'for(let i' + i + '=0;i' + i + '<1;i' + i + '++){';
      buildWithin('nested for-let', forLet + 'x();' + '}'.repeat(1000), 3000);
    },
  },
  {
    name: 'I3: nested `with` statements build an IR linear in their number',
    fn: () => {
      // One scope-chain object per nested statement and one test per
      // reference, instead of one test per enclosing statement per
      // reference (800 deep used to need 640 000 blocks and 780 MB;
      // 2000 deep ran out of memory).
      const nested = (n) => 'with(o){'.repeat(n) + 'x;' + '}'.repeat(n);
      const small = buildModule(nested(200), 'with.js');
      const large = buildWithin('nested with', nested(1600), 4000);
      const perLevel = (m, n) => countBlocks(m) / n;
      assert(perLevel(large, 1600) < perLevel(small, 200) * 1.5,
        'blocks per with level grew from ' + perLevel(small, 200) + ' to ' + perLevel(large, 1600));
      // A reference inside the nest is ONE `name in chain` test, whatever the depth.
      const withChecks = (m) => allInstrs(m, fn => fn.name === '<top>')
        .filter(i => i.op === OP.BIN_OP && i.isWithCheck).length;
      assertEqual(withChecks(buildModule('with(a){ with(b){ with(c){ x; } } }', 'with.js')), 3);
      assertEqual(withChecks(buildModule('with(a){ x; }', 'with.js')), 1);
      // A lexical declaration between two statements cuts the chain for
      // that name: only the inner scope object is consulted.
      const cut = buildModule('with(a){ let x = 1; with(b){ with(c){ x; } } }', 'with.js');
      const xChecks = allInstrs(cut, fn => fn.name === '<top>')
        .filter(i => i.op === OP.BIN_OP && i.isWithCheck);
      // `b` (1 test: a) + `c` (1 test: chain a,b) + `x` (2 tests: c, then b).
      assertEqual(xChecks.length, 4);
    },
  },
  {
    name: 'I3: call-site liveBindings maps are shared, and layered when a captured slot changes',
    fn: () => {
      const callsOf = (m, name) => allInstrs(m, fn => fn.name === name).filter(i => i.op === OP.CALL);
      // No captured slot is rebound between the calls: one map object.
      const same = callsOf(buildModule(
        'function o(){ var a = 1; function f(){ return a } var x = f(); var y = f(); var z = f(); return x + y + z; }',
        'live.js'), 'o');
      assertEqual(same.length, 3);
      assert(same[0].liveBindings && same[0].liveBindings === same[1].liveBindings &&
        same[1].liveBindings === same[2].liveBindings, 'calls with unchanged captured slots must share one map');

      // A captured slot is rebound between two calls: the maps differ in
      // that slot and agree (by inheritance) on the others.
      const m = buildModule(
        'function o(){ var a = 1, b = 2; function f(){ return a + b } f(); a = 3; f(); }', 'live.js');
      const [c1, c2] = callsOf(m, 'o');
      assert(c1.liveBindings !== c2.liveBindings, 'rebinding a captured slot must produce a new map');
      const keys = (map) => { const out = []; for (const k in map) out.push(k); return out.sort(); };
      assertEqual(keys(c1.liveBindings).join(), keys(c2.liveBindings).join());
      const aKey = keys(c1.liveBindings).find(k => k.endsWith(':a'));
      const bKey = keys(c1.liveBindings).find(k => k.endsWith(':b'));
      assert(c1.liveBindings[aKey] !== c2.liveBindings[aKey], 'slot `a` must differ between the calls');
      assertEqual(c1.liveBindings[bKey], c2.liveBindings[bKey]);

      // N captured variables, each assigned right before a call: the maps
      // together hold O(N log N) entries, not one full copy per call.
      const N = 400;
      let src = 'function o(){';
      for (let i = 0; i < N; i++) src += 'var v' + i + ' = 1; function f' + i + '(){ return v' + i + '; } f' + i + '();\n';
      const calls = callsOf(buildModule(src + '}', 'live.js'), 'o');
      assertEqual(calls.length, N);
      const seen = new Set();
      let ownEntries = 0;
      for (const c of calls) {
        for (let o = c.liveBindings; o && !seen.has(o); o = Object.getPrototypeOf(o)) {
          seen.add(o);
          ownEntries += Object.keys(o).length;
        }
      }
      assert(ownEntries < 20 * N, 'liveBindings layers hold ' + ownEntries + ' entries for ' + N + ' calls');
      // â€¦and every call still sees every slot live at its site.
      const last = calls[N - 1].liveBindings;
      let visible = 0;
      for (const k in last) if (last[k] != null) visible++;
      assertEqual(visible, N);
    },
  },
];

module.exports = { tests };
