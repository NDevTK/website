// engine-model-soundness.test.js — regression suite for engine-model
// soundness defects: unmodelled built-ins, top-level throws, handler
// `this`, bound callbacks, promise resolvers, prototype descriptors,
// taint escapes, global aliasing, collections, DOM round-trips,
// code-from-data, control-flow gaps and sink coercion.
//
// "Silent" means: 0 flows AND no soundness assumption AND
// `trace.partial === false`. Every false-negative fix below is paired
// with a negative control — a similar-looking safe program that must
// keep reporting 0 flows — so no fix can degenerate into "report
// everything".

'use strict';

const { analyze, query } = require('../src/index.js');
const { assert, assertEqual } = require('./run.js');

const T = 'location.hash';
const SINK = 'document.body.innerHTML = ' + T + ';';

async function flowsOf(input, options) {
  const trace = await analyze(input, options);
  return { trace, flows: query.taintFlows(trace) };
}

function soundnessReasons(trace) {
  return trace.assumptions.filter(a => a.severity === 'soundness').map(a => a.reason);
}

// The program must report at least `min` flows.
async function expectFlow(input, options, min) {
  const { trace, flows } = await flowsOf(input, options);
  const label = typeof input === 'string' ? input : JSON.stringify(input);
  assert(flows.length >= (min || 1),
    'expected a flow, got ' + flows.length + ' for: ' + label +
    ' [assumptions: ' + trace.assumptions.map(a => a.reason).join(',') + ']');
  return { trace, flows };
}

// The program must report no flow at all.
async function expectNoFlow(input, options) {
  const { trace, flows } = await flowsOf(input, options);
  const label = typeof input === 'string' ? input : JSON.stringify(input);
  assertEqual(flows.length, 0, 'expected no flow for: ' + label);
  return { trace, flows };
}

// The program must not be silent: a flow, or a soundness assumption.
async function expectNotSilent(input, options) {
  const { trace, flows } = await flowsOf(input, options);
  const label = typeof input === 'string' ? input : JSON.stringify(input);
  assert(flows.length > 0 || soundnessReasons(trace).length > 0 || trace.partial,
    'silent result (0 flows, no soundness assumption) for: ' + label);
  return { trace, flows };
}

const tests = [
  // ===================================================================
  // E1 — "no model" is not "undefined"
  // ===================================================================
  {
    name: 'E1: unmodelled built-in methods on concrete receivers do not kill the rest of the program',
    fn: async () => {
      const prefixes = [
        'var price = (19.999).toFixed(2);',
        'for (var i = 0; i < 3; i++) { var s = i.toString(); }',
        "'a'.localeCompare('b');",
        "'x'.toLocaleLowerCase();",
        "'x'.valueOf();",
        "var idx = 'abc'.search(/b/);",
        'var t = true.toString();',
        'var b = 10n.toString();',
        'var p = (5).toPrecision(2); var e = (5).toExponential(1); var l = (5).toLocaleString(); var v = (5).valueOf();',
        "var m = /a/g.exec('a');",
        'var rs = /a/g.toString();',
        'var d = new DataView(new ArrayBuffer(8)); d.getUint8(0); d.setInt16(0, 1);',
        "var u = new URLSearchParams('a=1'); u.sort();",
        "({ a: 1 }).__lookupGetter__('a');",
        "var names = ['b', 'a']; names.sort(function (x, y) { return x.localeCompare(y); });",
      ];
      for (const pre of prefixes) {
        const { trace } = await expectFlow(pre + ' ' + SINK);
        assertEqual(trace.partial, false, 'partial for: ' + pre);
      }
    },
  },
  {
    name: 'E1: a throwing-looking built-in call does not disable callers, later scripts or later files',
    fn: async () => {
      await expectFlow('function fmt(n) { return n.toFixed(1); } fmt(3); ' + SINK);
      await expectFlow({
        'index.html': '<script>var v = (5).toFixed(2);</script><script>' + SINK + '</script>',
      });
      await expectFlow(
        { 'a.js': 'var v = (5).toFixed(2);', 'b.js': SINK },
        { project: ['a.js', 'b.js'] }
      );
    },
  },
  {
    name: 'E1: pure Number/Boolean/BigInt/String prototype methods fold exactly on concrete receivers',
    fn: async () => {
      const t = await analyze(
        'var a = (19.999).toFixed(2); var b = (255).toString(16); var c = true.toString();' +
        'var d = 10n.toString(); var e = (5).valueOf(); var f = "x".bold(); var g = (1234.5).toPrecision(2);'
      );
      assertEqual(query.valueSetOf(t, 'a').value, '20.00');
      assertEqual(query.valueSetOf(t, 'b').value, 'ff');
      assertEqual(query.valueSetOf(t, 'c').value, 'true');
      assertEqual(query.valueSetOf(t, 'd').value, '10');
      assertEqual(query.valueSetOf(t, 'e').value, 5);
      assertEqual(query.valueSetOf(t, 'f').value, '<b>x</b>');
      assertEqual(query.valueSetOf(t, 'g').value, '1.2e+3');
      assertEqual(soundnessReasons(t).length, 0);
    },
  },
  {
    name: 'E1: taint survives newly modelled and unmodelled built-in methods',
    fn: async () => {
      await expectFlow('document.body.innerHTML = ' + T + '.toLocaleLowerCase();');
      await expectFlow('document.body.innerHTML = ' + T + '.valueOf();');
      await expectFlow('document.body.innerHTML = ' + T + '.bold();');
      await expectFlow('document.body.innerHTML = "x".link(' + T + ');');
      // A method nobody models on a tainted string: opaque call, labels kept.
      const { trace } = await expectFlow('document.body.innerHTML = ' + T + '.someFutureMethod();');
      assert(soundnessReasons(trace).includes('opaque-call'), 'unmodelled member call must raise opaque-call');
    },
  },
  {
    name: 'E1: a call to a built-in member with no model raises opaque-call instead of a TypeError',
    fn: async () => {
      const { trace } = await expectFlow("var r = 'abc'.someFutureMethod(1); " + SINK);
      assert(soundnessReasons(trace).includes('opaque-call'));
      const a = trace.assumptions.find(x => x.reason === 'opaque-call');
      assert(/String\.prototype\.someFutureMethod/.test(a.details), 'details name the member: ' + a.details);
    },
  },
  {
    name: 'E1: user-defined methods on built-in prototypes are resolved and walked',
    fn: async () => {
      await expectFlow(
        'Array.prototype.last = function () { return this[this.length - 1]; }; var s = [1].last(); ' + SINK);
      await expectFlow(
        'Array.prototype.last = function () { return this[this.length - 1]; };' +
        'document.body.innerHTML = [' + T + '].last();');
      const { trace } = await expectFlow(
        "String.prototype.shout = function () { return this + '!'; };" +
        'document.body.innerHTML = ' + T + '.shout();');
      assertEqual(soundnessReasons(trace).length, 0, 'polyfill call is fully analysed');
      // Sink inside the polyfill body is reached.
      await expectFlow(
        'Number.prototype.show = function () { document.body.innerHTML = ' + T + '; }; (5).show();');
      // Negative control: the polyfill returns a constant.
      await expectNoFlow(
        "String.prototype.safe = function () { return 'ok'; };" +
        'document.body.innerHTML = ' + T + '.safe();');
    },
  },
  {
    name: 'E1 control: a call that is precisely known to throw still terminates its path',
    fn: async () => {
      await expectNoFlow('var o = { a: 1 }; try { o.missing(); ' + SINK + ' } catch (e) {}');
      await expectNoFlow('var f; try { f(); ' + SINK + ' } catch (e) {}');
      await expectNoFlow('var n = null; try { n.x(); ' + SINK + ' } catch (e) {}');
      await expectNoFlow('function C() {} var c = new C(); try { c.nope(); ' + SINK + ' } catch (e) {}');
    },
  },
  {
    name: 'E1: instanceof / in / length folding never concludes "false" from missing knowledge',
    fn: async () => {
      await expectFlow('if (/x/ instanceof RegExp) { ' + SINK + ' }');
      await expectFlow('class A {} if (A instanceof Function) { ' + SINK + ' }');
      await expectFlow("if ('push' in []) { " + SINK + ' }');
      await expectFlow("var fn = function () {}; if ('call' in fn) { " + SINK + ' }');
      await expectFlow('var a = [1, 2, 3]; a.length = 1; if (a[1] === undefined && a.length === 1) { ' + SINK + ' }');
      await expectFlow(
        'function f(a, b) { return arguments.length === 1 && f.length === 2 && b === undefined; }' +
        'if (f(1)) { ' + SINK + ' }');
      // Negative controls: precisely decidable tests still prune.
      await expectNoFlow("if ('x' instanceof RegExp) { " + SINK + ' }');
      await expectNoFlow("if ('zzz' in { a: 1 }) { " + SINK + ' }');
      await expectNoFlow('var a = [1, 2, 3]; a.length = 1; if (a[0] === undefined) { ' + SINK + ' }');
    },
  },

  // ===================================================================
  // E2 — an uncaught throw ends one job, not the program
  // ===================================================================
  {
    name: 'E2: a top-level throw in one script does not disable later scripts, files or inline handlers',
    fn: async () => {
      await expectFlow({
        'index.html': "<script>throw new Error('x');</script><script>" + SINK + '</script>',
      });
      await expectFlow(
        { 'a.js': "throw new Error('x');", 'b.js': SINK },
        { project: ['a.js', 'b.js'] }
      );
      await expectFlow({
        'index.html': "<script>throw new Error('x');</script><button onclick=\"" + SINK + '">x</button>',
      });
      // Throws that are not `throw` statements: a call that always throws, a null dereference.
      await expectFlow({
        'index.html': "<script>function boom() { throw new Error('x'); } boom();</script><script>" + SINK + '</script>',
      });
      await expectFlow({
        'index.html': '<script>var n = null; n.foo();</script><script>' + SINK + '</script>',
      });
      // The later script contains real control flow (it is not lowered as dead code).
      await expectFlow({
        'index.html': "<script>throw new Error('x');</script><script>var parts = [];" +
          'for (var i = 0; i < 2; i++) { if (i) parts.push(' + T + '); }' +
          "try { document.body.innerHTML = parts.join(''); } catch (e) {}</script>",
      });
    },
  },
  {
    name: 'E2: state mutated and handlers registered before a top-level throw persist',
    fn: async () => {
      await expectFlow(
        "window.addEventListener('message', function (e) { document.body.innerHTML = e.data; });" +
        "throw new Error('x');");
      await expectFlow(
        "var cfg = {}; window.addEventListener('click', function () { document.body.innerHTML = cfg.h; });" +
        'cfg.h = ' + T + "; throw new Error('x');");
      await expectFlow({
        'index.html': '<script>var cfg = { h: ' + T + " }; throw new Error('x');</script>" +
          '<script>document.body.innerHTML = cfg.h;</script>',
      });
      // Three scripts, two of them throwing.
      await expectFlow({
        'index.html': '<script>throw 1;</script><script>var v = ' + T + '; throw 2;</script>' +
          '<script>document.body.innerHTML = v;</script>',
      });
      // Function declarations of a later script are callable from the script after it.
      await expectFlow({
        'index.html': "<script>throw new Error('x');</script>" +
          '<script>function show(h) { document.body.innerHTML = h; }</script>' +
          '<script>show(' + T + ');</script>',
      });
    },
  },
  {
    name: 'E2: an uncaught throw inside a handler or timer ends only that job',
    fn: async () => {
      await expectFlow(
        "var st = {}; window.addEventListener('message', function (e) { st.v = e.data; throw new Error('x'); });" +
        "window.addEventListener('click', function () { document.body.innerHTML = st.v; });");
      await expectFlow(
        "setTimeout(function () { throw new Error('x'); }, 0); setTimeout(function () { " + SINK + ' }, 0);');
    },
  },
  {
    name: 'E2: a conditional top-level throw keeps the later script, with the throw-path bindings joined in',
    fn: async () => {
      await expectFlow({
        'index.html': "<script>if (!window.jq) { throw new Error('x'); }</script><script>" + SINK + '</script>',
      });
      // `h` is reassigned only on the throwing path.
      const { trace } = await expectFlow({
        'index.html': "<script>var h = 'safe'; if (window.c) { h = " + T + "; throw new Error('x'); }</script>" +
          '<script>document.body.innerHTML = h;</script>',
      });
      assertEqual(trace.partial, false);
    },
  },
  {
    name: 'E2: single script — the job end state includes what happened before an uncaught throw',
    fn: async () => {
      // Not a project: no script region, the driver folds the throw-point state in.
      await expectFlow(
        "var box = {}; setTimeout(function () { document.body.innerHTML = box.v; }, 0);" +
        'box.v = ' + T + '; null.boom();');
      // A handler whose every path throws still leaves its writes behind.
      await expectFlow(
        "var st = { v: 'safe' }; document.addEventListener('keyup', function () { st.v = " + T + '; undefinedFn.x.y(); null.z(); });' +
        "document.addEventListener('click', function () { document.body.innerHTML = st.v; });");
      // Negative control: the write happens AFTER the throw and never runs.
      await expectNoFlow(
        "var box = { v: 'safe' }; setTimeout(function () { document.body.innerHTML = box.v; }, 0);" +
        "throw new Error('x'); box.v = " + T + ';');
    },
  },
  {
    name: 'E2 control: code after a throw in the SAME script stays dead, later safe scripts stay clean',
    fn: async () => {
      const a = await expectNoFlow("throw new Error('x'); " + SINK);
      assertEqual(soundnessReasons(a.trace).length, 0);
      const b = await expectNoFlow({
        'index.html': "<script>throw new Error('x');</script><script>document.body.innerHTML = 'safe';</script>",
      });
      assertEqual(soundnessReasons(b.trace).length, 0);
      await expectNoFlow("function f() { throw new Error('x'); " + SINK + ' } try { f(); } catch (e) {}');
    },
  },

  // ===================================================================
  // E3 — `this` and the event object inside handlers
  // ===================================================================
  {
    name: 'E3: `this` inside on* handlers and listeners is the event target',
    fn: async () => {
      await expectFlow(
        "var el = document.getElementById('o'); var xhr = new XMLHttpRequest();" +
        'xhr.onreadystatechange = function () { if (this.readyState == 4 && this.status == 200) el.innerHTML = this.responseText; };' +
        "xhr.open('GET', '/x'); xhr.send();");
      await expectFlow(
        "var x = new XMLHttpRequest(); x.onload = function () { document.body.innerHTML = this.responseText; };" +
        "x.open('GET', '/a'); x.send();");
      await expectFlow(
        "var x = new XMLHttpRequest(); x.addEventListener('load', function () { document.body.innerHTML = this.responseText; });");
      await expectFlow(
        "document.getElementById('b').addEventListener('click', function () { this.innerHTML = " + T + '; });');
      await expectFlow(
        "var el = document.getElementById('b'); el.onclick = function () { this.innerHTML = " + T + '; };');
      await expectFlow(
        'var fr = new FileReader(); fr.onload = function () { document.body.innerHTML = this.result; };');
      // A nested arrow function sees the handler's `this`.
      await expectFlow(
        "document.getElementById('b').addEventListener('click', function () {" +
        ' var f = () => { this.innerHTML = ' + T + '; }; f(); });');
    },
  },
  {
    name: 'E3: event.target / currentTarget are the object the listener is attached to',
    fn: async () => {
      await expectFlow(
        'var x = new XMLHttpRequest(); x.onload = function (e) { document.body.innerHTML = e.target.responseText; };');
      await expectFlow(
        "var x = new XMLHttpRequest(); x.addEventListener('load', function (e) { document.body.innerHTML = e.currentTarget.responseText; });");
      await expectFlow(
        'var fr = new FileReader(); fr.onload = function (e) { document.body.innerHTML = e.target.result; };');
    },
  },
  {
    name: 'E3: inline HTML handlers run with `this` bound to their element',
    fn: async () => {
      await expectFlow({ 'index.html': '<div onclick="this.innerHTML = location.hash">x</div>' });
      await expectFlow({ 'index.html': '<div id="d" onclick="this.innerHTML = location.hash">x</div>' });
      // `<body onmessage>` is a window handler; `event` is the parameter.
      await expectFlow({ 'index.html': '<body onmessage="document.body.innerHTML = event.data">' });
      // `this` typed from the tag: an <a>'s href is a navigation sink.
      const { flows } = await expectFlow({ 'index.html': '<a onclick="this.href = location.hash">x</a>' });
      assert(flows.some(f => f.sink.prop === 'href'), 'href sink on the anchor element');
    },
  },
  {
    name: 'E3: EventListener objects and EventSource custom events',
    fn: async () => {
      await expectFlow(
        'var o = { el: document.body, handleEvent: function (e) { this.el.innerHTML = ' + T + '; } };' +
        "window.addEventListener('click', o);");
      await expectFlow(
        "window.addEventListener('message', { handleEvent(e) { document.body.innerHTML = e.data; } });");
      await expectFlow(
        "var es = new EventSource('/s'); es.addEventListener('update', function (e) { document.body.innerHTML = e.data; });");
    },
  },
  {
    name: 'E3 control: arrow handlers keep lexical `this`; untainted handlers stay clean',
    fn: async () => {
      // `this` is the F instance (a plain object), not the clicked element.
      await expectNoFlow(
        "function F() { this.innerHTML = ''; document.getElementById('b').addEventListener('click', () => {" +
        ' this.innerHTML = ' + T + '; }); } new F();');
      await expectNoFlow(
        "var o = { innerHTML: '' }; document.getElementById('b').addEventListener('click', function () { o.innerHTML = " + T + '; });');
      await expectNoFlow(
        "window.addEventListener('message', { handleEvent(e) { document.body.textContent = e.data; } });");
      await expectNoFlow({ 'index.html': '<div onclick="this.textContent = location.hash">x</div>' });
      // An `on*` property ignores non-callables: a handleEvent object is not invoked.
      await expectNoFlow(
        'window.onmessage = { handleEvent(e) { document.body.innerHTML = e.data; } };');
    },
  },

  // ===================================================================
  // E4 — bound functions as callbacks
  // ===================================================================
  {
    name: 'E4: .bind() results registered as listeners, on* handlers and timers are walked',
    fn: async () => {
      await expectFlow(
        "class App { constructor() { window.addEventListener('message', this.onMsg.bind(this)); }" +
        ' onMsg(e) { document.body.innerHTML = e.data; } } new App();');
      await expectFlow(
        'function show(h) { document.body.innerHTML = h; } setTimeout(show.bind(null, ' + T + '), 0);');
      await expectFlow(
        "class A { constructor() { this.onMsg = this.onMsg.bind(this); window.addEventListener('message', this.onMsg); }" +
        ' onMsg(e) { document.body.innerHTML = e.data; } } new A();');
      await expectFlow('function f(e) { document.body.innerHTML = e.data; } window.onmessage = f.bind(null);');
    },
  },
  {
    name: 'E4: bound `this` and bound leading arguments reach the callback body',
    fn: async () => {
      await expectFlow(
        'class V { constructor() { this.el = document.body; this.h = ' + T + ';' +
        " document.addEventListener('click', this.render.bind(this)); }" +
        ' render() { this.el.innerHTML = this.h; } } new V();');
      // The event is the parameter AFTER the bound ones.
      const { flows } = await expectFlow(
        "function h(pre, e) { document.body.innerHTML = pre + e.data; } window.addEventListener('message', h.bind(null, '<b>'));");
      assert(flows[0].source.some(s => s.label === 'postMessage'));
      // A bound `this` wins over the event target.
      await expectNoFlow(
        "var safe = { innerHTML: '' }; function g() { this.innerHTML = " + T + '; }' +
        "document.getElementById('b').addEventListener('click', g.bind(safe));");
    },
  },
  {
    name: 'E4 control: bound callbacks with untainted data stay clean; unresolvable callbacks are reported',
    fn: async () => {
      await expectNoFlow("function show(h) { document.body.innerHTML = h; } setTimeout(show.bind(null, 'safe'), 0);");
      const { trace } = await expectNoFlow("document.addEventListener('click', someExternalHandler);");
      assert(soundnessReasons(trace).includes('opaque-call'), 'unknown callback raises opaque-call');
    },
  },

  // ===================================================================
  // E5 — promise resolvers called later
  // ===================================================================
  {
    name: 'E5: a resolver called from a later callback delivers its value to then()',
    fn: async () => {
      await expectFlow(
        'function get(u) { return new Promise(function (res) { var x = new XMLHttpRequest();' +
        " x.onload = function () { res(x.responseText); }; x.open('GET', u); x.send(); }); }" +
        "get('/a').then(function (t) { document.body.innerHTML = t; });");
      await expectFlow(
        'new Promise(function (res) { setTimeout(function () { res(' + T + '); }, 10); })' +
        '.then(function (v) { document.body.innerHTML = v; });');
      await expectFlow(
        "var p = new Promise(function (res) { window.addEventListener('message', function (e) { res(e.data); }); });" +
        'p.then(function (d) { document.body.innerHTML = d; });');
      // Object payloads allocated inside the late callback stay reachable.
      await expectFlow(
        'new Promise(function (res) { setTimeout(function () { res({ html: ' + T + ' }); }, 0); })' +
        '.then(function (o) { document.body.innerHTML = o.html; });');
    },
  },
  {
    name: 'E5: stored resolvers, resolvers used as callbacks, withResolvers and promisify wrappers',
    fn: async () => {
      await expectFlow(
        'var res; var p = new Promise(function (r) { res = r; });' +
        'p.then(function (v) { document.body.innerHTML = v; }); setTimeout(function () { res(' + T + '); }, 0);');
      await expectFlow(
        'var p = new Promise(function (res) { Promise.resolve(' + T + ').then(res); });' +
        'p.then(function (v) { document.body.innerHTML = v; });');
      await expectFlow(
        'new Promise(function (res) { setTimeout(res, 10, ' + T + '); }).then(function (v) { document.body.innerHTML = v; });');
      await expectFlow(
        'function load() { return new Promise(function (res) { var x = new XMLHttpRequest(); x.onload = res; }); }' +
        'load().then(function (ev) { document.body.innerHTML = ev.target.responseText; });');
      await expectFlow(
        'var d = Promise.withResolvers(); d.promise.then(function (v) { document.body.innerHTML = v; });' +
        'setTimeout(function () { d.resolve(' + T + '); }, 0);');
      await expectFlow(
        'function promisify(fn) { return function (a) { return new Promise(function (res, rej) {' +
        ' fn(a, function (err, v) { if (err) rej(err); else res(v); }); }); }; }' +
        'function read(a, cb) { setTimeout(function () { cb(null, ' + T + '); }, 0); }' +
        "promisify(read)('x').then(function (v) { document.body.innerHTML = v; });");
    },
  },
  {
    name: 'E5: late rejection reaches catch(); outcomes pass through reactions that do not handle them',
    fn: async () => {
      await expectFlow(
        'new Promise(function (res, rej) { setTimeout(function () { rej(' + T + '); }, 10); })' +
        '.catch(function (e) { document.body.innerHTML = e; });');
      await expectFlow(
        'new Promise(function (res, rej) { setTimeout(function () { rej(' + T + '); }, 10); })' +
        '.then(null, function (e) { document.body.innerHTML = e; });');
      // Chains: the derived promise is settled by the reaction's return value.
      await expectFlow(
        'new Promise(function (res) { setTimeout(function () { res(' + T + '); }, 10); })' +
        '.then(function (v) { return v.trim(); }).then(function (w) { document.body.innerHTML = w; });');
      await expectFlow(
        'new Promise(function (res) { setTimeout(function () { res(' + T + '); }, 10); })' +
        '.catch(function () {}).then(function (w) { document.body.innerHTML = w; });');
      await expectFlow(
        'new Promise(function (res, rej) { setTimeout(function () { rej(' + T + '); }, 10); })' +
        '.then(function (v) { return 1; }).catch(function (e) { document.body.innerHTML = e; });');
    },
  },
  {
    name: 'E5: await of a promise resolved later re-runs the awaiting job',
    fn: async () => {
      await expectFlow(
        'async function main() { var v = await new Promise(function (res) { setTimeout(function () { res(' + T + '); }, 10); });' +
        ' document.body.innerHTML = v; } main();');
      await expectFlow(
        'function get(u) { return new Promise(function (res) { var x = new XMLHttpRequest();' +
        " x.onload = function () { res(x.responseText); }; x.open('GET', u); x.send(); }); }" +
        "(async function () { var t = await get('/a'); document.body.innerHTML = t; })();");
      // User thenable.
      await expectFlow(
        '(async function () { var v = await { then(res) { res(' + T + '); } }; document.body.innerHTML = v; })();');
    },
  },
  {
    name: 'E5 control: late resolution with safe data, a different promise, or the wrong outcome stays clean',
    fn: async () => {
      await expectNoFlow(
        "new Promise(function (res) { setTimeout(function () { res('safe'); }, 10); })" +
        '.then(function (v) { document.body.innerHTML = v; });');
      // Two promises: the tainted one is never read.
      await expectNoFlow(
        'var p1 = new Promise(function (res) { setTimeout(function () { res(' + T + '); }, 10); });' +
        "var p2 = new Promise(function (res) { setTimeout(function () { res('safe'); }, 10); });" +
        'p2.then(function (v) { document.body.innerHTML = v; });');
      // Rejected with taint: the fulfilment handler does not see it.
      await expectNoFlow(
        'new Promise(function (res, rej) { setTimeout(function () { rej(' + T + '); }, 10); })' +
        '.then(function (v) { document.body.innerHTML = v; }, function () {});');
      // Resolved with taint: the rejection handler does not see it.
      await expectNoFlow(
        'new Promise(function (res) { setTimeout(function () { res(' + T + '); }, 10); })' +
        '.catch(function (e) { document.body.innerHTML = e; });');
      // The synchronous case is unchanged.
      await expectFlow(
        'new Promise(function (res) { res(' + T + '); }).then(function (v) { document.body.innerHTML = v; });');
    },
  },

  // ===================================================================
  // E6 — descriptors on prototypes
  // ===================================================================
  {
    name: 'E6: Object.defineProperty / defineProperties / Reflect.defineProperty on a constructor prototype',
    fn: async () => {
      const head = 'function V(e) { this.el = e; }';
      const tail = 'new V(document.body).render(' + T + ');';
      await expectFlow(head +
        "Object.defineProperty(V.prototype, 'render', { value: function (h) { this.el.innerHTML = h; } });" + tail);
      await expectFlow(head +
        'Object.defineProperties(V.prototype, { render: { value: function (h) { this.el.innerHTML = h; } } });' + tail);
      await expectFlow(head +
        "Reflect.defineProperty(V.prototype, 'render', { value: function (h) { this.el.innerHTML = h; } });" + tail);
      // Accessor descriptors, read and written through an instance.
      await expectFlow(
        "function V() {} Object.defineProperty(V.prototype, 'html', { get: function () { return " + T + '; } });' +
        'document.body.innerHTML = new V().html;');
      await expectFlow(
        "function V() {} Object.defineProperty(V.prototype, 'html', { set: function (v) { document.body.innerHTML = v; } });" +
        'new V().html = ' + T + ';');
      // Static member defined on the constructor function itself.
      await expectFlow(
        "function V() {} Object.defineProperty(V, 'show', { value: function (h) { document.body.innerHTML = h; } });" +
        'V.show(' + T + ');');
    },
  },
  {
    name: 'E6: members added to a class prototype after the class declaration',
    fn: async () => {
      await expectFlow(
        "class V { constructor(e) { this.el = e; } } Object.defineProperty(V.prototype, 'render'," +
        ' { value: function (h) { this.el.innerHTML = h; } }); new V(document.body).render(' + T + ');');
      await expectFlow(
        "class V {} Object.defineProperty(V.prototype, 'html', { get: function () { return " + T + '; } });' +
        'document.body.innerHTML = new V().html;');
      await expectFlow(
        'class V { constructor(e) { this.el = e; } } V.prototype.render = function (h) { this.el.innerHTML = h; };' +
        'new V(document.body).render(' + T + ');');
      // Inherited through a subclass, and a class-body method read through `C.prototype`.
      await expectFlow(
        'class A {} class B extends A {} A.prototype.show = function (h) { document.body.innerHTML = h; };' +
        'new B().show(' + T + ');');
      await expectFlow(
        'class A { show(h) { document.body.innerHTML = h; } } A.prototype.show.call(null, ' + T + ');');
      // Writing to `C.prototype` does not abort the script (it used to be a TypeError).
      await expectFlow('class V {} V.prototype.x = 1; ' + SINK);
    },
  },
  {
    name: 'E6: Babel _createClass and TypeScript __extends / __decorate helper output',
    fn: async () => {
      const babel =
        'function _defineProperties(target, props) { for (var i = 0; i < props.length; i++) { var descriptor = props[i];' +
        ' descriptor.enumerable = descriptor.enumerable || false; descriptor.configurable = true;' +
        ' if ("value" in descriptor) descriptor.writable = true; Object.defineProperty(target, descriptor.key, descriptor); } }' +
        'function _createClass(Constructor, protoProps, staticProps) { if (protoProps) _defineProperties(Constructor.prototype, protoProps);' +
        ' if (staticProps) _defineProperties(Constructor, staticProps); return Constructor; }';
      await expectFlow(babel +
        'var View = function () { function View(el) { this.el = el; }' +
        ' _createClass(View, [{ key: "render", value: function render(h) { this.el.innerHTML = h; } }],' +
        ' [{ key: "make", value: function (el) { return new View(el); } }]); return View; }();' +
        'View.make(document.body).render(' + T + ');');
      await expectFlow(babel +
        'var View = function () { function View() {} _createClass(View, [{ key: "html", get: function () { return ' + T + '; } }]);' +
        ' return View; }(); document.body.innerHTML = new View().html;');
      await expectFlow(
        'var __decorate = function (decorators, target, key, desc) { var c = arguments.length,' +
        ' r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;' +
        ' for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;' +
        ' return c > 3 && r && Object.defineProperty(target, key, r), r; };' +
        'function log(t, k, d) { return d; }' +
        'var V = (function () { function V(el) { this.el = el; } V.prototype.render = function (h) { this.el.innerHTML = h; };' +
        ' __decorate([log], V.prototype, "render", null); return V; }());' +
        'new V(document.body).render(' + T + ');');
    },
  },
  {
    name: 'E6 control: a safe prototype member, or one defined on another prototype, reports nothing',
    fn: async () => {
      await expectNoFlow(
        "function V(e) { this.el = e; } Object.defineProperty(V.prototype, 'render'," +
        ' { value: function (h) { this.el.textContent = h; } }); new V(document.body).render(' + T + ');');
      await expectNoFlow(
        "function V(e) { this.el = e; } function W() {} Object.defineProperty(W.prototype, 'render'," +
        ' { value: function (h) { document.body.innerHTML = h; } });' +
        'try { new V(document.body).render(' + T + '); } catch (e) {}');
      await expectNoFlow(
        "class V {} class W {} W.prototype.show = function (h) { document.body.innerHTML = h; };" +
        'try { new V().show(' + T + '); } catch (e) {}');
    },
  },

  // ===================================================================
  // E7 — taint escapes
  // ===================================================================
  {
    name: 'E7: tainted arguments to unresolved callees are recorded as taint escapes',
    fn: async () => {
      const t = await analyze('$("#out").html(location.hash.slice(1));');
      assertEqual(query.taintFlows(t).length, 0);
      const esc = query.taintEscapes(t);
      assertEqual(esc.length, 1);
      const e = esc[0];
      assertEqual(e.role, 'argument');
      assertEqual(e.argIndex, 0);
      assertEqual(e.reason, 'opaque-call');
      assertEqual(e.callee, '<expr>.html');
      assertEqual(e.expression, '$("#out").html(location.hash.slice(1))');
      assertEqual(e.source[0].label, 'url');
      assert(e.source[0].location && e.source[0].location.line === 1, 'source location present');
      assertEqual(e.site.pos, 0);
      const a = t.assumptions.find(x => x.id === e.assumptionId);
      assert(a && a.reason === 'opaque-call' && a.severity === 'soundness', 'escape names its soundness assumption');
      assert(t.taintEscapes === esc || t.taintEscapes.length === esc.length);
    },
  },
  {
    name: 'E7: escapes cover constructors, receivers, property writes, indirect calls and external modules',
    fn: async () => {
      const one = async (src, opts) => {
        const t = await analyze(src, opts);
        return query.taintEscapes(t);
      };
      let e = await one('var v = new Widget(' + T + ');');
      assertEqual(e.length, 1);
      assertEqual(e[0].callee, 'Widget');
      e = await one('lib.view.show({ html: ' + T + ' });');
      assertEqual(e.length, 1, 'taint inside an object argument');
      e = await one('var o = { h: ' + T + ', go: externalFn }; o.go();');
      assertEqual(e.length, 1);
      assertEqual(e[0].role, 'receiver');
      e = await one('var o = getThing(); o.html = ' + T + ';');
      assertEqual(e.length, 1);
      assertEqual(e[0].role, 'property');
      assertEqual(e[0].reason, 'heap-escape');
      e = await one('var f = getFn(); f.call(null, ' + T + ');');
      assertEqual(e.length, 1);
      e = await one({ 'app.js': "import { render } from 'some-lib'; render(" + T + ');' });
      assertEqual(e.length, 1);
      assertEqual(e[0].reason, 'external-module');
      // One record per argument; filters.
      const t = await analyze("send('a', " + T + ', document.cookie);');
      assertEqual(query.taintEscapes(t).length, 2);
      assertEqual(query.taintEscapes(t, { source: 'cookie' }).length, 1);
      assertEqual(query.taintEscapes(t, { source: 'cookie' })[0].argIndex, 2);
      assertEqual(query.taintEscapes(t, { callee: 'send' }).length, 2);
      assertEqual(query.taintEscapes(t, { role: 'property' }).length, 0);
      // Deduplicated per call site across loop iterations.
      e = await one('for (var i = 0; i < 3; i++) { send(' + T + '); }');
      assertEqual(e.length, 1);
    },
  },
  {
    name: 'E7 control: no escape for untainted args, analysed functions, modelled APIs or unmodelled built-in members',
    fn: async () => {
      const none = async (src) => {
        const t = await analyze(src);
        assertEqual(query.taintEscapes(t).length, 0, 'unexpected escape for: ' + src);
      };
      await none('$("#out").html("safe"); render(1, "x");');
      await none('function show(h) { return h.length; } show(' + T + ');');
      await none('console.log(' + T + '); var e = encodeURIComponent(' + T + ');');
      await none('var s = ' + T + ".someFutureMethod(); var t = 'x'.someFutureMethod(" + T + ');');
      await none('document.body.title = ' + T + ';');
      await none('document.body.innerHTML = ' + T + ';');
    },
  },
  {
    name: 'E7: the taint-report consumer lists escapes separately from flows, without PoCs',
    fn: async () => {
      const taintReport = require('../consumers/taint-report.js');
      const report = await taintReport.analyze(
        '$("#out").html(location.hash.slice(1)); document.body.innerHTML = location.search;');
      assertEqual(report.counts.total, 1, 'escapes are not counted as flows');
      assertEqual(report.counts.escapes, 1);
      assertEqual(report.escapes.length, 1);
      assertEqual(report.escapes[0].callee, '<expr>.html');
      assert(!('poc' in report.escapes[0]), 'no PoC is synthesised for an escape');
      assert(/taint escape/.test(taintReport.render(report)), 'render mentions the escape');
      const clean = await taintReport.analyze('document.body.textContent = location.hash;');
      assertEqual(clean.counts.escapes, 0);
      assertEqual(clean.escapes.length, 0);
    },
  },

  // ===================================================================
  // E12 / E18 — accessors: throws and `super`
  // ===================================================================
  {
    name: 'E12: a value thrown by a getter or setter reaches the enclosing catch',
    fn: async () => {
      await expectFlow('var o = { get a() { throw ' + T + '; } }; try { o.a; } catch (e) { document.body.innerHTML = e; }');
      await expectFlow('var o = { set a(v) { throw v; } }; try { o.a = ' + T + '; } catch (e) { document.body.innerHTML = e; }');
      // Negative control: the getter does not throw; the catch body is dead.
      await expectNoFlow("var o = { get a() { return 1; } }; try { o.a; } catch (e) { " + SINK + ' }');
    },
  },
  {
    name: 'E18: super.<getter> is invoked (class and object-literal forms) without crashing the walk',
    fn: async () => {
      const a = await expectFlow(
        'class A { get html() { return ' + T + '; } } class B extends A { show() { document.body.innerHTML = super.html; } }' +
        'new B().show();');
      assertEqual(a.trace.partial, false);
      assertEqual(a.trace.warnings.length, 0);
      const b = await expectFlow(
        'var base = { get html() { return ' + T + '; } };' +
        'var o = { __proto__: base, show() { document.body.innerHTML = super.html; } }; o.show();');
      assertEqual(b.trace.partial, false);
      await expectNoFlow(
        "class A { get html() { return 'safe'; } } class B extends A { show() { document.body.innerHTML = super.html; } }" +
        'new B().show();');
    },
  },
  {
    name: 'E12: what a generator body throws reaches the consumer (next / for-of / Array.from)',
    fn: async () => {
      await expectFlow('function* g() { throw ' + T + '; } try { g().next(); } catch (e) { document.body.innerHTML = e; }');
      await expectFlow('function* g() { yield 1; throw ' + T + '; }' +
        ' try { for (var x of g()) {} } catch (e) { document.body.innerHTML = e; }');
      await expectFlow('function* g() { yield 1; throw ' + T + '; }' +
        ' try { var a = Array.from(g()); } catch (e) { document.body.innerHTML = e; }');
      // Creating the generator does not run its body.
      await expectNoFlow('function* g() { throw ' + T + '; } try { var it = g(); } catch (e) { document.body.innerHTML = e; }');
      await expectNoFlow('function* g() { yield 1; } try { g().next(); } catch (e) { ' + SINK + ' }');
    },
  },

  // ===================================================================
  // E17 — entry points
  // ===================================================================
  {
    name: 'E17: exported functions, arrows, default exports and class methods are walked as entry points',
    fn: async () => {
      await expectFlow('export function render() { document.body.innerHTML = ' + T + '; }');
      await expectFlow('export default function () { document.body.innerHTML = ' + T + '; }');
      await expectFlow('export const show = () => { document.body.innerHTML = ' + T + '; };');
      await expectFlow('export class V { render() { document.body.innerHTML = ' + T + '; } }');
      await expectFlow('export class V { constructor() { this.h = ' + T + '; } render() { document.body.innerHTML = this.h; } }');
      await expectFlow('function r() { document.body.innerHTML = ' + T + '; } export { r as render };');
      await expectFlow('export const api = { show() { document.body.innerHTML = ' + T + '; } };');
    },
  },
  {
    name: 'E17: functions published on the global object are entry points',
    fn: async () => {
      await expectFlow('function r() { document.body.innerHTML = ' + T + '; } window.render = r;');
      await expectFlow('window.App = { show: function () { document.body.innerHTML = ' + T + '; } };');
      await expectFlow('globalThis.render = function () { document.body.innerHTML = ' + T + '; };');
    },
  },
  {
    name: 'E17 control: entry-point parameters are unknown, not attacker-controlled; unpublished functions are not entered',
    fn: async () => {
      const r = await expectNoFlow('export function render(el, h) { el.innerHTML = h; }');
      assert(r.trace.assumptions.some(a => a.reason === 'external-module' && a.severity === 'soundness' &&
          /entry point `render`/.test(a.details)),
        'the unknown-caller assumption names the entry point');
      // … and the result is not silent: the unknown caller is a soundness assumption.
      await expectNotSilent('export function render(h) { document.body.innerHTML = h; }');
      await expectNoFlow('export function render() { document.body.textContent = ' + T + '; }');
      await expectNoFlow('function render() { document.body.innerHTML = ' + T + '; }');
      await expectNoFlow('function r(h) { document.body.innerHTML = h; } window.render = r;');
      // An inner module's export is consumed by an analysed importer with its real arguments.
      const t = await analyze({
        'lib.js': 'export function show(h) { document.body.innerHTML = h; }',
        'main.js': "import { show } from './lib.js'; show('safe');",
      });
      assertEqual(query.taintFlows(t).length, 0);
    },
  },

  // ===================================================================
  // E19 — implicit calls see live captured variables
  // ===================================================================
  {
    name: 'E19: getters, setters, toString and iterators read the current value of captured variables',
    fn: async () => {
      await expectFlow('var v = "s"; var o = { get x() { return v; } }; v = ' + T + '; document.body.innerHTML = o.x;');
      await expectFlow('var v = "s"; var o = { toString() { return v; } }; v = ' + T + "; document.body.innerHTML = '' + o;");
      await expectFlow('var el = null; var o = { set x(h) { el.innerHTML = h; } }; el = document.body; o.x = ' + T + ';');
      await expectFlow(
        'var v = "s"; var it = { [Symbol.iterator]() { var done = false; return { next() {' +
        ' if (done) return { done: true }; done = true; return { value: v, done: false }; } }; } };' +
        'v = ' + T + '; for (var x of it) { document.body.innerHTML = x; }');
      await expectFlow('function f() { var v = "s"; var o = { get x() { return v; } }; v = ' + T + ';' +
        ' document.body.innerHTML = o.x; } f();');
      // Negative control: the variable was overwritten with a safe value before the read.
      await expectNoFlow('var v = ' + T + '; var o = { get x() { return v; } }; v = "safe"; document.body.innerHTML = o.x;');
    },
  },

  // ===================================================================
  // E20 — `arguments` in callbacks and accessors
  // ===================================================================
  {
    name: 'E20: `arguments` inside runtime-invoked callbacks and setters holds the actual arguments',
    fn: async () => {
      const r = await expectFlow(
        "window.addEventListener('message', function () { document.body.innerHTML = arguments[0].data; });");
      assertEqual(r.flows[0].source[0].label, 'postMessage');
      await expectFlow("setTimeout(function (a) { arguments[0] = " + T + "; document.body.innerHTML = a; }, 0, 'safe');");
      await expectFlow('var o = { set x(v) { document.body.innerHTML = arguments[0]; } }; o.x = ' + T + ';');
      await expectNoFlow("setTimeout(function () { document.body.innerHTML = arguments[0]; }, 0, 'safe');");
    },
  },
  {
    name: 'E20: the legacy `e = e || window.event` idiom keeps the event type (typed value joined with an unknown one)',
    fn: async () => {
      await expectFlow("addEventListener('message', function (e) { e = e || window.event; document.body.innerHTML = e.data; });");
      await expectFlow("addEventListener('message', function (e) { var f = e || lookup(); document.body.innerHTML = f.data; });");
      await expectFlow("addEventListener('message', function (e) { e = e || window.event; var n = arguments[0];" +
        ' document.body.innerHTML = n.data; });');
      // Negative control: a click event carries no attacker-controlled `data`.
      await expectNoFlow("addEventListener('click', function (e) { e = e || window.event; document.body.innerHTML = e.data; });");
    },
  },

  // ===================================================================
  // E21 — property enumeration reads accessors
  // ===================================================================
  {
    name: 'E21: spread, Object.assign, Object.values and Object.entries run getters',
    fn: async () => {
      const o = 'var o = { get x() { return ' + T + '; } };';
      await expectFlow(o + 'var c = {...o}; document.body.innerHTML = c.x;');
      await expectFlow(o + 'var c = Object.assign({}, o); document.body.innerHTML = c.x;');
      await expectFlow(o + 'document.body.innerHTML = Object.values(o)[0];');
      await expectFlow(o + 'document.body.innerHTML = Object.entries(o)[0][1];');
      // The accessor is an own enumerable key.
      await expectFlow('var o = { get x() { return 1; } }; if (Object.keys(o).length === 1) ' + SINK);
      // A sink inside the getter fires when the spread reads it.
      await expectFlow('var o = { get x() { document.body.innerHTML = ' + T + '; return 1; } }; var c = {...o};');
      // Negative controls.
      await expectNoFlow("var o = { get x() { return 'safe'; } }; var c = {...o}; document.body.innerHTML = c.x;");
      await expectNoFlow(
        "var o = {}; Object.defineProperty(o, 'x', { get: function () { return " + T + '; }, enumerable: false });' +
        'var c = {...o}; document.body.innerHTML = c.x;');
      await expectNoFlow('var o = { get x() { document.body.innerHTML = ' + T + '; return 1; } }; var k = Object.keys(o);');
    },
  },
  // ===================================================================
  // E8 — top-level declarations are properties of the global object
  // ===================================================================
  {
    name: 'E8: a top-level var is readable as window.g / self.g / globalThis.g / window["g"] / this.g',
    fn: async () => {
      for (const read of ['window.g', 'self.g', 'globalThis.g', 'window["g"]', 'this.g']) {
        await expectFlow('var g = ' + T + '; document.body.innerHTML = ' + read + ';');
      }
      await expectFlow('var cfg = { h: ' + T + ' }; function f() { return window.cfg.h; } document.body.innerHTML = f();');
      await expectFlow("var state = " + T + "; document.addEventListener('click', function () {" +
        ' document.body.innerHTML = window.state; });');
      await expectFlow('function f() { document.body.innerHTML = window.g; } var g = ' + T + '; f();');
      await expectFlow('function render(h) { document.body.innerHTML = h; } window.render(' + T + ');');
    },
  },
  {
    name: 'E8: a write through the global object updates the top-level var',
    fn: async () => {
      await expectFlow("var g = 'safe'; window.g = " + T + '; document.body.innerHTML = g;');
      await expectFlow("var g = 'safe'; window['g'] = " + T + '; document.body.innerHTML = g;');
      await expectFlow("var g = 'safe'; this.g = " + T + '; document.body.innerHTML = g;');
      await expectFlow("var g = 'safe'; function f() { window.g = " + T + '; } f(); document.body.innerHTML = g;');
      // Undeclared globals go through the global object in both directions.
      await expectFlow('window.g = ' + T + '; document.body.innerHTML = g;');
      await expectFlow('g = ' + T + '; document.body.innerHTML = window.g;');
      // A published top-level object is still an entry point (E17).
      await expectFlow('var App = { show: function () { document.body.innerHTML = ' + T + '; } }; window.App = App;');
    },
  },
  {
    name: 'E8 control: overwrites kill, let/const/module/local bindings and shadowed receivers are not global properties',
    fn: async () => {
      await expectNoFlow('var g = ' + T + "; g = 'safe'; document.body.innerHTML = window.g;");
      await expectNoFlow('var g = ' + T + "; window.g = 'safe'; document.body.innerHTML = g;");
      await expectNoFlow('let g = ' + T + '; document.body.innerHTML = window.g;');
      await expectNoFlow('const g = ' + T + '; document.body.innerHTML = window.g;');
      await expectNoFlow('function f() { var g = ' + T + '; document.body.innerHTML = window.g; } f();');
      await expectNoFlow('var g = ' + T + "; function f(window) { document.body.innerHTML = window.g; } f({ g: 'safe' });");
      await expectNoFlow({ 'm.mjs': 'var g = ' + T + '; document.body.innerHTML = window.g;' });
      // Globals of the platform keep their meaning unless redeclared.
      await expectFlow('document.body.innerHTML = window.location.hash;');
      await expectFlow('function fetch(u) { document.body.innerHTML = u; } fetch(' + T + ');');
      await expectNoFlow("function f(location) { document.body.innerHTML = location.hash; } f({ hash: 'safe' });");
    },
  },
  {
    name: 'E8: a top-level var reached through an alias of the global object is flagged, not silently lost',
    fn: async () => {
      const r = await expectNotSilent('var g = ' + T + '; var w = window; document.body.innerHTML = w.g;');
      assert(r.flows.length > 0 || r.trace.assumptions.some(a => a.reason === 'unimplemented' && /`g`/.test(a.details)),
        'the assumption names the variable');
      // No such note when the name is not a top-level var.
      const c = await analyze('var w = window; var x = w.somethingElse;');
      assertEqual(soundnessReasons(c).length, 0);
    },
  },
  // ===================================================================
  // E9 — collections
  // ===================================================================
  {
    name: 'E9: Array methods borrowed for array-likes and host lists ([].forEach.call, Array.prototype.slice.call)',
    fn: async () => {
      const AL = 'var o = { 0: ' + T + ', length: 1 };';
      await expectFlow(AL + 'document.body.innerHTML = Array.prototype.join.call(o, "");');
      await expectFlow(AL + 'document.body.innerHTML = [].slice.call(o)[0];');
      await expectFlow(AL + 'document.body.innerHTML = [].map.call(o, function (x) { return x; })[0];');
      await expectFlow(AL + '[].forEach.call(o, function (x) { document.body.innerHTML = x; });');
      await expectFlow("[].forEach.call(document.querySelectorAll('a'), function (a) { a.innerHTML = " + T + '; });');
      await expectFlow("Array.prototype.forEach.call(document.querySelectorAll('.x'), function (el) { el.innerHTML = " + T + '; });');
      await expectFlow("[].slice.call(document.querySelectorAll('a')).forEach(function (a) { a.innerHTML = " + T + '; });');
      // Negative controls: only the indexed elements below `length` are seen.
      await expectNoFlow("var o = { 0: 'safe', length: 1, extra: " + T + ' }; document.body.innerHTML = [].slice.call(o)[0];');
      await expectNoFlow('var o = { 0: ' + T + ', length: 0 }; [].forEach.call(o, function (x) { document.body.innerHTML = x; });');
      await expectNoFlow("[].forEach.call(document.querySelectorAll('a'), function (a) { a.textContent = " + T + '; });');
    },
  },
  {
    name: 'E9: default iterators of built-in iterables (x[Symbol.iterator](), values(), entries()) step with next()',
    fn: async () => {
      await expectFlow('var it = [' + T + '][Symbol.iterator](); document.body.innerHTML = it.next().value;');
      await expectFlow('var it = [' + T + "][Symbol.iterator](); var r; var out = '';" +
        ' while (!(r = it.next()).done) out += r.value; document.body.innerHTML = out;');
      await expectFlow('var it = [' + T + '].values(); document.body.innerHTML = it.next().value;');
      await expectFlow('var it = [' + T + '].entries(); document.body.innerHTML = it.next().value[1];');
      await expectFlow("var m = new Map([['k', " + T + ']]); var it = m[Symbol.iterator](); document.body.innerHTML = it.next().value[1];');
      await expectFlow('var s = new Set([' + T + ']); var it = s[Symbol.iterator](); document.body.innerHTML = it.next().value;');
      await expectFlow('var it = ' + T + '[Symbol.iterator](); document.body.innerHTML = it.next().value;');
      const c = await expectNoFlow("var it = ['safe'][Symbol.iterator](); var x = " + T + '; document.body.innerHTML = it.next().value;');
      assertEqual(c.trace.partial, false);
      // The second step of a one-element iterator is done: no value.
      await expectNoFlow('var it = [' + T + '][Symbol.iterator](); it.next(); document.body.innerHTML = it.next().value;');
    },
  },
  {
    name: 'E9: reading an index of an array whose length is not exact returns any of its elements',
    fn: async () => {
      await expectFlow("var a = ['s', " + T + '].filter(Boolean); document.body.innerHTML = a[1];');
      await expectFlow("var a = ['s', " + T + '].filter(function (x) { return x; }); document.body.innerHTML = a[1];');
      await expectFlow('var a = [null, undefined, 0, ' + T + '].filter(function (x) { return x != null; });' +
        ' document.body.innerHTML = a[1];');
      await expectFlow("document.body.innerHTML = location.pathname.split('/').filter(Boolean)[1];");
      await expectFlow('var a = []; for (var i = 0; i < 3; i++) { a.push(' + T + '); } document.body.innerHTML = a[2];');
      await expectFlow('var a = []; for (var i = 0; i < 3; i++) { a.push(function () { return ' + T + '; }); }' +
        ' document.body.innerHTML = a[2]();');
      await expectNoFlow("var a = ['s', 't'].filter(Boolean); var x = " + T + '; document.body.innerHTML = a[1];');
      await expectNoFlow('var a = []; var x = ' + T + "; for (var i = 0; i < 3; i++) { a.push('s'); } document.body.innerHTML = a[2];");
      // An exact array still has holes: index 1 of a one-element array is undefined.
      await expectNoFlow('var a = [' + T + ']; document.body.innerHTML = a[1];');
    },
  },
  {
    name: 'E9: classes extending built-ins (Array, Map, Set, Error, Promise) are instances of the built-in',
    fn: async () => {
      await expectFlow('class A extends Array {} var a = new A(); a.push(' + T + '); document.body.innerHTML = a[0];');
      await expectFlow('class A extends Array {} var a = new A(); a.push(' + T + '); document.body.innerHTML = a.join("");');
      await expectFlow('class A extends Array { first() { return this[0]; } } var a = new A(); a.push(' + T + ');' +
        ' document.body.innerHTML = a.first();');
      await expectFlow('class A extends Array {} var a = A.from([' + T + ']); document.body.innerHTML = a[0];');
      await expectFlow("class M extends Map {} var m = new M(); m.set('k', " + T + '); document.body.innerHTML = m.get("k");');
      await expectFlow('class S2 extends Set {} var s = new S2(); s.add(' + T + ');' +
        ' s.forEach(function (v) { document.body.innerHTML = v; });');
      await expectFlow('class E extends Error {} try { throw new E(' + T + '); } catch (e) { document.body.innerHTML = e.message; }');
      await expectFlow("class E extends Error { constructor(m) { super(m); this.name = 'E'; } }" +
        ' try { throw new E(' + T + '); } catch (e) { document.body.innerHTML = e.message; }');
      await expectFlow('class P2 extends Promise {} P2.resolve(' + T + ').then(function (v) { document.body.innerHTML = v; });');
      await expectNoFlow('class A extends Array {} var a = new A(); var x = ' + T + "; a.push('s'); document.body.innerHTML = a[0];");
      await expectNoFlow("class M extends Map {} var m = new M(); m.set('k', 's'); m.set('j', " + T + ');' +
        ' document.body.innerHTML = m.get("k");');
      await expectNoFlow("class E extends Error { constructor(m) { super('fixed'); this.detail = m; } }" +
        ' try { throw new E(' + T + '); } catch (e) { document.body.innerHTML = e.message; }');
    },
  },
  {
    name: 'E9: for-in enumerates inherited enumerable keys',
    fn: async () => {
      await expectFlow('var o = Object.create({ inherited: ' + T + ' }); for (var k in o) { document.body.innerHTML = o[k]; }');
      await expectFlow('function F() {} F.prototype.h = ' + T + '; var o = new F(); for (var k in o) { document.body.innerHTML = o[k]; }');
      await expectNoFlow("var o = Object.create({ inherited: 'safe' }); o.own = 's'; var x = " + T + ';' +
        ' for (var k in o) { document.body.innerHTML = o[k]; }');
      // Object.keys stays own-only.
      await expectNoFlow('var o = Object.create({ inherited: ' + T + ' }); Object.keys(o).forEach(function (k) {' +
        ' document.body.innerHTML = o[k]; });');
    },
  },
  // ===================================================================
  // E10 — DOM state reached by another route
  // ===================================================================
  {
    name: 'E10: an attribute and its reflecting property / dataset entry are one piece of state',
    fn: async () => {
      const O = "document.getElementById('o')";
      await expectFlow(O + '.dataset.fooBar = ' + T + '; document.body.innerHTML = ' + O + ".getAttribute('data-foo-bar');");
      await expectFlow(O + ".setAttribute('data-x', " + T + '); document.body.innerHTML = ' + O + '.dataset.x;');
      await expectFlow(O + ".setAttribute('title', " + T + '); document.body.innerHTML = ' + O + '.title;');
      await expectFlow(O + '.title = ' + T + '; document.body.innerHTML = ' + O + ".getAttribute('title');");
      await expectFlow(O + ".setAttribute('class', " + T + '); document.body.innerHTML = ' + O + '.className;');
      // querySelector("#id") is the element getElementById("id") returns — an exact round trip, no assumption.
      const r = await expectFlow("document.getElementById('i').value = " + T +
        "; document.body.innerHTML = document.querySelector('#i').value;");
      assert(!r.trace.assumptions.some(a => a.reason === 'dom-state'), 'exact identity needs no dom-state assumption');
      // Negative controls.
      await expectNoFlow(O + '.title = ' + T + '; ' + O + ".title = 'safe'; document.body.innerHTML = " + O + ".getAttribute('title');");
      await expectNoFlow(O + '.title = ' + T + "; document.body.innerHTML = document.getElementById('p').title;");
      await expectNoFlow(O + '.title = ' + T + "; document.body.innerHTML = document.querySelector('a').lang;");
    },
  },
  {
    name: 'E10: tainted DOM state read through another access path is reported with a dom-state assumption',
    fn: async () => {
      const O = "document.getElementById('o')";
      const viaPool = async (src) => {
        const r = await expectFlow(src);
        assert(r.trace.assumptions.some(a => a.reason === 'dom-state'), 'dom-state assumption raised for: ' + src);
      };
      await viaPool("document.getElementById('i').value = " + T + "; document.body.innerHTML = document.querySelector('input').value;");
      await viaPool("document.getElementById('i').value = " + T + "; document.body.innerHTML = document.querySelectorAll('input')[0].value;");
      await viaPool(O + '.textContent = ' + T + '; document.body.innerHTML = ' + O + '.parentNode.textContent;');
      await viaPool(O + '.textContent = ' + T + '; document.body.innerHTML = document.body.textContent;');
      await viaPool(O + '.textContent = ' + T + "; document.body.innerHTML = document.querySelectorAll('div')[0].textContent;");
      await viaPool(O + '.innerText = ' + T + '; document.body.innerHTML = document.body.innerText;');
      // Negative controls: nothing tainted written, a fresh element, a read before the write,
      // and `innerHTML` (which serialises text escaped).
      await expectNoFlow(O + ".textContent = 'safe'; var x = " + T + '; document.body.innerHTML = document.body.textContent;');
      await expectNoFlow('var x = ' + T + '; document.body.innerHTML = document.body.textContent;');
      await expectNoFlow(O + '.textContent = ' + T + "; var d = document.createElement('div'); document.body.innerHTML = d.textContent;");
      await expectNoFlow('document.body.innerHTML = document.body.textContent; ' + O + '.textContent = ' + T + ';');
      await expectNoFlow(O + '.textContent = ' + T + '; document.body.innerHTML = document.body.innerHTML;');
    },
  },
  // ===================================================================
  // E11 — code written as a string
  // ===================================================================
  {
    name: 'E11: string-literal eval / Function / timer code is analysed in place',
    fn: async () => {
      const r = await expectFlow("eval('document.body.innerHTML = location.hash');");
      assertEqual(soundnessReasons(r.trace).length, 0, 'no assumption for literal code');
      await expectFlow('var h = ' + T + "; eval('document.body.innerHTML = h');");
      await expectFlow("function f(h) { eval('document.body.innerHTML = h'); } f(" + T + ');');
      await expectFlow("eval('var g = location.hash'); document.body.innerHTML = g;");
      await expectFlow("eval('function show(h) { document.body.innerHTML = h; }'); show(" + T + ');');
      await expectFlow("document.body.innerHTML = eval('location.hash');");
      await expectFlow("window.eval('document.body.innerHTML = location.hash');");
      await expectFlow("new Function('document.body.innerHTML = location.hash')();");
      await expectFlow("new Function('h', 'document.body.innerHTML = h')(" + T + ');');
      await expectFlow("Function('h', 'document.body.innerHTML = h')(" + T + ');');
      await expectFlow("setTimeout('document.body.innerHTML = location.hash', 0);");
      await expectFlow('var h = ' + T + "; setTimeout('document.body.innerHTML = h', 0);");
      await expectFlow("setInterval('document.body.innerHTML = location.hash', 10);");
      // Negative controls: the literal code is safe.
      await expectNoFlow('var h = ' + T + "; eval('document.body.textContent = h');");
      await expectNoFlow("new Function('h', 'document.body.textContent = h')(" + T + ');');
      await expectNoFlow('var h = ' + T + "; setTimeout('document.body.textContent = h', 0);");
    },
  },
  {
    name: 'E11: the evaluator call stays visible to consumers after its literal code is inlined',
    fn: async () => {
      const t = await analyze("eval('var a = 1'); setTimeout('a = 2', 5); new Function('return 1');");
      const names = t.calls.map(c => c.callee && (c.callee.text || c.callee.name || c.calleeName)).filter(Boolean);
      const evals = t.calls.filter(c => c.resolved && c.resolved.effect && c.resolved.effect.kind === 'code-eval');
      assert(evals.length >= 3, 'eval, string timer and Function calls are all recorded as code-eval effects: ' +
        evals.length + ' of ' + names.join(','));
    },
  },
  {
    name: 'E11: code strings the engine cannot inline raise code-from-data instead of passing silently',
    fn: async () => {
      const reasons = async (src) => soundnessReasons(await analyze(src));
      assert((await reasons('function f(s) { eval(s); } f(document.title);')).includes('code-from-data'), 'eval(runtime string)');
      assert((await reasons('function f(s) { return new Function(s); } f(document.title);')).includes('code-from-data'), 'new Function(runtime string)');
      assert((await reasons("function f(s) { setTimeout(s + '', 0); } f(document.title);")).includes('code-from-data'), 'string timer');
      assert((await reasons("var e = eval; e('document.body.innerHTML = location.hash');")).includes('code-from-data'), 'aliased eval');
      assert((await reasons("var a = 'document.body.'; eval(a + 'innerHTML = location.hash');")).includes('code-from-data'), 'computed constant');
      // A literal that does not parse stays a call; the rest of the file is still analysed.
      const bad = await expectFlow("eval('var = ;'); " + SINK);
      assertEqual(bad.trace.partial, false);
      assert(soundnessReasons(bad.trace).includes('code-from-data'));
      // Tainted code is a finding as well.
      await expectFlow('eval(' + T + ');');
      // Negative controls: function callbacks and literal code raise nothing.
      assert(!(await reasons('setTimeout(function () {}, 0);')).includes('code-from-data'));
      assert(!(await reasons("eval('var a = 1');")).includes('code-from-data'));
      assert(!(await reasons("setTimeout('var a = 1', 0); new Function('a', 'return a');")).includes('code-from-data'));
    },
  },
  // ===================================================================
  // E12 / E14 — user code run by JSON
  // ===================================================================
  {
    name: 'E14: JSON.parse revivers, JSON.stringify replacers and toJSON methods are walked',
    fn: async () => {
      await expectFlow('var out; JSON.parse(' + T + '.slice(1), function (k, v) { out = v; return v; }); document.body.innerHTML = out;');
      await expectFlow("var o = JSON.parse('{\"a\":1}', function (k, v) { return k === 'a' ? " + T + ' : v; }); document.body.innerHTML = o.a;');
      await expectFlow("var ks = ''; JSON.parse(" + T + '.slice(1), function (k, v) { ks += k; return v; }); document.body.innerHTML = ks;');
      await expectFlow("JSON.parse('{\"a\":1}', function (k, v) { " + SINK + ' return v; });');
      await expectFlow('var out; JSON.stringify({ a: ' + T + " }, function (k, v) { if (k === 'a') out = v; return v; });" +
        ' document.body.innerHTML = out;');
      await expectFlow("document.body.innerHTML = JSON.stringify({ a: 1 }, function (k, v) { return k === 'a' ? " + T + ' : v; });');
      await expectFlow('document.body.innerHTML = JSON.stringify({ toJSON() { return ' + T + '; } });');
      await expectFlow('document.body.innerHTML = JSON.stringify({ a: { toJSON() { return ' + T + '; } } });');
      await expectFlow('class A { toJSON() { return ' + T + '; } } document.body.innerHTML = JSON.stringify(new A());');
      // A throw inside the hook reaches the caller's catch (E12).
      await expectFlow("try { JSON.parse('{\"a\":1}', function () { throw " + T + '; }); } catch (e) { document.body.innerHTML = e; }');
      await expectFlow('try { JSON.stringify({ toJSON() { throw ' + T + '; } }); } catch (e) { document.body.innerHTML = e; }');
      // Negative controls: hooks that return safe data, drop the tainted property, or hide it.
      await expectNoFlow('var x = ' + T + "; var o = JSON.parse('{\"a\":1}', function (k, v) { return v; }); document.body.innerHTML = o.a;");
      await expectNoFlow('var x = ' + T + '; document.body.innerHTML = JSON.stringify({ a: 1 }, function (k, v) { return v; });');
      await expectNoFlow('document.body.innerHTML = JSON.stringify({ a: ' + T + " }, function (k, v) { return k === 'a' ? undefined : v; });");
      await expectNoFlow('document.body.innerHTML = JSON.stringify({ secret: ' + T + ", toJSON() { return 'safe'; } });");
      // The plain forms are unchanged.
      await expectFlow('document.body.innerHTML = JSON.stringify({ a: ' + T + ' });');
      await expectFlow('document.body.innerHTML = JSON.parse(' + T + '.slice(1)).x;');
    },
  },

  // ===================================================================
  // E13 — sinks take strings
  // ===================================================================
  {
    name: 'E13: a value written to a sink is converted to a string first (toString, toPrimitive, arrays)',
    fn: async () => {
      const O = 'var o = { toString() { return ' + T + '; } };';
      await expectFlow(O + ' document.body.innerHTML = o;');
      await expectFlow('var a = [' + T + ']; document.body.innerHTML = a;');
      await expectFlow("var a = ['x', " + T + ']; document.body.innerHTML = a;');
      await expectFlow(O + ' document.write(o);');
      await expectFlow('document.write([' + T + ']);');
      await expectFlow(O + " document.body.insertAdjacentHTML('beforeend', o);");
      await expectFlow('var o = { toString() { return ' + T + ".slice(1); } }; document.body.setAttribute('onclick', o);");
      await expectFlow(O + ' document.body.innerHTML = [o].join("");');
      await expectFlow('var o = { [Symbol.toPrimitive]() { return ' + T + '; } }; document.body.innerHTML = o;');
      await expectFlow('class A { toString() { return ' + T + '; } } document.body.innerHTML = new A();');
      // Negative controls.
      await expectNoFlow('var x = ' + T + "; var o = { toString() { return 'safe'; } }; document.body.innerHTML = o;");
      await expectNoFlow('var o = { a: ' + T + ' }; document.body.innerHTML = o;');
      await expectNoFlow('var x = ' + T + "; var a = ['s']; document.body.innerHTML = a;");
      await expectNoFlow(O + ' document.body.textContent = o;');
    },
  },
  // ===================================================================
  // E16 — user thenables
  // ===================================================================
  {
    name: 'E16: a promise resolved with a user thenable adopts it (its then() runs with the resolving functions)',
    fn: async () => {
      const TH = '{ then: function (res) { res(' + T + '); } }';
      await expectFlow('var th = ' + TH + '; Promise.resolve(th).then(function (v) { document.body.innerHTML = v; });');
      await expectFlow('new Promise(function (r) { r(' + TH + '); }).then(function (v) { document.body.innerHTML = v; });');
      await expectFlow('async function f() { return ' + TH + '; } f().then(function (v) { document.body.innerHTML = v; });');
      await expectFlow('async function f() { var v = await ' + TH + '; document.body.innerHTML = v; } f();');
      await expectFlow('var th = { then: function (res, rej) { rej(' + T + '); } };' +
        ' Promise.resolve(th).catch(function (e) { document.body.innerHTML = e; });');
      await expectFlow('var th = { then: function (res) { ' + SINK + ' res(1); } }; Promise.resolve(th);');
      // Negative controls: a safe resolution, a non-callable `then`, a thenable that never resolves.
      await expectNoFlow('var x = ' + T + "; var th = { then: function (res) { res('safe'); } };" +
        ' Promise.resolve(th).then(function (v) { document.body.innerHTML = v; });');
      await expectNoFlow('var x = ' + T + "; var o = { then: 1, v: 'safe' };" +
        ' Promise.resolve(o).then(function (v) { document.body.innerHTML = v.v; });');
      await expectNoFlow('var th = { then: function (res) { var x = ' + T + '; } };' +
        ' Promise.resolve(th).then(function (v) { document.body.innerHTML = v; });');
    },
  },
  {
    name: 'E1: code units keep the taint of their string (charCodeAt / String.fromCharCode round trip)',
    fn: async () => {
      await expectFlow("var h = " + T + "; var out = ''; for (var i = 0; i < h.length; i++)" +
        ' out += String.fromCharCode(h.charCodeAt(i)); document.body.innerHTML = out;');
      await expectFlow('document.body.innerHTML = String.fromCodePoint(' + T + '.codePointAt(1));');
      await expectNoFlow('var n = ' + T + '.charCodeAt(0); document.body.innerHTML = String.fromCharCode(65, 66);');
      await expectNoFlow('var n = ' + T + ".localeCompare('a'); document.body.innerHTML = String.fromCharCode(n === 0 ? 65 : 66);");
    },
  },
  {
    name: 'E15: the library does not write to the console; warnings go to trace.warnings and options.logger',
    fn: async () => {
      const origError = console.error;
      const origLog = console.log;
      const printed = [];
      console.error = (...a) => { printed.push(a); };
      console.log = (...a) => { printed.push(a); };
      let t;
      const logged = [];
      try {
        t = await analyze('var = ;', { logger: w => logged.push(w) });
      } finally {
        console.error = origError;
        console.log = origLog;
      }
      assertEqual(printed.length, 0, 'nothing printed');
      assertEqual(t.partial, true);
      assert(t.warnings.length >= 1 && /parse/.test(t.warnings[0].message));
      assertEqual(logged.length, t.warnings.length, 'logger receives each warning');
      assert(soundnessReasons(t).includes('unimplemented'));
    },
  },
];

module.exports = { tests };
