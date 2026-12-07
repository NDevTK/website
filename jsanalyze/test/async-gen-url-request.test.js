// test/async-gen-url-request.test.js — Milestone 11 regression tests for
// generators (yield / yield* / next / spread / Array.from / Set),
// Promise rejection propagation (Promise.reject, new Promise reject,
// async throw, .catch, .then(ok, err)), timer extra arguments &
// setTimeout/setInterval string blocking, live URL/URLSearchParams link,
// Object.fromEntries(Map), and live Request modeling across fetch-trace & csp-derive.

'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const domConvert = require('../consumers/dom-convert.js');
const fetchTrace = require('../consumers/fetch-trace.js');
const cspDerive = require('../consumers/csp-derive.js');

const tests = [
  {
    name: 'M11: generators track yield, yield* delegation, spread, Array.from, Set, and .next().value',
    async fn() {
      const cases = [
        'function* g(x) { yield x; } for (var v of g(location.hash)) { eval(v); }',
        'function* inner(x) { yield x; } function* outer(y) { yield* inner(y); } for (var v of outer(location.hash)) { eval(v); }',
        'function* g(x) { yield x; } var a = [...g(location.hash)]; eval(a[0]);',
        'function* g(x) { yield x; } var a = Array.from(g(location.hash)); eval(a[0]);',
        'function* g(x) { yield x; } var s = new Set(g(location.hash)); for (var v of s) eval(v);',
        'function* g(x) { yield x; } eval(g(location.hash).next().value);',
        'function* g(x) { yield* [x]; } for (var v of g(location.hash)) eval(v);',
      ];
      for (const code of cases) {
        const t = await analyze(code);
        assert(!t.partial, 'generator analysis should complete cleanly: ' + code);
        assert(t.taintFlows.length >= 1, 'expected taint flow for generator case: ' + code);
      }
    },
  },

  {
    name: 'M11: Promise rejection propagates through Promise.reject, new Promise, async throw, .catch, and .then(ok, err)',
    async fn() {
      const hitCases = [
        'Promise.reject(location.hash).catch(function(e) { eval(e); });',
        'new Promise(function(res, rej) { rej(location.hash); }).catch(function(e) { eval(e); });',
        'Promise.reject(location.hash).then(function() {}, function(e) { eval(e); });',
        'Promise.reject(location.hash).then(function(x) { return x; }).catch(function(e) { eval(e); });',
        'async function fail() { throw location.hash; } fail().catch(function(e) { eval(e); });',
        'Promise.reject(location.hash).catch(function(e) { return e; }).then(function(v) { eval(v); });',
      ];
      for (const code of hitCases) {
        const t = await analyze(code);
        assert(!t.partial, 'promise rejection analysis should succeed: ' + code);
        assert(t.taintFlows.length >= 1, 'expected rejection flow for: ' + code);
      }

      // Precision: resolved values must NOT leak into rejection handlers.
      const cleanCases = [
        'Promise.resolve(location.hash).catch(function(e) { eval(e); });',
        'Promise.resolve(location.hash).then(function() {}, function(e) { eval(e); });',
      ];
      for (const code of cleanCases) {
        const t = await analyze(code);
        assertEqual(t.taintFlows.length, 0, 'resolved promise must not taint rejection handler: ' + code);
      }
    },
  },

  {
    name: 'M11: setTimeout and setInterval forward extra arguments to callback functions',
    async fn() {
      const t1 = await analyze('function run(a, b) { eval(b); } setTimeout(run, 10, "safe", location.hash);');
      assert(t1.taintFlows.length >= 1, 'setTimeout extra args should reach callback parameter');

      const t2 = await analyze('function run(x) { document.body.innerHTML = x; } setInterval(run, 50, location.search);');
      assert(t2.taintFlows.length >= 1, 'setInterval extra args should reach callback parameter');
    },
  },

  {
    name: 'M11: dom-convert blocks string and tainted setTimeout/setInterval while preserving function callbacks',
    async fn() {
      const code = [
        'setTimeout(location.hash, 100);',
        'setInterval("alert(1)", 200);',
        'setTimeout(function() { console.log("ok"); }, 50);',
        'function defer(cb) { setTimeout(cb, 10); }',
      ].join('\n');
      const res = await domConvert.convertProject({ 'timers.js': code });
      const out = res['timers.js'];
      assert(out, 'timers.js should be converted');
      assert(out.includes('/* [blocked: setTimeout with string/tainted code argument] */ 0'),
        'tainted setTimeout should be blocked');
      assert(out.includes('/* [blocked: setInterval with string/tainted code argument] */ 0'),
        'string setInterval should be blocked');
      assert(out.includes('setTimeout(function() { console.log("ok"); }, 50)'),
        'function callback setTimeout must be preserved');
      assert(out.includes('function defer(cb) { setTimeout(cb, 10); }'),
        'untainted callback parameter setTimeout must not be falsely blocked');
    },
  },

  {
    name: 'M11: live URL and URLSearchParams link propagates searchParams mutations to toString/href/search without static FPs',
    async fn() {
      const t1 = await analyze(
        'var u = new URL("https://a.test/"); u.searchParams.set("q", location.hash); document.body.innerHTML = u.toString();'
      );
      assert(t1.taintFlows.length >= 1, 'URL.searchParams.set should taint URL.toString()');

      const t2 = await analyze(
        'var u = new URL("https://a.test/"); u.searchParams.append("q", location.hash); document.body.innerHTML = u.href;'
      );
      assert(t2.taintFlows.length >= 1, 'URL.searchParams.append should taint URL.href');

      const t3 = await analyze(
        'var u = new URL("https://a.test/"); u.hash = location.hash; document.body.innerHTML = u.href;'
      );
      assert(t3.taintFlows.length >= 1, 'URL.hash mutation should taint URL.href');

      const tClean = await analyze(
        'var u = new URL("https://safe.example.com/"); document.body.innerHTML = u.toString();'
      );
      assertEqual(tClean.taintFlows.length, 0, 'unmutated concrete URL.toString() must not false-positive');
    },
  },

  {
    name: 'M11: Object.fromEntries preserves key-sensitive taint from Map',
    async fn() {
      const t = await analyze(
        'var m = new Map(); m.set("safe", "ok"); m.set("bad", location.hash); var o = Object.fromEntries(m); eval(o.bad);'
      );
      assert(t.taintFlows.length >= 1, 'Object.fromEntries(Map) should preserve tainted entry');

      const tClean = await analyze(
        'var m = new Map(); m.set("safe", "ok"); m.set("bad", location.hash); var o = Object.fromEntries(m); eval(o.safe);'
      );
      assertEqual(tClean.taintFlows.length, 0, 'Object.fromEntries(Map) should keep untainted key clean');
    },
  },

  {
    name: 'M11: live new Request(url, init) resolves url/method/headers/body in fetch-trace and eliminates wildcard in csp-derive',
    async fn() {
      const code = [
        'var req = new Request("https://api.example.com/v2/items?page=1&sort=asc", {',
        '  method: "PUT",',
        '  headers: { "X-Auth": "token" },',
        '  body: "payload",',
        '});',
        'fetch(req);',
      ].join('\n');

      const fetches = await fetchTrace.trace(code);
      const fetchEntry = fetches.find(f => f.api === 'fetch');
      assert(fetchEntry, 'fetch(req) call discovered');
      assertEqual(fetchEntry.url, 'https://api.example.com/v2/items?page=1&sort=asc', 'fetch(req) resolves Request url');
      assertEqual(fetchEntry.method, 'PUT', 'fetch(req) inherits Request method');
      assertEqual(fetchEntry.headers['X-Auth'], 'token', 'fetch(req) inherits Request headers');
      assertEqual(fetchEntry.body, 'payload', 'fetch(req) inherits Request body');
      assertEqual(fetchEntry.queryKeys.join(','), 'page,sort', 'fetch(req) extracts Request query keys');

      const csp = await cspDerive.derive(code);
      assert(csp['connect-src'].includes('https://api.example.com'),
        'CSP connect-src includes Request origin');
      assert(!csp['connect-src'].includes('*'),
        'fetch(new Request(concreteUrl)) must NOT inject wildcard * into CSP connect-src, got ' +
        JSON.stringify(csp['connect-src']));

      // Request.url read in JS carries taint from constructor input.
      const tReq = await analyze('var r = new Request(location.hash); document.body.innerHTML = r.url;');
      assert(tReq.taintFlows.length >= 1, 'Request.url preserves constructor taint');
    },
  },
];

module.exports = { tests };
