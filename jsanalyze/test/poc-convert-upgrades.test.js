// test/poc-convert-upgrades.test.js — Milestone 9 regression tests for
// multi-parameter URLSearchParams PoCs, JSON.parse structured witnesses,
// and dom-convert rewrites (new Function, untyped setAttribute URLs,
// dynamic insertAdjacentHTML templates, clean outerHTML semicolons).

'use strict';

const path = require('path');
const { assert, assertEqual } = require('./run.js');
const taintReport = require('../consumers/taint-report.js');
const domConvert = require('../consumers/dom-convert.js');
const acorn = require(path.join(__dirname, '..', 'vendor', 'acorn.js'));

const tests = [
  {
    name: 'M9: URLSearchParams.get synthesizes exact ?param=<encoded-payload> PoC URL',
    async fn() {
      const rep = await taintReport.analyze(
        'var p = new URLSearchParams(location.search); document.body.innerHTML = p.get("q");'
      );
      assertEqual(rep.flows.length, 1);
      const repro = rep.flows[0].poc.reproducer;
      assert(repro && repro.includes('https://example.com/?q='),
        'PoC should deliver payload via ?q=..., got:\n' + repro);
      assert(repro.includes(encodeURIComponent('<img src=x onerror=alert(1)>')),
        'PoC should URL-encode the query parameter payload');
    },
  },

  {
    name: 'M9: multi-parameter URLSearchParams guard + sink solves BOTH params in one exploit URL',
    async fn() {
      const rep = await taintReport.analyze(
        'var p = new URLSearchParams(location.search);' +
        'if (p.get("mode") === "html") { document.body.innerHTML = p.get("q"); }'
      );
      assertEqual(rep.flows.length, 1);
      const flow = rep.flows[0];
      assertEqual(flow.poc.verdict, 'synthesised');
      const m = flow.poc.reproducer.match(/window\.open\("([^"]+)"\)/);
      assert(m, 'expected window.open(url) in reproducer:\n' + flow.poc.reproducer);
      const u = new URL(m[1]);
      assertEqual(u.searchParams.get('mode'), 'html', 'mode query param solved to "html"');
      assert(u.searchParams.get('q').includes('<img'), 'q query param carries XSS payload');
    },
  },

  {
    name: 'M9: JSON.parse(ev.data) synthesizes valid JSON-stringified postMessage PoC',
    async fn() {
      const rep = await taintReport.analyze(
        'window.addEventListener("message", function(e) {' +
        '  var d = JSON.parse(e.data);' +
        '  if (d.type === "run") { eval(d.code); }' +
        '});'
      );
      assertEqual(rep.flows.length, 1);
      const flow = rep.flows[0];
      assertEqual(flow.poc.verdict, 'synthesised');
      assertEqual(typeof flow.poc.bindings.postMessage, 'string',
        'JSON.parse witness must be serialized as a JSON string');
      const parsed = JSON.parse(flow.poc.bindings.postMessage);
      assertEqual(parsed.type, 'run', 'parsed JSON witness must satisfy d.type === "run"');
      assert(String(parsed.code).includes('alert(1)'),
        'parsed JSON witness must satisfy eval(d.code) trigger');
      assert(flow.poc.reproducer.includes('w.postMessage('),
        'reproducer delivers JSON string via postMessage');
    },
  },

  {
    name: 'M9: JSON.parse(localStorage.getItem) synthesizes JSON-stringified localStorage PoC',
    async fn() {
      const rep = await taintReport.analyze(
        'var cfg = JSON.parse(localStorage.getItem("cfg"));' +
        'if (cfg.debug === "yes") { document.body.innerHTML = cfg.banner; }'
      );
      assertEqual(rep.flows.length, 1);
      const flow = rep.flows[0];
      assertEqual(flow.poc.verdict, 'synthesised');
      const raw = flow.poc.bindings.storage;
      assertEqual(typeof raw, 'string', 'storage binding should be a JSON string');
      const parsed = JSON.parse(raw);
      assertEqual(parsed.debug, 'yes');
      assert(String(parsed.banner).includes('<img'));
      assert(flow.poc.reproducer.includes('localStorage.setItem("cfg",'),
        'reproducer must use exact storage key "cfg":\n' + flow.poc.reproducer);
    },
  },

  {
    name: 'M9: dom-convert blocks dynamic new Function / Function calls',
    async fn() {
      const out1 = await domConvert.convertProject({
        'a.js': 'var fn = new Function("x", location.hash);',
      });
      assert(out1['a.js'] && out1['a.js'].includes('[blocked: Function constructor with dynamic argument]'),
        'new Function with dynamic arg must be blocked: ' + out1['a.js']);
      acorn.parse(out1['a.js'], { ecmaVersion: 'latest' });

      const out2 = await domConvert.convertProject({
        'b.js': 'var fn = Function(location.search);',
      });
      assert(out2['b.js'] && out2['b.js'].includes('[blocked: Function constructor with dynamic argument]'),
        'Function() with dynamic arg must be blocked: ' + out2['b.js']);
      acorn.parse(out2['b.js'], { ecmaVersion: 'latest' });
    },
  },

  {
    name: 'M9: dom-convert wraps tainted setAttribute URL sinks even on untyped receivers',
    async fn() {
      const out = await domConvert.convertProject({
        'a.js': 'a.setAttribute("href", location.hash.slice(1));',
      });
      assert(out['a.js'] && out['a.js'].includes('__safeNav(location.hash.slice(1))'),
        'untyped setAttribute("href", tainted) must be wrapped in __safeNav: ' + out['a.js']);
      acorn.parse(out['a.js'], { ecmaVersion: 'latest' });
    },
  },

  {
    name: 'M9: dom-convert converts dynamic insertAdjacentHTML concat & template literals cleanly without double semicolons',
    async fn() {
      const out1 = await domConvert.convertProject({
        'a.js': 'document.body.insertAdjacentHTML("beforeend", "<b>" + name + "</b>");',
      });
      assert(out1['a.js'] && !out1['a.js'].includes('insertAdjacentHTML'),
        'concat insertAdjacentHTML should be rewritten: ' + out1['a.js']);
      assert(out1['a.js'].includes('createDocumentFragment') && out1['a.js'].includes('createTextNode(name)'),
        'should emit safe DocumentFragment + createTextNode');
      assert(!out1['a.js'].includes(';;'), 'no duplicate semicolons: ' + out1['a.js']);
      acorn.parse(out1['a.js'], { ecmaVersion: 'latest' });

      const out2 = await domConvert.convertProject({
        'b.js': 'document.body.insertAdjacentHTML("afterbegin", `<a href="${url}">${label}</a>`);',
      });
      assert(out2['b.js'] && !out2['b.js'].includes('insertAdjacentHTML'),
        'template-literal insertAdjacentHTML should be rewritten');
      assert(out2['b.js'].includes('__safeNav(url)') && out2['b.js'].includes('createTextNode(label)'),
        'dynamic href inside insertAdjacentHTML template must be guarded with __safeNav');
      acorn.parse(out2['b.js'], { ecmaVersion: 'latest' });
    },
  },
];

module.exports = { tests };
